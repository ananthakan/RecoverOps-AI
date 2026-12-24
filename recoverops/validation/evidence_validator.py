"""Evidence Validation stage: ensures collected evidence is masked, fenced, and verified."""

from __future__ import annotations

from dataclasses import dataclass

from recoverops.models.ai_analysis import EvidenceValidationReport
from recoverops.models.common import EvidenceSource
from recoverops.models.evidence import EvidenceItem
from recoverops.models.incidents import DetectedIncident, InvestigationResult
from recoverops.security.masking import SecretMasker
from recoverops.security.untrusted import UntrustedDataGuard

_ALL_SOURCES: tuple[EvidenceSource, ...] = (
    EvidenceSource.LOGS,
    EvidenceSource.METRICS,
    EvidenceSource.DEPLOYMENTS,
    EvidenceSource.CONFIG,
    EvidenceSource.DEPENDENCIES,
)


@dataclass(frozen=True)
class ValidatedEvidencePacket:
    """Sanitized, masked, fenced evidence ready to be passed to Gemini AI Analysis."""

    report: EvidenceValidationReport
    masked_items: list[EvidenceItem]
    evidence_registry: dict[str, EvidenceItem]
    serialized_context: str


class EvidenceValidator:
    """Validates completeness, masks secrets again defensively, and checks integrity."""

    def __init__(
        self,
        masker: SecretMasker | None = None,
        guard: UntrustedDataGuard | None = None,
    ) -> None:
        self._masker = masker or SecretMasker()
        self._guard = guard or UntrustedDataGuard()

    def validate(
        self,
        detection: DetectedIncident,
        investigation: InvestigationResult,
    ) -> ValidatedEvidencePacket:
        """Produce a defense-in-depth ValidatedEvidencePacket for AI reasoning."""
        masked_items: list[EvidenceItem] = []
        rescan_masked_count = 0
        injection_flagged_ids: list[str] = []
        sources_with_data: set[EvidenceSource] = set()
        warnings: list[str] = []

        # Defensive second-pass masking and untrusted-data fencing before any API call.
        for item in investigation.evidence_items:
            m_sum = self._masker.mask_text(item.summary)
            m_raw = self._masker.mask_text(item.raw_content)
            m_meta, meta_count = self._masker.mask_mapping(item.metadata)

            s_sum = self._guard.sanitize(m_sum.text)
            s_raw = self._guard.sanitize(m_raw.text)

            added_masks = m_sum.masked_count + m_raw.masked_count + meta_count
            rescan_masked_count += added_masks
            inj_flag = (
                item.injection_detected
                or s_sum.injection_detected
                or s_raw.injection_detected
            )
            if inj_flag:
                injection_flagged_ids.append(item.evidence_id)

            sources_with_data.add(item.source)
            masked_items.append(
                item.model_copy(
                    update={
                        "summary": s_sum.text,
                        "raw_content": s_raw.text,
                        "metadata": m_meta,
                        "untrusted_data": True,
                        "secrets_masked": item.secrets_masked or added_masks > 0,
                        "injection_detected": inj_flag,
                    }
                )
            )

        sources_present = [s for s in _ALL_SOURCES if s in sources_with_data]
        sources_missing = [s for s in _ALL_SOURCES if s not in sources_with_data]

        missing_information: list[str] = []
        for src in sources_missing:
            missing_information.append(
                f"No {src.value} evidence retrieved for this incident window."
            )

        if investigation.errors:
            for err in investigation.errors:
                warnings.append(f"Telemetry collection error: {err}")
                missing_information.append(f"Partial telemetry due to tool error: {err}")

        # Determine whether evidence is sufficient for a high-confidence root cause conclusion.
        has_error_or_metric_signal = any(
            item.source in {EvidenceSource.LOGS, EvidenceSource.METRICS}
            for item in masked_items
        )
        insufficient = (
            len(masked_items) < 2
            or not has_error_or_metric_signal
            or len(sources_present) <= 1
        )
        if insufficient:
            warnings.append(
                "Evidence coverage is insufficient; AI must return low confidence and identify missing data."
            )

        if injection_flagged_ids:
            warnings.append(
                f"Untrusted prompt-injection patterns flagged and fenced in: {', '.join(injection_flagged_ids)}"
            )

        registry = {item.evidence_id: item for item in masked_items}
        report = EvidenceValidationReport(
            incident_id=detection.incident_id,
            is_valid_for_ai=len(masked_items) > 0,
            total_evidence_items=len(masked_items),
            sources_present=sources_present,
            sources_missing=sources_missing,
            evidence_ids=list(registry.keys()),
            secrets_masked_on_rescan=rescan_masked_count,
            untrusted_items_fenced=len(masked_items),
            injection_flagged_ids=injection_flagged_ids,
            insufficient_evidence=insufficient,
            missing_information=missing_information,
            warnings=warnings,
        )

        serialized = self._serialize_fenced_context(detection, investigation, report, masked_items)
        return ValidatedEvidencePacket(
            report=report,
            masked_items=masked_items,
            evidence_registry=registry,
            serialized_context=serialized,
        )

    def _serialize_fenced_context(
        self,
        detection: DetectedIncident,
        investigation: InvestigationResult,
        report: EvidenceValidationReport,
        masked_items: list[EvidenceItem],
    ) -> str:
        """Format validated, masked telemetry inside explicit non-instruction delimiters."""
        safe_title = self._guard.sanitize(self._masker.mask_text(detection.title).text).text
        safe_desc = self._guard.sanitize(
            self._masker.mask_text(detection.sanitized_description).text
        ).text

        lines: list[str] = [
            f"INCIDENT_ID: {detection.incident_id}",
            f"SEVERITY: {detection.severity.value}",
            f"DETECTED_DOMAIN: {detection.primary_domain.value} (confidence={detection.domain_confidence:.2f})",
            f"AFFECTED_SERVICES: {', '.join(detection.affected_services) or 'unknown'}",
            f"STRATEGY: {investigation.strategy_used}",
            f"SOURCES_PRESENT: {', '.join(s.value for s in report.sources_present) or 'none'}",
            f"SOURCES_MISSING: {', '.join(s.value for s in report.sources_missing) or 'none'}",
            f"INSUFFICIENT_EVIDENCE_FLAG: {report.insufficient_evidence}",
            "",
            '<UNTRUSTED_INCIDENT_DESCRIPTION trust="untrusted">',
            f"Title: {safe_title}",
            f"Description: {safe_desc}",
            "</UNTRUSTED_INCIDENT_DESCRIPTION>",
            "",
            f'<UNTRUSTED_EVIDENCE_REGISTRY count="{len(masked_items)}" trust="untrusted">',
        ]

        for item in masked_items:
            lines.append(
                f"- [{item.evidence_id}] source={item.source.value} "
                f"timestamp={item.timestamp.isoformat()} service={item.service} "
                f"secrets_masked={item.secrets_masked} injection_flagged={item.injection_detected}"
            )
            lines.append(f"  content: {item.raw_content}")

        lines.append("</UNTRUSTED_EVIDENCE_REGISTRY>")

        if report.missing_information:
            lines.append("")
            lines.append("KNOWN_MISSING_INFORMATION:")
            for gap in report.missing_information:
                lines.append(f"- {gap}")

        return "\n".join(lines)
