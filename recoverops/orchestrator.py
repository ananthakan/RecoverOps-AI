"""End-to-end read-only orchestrator connecting all four RecoverOps-AI agents."""

from __future__ import annotations

from pathlib import Path

from recoverops.agents.detection import DetectionAgent
from recoverops.agents.diagnosis import RootCauseDiagnosisAgent
from recoverops.agents.investigation import InvestigationAgent
from recoverops.agents.remediation import RemediationRecommendationAgent
from recoverops.ai.gemini_analyzer import GeminiAPIError, GeminiIncidentAnalyzer
from recoverops.config import RecoverOpsConfig
from recoverops.exceptions import ExecutionBlockedError, ReadOnlyViolationError
from recoverops.models.ai_analysis import ApprovalRecord
from recoverops.models.common import StepStatus
from recoverops.models.incidents import TelemetryBundle
from recoverops.models.remediation import IncidentReport
from recoverops.security.audit import AuditRecorder
from recoverops.security.masking import SecretMasker
from recoverops.security.untrusted import UntrustedDataGuard
from recoverops.tools.data_source import (
    InMemoryTelemetrySource,
    JsonFileTelemetrySource,
    ReadOnlyTelemetrySource,
)
from recoverops.validation.evidence_validator import EvidenceValidator


class RecoverOpsPipeline:
    """Runs Incident Data -> Collection -> Validation -> Gemini AI -> Structured JSON."""

    def __init__(
        self,
        config: RecoverOpsConfig | None = None,
        *,
        use_gemini: bool = False,
        gemini_model: str | None = None,
        gemini_analyzer: GeminiIncidentAnalyzer | None = None,
        strict_gemini_citations: bool = False,
    ) -> None:
        self.config = config or RecoverOpsConfig()
        self.use_gemini = use_gemini or (gemini_analyzer is not None)
        self.gemini_model = gemini_model
        self._gemini_analyzer = gemini_analyzer
        self.strict_gemini_citations = strict_gemini_citations
        if not self.config.safety.read_only_mode:
            raise ReadOnlyViolationError("RecoverOpsPipeline requires read_only_mode=True.")
        if self.config.safety.allow_remediation_execution:
            raise ExecutionBlockedError(
                "RecoverOpsPipeline forbids allow_remediation_execution=True."
            )

    def run_from_bundle(self, bundle: TelemetryBundle) -> IncidentReport:
        """Analyze a TelemetryBundle with full audit trail and safety invariants."""
        source = InMemoryTelemetrySource(bundle)
        return self.run_from_source(source)

    def run_from_json(self, path: str | Path) -> IncidentReport:
        """Load a scenario JSON file read-only and execute the 4-agent pipeline."""
        source = JsonFileTelemetrySource(path)
        return self.run_from_source(source)

    def run_from_source(self, source: ReadOnlyTelemetrySource) -> IncidentReport:
        """Run all four agents against any ReadOnlyTelemetrySource."""
        bundle = source.get_bundle()
        masker = SecretMasker()
        guard = UntrustedDataGuard()
        audit = AuditRecorder(masker=masker)

        detection_agent = DetectionAgent(
            config=self.config, audit=audit, masker=masker, untrusted_guard=guard
        )
        investigation_agent = InvestigationAgent(
            data_source=source,
            config=self.config,
            audit=audit,
            masker=masker,
            untrusted_guard=guard,
        )
        diagnosis_agent = RootCauseDiagnosisAgent(
            config=self.config, audit=audit, masker=masker, untrusted_guard=guard
        )
        remediation_agent = RemediationRecommendationAgent(
            config=self.config, audit=audit, masker=masker, untrusted_guard=guard
        )

        detection = detection_agent.detect(bundle)

        if not detection.is_anomalous:
            return IncidentReport(
                incident_id=bundle.incident_id,
                read_only_mode=True,
                detection=detection,
                investigation=None,
                evidence_validation=None,
                gemini_analysis=None,
                diagnosis=None,
                remediation=None,
                approval=ApprovalRecord(incident_id=bundle.incident_id),
                audit_trail=audit.steps,
                security_summary={
                    "read_only_mode": True,
                    "execution_blocked": True,
                    "secrets_masked_count": 0,
                    "injection_warnings": list(detection.security_flags),
                },
            )

        # Stage 2: Python Evidence Collection (5 read-only tools)
        investigation = investigation_agent.investigate(detection)

        # Stage 3: Evidence Validation (re-masking, untrusted fencing, gap analysis)
        validator = EvidenceValidator(masker=masker, guard=guard)
        validated_packet = validator.validate(detection, investigation)
        audit.record(
            agent_name="EvidenceValidator",
            action="validate_evidence_packet",
            read_only=True,
            input_summary=f"evidence_items={len(investigation.evidence_items)}",
            output_summary=(
                f"valid_for_ai={validated_packet.report.is_valid_for_ai}, "
                f"sources={len(validated_packet.report.sources_present)}/5, "
                f"insufficient={validated_packet.report.insufficient_evidence}, "
                f"rescan_masked={validated_packet.report.secrets_masked_on_rescan}"
            ),
            evidence_ids=tuple(validated_packet.report.evidence_ids[:20]),
            status=(
                StepStatus.WARNING
                if validated_packet.report.warnings
                else StepStatus.SUCCESS
            ),
            warnings=tuple(validated_packet.report.warnings),
        )

        # Stage 4: Gemini AI Analysis (optional / opt-in; API key read strictly from env)
        gemini_analysis = None
        gemini_error: str | None = None
        if self.use_gemini:
            analyzer = self._gemini_analyzer or GeminiIncidentAnalyzer(
                model=self.gemini_model,
                strict_citations=self.strict_gemini_citations,
                audit=audit,
                masker=masker,
            )
            try:
                gemini_analysis = analyzer.analyze(validated_packet)
            except GeminiAPIError as exc:
                gemini_error = str(exc)

        # Deterministic diagnosis + remediation always run as reliable baseline / cross-check
        diagnosis = diagnosis_agent.diagnose(detection, investigation)
        remediation = remediation_agent.recommend(detection, investigation, diagnosis)

        injection_warnings = list(
            dict.fromkeys(
                list(detection.security_flags)
                + list(investigation.untrusted_injection_warnings)
                + list(validated_packet.report.warnings)
            )
        )
        security_summary: dict[str, object] = {
            "read_only_mode": True,
            "execution_blocked": True,
            "secrets_masked_count": (
                investigation.secrets_masked_count
                + validated_packet.report.secrets_masked_on_rescan
            ),
            "injection_warnings": injection_warnings,
            "all_evidence_verified": diagnosis.verified_against_registry,
            "gemini_enabled": self.use_gemini,
            "gemini_completed": gemini_analysis is not None,
            "gemini_error": gemini_error,
            "gemini_verified_citations": (
                gemini_analysis.verified_against_registry if gemini_analysis else None
            ),
            "audit_step_count": len(audit.steps),
        }

        return IncidentReport(
            incident_id=bundle.incident_id,
            read_only_mode=True,
            detection=detection,
            investigation=investigation,
            evidence_validation=validated_packet.report,
            gemini_analysis=gemini_analysis,
            diagnosis=diagnosis,
            remediation=remediation,
            approval=ApprovalRecord(incident_id=bundle.incident_id),
            audit_trail=audit.steps,
            security_summary=security_summary,
        )
