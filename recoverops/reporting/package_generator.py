"""Final approval package generator for RecoverOps-AI.

Generates three read-only, masked, auditable artifacts per incident:
1. approval_package.json
2. human_readable_report.md
3. investigation_trace.json

Hard safety invariants:
- Default human_approval_status is "PENDING".
- changes_applied is ALWAYS False.
- execution_allowed is ALWAYS False.
- execute_package() always raises ExecutionBlockedError.
- Never modifies source incident files, databases, configs, or infrastructure.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, model_validator

from recoverops.exceptions import ExecutionBlockedError
from recoverops.models.ai_analysis import ApprovalDecision, ApprovalRecord
from recoverops.models.remediation import IncidentReport
from recoverops.security.masking import SecretMasker


class ApprovalPackagePayload(BaseModel):
    """Strict schema for approval_package.json."""

    package_version: str = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    incident_metadata: dict[str, Any]
    detection_results: dict[str, Any]
    failure_classification: dict[str, Any]
    severity: str
    investigation_hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    evidence_references: dict[str, Any]
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    root_cause: dict[str, Any]
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_pct: float = Field(ge=0.0, le=100.0)
    causal_chain: list[dict[str, Any]] = Field(default_factory=list)
    remediation_recommendation: list[dict[str, Any]] = Field(default_factory=list)
    risks: dict[str, Any]
    impact: dict[str, Any]
    validation_plan: list[dict[str, Any]] = Field(default_factory=list)
    rollback_plan: list[dict[str, Any]] = Field(default_factory=list)
    human_approval_status: str = "PENDING"
    human_approval_details: dict[str, Any] = Field(default_factory=dict)
    changes_applied: bool = False
    execution_allowed: bool = False
    read_only_mode: bool = True

    @model_validator(mode="after")
    def enforce_safety_invariants(self) -> "ApprovalPackagePayload":
        if self.changes_applied:
            raise ValueError("changes_applied must ALWAYS be false.")
        if self.execution_allowed:
            raise ValueError("execution_allowed must ALWAYS be false.")
        if not self.read_only_mode:
            raise ValueError("read_only_mode must ALWAYS be true.")
        valid_statuses = {
            "PENDING",
            "APPROVED",
            "REJECTED",
            "MORE_EVIDENCE_REQUESTED",
        }
        if self.human_approval_status not in valid_statuses:
            raise ValueError(
                f"Invalid human_approval_status '{self.human_approval_status}'. Expected one of {sorted(valid_statuses)}."
            )
        return self


@dataclass(frozen=True)
class GeneratedPackagePaths:
    """Paths written by ApprovalPackageGenerator.export()."""

    incident_dir: Path
    approval_package_path: Path
    human_readable_report_path: Path
    investigation_trace_path: Path


@dataclass(frozen=True)
class ApprovalPackageBundle:
    """In-memory rendered contents for all three approval package artifacts."""

    incident_id: str
    approval_package: ApprovalPackagePayload
    approval_package_json: str
    human_readable_report_md: str
    investigation_trace_json: str


def _status_label(decision: ApprovalDecision) -> str:
    return decision.name if decision != ApprovalDecision.PENDING else "PENDING"


class ApprovalPackageGenerator:
    """Builds and optionally exports the three final approval artifacts per incident."""

    def __init__(self, masker: SecretMasker | None = None) -> None:
        self._masker = masker or SecretMasker()

    def build_bundle(
        self,
        report: IncidentReport,
        *,
        approval: ApprovalRecord | None = None,
        incident_metadata_extra: dict[str, Any] | None = None,
    ) -> ApprovalPackageBundle:
        """Build approval_package.json, human_readable_report.md, and investigation_trace.json in memory."""
        approval_rec = approval or report.approval or ApprovalRecord(incident_id=report.incident_id)
        approval_status = _status_label(approval_rec.decision)

        det = report.detection
        inv = report.investigation
        ev_val = report.evidence_validation
        gm = report.gemini_analysis
        diag = report.diagnosis
        rem = report.remediation

        # Resolve primary analysis source (prefer verified Gemini analysis if present)
        if gm is not None:
            engine = f"gemini:{gm.model_used}"
            diagnosed_domain = gm.most_likely_root_cause.domain.value
            root_cause_summary = gm.most_likely_root_cause.summary
            root_cause_service = gm.most_likely_root_cause.service
            root_cause_ids = list(gm.most_likely_root_cause.evidence_ids)
            cited_ids = list(gm.cited_evidence_ids)
            blocked_ids = list(gm.fabricated_citations_blocked)
            verified_registry = gm.verified_against_registry
            confidence_score = gm.confidence_score
            confidence_rationale = gm.confidence_rationale
            insufficient_evidence = gm.insufficient_evidence
            is_inconclusive = gm.insufficient_evidence
            missing_info = list(gm.missing_information)
            hypotheses = [
                {
                    "hypothesis_id": h.hypothesis_id,
                    "title": h.title,
                    "category": h.category.value,
                    "suspected_service": h.suspected_service,
                    "supporting_evidence": [s.model_dump(mode="json") for s in h.supporting_evidence],
                    "contradicting_evidence": [c.model_dump(mode="json") for c in h.contradicting_evidence],
                    "comparison_summary": h.comparison_summary,
                }
                for h in gm.hypotheses
            ]
            causal_chain = [step.model_dump(mode="json") for step in gm.causal_chain]
            remediations = [
                {
                    **action.model_dump(mode="json"),
                    "executable": False,
                    "requires_human_approval": True,
                }
                for action in gm.remediation_recommendations
            ]
            risk_levels = [a.risk_level.value for a in gm.remediation_recommendations]
            overall_risk = (
                "high" if "high" in risk_levels else ("medium" if "medium" in risk_levels else "low")
            )
            risk_items = [
                {"action_id": a.action_id, "risk_level": a.risk_level.value, "risks": list(a.risks)}
                for a in gm.remediation_recommendations
            ]
            expected_impacts = [a.expected_impact for a in gm.remediation_recommendations]
            validation_plan = [v.model_dump(mode="json") for v in gm.validation_plan]
            rollback_plan = [r.model_dump(mode="json") for r in gm.rollback_plan]
        elif diag is not None:
            engine = "deterministic_agents"
            diagnosed_domain = diag.domain.value
            root_cause_summary = diag.root_cause_summary
            root_cause_service = diag.root_cause_service
            root_cause_ids = list(diag.cited_evidence_ids)
            cited_ids = list(diag.cited_evidence_ids)
            blocked_ids = []
            verified_registry = diag.verified_against_registry
            confidence_score = diag.confidence
            confidence_rationale = diag.confidence_breakdown.explanation
            insufficient_evidence = diag.insufficient_evidence
            is_inconclusive = diag.is_inconclusive
            missing_info = (
                list(ev_val.missing_information) if ev_val is not None else list(diag.limitations)
            )
            hypotheses = [
                {
                    "hypothesis_id": h.hypothesis_id,
                    "title": h.title,
                    "category": h.category.value,
                    "suspected_service": h.suspected_service,
                    "score": h.score,
                    "is_generic_fallback": h.is_generic_fallback,
                    "supporting_evidence_ids": h.supporting_evidence_ids,
                    "contradicting_evidence_ids": h.contradicting_evidence_ids,
                    "description": h.description,
                }
                for h in (inv.hypotheses if inv else [])
            ]
            causal_chain = [link.model_dump(mode="json") for link in diag.causal_chain]
            remediations = (
                [a.model_dump(mode="json") for a in rem.recommended_actions] if rem else []
            )
            overall_risk = rem.overall_risk.value if rem else "low"
            risk_items = (
                [
                    {
                        "action_id": a.action_id,
                        "risk_level": a.risk_level.value,
                        "risks": list(a.risks),
                    }
                    for a in rem.recommended_actions
                ]
                if rem
                else []
            )
            expected_impacts = (
                [a.expected_impact for a in rem.recommended_actions] if rem else []
            )
            validation_plan = (
                [v.model_dump(mode="json") for v in rem.validation_plan] if rem else []
            )
            rollback_plan = (
                [r.model_dump(mode="json") for r in rem.rollback_plan] if rem else []
            )
        else:
            engine = "detection_only"
            diagnosed_domain = det.primary_domain.value
            root_cause_summary = "No incident detected (healthy baseline)."
            root_cause_service = None
            root_cause_ids = []
            cited_ids = []
            blocked_ids = []
            verified_registry = True
            confidence_score = 1.0
            confidence_rationale = "No abnormal signals detected."
            insufficient_evidence = False
            is_inconclusive = False
            missing_info = []
            hypotheses = []
            causal_chain = []
            remediations = []
            overall_risk = "low"
            risk_items = []
            expected_impacts = ["No remediation required."]
            validation_plan = []
            rollback_plan = []

        incident_meta = {
            "incident_id": report.incident_id,
            "title": det.title,
            "description": det.sanitized_description,
            "reported_at": det.detected_at.isoformat(),
            "affected_services": list(det.affected_services),
            "generated_at": report.generated_at.isoformat(),
            "analysis_engine": engine,
            "extra": incident_metadata_extra or {},
        }

        detection_results = {
            "is_anomalous": det.is_anomalous,
            "summary": det.summary,
            "signal_count": len(det.signals),
            "signals": [s.model_dump(mode="json") for s in det.signals],
            "security_flags": list(det.security_flags),
        }

        failure_classification = {
            "primary_domain": det.primary_domain.value,
            "secondary_domains": [d.value for d in det.secondary_domains],
            "domain_confidence": det.domain_confidence,
            "diagnosed_domain": diagnosed_domain,
            "investigation_strategy": inv.strategy_used if inv else "not_run",
        }

        evidence_references = {
            "total_items": len(inv.evidence_items) if inv else 0,
            "sources_present": [s.value for s in ev_val.sources_present] if ev_val else [],
            "sources_missing": [s.value for s in ev_val.sources_missing] if ev_val else [],
            "cited_evidence_ids": cited_ids,
            "blocked_fake_citations": blocked_ids,
            "verified_against_registry": verified_registry,
            "items": [
                {
                    "evidence_id": e.evidence_id,
                    "source": e.source.value,
                    "timestamp": e.timestamp.isoformat(),
                    "service": e.service,
                    "summary": e.summary,
                    "untrusted_data": e.untrusted_data,
                    "secrets_masked": e.secrets_masked,
                    "injection_detected": e.injection_detected,
                }
                for e in (inv.evidence_items if inv else [])
            ],
        }

        timeline = [
            ev.model_dump(mode="json")
            for ev in (inv.timeline if inv else [])
        ]

        root_cause = {
            "summary": root_cause_summary,
            "service": root_cause_service,
            "domain": diagnosed_domain,
            "evidence_ids": root_cause_ids,
            "confidence_rationale": confidence_rationale,
            "insufficient_evidence": insufficient_evidence,
            "is_inconclusive": is_inconclusive,
            "missing_information": missing_info,
        }

        risks = {
            "overall_risk": overall_risk,
            "action_risks": risk_items,
            "safety_warnings": list(
                dict.fromkeys(
                    list(det.security_flags)
                    + (list(inv.untrusted_injection_warnings) if inv else [])
                    + (list(ev_val.warnings) if ev_val else [])
                )
            ),
        }

        impact = {
            "blast_radius": rem.blast_radius if rem else (
                f"Scoped to: {', '.join(det.affected_services)}" if det.affected_services else "None"
            ),
            "affected_services": list(det.affected_services),
            "expected_impact": expected_impacts,
        }

        approval_details = {
            "status": approval_status,
            "reviewer": approval_rec.reviewer,
            "notes": approval_rec.notes,
            "decided_at": approval_rec.decided_at.isoformat() if approval_rec.decided_at else None,
            "requires_human_approval": True,
            "auto_executed": False,
        }

        # Defensive mask over the entire package structure before validation & serialization.
        raw_payload = {
            "incident_metadata": incident_meta,
            "detection_results": detection_results,
            "failure_classification": failure_classification,
            "severity": det.severity.value,
            "investigation_hypotheses": hypotheses,
            "evidence_references": evidence_references,
            "timeline": timeline,
            "root_cause": root_cause,
            "confidence_score": round(confidence_score, 3),
            "confidence_pct": round(confidence_score * 100.0, 1),
            "causal_chain": causal_chain,
            "remediation_recommendation": remediations,
            "risks": risks,
            "impact": impact,
            "validation_plan": validation_plan,
            "rollback_plan": rollback_plan,
            "human_approval_status": approval_status,
            "human_approval_details": approval_details,
            "changes_applied": False,
            "execution_allowed": False,
            "read_only_mode": True,
        }
        masked_payload, _ = self._masker.mask_mapping(raw_payload)
        pkg = ApprovalPackagePayload.model_validate(masked_payload)
        pkg_json = pkg.model_dump_json(indent=2)

        trace_raw = {
            "incident_id": report.incident_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "read_only_mode": True,
            "changes_applied": False,
            "execution_allowed": False,
            "strategy_used": inv.strategy_used if inv else "not_run",
            "sources_queried": [s.value for s in inv.sources_queried] if inv else [],
            "evidence_validation": ev_val.model_dump(mode="json") if ev_val else None,
            "dependency_summary": inv.dependency_summary if inv else {},
            "secrets_masked_count": report.security_summary.get("secrets_masked_count", 0),
            "untrusted_injection_warnings": (
                list(inv.untrusted_injection_warnings) if inv else []
            ),
            "investigation_errors": list(inv.errors) if inv else [],
            "audit_trail": [step.model_dump(mode="json") for step in report.audit_trail],
            "security_summary": report.security_summary,
        }
        masked_trace, _ = self._masker.mask_mapping(trace_raw)
        trace_json = json.dumps(masked_trace, indent=2, default=str)

        md_report = self._render_markdown(pkg, masked_trace)
        return ApprovalPackageBundle(
            incident_id=report.incident_id,
            approval_package=pkg,
            approval_package_json=pkg_json,
            human_readable_report_md=md_report,
            investigation_trace_json=trace_json,
        )

    def export(
        self,
        report: IncidentReport,
        output_root: str | Path,
        *,
        approval: ApprovalRecord | None = None,
        incident_metadata_extra: dict[str, Any] | None = None,
    ) -> GeneratedPackagePaths:
        """Write all three approval package files into `<output_root>/<incident_id>/`."""
        bundle = self.build_bundle(
            report,
            approval=approval,
            incident_metadata_extra=incident_metadata_extra,
        )
        incident_dir = Path(output_root) / bundle.incident_id
        incident_dir.mkdir(parents=True, exist_ok=True)

        pkg_path = incident_dir / "approval_package.json"
        md_path = incident_dir / "human_readable_report.md"
        trace_path = incident_dir / "investigation_trace.json"

        pkg_path.write_text(bundle.approval_package_json, encoding="utf-8")
        md_path.write_text(bundle.human_readable_report_md, encoding="utf-8")
        trace_path.write_text(bundle.investigation_trace_json, encoding="utf-8")

        return GeneratedPackagePaths(
            incident_dir=incident_dir,
            approval_package_path=pkg_path,
            human_readable_report_path=md_path,
            investigation_trace_path=trace_path,
        )

    def execute_package(self, package: ApprovalPackagePayload) -> None:
        """Hard safety block: approval packages must NEVER be executed automatically."""
        raise ExecutionBlockedError(
            f"Execution blocked for incident '{package.incident_metadata.get('incident_id')}': "
            "RecoverOps-AI never executes remediation changes."
        )

    @staticmethod
    def _render_markdown(pkg: ApprovalPackagePayload, trace: dict[str, Any]) -> str:
        meta = pkg.incident_metadata
        rc = pkg.root_cause
        fc = pkg.failure_classification
        ev = pkg.evidence_references

        lines: list[str] = [
            f"# RecoverOps-AI Incident Approval Report — {meta['incident_id']}",
            "",
            "> **READ-ONLY ADVISORY REPORT** — `changes_applied: false` | `execution_allowed: false` | "
            f"`human_approval_status: {pkg.human_approval_status}`",
            "",
            "## 1. Incident Metadata",
            "",
            f"- **Incident ID:** `{meta['incident_id']}`",
            f"- **Title:** {meta['title']}",
            f"- **Reported At:** `{meta['reported_at']}`",
            f"- **Severity:** `{pkg.severity}`",
            f"- **Failure Classification:** `{fc['diagnosed_domain']}` (detected: `{fc['primary_domain']}`, domain confidence: `{fc['domain_confidence']}`)",
            f"- **Investigation Strategy:** `{fc['investigation_strategy']}`",
            f"- **Affected Services:** {', '.join(meta['affected_services']) or 'None'}",
            f"- **Analysis Engine:** `{meta['analysis_engine']}`",
            f"- **Description (sanitized untrusted data):** {meta['description']}",
            "",
            "## 2. Detection Results",
            "",
            f"- **Anomalous:** `{pkg.detection_results['is_anomalous']}`",
            f"- **Signals Detected:** `{pkg.detection_results['signal_count']}`",
            f"- **Summary:** {pkg.detection_results['summary']}",
        ]
        if pkg.detection_results.get("security_flags"):
            lines.append(
                f"- **Security Flags:** {', '.join(f'`{f}`' for f in pkg.detection_results['security_flags'])}"
            )

        lines.extend(
            [
                "",
                "## 3. Root Cause & Confidence",
                "",
                f"- **Most Likely Root Cause:** {rc['summary']}",
                f"- **Target Service:** `{rc.get('service') or 'unspecified'}`",
                f"- **Confidence Score:** `{pkg.confidence_score:.2f}` (**{pkg.confidence_pct:.1f}%**)",
                f"- **Confidence Rationale:** {rc['confidence_rationale']}",
                f"- **Cited Evidence IDs:** {', '.join(f'`{e}`' for e in ev['cited_evidence_ids']) or 'none'}",
                f"- **Registry Verified:** `{ev['verified_against_registry']}` (blocked fake citations: `{len(ev['blocked_fake_citations'])}`)",
            ]
        )
        if rc.get("missing_information"):
            lines.append("")
            lines.append("### Missing Information")
            for item in rc["missing_information"]:
                lines.append(f"- {item}")

        lines.extend(["", "## 4. Causal Chain", ""])
        if pkg.causal_chain:
            for step in pkg.causal_chain:
                refs = ", ".join(f"`{e}`" for e in step.get("evidence_ids", []))
                lines.append(
                    f"{step['step']}. **{step['from_event']}** → {step['to_event']}  \n"
                    f"   *Mechanism:* {step['mechanism']} | *Evidence:* {refs or 'none'}"
                )
        else:
            lines.append("_No causal chain steps generated._")

        lines.extend(["", "## 5. Investigation Hypotheses", ""])
        if pkg.investigation_hypotheses:
            for h in pkg.investigation_hypotheses:
                sup = h.get("supporting_evidence_ids") or [
                    s["evidence_id"] for s in h.get("supporting_evidence", [])
                ]
                con = h.get("contradicting_evidence_ids") or [
                    c["evidence_id"] for c in h.get("contradicting_evidence", [])
                ]
                lines.append(
                    f"- **{h['hypothesis_id']} — {h['title']}** (`{h['category']}`)  \n"
                    f"  Supporting: {', '.join(f'`{e}`' for e in sup) or 'none'} | "
                    f"Contradicting: {', '.join(f'`{e}`' for e in con) or 'none'}"
                )
        else:
            lines.append("_No hypotheses generated._")

        lines.extend(["", "## 6. Timeline", ""])
        if pkg.timeline:
            lines.append("| Timestamp | Service | Event Type | Description | Evidence IDs |")
            lines.append("| --- | --- | --- | --- | --- |")
            for ev_row in pkg.timeline:
                refs = ", ".join(ev_row.get("evidence_ids", []))
                desc = str(ev_row.get("description", "")).replace("|", "\\|")
                lines.append(
                    f"| `{ev_row['timestamp']}` | `{ev_row['service']}` | `{ev_row['event_type']}` | {desc} | `{refs}` |"
                )
        else:
            lines.append("_No timeline events recorded._")

        lines.extend(["", "## 7. Remediation Recommendations (Advisory Only)", ""])
        if pkg.remediation_recommendation:
            for act in pkg.remediation_recommendation:
                refs = ", ".join(f"`{e}`" for e in act.get("evidence_ids", []))
                lines.append(
                    f"### [{act['action_id']}] {act['title']}\n"
                    f"- **Target Service:** `{act['target_service']}`\n"
                    f"- **Risk Level:** `{act['risk_level']}`\n"
                    f"- **Executable:** `false` (human approval mandatory)\n"
                    f"- **Minimal Change Rationale:** {act['minimal_change_rationale']}\n"
                    f"- **Expected Impact:** {act['expected_impact']}\n"
                    f"- **Evidence IDs:** {refs or 'none'}\n"
                )
        else:
            lines.append("_No remediation actions required._")

        lines.extend(
            [
                "## 8. Risks & Impact",
                "",
                f"- **Overall Risk:** `{pkg.risks['overall_risk']}`",
                f"- **Blast Radius:** {pkg.impact['blast_radius']}",
                f"- **Affected Services:** {', '.join(pkg.impact['affected_services']) or 'none'}",
            ]
        )
        for ar in pkg.risks.get("action_risks", []):
            lines.append(
                f"- **Action `{ar['action_id']}` Risks:** {'; '.join(ar.get('risks', [])) or 'none'}"
            )

        lines.extend(["", "## 9. Validation Plan", ""])
        if pkg.validation_plan:
            for v in pkg.validation_plan:
                lines.append(
                    f"{v['step']}. **{v['check']}** — Expected: {v['expected_outcome']} "
                    f"(monitor `{v['signal_to_monitor']}`)"
                )
        else:
            lines.append("_No validation steps required._")

        lines.extend(["", "## 10. Rollback Plan", ""])
        if pkg.rollback_plan:
            for r in pkg.rollback_plan:
                lines.append(
                    f"{r['step']}. **Trigger:** {r['trigger_condition']}  \n"
                    f"   *Action:* {r['action']}  \n"
                    f"   *Verification:* {r['verification']}"
                )
        else:
            lines.append("_No rollback steps required._")

        lines.extend(
            [
                "",
                "## 11. Human Approval Status",
                "",
                f"- **Status:** `{pkg.human_approval_status}`",
                f"- **Changes Applied:** `{str(pkg.changes_applied).lower()}`",
                f"- **Execution Allowed:** `{str(pkg.execution_allowed).lower()}`",
                f"- **Secrets Masked:** `{trace.get('secrets_masked_count', 0)}`",
                f"- **Audit Steps Recorded:** `{len(trace.get('audit_trail', []))}`",
                "",
                "---",
                "_Generated strictly in READ-ONLY mode by RecoverOps-AI. Human approval is required before any operational change._",
                "",
            ]
        )
        return "\n".join(lines)
