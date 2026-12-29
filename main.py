"""CLI entry point to run RecoverOps-AI against any read-only incident scenario JSON."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from recoverops.exceptions import RecoverOpsError
from recoverops.models.remediation import IncidentReport
from recoverops.orchestrator import RecoverOpsPipeline
from recoverops.reporting import ApprovalPackageGenerator
from recoverops.tools.http_source import HttpTelemetrySource


def _format_human_summary(report: IncidentReport) -> str:
    lines: list[str] = []
    det = report.detection
    lines.append(f"=== RecoverOps-AI Report: {report.incident_id} ===")
    lines.append(f"Mode: READ-ONLY (auto-execution disabled)")
    lines.append(f"Anomalous: {det.is_anomalous} | Severity: {det.severity.value} | Domain: {det.primary_domain.value} (conf={det.domain_confidence:.2f})")
    lines.append(f"Detection: {det.summary}")

    if report.investigation:
        inv = report.investigation
        lines.append("")
        lines.append(f"--- Investigation (strategy={inv.strategy_used}) ---")
        lines.append(f"Sources queried: {', '.join(s.value for s in inv.sources_queried)}")
        lines.append(f"Evidence collected: {len(inv.evidence_items)} | Timeline events: {len(inv.timeline)} | Hypotheses: {len(inv.hypotheses)}")
        lines.append(f"Secrets masked: {inv.secrets_masked_count} | Injection warnings: {len(inv.untrusted_injection_warnings)}")
        for h in inv.hypotheses[:3]:
            lines.append(
                f"  - {h.hypothesis_id} [{h.category.value}] score={h.score:.2f} "
                f"(+{len(h.supporting_evidence_ids)} / -{len(h.contradicting_evidence_ids)}): {h.title}"
            )

    if report.evidence_validation:
        ev = report.evidence_validation
        lines.append("")
        lines.append("--- Evidence Validation ---")
        lines.append(
            f"Valid for AI: {ev.is_valid_for_ai} | Items: {ev.total_evidence_items} | "
            f"Sources present: {', '.join(s.value for s in ev.sources_present) or 'none'}"
        )
        if ev.sources_missing:
            lines.append(f"Sources missing: {', '.join(s.value for s in ev.sources_missing)}")
        if ev.insufficient_evidence:
            lines.append("WARNING: Insufficient evidence flagged.")

    if report.gemini_analysis:
        gm = report.gemini_analysis
        lines.append("")
        lines.append(f"--- Gemini AI Analysis ({gm.model_used}) ---")
        lines.append(f"Summary: {gm.executive_summary}")
        lines.append(
            f"Most likely root cause: {gm.most_likely_root_cause.summary} "
            f"(domain={gm.most_likely_root_cause.domain.value}, service={gm.most_likely_root_cause.service})"
        )
        lines.append(f"Confidence: {gm.confidence_score:.2f} | Insufficient evidence: {gm.insufficient_evidence}")
        lines.append(f"Rationale: {gm.confidence_rationale}")
        lines.append(f"Verified citations: {gm.verified_against_registry} | Blocked fake IDs: {gm.fabricated_citations_blocked}")
        if gm.missing_information:
            lines.append(f"Missing info: {'; '.join(gm.missing_information)}")
        lines.append(f"Hypotheses compared: {len(gm.hypotheses)} | Causal steps: {len(gm.causal_chain)} | Remediations: {len(gm.remediation_recommendations)}")
    elif report.security_summary.get("gemini_error"):
        lines.append("")
        lines.append(f"--- Gemini AI Analysis ERROR ---")
        lines.append(str(report.security_summary["gemini_error"]))

    if report.diagnosis:
        diag = report.diagnosis
        lines.append("")
        lines.append("--- Root Cause Diagnosis ---")
        lines.append(f"Root cause: {diag.root_cause_summary}")
        lines.append(f"Confidence: {diag.confidence:.2f} ({diag.confidence_breakdown.explanation})")
        lines.append(f"Cited evidence IDs: {', '.join(diag.cited_evidence_ids) or 'none'}")
        lines.append(f"Verified against registry: {diag.verified_against_registry}")
        lines.append(f"Symptoms separated ({len(diag.symptoms)}):")
        for sym in diag.symptoms[:5]:
            lines.append(f"  * [{sym.symptom_id}] {sym.description} ({', '.join(sym.evidence_ids)})")
        lines.append(f"Causal chain ({len(diag.causal_chain)} step(s)):")
        for link in diag.causal_chain:
            lines.append(
                f"  {link.step}. {link.from_event} -> {link.to_event} [refs: {', '.join(link.evidence_ids)}]"
            )

    if report.remediation:
        rem = report.remediation
        lines.append("")
        lines.append("--- Remediation Recommendations (ADVISORY ONLY) ---")
        lines.append(f"Execution allowed: {rem.execution_allowed} | Auto-applied: {rem.auto_applied} | Overall risk: {rem.overall_risk.value}")
        lines.append(f"Blast radius: {rem.blast_radius}")
        for action in rem.recommended_actions:
            lines.append(f"  * [{action.action_id}] {action.title} (risk={action.risk_level.value}, executable={action.executable})")
            lines.append(f"    Rationale: {action.minimal_change_rationale}")
            lines.append(f"    Impact: {action.expected_impact}")
        lines.append(f"Validation steps: {len(rem.validation_plan)} | Rollback steps: {len(rem.rollback_plan)}")

    lines.append("")
    lines.append(f"Audit trail steps recorded: {len(report.audit_trail)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run RecoverOps-AI read-only incident intelligence pipeline."
    )
    parser.add_argument(
        "scenario",
        type=Path,
        nargs="?",
        help="Path to a read-only telemetry scenario JSON file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output the full IncidentReport as JSON instead of summary text.",
    )
    parser.add_argument(
        "--gemini",
        action="store_true",
        help="Run Gemini AI Analysis stage using GEMINI_API_KEY from environment / .env.",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="Optional Gemini model name override (defaults to GEMINI_MODEL or gemini-3.5-flash-lite).",
    )
    parser.add_argument(
        "--export-dir",
        type=Path,
        default=None,
        help="Optional output directory to export approval_package.json, human_readable_report.md, and investigation_trace.json.",
    )
    parser.add_argument("--live", metavar="URL", help="Read a live snapshot from URL/telemetry (GET only).")
    args = parser.parse_args(argv)
    if bool(args.scenario) == bool(args.live):
        parser.error("Give either a scenario file or --live URL.")

    pipeline = RecoverOpsPipeline(use_gemini=args.gemini, gemini_model=args.model)
    try:
        if args.live:
            report = pipeline.run_from_source(HttpTelemetrySource(args.live))
        else:
            report = pipeline.run_from_json(args.scenario)
    except RecoverOpsError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.export_dir is not None:
        paths = ApprovalPackageGenerator().export(report, args.export_dir)
        print(
            f"Exported approval package to {paths.incident_dir}:\n"
            f"  - {paths.approval_package_path.name}\n"
            f"  - {paths.human_readable_report_path.name}\n"
            f"  - {paths.investigation_trace_path.name}",
            file=sys.stderr,
        )

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print(_format_human_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
