"""RecoverOps-AI — Modern Dark DevOps Incident Intelligence & Approval Dashboard.

Security & Read-Only Guarantees:
- Connected directly to RecoverOpsPipeline and all four read-only agents.
- Gemini API authentication is loaded strictly server-side from environment variables (.env).
- API keys are NEVER requested, rendered, or exposed in the frontend.
- Approve / Reject / Request More Investigation ONLY record human decisions (auto_executed=False).
  No files, databases, configurations, or infrastructure are ever modified.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import streamlit as st

from recoverops import RecoverOpsPipeline
from recoverops.ai.gemini_analyzer import get_gemini_config_status
from recoverops.exceptions import RecoverOpsError
from recoverops.models import (
    ApprovalDecision,
    ApprovalRecord,
    IncidentReport,
    Severity,
    TelemetryBundle,
)
from recoverops.reporting import ApprovalPackageGenerator
from recoverops import state
from recoverops.tools.data_source import JsonFileTelemetrySource
from recoverops.tools.http_source import HttpTelemetrySource
from recoverops.ui.charts import (
    build_confidence_comparison_chart,
    build_confidence_gauge,
    build_domain_donut_chart,
    build_evidence_source_chart,
    build_hypothesis_comparison_chart,
    build_severity_chart,
    build_signals_by_source_chart,
    build_timeline_chart,
)

DATA_DIR = Path(__file__).resolve().parent / "data"

NAV_SECTIONS: tuple[str, ...] = (
    "1. Overview Dashboard",
    "2. Incident Detection",
    "3. AI Investigation Timeline",
    "4. Root Cause Analysis",
    "5. Evidence Explorer",
    "6. Remediation Recommendations",
    "7. Human Approval Center",
)

DARK_CSS = """
<style>
  .stApp {
      background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.08), transparent 36%),
                  radial-gradient(circle at top left, rgba(129, 140, 248, 0.07), transparent 34%),
                  #0b1120;
  }
  .ro-header {
      background: linear-gradient(135deg, rgba(17, 24, 39, 0.96), rgba(15, 23, 42, 0.92));
      border: 1px solid #1e293b;
      border-radius: 14px;
      padding: 18px 22px;
      margin-bottom: 16px;
  }
  .ro-title {
      font-size: 1.55rem;
      font-weight: 700;
      color: #f8fafc;
      margin: 0;
      letter-spacing: -0.02em;
  }
  .ro-subtitle {
      font-size: 0.86rem;
      color: #94a3b8;
      margin-top: 4px;
  }
  .ro-kpi {
      background: rgba(17, 24, 39, 0.92);
      border: 1px solid #1e293b;
      border-radius: 12px;
      padding: 14px 16px;
      margin-bottom: 8px;
  }
  .ro-kpi-label {
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: #94a3b8;
      margin-bottom: 6px;
  }
  .ro-kpi-val {
      font-size: 1.75rem;
      font-weight: 700;
      color: #f8fafc;
      line-height: 1.1;
  }
  .ro-kpi-sub {
      font-size: 0.74rem;
      color: #64748b;
      margin-top: 4px;
  }
  .ro-card {
      background: rgba(17, 24, 39, 0.88);
      border: 1px solid #1e293b;
      border-radius: 12px;
      padding: 16px 18px;
      margin-bottom: 12px;
  }
  .ro-badge {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 600;
      letter-spacing: 0.03em;
      margin-right: 6px;
      margin-bottom: 4px;
      border: 1px solid transparent;
  }
  .ro-crit { background: rgba(244, 63, 94, 0.16); color: #fda4af; border-color: rgba(244, 63, 94, 0.4); }
  .ro-high { background: rgba(249, 115, 22, 0.16); color: #fdba74; border-color: rgba(249, 115, 22, 0.4); }
  .ro-med  { background: rgba(250, 204, 21, 0.15); color: #fde047; border-color: rgba(250, 204, 21, 0.35); }
  .ro-low  { background: rgba(56, 189, 248, 0.15); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.35); }
  .ro-ok   { background: rgba(16, 185, 129, 0.15); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.35); }
  .ro-mut  { background: rgba(100, 116, 139, 0.18); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.3); }
  .ro-ev   {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.73rem;
      background: rgba(56, 189, 248, 0.12);
      color: #7dd3fc;
      border: 1px solid rgba(56, 189, 248, 0.28);
      margin-right: 4px;
      margin-bottom: 3px;
  }
  .ro-safety-pill {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 600;
      background: rgba(16, 185, 129, 0.14);
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.35);
      margin-right: 6px;
  }
</style>
"""


def _sev_badge_html(sev: Severity) -> str:
    cls = {
        Severity.P0_CRITICAL: "ro-crit",
        Severity.P1_HIGH: "ro-high",
        Severity.P2_MEDIUM: "ro-med",
        Severity.P3_LOW: "ro-low",
        Severity.INFO: "ro-ok",
    }.get(sev, "ro-mut")
    return f'<span class="ro-badge {cls}">{sev.value}</span>'


def _risk_badge_html(risk_value: str) -> str:
    cls = {"high": "ro-crit", "medium": "ro-med", "low": "ro-ok"}.get(
        risk_value.lower(), "ro-mut"
    )
    return f'<span class="ro-badge {cls}">RISK: {risk_value.upper()}</span>'


def _approval_badge_html(decision: ApprovalDecision) -> str:
    mapping = {
        ApprovalDecision.PENDING: ("ro-med", "PENDING REVIEW"),
        ApprovalDecision.APPROVED: ("ro-ok", "APPROVED (ADVISORY)"),
        ApprovalDecision.REJECTED: ("ro-crit", "REJECTED"),
        ApprovalDecision.MORE_EVIDENCE_REQUESTED: ("ro-high", "MORE INVESTIGATION REQUESTED"),
    }
    cls, label = mapping[decision]
    return f'<span class="ro-badge {cls}">{label}</span>'


def _kpi_card(label: str, value: str, sub: str = "", accent: str = "#f8fafc") -> str:
    return (
        f'<div class="ro-kpi">'
        f'<div class="ro-kpi-label">{label}</div>'
        f'<div class="ro-kpi-val" style="color:{accent};">{value}</div>'
        f'<div class="ro-kpi-sub">{sub}</div>'
        f'</div>'
    )


def _ev_badges(evidence_ids: list[str] | tuple[str, ...]) -> str:
    if not evidence_ids:
        return '<span class="ro-badge ro-mut">No cited IDs</span>'
    return "".join(f'<span class="ro-ev">{eid}</span>' for eid in evidence_ids)


def _get_confidence_and_root_cause(report: IncidentReport) -> tuple[str, float, str, list[str], str]:
    """Return (root_cause_summary, confidence_0_to_1, domain, cited_ids, engine_label)."""
    if report.gemini_analysis is not None:
        gm = report.gemini_analysis
        return (
            gm.most_likely_root_cause.summary,
            gm.confidence_score,
            gm.most_likely_root_cause.domain.value,
            gm.cited_evidence_ids,
            f"Gemini ({gm.model_used})",
        )
    if report.diagnosis is not None:
        d = report.diagnosis
        return (
            d.root_cause_summary,
            d.confidence,
            d.domain.value,
            d.cited_evidence_ids,
            "Deterministic Agents",
        )
    return ("No incident detected (healthy baseline)", 1.0, "healthy", [], "DetectionAgent")


def _build_approval_package(report: IncidentReport, approval: ApprovalRecord) -> dict[str, object]:
    """Build the structured advisory approval package JSON for human sign-off."""
    root_cause, confidence, domain, cited_ids, engine = _get_confidence_and_root_cause(report)
    if report.gemini_analysis is not None:
        gm = report.gemini_analysis
        remediations = [r.model_dump(mode="json") for r in gm.remediation_recommendations]
        val_plan = [v.model_dump(mode="json") for v in gm.validation_plan]
        rb_plan = [r.model_dump(mode="json") for r in gm.rollback_plan]
        missing_info = list(gm.missing_information)
        risk_levels = [r.risk_level.value for r in gm.remediation_recommendations]
        overall_risk = "high" if "high" in risk_levels else ("medium" if "medium" in risk_levels else "low")
    elif report.remediation is not None:
        remediations = [r.model_dump(mode="json") for r in report.remediation.recommended_actions]
        val_plan = [v.model_dump(mode="json") for v in report.remediation.validation_plan]
        rb_plan = [r.model_dump(mode="json") for r in report.remediation.rollback_plan]
        missing_info = list(report.evidence_validation.missing_information) if report.evidence_validation else []
        overall_risk = report.remediation.overall_risk.value
    else:
        remediations, val_plan, rb_plan, missing_info, overall_risk = [], [], [], [], "low"

    return {
        "package_type": "RecoverOps-AI Approval Package",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_id": report.incident_id,
        "severity": report.detection.severity.value,
        "affected_services": report.detection.affected_services,
        "failure_domain": domain,
        "analysis_engine": engine,
        "root_cause": root_cause,
        "confidence_pct": round(confidence * 100.0, 1),
        "cited_evidence_ids": cited_ids,
        "overall_risk": overall_risk,
        "blast_radius": report.remediation.blast_radius if report.remediation else "N/A",
        "missing_information": missing_info,
        "recommended_remediation": remediations,
        "validation_plan": val_plan,
        "rollback_plan": rb_plan,
        "approval_decision": approval.model_dump(mode="json"),
        "safety_constraints": {
            "read_only_mode": True,
            "execution_allowed": False,
            "auto_applied": False,
            "human_decision_only": True,
            "secrets_masked_count": report.security_summary.get("secrets_masked_count", 0),
        },
    }


def _init_session() -> None:
    if "reports" not in st.session_state:
        st.session_state["reports"] = {}
        st.session_state["approvals"] = {}
        st.session_state["decision_log"] = []
        st.session_state["active_id"] = None

        st.session_state["bundles"] = {}

        saved = state.load_approvals()
        pipeline = RecoverOpsPipeline(use_gemini=False)
        bundles = []
        for folder in ("scenarios", "incidents"):
            for path in sorted((DATA_DIR / folder).glob("*.json")):
                try:
                    bundles.append(JsonFileTelemetrySource(path).get_bundle())
                except RecoverOpsError:
                    continue
        for bundle in bundles + state.load_bundles():
            try:
                _analyze(bundle, pipeline)
            except RecoverOpsError:
                continue
        for incident_id, record in saved.items():
            if incident_id in st.session_state["reports"]:
                st.session_state["approvals"][incident_id] = record
                st.session_state["reports"][incident_id] = st.session_state["reports"][incident_id].model_copy(
                    update={"approval": record}
                )
        restored_logs = [
            {
                "timestamp": rec.decided_at.isoformat() if rec.decided_at else "",
                "incident_id": iid,
                "decision": rec.decision.value,
                "reviewer": rec.reviewer or "on-call-reviewer",
                "notes": rec.notes or "—",
                "auto_executed": False,
            }
            for iid, rec in saved.items()
            if rec.decided_at is not None or rec.decision != ApprovalDecision.PENDING
        ]
        restored_logs.sort(key=lambda row: row["timestamp"], reverse=True)
        st.session_state["decision_log"] = restored_logs
        st.session_state["active_id"] = next(
            (i for i, r in st.session_state["reports"].items() if r.detection.is_anomalous), None
        )


def _analyze(bundle: TelemetryBundle, pipeline: RecoverOpsPipeline) -> IncidentReport:
    report = pipeline.run_from_bundle(bundle)
    st.session_state["bundles"][report.incident_id] = bundle
    st.session_state["reports"][report.incident_id] = report
    st.session_state["approvals"][report.incident_id] = report.approval
    return report


def _record_decision(report: IncidentReport, decision: ApprovalDecision, reviewer: str, notes: str) -> None:
    record = ApprovalRecord(
        incident_id=report.incident_id,
        decision=decision,
        reviewer=reviewer.strip() or "on-call-reviewer",
        notes=notes.strip(),
        decided_at=datetime.now(timezone.utc),
        auto_executed=False,
    )
    st.session_state["approvals"][report.incident_id] = record
    st.session_state["reports"][report.incident_id] = report.model_copy(
        update={"approval": record}
    )
    state.save_approval(record)
    ApprovalPackageGenerator().export(st.session_state["reports"][report.incident_id], state.STATE_DIR / "packages")
    st.session_state["decision_log"].insert(
        0,
        {
            "timestamp": record.decided_at.isoformat() if record.decided_at else "",
            "incident_id": report.incident_id,
            "decision": decision.value,
            "reviewer": record.reviewer,
            "notes": record.notes or "—",
            "auto_executed": False,
        },
    )


def _render_sidebar(gemini_status: dict[str, object]) -> str:
    with st.sidebar:
        st.markdown(
            '<div style="padding:4px 0 10px 0;">'
            '<div style="font-size:1.18rem;font-weight:700;color:#f8fafc;">🛡️ RecoverOps-AI</div>'
            '<div style="font-size:0.75rem;color:#64748b;">SHAASTRA 2027 · Self-Healing Platform</div>'
            '</div>',
            unsafe_allow_html=True,
        )

        section = st.radio("Navigation", options=NAV_SECTIONS, label_visibility="collapsed")
        st.divider()

        reports: dict[str, IncidentReport] = st.session_state["reports"]
        if reports:
            ids = list(reports.keys())
            cur_idx = ids.index(st.session_state["active_id"]) if st.session_state["active_id"] in ids else 0
            selected_id = st.selectbox(
                "Active Incident",
                options=ids,
                index=cur_idx,
                format_func=lambda iid: f"{iid} · {reports[iid].detection.severity.value}",
            )
            st.session_state["active_id"] = selected_id

        st.divider()
        st.markdown("##### Upload Incident JSON Bundle")
        uploaded = st.file_uploader(
            "TelemetryBundle JSON",
            type=["json"],
            label_visibility="collapsed",
        )

        st.markdown("##### AI Analysis Engine")
        if gemini_status["configured"]:
            st.success(f"Gemini ready (`{gemini_status['model']}` via env var)")
        else:
            st.warning("Gemini key not set in server `.env`. Running deterministic agents.")

        use_gemini = st.checkbox(
            "Run Gemini AI Analysis",
            value=False,
            key="use_gemini",
            disabled=not bool(gemini_status["configured"]),
            help="Uses GEMINI_API_KEY from server environment variables only.",
        )

        if uploaded is not None:
            if st.button("▶ Analyze Uploaded Bundle", type="primary", width="stretch"):
                try:
                    raw = json.loads(uploaded.read().decode("utf-8"))
                    bundle = TelemetryBundle.model_validate(raw)
                    with st.spinner("Running read-only pipeline..."):
                        pipe = RecoverOpsPipeline(use_gemini=use_gemini)
                        report = _analyze(bundle, pipe)
                    state.save_bundle(bundle)
                    state.save_approval(report.approval)
                    st.session_state["active_id"] = report.incident_id
                    st.success(f"Analyzed {report.incident_id}")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Failed to analyze JSON: {exc}")

        if st.session_state.get("active_id") and use_gemini:
            if st.button("✨ Re-run Active with Gemini AI", width="stretch"):
                active_id = st.session_state["active_id"]
                existing_approval = st.session_state["approvals"].get(active_id)
                with st.spinner("Running Gemini AI Analysis on validated evidence..."):
                    report = _analyze(st.session_state["bundles"][active_id], RecoverOpsPipeline(use_gemini=True))
                if existing_approval is not None and existing_approval.decision != ApprovalDecision.PENDING:
                    report = report.model_copy(update={"approval": existing_approval})
                    st.session_state["reports"][active_id] = report
                    st.session_state["approvals"][active_id] = existing_approval
                else:
                    state.save_approval(report.approval)
                st.rerun()

        st.markdown("##### Live Service")
        url = st.text_input("Telemetry URL", value="http://127.0.0.1:8765")
        if st.button("📡 Pull live snapshot", width="stretch"):
            try:
                bundle = HttpTelemetrySource(url).get_bundle()
                report = _analyze(bundle, RecoverOpsPipeline(use_gemini=use_gemini))
                state.save_bundle(bundle)
                state.save_approval(report.approval)
                st.session_state["active_id"] = report.incident_id
                st.rerun()
            except RecoverOpsError as exc:
                st.error(str(exc))

        st.divider()
        st.caption("🔒 READ-ONLY · Auto-execute: OFF · API keys never exposed in UI.")
    return section


# ---------------------------------------------------------------------------
# Section Renderers
# ---------------------------------------------------------------------------


def _section_overview(reports: list[IncidentReport], active: IncidentReport) -> None:
    total = len(reports)
    anomalous = [r for r in reports if r.detection.is_anomalous]
    critical = sum(1 for r in reports if r.detection.severity == Severity.P0_CRITICAL)
    pending = sum(
        1
        for r in anomalous
        if st.session_state["approvals"].get(r.incident_id, ApprovalRecord(incident_id=r.incident_id)).decision
        == ApprovalDecision.PENDING
    )
    confs = [_get_confidence_and_root_cause(r)[1] * 100.0 for r in anomalous]
    avg_conf = sum(confs) / len(confs) if confs else 0.0
    masked_total = sum(int(r.security_summary.get("secrets_masked_count", 0)) for r in reports)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.markdown(_kpi_card("Total Incidents", str(total), f"{len(anomalous)} anomalous", "#38bdf8"), unsafe_allow_html=True)
    c2.markdown(_kpi_card("Critical (P0)", str(critical), "Immediate attention", "#f43f5e"), unsafe_allow_html=True)
    c3.markdown(_kpi_card("Avg Confidence", f"{avg_conf:.0f}%", "Evidence-verified", "#10b981"), unsafe_allow_html=True)
    c4.markdown(_kpi_card("Pending Approval", str(pending), "Human review queue", "#facc15"), unsafe_allow_html=True)
    c5.markdown(_kpi_card("Secrets Masked", str(masked_total), "Zero leaks", "#a78bfa"), unsafe_allow_html=True)

    col_a, col_b = st.columns(2)
    with col_a:
        st.plotly_chart(build_domain_donut_chart(reports), width="stretch")
    with col_b:
        st.plotly_chart(build_severity_chart(reports), width="stretch")

    st.plotly_chart(build_confidence_comparison_chart(reports), width="stretch")

    st.markdown("#### Incident Inventory")
    rows = []
    for r in reports:
        rc, conf, dom, cited, engine = _get_confidence_and_root_cause(r)
        app = st.session_state["approvals"].get(r.incident_id, ApprovalRecord(incident_id=r.incident_id))
        rows.append(
            {
                "Incident ID": r.incident_id,
                "Severity": r.detection.severity.value,
                "Domain": dom,
                "Confidence %": round(conf * 100.0, 1) if r.detection.is_anomalous else None,
                "Citations": len(cited),
                "Engine": engine,
                "Approval": app.decision.value,
                "Root Cause / Status": rc[:95],
            }
        )
    st.dataframe(rows, width="stretch", hide_index=True)

    rc_act, conf_act, dom_act, cited_act, _ = _get_confidence_and_root_cause(active)
    st.markdown(
        f'<div class="ro-card">'
        f'<div style="font-size:0.75rem;color:#94a3b8;text-transform:uppercase;letter-spacing:0.06em;">Active Incident Spotlight</div>'
        f'<div style="margin-top:6px;">{_sev_badge_html(active.detection.severity)}'
        f'<span class="ro-badge ro-low">{dom_act.upper()}</span>'
        f'<span class="ro-badge ro-ok">CONFIDENCE {conf_act:.0%}</span></div>'
        f'<div style="font-size:1.05rem;font-weight:600;color:#f8fafc;margin-top:6px;">{active.incident_id}: {active.detection.title}</div>'
        f'<div style="color:#cbd5e1;margin-top:4px;">{rc_act}</div>'
        f'<div style="margin-top:8px;">{_ev_badges(cited_act[:8])}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )


def _section_detection(report: IncidentReport) -> None:
    det = report.detection
    c1, c2 = st.columns([2, 1])
    with c1:
        st.markdown(
            f'<div class="ro-card">'
            f'<div style="margin-bottom:8px;">{_sev_badge_html(det.severity)}'
            f'<span class="ro-badge ro-low">DOMAIN: {det.primary_domain.value.upper()}</span>'
            f'<span class="ro-badge {"ro-crit" if det.is_anomalous else "ro-ok"}">'
            f'{"ANOMALOUS" if det.is_anomalous else "HEALTHY"}</span></div>'
            f'<div style="font-size:1.15rem;font-weight:600;color:#f8fafc;">{det.title}</div>'
            f'<div style="color:#cbd5e1;margin-top:6px;">{det.summary}</div>'
            f'<div style="color:#94a3b8;font-size:0.84rem;margin-top:10px;">'
            f'<b>Affected Services:</b> {", ".join(det.affected_services) or "None"} &nbsp;|&nbsp; '
            f'<b>Secondary Domains:</b> {", ".join(d.value for d in det.secondary_domains) or "None"}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        if det.security_flags:
            for flag in det.security_flags:
                st.warning(f"Security guardrail triggered: `{flag}`")
        st.markdown("##### Sanitized Incident Description (Untrusted Data)")
        st.code(det.sanitized_description or "(empty)", language="text")
    with c2:
        st.plotly_chart(
            build_confidence_gauge(det.domain_confidence, "Domain Classification Confidence"),
            width="stretch",
        )

    st.plotly_chart(build_signals_by_source_chart(report), width="stretch")

    st.markdown("#### Abnormal Signals Detected")
    if det.signals:
        sig_rows = [
            {
                "Signal ID": s.signal_id,
                "Service": s.service,
                "Source": s.source.value,
                "Type": s.signal_type,
                "Severity": s.severity_hint.value,
                "Domain Hint": s.domain_hint.value,
                "Observed": s.observed_value,
                "Threshold": s.threshold_value,
                "Description": s.description,
            }
            for s in det.signals
        ]
        st.dataframe(sig_rows, width="stretch", hide_index=True)
    else:
        st.success("No abnormal signals detected — system appears healthy.")


def _section_timeline(report: IncidentReport) -> None:
    inv = report.investigation
    if inv is None:
        st.info("No investigation was executed because the active incident is a healthy baseline.")
        return

    k1, k2, k3, k4 = st.columns(4)
    k1.markdown(_kpi_card("Strategy", inv.strategy_used.replace("_", " ").title(), "Auto-selected", "#38bdf8"), unsafe_allow_html=True)
    k2.markdown(_kpi_card("Sources Queried", f"{len(inv.sources_queried)}/5", "Read-only tools", "#10b981"), unsafe_allow_html=True)
    k3.markdown(_kpi_card("Timeline Events", str(len(inv.timeline)), "Chronological", "#facc15"), unsafe_allow_html=True)
    k4.markdown(_kpi_card("Audit Steps", str(len(report.audit_trail)), "Fully recorded", "#a78bfa"), unsafe_allow_html=True)

    st.plotly_chart(build_timeline_chart(report), width="stretch")

    col_t, col_d = st.columns([2, 1])
    with col_t:
        st.markdown("#### Reconstructed Event Sequence")
        for ev in inv.timeline:
            tag_cls = "ro-low" if ev.is_change_event else ("ro-crit" if ev.is_error_event else "ro-med")
            st.markdown(
                f'<div class="ro-card" style="padding:11px 14px;margin-bottom:8px;">'
                f'<span class="ro-badge {tag_cls}">{ev.event_type.upper()}</span>'
                f'<span style="color:#94a3b8;font-size:0.78rem;">{ev.timestamp.isoformat()} · {ev.service}</span>'
                f'<div style="color:#e2e8f0;margin-top:4px;font-size:0.9rem;">{ev.description}</div>'
                f'<div style="margin-top:5px;">{_ev_badges(ev.evidence_ids)}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )
    with col_d:
        st.markdown("#### Dependency Map")
        if inv.dependency_summary:
            for src, targets in inv.dependency_summary.items():
                st.markdown(
                    f'<div class="ro-card" style="padding:10px 14px;">'
                    f'<b style="color:#38bdf8;">{src}</b> → {", ".join(targets)}'
                    f'</div>',
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No dependency edges recorded.")

        st.markdown("#### Audit Trail")
        audit_rows = [
            {
                "Step": s.step_index,
                "Agent": s.agent_name,
                "Action": s.action,
                "RO": s.read_only,
                "Status": s.status.value,
                "ms": s.duration_ms,
            }
            for s in report.audit_trail
        ]
        st.dataframe(audit_rows, width="stretch", hide_index=True)


def _section_root_cause(report: IncidentReport) -> None:
    if not report.detection.is_anomalous:
        st.success("Healthy baseline — no root cause analysis required.")
        return

    rc_text, conf, dom, cited_ids, engine_label = _get_confidence_and_root_cause(report)
    gm = report.gemini_analysis
    diag = report.diagnosis

    c1, c2 = st.columns([2, 1])
    with c1:
        verified = gm.verified_against_registry if gm else (diag.verified_against_registry if diag else False)
        blocked_count = len(gm.fabricated_citations_blocked) if gm else 0
        st.markdown(
            f'<div class="ro-card">'
            f'<div style="margin-bottom:8px;">'
            f'<span class="ro-badge ro-low">{engine_label}</span>'
            f'<span class="ro-badge ro-mut">DOMAIN: {dom.upper()}</span>'
            f'<span class="ro-badge {"ro-ok" if verified else "ro-crit"}">'
            f'{"CITATIONS VERIFIED" if verified else f"{blocked_count} FAKE IDs BLOCKED"}</span></div>'
            f'<div style="font-size:1.12rem;font-weight:700;color:#f8fafc;">{rc_text}</div>'
            f'<div style="margin-top:10px;color:#94a3b8;font-size:0.84rem;"><b>Supporting Evidence IDs:</b></div>'
            f'<div style="margin-top:4px;">{_ev_badges(cited_ids)}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        if gm is not None:
            st.caption(f"**Rationale:** {gm.confidence_rationale}")
            if gm.insufficient_evidence:
                st.warning("Insufficient evidence flagged — confidence capped and missing data listed below.")
            if gm.missing_information:
                st.markdown("##### Missing Information")
                for m in gm.missing_information:
                    st.markdown(f"- {m}")
        elif diag is not None:
            st.caption(f"**Confidence Breakdown:** {diag.confidence_breakdown.explanation}")
            for lim in diag.limitations:
                st.info(lim)
    with c2:
        st.plotly_chart(
            build_confidence_gauge(conf, "Root Cause Confidence"),
            width="stretch",
        )

    st.plotly_chart(build_hypothesis_comparison_chart(report), width="stretch")

    col_chain, col_sym = st.columns(2)
    with col_chain:
        st.markdown("#### Causal Chain")
        steps = gm.causal_chain if gm is not None else (diag.causal_chain if diag is not None else [])
        for step in steps:
            st.markdown(
                f'<div class="ro-card" style="padding:12px 14px;margin-bottom:8px;">'
                f'<div style="font-weight:600;color:#38bdf8;">Step {step.step}</div>'
                f'<div style="color:#f8fafc;margin-top:3px;">{step.from_event} → {step.to_event}</div>'
                f'<div style="color:#94a3b8;font-size:0.83rem;margin-top:4px;">{step.mechanism}</div>'
                f'<div style="margin-top:6px;">{_ev_badges(step.evidence_ids)}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

    with col_sym:
        st.markdown("#### Separated Symptoms & Claims")
        if gm is not None and gm.factual_claims:
            for ref in gm.factual_claims:
                st.markdown(
                    f'<div class="ro-card" style="padding:10px 14px;margin-bottom:8px;">'
                    f'{_ev_badges([ref.evidence_id])}'
                    f'<div style="color:#e2e8f0;font-size:0.88rem;margin-top:3px;">{ref.claim}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
        elif diag is not None and diag.symptoms:
            for sym in diag.symptoms:
                st.markdown(
                    f'<div class="ro-card" style="padding:10px 14px;margin-bottom:8px;">'
                    f'<span class="ro-badge ro-med">{sym.symptom_id}</span> '
                    f'<span style="color:#94a3b8;font-size:0.8rem;">{sym.service}</span>'
                    f'<div style="color:#e2e8f0;font-size:0.88rem;margin-top:3px;">{sym.description}</div>'
                    f'<div style="margin-top:4px;">{_ev_badges(sym.evidence_ids)}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

    st.markdown("#### Hypotheses Breakdown (Supporting vs Contradicting)")
    if gm is not None and gm.hypotheses:
        for h in gm.hypotheses:
            with st.expander(f"{h.hypothesis_id}: {h.title} [{h.category.value}]", expanded=False):
                sc, cc = st.columns(2)
                with sc:
                    st.markdown("**Supporting Evidence**")
                    for item in h.supporting_evidence:
                        st.markdown(f"- `{item.evidence_id}`: {item.claim}")
                    if not h.supporting_evidence:
                        st.caption("None")
                with cc:
                    st.markdown("**Contradicting Evidence**")
                    for item in h.contradicting_evidence:
                        st.markdown(f"- `{item.evidence_id}`: {item.claim}")
                    if not h.contradicting_evidence:
                        st.caption("None")
                st.info(h.comparison_summary)
    elif report.investigation:
        for h in report.investigation.hypotheses:
            with st.expander(f"{h.hypothesis_id}: {h.title} (score={h.score:.2f})", expanded=False):
                st.write(h.description)
                st.markdown(f"**Supporting:** {', '.join(h.supporting_evidence_ids) or 'None'}")
                st.markdown(f"**Contradicting:** {', '.join(h.contradicting_evidence_ids) or 'None'}")


def _section_evidence(report: IncidentReport) -> None:
    inv = report.investigation
    ev_val = report.evidence_validation
    if inv is None:
        st.info("No evidence collected for healthy baseline incident.")
        return

    if ev_val is not None:
        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(_kpi_card("Evidence Items", str(ev_val.total_evidence_items), "Read-only registry", "#38bdf8"), unsafe_allow_html=True)
        c2.markdown(_kpi_card("Sources Present", f"{len(ev_val.sources_present)}/5", f"Missing: {len(ev_val.sources_missing)}", "#10b981" if not ev_val.sources_missing else "#facc15"), unsafe_allow_html=True)
        c3.markdown(_kpi_card("Secrets Masked", str(report.security_summary.get("secrets_masked_count", 0)), "Redacted pre-AI", "#a78bfa"), unsafe_allow_html=True)
        c4.markdown(_kpi_card("Injections Flagged", str(len(ev_val.injection_flagged_ids)), "Untrusted data fenced", "#f43f5e" if ev_val.injection_flagged_ids else "#10b981"), unsafe_allow_html=True)
        for w in ev_val.warnings:
            st.warning(w)

    st.plotly_chart(build_evidence_source_chart(report), width="stretch")

    f1, f2, f3, f4 = st.columns([1.2, 1.2, 2, 1.2])
    sources = sorted({e.source.value for e in inv.evidence_items})
    services = sorted({e.service for e in inv.evidence_items})
    src_filter = f1.multiselect("Filter Source", options=sources, default=sources)
    svc_filter = f2.multiselect("Filter Service", options=services, default=services)
    query = f3.text_input("Search evidence text", placeholder="e.g. pool, timeout, v2.4.0, EV-CFG-0001")
    only_flagged = f4.checkbox("Only masked / flagged", value=False)

    filtered = [
        e
        for e in inv.evidence_items
        if e.source.value in src_filter
        and e.service in svc_filter
        and (not query or query.lower() in f"{e.evidence_id} {e.raw_content}".lower())
        and (not only_flagged or e.secrets_masked or e.injection_detected)
    ]

    st.caption(f"Showing {len(filtered)} of {len(inv.evidence_items)} evidence item(s) — all marked `untrusted_data=True`.")
    for item in filtered:
        flags = ""
        if item.secrets_masked:
            flags += '<span class="ro-badge ro-med">SECRETS MASKED</span>'
        if item.injection_detected:
            flags += '<span class="ro-badge ro-crit">INJECTION FLAGGED</span>'
        with st.expander(f"{item.evidence_id} · [{item.source.value}] · {item.service} — {item.summary[:90]}"):
            st.markdown(f"{_ev_badges([item.evidence_id])}{flags}", unsafe_allow_html=True)
            st.caption(f"Timestamp: {item.timestamp.isoformat()} | Tags: {', '.join(item.tags)}")
            st.code(item.raw_content, language="text")


def _section_remediation(report: IncidentReport) -> None:
    if not report.detection.is_anomalous:
        st.success("Healthy baseline — no remediation needed.")
        return

    st.warning(
        "ADVISORY ONLY — RecoverOps-AI NEVER executes remediation changes. "
        "All actions require human review in the Approval Center."
    )

    gm = report.gemini_analysis
    rem_plan = report.remediation

    if gm is not None:
        actions = gm.remediation_recommendations
        val_plan = gm.validation_plan
        rb_plan = gm.rollback_plan
        blast = rem_plan.blast_radius if rem_plan else "Scoped to target service."
        risks_all = [a.risk_level.value for a in actions]
        overall_risk = "high" if "high" in risks_all else ("medium" if "medium" in risks_all else "low")
        followups = rem_plan.preventive_followups if rem_plan else []
    elif rem_plan is not None:
        actions = rem_plan.recommended_actions
        val_plan = rem_plan.validation_plan
        rb_plan = rem_plan.rollback_plan
        blast = rem_plan.blast_radius
        overall_risk = rem_plan.overall_risk.value
        followups = rem_plan.preventive_followups
    else:
        st.info("No remediation plan available.")
        return

    st.markdown(
        f'<div class="ro-card">'
        f'{_risk_badge_html(overall_risk)}'
        f'<span class="ro-badge ro-ok">EXECUTION ALLOWED: FALSE</span>'
        f'<span class="ro-badge ro-ok">AUTO-APPLIED: FALSE</span>'
        f'<div style="color:#cbd5e1;margin-top:8px;"><b>Blast Radius:</b> {blast}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    st.markdown("#### Recommended Minimal Changes")
    for act in actions:
        st.markdown(
            f'<div class="ro-card">'
            f'<div style="margin-bottom:6px;">'
            f'<span class="ro-badge ro-low">{act.action_id}</span>'
            f'{_risk_badge_html(act.risk_level.value)}'
            f'<span class="ro-badge ro-mut">TARGET: {act.target_service}</span>'
            f'<span class="ro-badge ro-ok">NON-EXECUTABLE</span></div>'
            f'<div style="font-size:1.05rem;font-weight:600;color:#f8fafc;">{act.title}</div>'
            f'<div style="color:#cbd5e1;margin-top:6px;">{act.description}</div>'
            f'<div style="color:#94a3b8;font-size:0.86rem;margin-top:8px;">'
            f'<b>Minimal Change Rationale:</b> {act.minimal_change_rationale}<br/>'
            f'<b>Expected Impact:</b> {act.expected_impact}<br/>'
            f'<b>Risks:</b> {"; ".join(act.risks) or "—"}<br/>'
            f'<b>Prerequisites:</b> {"; ".join(act.prerequisites) or "—"}</div>'
            f'<div style="margin-top:8px;">{_ev_badges(act.evidence_ids)}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    cv, cr = st.columns(2)
    with cv:
        st.markdown("#### Validation Plan")
        for v in val_plan:
            st.markdown(
                f'<div class="ro-card" style="padding:12px 14px;">'
                f'<b style="color:#10b981;">Validation Step {v.step}</b><br/>'
                f'<span style="color:#f8fafc;">{v.check}</span><br/>'
                f'<span style="color:#94a3b8;font-size:0.82rem;">Expected: {v.expected_outcome} · Signal: <code>{v.signal_to_monitor}</code></span>'
                f'</div>',
                unsafe_allow_html=True,
            )
    with cr:
        st.markdown("#### Rollback Plan")
        for r in rb_plan:
            st.markdown(
                f'<div class="ro-card" style="padding:12px 14px;">'
                f'<b style="color:#f97316;">Rollback Step {r.step}</b><br/>'
                f'<span style="color:#f8fafc;"><b>Trigger:</b> {r.trigger_condition}</span><br/>'
                f'<span style="color:#cbd5e1;font-size:0.86rem;">Action: {r.action}</span><br/>'
                f'<span style="color:#94a3b8;font-size:0.82rem;">Verify: {r.verification}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )

    if followups:
        st.markdown("#### Preventive Follow-Ups")
        for item in followups:
            st.markdown(f"- {item}")


def _section_approval_center(report: IncidentReport) -> None:
    approval: ApprovalRecord = st.session_state["approvals"].get(
        report.incident_id, ApprovalRecord(incident_id=report.incident_id)
    )
    pkg_bundle = ApprovalPackageGenerator().build_bundle(report, approval=approval)
    package = pkg_bundle.approval_package
    package_json = pkg_bundle.approval_package_json

    st.markdown(
        f'<div class="ro-card">'
        f'<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;">'
        f'<div><div style="font-size:0.74rem;color:#94a3b8;text-transform:uppercase;">Approval Package Status</div>'
        f'<div style="font-size:1.15rem;font-weight:700;color:#f8fafc;margin-top:4px;">{report.incident_id} — {report.detection.title}</div></div>'
        f'<div>{_approval_badge_html(approval.decision)}</div>'
        f'</div>'
        f'<div style="margin-top:10px;">'
        f'{_sev_badge_html(report.detection.severity)}'
        f'{_risk_badge_html(str(package.risks["overall_risk"]))}'
        f'<span class="ro-badge ro-low">CONFIDENCE: {package.confidence_pct:.1f}%</span>'
        f'<span class="ro-badge ro-ok">CHANGES APPLIED: FALSE</span>'
        f'<span class="ro-badge ro-ok">AUTO-EXECUTE: FALSE</span>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    st.info(
        "Human-in-the-loop governance: **Approve**, **Reject**, and **Request More Investigation** "
        "ONLY record an auditable human decision. Zero remediation commands are executed."
    )

    with st.form(key=f"human_decision_{report.incident_id}"):
        c1, c2 = st.columns([1, 2])
        reviewer = c1.text_input("Reviewer Name / On-Call ID", value=approval.reviewer, placeholder="e.g. sre-oncall-01")
        notes = c2.text_area(
            "Decision Rationale & Notes",
            value=approval.notes,
            placeholder="Document why you approve, reject, or need more investigation...",
            height=90,
        )

        b1, b2, b3 = st.columns(3)
        btn_approve = b1.form_submit_button("✅ Approve", width="stretch")
        btn_reject = b2.form_submit_button("⛔ Reject", width="stretch")
        btn_more = b3.form_submit_button("🔎 Request More Investigation", width="stretch")

        if btn_approve:
            _record_decision(report, ApprovalDecision.APPROVED, reviewer, notes)
            st.success("Decision recorded: APPROVED (no remediation executed).")
            st.rerun()
        elif btn_reject:
            _record_decision(report, ApprovalDecision.REJECTED, reviewer, notes)
            st.warning("Decision recorded: REJECTED (no remediation executed).")
            st.rerun()
        elif btn_more:
            _record_decision(report, ApprovalDecision.MORE_EVIDENCE_REQUESTED, reviewer, notes)
            st.info("Decision recorded: REQUEST MORE INVESTIGATION (no remediation executed).")
            st.rerun()

    if approval.decision == ApprovalDecision.MORE_EVIDENCE_REQUESTED:
        st.markdown("#### Further Investigation")
        missing = report.evidence_validation.sources_missing if report.evidence_validation else []
        st.write("Missing sources: " + (", ".join(m.value for m in missing) or "none"))
        extra = st.file_uploader("Additional telemetry (same incident_id)", type=["json"], key=f"extra_{report.incident_id}")
        if st.button("Re-investigate with new evidence", disabled=extra is None):
            try:
                bundle = state.merge_bundles(
                    st.session_state["bundles"][report.incident_id],
                    TelemetryBundle.model_validate_json(extra.getvalue()),
                )
                fresh = _analyze(
                    bundle,
                    RecoverOpsPipeline(use_gemini=bool(st.session_state.get("use_gemini", False))),
                )
                state.save_bundle(bundle)
                state.save_approval(fresh.approval)  # new evidence needs a new decision
                st.rerun()
            except (ValueError, RecoverOpsError) as exc:
                st.error(str(exc))

    st.markdown("#### Generated Approval Package Artifacts")
    col_dl1, col_dl2, col_dl3 = st.columns(3)
    col_dl1.download_button(
        "⬇ approval_package.json",
        data=package_json,
        file_name="approval_package.json",
        mime="application/json",
        width="stretch",
    )
    col_dl2.download_button(
        "⬇ human_readable_report.md",
        data=pkg_bundle.human_readable_report_md,
        file_name="human_readable_report.md",
        mime="text/markdown",
        width="stretch",
    )
    col_dl3.download_button(
        "⬇ investigation_trace.json",
        data=pkg_bundle.investigation_trace_json,
        file_name="investigation_trace.json",
        mime="application/json",
        width="stretch",
    )

    tab_pj, tab_md, tab_tr = st.tabs(
        ["approval_package.json", "human_readable_report.md", "investigation_trace.json"]
    )
    with tab_pj:
        st.code(package_json, language="json")
    with tab_md:
        st.markdown(pkg_bundle.human_readable_report_md)
    with tab_tr:
        st.code(pkg_bundle.investigation_trace_json, language="json")

    st.markdown("#### Human Decision Log")
    if st.session_state["decision_log"]:
        st.dataframe(st.session_state["decision_log"], width="stretch", hide_index=True)
    else:
        st.caption("No human decisions recorded yet in this session.")


def main() -> None:
    st.set_page_config(
        page_title="RecoverOps-AI · Incident Intelligence Dashboard",
        page_icon="🛡️",
        layout="wide",
    )
    st.markdown(DARK_CSS, unsafe_allow_html=True)
    _init_session()

    gemini_status = get_gemini_config_status()
    section = _render_sidebar(gemini_status)

    reports_map: dict[str, IncidentReport] = st.session_state["reports"]
    reports_list = list(reports_map.values())
    active_id = st.session_state.get("active_id")
    active = reports_map.get(active_id) if active_id else (reports_list[0] if reports_list else None)

    st.markdown(
        f'<div class="ro-header">'
        f'<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;">'
        f'<div><div class="ro-title">RecoverOps-AI · Incident Intelligence & Self-Healing Console</div>'
        f'<div class="ro-subtitle">{section}</div></div>'
        f'<div>'
        f'<span class="ro-safety-pill">READ-ONLY MODE</span>'
        f'<span class="ro-safety-pill">SECRETS MASKED</span>'
        f'<span class="ro-safety-pill">NO AUTO-EXECUTION</span>'
        f'</div></div></div>',
        unsafe_allow_html=True,
    )

    if active is None:
        st.info("Upload an incident JSON bundle in the sidebar to begin.")
        return

    if section == NAV_SECTIONS[0]:
        _section_overview(reports_list, active)
    elif section == NAV_SECTIONS[1]:
        _section_detection(active)
    elif section == NAV_SECTIONS[2]:
        _section_timeline(active)
    elif section == NAV_SECTIONS[3]:
        _section_root_cause(active)
    elif section == NAV_SECTIONS[4]:
        _section_evidence(active)
    elif section == NAV_SECTIONS[5]:
        _section_remediation(active)
    elif section == NAV_SECTIONS[6]:
        _section_approval_center(active)


if __name__ == "__main__":
    main()
