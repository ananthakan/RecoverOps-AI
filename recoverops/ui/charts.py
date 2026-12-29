"""Reusable Plotly chart builders for the RecoverOps-AI Streamlit dashboard."""

from __future__ import annotations

from collections import Counter

import plotly.graph_objects as go

from recoverops.models import IncidentReport, Severity

_BG_PAPER = "rgba(0,0,0,0)"
_BG_PLOT = "rgba(15, 23, 42, 0.65)"
_GRID = "rgba(148, 163, 184, 0.14)"
_TEXT = "#e2e8f0"
_MUTED = "#94a3b8"

_SEVERITY_COLORS: dict[str, str] = {
    Severity.P0_CRITICAL.value: "#f43f5e",
    Severity.P1_HIGH.value: "#f97316",
    Severity.P2_MEDIUM.value: "#facc15",
    Severity.P3_LOW.value: "#38bdf8",
    Severity.INFO.value: "#10b981",
}

_DOMAIN_PALETTE: list[str] = [
    "#38bdf8",
    "#818cf8",
    "#f43f5e",
    "#f97316",
    "#10b981",
    "#facc15",
    "#a855f7",
    "#64748b",
]


def _apply_dark_layout(fig: go.Figure, title: str, height: int = 310) -> go.Figure:
    fig.update_layout(
        title=dict(text=title, font=dict(color=_TEXT, size=14), x=0.01),
        paper_bgcolor=_BG_PAPER,
        plot_bgcolor=_BG_PLOT,
        font=dict(color=_TEXT, size=12),
        height=height,
        margin=dict(l=28, r=20, t=46, b=36),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color=_MUTED, size=11)),
        xaxis=dict(gridcolor=_GRID, zerolinecolor=_GRID, tickfont=dict(color=_MUTED)),
        yaxis=dict(gridcolor=_GRID, zerolinecolor=_GRID, tickfont=dict(color=_MUTED)),
    )
    return fig


def build_severity_chart(reports: list[IncidentReport]) -> go.Figure:
    """Bar chart showing incident counts by severity level."""
    order = [
        Severity.P0_CRITICAL.value,
        Severity.P1_HIGH.value,
        Severity.P2_MEDIUM.value,
        Severity.P3_LOW.value,
        Severity.INFO.value,
    ]
    counts = Counter(r.detection.severity.value for r in reports)
    labels = [s for s in order if counts.get(s, 0) > 0] or order
    values = [counts.get(s, 0) for s in labels]
    colors = [_SEVERITY_COLORS.get(s, "#38bdf8") for s in labels]

    fig = go.Figure(
        data=[
            go.Bar(
                x=labels,
                y=values,
                marker=dict(color=colors, line=dict(width=0)),
                text=values,
                textposition="auto",
                hovertemplate="Severity: %{x}<br>Incidents: %{y}<extra></extra>",
            )
        ]
    )
    _apply_dark_layout(fig, "Incidents by Severity", height=290)
    fig.update_yaxes(dtick=1, rangemode="tozero")
    return fig


def build_domain_donut_chart(reports: list[IncidentReport]) -> go.Figure:
    """Donut chart showing failure domain classifications across incidents."""
    counts: Counter[str] = Counter()
    for r in reports:
        if r.gemini_analysis is not None:
            counts[r.gemini_analysis.most_likely_root_cause.domain.value] += 1
        elif r.diagnosis is not None:
            counts[r.diagnosis.domain.value] += 1
        elif r.detection.is_anomalous:
            counts[r.detection.primary_domain.value] += 1
        else:
            counts["healthy"] += 1

    labels = list(counts.keys()) or ["none"]
    values = list(counts.values()) or [0]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.58,
                marker=dict(colors=_DOMAIN_PALETTE[: len(labels)], line=dict(color="#0b1120", width=2)),
                textinfo="percent",
                textposition="inside",
                insidetextorientation="horizontal",
                hovertemplate="Domain: %{label}<br>Count: %{value} (%{percent})<extra></extra>",
            )
        ]
    )
    _apply_dark_layout(fig, "Failure Classifications", height=290)
    fig.update_layout(
        margin=dict(l=16, r=16, t=46, b=24),
        legend=dict(orientation="v", yanchor="middle", y=0.5, xanchor="left", x=1.02),
    )
    return fig


def build_confidence_comparison_chart(reports: list[IncidentReport]) -> go.Figure:
    """Horizontal bar chart comparing diagnosis confidence percentages per incident."""
    ids: list[str] = []
    confs: list[float] = []
    sources: list[str] = []

    for r in reports:
        if r.gemini_analysis is not None:
            ids.append(r.incident_id)
            confs.append(round(r.gemini_analysis.confidence_score * 100.0, 1))
            sources.append("Gemini AI")
        elif r.diagnosis is not None:
            ids.append(r.incident_id)
            confs.append(round(r.diagnosis.confidence * 100.0, 1))
            sources.append("Baseline Agent")

    colors = ["#38bdf8" if s == "Gemini AI" else "#818cf8" for s in sources]
    fig = go.Figure(
        data=[
            go.Bar(
                y=ids,
                x=confs,
                orientation="h",
                marker=dict(color=colors),
                text=[f"{c:.0f}%" for c in confs],
                textposition="auto",
                customdata=sources,
                hovertemplate="%{y}<br>Confidence: %{x:.1f}%<br>Engine: %{customdata}<extra></extra>",
            )
        ]
    )
    _apply_dark_layout(fig, "Diagnosis Confidence by Incident (%)", height=290)
    fig.update_xaxes(range=[0, 105], ticksuffix="%")
    return fig


def build_confidence_gauge(confidence: float, title: str = "Confidence") -> go.Figure:
    """Radial gauge chart displaying a 0-100% confidence score."""
    pct = round(max(0.0, min(1.0, confidence)) * 100.0, 1)
    bar_color = "#10b981" if pct >= 75 else ("#facc15" if pct >= 45 else "#f43f5e")

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=pct,
            number=dict(suffix="%", font=dict(color=_TEXT, size=34)),
            title=dict(text=title, font=dict(color=_MUTED, size=13)),
            gauge=dict(
                axis=dict(range=[0, 100], tickcolor=_MUTED, tickfont=dict(color=_MUTED, size=10)),
                bar=dict(color=bar_color),
                bgcolor="rgba(30, 41, 59, 0.7)",
                borderwidth=1,
                bordercolor="#334155",
                steps=[
                    dict(range=[0, 45], color="rgba(244, 63, 94, 0.16)"),
                    dict(range=[45, 75], color="rgba(250, 204, 21, 0.16)"),
                    dict(range=[75, 100], color="rgba(16, 185, 129, 0.16)"),
                ],
            ),
        )
    )
    fig.update_layout(
        paper_bgcolor=_BG_PAPER,
        font=dict(color=_TEXT),
        height=230,
        margin=dict(l=20, r=20, t=42, b=16),
    )
    return fig


def build_signals_by_source_chart(report: IncidentReport) -> go.Figure:
    """Grouped bar chart of detected abnormal signals by source and severity."""
    counts: Counter[tuple[str, str]] = Counter(
        (s.source.value, s.severity_hint.value) for s in report.detection.signals
    )
    sources = sorted({s.source.value for s in report.detection.signals})
    severities = [
        sev
        for sev in (
            Severity.P0_CRITICAL.value,
            Severity.P1_HIGH.value,
            Severity.P2_MEDIUM.value,
            Severity.P3_LOW.value,
            Severity.INFO.value,
        )
        if any(counts.get((src, sev), 0) > 0 for src in sources)
    ]

    fig = go.Figure()
    for sev in severities:
        fig.add_trace(
            go.Bar(
                name=sev,
                x=sources,
                y=[counts.get((src, sev), 0) for src in sources],
                marker_color=_SEVERITY_COLORS.get(sev, "#38bdf8"),
            )
        )
    fig.update_layout(barmode="stack")
    _apply_dark_layout(fig, "Detected Signals by Telemetry Source", height=290)
    fig.update_yaxes(dtick=1, rangemode="tozero")
    return fig


def build_timeline_chart(report: IncidentReport) -> go.Figure:
    """Interactive chronological swimlane scatter chart of reconstructed timeline events."""
    events = report.investigation.timeline if report.investigation else []
    fig = go.Figure()
    if not events:
        _apply_dark_layout(fig, "Incident Timeline (no events)", height=280)
        return fig

    categories = [
        ("Change Event", [e for e in events if e.is_change_event], "#38bdf8", "diamond", 14),
        (
            "Error / Anomaly",
            [e for e in events if e.is_error_event and not e.is_change_event],
            "#f43f5e",
            "circle",
            12,
        ),
        (
            "Warning / Context",
            [e for e in events if not e.is_change_event and not e.is_error_event],
            "#facc15",
            "square",
            10,
        ),
    ]

    for label, group, color, symbol, size in categories:
        if not group:
            continue
        fig.add_trace(
            go.Scatter(
                x=[e.timestamp for e in group],
                y=[e.service for e in group],
                mode="markers",
                name=label,
                marker=dict(color=color, symbol=symbol, size=size, line=dict(color="#0b1120", width=1.5)),
                customdata=[
                    (e.event_type, e.description, ", ".join(e.evidence_ids)) for e in group
                ],
                hovertemplate=(
                    "<b>%{y}</b> — %{customdata[0]}<br>"
                    "%{x|%Y-%m-%d %H:%M:%S}<br>"
                    "%{customdata[1]}<br>"
                    "Refs: %{customdata[2]}<extra></extra>"
                ),
            )
        )

    _apply_dark_layout(fig, "Chronological Incident Swimlane", height=320)
    return fig


def build_hypothesis_comparison_chart(report: IncidentReport) -> go.Figure:
    """Stacked bar chart comparing supporting vs contradicting evidence per hypothesis."""
    labels: list[str] = []
    supporting: list[int] = []
    contradicting: list[int] = []

    if report.gemini_analysis and report.gemini_analysis.hypotheses:
        for h in report.gemini_analysis.hypotheses:
            labels.append(f"{h.hypothesis_id}: {h.title[:34]}")
            supporting.append(len(h.supporting_evidence))
            contradicting.append(len(h.contradicting_evidence))
    elif report.investigation and report.investigation.hypotheses:
        for h in report.investigation.hypotheses:
            labels.append(f"{h.hypothesis_id}: {h.title[:34]}")
            supporting.append(len(h.supporting_evidence_ids))
            contradicting.append(len(h.contradicting_evidence_ids))

    fig = go.Figure(
        data=[
            go.Bar(
                name="Supporting",
                y=labels,
                x=supporting,
                orientation="h",
                marker_color="#10b981",
            ),
            go.Bar(
                name="Contradicting",
                y=labels,
                x=contradicting,
                orientation="h",
                marker_color="#f43f5e",
            ),
        ]
    )
    fig.update_layout(barmode="group")
    _apply_dark_layout(fig, "Hypothesis Evidence: Supporting vs Contradicting", height=300)
    fig.update_xaxes(dtick=1, rangemode="tozero")
    return fig


def build_evidence_source_chart(report: IncidentReport) -> go.Figure:
    """Bar chart showing collected read-only evidence counts across the 5 sources."""
    all_sources = ["logs", "metrics", "deployments", "config", "dependencies"]
    counts = Counter(
        item.source.value
        for item in (report.investigation.evidence_items if report.investigation else [])
    )
    values = [counts.get(s, 0) for s in all_sources]
    colors = ["#38bdf8" if v > 0 else "#334155" for v in values]

    fig = go.Figure(
        data=[
            go.Bar(
                x=all_sources,
                y=values,
                marker_color=colors,
                text=values,
                textposition="auto",
                hovertemplate="Source: %{x}<br>Evidence Items: %{y}<extra></extra>",
            )
        ]
    )
    _apply_dark_layout(fig, "Read-Only Evidence Coverage by Source", height=270)
    fig.update_yaxes(dtick=1, rangemode="tozero")
    return fig
