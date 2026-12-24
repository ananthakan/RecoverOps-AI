"""Investigation Agent: gathers read-only evidence, builds timeline, evaluates hypotheses."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from recoverops.agents.base import BaseAgent
from recoverops.config import RecoverOpsConfig
from recoverops.models.common import (
    EvidenceSource,
    EvidenceStance,
    FailureDomain,
    StepStatus,
)
from recoverops.models.evidence import EvidenceItem
from recoverops.models.incidents import (
    DetectedIncident,
    Hypothesis,
    HypothesisEvidenceLink,
    InvestigationResult,
    TimelineEvent,
)
from recoverops.security.audit import AuditRecorder
from recoverops.security.masking import SecretMasker
from recoverops.security.untrusted import UntrustedDataGuard
from recoverops.tools.base import ReadOnlyTool
from recoverops.tools.data_source import ReadOnlyTelemetrySource
from recoverops.tools.investigation_tools import (
    ConfigReaderTool,
    DependencyGraphTool,
    DeploymentHistoryTool,
    LogReaderTool,
    MetricsReaderTool,
)


class InvestigationAgent(BaseAgent):
    """Investigates incidents strictly via read-only tools across all five sources."""

    agent_name = "InvestigationAgent"

    def __init__(
        self,
        data_source: ReadOnlyTelemetrySource,
        config: RecoverOpsConfig | None = None,
        audit: AuditRecorder | None = None,
        masker: SecretMasker | None = None,
        untrusted_guard: UntrustedDataGuard | None = None,
        tools: list[ReadOnlyTool] | None = None,
    ) -> None:
        super().__init__(
            config=config,
            audit=audit,
            masker=masker,
            untrusted_guard=untrusted_guard,
        )
        max_items = self.config.safety.max_evidence_per_source
        self._tools: list[ReadOnlyTool] = tools or [
            LogReaderTool(data_source, self.masker, self.untrusted_guard, max_items),
            MetricsReaderTool(data_source, self.masker, self.untrusted_guard, max_items),
            DeploymentHistoryTool(data_source, self.masker, self.untrusted_guard, max_items),
            ConfigReaderTool(data_source, self.masker, self.untrusted_guard, max_items),
            DependencyGraphTool(data_source, self.masker, self.untrusted_guard, max_items),
        ]

    def investigate(self, detection: DetectedIncident) -> InvestigationResult:
        """Collect evidence, reconstruct timeline, generate & score multiple hypotheses."""
        use_generic_strategy = (
            detection.primary_domain == FailureDomain.UNKNOWN
            or detection.domain_confidence < self.config.thresholds.domain_confidence_unknown_threshold
        )
        strategy = "generic_fallback" if use_generic_strategy else "domain_targeted"

        evidence_items: list[EvidenceItem] = []
        sources_queried: list[EvidenceSource] = []
        injection_warnings: list[str] = []
        errors: list[str] = []
        total_secrets_masked = 0

        # Always collect from all 5 read-only sources (never narrow away clues prematurely),
        # while scoping carefully if affected_services is specified. For generic strategy,
        # pull full environment scope so unknown upstream causes are not missed.
        scope_services = None if use_generic_strategy else None

        for tool in self._tools:
            t0 = self._start_timer()
            try:
                tool_res = tool.read(services=scope_services)
                sources_queried.append(tool_res.source)
                evidence_items.extend(tool_res.evidence_items)
                injection_warnings.extend(tool_res.injection_warnings)
                total_secrets_masked += tool_res.secrets_masked_count

                all_warnings = list(tool_res.warnings) + list(tool_res.injection_warnings)
                status = StepStatus.WARNING if tool_res.injection_warnings else StepStatus.SUCCESS
                self._log_step(
                    action=f"query_{tool_res.source.value}",
                    tool_name=tool_res.tool_name,
                    input_summary=f"services={scope_services or 'ALL'}, strategy={strategy}",
                    output_summary=tool_res.summary,
                    start_time=t0,
                    evidence_ids=tuple(e.evidence_id for e in tool_res.evidence_items),
                    status=status,
                    warnings=tuple(all_warnings),
                    metadata={
                        "secrets_masked": tool_res.secrets_masked_count,
                        "injection_flagged": len(tool_res.injection_warnings),
                    },
                )
            except Exception as exc:
                msg = f"Tool '{tool.tool_name}' failed: {exc}"
                errors.append(msg)
                self._log_step(
                    action=f"query_{tool.source.value}",
                    tool_name=tool.tool_name,
                    input_summary=f"services={scope_services or 'ALL'}",
                    output_summary=msg,
                    start_time=t0,
                    status=StepStatus.ERROR,
                )

        evidence_index = {item.evidence_id: item for item in evidence_items}

        # Reconstruct timeline
        t_tl = self._start_timer()
        timeline = self._build_timeline(evidence_items)
        self._log_step(
            action="reconstruct_timeline",
            input_summary=f"evidence_count={len(evidence_items)}",
            output_summary=f"Reconstructed {len(timeline)} chronological timeline event(s).",
            start_time=t_tl,
            evidence_ids=tuple(
                ev_id for event in timeline for ev_id in event.evidence_ids
            )[:25],
        )

        # Build dependency summary
        dep_summary = self._summarize_dependencies(evidence_items)

        # Generate and evaluate multiple hypotheses
        t_hyp = self._start_timer()
        hypotheses = self._generate_hypotheses(detection, evidence_items, use_generic_strategy)
        for hyp in hypotheses:
            self._evaluate_hypothesis(hyp, evidence_items, timeline)
        hypotheses.sort(key=lambda h: h.score, reverse=True)

        self._log_step(
            action="evaluate_hypotheses",
            input_summary=f"strategy={strategy}, candidates={len(hypotheses)}, evidence={len(evidence_items)}",
            output_summary=(
                f"Evaluated {len(hypotheses)} hypothesis/hypotheses; "
                + (
                    f"top='{hypotheses[0].hypothesis_id}' (score={hypotheses[0].score:.2f})"
                    if hypotheses
                    else "none generated"
                )
            ),
            start_time=t_hyp,
            evidence_ids=tuple(
                hypotheses[0].supporting_evidence_ids[:10] if hypotheses else ()
            ),
            metadata={"strategy": strategy},
        )

        return InvestigationResult(
            incident_id=detection.incident_id,
            strategy_used=strategy,
            evidence_items=evidence_items,
            evidence_index=evidence_index,
            sources_queried=sources_queried,
            hypotheses=hypotheses,
            timeline=timeline,
            dependency_summary=dep_summary,
            untrusted_injection_warnings=injection_warnings,
            secrets_masked_count=total_secrets_masked,
            errors=errors,
        )

    def _summarize_dependencies(self, items: list[EvidenceItem]) -> dict[str, list[str]]:
        graph: dict[str, list[str]] = defaultdict(list)
        for item in items:
            if item.source == EvidenceSource.DEPENDENCIES:
                src = str(item.metadata.get("source_service", item.service))
                tgt = str(item.metadata.get("target_service", "unknown"))
                status = str(item.metadata.get("status", "unknown"))
                graph[src].append(f"{tgt} ({status})")
        return dict(graph)

    def _build_timeline(self, items: list[EvidenceItem]) -> list[TimelineEvent]:
        events: list[TimelineEvent] = []
        for item in items:
            if item.source == EvidenceSource.DEPLOYMENTS:
                status = str(item.metadata.get("status", "unknown"))
                events.append(
                    TimelineEvent(
                        timestamp=item.timestamp,
                        service=item.service,
                        event_type="deployment",
                        description=item.summary,
                        evidence_ids=(item.evidence_id,),
                        is_change_event=True,
                        is_error_event=status.lower() in {"failed", "rolled_back", "degraded"},
                    )
                )
            elif item.source == EvidenceSource.CONFIG:
                has_changes = bool(item.metadata.get("changes"))
                if has_changes:
                    events.append(
                        TimelineEvent(
                            timestamp=item.timestamp,
                            service=item.service,
                            event_type="config_change",
                            description=item.summary,
                            evidence_ids=(item.evidence_id,),
                            is_change_event=True,
                            is_error_event=False,
                        )
                    )
            elif item.source == EvidenceSource.LOGS:
                level = str(item.metadata.get("level", "")).upper()
                if level in {"WARNING", "ERROR", "CRITICAL", "FATAL"}:
                    events.append(
                        TimelineEvent(
                            timestamp=item.timestamp,
                            service=item.service,
                            event_type=f"log_{level.lower()}",
                            description=item.summary,
                            evidence_ids=(item.evidence_id,),
                            is_change_event=False,
                            is_error_event=level in {"ERROR", "CRITICAL", "FATAL"},
                        )
                    )
            elif item.source == EvidenceSource.METRICS:
                delta_ratio = item.metadata.get("delta_ratio")
                val = item.metadata.get("value")
                name = str(item.metadata.get("name", "")).lower()
                is_anom = False
                if isinstance(delta_ratio, (int, float)) and abs(delta_ratio) >= 0.5:
                    is_anom = True
                elif isinstance(val, (int, float)):
                    if ("error_rate" in name and val >= 0.02) or ("memory" in name and val >= 80) or ("cpu" in name and val >= 80) or ("pool" in name and val >= 80) or ("latency" in name and val >= 500):
                        is_anom = True
                if is_anom:
                    events.append(
                        TimelineEvent(
                            timestamp=item.timestamp,
                            service=item.service,
                            event_type="metric_anomaly",
                            description=item.summary,
                            evidence_ids=(item.evidence_id,),
                            is_change_event=False,
                            is_error_event=True,
                        )
                    )
            elif item.source == EvidenceSource.DEPENDENCIES:
                status = str(item.metadata.get("status", "")).lower()
                if status in {"degraded", "down", "unhealthy", "timeout", "error"}:
                    events.append(
                        TimelineEvent(
                            timestamp=item.timestamp,
                            service=item.service,
                            event_type="dependency_degraded",
                            description=item.summary,
                            evidence_ids=(item.evidence_id,),
                            is_change_event=False,
                            is_error_event=True,
                        )
                    )

        events.sort(key=lambda e: (e.timestamp, 0 if e.is_change_event else 1, e.service))
        return events

    def _generate_hypotheses(
        self,
        detection: DetectedIncident,
        evidence_items: list[EvidenceItem],
        use_generic_strategy: bool,
    ) -> list[Hypothesis]:
        primary_service = (
            detection.affected_services[0] if detection.affected_services else "unknown-service"
        )
        hypotheses: list[Hypothesis] = []
        idx = 1

        def add_hyp(
            title: str,
            category: FailureDomain,
            description: str,
            suspected_service: str,
            is_generic: bool = False,
        ) -> None:
            nonlocal idx
            hypotheses.append(
                Hypothesis(
                    hypothesis_id=f"HYP-{idx:02d}",
                    title=title,
                    category=category,
                    description=description,
                    suspected_service=suspected_service,
                    is_generic_fallback=is_generic,
                )
            )
            idx += 1

        config_changes = [
            e for e in evidence_items if e.source == EvidenceSource.CONFIG and e.metadata.get("changes")
        ]
        deployments = [e for e in evidence_items if e.source == EvidenceSource.DEPLOYMENTS]
        degraded_deps = [
            e
            for e in evidence_items
            if e.source == EvidenceSource.DEPENDENCIES
            and str(e.metadata.get("status", "")).lower() in {"degraded", "down", "unhealthy", "timeout", "error"}
        ]

        # 1. Configuration change hypothesis
        cfg_svc = config_changes[0].service if config_changes else primary_service
        add_hyp(
            title=f"Recent configuration change degraded {cfg_svc}",
            category=FailureDomain.CONFIGURATION,
            description=(
                "A recent configuration modification (e.g., pool size, timeout, endpoint, or feature flag) "
                "altered service behavior and triggered downstream errors."
            ),
            suspected_service=cfg_svc,
            is_generic=use_generic_strategy,
        )

        # 2. Deployment regression hypothesis
        dep_svc = deployments[0].service if deployments else primary_service
        add_hyp(
            title=f"Recent deployment introduced regression in {dep_svc}",
            category=FailureDomain.DEPLOYMENT,
            description=(
                "A recent code or container deployment introduced a bug, memory leak, or incompatible behavior."
            ),
            suspected_service=dep_svc,
            is_generic=use_generic_strategy,
        )

        # 3. Database / connection pool hypothesis
        if (
            use_generic_strategy
            or detection.primary_domain == FailureDomain.DATABASE
            or FailureDomain.DATABASE in detection.secondary_domains
            or any(re.search(r"db|pool|sql|postgres|mysql|redis", e.raw_content, re.I) for e in evidence_items)
        ):
            add_hyp(
                title=f"Database saturation or connection pool exhaustion on {primary_service}",
                category=FailureDomain.DATABASE,
                description="Database connections, locks, or slow queries saturated capacity causing timeouts and errors.",
                suspected_service=primary_service,
                is_generic=use_generic_strategy,
            )

        # 4. Compute resource exhaustion hypothesis
        if (
            use_generic_strategy
            or detection.primary_domain == FailureDomain.COMPUTE_RESOURCE
            or FailureDomain.COMPUTE_RESOURCE in detection.secondary_domains
            or any(re.search(r"memory|oom|cpu|heap|disk", e.raw_content, re.I) for e in evidence_items)
        ):
            add_hyp(
                title=f"Compute resource exhaustion (memory/CPU/disk) on {primary_service}",
                category=FailureDomain.COMPUTE_RESOURCE,
                description="Memory leak, CPU throttling, or disk saturation degraded service stability or caused crashes.",
                suspected_service=primary_service,
                is_generic=use_generic_strategy,
            )

        # 5. Dependency failure hypothesis
        dep_target = (
            str(degraded_deps[0].metadata.get("target_service", primary_service))
            if degraded_deps
            else primary_service
        )
        add_hyp(
            title=f"Upstream or downstream dependency degradation ({dep_target})",
            category=FailureDomain.DEPENDENCY,
            description="A critical dependency became slow, unavailable, or unhealthy, cascading failures to callers.",
            suspected_service=dep_target,
            is_generic=use_generic_strategy,
        )

        # 6. Network / Auth domain hypotheses when relevant
        if detection.primary_domain == FailureDomain.NETWORK or any(
            re.search(r"dns|tls|ssl|502|504|connection reset|refused", e.raw_content, re.I) for e in evidence_items
        ):
            add_hyp(
                title=f"Network connectivity or gateway failure affecting {primary_service}",
                category=FailureDomain.NETWORK,
                description="DNS, TLS, routing, or socket failures prevented reliable inter-service communication.",
                suspected_service=primary_service,
                is_generic=use_generic_strategy,
            )

        if detection.primary_domain == FailureDomain.AUTHENTICATION or any(
            re.search(r"\b401\b|\b403\b|unauthorized|jwt|token expired", e.raw_content, re.I) for e in evidence_items
        ):
            add_hyp(
                title=f"Authentication or credential failure on {primary_service}",
                category=FailureDomain.AUTHENTICATION,
                description="Expired credentials, invalid tokens, or permission changes blocked service requests.",
                suspected_service=primary_service,
                is_generic=use_generic_strategy,
            )

        # 7. Always include a generic/unknown-failure-mode hypothesis when fallback strategy is active
        if use_generic_strategy:
            add_hyp(
                title=f"Unclassified / novel behavioral anomaly in {primary_service}",
                category=FailureDomain.UNKNOWN,
                description=(
                    "Generic fallback hypothesis for novel failure classes not matching standard domains. "
                    "Correlates baseline metric drift, unusual log patterns, and state changes."
                ),
                suspected_service=primary_service,
                is_generic=True,
            )

        return hypotheses

    def _evaluate_hypothesis(
        self,
        hyp: Hypothesis,
        evidence_items: list[EvidenceItem],
        timeline: list[TimelineEvent],
    ) -> None:
        links: list[HypothesisEvidenceLink] = []
        first_error_ts = next((e.timestamp for e in timeline if e.is_error_event), None)

        cat = hyp.category
        if cat == FailureDomain.CONFIGURATION:
            cfg_changes = [
                e for e in evidence_items if e.source == EvidenceSource.CONFIG and e.metadata.get("changes")
            ]
            for e in cfg_changes:
                precedes = first_error_ts is None or e.timestamp <= first_error_ts
                weight = 0.85 if precedes else 0.4
                rationale = (
                    "Configuration changed before error onset."
                    if precedes
                    else "Configuration changed after errors began."
                )
                stance = EvidenceStance.SUPPORTING if precedes else EvidenceStance.CONTRADICTING
                links.append(
                    HypothesisEvidenceLink(
                        evidence_id=e.evidence_id, stance=stance, weight=weight, rationale=rationale
                    )
                )
            if not cfg_changes:
                # Explicitly record contradicting evidence if snapshots exist with no changes
                for e in evidence_items:
                    if e.source == EvidenceSource.CONFIG:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.45,
                                rationale="Configuration snapshot shows no recent changes.",
                            )
                        )
            # Corroborating logs/metrics matching changed config keys
            changed_keys = [
                str(chg.get("key", "")).lower()
                for e in cfg_changes
                for chg in (e.metadata.get("changes") or [])
            ]
            for e in evidence_items:
                if e.source in {EvidenceSource.LOGS, EvidenceSource.METRICS}:
                    content_low = e.raw_content.lower()
                    if any(k and any(tok in content_low for tok in re.split(r"[_\-.]", k) if len(tok) >= 3) for k in changed_keys):
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.55,
                                rationale="Telemetry references parameter affected by configuration change.",
                            )
                        )

        elif cat == FailureDomain.DEPLOYMENT:
            deps = [e for e in evidence_items if e.source == EvidenceSource.DEPLOYMENTS]
            for e in deps:
                status = str(e.metadata.get("status", "")).lower()
                precedes = first_error_ts is None or e.timestamp <= first_error_ts
                if status in {"failed", "rolled_back", "degraded"}:
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.9,
                            rationale=f"Deployment ended with status '{status}'.",
                        )
                    )
                elif precedes:
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.72,
                            rationale="Deployment occurred shortly before incident errors began.",
                        )
                    )
                else:
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.CONTRADICTING,
                            weight=0.55,
                            rationale="Deployment occurred after error onset.",
                        )
                    )
            if not deps:
                # Absence of deployment evidence weakly contradicts deployment regression;
                # attach a concrete stable metric/config item if present.
                for e in evidence_items[:2]:
                    if e.source == EvidenceSource.CONFIG and not e.metadata.get("changes"):
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.25,
                                rationale="No deployment records correlated with incident window.",
                            )
                        )
            for e in evidence_items:
                if e.source == EvidenceSource.LOGS and re.search(
                    r"oom|leak|exception|traceback|crashloop|regression|new version|v\d+\.\d+",
                    e.raw_content,
                    re.I,
                ):
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.58,
                            rationale="Error log consistent with code regression introduced by deployment.",
                        )
                    )
                elif e.source == EvidenceSource.METRICS and deps:
                    dep_ts = min(d.timestamp for d in deps)
                    dep_services = {d.service.lower() for d in deps}
                    delta_ratio = e.metadata.get("delta_ratio")
                    if (
                        e.service.lower() in dep_services
                        and e.timestamp >= dep_ts
                        and isinstance(delta_ratio, (int, float))
                        and abs(delta_ratio) >= 0.5
                    ):
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.68,
                                rationale="Metric anomaly began on the same service immediately after deployment.",
                            )
                        )

        elif cat == FailureDomain.DATABASE:
            for e in evidence_items:
                low = e.raw_content.lower()
                if e.source == EvidenceSource.METRICS and any(
                    k in low for k in ("db_conn", "pool", "query_time", "deadlock", "db_latency")
                ):
                    val = e.metadata.get("value")
                    if isinstance(val, (int, float)) and val >= 80:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.85,
                                rationale="Database metric shows severe saturation.",
                            )
                        )
                    elif isinstance(val, (int, float)) and val < 50:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.55,
                                rationale="Database metric remains well below saturation threshold.",
                            )
                        )
                elif e.source == EvidenceSource.LOGS and re.search(
                    r"pool exhausted|too many connections|db timeout|deadlock|query timeout|database connection",
                    low,
                ):
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.75,
                            rationale="Log explicitly reports database or pool exhaustion error.",
                        )
                    )
                elif e.source == EvidenceSource.DEPENDENCIES and e.metadata.get("dependency_type") == "database":
                    status = str(e.metadata.get("status", "")).lower()
                    if status == "healthy":
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.35,
                                rationale="Database dependency endpoint reports healthy status.",
                            )
                        )
                    else:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.8,
                                rationale=f"Database dependency status is '{status}'.",
                            )
                        )

        elif cat == FailureDomain.COMPUTE_RESOURCE:
            for e in evidence_items:
                low = e.raw_content.lower()
                if e.source == EvidenceSource.METRICS and any(k in low for k in ("memory", "mem_", "heap", "cpu", "disk")):
                    val = e.metadata.get("value")
                    if isinstance(val, (int, float)) and val >= 80:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.85,
                                rationale=f"Resource metric indicates high utilization ({val}).",
                            )
                        )
                    elif isinstance(val, (int, float)) and val < 60:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.45,
                                rationale=f"Resource metric remained normal ({val}).",
                            )
                        )
                elif e.source == EvidenceSource.LOGS and re.search(
                    r"oom|out of memory|memory leak|heap|cpu throttl|disk full", low
                ):
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.8,
                            rationale="Log reports compute resource exhaustion.",
                        )
                    )

        elif cat == FailureDomain.DEPENDENCY:
            for e in evidence_items:
                if e.source == EvidenceSource.DEPENDENCIES:
                    status = str(e.metadata.get("status", "")).lower()
                    if status in {"degraded", "down", "unhealthy", "timeout", "error"}:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.9,
                                rationale=f"Dependency graph reports degraded edge ({status}).",
                            )
                        )
                    elif status == "healthy":
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.CONTRADICTING,
                                weight=0.3,
                                rationale="Dependency edge reports healthy status.",
                            )
                        )

        elif cat == FailureDomain.NETWORK:
            for e in evidence_items:
                if e.source == EvidenceSource.LOGS and re.search(
                    r"dns|tls|ssl|502|504|connection reset|refused|network", e.raw_content, re.I
                ):
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.75,
                            rationale="Log matches network/gateway error signature.",
                        )
                    )

        elif cat == FailureDomain.AUTHENTICATION:
            for e in evidence_items:
                if e.source == EvidenceSource.LOGS and re.search(
                    r"\b401\b|\b403\b|unauthorized|forbidden|jwt|token expired|invalid key", e.raw_content, re.I
                ):
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.8,
                            rationale="Log matches authentication/authorization failure.",
                        )
                    )

        elif cat == FailureDomain.UNKNOWN:
            for e in evidence_items:
                if e.source == EvidenceSource.METRICS:
                    delta = e.metadata.get("delta_ratio")
                    if isinstance(delta, (int, float)) and abs(delta) >= 2.0:
                        links.append(
                            HypothesisEvidenceLink(
                                evidence_id=e.evidence_id,
                                stance=EvidenceStance.SUPPORTING,
                                weight=0.75,
                                rationale=f"Metric deviated sharply from baseline (delta_ratio={delta}).",
                            )
                        )
                elif e.source == EvidenceSource.LOGS and str(e.metadata.get("level", "")).upper() in {
                    "ERROR",
                    "CRITICAL",
                    "FATAL",
                }:
                    links.append(
                        HypothesisEvidenceLink(
                            evidence_id=e.evidence_id,
                            stance=EvidenceStance.SUPPORTING,
                            weight=0.55,
                            rationale="Error log observed during novel anomaly window.",
                        )
                    )

        # Deduplicate links by (evidence_id, stance) keeping the highest weight.
        dedup: dict[tuple[str, EvidenceStance], HypothesisEvidenceLink] = {}
        for link in links:
            key = (link.evidence_id, link.stance)
            if key not in dedup or link.weight > dedup[key].weight:
                dedup[key] = link

        hyp.evidence_links = list(dedup.values())

        # Compute hypothesis ranking score with source diversity bonus and contradiction penalty.
        sup_links = [l for l in hyp.evidence_links if l.stance == EvidenceStance.SUPPORTING]
        con_links = [l for l in hyp.evidence_links if l.stance == EvidenceStance.CONTRADICTING]

        sup_score = sum(l.weight for l in sup_links)
        con_penalty = sum(l.weight for l in con_links) * 0.7

        idx = {e.evidence_id: e for e in evidence_items}
        distinct_sources = {idx[l.evidence_id].source for l in sup_links if l.evidence_id in idx}
        diversity_bonus = min(0.9, max(0, len(distinct_sources) - 1) * 0.3)

        hyp.score = round(max(0.0, sup_score + diversity_bonus - con_penalty), 3)
