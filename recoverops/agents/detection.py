"""Detection Agent: detects abnormal incidents, classifies failure domains, assigns severity."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime

from recoverops.agents.base import BaseAgent
from recoverops.exceptions import AgentError
from recoverops.models.common import EvidenceSource, FailureDomain, Severity, StepStatus
from recoverops.models.incidents import DetectedIncident, IncidentSignal, TelemetryBundle

# Keyword patterns used to classify failure domains from sanitized log/incident text.
_DOMAIN_KEYWORDS: dict[FailureDomain, re.Pattern[str]] = {
    FailureDomain.DATABASE: re.compile(
        r"\b(?:postgres|mysql|mongo|redis|sql|database|db[_\s]?pool|connection\s+pool|deadlock|query\s+timeout|too\s+many\s+connections|pool\s+exhausted|db\s+timeout)\b",
        re.IGNORECASE,
    ),
    FailureDomain.COMPUTE_RESOURCE: re.compile(
        r"\b(?:oom|oomkill(?:ed)?|out\s+of\s+memory|memory\s+leak|heap|cpu\s+throttl(?:e|ing)|disk\s+full|no\s+space\s+left|fd\s+exhausted|file\s+descriptors?)\b",
        re.IGNORECASE,
    ),
    FailureDomain.DEPLOYMENT: re.compile(
        r"\b(?:deploy(?:ment)?|rollout|release|canary|image\s+pull|crashloopbackoff|regression|bad\s+commit|version\s+bump)\b",
        re.IGNORECASE,
    ),
    FailureDomain.CONFIGURATION: re.compile(
        r"\b(?:config(?:uration)?|env\s+var|feature\s+flag|misconfig|invalid\s+setting|pool[_\s]?size|max[_\s]?connections|yaml|toml|property\s+mismatch)\b",
        re.IGNORECASE,
    ),
    FailureDomain.NETWORK: re.compile(
        r"\b(?:dns|tls|ssl|certificate\s+expired|packet\s+loss|socket|connection\s+reset|connection\s+refused|econnreset|etimedout|502|504|bad\s+gateway|network\s+unreachable)\b",
        re.IGNORECASE,
    ),
    FailureDomain.AUTHENTICATION: re.compile(
        r"\b(?:401|403|unauthorized|forbidden|auth(?:entication|orization)?\s+fail|invalid\s+token|jwt\s+expired|signature\s+mismatch|access\s+denied)\b",
        re.IGNORECASE,
    ),
    FailureDomain.DEPENDENCY: re.compile(
        r"\b(?:upstream|downstream|third[- ]party|external\s+api|circuit\s+breaker|dependency\s+fail|service\s+unavailable|stripe|twilio|webhook)\b",
        re.IGNORECASE,
    ),
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.P3_LOW: 1,
    Severity.P2_MEDIUM: 2,
    Severity.P1_HIGH: 3,
    Severity.P0_CRITICAL: 4,
}


class DetectionAgent(BaseAgent):
    """Detects abnormal telemetry, classifies failure domain, and assigns severity."""

    agent_name = "DetectionAgent"

    def detect(self, bundle: TelemetryBundle) -> DetectedIncident:
        """Analyze a read-only TelemetryBundle and return a DetectedIncident."""
        t0 = self._start_timer()
        try:
            security_flags: list[str] = []
            masked_title = self.masker.mask_text(bundle.title)
            masked_desc = self.masker.mask_text(bundle.description)
            if masked_title.masked_count or masked_desc.masked_count:
                security_flags.append(
                    f"masked_secrets_in_report:{masked_title.masked_count + masked_desc.masked_count}"
                )

            sanitized_title = self.untrusted_guard.sanitize(masked_title.text)
            sanitized_desc = self.untrusted_guard.sanitize(masked_desc.text)
            if sanitized_title.injection_detected or sanitized_desc.injection_detected:
                rules = sorted(
                    set(sanitized_title.matched_rules + sanitized_desc.matched_rules)
                )
                security_flags.append(f"untrusted_injection_flagged:{','.join(rules)}")

            signals: list[IncidentSignal] = []
            self._detect_metric_signals(bundle, signals)
            self._detect_log_signals(bundle, signals)
            self._detect_deployment_signals(bundle, signals)
            self._detect_config_signals(bundle, signals)
            self._detect_dependency_signals(bundle, signals)

            is_anomalous = self._is_anomalous(signals)
            affected_services = self._resolve_affected_services(bundle, signals)
            primary_domain, secondary_domains, domain_confidence = self._classify_domains(
                signals, is_anomalous
            )
            severity = self._assign_severity(signals, affected_services, bundle, is_anomalous)

            if is_anomalous:
                summary = (
                    f"Detected {severity.value} incident in domain '{primary_domain.value}' "
                    f"(confidence={domain_confidence:.2f}) affecting {', '.join(affected_services) or 'unknown service'} "
                    f"with {len(signals)} abnormal signal(s)."
                )
            else:
                summary = (
                    f"No abnormal incident detected across {len(bundle.metrics)} metric(s) "
                    f"and {len(bundle.logs)} log(s); system appears healthy."
                )

            result = DetectedIncident(
                incident_id=bundle.incident_id,
                is_anomalous=is_anomalous,
                title=sanitized_title.text,
                sanitized_description=sanitized_desc.text,
                affected_services=affected_services,
                primary_domain=primary_domain,
                secondary_domains=secondary_domains,
                domain_confidence=domain_confidence,
                severity=severity,
                signals=signals,
                detected_at=bundle.reported_at,
                summary=summary,
                security_flags=security_flags,
            )

            self._log_step(
                action="detect_incident",
                input_summary=(
                    f"incident_id={bundle.incident_id}, logs={len(bundle.logs)}, "
                    f"metrics={len(bundle.metrics)}, deployments={len(bundle.deployments)}, "
                    f"configs={len(bundle.configs)}, dependencies={len(bundle.dependencies)}"
                ),
                output_summary=summary,
                start_time=t0,
                status=StepStatus.WARNING if security_flags else StepStatus.SUCCESS,
                warnings=tuple(security_flags),
                metadata={
                    "is_anomalous": is_anomalous,
                    "primary_domain": primary_domain.value,
                    "domain_confidence": domain_confidence,
                    "severity": severity.value,
                    "signal_count": len(signals),
                },
            )
            return result
        except Exception as exc:
            self._log_step(
                action="detect_incident",
                input_summary=f"incident_id={bundle.incident_id}",
                output_summary=f"Detection failed: {exc}",
                start_time=t0,
                status=StepStatus.ERROR,
            )
            raise AgentError(f"DetectionAgent failed for {bundle.incident_id}: {exc}") from exc

    def _next_sig_id(self, signals: list[IncidentSignal]) -> str:
        return f"SIG-{len(signals) + 1:03d}"

    def _detect_metric_signals(
        self, bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> None:
        th = self.config.thresholds
        for pt in bundle.metrics:
            name_low = pt.name.lower()

            # Error rate (accepts ratio 0..1 or percent 0..100)
            if "error_rate" in name_low or "error_ratio" in name_low:
                rate = pt.value / 100.0 if pt.unit == "%" or pt.value > 1.0 else pt.value
                sev = self._threshold_severity(
                    rate,
                    th.error_rate_warning,
                    th.error_rate_high,
                    th.error_rate_critical,
                )
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="error_rate_spike",
                            description=f"Elevated error rate on {pt.service}: {rate:.2%}",
                            observed_value=round(rate, 4),
                            threshold_value=th.error_rate_warning,
                            domain_hint=FailureDomain.UNKNOWN,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            # Latency p95 / p99
            if "latency" in name_low:
                sev = self._threshold_severity(
                    pt.value,
                    th.latency_p95_warning_ms,
                    th.latency_p95_high_ms,
                    th.latency_p95_critical_ms,
                )
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="latency_spike",
                            description=f"High latency on {pt.service} ({pt.name}={pt.value}{pt.unit})",
                            observed_value=pt.value,
                            threshold_value=th.latency_p95_warning_ms,
                            domain_hint=FailureDomain.UNKNOWN,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            # Database connection pool utilization
            if "db_conn" in name_low or "pool_util" in name_low or "connection_pool" in name_low:
                sev = self._threshold_severity(
                    pt.value,
                    th.db_conn_util_warning_pct,
                    90.0,
                    th.db_conn_util_critical_pct,
                )
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="db_pool_saturation",
                            description=f"DB connection pool saturation on {pt.service}: {pt.value}{pt.unit}",
                            observed_value=pt.value,
                            threshold_value=th.db_conn_util_warning_pct,
                            domain_hint=FailureDomain.DATABASE,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            # Memory / CPU / Disk
            if "memory" in name_low or "mem_" in name_low or "heap" in name_low:
                sev = self._threshold_severity(pt.value, th.memory_warning_pct, 88.0, th.memory_critical_pct)
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="memory_saturation",
                            description=f"High memory usage on {pt.service}: {pt.value}{pt.unit}",
                            observed_value=pt.value,
                            threshold_value=th.memory_warning_pct,
                            domain_hint=FailureDomain.COMPUTE_RESOURCE,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            if "cpu" in name_low:
                sev = self._threshold_severity(pt.value, th.cpu_warning_pct, 90.0, th.cpu_critical_pct)
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="cpu_saturation",
                            description=f"High CPU usage on {pt.service}: {pt.value}{pt.unit}",
                            observed_value=pt.value,
                            threshold_value=th.cpu_warning_pct,
                            domain_hint=FailureDomain.COMPUTE_RESOURCE,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            if "disk" in name_low:
                sev = self._threshold_severity(pt.value, th.disk_warning_pct, 90.0, th.disk_critical_pct)
                if sev is not None:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="disk_saturation",
                            description=f"High disk usage on {pt.service}: {pt.value}{pt.unit}",
                            observed_value=pt.value,
                            threshold_value=th.disk_warning_pct,
                            domain_hint=FailureDomain.COMPUTE_RESOURCE,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )
                continue

            # Generic baseline deviation detector (captures novel / unknown metric anomalies!)
            if pt.baseline is not None and pt.baseline > 0:
                ratio = pt.value / pt.baseline
                if ratio >= th.z_score_anomaly or ratio <= (1.0 / th.z_score_anomaly):
                    sev = Severity.P1_HIGH if ratio >= 5.0 or ratio <= 0.2 else Severity.P2_MEDIUM
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=pt.service,
                            source=EvidenceSource.METRICS,
                            signal_type="generic_metric_deviation",
                            description=(
                                f"Anomalous metric deviation on {pt.service}: {pt.name}={pt.value}{pt.unit} "
                                f"vs baseline {pt.baseline}{pt.unit} ({ratio:.2f}x)"
                            ),
                            observed_value=pt.value,
                            threshold_value=round(pt.baseline * th.z_score_anomaly, 3),
                            domain_hint=FailureDomain.UNKNOWN,
                            severity_hint=sev,
                            timestamp=pt.timestamp,
                        )
                    )

    def _detect_log_signals(
        self, bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> None:
        errors_by_service: dict[str, list[tuple[datetime, str, str]]] = defaultdict(list)
        for entry in bundle.logs:
            level = entry.level.upper()
            if level in {"ERROR", "CRITICAL", "FATAL"}:
                safe_msg = self.untrusted_guard.sanitize(self.masker.mask_text(entry.message).text).text
                errors_by_service[entry.service].append((entry.timestamp, level, safe_msg))

        for service, entries in errors_by_service.items():
            # Domain hints from sanitized error messages
            domain_hits: Counter[FailureDomain] = Counter()
            has_critical = False
            for _, level, msg in entries:
                if level in {"CRITICAL", "FATAL"}:
                    has_critical = True
                for dom, pattern in _DOMAIN_KEYWORDS.items():
                    if pattern.search(msg):
                        domain_hits[dom] += 1

            sev = (
                Severity.P1_HIGH
                if has_critical or len(entries) >= self.config.thresholds.log_error_burst_count * 2
                else Severity.P2_MEDIUM
                if len(entries) >= self.config.thresholds.log_error_burst_count
                else Severity.P3_LOW
            )

            top_domain = domain_hits.most_common(1)[0][0] if domain_hits else FailureDomain.UNKNOWN
            signals.append(
                IncidentSignal(
                    signal_id=self._next_sig_id(signals),
                    service=service,
                    source=EvidenceSource.LOGS,
                    signal_type="log_error_burst" if len(entries) >= self.config.thresholds.log_error_burst_count else "log_error_detected",
                    description=f"{len(entries)} ERROR/CRITICAL log(s) observed in {service}.",
                    observed_value=float(len(entries)),
                    threshold_value=float(self.config.thresholds.log_error_burst_count),
                    domain_hint=top_domain,
                    severity_hint=sev,
                    timestamp=min(ts for ts, _, _ in entries),
                )
            )

            # Emit specific secondary domain signals when keywords appear strongly in logs.
            for dom, count in domain_hits.items():
                if count >= 1:
                    signals.append(
                        IncidentSignal(
                            signal_id=self._next_sig_id(signals),
                            service=service,
                            source=EvidenceSource.LOGS,
                            signal_type=f"log_keyword_{dom.value}",
                            description=f"Detected {count} log indicator(s) matching '{dom.value}' domain in {service}.",
                            observed_value=float(count),
                            domain_hint=dom,
                            severity_hint=sev if dom == top_domain else Severity.P3_LOW,
                            timestamp=min(ts for ts, _, _ in entries),
                        )
                    )

    def _detect_deployment_signals(
        self, bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> None:
        window_s = self.config.deployment_correlation_window_minutes * 60
        for dep in bundle.deployments:
            delta_s = (bundle.reported_at - dep.timestamp).total_seconds()
            is_failed = dep.status.lower() in {"failed", "rolled_back", "degraded"}
            if is_failed or (0 <= delta_s <= window_s):
                sev = Severity.P1_HIGH if is_failed else Severity.P3_LOW
                signals.append(
                    IncidentSignal(
                        signal_id=self._next_sig_id(signals),
                        service=dep.service,
                        source=EvidenceSource.DEPLOYMENTS,
                        signal_type="failed_deployment" if is_failed else "recent_deployment",
                        description=(
                            f"Deployment {dep.deployment_id} on {dep.service} "
                            f"({dep.previous_version or 'none'} -> {dep.version}, status={dep.status})."
                        ),
                        domain_hint=FailureDomain.DEPLOYMENT,
                        severity_hint=sev,
                        timestamp=dep.timestamp,
                    )
                )

    def _detect_config_signals(
        self, bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> None:
        window_s = self.config.config_correlation_window_minutes * 60
        for cfg in bundle.configs:
            if not cfg.changes:
                continue
            delta_s = (bundle.reported_at - cfg.timestamp).total_seconds()
            if 0 <= delta_s <= window_s:
                keys = ", ".join(c.key for c in cfg.changes[:3])
                signals.append(
                    IncidentSignal(
                        signal_id=self._next_sig_id(signals),
                        service=cfg.service,
                        source=EvidenceSource.CONFIG,
                        signal_type="recent_config_change",
                        description=f"Configuration changed on {cfg.service} ({cfg.config_id}): {keys}",
                        domain_hint=FailureDomain.CONFIGURATION,
                        severity_hint=Severity.P3_LOW,
                        timestamp=cfg.timestamp,
                    )
                )

    def _detect_dependency_signals(
        self, bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> None:
        for edge in bundle.dependencies:
            if edge.status.lower() in {"degraded", "down", "unhealthy", "timeout", "error"}:
                sev = Severity.P1_HIGH if edge.critical else Severity.P2_MEDIUM
                signals.append(
                    IncidentSignal(
                        signal_id=self._next_sig_id(signals),
                        service=edge.source_service,
                        source=EvidenceSource.DEPENDENCIES,
                        signal_type="degraded_dependency",
                        description=(
                            f"Dependency {edge.source_service} -> {edge.target_service} "
                            f"is {edge.status} (critical={edge.critical})."
                        ),
                        domain_hint=FailureDomain.DEPENDENCY,
                        severity_hint=sev,
                        timestamp=bundle.reported_at,
                    )
                )

    @staticmethod
    def _threshold_severity(
        value: float, warning: float, high: float, critical: float
    ) -> Severity | None:
        if value >= critical:
            return Severity.P0_CRITICAL
        if value >= high:
            return Severity.P1_HIGH
        if value >= warning:
            return Severity.P2_MEDIUM
        return None

    @staticmethod
    def _is_anomalous(signals: list[IncidentSignal]) -> bool:
        # Routine recent deployments/config changes alone do NOT constitute an incident.
        abnormal_types_excluded = {"recent_deployment", "recent_config_change"}
        return any(s.signal_type not in abnormal_types_excluded for s in signals)

    @staticmethod
    def _resolve_affected_services(
        bundle: TelemetryBundle, signals: list[IncidentSignal]
    ) -> list[str]:
        services = set(bundle.affected_services)
        for sig in signals:
            if sig.signal_type not in {"recent_deployment", "recent_config_change"}:
                services.add(sig.service)
        return sorted(services)

    def _classify_domains(
        self, signals: list[IncidentSignal], is_anomalous: bool
    ) -> tuple[FailureDomain, list[FailureDomain], float]:
        if not is_anomalous:
            return FailureDomain.UNKNOWN, [], 0.0

        weights: dict[FailureDomain, float] = defaultdict(float)
        for sig in signals:
            if sig.domain_hint == FailureDomain.UNKNOWN:
                continue
            # Give higher weight to abnormal evidence than routine change context.
            w = 1.0
            if sig.signal_type in {"recent_deployment", "recent_config_change"}:
                w = 0.7
            elif sig.source == EvidenceSource.METRICS:
                w = 2.0
            elif sig.source == EvidenceSource.DEPENDENCIES:
                w = 1.8
            elif sig.signal_type.startswith("log_keyword_"):
                w = 1.1 + min(1.0, (sig.observed_value or 1.0) * 0.2)
            elif sig.signal_type == "log_error_burst":
                w = 1.2
            weights[sig.domain_hint] += w

        if not weights:
            return FailureDomain.UNKNOWN, [], 0.15

        ranked = sorted(weights.items(), key=lambda item: item[1], reverse=True)
        total = sum(w for _, w in ranked)
        top_domain, top_weight = ranked[0]
        confidence = round(min(0.95, top_weight / max(total, 1.0)), 3)

        if confidence < self.config.thresholds.domain_confidence_unknown_threshold:
            return (
                FailureDomain.UNKNOWN,
                [dom for dom, _ in ranked[:3]],
                confidence,
            )

        secondary = [dom for dom, _ in ranked[1:4]]
        return top_domain, secondary, confidence

    @staticmethod
    def _assign_severity(
        signals: list[IncidentSignal],
        affected_services: list[str],
        bundle: TelemetryBundle,
        is_anomalous: bool,
    ) -> Severity:
        if not is_anomalous:
            return Severity.INFO

        max_rank = max(_SEVERITY_RANK[s.severity_hint] for s in signals)

        # Escalate severity when multiple services or critical dependencies are impacted.
        critical_dep_impacted = any(
            edge.critical and edge.status.lower() in {"down", "unhealthy", "degraded"}
            for edge in bundle.dependencies
        )
        if len(affected_services) >= 3 and max_rank < _SEVERITY_RANK[Severity.P0_CRITICAL]:
            max_rank += 1
        elif critical_dep_impacted and max_rank < _SEVERITY_RANK[Severity.P1_HIGH]:
            max_rank = _SEVERITY_RANK[Severity.P1_HIGH]

        for sev, rank in _SEVERITY_RANK.items():
            if rank == max_rank:
                return sev
        return Severity.P2_MEDIUM
