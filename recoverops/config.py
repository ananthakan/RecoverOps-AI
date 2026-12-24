"""Configuration defaults and detection thresholds for RecoverOps-AI."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class DetectionThresholds:
    """Thresholds used by the DetectionAgent to identify anomalies."""

    error_rate_warning: float = 0.02      # 2%
    error_rate_high: float = 0.05         # 5%
    error_rate_critical: float = 0.15     # 15%

    latency_p95_warning_ms: float = 500.0
    latency_p95_high_ms: float = 1000.0
    latency_p95_critical_ms: float = 2500.0

    cpu_warning_pct: float = 80.0
    cpu_critical_pct: float = 95.0

    memory_warning_pct: float = 80.0
    memory_critical_pct: float = 92.0

    db_conn_util_warning_pct: float = 80.0
    db_conn_util_critical_pct: float = 95.0

    disk_warning_pct: float = 85.0
    disk_critical_pct: float = 95.0

    z_score_anomaly: float = 3.0
    log_error_burst_count: int = 3
    domain_confidence_unknown_threshold: float = 0.45


@dataclass(frozen=True)
class SafetyConfig:
    """Immutable safety guardrails enforced across all agents and tools."""

    read_only_mode: bool = True
    allow_remediation_execution: bool = False
    mask_secrets: bool = True
    treat_external_text_as_untrusted: bool = True
    require_evidence_citations: bool = True
    max_evidence_per_source: int = 200


@dataclass(frozen=True)
class RecoverOpsConfig:
    """Top-level configuration container for the RecoverOpsPipeline."""

    thresholds: DetectionThresholds = field(default_factory=DetectionThresholds)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    deployment_correlation_window_minutes: int = 90
    config_correlation_window_minutes: int = 120
