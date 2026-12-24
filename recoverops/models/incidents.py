"""Incident detection, timeline, and hypothesis models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from recoverops.models.common import (
    EvidenceSource,
    EvidenceStance,
    FailureDomain,
    Severity,
)
from recoverops.models.evidence import (
    ConfigSnapshot,
    DependencyEdge,
    DeploymentRecord,
    EvidenceItem,
    LogEntry,
    MetricPoint,
)


class TelemetryBundle(BaseModel):
    """Complete read-only telemetry snapshot for an incident window."""

    incident_id: str
    title: str = "Unnamed incident"
    description: str = ""
    environment: str = "production"
    reported_at: datetime
    affected_services: list[str] = Field(default_factory=list)
    logs: list[LogEntry] = Field(default_factory=list)
    metrics: list[MetricPoint] = Field(default_factory=list)
    deployments: list[DeploymentRecord] = Field(default_factory=list)
    configs: list[ConfigSnapshot] = Field(default_factory=list)
    dependencies: list[DependencyEdge] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentSignal(BaseModel):
    """An individual abnormal signal spotted during detection."""

    model_config = ConfigDict(frozen=True)

    signal_id: str
    service: str
    source: EvidenceSource
    signal_type: str
    description: str
    observed_value: float | None = None
    threshold_value: float | None = None
    domain_hint: FailureDomain = FailureDomain.UNKNOWN
    severity_hint: Severity = Severity.INFO
    timestamp: datetime


class DetectedIncident(BaseModel):
    """Output of the DetectionAgent."""

    incident_id: str
    is_anomalous: bool
    title: str
    sanitized_description: str
    affected_services: list[str] = Field(default_factory=list)
    primary_domain: FailureDomain = FailureDomain.UNKNOWN
    secondary_domains: list[FailureDomain] = Field(default_factory=list)
    domain_confidence: float = Field(ge=0.0, le=1.0, default=0.0)
    severity: Severity = Severity.INFO
    signals: list[IncidentSignal] = Field(default_factory=list)
    detected_at: datetime
    summary: str
    security_flags: list[str] = Field(default_factory=list)


class TimelineEvent(BaseModel):
    """Chronological event reconstructed by the InvestigationAgent."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    service: str
    event_type: str
    description: str
    evidence_ids: tuple[str, ...] = ()
    is_change_event: bool = False
    is_error_event: bool = False


class HypothesisEvidenceLink(BaseModel):
    """Link tying an evidence item to a hypothesis as supporting or contradicting."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    stance: EvidenceStance
    weight: float = Field(ge=0.0, le=1.0)
    rationale: str


class Hypothesis(BaseModel):
    """A candidate root-cause hypothesis evaluated during investigation."""

    hypothesis_id: str
    title: str
    category: FailureDomain
    description: str
    suspected_service: str
    is_generic_fallback: bool = False
    evidence_links: list[HypothesisEvidenceLink] = Field(default_factory=list)
    score: float = Field(default=0.0)

    @property
    def supporting_evidence_ids(self) -> list[str]:
        return [link.evidence_id for link in self.evidence_links if link.stance == EvidenceStance.SUPPORTING]

    @property
    def contradicting_evidence_ids(self) -> list[str]:
        return [link.evidence_id for link in self.evidence_links if link.stance == EvidenceStance.CONTRADICTING]


class InvestigationResult(BaseModel):
    """Output of the InvestigationAgent."""

    incident_id: str
    strategy_used: str = Field(description="'domain_targeted' or 'generic_fallback'")
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    evidence_index: dict[str, EvidenceItem] = Field(default_factory=dict)
    sources_queried: list[EvidenceSource] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    dependency_summary: dict[str, list[str]] = Field(default_factory=dict)
    untrusted_injection_warnings: list[str] = Field(default_factory=list)
    secrets_masked_count: int = 0
    errors: list[str] = Field(default_factory=list)
