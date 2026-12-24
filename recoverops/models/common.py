"""Shared enums and audit trail models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    """Incident severity levels."""

    P0_CRITICAL = "P0_CRITICAL"
    P1_HIGH = "P1_HIGH"
    P2_MEDIUM = "P2_MEDIUM"
    P3_LOW = "P3_LOW"
    INFO = "INFO"


class FailureDomain(str, Enum):
    """Failure domains classified by the DetectionAgent."""

    DATABASE = "database"
    DEPLOYMENT = "deployment"
    CONFIGURATION = "configuration"
    NETWORK = "network"
    COMPUTE_RESOURCE = "compute_resource"
    AUTHENTICATION = "authentication"
    DEPENDENCY = "dependency"
    UNKNOWN = "unknown"


class EvidenceSource(str, Enum):
    """Read-only telemetry sources."""

    LOGS = "logs"
    METRICS = "metrics"
    DEPLOYMENTS = "deployments"
    CONFIG = "config"
    DEPENDENCIES = "dependencies"
    INCIDENT_REPORT = "incident_report"


class EvidenceStance(str, Enum):
    """Whether an evidence item supports or contradicts a hypothesis."""

    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"
    NEUTRAL = "neutral"


class RiskLevel(str, Enum):
    """Risk rating for a recommended remediation action."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class StepStatus(str, Enum):
    """Outcome status of an investigation/audit step."""

    SUCCESS = "success"
    WARNING = "warning"
    ERROR = "error"
    SKIPPED = "skipped"


class AuditStep(BaseModel):
    """Immutable record of a single agent/tool action during an investigation."""

    model_config = ConfigDict(frozen=True)

    step_index: int = Field(ge=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_name: str
    action: str
    tool_name: str | None = None
    read_only: bool = True
    input_summary: str
    output_summary: str
    evidence_ids: tuple[str, ...] = ()
    status: StepStatus = StepStatus.SUCCESS
    duration_ms: float = Field(ge=0.0, default=0.0)
    warnings: tuple[str, ...] = ()
    metadata: dict[str, Any] = Field(default_factory=dict)


class ValidationStep(BaseModel):
    """A verification check an operator should perform after applying a change."""

    step: int = Field(ge=1)
    check: str
    expected_outcome: str
    signal_to_monitor: str


class RollbackStep(BaseModel):
    """A concrete step to safely undo a recommended change if validation fails."""

    step: int = Field(ge=1)
    trigger_condition: str
    action: str
    verification: str
