"""Telemetry and evidence models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from recoverops.models.common import EvidenceSource


class LogEntry(BaseModel):
    """A single structured or semi-structured log entry."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    service: str
    level: str = Field(description="DEBUG, INFO, WARNING, ERROR, CRITICAL")
    message: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class MetricPoint(BaseModel):
    """A single time-series metric sample."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    service: str
    name: str
    value: float
    unit: str = ""
    baseline: float | None = None
    tags: dict[str, str] = Field(default_factory=dict)


class DeploymentRecord(BaseModel):
    """Read-only record of a software or infrastructure deployment."""

    model_config = ConfigDict(frozen=True)

    deployment_id: str
    timestamp: datetime
    service: str
    version: str
    previous_version: str | None = None
    deployer: str = "unknown"
    status: str = "succeeded"
    summary: str = ""
    changed_files: list[str] = Field(default_factory=list)


class ConfigChange(BaseModel):
    """A single configuration key difference."""

    model_config = ConfigDict(frozen=True)

    key: str
    old_value: str | None = None
    new_value: str | None = None


class ConfigSnapshot(BaseModel):
    """Read-only configuration snapshot or diff for a service."""

    model_config = ConfigDict(frozen=True)

    config_id: str
    timestamp: datetime
    service: str
    environment: str = "production"
    values: dict[str, str] = Field(default_factory=dict)
    changes: list[ConfigChange] = Field(default_factory=list)
    notes: str = ""


class DependencyEdge(BaseModel):
    """Directed dependency relationship (source depends on target)."""

    model_config = ConfigDict(frozen=True)

    source_service: str
    target_service: str
    dependency_type: str = Field(default="rpc", description="rpc, http, database, cache, queue, external")
    critical: bool = True
    status: str = "healthy"
    notes: str = ""


class EvidenceItem(BaseModel):
    """Immutable, masked, untrusted-data-flagged evidence item with a stable ID."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str = Field(pattern=r"^EV-[A-Z]+-\d{4}$")
    source: EvidenceSource
    timestamp: datetime
    service: str
    summary: str
    raw_content: str
    untrusted_data: bool = True
    injection_detected: bool = False
    secrets_masked: bool = False
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = Field(default_factory=dict)
