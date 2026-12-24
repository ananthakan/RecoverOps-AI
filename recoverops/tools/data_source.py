"""Read-only telemetry data source abstractions and implementations."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import ValidationError

from recoverops.exceptions import DataSourceError, ReadOnlyViolationError
from recoverops.models.evidence import (
    ConfigSnapshot,
    DependencyEdge,
    DeploymentRecord,
    LogEntry,
    MetricPoint,
)
from recoverops.models.incidents import TelemetryBundle


class ReadOnlyTelemetrySource(ABC):
    """Abstract read-only interface for accessing incident telemetry."""

    @abstractmethod
    def get_bundle(self) -> TelemetryBundle:
        """Return a read-only copy of the telemetry bundle."""

    @abstractmethod
    def get_logs(self, services: list[str] | None = None) -> list[LogEntry]:
        """Return log entries optionally filtered by service."""

    @abstractmethod
    def get_metrics(self, services: list[str] | None = None) -> list[MetricPoint]:
        """Return metric points optionally filtered by service."""

    @abstractmethod
    def get_deployments(self, services: list[str] | None = None) -> list[DeploymentRecord]:
        """Return deployment records optionally filtered by service."""

    @abstractmethod
    def get_configs(self, services: list[str] | None = None) -> list[ConfigSnapshot]:
        """Return configuration snapshots optionally filtered by service."""

    @abstractmethod
    def get_dependencies(self, services: list[str] | None = None) -> list[DependencyEdge]:
        """Return dependency edges optionally touching any given service."""

    def save(self, *args: object, **kwargs: object) -> None:
        """Explicitly blocked to guarantee read-only semantics."""
        raise ReadOnlyViolationError("Telemetry sources are strictly READ-ONLY.")


class InMemoryTelemetrySource(ReadOnlyTelemetrySource):
    """Defensive-copy in-memory telemetry source backed by a TelemetryBundle."""

    def __init__(self, bundle: TelemetryBundle) -> None:
        # Store an isolated deep copy so callers cannot mutate backing state.
        self._bundle = bundle.model_copy(deep=True)

    @staticmethod
    def _matches(service: str, services: list[str] | None) -> bool:
        if not services:
            return True
        allowed = {s.lower() for s in services}
        return service.lower() in allowed

    def get_bundle(self) -> TelemetryBundle:
        return self._bundle.model_copy(deep=True)

    def get_logs(self, services: list[str] | None = None) -> list[LogEntry]:
        return [
            entry.model_copy(deep=True)
            for entry in self._bundle.logs
            if self._matches(entry.service, services)
        ]

    def get_metrics(self, services: list[str] | None = None) -> list[MetricPoint]:
        return [
            point.model_copy(deep=True)
            for point in self._bundle.metrics
            if self._matches(point.service, services)
        ]

    def get_deployments(self, services: list[str] | None = None) -> list[DeploymentRecord]:
        return [
            dep.model_copy(deep=True)
            for dep in self._bundle.deployments
            if self._matches(dep.service, services)
        ]

    def get_configs(self, services: list[str] | None = None) -> list[ConfigSnapshot]:
        return [
            cfg.model_copy(deep=True)
            for cfg in self._bundle.configs
            if self._matches(cfg.service, services)
        ]

    def get_dependencies(self, services: list[str] | None = None) -> list[DependencyEdge]:
        if not services:
            return [edge.model_copy(deep=True) for edge in self._bundle.dependencies]
        allowed = {s.lower() for s in services}
        return [
            edge.model_copy(deep=True)
            for edge in self._bundle.dependencies
            if edge.source_service.lower() in allowed or edge.target_service.lower() in allowed
        ]


class JsonFileTelemetrySource(InMemoryTelemetrySource):
    """Loads a TelemetryBundle from a local JSON file opened strictly in read-only mode ('r')."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if not self.path.exists():
            raise DataSourceError(f"Telemetry file not found: {self.path}")
        if not self.path.is_file():
            raise DataSourceError(f"Telemetry path is not a file: {self.path}")

        try:
            with self.path.open(mode="r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise DataSourceError(f"Failed to read telemetry JSON '{self.path}': {exc}") from exc

        try:
            bundle = TelemetryBundle.model_validate(payload)
        except ValidationError as exc:
            raise DataSourceError(
                f"Invalid telemetry schema in '{self.path}': {exc}"
            ) from exc

        super().__init__(bundle)
