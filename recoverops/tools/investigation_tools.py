"""Concrete read-only investigation tools for all five telemetry domains."""

from __future__ import annotations

import json
from typing import Any

from recoverops.models.common import EvidenceSource
from recoverops.models.evidence import EvidenceItem
from recoverops.security.masking import SecretMasker
from recoverops.security.untrusted import UntrustedDataGuard
from recoverops.tools.base import ReadOnlyTool, ToolResult
from recoverops.tools.data_source import ReadOnlyTelemetrySource


class _BaseTelemetryReaderTool(ReadOnlyTool):
    """Shared masking, untrusted-data sanitization, and evidence-ID minting logic."""

    id_prefix: str = "GEN"

    def __init__(
        self,
        data_source: ReadOnlyTelemetrySource,
        masker: SecretMasker | None = None,
        untrusted_guard: UntrustedDataGuard | None = None,
        max_items: int = 200,
    ) -> None:
        super().__init__()
        self._data_source = data_source
        self._masker = masker or SecretMasker()
        self._guard = untrusted_guard or UntrustedDataGuard()
        self._max_items = max_items

    def _build_evidence(
        self,
        *,
        index: int,
        timestamp: Any,
        service: str,
        summary: str,
        raw_text: str,
        tags: tuple[str, ...] = (),
        metadata: dict[str, Any] | None = None,
    ) -> tuple[EvidenceItem, int, list[str]]:
        masked_summary = self._masker.mask_text(summary)
        masked_raw = self._masker.mask_text(raw_text)
        masked_meta, meta_secret_count = self._masker.mask_mapping(metadata or {})

        sanitized_summary = self._guard.sanitize(masked_summary.text)
        sanitized_raw = self._guard.sanitize(masked_raw.text)

        secret_count = masked_summary.masked_count + masked_raw.masked_count + meta_secret_count
        injection_detected = sanitized_summary.injection_detected or sanitized_raw.injection_detected
        injection_warnings: list[str] = []
        if injection_detected:
            rules = sorted(set(sanitized_summary.matched_rules + sanitized_raw.matched_rules))
            injection_warnings.append(
                f"EV-{self.id_prefix}-{index:04d} ({service}): untrusted prompt-injection pattern(s) flagged: {', '.join(rules)}"
            )

        evidence_id = f"EV-{self.id_prefix}-{index:04d}"
        item = EvidenceItem(
            evidence_id=evidence_id,
            source=self.source,
            timestamp=timestamp,
            service=service,
            summary=sanitized_summary.text,
            raw_content=sanitized_raw.text,
            untrusted_data=True,
            injection_detected=injection_detected,
            secrets_masked=secret_count > 0,
            tags=tags,
            metadata=masked_meta,
        )
        return item, secret_count, injection_warnings


class LogReaderTool(_BaseTelemetryReaderTool):
    """Read-only tool for inspecting application and infrastructure logs."""

    tool_name = "log_reader"
    source = EvidenceSource.LOGS
    id_prefix = "LOG"

    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        self.assert_read_only_action(str(kwargs.get("action", "read_logs")))
        entries = self._data_source.get_logs(services=services)[: self._max_items]
        items: list[EvidenceItem] = []
        warnings: list[str] = []
        injection_warnings: list[str] = []
        total_masked = 0

        for idx, entry in enumerate(entries, start=1):
            level = entry.level.upper()
            attrs_json = json.dumps(entry.attributes, sort_keys=True, default=str) if entry.attributes else "{}"
            raw_text = f"[{level}] {entry.service}: {entry.message} | attrs={attrs_json}"
            summary = f"{level} log in {entry.service}: {entry.message[:160]}"
            tags = (level.lower(), "log")
            ev, m_count, inj = self._build_evidence(
                index=idx,
                timestamp=entry.timestamp,
                service=entry.service,
                summary=summary,
                raw_text=raw_text,
                tags=tags,
                metadata={"level": level, "attributes": entry.attributes},
            )
            items.append(ev)
            total_masked += m_count
            injection_warnings.extend(inj)

        if not items:
            warnings.append("No log entries found for requested scope.")

        return ToolResult(
            tool_name=self.tool_name,
            source=self.source,
            evidence_items=items,
            warnings=warnings,
            secrets_masked_count=total_masked,
            injection_warnings=injection_warnings,
            summary=f"Read {len(items)} log entry/entries (read-only).",
        )


class MetricsReaderTool(_BaseTelemetryReaderTool):
    """Read-only tool for inspecting service and infrastructure metrics."""

    tool_name = "metrics_reader"
    source = EvidenceSource.METRICS
    id_prefix = "MET"

    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        self.assert_read_only_action(str(kwargs.get("action", "read_metrics")))
        points = self._data_source.get_metrics(services=services)[: self._max_items]
        items: list[EvidenceItem] = []
        warnings: list[str] = []
        injection_warnings: list[str] = []
        total_masked = 0

        for idx, pt in enumerate(points, start=1):
            baseline_str = f" (baseline={pt.baseline}{pt.unit})" if pt.baseline is not None else ""
            raw_text = f"metric={pt.name} service={pt.service} value={pt.value}{pt.unit}{baseline_str} tags={json.dumps(pt.tags, sort_keys=True)}"
            summary = f"{pt.service} {pt.name}={pt.value}{pt.unit}{baseline_str}"
            delta_ratio = None
            if pt.baseline not in (None, 0):
                delta_ratio = round((pt.value - pt.baseline) / abs(pt.baseline), 3)
            ev, m_count, inj = self._build_evidence(
                index=idx,
                timestamp=pt.timestamp,
                service=pt.service,
                summary=summary,
                raw_text=raw_text,
                tags=("metric", pt.name.lower()),
                metadata={
                    "name": pt.name,
                    "value": pt.value,
                    "unit": pt.unit,
                    "baseline": pt.baseline,
                    "delta_ratio": delta_ratio,
                    "tags": pt.tags,
                },
            )
            items.append(ev)
            total_masked += m_count
            injection_warnings.extend(inj)

        if not items:
            warnings.append("No metric points found for requested scope.")

        return ToolResult(
            tool_name=self.tool_name,
            source=self.source,
            evidence_items=items,
            warnings=warnings,
            secrets_masked_count=total_masked,
            injection_warnings=injection_warnings,
            summary=f"Read {len(items)} metric point(s) (read-only).",
        )


class DeploymentHistoryTool(_BaseTelemetryReaderTool):
    """Read-only tool for inspecting recent deployment records."""

    tool_name = "deployment_history_reader"
    source = EvidenceSource.DEPLOYMENTS
    id_prefix = "DEP"

    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        self.assert_read_only_action(str(kwargs.get("action", "read_deployments")))
        deployments = self._data_source.get_deployments(services=services)[: self._max_items]
        items: list[EvidenceItem] = []
        warnings: list[str] = []
        injection_warnings: list[str] = []
        total_masked = 0

        for idx, dep in enumerate(deployments, start=1):
            prev = dep.previous_version or "none"
            files = ", ".join(dep.changed_files) if dep.changed_files else "unspecified"
            raw_text = (
                f"deployment_id={dep.deployment_id} service={dep.service} "
                f"version={prev}->{dep.version} status={dep.status} "
                f"deployer={dep.deployer} summary={dep.summary} changed_files=[{files}]"
            )
            summary = f"Deploy {dep.service} {prev} -> {dep.version} ({dep.status}): {dep.summary}"
            ev, m_count, inj = self._build_evidence(
                index=idx,
                timestamp=dep.timestamp,
                service=dep.service,
                summary=summary,
                raw_text=raw_text,
                tags=("deployment", dep.status.lower()),
                metadata={
                    "deployment_id": dep.deployment_id,
                    "version": dep.version,
                    "previous_version": dep.previous_version,
                    "deployer": dep.deployer,
                    "status": dep.status,
                    "changed_files": dep.changed_files,
                },
            )
            items.append(ev)
            total_masked += m_count
            injection_warnings.extend(inj)

        if not items:
            warnings.append("No deployment records found for requested scope.")

        return ToolResult(
            tool_name=self.tool_name,
            source=self.source,
            evidence_items=items,
            warnings=warnings,
            secrets_masked_count=total_masked,
            injection_warnings=injection_warnings,
            summary=f"Read {len(items)} deployment record(s) (read-only).",
        )


class ConfigReaderTool(_BaseTelemetryReaderTool):
    """Read-only tool for inspecting configuration snapshots and diffs."""

    tool_name = "config_reader"
    source = EvidenceSource.CONFIG
    id_prefix = "CFG"

    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        self.assert_read_only_action(str(kwargs.get("action", "read_configs")))
        snapshots = self._data_source.get_configs(services=services)[: self._max_items]
        items: list[EvidenceItem] = []
        warnings: list[str] = []
        injection_warnings: list[str] = []
        total_masked = 0

        for idx, cfg in enumerate(snapshots, start=1):
            changes_list = [
                f"{c.key}: {c.old_value} -> {c.new_value}" for c in cfg.changes
            ]
            raw_text = (
                f"config_id={cfg.config_id} service={cfg.service} env={cfg.environment} "
                f"values={json.dumps(cfg.values, sort_keys=True)} "
                f"changes={json.dumps(changes_list)} notes={cfg.notes}"
            )
            if changes_list:
                summary = f"Config change on {cfg.service} ({cfg.config_id}): {'; '.join(changes_list[:3])}"
            else:
                summary = f"Config snapshot on {cfg.service} ({cfg.config_id}): {len(cfg.values)} key(s)"
            ev, m_count, inj = self._build_evidence(
                index=idx,
                timestamp=cfg.timestamp,
                service=cfg.service,
                summary=summary,
                raw_text=raw_text,
                tags=("config", "change" if cfg.changes else "snapshot"),
                metadata={
                    "config_id": cfg.config_id,
                    "environment": cfg.environment,
                    "values": cfg.values,
                    "changes": [c.model_dump() for c in cfg.changes],
                },
            )
            items.append(ev)
            total_masked += m_count
            injection_warnings.extend(inj)

        if not items:
            warnings.append("No configuration snapshots found for requested scope.")

        return ToolResult(
            tool_name=self.tool_name,
            source=self.source,
            evidence_items=items,
            warnings=warnings,
            secrets_masked_count=total_masked,
            injection_warnings=injection_warnings,
            summary=f"Read {len(items)} configuration snapshot(s) (read-only).",
        )


class DependencyGraphTool(_BaseTelemetryReaderTool):
    """Read-only tool for inspecting service dependency topology and health."""

    tool_name = "dependency_graph_reader"
    source = EvidenceSource.DEPENDENCIES
    id_prefix = "SVC"

    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        self.assert_read_only_action(str(kwargs.get("action", "read_dependencies")))
        edges = self._data_source.get_dependencies(services=services)[: self._max_items]
        items: list[EvidenceItem] = []
        warnings: list[str] = []
        injection_warnings: list[str] = []
        total_masked = 0

        # Use earliest available timestamp or bundle reported_at
        default_ts = self._data_source.get_bundle().reported_at

        for idx, edge in enumerate(edges, start=1):
            raw_text = (
                f"{edge.source_service} -> {edge.target_service} "
                f"type={edge.dependency_type} critical={edge.critical} "
                f"status={edge.status} notes={edge.notes}"
            )
            summary = (
                f"Dependency {edge.source_service} -> {edge.target_service} "
                f"({edge.dependency_type}, status={edge.status})"
            )
            ev, m_count, inj = self._build_evidence(
                index=idx,
                timestamp=default_ts,
                service=edge.source_service,
                summary=summary,
                raw_text=raw_text,
                tags=("dependency", edge.dependency_type.lower(), edge.status.lower()),
                metadata={
                    "source_service": edge.source_service,
                    "target_service": edge.target_service,
                    "dependency_type": edge.dependency_type,
                    "critical": edge.critical,
                    "status": edge.status,
                },
            )
            items.append(ev)
            total_masked += m_count
            injection_warnings.extend(inj)

        if not items:
            warnings.append("No dependency edges found for requested scope.")

        return ToolResult(
            tool_name=self.tool_name,
            source=self.source,
            evidence_items=items,
            warnings=warnings,
            secrets_masked_count=total_masked,
            injection_warnings=injection_warnings,
            summary=f"Read {len(items)} dependency edge(s) (read-only).",
        )
