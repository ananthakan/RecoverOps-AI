"""Base classes and strict read-only guardrails for investigation tools."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from recoverops.exceptions import ReadOnlyViolationError
from recoverops.models.common import EvidenceSource
from recoverops.models.evidence import EvidenceItem

_FORBIDDEN_WRITE_ACTIONS = frozenset(
    {
        "write",
        "delete",
        "remove",
        "update",
        "insert",
        "drop",
        "truncate",
        "alter",
        "create",
        "patch",
        "put",
        "post",
        "execute",
        "exec",
        "apply",
        "rollback",
        "restart",
        "scale",
        "kill",
        "modify",
    }
)


@dataclass(frozen=True)
class ToolResult:
    """Normalized read-only output returned by every investigation tool."""

    tool_name: str
    source: EvidenceSource
    evidence_items: list[EvidenceItem]
    warnings: list[str] = field(default_factory=list)
    secrets_masked_count: int = 0
    injection_warnings: list[str] = field(default_factory=list)
    summary: str = ""
    raw_meta: dict[str, Any] = field(default_factory=dict)


class ReadOnlyTool(ABC):
    """Abstract base class for strictly read-only investigation tools."""

    tool_name: str = "base_read_only_tool"
    source: EvidenceSource = EvidenceSource.LOGS
    read_only: bool = True

    def __init__(self) -> None:
        if not self.read_only:
            raise ReadOnlyViolationError(
                f"Tool '{self.tool_name}' must be read-only (read_only=True)."
            )

    def assert_read_only_action(self, action: str) -> None:
        """Raise ReadOnlyViolationError if an action verb implies mutation."""
        normalized = action.strip().lower()
        for token in normalized.replace("-", "_").split("_"):
            if token in _FORBIDDEN_WRITE_ACTIONS:
                raise ReadOnlyViolationError(
                    f"Tool '{self.tool_name}' blocked forbidden mutating action '{action}'."
                )

    @abstractmethod
    def read(self, services: list[str] | None = None, **kwargs: Any) -> ToolResult:
        """Read telemetry data without modifying any external state."""

    def execute_mutation(self, *args: Any, **kwargs: Any) -> None:
        """Explicitly forbidden; always raises ReadOnlyViolationError."""
        raise ReadOnlyViolationError(
            f"Tool '{self.tool_name}' is strictly READ-ONLY and cannot execute mutations."
        )
