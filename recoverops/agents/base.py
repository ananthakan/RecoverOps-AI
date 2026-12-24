"""Base agent class with built-in audit logging and safety helpers."""

from __future__ import annotations

from abc import ABC
from time import perf_counter
from typing import Any

from recoverops.config import RecoverOpsConfig
from recoverops.models.common import StepStatus
from recoverops.security.audit import AuditRecorder
from recoverops.security.masking import SecretMasker
from recoverops.security.untrusted import UntrustedDataGuard


class BaseAgent(ABC):
    """Shared foundation for all four RecoverOps-AI agents."""

    agent_name: str = "base_agent"

    def __init__(
        self,
        config: RecoverOpsConfig | None = None,
        audit: AuditRecorder | None = None,
        masker: SecretMasker | None = None,
        untrusted_guard: UntrustedDataGuard | None = None,
    ) -> None:
        self.config = config or RecoverOpsConfig()
        self.masker = masker or SecretMasker()
        self.untrusted_guard = untrusted_guard or UntrustedDataGuard()
        self.audit = audit or AuditRecorder(masker=self.masker)

    def _start_timer(self) -> float:
        return perf_counter()

    def _elapsed_ms(self, start: float) -> float:
        return (perf_counter() - start) * 1000.0

    def _log_step(
        self,
        *,
        action: str,
        input_summary: str,
        output_summary: str,
        start_time: float,
        tool_name: str | None = None,
        evidence_ids: tuple[str, ...] | list[str] = (),
        status: StepStatus = StepStatus.SUCCESS,
        warnings: tuple[str, ...] | list[str] = (),
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.audit.record(
            agent_name=self.agent_name,
            action=action,
            tool_name=tool_name,
            read_only=True,
            input_summary=input_summary,
            output_summary=output_summary,
            evidence_ids=evidence_ids,
            status=status,
            duration_ms=self._elapsed_ms(start_time),
            warnings=warnings,
            metadata=metadata,
        )
