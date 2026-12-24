"""Immutable step-by-step audit trail recorder for all agent actions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from recoverops.models.common import AuditStep, StepStatus
from recoverops.security.masking import SecretMasker


class AuditRecorder:
    """Records every investigation and agent step with automatic secret masking."""

    def __init__(self, masker: SecretMasker | None = None) -> None:
        self._masker = masker or SecretMasker()
        self._steps: list[AuditStep] = []

    def record(
        self,
        *,
        agent_name: str,
        action: str,
        input_summary: str,
        output_summary: str,
        tool_name: str | None = None,
        read_only: bool = True,
        evidence_ids: tuple[str, ...] | list[str] = (),
        status: StepStatus = StepStatus.SUCCESS,
        duration_ms: float = 0.0,
        warnings: tuple[str, ...] | list[str] = (),
        metadata: dict[str, Any] | None = None,
    ) -> AuditStep:
        """Append a masked, immutable AuditStep to the investigation trail."""
        masked_input = self._masker.mask_text(input_summary).text
        masked_output = self._masker.mask_text(output_summary).text
        masked_warnings = tuple(self._masker.mask_text(w).text for w in warnings)
        masked_meta, _ = self._masker.mask_mapping(metadata or {})

        step = AuditStep(
            step_index=len(self._steps) + 1,
            timestamp=datetime.now(timezone.utc),
            agent_name=agent_name,
            action=action,
            tool_name=tool_name,
            read_only=read_only,
            input_summary=masked_input,
            output_summary=masked_output,
            evidence_ids=tuple(evidence_ids),
            status=status,
            duration_ms=max(0.0, round(duration_ms, 3)),
            warnings=masked_warnings,
            metadata=masked_meta,
        )
        self._steps.append(step)
        return step

    @property
    def steps(self) -> list[AuditStep]:
        """Return a shallow copy of all recorded audit steps in chronological order."""
        return list(self._steps)
