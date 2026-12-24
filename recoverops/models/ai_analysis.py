"""Structured JSON models for Evidence Validation, Gemini AI Analysis, and Human Approval."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from recoverops.models.common import (
    EvidenceSource,
    FailureDomain,
    RiskLevel,
    RollbackStep,
    ValidationStep,
)


class EvidenceValidationReport(BaseModel):
    """Output of the Evidence Validation stage before Gemini AI Analysis."""

    model_config = ConfigDict(frozen=True)

    incident_id: str
    is_valid_for_ai: bool
    total_evidence_items: int = Field(ge=0)
    sources_present: list[EvidenceSource] = Field(default_factory=list)
    sources_missing: list[EvidenceSource] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    secrets_masked_on_rescan: int = Field(ge=0, default=0)
    untrusted_items_fenced: int = Field(ge=0, default=0)
    injection_flagged_ids: list[str] = Field(default_factory=list)
    insufficient_evidence: bool = False
    missing_information: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Strict, JSON-Schema-clean models sent directly as Gemini's response_schema
# ---------------------------------------------------------------------------


class GeminiEvidenceRef(BaseModel):
    """A factual claim or reasoning point tied directly to a retrieved evidence ID."""

    evidence_id: str = Field(description="Exact evidence ID from the provided packet, e.g. EV-LOG-0001.")
    claim: str = Field(description="Concise factual statement strictly supported by this evidence item.")


class GeminiHypothesisPayload(BaseModel):
    """A root-cause hypothesis comparing supporting vs contradicting evidence."""

    hypothesis_id: str = Field(description="Short ID such as H1, H2, H3.")
    title: str
    category: FailureDomain
    suspected_service: str
    supporting_evidence: list[GeminiEvidenceRef] = Field(default_factory=list)
    contradicting_evidence: list[GeminiEvidenceRef] = Field(default_factory=list)
    comparison_summary: str = Field(
        description="Explicit comparison weighing supporting against contradicting evidence."
    )


class GeminiRootCausePayload(BaseModel):
    """Most likely root cause strictly citing retrieved evidence IDs."""

    summary: str
    service: str
    domain: FailureDomain
    evidence_ids: list[str] = Field(default_factory=list)
    why_most_likely: str


class GeminiCausalStepPayload(BaseModel):
    """One step in the causal chain from trigger to observed symptom."""

    step: int = Field(ge=1)
    from_event: str
    to_event: str
    mechanism: str
    evidence_ids: list[str] = Field(default_factory=list)


class GeminiRemediationPayload(BaseModel):
    """Minimal, advisory-only remediation recommendation."""

    action_id: str = Field(description="Short ID such as REM-01.")
    title: str
    target_service: str
    description: str
    minimal_change_rationale: str
    risk_level: RiskLevel
    risks: list[str] = Field(default_factory=list)
    expected_impact: str
    prerequisites: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


class GeminiValidationStepPayload(BaseModel):
    """Post-change validation check."""

    step: int = Field(ge=1)
    check: str
    expected_outcome: str
    signal_to_monitor: str


class GeminiRollbackStepPayload(BaseModel):
    """Rollback step if validation fails."""

    step: int = Field(ge=1)
    trigger_condition: str
    action: str
    verification: str


class GeminiAnalysisPayload(BaseModel):
    """Schema requested directly from Gemini via response_schema (structured JSON)."""

    executive_summary: str
    factual_claims: list[GeminiEvidenceRef] = Field(default_factory=list)
    hypotheses: list[GeminiHypothesisPayload] = Field(default_factory=list)
    most_likely_root_cause: GeminiRootCausePayload
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_rationale: str
    insufficient_evidence: bool = False
    missing_information: list[str] = Field(default_factory=list)
    causal_chain: list[GeminiCausalStepPayload] = Field(default_factory=list)
    remediation_recommendations: list[GeminiRemediationPayload] = Field(default_factory=list)
    validation_plan: list[GeminiValidationStepPayload] = Field(default_factory=list)
    rollback_plan: list[GeminiRollbackStepPayload] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Verified server-side result wrapper (adds immutable safety & audit fields)
# ---------------------------------------------------------------------------


class GeminiAnalysisResult(BaseModel):
    """Post-verified Gemini AI analysis output stored inside IncidentReport."""

    incident_id: str
    model_used: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    executive_summary: str
    factual_claims: list[GeminiEvidenceRef] = Field(default_factory=list)
    hypotheses: list[GeminiHypothesisPayload] = Field(default_factory=list)
    most_likely_root_cause: GeminiRootCausePayload
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_rationale: str
    insufficient_evidence: bool = False
    missing_information: list[str] = Field(default_factory=list)
    causal_chain: list[GeminiCausalStepPayload] = Field(default_factory=list)
    remediation_recommendations: list[GeminiRemediationPayload] = Field(default_factory=list)
    validation_plan: list[ValidationStep] = Field(default_factory=list)
    rollback_plan: list[RollbackStep] = Field(default_factory=list)

    # Server-enforced integrity and safety metadata (never controlled by the LLM)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    verified_against_registry: bool = False
    fabricated_citations_blocked: list[str] = Field(default_factory=list)
    secrets_masked_before_send: int = Field(ge=0, default=0)
    validation_warnings: list[str] = Field(default_factory=list)
    execution_allowed: bool = False
    auto_applied: bool = False

    @model_validator(mode="after")
    def enforce_non_execution(self) -> "GeminiAnalysisResult":
        if self.execution_allowed or self.auto_applied:
            raise ValueError("GeminiAnalysisResult must never allow automatic execution.")
        return self


class ApprovalDecision(str, Enum):
    """Human review decision recorded in the Approval Dashboard."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    MORE_EVIDENCE_REQUESTED = "more_evidence_requested"


class ApprovalRecord(BaseModel):
    """Immutable human-approval record (never executes changes automatically)."""

    incident_id: str
    decision: ApprovalDecision = ApprovalDecision.PENDING
    reviewer: str = ""
    notes: str = ""
    decided_at: datetime | None = None
    auto_executed: bool = False

    @model_validator(mode="after")
    def forbid_auto_execution(self) -> "ApprovalRecord":
        if self.auto_executed:
            raise ValueError("ApprovalRecord is advisory and cannot auto-execute changes.")
        return self
