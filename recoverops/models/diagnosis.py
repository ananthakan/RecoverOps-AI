"""Root cause diagnosis models with strict evidence citation invariants."""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator

from recoverops.models.common import FailureDomain


class SymptomItem(BaseModel):
    """An observable downstream effect separated from the actual root cause."""

    symptom_id: str
    service: str
    description: str
    evidence_ids: list[str] = Field(min_length=1)


class CausalLink(BaseModel):
    """A single directed step in the root-cause causal chain."""

    step: int = Field(ge=1)
    from_event: str
    to_event: str
    mechanism: str
    evidence_ids: list[str] = Field(min_length=1)


class ConfidenceBreakdown(BaseModel):
    """Transparent breakdown explaining how diagnosis confidence was calculated."""

    supporting_score: float = Field(ge=0.0, le=1.0)
    contradicting_penalty: float = Field(ge=0.0, le=1.0)
    source_diversity_bonus: float = Field(ge=0.0, le=1.0)
    temporal_alignment_score: float = Field(ge=0.0, le=1.0)
    completeness_score: float = Field(ge=0.0, le=1.0)
    final_confidence: float = Field(ge=0.0, le=1.0)
    explanation: str


class RootCauseDiagnosis(BaseModel):
    """Output of the RootCauseDiagnosisAgent."""

    incident_id: str
    winning_hypothesis_id: str | None = None
    domain: FailureDomain
    root_cause_summary: str
    root_cause_service: str | None = None
    cited_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    symptoms: list[SymptomItem] = Field(default_factory=list)
    causal_chain: list[CausalLink] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_breakdown: ConfidenceBreakdown
    alternative_hypotheses: list[str] = Field(default_factory=list)
    insufficient_evidence: bool = False
    is_inconclusive: bool = False
    verified_against_registry: bool = False
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def require_citations_when_conclusive(self) -> "RootCauseDiagnosis":
        """Enforce that every identified root cause cites at least one evidence ID."""
        if not self.is_inconclusive and not self.insufficient_evidence and not self.cited_evidence_ids:
            raise ValueError("A conclusive root cause diagnosis must cite at least one evidence ID.")
        return self
