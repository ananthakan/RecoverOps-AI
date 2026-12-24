"""Remediation recommendation and final report models."""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, model_validator

from recoverops.models.ai_analysis import (
    ApprovalRecord,
    EvidenceValidationReport,
    GeminiAnalysisResult,
)
from recoverops.models.common import (
    AuditStep,
    RiskLevel,
    RollbackStep,
    ValidationStep,
)
from recoverops.models.diagnosis import RootCauseDiagnosis
from recoverops.models.incidents import DetectedIncident, InvestigationResult


class RemediationAction(BaseModel):
    """A single minimal, human-reviewed remediation recommendation."""

    action_id: str
    title: str
    target_service: str
    description: str
    minimal_change_rationale: str
    risk_level: RiskLevel
    risks: list[str] = Field(default_factory=list)
    expected_impact: str
    prerequisites: list[str] = Field(default_factory=list)
    manual_command_hint: str | None = Field(
        default=None,
        description="Illustrative read/review or operator-run hint; NEVER executed automatically.",
    )
    evidence_ids: list[str] = Field(default_factory=list)
    requires_human_approval: bool = True
    executable: bool = False

    @model_validator(mode="after")
    def disallow_execution(self) -> "RemediationAction":
        if self.executable:
            raise ValueError("Remediation actions must never be marked executable.")
        return self


class RemediationPlan(BaseModel):
    """Output of the RemediationRecommendationAgent."""

    incident_id: str
    summary: str
    execution_allowed: bool = False
    auto_applied: bool = False
    recommended_actions: list[RemediationAction] = Field(default_factory=list)
    overall_risk: RiskLevel = RiskLevel.LOW
    blast_radius: str
    validation_plan: list[ValidationStep] = Field(default_factory=list)
    rollback_plan: list[RollbackStep] = Field(default_factory=list)
    preventive_followups: list[str] = Field(default_factory=list)
    safety_notice: str = (
        "READ-ONLY RECOMMENDATION: No files, databases, configurations, or "
        "infrastructure were modified. Human approval and execution required."
    )

    @model_validator(mode="after")
    def enforce_non_execution(self) -> "RemediationPlan":
        if self.execution_allowed or self.auto_applied:
            raise ValueError("RemediationPlan must never execute or allow automatic execution.")
        return self


class IncidentReport(BaseModel):
    """Final end-to-end report emitted by RecoverOpsPipeline."""

    model_config = ConfigDict(arbitrary_types_allowed=False)

    incident_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    read_only_mode: bool = True
    detection: DetectedIncident
    investigation: InvestigationResult | None = None
    evidence_validation: EvidenceValidationReport | None = None
    gemini_analysis: GeminiAnalysisResult | None = None
    diagnosis: RootCauseDiagnosis | None = None
    remediation: RemediationPlan | None = None
    approval: ApprovalRecord = Field(
        default_factory=lambda: ApprovalRecord(incident_id="pending")
    )
    audit_trail: list[AuditStep] = Field(default_factory=list)
    security_summary: dict[str, object] = Field(default_factory=dict)
