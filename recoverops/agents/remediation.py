"""Remediation Recommendation Agent: proposes minimal, non-executing recovery plans."""

from __future__ import annotations

from recoverops.agents.base import BaseAgent
from recoverops.agents.signatures import find_specific_cause
from recoverops.exceptions import ExecutionBlockedError
from recoverops.models.common import FailureDomain, RiskLevel, StepStatus
from recoverops.models.diagnosis import RootCauseDiagnosis
from recoverops.models.incidents import DetectedIncident, InvestigationResult
from recoverops.models.remediation import (
    RemediationAction,
    RemediationPlan,
    RollbackStep,
    ValidationStep,
)


class RemediationRecommendationAgent(BaseAgent):
    """Recommends minimal, reversible, human-approved changes. Never executes them."""

    agent_name = "RemediationRecommendationAgent"

    def recommend(
        self,
        detection: DetectedIncident,
        investigation: InvestigationResult,
        diagnosis: RootCauseDiagnosis,
    ) -> RemediationPlan:
        """Build a read-only RemediationPlan with validation and rollback plans."""
        t0 = self._start_timer()
        target = diagnosis.root_cause_service or (
            detection.affected_services[0] if detection.affected_services else "affected-service"
        )
        cited = diagnosis.cited_evidence_ids[:5]
        blast_radius = self._estimate_blast_radius(target, detection, investigation)

        actions: list[RemediationAction] = []
        validation: list[ValidationStep] = []
        rollback: list[RollbackStep] = []
        followups: list[str] = []

        if diagnosis.is_inconclusive or diagnosis.insufficient_evidence:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Gather additional read-only diagnostics for {target}",
                    target_service=target,
                    description=(
                        "Do not modify production state while root cause is inconclusive. "
                        "Expand telemetry window, inspect full stack traces, and capture heap/thread profiles in read-only mode."
                    ),
                    minimal_change_rationale="Avoids speculative changes that could worsen an unknown incident.",
                    risk_level=RiskLevel.LOW,
                    risks=["Continued incident duration while collecting evidence."],
                    expected_impact="Improves diagnostic confidence without introducing change risk.",
                    prerequisites=["Read-only observability access."],
                    manual_command_hint=f"# Operator review only: expand read-only log/trace window for {target}",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Confirm additional telemetry captured cleanly.",
                    expected_outcome="New trace/log evidence narrows root cause hypothesis.",
                    signal_to_monitor="diagnosis.confidence",
                )
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="No production mutation was recommended.",
                    action="No rollback required; disable any temporary debug sampling if manually enabled.",
                    verification="Confirm telemetry overhead returns to baseline.",
                )
            ]
            followups = ["Add structured alerting and tracing instrumentation for missing signal types."]

        elif diagnosis.domain == FailureDomain.CONFIGURATION:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Revert only the offending configuration key(s) on {target}",
                    target_service=target,
                    description=(
                        "Restore the specific changed configuration parameter(s) to their last known good value "
                        "without altering unrelated settings or code versions."
                    ),
                    minimal_change_rationale="Targeted key-level revert isolates the regression with minimal blast radius.",
                    risk_level=RiskLevel.LOW,
                    risks=[
                        "Brief connection reset or config reload jitter.",
                        "May re-expose the original reason the config change was attempted (review ticket first).",
                    ],
                    expected_impact="Restores previous stable operating threshold and clears cascading errors.",
                    prerequisites=[
                        "Confirm last-known-good configuration diff in version control.",
                        "Obtain change-owner or on-call lead approval.",
                    ],
                    manual_command_hint=f"# Operator review only: revert modified config key in {target} config store (staged rollout)",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check=f"Verify {target} loaded the reverted configuration value.",
                    expected_outcome="Active runtime config matches last-known-good value.",
                    signal_to_monitor="config_checksum / startup_config_log",
                ),
                ValidationStep(
                    step=2,
                    check="Monitor primary error rate and latency for 10 minutes.",
                    expected_outcome="Error rate returns below 2% and p95 latency returns near baseline.",
                    signal_to_monitor="error_rate, latency_p95_ms",
                ),
                ValidationStep(
                    step=3,
                    check="Confirm downstream symptoms subside across dependent services.",
                    expected_outcome="No new timeout/5xx bursts.",
                    signal_to_monitor="downstream_error_rate",
                ),
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Error rate worsens or new startup errors appear within 5 minutes.",
                    action=f"Re-apply the snapshot captured immediately before the revert on {target} and freeze further changes.",
                    verification="Confirm service health check passes and escalate to incident commander.",
                )
            ]
            followups = [
                "Add configuration schema validation and guardrails (min/max bounds) in CI.",
                "Require canary rollout before applying production config changes globally.",
            ]

        elif diagnosis.domain == FailureDomain.DEPLOYMENT:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Roll back {target} to the previous stable version",
                    target_service=target,
                    description=(
                        "Shift traffic back to the prior verified release artifact for only the offending service "
                        "while keeping unrelated services untouched."
                    ),
                    minimal_change_rationale="Version rollback is faster and lower risk than rushing a hotfix during an active outage.",
                    risk_level=RiskLevel.MEDIUM,
                    risks=[
                        "Temporary latency blip while pods/instances cycle.",
                        "Verify backward compatibility if database schema migrations ran with the new release.",
                    ],
                    expected_impact="Stops regression immediately and restores baseline error/resource profile.",
                    prerequisites=[
                        "Verify no irreversible DB schema change blocks rollback.",
                        "Confirm previous image/artifact tag is available.",
                    ],
                    manual_command_hint=f"# Operator review only: kubectl rollout undo deployment/{target} --to-revision=<prev>",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Confirm all replicas report the previous stable version and healthy readiness.",
                    expected_outcome="100% ready pods on previous release.",
                    signal_to_monitor="deployment_ready_replicas",
                ),
                ValidationStep(
                    step=2,
                    check="Track error rate, memory/CPU trend, and latency for 15 minutes.",
                    expected_outcome="Metrics stabilize at pre-deployment baseline.",
                    signal_to_monitor="error_rate, memory_pct, latency_p95_ms",
                ),
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Rollback introduces schema incompatibility or fails readiness probes.",
                    action=f"Pause rollout, restore traffic to healthy shard/canary, and prepare a targeted forward-fix patch for {target}.",
                    verification="Confirm readiness checks pass and error rate stops increasing.",
                )
            ]
            followups = [
                "Add automated canary analysis with error-rate/memory regression gates.",
                "Run soak/load tests prior to promoting releases to production.",
            ]

        elif diagnosis.domain == FailureDomain.DATABASE:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Relieve DB connection pool pressure on {target} with minimal tuning",
                    target_service=target,
                    description=(
                        "Temporarily cap runaway query concurrency / revert recent pool-shrinking settings "
                        "and review long-running queries in read-only mode before considering scaling DB capacity."
                    ),
                    minimal_change_rationale="Adjusting pool/timeout parameters avoids risky database restarts or vertical resizes.",
                    risk_level=RiskLevel.MEDIUM,
                    risks=[
                        "Raising pool size too high can overload the primary database CPU/memory.",
                        "Too-aggressive timeouts may shed legitimate slow queries.",
                    ],
                    expected_impact="Reduces queue wait time and clears connection-pool exhaustion timeouts.",
                    prerequisites=[
                        "Verify DB server max_connections headroom before any pool increase.",
                        "Review active queries via read-only view.",
                    ],
                    manual_command_hint=f"# Operator review only: inspect pg_stat_activity (read-only) and adjust {target} pool config incrementally",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Observe DB connection pool utilization.",
                    expected_outcome="Utilization stabilizes below 75%.",
                    signal_to_monitor="db_connection_pool_utilization_pct",
                ),
                ValidationStep(
                    step=2,
                    check="Verify application timeout and 5xx rates.",
                    expected_outcome="Pool exhaustion errors drop to zero and latency normalizes.",
                    signal_to_monitor="error_rate, latency_p95_ms",
                ),
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Database CPU spikes above 90% or replication lag grows after pool tuning.",
                    action=f"Restore prior pool size limit on {target} and shed non-critical batch traffic.",
                    verification="Confirm database CPU and connection count drop back to safe operating limits.",
                )
            ]
            followups = [
                "Add query timeouts and circuit breakers around slow DB queries.",
                "Alert early when DB connection pool utilization exceeds 75%.",
            ]

        elif diagnosis.domain == FailureDomain.COMPUTE_RESOURCE:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Mitigate resource exhaustion on {target} via targeted rollback or headroom bump",
                    target_service=target,
                    description=(
                        "If correlated with a recent deploy, roll back that service. Otherwise, incrementally raise "
                        "the specific constrained resource limit (memory/CPU/disk) on affected instances only."
                    ),
                    minimal_change_rationale="Applies minimal headroom or rollback to stabilize service while preserving forensic evidence.",
                    risk_level=RiskLevel.LOW,
                    risks=["Rolling restart may cause brief latency dip; capture heap dump before restarting if possible."],
                    expected_impact="Stops OOM kills / CPU throttling and stabilizes tail latency.",
                    prerequisites=["Confirm cluster capacity headroom.", "Optionally archive diagnostics before restart."],
                    manual_command_hint=f"# Operator review only: inspect resource limits and rolling-restart {target} after approval",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Monitor memory/CPU/disk utilization trend over 15 minutes.",
                    expected_outcome="Usage flattens below 75% without monotonic growth.",
                    signal_to_monitor="memory_pct, cpu_pct",
                ),
                ValidationStep(
                    step=2,
                    check="Verify zero OOMKill or restart events.",
                    expected_outcome="Stable replica restart count.",
                    signal_to_monitor="pod_restarts",
                ),
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Resource limit change causes scheduling failures or node pressure.",
                    action="Revert resource manifest to previous limits and scale out horizontally instead if capacity permits.",
                    verification="Confirm all pods schedule and pass readiness checks.",
                )
            ]
            followups = [
                "Profile memory allocation trends in staging.",
                "Configure autoscaling and leak detection alerts.",
            ]

        elif diagnosis.domain == FailureDomain.DEPENDENCY:
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Enable graceful degradation / circuit breaker for dependency {target}",
                    target_service=target,
                    description=(
                        "Isolate the degraded dependency using strict timeouts, fallback/cached responses, "
                        "or circuit-breaking to stop cascading failures while coordinating with the dependency owner."
                    ),
                    minimal_change_rationale="Prevents collateral failure across unrelated paths without changing core business logic.",
                    risk_level=RiskLevel.MEDIUM,
                    risks=["Features relying directly on the degraded dependency will operate in degraded/fallback mode."],
                    expected_impact="Protects caller thread/connection pools and restores availability for unaffected endpoints.",
                    prerequisites=["Confirm fallback behavior is safe for affected endpoints."],
                    manual_command_hint=f"# Operator review only: activate existing circuit-breaker/fallback flag for {target}",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Verify caller error rates on unaffected endpoints.",
                    expected_outcome="Error rate and latency recover on core traffic.",
                    signal_to_monitor="caller_error_rate, latency_p95_ms",
                )
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Fallback causes unexpected business errors or dependency fully recovers.",
                    action="Disable the temporary circuit-breaker override gradually (10% -> 50% -> 100%).",
                    verification="Confirm dependency calls succeed with normal latency.",
                )
            ]
            followups = ["Document SLA expectations and automate degraded-dependency chaos drills."]

        else:
            # Generic strategy for NETWORK, AUTHENTICATION, or UNKNOWN failure classes
            actions.append(
                RemediationAction(
                    action_id="REM-01",
                    title=f"Contain and verify root change affecting {target} ({diagnosis.domain.value})",
                    target_service=target,
                    description=(
                        "Freeze non-essential changes, verify recent config/cert/credential/network deltas "
                        "in read-only mode, and apply only the smallest reversible revert matching confirmed evidence."
                    ),
                    minimal_change_rationale="Minimal-blast-radius containment protects reliability when facing novel failure modes.",
                    risk_level=RiskLevel.LOW,
                    risks=["Partial mitigation if underlying anomaly involves multiple interacting factors."],
                    expected_impact="Reduces incident spread while preserving clean forensic state.",
                    prerequisites=["On-call lead review of cited evidence items."],
                    manual_command_hint=f"# Operator review only: inspect cited evidence IDs for {target} before approving change",
                    evidence_ids=cited,
                )
            )
            validation = [
                ValidationStep(
                    step=1,
                    check="Compare anomalous metrics against pre-incident baseline for 15 minutes.",
                    expected_outcome="Deviation returns within normal baseline band.",
                    signal_to_monitor="anomalous_metric_delta",
                )
            ]
            rollback = [
                RollbackStep(
                    step=1,
                    trigger_condition="Error rate or metric drift worsens after manual change.",
                    action="Undo the single applied delta and engage cross-team SME escalation.",
                    verification="Confirm metrics return to pre-change state.",
                )
            ]
            followups = [
                "Classify this novel failure pattern into the incident runbook once confirmed.",
                "Add targeted detection thresholds and synthetic probes for this signal.",
            ]

        specific = find_specific_cause(investigation.evidence_items)
        if specific and actions and not (diagnosis.is_inconclusive or diagnosis.insufficient_evidence):
            actions[0] = actions[0].model_copy(
                update={
                    "title": specific.action_title,
                    "description": specific.action,
                    "evidence_ids": specific.evidence_ids,
                    "manual_command_hint": "# Operator review only",
                }
            )
            validation = [
                ValidationStep(step=1, check=specific.check, expected_outcome=specific.check, signal_to_monitor="error_rate")
            ]

        overall_risk = max(
            (a.risk_level for a in actions),
            key=lambda r: {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}[r],
            default=RiskLevel.LOW,
        )

        plan = RemediationPlan(
            incident_id=detection.incident_id,
            summary=(
                f"Prepared {len(actions)} minimal, read-only recommendation(s) for {target} "
                f"(overall_risk={overall_risk.value}). NO changes were executed."
            ),
            execution_allowed=False,
            auto_applied=False,
            recommended_actions=actions,
            overall_risk=overall_risk,
            blast_radius=blast_radius,
            validation_plan=validation,
            rollback_plan=rollback,
            preventive_followups=followups,
        )

        self._log_step(
            action="recommend_remediation",
            input_summary=f"domain={diagnosis.domain.value}, target={target}, confidence={diagnosis.confidence:.2f}",
            output_summary=plan.summary,
            start_time=t0,
            evidence_ids=tuple(cited),
            status=StepStatus.SUCCESS,
            metadata={
                "action_count": len(actions),
                "execution_allowed": False,
                "auto_applied": False,
            },
        )
        return plan

    def execute_plan(self, plan: RemediationPlan) -> None:
        """Hard safety block: RecoverOps-AI must NEVER execute remediation changes."""
        raise ExecutionBlockedError(
            f"Execution blocked for incident '{plan.incident_id}': "
            "RemediationRecommendationAgent is strictly advisory and NEVER executes changes."
        )

    @staticmethod
    def _estimate_blast_radius(
        target: str,
        detection: DetectedIncident,
        investigation: InvestigationResult,
    ) -> str:
        callers = [
            src
            for src, targets in investigation.dependency_summary.items()
            if any(t.startswith(f"{target} ") for t in targets)
        ]
        if callers:
            return (
                f"Primary service '{target}' plus upstream caller(s): {', '.join(sorted(set(callers)))}. "
                f"Total impacted services observed: {len(detection.affected_services)}."
            )
        if detection.affected_services:
            return (
                f"Scoped to service(s): {', '.join(detection.affected_services)}."
            )
        return f"Scoped primarily to '{target}'."
