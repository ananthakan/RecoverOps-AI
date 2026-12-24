"""Unit tests for RemediationRecommendationAgent."""

from __future__ import annotations

import unittest
from pathlib import Path

from pydantic import ValidationError

from recoverops.agents import (
    DetectionAgent,
    InvestigationAgent,
    RemediationRecommendationAgent,
    RootCauseDiagnosisAgent,
)
from recoverops.exceptions import ExecutionBlockedError
from recoverops.models import RemediationPlan
from recoverops.tools import JsonFileTelemetrySource

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class TestRemediationRecommendationAgent(unittest.TestCase):
    def test_produces_minimal_non_executing_plan_with_validation_and_rollback(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "bad_deployment_oom.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)
        diag = RootCauseDiagnosisAgent().diagnose(det, inv)
        agent = RemediationRecommendationAgent()
        plan = agent.recommend(det, inv, diag)

        self.assertFalse(plan.execution_allowed)
        self.assertFalse(plan.auto_applied)
        self.assertGreater(len(plan.recommended_actions), 0)
        self.assertGreater(len(plan.validation_plan), 0)
        self.assertGreater(len(plan.rollback_plan), 0)
        for action in plan.recommended_actions:
            self.assertFalse(action.executable)
            self.assertTrue(action.requires_human_approval)
            self.assertTrue(action.minimal_change_rationale)
            self.assertGreater(len(action.risks), 0)

        with self.assertRaises(ExecutionBlockedError):
            agent.execute_plan(plan)

    def test_model_forbids_auto_execution(self) -> None:
        with self.assertRaises(ValidationError):
            RemediationPlan(
                incident_id="INC-X",
                summary="bad",
                execution_allowed=True,
                blast_radius="all",
            )


if __name__ == "__main__":
    unittest.main()
