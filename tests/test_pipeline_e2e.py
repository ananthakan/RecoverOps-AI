"""End-to-end tests for RecoverOpsPipeline across all sample scenarios."""

from __future__ import annotations

import unittest
from pathlib import Path

from recoverops import RecoverOpsPipeline
from recoverops.config import RecoverOpsConfig, SafetyConfig
from recoverops.exceptions import ExecutionBlockedError, ReadOnlyViolationError
from recoverops.models import FailureDomain

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class TestPipelineE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = RecoverOpsPipeline()

    def test_db_pool_exhaustion_scenario(self) -> None:
        report = self.pipeline.run_from_json(SCENARIOS / "db_pool_exhaustion.json")
        self.assertTrue(report.read_only_mode)
        self.assertTrue(report.detection.is_anomalous)
        self.assertIsNotNone(report.investigation)
        self.assertIsNotNone(report.diagnosis)
        self.assertIsNotNone(report.remediation)
        self.assertGreater(len(report.audit_trail), 5)
        self.assertIn(
            report.diagnosis.domain,
            {FailureDomain.CONFIGURATION, FailureDomain.DATABASE},
        )
        self.assertTrue(report.diagnosis.verified_against_registry)
        self.assertFalse(report.remediation.execution_allowed)

    def test_bad_deployment_oom_scenario(self) -> None:
        report = self.pipeline.run_from_json(SCENARIOS / "bad_deployment_oom.json")
        self.assertTrue(report.detection.is_anomalous)
        self.assertIsNotNone(report.diagnosis)
        self.assertIn(
            report.diagnosis.domain,
            {FailureDomain.DEPLOYMENT, FailureDomain.COMPUTE_RESOURCE},
        )
        self.assertEqual(report.diagnosis.root_cause_service, "billing-service")

    def test_unknown_incident_masks_all_secrets_in_serialized_report(self) -> None:
        report = self.pipeline.run_from_json(SCENARIOS / "unknown_drift_incident.json")
        json_dump = report.model_dump_json()
        for secret in (
            "sk-TESTFAKEKEY1234567890abcdef",
            "SuperSecretPass99",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ):
            self.assertNotIn(secret, json_dump)
        self.assertEqual(report.investigation.strategy_used, "generic_fallback")
        self.assertTrue(report.security_summary["injection_warnings"])

    def test_healthy_baseline_stops_after_detection(self) -> None:
        report = self.pipeline.run_from_json(SCENARIOS / "healthy_baseline.json")
        self.assertFalse(report.detection.is_anomalous)
        self.assertIsNone(report.investigation)
        self.assertIsNone(report.diagnosis)
        self.assertIsNone(report.remediation)
        self.assertEqual(len(report.audit_trail), 1)

    def test_pipeline_rejects_unsafe_config(self) -> None:
        with self.assertRaises(ReadOnlyViolationError):
            RecoverOpsPipeline(RecoverOpsConfig(safety=SafetyConfig(read_only_mode=False)))
        with self.assertRaises(ExecutionBlockedError):
            RecoverOpsPipeline(
                RecoverOpsConfig(safety=SafetyConfig(allow_remediation_execution=True))
            )


if __name__ == "__main__":
    unittest.main()
