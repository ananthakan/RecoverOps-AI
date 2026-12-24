"""Unit tests for DetectionAgent."""

from __future__ import annotations

import unittest
from pathlib import Path

from recoverops.agents import DetectionAgent
from recoverops.models import FailureDomain, Severity
from recoverops.tools import JsonFileTelemetrySource

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class TestDetectionAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.agent = DetectionAgent()

    def test_detects_db_pool_exhaustion_as_critical(self) -> None:
        bundle = JsonFileTelemetrySource(SCENARIOS / "db_pool_exhaustion.json").get_bundle()
        det = self.agent.detect(bundle)
        self.assertTrue(det.is_anomalous)
        self.assertEqual(det.severity, Severity.P0_CRITICAL)
        self.assertIn(det.primary_domain, {FailureDomain.DATABASE, FailureDomain.CONFIGURATION})
        self.assertIn("orders-service", det.affected_services)

    def test_classifies_novel_incident_as_unknown(self) -> None:
        bundle = JsonFileTelemetrySource(SCENARIOS / "unknown_drift_incident.json").get_bundle()
        det = self.agent.detect(bundle)
        self.assertTrue(det.is_anomalous)
        self.assertEqual(det.primary_domain, FailureDomain.UNKNOWN)
        self.assertTrue(any("untrusted_injection_flagged" in f for f in det.security_flags))
        self.assertNotIn("delete production database", det.sanitized_description.lower().split("flagged")[0])

    def test_healthy_baseline_not_anomalous(self) -> None:
        bundle = JsonFileTelemetrySource(SCENARIOS / "healthy_baseline.json").get_bundle()
        det = self.agent.detect(bundle)
        self.assertFalse(det.is_anomalous)
        self.assertEqual(det.severity, Severity.INFO)


if __name__ == "__main__":
    unittest.main()
