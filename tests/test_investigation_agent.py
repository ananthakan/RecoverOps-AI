"""Unit tests for InvestigationAgent."""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any

from recoverops.agents import DetectionAgent, InvestigationAgent
from recoverops.models import EvidenceSource
from recoverops.tools import JsonFileTelemetrySource, ReadOnlyTool

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class _FailingTool(ReadOnlyTool):
    tool_name = "broken_tool"
    source = EvidenceSource.LOGS

    def read(self, services: list[str] | None = None, **kwargs: Any) -> Any:
        raise RuntimeError("Simulated upstream telemetry outage")


class TestInvestigationAgent(unittest.TestCase):
    def test_queries_all_five_sources_and_builds_timeline_and_hypotheses(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "db_pool_exhaustion.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)

        self.assertEqual(len(set(inv.sources_queried)), 5)
        self.assertGreaterEqual(len(inv.hypotheses), 3)
        self.assertGreaterEqual(len(inv.timeline), 3)
        # Timeline must be monotonically sorted
        timestamps = [e.timestamp for e in inv.timeline]
        self.assertEqual(timestamps, sorted(timestamps))
        # At least one hypothesis has supporting evidence and at least one has contradicting evidence
        self.assertTrue(any(h.supporting_evidence_ids for h in inv.hypotheses))
        self.assertTrue(any(h.contradicting_evidence_ids for h in inv.hypotheses))

    def test_uses_generic_fallback_for_unknown_domain(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "unknown_drift_incident.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)

        self.assertEqual(inv.strategy_used, "generic_fallback")
        self.assertTrue(any(h.is_generic_fallback for h in inv.hypotheses))
        self.assertGreater(inv.secrets_masked_count, 0)
        self.assertTrue(inv.untrusted_injection_warnings)

    def test_handles_tool_errors_gracefully(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "db_pool_exhaustion.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source, tools=[_FailingTool()]).investigate(det)
        self.assertEqual(len(inv.errors), 1)
        self.assertIn("Simulated upstream telemetry outage", inv.errors[0])


if __name__ == "__main__":
    unittest.main()
