"""Unit tests for Plotly chart helpers and dashboard approval package builder."""

from __future__ import annotations

import unittest
from pathlib import Path

from recoverops import RecoverOpsPipeline
from recoverops.models import ApprovalRecord
from recoverops.ui import (
    build_confidence_comparison_chart,
    build_confidence_gauge,
    build_domain_donut_chart,
    build_evidence_source_chart,
    build_hypothesis_comparison_chart,
    build_severity_chart,
    build_signals_by_source_chart,
    build_timeline_chart,
)

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class TestDashboardChartsAndPackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pipe = RecoverOpsPipeline()
        cls.reports = [
            pipe.run_from_json(p) for p in sorted(SCENARIOS.glob("*.json"))
        ]
        cls.incident_report = next(r for r in cls.reports if r.detection.is_anomalous)

    def test_all_plotly_charts_build_cleanly(self) -> None:
        figs = [
            build_severity_chart(self.reports),
            build_domain_donut_chart(self.reports),
            build_confidence_comparison_chart(self.reports),
            build_confidence_gauge(0.92, "Test Gauge"),
            build_signals_by_source_chart(self.incident_report),
            build_timeline_chart(self.incident_report),
            build_hypothesis_comparison_chart(self.incident_report),
            build_evidence_source_chart(self.incident_report),
        ]
        for fig in figs:
            self.assertGreaterEqual(len(fig.data), 1)
            payload = fig.to_dict()
            self.assertIn("layout", payload)

    def test_dashboard_approval_package_and_safety(self) -> None:
        import dashboard

        pkg = dashboard._build_approval_package(
            self.incident_report,
            ApprovalRecord(incident_id=self.incident_report.incident_id),
        )
        self.assertEqual(pkg["incident_id"], self.incident_report.incident_id)
        self.assertFalse(pkg["safety_constraints"]["execution_allowed"])
        self.assertFalse(pkg["safety_constraints"]["auto_applied"])
        self.assertTrue(pkg["safety_constraints"]["read_only_mode"])
        self.assertIn("recommended_remediation", pkg)
        self.assertIn("validation_plan", pkg)
        self.assertIn("rollback_plan", pkg)

        # Ensure all 7 required navigation sections exist
        self.assertEqual(len(dashboard.NAV_SECTIONS), 7)


if __name__ == "__main__":
    unittest.main()
