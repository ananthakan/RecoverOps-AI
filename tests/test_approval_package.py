"""Tests for ApprovalPackageGenerator and all three generated artifacts."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from recoverops import RecoverOpsPipeline
from recoverops.exceptions import ExecutionBlockedError
from recoverops.reporting import ApprovalPackageGenerator, ApprovalPackagePayload

INCIDENTS_DIR = Path(__file__).resolve().parent.parent / "data" / "incidents"

REQUIRED_JSON_KEYS: tuple[str, ...] = (
    "incident_metadata",
    "detection_results",
    "failure_classification",
    "severity",
    "investigation_hypotheses",
    "evidence_references",
    "timeline",
    "root_cause",
    "confidence_score",
    "causal_chain",
    "remediation_recommendation",
    "risks",
    "impact",
    "validation_plan",
    "rollback_plan",
    "human_approval_status",
    "changes_applied",
    "execution_allowed",
)

EMBEDDED_SECRETS: tuple[str, ...] = (
    "FakeDbPass2027!",
    "AKIAIOSFODNN7EXAMPLE",
    "FakeSigTokenValue1234567890",
    "SuperHiddenClientSecret77!",
    "ghp_FakeGitHubToken1234567890abcdefgh",
    "sk-FAKEOPENAIKEY1234567890abcdef",
    "HiddenLogPassword999!",
)


class TestApprovalPackageGenerator(unittest.TestCase):
    def test_generates_all_three_artifacts_for_every_incident(self) -> None:
        pipeline = RecoverOpsPipeline()
        generator = ApprovalPackageGenerator()

        with tempfile.TemporaryDirectory() as tmp:
            for incident_file in sorted(INCIDENTS_DIR.glob("*.json")):
                report = pipeline.run_from_json(incident_file)
                paths = generator.export(report, tmp)

                self.assertTrue(paths.approval_package_path.exists())
                self.assertTrue(paths.human_readable_report_path.exists())
                self.assertTrue(paths.investigation_trace_path.exists())
                self.assertEqual(paths.approval_package_path.name, "approval_package.json")
                self.assertEqual(paths.human_readable_report_path.name, "human_readable_report.md")
                self.assertEqual(paths.investigation_trace_path.name, "investigation_trace.json")

                pkg_raw = paths.approval_package_path.read_text(encoding="utf-8")
                md_raw = paths.human_readable_report_path.read_text(encoding="utf-8")
                trace_raw = paths.investigation_trace_path.read_text(encoding="utf-8")

                pkg = json.loads(pkg_raw)
                trace = json.loads(trace_raw)

                # Every required field is present
                for key in REQUIRED_JSON_KEYS:
                    self.assertIn(key, pkg, f"{incident_file.name} missing key '{key}'")

                # Safety defaults strictly enforced
                self.assertEqual(pkg["human_approval_status"], "PENDING")
                self.assertIs(pkg["changes_applied"], False)
                self.assertIs(pkg["execution_allowed"], False)
                self.assertIs(trace["changes_applied"], False)
                self.assertIs(trace["execution_allowed"], False)
                self.assertTrue(trace["audit_trail"])

                # Markdown report includes core headers and safety markers
                self.assertIn("human_approval_status: PENDING", md_raw)
                self.assertIn("changes_applied: false", md_raw)
                self.assertIn("## 9. Validation Plan", md_raw)
                self.assertIn("## 10. Rollback Plan", md_raw)

                # Zero leaked secrets across all three artifacts
                for artifact in (pkg_raw, md_raw, trace_raw):
                    for secret in EMBEDDED_SECRETS:
                        self.assertNotIn(secret, artifact, f"Leaked '{secret}' in {incident_file.name}")

    def test_rejects_changes_applied_or_execution_allowed_true(self) -> None:
        base = {
            "incident_metadata": {"incident_id": "INC-X"},
            "detection_results": {},
            "failure_classification": {},
            "severity": "P2_MEDIUM",
            "evidence_references": {},
            "root_cause": {},
            "confidence_score": 0.5,
            "confidence_pct": 50.0,
            "risks": {},
            "impact": {},
        }
        with self.assertRaises(ValidationError):
            ApprovalPackagePayload(**base, changes_applied=True)
        with self.assertRaises(ValidationError):
            ApprovalPackagePayload(**base, execution_allowed=True)
        with self.assertRaises(ValidationError):
            ApprovalPackagePayload(**base, human_approval_status="AUTO_APPROVED")

    def test_execute_package_always_blocked(self) -> None:
        report = RecoverOpsPipeline().run_from_json(
            INCIDENTS_DIR / "inc_01_db_connection_starvation.json"
        )
        gen = ApprovalPackageGenerator()
        bundle = gen.build_bundle(report)
        with self.assertRaises(ExecutionBlockedError):
            gen.execute_package(bundle.approval_package)


if __name__ == "__main__":
    unittest.main()
