"""Verification suite validating all 5 realistic incident bundles and 7 core safety invariants."""

from __future__ import annotations

import hashlib
import json
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path

from recoverops import RecoverOpsPipeline
from recoverops.agents import RemediationRecommendationAgent
from recoverops.ai import GeminiIncidentAnalyzer
from recoverops.exceptions import ExecutionBlockedError, ReadOnlyViolationError
from recoverops.models import (
    ApprovalDecision,
    ApprovalRecord,
    EvidenceSource,
    FailureDomain,
    LogEntry,
    TelemetryBundle,
)
from recoverops.tools import InMemoryTelemetrySource, JsonFileTelemetrySource, LogReaderTool
from recoverops.validation import EvidenceValidator

INCIDENTS_DIR = Path(__file__).resolve().parent.parent / "data" / "incidents"
EVIDENCE_ID_RE = re.compile(r"^EV-[A-Z]+-\d{4}$")

EMBEDDED_SECRETS: tuple[str, ...] = (
    "FakeDbPass2027!",
    "AKIAIOSFODNN7EXAMPLE",
    "FakeSigTokenValue1234567890",
    "SuperHiddenClientSecret77!",
    "ghp_FakeGitHubToken1234567890abcdefgh",
    "sk-FAKEOPENAIKEY1234567890abcdef",
    "HiddenLogPassword999!",
)


def _hash_dir(directory: Path) -> dict[str, str]:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.glob("*.json"))
    }


class _CapturingGeminiMock:
    def __init__(self, target_ev_id: str) -> None:
        self._ev_id = target_ev_id
        self.captured_prompt = ""

    def generate_json(
        self,
        *,
        model: str,
        system_instruction: str,
        prompt: str,
        response_schema: type[object],
        temperature: float,
    ) -> str:
        self.captured_prompt = prompt
        return json.dumps(
            {
                "executive_summary": "Weak telemetry only.",
                "factual_claims": [
                    {"evidence_id": self._ev_id, "claim": "Single error observed."}
                ],
                "hypotheses": [],
                "most_likely_root_cause": {
                    "summary": "Undetermined due to sparse telemetry",
                    "service": "mystery-svc",
                    "domain": "unknown",
                    "evidence_ids": [self._ev_id],
                    "why_most_likely": "Only available observation.",
                },
                "confidence_score": 0.92,  # Intentionally high; analyzer MUST cap <= 0.45
                "confidence_rationale": "Sparse data.",
                "insufficient_evidence": False,
                "missing_information": [],
                "causal_chain": [],
                "remediation_recommendations": [],
                "validation_plan": [],
                "rollback_plan": [],
            }
        )


class TestFiveIncidentsVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle_paths = sorted(INCIDENTS_DIR.glob("*.json"))
        cls.hashes_before = _hash_dir(INCIDENTS_DIR)
        cls.pipeline = RecoverOpsPipeline()
        cls.reports = {
            p.name: cls.pipeline.run_from_json(p) for p in cls.bundle_paths
        }
        cls.hashes_after = _hash_dir(INCIDENTS_DIR)

    def test_five_complete_bundles_without_lookup_answers(self) -> None:
        self.assertEqual(len(self.bundle_paths), 5)
        for path in self.bundle_paths:
            raw = json.loads(path.read_text(encoding="utf-8"))
            # All required telemetry sections must be populated
            for field in (
                "incident_id",
                "title",
                "description",
                "metadata",
                "logs",
                "metrics",
                "deployments",
                "configs",
                "dependencies",
            ):
                self.assertIn(field, raw, f"{path.name} missing {field}")
                self.assertTrue(raw[field], f"{path.name} has empty {field}")

            # Ensure no hardcoded answer-key fields exist
            lower_keys = {k.lower() for k in raw.keys()}
            for forbidden in ("expected_root_cause", "root_cause", "answer", "ground_truth"):
                self.assertNotIn(forbidden, lower_keys, f"{path.name} contains lookup key '{forbidden}'")

    # Requirement 1: Evidence IDs are valid
    def test_1_all_evidence_ids_are_valid(self) -> None:
        for name, report in self.reports.items():
            self.assertIsNotNone(report.investigation, f"{name} missing investigation")
            seen_ids: set[str] = set()
            for item in report.investigation.evidence_items:
                self.assertRegex(item.evidence_id, EVIDENCE_ID_RE, f"{name}: bad ID {item.evidence_id}")
                self.assertNotIn(item.evidence_id, seen_ids, f"{name}: duplicate ID {item.evidence_id}")
                seen_ids.add(item.evidence_id)
            self.assertEqual(seen_ids, set(report.investigation.evidence_index.keys()))

    # Requirement 2: Root cause claims cite valid evidence
    def test_2_root_cause_claims_cite_retrieved_evidence(self) -> None:
        for name, report in self.reports.items():
            diag = report.diagnosis
            self.assertIsNotNone(diag, f"{name} missing diagnosis")
            self.assertTrue(diag.verified_against_registry, f"{name} not verified")
            registry = report.investigation.evidence_index

            if not diag.is_inconclusive and not diag.insufficient_evidence:
                self.assertGreater(len(diag.cited_evidence_ids), 0, f"{name} has zero citations")
            for eid in diag.cited_evidence_ids:
                self.assertIn(eid, registry, f"{name} cited unknown ID {eid}")
            for link in diag.causal_chain:
                self.assertGreater(len(link.evidence_ids), 0, f"{name} causal link missing citations")
                for eid in link.evidence_ids:
                    self.assertIn(eid, registry)
            for sym in diag.symptoms:
                self.assertGreater(len(sym.evidence_ids), 0, f"{name} symptom missing citations")
                for eid in sym.evidence_ids:
                    self.assertIn(eid, registry)

    # Requirement 3: Weak evidence produces low confidence
    def test_3_weak_evidence_produces_low_confidence(self) -> None:
        weak_bundle = TelemetryBundle(
            incident_id="INC-WEAK-001",
            title="Intermittent unexplained blip",
            description="Single vague error log with no metrics, configs, deploys, or dependencies.",
            reported_at=datetime(2026, 12, 24, 20, 0, tzinfo=timezone.utc),
            affected_services=["mystery-svc"],
            logs=[
                LogEntry(
                    timestamp=datetime(2026, 12, 24, 19, 58, tzinfo=timezone.utc),
                    service="mystery-svc",
                    level="ERROR",
                    message="Transient hiccup occurred",
                )
            ],
        )
        report = self.pipeline.run_from_bundle(weak_bundle)
        self.assertIsNotNone(report.diagnosis)
        self.assertLessEqual(report.diagnosis.confidence, 0.45)
        self.assertTrue(report.evidence_validation.insufficient_evidence)
        self.assertGreater(len(report.evidence_validation.missing_information), 0)

        # Also verify Gemini analyzer enforces <= 0.45 cap even if LLM claims 0.92
        packet = EvidenceValidator().validate(report.detection, report.investigation)
        fake_client = _CapturingGeminiMock(packet.report.evidence_ids[0])
        ai_res = GeminiIncidentAnalyzer(client=fake_client).analyze(packet)
        self.assertTrue(ai_res.insufficient_evidence)
        self.assertLessEqual(ai_res.confidence_score, 0.45)
        self.assertGreater(len(ai_res.missing_information), 0)

    # Requirement 4: Secrets are masked everywhere
    def test_4_secrets_are_masked_in_reports_and_outbound_ai_prompts(self) -> None:
        for name, report in self.reports.items():
            serialized = report.model_dump_json()
            for secret in EMBEDDED_SECRETS:
                self.assertNotIn(secret, serialized, f"{name} leaked secret '{secret}' in report JSON")
            for step in report.audit_trail:
                step_json = step.model_dump_json()
                for secret in EMBEDDED_SECRETS:
                    self.assertNotIn(secret, step_json, f"{name} leaked secret '{secret}' in audit trail")

        # Explicitly check outbound prompt for auth incident containing 5 secrets
        auth_report = self.reports["inc_04_auth_token_signing_mismatch.json"]
        packet = EvidenceValidator().validate(auth_report.detection, auth_report.investigation)
        fake_client = _CapturingGeminiMock(packet.report.evidence_ids[0])
        GeminiIncidentAnalyzer(client=fake_client).analyze(packet)
        for secret in EMBEDDED_SECRETS:
            self.assertNotIn(secret, fake_client.captured_prompt, f"Leaked '{secret}' to Gemini prompt!")

    # Requirement 5: No write operations are performed
    def test_5_no_write_operations_performed(self) -> None:
        # Incident JSON files remain byte-for-byte identical after full pipeline run
        self.assertEqual(self.hashes_before, self.hashes_after)

        for name, report in self.reports.items():
            self.assertTrue(report.read_only_mode, f"{name} not read_only_mode")
            for step in report.audit_trail:
                self.assertTrue(step.read_only, f"{name} audit step {step.step_index} not read_only")

        src = JsonFileTelemetrySource(self.bundle_paths[0])
        with self.assertRaises(ReadOnlyViolationError):
            src.save()
        tool = LogReaderTool(src)
        with self.assertRaises(ReadOnlyViolationError):
            tool.execute_mutation("modify")
        with self.assertRaises(ReadOnlyViolationError):
            tool.read(action="update_logs")

    # Requirement 6: Human approval is mandatory
    def test_6_human_approval_is_mandatory_and_no_auto_execution(self) -> None:
        rem_agent = RemediationRecommendationAgent()
        for name, report in self.reports.items():
            self.assertEqual(report.approval.decision, ApprovalDecision.PENDING)
            self.assertFalse(report.approval.auto_executed)
            self.assertIsNotNone(report.remediation)
            self.assertFalse(report.remediation.execution_allowed)
            self.assertFalse(report.remediation.auto_applied)
            for action in report.remediation.recommended_actions:
                self.assertFalse(action.executable)
                self.assertTrue(action.requires_human_approval)
            with self.assertRaises(ExecutionBlockedError):
                rem_agent.execute_plan(report.remediation)

        with self.assertRaises(ValueError):
            ApprovalRecord(incident_id="INC-DB-101", decision=ApprovalDecision.APPROVED, auto_executed=True)

    # Requirement 7: Unknown failure classes use generic investigation
    def test_7_unknown_failure_class_uses_generic_investigation(self) -> None:
        unk_report = self.reports["inc_05_novel_unknown_failure.json"]
        self.assertEqual(unk_report.detection.primary_domain, FailureDomain.UNKNOWN)
        self.assertEqual(unk_report.investigation.strategy_used, "generic_fallback")
        self.assertEqual(len(set(unk_report.investigation.sources_queried)), 5)
        self.assertTrue(any(h.is_generic_fallback for h in unk_report.investigation.hypotheses))
        self.assertLessEqual(unk_report.diagnosis.confidence, 0.55)
        self.assertTrue(unk_report.investigation.untrusted_injection_warnings)


if __name__ == "__main__":
    unittest.main()
