"""Tests for Evidence Validation, Gemini AI Analysis, and Approval Dashboard safety."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from recoverops import RecoverOpsPipeline
from recoverops.agents import DetectionAgent, InvestigationAgent
from recoverops.ai import GeminiAPIError, GeminiIncidentAnalyzer
from recoverops.exceptions import EvidenceIntegrityError
from recoverops.models import ApprovalRecord, EvidenceSource
from recoverops.tools import JsonFileTelemetrySource
from recoverops.validation import EvidenceValidator

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class _FakeGeminiClient:
    """Mock Gemini client that captures outbound prompts and returns canned JSON."""

    def __init__(self, payload: dict[str, object] | str) -> None:
        self._payload = payload
        self.captured_prompt: str = ""
        self.captured_system: str = ""
        self.captured_model: str = ""

    def generate_json(
        self,
        *,
        model: str,
        system_instruction: str,
        prompt: str,
        response_schema: type[object],
        temperature: float,
    ) -> str:
        self.captured_model = model
        self.captured_system = system_instruction
        self.captured_prompt = prompt
        if isinstance(self._payload, str):
            return self._payload
        return json.dumps(self._payload)


def _valid_payload(
    *,
    rc_ids: list[str],
    extra_fake_id: str | None = None,
    confidence: float = 0.88,
    insufficient: bool = False,
) -> dict[str, object]:
    cited_for_claim = list(rc_ids)
    if extra_fake_id:
        cited_for_claim.append(extra_fake_id)
    return {
        "executive_summary": "Config change reduced DB pool max connections from 50 to 5, causing timeouts.",
        "factual_claims": [
            {"evidence_id": rc_ids[0], "claim": "Pool max changed from 50 to 5."},
            *(
                [{"evidence_id": extra_fake_id, "claim": "Fabricated log line"}]
                if extra_fake_id
                else []
            ),
        ],
        "hypotheses": [
            {
                "hypothesis_id": "H1",
                "title": "Bad config change lowered DB pool size",
                "category": "configuration",
                "suspected_service": "orders-service",
                "supporting_evidence": [
                    {"evidence_id": rc_ids[0], "claim": "Config diff lowered pool max to 5."}
                ],
                "contradicting_evidence": [],
                "comparison_summary": "Strongly supported by preceding config diff and pool saturation metrics.",
            },
            {
                "hypothesis_id": "H2",
                "title": "Database server outage",
                "category": "database",
                "suspected_service": "orders-postgres",
                "supporting_evidence": [],
                "contradicting_evidence": [
                    {"evidence_id": rc_ids[-1], "claim": "No outage evidence on DB host itself."}
                ],
                "comparison_summary": "Contradicted by healthy DB server status.",
            },
        ],
        "most_likely_root_cause": {
            "summary": "db_pool_max_connections lowered from 50 to 5 on orders-service",
            "service": "orders-service",
            "domain": "configuration",
            "evidence_ids": cited_for_claim,
            "why_most_likely": "Preceded error onset and directly explains pool saturation.",
        },
        "confidence_score": confidence,
        "confidence_rationale": "Strong temporal alignment across config, metrics, and logs.",
        "insufficient_evidence": insufficient,
        "missing_information": [],
        "causal_chain": [
            {
                "step": 1,
                "from_event": "Config CFG-CHG-412 lowered db_pool_max_connections to 5",
                "to_event": "Pool exhausted under normal traffic",
                "mechanism": "Insufficient connection slots caused request queueing and timeouts.",
                "evidence_ids": [rc_ids[0]],
            }
        ],
        "remediation_recommendations": [
            {
                "action_id": "REM-01",
                "title": "Revert db_pool_max_connections from 5 to 50",
                "target_service": "orders-service",
                "description": "Restore only the modified pool size key in config store.",
                "minimal_change_rationale": "Minimal single-key revert.",
                "risk_level": "low",
                "risks": ["Brief config reload jitter"],
                "expected_impact": "Eliminates pool timeouts.",
                "prerequisites": ["On-call approval"],
                "evidence_ids": [rc_ids[0]],
            }
        ],
        "validation_plan": [
            {
                "step": 1,
                "check": "Monitor db_conn_pool_utilization_pct for 10 min",
                "expected_outcome": "Utilization drops below 60%",
                "signal_to_monitor": "db_conn_pool_utilization_pct",
            }
        ],
        "rollback_plan": [
            {
                "step": 1,
                "trigger_condition": "DB CPU spikes above 90%",
                "action": "Restore prior snapshot and shed non-critical traffic",
                "verification": "DB CPU returns below 70%",
            }
        ],
    }


class TestEvidenceValidatorAndGemini(unittest.TestCase):
    def _build_packet(self, scenario_name: str):
        source = JsonFileTelemetrySource(SCENARIOS / scenario_name)
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)
        return EvidenceValidator().validate(det, inv), det, inv

    def test_masks_secrets_before_sending_to_gemini(self) -> None:
        packet, _, _ = self._build_packet("unknown_drift_incident.json")
        fake_ids = [packet.report.evidence_ids[0], packet.report.evidence_ids[-1]]
        client = _FakeGeminiClient(_valid_payload(rc_ids=fake_ids, insufficient=True, confidence=0.9))
        analyzer = GeminiIncidentAnalyzer(model="gemini-test", client=client)

        result = analyzer.analyze(packet)

        # Ensure raw secrets NEVER appear in the outbound Gemini prompt
        for secret in (
            "sk-TESTFAKEKEY1234567890abcdef",
            "SuperSecretPass99",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ):
            self.assertNotIn(secret, client.captured_prompt)

        # Insufficient evidence caps confidence at <= 0.45 and populates missing_information
        self.assertTrue(result.insufficient_evidence)
        self.assertLessEqual(result.confidence_score, 0.45)
        self.assertGreater(len(result.missing_information), 0)
        self.assertFalse(result.execution_allowed)
        self.assertFalse(result.auto_applied)
        self.assertIn("UNTRUSTED_EVIDENCE_REGISTRY", client.captured_prompt)
        self.assertIn("NEVER", client.captured_system)

    def test_blocks_fabricated_evidence_ids_in_safe_mode(self) -> None:
        packet, _, _ = self._build_packet("db_pool_exhaustion.json")
        cfg_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-CFG-"))
        log_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-LOG-"))
        client = _FakeGeminiClient(
            _valid_payload(rc_ids=[cfg_id, log_id], extra_fake_id="EV-FAKE-9999", confidence=0.90)
        )
        analyzer = GeminiIncidentAnalyzer(model="gemini-test", strict_citations=False, client=client)

        result = analyzer.analyze(packet)
        self.assertFalse(result.verified_against_registry)
        self.assertIn("EV-FAKE-9999", result.fabricated_citations_blocked)
        self.assertNotIn("EV-FAKE-9999", result.cited_evidence_ids)
        self.assertNotIn("EV-FAKE-9999", result.most_likely_root_cause.evidence_ids)
        self.assertLess(result.confidence_score, 0.90)

    def test_strict_mode_raises_on_fabricated_evidence_id(self) -> None:
        packet, _, _ = self._build_packet("db_pool_exhaustion.json")
        cfg_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-CFG-"))
        client = _FakeGeminiClient(
            _valid_payload(rc_ids=[cfg_id], extra_fake_id="EV-HALLUCINATED-0001")
        )
        analyzer = GeminiIncidentAnalyzer(model="gemini-test", strict_citations=True, client=client)
        with self.assertRaises(EvidenceIntegrityError):
            analyzer.analyze(packet)

    def test_handles_fenced_and_invalid_json(self) -> None:
        packet, _, _ = self._build_packet("db_pool_exhaustion.json")
        cfg_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-CFG-"))
        fenced = "```json\n" + json.dumps(_valid_payload(rc_ids=[cfg_id])) + "\n```"
        result = GeminiIncidentAnalyzer(client=_FakeGeminiClient(fenced)).analyze(packet)
        self.assertTrue(result.verified_against_registry)

        bad_client = _FakeGeminiClient("this is not json")
        with self.assertRaises(GeminiAPIError):
            GeminiIncidentAnalyzer(client=bad_client).analyze(packet)

    def test_full_pipeline_with_gemini_stage(self) -> None:
        packet, _, _ = self._build_packet("db_pool_exhaustion.json")
        cfg_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-CFG-"))
        met_id = next(eid for eid in packet.report.evidence_ids if eid.startswith("EV-MET-"))
        analyzer = GeminiIncidentAnalyzer(
            model="gemini-2.5-flash",
            client=_FakeGeminiClient(_valid_payload(rc_ids=[cfg_id, met_id])),
        )
        pipeline = RecoverOpsPipeline(gemini_analyzer=analyzer)
        report = pipeline.run_from_json(SCENARIOS / "db_pool_exhaustion.json")

        self.assertIsNotNone(report.evidence_validation)
        self.assertIsNotNone(report.gemini_analysis)
        self.assertTrue(report.gemini_analysis.verified_against_registry)
        self.assertEqual(len(report.gemini_analysis.hypotheses), 2)
        self.assertTrue(report.security_summary["gemini_completed"])
        self.assertIn(EvidenceSource.DEPLOYMENTS, report.evidence_validation.sources_missing)
        # Ensure full report serializes cleanly to structured JSON
        parsed = json.loads(report.model_dump_json())
        self.assertEqual(parsed["approval"]["auto_executed"], False)

    def test_approval_record_forbids_auto_execution(self) -> None:
        with self.assertRaises(ValueError):
            ApprovalRecord(incident_id="INC-1", auto_executed=True)

    def test_dashboard_does_not_expose_api_key_inputs(self) -> None:
        dashboard_src = (Path(__file__).resolve().parent.parent / "dashboard.py").read_text(encoding="utf-8")
        self.assertNotIn('os.getenv("GEMINI_API_KEY")', dashboard_src)
        self.assertNotIn("type=\"password\"", dashboard_src)


if __name__ == "__main__":
    unittest.main()
