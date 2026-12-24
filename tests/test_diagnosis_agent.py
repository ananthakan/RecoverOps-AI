"""Unit tests for RootCauseDiagnosisAgent."""

from __future__ import annotations

import unittest
from pathlib import Path

from pydantic import ValidationError

from recoverops.agents import DetectionAgent, InvestigationAgent, RootCauseDiagnosisAgent
from recoverops.exceptions import EvidenceIntegrityError
from recoverops.models import (
    ConfidenceBreakdown,
    EvidenceStance,
    FailureDomain,
    HypothesisEvidenceLink,
    RootCauseDiagnosis,
)
from recoverops.tools import JsonFileTelemetrySource

SCENARIOS = Path(__file__).resolve().parent.parent / "data" / "scenarios"


class TestRootCauseDiagnosisAgent(unittest.TestCase):
    def test_diagnoses_with_verified_citations_symptoms_and_causal_chain(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "db_pool_exhaustion.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)
        diag = RootCauseDiagnosisAgent().diagnose(det, inv)

        self.assertTrue(diag.verified_against_registry)
        self.assertFalse(diag.is_inconclusive)
        self.assertGreater(len(diag.cited_evidence_ids), 0)
        self.assertGreater(len(diag.symptoms), 0)
        self.assertGreater(len(diag.causal_chain), 0)
        self.assertGreater(diag.confidence, 0.5)
        for eid in diag.cited_evidence_ids:
            self.assertIn(eid, inv.evidence_index)

    def test_rejects_fabricated_evidence_id(self) -> None:
        source = JsonFileTelemetrySource(SCENARIOS / "db_pool_exhaustion.json")
        det = DetectionAgent().detect(source.get_bundle())
        inv = InvestigationAgent(source).investigate(det)
        # Inject a fake evidence ID into the top hypothesis
        inv.hypotheses[0].evidence_links.append(
            HypothesisEvidenceLink(
                evidence_id="EV-FAKE-9999",
                stance=EvidenceStance.SUPPORTING,
                weight=0.9,
                rationale="Fabricated test link",
            )
        )
        with self.assertRaises(EvidenceIntegrityError):
            RootCauseDiagnosisAgent().diagnose(det, inv)

    def test_model_forbids_conclusive_diagnosis_without_citations(self) -> None:
        with self.assertRaises(ValidationError):
            RootCauseDiagnosis(
                incident_id="INC-X",
                domain=FailureDomain.DATABASE,
                root_cause_summary="No evidence root cause",
                cited_evidence_ids=[],
                confidence=0.8,
                confidence_breakdown=ConfidenceBreakdown(
                    supporting_score=0.5,
                    contradicting_penalty=0.0,
                    source_diversity_bonus=0.1,
                    temporal_alignment_score=0.1,
                    completeness_score=0.08,
                    final_confidence=0.8,
                    explanation="invalid",
                ),
            )


if __name__ == "__main__":
    unittest.main()
