"""Root Cause Diagnosis Agent: isolates root cause, separates symptoms, verifies citations."""

from __future__ import annotations

import re

from recoverops.agents.base import BaseAgent
from recoverops.agents.signatures import find_specific_cause
from recoverops.exceptions import EvidenceIntegrityError
from recoverops.models.common import EvidenceSource, EvidenceStance, FailureDomain, StepStatus
from recoverops.models.diagnosis import (
    CausalLink,
    ConfidenceBreakdown,
    RootCauseDiagnosis,
    SymptomItem,
)
from recoverops.models.evidence import EvidenceItem
from recoverops.models.incidents import (
    DetectedIncident,
    Hypothesis,
    InvestigationResult,
)

_SYMPTOM_PATTERN = re.compile(
    r"\b(?:500|502|503|504|internal server error|timeout|timed out|latency|slow response|retry|queue backlog|error_rate|crashloop|oomkill)\b",
    re.IGNORECASE,
)


class RootCauseDiagnosisAgent(BaseAgent):
    """Determines root cause strictly from retrieved evidence without inventing citations."""

    agent_name = "RootCauseDiagnosisAgent"

    def diagnose(
        self,
        detection: DetectedIncident,
        investigation: InvestigationResult,
    ) -> RootCauseDiagnosis:
        """Produce a verified RootCauseDiagnosis from detection and investigation outputs."""
        t0 = self._start_timer()
        registry = investigation.evidence_index

        # Collect symptoms separated from actual causes.
        symptoms = self._extract_symptoms(investigation.evidence_items, registry)

        if not investigation.hypotheses:
            return self._inconclusive_diagnosis(
                detection,
                investigation,
                symptoms,
                reason="No candidate hypotheses were generated from available telemetry.",
                start_time=t0,
            )

        ranked = sorted(investigation.hypotheses, key=lambda h: h.score, reverse=True)
        winner = ranked[0]

        # Enforce zero fabricated evidence IDs on every hypothesis before proceeding.
        self._verify_evidence_ids(winner.supporting_evidence_ids + winner.contradicting_evidence_ids, registry)

        supporting_ids = list(dict.fromkeys(winner.supporting_evidence_ids))
        contradicting_ids = list(dict.fromkeys(winner.contradicting_evidence_ids))

        if not supporting_ids or winner.score <= 0.15:
            return self._inconclusive_diagnosis(
                detection,
                investigation,
                symptoms,
                reason="Available evidence is insufficient to confirm a specific root cause.",
                start_time=t0,
                alternatives=[h.title for h in ranked[:3]],
            )

        causal_chain = self._build_causal_chain(winner, investigation, registry, symptoms)
        confidence_breakdown = self._calculate_confidence(winner, investigation, registry)

        # Ensure every evidence ID in the diagnosis and causal chain exists in the registry.
        all_cited = list(dict.fromkeys(supporting_ids + [eid for link in causal_chain for eid in link.evidence_ids]))
        self._verify_evidence_ids(all_cited, registry)
        self._verify_evidence_ids(contradicting_ids, registry)
        for sym in symptoms:
            self._verify_evidence_ids(sym.evidence_ids, registry)

        specific = find_specific_cause(investigation.evidence_items)
        if specific:
            root_cause_summary = specific.summary
            all_cited = list(dict.fromkeys(specific.evidence_ids + all_cited))
            causal_chain = [
                CausalLink(
                    step=1,
                    from_event=specific.summary,
                    to_event=symptoms[0].description if symptoms else winner.title,
                    mechanism="Matched a specific failure signature in the cited evidence.",
                    evidence_ids=specific.evidence_ids,
                )
            ]
        else:
            root_cause_summary = self._compose_root_cause_summary(winner, registry)

        limitations = list(investigation.errors)
        if investigation.strategy_used == "generic_fallback":
            limitations.append(
                "Used generic fallback investigation strategy because the failure class was unknown or low-confidence."
            )
        if contradicting_ids:
            limitations.append(
                f"{len(contradicting_ids)} contradicting evidence item(s) were observed and factored into confidence."
            )
        if investigation.untrusted_injection_warnings:
            limitations.append(
                "Untrusted prompt-injection pattern(s) were detected and neutralized inside telemetry data."
            )

        diagnosis = RootCauseDiagnosis(
            incident_id=detection.incident_id,
            winning_hypothesis_id=winner.hypothesis_id,
            domain=winner.category,
            root_cause_summary=root_cause_summary,
            root_cause_service=specific.service if specific else winner.suspected_service,
            cited_evidence_ids=all_cited,
            contradicting_evidence_ids=contradicting_ids,
            symptoms=symptoms,
            causal_chain=causal_chain,
            confidence=confidence_breakdown.final_confidence,
            confidence_breakdown=confidence_breakdown,
            alternative_hypotheses=[
                f"{h.hypothesis_id}: {h.title} (score={h.score:.2f})"
                for h in ranked[1:4]
            ],
            insufficient_evidence=False,
            is_inconclusive=confidence_breakdown.final_confidence < 0.35,
            verified_against_registry=True,
            limitations=limitations,
        )

        self._log_step(
            action="diagnose_root_cause",
            input_summary=f"hypotheses={len(ranked)}, evidence_registry={len(registry)}",
            output_summary=(
                f"Root cause: '{diagnosis.root_cause_summary}' "
                f"(domain={diagnosis.domain.value}, confidence={diagnosis.confidence:.2f}, "
                f"citations={len(diagnosis.cited_evidence_ids)}, symptoms={len(symptoms)})"
            ),
            start_time=t0,
            evidence_ids=tuple(diagnosis.cited_evidence_ids[:15]),
            status=StepStatus.SUCCESS,
            metadata={
                "winning_hypothesis": winner.hypothesis_id,
                "confidence": diagnosis.confidence,
                "verified_against_registry": True,
            },
        )
        return diagnosis

    @staticmethod
    def _verify_evidence_ids(
        evidence_ids: list[str], registry: dict[str, EvidenceItem]
    ) -> None:
        missing = [eid for eid in evidence_ids if eid not in registry]
        if missing:
            raise EvidenceIntegrityError(
                f"Diagnosis attempted to cite unknown/fabricated evidence ID(s): {missing}"
            )

    def _extract_symptoms(
        self,
        evidence_items: list[EvidenceItem],
        registry: dict[str, EvidenceItem],
    ) -> list[SymptomItem]:
        """Identify observable downstream effects distinct from underlying root causes."""
        symptoms: list[SymptomItem] = []
        seen_keys: set[tuple[str, str]] = set()

        for item in evidence_items:
            if item.evidence_id not in registry or item.injection_detected:
                continue
            if item.source == EvidenceSource.METRICS:
                name = str(item.metadata.get("name", "")).lower()
                val = item.metadata.get("value")
                delta = item.metadata.get("delta_ratio")
                is_symptom_metric = (
                    ("error_rate" in name and isinstance(val, (int, float)) and val >= 0.02)
                    or ("latency" in name and isinstance(val, (int, float)) and val >= 500)
                    or (isinstance(delta, (int, float)) and abs(delta) >= 2.0)
                )
                if is_symptom_metric:
                    key = (item.service, name)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        symptoms.append(
                            SymptomItem(
                                symptom_id=f"SYM-{len(symptoms) + 1:03d}",
                                service=item.service,
                                description=f"Metric symptom: {item.summary}",
                                evidence_ids=[item.evidence_id],
                            )
                        )
            elif item.source == EvidenceSource.LOGS:
                level = str(item.metadata.get("level", "")).upper()
                if level in {"ERROR", "CRITICAL", "FATAL"} and _SYMPTOM_PATTERN.search(item.raw_content):
                    key = (item.service, item.summary[:60])
                    if key not in seen_keys and len(symptoms) < 12:
                        seen_keys.add(key)
                        symptoms.append(
                            SymptomItem(
                                symptom_id=f"SYM-{len(symptoms) + 1:03d}",
                                service=item.service,
                                description=f"Observed effect: {item.summary}",
                                evidence_ids=[item.evidence_id],
                            )
                        )
        return symptoms

    def _build_causal_chain(
        self,
        winner: Hypothesis,
        investigation: InvestigationResult,
        registry: dict[str, EvidenceItem],
        symptoms: list[SymptomItem],
    ) -> list[CausalLink]:
        chain: list[CausalLink] = []
        sup_items = [
            registry[eid]
            for eid in winner.supporting_evidence_ids
            if eid in registry and not registry[eid].injection_detected
        ]
        sup_items.sort(key=lambda e: e.timestamp)

        change_items = [
            e
            for e in sup_items
            if e.source in {EvidenceSource.CONFIG, EvidenceSource.DEPLOYMENTS}
        ]
        resource_or_dep_items = [
            e
            for e in sup_items
            if e.source in {EvidenceSource.METRICS, EvidenceSource.DEPENDENCIES}
        ]
        error_log_items = [e for e in sup_items if e.source == EvidenceSource.LOGS]

        step = 1
        if change_items:
            trigger = change_items[0]
            next_desc = (
                resource_or_dep_items[0].summary
                if resource_or_dep_items
                else (error_log_items[0].summary if error_log_items else winner.title)
            )
            chain.append(
                CausalLink(
                    step=step,
                    from_event=trigger.summary,
                    to_event=next_desc,
                    mechanism="Change event altered runtime configuration or code path immediately before anomaly onset.",
                    evidence_ids=[e.evidence_id for e in change_items[:2]],
                )
            )
            step += 1

        if resource_or_dep_items:
            first_res = resource_or_dep_items[0]
            target_desc = (
                error_log_items[0].summary
                if error_log_items
                else (symptoms[0].description if symptoms else "Service degradation")
            )
            chain.append(
                CausalLink(
                    step=step,
                    from_event=first_res.summary,
                    to_event=target_desc,
                    mechanism="Capacity exhaustion or dependency failure propagated errors to dependent callers.",
                    evidence_ids=[e.evidence_id for e in resource_or_dep_items[:2]],
                )
            )
            step += 1

        if error_log_items or symptoms:
            effect_eids = [e.evidence_id for e in error_log_items[:2]] or (
                symptoms[0].evidence_ids[:2] if symptoms else [sup_items[0].evidence_id]
            )
            chain.append(
                CausalLink(
                    step=step,
                    from_event=f"Internal failure in {winner.suspected_service}",
                    to_event=(
                        symptoms[0].description
                        if symptoms
                        else error_log_items[0].summary
                    ),
                    mechanism="User-facing or downstream requests failed, manifesting as observed incident symptoms.",
                    evidence_ids=list(dict.fromkeys(effect_eids)),
                )
            )

        if not chain and sup_items:
            chain.append(
                CausalLink(
                    step=1,
                    from_event=sup_items[0].summary,
                    to_event=winner.title,
                    mechanism="Direct supporting evidence correlated with incident window.",
                    evidence_ids=[e.evidence_id for e in sup_items[:2]],
                )
            )

        return chain

    def _calculate_confidence(
        self,
        winner: Hypothesis,
        investigation: InvestigationResult,
        registry: dict[str, EvidenceItem],
    ) -> ConfidenceBreakdown:
        sup_links = [l for l in winner.evidence_links if l.stance == EvidenceStance.SUPPORTING]
        con_links = [l for l in winner.evidence_links if l.stance == EvidenceStance.CONTRADICTING]

        # 1. Supporting strength saturates smoothly toward 0.60
        raw_sup = sum(l.weight for l in sup_links)
        supporting_score = round(min(0.60, raw_sup * 0.28), 3)

        # 2. Contradicting penalty
        raw_con = sum(l.weight for l in con_links)
        contradicting_penalty = round(min(0.50, raw_con * 0.22), 3)

        # 3. Source diversity bonus (distinct telemetry sources corroborating winner)
        distinct_sources = {
            registry[l.evidence_id].source
            for l in sup_links
            if l.evidence_id in registry
        }
        source_diversity_bonus = round(min(0.20, len(distinct_sources) * 0.06), 3)

        # 4. Temporal alignment bonus: does a supporting change precede first error event?
        first_error = next((e.timestamp for e in investigation.timeline if e.is_error_event), None)
        has_preceding_change = any(
            registry[l.evidence_id].source in {EvidenceSource.CONFIG, EvidenceSource.DEPLOYMENTS}
            and (first_error is None or registry[l.evidence_id].timestamp <= first_error)
            for l in sup_links
            if l.evidence_id in registry
        )
        temporal_alignment = 0.12 if has_preceding_change else 0.04

        # 5. Telemetry completeness score
        expected_sources = 5
        queried_ok = len(set(investigation.sources_queried))
        completeness = round(min(0.08, (queried_ok / expected_sources) * 0.08), 3)

        final = supporting_score + source_diversity_bonus + temporal_alignment + completeness - contradicting_penalty
        cap_note = ""
        # Generic/unknown hypotheses are capped slightly lower to reflect higher uncertainty.
        if winner.category == FailureDomain.UNKNOWN and final > 0.55:
            final = 0.55
            cap_note = " [capped at 0.55 for unknown failure class]"
        final = round(max(0.05, min(0.95, final)), 3)

        explanation = (
            f"supporting={supporting_score:.2f} ({len(sup_links)} items) "
            f"+ diversity={source_diversity_bonus:.2f} ({len(distinct_sources)} sources) "
            f"+ temporal={temporal_alignment:.2f} "
            f"+ completeness={completeness:.2f} ({queried_ok}/{expected_sources} sources) "
            f"- contradicting={contradicting_penalty:.2f} ({len(con_links)} items) "
            f"= {final:.2f}{cap_note}"
        )

        return ConfidenceBreakdown(
            supporting_score=supporting_score,
            contradicting_penalty=contradicting_penalty,
            source_diversity_bonus=source_diversity_bonus,
            temporal_alignment_score=temporal_alignment,
            completeness_score=completeness,
            final_confidence=final,
            explanation=explanation,
        )

    @staticmethod
    def _compose_root_cause_summary(
        winner: Hypothesis, registry: dict[str, EvidenceItem]
    ) -> str:
        sup_items = [registry[eid] for eid in winner.supporting_evidence_ids if eid in registry]
        change_items = [
            e for e in sup_items if e.source in {EvidenceSource.CONFIG, EvidenceSource.DEPLOYMENTS}
        ]
        if change_items:
            return f"{winner.title} — triggered by: {change_items[0].summary}"
        return f"{winner.title}: {winner.description}"

    def _inconclusive_diagnosis(
        self,
        detection: DetectedIncident,
        investigation: InvestigationResult,
        symptoms: list[SymptomItem],
        reason: str,
        start_time: float,
        alternatives: list[str] | None = None,
    ) -> RootCauseDiagnosis:
        breakdown = ConfidenceBreakdown(
            supporting_score=0.0,
            contradicting_penalty=0.0,
            source_diversity_bonus=0.0,
            temporal_alignment_score=0.0,
            completeness_score=round(min(0.08, (len(set(investigation.sources_queried)) / 5.0) * 0.08), 3),
            final_confidence=0.1,
            explanation=reason,
        )
        diag = RootCauseDiagnosis(
            incident_id=detection.incident_id,
            winning_hypothesis_id=None,
            domain=detection.primary_domain,
            root_cause_summary=f"Inconclusive: {reason}",
            root_cause_service=detection.affected_services[0] if detection.affected_services else None,
            cited_evidence_ids=[],
            contradicting_evidence_ids=[],
            symptoms=symptoms,
            causal_chain=[],
            confidence=0.1,
            confidence_breakdown=breakdown,
            alternative_hypotheses=alternatives or [],
            insufficient_evidence=True,
            is_inconclusive=True,
            verified_against_registry=True,
            limitations=[reason],
        )
        self._log_step(
            action="diagnose_root_cause",
            input_summary=f"evidence_registry={len(investigation.evidence_index)}",
            output_summary=diag.root_cause_summary,
            start_time=start_time,
            status=StepStatus.WARNING,
        )
        return diag
