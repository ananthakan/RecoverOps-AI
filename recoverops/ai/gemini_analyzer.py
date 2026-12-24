"""Google Gemini API integration with strict secret masking and citation verification."""

from __future__ import annotations

import json
import os
import time
from time import perf_counter
from typing import Any, Protocol

from dotenv import load_dotenv
from pydantic import ValidationError

from recoverops.ai.prompts import SYSTEM_INSTRUCTION, build_analysis_prompt
from recoverops.exceptions import AgentError, EvidenceIntegrityError
from recoverops.models.ai_analysis import (
    GeminiAnalysisPayload,
    GeminiAnalysisResult,
    GeminiCausalStepPayload,
    GeminiEvidenceRef,
    GeminiHypothesisPayload,
    GeminiRemediationPayload,
)
from recoverops.models.common import StepStatus
from recoverops.models.remediation import RollbackStep, ValidationStep
from recoverops.security.audit import AuditRecorder
from recoverops.security.masking import SecretMasker
from recoverops.validation.evidence_validator import ValidatedEvidencePacket

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
INSUFFICIENT_EVIDENCE_MAX_CONFIDENCE = 0.45


class GeminiAPIError(AgentError):
    """Raised when the Gemini API call fails or returns unparseable JSON."""


class GeminiClientProtocol(Protocol):
    """Minimal injectable interface for unit testing without live API calls."""

    def generate_json(
        self,
        *,
        model: str,
        system_instruction: str,
        prompt: str,
        response_schema: type[GeminiAnalysisPayload],
        temperature: float,
    ) -> str:
        """Return a raw JSON string conforming to GeminiAnalysisPayload."""


class _GoogleGenAIClientAdapter:
    """Thin adapter around the official google-genai SDK (`google.genai.Client`)."""

    def __init__(self, api_key: str) -> None:
        try:
            from google import genai
            from google.genai import types
        except ImportError as exc:
            raise GeminiAPIError(
                "google-genai package is not installed. Run: pip install google-genai"
            ) from exc

        self._genai = genai
        self._types = types
        self._client = genai.Client(api_key=api_key)

    def generate_json(
        self,
        *,
        model: str,
        system_instruction: str,
        prompt: str,
        response_schema: type[GeminiAnalysisPayload],
        temperature: float,
    ) -> str:
        config = self._types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=temperature,
            response_mime_type="application/json",
            response_schema=response_schema,
        )
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                response = self._client.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=config,
                )
                break
            except Exception as exc:
                last_exc = exc
                err_text = str(exc)
                is_transient = any(
                    tok in err_text for tok in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")
                )
                if is_transient and attempt < 2:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                # Never leak API keys inside exception strings
                raise GeminiAPIError(f"Gemini API request failed: {exc}") from exc
        else:
            raise GeminiAPIError(f"Gemini API request failed: {last_exc}")

        text = getattr(response, "text", None)
        if not text:
            raise GeminiAPIError("Gemini API returned an empty response.")
        return text


def get_gemini_config_status() -> dict[str, object]:
    """Return safe, non-secret status indicating whether Gemini env auth is configured."""
    load_dotenv(override=False)
    has_key = bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
    return {
        "configured": has_key,
        "auth_env_var": "GEMINI_API_KEY" if os.getenv("GEMINI_API_KEY") else ("GOOGLE_API_KEY" if os.getenv("GOOGLE_API_KEY") else None),
        "model": model,
    }


class GeminiIncidentAnalyzer:
    """Runs Gemini AI reasoning strictly over masked, validated evidence packets."""

    agent_name = "GeminiAIAnalysis"

    def __init__(
        self,
        *,
        model: str | None = None,
        temperature: float = 0.1,
        strict_citations: bool = False,
        audit: AuditRecorder | None = None,
        masker: SecretMasker | None = None,
        client: GeminiClientProtocol | None = None,
    ) -> None:
        load_dotenv(override=False)
        self.model = (
            model
            or os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip()
            or DEFAULT_GEMINI_MODEL
        )
        self.temperature = temperature
        self.strict_citations = strict_citations
        self._masker = masker or SecretMasker()
        self._audit = audit or AuditRecorder(masker=self._masker)
        self._client = client

    def _get_client(self) -> GeminiClientProtocol:
        if self._client is not None:
            return self._client
        api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if not api_key:
            raise GeminiAPIError(
                "Gemini API key not configured. Set GEMINI_API_KEY in your environment or .env file."
            )
        self._client = _GoogleGenAIClientAdapter(api_key=api_key)
        return self._client

    def analyze(self, packet: ValidatedEvidencePacket) -> GeminiAnalysisResult:
        """Send masked, validated evidence to Gemini and verify the structured JSON output."""
        t0 = perf_counter()
        if not packet.report.is_valid_for_ai:
            msg = "Evidence packet contains no items valid for AI analysis."
            self._audit.record(
                agent_name=self.agent_name,
                action="gemini_analyze",
                input_summary=f"incident_id={packet.report.incident_id}, evidence=0",
                output_summary=msg,
                status=StepStatus.SKIPPED,
                duration_ms=(perf_counter() - t0) * 1000.0,
            )
            raise GeminiAPIError(msg)

        # Defense-in-depth: mask prompt right before transmission to external API.
        masked_prompt_res = self._masker.mask_text(
            build_analysis_prompt(packet.serialized_context)
        )
        total_secrets_masked = (
            packet.report.secrets_masked_on_rescan + masked_prompt_res.masked_count
        )

        try:
            client = self._get_client()
            raw_json = client.generate_json(
                model=self.model,
                system_instruction=SYSTEM_INSTRUCTION,
                prompt=masked_prompt_res.text,
                response_schema=GeminiAnalysisPayload,
                temperature=self.temperature,
            )
        except GeminiAPIError as exc:
            self._audit.record(
                agent_name=self.agent_name,
                action="gemini_analyze",
                input_summary=(
                    f"incident_id={packet.report.incident_id}, model={self.model}, "
                    f"evidence={packet.report.total_evidence_items}"
                ),
                output_summary=f"Gemini API call failed: {exc}",
                status=StepStatus.ERROR,
                duration_ms=(perf_counter() - t0) * 1000.0,
            )
            raise

        payload = self._parse_payload(raw_json)
        result = self._verify_and_build_result(
            payload=payload,
            packet=packet,
            secrets_masked_before_send=total_secrets_masked,
        )

        status = StepStatus.WARNING if result.validation_warnings else StepStatus.SUCCESS
        self._audit.record(
            agent_name=self.agent_name,
            action="gemini_analyze",
            tool_name=f"gemini:{self.model}",
            read_only=True,
            input_summary=(
                f"incident_id={packet.report.incident_id}, evidence={packet.report.total_evidence_items}, "
                f"secrets_masked_before_send={total_secrets_masked}"
            ),
            output_summary=(
                f"Root cause='{result.most_likely_root_cause.summary}', "
                f"confidence={result.confidence_score:.2f}, "
                f"hypotheses={len(result.hypotheses)}, "
                f"citations={len(result.cited_evidence_ids)}, "
                f"blocked_fake_citations={len(result.fabricated_citations_blocked)}"
            ),
            evidence_ids=tuple(result.cited_evidence_ids[:20]),
            status=status,
            duration_ms=(perf_counter() - t0) * 1000.0,
            warnings=tuple(result.validation_warnings),
            metadata={
                "model": self.model,
                "insufficient_evidence": result.insufficient_evidence,
                "execution_allowed": False,
            },
        )
        return result

    @staticmethod
    def _parse_payload(raw_json: str) -> GeminiAnalysisPayload:
        cleaned = raw_json.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()

        try:
            data: Any = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise GeminiAPIError(f"Gemini response was not valid JSON: {exc}") from exc

        try:
            return GeminiAnalysisPayload.model_validate(data)
        except ValidationError as exc:
            raise GeminiAPIError(
                f"Gemini JSON did not match required structured schema: {exc}"
            ) from exc

    def _verify_and_build_result(
        self,
        *,
        payload: GeminiAnalysisPayload,
        packet: ValidatedEvidencePacket,
        secrets_masked_before_send: int,
    ) -> GeminiAnalysisResult:
        """Strip/block fabricated evidence IDs, mask outputs, enforce confidence caps."""
        registry = packet.evidence_registry
        blocked: list[str] = []
        valid_cited: list[str] = []
        warnings: list[str] = list(packet.report.warnings)

        def _filter_id_list(ids: list[str]) -> list[str]:
            kept: list[str] = []
            for eid in ids:
                if eid in registry:
                    kept.append(eid)
                    if eid not in valid_cited:
                        valid_cited.append(eid)
                else:
                    if eid not in blocked:
                        blocked.append(eid)
            return list(dict.fromkeys(kept))

        def _filter_refs(refs: list[GeminiEvidenceRef]) -> list[GeminiEvidenceRef]:
            kept: list[GeminiEvidenceRef] = []
            for ref in refs:
                if ref.evidence_id in registry:
                    if ref.evidence_id not in valid_cited:
                        valid_cited.append(ref.evidence_id)
                    kept.append(
                        GeminiEvidenceRef(
                            evidence_id=ref.evidence_id,
                            claim=self._masker.mask_text(ref.claim).text,
                        )
                    )
                else:
                    if ref.evidence_id not in blocked:
                        blocked.append(ref.evidence_id)
            return kept

        verified_claims = _filter_refs(payload.factual_claims)

        verified_hypotheses = [
            GeminiHypothesisPayload(
                hypothesis_id=h.hypothesis_id,
                title=self._masker.mask_text(h.title).text,
                category=h.category,
                suspected_service=h.suspected_service,
                supporting_evidence=_filter_refs(h.supporting_evidence),
                contradicting_evidence=_filter_refs(h.contradicting_evidence),
                comparison_summary=self._masker.mask_text(h.comparison_summary).text,
            )
            for h in payload.hypotheses
        ]

        rc = payload.most_likely_root_cause
        rc_ids = _filter_id_list(rc.evidence_ids)
        verified_rc = rc.model_copy(
            update={
                "summary": self._masker.mask_text(rc.summary).text,
                "why_most_likely": self._masker.mask_text(rc.why_most_likely).text,
                "evidence_ids": rc_ids,
            }
        )

        verified_chain = [
            GeminiCausalStepPayload(
                step=idx,
                from_event=self._masker.mask_text(step.from_event).text,
                to_event=self._masker.mask_text(step.to_event).text,
                mechanism=self._masker.mask_text(step.mechanism).text,
                evidence_ids=_filter_id_list(step.evidence_ids),
            )
            for idx, step in enumerate(payload.causal_chain, start=1)
        ]

        verified_remediation = [
            GeminiRemediationPayload(
                action_id=rem.action_id,
                title=self._masker.mask_text(rem.title).text,
                target_service=rem.target_service,
                description=self._masker.mask_text(rem.description).text,
                minimal_change_rationale=self._masker.mask_text(rem.minimal_change_rationale).text,
                risk_level=rem.risk_level,
                risks=[self._masker.mask_text(r).text for r in rem.risks],
                expected_impact=self._masker.mask_text(rem.expected_impact).text,
                prerequisites=[self._masker.mask_text(p).text for p in rem.prerequisites],
                evidence_ids=_filter_id_list(rem.evidence_ids),
            )
            for rem in payload.remediation_recommendations
        ]

        if blocked:
            msg = f"Blocked {len(blocked)} unverified/fabricated evidence ID(s) from Gemini output: {', '.join(blocked)}"
            if self.strict_citations:
                raise EvidenceIntegrityError(msg)
            warnings.append(msg)

        # Merge known missing info from Evidence Validation with Gemini's list.
        missing_info = list(
            dict.fromkeys(
                [self._masker.mask_text(m).text for m in payload.missing_information]
                + list(packet.report.missing_information)
            )
        )

        insufficient = (
            payload.insufficient_evidence
            or packet.report.insufficient_evidence
            or len(rc_ids) == 0
        )
        confidence = round(payload.confidence_score, 3)
        rationale = self._masker.mask_text(payload.confidence_rationale).text

        if insufficient and confidence > INSUFFICIENT_EVIDENCE_MAX_CONFIDENCE:
            confidence = INSUFFICIENT_EVIDENCE_MAX_CONFIDENCE
            warnings.append(
                f"Confidence capped at {INSUFFICIENT_EVIDENCE_MAX_CONFIDENCE:.2f} because evidence is insufficient or root cause lacked verified citations."
            )
            rationale = f"{rationale} [Capped at {INSUFFICIENT_EVIDENCE_MAX_CONFIDENCE:.2f} due to insufficient evidence]"

        if insufficient and not missing_info:
            missing_info.append(
                "Additional correlated logs, metrics, deployment history, or configuration diffs are required."
            )

        if blocked and not self.strict_citations:
            # Penalize confidence when the LLM attempted to cite non-existent IDs.
            penalty = min(0.30, 0.10 * len(blocked))
            confidence = round(max(0.05, confidence - penalty), 3)
            rationale = f"{rationale} [Penalized -{penalty:.2f} for unverified citations]"

        validation_plan = [
            ValidationStep(
                step=idx,
                check=self._masker.mask_text(v.check).text,
                expected_outcome=self._masker.mask_text(v.expected_outcome).text,
                signal_to_monitor=v.signal_to_monitor,
            )
            for idx, v in enumerate(payload.validation_plan, start=1)
        ]

        rollback_plan = [
            RollbackStep(
                step=idx,
                trigger_condition=self._masker.mask_text(r.trigger_condition).text,
                action=self._masker.mask_text(r.action).text,
                verification=self._masker.mask_text(r.verification).text,
            )
            for idx, r in enumerate(payload.rollback_plan, start=1)
        ]

        return GeminiAnalysisResult(
            incident_id=packet.report.incident_id,
            model_used=self.model,
            executive_summary=self._masker.mask_text(payload.executive_summary).text,
            factual_claims=verified_claims,
            hypotheses=verified_hypotheses,
            most_likely_root_cause=verified_rc,
            confidence_score=confidence,
            confidence_rationale=rationale,
            insufficient_evidence=insufficient,
            missing_information=missing_info,
            causal_chain=verified_chain,
            remediation_recommendations=verified_remediation,
            validation_plan=validation_plan,
            rollback_plan=rollback_plan,
            cited_evidence_ids=valid_cited,
            verified_against_registry=len(blocked) == 0,
            fabricated_citations_blocked=blocked,
            secrets_masked_before_send=secrets_masked_before_send,
            validation_warnings=warnings,
            execution_allowed=False,
            auto_applied=False,
        )
