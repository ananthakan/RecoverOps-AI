# RecoverOps-AI

Read-only, multi-agent **Incident Intelligence Backend** with **Google Gemini API** integration and a **Human Approval Dashboard**, built for the **SHAASTRA 2027 Self-Healing Platform** hackathon.

## Architecture

```text
Incident Data
     |
     v
Python Evidence Collection   (DetectionAgent + InvestigationAgent, 5 READ-ONLY tools)
     |
     v
Evidence Validation          (EvidenceValidator: re-mask secrets, fence untrusted data, detect gaps)
     |
     v
Gemini AI Analysis           (GeminiIncidentAnalyzer: structured JSON, citations verified, no fabrication)
     |
     v
Structured JSON Output       (IncidentReport Pydantic model)
     |
     v
Approval Dashboard           (dashboard.py: Streamlit human review, NO auto-execution, NO keys exposed)
```

## Security & Grounding Guardrails

- **Environment-based authentication**: `GEMINI_API_KEY` (and optional `GEMINI_MODEL`, defaulting to `gemini-3.5-flash-lite`) are loaded server-side via `python-dotenv` / environment variables. API keys are **never** requested, rendered, or exposed in the Streamlit frontend.
- **Mask before send**: `SecretMasker` redacts passwords, API keys, bearer tokens, JWTs, AWS keys, private keys, and DB URL passwords during tool ingestion, again inside `EvidenceValidator`, and once more immediately before sending the prompt to Gemini.
- **Evidence-only reasoning & citation checks**: Every factual claim, hypothesis support/contradiction link, root cause, causal chain step, and remediation action must cite exact retrieved evidence IDs (`EV-LOG-0001`, `EV-MET-0001`, etc.). Unverified/fabricated citations returned by the LLM are blocked (or raise `EvidenceIntegrityError` in strict mode) and penalize confidence.
- **Insufficient evidence handling**: When evidence coverage is weak or root-cause citations are missing, `insufficient_evidence=True` is enforced, confidence is capped at `0.45`, and missing information is explicitly listed.
- **Untrusted data defense**: Logs and incident descriptions are sanitized, stripped of control characters, flagged for prompt-injection patterns, and wrapped in `<UNTRUSTED_* trust="untrusted">` delimiters.
- **Strictly read-only / human approval**: Neither the agents, Gemini, nor the Approval Dashboard execute any changes (`execution_allowed=False`, `auto_applied=False`).

## Setup & Usage

1. Configure your environment variable (see `.env.example`):

   ```powershell
   copy .env.example .env
   # Edit .env and set GEMINI_API_KEY=<your-key>
   ```

2. Run the CLI with or without Gemini:

   ```powershell
   # Deterministic baseline
   .\venv\Scripts\python.exe main.py data\scenarios\db_pool_exhaustion.json

   # Full pipeline with Gemini AI Analysis
   .\venv\Scripts\python.exe main.py data\scenarios\db_pool_exhaustion.json --gemini

   # Full structured JSON output
   .\venv\Scripts\python.exe main.py data\scenarios\unknown_drift_incident.json --gemini --json
   ```

3. Launch the Approval Dashboard:

   ```powershell
   .\venv\Scripts\streamlit.exe run dashboard.py
   ```

4. Run the test suite:

   ```powershell
   .\venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

## Level 2

- **Approval package:** recommendation, risks, validation and rollback plan, human decision. Nothing is executed.
- **Live source (local demo service):** `python demo/checkout_service.py`, then `python main.py --live http://127.0.0.1:8765` (wait 20 s for the fault), or "Pull live snapshot" in the dashboard.
- **Request More Investigation:** attach additional telemetry for the same incident and re-run. The new result needs a new decision.
- **Persistence:** decisions, uploaded bundles and packages are kept in `output/state/`.

## Submission Artifacts

- **Design Document & Usage Declaration:** [DESIGN.md](DESIGN.md)
- **Approval Packages & Reasoning Traces:** [submission/](submission/) and [output/approval_packages/](output/approval_packages/) (`approval_package.json`, `human_readable_report.md`, `investigation_trace.json`)
- **Presentation:** [submission/RecoverOps-AI_Level2_Redesigned.pptx](submission/RecoverOps-AI_Level2_Redesigned.pptx) (10-slide Dark DevOps deck exported from Google Slides) · [submission/RecoverOps-AI_Level2.pptx](submission/RecoverOps-AI_Level2.pptx)
- **Demo Video (1080p, English voiceover & captions):** [submission/RecoverOps-AI_Demo.mp4](submission/RecoverOps-AI_Demo.mp4)
