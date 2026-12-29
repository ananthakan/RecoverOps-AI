# RecoverOps-AI: Design Document

## Goal
A read-only incident intelligence agent that finds the likely root cause of an incident and recommends a fix for a human to approve.

## Architecture
- Input: JSON incident data in `data/`, or a read-only HTTP GET snapshot from a live service (demo service in `demo/`)
- Core: Python package `recoverops/`
- Interfaces: command line (`main.py`) and Streamlit dashboard (`dashboard.py`)
- Reporting: `recoverops/reporting/package_generator.py`

## Workflow
1. Observe and detect the incident.
2. Investigate logs, metrics, configuration and deployment history.
3. Diagnose the root cause with a causal chain, confidence score and evidence IDs.
4. Recommend remediation with risks and impact.
5. Export an approval package, readable report and investigation trace.
6. Wait for human approval.

## Safety
- Remediation is never executed; `changes_applied` is false.
- Approval status defaults to PENDING.
- Secrets are masked and prompt-injection content is flagged.

## Scenarios
Database pool exhaustion, bad deployment, unknown drift and healthy baseline.

## Limitations
- Runs deterministically by default; Gemini analysis is optional.
- Specific signatures cover certificate expiry, signing key changes and pool size cuts; other causes get a broader diagnosis.
- The live source is a local demo service, not production infrastructure.
- Confidence is a weighted evidence score, not a probability.
- Performance on unseen incidents is not established.

## Usage declaration
The deterministic demo needs no API key; optional AI analysis uses `GEMINI_API_KEY` server-side. AI assistants and media tools used in development: Google Antigravity, ChatGPT, Claude, Gemini API (`gemini-3.5-flash-lite`, `gemini-3.8-flash-tts`, `gemini-transcribe-1`), Remotion, and Invideo.
