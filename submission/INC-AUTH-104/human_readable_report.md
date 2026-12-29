# RecoverOps-AI Incident Approval Report — INC-AUTH-104

> **READ-ONLY ADVISORY REPORT** — `changes_applied: false` | `execution_allowed: false` | `human_approval_status: PENDING`

## 1. Incident Metadata

- **Incident ID:** `INC-AUTH-104`
- **Title:** Sudden spike in 401 Unauthorized and 403 Forbidden across user APIs
- **Reported At:** `2026-12-24T17:40:00+00:00`
- **Severity:** `P0_CRITICAL`
- **Failure Classification:** `authentication` (detected: `authentication`, domain confidence: `0.877`)
- **Investigation Strategy:** `domain_targeted`
- **Affected Services:** auth-gateway, profile-service
- **Analysis Engine:** `deterministic_agents`
- **Description (sanitized untrusted data):** Authenticated mobile and web clients began receiving 401 Unauthorized errors immediately after routine key rotation activity.

## 2. Detection Results

- **Anomalous:** `True`
- **Signals Detected:** `7`
- **Summary:** Detected P0_CRITICAL incident in domain 'authentication' (confidence=0.88) affecting auth-gateway, profile-service with 7 abnormal signal(s).

## 3. Root Cause & Confidence

- **Most Likely Root Cause:** Signing key change broke token verification: Config change on auth-gateway (CFG-AUTH-551): jwt_active_key_id: jwt-2026-q3 -> jwt-2026-q4-rotated; jwt_accept_previous_key: true -> false
- **Target Service:** `auth-gateway`
- **Confidence Score:** `0.78` (**78.0%**)
- **Confidence Rationale:** supporting=0.60 (5 items) + diversity=0.06 (1 sources) + temporal=0.04 + completeness=0.08 (5/5 sources) - contradicting=0.00 (0 items) = 0.78
- **Cited Evidence IDs:** `EV-CFG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`, `EV-LOG-0001`, `EV-LOG-0005`
- **Registry Verified:** `True` (blocked fake citations: `0`)

## 4. Causal Chain

1. **Signing key change broke token verification: Config change on auth-gateway (CFG-AUTH-551): jwt_active_key_id: jwt-2026-q3 -> jwt-2026-q4-rotated; jwt_accept_previous_key: true -> false** → Metric symptom: auth-gateway error_rate=0.36ratio (baseline=0.008ratio)  
   *Mechanism:* Matched a specific failure signature in the cited evidence. | *Evidence:* `EV-CFG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`

## 5. Investigation Hypotheses

- **HYP-06 — Authentication or credential failure on auth-gateway** (`authentication`)  
  Supporting: `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`, `EV-LOG-0005` | Contradicting: none
- **HYP-01 — Recent configuration change degraded auth-gateway** (`configuration`)  
  Supporting: `EV-CFG-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0004`, `EV-LOG-0005` | Contradicting: none
- **HYP-02 — Recent deployment introduced regression in auth-gateway** (`deployment`)  
  Supporting: `EV-DEP-0001`, `EV-MET-0001` | Contradicting: none
- **HYP-03 — Database saturation or connection pool exhaustion on auth-gateway** (`database`)  
  Supporting: none | Contradicting: none
- **HYP-04 — Compute resource exhaustion (memory/CPU/disk) on auth-gateway** (`compute_resource`)  
  Supporting: none | Contradicting: `EV-MET-0003`
- **HYP-05 — Upstream or downstream dependency degradation (auth-gateway)** (`dependency`)  
  Supporting: none | Contradicting: `EV-SVC-0001`, `EV-SVC-0002`

## 6. Timeline

| Timestamp | Service | Event Type | Description | Evidence IDs |
| --- | --- | --- | --- | --- |
| `2026-12-23T22:00:00Z` | `auth-gateway` | `deployment` | Deploy auth-gateway v2.8.8 -> v2.9.0 (succeeded): Updated JWKS polling interval to 300s | `EV-DEP-0001` |
| `2026-12-24T17:19:00Z` | `auth-gateway` | `config_change` | Config change on auth-gateway (CFG-AUTH-551): jwt_active_key_id: jwt-2026-q3 -> jwt-2026-q4-rotated; jwt_accept_previous_key: true -> false | `EV-CFG-0001` |
| `2026-12-24T17:21:18Z` | `auth-gateway` | `log_error` | ERROR log in auth-gateway: 401 Unauthorized: JWT signature mismatch while validating Authorization: Bearer [REDACTED_TOKEN] | `EV-LOG-0002` |
| `2026-12-24T17:22:05Z` | `auth-gateway` | `log_error` | ERROR log in auth-gateway: 401 Unauthorized: invalid token signature for session issuer=identity-core | `EV-LOG-0003` |
| `2026-12-24T17:23:30Z` | `profile-service` | `log_error` | ERROR log in profile-service: 403 Forbidden: access denied due to unverified jwt token claims from auth-gateway | `EV-LOG-0004` |
| `2026-12-24T17:25:00Z` | `auth-gateway` | `log_critical` | CRITICAL log in auth-gateway: Authentication failure rate exceeded 35%; jwt verification failing for existing active tokens | `EV-LOG-0005` |
| `2026-12-24T17:26:00Z` | `auth-gateway` | `metric_anomaly` | auth-gateway error_rate=0.36ratio (baseline=0.008ratio) | `EV-MET-0001` |
| `2026-12-24T17:26:00Z` | `profile-service` | `metric_anomaly` | profile-service error_rate=0.21ratio (baseline=0.004ratio) | `EV-MET-0002` |

## 7. Remediation Recommendations (Advisory Only)

### [REM-01] Restore a grace period for the previous signing key
- **Target Service:** `auth-gateway`
- **Risk Level:** `low`
- **Executable:** `false` (human approval mandatory)
- **Minimal Change Rationale:** Minimal-blast-radius containment protects reliability when facing novel failure modes.
- **Expected Impact:** Reduces incident spread while preserving clean forensic state.
- **Evidence IDs:** `EV-CFG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`

## 8. Risks & Impact

- **Overall Risk:** `low`
- **Blast Radius:** Primary service 'auth-gateway' plus upstream caller(s): profile-service. Total impacted services observed: 2.
- **Affected Services:** auth-gateway, profile-service
- **Action `REM-01` Risks:** Partial mitigation if underlying anomaly involves multiple interacting factors.

## 9. Validation Plan

1. **Signature mismatch errors stop and 401/403 rates return to baseline.** — Expected: Signature mismatch errors stop and 401/403 rates return to baseline. (monitor `error_rate`)

## 10. Rollback Plan

1. **Trigger:** Error rate or metric drift worsens after manual change.  
   *Action:* Undo the single applied delta and engage cross-team SME escalation.  
   *Verification:* Confirm metrics return to pre-change state.

## 11. Human Approval Status

- **Status:** `PENDING`
- **Changes Applied:** `false`
- **Execution Allowed:** `false`
- **Secrets Masked:** `10`
- **Audit Steps Recorded:** `11`

---
_Generated strictly in READ-ONLY mode by RecoverOps-AI. Human approval is required before any operational change._
