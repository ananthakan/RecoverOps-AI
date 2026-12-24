# RecoverOps-AI Incident Approval Report — INC-DEP-102

> **READ-ONLY ADVISORY REPORT** — `changes_applied: false` | `execution_allowed: false` | `human_approval_status: PENDING`

## 1. Incident Metadata

- **Incident ID:** `INC-DEP-102`
- **Title:** Invoice generator pod restart loop and HTTP 503 responses
- **Reported At:** `2026-12-24T15:45:00+00:00`
- **Severity:** `P0_CRITICAL`
- **Failure Classification:** `deployment` (detected: `unknown`, domain confidence: `0.425`)
- **Investigation Strategy:** `generic_fallback`
- **Affected Services:** billing-gateway, invoice-service
- **Analysis Engine:** `deterministic_agents`
- **Description (sanitized untrusted data):** Multiple pods in invoice-service exited with code 137 shortly after the afternoon release rollout, causing downstream 503 errors.

## 2. Detection Results

- **Anomalous:** `True`
- **Signals Detected:** `10`
- **Summary:** Detected P0_CRITICAL incident in domain 'unknown' (confidence=0.42) affecting billing-gateway, invoice-service with 10 abnormal signal(s).

## 3. Root Cause & Confidence

- **Most Likely Root Cause:** Recent deployment introduced regression in invoice-service — triggered by: Deploy invoice-service v3.8.1 -> v3.8.2 (succeeded): Added unbounded in-process PDF byte cache for repeat downloads
- **Target Service:** `invoice-service`
- **Confidence Score:** `0.95` (**95.0%**)
- **Confidence Rationale:** supporting=0.60 (8 items) + diversity=0.18 (3 sources) + temporal=0.12 + completeness=0.08 (5/5 sources) - contradicting=0.00 (0 items) = 0.95
- **Cited Evidence IDs:** `EV-DEP-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`, `EV-MET-0001`, `EV-MET-0002`, `EV-MET-0003`
- **Registry Verified:** `True` (blocked fake citations: `0`)

## 4. Causal Chain

1. **Deploy invoice-service v3.8.1 -> v3.8.2 (succeeded): Added unbounded in-process PDF byte cache for repeat downloads** → invoice-service memory_utilization_pct=96.8% (baseline=48.0%)  
   *Mechanism:* Change event altered runtime configuration or code path immediately before anomaly onset. | *Evidence:* `EV-DEP-0001`
2. **invoice-service memory_utilization_pct=96.8% (baseline=48.0%)** → INFO log in invoice-service: Pod startup complete on release v3.8.2 with PDF buffer cache enabled  
   *Mechanism:* Capacity exhaustion or dependency failure propagated errors to dependent callers. | *Evidence:* `EV-MET-0001`, `EV-MET-0002`
3. **Internal failure in invoice-service** → Observed effect: ERROR log in billing-gateway: Returning HTTP 503 Service Unavailable for /v1/invoices/render due to unavailable upstream pods  
   *Mechanism:* User-facing or downstream requests failed, manifesting as observed incident symptoms. | *Evidence:* `EV-LOG-0001`, `EV-LOG-0002`

## 5. Investigation Hypotheses

- **HYP-02 — Recent deployment introduced regression in invoice-service** (`deployment`)  
  Supporting: `EV-DEP-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`, `EV-MET-0001`, `EV-MET-0002`, `EV-MET-0003` | Contradicting: none
- **HYP-04 — Compute resource exhaustion (memory/CPU/disk) on billing-gateway** (`compute_resource`)  
  Supporting: `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`, `EV-MET-0001` | Contradicting: none
- **HYP-06 — Unclassified / novel behavioral anomaly in billing-gateway** (`unknown`)  
  Supporting: `EV-LOG-0003`, `EV-LOG-0004`, `EV-LOG-0005`, `EV-MET-0002`, `EV-MET-0003` | Contradicting: none
- **HYP-05 — Upstream or downstream dependency degradation (invoice-service)** (`dependency`)  
  Supporting: `EV-SVC-0001` | Contradicting: `EV-SVC-0002`, `EV-SVC-0003`
- **HYP-01 — Recent configuration change degraded billing-gateway** (`configuration`)  
  Supporting: none | Contradicting: `EV-CFG-0001`
- **HYP-03 — Database saturation or connection pool exhaustion on billing-gateway** (`database`)  
  Supporting: none | Contradicting: `EV-SVC-0003`

## 6. Timeline

| Timestamp | Service | Event Type | Description | Evidence IDs |
| --- | --- | --- | --- | --- |
| `2026-12-24T15:15:00Z` | `invoice-service` | `deployment` | Deploy invoice-service v3.8.1 -> v3.8.2 (succeeded): Added unbounded in-process PDF byte cache for repeat downloads | `EV-DEP-0001` |
| `2026-12-24T15:24:15Z` | `invoice-service` | `log_warning` | WARNING log in invoice-service: Heap usage climbed from 49% to 84% in 6 minutes on v3.8.2 without GC reclamation | `EV-LOG-0002` |
| `2026-12-24T15:29:40Z` | `invoice-service` | `log_error` | ERROR log in invoice-service: OOMKilled: container exceeded 2Gi memory limit; suspected memory leak in v3.8.2 | `EV-LOG-0003` |
| `2026-12-24T15:30:00Z` | `invoice-service` | `metric_anomaly` | invoice-service memory_utilization_pct=96.8% (baseline=48.0%) | `EV-MET-0001` |
| `2026-12-24T15:31:12Z` | `invoice-service` | `log_critical` | CRITICAL log in invoice-service: CrashLoopBackOff detected on 4/6 replicas of v3.8.2; out of memory termination repeating | `EV-LOG-0004` |
| `2026-12-24T15:33:00Z` | `billing-gateway` | `log_error` | ERROR log in billing-gateway: Returning HTTP 503 Service Unavailable for /v1/invoices/render due to unavailable upstream pods | `EV-LOG-0005` |
| `2026-12-24T15:34:00Z` | `invoice-service` | `metric_anomaly` | invoice-service error_rate=0.28ratio (baseline=0.003ratio) | `EV-MET-0002` |
| `2026-12-24T15:34:00Z` | `invoice-service` | `metric_anomaly` | invoice-service latency_p95_ms=2650.0ms (baseline=240.0ms) | `EV-MET-0003` |
| `2026-12-24T15:45:00Z` | `billing-gateway` | `dependency_degraded` | Dependency billing-gateway -> invoice-service (http, status=degraded) | `EV-SVC-0001` |

## 7. Remediation Recommendations (Advisory Only)

### [REM-01] Roll back invoice-service to the previous stable version
- **Target Service:** `invoice-service`
- **Risk Level:** `medium`
- **Executable:** `false` (human approval mandatory)
- **Minimal Change Rationale:** Version rollback is faster and lower risk than rushing a hotfix during an active outage.
- **Expected Impact:** Stops regression immediately and restores baseline error/resource profile.
- **Evidence IDs:** `EV-DEP-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0004`

## 8. Risks & Impact

- **Overall Risk:** `medium`
- **Blast Radius:** Primary service 'invoice-service' plus upstream caller(s): billing-gateway. Total impacted services observed: 2.
- **Affected Services:** billing-gateway, invoice-service
- **Action `REM-01` Risks:** Temporary latency blip while pods/instances cycle.; Verify backward compatibility if database schema migrations ran with the new release.

## 9. Validation Plan

1. **Confirm all replicas report the previous stable version and healthy readiness.** — Expected: 100% ready pods on previous release. (monitor `deployment_ready_replicas`)
2. **Track error rate, memory/CPU trend, and latency for 15 minutes.** — Expected: Metrics stabilize at pre-deployment baseline. (monitor `error_rate, memory_pct, latency_p95_ms`)

## 10. Rollback Plan

1. **Trigger:** Rollback introduces schema incompatibility or fails readiness probes.  
   *Action:* Pause rollout, restore traffic to healthy shard/canary, and prepare a targeted forward-fix patch for invoice-service.  
   *Verification:* Confirm readiness checks pass and error rate stops increasing.

## 11. Human Approval Status

- **Status:** `PENDING`
- **Changes Applied:** `false`
- **Execution Allowed:** `false`
- **Secrets Masked:** `0`
- **Audit Steps Recorded:** `11`

---
_Generated strictly in READ-ONLY mode by RecoverOps-AI. Human approval is required before any operational change._
