# RecoverOps-AI Incident Approval Report — INC-2027-001

> **READ-ONLY ADVISORY REPORT** — `changes_applied: false` | `execution_allowed: false` | `human_approval_status: PENDING`

## 1. Incident Metadata

- **Incident ID:** `INC-2027-001`
- **Title:** Orders API elevated 500 errors and DB pool exhaustion
- **Reported At:** `2026-12-24T14:20:00+00:00`
- **Severity:** `P0_CRITICAL`
- **Failure Classification:** `configuration` (detected: `database`, domain confidence: `0.505`)
- **Investigation Strategy:** `domain_targeted`
- **Affected Services:** api-gateway, orders-service
- **Analysis Engine:** `deterministic_agents`
- **Description (sanitized untrusted data):** Users report checkout failures and HTTP 500 timeouts starting shortly after 14:05 UTC.

## 2. Detection Results

- **Anomalous:** `True`
- **Signals Detected:** `10`
- **Summary:** Detected P0_CRITICAL incident in domain 'database' (confidence=0.51) affecting api-gateway, orders-service with 10 abnormal signal(s).

## 3. Root Cause & Confidence

- **Most Likely Root Cause:** Recent configuration change degraded orders-service — triggered by: Config change on orders-service (CFG-CHG-412): db_pool_max_connections: 50 -> 5
- **Target Service:** `orders-service`
- **Confidence Score:** `0.95` (**95.0%**)
- **Confidence Rationale:** supporting=0.60 (6 items) + diversity=0.18 (3 sources) + temporal=0.12 + completeness=0.08 (5/5 sources) - contradicting=0.00 (0 items) = 0.95
- **Cited Evidence IDs:** `EV-CFG-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0005`, `EV-MET-0001`
- **Registry Verified:** `True` (blocked fake citations: `0`)

### Missing Information
- No deployments evidence retrieved for this incident window.

## 4. Causal Chain

1. **Config change on orders-service (CFG-CHG-412): db_pool_max_connections: 50 -> 5** → orders-service db_conn_pool_utilization_pct=99.2% (baseline=42.0%)  
   *Mechanism:* Change event altered runtime configuration or code path immediately before anomaly onset. | *Evidence:* `EV-CFG-0001`
2. **orders-service db_conn_pool_utilization_pct=99.2% (baseline=42.0%)** → WARNING log in orders-service: db_pool wait time exceeding 800ms; active=5/5 idle=0  
   *Mechanism:* Capacity exhaustion or dependency failure propagated errors to dependent callers. | *Evidence:* `EV-MET-0001`
3. **Internal failure in orders-service** → Observed effect: ERROR log in orders-service: Database connection pool exhausted: timeout acquiring postgres connection after 5000ms  
   *Mechanism:* User-facing or downstream requests failed, manifesting as observed incident symptoms. | *Evidence:* `EV-LOG-0001`, `EV-LOG-0002`

## 5. Investigation Hypotheses

- **HYP-01 — Recent configuration change degraded orders-service** (`configuration`)  
  Supporting: `EV-CFG-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0005`, `EV-MET-0001` | Contradicting: none
- **HYP-03 — Database saturation or connection pool exhaustion on api-gateway** (`database`)  
  Supporting: `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0005`, `EV-MET-0001` | Contradicting: `EV-SVC-0002`
- **HYP-05 — Upstream or downstream dependency degradation (orders-service)** (`dependency`)  
  Supporting: `EV-SVC-0001` | Contradicting: `EV-SVC-0002`
- **HYP-02 — Recent deployment introduced regression in api-gateway** (`deployment`)  
  Supporting: none | Contradicting: none
- **HYP-04 — Compute resource exhaustion (memory/CPU/disk) on api-gateway** (`compute_resource`)  
  Supporting: none | Contradicting: `EV-MET-0004`

## 6. Timeline

| Timestamp | Service | Event Type | Description | Evidence IDs |
| --- | --- | --- | --- | --- |
| `2026-12-24T14:02:00Z` | `orders-service` | `config_change` | Config change on orders-service (CFG-CHG-412): db_pool_max_connections: 50 -> 5 | `EV-CFG-0001` |
| `2026-12-24T14:06:10Z` | `orders-service` | `log_warning` | WARNING log in orders-service: db_pool wait time exceeding 800ms; active=5/5 idle=0 | `EV-LOG-0001` |
| `2026-12-24T14:07:05Z` | `orders-service` | `log_error` | ERROR log in orders-service: Database connection pool exhausted: timeout acquiring postgres connection after 5000ms | `EV-LOG-0002` |
| `2026-12-24T14:07:45Z` | `orders-service` | `log_error` | ERROR log in orders-service: Database connection pool exhausted: too many waiting callers for db_pool | `EV-LOG-0003` |
| `2026-12-24T14:08:12Z` | `api-gateway` | `log_error` | ERROR log in api-gateway: HTTP 500 Internal Server Error returned for POST /v1/orders: upstream timeout | `EV-LOG-0004` |
| `2026-12-24T14:09:30Z` | `orders-service` | `log_critical` | CRITICAL log in orders-service: Database pool exhausted across all workers; 22% of requests failing with query timeout | `EV-LOG-0005` |
| `2026-12-24T14:10:00Z` | `orders-service` | `metric_anomaly` | orders-service db_conn_pool_utilization_pct=99.2% (baseline=42.0%) | `EV-MET-0001` |
| `2026-12-24T14:12:00Z` | `api-gateway` | `metric_anomaly` | api-gateway error_rate=0.16ratio (baseline=0.003ratio) | `EV-MET-0005` |
| `2026-12-24T14:12:00Z` | `orders-service` | `metric_anomaly` | orders-service error_rate=0.22ratio (baseline=0.004ratio) | `EV-MET-0002` |
| `2026-12-24T14:12:00Z` | `orders-service` | `metric_anomaly` | orders-service latency_p95_ms=3420.0ms (baseline=180.0ms) | `EV-MET-0003` |
| `2026-12-24T14:20:00Z` | `api-gateway` | `dependency_degraded` | Dependency api-gateway -> orders-service (http, status=degraded) | `EV-SVC-0001` |

## 7. Remediation Recommendations (Advisory Only)

### [REM-01] Revert only the offending configuration key(s) on orders-service
- **Target Service:** `orders-service`
- **Risk Level:** `low`
- **Executable:** `false` (human approval mandatory)
- **Minimal Change Rationale:** Targeted key-level revert isolates the regression with minimal blast radius.
- **Expected Impact:** Restores previous stable operating threshold and clears cascading errors.
- **Evidence IDs:** `EV-CFG-0001`, `EV-LOG-0001`, `EV-LOG-0002`, `EV-LOG-0003`, `EV-LOG-0005`

## 8. Risks & Impact

- **Overall Risk:** `low`
- **Blast Radius:** Primary service 'orders-service' plus upstream caller(s): api-gateway. Total impacted services observed: 2.
- **Affected Services:** api-gateway, orders-service
- **Action `REM-01` Risks:** Brief connection reset or config reload jitter.; May re-expose the original reason the config change was attempted (review ticket first).

## 9. Validation Plan

1. **Verify orders-service loaded the reverted configuration value.** — Expected: Active runtime config matches last-known-good value. (monitor `config_checksum / startup_config_log`)
2. **Monitor primary error rate and latency for 10 minutes.** — Expected: Error rate returns below 2% and p95 latency returns near baseline. (monitor `error_rate, latency_p95_ms`)
3. **Confirm downstream symptoms subside across dependent services.** — Expected: No new timeout/5xx bursts. (monitor `downstream_error_rate`)

## 10. Rollback Plan

1. **Trigger:** Error rate worsens or new startup errors appear within 5 minutes.  
   *Action:* Re-apply the snapshot captured immediately before the revert on orders-service and freeze further changes.  
   *Verification:* Confirm service health check passes and escalate to incident commander.

## 11. Human Approval Status

- **Status:** `PENDING`
- **Changes Applied:** `false`
- **Execution Allowed:** `false`
- **Secrets Masked:** `0`
- **Audit Steps Recorded:** `11`

---
_Generated strictly in READ-ONLY mode by RecoverOps-AI. Human approval is required before any operational change._
