# AhjinFlow S9-A: Dual-Track Autonomous Remediation FSM — Technical Design & Acceptance Criteria

- **Document Status:** Design & Acceptance Specification (Revised for All 5 Pre-Implementation Clarifications)
- **Governing Contracts (Strictly Unweakened):**
  - `TDS v1.6.6` (`§2.3`, `§3.1–§3.4`, `§5.1–§5.3`, `§7.1–§7.4`, `§8.3–§8.6`)
  - `TDS v1.6.7 / RFC-001` (`Schema 1.1.0`, `39` Feature-Ban-compliant features)
  - S8 Freeze Record: [`docs/S8_CLOSURE_AND_MODEL_FREEZE.md`](S8_CLOSURE_AND_MODEL_FREEZE.md)
  - Calibrated Baselines (`params.yaml`): `L_base_gateway = 115.56 ms`, `L_SLO = 346.68 ms`, `m_rec = 1.150` (`CleanWindow P95 <= 132.89 ms`), `g_min = 0.90`, `r < 0.005`

---

## 1. Scope & Architectural Separation of Concerns

The **S9-A Dual-Track FSM** orchestrates automated **pre-breach prevention (Fast Path)** and **post-breach recovery (Slow Path)** per service/stack incident while strictly decoupling prediction, incident declaration, action authorization, execution, and recovery verification:

1. **External Watchdog Authority (`TDS §3.1`):** Exclusively computes per-tick (`10 s`) nominal SLO verdicts (`CLEAN`, `BREACH`, `NO_VERDICT`) and `2.0 s` `/healthz` liveness status (`>= 15.0 s` refusal → Availability Failure). The FSM never overrides watchdog incident declarations.
2. **No LLM on Fast Path:** Pre-breach warnings are handled strictly by deterministic, priority-ordered, bounded rules (`P_warn = 0.9584` + allow-listed heuristic match), never an LLM call.
3. **Dual Clock-Domain Contract (FSM Timers vs. Signed Tickets):**
   - **Internal FSM & Watchdog Timers (Monotonic Domain):** All FSM stage deadlines (`480 s`, `15 s`, `100 s`, `90 s`, `120 s`, `30 s`), cooldowns (`300 s`, `480 s`), reopen guards (`600 s`), and `/healthz` restore windows (`10 s`, `15 s`) **must** use `time.monotonic()` (or an injected monotonic test clock) so intra-process durations are immune to wall-clock jumps.
   - **Cross-Process Signed Tickets & Audit Timestamps (Unix Epoch UTC Domain):** Because `time.monotonic()` is boot/process-scoped and cannot be compared consistently across separate signer, FSM, and `proxy` processes (or across process restarts), every ticket `expires_at` field and `AuditLedger` timestamp **must** use **`float` Unix Epoch UTC seconds (`time.time()`, seconds since `1970-01-01T00:00:00Z`)**. Both the signer (`system:fast_path_policy_v1` / `OperatorSimulator`) and `platform_core/proxy/main.py` evaluate `expires_at` against `time.time()` using the identical two-sided window `now_utc < expires_at <= now_utc + 300.0`. Deterministic test harnesses inject independent `monotonic_fn` and `utc_epoch_fn` clocks rather than mixing clock domains. *(Clock-Drift Recommendation for Phase 4+: When signer and proxy run on separate hosts/containers, enforce NTP/chrony synchronization with bounded skew <= `1.0 s` and keep short-lived fast-path TTLs >= `15.0 s`—default `30.0 s`—so normal sub-second clock skew never triggers spurious `401` rejections.)*
4. **Closed-Loop Scope (`§8.3`, `§8.6`):**
   - Eligible fast-path self-healing targets: `order-service` (`worker_lock` / queue saturation → restart) and `gateway` (`traffic_surge` → bulk throttle).
   - `memory_leak` restarts (`payment-service`) clear heap state (`exit` / `/admin/reset`) and characterize **Time Bought** before Chaos Daemon re-arms after `60 s` (`§8.6`).
   - `network_drop` and `crash` feed Slow-Path RCA, operator-approved recovery / respawn, and claim verification.

---

## 2. Canonical `18` States & State Diagram

Excluding the initial `[*]` pseudo-state, the Dual-Track FSM defines exactly **18 named states**:

1. `NORMAL` *(nominal monitoring)*
2. `PRE_BREACH_WARNING` *(active `480 s` fast-path prediction watch)*
3. `FAST_PATH_EXECUTING` *(bound fast-path dispatch in flight, `<= 15 s`)*
4. `FAST_PATH_VERIFYING` *(post-action liveness + hysteresis + CleanWindow check, `<= 100 s`)*
5. `PRE_BREACH_RESOLVED` *(fast-path success outcome; transitions into `NORMAL` with `300 s` cooldown)*
6. `EXPIRED_NO_BREACH` *(480 s warning window elapsed cleanly; transitions into `NORMAL` with a `480 s` post-expiry refractory cooldown)*
7. `TRIGGERED` *(watchdog-confirmed SLO breach or liveness failure)*
8. `SUPPRESSED` *(child symptom linked to active parent/root incident)*
9. `INVESTIGATING` *(slow-path Z-score RCA & snapshot capture, `<= 90 s`)*
10. `CANCELLED` *(terminal: resolved naturally via `CleanWindow` before recovery dispatch)*
11. `TIMED_OUT` *(transient RCA timeout marker → `ESCALATED_MANUAL`)*
12. `AWAITING_APPROVAL` *(signed plan pending human/simulator operator Ed25519 signature, `<= 120 s`)*
13. `EXECUTING_RECOVERY` *(slow-path signed action in flight, `<= 30 s`)*
14. `RECOVERY_FAILED` *(transient slow-path proxy/execution failure → `ESCALATED_MANUAL`)*
15. `VERIFYING` *(post-recovery `15 s` warmup + `60 s` `CleanWindow` within `<= 90 s`)*
16. `RESOLVED` *(terminal recovery completion unless reopened within `600 s`)*
17. `REOPENED` *(breach recurrence within `600 s` of `RESOLVED`; checks `flap_count`)*
18. `ESCALATED_MANUAL` *(terminal fail-safe state halting autonomous actions)*

```mermaid
stateDiagram-v2
    [*] --> NORMAL

    %% Fast-Path Pre-Breach Track
    NORMAL --> PRE_BREACH_WARNING: "P >= 0.9584 & cooldown expired"
    PRE_BREACH_WARNING --> FAST_PATH_EXECUTING: "Heuristic Priority 1->2->3 matches"
    PRE_BREACH_WARNING --> EXPIRED_NO_BREACH: "480s window expires cleanly (stays armed on P drop)"
    EXPIRED_NO_BREACH --> NORMAL: "Arm 480s post-expiry refractory cooldown"
    PRE_BREACH_WARNING --> TRIGGERED: "12 TickBreach or /healthz >= 15s"

    FAST_PATH_EXECUTING --> FAST_PATH_VERIFYING: "Proxy/Gateway 2xx <= 15s"
    FAST_PATH_EXECUTING --> ESCALATED_MANUAL: "Error / 429 / 401 / 403 / 15s timeout"
    FAST_PATH_VERIFYING --> PRE_BREACH_RESOLVED: "/healthz<=10s, P<0.50 (6 ticks) & CleanWindow"
    FAST_PATH_VERIFYING --> TRIGGERED: "Breach, 100s timeout, or /healthz>10s (Self-Induced)"
    PRE_BREACH_RESOLVED --> NORMAL: "Arm 300s pre-breach cooldown"

    %% Slow-Path Post-Breach Track
    NORMAL --> TRIGGERED: "12 TickBreach or /healthz >= 15s (bypasses cooldowns)"
    TRIGGERED --> SUPPRESSED: "Upstream/root fault already active"
    TRIGGERED --> INVESTIGATING: "First/root fault (90s RCA timer)"

    SUPPRESSED --> INVESTIGATING: "Parent terminal & child still breaching"
    SUPPRESSED --> CANCELLED: "Parent terminal & child CleanWindow"

    INVESTIGATING --> CANCELLED: "CleanWindow satisfied during RCA"
    INVESTIGATING --> TIMED_OUT: "90s RCA timer expired"
    TIMED_OUT --> ESCALATED_MANUAL
    INVESTIGATING --> AWAITING_APPROVAL: "S_plan validated (120s timer)"

    AWAITING_APPROVAL --> EXECUTING_RECOVERY: "Valid Ed25519 signature & Stale-Plan OK"
    AWAITING_APPROVAL --> ESCALATED_MANUAL: "Stale-Plan Guard trip, bad auth, or 120s timeout"

    EXECUTING_RECOVERY --> VERIFYING: "Proxy 200/204 or throttle 200 <= 30s"
    EXECUTING_RECOVERY --> RECOVERY_FAILED: "Error or 30s timeout"
    RECOVERY_FAILED --> ESCALATED_MANUAL

    VERIFYING --> RESOLVED: "15s post-/healthz warmup + 60s CleanWindow <= 90s"
    VERIFYING --> ESCALATED_MANUAL: "90s VERIFYING timer exhausted"

    RESOLVED --> REOPENED: "Breach recurs within 600s"
    REOPENED --> INVESTIGATING: "flap_count <= 2"
    REOPENED --> ESCALATED_MANUAL: "flap_count > 2"
```

---

## 3. Formal Transition Matrix & Deterministic Policies

### 3.1 Transition Table (`TDS §5.1–§5.3`)

| Source | Event / Guard Condition | Target | Budget / Timer | Side Effects & Evidence Required |
|---|---|---|---|---|
| `NORMAL` | `model_prob >= 0.9584`, `now_mono >= cooldown_until`, no active incident | `PRE_BREACH_WARNING` | Arm `480.0 s` warning timer | Snapshot `39`-feature hash; log `p_warn` onset (does **not** authorize action yet) |
| `NORMAL` | `consecutive_breaches >= 12` OR `healthz_refusal_sec >= 15.0` (**bypasses any `cooldown_until`**) | `TRIGGERED` | — | Record `t_onset` and watchdog confirmation |
| `PRE_BREACH_WARNING` | Independent deterministic heuristic matches in Priority `1 → 2 → 3` (§3.2) | `FAST_PATH_EXECUTING` | `15.0 s` exec timer | Construct bound `system:fast_path_policy_v1` ticket (§6.1) or gateway throttle request; write audit block **before** dispatch |
| `PRE_BREACH_WARNING` | `elapsed >= 480.0 s` without breach or heuristic action | `EXPIRED_NO_BREACH` → `NORMAL` | **`480.0 s` post-expiry refractory** | Set **`cooldown_until = now_mono + 480.0`** (`TDS §1.2` false-alert refractory); blocks re-entering `PRE_BREACH_WARNING` even if `P >= 0.9584` persists (§3.3) |
| `PRE_BREACH_WARNING` | `consecutive_breaches >= 12` OR `healthz_refusal_sec >= 15.0` | `TRIGGERED` | — | Cancel warning timer; retain `t_warn` for lead telemetry |
| `FAST_PATH_EXECUTING` | HTTP `200`/`204` within `<= 15.0 s` | `FAST_PATH_VERIFYING` | `100.0 s` verify timer | Record dispatch completion; require `/healthz <= 10.0 s` if restart was dispatched |
| `FAST_PATH_EXECUTING` | Timeout `> 15.0 s`, conn error, or HTTP `400/401/403/429/500` | `ESCALATED_MANUAL` | — | Halt autonomous retries; log failure detail |
| `FAST_PATH_VERIFYING` | `/healthz <= 10.0 s` (restarts only), `model_prob < 0.50` (`P_hyst`) for `6` consecutive `10 s` ticks, AND `CleanWindow` satisfied | `PRE_BREACH_RESOLVED` → `NORMAL` | `300.0 s` cooldown | Set `self_induced_breach = False`; set `cooldown_until = now + 300.0` |
| `FAST_PATH_VERIFYING` | Restart `/healthz > 10.0 s`, OR `consecutive_breaches >= 12`, OR `elapsed > 100.0 s` | `TRIGGERED` | — | Set `fast_path_failed = True`; set **`self_induced_breach = True`** if caused by restart (`TDS §5.2`) |
| `ANY (non-terminal)` | `bulk_rps_10s > 10.0` (`theta_bulk_renew`) while prior throttle active | *(Keep Current State)* | `TTL = 900.0 s` | Renew `POST /admin/rate_limit?client=bulk_worker&rps=5.0`; append audit entry |
| `TRIGGERED` | Root/upstream incident already active (`root_t_onset <= current_t_onset` or caller breaching) | `SUPPRESSED` | — | Link `parent_incident_id`; suppress redundant actions |
| `TRIGGERED` | First/root incident (`parent_incident_id is None`) | `INVESTIGATING` | `90.0 s` RCA timer | Run frozen Z-score RCA Ranker + capture `S_plan` (`60 s` smoothed `P95_snap`, `r_snap`) |
| `SUPPRESSED` | Parent terminal & child still breaching | `INVESTIGATING` | `90.0 s` RCA timer | Promote child with fresh `S_plan` |
| `SUPPRESSED` | Parent terminal & child satisfies `CleanWindow` | `CANCELLED` | — | Close child cleanly |
| `INVESTIGATING` | `CleanWindow` satisfied before plan dispatch | `CANCELLED` | — | Record self-recovery |
| `INVESTIGATING` | `elapsed > 90.0 s` without validated plan | `TIMED_OUT` → `ESCALATED_MANUAL` | — | Emit RCA timeout alert |
| `INVESTIGATING` | Validated recovery plan `(action, target, S_plan)` created within `<= 90.0 s` | `AWAITING_APPROVAL` | `120.0 s` approval timer | Commit `plan_id` & `state_snapshot_hash`; await signed `OperatorSimulator` approval |
| `AWAITING_APPROVAL` | Valid `Ed25519` ticket received within `<= 120.0 s` AND Stale-Plan Guard (§4.2) passes | `EXECUTING_RECOVERY` | `30.0 s` exec timer | Verify domain prefix, two-sided expiry, non-replayed nonce; write pre-dispatch ledger record |
| `AWAITING_APPROVAL` | Bad signature/nonce, Stale-Plan Guard trip, or `elapsed > 120.0 s` | `ESCALATED_MANUAL` | — | Record abort reason (`STALE_PLAN`, `APPROVAL_TIMEOUT`, or `AUTH_FAILED`) |
| `EXECUTING_RECOVERY` | Proxy `200`/`204` or Gateway `200` within `<= 30.0 s` | `VERIFYING` | `90.0 s` verify timer (starts at entry) | Start `VERIFYING` clock immediately (§4.1); capture `t_healthz_restored` |
| `EXECUTING_RECOVERY` | HTTP error (`400/401/403/429/500`), conn failure, or `elapsed > 30.0 s` | `RECOVERY_FAILED` → `ESCALATED_MANUAL` | — | Halt recovery loop; audit alert |
| `VERIFYING` | Trailing `60.0 s` `CleanWindow` satisfied beginning `>= 15.0 s` after `/healthz` restore, all within `<= 90.0 s` of entering `VERIFYING` | `RESOLVED` | `600.0 s` reopen watch | Record `t_recovery` & audit verification |
| `VERIFYING` | `elapsed > 90.0 s` since entering `VERIFYING` | `ESCALATED_MANUAL` | — | Mark verification budget exhausted |
| `RESOLVED` | Watchdog breach recurs within `600.0 s` of `RESOLVED` | `REOPENED` | — | Increment `flap_count += 1` |
| `REOPENED` | `flap_count <= 2` | `INVESTIGATING` | `90.0 s` RCA timer | Re-investigate with updated `S_plan` |
| `REOPENED` | `flap_count > 2` | `ESCALATED_MANUAL` | — | Halt flapping remediation (`max 2 reopens`) |

### 3.2 Separation of Model Warning vs. Fast-Path Action Eligibility (Clarification D)
- **Strict Separation Invariant:** Crossing `P(Failure) >= 0.9584` **only** moves `NORMAL → PRE_BREACH_WARNING`. High model probability alone **must never** trigger a container restart or throttle.
- **Deterministic Action Gate:** Entering `FAST_PATH_EXECUTING` strictly requires **at least one** of the three independent, allow-listed heuristics below (evaluated in fixed priority order `1 → 2 → 3`):
  1. **Priority 1 — Ingress Surge (`gateway`):** Trailing `10 s` `bulk_rps > 15.0` (`theta_bulk_ingress_rps`, `params.yaml:72`) → `POST /admin/rate_limit?client=bulk_worker&rps=5.0` (`X-Admin-Token`, `TTL = 900 s`).
  2. **Priority 2 — Memory Leak (`payment-service`):** `pay_heap_slope_mb_per_min > 10.0` OR `pay_rss_slope_60s_mean > 10.0` (`theta_mem_slope_mb_per_min`, `params.yaml:70`) → bound `RESTART_CONTAINER(payment-service, "memory_slope_breach")`.
  3. **Priority 3 — Queue Saturation (`order-service`):** Queue depth slope `> 5.0 items/s` (`theta_queue_slope_items_per_sec`, `params.yaml:71`) or sustained queue wait escalation (`order_queue_wait_p95_mean > 25.0 ms` with positive slope) → bound `RESTART_CONTAINER(order-service, "queue_slope_breach")`.

### 3.3 `480 s` Warning Latch & Post-Expiry Refractory Policy (Clarification E + Gap 1)
- **Deterministic Latch Policy (`No Early Cancel Inside 480 s`):** Once `PRE_BREACH_WARNING` is entered, the `480.0 s` horizon timer **stays armed for the full `480.0 s`** even if `P(Failure)` dips below `0.9584` on subsequent ticks. It exits **only** via:
  1. Heuristic match → `FAST_PATH_EXECUTING`,
  2. Confirmed incident → `TRIGGERED`, or
  3. Full `480.0 s` expiry without breach → `EXPIRED_NO_BREACH → NORMAL`.
- **Mandatory Post-Expiry Refractory Cooldown (`480.0 s`):** The `480.0 s` warning duration alone does **not** prevent an immediate second warning after expiry. Therefore, on **`PRE_BREACH_WARNING → EXPIRED_NO_BREACH → NORMAL`**, the FSM **must set `cooldown_until = now_mono + 480.0`** (matching `TDS §1.2` `False-alert refractory = 480 s`, distinct from the `300.0 s` cooldown set on `PRE_BREACH_RESOLVED`).
  - While `now_mono < cooldown_until`, `NORMAL → PRE_BREACH_WARNING` is strictly suppressed even if `P(Failure) >= 0.9584`.
  - **Safety Invariant:** Watchdog breach confirmation (`NORMAL → TRIGGERED` on `12 TickBreach` or `/healthz >= 15.0 s`) **always bypasses `cooldown_until`** — cooldowns only gate predictive warnings, never reactive slow-path recovery.

### 3.4 `CleanWindow` Single Definition (`TDS §3.4`)
Evaluated strictly over trailing **`6` consecutive `10 s` ticks (`60.0 s`)**:
1. Zero `TickBreach` verdicts (and **zero** `NO_VERDICT` ticks substituting for clean evidence).
2. `P95_60s <= 1.150 * 115.56 ms` (`<= 132.89 ms`).
3. `r_60s < 0.005` (`< 0.5%` defect ratio on admitted nominal requests).
4. `G_60s >= 0.90` (`>= 90%` nominal goodput).

---

## 4. Clock Semantics, Stale-Plan Guard & Fail-Safe Rules

### 4.1 Explicit Stage Deadlines & `VERIFYING` Clock Arithmetic (Clarification C)
| Stage | Budget | Clock Start (`t_0`) | Budget Reconciliation | Timeout Action |
|---|---:|---|---|---|
| `PRE_BREACH_WARNING` | `480.0 s` | Entry to `PRE_BREACH_WARNING` | Matches `lead_max = 480 s` | `EXPIRED_NO_BREACH → NORMAL` |
| `FAST_PATH_EXECUTING` | `15.0 s` | Entry to `FAST_PATH_EXECUTING` | `4 s` stop + `8 s` respawn + `3 s` margin | `ESCALATED_MANUAL` |
| `FAST_PATH_VERIFYING` | `100.0 s` | Entry to `FAST_PATH_VERIFYING` | `10 s` `/healthz` + `60 s` clean + margin | `TRIGGERED` (`fast_path_failed`) |
| `INVESTIGATING` | `90.0 s` | Entry to `INVESTIGATING` | Z-score RCA + snapshot | `TIMED_OUT → ESCALATED_MANUAL` |
| `AWAITING_APPROVAL` | `120.0 s` | Entry to `AWAITING_APPROVAL` | Operator delay `[10, 45] s` + margin | `ESCALATED_MANUAL` |
| `EXECUTING_RECOVERY` | `30.0 s` | Entry to `EXECUTING_RECOVERY` | Restart/throttle HTTP RPC + respawn | `RECOVERY_FAILED → ESCALATED_MANUAL` |
| **`VERIFYING`** | **`90.0 s`** | **Entry to `VERIFYING`** (immediately on `200/204`) | **`15.0 s` warmup + `60.0 s` `CleanWindow` = `75.0 s` (`+15.0 s` tick-boundary slack `<= 90.0 s`)** | `ESCALATED_MANUAL` |

- **Unambiguous `VERIFYING` Clock Rule:** The **`90.0 s` budget starts at `t_enter_verifying`** (when `EXECUTING_RECOVERY` receives Proxy `200/204` or Gateway `200`). For restart actions, `CleanWindow` observation cannot begin until `t >= t_healthz_restored + 15.0 s` (and since Proxy already waits for `/admin/reset` or respawn `/healthz` `<= 8 s` before returning `204`, `15.0 s + 60.0 s = 75.0 s`, leaving `15.0 s` slack inside the `90.0 s` cap). If `now - t_enter_verifying > 90.0 s` before the `6`-tick `CleanWindow` completes, transition immediately to `ESCALATED_MANUAL`.

### 4.2 Stale-Plan Guard (`TDS §5.3`)
Checked before transitioning `AWAITING_APPROVAL → EXECUTING_RECOVERY`:

$$\text{is\_stale} \iff \Big(P_{95,\text{now}} - P_{95,\text{snap}} > \max(0.25 \cdot P_{95,\text{snap}},\; 57.78\text{ ms})\Big) \;\lor\; \Big(r_{\text{now}} - r_{\text{snap}} > 0.05\Big)$$

If `is_stale` is `True`, abort to **`ESCALATED_MANUAL`** (state improvements proceed safely).

### 4.3 Fail-Safe Degradation Rules
1. **Zero Retry Loops on Proxy Rejects:** Proxy `429` (`120 s` per-service / `<= 3/600 s` global cap) or `400/401/403/500` transitions directly to **`ESCALATED_MANUAL`**.
2. **Pre-Dispatch Ledger Ordering:** Signed authorization and ledger commit **must** precede action execution.
3. **`NO_VERDICT` Gap Tolerance (`N_sent,nom < 30`):** Preserves active breach streak up to `2` ticks, resets at `3` consecutive ticks, and never satisfies `CleanWindow`.

---

## 5. Frozen Interfaces to S8 Models

1. **Frozen Predictive Warning Model (`logistic_regression`, S8 Freeze):**
   - `StandardScaler` + `LogisticRegression(C=0.01, class_weight="balanced", max_iter=2000, random_state=20261207)` fitted strictly on the `34` S7 `train` runs (`39` `FEATURE_COLUMNS`, `validate_feature_ban == (True, [])`).
   - Thresholds: `P_warn = 0.9584` (`NORMAL → PRE_BREACH_WARNING`), `P_hyst = 0.5000` (`FAST_PATH_VERIFYING` resolution `6`-tick requirement).
   - Missing or non-finite (`NaN`/`Inf`) features **fail closed** (raise `ValueError` / `FEATURE_CONTRACT_ERROR`, never dispatch fast-path actions).
2. **Frozen RCA Service Localizer (`INVESTIGATING`):**
   - Standardized Per-Service Z-Score Ranker (`SERVICE_FEATURE_MAP`, `Hit@1 = 0.9375`, `MRR = 0.9688`) fitted on `TRAIN` clean mean/std, returning descending `[(service_name, z_score), ...]` for slow-path plan formation.

---

## 6. Evidence & Bound Cryptographic Authorization Contracts

### 6.1 Fast-Path Authorization Binding, Fail-Closed Default & Ticket Clock Domain (Clarification B + Gaps 2 & 3)
To ensure a compromised FSM cannot repurpose a `system:fast_path_policy_v1` ticket to restart arbitrary services (`gateway`, `inventory-service`, or wrong targets) and cannot bypass signatures via bare heuristic requests, every fast-path restart ticket **must** cryptographically bind all execution metadata inside `auth_data` and `approved_payload_hash`, evaluated in the **Unix Epoch UTC (`time.time()`)** clock domain:

```python
now_utc = time.time()  # Explicit Unix Epoch UTC seconds (shared across signer & proxy)
canonical_action_payload = {
    "action": "RESTART_CONTAINER",
    "heuristic": heuristic,               # "memory_slope_breach" | "queue_slope_breach"
    "incident_id": incident_id,           # Unique incident identifier
    "policy_version": "v1",
    "target_service": target_service,     # Must equal URL {name} on proxy
    "feature_snapshot_hash": feat_sha256, # sha256(canonical_json(39 features))
}
auth_data = {
    "operator_id": "system:fast_path_policy_v1",
    "key_id": "fast_path_policy_v1_key",
    "policy_version": "v1",
    "incident_id": incident_id,
    "target_service": target_service,
    "action": "RESTART_CONTAINER",
    "heuristic": heuristic,
    "feature_snapshot_hash": feat_sha256,
    "nonce": str(uuid.uuid4()),
    "expires_at": now_utc + 30.0,         # Explicit Unix Epoch UTC float; validated against time.time()
    "approved_payload_hash": sha256_hex(canonical_json_bytes(canonical_action_payload)),
    "plan_id": sha256_hex(f"fast_path:{incident_id}:{target_service}:{heuristic}".encode()),
    "state_snapshot_hash": feat_sha256,
}
```

**Fail-Closed Proxy Default & Independent Server-Side Validation (`platform_core/proxy/main.py`):**
1. **Fail-Closed Default (Missing Ticket Always Rejected):** `platform_core/proxy/main.py` **must default to `AHJIN_REQUIRE_FAST_PATH_TICKET = "1"`** (fail-closed: `os.getenv("AHJIN_REQUIRE_FAST_PATH_TICKET", "1") != "0"`). Any `POST /containers/{name}/restart` arriving with `ticket=None` (bare `fast_path_heuristic` legacy payload) **must be rejected with `HTTP 401 Unauthorized`**. *(Only legacy pre-S9 calibration scripts that explicitly opt into `AHJIN_REQUIRE_FAST_PATH_TICKET=0` in their isolated test env may use bare heuristics; S9 runtime never disables ticket enforcement.)*
2. **Allow-List Check:** Verify `name in {"order-service", "payment-service", "inventory-service"}` (`HTTP 403` otherwise).
3. **Target & Action Binding Check:** Verify `target_service == name` and `action == "RESTART_CONTAINER"` (`HTTP 403` / `401` on target or action mismatch).
4. **Policy Version & Heuristic Allow-List Check:** Verify `policy_version == "v1"` and `heuristic in ALLOWED_FAST_PATH_HEURISTICS[name]` (`HTTP 401` otherwise).
5. **Payload Integrity Check:** Recompute `approved_payload_hash` from `(action, heuristic, incident_id, policy_version, target_service, feature_snapshot_hash)` and verify exact match (`HTTP 401` on tampering).
6. **Ed25519 Signature, UTC Expiry Window, & Nonce Replay Check:** Verify Ed25519 signature over `b"AHJINFLOW_RECOVERY_AUTH_V1:" + canonical_json_bytes(auth_data)`, verify **`now_utc < expires_at <= now_utc + 300.0`** using `time.time()` identically on signer and proxy (surviving independent process boundaries & restarts cleanly when system clocks are synchronized UTC), and enforce atomic single-use `nonce` consumption (`HTTP 400` on missing/replayed nonce).

*(Slow-path `OperatorSimulator` approvals retain the full `AHJINFLOW_RECOVERY_AUTH_V1:` binding over `plan_id`, `state_snapshot_hash`, and `approved_payload_hash` with backward compatibility preserved for existing `test_crypto_security.py` and `verify_s6.py` checks.)*

### 6.2 Immutable Transition Audit Schema (`fsm_events.jsonl`)
Every state transition logs:
`incident_id`, `run_id`, `t_rel_sec`, `monotonic_sec`, `from_state`, `to_state`, `guard_reason`, `p_failure`, `p95_60s_ms`, `r_60s`, `g_60s`, `rca_top_service`, `action`, `target_service`, `plan_id`, `state_snapshot_hash`, `nonce`, `http_status`, `self_induced_breach`, `flap_count`.

---

## 7. Acceptance Criteria (`AC-1..AC-8`)

| # | Criterion | Verification Requirement |
|---|---|---|
| **AC-1** | **All `18` States & Edges Covered** | Deterministic suite reaches and verifies every one of the `18` canonical states and every valid/timeout/escalation edge via simulated monotonic clock. |
| **AC-2** | **Frozen S8 Coupling Parity** | Reconstructed S8 `logistic_regression` predictor reproduces frozen Test predictions (`delta < 1e-9`), triggers `PRE_BREACH_WARNING` strictly at `P >= 0.9584`, enforces `0` false warnings across clean trace, and fails closed on missing/`NaN` features. |
| **AC-3** | **Strict Heuristic Gate, `480 s` Latch & Refractory Cooldowns** | (a) `P = 0.9999` with no heuristic match dispatches **zero** actions (`§3.2`); (b) Priority `1 > 2 > 3` arbitration verified; (c) temporary `P < 0.50` dip inside `480 s` keeps `PRE_BREACH_WARNING` latched until expiry/trigger/heuristic; (d) `PRE_BREACH_WARNING → EXPIRED_NO_BREACH → NORMAL` arms a **`480 s` post-expiry refractory cooldown** blocking immediate re-warning even if `P >= 0.9584` persists (while allowing reactive `NORMAL → TRIGGERED` on real breach); (e) `PRE_BREACH_RESOLVED` blocks re-warning for `300 s`. |
| **AC-4** | **Self-Induced Breach Accounting** | `/healthz > 10.0 s` (`10.5 s`) during `FAST_PATH_VERIFYING` transitions to `TRIGGERED` with `fast_path_failed=True` and `self_induced_breach=True`. |
| **AC-5** | **Stale-Plan Guard, `VERIFYING` Clock & Timeouts** | Stale-plan checks abort at `> max(0.25*P95_snap, 57.78 ms)` or `> 0.05` defect delta; `VERIFYING` `90 s` clock starts at entry (`15 s` warmup + `60 s` `CleanWindow` succeeds at `75 s`, fails at `> 90 s` → `ESCALATED_MANUAL`); all 7 stage timeouts verified. |
| **AC-6** | **Fail-Closed Proxy Auth, Clock Domain & Anti-Flap** | Under default `proxy` configuration (no env overrides), **missing ticket (`ticket=None`, bare `fast_path_heuristic`) is rejected with `HTTP 401`**; `proxy` rejects mismatched `target_service != {name}`, unallowed `heuristic`, tampered `feature_snapshot_hash`/`approved_payload_hash` (`401/403`), invalid/over-TTL `expires_at` against `time.time()` UTC domain (`now_utc < exp <= now_utc + 300 s`, `401`), or replayed `nonce` (`400`); `429`/`403`/`401` escalate without retry; `flap_count == 2` re-investigates, `flap_count == 3` → `ESCALATED_MANUAL`. *(Zero regression on existing `test_crypto_security.py`.)* |
| **AC-7** | **Suppression & Un-Suppression** | Child symptom enters `SUPPRESSED`, promotes to `INVESTIGATING` if still breaching after parent closes, or closes via `CANCELLED` if `CleanWindow` holds. |
| **AC-8** | **Live `S7StackHarness` Integration** | End-to-end live microservices smoke verifies fast-path `worker_lock` & surge throttle, bound Ed25519 slow-path recovery, `/healthz <= 10 s`, `CleanWindow`, and `AuditLedger.verify_integrity() == True` without weakening any S7/S8 gate. |

---

## 8. Six-Phase Implementation Order

1. **Phase 1 — FSM Core:** Implement all `18` states, transition guards, monotonic timers, `fsm_events.jsonl` logging, & deterministic simulation (`AC-1`, `AC-7`).
2. **Phase 2 — Frozen S8 Integration:** Wrap frozen `logistic_regression` & Z-score RCA, verify exact `Test` score parity & `39`-feature schema guards (`AC-2`).
3. **Phase 3 — Fast-Path Simulation:** Wire Priority `1–3` heuristics, strict warning-only vs heuristic-authorized boundary, `480 s` non-cancelling warning latch, `300 s` cooldown, & `/healthz > 10 s` self-induced accounting (`AC-3`, `AC-4`).
4. **Phase 4 — Security Integration:** Enforce bound `system:fast_path_policy_v1` fields (`incident_id`, `target_service`, `action`, `heuristic`, `feature_snapshot_hash`, `policy_version`, `nonce`, `expires_at`) inside `platform_core/proxy/main.py` alongside `OperatorSimulator` (`AC-6`).
5. **Phase 5 — Slow-Path Recovery:** Wire Z-score RCA, Stale-Plan Guard, `OperatorSimulator` approval (`120 s`), unambiguous `90 s` `VERIFYING` (`15 s` warmup + `60 s` `CleanWindow`), & `flap <= 2` (`AC-5`, `AC-6`).
6. **Phase 6 — Live Integration:** Execute full live `S7StackHarness` remediation & audit integrity suite (`AC-8`).
