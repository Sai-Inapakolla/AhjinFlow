# AhjinFlow S9-A — Final Pre-Stage-D Safety Hardening Report

**Status:** Final Hardening Complete (`68 passed, 5 warnings in 78.79s`) — **Stage D Live Verification Remains Not Authorized Until Review**  
**Generated UTC:** `2026-12-07T05:04:34+00:00`  
**Host Execution Environment:** `windows_native_subprocess`  
**Evidence & Checksum:** [preflight_report.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_preflight/preflight_report.json) · [SHA256SUMS.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_preflight/SHA256SUMS.txt) (`82a4a79e6f77033611881079aa7d16dabbeea69c1e5c8b8c22cd7dd2206cea28  preflight_report.json`)

---

## 1. Point-of-Mutation Hardening Closed in This Pass

Every mutation route and safety limit is now enforced independently at the service/proxy endpoint where the mutation occurs, rather than relying solely on the upstream FSM/orchestrator:

| # | Requirement | Implemented Enforcement | Observed Verification |
| :---: | :--- | :--- | :--- |
| **1** | **Gateway Kill-Switch Enforcement** ([services/gateway/main.py](file:///d:/My%20projects/AhjinFlow/services/gateway/main.py#L73-L291)) | Added [`_is_kill_switch_active()`](file:///d:/My%20projects/AhjinFlow/services/gateway/main.py#L73) (`AHJIN_STAGE_D_KILL=1` or sentinel `AHJIN_KILL_SWITCH_FILE`) checked at entry to `/admin/rate_limit` AND inside `_throttle_lock` right before mutating `THROTTLE_STATE` / `BULK_BUCKET`. Disabled `/admin/limiter` (`HTTP 403`) in Stage D mode (`AHJIN_STAGE_D_MODE=1` / `AHJIN_REQUIRE_ISOLATED_INSTANCE=1`) and protected `/admin/limiter` with kill switch (`503`) + admin auth (`401`). | Both env-var (`AHJIN_STAGE_D_KILL=1`) and sentinel-file activation returned **`HTTP 503`** with zero `THROTTLE_STATE` change and zero `GATEWAY_RATE_LIMIT` ledger blocks; `/admin/limiter?enabled=false` returned **`403`** (`Stage D`) & **`503`** (kill switch). |
| **2** | **Proxy-Level Restart Cap (`AHJIN_PROXY_MAX_RESTARTS=2`)** ([platform_core/proxy/main.py](file:///d:/My%20projects/AhjinFlow/platform_core/proxy/main.py#L118-L148)) | Added `resolve_proxy_max_restarts()` defaulting to `2` in Stage D/isolated mode and `3` in S6 legacy mode; rejects `""`, malformed, `<= 0`, `> 3`, or `> 2` in Stage D (`ValueError` fail closed). Exposed `max_restarts` via `/healthz` and enforced independently inside `restart_container` before nonce consumption or reset dispatch. | Live Uvicorn proxy (`instance_id=6`, `AHJIN_PROXY_MAX_RESTARTS=2`): restart #1 `204`, restart #2 `204`, restart #3 **`HTTP 429`** with `2` stub calls and `4` ledger blocks (`0` 3rd-restart blocks). Invalid/negative/excessive configs raised `ValueError`. |
| **3** | **Runtime Action-Cap Dispatch Tests** ([tests/test_s9_stage_d_preflight.py](file:///d:/My%20projects/AhjinFlow/tests/test_s9_stage_d_preflight.py#L312-L455)) | Tested every cap count directly at dispatch time against both `StageDExecutionGuard`, `services/gateway/main.py`, and live `proxy/main.py`. | **1st throttle:** `200` / permitted; **2nd throttle:** rejected (`429` on gateway, `False -> ESCALATED_MANUAL` on guard, `0` mutation); **1st & 2nd restarts:** `204` / permitted; **3rd restart:** rejected (`429` on proxy, `False -> ESCALATED_MANUAL` on guard, `0` dispatch). |
| **4** | **Partial-Startup `S7StackHarness` Teardown & Cleanup Error Resilience** ([platform_core/fsm/stage_d_preflight.py](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L465-L515)) | `run_with_guaranteed_teardown` isolates `stop_fn()` inside its own `try ... except`, preserving both `body_fn` exception and `cleanup_exception`, and unconditionally scanning isolated + default ports. | Tested actual `S7StackHarness(instance_id=5)` starting live processes before injected failure: `stop_stack()` terminated all spawned processes (`ports_clean = True`, `[]` open); nested `stop_fn()` failure still scanned ports and preserved both exceptions. |
| **5a** | **Hard Wall-Clock Deadline Watchdog** ([platform_core/fsm/stage_d_preflight.py](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L334-L495)) | Background `threading.Timer` inside `run_with_guaranteed_teardown` triggers `kill_switch` sentinel (immediately arms `HTTP 503` at proxy & gateway), sets `abort_event`, halts guard, and transitions FSM to `ESCALATED_MANUAL` even during blocked waits. | Blocked `wait_bounded(10.0)` with `wall_deadline_sec=0.25` aborted cleanly in `< 3.0s` (`StageDTimeoutError`), wrote kill-switch sentinel, set FSM to `ESCALATED_MANUAL`, and ran teardown. |
| **5b** | **Signed & Capped Gateway Throttle Auth** ([services/gateway/main.py](file:///d:/My%20projects/AhjinFlow/services/gateway/main.py#L225-L290)) | In Stage D mode (`AHJIN_STAGE_D_MODE=1` / `AHJIN_REQUIRE_ISOLATED_INSTANCE=1`), `POST /admin/rate_limit` requires a valid Ed25519 `THROTTLE_ENDPOINT` ticket (`verify_s9a_ticket` + `AtomicNonceRegistry` + `ClockSecurityGuard`) and enforces `_resolve_gateway_max_throttles()` (`1`) under `RLock` before mutation. | Unsigned request rejected (`401`), replay rejected (`400`), 2nd valid ticket rejected (`429`), zero bypass routes remain (`/admin/limiter` → `403`, proxy `/admin/*` → `403`). |

---

## 2. Final Cleanliness & Frozen Artifact Check

- **Host Port Scan:** `OPEN_PORTS: []` across `[8080, 8081, 8082, 8083, 9000, 8130, 8131, 8132, 8133, 9050, 8140, 8141, 8142, 8143, 9060]`.
- **Proxy Process Check:** `PROXIES_5: []`, `PROXIES_6: []`.
- **Frozen S8 & S6 Artifacts:** Unchanged (`dataset/s8/SHA256SUMS.txt` and `evidence/s6/SHA256SUMS.txt` `100%` verified by `run_stage_d_preflight.py`).
- **Full Regression Result:** **`68 passed, 5 warnings in 78.79s`** across all 11 suites (`pytest` run verbatim after final edits).

---

## 3. Preflight Evidence Checksum

```text
82a4a79e6f77033611881079aa7d16dabbeea69c1e5c8b8c22cd7dd2206cea28  preflight_report.json
```

Ready for your bounded **Stage D live harness verification** decision.
