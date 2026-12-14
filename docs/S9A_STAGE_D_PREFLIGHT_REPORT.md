# AhjinFlow S9-A Phase 6 — Stage D Preflight Safety Hardening Report

**Status:** Stage D Preflight Verification Complete (`PASS`) — **Stage D Live Execution Remains On Hold Pending Approval**  
**Generated UTC:** `2026-12-07T04:47:01+00:00`  
**Host Execution Environment:** `windows_native_subprocess`  
**Preflight Evidence:** [preflight_report.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_preflight/preflight_report.json) · [SHA256SUMS.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_preflight/SHA256SUMS.txt)

---

## 1. Hardening Controls Implemented & Verified

| # | Requirement | Implementation & Verification | Status |
| :---: | :--- | :--- | :---: |
| **1** | **Enforce `instance_id >= 5` before startup** | [`assert_isolated_instance_id`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L61) rejects `None`, booleans, strings, `< 5`, and `> 91` without silent fallback to `0`. | **PASS** |
| **2** | **Enforce exactly 1 proxy process** | [`enforce_single_proxy_process`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L145) verifies `psutil` process count `== 1` AND `/healthz` reports matching `instance`, `pid`, `kill_switch_active=False`, and isolated `service_ports`; rejects `0` or `>= 2` proxies. | **PASS** |
| **3–4** | **Verify destination URLs & reject default/non-loopback/alternate routes** | [`validate_recovery_destinations`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L96) and [`validate_proxy_isolation_config`](file:///d:/My%20projects/AhjinFlow/platform_core/proxy/main.py#L89) require `http`, loopback (`127.0.0.1` / `::1`), isolated port offset, and exact canonical path (`/admin/reset` or `gateway` `/admin/rate_limit`); default ports `8080–8083, 9000` fail closed. | **PASS** |
| **5** | **Reject missing, malformed, and disabled isolation configs on proxy** | Verified spawning [proxy/main.py](file:///d:/My%20projects/AhjinFlow/platform_core/proxy/main.py) with `AHJIN_REQUIRE_ISOLATED_INSTANCE=1` + `AHJIN_INSTANCE_ID` unset, `""`, `"abc"`, `"0"`, and `"4"`: all 5 exited `returncode = 1` before binding a socket. | **PASS** |
| **6** | **Positive stub routing verification** | Accepted S9-A requests to live Uvicorn proxy (`instance_id=6`, `9060`) reached **only** `order-service` (`8141`) and `payment-service` (`8142`) `/admin/reset` stubs (`default_ports_open_during_test = []`). | **PASS** |
| **7** | **Multi-layer kill switch (FSM gate + sentinel + proxy `503`)** | [`StageDKillSwitch`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L183) + [`StageDExecutionGuard`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L226) + [`_is_kill_switch_active`](file:///d:/My%20projects/AhjinFlow/platform_core/proxy/main.py#L150) verified pre-dispatch and mid-sequence (sentinel triggers `ESCALATED_MANUAL` + permanent halt latch + proxy `HTTP 503` blocking further dispatches). | **PASS** |
| **8** | **Guaranteed teardown & port cleanliness** | [`run_with_guaranteed_teardown`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L315) guarantees `finally: stop_fn()` and clean port scan across success, raised failure, timeout exceedance (`>= 300s` floor enforced; `180s` rejected), and kill-switch abort (`post_cleanup_open_ports = []`). | **PASS** |
| **9** | **Windows-native restart taxonomy & domain guardrail** | Distingushes `windows_native_service_reset` (`/admin/reset` 204), `process_termination_and_respawn`, `linux_docker_container_restart`, and `service_health_restoration`; refuses recovery when `has_deterministic_gate=False` even if frozen S8 reports `P = 1.0`. | **PASS** |
| **10** | **Frozen S8/S6 integrity + SHA-256 evidence** | Zero frozen modifications (`dataset/s8/SHA256SUMS.txt`, `evidence/s6/SHA256SUMS.txt` intact). | **PASS** |

---

## 2. Proposed Bounded Stage D Execution Parameters (Awaiting Your Approval)

- **Isolated Harness:** `S7StackHarness(instance_id=5)` (`127.0.0.1:8130–8133, 9050`), single proxy process enforced (`AHJIN_REQUIRE_ISOLATED_INSTANCE=1`, `AHJIN_MIN_INSTANCE_ID=5`, `AHJIN_REQUIRE_FAST_PATH_TICKET=1`).
- **Action Allowlist & Mutation Caps:** max `1` `gateway` bulk throttle (`5.0 RPS, 900s TTL`), max `1` `payment-service` `/admin/reset`, max `1` `order-service` `/admin/reset` (`<= 2` live restarts total across the Stage D run, within proxy's `3/600s` cap).
- **Time Limit:** `360.0s` (`MIN_STAGE_D_TIMEOUT_BUDGET_SEC = 300.0s` — preserves full `15s` warmup + `60s` `CleanWindow` per recovery without truncation).
- **Kill Switch & Teardown:** `StageDKillSwitch` sentinel monitored continuously by both orchestrator and proxy (`503`), unconditionally executing `finally: harness.stop_stack()` and verifying zero lingering ports across `8080–8083, 9000` and `8130–8133, 9050`.

---

## 3. Preflight Artifact Checksum (`evidence/s9_stage_d_preflight/SHA256SUMS.txt`)

```text
3b197d210ae1938d0cd8553b207527f69358d09624bb6e402aae5f97609946ca  preflight_report.json
```
