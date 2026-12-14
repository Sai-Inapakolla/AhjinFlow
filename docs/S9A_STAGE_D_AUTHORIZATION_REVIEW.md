# AhjinFlow S9-A — Final Stage D Authorization Review

**Status:** **HOLD — NO GO (Stage D Live Recovery Execution Remains Not Authorized; `0` live recovery actions executed)**  
**Gate A Status:** **ACCEPTED**  
**Gate B Status:** **ACCEPTED (`B1–B8` Verified; `instance_id >= 5`, Read-Only + Authorized Dry-Run)**  
**Gate B Regression (`tests/test_s9_stage_d_runner.py`):** **`25 passed, 5 warnings in 123.21s (0:02:03)`** (`0` failed, `0` skipped)  
**Full Phase 1–6 Runtime Regression (12 Suites):** **`115 passed, 5 warnings in 261.46s (0:04:21)`** (`0` failed, `0` skipped)  
**Host Execution Mode:** `windows_native_subprocess` (distinct from `linux_docker_container`)  
**Current Gate B Evidence Package:** [gate_b_runner_report.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_runner/gate_b_runner_report.json) · [SHA256SUMS.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_runner/SHA256SUMS.txt) (`02899396f077205ed2c761b9df89abc4c4ba10dd91d6103e9915701a399fc56f  gate_b_runner_report.json`)  
**Superseded Gate B Reports (Preserved):**
- [gate_b_runner_report_superseded_40ad14ebc128.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_runner/superseded/gate_b_runner_report_superseded_40ad14ebc128.json) (`40ad14ebc128ae27fe797cf94b0ade8dfbbfba607e42c7c3ea08c4062a0afacf`, status: `SUPERSEDED`)
- [gate_b_runner_report_superseded_6eb506127670.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_runner/superseded/gate_b_runner_report_superseded_6eb506127670.json) (`6eb506127670f24cf1d32e822d0785cee3320e8f33873b143e53750058748d16`, status: `SUPERSEDED`)

---

## 1. Gate A/B Closure Coverage (`B1–B8`)

| Requirement | Implementation & Verified Proof | Location |
| :--- | :--- | :--- |
| **Gate A — Preflight & Managed Process-Tree Teardown** | Separate OS stop process (`_execute_stop_in_managed_process`), fail-closed current-user lookup, exact `(pid, create_time)` ancestry & root identity verification, pre-signal revalidation, and late-descendant second verification scan propagated into `teardown_report`. **ACCEPTED.** | [`stage_d_preflight.py`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_preflight.py#L365-L1818) |
| **B1. Mandatory Security Acceptance** | `_assert_proxy_security_results()` enforces proxy `401/401/403/204/400/503`, `healthz_kill_switch_active=True`, `events_hmac_chain_ok=True`, `events_count >= 2`; `_assert_gateway_security_results()` enforces gateway `401/200/400/429/503`, `ledger_integrity_ok=True`, `ledger_blocks_count >= 2`. Enforced in child AND parent runner. | [`_assert_proxy_security_results()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L299-L322) · [`_assert_gateway_security_results()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L325-L346) |
| **B2. Exact Dry-Run Routing** | `_assert_exact_dryrun_stub_calls()` enforces `0` stub calls on rejected/replay/kill-switch requests and exact 1 invocation `[('order-service', '/admin/reset')]` in child and parent checks. | [`_assert_exact_dryrun_stub_calls()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L349-L366) · [`_execute_dryrun_child()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L671-L886) |
| **B3. Instance-Scoped Teardown Identity** | `stop_stage_d_isolated_instance()` enforces strict `int` PID & canonical port, finite `create_time`, exact canonical script path/invocation, isolated `AHJIN_INSTANCE_ID >= 5`, and pre-terminate/pre-kill identity revalidation (`_fresh_create_time()`). | [`stop_stage_d_isolated_instance()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_stop_helpers.py#L451-L722) |
| **B4. Gateway Disposable-Process Contract & Full State Restoration** | `_verify_gateway_dryrun_stage_d_controls()` enforces `_DISPOSABLE_DRYRUN_CHILD_PID == os.getpid()` and `AHJIN_STAGE_D_DISPOSABLE_CHILD == "1"` (set only in `_main()` `--child-mode dry_run`) AND completely restores `gateway_ledger` identity/blocks, `_throttle_clock_guard`, `BULK_BUCKET`, nonces, counters, and attempt log. | [`_verify_gateway_dryrun_stage_d_controls()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L540-L668) · [`_main()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L1116-L1147) |
| **B5. Cleanup & Stop-Receipt Guarantees** | `DryRunResetStubPool.start()` cleans partial sockets on failure; `stubs.start()` runs inside `_execute_dryrun_child()` `try/finally`; `_shutdown_local_procs()` records errors and never blocks `stubs.stop()`; default S7 open ports rejected; `_validate_stop_receipt()` enforces strict receipt types and schema; full body + managed-stop late-descendant fields validated and retained in `teardown_report`. | [`DryRunResetStubPool`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_c_dryrun.py#L58-L149) · [`_validate_stop_receipt()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L369-L436) · [`run_stage_d_isolated_validation()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_runner.py#L889-L1078) |
| **B6. Targeted Security, Routing, & Cleanup Tests** | 12 targeted tests verifying negative proxy/gateway security, ledger integrity, stub routing, manifest ports/names, script/instance mismatch, PID reuse, `AccessDenied`, partial stub startup, default S7 contamination, and gateway restoration. | [`test_s9_stage_d_runner.py`](file:///d:/My%20projects/AhjinFlow/tests/test_s9_stage_d_runner.py#L375-L875) |
| **B7. Fail-Closed Gate B User Inspection** | `stop_stage_d_isolated_instance()` records `current_user_lookup_empty` / `current_user_lookup_failed` on empty or unreadable current user; `_is_potentially_relevant_denied_process()` defaults fail-closed on unreadable `username()`/`exe()` while preserving exclusion of positively identified protected Windows system binaries (e.g., `C:\Windows\System32\svchost.exe`). | [`_is_potentially_relevant_denied_process()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_stop_helpers.py#L279-L352) · [`stop_stage_d_isolated_instance()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_stop_helpers.py#L489-L497) |
| **B8. Exclusive Execution Ownership & Active Managed-Stop Proof** | `_cmdline_matches_canonical_script()` requires direct Python invocation of the exact resolved repository script path (rejecting `-c`, `-m`, trailing args, and other repositories); `_environ_matches_run_token()` binds termination strictly to coordinator `expected_run_token`, reporting unowned matching processes as `unowned_contamination_pids` without terminating them. Active managed-stop termination verified on 5 live isolated processes via `_execute_stop_in_managed_process()`. | [`_cmdline_matches_canonical_script()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_stop_helpers.py#L66-L98) · [`test_b8_active_instance_scoped_termination_via_managed_stop_process()`](file:///d:/My%20projects/AhjinFlow/tests/test_s9_stage_d_runner.py#L1139-L1227) |

---

## 2. Preserved Baselines & Evidence Digests

- **Frozen S8 (`dataset/s8/SHA256SUMS.txt`):** `2/2` matched (`s8_evaluation_report.json`: `b5a278c776dea30d0b5583f9af0a860cb5aff5bc8887e456d62324ee08e5991c`, `s8_model_card.md`: `4df445648ff9bb2087130021227a1d80f7cfd606574864b267397e9c47f1a88e`)
- **Frozen S6 (`evidence/s6/SHA256SUMS.txt`):** `11/11` matched
- **Stage D Preflight (`evidence/s9_stage_d_preflight/SHA256SUMS.txt`):** `82a4a79e6f77033611881079aa7d16dabbeea69c1e5c8b8c22cd7dd2206cea28  preflight_report.json`
- **Stage D Gate A Blockers (`evidence/s9_stage_d_authorization_blockers/SHA256SUMS.txt`):** `439eefc26cba14dbf0512630f7c0e6eb8a9ff2ac8290be28180ca1b1057fc0a2  blocker_verification_report.json`
- **Stage D Gate B Runner (`evidence/s9_stage_d_runner/SHA256SUMS.txt`):** `3/3` matched:
  - Current: `02899396f077205ed2c761b9df89abc4c4ba10dd91d6103e9915701a399fc56f  gate_b_runner_report.json`
  - Superseded (`#2`): `40ad14ebc128ae27fe797cf94b0ade8dfbbfba607e42c7c3ea08c4062a0afacf  superseded/gate_b_runner_report_superseded_40ad14ebc128.json`
  - Superseded (`#1`): `6eb506127670f24cf1d32e822d0785cee3320e8f33873b143e53750058748d16  superseded/gate_b_runner_report_superseded_6eb506127670.json`
- **Active Managed-Stop Termination Proof (`instance_id=6`, `_execute_stop_in_managed_process()`):** `stop_pid: 5500`, `stop_returncode: 0`, `stop_descendant_cleanup_verified: true`, `stopped_pids: [16436, 8048, 14844, 10140, 17412]`, `verified_identities: 5/5` (`inventory-service`, `payment-service`, `order-service`, `gateway`, `docker-proxy`), `errors: []`, `POST_PORTS: []`, `POST_PROXIES: []`.

---

## 3. Verification Summary & Environment / Production Limitations

- **Gate B Runner CLI Package:** `orchestrator/run_stage_d_runner.py --instance-id 5` -> PASS (`live_recovery_actions_executed: 0`, `stage_d_authorization_status: "HOLD — NO GO"`)
- **Gate B Suite (`tests/test_s9_stage_d_runner.py`):** **`25 passed, 5 warnings in 123.21s (0:02:03)`** (`0` failed, `0` skipped)
- **Full Phase 1–6 Runtime Regression (12 Suites):** **`115 passed, 5 warnings in 261.46s (0:04:21)`** (`0` failed, `0` skipped)
- **Host Cleanliness:** `OPEN_PORTS: []`, `PROXIES_ALL: []`
- **Environment & Production Deployment Limitations:**
  1. **Windows-Native vs Linux Docker Domain Shift:** Runtime validation ran under `windows_native_subprocess` (`platform_core/proxy/main.py` triggers `/admin/reset`, classified as `windows_native_service_reset`). The frozen S8 model was trained on Linux Docker telemetry; Windows-native telemetry is `out_of_training_domain_observation`, so Windows S8 probabilities are logged strictly for observation and never authorize live recovery actions.
  2. **Linux Docker Container Restart:** Actual Linux container restart execution and multi-container Docker telemetry remain a separate milestone beyond Windows-native bounded verification.
  3. **Durable Multi-Proxy Nonce/Ledger Persistence:** In-memory nonce consumption and `AuditLedger` suffice for single-proxy bounded runs; durable cross-restart multi-proxy persistence remains deferred for production multi-proxy deployment.
  4. **Excluded Offline/Dataset Suites & Deprecations:** `test_s8_ml_pipeline.py` (offline LightGBM training; `lightgbm` not installed) and `test_s7_sharding_and_assembly_gate.py` are outside the 12-suite Phase 1–6 S9-A runtime regression. Five FastAPI/Starlette deprecation warnings (`@app.on_event("shutdown")`, `httpx` in `TestClient`) are deferred framework warnings.
  5. **Live Recovery Authorization:** **HOLD — NO GO** (`0` live recovery actions executed). Requires separate human authorization against the Stage D bounded live runner plan (`D1`–`D3`).

---

## 4. Stage D Live-Runner Correctness Closure (`L1–L5`) & Bounded Plan (`HOLD — NO GO`)

- **Live-Runner Targeted Acceptance Suite ([test_s9_stage_d_live_runner.py](file:///d:/My%20projects/AhjinFlow/tests/test_s9_stage_d_live_runner.py#L1-L951)):** **`23 passed, 3 warnings in 15.53s`** (`0` failed, `0` skipped; `0` live recovery actions executed).
- **Updated Full Phase 1–6 Runtime Regression (13 Suites):** **`138 passed, 5 warnings in 289.48s (0:04:49)`** (`0` failed, `0` skipped).
- **CLI Plan-Only Verification (`orchestrator/run_stage_d_live_verification.py --plan-only --instance-id 5`):** PASS (`"gate": "S9A_STAGE_D_BOUNDED_LIVE_PLAN"`, `"stage_d_live_authorization_status": "HOLD — NO GO"`, `"live_recovery_actions_executed": 0`, sentinel: `d:\My projects\AhjinFlow\evidence\s9_stage_d_live\kill_instance_5.sentinel`).
- **Closure Fixes (`L1–L5`):**
  - **L1 (Child Authorization):** [`issue_child_execution_authorization()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L448-L498) & [`verify_child_execution_authorization()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L501-L631) bind coordinator HMAC grant (`AHJINFLOW_STAGE_D_CHILD_AUTH_V1:`) to execution token, instance ID, ordered scenarios, immutable action budget (`2` restarts, `1` throttle), CleanWindow contract, kill-switch sentinel, operator, and deadlines with single-use `.consumed` + in-memory replay protection. Conflicting `--plan-only` + `--authorize-live` flags fail closed in [`main()`](file:///d:/My%20projects/AhjinFlow/orchestrator/run_stage_d_live_verification.py#L67-L70). Security boundary explicitly documented as local trusted-host (`same OS user`).
  - **L2 (D1 Deterministic Detection):** [`collect_order_queue_telemetry()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L1347-L1390) parses real Order `/metrics` (`order_queue_depth`, `http_request_queued_duration_seconds_count`) and per-order `queue_wait_ms` responses without gateway latency substitution; HTTP 200 fault acknowledgement fallback removed; D1 evaluates frozen `select_fast_path_action()` / `queue_slope_breach` and aborts without dispatch if unmanifested. [`services/order/main.py`](file:///d:/My%20projects/AhjinFlow/services/order/main.py#L73-L82) adds read-only `GET /admin/chaos/status`.
  - **L3 (Authoritative Watchdog & CleanWindow):** [`evaluate_watchdog_tick()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L694-L797) and [`_validate_and_convert_watchdog_rows()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L800-L880) enforce complete offered/admitted/2xx/defect/429 accounting, exact TDS §3.1 goodput denominator `min(nom_count, 250)`, finite/non-empty latencies (zero fallback), fresh non-duplicate consecutive 10s ticks, and non-finite (`NaN`/`inf`) rejection across warmup and deadline config.
  - **L4 (Scenario Recovery Acceptance & Partial Evidence):** [`_assert_scenario_evidence_complete()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L1005-L1140) and [`_reconcile_audit_and_budget()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L932-L1002) verify D1 (`lock_active=False`, `queue_depth=0`), D2 (`leak_active=False`, `heap=0`, `slope=0`), D3 (`rate_limit_set`, `rps=5.0`, `ttl_sec=900.0`, ongoing surge `>15 rps`, bulk `429 > 0`, nominal `429 == 0`, gateway HMAC audit integrity), nonce-to-ledger reconciliation, and `failed_report` preservation on aborted/ambiguous runs (`failed_live_verification_report.json`) without creating `live_verification_report.json`.
  - **L5 (External Emergency Stop):** [`default_stage_d_kill_sentinel_path()`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L199-L202) provides an explicit instance-owned sentinel (`d:\My projects\AhjinFlow\evidence\s9_stage_d_live\kill_instance_<id>.sentinel`) printed prior to spawn, checked before launch/injection/dispatch, and propagated to coordinator, child, proxy, and gateway (`HTTP 503`); `StageDLiveRunnerConfig.validate()` enforces `wall_deadline_sec (660s) + stop_timeout_sec (15s) <= total_timeout_sec (720s)`.
- **Final Integrity & Cleanliness Post-Closure:** S8 (`2/2`), S6 (`11/11`), Gate B (`3/3`, `02899396f077205ed2c761b9df89abc4c4ba10dd91d6103e9915701a399fc56f`), `open_ports: []`, `running_proxies: []`, **Live recovery actions executed: `0`**, **Stage D live execution: HOLD — NO GO**.

## 5. Stage D Experiment 1 Outcome (`FAILED` — Safe Pre-Dispatch Abort)

- **Outcome:** `FAILED` (`verification_passed: false`, safe fail-closed abort before recovery dispatch; actuator verification **did NOT pass**).
- **Immutable Experiment 1 Archive:**
  - Original report: [`failed_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/failed_live_verification_report.json)
  - Immutable archive copy: [`experiment1_failed_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/experiment1_failed_live_verification_report.json)
  - Checksum manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/SHA256SUMS.txt)
  - SHA-256: `cbefda86b634b7e49491b934f58577b501964c1a859ba0a3f020e25671cadb84`
- **Observed D1 Measurements (`instance_id: 5`, `grant_id: a06405ba-61f2-4395-9762-7dbf47e6eba8`, `operator_id: op_human_lead`):**
  - Fault injection (`worker_lock`, `lock_delay_sec=0.2500`, `affected_fraction=0.40`) acknowledged via HTTP `200` (`fault_manifested: true`).
  - Baseline Gateway P95 mean: `96.11 ms`; faulted Gateway P95 breached SLO on Tick 5 (`t=50.401s`, `349.71 ms`, `nom=117`, `bulk=43`, after Tick 4 at `345.01 ms` `CLEAN`).
  - Order queue-wait P95: `0.02 ms`; Order queue growth: `0.0 items/s`; Order queue depth: `0.0`.
  - Deterministic worker-lock heuristic (`heuristic_qualified: false`) did not qualify; `action_authorized: false`; **0 recovery tickets signed or dispatched**; **0 live recovery actions executed** (`restarts_used: 0`, `throttles_used: 0`).
  - `D2` and `D3` were **not executed** (safe immediate abort on `D1` gate failure).
- **D1 Root-Cause Summary (Read-Only Investigation):**
  - **Primary classification: Heuristic-to-fault mismatch** (compounded by lower Windows `16 RPS` workload vs concurrency cap `20`, not a telemetry defect).
  - [`create_order()`](file:///d:/My%20projects/AhjinFlow/services/order/main.py#L127-L222) acquires `asyncio.Semaphore(20)` **before** executing `CHAOS_LOCK_STATE` sleep (`await asyncio.sleep(0.2500)`). Requests retain semaphore permits during the lock delay (`self_time`), but under `15.66–25.0 RPS` Little's Law occupancy (`~2.27–7.0` active permits) remains well below `MAX_ORDER_CONCURRENCY = 20`.
  - Cross-checking [`calibration_s3_results.json`](file:///d:/My%20projects/AhjinFlow/calibration_s3_results.json) confirms S3 calibrated `s_fail=0.2500s` on client P95 breach (`348.21–352.50 ms`) while `queue_wait_p95_ms` stayed `0.02 ms` on all 12 S3 breaching ticks; similarly `0/12` S7 `worker_lock` runs exceeded `25.0 ms` queue wait (`max slope 0.0012 ms/min`).
- **Teardown, Cleanliness & Artifact Integrity:**
  - Managed teardown succeeded (`stop_pid: 19088`, `stop_returncode: 0`, `stop_duration_sec: 5.1831`, `ports_clean: true`, `processes_clean: true`), host ports/processes clean, and frozen S8/S6/Gate A/Gate B/Experiment 1 manifests verified unchanged.
- **Stage Status:** `Stage D: INCOMPLETE — first experiment failed safely.` | `Recovery dispatch authorization: HOLD.` | `Live recovery actions executed: 0.`

## 6. Stage D Experiment 2 Outcome (`FAILED` — Post-Dispatch Reconciliation Defect)

- **Outcome:** `FAILED` (`verification_passed: false`; historical result preserved as immutable evidence and **never** retroactively marked `PASSED`).
- **Immutable Experiment 2 Archive:**
  - Original report: [`failed_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment2/failed_live_verification_report.json)
  - Original manifest: [`FAILED_SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment2/FAILED_SHA256SUMS.txt)
  - Archive copy: [`experiment2_failed_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/experiment2_failed_live_verification_report.json)
  - Archive manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/SHA256SUMS.txt)
  - SHA-256: `97d19379b3c1ca2b23a0e46dc7b3114f0d8b59d4c02902e66564b6e6a77b6b7a`
- **Observed D2 Measurements (`instance_id: 5`, `grant_id: 68305ccd-6cb0-4075-a6d9-2118c783f425`, `operator_id: op_human_lead`):**
  - Achieved workload: `~15.95 RPS` (`15.953 RPS` overall across `13` ticks / `2,000` requests over `125.367s`; `15.959 RPS` during `2` manifestation ticks / `320` requests over `20.052s`).
  - Pre-injection memory measurements: **unmeasured** (not separately scraped before `POST /admin/chaos/leak`).
  - Pre-reset Payment heap: `4,222,400 bytes`; Memory slope: `12.067248772130993 MB/min` (`> 10.0 MB/min`).
  - Deterministic `memory_slope_breach` heuristic qualified (`heuristic_qualified: true`, `action_authorized: true`; frozen S8 observation `model_prob: 1.2819411552969976e-203`, `used_for_authorization: false`).
  - One signed Payment reset (`RESTART_CONTAINER`, `nonce: 80769a77-48eb-47f4-a77f-bc21b6b877ae`) dispatched to proxy returned **HTTP `204`** (`windows_native_service_reset`).
  - Six post-warmup `CLEAN` watchdog ticks (`t_rel_sec: 75.351–125.501`) covering `~60.18s` (`60.180s`, `p95_ms: 94.44–98.23 ms`, `defect_ratio_r: 0.0`, `goodput_G: 1.0`).
  - **Reconciliation failure:** `_reconcile_audit_and_budget()` rejected the authorized narrowed `(1, 0)` ceilings against hardcoded `(2, 1)` (`Scenario D2 altered action counter ceilings`).
  - Because failure aborted prior to committing completed scenario sections, **post-reset internal service state (`service_health`) and audit-ledger integrity (`audit_ledger_integrity`) remain unverified** in the Experiment 2 failure artifact.
- **Teardown, Cleanliness & Cumulative Actions:**
  - Managed teardown succeeded (`stop_pid: 14468`, `stop_returncode: 0`, `stop_duration_sec: 5.0564`, `ports_clean: true`, `processes_clean: true`), host cleanliness and frozen artifacts preserved, and **cumulative live recovery actions executed: `1` Windows-native Payment reset**.
- **Stage Status:** `Stage D: INCOMPLETE` | `Experiment 2: FAILED — historical result preserved.` | `D2 rerun: HOLD pending separate authorization.` | `D3 execution: HOLD.`

## 7. Stage D D2 Acceptance Closure (Experiment 2 Rerun — `PASSED`, Windows-Native Actuator Verification)

- **Decision:** **`D2: ACCEPTED — Windows-native actuator verification`** (with `D1` heuristic-to-fault mismatch deferred and `D3` bulk-ingress mitigation on `HOLD`). Historical Experiment 1 (`cbefda86...`) and Experiment 2 (`97d19379...`) remain unchanged as immutable failed-run records.
- **Accepted D2 Evidence Archive:**
  - Rerun report: [`live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment2_rerun/live_verification_report.json)
  - Rerun manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment2_rerun/SHA256SUMS.txt)
  - Archive copy: [`d2_accepted_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/d2_accepted_live_verification_report.json)
  - Archive manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/SHA256SUMS.txt)
  - **SHA-256:** `a9a9ba314850874e604a5b51386a0fbf79e925404494b029941d4063df13c6f3`
- **Verified D2 Acceptance Measurements (`instance_id: 5`, `grant_id: 322c6647-ec68-4faa-a56a-3f8b52e07ebb`, `operator_id: op_human_lead`, `scenarios: ["D2"]`, narrowed caps `(1, 0)`):**
  - Pre-injection Payment heap (`0.0 bytes`) and memory slope (`0.0 MB/min`) observed clean (`leak_active: false`).
  - Pre-fault baseline (`3` ticks): Gateway `p95_mean_ms: 95.76 ms`, `defect_ratio_max: 0.0`, `goodput_min: 1.0`.
  - Pre-reset Payment heap (`4,222,400 bytes`) and memory slope (`12.057273700747494 MB/min` > `10.0 MB/min` frozen threshold) qualified `memory_slope_breach` (`heuristic_qualified: true`, `action_authorized: true`).
  - Signed `payment-service` application reset (`RESTART_CONTAINER`, `nonce: e949d391-eab4-4547-b722-4770a9f1a2ba`) dispatched to proxy returned **HTTP `204`** (`action_taxonomy: "windows_native_service_reset"`, `latency_sec: 0.1083`).
  - Post-reset state: `leak_active: false`, `payment_heap_bytes_after: 0.0`, `payment_memory_slope_mb_per_min_after: 0.0`, `/healthz`: `ok`.
  - Warmup: `15.061s` (`>= 15.0s`); Uninterrupted `CleanWindow`: `60.175s` (`6` ticks, `p95_60s_ms: 95.537 ms`, `r_60s: 0.0`, `g_60s: 1.0`, `satisfied: true`).
  - HMAC audit ledger (`proxy_events_hmac_ok: true`, block hash `3e444722912635fe6eedce2a379d9b51aaf04fe212ac56e3ca1b3c3cc8b2a465`), nonce reconciliation, and `(restarts_used=1, throttles_used=0)` within authorized `(1, 0)` caps all verified.
  - Managed teardown: `stop_pid: 19480`, `stop_returncode: 0`, `stop_duration_sec: 4.9121`, `ports_clean: true`, `processes_clean: true`; frozen S8/S6 and host cleanliness verified.
- **Explicit Scope Distinctions:**
  - **Reset Taxonomy:** Dispatched **Windows-native application reset** (`windows_native_service_reset` via `/admin/reset`), **not** a Linux Docker container restart (`linux_docker_container_restart`).
  - **ML Domain Safety:** Frozen S8 predictions remained strictly `observation_only: true` (`used_for_authorization: false`, `model_prob: 4.933766987040344e-202`); no predictive ML recovery validation is claimed.
- **Stage Status:** `D2: ACCEPTED (Windows-native)` | `D3: HOLD` | `D1: deferred` | `Stage D: INCOMPLETE` | **Cumulative live recovery actions executed: `2`.**

## 8. Standalone `D3` Audit Reconciliation Closure

- **Defect Closed:** In standalone `D3` (`scenarios=("D3",)`, `(0, 1)` budget), zero restarts are dispatched to `docker-proxy`, leaving `proxy/events` legitimately empty (`[]`). Previously [`stage_d_live_runner.py`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L1089-L1170) marked `proxy_events_hmac_ok = False` and rejected empty proxy ledgers even when Gateway HMAC audit verification succeeded.
- **Implemented Fix ([`stage_d_live_runner.py`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L1089-L1185), [`L2275-L2375`](file:///d:/My%20projects/AhjinFlow/platform_core/fsm/stage_d_live_runner.py#L2275-L2375)):**
  - Expected cumulative proxy reset activity (`trusted_cum_resets`) is derived strictly from the trusted authorized scenario plan (`authorized_scenarios` + `SCENARIO_BUDGET_REQUIREMENTS`), never from child-reported counters alone.
  - Missing, non-200, or malformed proxy `/events` and gateway `/admin/audit` payloads fail closed (`proxy_events_fetched: False`, `proxy_ledger_state: "failed"`).
  - When `trusted_cum_resets == 0`, an explicitly empty fetched ledger is recorded honestly as `proxy_ledger_state: "expected_empty"`, `proxy_events_count: 0`, `proxy_events_hmac_ok: None` (zero fabricated HMAC verification); any non-empty events, dispatch records, or fabricated `proxy_events_hmac_ok=True` on an empty ledger fail closed.
  - When `trusted_cum_resets > 0` (`D1`, `D2`, or combined `D1->D2->D3`), empty proxy ledgers are rejected, non-empty HMAC verification remains mandatory, and cumulative reset nonces in `action_counters["records"]` reconcile against `raw_relevant_proxy_events`.
  - Mandatory Gateway HMAC verification (`gateway_audit_ok`, `gateway_ledger_hmac_ok`, `matched_gateway_audit_record`), signed `THROTTLE_ENDPOINT` ticket, and nonce matching remain enforced for `D3`.
- **Verification Results:**
  - `5/5` new targeted test functions (covering all `8` cases) passed in `tests/test_s9_stage_d_live_runner.py`.
  - Complete `test_s9_stage_d_live_runner.py` (`36/36`) and `6` affected security + Stage C/D suites (`109 passed, 5 warnings in 332.57s`) passed with zero live throttles or resets.
  - Accepted D2 report (`a9a9ba314850874e604a5b51386a0fbf79e925404494b029941d4063df13c6f3`), Experiment 1/2 archives, frozen S8/S6, Gate A/B, host cleanliness (`open_ports: []`, `running_proxies: []`, sentinel absent), and programmatic `D3` `(0, 1)` plan-only check verified intact; `evidence/s9_stage_d_live/experiment3/` remains unused.
- **Stage Status:** `D2: ACCEPTED` | `D3 reconciliation correction: PASSED` | **`D3 execution: HOLD pending separate human authorization`** | `D1: Deferred` | `Stage D: INCOMPLETE` | **Cumulative live recovery actions executed: `2`.**

## 9. Stage D D3 Acceptance Closure (Experiment 3 — `PASSED`, Independent Gateway Mitigation)

- **Decision:** **`D3: ACCEPTED`** (independent Windows-native gateway token-bucket mitigation verification; zero restarts dispatched, zero nominal-user degradation).
- **Accepted D3 Evidence Archive:**
  - Experiment 3 report: [`live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment3/live_verification_report.json)
  - Experiment 3 manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/experiment3/SHA256SUMS.txt)
  - Archive copy: [`d3_accepted_live_verification_report.json`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/d3_accepted_live_verification_report.json)
  - Archive manifest: [`SHA256SUMS.txt`](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/SHA256SUMS.txt)
  - **SHA-256:** `047dbf5fe10e922d0193582afafe23a1cc2c99c512e32aabd076b6f5abb01b1a`
- **Verified D3 Acceptance Measurements (`instance_id: 5`, `grant_id: d04fd677-36fb-46fc-a640-6cb9968396d5`, `operator_id: op_human_lead`, `scenarios: ["D3"]`, narrowed caps `(0, 1)`):**
  - **Surge Detection (`t=40.934s`, `10.729s` tick):** Surge Gateway `P95: 3000.0 ms`, surge nominal `goodput_G: 0.6414` (`52/145` nominal `429`s during unmitigated surge), measured bulk ingress `60.676 RPS` (`> 15.0 RPS` threshold), deterministic `bulk_ingress_surge` heuristic qualified (`heuristic_qualified: true`, `action_authorized: true`).
  - **Signed Throttle Dispatch (`nonce: 456dd901-11ef-4979-88c4-68500fed771d`):** `POST http://127.0.0.1:8130/admin/rate_limit?client=bulk_worker&rps=5.0` returned **HTTP `200`** in **`0.022s`**, applying `bulk_worker` rate limit **`5.0 RPS`** with **`TTL: 900.0s`**.
  - **Warmup & Uninterrupted CleanWindow:** Warmup elapsed `15.126s` (`>= 15.0s`, `197/197` nominal 200s); uninterrupted CleanWindow elapsed `60.360s` (`>= 60.0s`) under continuing bulk surge (`64.463 RPS` mean): `3,891` bulk requests, **`3,589` bulk HTTP 429s** (`~5.0033 RPS` non-429 bulk throughput), **`903` nominal requests, `903` nominal successes, `0` nominal HTTP 429s**, recovery **`p95_60s_ms: 124.503 ms`** (`<= 132.894 ms`), **`r_60s: 0.0`**, **`g_60s: 1.0`** (`satisfied: true`).
  - **Audit & Budget Reconciliation:** Proxy ledger verified retrieved and explicitly represented as `proxy_ledger_state: "expected_empty"` (`proxy_events_count: 0`, `proxy_events_hmac_ok: None`); Gateway HMAC ledger (`gateway_audit_ok: true`, `gateway_ledger_hmac_ok: true`, `2` chained blocks ending `e38ed3...4cc8f`) and nonce reconciliation (`restarts_used: 0`, `throttles_used: 1` within `(0, 1)`) passed.
  - **Timing, Teardown & Integrity:** Total execution duration `142s` (`2m22s`), managed teardown `5.5943s` (`stop_pid: 17172`, `ports_clean: true`, `processes_clean: true`), host cleanliness and frozen S8/S6 + historical archives preserved.
- **Actuator vs. Predictive ML Separation:** D3 exercised deterministic `bulk_ingress_surge` heuristic qualification (`actuator_verification_only`), while frozen S8 predictions remained strictly out-of-domain and non-authorizing (`model_prob: 1.1374566403830338e-32`, `used_for_authorization: false`, `observation_only: true`). No predictive ML recovery is claimed.
- **Stage Status:** `D2: ACCEPTED` | `D3: ACCEPTED` | `D1: contract-resolution recommendation pending approval` | `Stage D: INCOMPLETE` | **Cumulative live recovery actions executed: `3`.**
