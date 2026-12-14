# AhjinFlow — S9-A AC-8 Acceptance-Scope Addendum (`v1.0`)

**Document ID:** `S9A-AC8-SCOPE-ADDENDUM-v1`  
**Status:** `PROPOSED FOR HUMAN OWNER REVIEW — NOT YET APPROVED`  
**Live Execution Status:** `HOLD — NO GO` (Cumulative live recovery actions executed: `3`)  
**Adopted Engineering Decision:** Option B — Bounded reactive slow-path `worker_lock` verification (`D1_REACTIVE`)

---

## 1. Purpose

This addendum defines an explicit, auditable scope clarification for Stage D closure under **Option B** following the empirical root-cause resolution of the `D1` (`worker_lock`) fast-path mismatch. It does **not** silently waive **AC-8**, modify frozen TDS `v1.6.7-rfc-001` or S7/S8 contracts, or claim full original-contract compliance.

---

## 2. Preserved Original AC-8 Requirement (Unchanged)

From [S9A_DUAL_TRACK_FSM_SPEC.md](file:///d:/My%20projects/AhjinFlow/docs/S9A_DUAL_TRACK_FSM_SPEC.md#L255):

> **AC-8 — Live `S7StackHarness` Integration:** End-to-end live microservices smoke verifies fast-path `worker_lock` & surge throttle, bound Ed25519 slow-path recovery, `/healthz <= 10 s`, `CleanWindow`, and `AuditLedger.verify_integrity() == True` without weakening any S7/S8 gate.

This canonical requirement remains **unchanged** and binding on the full Linux-container / predictive architecture specification.

---

## 3. Scope Clarification Under Option B (`D1_REACTIVE`)

### 3.1 What Successful `D1_REACTIVE` Recovery Establishes
When executed under explicit human launch authorization and separate post-RCA human Ed25519 recovery approval, a `PASSED` **`D1_REACTIVE`** verification establishes:

1. **Live `order-service` Remediation:** Controlled `worker_lock` fault injection (`delay_sec = 0.2500`, `affected_fraction = 0.40`, `12 nom + 4 bulk RPS`) is cleared end-to-end via isolated proxy `POST /containers/order-service/restart` (`HTTP 204`, `windows_native_service_reset`), restoring `/healthz <= 10 s`, clearing `CHAOS_LOCK_STATE` (`lock_active = False`, `lock_delay_sec = 0.0`, `order_queue_depth = 0.0`), and passing `15 s` warmup + uninterrupted `60 s` `CleanWindow` (`p95_60 <= 132.894 ms`, `r_60 < 0.005`, `g_60 >= 0.90`).
2. **Live Reactive Slow-Path FSM Verification:** Authentic production `DualTrackFSM` progression across `NORMAL → TRIGGERED → INVESTIGATING → AWAITING_APPROVAL → EXECUTING_RECOVERY → VERIFYING → RESOLVED` driven strictly by real watchdog ticks (`12` consecutive `BREACH` ticks), frozen `FrozenServiceLocalizer` (`order-service` ranked #1 from observed telemetry), genuine post-RCA Ed25519 human approval (`operator_id != system:fast_path_policy_v1`), Stale-Plan Guard verification, atomic proxy nonce consumption, and HMAC `AuditLedger` chaining.

### 3.2 What Successful `D1_REACTIVE` Does NOT Establish
Successful `D1_REACTIVE` **does NOT establish successful fast-path `worker_lock` recovery**:

- In [S7 runtime telemetry](file:///d:/My%20projects/AhjinFlow/dataset/full/ahjinflow_dataset.jsonl) (`0/12` `worker_lock` runs qualifying for `queue_slope_breach`), [S3 calibration](file:///d:/My%20projects/AhjinFlow/calibration_s3_results.json) (`queue_wait_p95_ms = 0.02 ms` across all 12 breaching ticks), and [Experiment 1](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_d_live/archive/experiment1_failed_live_verification_report.json) (`cbefda86b634b7e49491b934f58577b501964c1a859ba0a3f020e25671cadb84`), `CHAOS_LOCK_STATE` delays execution *inside* `asyncio.Semaphore(20)` ([services/order/main.py](file:///d:/My%20projects/AhjinFlow/services/order/main.py#L141-L168)), increasing Order `self_time` rather than semaphore `queue_wait` at `16–25 RPS`.
- Fast-path `D1` correctly refused dispatch (`heuristic_qualified: false`, `0` restarts executed) and remains **`FAILED — safe pre-dispatch abort; deferred, NOT passed`**.

---

## 4. Deferred Requirements Requiring Explicit Owner Approval Before Scoped S9-A Closure

Before S9-A Stage D can be signed off under this scoped addendum (even if `D1_REACTIVE` passes), the project owner must explicitly approve deferring the following gaps (without claiming full original `AC-8` compliance):

1. **Fast-Path `worker_lock` Recovery Deferred:** `PRE_BREACH_WARNING → FAST_PATH_EXECUTING [queue_slope_breach]` remediation of `worker_lock` is deferred. Resolving it in a future release requires a formal versioned RFC (e.g., recalibrating an Order `self_time` heuristic against S2 benign perturbations, or defining a distinct true queue-saturation fault scenario) plus Linux container re-verification.
2. **Windows-Native Execution Topology (`windows_native_subprocess`):** Stage D runs (`D2`, `D3`, and proposed `D1_REACTIVE`) verify Windows-native application resets (`windows_native_service_reset` via `/admin/reset`) and token-bucket rate limiting (`gateway`), **not** Linux Docker `docker restart -t 4` execution (`linux_docker_container_restart`).
3. **Out-of-Domain S8 Model Probabilities (`observation_only = True`):** Frozen S8 predictions are recorded solely for observation on Windows telemetry and **never** authorize live recovery; end-to-end predictive `PRE_BREACH_WARNING` validation remains Linux-Docker-scoped.
4. **Single-Proxy Nonce Scope:** Atomic nonce enforcement holds within a single proxy OS process (`threading.Lock()`); multi-instance production requires external shared atomic storage.

---

## 5. Human Owner Review & Sign-Off Block

- [ ] **Owner Approves Option B Scope Addendum (`D1_REACTIVE` reactive slow-path verification + explicit deferral of fast-path `worker_lock`)**: ______________________  **Date:** __________
- **Note:** No automatic transition to S9-A closure or live `D1_REACTIVE` execution is permitted by this document alone. Separate per-run launch authorization and separate post-RCA recovery approval are mandatory.
