# AhjinFlow S9-A Phase 6 — Stage C: Authorized Dry-Run Recovery Report

**Status:** Stage C Complete (Authorized Dry-Run Recovery Verified — Stage D Held Pending Approval)  
**Generated UTC:** `2026-12-07T04:31:52+00:00`  
**Execution Environment:** `windows_native_subprocess` (Zero live container mutations)  
**Artifact Manifest:** [manifest.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_c/manifest.json) · [SHA256SUMS.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_c/SHA256SUMS.txt)

---

## 1. Safety Boundary & Zero-Live-Mutation Proof

Stage C connected the complete S9-A pipeline end-to-end across **real Ed25519 tickets, real FastAPI/Uvicorn proxy HTTP verification, real HMAC-SHA256 AuditLedger chaining, and dry-run verification**, with **zero live target service restarts or mutations**:
- Target services in `C-1` and `C-2` used dry-run `/admin/reset` mocks (`dry_run_reset=True`).
- Cross-process TCP loopback proxy verification (`C-3`, live `platform_core/proxy/main.py` Uvicorn process on isolated `127.0.0.1:9050`, `AHJIN_PROXY_RESPAWN=0`) dispatched `/admin/reset` solely to ephemeral `DryRunResetStubPool` listeners (`8131–8133`).
- `live_services_mutated = 0`.
- Frozen S8 parity remained exact (`max |Δ| = 0.0 < 1e-9` across `5,004` test rows; `dataset/s8/SHA256SUMS.txt` unchanged).

---

## 2. Pipeline Results (`C-1` & `C-2`) — Unmodified S7 Linux Fault Traces

All three fast-path priorities (`C-1`) and the slow-path watchdog recovery (`C-2`) triggered naturally from unmodified S7 Linux test traces, obtained real Ed25519 authorization tickets, passed independent proxy verification, and completed dry-run `CleanWindow` verification:

### Trace Summary ([stage_c_traces.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_c/stage_c_traces.txt))
- **Priority 1 (`stage_c_p1_surge`, `traffic_surge_step_test_01.json`):** `NORMAL -> PRE_BREACH_WARNING -> FAST_PATH_EXECUTING [bulk_ingress_surge] -> FAST_PATH_VERIFYING -> PRE_BREACH_RESOLVED -> NORMAL` (`THROTTLE_ENDPOINT` on `gateway`, ticket verified `HTTP=200`, `dispatched=1`).
- **Priority 2 (`stage_c_p2_leak`, `memory_leak_linear_test_01.json`):** `NORMAL -> PRE_BREACH_WARNING -> FAST_PATH_EXECUTING [memory_slope_breach] -> FAST_PATH_VERIFYING -> PRE_BREACH_RESOLVED -> NORMAL` (`RESTART_CONTAINER` on `payment-service`, proxy verified `HTTP=204`, `dispatched=1`).
- **Priority 3 (`stage_c_p3_netdrop_order`, `network_drop_step_test_01.json`):** `NORMAL -> PRE_BREACH_WARNING -> FAST_PATH_EXECUTING [queue_slope_breach] -> FAST_PATH_VERIFYING -> PRE_BREACH_RESOLVED -> NORMAL` (`RESTART_CONTAINER` on `order-service`, proxy verified `HTTP=204`, `dispatched=1`).
- **Slow-Path (`stage_c_slow_crash`, `crash_step_test_01.json`):** `NORMAL -> TRIGGERED [watchdog_12_tick_breach] -> INVESTIGATING -> AWAITING_APPROVAL [rca=payment-service] -> EXECUTING_RECOVERY -> VERIFYING -> RESOLVED` (`warmup_15s_and_clean_window_60s_ok`, `dispatched=1`, `6` verified HMAC ledger blocks across `C-1`/`C-2`).

---

## 3. Cross-Process Live Proxy Security, Concurrency, & Rate-Limit Matrix (`C-3`)

Executed over real TCP HTTP against a spawned isolated Uvicorn proxy process (`127.0.0.1:9050`, unset `AHJIN_REQUIRE_FAST_PATH_TICKET` fail-closed default):

| Check Against Live Uvicorn Proxy | Observed HTTP / Result | Stub Reset Calls | Proxy Ledger Events |
| :--- | :---: | :---: | :---: |
| Missing ticket (`{}`) | `401` | `0` | `0` |
| Bare heuristic without ticket | `401` | `0` | `0` |
| Invalid Ed25519 signature | `401` | `0` | `0` |
| Wrong domain prefix (`BAD_DOM:`) | `401` | `0` | `0` |
| Mismatched `target_service` | `403` | `0` | `0` |
| Disallowed target `/containers/gateway/restart` | `403` | `0` | `0` |
| Wrong `policy_version` (`v0`) | `401` | `0` | `0` |
| Modified `fsm_state_snapshot` after signing | `401` | `0` | `0` |
| Signer/proxy clock skew (`+1.5s > 1.0s`) | `401` | `0` | `0` |
| Untrusted clock sync (`AHJIN_CLOCK_SYNC_TRUSTED=0`, separate proxy process) | `401` | `0` Δ | Unchanged |
| Valid bound S9-A fast-path restart (`order-service`) | `204` | `+1` (`total=1`) | `seq 1–2` |
| **16 concurrent TCP duplicate-nonce requests** (`threading.Barrier(16)`) | **`1 × 204`, `15 × 400`** | `+1` (`total=2`) | `seq 3–4` |
| Per-container `120s` rate limit (`order-service`, fresh nonce) | `429` | `0` Δ | `0` Δ |
| Slow-path operator ticket (`inventory-service`, #3 of `3/600s` cap) | `204` | `+1` (`total=3`) | `seq 5–6` |
| Global cap `4th` restart within `600s` | `429` | `0` Δ | `0` Δ |
| `GET /events` HMAC-SHA256 chain from `GENESIS_HASH` | **Verified (`6/6` blocks)** | `total=3` | **`verify = True`** |

---

## 4. Artifact Checksums (`evidence/s9_stage_c/SHA256SUMS.txt`)

```text
b09a6fb4a2b0cd036ce94c2fcd29477739b74534b6e733a24f8836998c66db17  stage_c_traces.txt
8be142296ffb930fbf5e16d751ae7d43d7ad2c9cf9034db968a30332241c04f4  proxy_ledger_events.json
3463caddd664843fb776a4f603abbf06c485b44274806a093bc36079475f648e  stage_c_summary.json
```

---

## 5. Remaining Boundaries Prior to Stage D Review

1. **Deployment Replay Scope:** Proxy nonce atomicity holds across threads within a single proxy instance (`threading.Lock`). Distributed replay protection still requires a single verified proxy instance or durable shared nonce storage before multi-instance deployment.
2. **OS Domain Scope:** Live Stage D execution on Windows runs against Windows-native subprocesses (`windows_native_subprocess`), not Linux Docker containers; frozen S8 pre-breach calibration remains Linux-container scoped.
