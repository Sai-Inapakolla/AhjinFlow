# AhjinFlow Bounded S6 Platform Reliability Verification & R4 Governance Record

- **Document Status:** Closed for Milestone M2 (Final Milestone)
- **Target System:** AhjinFlow (`d:\My projects\AhjinFlow`)
- **Reference Governance:**
  - Technical Design Specification (TDS v1.6.6, FROZEN): `C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\ahjinflow_technical_design_specification.md`
  - Machine-Readable Parameters: `C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\params.yaml`
  - Pre-S6 M1 Closure Record (Untouched): `d:\My projects\AhjinFlow\docs\CALIBRATION_CLOSURE_S4_S5.md`
- **Immutable M1 Artifacts Verified Unchanged:**
  - `d:\My projects\AhjinFlow\calibration_s4_results.json` — SHA-256: `b2349236fd10f266779c2da323b80b0492bb156350ee3faa84e2a6f80b54b34d`
  - `d:\My projects\AhjinFlow\calibration_s5_results.json` — SHA-256: `52a2102f80a750fd1913a3a3cf78413c91ad85d6999553e76d4b023cd02e9886`
- **Non-Execution Attestation (R1/R2/S7/S8):** Zero S4-R2 repetitions, zero S5 clean-control/leak experiments, zero S7 dataset-generation runs, and zero S8 ML training runs were executed during M2.

---

## 1. Executive Summary

Bounded S6 platform reliability verification passed all four verification phases in **`211.16 s`** (`3.52 min`, `5.9%` of the TDS §10 `60 min` S6 window), and all five verification scripts (`orchestrator/verify_s6.py`, `orchestrator/runner.py`, `check_invariants.py`, `tests/test_crypto_security.py` + `pytest`, and `simulate_audits.py`) exited with code `0`.

| Verification Run | Result | Key Observed Metrics | Raw Evidence Log |
|---|---|---|---|
| `orchestrator/verify_s6.py` | **PASS (`EXIT=0`)** | `21` restarts at `t=4s` (`max /healthz = 0.119s`), `9/9` `403` blocks, `14/14` auth/replay/strict checks, `bulk_worker` `429=196` / `nom_429=0` (`G=1.0`), `120s` & `3/600s` `429` caps, crash liveness `NORMAL->TRIGGERED` at `16.004s`, `1.8s` blackhole timeout `1.9557s` (`500`), recovery `3.2569s` | `evidence/s6/logs/verify_s6.log` & `evidence/s6/s6_verification_results.json` |
| `orchestrator/runner.py` | **PASS (`EXIT=0`)** | `5/5` end-to-end integration tests (`order` `91.0ms`, Prometheus metrics, `/admin/rate_limit`, `OperatorSimulator`, proxy `204`/`429` + `2` HMAC ledger blocks) | `evidence/s6/logs/runner.log` |
| `check_invariants.py` | **PASS (`EXIT=0`)** | `10/10` specification invariants verified against `params.yaml` | `evidence/s6/logs/check_invariants.log` |
| `tests/test_crypto_security.py` + `pytest` | **PASS (`EXIT=0`)** | `7/7` cryptographic & nonce-replay tests passed (`0.55s` pytest) | `evidence/s6/logs/test_crypto_security.log` |
| `simulate_audits.py` | **PASS (`EXIT=0`)** | Audit 1 OOF ROC-AUC `0.4979` (sym `0.5021`, 95% CI `[0.3843, 0.5978]`); Audit 2 `16 >= 10` clusters | `evidence/s6/logs/simulate_audits.log` |

---

## 2. S6 Pass/Fail Criteria Traceability (TDS v1.6.6 & `params.yaml`)

Every S6 pass/fail threshold in `orchestrator/verify_s6.py` is derived directly from TDS v1.6.6 and `params.yaml` (no invented thresholds):

| S6 Criterion | Threshold / Rule | TDS v1.6.6 Source | `params.yaml` Source |
|---|---|---|---|
| Total S6 execution budget | `<= 60 min` (`3600 s`) | §10 Table (`line 392`) | `calibration_spike.S6_restarts_proxy: 60` (`line 163`) |
| Restart count & targets | `>= 20` restarts across `order-service`, `payment-service`, `inventory-service` | §10 (`line 392`), §7.4 (`line 283`) | `topology.services` (`lines 5–9`) |
| Stop timeout | `t = 4 s` (`stop_timeout_sec == 4`) | §1.2 (`line 45`), §7.4 (`line 283`) | — |
| Restart HTTP status | `200` or `204` | §5.1 (`lines 195`), §5.2 (`line 226`), §7.4 (`line 283`) | — |
| Fast-path / slow-path exec budget | Fast-path `<= 15 s`; Slow-path `<= 30 s` | §5.1 (`lines 191, 195`) | `fsm_budgets.fast_path.exec_sec: 15`, `slow_path.exec_sec: 30` (`lines 54, 59`) |
| Post-restart `/healthz` restore | `<= 10.0 s` (else Self-Induced Availability Breach) | §3.3 (`line 126`), §5.1 (`line 192`), §5.2 (`line 217`) | — |
| Post-restart state clearing | Lock cleared (`order`), heap/slope `0.0` (`payment`), `/reserve` `200` (`inventory`) | §8.2 (`lines 307–308`) | — |
| Audit ledger genesis & chaining | `H_0 = SHA256("AHJINFLOW_GENESIS_BLOCK_V1")`, length-prefixed HMAC-SHA256, fast-path logged before dispatch | §7.1 (`lines 262–266`), §7.3 (`line 280`) | — |
| Proxy container & endpoint allow-list | Only `order`/`payment`/`inventory` `POST /containers/{name}/restart` and `GET /events` (plus `GET /healthz`); everything else `403` | §7.4 (`line 283`) | `topology.services` (`lines 5–9`) |
| Per-container & global restart limits | Max `1` per container per `120 s` (`429`); `<= 3` restarts per `600 s` across all services (`429`) | §7.4 (`lines 283–284`) | `fsm_budgets.restart_rate_limit_per_container_sec: 120`, `global_restart_cap_per_10min: 3` (`lines 62–63`) |
| Ed25519 ticket auth, expiry & nonce replay | Domain `AHJINFLOW_RECOVERY_AUTH_V1:`, `now < expires_at <= now + 300 s` (`401`); missing/replayed nonce (`400`) | §7.2 (`lines 270–276`) | — |
| Gateway throttle endpoint | `POST /admin/rate_limit?client=bulk_worker&rps=N`: `bulk_worker`-only (`403` otherwise), `0.0 <= rps <= 100.0` (`400`), `TTL = 900 s`, authenticated (`401`) & audited | §2.3 (`lines 88–90`), §5.2 (`line 216`), §7.4 (`line 285`) | `fsm_budgets.throttle_ttl_sec: 900` (`line 64`), `bulk_worker_refill_rps: 100.0` (`line 83`) |
| Crash liveness & downstream timeout | `2.0 s` `/healthz` probe; refusal `>= 15.0 s` triggers immediate Availability Failure (`NORMAL -> TRIGGERED`, bypassing 12-tick rule); `Order -> Inventory` timeout `1.8 s`; nominal `r >= 0.05`, `G_t < 0.90`, `lP95 <= 346.68 ms` | §1.2 (`line 50`), §2.3 (`line 83`), §3.1–3.3 (`lines 104–126`), §5.2 (`line 209`) | `calibrated_baselines.L_SLO_ms: 346.68` (`line 76`) |

---

## 3. Minimal Spec Fixes Applied for S6 & Backward Compatibility

Five minimal, strictly backward-compatible fixes were applied before executing S6:

1. **`d:\My projects\AhjinFlow\services\inventory\main.py`:** Added `import gc` and `@app.post("/admin/reset")` returning `{"status": "inventory_reset_clean"}` (parity with `order` and `payment`).
2. **`d:\My projects\AhjinFlow\platform_core\proxy\main.py`:**
   - Disabled FastAPI `/docs`, `/redoc`, `/openapi.json` and added `@app.middleware("http")` returning `403` for all routes/methods except `GET /healthz`, `GET /events`, and `POST /containers/{name}/restart` (single segment). Preserves `:9000/healthz` for `runner.py` and `calibrate_s1..s5.py`.
   - Ordered `restart_container` inside `async with lock:` as: (1) allow-list (`403`), (2) auth & nonce check (`401`/`400`, guarding `public_key_hex` parsing; distinguishing `system:fast_path_policy_v1` vs `SLOW_PATH_APPROVED:...`; restricting unsigned heuristics to `order-service`: `queue_slope_breach` and `payment-service`: `memory_slope_breach`, with strict rejection under `AHJIN_REQUIRE_FAST_PATH_TICKET=1`), (3) `120 s` per-container rate limit (`429`), (4) `<= 3/600 s` global cap (`429`), (5) atomic commit (`consumed_nonces`, `container_last_restart`, `global_restart_history`) + pre-dispatch `CONTAINER_RESTART_DISPATCH` ledger block, (6) `/admin/reset` (`timeout=4.0`) with native respawn fallback on `httpx.ConnectError` (`AHJIN_SUPERVISOR_URL` or `subprocess.Popen` + `/healthz` poll `<= 8.0 s`, tracked for shutdown cleanup), (7) locked post-dispatch `CONTAINER_RESTART` ledger block.
3. **`d:\My projects\AhjinFlow\services\gateway\main.py`:** Updated `/admin/rate_limit` to return `403` for non-`bulk_worker`, enforce `math.isfinite(rps) and 0.0 <= rps <= 100.0` (`400` otherwise, preserving `rps=0` reset), log every accepted and rejected call to `AuditLedger` (exposed via `GET /admin/audit`), and enforce `X-Admin-Token` / `Bearer` check (`401`) when `AHJIN_ADMIN_TOKEN` or `AHJIN_REQUIRE_ADMIN_AUTH=1` is set (preserving unauthenticated `runner.py`, `calibrate_s2.py`, `calibrate_s4.py`).
4. **`d:\My projects\AhjinFlow\platform_core\ledger\audit.py`:** Updated `GENESIS_HASH` to `hashlib.sha256(b"AHJINFLOW_GENESIS_BLOCK_V1").hexdigest()` per TDS §7.1.
5. **`d:\My projects\AhjinFlow\tests\test_crypto_security.py` & `d:\My projects\AhjinFlow\requirements.txt`:** Added TDS §7.1 `GENESIS_HASH` assertion in `test_audit_ledger_integrity()`, added `test_nonce_replay_rejection()` via `TestClient(proxy_main.app)` (`7/7` tests), and appended `psutil>=5.9.0` and `pytest>=8.0.0` to `requirements.txt`.

---

## 4. Detailed S6 Execution Results (`orchestrator/verify_s6.py`)

### 4.1 Phase 1 — Restart Behaviour (`21` Restarts at `t = 4 s`)
- **Structure:** `7` fresh proxy batches × `3` services (`order-service`, `payment-service`, `inventory-service`) = **`21` restarts** (`>= 20` required), alternating fast-path (`4` batches = `12` restarts, budget `<= 15.0 s`) and slow-path Ed25519 (`3` batches = `9` restarts, budget `<= 30.0 s`). Rotating the proxy between batches keeps each proxy instance within the `<= 3/600 s` cap and `<= 10` `/events` window (`6` blocks/batch) so total Phase 1 wall-clock remains bounded (`< 25 s`).
- **Results (`21/21` PASS):**
  - All `21` requests returned `HTTP 204` with `stop_timeout_sec == 4`.
  - Execution durations: `0.0375 s` – `0.1139 s` (well below `15.0 s` / `30.0 s`).
  - `/healthz` restore latency: **`0.0422 s` – `0.1189 s`** (strictly `<= 10.0 s`; zero Self-Induced Availability Breaches).
  - State reset verified on every batch:
    - `order-service`: pre-restart injected lock latency `350.23–383.89 ms` normalized to `85.21–102.15 ms` post-reset (`HTTP 200`, `confirmed`).
    - `payment-service`: pre-restart `payment_heap_bytes = 500,000.0` cleared to `0.0` and `payment_memory_slope_mb_per_min = 0.0`.
    - `inventory-service`: `/reserve` returned `HTTP 200` (`reserved`).
  - Audit ledger: `7/7` batches verified `AuditLedger.verify_integrity() == True` (`6` blocks per batch: `3` `CONTAINER_RESTART_DISPATCH` + `3` `CONTAINER_RESTART`).

### 4.2 Phase 2 — Proxy Block (`403`), Auth/Replay (`401`/`400`), & Gateway `/admin/rate_limit`
- **2A Proxy `403` Block Matrix (`9/9` PASS):**
  - `POST /containers/gateway/restart` → `403`
  - `POST /containers/unknown-svc/restart` → `403`
  - `GET /containers/json` → `403`
  - `POST /containers/order-service/exec` → `403`
  - `GET /containers/order-service/restart` → `403`
  - `POST /events` → `403`
  - `DELETE /containers/payment-service` → `403`
  - `GET /docs` → `403`
  - `GET /openapi.json` → `403`
- **2B Auth, Expiry, Nonce Replay, & Strict Fast-Path (`14/14` PASS):**
  - `401` verified on: `{}` missing auth, invalid Ed25519 signature, missing `AHJINFLOW_RECOVERY_AUTH_V1:` domain prefix, tampered `approved_payload_hash`, malformed ticket missing `public_key_hex`, expired ticket (`-10 s`), over-TTL ticket (`+301 s`), and invalid unsigned heuristic (`memory_slope_breach` on `order-service`).
  - `400` verified on: missing nonce (`""`), **same-container replay** (`order-service` within `120 s` → `400`, proving nonce validation precedes `429`), and **cross-container replay** (`payment-service` → `400`).
  - Under `AHJIN_REQUIRE_FAST_PATH_TICKET=1`: unsigned heuristic rejected (`401`), while signed `system:fast_path_policy_v1` ticket succeeded (`204`, `FAST_PATH_SIGNED:queue_slope_breach`).
- **2C Gateway `/admin/rate_limit` (`PASS`):**
  - `client=standard_user` → **`403`**; `rps=-1.0` and `rps=150.0` → **`400`**.
  - `client=bulk_worker&rps=5.0` → **`200`**, `ttl_sec == 900.0` (`expires_at - now` in `[895, 905]`).
  - `10 s` mixed load (`20 RPS` `standard_user` + `25 RPS` `bulk_worker`): `bulk_worker` shed `196` of `250` requests (`429`), while `standard_user` had **`0` `429`s**, **`G = 1.0`**, **`r = 0.0`**, and **`lP95 = 122.11 ms <= 346.68 ms`**.
  - `GET /admin/audit` returned `4` HMAC-verified blocks (`verify_integrity() == True`).
  - With `AHJIN_ADMIN_TOKEN=s6_secret_token`: unauthenticated `/admin/rate_limit` & `/admin/audit` returned `401`; valid `X-Admin-Token` returned `200`.

### 4.3 Phase 3 — Single Live Proxy Rate-Limit (`120 s`) & Global Cap (`<= 3 / 600 s`)
- Executed on a **single unrestarted proxy instance**:
  1. `order-service` restart #1 → **`204`** (`global = 1`).
  2. Immediate `order-service` restart #2 → **`429`** (`"Container 'order-service' rate-limited. Must wait 119.9s"`).
  3. `payment-service` restart → **`204`** (`global = 2`).
  4. `inventory-service` restart → **`204`** (`global = 3`).
  5. After sleeping `121.50 s` (`> 120.0 s` per-container cooldown expired, `< 600.0 s` global window), `order-service` restart #3 → **`429`** (`"Global restart cap exceeded (max 3 restarts per 10 minutes)"`).
  6. `GET /events` returned `6` blocks with `AuditLedger.verify_integrity() == True`.

### 4.4 Phase 4 — Crash Liveness (`inventory-service` `.kill()`, `2.0 s` Probe, `1.8 s` Timeout, `<= 10 s` Recovery)
- **Pre-crash baseline (`10 s` tick, `25 RPS`):** `G = 1.0`, `r = 0.0`, `lP95 = 121.56 ms <= 346.68 ms`, `FSM = NORMAL`.
- **Hard kill (`proc.kill()`, `exit_code = 1`) + `2.0 s` `/healthz` probe + `2 × 10 s` traffic ticks:**
  - `10` consecutive `/healthz` refusals (`idx=0..9`, `t_rel_sec = 0.039, 2.007, 4.001, 6.007, 8.004, 10.003, 12.004, 14.008, 16.004, 18.005 s`, `ConnectTimeout`).
  - **Probe-count reconciliation:** `idx=8` (the 9th probe at `t_rel = 16.004 s`) is the first refusal with elapsed time `>= 15.0 s`, immediately triggering **`NORMAL -> TRIGGERED`** (`t_trigger_rel_sec = 16.004 s`, bypassing the 12-tick `120 s` rule). Probe `idx=9` (`18.005 s`) is the 10th probe collected before the `20 s` crash-tick observation loop ends.
  - Crash ticks: `r = (1.0, 1.0) >= 0.05` (`182` and `173` `5xx`s), `G = (0.0, 0.0) < 0.90`, `lP95 = 3000.0 ms`.
- **Isolated `1.8 s` Downstream Timeout Probe:**
  - While `inventory-service` was dead, a temporary local TCP blackhole socket on `127.0.0.1:8083` accepted connections without responding. `POST :8080/order` returned **`HTTP 500` in `1.9557 s`**.
  - **Configured vs. observed duration reconciliation:** Configured `Order -> Inventory` `httpx.AsyncClient(timeout=1.8)` (`services/order/main.py:56`) accounts for `1.800 s`; the remaining `~0.1557 s` (`155.7 ms`) is the sum of `Client -> Gateway -> Order` hop overhead, Order's `0.010 s` pre-RPC sleep, the sequential `Order -> Payment` RPC (`0.020 s` + HTTP RTT), and response/JSON teardown. Total `1.9557 s` remains well below Gateway's `2.5 s` timeout (`services/gateway/main.py:84`) and Client's `3.0 s` timeout, confirming the `1.8 s` downstream timeout tripped first.
- **Recovery via Proxy Native Respawn:**
  - `POST :9000/containers/inventory-service/restart` returned **`204`**, `/healthz` restored in **`3.2569 s <= 10.0 s`**, and `GET /events` (`2` blocks) verified `AuditLedger.verify_integrity() == True`.
  - Post-recovery `10 s` tick returned clean baseline: `G = 1.0`, `r = 0.0`, `lP95 = 121.05 ms <= 346.68 ms`.

---

## 5. Native Windows Process vs. Docker Container Semantics (Honest Disclosure)

| Dimension | TDS v1.6.6 / `docker-compose.yml` Target | Observed Native Windows Host (`Microsoft Windows NT 10.0.26300.0`) |
|---|---|---|
| **Container Runtime** | Docker Engine + WSL2 Linux kernel `>= 5.15` (`ahjin-bridge-0`, `/var/run/docker.sock`) | **`docker` CLI absent; WSL1/WSL2 unsupported.** Services execute as native Windows `uvicorn` processes via `subprocess.Popen` (`CREATE_NEW_PROCESS_GROUP`). `docker-compose.yml` is unexecuted reference config. |
| **Restart Mechanism (`t = 4 s`)** | `docker restart -t 4 <container>` via Docker socket | `POST http://127.0.0.1:{port}/admin/reset` (`timeout=4.0 s`) clears in-process state + `gc.collect()` when live; on `httpx.ConnectError` (dead process), proxy respawns `[sys.executable, script]` and polls `/healthz` up to `8.0 s`. |
| **Crash Fault (`SIGKILL`)** | Linux `SIGKILL` (`docker kill` / `die` event) | Win32 `TerminateProcess` via `subprocess.Popen.kill()` (`exit_code = 1`). |
| **Loopback Timeout vs. Refusal** | Container TCP blackhole / network drop | Direct calls to a closed Win32 loopback port raise `ConnectError`/`ConnectTimeout` (no listener); therefore, the `1.8 s` `Order -> Inventory` timeout was additionally exercised explicitly with a temporary local blackhole TCP socket on `:8083` (`1.9557 s` HTTP `500`). |

---

## 6. R4 External Dependencies & Python Environment Transparency

### 6.1 Python Interpreter Resolution
- **Default `python` on `PATH`:** `C:\Users\Lenovo\AppData\Local\Microsoft\WindowsApps\python.exe` (Microsoft Store alias stub — **not used**).
- **Authoritative Interpreter:** `C:\Users\Lenovo\AppData\Local\Python\bin\python.exe` (**`Python 3.14.6`**).

### 6.2 `requirements.txt` & Verified Installed Package Versions (`pip list`)

| Package | `requirements.txt` Spec | Installed Version | Role in AhjinFlow |
|---|---|---|---|
| `fastapi` | `>=0.115.0` | `0.141.1` | Microservice & proxy ASGI web framework |
| `uvicorn` | `>=0.30.0` | `0.52.4` | ASGI HTTP server for all 5 processes |
| `httpx` | `>=0.27.0` | `0.28.1` | Async/sync inter-service RPCs, load generation, health probes |
| `pydantic` | `>=2.7.0` | `2.13.5` | Proxy `RestartRequest` schema validation |
| `cryptography` | `>=42.0.0` | `50.0.1` | Ed25519 ticket signing/verification (`OperatorSimulator`) |
| `prometheus-client` | `>=0.20.0` | `0.26.0` | `/metrics` counters, gauges, histograms |
| `scipy` | `>=1.13.0` | `1.18.1` | `check_invariants.py` (`scipy.stats.chi2` Poisson bound) |
| `scikit-learn` | `>=1.5.0` | `1.9.0` | `simulate_audits.py` (`HistGradientBoostingClassifier`, `GroupKFold`) |
| `numpy` | `>=1.26.0` | `2.5.2` | Numeric arrays & bootstrap sampling |
| `pyyaml` | `>=6.0.0` | `6.0.3` | Parsing `params.yaml` |
| `psutil` *(added in M2)* | `>=5.9.0` | `7.2.2` | Process RSS monitoring (`payment/main.py:13`), tree/port cleanup (`verify_s6.py`) |
| `pytest` *(added in M2)* | `>=8.0.0` | `9.1.1` | Unit/security test execution (`tests/test_crypto_security.py`) |

- **S8 Deferred Note:** `lightgbm` and `shap` (TDS §1.1) are not in `requirements.txt` or currently installed; they remain deferred to S8 model training.

---

## 7. R4 Delegated Execution Inventory

| Caller / Trigger | Delegated Target | Mechanism | Purpose & Boundaries |
|---|---|---|---|
| `orchestrator/verify_s6.py` & `orchestrator/runner.py` | `inventory`, `payment`, `order`, `gateway`, `docker-proxy` | `subprocess.Popen([sys.executable, script])` | Spawns 5 local Uvicorn processes on `8080–8083, 9000` (`AHJIN_INSTANCE_ID=0`, `PYTHONPATH=BASE_DIR`) |
| `platform_core/proxy/main.py` (`:9000`) | Target service `:8081–8083/admin/reset` | `httpx.AsyncClient.post(..., timeout=4.0)` | Simulates `docker restart -t 4` state reset on allow-listed services |
| `platform_core/proxy/main.py` (`:9000`) | Dead service script (`order`/`payment`/`inventory`) | `AHJIN_SUPERVISOR_URL` HTTP hook or `subprocess.Popen` fallback + `/healthz` poll (`<= 8.0 s`) | Respawns crashed/OOM-killed service on `httpx.ConnectError` (unless `AHJIN_PROXY_RESPAWN=0`) |
| `services/gateway/main.py` (`:8080`) | `services/order/main.py` (`:8081/orders`) | `httpx.AsyncClient.post(..., timeout=2.5)` | Ingress forwarding (`X-Client-ID` token bucket enforced at Gateway) |
| `services/order/main.py` (`:8081`) | `payment` (`:8082/pay`) & `inventory` (`:8083/reserve`) | Sequential `httpx.AsyncClient.post(..., timeout=1.8)` | Synchronous downstream RPCs |
| `verify_s6.py` / `runner.py` / `test_crypto_security.py` | `OperatorSimulator` (`platform_core/ledger/operator_sim.py`) | In-process Ed25519 keygen & signing | Signs slow-path and `system:fast_path_policy_v1` recovery tickets (`AHJINFLOW_RECOVERY_AUTH_V1:`) |
| Verification Runner | `check_invariants.py`, `simulate_audits.py` | External read-only scratch scripts (`C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\scratch\`) | Verifies `params.yaml` invariants (`10/10`) and §4.4 audit geometry (`Audit 1` + `Audit 2` precondition) |

---

## 8. Raw Evidence & Checksum Inventory (`evidence/s6/`)

All raw S6 logs, JSON telemetry, manifest, and SHA-256 checksums are preserved under `d:\My projects\AhjinFlow\evidence\s6\`:
- `d:\My projects\AhjinFlow\evidence\s6\manifest.json`
- `d:\My projects\AhjinFlow\evidence\s6\SHA256SUMS.txt` (`11` verified files)
- `d:\My projects\AhjinFlow\evidence\s6\s6_verification_results.json` (`sha256: 98ad3642bf1ccd8b14e67941217bb709032b9efb082672f08de570f13d1082a6`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\verify_s6.log` (`sha256: ce85ccff8fcd94a0729b23680a9e486bd68076a4afcfe2b03e61805f8eaeb491`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\runner.log` (`sha256: a9944804569cfa48a60464b0008422e53389418d04fb469f51108231075018b7`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\check_invariants.log` (`sha256: edd5700ca73437c011c5736ad521a48ba06c049e64be230828e62eef23419ff7`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\test_crypto_security.log` (`sha256: 9281e838e472d90548aacbe5ca5bcb57fc92931e409555c46a9252fa2a41e111`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\simulate_audits.log` (`sha256: 5a38d76395bd9c3a70cdcbe80b3f7ba1d55ab76731bbe460ad3906811ea1cf8e`)
- `d:\My projects\AhjinFlow\evidence\s6\logs\services\` (`gateway.log`, `order-service.log`, `payment-service.log`, `inventory-service.log`, `docker-proxy.log`)

---

## 9. S7 & S8 Readiness & Non-Interference Confirmation

- **S7 Readiness (`50 min` budget — low-load `NO_VERDICT` at `2 RPS` & ledger/signer/nonce dry-run):**
  - `AuditLedger` (`GENESIS_HASH = SHA256("AHJINFLOW_GENESIS_BLOCK_V1")`), `OperatorSimulator` (`Ed25519` + `AHJINFLOW_RECOVERY_AUTH_V1:`), proxy atomic nonce consumption (`400` on replay), and pre-dispatch/post-dispatch HMAC chaining (`GET /events`) are verified end-to-end and ready for S7.
  - `LoadGenerator`, `ChaosDaemon`, and port parameterization (`8080+10*i`..`8083+10*i`, `9000+10*i`) remain completely intact.
- **S8 Readiness (`90`-run dataset & ML baseline):**
  - `params.yaml`, `services/order/main.py`, `services/payment/main.py`, `platform_core/chaos/daemon.py`, `platform_core/loadgen/client.py`, `platform_core/ledger/operator_sim.py`, `calibration_s4_results.json`, `calibration_s5_results.json`, `docs/CALIBRATION_CLOSURE_S4_S5.md`, `evidence/s4/`, and `evidence/s5/` remain untouched.
  - All M2 fixes (`inventory /admin/reset`, `proxy` `403`/auth/respawn, `gateway /admin/rate_limit` bounds/auth/audit) are strictly backward-compatible (`runner.py` `5/5` green) and introduce zero delays or blockers for S7 or S8.
