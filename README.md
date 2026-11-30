# AhjinFlow

**Predictive SLO-Failure Forecasting, Chaos Fault-Injection Testbed, and Bounded Recovery Control Plane**

AhjinFlow is a multi-service Python/FastAPI distributed systems testbed and telemetry dataset pipeline designed to study **pre-incident failure prediction** (`180 s – 480 s` ahead of SLO breach) alongside **cryptographically audited, rate-bounded automated remediation**.

---

## Architecture

```mermaid
flowchart LR
    LG["Load Generator<br/>(standard_user + bulk_worker)"] -->|POST /order| GW["Gateway Service :8080<br/>Token Buckets + Adaptive Shedding"]
    GW -->|POST /orders, 2.5s timeout| ORD["Order Service :8081<br/>Semaphore(20) + Self-Time Attribution"]
    ORD -->|POST /pay, 1.8s timeout| PAY["Payment Service :8082<br/>Memory Leak + Drop Fault Hooks"]
    ORD -->|POST /reserve, 1.8s timeout| INV["Inventory Service :8083<br/>Healthz Liveness Target"]
    OP["Operator / Policy Agent"] -->|Ed25519 Signed Restart + Nonce| PX["Control Proxy :9000<br/>Allow-list + Rate Caps + HMAC Ledger"]
    PX -->|POST /admin/reset / Respawn| ORD
    PX -->|POST /admin/reset / Respawn| PAY
    PX -->|POST /admin/reset / Respawn| INV
```

---

## Key Capabilities & Verified Milestones

### 1. Multi-Service Instrumentation & Chaos Injection (`S1–S5`)
- **Explicit Latency Attribution:** Gateway (`services/gateway/main.py`) separates ingress token-bucket rate limiting (`standard_user` vs. `bulk_worker`), adaptive concurrency shedding (`WORKER_CONCURRENCY_LIMIT = 50`), and upstream timeout failures.
- **Queue vs. Self-Time Decomposition:** Order Service (`services/order/main.py`) bounds execution via `asyncio.Semaphore(20)` and attributes `queue_wait_ms`, `self_time_ms`, and `semaphore_hold_ms` across sequential downstream calls.
- **Calibrated Fault Families:** `memory_leak` (page-touching buffers at `329,879 B/s` toward `256 MB` limit), `worker_lock` (ramp/step semaphore hold contention), `network_drop` (authenticated application-level packet-drop timeout trigger), `traffic_surge` (bulk-tier overload), and `crash` (`inventory-service` kill + `2.0 s` `/healthz` liveness detection).
- **Calibration Records:** Documented in [`docs/CALIBRATION_CLOSURE_S4_S5.md`](docs/CALIBRATION_CLOSURE_S4_S5.md).

### 2. Security & Bounded Recovery Control Plane (`S6`)
Verified end-to-end in [`docs/S6_RELIABILITY_AND_DEPENDENCIES.md`](docs/S6_RELIABILITY_AND_DEPENDENCIES.md) (`orchestrator/verify_s6.py`, `orchestrator/runner.py`, `tests/test_crypto_security.py`):
- **Ed25519 Ticket Authorization & Nonce Replay Protection:** Recovery commands to `platform_core/proxy/main.py` enforce domain separation (`AHJINFLOW_RECOVERY_AUTH_V1:`), bounded TTL windows, and atomic single-use nonce consumption (`401` on invalid/expired auth, `400` on replayed/missing nonces).
- **Strict Proxy Allow-List & Rate Bounds:** Non-allowlisted routes/targets return `403`; container restarts enforce a `120 s` per-service cooldown and `<= 3 / 600 s` global cap (`429`).
- **Tamper-Evident Audit Logging:** `platform_core/ledger/audit.py` chains administrative and recovery events with `HMAC-SHA256` from a deterministic genesis hash (`SHA256("AHJINFLOW_GENESIS_BLOCK_V1")`).

### 3. Leakage-Free Forecasting Pipeline & Schema `1.1.0` (`RFC-001` / `S7`)
Defined in [`dataset/s7_schema.json`](dataset/s7_schema.json) and implemented in [`orchestrator/s7_dataset.py`](orchestrator/s7_dataset.py):
- **39 Window-Local Features:** Extracted strictly over trailing `[d - 600 s, d]` telemetry windows and enforced against a 13-substring Feature Ban (`t_d`, `cutoff`, `elapsed`, `uptime`, `run_id`, `t_inject`, `t_onset`, `split`, `scenario`, etc.).
- **Future-Horizon Completeness (`TDS v1.6.7 / RFC-001`):** Clean runs execute for `T_clean = 2580 s` (`43 min`), and every labeled cutoff requires verified future telemetry satisfying `d + 480 s <= T_observed = min(T_configured, T_last_valid_tick)` — otherwise excluded via `RULE_6_INSUFFICIENT_FUTURE_480S`.
- **Fail-Closed `90`-Run Sharded Generator & Assembly Gate:**
  - Stratified suite across `30` clean runs and `60` fault runs (`train=34`, `val=20`, `test=36` run-isolated splits).
  - Supports multi-worker port isolation (`8080 + 10*id`..`9000 + 10*id`), disjoint modulo sharding (`--shard-index`, `--num-shards`), and safe checkpoint resume with automatic invalid/incomplete run quarantine.
  - `--mode assemble` rejects partial sets, mixed-OS checkpoints, stale `.tmp` files, schema mismatches, or horizon violations before writing `ahjinflow_dataset.jsonl`, `s7_acceptance_report.json`, and `SHA256SUMS.txt`.

---

## Project Status

| Phase | Description | Status |
|---|---|---|
| **S1–S5** | Service physics, congestion, rate-limiter, & leak calibration | Verified ([Closure Doc](docs/CALIBRATION_CLOSURE_S4_S5.md)) |
| **S6** | Proxy isolation, Ed25519 auth, HMAC ledger, liveness recovery | Verified ([S6 Doc](docs/S6_RELIABILITY_AND_DEPENDENCIES.md)) |
| **S7 Pipeline & Tests** | `RFC-001` / Schema `1.1.0` generator, sharding, strict `90/90` gate | Verified (`16/16` tests + preflight pass) |
| **S7 Full Dataset Run** | Homogeneous `90`-run Linux suite generation (`~56.6` machine-hours) | Pending cloud execution ([Execution Guide](docs/CAMBER_EXECUTION_GUIDE.md)) |
| **S8 ML & Evaluation** | Baselines, Isolation Forest, LightGBM, SHAP, incident-level eval | Upcoming |

---

## Quickstart

### Install Dependencies
```bash
pip install -r requirements.txt
```

### Run Verification Suite & Stack Preflight
```bash
python orchestrator/s7_dataset.py --mode preflight
pytest tests/test_s7_rfc001_labels.py tests/test_crypto_security.py tests/test_s7_sharding_and_assembly_gate.py -v
```

### Generate S7 Dataset (Linux Single-Host or Sharded)
```bash
# Single multi-core Linux host (example: 8 concurrent isolated service stacks)
python -u orchestrator/s7_dataset.py --mode full --workers 8

# Or distributed across N shards, followed by final strict assembly:
python -u orchestrator/s7_dataset.py --mode full --workers 2 --num-shards 6 --shard-index $SHARD --skip-assemble
python orchestrator/s7_dataset.py --mode assemble
```

---

## Repository Layout

```text
AhjinFlow/
├── services/                 # FastAPI microservices (gateway, order, payment, inventory)
├── platform_core/            # Control proxy, HMAC audit ledger, chaos hooks, load generator
├── orchestrator/             # S1–S6 verification scripts & S7 dataset generator / gate
├── tests/                    # Crypto security, RFC-001 label, sharding & concurrency tests
├── dataset/                  # Frozen Schema 1.1.0 contract & pilot validation samples
├── docs/                     # Calibration closure, RFC-001, S6 reliability & cloud guides
├── evidence/                 # Archived S4–S6 verification manifests and probe scripts
├── docker-compose.yml        # Containerized local topology definition
└── requirements.txt          # Python runtime & test dependencies
```
