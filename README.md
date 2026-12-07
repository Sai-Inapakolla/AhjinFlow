# AhjinFlow

**Predictive SLO-Failure Forecasting, Chaos Fault-Injection Testbed, and Bounded Recovery Control Plane**

AhjinFlow is a multi-service Python/FastAPI distributed systems testbed and ML forecasting pipeline that evaluates **pre-incident failure prediction** (`180 s – 480 s` ahead of SLO breach) alongside **cryptographically audited, rate-bounded automated remediation**.

---

## Architecture

```mermaid
flowchart LR
    LG["Load Generator: standard_user & bulk_worker"] -->|"POST /order"| GW["Gateway :8080: Token Buckets & Adaptive Shedding"]
    GW -->|"POST /orders - 2.5s timeout"| ORD["Order :8081: Semaphore 20 & Self-Time"]
    ORD -->|"POST /pay - 1.8s timeout"| PAY["Payment :8082: Leak & Drop Fault Hooks"]
    ORD -->|"POST /reserve - 1.8s timeout"| INV["Inventory :8083: Healthz Liveness Target"]
    OP["Operator Policy Agent"] -->|"Ed25519 Ticket & Nonce"| PX["Control Proxy :9000: Allow-list, Caps & HMAC Ledger"]
    PX -->|"POST /admin/reset or Respawn"| ORD
    PX -->|"POST /admin/reset or Respawn"| PAY
    PX -->|"POST /admin/reset or Respawn"| INV
```

---

## Key Engineering Highlights (`S1–S8` Completed)

### 1. Multi-Service Instrumentation & Calibrated Chaos (`S1–S5`)
- **Explicit Latency Attribution:** Gateway (`services/gateway/main.py`) enforces token-bucket rate limits (`standard_user` vs. `bulk_worker`), adaptive concurrency shedding (`WORKER_CONCURRENCY_LIMIT = 50`), and upstream error isolation.
- **Queue vs. Self-Time Decomposition:** Order Service (`services/order/main.py`) bounds concurrency via `asyncio.Semaphore(20)` and attributes `queue_wait_ms`, `self_time_ms`, and `semaphore_hold_ms` across downstream RPCs.
- **Five Calibrated Fault Modes:** `memory_leak` (page-touching heap leak at `329,879 B/s` toward `256 MB` limit), `worker_lock` (ramp/step semaphore hold contention), `network_drop` (authenticated timeout injection), `traffic_surge` (bulk overload), and `crash` (`inventory-service` termination + `/healthz` liveness refusal).

### 2. Security & Bounded Recovery Control Plane (`S6`)
Verified in [`docs/S6_RELIABILITY_AND_DEPENDENCIES.md`](docs/S6_RELIABILITY_AND_DEPENDENCIES.md) (`211.16 s`, `21/21` restarts, `10/10` invariants):
- **Ed25519 Signed Authorization & Replay Prevention:** Recovery dispatches to `platform_core/proxy/main.py` require domain-separated Ed25519 tickets (`AHJINFLOW_RECOVERY_AUTH_V1:`), bounded TTL windows, and atomic single-use nonce consumption (`401`/`400`).
- **Least-Privilege Proxy & Rate Caps:** Enforces route allow-listing (`403`), `120 s` per-service restart cooldowns, `<= 3 / 600 s` global caps (`429`), and hash-chained `HMAC-SHA256` logging (`platform_core/ledger/audit.py`).

### 3. Homogeneous `90`-Run Linux Dataset (`RFC-001` / `Schema 1.1.0`, `S7`)
Generated cleanly on Azure Linux (`Standard_D4s_v3`) in [`orchestrator/s7_dataset.py`](orchestrator/s7_dataset.py) and verified via SHA-256 acceptance gates:
- **`90 / 90` Runs Accepted (`acceptance_passed: true`):** `30` clean (`2580 s`) + `60` fault runs partitioned strictly by run ID across `train=34`, `val=20`, `test=36` (`12,510` total cutoffs: **`4,170` `Y_0`**, **`840` `Y_1`**, `7,500` excluded).
- **Anti-Leakage & Horizon Safety:** `39` window-local `[d - 600 s, d]` features checked against a 13-substring Feature Ban; `0` violations across `future_horizon_480s_audit` (`2,968` truncated cutoffs cleanly excluded via `RULE_6_INSUFFICIENT_FUTURE_480S`).

### 4. Predictive Modeling, SHAP Explanations & Incident Evaluation (`S8`)
Implemented in [`orchestrator/s8_ml_pipeline.py`](orchestrator/s8_ml_pipeline.py) and stored in [`dataset/s8/s8_model_card.md`](dataset/s8/s8_model_card.md) / [`dataset/s8/s8_evaluation_report.json`](dataset/s8/s8_evaluation_report.json) with `10,000`-resample stratified run-cluster bootstrap `95% CIs`:

| Model | Matched PR-AUC (95% CI) | Unmatched PR-AUC (95% CI) | Clean False Alerts / hr | `F_pred` Warn Share | Median Lead (s) |
|---|---:|---:|---:|---:|---:|
| **`logistic_regression`** | **0.8880** `[0.820, 0.951]` | **0.7359** `[0.634, 0.854]` | **0.0000** (`0` ep / `5.37h`) | **90.0%** (`9/10`) | **317.4 s** |
| **`lightgbm`** | **0.8054** `[0.723, 0.892]` | **0.5969** `[0.501, 0.718]` | `2.9814` (`16` ep) | `80.0%` (`8/10`) | `506.0 s` |
| `statistical_zscore` | `0.8241` `[0.772, 0.881]` | `0.6519` `[0.594, 0.724]` | `6.5217` (`35` ep) | `100.0%` (`10/10`) | `406.9 s` |
| `static_heuristic` | `0.8223` `[0.768, 0.886]` | `0.6414` `[0.581, 0.733]` | `2.7950` (`15` ep) | `100.0%` (`10/10`) | `342.1 s` |
| `isolation_forest` | `0.5722` `[0.435, 0.734]` | `0.1578` `[0.103, 0.316]` | `6.5217` (`35` ep) | `90.0%` (`9/10`) | `387.4 s` |
| `time_only` | `0.4840` `[0.442, 0.533]` | `0.2441` `[0.214, 0.283]` | — | — | — |

Key empirical findings:
- **L2-Regularized Logistic Regression beats GBDT on small run-cluster counts (`21` training fault+clean runs):** Eliminates per-process RSS memorization (`0.00/hr` false alerts vs. `2.98/hr` for LightGBM), achieves `+0.4918` PR-AUC gain over `time_only`, Active-Failure `F1 = 0.7820`, and `90%` actionable pre-breach coverage (`100%` on `memory_leak` and `worker_lock`, `66.7%` on `network_drop`) with **`317.4 s`** median lead.
- **Root-Cause Localization (`16` non-crash test faults):** Standardized Z-score service ranking achieves **`Hit@1 = 0.9375`** and **`MRR = 0.9688`**.
- **Audits & Transparency:** Elapsed-Time Audit 1 passed (`AUC = 0.4581`, 95% CI `[0.3574, 0.5579]`). SHAP correlation-group masking on LightGBM passed (`0.3087` vs. `0.0154` random). Unmatched Pre-Injection Audit 2 (`AUC = 0.6695`) was diagnosed and closed in [`docs/S8_CLOSURE_AND_MODEL_FREEZE.md`](docs/S8_CLOSURE_AND_MODEL_FREEZE.md) — matching `cutoff_d` 1:1 drops Audit 2 to **`0.5338`** (**`0.5120`** without raw startup RSS, 95% CI `[0.3204, 0.7027]`), confirming zero pre-injection chaos leakage.

---

## Project Status

| Phase | Description | Status |
|---|---|---|
| **S1–S5** | Service physics, congestion, rate-limiter, & leak calibration | Verified ([Closure Doc](docs/CALIBRATION_CLOSURE_S4_S5.md)) |
| **S6** | Proxy isolation, Ed25519 auth, HMAC ledger, liveness recovery | Verified ([S6 Doc](docs/S6_RELIABILITY_AND_DEPENDENCIES.md)) |
| **S7** | Homogeneous `90`-run Azure Linux suite & strict `90/90` gate | Completed (`12,510` cutoffs, `acceptance_passed: true`) |
| **S8** | Baselines, Isolation Forest, LightGBM, SHAP, incident eval & freeze | Closed & Frozen ([Closure Doc](docs/S8_CLOSURE_AND_MODEL_FREEZE.md)) |

---

## Quickstart

```bash
pip install -r requirements.txt

# Verify preflight, S7 contracts, security controls, and S8 pipeline tests
python orchestrator/s7_dataset.py --mode preflight
pytest tests/ -v

# Run full S8 evaluation (requires assembled S7 dataset in dataset/full/)
python orchestrator/s8_ml_pipeline.py
```

---

## Repository Layout

```text
AhjinFlow/
├── services/                 # FastAPI microservices (gateway, order, payment, inventory)
├── platform_core/            # Control proxy, HMAC audit ledger, chaos hooks, load generator
├── orchestrator/             # S1–S6 calibration, S7 dataset generator, S8 ML pipeline
├── tests/                    # Crypto security, RFC-001 labels, sharding/gate & S8 tests
├── dataset/
│   ├── s7_schema.json        # Frozen Schema 1.1.0 contract
│   ├── pilot/                # Verified pilot telemetry & JSONL sample
│   └── s8/                   # S8 evaluation report, model card, and SHA-256 manifest
├── docs/                     # Calibration closure, RFC-001, S6 reliability & cloud guides
├── evidence/                 # S4–S6 verification manifests and probe scripts
├── docker-compose.yml        # Containerized local topology definition
└── requirements.txt          # Python dependencies (incl. LightGBM & SHAP)
```
