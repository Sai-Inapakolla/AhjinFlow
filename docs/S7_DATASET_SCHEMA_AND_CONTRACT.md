# AhjinFlow S7: Labelled Dataset Schema, Feature Contract & Ground-Truth Rules

- **Schema Version:** `1.1.0` (FROZEN via `RFC-001` — mirrored in `dataset/s7_schema.json`)
- **Governance:** TDS v1.6.7 (`RFC-001` amending frozen `v1.6.6` at `ahjinflow_technical_design_specification.md`; see `docs/RFC_001_TDS_v1.6.7_FUTURE_HORIZON.md`) and `params.yaml`
- **Pipeline Implementation:** `orchestrator/s7_dataset.py`
- **Status:** Frozen S7 Contract (Pre-S8 Acceptance Gate)

---

## 1. Dataset Granularity & Window Alignment

- **Evaluation Grid:** Cutoffs $d \in [720, 2100]\text{ s}$ at stride $\Delta d = 10\text{ s}$ (up to $139$ cutoffs per run).
- **Feature Window:** Trailing $600\text{ s}$ window $[d - 600\text{ s}, d]$ aligned across:
  1. **Gateway Watchdog Ticks (`10.0 s`):** Nominal-only `goodput_G`, `defect_ratio_r`, client `P50/P95/P99`, `429` counts, `5xx` counts.
  2. **Service Resource & Metric Scrapes (`2.0 s`):** `psutil` CPU/RSS + Prometheus `/metrics` (`payment_heap_bytes`, `payment_memory_slope_mb_per_min`, `gateway_active_workers`).
  3. **Trace / Span Telemetry (`10.0 s` aggregates):** `order_queue_wait_p95_ms`, `order_self_time_p95_ms`, `order_semaphore_hold_ms`, and downstream service durations (`payment`, `inventory`).

---

## 2. Frozen Feature Ban & Input Feature Contract (`X_d`)

Per **TDS §4.3 (Feature Ban — Frozen)**, run-elapsed time (`t`, `t_d`, `elapsed_sec`), container uptime, scrape counters, and monotonic sequence numbers are **strictly prohibited** from `FEATURE_COLUMNS`.

### 2.1 Allowed Model Input Features (`39` Window-Local Features)

| Service / Layer | Feature Name | Definition over `[d - 600s, d]` |
|---|---|---|
| **Gateway (13)** | `gw_nom_rps_mean`, `gw_nom_rps_std` | Mean and std of achieved nominal (`standard_user`) RPS |
| | `gw_bulk_rps_mean`, `gw_bulk_rps_max` | Mean and max of achieved `bulk_worker` RPS |
| | `gw_429_nom_rate`, `gw_429_bulk_rate` | Fraction of nominal / bulk requests shed with HTTP `429` |
| | `gw_5xx_rate` | Nominal defect ratio (`5xx` + timeouts + conn errors) / admitted |
| | `gw_goodput_mean`, `gw_goodput_min` | Mean and min nominal goodput `G_t` |
| | `gw_p50_ms_mean`, `gw_p95_ms_mean`, `gw_p95_ms_max` | Nominal client latency aggregates (clamped at `3000 ms`) |
| | `gw_p95_slope_ms_per_min` | OLS linear slope of tick `P95` latency over `[d - 600s, d]` |
| **Order (10)** | `order_queue_wait_p95_mean`, `order_queue_wait_p95_max` | Mean and max of tick-level Order semaphore queue wait `P95` |
| | `order_queue_wait_slope_ms_per_min` | OLS linear slope of Order queue wait `P95` |
| | `order_self_time_p95_mean` | Mean clipped self-time `P95` (`T_self'`, excluding child RPCs) |
| | `order_sem_hold_mean_ms`, `order_sem_hold_p95_mean` | Mean and `P95` of actual semaphore hold time (`acquire -> release`) |
| | `order_cpu_mean`, `order_cpu_max` | Mean and max Order CPU % (`2.0 s` scrapes) |
| | `order_rss_mb_mean`, `order_5xx_rate` | Mean Order OS RSS (MB) and downstream failure share |
| **Payment (8)** | `pay_heap_mb_last`, `pay_heap_slope_mb_per_min` | Trailing Payment leaked heap (MB) and internal `60 s` slope |
| | `pay_rss_mb_last`, `pay_rss_slope_60s_mean` | Trailing Payment OS RSS (MB) and mean `60 s` rolling RSS slope |
| | `pay_rss_slope_600s_ols` | OLS linear slope of Payment OS RSS over `[d - 600s, d]` |
| | `pay_cpu_mean`, `pay_p95_ms_mean`, `pay_5xx_rate` | Mean CPU %, processing `P95` (ms), and error rate |
| **Inventory (5)** | `inv_cpu_mean`, `inv_rss_mb_mean` | Mean Inventory CPU % and OS RSS (MB) |
| | `inv_p95_ms_mean`, `inv_5xx_rate`, `inv_healthz_ok_ratio` | Processing `P95` (ms), error rate, and `/healthz` success fraction |
| **Dependency (3)** | `pay_share_of_hold`, `inv_share_of_hold`, `order_self_share_of_hold` | Fraction of Order semaphore hold time attributable to Payment, Inventory, and Order self-time |

### 2.2 Metadata & Ground-Truth Columns (Excluded from `X_d`)
`run_id`, `split`, `scenario`, `mode`, `seed`, `cutoff_d_sec`, `t_inject_sec`, `t_onset_sec`, `t_detect_sec`, `t_recovery_sec`, `s_target`, `fault_type`, `is_predictable_F_pred`, `Y_d`, `Y_anomaly_tick`, `exclusion_reason`.

---

## 3. Incident Lifecycle & Deterministic Labeling Rules (TDS §3, §4.3)

1. **`TickBreach` (`10.0 s` tick):**
   - `NO_VERDICT` if `N_sent,nom < 30`.
   - `TickBreach = 1` iff `r >= 0.05` OR `lP95,nom > 346.68 ms` OR `G_t < 0.90`.
2. **Incident Onset (`t_onset`):**
   - Start of the first violating tick in a confirmed sustained breach (`12` violating ticks with `<= 2` intervening `NO_VERDICT`), **or** immediate liveness failure timestamp (`process exit != 0` or `/healthz` refusal `>= 15.0 s`).
3. **Recovery (`CleanWindow`):**
   - Trailing `60 s` (`6` ticks) with `0` `TickBreach`, `lP95,60 <= 132.89 ms` (`1.150 * 115.56`), `r60 < 0.005`, `G60 >= 0.90`.
4. **Cutoff Label (`Y_d`), Observation Boundary, & Exclusion Precedence (RFC-001):**
   - **Observation Boundary:** $T_{\text{observed}} = \min(T_{\text{configured}}, T_{\text{last\_valid\_tick}})$ where the last tick is verified valid and belongs to `run_id`. Clean runs use `T_clean = 2580 s` (`43 min`).
   - **Strict Label Precedence:**
     1. **Exclusion Rule 6 (`RULE_6_INSUFFICIENT_FUTURE_480S`):** `d + 480 > T_observed` → `DROPPED` across all scenarios and splits (a missing future observation is never labeled `Y_0`).
     2. **Exclusion Rule 2 (`RULE_2_ACTIVE_OVERLAP`):** Failure active at `d` or started `< d + 180` persisting into `[d + 180, d + 480]` → `DROPPED`.
     3. **Exclusion Rule 1 (`RULE_1_IMMINENT_BREACH`):** `t_onset in [d, d + 180)` → `DROPPED`.
     4. **Qualifying Future Incident (`Y_d = 1`):** `t_onset in [d + 180, d + 480]` (if `mode in ("step", "crash")` → `RULE_5_STEP_CRASH_POSITIVE`; pre-injection `d <= t_inject - 600` → `RULE_5_PRE_INJECT_AUDIT2_ONLY`).
     5. **Fully Observed Clean Negative (`Y_d = 0`):** Clean run (`t_onset is None`, no fault injection, `d + 480 <= T_observed`) → `Y_d = 0`. Remaining fault-active cutoffs fall under **Rule 3 (`RULE_3_TRAILING_BUFFER`)** or **Rule 4 (`RULE_4_FAULT_ACTIVE_AMBIGUITY`)**.
   - **Isolated Single-Tick Transients vs. Confirmed Incidents (TDS §3.3, §4.1):**
     - A single `TickBreach` (`1` violating tick) is an **observed isolated transient**; a confirmed **SLO incident** requires a sustained `TickBreach` sequence (`>= 12` consecutive violating ticks with `<= 2` intervening `NO_VERDICT`, setting `t_onset_sec`) or immediate liveness failure.
     - Under TDS §4.1, `Y_d = 0` indicates no fault injection and no sustained SLO incident (`t_onset_sec = None`), **not** that zero single-tick transients occurred anywhere in raw telemetry (e.g., `clean_train_01` `tick 21` at `211.73 s` is preserved in raw telemetry and documented rather than erased).
5. **Coexistence of `180 s` Cutoff Lead vs. `240 s` `F_pred` Run Qualification:**
   - `180 s` is the **cutoff-level** minimum actionable lead time (`t_onset - d >= 180 s` for `Y_d = 1`).
   - `240 s` is the **run-level** predictability gate (`t_onset - t_inject >= 240 s` for `F_pred`, TDS §8.4), ensuring at least `60 s` of post-injection telemetry (`d >= t_inject + 60 s`) exists prior to the `180 s` cutoff lead boundary (`60 s + 180 s = 240 s`).
6. **Windows `network_drop` Mechanism Qualification:**
   - Because WSL2 `sch_netem` is unavailable on this Windows host, Scenario 3 (`network_drop`) uses an **application-level fault injection mechanism** (`POST /admin/chaos/drop` in `services/payment/main.py`, gated by `X-Admin-Token` when `AHJIN_ADMIN_TOKEN` is set) that sleeps `2.0 s` before returning so `Order -> Payment` (`httpx` `1.8 s` timeout) experiences a real caller `ReadTimeout`. It is **not** equivalent to transport-layer `veth sch_netem` packet drops.

---

## 4. Leakage, Integrity & Split Validation Gates

Before any S8 ML model training begins, the dataset validator enforces:
1. **Run-Level Split Isolation:** Zero `run_id` overlap across `train` / `val` / `test`.
2. **Feature-Ban Enforcement:** Zero banned temporal/monotonic keys in `FEATURE_COLUMNS`.
3. **Missing-Data & NaN Check:** `0` NaN/Inf values in valid `Y_d in {0, 1}` rows.
4. **Audit 1 (Matched Elapsed-Time Leakage):** `GroupKFold` GBDT on `cutoff_d_sec` alone scores `ROC-AUC <= 0.55` with `0.50` inside 95% cluster bootstrap CI.
5. **Audit 2 Precondition:** `>= 10` non-leak fault run clusters with valid pre-injection windows (`d in [720, 1000] s`, `t_inject >= 1320 s`).
