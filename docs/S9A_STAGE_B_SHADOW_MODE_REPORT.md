# AhjinFlow S9-A Phase 6 — Stage B: Shadow-Mode Report

**Status:** Stage B Complete (Shadow Observation Only — Stage C & D Held Pending Review)  
**Generated UTC:** `2026-12-07T04:15:56+00:00`  
**Artifact Manifest:** [manifest.json](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_b/manifest.json) · [SHA256SUMS.txt](file:///d:/My%20projects/AhjinFlow/evidence/s9_stage_b/SHA256SUMS.txt)

---

## 1. Strict No-Execution & Zero-Mutation Verification

Stage B evaluated `8,204` per-tick shadow records across all required experiments (`A–H`), explicitly distinguishing hypothetical `would_be_action` observations (`authorized=False`, `executed=False`) from real executions:

| Verification Check | Observed Result |
| :--- | :---: |
| **Proxy Mutation Count** | **`0`** |
| **Service Mutation Count** (`live_service_pids_unchanged`) | **`0`** (`True` across 60s live probe) |
| **Ledger Mutation Count** (`AuditLedger`) | **`0`** |
| **Nonce Consumption Delta** | **`0`** |
| **Authorized / Executed Action Count** | **`0` / `0`** |
| **Frozen S8 Parity (`5,004` S7 test rows)** | **`max |Δ| = 0.0 < 1e-9` (`PASS`)** |
| **Frozen S8 Artifacts SHA-256** (`s8_evaluation_report.json`, `s8_model_card.md`) | Unchanged (`b5a278c...`, `4df4456...`) |

---

## 2. Experiment Coverage (`A–H`)

| Exp | Workload / Condition | Scope & Execution Mode | Outcome |
| :---: | :--- | :--- | :--- |
| **A** | Recorded Linux clean S7 replay | `14` `clean_test_*` runs (`3,598` ticks; `linux_docker_container`, `in_training_domain`) | `0 / 2,786` warnings for `t >= 600s` (`max = 0.9195`); `6 / 3,598` partial startup warmup warnings (`t < 600s`) expired cleanly; `0` actions |
| **B** | Recorded Linux fault S7 replay | All `22` Linux fault test runs (`crash`, `memory_leak`, `network_drop`, `traffic_surge`, `worker_lock`) | Recorded `would_be_action` across `gateway:THROTTLE_ENDPOINT` (`6`), `payment-service:RESTART_CONTAINER` (`15`), `order-service:RESTART_CONTAINER` (`5`); `0` executed |
| **C** | Windows-native clean telemetry | `9` recorded pilot ticks + sustained `60s` live `S7StackHarness(instance_id=5)` (`6` ticks, `30` scrapes; `windows_native_subprocess`, `out_of_training_domain_observation`) | All ticks labeled `out_of_training_domain_observation`; `0` actions; `0` proxy events; all service PIDs unchanged |
| **D** | High ML `P` (`0.995`), no heuristic | Synthetic (`4` ticks) | Entered `PRE_BREACH_WARNING` only; `0` would-be actions |
| **E** | Qualifying heuristics (`P1+P2+P3`), low `P` (`0.10`) | Synthetic (`3` ticks) | Remained `NORMAL`; `0` ML-authorized actions; suppressed = `3` |
| **F** | Competing heuristics (`P1+P2+P3`, `P2+P3`, `P3`) | Synthetic (`6` ticks) | Strict arbitration: `P1 > P2 > P3` (`gateway`, `payment-service`, `order-service`) |
| **G** | Missing/stale/NaN telemetry & `NO_VERDICT` | Synthetic (`3` valid + `3` bad ticks) | `3` fail-closed rejections (`FAIL_CLOSED_REJECTED`), `0` warnings/actions |
| **H** | Duplicate incident suppression & repeated heuristic | Synthetic (`5` ticks) | Child suppressed (`SUPPRESSED`), repeated heuristic did not emit duplicate action |

---

## 3. Aggregate Shadow Decision Counts

### FSM State Transition Counts
| Transition | Count |
| :--- | :---: |
| `NORMAL -> PRE_BREACH_WARNING` | `40` |
| `PRE_BREACH_WARNING -> FAST_PATH_EXECUTING` | `13` |
| `PRE_BREACH_WARNING -> INVESTIGATING` | `12` |
| `PRE_BREACH_WARNING -> NORMAL` (expiry) | `12` |
| `FAST_PATH_EXECUTING -> ESCALATED_MANUAL` (shadow non-exec `> 15s` budget) | `9` |
| `INVESTIGATING -> ESCALATED_MANUAL` (`> 90s` RCA timeout in non-remediated fault trace) | `13` |
| `NORMAL -> INVESTIGATING` | `2` |
| `NORMAL -> SUPPRESSED` | `1` |

### Heuristic Selections, Would-Be Actions, & Guard Counts
- **Heuristic Selection Counts:** `memory_slope_breach = 264`, `bulk_ingress_surge = 257`, `queue_slope_breach = 10`
- **Hypothetical Would-Be Action Counts (`authorized=False, executed=False`):**
  - `payment-service:RESTART_CONTAINER`: `15`
  - `gateway:THROTTLE_ENDPOINT`: `6`
  - `order-service:RESTART_CONTAINER`: `5`
- **Suppressed Observations:** `87`
- **Fail-Closed Rejections:** `3`

---

## 4. Prediction Distributions by Execution Mode & Scenario

| Execution Mode · Domain · Scenario | Count | Min | P50 | P95 | Max | `>= P_warn` (`0.9584`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `linux_docker_container` · `in_training_domain` · `linux_clean` | `3598` | `0.0000` | `0.2386` | `0.6833` | `1.0000` | `0.17%` (`0.00%` for `t>=600s`) |
| `linux_docker_container` · `in_training_domain` · `linux_memory_leak` | `993` | `0.0000` | `0.8151` | `1.0000` | `1.0000` | `43.91%` |
| `linux_docker_container` · `in_training_domain` · `linux_network_drop` | `743` | `0.0000` | `0.6644` | `1.0000` | `1.0000` | `37.01%` |
| `linux_docker_container` · `in_training_domain` · `linux_worker_lock` | `887` | `0.0000` | `0.4426` | `1.0000` | `1.0000` | `35.06%` |
| `linux_docker_container` · `in_training_domain` · `linux_crash` | `1115` | `0.0000` | `0.4917` | `1.0000` | `1.0000` | `33.63%` |
| `linux_docker_container` · `in_training_domain` · `linux_traffic_surge` | `793` | `0.0000` | `0.0755` | `1.0000` | `1.0000` | `7.57%` |
| `windows_native_subprocess` · `out_of_training_domain_observation` · `windows_pilot_clean` | `8` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `100.00%` |
| `windows_native_subprocess` · `out_of_training_domain_observation` · `live_windows_clean` | `5` | `1.0000` | `1.0000` | `1.0000` | `1.0000` | `100.00%` |

---

## 5. Windows vs. Linux Domain Shift Analysis (Frozen S8 Preserved)

Comparing `2,786` clean Linux windows (`t >= 600s`, `max P = 0.9195`, `0% >= P_warn`) against `13` clean Windows-native windows (`windows_pilot_clean` + sustained `60s` live `S7StackHarness`, `P = 1.0000` on `13/13`):

- **Total Mean Logit Shift (`Windows - Linux`):** **`+219.0618`**
- **Total Static RSS Logit Shift (`rss` features alone):** **`+200.5781`** (**`91.6%`** of total shift)

| Rank | Feature | Linux Mean (±Std) | Windows Mean (±Std) | Δ (Win − Lin) | S8 Scale | S8 Coef | Mean Logit Shift |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `inv_rss_mb_mean` | `45.367 (±0.040)` | `55.848 (±0.040)` | `+10.481 MB` | `0.0551` | `+0.7456` | **`+141.705`** |
| 2 | `order_rss_mb_mean` | `52.907 (±0.089)` | `66.232 (±0.274)` | `+13.326 MB` | `0.0656` | `+0.2893` | **`+58.762`** |
| 3 | `gw_nom_rps_mean` | `20.065 (±0.163)` | `15.421 (±5.879)` | `-4.644 rps` | `0.1606` | `-0.4648` | `+13.446` |
| 4 | `gw_bulk_rps_mean` | `4.974 (±0.078)` | `2.928 (±2.318)` | `-2.046 rps` | `0.0785` | `+0.2694` | `-7.025` |
| 5 | `gw_p95_ms_mean` | `65.416 (±1.723)` | `118.853 (±8.918)` | `+53.436 ms` | `1.7522` | `+0.1250` | `+3.812` |

### Domain-Compatibility Conclusions
1. Frozen S8 remains valid strictly in its calibrated Linux container domain (`in_training_domain`, `max P = 0.9195 < 0.9584` on `2,786` clean windows `t >= 600s`).
2. Static memory baselines (`inv_rss_mb_mean`, `order_rss_mb_mean`) account for `+200.47` logit units on Windows Python 3.14 native processes, rendering frozen S8 probabilities **uncalibrated** on Windows-native telemetry (`out_of_training_domain_observation`).
3. Warning/action separation protected Windows-native clean observation from false remediation (`0` fast-path actions triggered).
4. **Stage C Gate Note:** When running Stage C/D under Windows native subprocesses, clean vs fault behavior of heuristics + proxy + verification remains testable, whereas frozen S8's pre-breach calibration applies strictly to Linux container execution or a future explicitly versioned domain recalibration outside frozen S8.
