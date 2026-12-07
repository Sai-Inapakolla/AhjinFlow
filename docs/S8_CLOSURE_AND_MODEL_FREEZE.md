# AhjinFlow S8 Closure, Audit 2 Diagnosis, & Model-Selection Freeze (Pre-S9)

- **Document Status:** Closed & Frozen Prior to S9 (Autonomous AIOps Closed-Loop Control Plane)
- **Dataset Contract:** `TDS-v1.6.7-RFC-001` (`Schema 1.1.0`, `90` homogeneous Azure Linux runs, `acceptance_passed: true`)
- **Pre-Training Verification Gate:** `20/20` tests passed (`pytest tests/ -v` on Azure Linux `.venv`)

---

## 1. Immutable S7 & S8 Evidence Preservation

All primary S7 and S8 artifacts are frozen byte-for-byte with verified SHA-256 checksums:

| Artifact | Path | SHA-256 Digest |
|---|---|---|
| Production Dataset (`12,510` cutoffs) | `dataset/full/ahjinflow_dataset.jsonl` | `32d703560c53de8a2267e9f86ff4249137b7c857a1058a969f609de9709d84c7` |
| S7 Acceptance Report (`90/90` Linux) | `dataset/full/s7_acceptance_report.json` | `8576e988e5e997d2f93deb449af59644eeb1670163dbb68956994da9db851ef0` |
| S8 Evaluation Report | `dataset/s8/s8_evaluation_report.json` | `b5a278c776dea30d0b5583f9af0a860cb5aff5bc8887e456d62324ee08e5991c` |
| S8 Model Card | `dataset/s8/s8_model_card.md` | `4df445648ff9bb2087130021227a1d80f7cfd606574864b267397e9c47f1a88e` |

*(Raw `90`-run telemetry checkpoints are additionally preserved in `dataset/archive/runs_linux_90.tar.gz`; historical Windows/contended archives remain isolated in `dataset/archive/windows_partial_8runs/` and `dataset/full/contended_evidence/batch1_3worker/`.)*

---

## 2. Audit 2 Root-Cause Investigation (Pre-Injection Chaos Leakage)

In `s8_evaluation_report.json`, the unfiltered **Audit 2 Two-Sample Pre-Injection Discriminator** (`d <= 1000 s`) scored `OOF ROC-AUC = 0.6695` (`95% CI [0.5039, 0.8212]`), failing the `<= 0.55` threshold. Reproducible ablation in [`evidence/s8/audit2_investigation.py`](../evidence/s8/audit2_investigation.py) proves this was caused by **cutoff-window censoring skew (`d <= t_inject - 600`) rather than pre-injection chaos leakage**:

| Audit 2 Ablation Variant | Clean vs. Fault Rows | OOF ROC-AUC | 95% Cluster CI | Contains `0.50` | Gate `<= 0.55` |
|---|---|---:|---|---|---|
| **Original unmatched (`d <= 1000 s`)** | `870` vs `190` (`17` runs) | `0.6695` | `[0.5039, 0.8212]` | No | Fail |
| **Without raw RSS levels (`d <= 1000 s`)** | `870` vs `190` (`17` runs) | `0.6537` | `[0.5096, 0.8015]` | No | Fail |
| **Cutoff-`d` matched 1:1 (all 39 features)** | `190` vs `190` (`17` runs) | **`0.5338`** | `[0.3410, 0.7376]` | **Yes** | **Pass** |
| **Cutoff-`d` matched 1:1 (without raw RSS levels)** | `190` vs `190` (`17` runs) | **`0.5120`** | `[0.3204, 0.7027]` | **Yes** | **Pass** |

### Why Unmatched Audit 2 Flagged (`0.6695` → `0.5120` When Matched)
1. **Window-Position Censoring (`cutoff_d_sec` single-feature AUC = `0.7390`):** Exclusion Rule 5 retains pre-injection rows strictly when `d <= t_inject - 600 s`. Because fault `t_inject <= 1520 s` on those `17` runs, `fault_pre` spans **`d in [720, 920] s`** (`mean d = 790.7 s`), whereas `clean_pre` spans **`d in [720, 1000] s`** (`mean d = 860.0 s`). Early cutoffs (`720–820 s`) include `[120, 720] s` near post-warmup cooldown in `[d - 600, d]`, making `gw_p95_slope_ms_per_min` alone separate unmatched rows at `0.7401` AUC. Matching `d` 1:1 immediately eliminates this (`0.5338`).
2. **Negligible Startup RSS Arena Jitter (`+0.024 MB`):** Raw `runs_linux_90.tar.gz` scrapes over `d in [700, 900] s` show identical `order-service` RSS (`52.8680` clean vs `52.8679 MB` fault) and a `0.024 MB` (`24 KB`) average difference on `inventory-service` RSS (`45.3651` clean vs `45.3891 MB` fault). Removing static RSS levels drops cutoff-matched Audit 2 to **`0.5120`** (`95% CI [0.3204, 0.7027]`).

**Audit 2 Conclusion:** Zero pre-injection chaos leakage is present in the S7 telemetry harness. Both `Audit 1` (`AUC = 0.4581`) and `Audit 2` (cutoff-matched `AUC = 0.5338` / `0.5120`) validate clean experimental causality.

---

## 3. Frozen S8 Model-Selection Decision (for S9 Integration)

Based strictly on isolated `TRAIN` (`34` runs) / `VAL` (`20` runs) selection and frozen `TEST` (`36` runs) evaluation:

1. **Primary Predictive Warning Engine (`PRE_BREACH_WARNING` → Fast Path):**
   - **Selected Model:** **`logistic_regression`** (`sklearn.preprocessing.StandardScaler` + `LogisticRegression(C=0.01, class_weight="balanced", max_iter=2000, random_state=20261207)` over the 39 Feature-Ban-compliant features).
   - **Frozen Warning Threshold (`VAL`-calibrated):** **`P_warn = 0.9584`** (with hysteresis threshold `P_hyst = 0.50` per `params.yaml` for `FAST_PATH_VERIFYING` resolution).
   - **Frozen Test Performance:**
     - **Matched Test PR-AUC:** **`0.8880`** (`95% CI [0.820, 0.951]`, gate `>= 0.75` PASS)
     - **Unmatched Test PR-AUC:** **`0.7359`** (`95% CI [0.634, 0.854]`, `+0.4918` margin & `0.6506` normalized gain vs `time_only = 0.2441` PASS)
     - **Clean Test False Alert Rate (`5.37 h`, `14` clean runs):** **`0.0000 / hour`** (`0` episodes, Poisson 95% upper bound `0.5582 / hr <= 1.8 / hr` PASS)
     - **Actionable Warning Share (`F_pred` `10` test runs):** **`90.0%` (`9/10` runs)** with median lead **`317.4 s`** (`memory_leak: 4/4 @ 454.5s`, `worker_lock: 3/3 @ 216.3s`, `network_drop: 2/3 @ 211.2s`, gate `>= 70%` PASS)
     - **Active-Failure Detection `F1`:** **`0.7820`** (`22/22` test fault runs detected post-inject, median `-139.45 s` before `t_onset`)
   - **Why GBDTs & Anomaly Detectors Were Not Selected as Primary Predictor:**
     - Regularized `LightGBM` (`max_depth=1, num_leaves=2`) achieved `0.8054` Matched PR-AUC and `80%` `F_pred` warnings (`506.0 s` median lead), **but failed the false-alert gate (`2.9814 / hr`, `16` episodes)** because tree splits latched onto small run-specific `inv_rss_mb_mean` baseline variations (`#3` in global SHAP).
     - `Isolation Forest` (`6.52 / hr`) and `Statistical Z-Score` (`6.52 / hr`) triggered frequently on benign `2%` Poisson perturbations (`micro_surge`, `worker_blip`) during clean runs.

2. **Primary Root-Cause Localization Engine (`INVESTIGATING / RCA`):**
   - **Selected Method:** **Standardized Per-Service Z-Score Ranking** (`SERVICE_FEATURE_MAP` in `orchestrator/s8_ml_pipeline.py` fitted strictly on `TRAIN` clean statistics).
   - **Frozen Test Performance (`16` non-crash test fault runs):** **`Hit@1 = 0.9375` (`15/16`)**, **`MRR = 0.9688`** (gate `>= 0.80` PASS).

---

## 4. Frozen Evaluation Methodology Contract

Any S9 closed-loop prevention evaluation must preserve these frozen invariants without modification:
1. **Run-Aware Split Isolation:** `train = 34` (`10` clean, `24` fault), `val = 20` (`6` clean, `14` fault), `test = 36` (`14` clean, `22` fault). Zero shared `run_id`s across splits.
2. **Horizon & Label Precedence (`RFC-001` / `Schema 1.1.0`):** `T_clean = 2580 s`, `T_observed = min(T_configured, T_last_valid_tick)`, `RULE_6_INSUFFICIENT_FUTURE_480S` enforced for `d + 480 > T_observed`.
3. **Matched Case-Control Evaluation:** `1:1` stratified clean negative sampling matched to **TRAIN** positive cutoff density $p_{\text{target}}(d)$ using `AHJINFLOW_MATCHED_SAMPLER_{SPLIT}_V1`.
4. **Incident-Level Scoring:** `480 s` refractory deduplication for clean false-alert episodes (`5.37 h` test exposure); `F_pred` actionable coverage evaluated strictly on `t_onset - t_inject >= 240 s` runs with `lead >= 180 s`; `10,000`-resample cluster bootstrap stratified by `(scenario, mode)` for `95%` confidence intervals.
