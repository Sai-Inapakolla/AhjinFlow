# AhjinFlow S8 Evaluation Summary & Model Card

- **Dataset Contract:** `TDS-v1.6.7-RFC-001` (`Schema 1.1.0`, `90` homogeneous Linux runs)
- **Test Split Evaluated:** `36` isolated test runs (`14` clean = `5.37 h`, `10` predictable `F_pred` fault runs, `12` step/crash runs)

## 1. Predictive & Anomaly Model Comparison (Test Split)

| Model | Matched PR-AUC (95% CI) | Unmatched PR-AUC (95% CI) | Clean False Alerts / hr | `F_pred` Warn Share | Median Lead (s) |
|---|---:|---:|---:|---:|---:|
| `logistic_regression` | 0.8880 [0.820, 0.951] | 0.7359 [0.634, 0.854] | 0.0000 (0 ep) | 90.0% (9/10) | 317.4 |
| `lightgbm` | 0.8054 [0.723, 0.892] | 0.5969 [0.501, 0.718] | 2.9814 (16 ep) | 80.0% (8/10) | 506.0 |
| `statistical_zscore` | 0.8241 [0.772, 0.881] | 0.6519 [0.594, 0.724] | 6.5217 (35 ep) | 100.0% (10/10) | 406.9 |
| `static_heuristic` | 0.8223 [0.768, 0.886] | 0.6414 [0.581, 0.733] | 2.7950 (15 ep) | 100.0% (10/10) | 342.1 |
| `isolation_forest` | 0.5722 [0.435, 0.734] | 0.1578 [0.103, 0.316] | 6.5217 (35 ep) | 90.0% (9/10) | 387.4 |
| `time_only` | 0.4840 [0.442, 0.533] | 0.2441 [0.214, 0.283] | — | — | — |

## 2. Audits, Explainability & Service Localization
- **Audit 1 (Elapsed-Time Shortcut):** OOF ROC-AUC = `0.4581` (95% CI `[0.3574, 0.5579]`, passed=`True`)
- **Audit 2 (Pre-Injection Discriminator):** OOF ROC-AUC = `0.6695` across `17` clusters (passed=`False` — driven by process startup RSS ~0.03 MB variance and pre-inject early-cutoff censoring `d<=950s`).
- **SHAP Masking Audit (LightGBM):** Top-3 correlation-group drop = `0.3087` vs random = `0.0154` (passed=`True`).
- **Non-Crash Service Localization (`16` test runs):** Z-score heuristic `Hit@1 = 0.9375`, `MRR = 0.9688`; LightGBM SHAP `Hit@1 = 0.5`, `MRR = 0.7031`.
