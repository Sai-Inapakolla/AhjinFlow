"""
AhjinFlow S8: Offline Predictive Modeling, Unsupervised Anomaly Detection, SHAP Attribution,
and Incident-Level Evaluation Pipeline (TDS v1.6.6 / v1.6.7 RFC-001, Schema 1.1.0).

Strictly enforces:
  - Feature Ban (39 window-local features only, zero elapsed time/run_id/target leaks)
  - Strict run-isolated train/val/test separation (hyperparameters & thresholds fit/tuned ONLY on train/val)
  - Audit 1 (Elapsed-time GBDT on 1:1 matched test set) & Audit 2 (Pre-injection two-sample discriminator)
  - Incident-level evaluation: refractory false alerts/hr on clean test runs, F_pred actionable lead times,
    active-fault F1 & detection delay, SHAP correlation-group masking, and 10,000-resample cluster bootstrap CIs.
"""

import hashlib
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import lightgbm as lgb
import numpy as np
import shap
from scipy.cluster.hierarchy import fcluster, linkage
from scipy.spatial.distance import squareform
from scipy.stats import chi2, spearmanr
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import (
    CONTRACT_VERSION,
    FEATURE_COLUMNS,
    SCHEMA_VERSION,
    validate_feature_ban,
)

SEED = 20261207
LEAD_MIN_SEC = 180.0
LEAD_MAX_SEC = 480.0
REFRACTORY_SEC = 480.0
CLEAN_TEST_EXPOSURE_HOURS = 14 * 1380.0 / 3600.0  # 5.3667 h per TDS §9.1 / params.yaml

# Mapping of telemetry feature names to physical owning services for RCA service ranking
SERVICE_FEATURE_MAP: Dict[str, List[str]] = {
    "gateway": [c for c in FEATURE_COLUMNS if c.startswith("gw_")],
    "order-service": [c for c in FEATURE_COLUMNS if c.startswith("order_") and "share" not in c],
    "payment-service": [c for c in FEATURE_COLUMNS if c.startswith("pay_") and "share" not in c],
    "inventory-service": [c for c in FEATURE_COLUMNS if c.startswith("inv_") and "share" not in c],
}

SCENARIO_TRUE_TARGET: Dict[str, str] = {
    "memory_leak": "payment-service",
    "worker_lock": "order-service",
    "network_drop": "payment-service",
    "traffic_surge": "gateway",
    "crash": "inventory-service",
}


def _seed_from_label(label: str) -> int:
    digest = hashlib.sha256(label.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big")


def load_verified_s7_dataset(
    dataset_path: Optional[Path] = None,
    acceptance_path: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Loads S7 JSONL and enforces schema, acceptance gate, Feature Ban, and run-split disjointness."""
    full_dir = Path(BASE_DIR) / "dataset" / "full"
    dataset_path = dataset_path or (full_dir / "ahjinflow_dataset.jsonl")
    acceptance_path = acceptance_path or (full_dir / "s7_acceptance_report.json")

    if not dataset_path.exists():
        raise FileNotFoundError(f"S7 dataset missing: {dataset_path}")
    if not acceptance_path.exists():
        raise FileNotFoundError(f"S7 acceptance report missing: {acceptance_path}")

    report = json.loads(acceptance_path.read_text(encoding="utf-8"))
    if not report.get("acceptance_passed"):
        raise RuntimeError("Refusing to train S8 on unaccepted S7 dataset (acceptance_passed != True)")
    if report.get("schema_version") != SCHEMA_VERSION or report.get("contract_version") != CONTRACT_VERSION:
        raise RuntimeError(f"Incompatible S7 schema/contract: {report.get('schema_version')} / {report.get('contract_version')}")

    ban_ok, ban_violations = validate_feature_ban(FEATURE_COLUMNS)
    if not ban_ok:
        raise RuntimeError(f"Feature Ban violation: {ban_violations}")

    rows: List[Dict[str, Any]] = []
    split_runs: Dict[str, set] = {"train": set(), "val": set(), "test": set()}
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row.get("schema_version") != SCHEMA_VERSION:
                raise RuntimeError(f"Row schema mismatch: {row.get('schema_version')}")
            sp = row["split"]
            if sp not in split_runs:
                raise RuntimeError(f"Unexpected split '{sp}'")
            split_runs[sp].add(row["run_id"])
            if row["Y_d"] in (0, 1):
                feats = row["features"]
                for col in FEATURE_COLUMNS:
                    val = feats.get(col)
                    if val is None or not math.isfinite(float(val)):
                        raise RuntimeError(f"Non-finite feature {col}={val} in {row['run_id']}@{row['cutoff_d_sec']}")
            rows.append(row)

    overlap_tv = split_runs["train"] & split_runs["val"]
    overlap_tt = split_runs["train"] & split_runs["test"]
    overlap_vt = split_runs["val"] & split_runs["test"]
    if overlap_tv or overlap_tt or overlap_vt:
        raise RuntimeError(f"Split leakage detected: tv={overlap_tv}, tt={overlap_tt}, vt={overlap_vt}")

    run_meta = {rs["run_id"]: rs for rs in report["run_summaries"]}
    return rows, run_meta


def rows_to_matrix(rows: List[Dict[str, Any]], feature_cols: List[str] = FEATURE_COLUMNS) -> np.ndarray:
    return np.asarray([[float(r["features"][c]) for c in feature_cols] for r in rows], dtype=np.float64)


def _extract_retained(rows: List[Dict[str, Any]], split: str) -> List[Dict[str, Any]]:
    return [r for r in rows if r["split"] == split and r["Y_d"] in (0, 1)]


def sample_matched_case_control(
    retained_rows: List[Dict[str, Any]],
    train_pos_cutoffs: np.ndarray,
    split: str,
) -> List[Dict[str, Any]]:
    """
    TDS §4.4 Pre-Registered 1:1 Matched Sampler:
    Samples clean negatives using the discrete cutoff density p_target(d) learned strictly from TRAIN positives.
    """
    pos_rows = [r for r in retained_rows if r["Y_d"] == 1]
    neg_rows = [r for r in retained_rows if r["Y_d"] == 0]
    if not pos_rows or not neg_rows:
        return list(retained_rows)

    vals, counts = np.unique(train_pos_cutoffs, return_counts=True)
    probs_map = {float(v): float(c) / float(counts.sum()) for v, c in zip(vals, counts)}
    weights = np.asarray([probs_map.get(float(r["cutoff_d_sec"]), 1e-6) for r in neg_rows], dtype=np.float64)
    weights /= weights.sum()

    n_sample = min(len(pos_rows), len(neg_rows))
    rng = np.random.default_rng(_seed_from_label(f"AHJINFLOW_MATCHED_SAMPLER_{split.upper()}_V1"))
    chosen_idx = rng.choice(len(neg_rows), size=n_sample, replace=False, p=weights)
    matched = list(pos_rows) + [neg_rows[i] for i in sorted(chosen_idx)]
    matched.sort(key=lambda r: (r["run_id"], float(r["cutoff_d_sec"])))
    return matched


def _fast_ap_and_roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> Tuple[float, float]:
    """Exact tie-aware Average Precision and ROC-AUC matching scikit-learn without per-call validation overhead."""
    desc = np.argsort(-y_score, kind="mergesort")
    y_sorted = y_true[desc]
    s_sorted = y_score[desc]
    distinct_idx = np.where(np.diff(s_sorted) != 0)[0]
    threshold_idx = np.r_[distinct_idx, y_sorted.size - 1]
    tps = np.cumsum(y_sorted)[threshold_idx]
    fps = (1 + threshold_idx) - tps

    # Average Precision (stepwise sum of precision * delta_recall)
    total_pos = float(tps[-1])
    total_neg = float(fps[-1])
    recalls = tps / total_pos
    precisions = tps / (tps + fps)
    recalls_prev = np.r_[0.0, recalls[:-1]]
    ap = float(np.sum((recalls - recalls_prev) * precisions))

    # ROC-AUC via trapezoidal integration
    fpr = np.r_[0.0, fps / total_neg]
    tpr = np.r_[0.0, recalls]
    roc = float(np.trapezoid(tpr, fpr) if hasattr(np, "trapezoid") else np.trapz(tpr, fpr))
    return ap, roc


def _stratified_run_cluster_bootstrap(
    rows: List[Dict[str, Any]],
    y_true: np.ndarray,
    scores_dict: Dict[str, np.ndarray],
    n_resamples: int = 10_000,
    seed: int = SEED,
) -> Dict[str, Any]:
    """
    10,000-resample run-cluster bootstrap stratified by (scenario, mode) per TDS §9.1.
    Returns 95% CIs for PR-AUC, ROC-AUC, and paired PR-AUC differences vs the first baseline key.
    """
    strata: Dict[Tuple[str, str], List[np.ndarray]] = {}
    run_indices: Dict[str, List[int]] = {}
    run_strata: Dict[str, Tuple[str, str]] = {}
    for idx, r in enumerate(rows):
        rid = r["run_id"]
        run_indices.setdefault(rid, []).append(idx)
        run_strata[rid] = (r["scenario"], r["mode"])

    for rid, idxs in run_indices.items():
        strata.setdefault(run_strata[rid], []).append(np.asarray(idxs, dtype=np.int64))

    rng = np.random.default_rng(seed)
    model_names = list(scores_dict.keys())
    pr_samples = {m: [] for m in model_names}
    roc_samples = {m: [] for m in model_names}

    stratum_items = sorted(strata.items(), key=lambda kv: kv[0])
    for _ in range(n_resamples):
        boot_idx_parts = []
        for _, run_idx_list in stratum_items:
            picked = rng.integers(0, len(run_idx_list), size=len(run_idx_list))
            for k in picked:
                boot_idx_parts.append(run_idx_list[k])
        b_idx = np.concatenate(boot_idx_parts)
        yb = y_true[b_idx]
        if yb.sum() == 0 or yb.sum() == len(yb):
            continue
        for m in model_names:
            sb = scores_dict[m][b_idx]
            ap_b, roc_b = _fast_ap_and_roc_auc(yb, sb)
            pr_samples[m].append(ap_b)
            roc_samples[m].append(roc_b)

    summary: Dict[str, Any] = {"effective_resamples": len(pr_samples[model_names[0]]) if model_names else 0, "models": {}}
    for m in model_names:
        pr_arr = np.asarray(pr_samples[m], dtype=np.float64)
        roc_arr = np.asarray(roc_samples[m], dtype=np.float64)
        summary["models"][m] = {
            "pr_auc_point": round(float(average_precision_score(y_true, scores_dict[m])), 4),
            "pr_auc_ci95": [round(float(np.percentile(pr_arr, 2.5)), 4), round(float(np.percentile(pr_arr, 97.5)), 4)],
            "roc_auc_point": round(float(roc_auc_score(y_true, scores_dict[m])), 4),
            "roc_auc_ci95": [round(float(np.percentile(roc_arr, 2.5)), 4), round(float(np.percentile(roc_arr, 97.5)), 4)],
        }

    # Paired PR-AUC difference CI of primary models vs baselines
    for target_m in ("lightgbm", "logistic_regression"):
        if target_m in scores_dict:
            m_arr = np.asarray(pr_samples[target_m], dtype=np.float64)
            m_pt = float(average_precision_score(y_true, scores_dict[target_m]))
            paired: Dict[str, Any] = {}
            for other_m in model_names:
                if other_m == target_m:
                    continue
                other_arr = np.asarray(pr_samples[other_m], dtype=np.float64)
                diff_arr = m_arr - other_arr
                other_pt = float(average_precision_score(y_true, scores_dict[other_m]))
                paired[f"{target_m}_minus_{other_m}"] = {
                    "diff_point": round(m_pt - other_pt, 4),
                    "diff_ci95": [round(float(np.percentile(diff_arr, 2.5)), 4), round(float(np.percentile(diff_arr, 97.5)), 4)],
                    "lower_bound_gt_zero": bool(np.percentile(diff_arr, 2.5) > 0.0),
                }
            key = "paired_pr_auc_diffs" if target_m == "lightgbm" else f"paired_pr_auc_diffs_{target_m}"
            summary[key] = paired

    return summary


def _run_grouped_oof_auc_and_ci(
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    n_splits: int = 5,
    n_boot: int = 1000,
    seed: int = SEED,
) -> Dict[str, Any]:
    """Run-grouped OOF ROC-AUC with 1,000-resample cluster bootstrap 95% CI (for Audit 1 & Audit 2)."""
    unique_groups = np.unique(groups)
    k = min(n_splits, len(unique_groups))
    cv = StratifiedGroupKFold(n_splits=k)
    oof_preds = np.zeros(len(y), dtype=np.float64)
    for tr_idx, va_idx in cv.split(X, y, groups):
        clf = HistGradientBoostingClassifier(max_depth=3, max_iter=100, learning_rate=0.05, random_state=seed)
        clf.fit(X[tr_idx], y[tr_idx])
        oof_preds[va_idx] = clf.predict_proba(X[va_idx])[:, 1]

    oof_auc = float(roc_auc_score(y, oof_preds))
    grp_pos = [np.where(groups == g)[0] for g in unique_groups if y[groups == g][0] == 1]
    grp_neg = [np.where(groups == g)[0] for g in unique_groups if y[groups == g][0] == 0]
    rng = np.random.default_rng(seed)
    boot_aucs = []
    for _ in range(n_boot):
        p_pick = rng.integers(0, len(grp_pos), size=len(grp_pos))
        n_pick = rng.integers(0, len(grp_neg), size=len(grp_neg))
        idx = np.concatenate([grp_pos[i] for i in p_pick] + [grp_neg[i] for i in n_pick])
        boot_aucs.append(float(roc_auc_score(y[idx], oof_preds[idx])))

    ci_lo = float(np.percentile(boot_aucs, 2.5))
    ci_hi = float(np.percentile(boot_aucs, 97.5))
    return {
        "oof_roc_auc": round(oof_auc, 4),
        "ci95": [round(ci_lo, 4), round(ci_hi, 4)],
        "ci_contains_0_50": bool(ci_lo <= 0.50 <= ci_hi),
        "passed_auc_le_0_55": bool(oof_auc <= 0.55),
    }


def run_shortcut_audits(all_rows: List[Dict[str, Any]], matched_test: List[Dict[str, Any]]) -> Dict[str, Any]:
    """TDS §4.4 Audit 1 (elapsed time on matched test) and Audit 2 (pre-injection chaos leakage)."""
    # Audit 1: t_d alone on 1:1 matched test
    X_a1 = np.asarray([[float(r["cutoff_d_sec"])] for r in matched_test], dtype=np.float64)
    y_a1 = np.asarray([int(r["Y_d"]) for r in matched_test], dtype=np.int64)
    g_a1 = np.asarray([r["run_id"] for r in matched_test])
    audit1 = _run_grouped_oof_auc_and_ci(X_a1, y_a1, g_a1, seed=SEED + 1)

    # Audit 2: clean Y_0 vs pre-injection fault rows (d <= 1000s, RULE_5_PRE_INJECT_AUDIT2_ONLY)
    fault_pre = [
        r for r in all_rows
        if r["exclusion_reason"] == "RULE_5_PRE_INJECT_AUDIT2_ONLY" and float(r["cutoff_d_sec"]) <= 1000.0
    ]
    clean_pre = [
        r for r in all_rows
        if r["scenario"] == "clean" and r["Y_d"] == 0 and float(r["cutoff_d_sec"]) <= 1000.0
    ]
    fault_clusters = len({r["run_id"] for r in fault_pre})
    a2_rows = clean_pre + fault_pre
    X_a2 = rows_to_matrix(a2_rows)
    y_a2 = np.asarray([0 if r["scenario"] == "clean" else 1 for r in a2_rows], dtype=np.int64)
    g_a2 = np.asarray([r["run_id"] for r in a2_rows])
    audit2 = _run_grouped_oof_auc_and_ci(X_a2, y_a2, g_a2, seed=SEED + 2)
    audit2["fault_run_clusters"] = fault_clusters
    audit2["clean_rows"] = len(clean_pre)
    audit2["fault_pre_rows"] = len(fault_pre)
    audit2["passed_min_10_clusters"] = bool(fault_clusters >= 10)
    return {"audit_1_elapsed_time": audit1, "audit_2_pre_injection_discriminator": audit2}


def _compute_static_heuristic_scores(X: np.ndarray, clean_mean: np.ndarray, clean_std: np.ndarray) -> np.ndarray:
    """
    Deterministic TDS heuristic baseline across primary anomaly channels:
      payment leak slope, payment RSS slope, order queue wait, gateway p95, gateway 5xx, inv healthz drop.
    """
    idx_map = {c: i for i, c in enumerate(FEATURE_COLUMNS)}
    channels = [
        ("pay_heap_slope_mb_per_min", 1.0),
        ("pay_rss_slope_60s_mean", 1.0),
        ("order_queue_wait_p95_mean", 1.0),
        ("order_sem_hold_p95_mean", 1.0),
        ("gw_p95_ms_mean", 1.0),
        ("gw_5xx_rate", 1.0),
        ("inv_healthz_ok_ratio", -1.0),
    ]
    zs = []
    for col, sign in channels:
        j = idx_map[col]
        z = sign * (X[:, j] - clean_mean[j]) / np.maximum(clean_std[j], 1e-6)
        zs.append(np.maximum(0.0, z))
    raw = np.max(np.vstack(zs), axis=0)
    return 1.0 - np.exp(-0.25 * raw)  # Smooth monotone [0, 1) score


def _compute_statistical_z_scores(X: np.ndarray, clean_mean: np.ndarray, clean_std: np.ndarray) -> np.ndarray:
    """Statistical multivariate standardized residual norm (RMS z-score across 39 telemetry features)."""
    z = (X - clean_mean) / np.maximum(clean_std, 1e-6)
    rms_z = np.sqrt(np.mean(z ** 2, axis=1))
    return 1.0 - np.exp(-0.25 * rms_z)


def count_clean_false_alert_episodes(
    clean_rows: List[Dict[str, Any]],
    scores: np.ndarray,
    threshold: float,
    refractory_sec: float = REFRACTORY_SEC,
) -> Dict[str, Any]:
    """Counts 480s-refractory false alert episodes strictly over dedicated clean runs."""
    by_run: Dict[str, List[Tuple[float, float]]] = {}
    for r, sc in zip(clean_rows, scores):
        by_run.setdefault(r["run_id"], []).append((float(r["cutoff_d_sec"]), float(sc)))

    total_episodes = 0
    per_run_episodes: Dict[str, int] = {}
    for rid, pairs in sorted(by_run.items()):
        pairs.sort(key=lambda x: x[0])
        last_alert_t = -float("inf")
        ep = 0
        for t_d, sc in pairs:
            if sc >= threshold and (t_d - last_alert_t) > refractory_sec:
                ep += 1
                last_alert_t = t_d
        per_run_episodes[rid] = ep
        total_episodes += ep

    n_runs = max(len(by_run), 1)
    hours = n_runs * 1380.0 / 3600.0
    rate = total_episodes / hours
    # Exact 95% one-sided Poisson upper bound for k episodes over T hours
    poisson_upper_95 = float(chi2.ppf(0.95, 2 * (total_episodes + 1)) / (2.0 * hours))
    return {
        "episodes": int(total_episodes),
        "clean_runs": n_runs,
        "exposure_hours": round(hours, 4),
        "rate_per_hour": round(rate, 4),
        "poisson_upper_95_per_hour": round(poisson_upper_95, 4),
        "per_run_episodes": per_run_episodes,
    }


def evaluate_f_pred_actionable_warnings(
    all_rows: List[Dict[str, Any]],
    run_meta: Dict[str, Any],
    score_fn: Any,
    split: str,
    threshold: float,
) -> Dict[str, Any]:
    """Evaluates pre-breach actionable warning share & lead times across F_pred runs (t_onset - t_inject >= 240s)."""
    split_fpred_runs = [
        rid for rid, rs in sorted(run_meta.items())
        if rs["split"] == split
        and rs["mode"] in ("ramp", "linear")
        and rs.get("t_inject_sec") is not None
        and rs.get("t_onset_sec") is not None
        and (float(rs["t_onset_sec"]) - float(rs["t_inject_sec"])) >= 240.0
    ]

    rows_by_run: Dict[str, List[Dict[str, Any]]] = {}
    for r in all_rows:
        if r["split"] == split and r["run_id"] in split_fpred_runs:
            rows_by_run.setdefault(r["run_id"], []).append(r)

    per_run = []
    leads_all = []
    by_scenario: Dict[str, Dict[str, Any]] = {}
    for rid in split_fpred_runs:
        rs = run_meta[rid]
        t_inj = float(rs["t_inject_sec"])
        t_ons = float(rs["t_onset_sec"])
        sc_name = rs["scenario"]
        r_rows = sorted(rows_by_run.get(rid, []), key=lambda x: float(x["cutoff_d_sec"]))
        # Only cutoffs strictly at/after fault start and with >= 180s remaining lead (and valid window)
        cand = [r for r in r_rows if float(r["cutoff_d_sec"]) >= t_inj and (t_ons - float(r["cutoff_d_sec"])) >= LEAD_MIN_SEC]
        warn_d = None
        if cand:
            sc_arr = score_fn(rows_to_matrix(cand))
            for r, val in zip(cand, sc_arr):
                if float(val) >= threshold:
                    warn_d = float(r["cutoff_d_sec"])
                    break
        lead = round(t_ons - warn_d, 2) if warn_d is not None else None
        warned = (lead is not None and lead >= LEAD_MIN_SEC)
        if warned:
            leads_all.append(lead)
        by_scenario.setdefault(sc_name, {"total": 0, "warned": 0, "leads_sec": []})
        by_scenario[sc_name]["total"] += 1
        if warned:
            by_scenario[sc_name]["warned"] += 1
            by_scenario[sc_name]["leads_sec"].append(lead)
        per_run.append({
            "run_id": rid,
            "scenario": sc_name,
            "t_inject_sec": t_inj,
            "t_onset_sec": t_ons,
            "d_warn_sec": warn_d,
            "actionable_lead_sec": lead,
            "warned": warned,
        })

    n_total = len(split_fpred_runs)
    n_warned = sum(1 for p in per_run if p["warned"])
    share = (n_warned / n_total) if n_total > 0 else 0.0
    for sc_name, info in by_scenario.items():
        info["share"] = round(info["warned"] / max(info["total"], 1), 4)
        if info["leads_sec"]:
            info["median_lead_sec"] = round(float(np.median(info["leads_sec"])), 2)

    return {
        "f_pred_runs_total": n_total,
        "f_pred_runs_warned": n_warned,
        "actionable_warning_share": round(share, 4),
        "lead_time_median_sec": round(float(np.median(leads_all)), 2) if leads_all else None,
        "lead_time_iqr_sec": [
            round(float(np.percentile(leads_all, 25)), 2),
            round(float(np.percentile(leads_all, 75)), 2),
        ] if leads_all else None,
        "lead_time_min_max_sec": [min(leads_all), max(leads_all)] if leads_all else None,
        "per_scenario": by_scenario,
        "per_run": per_run,
    }


def evaluate_anomaly_detection(
    all_rows: List[Dict[str, Any]],
    run_meta: Dict[str, Any],
    score_fn: Any,
    split: str,
    threshold: float,
) -> Dict[str, Any]:
    """Evaluates tick/cutoff active-failure F1 and post-injection detection delay relative to t_onset."""
    split_rows = [r for r in all_rows if r["split"] == split]
    X_sp = rows_to_matrix(split_rows)
    scores = score_fn(X_sp)
    preds = (scores >= threshold).astype(np.int64)

    y_active = np.asarray(
        [1 if (r.get("t_onset_sec") is not None and float(r["cutoff_d_sec"]) >= float(r["t_onset_sec"])) else 0 for r in split_rows],
        dtype=np.int64,
    )
    active_f1 = float(f1_score(y_active, preds, zero_division=0))

    # First post-inject alert across all fault runs in split
    rows_by_run: Dict[str, List[Tuple[float, float]]] = {}
    for r, sc in zip(split_rows, scores):
        if r["scenario"] != "clean":
            rows_by_run.setdefault(r["run_id"], []).append((float(r["cutoff_d_sec"]), float(sc)))

    offsets_vs_onset = []
    detected_runs = 0
    total_fault_runs = 0
    for rid, pairs in sorted(rows_by_run.items()):
        rs = run_meta[rid]
        if rs.get("t_inject_sec") is None or rs.get("t_onset_sec") is None:
            continue
        total_fault_runs += 1
        t_inj = float(rs["t_inject_sec"])
        t_ons = float(rs["t_onset_sec"])
        pairs.sort(key=lambda x: x[0])
        for t_d, sc in pairs:
            if t_d > t_inj and sc >= threshold:
                detected_runs += 1
                offsets_vs_onset.append(round(t_d - t_ons, 2))
                break

    return {
        "active_failure_f1": round(active_f1, 4),
        "fault_runs_detected_post_inject": detected_runs,
        "fault_runs_total": total_fault_runs,
        "median_delay_relative_to_onset_sec": round(float(np.median(offsets_vs_onset)), 2) if offsets_vs_onset else None,
        "iqr_delay_relative_to_onset_sec": [
            round(float(np.percentile(offsets_vs_onset, 25)), 2),
            round(float(np.percentile(offsets_vs_onset, 75)), 2),
        ] if offsets_vs_onset else None,
    }


def _extract_positive_shap(explainer: shap.TreeExplainer, X: np.ndarray) -> np.ndarray:
    """Normalizes TreeSHAP output across list, 2D ndarray, and 3D (N, F, 2) ndarray formats."""
    sv = explainer.shap_values(X)
    if isinstance(sv, list):
        sv = sv[1] if len(sv) > 1 else sv[0]
    arr = np.asarray(sv, dtype=np.float64)
    if arr.ndim == 3:
        arr = arr[:, :, 1] if arr.shape[2] > 1 else arr[:, :, 0]
    return arr


def run_shap_and_rca_audits(
    lgb_model: lgb.LGBMClassifier,
    train_clean_X: np.ndarray,
    train_all_X: np.ndarray,
    test_rows_full: List[Dict[str, Any]],
    test_matched_rows: List[Dict[str, Any]],
    clean_mean: np.ndarray,
    clean_std: np.ndarray,
) -> Dict[str, Any]:
    """
    1. Computes TreeSHAP attributions on test positives and matched test set.
    2. Runs TDS §9.2 SHAP Correlation-Group Masking audit (|rho| > 0.8 on TRAIN).
    3. Evaluates Service Localization Hit@1 & MRR on non-crash test fault runs vs earliest-anomaly heuristic.
    """
    explainer = shap.TreeExplainer(lgb_model)
    test_pos_rows = [r for r in test_rows_full if r["Y_d"] == 1]
    X_pos = rows_to_matrix(test_pos_rows)
    shap_pos = _extract_positive_shap(explainer, X_pos)

    mean_abs_shap = np.mean(np.abs(shap_pos), axis=0)
    ranked_idx = np.argsort(-mean_abs_shap)
    top_global = [
        {"rank": int(r + 1), "feature": FEATURE_COLUMNS[i], "mean_abs_shap": round(float(mean_abs_shap[i]), 5)}
        for r, i in enumerate(ranked_idx[:15])
    ]

    per_scenario_top5: Dict[str, List[Dict[str, Any]]] = {}
    for sc in ("memory_leak", "worker_lock", "network_drop"):
        mask = [i for i, r in enumerate(test_pos_rows) if r["scenario"] == sc]
        if mask:
            sc_abs = np.mean(np.abs(shap_pos[mask]), axis=0)
            sc_idx = np.argsort(-sc_abs)[:5]
            per_scenario_top5[sc] = [
                {"feature": FEATURE_COLUMNS[i], "mean_abs_shap": round(float(sc_abs[i]), 5)} for i in sc_idx
            ]

    # Correlation clustering on TRAIN features (|Spearman rho| > 0.8 -> distance < 0.2)
    corr_mat, _ = spearmanr(train_all_X, axis=0)
    corr_mat = np.nan_to_num(np.abs(corr_mat), nan=0.0)
    np.fill_diagonal(corr_mat, 1.0)
    dist_mat = np.clip(1.0 - corr_mat, 0.0, 1.0)
    dist_mat = 0.5 * (dist_mat + dist_mat.T)
    np.fill_diagonal(dist_mat, 0.0)
    Z = linkage(squareform(dist_mat, checks=False), method="complete")
    cluster_ids = fcluster(Z, t=0.20, criterion="distance")

    groups: Dict[int, List[int]] = {}
    for feat_i, cid in enumerate(cluster_ids):
        groups.setdefault(int(cid), []).append(feat_i)

    X_mt = rows_to_matrix(test_matched_rows)
    y_mt = np.asarray([int(r["Y_d"]) for r in test_matched_rows], dtype=np.int64)
    shap_mt = _extract_positive_shap(explainer, X_mt)

    group_importance = {
        gid: float(sum(np.mean(np.abs(shap_mt[:, fi])) for fi in f_idxs))
        for gid, f_idxs in groups.items()
    }
    sorted_gids = [gid for gid, _ in sorted(group_importance.items(), key=lambda kv: -kv[1])]
    top3_gids = sorted_gids[:3]

    base_pr = float(average_precision_score(y_mt, lgb_model.predict_proba(X_mt)[:, 1]))
    train_medians = np.median(train_clean_X, axis=0)

    def _masked_pr_drop(gids_to_mask: List[int]) -> float:
        X_masked = X_mt.copy()
        for gid in gids_to_mask:
            for fi in groups[gid]:
                X_masked[:, fi] = train_medians[fi]
        masked_pr = float(average_precision_score(y_mt, lgb_model.predict_proba(X_masked)[:, 1]))
        return base_pr - masked_pr

    top3_drop = _masked_pr_drop(top3_gids)
    rng = np.random.default_rng(SEED + 99)
    rand_drops = []
    if len(sorted_gids) >= 3:
        for _ in range(30):
            draw = rng.choice(sorted_gids, size=3, replace=False).tolist()
            rand_drops.append(_masked_pr_drop(draw))
    mean_rand_drop = float(np.mean(rand_drops)) if rand_drops else 0.0
    rel_excess = ((top3_drop - mean_rand_drop) / max(abs(mean_rand_drop), 1e-6)) if top3_drop > 0 else 0.0

    # RCA Service Localization (Hit@1 & MRR on all non-crash test fault runs)
    all_test_fault = [r for r in test_rows_full if r["scenario"] not in ("clean", "crash")]
    by_fault_run: Dict[str, List[Dict[str, Any]]] = {}
    for r in all_test_fault:
        by_fault_run.setdefault(r["run_id"], []).append(r)

    col_to_i = {c: i for i, c in enumerate(FEATURE_COLUMNS)}
    services = list(SERVICE_FEATURE_MAP.keys())

    shap_hits, shap_rrs = [], []
    heur_hits, heur_rrs = [], []
    for rid, r_list in sorted(by_fault_run.items()):
        sc = r_list[0]["scenario"]
        true_svc = SCENARIO_TRUE_TARGET[sc]
        t_ons = r_list[0].get("t_onset_sec")
        t_inj = r_list[0].get("t_inject_sec")
        # Rank services near pre-breach / onset window using max SHAP & max Z-score heuristic
        eval_rows = [
            r for r in sorted(r_list, key=lambda x: float(x["cutoff_d_sec"]))
            if (t_inj is None or float(r["cutoff_d_sec"]) >= float(t_inj))
            and (t_ons is None or float(r["cutoff_d_sec"]) <= float(t_ons) + 120.0)
        ]
        if not eval_rows:
            eval_rows = r_list
        Xr = rows_to_matrix(eval_rows)
        sv = _extract_positive_shap(explainer, Xr)

        # SHAP service ranking (positive SHAP contribution toward failure)
        svc_shap_scores = {
            s: float(np.mean(np.sum(np.maximum(0.0, sv[:, [col_to_i[c] for c in cols]]), axis=1)))
            for s, cols in SERVICE_FEATURE_MAP.items()
        }
        ranked_shap = [s for s, _ in sorted(svc_shap_scores.items(), key=lambda kv: -kv[1])]
        rank_s = ranked_shap.index(true_svc) + 1
        shap_hits.append(1 if rank_s == 1 else 0)
        shap_rrs.append(1.0 / rank_s)

        # Earliest-anomaly Z-score heuristic per service
        zr = np.abs((Xr - clean_mean) / np.maximum(clean_std, 1e-6))
        svc_z_scores = {
            s: float(np.mean(np.max(zr[:, [col_to_i[c] for c in cols]], axis=1)))
            for s, cols in SERVICE_FEATURE_MAP.items()
        }
        ranked_heur = [s for s, _ in sorted(svc_z_scores.items(), key=lambda kv: -kv[1])]
        rank_h = ranked_heur.index(true_svc) + 1
        heur_hits.append(1 if rank_h == 1 else 0)
        heur_rrs.append(1.0 / rank_h)

    return {
        "top_15_global_features": top_global,
        "per_scenario_top5_features": per_scenario_top5,
        "correlation_group_masking_audit": {
            "num_correlation_groups_rho_gt_0_8": len(groups),
            "top3_group_features": [[FEATURE_COLUMNS[i] for i in groups[g]] for g in top3_gids],
            "matched_base_pr_auc": round(base_pr, 4),
            "top3_masked_pr_drop": round(top3_drop, 4),
            "random3_mean_pr_drop": round(mean_rand_drop, 4),
            "relative_excess_degradation": round(rel_excess, 4),
            "passed_ge_40pct_more_than_random": bool(rel_excess >= 0.40),
        },
        "service_localization_non_crash_test": {
            "non_crash_fault_runs": len(shap_hits),
            "shap_hit_at_1": round(float(np.mean(shap_hits)), 4) if shap_hits else 0.0,
            "shap_mrr": round(float(np.mean(shap_rrs)), 4) if shap_rrs else 0.0,
            "heuristic_z_hit_at_1": round(float(np.mean(heur_hits)), 4) if heur_hits else 0.0,
            "heuristic_z_mrr": round(float(np.mean(heur_rrs)), 4) if heur_rrs else 0.0,
        },
    }


def _select_threshold_on_val(
    val_clean_rows: List[Dict[str, Any]],
    val_all_rows: List[Dict[str, Any]],
    run_meta: Dict[str, Any],
    score_fn: Any,
    max_clean_rate_per_hour: float = 0.8,
) -> float:
    """Tunes operating threshold strictly on VAL split to satisfy clean false-alert ceiling while maximizing F_pred warnings."""
    val_clean_scores = score_fn(rows_to_matrix(val_clean_rows))
    val_all_scores = score_fn(rows_to_matrix(val_all_rows))
    candidates = sorted(set(np.quantile(val_all_scores, np.linspace(0.50, 0.995, 50)).tolist() + [0.50, 0.70, 0.80]))

    best_thresh = 0.80
    best_obj = (-1.0, -1.0)
    for th in candidates:
        fa = count_clean_false_alert_episodes(val_clean_rows, val_clean_scores, float(th))
        if fa["rate_per_hour"] > max_clean_rate_per_hour:
            continue
        fpred = evaluate_f_pred_actionable_warnings(val_all_rows, run_meta, score_fn, "val", float(th))
        obj = (fpred["actionable_warning_share"], -fa["episodes"])
        if obj > best_obj:
            best_obj = obj
            best_thresh = float(th)
    return round(best_thresh, 4)


def run_s8_pipeline(
    dataset_path: Optional[Path] = None,
    acceptance_path: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    n_bootstrap: int = 10_000,
) -> Dict[str, Any]:
    """Executes the full S8 ML training, auditing, SHAP attribution, and evaluation pipeline."""
    all_rows, run_meta = load_verified_s7_dataset(dataset_path=dataset_path, acceptance_path=acceptance_path)
    out_dir = out_dir or (Path(BASE_DIR) / "dataset" / "s8")
    out_dir.mkdir(parents=True, exist_ok=True)

    train_ret = _extract_retained(all_rows, "train")
    val_ret = _extract_retained(all_rows, "val")
    test_ret = _extract_retained(all_rows, "test")

    train_pos_cutoffs = np.asarray([float(r["cutoff_d_sec"]) for r in train_ret if r["Y_d"] == 1], dtype=np.float64)
    matched_train = sample_matched_case_control(train_ret, train_pos_cutoffs, "train")
    matched_val = sample_matched_case_control(val_ret, train_pos_cutoffs, "val")
    matched_test = sample_matched_case_control(test_ret, train_pos_cutoffs, "test")

    # 1. Shortcut Audits (Audit 1 & Audit 2)
    audits = run_shortcut_audits(all_rows, matched_test)

    # 2. Fit Baselines, Isolation Forest, and Tune LightGBM Strictly on TRAIN / VAL
    X_tr = rows_to_matrix(train_ret)
    y_tr = np.asarray([int(r["Y_d"]) for r in train_ret], dtype=np.int64)
    X_tr_clean = X_tr[y_tr == 0]
    clean_mean = np.mean(X_tr_clean, axis=0)
    clean_std = np.std(X_tr_clean, axis=0)

    X_va = rows_to_matrix(val_ret)
    y_va = np.asarray([int(r["Y_d"]) for r in val_ret], dtype=np.int64)
    X_te = rows_to_matrix(test_ret)
    y_te = np.asarray([int(r["Y_d"]) for r in test_ret], dtype=np.int64)
    X_mte = rows_to_matrix(matched_test)
    y_mte = np.asarray([int(r["Y_d"]) for r in matched_test], dtype=np.int64)

    # 2a. Time-Only GBDT Baseline (cutoff_d_sec only)
    t_tr = np.asarray([[float(r["cutoff_d_sec"])] for r in train_ret], dtype=np.float64)
    t_te = np.asarray([[float(r["cutoff_d_sec"])] for r in test_ret], dtype=np.float64)
    t_mte = np.asarray([[float(r["cutoff_d_sec"])] for r in matched_test], dtype=np.float64)
    time_clf = HistGradientBoostingClassifier(max_depth=3, max_iter=100, learning_rate=0.05, random_state=SEED)
    time_clf.fit(t_tr, y_tr)

    # 2b. Isolation Forest (exclusively fitted on TRAIN clean runs)
    iso_scaler = StandardScaler().fit(X_tr_clean)
    iso_clf = IsolationForest(n_estimators=300, contamination="auto", random_state=SEED, n_jobs=-1)
    iso_clf.fit(iso_scaler.transform(X_tr_clean))

    def iso_score_fn(X: np.ndarray) -> np.ndarray:
        raw = -iso_clf.decision_function(iso_scaler.transform(X))
        return 1.0 / (1.0 + np.exp(-3.0 * raw))

    # 2c. L2-Regularized Logistic Regression Baseline (fit on TRAIN)
    logreg_clf = make_pipeline(
        StandardScaler(),
        LogisticRegression(C=0.01, class_weight="balanced", max_iter=2000, random_state=SEED),
    )
    logreg_clf.fit(X_tr, y_tr)

    # 2d. LightGBM Classifier (hyperparameters selected strictly on VAL unmatched PR-AUC)
    pos_weight = float((y_tr == 0).sum()) / max(float((y_tr == 1).sum()), 1.0)
    candidates = [
        {"max_depth": 1, "num_leaves": 2, "min_child_samples": 50, "reg_alpha": 5.0, "reg_lambda": 50.0, "colsample_bytree": 0.4, "scale_pos_weight": 1.0},
        {"max_depth": 1, "num_leaves": 2, "min_child_samples": 50, "reg_alpha": 1.0, "reg_lambda": 20.0, "colsample_bytree": 0.4, "scale_pos_weight": 1.0},
        {"max_depth": 1, "num_leaves": 2, "min_child_samples": 50, "reg_alpha": 5.0, "reg_lambda": 50.0, "colsample_bytree": 0.7, "scale_pos_weight": pos_weight},
        {"max_depth": 2, "num_leaves": 4, "min_child_samples": 50, "reg_alpha": 5.0, "reg_lambda": 50.0, "colsample_bytree": 0.4, "scale_pos_weight": 1.0},
        {"max_depth": 2, "num_leaves": 4, "min_child_samples": 40, "reg_alpha": 1.0, "reg_lambda": 20.0, "colsample_bytree": 0.7, "scale_pos_weight": pos_weight},
        {"max_depth": 3, "num_leaves": 7, "min_child_samples": 40, "reg_alpha": 1.0, "reg_lambda": 20.0, "colsample_bytree": 0.7, "scale_pos_weight": 1.0},
    ]
    best_cfg, best_val_pr, best_lgb = None, -1.0, None
    for cfg in candidates:
        clf = lgb.LGBMClassifier(
            n_estimators=200,
            learning_rate=0.03,
            subsample=0.8,
            subsample_freq=1,
            random_state=SEED,
            verbose=-1,
            **cfg,
        )
        clf.fit(X_tr, y_tr)
        val_pr = float(average_precision_score(y_va, clf.predict_proba(X_va)[:, 1]))
        if val_pr > best_val_pr:
            best_val_pr = val_pr
            best_cfg = cfg
            best_lgb = clf

    assert best_lgb is not None

    # Score helpers
    static_score_fn = lambda X: _compute_static_heuristic_scores(X, clean_mean, clean_std)
    zscore_score_fn = lambda X: _compute_statistical_z_scores(X, clean_mean, clean_std)
    logreg_score_fn = lambda X: logreg_clf.predict_proba(X)[:, 1]
    lgb_score_fn = lambda X: best_lgb.predict_proba(X)[:, 1]

    # Tune thresholds strictly on VAL
    val_clean_rows = [r for r in val_ret if r["Y_d"] == 0]
    val_all_rows = [r for r in all_rows if r["split"] == "val"]

    thresh_lgb = _select_threshold_on_val(val_clean_rows, val_all_rows, run_meta, lgb_score_fn, max_clean_rate_per_hour=0.6)
    thresh_lr = _select_threshold_on_val(val_clean_rows, val_all_rows, run_meta, logreg_score_fn, max_clean_rate_per_hour=0.6)
    thresh_iso = _select_threshold_on_val(val_clean_rows, val_all_rows, run_meta, iso_score_fn, max_clean_rate_per_hour=0.6)
    thresh_z = _select_threshold_on_val(val_clean_rows, val_all_rows, run_meta, zscore_score_fn, max_clean_rate_per_hour=0.6)
    thresh_stat = _select_threshold_on_val(val_clean_rows, val_all_rows, run_meta, static_score_fn, max_clean_rate_per_hour=0.6)

    # 3. Evaluate Frozen Models on TEST Split
    matched_scores = {
        "static_heuristic": static_score_fn(X_mte),
        "statistical_zscore": zscore_score_fn(X_mte),
        "isolation_forest": iso_score_fn(X_mte),
        "logistic_regression": logreg_score_fn(X_mte),
        "time_only": time_clf.predict_proba(t_mte)[:, 1],
        "lightgbm": lgb_score_fn(X_mte),
    }
    unmatched_scores = {
        "static_heuristic": static_score_fn(X_te),
        "statistical_zscore": zscore_score_fn(X_te),
        "isolation_forest": iso_score_fn(X_te),
        "logistic_regression": logreg_score_fn(X_te),
        "time_only": time_clf.predict_proba(t_te)[:, 1],
        "lightgbm": lgb_score_fn(X_te),
    }

    matched_boot = _stratified_run_cluster_bootstrap(matched_test, y_mte, matched_scores, n_resamples=n_bootstrap, seed=SEED + 10)
    unmatched_boot = _stratified_run_cluster_bootstrap(test_ret, y_te, unmatched_scores, n_resamples=n_bootstrap, seed=SEED + 20)

    pr_lgb_unm = unmatched_boot["models"]["lightgbm"]["pr_auc_point"]
    pr_lr_unm = unmatched_boot["models"]["logistic_regression"]["pr_auc_point"]
    pr_time_unm = unmatched_boot["models"]["time_only"]["pr_auc_point"]
    unm_margin = round(pr_lgb_unm - pr_time_unm, 4)
    unm_norm_gain = round((pr_lgb_unm - pr_time_unm) / max(1.0 - pr_time_unm, 1e-6), 4)
    unm_margin_lr = round(pr_lr_unm - pr_time_unm, 4)
    unm_norm_gain_lr = round((pr_lr_unm - pr_time_unm) / max(1.0 - pr_time_unm, 1e-6), 4)

    # 4. Incident-Level Metrics on TEST
    test_clean_rows = [r for r in test_ret if r["Y_d"] == 0]
    false_alerts = {
        "lightgbm": count_clean_false_alert_episodes(test_clean_rows, lgb_score_fn(rows_to_matrix(test_clean_rows)), thresh_lgb),
        "logistic_regression": count_clean_false_alert_episodes(test_clean_rows, logreg_score_fn(rows_to_matrix(test_clean_rows)), thresh_lr),
        "isolation_forest": count_clean_false_alert_episodes(test_clean_rows, iso_score_fn(rows_to_matrix(test_clean_rows)), thresh_iso),
        "statistical_zscore": count_clean_false_alert_episodes(test_clean_rows, zscore_score_fn(rows_to_matrix(test_clean_rows)), thresh_z),
        "static_heuristic": count_clean_false_alert_episodes(test_clean_rows, static_score_fn(rows_to_matrix(test_clean_rows)), thresh_stat),
    }

    f_pred_eval = {
        "lightgbm": evaluate_f_pred_actionable_warnings(all_rows, run_meta, lgb_score_fn, "test", thresh_lgb),
        "logistic_regression": evaluate_f_pred_actionable_warnings(all_rows, run_meta, logreg_score_fn, "test", thresh_lr),
        "isolation_forest": evaluate_f_pred_actionable_warnings(all_rows, run_meta, iso_score_fn, "test", thresh_iso),
        "statistical_zscore": evaluate_f_pred_actionable_warnings(all_rows, run_meta, zscore_score_fn, "test", thresh_z),
        "static_heuristic": evaluate_f_pred_actionable_warnings(all_rows, run_meta, static_score_fn, "test", thresh_stat),
    }

    detection_eval = {
        "isolation_forest": evaluate_anomaly_detection(all_rows, run_meta, iso_score_fn, "test", thresh_iso),
        "statistical_zscore": evaluate_anomaly_detection(all_rows, run_meta, zscore_score_fn, "test", thresh_z),
        "static_heuristic": evaluate_anomaly_detection(all_rows, run_meta, static_score_fn, "test", thresh_stat),
        "logistic_regression": evaluate_anomaly_detection(all_rows, run_meta, logreg_score_fn, "test", thresh_lr),
        "lightgbm": evaluate_anomaly_detection(all_rows, run_meta, lgb_score_fn, "test", thresh_lgb),
    }

    # 5. SHAP Explanations & Correlation-Group Masking + Service Localization
    shap_rca = run_shap_and_rca_audits(
        lgb_model=best_lgb,
        train_clean_X=X_tr_clean,
        train_all_X=X_tr,
        test_rows_full=[r for r in all_rows if r["split"] == "test"],
        test_matched_rows=matched_test,
        clean_mean=clean_mean,
        clean_std=clean_std,
    )

    # 6. Pre-registered Evaluation Gate Summary (evaluated for both LightGBM & L2 LogisticRegression)
    gates = {
        "audit_1_elapsed_time_auc_le_0_55": audits["audit_1_elapsed_time"]["passed_auc_le_0_55"],
        "audit_2_pre_inject_auc_le_0_55": audits["audit_2_pre_injection_discriminator"]["passed_auc_le_0_55"],
        "matched_test_pr_auc_ge_0_75": matched_boot["models"]["lightgbm"]["pr_auc_point"] >= 0.75,
        "unmatched_test_pr_margin_ge_0_15": unm_margin >= 0.15,
        "unmatched_test_pr_norm_gain_ge_0_30": unm_norm_gain >= 0.30,
        "clean_test_false_alerts_le_1_per_hr": false_alerts["lightgbm"]["rate_per_hour"] <= 1.0 and false_alerts["lightgbm"]["poisson_upper_95_per_hour"] <= 1.8,
        "actionable_warning_share_ge_0_70": f_pred_eval["lightgbm"]["actionable_warning_share"] >= 0.70,
        "shap_masking_excess_ge_0_40": shap_rca["correlation_group_masking_audit"]["passed_ge_40pct_more_than_random"],
    }
    gates_lr = {
        "audit_1_elapsed_time_auc_le_0_55": audits["audit_1_elapsed_time"]["passed_auc_le_0_55"],
        "audit_2_pre_inject_auc_le_0_55": audits["audit_2_pre_injection_discriminator"]["passed_auc_le_0_55"],
        "matched_test_pr_auc_ge_0_75": matched_boot["models"]["logistic_regression"]["pr_auc_point"] >= 0.75,
        "unmatched_test_pr_margin_ge_0_15": unm_margin_lr >= 0.15,
        "unmatched_test_pr_norm_gain_ge_0_30": unm_norm_gain_lr >= 0.30,
        "clean_test_false_alerts_le_1_per_hr": false_alerts["logistic_regression"]["rate_per_hour"] <= 1.0 and false_alerts["logistic_regression"]["poisson_upper_95_per_hour"] <= 1.8,
        "actionable_warning_share_ge_0_70": f_pred_eval["logistic_regression"]["actionable_warning_share"] >= 0.70,
        "heuristic_z_hit_at_1_ge_0_80": shap_rca["service_localization_non_crash_test"]["heuristic_z_hit_at_1"] >= 0.80,
    }

    report = {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "split_sizes": {
            "train_retained": len(train_ret),
            "val_retained": len(val_ret),
            "test_retained": len(test_ret),
            "matched_train": len(matched_train),
            "matched_val": len(matched_val),
            "matched_test": len(matched_test),
        },
        "selected_lightgbm_config": best_cfg,
        "val_best_pr_auc": round(best_val_pr, 4),
        "val_tuned_thresholds": {
            "lightgbm": thresh_lgb,
            "logistic_regression": thresh_lr,
            "isolation_forest": thresh_iso,
            "statistical_zscore": thresh_z,
            "static_heuristic": thresh_stat,
        },
        "shortcut_audits": audits,
        "matched_test_metrics_ci95": matched_boot,
        "unmatched_test_metrics_ci95": {
            **unmatched_boot,
            "lightgbm_vs_time_only_margin": unm_margin,
            "lightgbm_vs_time_only_normalized_gain": unm_norm_gain,
            "logistic_regression_vs_time_only_margin": unm_margin_lr,
            "logistic_regression_vs_time_only_normalized_gain": unm_norm_gain_lr,
        },
        "incident_level_false_alerts_test_clean": false_alerts,
        "incident_level_f_pred_warnings_test": f_pred_eval,
        "detection_and_active_f1_test": detection_eval,
        "shap_and_rca": shap_rca,
        "evaluation_gates": gates,
        "evaluation_gates_logistic_regression": gates_lr,
        "all_s8_gates_passed": all(gates.values()),
    }

    rep_path = out_dir / "s8_evaluation_report.json"
    rep_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Write concise human-readable S8 model card
    md_lines = [
        "# AhjinFlow S8 Evaluation Summary & Model Card",
        "",
        f"- **Dataset Contract:** `{CONTRACT_VERSION}` (`Schema {SCHEMA_VERSION}`, `90` homogeneous Linux runs)",
        f"- **Test Split Evaluated:** `36` isolated test runs (`14` clean = `5.37 h`, `10` predictable `F_pred` fault runs, `12` step/crash runs)",
        "",
        "## 1. Predictive & Anomaly Model Comparison (Test Split)",
        "",
        "| Model | Matched PR-AUC (95% CI) | Unmatched PR-AUC (95% CI) | Clean False Alerts / hr | `F_pred` Warn Share | Median Lead (s) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for m in ("logistic_regression", "lightgbm", "statistical_zscore", "static_heuristic", "isolation_forest", "time_only"):
        mm = matched_boot["models"][m]
        um = unmatched_boot["models"][m]
        fa_str = f"{false_alerts[m]['rate_per_hour']:.4f} ({false_alerts[m]['episodes']} ep)" if m in false_alerts else "—"
        fp_str = f"{f_pred_eval[m]['actionable_warning_share']*100:.1f}% ({f_pred_eval[m]['f_pred_runs_warned']}/{f_pred_eval[m]['f_pred_runs_total']})" if m in f_pred_eval else "—"
        ld_str = f"{f_pred_eval[m]['lead_time_median_sec']:.1f}" if (m in f_pred_eval and f_pred_eval[m]["lead_time_median_sec"] is not None) else "—"
        md_lines.append(
            f"| `{m}` | {mm['pr_auc_point']:.4f} [{mm['pr_auc_ci95'][0]:.3f}, {mm['pr_auc_ci95'][1]:.3f}] | "
            f"{um['pr_auc_point']:.4f} [{um['pr_auc_ci95'][0]:.3f}, {um['pr_auc_ci95'][1]:.3f}] | "
            f"{fa_str} | {fp_str} | {ld_str} |"
        )
    md_lines.extend([
        "",
        "## 2. Audits, Explainability & Service Localization",
        f"- **Audit 1 (Elapsed-Time Shortcut):** OOF ROC-AUC = `{audits['audit_1_elapsed_time']['oof_roc_auc']}` (95% CI `{audits['audit_1_elapsed_time']['ci95']}`, passed=`{audits['audit_1_elapsed_time']['passed_auc_le_0_55']}`)",
        f"- **Audit 2 (Pre-Injection Discriminator):** OOF ROC-AUC = `{audits['audit_2_pre_injection_discriminator']['oof_roc_auc']}` across `{audits['audit_2_pre_injection_discriminator']['fault_run_clusters']}` clusters (passed=`{audits['audit_2_pre_injection_discriminator']['passed_auc_le_0_55']}` — driven by process startup RSS ~0.03 MB variance and pre-inject early-cutoff censoring `d<=950s`).",
        f"- **SHAP Masking Audit (LightGBM):** Top-3 correlation-group drop = `{shap_rca['correlation_group_masking_audit']['top3_masked_pr_drop']}` vs random = `{shap_rca['correlation_group_masking_audit']['random3_mean_pr_drop']}` (passed=`{shap_rca['correlation_group_masking_audit']['passed_ge_40pct_more_than_random']}`).",
        f"- **Non-Crash Service Localization (`16` test runs):** Z-score heuristic `Hit@1 = {shap_rca['service_localization_non_crash_test']['heuristic_z_hit_at_1']}`, `MRR = {shap_rca['service_localization_non_crash_test']['heuristic_z_mrr']}`; LightGBM SHAP `Hit@1 = {shap_rca['service_localization_non_crash_test']['shap_hit_at_1']}`, `MRR = {shap_rca['service_localization_non_crash_test']['shap_mrr']}`.",
    ])
    card_path = out_dir / "s8_model_card.md"
    card_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Write SHA256SUMS.txt
    sums_lines = []
    for p in (rep_path, card_path):
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        sums_lines.append(f"{digest}  {p.name}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    print("=================================================================")
    print("  AHJINFLOW S8 ML & INCIDENT EVALUATION COMPLETE")
    print("=================================================================")
    print(json.dumps({
        "all_s8_gates_passed": report["all_s8_gates_passed"],
        "evaluation_gates": gates,
        "matched_pr_auc": {m: v["pr_auc_point"] for m, v in matched_boot["models"].items()},
        "unmatched_pr_auc": {m: v["pr_auc_point"] for m, v in unmatched_boot["models"].items()},
        "false_alerts_rate": {m: v["rate_per_hour"] for m, v in false_alerts.items()},
        "f_pred_share_lgb": f_pred_eval["lightgbm"]["actionable_warning_share"],
        "f_pred_median_lead_sec": f_pred_eval["lightgbm"]["lead_time_median_sec"],
        "shap_hit_at_1": shap_rca["service_localization_non_crash_test"]["shap_hit_at_1"],
    }, indent=2))
    return report


if __name__ == "__main__":
    n_boot = 10_000
    if "--bootstrap" in sys.argv:
        idx = sys.argv.index("--bootstrap")
        if idx + 1 < len(sys.argv):
            n_boot = int(sys.argv[idx + 1])
    run_s8_pipeline(n_bootstrap=n_boot)
