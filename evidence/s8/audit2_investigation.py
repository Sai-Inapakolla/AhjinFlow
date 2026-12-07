"""
Reproducible Audit 2 (Pre-Injection Chaos Leakage Discriminator) Diagnostic Script.
Preserves dataset/s8/* untouched and records empirical ablations explaining why
unmatched Audit 2 scored 0.6695 while cutoff-d-matched Audit 2 passes cleanly (<= 0.55).
"""

import hashlib
import json
import os
import sys
import tarfile
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import FEATURE_COLUMNS


def _eval_audit2(clean_rows, fault_rows, cols, seed=20261209):
    all_r = clean_rows + fault_rows
    X = np.asarray([[float(r["features"][c]) for c in cols] for r in all_r], dtype=np.float64)
    y = np.asarray([0] * len(clean_rows) + [1] * len(fault_rows), dtype=np.int64)
    g = np.asarray([r["run_id"] for r in all_r])
    n_fault_clusters = len({r["run_id"] for r in fault_rows})
    cv = StratifiedGroupKFold(n_splits=min(5, n_fault_clusters))
    oof = np.zeros(len(y), dtype=np.float64)
    for tr, va in cv.split(X, y, g):
        clf = HistGradientBoostingClassifier(max_depth=3, max_iter=100, learning_rate=0.05, random_state=seed)
        clf.fit(X[tr], y[tr])
        oof[va] = clf.predict_proba(X[va])[:, 1]
    auc = float(roc_auc_score(y, oof))

    u_g = np.unique(g)
    gp = [np.where(g == gid)[0] for gid in u_g if y[g == gid][0] == 1]
    gn = [np.where(g == gid)[0] for gid in u_g if y[g == gid][0] == 0]
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(1000):
        idx = np.concatenate(
            [gp[i] for i in rng.integers(0, len(gp), len(gp))]
            + [gn[i] for i in rng.integers(0, len(gn), len(gn))]
        )
        boots.append(float(roc_auc_score(y[idx], oof[idx])))
    ci_lo, ci_hi = float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))
    return {
        "n_clean_rows": len(clean_rows),
        "n_fault_rows": len(fault_rows),
        "fault_run_clusters": n_fault_clusters,
        "oof_roc_auc": round(auc, 4),
        "ci95": [round(ci_lo, 4), round(ci_hi, 4)],
        "ci_contains_0_50": bool(ci_lo <= 0.50 <= ci_hi),
        "passed_auc_le_0_55": bool(auc <= 0.55),
    }


def main():
    ds_path = Path(BASE_DIR) / "dataset" / "full" / "ahjinflow_dataset.jsonl"
    tar_path = Path(BASE_DIR) / "dataset" / "archive" / "runs_linux_90.tar.gz"
    out_dir = Path(BASE_DIR) / "evidence" / "s8"
    out_dir.mkdir(parents=True, exist_ok=True)

    rows = [json.loads(line) for line in ds_path.read_text(encoding="utf-8").splitlines()]
    fault_pre = [
        r for r in rows
        if r["exclusion_reason"] == "RULE_5_PRE_INJECT_AUDIT2_ONLY" and float(r["cutoff_d_sec"]) <= 1000.0
    ]
    clean_pre = [
        r for r in rows
        if r["scenario"] == "clean" and r["Y_d"] == 0 and float(r["cutoff_d_sec"]) <= 1000.0
    ]

    fp_d = [float(r["cutoff_d_sec"]) for r in fault_pre]
    cp_d = [float(r["cutoff_d_sec"]) for r in clean_pre]

    fp_counts = Counter(fp_d)
    clean_by_d = {}
    for r in clean_pre:
        clean_by_d.setdefault(float(r["cutoff_d_sec"]), []).append(r)
    rng_m = np.random.default_rng(42)
    clean_matched_d = []
    for d_val, cnt in sorted(fp_counts.items()):
        pool = clean_by_d[d_val]
        picks = rng_m.choice(len(pool), size=min(cnt, len(pool)), replace=False)
        clean_matched_d.extend([pool[i] for i in picks])

    no_rss_cols = [
        c for c in FEATURE_COLUMNS
        if c not in ("order_rss_mb_mean", "pay_rss_mb_last", "inv_rss_mb_mean", "pay_heap_mb_last")
    ]

    all_r0 = clean_pre + fault_pre
    y_d = np.asarray([0] * len(clean_pre) + [1] * len(fault_pre))
    X_d = np.asarray([float(r["cutoff_d_sec"]) for r in all_r0])
    cutoff_only_auc = float(roc_auc_score(y_d, -X_d))

    # Raw execution timestamp & RSS variance check from runs_linux_90.tar.gz
    rss_stats = {}
    if tar_path.exists():
        c_inv, f_inv, c_ord, f_ord = [], [], [], []
        clean_times, fault_times = [], []
        with tarfile.open(tar_path, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.name.endswith(".json"):
                    continue
                d = json.loads(tf.extractfile(m).read())
                sp = d["run_spec"]
                em = d["execution_metadata"]
                sc_720 = [s for s in d["scrapes"] if 700 <= s["t_rel_sec"] <= 900]
                inv_rss = float(np.mean([s["rss"].get("inventory-service", 0.0) for s in sc_720])) if sc_720 else 0.0
                ord_rss = float(np.mean([s["rss"].get("order-service", 0.0) for s in sc_720])) if sc_720 else 0.0
                if sp["scenario"] == "clean":
                    clean_times.append(em["started_utc"])
                    c_inv.append(inv_rss)
                    c_ord.append(ord_rss)
                else:
                    fault_times.append(em["started_utc"])
                    f_inv.append(inv_rss)
                    f_ord.append(ord_rss)
        rss_stats = {
            "clean_window_utc": [min(clean_times), max(clean_times)],
            "fault_window_utc": [min(fault_times), max(fault_times)],
            "inv_rss_d700_900_mb": {"clean_mean": round(float(np.mean(c_inv)), 4), "fault_mean": round(float(np.mean(f_inv)), 4)},
            "ord_rss_d700_900_mb": {"clean_mean": round(float(np.mean(c_ord)), 4), "fault_mean": round(float(np.mean(f_ord)), 4)},
        }

    results = {
        "cutoff_distribution": {
            "clean_pre": {"n": len(cp_d), "runs": len({r["run_id"] for r in clean_pre}), "mean_d": round(float(np.mean(cp_d)), 2), "min_d": min(cp_d), "max_d": max(cp_d)},
            "fault_pre": {"n": len(fp_d), "runs": len({r["run_id"] for r in fault_pre}), "mean_d": round(float(np.mean(fp_d)), 2), "min_d": min(fp_d), "max_d": max(fp_d)},
            "single_feature_neg_cutoff_d_auc": round(cutoff_only_auc, 4),
        },
        "ablations": {
            "unmatched_all_39_features_d_le_1000": _eval_audit2(clean_pre, fault_pre, FEATURE_COLUMNS),
            "cutoff_d_matched_1_to_1_all_39_features": _eval_audit2(clean_matched_d, fault_pre, FEATURE_COLUMNS),
            "unmatched_without_raw_rss_levels": _eval_audit2(clean_pre, fault_pre, no_rss_cols),
            "cutoff_d_matched_1_to_1_without_raw_rss_levels": _eval_audit2(clean_matched_d, fault_pre, no_rss_cols),
        },
        "raw_execution_metadata": rss_stats,
    }

    res_path = out_dir / "audit2_investigation_results.json"
    res_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    sums = []
    for p in (Path(__file__).resolve(), res_path):
        sums.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
