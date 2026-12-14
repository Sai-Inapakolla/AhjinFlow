"""
Phase 2 Integration Tests: Frozen S8 Logistic Regression & Z-Score RCA Adapter.

Verifies:
  1. Byte-for-byte immutability of dataset/s8/* SHA-256 checksums.
  2. Exact Test score parity (delta < 1e-11) & metric parity against dataset/s8/s8_evaluation_report.json.
  3. Fail-closed 39-feature contract validation (missing/NaN/Inf/bool) & key-order invariance.
  4. Coupling with DualTrackFSM on real S7 clean & fault test runs (0 false warnings across 14 clean runs).
"""

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import FEATURE_COLUMNS
from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    TickObservation,
    load_frozen_s8_models,
)
from platform_core.fsm.s8_predictor import S8_FROZEN_LR_PARAMS

SCENARIO_TRUE_TARGET = {
    "memory_leak": "payment-service",
    "worker_lock": "order-service",
    "network_drop": "payment-service",
    "traffic_surge": "gateway",
    "crash": "inventory-service",
}


def _sample_matched_test(test_ret: List[Dict[str, Any]], train_pos_cutoffs: np.ndarray) -> List[Dict[str, Any]]:
    pos = [r for r in test_ret if r["Y_d"] == 1]
    neg = [r for r in test_ret if r["Y_d"] == 0]
    vals, counts = np.unique(train_pos_cutoffs, return_counts=True)
    probs = {float(v): float(c) / float(counts.sum()) for v, c in zip(vals, counts)}
    w = np.asarray([probs.get(float(r["cutoff_d_sec"]), 1e-6) for r in neg], dtype=np.float64)
    w /= w.sum()
    seed = int.from_bytes(hashlib.sha256(b"AHJINFLOW_MATCHED_SAMPLER_TEST_V1").digest()[:4], "big")
    idx = np.random.default_rng(seed).choice(len(neg), size=min(len(pos), len(neg)), replace=False, p=w)
    out = list(pos) + [neg[i] for i in sorted(idx)]
    out.sort(key=lambda r: (r["run_id"], float(r["cutoff_d_sec"])))
    return out


def _count_clean_episodes(clean_rows: List[Dict[str, Any]], scores: np.ndarray, threshold: float) -> int:
    by_run: Dict[str, List[Any]] = {}
    for r, sc in zip(clean_rows, scores):
        by_run.setdefault(r["run_id"], []).append((float(r["cutoff_d_sec"]), float(sc)))
    episodes = 0
    for pairs in by_run.values():
        last_t = -float("inf")
        for t_d, sc in sorted(pairs):
            if sc >= threshold and (t_d - last_t) > 480.0:
                episodes += 1
                last_t = t_d
    return episodes


def _eval_f_pred(rows: List[Dict[str, Any]], run_meta: Dict[str, Any], predictor: Any) -> Dict[str, Any]:
    fpred_runs = [
        rid for rid, rs in sorted(run_meta.items())
        if rs["split"] == "test" and rs["mode"] in ("ramp", "linear")
        and rs.get("t_inject_sec") is not None and rs.get("t_onset_sec") is not None
        and (float(rs["t_onset_sec"]) - float(rs["t_inject_sec"])) >= 240.0
    ]
    by_run: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        if r["split"] == "test" and r["run_id"] in fpred_runs:
            by_run.setdefault(r["run_id"], []).append(r)
    leads = []
    for rid in fpred_runs:
        t_inj, t_ons = float(run_meta[rid]["t_inject_sec"]), float(run_meta[rid]["t_onset_sec"])
        for r in sorted(by_run.get(rid, []), key=lambda x: float(x["cutoff_d_sec"])):
            d = float(r["cutoff_d_sec"])
            if d >= t_inj and (t_ons - d) >= 180.0 and predictor.score_window(r["features"]) >= predictor.p_warn:
                leads.append(round(t_ons - d, 2))
                break
    return {
        "actionable_warning_share": round(len(leads) / len(fpred_runs), 4),
        "lead_time_median_sec": round(float(np.median(leads)), 2),
    }


def _load_s7_rows() -> List[Dict[str, Any]]:
    ds_path = Path(BASE_DIR) / "dataset" / "full" / "ahjinflow_dataset.jsonl"
    if not ds_path.exists():
        pytest.skip("dataset/full/ahjinflow_dataset.jsonl not present locally")
    return [json.loads(line) for line in ds_path.read_text(encoding="utf-8").splitlines()]


def test_s8_artifacts_preserved_byte_for_byte():
    s8_dir = Path(BASE_DIR) / "dataset" / "s8"
    sums_file = s8_dir / "SHA256SUMS.txt"
    assert sums_file.exists()
    lines = sums_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    for line in lines:
        expected_hex, filename = line.split("  ")
        actual_hex = hashlib.sha256((s8_dir / filename).read_bytes()).hexdigest()
        assert actual_hex == expected_hex, f"S8 artifact '{filename}' modified!"


def test_39_feature_contract_validation_and_fail_closed():
    predictor, localizer = load_frozen_s8_models()
    assert predictor.feature_columns == tuple(FEATURE_COLUMNS)
    assert len(predictor.feature_columns) == 39
    assert predictor.p_warn == 0.9584
    assert predictor.p_hyst == 0.5000

    valid_feats = {col: 0.0 for col in FEATURE_COLUMNS}
    p0 = predictor.score_window(valid_feats)
    assert 0.0 <= p0 <= 1.0

    # Key-order invariance (reverse dictionary key insertion order -> identical bit result)
    reversed_feats = {col: 0.0 for col in reversed(FEATURE_COLUMNS)}
    assert predictor.score_window(reversed_feats) == p0

    # Missing key -> raises in score_window, fails closed (None) in safe_score_window
    missing = dict(valid_feats)
    missing.pop("pay_rss_mb_last")
    with pytest.raises(ValueError, match="missing required feature"):
        predictor.score_window(missing)
    assert predictor.safe_score_window(missing) is None

    # NaN / Inf / bool -> raises in score_window, fails closed (None) in safe_score_window
    for bad_val in (float("nan"), float("inf"), True):
        corrupt = dict(valid_feats, gw_p95_ms_mean=bad_val)
        with pytest.raises(ValueError, match="FEATURE_CONTRACT_ERROR"):
            predictor.score_window(corrupt)
        assert predictor.safe_score_window(corrupt) is None

    assert predictor.safe_score_window(None) is None
    ranked = localizer.rank_services([valid_feats])
    assert len(ranked) == 4 and all(isinstance(s, str) and isinstance(z, float) for s, z in ranked)


def test_exact_frozen_s8_test_score_and_metric_parity():
    rows = _load_s7_rows()
    s8_rep = json.loads((Path(BASE_DIR) / "dataset" / "s8" / "s8_evaluation_report.json").read_text(encoding="utf-8"))
    s7_rep = json.loads((Path(BASE_DIR) / "dataset" / "full" / "s7_acceptance_report.json").read_text(encoding="utf-8"))
    run_meta = {rs["run_id"]: rs for rs in s7_rep["run_summaries"]}

    predictor, localizer = load_frozen_s8_models()

    train_ret = [r for r in rows if r["split"] == "train" and r["Y_d"] in (0, 1)]
    test_ret = [r for r in rows if r["split"] == "test" and r["Y_d"] in (0, 1)]
    train_pos_cutoffs = np.asarray([float(r["cutoff_d_sec"]) for r in train_ret if r["Y_d"] == 1], dtype=np.float64)
    matched_test = _sample_matched_test(test_ret, train_pos_cutoffs)

    # Independent fresh sklearn fit from TRAIN -> verify exact vector-by-vector parity (< 1e-11)
    X_tr = np.asarray([[float(r["features"][c]) for c in FEATURE_COLUMNS] for r in train_ret], dtype=np.float64)
    y_tr = np.asarray([int(r["Y_d"]) for r in train_ret], dtype=np.int64)
    scaler = StandardScaler().fit(X_tr)
    sklearn_lr = LogisticRegression(**S8_FROZEN_LR_PARAMS).fit(scaler.transform(X_tr), y_tr)

    X_te = np.asarray([[float(r["features"][c]) for c in FEATURE_COLUMNS] for r in test_ret], dtype=np.float64)
    p_sklearn = sklearn_lr.predict_proba(scaler.transform(X_te))[:, 1]
    p_frozen = np.asarray([predictor.score_window(r["features"]) for r in test_ret], dtype=np.float64)
    assert np.max(np.abs(p_sklearn - p_frozen)) < 1e-11

    # Unmatched Test PR-AUC parity
    y_te = np.asarray([int(r["Y_d"]) for r in test_ret], dtype=np.int64)
    unm_pr = round(float(average_precision_score(y_te, p_frozen)), 4)
    assert unm_pr == s8_rep["unmatched_test_metrics_ci95"]["models"]["logistic_regression"]["pr_auc_point"]

    # Matched Test PR-AUC parity
    y_mte = np.asarray([int(r["Y_d"]) for r in matched_test], dtype=np.int64)
    p_mte = np.asarray([predictor.score_window(r["features"]) for r in matched_test], dtype=np.float64)
    m_pr = round(float(average_precision_score(y_mte, p_mte)), 4)
    assert m_pr == s8_rep["matched_test_metrics_ci95"]["models"]["logistic_regression"]["pr_auc_point"]

    # Clean Test False Alerts parity (0 episodes over 14 clean runs)
    test_clean = [r for r in test_ret if r["Y_d"] == 0]
    p_clean = np.asarray([predictor.score_window(r["features"]) for r in test_clean], dtype=np.float64)
    ep_count = _count_clean_episodes(test_clean, p_clean, threshold=predictor.p_warn)
    assert ep_count == s8_rep["incident_level_false_alerts_test_clean"]["logistic_regression"]["episodes"] == 0

    # F_pred warning share & lead time parity (9/10, median 317.43s)
    f_pred = _eval_f_pred(rows, run_meta, predictor)
    assert f_pred["actionable_warning_share"] == 0.9
    assert f_pred["lead_time_median_sec"] == s8_rep["incident_level_f_pred_warnings_test"]["logistic_regression"]["lead_time_median_sec"]

    # Service Localizer parity (Hit@1 == 0.9375, MRR == 0.9688 across 16 non-crash test runs)
    all_test_nc = [r for r in rows if r["split"] == "test" and r["scenario"] not in ("clean", "crash")]
    by_run: Dict[str, List[Dict[str, Any]]] = {}
    for r in all_test_nc:
        by_run.setdefault(r["run_id"], []).append(r)
    hits, rrs = [], []
    for rid, rlist in sorted(by_run.items()):
        true_svc = SCENARIO_TRUE_TARGET[rlist[0]["scenario"]]
        t_ons, t_inj = rlist[0].get("t_onset_sec"), rlist[0].get("t_inject_sec")
        eval_rows = [
            r for r in sorted(rlist, key=lambda x: float(x["cutoff_d_sec"]))
            if (t_inj is None or float(r["cutoff_d_sec"]) >= float(t_inj))
            and (t_ons is None or float(r["cutoff_d_sec"]) <= float(t_ons) + 120.0)
        ] or rlist
        ranked = [s for s, _ in localizer.rank_services([r["features"] for r in eval_rows])]
        rank = ranked.index(true_svc) + 1
        hits.append(1 if rank == 1 else 0)
        rrs.append(1.0 / rank)
    assert round(float(np.mean(hits)), 4) == s8_rep["shap_and_rca"]["service_localization_non_crash_test"]["heuristic_z_hit_at_1"]
    assert round(float(np.mean(rrs)), 4) == s8_rep["shap_and_rca"]["service_localization_non_crash_test"]["heuristic_z_mrr"]


def test_fsm_replay_with_frozen_predictor_zero_clean_warnings_and_pre_breach_detection():
    rows = _load_s7_rows()
    predictor, _ = load_frozen_s8_models()

    # 1. All 14 clean test runs (1,946 cutoffs) fed into DualTrackFSM -> ZERO exits from NORMAL
    by_clean: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        if r["split"] == "test" and r["scenario"] == "clean":
            by_clean.setdefault(r["run_id"], []).append(r)
    assert len(by_clean) == 14
    for rid, rlist in sorted(by_clean.items()):
        now_box = [0.0]
        fsm = DualTrackFSM(run_id=rid, monotonic_fn=lambda: now_box[0])
        for row in sorted(rlist, key=lambda x: float(x["cutoff_d_sec"])):
            feats = row["features"]
            prob = predictor.safe_score_window(feats)
            obs = TickObservation(
                t_rel_sec=float(row["cutoff_d_sec"]),
                p95_ms=float(feats["gw_p95_ms_mean"]),
                defect_ratio_r=float(feats["gw_5xx_rate"]),
                goodput_g=float(feats["gw_goodput_mean"]),
                verdict="CLEAN",
                model_prob=prob,
            )
            assert fsm.on_tick(obs) == FSMState.NORMAL
            now_box[0] += 10.0
        assert len(fsm.events) == 0

    # 2. Pre-breach detection replay on memory_leak_linear_test_01 & worker_lock_ramp_test_01
    for target_rid in ("memory_leak_linear_test_01", "worker_lock_ramp_test_01"):
        f_rows = sorted(
            [r for r in rows if r["run_id"] == target_rid],
            key=lambda x: float(x["cutoff_d_sec"]),
        )
        t_ons = float(f_rows[0]["t_onset_sec"])
        now_box = [0.0]
        fsm = DualTrackFSM(run_id=target_rid, monotonic_fn=lambda: now_box[0])
        warned_d = None
        for row in f_rows:
            d_sec = float(row["cutoff_d_sec"])
            if d_sec >= t_ons:
                break
            feats = row["features"]
            prob = predictor.safe_score_window(feats)
            obs = TickObservation(
                t_rel_sec=d_sec,
                p95_ms=float(feats["gw_p95_ms_mean"]),
                defect_ratio_r=float(feats["gw_5xx_rate"]),
                goodput_g=float(feats["gw_goodput_mean"]),
                verdict="CLEAN",
                model_prob=prob,
            )
            st = fsm.on_tick(obs)
            now_box[0] += 10.0
            if st == FSMState.PRE_BREACH_WARNING:
                warned_d = d_sec
                break
        assert warned_d is not None and (t_ons - warned_d) >= 180.0
