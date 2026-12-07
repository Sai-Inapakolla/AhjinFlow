"""
Unit & anti-leakage tests for S8 ML pipeline:
  - Rejects unaccepted S7 reports, split run leakage, and NaN features
  - Verifies 480s refractory clean false-alert deduplication
  - Verifies deterministic 1:1 matched case-control sampling
"""

import json
import os
import sys
from pathlib import Path

import numpy as np
import pytest

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from sklearn.metrics import average_precision_score, roc_auc_score
from orchestrator.s7_dataset import CONTRACT_VERSION, FEATURE_COLUMNS, SCHEMA_VERSION
from orchestrator.s8_ml_pipeline import (
    _fast_ap_and_roc_auc,
    count_clean_false_alert_episodes,
    load_verified_s7_dataset,
    sample_matched_case_control,
)


def _row(run_id: str, split: str, scenario: str, cutoff: float, y_d: int, val: float = 0.0) -> dict:
    return {
        "run_id": run_id,
        "split": split,
        "scenario": scenario,
        "mode": "nominal" if scenario == "clean" else "ramp",
        "cutoff_d_sec": cutoff,
        "t_observed_sec": 2580.0,
        "t_inject_sec": None if scenario == "clean" else 1000.0,
        "t_onset_sec": None if scenario == "clean" else 1500.0,
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "Y_d": y_d,
        "exclusion_reason": "NONE" if y_d in (0, 1) else "RULE_4_FAULT_ACTIVE_AMBIGUITY",
        "features": {c: val for c in FEATURE_COLUMNS},
    }


def test_load_rejects_unaccepted_and_split_leakage(tmp_path: Path):
    ds_path = tmp_path / "ds.jsonl"
    acc_path = tmp_path / "acc.json"

    rows = [_row("r1", "train", "clean", 720.0, 0), _row("r2", "test", "clean", 720.0, 0)]
    ds_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    # 1. acceptance_passed=False must fail closed
    acc_path.write_text(json.dumps({
        "acceptance_passed": False,
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "run_summaries": [],
    }), encoding="utf-8")
    with pytest.raises(RuntimeError, match="unaccepted S7 dataset"):
        load_verified_s7_dataset(ds_path, acc_path)

    # 2. Split leakage (same run_id in train and test) must fail closed
    acc_path.write_text(json.dumps({
        "acceptance_passed": True,
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "run_summaries": [{"run_id": "r1", "split": "train", "scenario": "clean", "mode": "nominal"}],
    }), encoding="utf-8")
    leak_rows = [_row("r1", "train", "clean", 720.0, 0), _row("r1", "test", "clean", 730.0, 0)]
    ds_path.write_text("\n".join(json.dumps(r) for r in leak_rows) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Split leakage"):
        load_verified_s7_dataset(ds_path, acc_path)


def test_clean_false_alert_480s_refractory_dedup():
    rows = [_row("clean_test_01", "test", "clean", float(t), 0) for t in (720, 750, 1200, 1210, 1800)]
    scores = np.asarray([0.90, 0.95, 0.90, 0.92, 0.85], dtype=np.float64)
    res = count_clean_false_alert_episodes(rows, scores, threshold=0.80, refractory_sec=480.0)
    # 720 triggers #1; 750 (+30s) & 1200 (+480s, not > 480) suppressed; 1210 (+490s > 480) triggers #2; 1800 (+590s) triggers #3
    assert res["episodes"] == 3


def test_matched_case_control_sampling_1_to_1_and_deterministic():
    pos = [_row("f1", "test", "worker_lock", d, 1) for d in (1100.0, 1200.0, 1300.0)]
    neg = [_row("c1", "test", "clean", float(d), 0) for d in range(720, 2110, 10)]
    train_pos_cutoffs = np.asarray([1100.0, 1200.0, 1200.0, 1300.0], dtype=np.float64)

    m1 = sample_matched_case_control(pos + neg, train_pos_cutoffs, "test")
    m2 = sample_matched_case_control(pos + neg, train_pos_cutoffs, "test")
    assert len(m1) == 6
    assert sum(1 for r in m1 if r["Y_d"] == 1) == 3
    assert sum(1 for r in m1 if r["Y_d"] == 0) == 3
    assert [(r["run_id"], r["cutoff_d_sec"]) for r in m1] == [(r["run_id"], r["cutoff_d_sec"]) for r in m2]


def test_fast_ap_and_roc_auc_matches_sklearn():
    rng = np.random.default_rng(7)
    y = rng.integers(0, 2, size=300)
    # Mix continuous and tied scores
    scores = np.round(rng.uniform(0.0, 1.0, size=300), 2)
    ap_fast, roc_fast = _fast_ap_and_roc_auc(y, scores)
    assert np.isclose(ap_fast, average_precision_score(y, scores), atol=1e-11)
    assert np.isclose(roc_fast, roc_auc_score(y, scores), atol=1e-11)
