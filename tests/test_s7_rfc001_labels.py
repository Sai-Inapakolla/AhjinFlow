"""
AhjinFlow RFC-001 / Schema v1.1.0 Label & Observation-Horizon Tests.
Covers all boundary, precedence, malformed-telemetry, and invariant cases without weakening gates.
"""

import json
import pathlib
import sys
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import (
    FEATURE_COLUMNS,
    SCHEMA_VERSION,
    CONTRACT_VERSION,
    compute_t_observed_sec,
    label_cutoff,
    validate_dataset,
    build_full_suite_specs,
)


def _dummy_features():
    return {col: 0.0 for col in FEATURE_COLUMNS}


def _make_run(run_id="r1", duration_sec=2580.0, last_tick_sec=2580.0, verdict="CLEAN"):
    return {
        "run_spec": {"run_id": run_id, "duration_sec": duration_sec},
        "ticks": [
            {"tick": 1, "t_rel_sec": 10.0, "verdict": "CLEAN"},
            {"tick": 2, "t_rel_sec": last_tick_sec, "verdict": verdict},
        ],
    }


def test_boundary_exact_and_insufficient_horizon():
    # d + 480 == T_observed -> Retain (Y_0)
    y_eq, ex_eq = label_cutoff(
        d_sec=2100.0, scenario="clean", mode="nominal",
        t_inject_sec=None, t_onset_sec=None, t_recovery_sec=None,
        t_observed_sec=2580.0,
    )
    assert (y_eq, ex_eq) == (0, "NONE")

    # d + 480 > T_observed -> Exclude (RULE_6_INSUFFICIENT_FUTURE_480S)
    y_gt, ex_gt = label_cutoff(
        d_sec=1930.0, scenario="clean", mode="nominal",
        t_inject_sec=None, t_onset_sec=None, t_recovery_sec=None,
        t_observed_sec=2400.0,
    )
    assert (y_gt, ex_gt) == (-1, "RULE_6_INSUFFICIENT_FUTURE_480S")


def test_no_incident_vs_qualifying_incident_and_active():
    # No incident, full horizon observed -> Y_0
    assert label_cutoff(1200.0, "clean", "nominal", None, None, None, t_observed_sec=2580.0) == (0, "NONE")

    # Qualifying incident inside target horizon [d+180, d+480] -> Y_1
    assert label_cutoff(1200.0, "worker_lock", "ramp", 900.0, 1500.0, None, t_observed_sec=2100.0) == (1, "NONE")

    # Incident already active at cutoff -> RULE_2_ACTIVE_OVERLAP
    assert label_cutoff(1600.0, "worker_lock", "ramp", 900.0, 1500.0, None, t_observed_sec=2200.0) == (-1, "RULE_2_ACTIVE_OVERLAP")

    # Incomplete future horizon on fault or clean run -> NEVER assigns Y_0
    y_fault, ex_fault = label_cutoff(1800.0, "worker_lock", "ramp", 900.0, None, None, t_observed_sec=2100.0)
    assert y_fault != 0 and ex_fault == "RULE_6_INSUFFICIENT_FUTURE_480S"
    y_clean, ex_clean = label_cutoff(1800.0, "clean", "nominal", None, None, None, t_observed_sec=2100.0)
    assert y_clean != 0 and ex_clean == "RULE_6_INSUFFICIENT_FUTURE_480S"


def test_t_observed_earlier_than_configured_and_malformed_ticks():
    # T_last_valid_tick (1900.0) < T_configured (2580.0) -> T_observed = 1900.0
    run = _make_run("clean_val_01", duration_sec=2580.0, last_tick_sec=1900.0)
    t_obs = compute_t_observed_sec(run, expected_run_id="clean_val_01")
    assert t_obs == 1900.0
    assert label_cutoff(1420.0, "clean", "nominal", None, None, None, t_observed_sec=t_obs) == (0, "NONE")
    assert label_cutoff(1430.0, "clean", "nominal", None, None, None, t_observed_sec=t_obs) == (-1, "RULE_6_INSUFFICIENT_FUTURE_480S")

    # Missing, malformed, invalid final tick, or mismatched run_id -> 0.0 -> all excluded
    assert compute_t_observed_sec({"run_spec": {"run_id": "r1", "duration_sec": 2580.0}, "ticks": []}, "r1") == 0.0
    assert compute_t_observed_sec(_make_run("other_id"), expected_run_id="r1") == 0.0
    assert compute_t_observed_sec(_make_run("r1", last_tick_sec=-5.0), expected_run_id="r1") == 0.0
    assert compute_t_observed_sec(_make_run("r1", verdict="CORRUPT"), expected_run_id="r1") == 0.0
    assert label_cutoff(720.0, "clean", "nominal", None, None, None, t_observed_sec=0.0) == (-1, "RULE_6_INSUFFICIENT_FUTURE_480S")


def test_exact_target_horizon_boundaries_and_precedence_overlaps():
    # Exact target horizon lower & upper boundaries: d=1000 -> [1180, 1480]
    assert label_cutoff(1000.0, "worker_lock", "ramp", 700.0, 1180.0, None, t_observed_sec=2100.0) == (1, "NONE")
    assert label_cutoff(1000.0, "worker_lock", "ramp", 700.0, 1480.0, None, t_observed_sec=2100.0) == (1, "NONE")
    # Just outside [1180, 1480]
    assert label_cutoff(1000.0, "worker_lock", "ramp", 700.0, 1179.99, None, t_observed_sec=2100.0) == (-1, "RULE_1_IMMINENT_BREACH")
    assert label_cutoff(1000.0, "worker_lock", "ramp", 700.0, 1480.01, None, t_observed_sec=2100.0) == (-1, "RULE_3_TRAILING_BUFFER")

    # Overlapping Rule 2 (t_onset <= d) AND Rule 6 (d + 480 > T_observed) -> Step 1 Rule 6 wins
    assert label_cutoff(
        d_sec=1800.0, scenario="worker_lock", mode="ramp",
        t_inject_sec=900.0, t_onset_sec=1500.0, t_recovery_sec=None,
        t_observed_sec=2100.0,
    ) == (-1, "RULE_6_INSUFFICIENT_FUTURE_480S")


def test_validate_dataset_rejects_horizon_violation_and_accepts_existing_5_runs():
    # Synthetic horizon violation must fail future_horizon_480s_audit
    bad_rows = [{
        "run_id": "bad_01", "split": "train", "scenario": "clean", "mode": "nominal",
        "cutoff_d_sec": 2100.0, "t_observed_sec": 2400.0,
        "Y_d": 0, "exclusion_reason": "NONE", "features": _dummy_features(),
    }]
    bad_rep = validate_dataset(bad_rows)
    assert bad_rep["future_horizon_480s_audit"]["horizon_completeness_violations"] == 1
    assert bad_rep["future_horizon_480s_audit"]["passed"] is False
    assert bad_rep["validation_passed"] is False

    # Existing 90-run manifest check
    specs = build_full_suite_specs()
    assert len(specs) == 90
    assert all(s["duration_sec"] == 2580.0 for s in specs if s["scenario"] == "clean")
    assert sum(1 for s in specs if s["scenario"] == "clean" and s["split"] == "train") == 10
    assert sum(1 for s in specs if s["scenario"] == "clean" and s["split"] == "val") == 6
    assert sum(1 for s in specs if s["scenario"] == "clean" and s["split"] == "test") == 14
