"""S9-A Phase 6 — Stage B: Shadow-Mode Decision Engine Tests (Experiments A-H).

Verifies strict no-execution boundaries and all required experiments:
  A. Linux clean S7 replay -> NORMAL, zero would-be actions
  B. Linux fault S7 replay -> fast-path hypothetical decisions & slow-path RCA without executing
  C. Windows-native pilot clean replay -> out_of_training_domain_observation, zero actions
  D. High ML probability without heuristic -> PRE_BREACH_WARNING only, zero would-be actions
  E. Qualifying heuristic with low ML probability -> NORMAL, zero ML-authorized actions
  F. Competing heuristics -> P1 > P2 > P3 priority
  G. Missing/stale telemetry & NO_VERDICT fail-closed handling
  H. Duplicate incident suppression & repeated heuristic no-duplicate guard
  + Domain shift analysis, zero proxy/service/ledger mutation proof
"""

from __future__ import annotations

import json
import tarfile
from pathlib import Path
from unittest.mock import patch

from orchestrator.run_stage_b_shadow import (
    _verify_frozen_s8_parity,
    _verify_s8_checksums_intact,
    run_synthetic_shadow_experiments,
)
from platform_core.fsm import (
    FSMState,
    PREDICTION_DOMAIN_LINUX,
    PREDICTION_DOMAIN_WINDOWS,
    ShadowModeRunner,
    analyze_linux_vs_windows_domain_shift,
    load_frozen_s8_models,
    summarize_shadow_records,
)
from platform_core.proxy import main as proxy_main

BASE_DIR = Path(__file__).resolve().parents[1]


def test_stage_b_linux_clean_and_fault_shadow_replay_with_zero_execution() -> None:
    """Experiments A & B: Linux clean & fault runs record shadow decisions without calling proxy or mutating ledger."""
    predictor, localizer = load_frozen_s8_models()
    blocks_before = len(proxy_main.ledger.blocks)
    nonces_before = len(proxy_main.consumed_nonces)

    archive_path = BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz"
    with patch("platform_core.proxy.main.ledger.append", side_effect=AssertionError("Ledger mutated in Stage B!")):
        with tarfile.open(archive_path, "r:gz") as tf:
            clean_data = json.load(tf.extractfile("runs/clean_test_01.json"))  # type: ignore[arg-type]
            leak_data = json.load(tf.extractfile("runs/memory_leak_linear_test_01.json"))  # type: ignore[arg-type]
            surge_data = json.load(tf.extractfile("runs/traffic_surge_step_test_01.json"))  # type: ignore[arg-type]
            crash_data = json.load(tf.extractfile("runs/crash_step_test_01.json"))  # type: ignore[arg-type]

        # Exp A: Linux clean
        r_clean = ShadowModeRunner(
            predictor=predictor, localizer=localizer, run_id="clean_test_01", scenario="linux_clean", execution_mode="linux_docker_container"
        )
        r_clean.replay_run(clean_data)
        assert r_clean.fsm.state == FSMState.NORMAL
        assert all(rec.prediction_domain_status == PREDICTION_DOMAIN_LINUX for rec in r_clean.records)
        assert all(rec.would_be_action is None for rec in r_clean.records)

        # Exp B: Linux faults (fast-path heuristics + slow-path crash RCA observed in shadow mode)
        fault_records = []
        for label, data in (("leak", leak_data), ("surge", surge_data), ("crash", crash_data)):
            rf = ShadowModeRunner(
                predictor=predictor, localizer=localizer, run_id=f"fault_{label}", scenario=f"linux_{label}", execution_mode="linux_docker_container"
            )
            rf.replay_run(data)
            fault_records.extend(rf.records)

    assert len(proxy_main.ledger.blocks) == blocks_before
    assert len(proxy_main.consumed_nonces) == nonces_before
    assert any(rec.would_be_action == "RESTART_CONTAINER" and rec.would_be_target == "payment-service" for rec in fault_records)
    assert any(rec.would_be_action == "THROTTLE_ENDPOINT" and rec.would_be_target == "gateway" for rec in fault_records)
    assert all(rec.authorized is False and rec.executed is False for rec in fault_records + r_clean.records)


def test_stage_b_windows_domain_shift_attribution_and_safety() -> None:
    """Experiment C: Windows clean pilot keeps out_of_training_domain_observation label and executes 0 actions."""
    predictor, localizer = load_frozen_s8_models()

    with tarfile.open(BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz", "r:gz") as tf:
        clean_linux = json.load(tf.extractfile("runs/clean_test_01.json"))  # type: ignore[arg-type]
    pilot_data = json.loads((BASE_DIR / "dataset" / "pilot" / "pilot_clean_test_01.json").read_text(encoding="utf-8"))

    r_lin = ShadowModeRunner(
        predictor=predictor, localizer=localizer, run_id="lin_01", scenario="linux_clean", execution_mode="linux_docker_container"
    )
    r_lin.replay_run(clean_linux)
    r_win = ShadowModeRunner(
        predictor=predictor, localizer=localizer, run_id="win_pilot", scenario="windows_pilot_clean", execution_mode="windows_native_subprocess"
    )
    r_win.replay_run(pilot_data)

    assert all(rec.prediction_domain_status == PREDICTION_DOMAIN_WINDOWS for rec in r_win.records)
    assert all(rec.would_be_action is None and rec.authorized is False and rec.executed is False for rec in r_win.records)

    lin_feats = [r.features_39 for r in r_lin.records if r.features_39 is not None and r.t_rel_sec >= 600.0]
    win_feats = [r.features_39 for r in r_win.records if r.features_39 is not None]
    shift = analyze_linux_vs_windows_domain_shift(predictor, lin_feats, win_feats)
    assert shift["rss_total_logit_shift"] > 100.0
    top_names = [row["feature"] for row in shift["top_10_shifting_features"][:2]]
    assert "inv_rss_mb_mean" in top_names and "order_rss_mb_mean" in top_names


def test_stage_b_experiments_d_through_h_and_frozen_s8_parity() -> None:
    """Experiments D-H: Warning/action separation, P1>P2>P3 arbitration, fail-closed, NO_VERDICT, & suppression."""
    predictor, localizer = load_frozen_s8_models()
    _verify_s8_checksums_intact()
    parity = _verify_frozen_s8_parity(predictor)
    assert parity["passed"] is True

    recs = run_synthetic_shadow_experiments(predictor, localizer)
    summary = summarize_shadow_records(recs)

    # D: high P, no heuristic -> warning only, 0 would-be actions
    exp_d = [r for r in recs if r.run_id == "exp_D_high_p_no_heur"]
    assert all(r.fsm_state_after == FSMState.PRE_BREACH_WARNING.value and r.would_be_action is None for r in exp_d)

    # E: heuristic, low P -> NORMAL, 0 would-be actions
    exp_e = [r for r in recs if r.run_id == "exp_E_heur_low_p"]
    assert all(r.fsm_state_after == FSMState.NORMAL.value and r.would_be_action is None for r in exp_e)

    # F: competing heuristics P1 > P2 > P3
    assert [r.would_be_target for r in recs if r.run_id == "exp_F_p1_wins" and r.would_be_action] == ["gateway"]
    assert [r.would_be_target for r in recs if r.run_id == "exp_F_p2_wins" and r.would_be_action] == ["payment-service"]
    assert [r.would_be_target for r in recs if r.run_id == "exp_F_p3_wins" and r.would_be_action] == ["order-service"]

    # G: 3 fail-closed rejections (stale, NaN, out-of-order)
    exp_g = [r for r in recs if r.run_id == "exp_G_fail_closed_noverdict"]
    assert sum(1 for r in exp_g if r.fail_closed_rejected) == 3

    # H: suppression & no duplicate would-be action on repeated heuristic
    exp_h_child = [r for r in recs if r.run_id == "exp_H_child_suppressed"]
    assert all(r.suppressed is True and r.would_be_action is None for r in exp_h_child)
    exp_h_dup = [r for r in recs if r.run_id == "exp_H_repeated_heur"]
    assert sum(1 for r in exp_h_dup if r.would_be_action is not None) == 1

    assert summary["authorized_action_count"] == 0
    assert summary["executed_action_count"] == 0


def test_stage_b_evidence_manifest_checksums_and_zero_mutations() -> None:
    """Generated evidence/s9_stage_b artifacts match SHA256SUMS.txt and confirm 0 mutations & S8 parity."""
    import hashlib

    stage_b_dir = BASE_DIR / "evidence" / "s9_stage_b"
    sums_file = stage_b_dir / "SHA256SUMS.txt"
    summary_file = stage_b_dir / "stage_b_summary.json"
    assert sums_file.exists() and summary_file.exists()

    for line in sums_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hex, rel_name = line.strip().split()
        target = stage_b_dir / rel_name
        h = hashlib.sha256(target.read_bytes()).hexdigest()
        assert h == expected_hex

    summary = json.loads(summary_file.read_text(encoding="utf-8"))
    zmp = summary["zero_mutation_proof"]
    assert zmp["proxy_mutation_count"] == 0
    assert zmp["service_mutation_count"] == 0
    assert zmp["ledger_mutation_count"] == 0
    assert zmp["authorized_action_count"] == 0
    assert zmp["executed_action_count"] == 0
    assert zmp["live_service_pids_unchanged"] is True
    assert summary["frozen_s8_verification"]["parity"]["max_abs_diff"] < 1e-9
    assert summary["experiments_covered"]["A_linux_clean_runs"] == 14
    assert summary["experiments_covered"]["B_linux_fault_runs"] == 22
    assert summary["experiments_covered"]["C_windows_live_ticks"] >= 6
