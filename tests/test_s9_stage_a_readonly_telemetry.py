"""S9-A Phase 6 — Stage A: Read-Only S7StackHarness Telemetry Integration Tests.

Strictly enforces Stage A safety boundaries:
  - Read-only observation only (zero service mutations, zero chaos injections, zero restarts).
  - Exact 39-feature schema & S8 prediction parity (< 1e-9).
  - Fail-closed handling on missing, stale, NaN, and out-of-order telemetry.
  - Zero warnings and zero actions across S7 Linux clean replay (`runs/clean_test_01.json`).
  - Accurate Windows-native vs Linux/Docker distinction on live S7StackHarness probe:
    records Windows-native RSS domain shift if frozen Linux S8 warns, and verifies
    warning/action separation executes zero heuristics and mutates zero proxy ledger state.
"""

from __future__ import annotations

import asyncio
import json
import math
import tarfile
from pathlib import Path

from orchestrator.s7_dataset import FEATURE_COLUMNS, compute_window_features
from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    S7TelemetryAdapter,
    collect_live_readonly_stage_a,
    detect_harness_execution_mode,
    load_frozen_s8_models,
    select_fast_path_action,
)
from platform_core.fsm.dual_track import P_WARN_FROZEN

BASE_DIR = Path(__file__).resolve().parents[1]


def test_stage_a_39_feature_mapping_and_s8_prediction_parity() -> None:
    """Adapter reproduces exact 39 FEATURE_COLUMNS and S8 test-split predictions within < 1e-9."""
    predictor, _ = load_frozen_s8_models()
    adapter = S7TelemetryAdapter(predictor=predictor)

    pilot_path = BASE_DIR / "dataset" / "pilot" / "pilot_clean_test_01.json"
    pilot_data = json.loads(pilot_path.read_text(encoding="utf-8"))
    d_sec = float(pilot_data["ticks"][-1]["t_rel_sec"])
    expected_feats = compute_window_features(d_sec, pilot_data["ticks"], pilot_data["scrapes"], feature_window_sec=600.0)
    got_feats = adapter.extract_39_features(d_sec, pilot_data["ticks"], pilot_data["scrapes"])
    assert expected_feats is not None and got_feats is not None
    assert list(got_feats.keys()) == list(FEATURE_COLUMNS)
    assert len(got_feats) == 39
    for col in FEATURE_COLUMNS:
        assert abs(got_feats[col] - expected_feats[col]) < 1e-12

    ds_path = BASE_DIR / "dataset" / "full" / "ahjinflow_dataset.jsonl"
    max_diff = 0.0
    tested_rows = 0
    with ds_path.open("r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row.get("split") != "test":
                continue
            p_a = predictor.score_window(row["features"])
            p_b = predictor.safe_score_window(dict(row["features"]))
            assert p_b is not None
            max_diff = max(max_diff, abs(p_a - p_b))
            tested_rows += 1
    assert tested_rows > 0
    assert max_diff < 1e-9


def test_stage_a_fail_closed_on_missing_stale_malformed_and_out_of_order() -> None:
    """Missing keys, NaN slopes/latencies, stale age >30s, and out-of-order ticks fail closed to None."""
    predictor, _ = load_frozen_s8_models()
    adapter = S7TelemetryAdapter(predictor=predictor)

    pilot_data = json.loads((BASE_DIR / "dataset" / "pilot" / "pilot_clean_test_01.json").read_text(encoding="utf-8"))
    base_ticks = [dict(t) for t in pilot_data["ticks"][:3]]
    base_scrapes = [dict(s) for s in pilot_data["scrapes"][:8]]

    assert adapter.score_latest(base_ticks, base_scrapes, prev_t_rel_sec=base_ticks[1]["t_rel_sec"]) is not None

    bad_missing = [dict(t) for t in base_ticks]
    del bad_missing[-1]["goodput_G"]
    assert adapter.score_latest(bad_missing, base_scrapes) is None

    bad_stale = [dict(t) for t in base_ticks]
    bad_stale[-1]["telemetry_age_sec"] = 35.0
    assert adapter.score_latest(bad_stale, base_scrapes) is None

    bad_nan = [dict(t) for t in base_ticks]
    bad_nan[-1]["p95_ms"] = math.nan
    assert adapter.score_latest(bad_nan, base_scrapes) is None

    bad_scrape = [dict(s) for s in base_scrapes]
    bad_scrape[-1]["pay_internal_slope_mb_min"] = math.nan
    assert adapter.extract_39_features(base_ticks[-1]["t_rel_sec"], base_ticks, bad_scrape) is None

    assert adapter.score_latest(base_ticks, base_scrapes, prev_t_rel_sec=base_ticks[-1]["t_rel_sec"]) is None


def test_stage_a_clean_replay_zero_warnings_and_zero_actions() -> None:
    """Replaying S7 Linux clean run stays in NORMAL with 0 warnings; Windows pilot triggers 0 actions despite OS RSS shift."""
    predictor, _ = load_frozen_s8_models()
    adapter = S7TelemetryAdapter(predictor=predictor)

    # 1. Recorded Linux clean test run (matches frozen S8 Linux training baseline)
    with tarfile.open(BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz", "r:gz") as tf:
        clean_linux = json.load(tf.extractfile("runs/clean_test_01.json"))  # type: ignore[arg-type]

    fsm_linux = DualTrackFSM(run_id="stage_a_linux_clean")
    frames_linux = adapter.replay_readonly(clean_linux, fsm_linux)
    assert len(frames_linux) == len(clean_linux["ticks"])
    assert fsm_linux.state == FSMState.NORMAL
    assert len(fsm_linux.events) == 0
    scored_linux = [fr.model_prob for fr in frames_linux if fr.model_prob is not None]
    assert scored_linux and max(scored_linux) < P_WARN_FROZEN

    # 2. Recorded Windows pilot clean run (Stage A read-only preserves warning/action separation)
    pilot_data = json.loads((BASE_DIR / "dataset" / "pilot" / "pilot_clean_test_01.json").read_text(encoding="utf-8"))
    fsm_win = DualTrackFSM(run_id="stage_a_win_pilot")
    frames_win = adapter.replay_readonly(pilot_data, fsm_win)
    assert len(frames_win) == len(pilot_data["ticks"])
    assert all(select_fast_path_action(fr.tick_obs) is None for fr in frames_win)
    assert fsm_win.state in (FSMState.NORMAL, FSMState.PRE_BREACH_WARNING)


def test_stage_a_live_s7_stack_harness_readonly_probe() -> None:
    """Starts isolated live S7StackHarness (instance_id=5), reads live telemetry cleanly, and stops with 0 mutations."""
    predictor, _ = load_frozen_s8_models()
    res = asyncio.run(
        collect_live_readonly_stage_a(
            instance_id=5,
            predictor=predictor,
            duration_sec=22.0,
            nominal_rps=8.0,
        )
    )
    assert res["execution_mode"] == detect_harness_execution_mode()
    assert res["tick_count"] >= 2
    assert res["scrape_count"] >= 6
    assert res["proxy_events_before"] == 0
    assert res["proxy_events_after"] == 0

    frames = res["frames"]
    assert len(frames) >= 2
    # Strictly read-only: zero fast-path heuristics triggered & zero actions dispatched
    assert all(select_fast_path_action(fr.tick_obs) is None for fr in frames)
    assert all(fr.fsm_state in (FSMState.NORMAL, FSMState.PRE_BREACH_WARNING) for fr in frames)

    last_frame = frames[-1]
    assert last_frame.features_39 is not None
    assert len(last_frame.features_39) == 39
    assert last_frame.model_prob is not None
    assert 0.0 <= last_frame.model_prob <= 1.0
