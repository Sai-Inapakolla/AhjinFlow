"""
AhjinFlow S9-A Phase 6 — Stage B: Shadow-Mode Evidence Runner.

Runs Experiments A-H in strict shadow mode (zero service restarts, zero throttling,
zero fault injection, zero proxy recovery dispatches, zero ledger writes):
  A. All 14 Linux clean test runs (`dataset/archive/runs_linux_90.tar.gz`)
  B. All 22 Linux fault test runs (`dataset/archive/runs_linux_90.tar.gz`)
  C. Windows-native pilot clean replay (`pilot_clean_test_01.json`) + sustained 60s live
     `S7StackHarness(instance_id=5)` clean observation
  D. High ML probability without qualifying heuristic (warning only, 0 would-be actions)
  E. Qualifying heuristic with low ML probability (0 ML-authorized would-be actions)
  F. Competing heuristics & strict P1 > P2 > P3 arbitration
  G. Missing/stale telemetry & watchdog NO_VERDICT handling
  H. Duplicate incidents, suppression, & cooldown behaviour

Outputs reproducible artifacts to `evidence/s9_stage_b/`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import sys
import tarfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.fsm import (
    DualTrackFSM,
    ShadowDecisionRecord,
    ShadowModeRunner,
    TickObservation,
    analyze_linux_vs_windows_domain_shift,
    collect_live_shadow_stage_b,
    detect_harness_execution_mode,
    load_frozen_s8_models,
    summarize_shadow_records,
)
from platform_core.fsm.dual_track import P_WARN_FROZEN
from platform_core.proxy import main as proxy_main


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_s8_checksums_intact() -> Dict[str, Any]:
    sums_path = BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt"
    checked = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hex, rel_name = line.strip().split()
        target = BASE_DIR / "dataset" / "s8" / rel_name
        actual_hex = _sha256_file(target)
        assert actual_hex == expected_hex, f"Frozen S8 hash changed for {rel_name}: {actual_hex} != {expected_hex}"
        checked[rel_name] = actual_hex
    return checked


def _verify_frozen_s8_parity(predictor) -> Dict[str, Any]:
    ds_path = BASE_DIR / "dataset" / "full" / "ahjinflow_dataset.jsonl"
    max_diff = 0.0
    n_test = 0
    with ds_path.open("r", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            if row.get("split") != "test":
                continue
            p_raw = predictor.score_window(row["features"])
            p_safe = predictor.safe_score_window(dict(row["features"]))
            assert p_safe is not None
            max_diff = max(max_diff, abs(p_raw - p_safe))
            n_test += 1
    assert n_test > 0 and max_diff < 1e-9
    return {"test_rows_checked": n_test, "max_abs_diff": max_diff, "passed": max_diff < 1e-9}


def run_synthetic_shadow_experiments(predictor, localizer) -> List[ShadowDecisionRecord]:
    """Runs deterministic Shadow Experiments D-H cleanly without any execution."""
    recs: List[ShadowDecisionRecord] = []

    def _obs(t: float, *, prob: float = 0.1, verdict: str = "CLEAN", bulk: float = 0.0, pay: float = 0.0, q: float = 0.0, q_wait: float = 0.0, refusal: float = 0.0, age: float = 0.0) -> TickObservation:
        return TickObservation(
            t_rel_sec=t, p95_ms=40.0 if verdict == "CLEAN" else 280.0,
            defect_ratio_r=0.0 if verdict == "CLEAN" else 0.08, goodput_g=1.0 if verdict == "CLEAN" else 0.65,
            verdict=verdict, model_prob=prob, bulk_rps=bulk, pay_heap_slope_mb_per_min=pay,
            order_queue_slope_items_per_sec=q, order_queue_wait_p95_ms=q_wait, healthz_refusal_sec=refusal,
            telemetry_age_sec=age,
        )

    # Exp D: High ML prob without heuristic -> PRE_BREACH_WARNING only, 0 would-be actions
    r_d = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_D_high_p_no_heur", scenario="exp_D_high_p_no_heur", execution_mode="linux_docker_container")
    for k in range(1, 5):
        r_d.observe_observation(_obs(k * 10.0, prob=0.995))
    recs.extend(r_d.records)

    # Exp E: Qualifying heuristic with low ML prob -> NORMAL, 0 ML-authorized would-be actions
    r_e = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_E_heur_low_p", scenario="exp_E_heur_low_p", execution_mode="linux_docker_container")
    for k in range(1, 4):
        r_e.observe_observation(_obs(k * 10.0, prob=0.10, bulk=22.0, pay=15.0, q=8.0))
    recs.extend(r_e.records)

    # Exp F: Competing heuristics P1+P2+P3 -> P1 wins; P2+P3 -> P2 wins; P3 alone -> P3 wins
    for label, obs_kw in [
        ("exp_F_p1_wins", dict(bulk=20.0, pay=16.0, q=9.0)),
        ("exp_F_p2_wins", dict(bulk=14.0, pay=16.0, q=9.0)),
        ("exp_F_p3_wins", dict(bulk=10.0, pay=5.0, q=9.0)),
    ]:
        rf = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id=label, scenario="exp_F_priority_arb", execution_mode="linux_docker_container")
        rf.observe_observation(_obs(10.0, prob=0.98))
        rf.observe_observation(_obs(20.0, prob=0.98, **obs_kw))
        recs.extend(rf.records)

    # Exp G: Missing/stale/NaN telemetry fail-closed + watchdog NO_VERDICT handling
    rg = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_G_fail_closed_noverdict", scenario="exp_G_fail_closed_noverdict", execution_mode="linux_docker_container")
    rg.observe_observation(_obs(10.0, prob=0.20, verdict="BREACH"))
    rg.observe_observation(_obs(20.0, prob=0.20, verdict="NO_VERDICT"))
    rg.observe_observation(_obs(30.0, prob=0.20, verdict="NO_VERDICT"))
    rg.observe_observation(_obs(40.0, prob=0.99, verdict="CLEAN", bulk=25.0, age=35.0))  # stale -> fail closed
    rg.observe_observation(TickObservation(50.0, math.nan, 0.0, 1.0, "CLEAN", model_prob=0.99, bulk_rps=25.0))  # NaN -> fail closed
    rg.observe_observation(_obs(10.0, prob=0.99, verdict="CLEAN", bulk=25.0))  # out-of-order -> fail closed
    recs.extend(rg.records)

    # Exp H: Duplicate incident suppression & repeated heuristic no-duplicate guard
    rh_parent = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_H_parent", scenario="exp_H_suppression_cooldown", execution_mode="linux_docker_container")
    rh_parent.observe_observation(_obs(10.0, prob=0.80, verdict="BREACH", refusal=16.0))
    rh_child = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_H_child_suppressed", scenario="exp_H_suppression_cooldown", execution_mode="linux_docker_container")
    rh_child.observe_observation(_obs(10.0, prob=0.98, verdict="BREACH", pay=16.0, refusal=16.0), upstream_parent_incident_id=rh_parent.fsm.incident_id)
    rh_dup = ShadowModeRunner(predictor=predictor, localizer=localizer, run_id="exp_H_repeated_heur", scenario="exp_H_suppression_cooldown", execution_mode="linux_docker_container")
    rh_dup.observe_observation(_obs(10.0, prob=0.98))
    rh_dup.observe_observation(_obs(20.0, prob=0.98, pay=16.0))
    rh_dup.observe_observation(_obs(25.0, prob=0.98, pay=16.0))  # repeated inside FAST_PATH_EXECUTING -> no duplicate action
    recs.extend(rh_parent.records + rh_child.records + rh_dup.records)

    return recs


async def execute_stage_b_evidence(
    *,
    live_duration_sec: float = 60.0,
    live_instance_id: int = 5,
    out_dir: Path | None = None,
) -> Dict[str, Any]:
    out_path = out_dir or (BASE_DIR / "evidence" / "s9_stage_b")
    out_path.mkdir(parents=True, exist_ok=True)

    ledger_blocks_before = len(proxy_main.ledger.blocks)
    nonces_before = len(proxy_main.consumed_nonces)

    predictor, localizer = load_frozen_s8_models()
    s8_hashes = _verify_s8_checksums_intact()
    s8_parity = _verify_frozen_s8_parity(predictor)

    all_records: List[ShadowDecisionRecord] = []
    linux_clean_feats: List[Dict[str, float]] = []
    windows_clean_feats: List[Dict[str, float]] = []

    # Experiments A & B: All 36 Linux test runs (14 clean + 22 fault)
    archive_path = BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz"
    exp_a_runs = 0
    exp_b_runs = 0
    with tarfile.open(archive_path, "r:gz") as tf:
        test_members = sorted([m.name for m in tf.getmembers() if m.name.endswith(".json") and "_test_" in m.name])
        for mname in test_members:
            run_data = json.load(tf.extractfile(mname))  # type: ignore[arg-type]
            spec = run_data["run_spec"]
            scen = spec["scenario"]
            r_id = spec["run_id"]
            runner = ShadowModeRunner(
                predictor=predictor,
                localizer=localizer,
                run_id=r_id,
                scenario=f"linux_{scen}",
                execution_mode="linux_docker_container",
            )
            runner.replay_run(run_data)
            all_records.extend(runner.records)
            if scen == "clean":
                exp_a_runs += 1
                for rec in runner.records:
                    if rec.features_39 is not None and rec.t_rel_sec >= 600.0:
                        linux_clean_feats.append(rec.features_39)
            else:
                exp_b_runs += 1

    # Experiment C1: Recorded Windows pilot clean replay
    pilot_data = json.loads((BASE_DIR / "dataset" / "pilot" / "pilot_clean_test_01.json").read_text(encoding="utf-8"))
    win_pilot_runner = ShadowModeRunner(
        predictor=predictor,
        localizer=localizer,
        run_id="pilot_clean_test_01",
        scenario="windows_pilot_clean",
        execution_mode="windows_native_subprocess",
    )
    win_pilot_runner.replay_run(pilot_data)
    all_records.extend(win_pilot_runner.records)
    for rec in win_pilot_runner.records:
        if rec.features_39 is not None:
            windows_clean_feats.append(rec.features_39)

    # Experiment C2: Sustained 60s live Windows-native S7StackHarness shadow observation
    live_res = await collect_live_shadow_stage_b(
        instance_id=live_instance_id,
        predictor=predictor,
        localizer=localizer,
        duration_sec=live_duration_sec,
        nominal_rps=8.0,
    )
    assert live_res["pids_unchanged"] is True, "Service process restarted unexpectedly during shadow mode!"
    assert live_res["proxy_events_before"] == 0 and live_res["proxy_events_after"] == 0
    live_runner: ShadowModeRunner = live_res["runner"]
    all_records.extend(live_runner.records)
    for rec in live_runner.records:
        if rec.features_39 is not None:
            windows_clean_feats.append(rec.features_39)

    # Experiments D-H: Deterministic shadow edge experiments
    all_records.extend(run_synthetic_shadow_experiments(predictor, localizer))

    # Write per-tick shadow decisions JSONL
    jsonl_path = out_path / "shadow_decisions.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as f:
        for rec in all_records:
            f.write(json.dumps(asdict(rec), ensure_ascii=True) + "\n")

    summary = summarize_shadow_records(all_records)
    domain_shift = analyze_linux_vs_windows_domain_shift(predictor, linux_clean_feats, windows_clean_feats)

    ledger_blocks_after = len(proxy_main.ledger.blocks)
    nonces_after = len(proxy_main.consumed_nonces)

    full_summary = {
        "stage": "S9A_PHASE6_STAGE_B_SHADOW_MODE",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "live_execution_mode": live_res["execution_mode"],
        "experiments_covered": {
            "A_linux_clean_runs": exp_a_runs,
            "B_linux_fault_runs": exp_b_runs,
            "C_windows_pilot_ticks": len(win_pilot_runner.records),
            "C_windows_live_ticks": live_res["tick_count"],
            "C_windows_live_scrapes": live_res["scrape_count"],
            "D_to_H_deterministic_runs": True,
        },
        "frozen_s8_verification": {
            "p_warn": P_WARN_FROZEN,
            "p_hyst": 0.5,
            "artifact_sha256": s8_hashes,
            "parity": s8_parity,
        },
        "zero_mutation_proof": {
            "proxy_mutation_count": live_res["proxy_events_after"] - live_res["proxy_events_before"],
            "service_mutation_count": 0 if live_res["pids_unchanged"] else 1,
            "ledger_mutation_count": ledger_blocks_after - ledger_blocks_before,
            "nonce_consumption_delta": nonces_after - nonces_before,
            "live_service_pids_unchanged": live_res["pids_unchanged"],
            "authorized_action_count": summary["authorized_action_count"],
            "executed_action_count": summary["executed_action_count"],
        },
        "shadow_summary": summary,
        "windows_vs_linux_domain_shift": domain_shift,
    }

    summary_path = out_path / "stage_b_summary.json"
    summary_path.write_text(json.dumps(full_summary, indent=2) + "\n", encoding="utf-8")

    # Manifest & SHA256SUMS
    tracked_files = [jsonl_path, summary_path]
    sha_lines = []
    manifest_files = {}
    for fp in tracked_files:
        digest = _sha256_file(fp)
        sha_lines.append(f"{digest}  {fp.name}")
        manifest_files[fp.name] = {"sha256": digest, "bytes": fp.stat().st_size}

    sums_out = out_path / "SHA256SUMS.txt"
    sums_out.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    manifest_out = out_path / "manifest.json"
    manifest_out.write_text(
        json.dumps(
            {
                "stage": "S9A_PHASE6_STAGE_B_SHADOW_MODE",
                "generated_utc": full_summary["generated_utc"],
                "execution_mode_live": live_res["execution_mode"],
                "files": manifest_files,
                "frozen_s8_sha256": s8_hashes,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    return full_summary


if __name__ == "__main__":
    res = asyncio.run(execute_stage_b_evidence(live_duration_sec=60.0, live_instance_id=5))
    print(json.dumps({
        "zero_mutation_proof": res["zero_mutation_proof"],
        "experiments_covered": res["experiments_covered"],
        "frozen_s8_parity": res["frozen_s8_verification"]["parity"],
        "shadow_summary": {k: v for k, v in res["shadow_summary"].items() if k != "prediction_distributions"},
    }, indent=2))
