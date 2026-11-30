"""
Pre-launch verification tests for S7 sharding, concurrent stack isolation,
resume quarantine safety, and the strict 90/90 Linux production assembly gate.
"""

import asyncio
import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

import httpx
import pytest

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import (
    CONTRACT_VERSION,
    SCHEMA_VERSION,
    S7StackHarness,
    assemble_full_dataset,
    build_full_suite_specs,
    select_shard_specs,
    validate_run_checkpoint,
)


def _synthetic_checkpoint(spec: dict, os_system: str = "Linux") -> dict:
    dur = float(spec["duration_sec"])
    ticks = []
    t = 10.0
    tick_idx = 1
    while t <= dur:
        ticks.append({
            "tick": tick_idx,
            "t_rel_sec": t,
            "nom_rps": 20.0,
            "bulk_rps": 5.0,
            "rate_429_nom": 0.0,
            "rate_429_bulk": 0.0,
            "defect_ratio_r": 0.0,
            "goodput_G": 1.0,
            "p50_ms": 115.0,
            "p95_ms": 135.0,
            "order_queue_wait_p95_ms": 0.1,
            "order_self_time_p95_ms": 20.0,
            "order_sem_hold_mean_ms": 90.0,
            "order_sem_hold_p95_ms": 105.0,
            "pay_dur_mean_ms": 20.0,
            "inv_dur_mean_ms": 15.0,
            "order_5xx_rate": 0.0,
            "pay_5xx_rate": 0.0,
            "inv_5xx_rate": 0.0,
            "verdict": "CLEAN",
        })
        t += 10.0
        tick_idx += 1

    scrapes = []
    s = 2.0
    while s <= dur:
        scrapes.append({
            "t_rel_sec": s,
            "cpu": {"gateway": 5.0, "order-service": 5.0, "payment-service": 5.0, "inventory-service": 2.0},
            "rss": {"gateway": 50.0, "order-service": 50.0, "payment-service": 50.0, "inventory-service": 40.0},
            "pay_heap_mb": 0.0,
            "pay_internal_slope_mb_min": 0.0,
            "pay_rolling_rss_slope_mb_min": 0.0,
            "inv_healthz_ok": True,
        })
        s += 10.0  # sparse scrapes sufficient for window >= 2 check in unit test

    t_onset = None
    if spec["scenario"] != "clean":
        t_inj = float(spec.get("t_inject_sec", 1000.0))
        t_onset = round(min(dur - 650.0, t_inj + 360.0), 2)

    return {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "run_spec": dict(spec),
        "execution_metadata": {
            "os_system": os_system,
            "os_release": "6.1.0-cloud",
            "platform": f"{os_system}-test",
            "python_version": platform.python_version(),
            "instance_id": 0,
            "wall_duration_sec": 2580.5,
        },
        "t_onset_sec": t_onset,
        "t_detect_sec": round(t_onset - 120.0, 2) if t_onset is not None else None,
        "t_recovery_sec": None,
        "ticks": ticks,
        "scrapes": scrapes,
    }


def _populate_90_runs(tmp_path: Path, os_system: str = "Linux") -> Path:
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    for sp in build_full_suite_specs():
        ckpt = _synthetic_checkpoint(sp, os_system=os_system)
        (runs_dir / f"{sp['run_id']}.json").write_text(json.dumps(ckpt), encoding="utf-8")
    return tmp_path


def test_shard_partition_disjoint_and_validated():
    specs = build_full_suite_specs()
    all_ids = {sp["run_id"] for sp in specs}
    assert len(all_ids) == 90

    for n in (1, 2, 3, 6, 10):
        shards = [select_shard_specs(specs, shard_index=i, num_shards=n) for i in range(n)]
        union_ids = set()
        for shard in shards:
            s_ids = {sp["run_id"] for sp in shard}
            assert union_ids.isdisjoint(s_ids)
            union_ids |= s_ids
        assert union_ids == all_ids

    with pytest.raises(ValueError):
        select_shard_specs(specs, shard_index=0, num_shards=None)
    with pytest.raises(ValueError):
        select_shard_specs(specs, shard_index=6, num_shards=6)
    with pytest.raises(ValueError):
        select_shard_specs(specs, shard_index=-1, num_shards=6)
    with pytest.raises(ValueError):
        S7StackHarness(instance_id=92)


def test_production_assembly_gate_rejects_partial_mixed_stale_and_accepts_clean_90(tmp_path: Path):
    # 1. Partial (89/90) rejected; no output dataset written
    out_dir = _populate_90_runs(tmp_path / "partial")
    (out_dir / "runs" / "clean_train_01.json").unlink()
    with pytest.raises(RuntimeError, match="ASSEMBLY_GATE_FAILED"):
        assemble_full_dataset(out_dir=out_dir, expected_os="Linux", require_complete=True)
    assert not (out_dir / "ahjinflow_dataset.jsonl").exists()
    assert not (out_dir / "SHA256SUMS.txt").exists()

    # 2. Mixed OS (1 Windows among 89 Linux) rejected
    mixed_dir = _populate_90_runs(tmp_path / "mixed")
    sp0 = build_full_suite_specs()[0]
    (mixed_dir / "runs" / f"{sp0['run_id']}.json").write_text(
        json.dumps(_synthetic_checkpoint(sp0, os_system="Windows")), encoding="utf-8"
    )
    with pytest.raises(RuntimeError, match="ASSEMBLY_GATE_FAILED"):
        assemble_full_dataset(out_dir=mixed_dir, expected_os="Linux", require_complete=True)
    assert not (mixed_dir / "ahjinflow_dataset.jsonl").exists()

    # 3. Unexpected or stale .tmp file rejected
    stale_dir = _populate_90_runs(tmp_path / "stale")
    (stale_dir / "runs" / "clean_train_01.json.9999.tmp").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="ASSEMBLY_GATE_FAILED"):
        assemble_full_dataset(out_dir=stale_dir, expected_os="Linux", require_complete=True)

    extra_dir = _populate_90_runs(tmp_path / "extra")
    (extra_dir / "runs" / "stray_old_run.json").write_text("{}", encoding="utf-8")
    with pytest.raises(RuntimeError, match="ASSEMBLY_GATE_FAILED"):
        assemble_full_dataset(out_dir=extra_dir, expected_os="Linux", require_complete=True)

    # 4. Incomplete interrupted clean run rejected
    trunc_dir = _populate_90_runs(tmp_path / "trunc")
    bad_ckpt = _synthetic_checkpoint(sp0, os_system="Linux")
    bad_ckpt["ticks"] = bad_ckpt["ticks"][:200]  # stops at 2000s instead of 2580s
    (trunc_dir / "runs" / f"{sp0['run_id']}.json").write_text(json.dumps(bad_ckpt), encoding="utf-8")
    with pytest.raises(RuntimeError, match="ASSEMBLY_GATE_FAILED"):
        assemble_full_dataset(out_dir=trunc_dir, expected_os="Linux", require_complete=True)

    # 5. Clean homogeneous 90/90 Linux accepted & checksummed
    good_dir = _populate_90_runs(tmp_path / "good")
    rep = assemble_full_dataset(out_dir=good_dir, expected_os="Linux", require_complete=True)
    assert rep["acceptance_passed"] is True
    assert rep["completed_valid_runs"] == 90
    assert all(rep["gate_checks"].values())
    assert rep["validation_report"]["runs_per_split"] == {"train": 34, "val": 20, "test": 36}
    assert (good_dir / "ahjinflow_dataset.jsonl").exists()
    assert (good_dir / "s7_acceptance_report.json").exists()

    sums_text = (good_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").strip().splitlines()
    assert len(sums_text) == 2
    for line in sums_text:
        expected_hex, fname = line.split("  ")
        actual_hex = hashlib.sha256((good_dir / fname).read_bytes()).hexdigest()
        assert actual_hex == expected_hex


def test_checkpoint_validation_rejects_interrupted_and_wrong_schema():
    sp_clean = build_full_suite_specs()[0]
    valid = _synthetic_checkpoint(sp_clean, os_system="Linux")
    ok, errs = validate_run_checkpoint(valid, sp_clean, expected_os="Linux")
    assert ok and errs == []

    wrong_schema = dict(valid, schema_version="1.0.0")
    ok_s, errs_s = validate_run_checkpoint(wrong_schema, sp_clean, expected_os="Linux")
    assert not ok_s and any("schema_version_mismatch" in e for e in errs_s)

    interrupted = _synthetic_checkpoint(sp_clean, os_system="Linux")
    interrupted["ticks"] = interrupted["ticks"][:120]
    ok_i, errs_i = validate_run_checkpoint(interrupted, sp_clean, expected_os="Linux")
    assert not ok_i and any("incomplete_clean_run" in e for e in errs_i)


def test_live_two_worker_stack_isolation_port_guard_and_concurrent_runs():
    async def _run_concurrent_smoke():
        h0 = S7StackHarness(instance_id=0)
        h1 = S7StackHarness(instance_id=1)
        h_dup = S7StackHarness(instance_id=0)
        assert len({h0.gw_port, h0.ord_port, h0.pay_port, h0.inv_port, h0.proxy_port,
                    h1.gw_port, h1.ord_port, h1.pay_port, h1.inv_port, h1.proxy_port}) == 10

        # Port collision guard catches already-bound instance_id=0 stack
        h0.start_stack()
        try:
            await h0.wait_healthy()
            with pytest.raises(RuntimeError, match="already in use"):
                h_dup.start_stack()
        finally:
            h0.stop_stack()

        # Run two short live telemetry runs concurrently across instance 0 and instance 1
        spec_a = {
            "run_id": "concurrency_smoke_a",
            "split": "train",
            "scenario": "clean",
            "mode": "nominal",
            "seed": 111,
            "duration_sec": 20.0,
            "enable_perturbations": False,
        }
        spec_b = {
            "run_id": "concurrency_smoke_b",
            "split": "val",
            "scenario": "clean",
            "mode": "nominal",
            "seed": 222,
            "duration_sec": 20.0,
            "enable_perturbations": False,
        }
        try:
            res_a, res_b = await asyncio.gather(h0.execute_run(spec_a), h1.execute_run(spec_b))
            assert res_a["schema_version"] == SCHEMA_VERSION
            assert res_b["schema_version"] == SCHEMA_VERSION
            assert res_a["execution_metadata"]["instance_id"] == 0
            assert res_b["execution_metadata"]["instance_id"] == 1
            assert res_a["execution_metadata"]["ports"]["gateway"] == 8080
            assert res_b["execution_metadata"]["ports"]["gateway"] == 8090
            assert res_a["execution_metadata"]["os_system"] == platform.system()
            assert len(res_a["ticks"]) == 2
            assert len(res_b["ticks"]) == 2
        finally:
            h0.stop_stack()
            h1.stop_stack()

    asyncio.run(_run_concurrent_smoke())
