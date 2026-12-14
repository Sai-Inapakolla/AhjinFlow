"""S9-A Phase 6 — Stage C: Authorized Dry-Run Recovery Integration Tests.

Verifies the connected Stage C pipeline (S7 Telemetry Adapter -> Frozen S8 -> DualTrackFSM ->
Ed25519 Ticket Signer -> Real Proxy Verification -> AuditLedger -> Dry-Run Executor) with zero
live container restarts and zero live service mutations:
  - C-1: Unmodified S7 Linux fault runs triggering Priority 1 (gateway), Priority 2 (payment-service),
         and Priority 3 (order-service) through proxy & dry-run verification -> NORMAL
  - C-2: Slow-path Watchdog breach -> FrozenServiceLocalizer RCA -> Signed Operator Approval ->
         Dry-Run Proxy -> 15s + 60s CleanWindow Verify -> RESOLVED
  - C-3: Live cross-process Uvicorn proxy HTTP matrix (missing/forged/wrong-domain/tampered/wrong-target/
         wrong-policy/modified-snapshot/skew>1s/untrusted clock rejections, 16-thread atomic duplicate-nonce
         concurrency, 120s rate limit, 3/600s global cap, and HMAC AuditLedger chain verification)
  - Generated Stage C evidence & SHA256SUMS integrity verification
"""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from orchestrator.run_stage_c_dryrun import run_live_proxy_http_security_matrix
from platform_core.fsm import FSMState, load_frozen_s8_models
from platform_core.fsm.stage_c_dryrun import (
    run_stage_c_fast_path_trace,
    run_stage_c_slow_path_trace,
)
from platform_core.ledger.audit import AuditLedger
from platform_core.proxy import main as proxy_main

BASE_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture
def isolated_proxy_c():
    orig_last = dict(proxy_main.container_last_restart)
    orig_hist = list(proxy_main.global_restart_history)
    orig_nonces = set(proxy_main.consumed_nonces)
    orig_ledger = proxy_main.ledger
    orig_req = os.environ.get("AHJIN_REQUIRE_FAST_PATH_TICKET")

    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    proxy_main.consumed_nonces.clear()
    proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)
    os.environ.pop("AHJIN_REQUIRE_FAST_PATH_TICKET", None)
    proxy_main.configure_proxy_clock()

    yield TestClient(proxy_main.app)

    proxy_main.configure_proxy_clock()
    proxy_main.container_last_restart.clear()
    proxy_main.container_last_restart.update(orig_last)
    proxy_main.global_restart_history.clear()
    proxy_main.global_restart_history.extend(orig_hist)
    proxy_main.consumed_nonces.clear()
    proxy_main.consumed_nonces.update(orig_nonces)
    proxy_main.ledger = orig_ledger
    if orig_req is not None:
        os.environ["AHJIN_REQUIRE_FAST_PATH_TICKET"] = orig_req


def test_stage_c_s7_fault_fast_path_and_slow_path_dry_run_pipeline(isolated_proxy_c) -> None:
    """Runs unmodified Linux S7 fault traces end-to-end through real proxy verification in dry-run."""
    predictor, localizer = load_frozen_s8_models()
    archive_path = BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz"
    with tarfile.open(archive_path, "r:gz") as tf:
        surge_run = json.load(tf.extractfile("runs/traffic_surge_step_test_01.json"))  # type: ignore[arg-type]
        leak_run = json.load(tf.extractfile("runs/memory_leak_linear_test_01.json"))  # type: ignore[arg-type]
        netdrop_run = json.load(tf.extractfile("runs/network_drop_step_test_01.json"))  # type: ignore[arg-type]
        crash_run = json.load(tf.extractfile("runs/crash_step_test_01.json"))  # type: ignore[arg-type]

    # C-1 P1, P2, P3
    c1 = run_stage_c_fast_path_trace(
        run_id="tc_p1", ticks=surge_run["ticks"], scrapes=surge_run["scrapes"], predictor=predictor, proxy_client=isolated_proxy_c
    )
    c2 = run_stage_c_fast_path_trace(
        run_id="tc_p2", ticks=leak_run["ticks"], scrapes=leak_run["scrapes"], predictor=predictor, proxy_client=isolated_proxy_c
    )
    c3 = run_stage_c_fast_path_trace(
        run_id="tc_p3", ticks=netdrop_run["ticks"], scrapes=netdrop_run["scrapes"], predictor=predictor, proxy_client=isolated_proxy_c
    )
    assert c1.final_state == FSMState.NORMAL.value and c1.dispatched_count == 1
    assert c2.final_state == FSMState.NORMAL.value and c2.dispatched_count == 1
    assert c3.final_state == FSMState.NORMAL.value and c3.dispatched_count == 1

    # C-2 Slow-path on independent rate-limit window
    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    c_slow = run_stage_c_slow_path_trace(
        run_id="tc_slow", ticks=crash_run["ticks"], scrapes=crash_run["scrapes"],
        predictor=predictor, localizer=localizer, proxy_client=isolated_proxy_c,
    )
    assert c_slow.final_state == FSMState.RESOLVED.value and c_slow.dispatched_count == 1
    assert len(proxy_main.ledger.blocks) == 6  # P2, P3, Slow = 3 restarts -> 6 blocks
    assert proxy_main.ledger.verify_integrity()


def test_stage_c_live_cross_process_proxy_http_security_and_concurrency() -> None:
    """Spawns isolated Uvicorn proxy on instance_id=6 over TCP HTTP with harmless dry-run stubs."""
    res = run_live_proxy_http_security_matrix(instance_id=6)
    assert res["rejections"] == {
        "missing_empty": 401,
        "missing_bare_heuristic": 401,
        "bad_signature": 401,
        "wrong_domain": 401,
        "wrong_target": 403,
        "gateway_forbidden": 403,
        "wrong_policy": 401,
        "modified_snapshot": 401,
        "skew_gt_1s": 401,
    }
    assert res["stub_calls_after_rejects"] == 0
    assert res["ledger_events_after_rejects"] == 0
    assert res["valid_order_fast_path_status"] == 204
    assert res["concurrent_16_statuses"] == {204: 1, 400: 15}
    assert res["per_container_rate_limit_status"] == 429
    assert res["slow_path_inventory_status"] == 204
    assert res["global_cap_4th_restart_status"] == 429
    assert res["total_stub_calls"] == 3
    assert res["ledger_events_count"] == 6
    assert res["ledger_hmac_chain_verified"] is True
    assert res["cross_process_untrusted_clock_status"] == 401
    assert res["final_stub_calls"] == 3


def test_stage_c_evidence_manifest_checksums_intact() -> None:
    """Generated evidence/s9_stage_c artifacts match SHA256SUMS.txt and confirm 0 live service mutations."""
    stage_c_dir = BASE_DIR / "evidence" / "s9_stage_c"
    sums_file = stage_c_dir / "SHA256SUMS.txt"
    summary_file = stage_c_dir / "stage_c_summary.json"
    assert sums_file.exists() and summary_file.exists()

    for line in sums_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hex, rel_name = line.strip().split()
        target = stage_c_dir / rel_name
        assert hashlib.sha256(target.read_bytes()).hexdigest() == expected_hex

    summary = json.loads(summary_file.read_text(encoding="utf-8"))
    assert summary["live_services_mutated"] == 0
    assert summary["frozen_s8_verification"]["parity"]["max_abs_diff"] < 1e-9
    assert summary["c3_live_proxy_http_security"]["ledger_hmac_chain_verified"] is True
