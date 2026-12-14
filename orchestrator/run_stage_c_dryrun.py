"""
AhjinFlow S9-A Phase 6 — Stage C: Authorized Dry-Run Recovery Evidence Runner.

Executes Stage C (Authorized Dry-Run Recovery: proxy validates tickets, simulated executor only)
with ZERO live container restarts and ZERO service mutations:
  - C-1: S7 Linux fault runs through Fast-Path (P1 gateway throttle, P2 payment restart, P3 order restart)
         with real Ed25519 signing, independent proxy verification, and simulated CleanWindow -> NORMAL
  - C-2: S7 Linux fault run through Slow-Path (Watchdog -> FrozenServiceLocalizer RCA -> Signed Operator
         Approval -> Stale-Plan Guard -> Dry-Run Proxy -> 15s+60s Verify -> RESOLVED) + negative abort cases
  - C-3: Live cross-process Uvicorn `platform_core/proxy/main.py` over real TCP HTTP (port 9050,
         AHJIN_INSTANCE_ID=5, AHJIN_PROXY_RESPAWN=0, fail-closed default AHJIN_REQUIRE_FAST_PATH_TICKET)
         backed by harmless ephemeral DryRunResetStubPool on 8131-8133:
         verifies missing/forged/wrong-domain/tampered/wrong-target/wrong-policy/mutated-snapshot/
         skewed/untrusted-clock rejections (0 stub calls, 0 ledger blocks), atomic 16-thread
         concurrent duplicate-nonce race (1x 204, 15x 400), 120s rate limit (429), 3/600s global cap (429),
         and full GENESIS_HASH HMAC AuditLedger chain verification.

Outputs reproducible artifacts to `evidence/s9_stage_c/`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from orchestrator.run_stage_b_shadow import _verify_frozen_s8_parity, _verify_s8_checksums_intact
from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    RecoveryDispatchOutcome,
    SlowPathRecoverySimulator,
    TickObservation,
    detect_harness_execution_mode,
    load_frozen_s8_models,
)
from platform_core.fsm.stage_c_dryrun import (
    DryRunResetStubPool,
    run_stage_c_fast_path_trace,
    run_stage_c_slow_path_trace,
    verify_proxy_events_hmac_chain,
)
from platform_core.ledger.audit import AuditLedger, canonical_json_bytes
from platform_core.ledger.operator_sim import OperatorSimulator
from platform_core.proxy import main as proxy_main


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _spawn_proxy_process(instance_id: int, extra_env: Dict[str, str] | None = None) -> subprocess.Popen:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)
    env["AHJIN_INSTANCE_ID"] = str(instance_id)
    env["AHJIN_PROXY_RESPAWN"] = "0"
    env.pop("AHJIN_REQUIRE_FAST_PATH_TICKET", None)  # Force real fail-closed default "1"
    if extra_env:
        env.update(extra_env)
    cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "platform_core" / "proxy" / "main.py")],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=cflags,
    )
    proxy_port = 9000 + 10 * instance_id
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"http://127.0.0.1:{proxy_port}/healthz", timeout=1.0)
            if r.status_code == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.15)
    proc.kill()
    raise RuntimeError(f"Isolated Stage C proxy failed healthz on port {proxy_port}")


def _stop_proc(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    time.sleep(0.4)


def run_live_proxy_http_security_matrix(instance_id: int = 5) -> Dict[str, Any]:
    """Tests a real spawned proxy process over HTTP loopback against harmless DryRunResetStubPool."""
    offset = 10 * instance_id
    proxy_url = f"http://127.0.0.1:{9000 + offset}"
    stubs = DryRunResetStubPool(
        {
            "order-service": 8081 + offset,
            "payment-service": 8082 + offset,
            "inventory-service": 8083 + offset,
        }
    )
    stubs.start()
    results: Dict[str, Any] = {}
    events_captured: List[Dict[str, Any]] = []

    proc_a = _spawn_proxy_process(instance_id)
    try:
        op_fast = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
        op_slow = OperatorSimulator("op_sec_01", "key_2026_q4")
        snap = {"run_id": "stage_c_http", "state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}

        # 1. Fail-closed rejections before any accepted dispatch (verify stub calls == 0 and events == 0)
        rej = {}
        rej["missing_empty"] = httpx.post(f"{proxy_url}/containers/order-service/restart", json={}, timeout=3.0).status_code
        rej["missing_bare_heuristic"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"fast_path_heuristic": "queue_slope_breach"},
            timeout=3.0,
        ).status_code

        t_bad_sig = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="i1",
            target_service="order-service", fsm_state_snapshot=snap,
        )
        t_bad_sig["signature_hex"] = ("00" if not t_bad_sig["signature_hex"].startswith("00") else "ff") + t_bad_sig["signature_hex"][2:]
        rej["bad_signature"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_bad_sig, "fsm_state_snapshot": snap}, timeout=3.0,
        ).status_code

        t_dom = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="i2",
            target_service="order-service", fsm_state_snapshot=snap,
        )
        t_dom["signature_hex"] = op_fast.private_key.sign(b"BAD_DOM:" + canonical_json_bytes(t_dom["auth_data"])).hex()
        rej["wrong_domain"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_dom, "fsm_state_snapshot": snap}, timeout=3.0,
        ).status_code

        t_tgt = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="memory_slope_breach", incident_id="i3",
            target_service="payment-service", fsm_state_snapshot=snap,
        )
        rej["wrong_target"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_tgt, "fsm_state_snapshot": snap}, timeout=3.0,
        ).status_code

        rej["gateway_forbidden"] = httpx.post(
            f"{proxy_url}/containers/gateway/restart",
            json={"fast_path_heuristic": "bulk_ingress_surge"}, timeout=3.0,
        ).status_code

        t_pol = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="i4",
            target_service="order-service", policy_version="v0", fsm_state_snapshot=snap,
        )
        rej["wrong_policy"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_pol, "fsm_state_snapshot": snap}, timeout=3.0,
        ).status_code

        t_snap = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="i5",
            target_service="order-service", fsm_state_snapshot=snap,
        )
        mod_snap = dict(snap)
        mod_snap["t_rel_sec"] = 999.0
        rej["modified_snapshot"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_snap, "fsm_state_snapshot": mod_snap}, timeout=3.0,
        ).status_code

        t_skew = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="i6",
            target_service="order-service", fsm_state_snapshot=snap,
        )
        rej["skew_gt_1s"] = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_skew, "fsm_state_snapshot": snap, "signer_utc": time.time() + 1.5}, timeout=3.0,
        ).status_code

        ev_after_rejects = httpx.get(f"{proxy_url}/events", timeout=3.0).json()["events"]
        assert stubs.call_count() == 0, f"Stub reset called on rejected tickets: {stubs.call_count()}"
        assert len(ev_after_rejects) == 0, f"Ledger mutated on rejected tickets: {ev_after_rejects}"
        results["rejections"] = rej
        results["stub_calls_after_rejects"] = stubs.call_count()
        results["ledger_events_after_rejects"] = len(ev_after_rejects)

        # 2. Valid fast-path S9-A ticket on order-service -> HTTP 204 (Ledger blocks: seq 1-2, stub count = 1)
        t_ord = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="inc_ord_ok",
            target_service="order-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        r_ord = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_ord, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()},
            timeout=4.0,
        )
        assert r_ord.status_code == 204
        results["valid_order_fast_path_status"] = r_ord.status_code

        # 3. 16 simultaneous TCP HTTP requests sharing identical nonce on payment-service -> exact 1x 204, 15x 400
        t_pay_conc = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="memory_slope_breach", incident_id="inc_pay_conc",
            target_service="payment-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        barrier = threading.Barrier(16)
        payload_conc = {
            "ticket": t_pay_conc,
            "fast_path_heuristic": "memory_slope_breach",
            "fsm_state_snapshot": snap,
            "signer_utc": time.time(),
        }

        def _hit(_: int) -> int:
            barrier.wait()
            return httpx.post(f"{proxy_url}/containers/payment-service/restart", json=payload_conc, timeout=5.0).status_code

        with ThreadPoolExecutor(max_workers=16) as pool:
            conc_statuses = list(pool.map(_hit, range(16)))
        assert conc_statuses.count(204) == 1 and conc_statuses.count(400) == 15
        results["concurrent_16_statuses"] = {204: conc_statuses.count(204), 400: conc_statuses.count(400)}

        # 4. Per-container 120s rate-limit with fresh nonce on order-service -> HTTP 429
        t_ord_rl = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="inc_ord_rl",
            target_service="order-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        r_rl = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_ord_rl, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap},
            timeout=3.0,
        )
        assert r_rl.status_code == 429
        results["per_container_rate_limit_status"] = r_rl.status_code

        # 5. Slow-path operator ticket on inventory-service (#3 of 3/600s global budget -> 204), then 4th triggers global 429
        t_inv = op_slow.sign_approval_plan("sp_inv_ok", "a" * 64, "b" * 64, validity_sec=120.0)
        r_inv = httpx.post(f"{proxy_url}/containers/inventory-service/restart", json={"ticket": t_inv}, timeout=4.0)
        assert r_inv.status_code == 204
        t_inv_cap = op_slow.sign_approval_plan("sp_inv_cap", "c" * 64, "d" * 64, validity_sec=120.0)
        r_cap = httpx.post(f"{proxy_url}/containers/inventory-service/restart", json={"ticket": t_inv_cap}, timeout=3.0)
        assert r_cap.status_code == 429
        results["slow_path_inventory_status"] = r_inv.status_code
        results["global_cap_4th_restart_status"] = r_cap.status_code

        events_captured = httpx.get(f"{proxy_url}/events", timeout=3.0).json()["events"]
        hmac_ok = verify_proxy_events_hmac_chain(events_captured, proxy_main.LEDGER_KEY)
        assert hmac_ok and len(events_captured) == 6
        results["total_stub_calls"] = stubs.call_count()
        results["ledger_events_count"] = len(events_captured)
        results["ledger_hmac_chain_verified"] = hmac_ok
    finally:
        _stop_proc(proc_a)

    # 6. Cross-process untrusted clock sync test (AHJIN_CLOCK_SYNC_TRUSTED=0)
    proc_b = _spawn_proxy_process(instance_id, extra_env={"AHJIN_CLOCK_SYNC_TRUSTED": "0"})
    try:
        t_unsync = op_fast.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="inc_unsync",
            target_service="order-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        r_unsync = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_unsync, "fsm_state_snapshot": snap},
            timeout=3.0,
        )
        assert r_unsync.status_code == 401
        results["cross_process_untrusted_clock_status"] = r_unsync.status_code
        results["final_stub_calls"] = stubs.call_count()
    finally:
        _stop_proc(proc_b)
        stubs.stop()

    results["events_captured"] = events_captured
    return results


def execute_stage_c_evidence(out_dir: Path | None = None, instance_id: int = 5) -> Dict[str, Any]:
    out_path = out_dir or (BASE_DIR / "evidence" / "s9_stage_c")
    out_path.mkdir(parents=True, exist_ok=True)

    # Reset in-process proxy state cleanly for deterministic C-1 / C-2 traces
    orig_last = dict(proxy_main.container_last_restart)
    orig_hist = list(proxy_main.global_restart_history)
    orig_nonces = set(proxy_main.consumed_nonces)
    orig_ledger = proxy_main.ledger
    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    proxy_main.consumed_nonces.clear()
    proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)
    proxy_main.configure_proxy_clock()

    try:
        predictor, localizer = load_frozen_s8_models()
        s8_hashes = _verify_s8_checksums_intact()
        s8_parity = _verify_frozen_s8_parity(predictor)
        client = TestClient(proxy_main.app)

        archive_path = BASE_DIR / "dataset" / "archive" / "runs_linux_90.tar.gz"
        with tarfile.open(archive_path, "r:gz") as tf:
            surge_run = json.load(tf.extractfile("runs/traffic_surge_step_test_01.json"))  # type: ignore[arg-type]
            leak_run = json.load(tf.extractfile("runs/memory_leak_linear_test_01.json"))  # type: ignore[arg-type]
            netdrop_run = json.load(tf.extractfile("runs/network_drop_step_test_01.json"))  # type: ignore[arg-type]
            crash_run = json.load(tf.extractfile("runs/crash_step_test_01.json"))  # type: ignore[arg-type]

        # C-1: Fast-path all three heuristics over unmodified S7 Linux fault traces + authorized proxy dry-run
        c1_p1 = run_stage_c_fast_path_trace(
            run_id="stage_c_p1_surge",
            ticks=surge_run["ticks"],
            scrapes=surge_run["scrapes"],
            predictor=predictor,
            proxy_client=client,
        )
        c1_p2 = run_stage_c_fast_path_trace(
            run_id="stage_c_p2_leak",
            ticks=leak_run["ticks"],
            scrapes=leak_run["scrapes"],
            predictor=predictor,
            proxy_client=client,
        )
        c1_p3 = run_stage_c_fast_path_trace(
            run_id="stage_c_p3_netdrop_order",
            ticks=netdrop_run["ticks"],
            scrapes=netdrop_run["scrapes"],
            predictor=predictor,
            proxy_client=client,
        )

        # C-2: Slow-path watchdog breach from crash_step_test_01 -> RCA -> Approval -> Proxy -> 15s+60s Verify -> RESOLVED
        # Reset per-run rate-limit timers for independent incident run while retaining continuous ledger & nonces
        proxy_main.container_last_restart.clear()
        proxy_main.global_restart_history.clear()
        c2_slow = run_stage_c_slow_path_trace(
            run_id="stage_c_slow_crash",
            ticks=crash_run["ticks"],
            scrapes=crash_run["scrapes"],
            predictor=predictor,
            localizer=localizer,
            proxy_client=client,
            fallback_service="inventory-service",
        )

        assert c1_p1.final_state == FSMState.NORMAL.value and c1_p1.dispatched_count == 1
        assert c1_p2.final_state == FSMState.NORMAL.value and c1_p2.dispatched_count == 1
        assert c1_p3.final_state == FSMState.NORMAL.value and c1_p3.dispatched_count == 1
        assert c2_slow.final_state == FSMState.RESOLVED.value and c2_slow.dispatched_count == 1
        assert proxy_main.ledger.verify_integrity()

        inproc_blocks = len(proxy_main.ledger.blocks)
    finally:
        proxy_main.configure_proxy_clock()
        proxy_main.container_last_restart.clear()
        proxy_main.container_last_restart.update(orig_last)
        proxy_main.global_restart_history.clear()
        proxy_main.global_restart_history.extend(orig_hist)
        proxy_main.consumed_nonces.clear()
        proxy_main.consumed_nonces.update(orig_nonces)
        proxy_main.ledger = orig_ledger

    # C-3: Live cross-process proxy HTTP matrix over TCP loopback against ephemeral dry-run stubs
    c3_live_proxy = run_live_proxy_http_security_matrix(instance_id=instance_id)

    traces_txt_path = out_path / "stage_c_traces.txt"
    trace_sections = []
    for res in (c1_p1, c1_p2, c1_p3, c2_slow):
        trace_sections.append(f"=== {res.run_id} ({res.track}) final={res.final_state} dispatched={res.dispatched_count} ===")
        trace_sections.extend(res.transition_trace)
        for tt in res.ticket_traces:
            trace_sections.append("  TICKET: " + tt.format_summary())
        trace_sections.append("")
    traces_txt_path.write_text("\n".join(trace_sections), encoding="utf-8")

    events_path = out_path / "proxy_ledger_events.json"
    events_path.write_text(json.dumps(c3_live_proxy["events_captured"], indent=2) + "\n", encoding="utf-8")

    summary = {
        "stage": "S9A_PHASE6_STAGE_C_AUTHORIZED_DRY_RUN",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": detect_harness_execution_mode(),
        "live_services_mutated": 0,
        "frozen_s8_verification": {"artifact_sha256": s8_hashes, "parity": s8_parity},
        "c1_fast_path_pipeline": {
            "p1_gateway_surge": {"final_state": c1_p1.final_state, "dispatched": c1_p1.dispatched_count, "target": c1_p1.ticket_traces[0].target_service, "action": c1_p1.ticket_traces[0].action},
            "p2_payment_leak": {"final_state": c1_p2.final_state, "dispatched": c1_p2.dispatched_count, "http_status": c1_p2.ticket_traces[0].http_status, "target": c1_p2.ticket_traces[0].target_service},
            "p3_order_worker_lock": {"final_state": c1_p3.final_state, "dispatched": c1_p3.dispatched_count, "http_status": c1_p3.ticket_traces[0].http_status, "target": c1_p3.ticket_traces[0].target_service},
        },
        "c2_slow_path_pipeline": {
            "final_state": c2_slow.final_state,
            "dispatched": c2_slow.dispatched_count,
            "inproc_ledger_blocks_total": inproc_blocks,
        },
        "c3_live_proxy_http_security": {k: v for k, v in c3_live_proxy.items() if k != "events_captured"},
    }
    summary_path = out_path / "stage_c_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    tracked = [traces_txt_path, events_path, summary_path]
    sha_lines = []
    files_meta = {}
    for fp in tracked:
        dig = _sha256_file(fp)
        sha_lines.append(f"{dig}  {fp.name}")
        files_meta[fp.name] = {"sha256": dig, "bytes": fp.stat().st_size}

    (out_path / "SHA256SUMS.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    (out_path / "manifest.json").write_text(
        json.dumps(
            {
                "stage": "S9A_PHASE6_STAGE_C_AUTHORIZED_DRY_RUN",
                "generated_utc": summary["generated_utc"],
                "execution_mode": summary["execution_mode"],
                "files": files_meta,
                "frozen_s8_sha256": s8_hashes,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    return summary


if __name__ == "__main__":
    res = execute_stage_c_evidence(instance_id=5)
    print(json.dumps(res, indent=2))
