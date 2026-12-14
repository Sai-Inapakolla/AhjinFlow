"""S9-A Phase 6 — Stage D Preflight Safety Hardening Tests (Zero Live Service Execution).

Covers all 10 Stage D preflight requirements:
  1. Enforce instance_id >= 5 before harness startup (no silent fallback to 0)
  2. Enforce exactly 1 proxy process (rejects 0 or >= 2 proxies and wrong /healthz)
  3. Verify all recovery destination URLs strictly against isolated ports
  4. Explicitly reject default ports (8080-8083, 9000), non-loopback hosts, & alternate paths
  5. Test missing, malformed, and disabled proxy isolation configurations at process startup
  6. Positive proof accepted requests hit ONLY corresponding isolated stubs (127.0.0.1:8141-8143)
     and touch 0 default S7 ports
  7. Multi-layer kill switch tested before dispatch AND mid-sequence (both FSM gate & live proxy 503)
  8. Guaranteed teardown & port cleanliness across success, failure, timeout, and kill switch
  9. Timeout floor (>= 300s), mutation caps, mandatory non-ML gate, and Windows-native taxonomy
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from functools import partial
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from orchestrator.run_stage_c_dryrun import _spawn_proxy_process, _stop_proc
from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    StageDPreflightError,
    assert_default_and_isolated_ports_free,
    assert_isolated_instance_id,
    enforce_single_proxy_process,
    find_listening_ports,
    isolated_port_map,
    noop_stage_d_stop,
    validate_recovery_destinations,
)
from platform_core.fsm.stage_c_dryrun import DryRunResetStubPool
from platform_core.ledger.operator_sim import OperatorSimulator
from platform_core.proxy import main as proxy_main
from stage_d_stop_test_helpers import (
    raise_stop_runtime_error as _raise_stop_runtime_error,
    record_stop_marker as _record_stop_marker,
    rogue_post_timeout_stop_fn as _rogue_post_timeout_stop_fn,
)

BASE_DIR = Path(__file__).resolve().parents[1]


def test_preflight_instance_id_ports_and_destination_allowlist() -> None:
    """Enforces instance_id >= 5, verifies isolated ports, and rejects default/non-loopback/alternate URLs."""
    for bad_id in (None, False, True, "5", -1, 0, 4, 92):
        with pytest.raises(StageDPreflightError):
            assert_isolated_instance_id(bad_id)

    assert assert_isolated_instance_id(5) == 5
    ports_5 = isolated_port_map(5)
    assert ports_5 == {
        "gateway": 8130,
        "order-service": 8131,
        "payment-service": 8132,
        "inventory-service": 8133,
        "docker-proxy": 9050,
    }
    def_p, iso_p = assert_default_and_isolated_ports_free(5)
    assert find_listening_ports(def_p + iso_p) == []

    # Valid isolated destinations pass
    valid_dests = {
        "gateway": "http://127.0.0.1:8130/admin/rate_limit",
        "order-service": "http://127.0.0.1:8131/admin/reset",
        "payment-service": "http://127.0.0.1:8132/admin/reset",
    }
    assert validate_recovery_destinations(valid_dests, instance_id=5) == valid_dests

    # Invalid destinations fail closed
    bad_cases = [
        {"order-service": "http://127.0.0.1:8081/admin/reset"},          # default port
        {"payment-service": "http://127.0.0.1:8142/admin/reset"},        # wrong instance offset
        {"order-service": "http://0.0.0.0:8131/admin/reset"},            # non-loopback host
        {"order-service": "http://192.168.1.10:8131/admin/reset"},       # remote IP
        {"order-service": "https://127.0.0.1:8131/admin/reset"},         # disallowed scheme
        {"order-service": "http://127.0.0.1:8131/admin/shutdown"},       # alternate bypass path
        {"gateway": "http://127.0.0.1:8130/admin/reset"},                # wrong path on gateway
        {"docker-proxy": "http://127.0.0.1:9050/events"},                # disallowed service key
    ]
    for bad_map in bad_cases:
        with pytest.raises(StageDPreflightError):
            validate_recovery_destinations(bad_map, instance_id=5)

    with pytest.raises(StageDPreflightError):
        validate_recovery_destinations({}, instance_id=5)


def test_proxy_rejects_missing_malformed_and_disabled_isolation_config() -> None:
    """Proxy refuses to start (non-zero exit, 0 open ports) if AHJIN_REQUIRE_ISOLATED_INSTANCE=1 is misconfigured."""
    proxy_script = str(BASE_DIR / "platform_core" / "proxy" / "main.py")
    for raw_id in (None, "", "abc", "0", "4", "99"):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(BASE_DIR)
        env["AHJIN_REQUIRE_ISOLATED_INSTANCE"] = "1"
        env["AHJIN_MIN_INSTANCE_ID"] = "5"
        if raw_id is None:
            env.pop("AHJIN_INSTANCE_ID", None)
        else:
            env["AHJIN_INSTANCE_ID"] = raw_id
        res = subprocess.run(
            [sys.executable, proxy_script],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res.returncode != 0, f"Proxy unexpectedly started with AHJIN_INSTANCE_ID={raw_id!r}"

    # Verify validate_proxy_isolation_config also rejects default ports directly
    with pytest.raises(ValueError):
        proxy_main.validate_proxy_isolation_config(
            instance_id=5,
            min_instance_id=5,
            ports={"order-service": 8081, "payment-service": 8132, "inventory-service": 8133},
        )


def test_single_proxy_enforcement_positive_stub_routing_and_proxy_kill_switch(tmp_path: Path) -> None:
    """
    Spawns isolated proxy instance_id=6 with DryRunResetStubPool (8141-8143):
      - Verifies count==1 proxy process enforcement (rejects 0 or 2 mocks)
      - Verifies positive 1-to-1 stub routing ONLY to 8141/8142 and 0 default port touches
      - Verifies sentinel kill switch blocks in-flight HTTP request at proxy with HTTP 503
    """
    sentinel = tmp_path / "stage_d_kill.flag"
    stubs = DryRunResetStubPool(
        {"order-service": 8141, "payment-service": 8142, "inventory-service": 8143}
    )
    stubs.start()

    # Negative check: 0 running proxies fails enforce_single_proxy_process
    with pytest.raises(StageDPreflightError):
        enforce_single_proxy_process(instance_id=6)

    proc = _spawn_proxy_process(
        6,
        extra_env={
            "AHJIN_REQUIRE_ISOLATED_INSTANCE": "1",
            "AHJIN_MIN_INSTANCE_ID": "5",
            "AHJIN_KILL_SWITCH_FILE": str(sentinel),
        },
    )
    try:
        proxy_url = "http://127.0.0.1:9060"
        info = enforce_single_proxy_process(
            instance_id=6,
            expected_pid=proc.pid,
            proxy_url=proxy_url,
            min_instance_id=5,
        )
        assert info["proxy_count"] == 1
        assert info["healthz"]["instance"] == 6
        assert info["healthz"]["service_ports"] == {
            "order-service": 8141,
            "payment-service": 8142,
            "inventory-service": 8143,
        }

        # Negative check: >= 2 proxy processes fails cleanly
        fake_two = [{"pid": 1, "instance_id": 6}, {"pid": 2, "instance_id": 6}]
        with patch("platform_core.fsm.stage_d_preflight.count_running_proxy_processes", return_value=fake_two):
            with pytest.raises(StageDPreflightError):
                enforce_single_proxy_process(instance_id=6)

        # Positive stub routing check: accepted order & payment tickets reach ONLY 8141 and 8142
        op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
        snap = {"state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}
        t_ord = op.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="d_ord",
            target_service="order-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        r_ord = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_ord, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()},
            timeout=4.0,
        )
        assert r_ord.status_code == 204

        t_pay = op.sign_s9a_ticket(
            action="RESTART_CONTAINER", heuristic="memory_slope_breach", incident_id="d_pay",
            target_service="payment-service", fsm_state_snapshot=snap, validity_sec=30.0,
        )
        r_pay = httpx.post(
            f"{proxy_url}/containers/payment-service/restart",
            json={"ticket": t_pay, "fast_path_heuristic": "memory_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()},
            timeout=4.0,
        )
        assert r_pay.status_code == 204

        calls = stubs.reset_calls()
        assert [(c["service"], c["path"]) for c in calls] == [
            ("order-service", "/admin/reset"),
            ("payment-service", "/admin/reset"),
        ]
        # Default S7 ports remain closed / untouched
        assert find_listening_ports([8080, 8081, 8082, 8083, 9000]) == []

        # Activate sentinel kill switch mid-sequence -> proxy rejects inventory-service immediately with 503
        sentinel.write_text("operator_emergency_stop\n", encoding="utf-8")
        t_inv = OperatorSimulator("op_sec_01", "key_2026_q4").sign_approval_plan("p_halt", "a" * 64, "b" * 64)
        r_halt = httpx.post(
            f"{proxy_url}/containers/inventory-service/restart",
            json={"ticket": t_inv},
            timeout=3.0,
        )
        assert r_halt.status_code == 503
        assert "Kill switch" in r_halt.json()["detail"]
        assert len(stubs.reset_calls()) == 2  # unchanged after kill switch
    finally:
        _stop_proc(proc)
        stubs.stop()

    assert find_listening_ports([8140, 8141, 8142, 8143, 9060, 8080, 8081, 8082, 8083, 9000]) == []


def test_execution_guard_caps_domain_gate_kill_switch_and_guaranteed_teardown(tmp_path: Path) -> None:
    """Tests pre-dispatch & mid-flight kill switch, timeout floor, caps, and teardown across all 4 exit paths."""
    # Reject shortened verification budget < 300s
    with pytest.raises(StageDPreflightError):
        StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=180.0).validate()

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0, max_restarts=2, max_throttles=1)
    now_clock = [100.0]

    # 1. Pre-dispatch kill switch
    ks1 = StageDKillSwitch(sentinel_path=tmp_path / "ks1.flag")
    ks1.trigger("pre_dispatch_halt")
    fsm1 = DualTrackFSM(run_id="d_pre_ks", monotonic_fn=lambda: now_clock[0])
    g1 = StageDExecutionGuard(plan=plan, kill_switch=ks1, monotonic_fn=lambda: now_clock[0])
    ok, reason = g1.check_or_halt(
        fsm1, action="RESTART_CONTAINER", target_service="payment-service",
        has_deterministic_gate=True, has_valid_signature=True,
    )
    assert ok is False and "pre_dispatch_halt" in reason
    assert fsm1.state == FSMState.ESCALATED_MANUAL
    assert g1.halted is True

    # 2. Mid-sequence kill switch (action 1 succeeds, then sentinel triggered before action 2 -> blocks permanently)
    ks2 = StageDKillSwitch(sentinel_path=tmp_path / "ks2.flag")
    fsm2 = DualTrackFSM(run_id="d_mid_ks", monotonic_fn=lambda: now_clock[0])
    g2 = StageDExecutionGuard(plan=plan, kill_switch=ks2, monotonic_fn=lambda: now_clock[0])
    stopped = {"calls": 0}

    def mid_flight_seq():
        ok_a, _ = g2.check_or_halt(
            fsm2, action="THROTTLE_ENDPOINT", target_service="gateway",
            has_deterministic_gate=True, has_valid_signature=True,
        )
        assert ok_a is True
        ks2.trigger("mid_flight_abort")
        ok_b, r_b = g2.check_or_halt(
            fsm2, action="RESTART_CONTAINER", target_service="payment-service",
            has_deterministic_gate=True, has_valid_signature=True,
        )
        assert ok_b is False and "mid_flight_abort" in r_b
        # Even clearing cannot un-latch once halted in same execution
        ks2.clear()
        ok_c, _ = g2.check_or_halt(
            fsm2, action="RESTART_CONTAINER", target_service="order-service",
            has_deterministic_gate=True, has_valid_signature=True,
        )
        assert ok_c is False
        return "halted_cleanly"

    res, exc, teardown = g2.run_with_guaranteed_teardown(
        body_fn=mid_flight_seq,
        stop_fn=lambda: stopped.__setitem__("calls", stopped["calls"] + 1),
    )
    assert res == "halted_cleanly" and exc is None
    assert stopped["calls"] == 1 and teardown["ports_clean"] is True
    assert fsm2.state == FSMState.ESCALATED_MANUAL

    # 3. Missing deterministic gate (e.g. Windows ML P=1.0 without heuristic) must NEVER authorize
    ks3 = StageDKillSwitch()
    fsm3 = DualTrackFSM(run_id="d_no_heur", monotonic_fn=lambda: now_clock[0])
    g3 = StageDExecutionGuard(plan=plan, kill_switch=ks3, monotonic_fn=lambda: now_clock[0])
    ok3, r3 = g3.check_or_halt(
        fsm3, action="RESTART_CONTAINER", target_service="payment-service",
        has_deterministic_gate=False, has_valid_signature=True,
    )
    assert ok3 is False and "deterministic" in r3 and fsm3.state == FSMState.ESCALATED_MANUAL

    # 4. Teardown runs on failure exception AND timeout exceedance
    ks4 = StageDKillSwitch()
    fsm4 = DualTrackFSM(run_id="d_timeout_exc", monotonic_fn=lambda: now_clock[0])
    g4 = StageDExecutionGuard(plan=plan, kill_switch=ks4, monotonic_fn=lambda: now_clock[0])
    now_clock[0] += 400.0
    ok4, r4 = g4.check_or_halt(
        fsm4, action="RESTART_CONTAINER", target_service="order-service",
        has_deterministic_gate=True, has_valid_signature=True,
    )
    assert ok4 is False and "timeout" in r4

    stops = {"n": 0}
    def boom():
        raise RuntimeError("injected_fault")

    _, caught, td_fail = g4.run_with_guaranteed_teardown(
        body_fn=boom, stop_fn=lambda: stops.__setitem__("n", stops["n"] + 1)
    )
    assert isinstance(caught, RuntimeError) and stops["n"] == 1 and td_fail["ports_clean"] is True


def _snapshot_and_reset_gateway_state():
    """Saves and resets all module-level gateway state for hermetic tests."""
    import asyncio
    from services.gateway import main as gw_main
    from platform_core.ledger.audit import AuditLedger

    snap = {
        "state": dict(gw_main.THROTTLE_STATE),
        "limiter": gw_main.LIMITER_ENABLED,
        "ledger": gw_main.gateway_ledger,
        "success_count": gw_main._THROTTLE_SUCCESS_COUNT,
        "in_flight": gw_main._THROTTLE_IN_FLIGHT,
        "counters": dict(gw_main._THROTTLE_AUDIT_COUNTERS),
        "attempts": list(gw_main._THROTTLE_ATTEMPT_LOG),
        "bucket_cap": gw_main.BULK_BUCKET.capacity,
        "bucket_rate": gw_main.BULK_BUCKET.refill_rate,
        "bucket_tokens": gw_main.BULK_BUCKET.tokens,
        "bucket_ver": gw_main.BULK_BUCKET.version,
        "bucket_cver": gw_main.BULK_BUCKET.config_version,
        "rps_gauge": gw_main.THROTTLE_RPS_LIMIT._value.get(),
        "env": {
            k: os.environ.get(k)
            for k in (
                "AHJIN_STAGE_D_KILL",
                "AHJIN_KILL_SWITCH_FILE",
                "AHJIN_STAGE_D_MODE",
                "AHJIN_REQUIRE_ISOLATED_INSTANCE",
                "AHJIN_REQUIRE_SIGNED_THROTTLE",
                "AHJIN_GATEWAY_MAX_THROTTLES",
                "AHJIN_ADMIN_TOKEN",
            )
        },
    }
    gw_main.THROTTLE_STATE.update({"active": False, "max_rps": 0.0, "expires_at": 0.0, "client_id": "bulk_worker"})
    gw_main.LIMITER_ENABLED = True
    gw_main.gateway_ledger = AuditLedger(key=gw_main.GATEWAY_LEDGER_KEY)
    gw_main._throttle_nonces.clear()
    gw_main._THROTTLE_SUCCESS_COUNT = 0
    gw_main._THROTTLE_IN_FLIGHT = 0
    gw_main._THROTTLE_AUDIT_COUNTERS.update(
        {"attempted": 0, "dispatched": 0, "successful": 0, "failed": 0, "rejected": 0}
    )
    gw_main._THROTTLE_ATTEMPT_LOG.clear()
    gw_main._throttle_clock_guard.reset_anchor()
    gw_main.BULK_BUCKET.capacity = 100.0
    gw_main.BULK_BUCKET.refill_rate = 100.0
    gw_main.BULK_BUCKET.tokens = 100.0
    gw_main.BULK_BUCKET.version = 0
    gw_main.BULK_BUCKET.config_version = 0
    gw_main.BULK_BUCKET.lock = asyncio.Lock()
    gw_main.BULK_BUCKET._tx_lock = asyncio.Lock()
    gw_main.THROTTLE_RPS_LIMIT.set(0.0)
    return gw_main, snap


def _restore_gateway_state(gw_main, snap) -> None:
    import asyncio

    gw_main.THROTTLE_STATE.clear()
    gw_main.THROTTLE_STATE.update(snap["state"])
    gw_main.LIMITER_ENABLED = snap["limiter"]
    gw_main.gateway_ledger = snap["ledger"]
    gw_main._throttle_nonces.clear()
    gw_main._THROTTLE_SUCCESS_COUNT = snap["success_count"]
    gw_main._THROTTLE_IN_FLIGHT = snap["in_flight"]
    gw_main._THROTTLE_AUDIT_COUNTERS.clear()
    gw_main._THROTTLE_AUDIT_COUNTERS.update(snap["counters"])
    gw_main._THROTTLE_ATTEMPT_LOG.clear()
    gw_main._THROTTLE_ATTEMPT_LOG.extend(snap["attempts"])
    gw_main._throttle_clock_guard.reset_anchor()
    gw_main.BULK_BUCKET.capacity = snap["bucket_cap"]
    gw_main.BULK_BUCKET.refill_rate = snap["bucket_rate"]
    gw_main.BULK_BUCKET.tokens = snap["bucket_tokens"]
    gw_main.BULK_BUCKET.version = snap["bucket_ver"]
    gw_main.BULK_BUCKET.config_version = snap["bucket_cver"]
    gw_main.BULK_BUCKET.lock = asyncio.Lock()
    gw_main.BULK_BUCKET._tx_lock = asyncio.Lock()
    gw_main.THROTTLE_RPS_LIMIT.set(snap["rps_gauge"])
    for k, v in snap["env"].items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def test_gateway_kill_switch_signed_throttle_limiter_disable_and_cap(tmp_path: Path) -> None:
    """Tests gateway /admin/rate_limit & /admin/limiter under env/sentinel kill switch, Stage D auth, and 1-throttle cap."""
    from fastapi.testclient import TestClient

    gw_main, snap = _snapshot_and_reset_gateway_state()
    sentinel = tmp_path / "gw_kill.flag"
    client = TestClient(gw_main.app)
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint_throttle(idx: int):
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"gw_thr_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
            validity_sec=30.0,
        )

    try:
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
        os.environ["AHJIN_KILL_SWITCH_FILE"] = str(sentinel)
        os.environ.pop("AHJIN_ADMIN_TOKEN", None)

        # 1. /admin/limiter is blocked (403) in Stage D mode
        assert client.post("/admin/limiter?enabled=false").status_code == 403
        assert gw_main.LIMITER_ENABLED is True

        # 2. Unsigned /admin/rate_limit rejected (401) in Stage D mode without mutating state
        r_unsig = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0")
        assert r_unsig.status_code == 401
        assert gw_main.THROTTLE_STATE["active"] is False

        # 3. Env kill switch blocks /admin/rate_limit (503) & /admin/limiter (503) with 0 ledger entries
        os.environ["AHJIN_STAGE_D_KILL"] = "1"
        t0 = _mint_throttle(0)
        assert client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t0}).status_code == 503
        assert client.post("/admin/limiter?enabled=false").status_code == 503
        assert gw_main.THROTTLE_STATE["active"] is False
        assert len(gw_main.gateway_ledger.blocks) == 0
        os.environ.pop("AHJIN_STAGE_D_KILL", None)

        # 4. Sentinel kill switch blocks /admin/rate_limit (503) with 0 mutation or ledger entries
        sentinel.write_text("halt_gateway\n", encoding="utf-8")
        assert client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t0}).status_code == 503
        assert gw_main.THROTTLE_STATE["active"] is False
        assert len(gw_main.gateway_ledger.blocks) == 0
        sentinel.unlink()

        # 5. First signed throttle succeeds (200), replay fails (400), second fresh ticket fails cap (429)
        t1 = _mint_throttle(1)
        r_ok = client.post(
            "/admin/rate_limit?client=bulk_worker&rps=5.0",
            json={"ticket": t1},
            headers={"X-Ahjin-Signer-UTC": str(time.time())},
        )
        assert r_ok.status_code == 200
        assert gw_main.THROTTLE_STATE["active"] is True
        assert gw_main.THROTTLE_STATE["max_rps"] == 5.0
        assert gw_main.BULK_BUCKET.refill_rate == 5.0
        assert gw_main.BULK_BUCKET.capacity == 5.0
        tokens_after_first = gw_main.BULK_BUCKET.tokens
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT",
        ]

        # Same ticket replay -> 400
        assert client.post("/admin/rate_limit?client=bulk_worker&rps=7.0", json={"ticket": t1}).status_code == 400
        # 2nd valid ticket exceeds max_throttles=1 -> 429, no state/bucket/ledger mutation
        t2 = _mint_throttle(2)
        r_cap = client.post("/admin/rate_limit?client=bulk_worker&rps=8.0", json={"ticket": t2})
        assert r_cap.status_code == 429
        assert gw_main.THROTTLE_STATE["max_rps"] == 5.0
        assert gw_main.BULK_BUCKET.refill_rate == 5.0
        assert gw_main.BULK_BUCKET.capacity == 5.0
        assert gw_main.BULK_BUCKET.tokens == tokens_after_first
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT",
        ]
        audit_summary = client.get("/admin/audit").json()["summary"]
        assert audit_summary["dispatched"] == 1
        assert audit_summary["successful"] == 1
        assert audit_summary["failed"] == 0
        assert audit_summary["rejected"] >= 2
    finally:
        _restore_gateway_state(gw_main, snap)


def test_runtime_action_caps_on_guard_and_proxy_max_restarts_two() -> None:
    """Verifies exact runtime cap counts: 1st throttle OK / 2nd rejected; 1st & 2nd restart OK / 3rd rejected (429)."""
    # A. StageDExecutionGuard runtime dispatch caps
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0, max_restarts=2, max_throttles=1)
    guard_t = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    fsm_t = DualTrackFSM(run_id="cap_throttle")
    assert guard_t.check_or_halt(fsm_t, action="THROTTLE_ENDPOINT", target_service="gateway", has_deterministic_gate=True, has_valid_signature=True) == (True, "ok")
    ok2, r2 = guard_t.check_or_halt(fsm_t, action="THROTTLE_ENDPOINT", target_service="gateway", has_deterministic_gate=True, has_valid_signature=True)
    assert ok2 is False and "throttle_cap_exceeded" in r2 and fsm_t.state == FSMState.ESCALATED_MANUAL

    guard_r = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    fsm_r = DualTrackFSM(run_id="cap_restart")
    assert guard_r.check_or_halt(fsm_r, action="RESTART_CONTAINER", target_service="order-service", has_deterministic_gate=True, has_valid_signature=True) == (True, "ok")
    assert guard_r.check_or_halt(fsm_r, action="RESTART_CONTAINER", target_service="payment-service", has_deterministic_gate=True, has_valid_signature=True) == (True, "ok")
    ok3, r3 = guard_r.check_or_halt(fsm_r, action="RESTART_CONTAINER", target_service="order-service", has_deterministic_gate=True, has_valid_signature=True)
    assert ok3 is False and "restart_cap_exceeded" in r3 and fsm_r.state == FSMState.ESCALATED_MANUAL

    # B. Proxy AHJIN_PROXY_MAX_RESTARTS validation & S6=3 preservation vs Stage D=2 enforcement
    orig_max = os.environ.get("AHJIN_PROXY_MAX_RESTARTS")
    orig_sd = os.environ.get("AHJIN_STAGE_D_MODE")
    try:
        os.environ.pop("AHJIN_PROXY_MAX_RESTARTS", None)
        os.environ.pop("AHJIN_STAGE_D_MODE", None)
        assert proxy_main.resolve_proxy_max_restarts() == 3  # S6 default preserved

        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        assert proxy_main.resolve_proxy_max_restarts() == 2  # Stage D defaults to 2
        for bad in ("", "abc", "0", "-1", "3", "4"):
            os.environ["AHJIN_PROXY_MAX_RESTARTS"] = bad
            with pytest.raises(ValueError):
                proxy_main.resolve_proxy_max_restarts()
    finally:
        if orig_max is None:
            os.environ.pop("AHJIN_PROXY_MAX_RESTARTS", None)
        else:
            os.environ["AHJIN_PROXY_MAX_RESTARTS"] = orig_max
        if orig_sd is None:
            os.environ.pop("AHJIN_STAGE_D_MODE", None)
        else:
            os.environ["AHJIN_STAGE_D_MODE"] = orig_sd

    # C. Live cross-process proxy enforces max_restarts=2 (1st 204, 2nd 204, 3rd 429 + 0 extra stub/ledger)
    stubs = DryRunResetStubPool({"order-service": 8141, "payment-service": 8142, "inventory-service": 8143})
    stubs.start()
    proc = _spawn_proxy_process(
        6,
        extra_env={
            "AHJIN_REQUIRE_ISOLATED_INSTANCE": "1",
            "AHJIN_MIN_INSTANCE_ID": "5",
            "AHJIN_STAGE_D_MODE": "1",
            "AHJIN_PROXY_MAX_RESTARTS": "2",
        },
    )
    try:
        proxy_url = "http://127.0.0.1:9060"
        op_f = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
        op_s = OperatorSimulator("op_sec_01", "key_2026_q4")
        snap = {"state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}

        t1 = op_f.sign_s9a_ticket(action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="c1", target_service="order-service", fsm_state_snapshot=snap)
        assert httpx.post(f"{proxy_url}/containers/order-service/restart", json={"ticket": t1, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()}, timeout=4.0).status_code == 204

        t2 = op_f.sign_s9a_ticket(action="RESTART_CONTAINER", heuristic="memory_slope_breach", incident_id="c2", target_service="payment-service", fsm_state_snapshot=snap)
        assert httpx.post(f"{proxy_url}/containers/payment-service/restart", json={"ticket": t2, "fast_path_heuristic": "memory_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()}, timeout=4.0).status_code == 204

        # 3rd restart must return 429, stub count remains 2, ledger events remain 4 (2 pairs)
        t3 = op_s.sign_approval_plan("sp_3rd", "a" * 64, "b" * 64)
        r3_http = httpx.post(f"{proxy_url}/containers/inventory-service/restart", json={"ticket": t3}, timeout=3.0)
        assert r3_http.status_code == 429
        assert len(stubs.reset_calls()) == 2
        ev = httpx.get(f"{proxy_url}/events", timeout=3.0).json()["events"]
        assert len(ev) == 4
    finally:
        _stop_proc(proc)
        stubs.stop()


def test_partial_startup_s7_harness_teardown_and_nested_cleanup_error() -> None:
    """Starts actual isolated S7StackHarness(5), injects partial startup failure, and verifies clean teardown."""
    from orchestrator.s7_dataset import S7StackHarness

    assert_default_and_isolated_ports_free(5)
    harness = S7StackHarness(instance_id=5)
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    started_procs = []

    def _partial_startup_then_fail():
        # Start harness and inject failure immediately after processes spawn (prior to healthy completion)
        harness.start_stack(mem_limit_mb=256.0)
        started_procs.extend(list(harness.processes))
        assert len(started_procs) >= 2
        time.sleep(0.6)
        raise RuntimeError("injected_partial_startup_failure")

    _, exc, td = guard.run_with_guaranteed_teardown(body_fn=_partial_startup_then_fail, stop_fn=harness.stop_stack)
    assert isinstance(exc, RuntimeError) and "injected_partial_startup_failure" in str(exc)
    assert all(p.poll() is not None for _, p, _ in started_procs)
    assert td["ports_clean"] is True
    assert td["lingering_isolated_ports"] == []
    assert td["lingering_default_ports"] == []

    # Nested exception resilience: stop_fn raises AFTER body raises -> both preserved & port scan runs
    def _body_fail():
        raise ValueError("primary_body_error")

    def _stop_fail():
        raise OSError("secondary_stop_error")

    _, body_exc, td_nested = guard.run_with_guaranteed_teardown(body_fn=_body_fail, stop_fn=_stop_fail)
    assert isinstance(body_exc, ValueError)
    assert isinstance(td_nested["cleanup_exception"], OSError)
    assert td_nested["stop_called"] is True and td_nested["lingering_isolated_ports"] == [] and td_nested["lingering_default_ports"] == []


def test_hard_wall_deadline_interrupts_blocked_wait_and_activates_kill_switch(tmp_path: Path) -> None:
    """Blocked wait without further check_or_halt calls is aborted by background deadline watchdog + sentinel."""
    from platform_core.fsm import StageDTimeoutError

    sentinel = tmp_path / "deadline_kill.flag"
    ks = StageDKillSwitch(sentinel_path=sentinel)
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    fsm = DualTrackFSM(run_id="wall_deadline_test")
    guard = StageDExecutionGuard(plan=plan, kill_switch=ks)
    stopped = {"calls": 0}

    def _blocked_body():
        # Attempt to block 10s without calling check_or_halt; 0.25s wall deadline watchdog must abort it!
        guard.wait_bounded(10.0, fsm=fsm, context="blocked_verify")

    t0 = time.monotonic()
    _, exc, td = guard.run_with_guaranteed_teardown(
        body_fn=_blocked_body,
        stop_fn=lambda: stopped.__setitem__("calls", stopped["calls"] + 1),
        fsm=fsm,
        wall_deadline_sec=0.25,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0
    assert isinstance(exc, StageDTimeoutError)
    assert td["wall_deadline_triggered"] is True
    assert td["stop_called"] is True and stopped["calls"] == 1
    assert sentinel.exists()  # proxy & gateway kill switch now armed automatically
    assert fsm.state == FSMState.ESCALATED_MANUAL


def test_immutable_gateway_throttle_cap_resolution_and_rejection() -> None:
    """Blocker A: Stage D max throttles is immutably <= 1; rejects 2, 5, 0, malformed, empty while preserving legacy."""
    from fastapi.testclient import TestClient

    gw_main, snap = _snapshot_and_reset_gateway_state()
    client = TestClient(gw_main.app)
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    try:
        # Legacy mode (outside Stage D): unset=None; 1,2,5 accepted; 0, 6, malformed, empty rejected
        for k in ("AHJIN_STAGE_D_MODE", "AHJIN_REQUIRE_ISOLATED_INSTANCE", "AHJIN_REQUIRE_SIGNED_THROTTLE", "AHJIN_GATEWAY_MAX_THROTTLES"):
            os.environ.pop(k, None)
        assert gw_main._resolve_gateway_max_throttles() is None
        for legacy_ok, exp in [("1", 1), ("2", 2), ("5", 5)]:
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = legacy_ok
            assert gw_main._resolve_gateway_max_throttles() == exp
        for legacy_bad in ("0", "-1", "6", "abc", "1.5", "", "   "):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = legacy_bad
            with pytest.raises(ValueError):
                gw_main._resolve_gateway_max_throttles()

        # Stage D mode: unset -> 1, "1" -> 1, ANY override > 1 or <= 0 or malformed or empty -> ValueError
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ.pop("AHJIN_GATEWAY_MAX_THROTTLES", None)
        assert gw_main._resolve_gateway_max_throttles() == 1
        os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
        assert gw_main._resolve_gateway_max_throttles() == 1

        for bad_sd in ("2", "5", "0", "-1", "abc", "1.5", "", "   "):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = bad_sd
            with pytest.raises(ValueError):
                gw_main._resolve_gateway_max_throttles()

        # Overriding env to 2 or 5 on live FastAPI endpoint fails closed (500) with zero state/bucket/ledger mutation
        for override_val in ("2", "5"):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = override_val
            hz = client.get("/healthz").json()
            assert hz["status"] == "misconfigured" and hz["max_throttles"] is None
            t_bad_cfg = op.sign_s9a_ticket(
                action="THROTTLE_ENDPOINT",
                heuristic="bulk_ingress_surge",
                incident_id=f"cfg_{override_val}",
                target_service="gateway",
                fsm_state_snapshot={"state": "FAST_PATH_EXECUTING"},
            )
            r_err = client.post(
                "/admin/rate_limit?client=bulk_worker&rps=5.0",
                json={"ticket": t_bad_cfg},
                headers={"X-Ahjin-Signer-UTC": str(time.time())},
            )
            assert r_err.status_code == 500
            assert gw_main.THROTTLE_STATE["active"] is False
            assert gw_main.BULK_BUCKET.refill_rate == 100.0
            assert len(gw_main.gateway_ledger.blocks) == 0

        # Valid Stage D config: 1st succeeds (200), 2nd valid signed ticket rejected (429), 0 extra bucket/ledger writes
        os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
        t1 = op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id="a_ok_1",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING"},
        )
        assert client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t1}).status_code == 200
        cap_before = (gw_main.BULK_BUCKET.capacity, gw_main.BULK_BUCKET.refill_rate, gw_main.BULK_BUCKET.tokens)

        t2 = op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id="a_rej_2",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING"},
        )
        r2 = client.post("/admin/rate_limit?client=bulk_worker&rps=12.0", json={"ticket": t2})
        assert r2.status_code == 429
        assert (gw_main.BULK_BUCKET.capacity, gw_main.BULK_BUCKET.refill_rate, gw_main.BULK_BUCKET.tokens) == cap_before
        assert gw_main.THROTTLE_STATE["max_rps"] == 5.0
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT",
        ]
    finally:
        _restore_gateway_state(gw_main, snap)


def test_gateway_throttle_transaction_failure_kill_switch_and_concurrency(tmp_path: Path) -> None:
    """Blocker B: Bucket failure rollback, mid-flight kill switch rollback, concurrent cap race, and no lock across await."""
    import ast
    import asyncio
    from fastapi.testclient import TestClient

    # Structural AST check: _throttle_lock is NEVER held across an await expression in services/gateway/main.py
    gw_src = (BASE_DIR / "services" / "gateway" / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(gw_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            uses_throttle_lock = any(
                isinstance(item.context_expr, ast.Name) and item.context_expr.id == "_throttle_lock"
                for item in node.items
            )
            if uses_throttle_lock:
                awaits_inside = [sub for sub in ast.walk(node) if isinstance(sub, ast.Await)]
                assert awaits_inside == [], "Synchronous _throttle_lock must never be held across await"

    gw_main, snap = _snapshot_and_reset_gateway_state()
    sentinel = tmp_path / "gw_tx_kill.flag"
    client = TestClient(gw_main.app)
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint(idx: int):
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"tx_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
        )

    try:
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ["AHJIN_KILL_SWITCH_FILE"] = str(sentinel)
        os.environ.pop("AHJIN_ADMIN_TOKEN", None)

        # 1. Inject BULK_BUCKET.configure failure -> HTTP 500, zero THROTTLE_STATE/gauge/success mutation,
        #    bucket rolled back cleanly, ledger has DISPATCH + FAILED (zero GATEWAY_RATE_LIMIT success).
        async def _boom_configure(*args, **kwargs):
            raise RuntimeError("injected_bucket_configure_fault")

        with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_boom_configure):
            r_fail = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(1)})
        assert r_fail.status_code == 500
        assert gw_main.THROTTLE_STATE["active"] is False
        assert gw_main.THROTTLE_STATE["max_rps"] == 0.0
        assert gw_main.THROTTLE_RPS_LIMIT._value.get() == 0.0
        assert gw_main._THROTTLE_SUCCESS_COUNT == 0
        assert gw_main._THROTTLE_IN_FLIGHT == 0
        assert gw_main.BULK_BUCKET.refill_rate == 100.0
        assert gw_main.BULK_BUCKET.capacity == 100.0
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT_FAILED",
        ]
        assert gw_main.gateway_ledger.blocks[-1]["entry"]["details"]["success"] is False

        # 2. Mid-await kill switch triggers DURING BULK_BUCKET.configure -> HTTP 503 & rollback of partial bucket state
        orig_configure = gw_main.BULK_BUCKET.__class__.configure

        async def _configure_then_trip_kill(refill_rate: float, capacity=None, reset_tokens: bool = False):
            await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)
            sentinel.write_text("mid_configure_kill_switch\n", encoding="utf-8")

        with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_configure_then_trip_kill):
            r_mid_ks = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(2)})
        assert r_mid_ks.status_code == 503
        assert gw_main.THROTTLE_STATE["active"] is False
        assert gw_main.THROTTLE_RPS_LIMIT._value.get() == 0.0
        assert gw_main._THROTTLE_SUCCESS_COUNT == 0
        assert gw_main._THROTTLE_IN_FLIGHT == 0
        assert gw_main.BULK_BUCKET.refill_rate == 100.0
        assert gw_main.BULK_BUCKET.capacity == 100.0
        assert gw_main.BULK_BUCKET.tokens == 100.0
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT_FAILED",
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT_FAILED",
        ]
        assert gw_main.gateway_ledger.blocks[-1]["entry"]["details"]["rollback_ok"] is True

        # Clear sentinel & reset audit for clean concurrency test
        sentinel.unlink()
        gw_main._throttle_nonces.clear()
        gw_main.gateway_ledger = type(gw_main.gateway_ledger)(key=gw_main.GATEWAY_LEDGER_KEY)
        gw_main._THROTTLE_AUDIT_COUNTERS.update(
            {"attempted": 0, "dispatched": 0, "successful": 0, "failed": 0, "rejected": 0}
        )
        gw_main._THROTTLE_ATTEMPT_LOG.clear()

        # 3. 8 concurrent async requests against atomic in-flight reservation while configure awaits -> 1x 200, 7x 429
        async def _slow_configure(refill_rate: float, capacity=None, reset_tokens: bool = False):
            await asyncio.sleep(0.05)
            await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)

        async def _run_concurrent():
            transport = httpx.ASGITransport(app=gw_main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                tickets = [_mint(100 + i) for i in range(8)]
                return await asyncio.gather(
                    *(ac.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": tk}) for tk in tickets)
                )

        with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_slow_configure):
            responses = asyncio.run(_run_concurrent())

        statuses = sorted(r.status_code for r in responses)
        assert statuses == [200] + [429] * 7
        assert gw_main._THROTTLE_SUCCESS_COUNT == 1
        assert gw_main._THROTTLE_IN_FLIGHT == 0
        assert gw_main.BULK_BUCKET.refill_rate == 5.0
        assert gw_main.gateway_ledger.verify_integrity() is True
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT",
        ]
        audit_data = client.get("/admin/audit").json()
        assert audit_data["summary"] == {
            "attempted": 8,
            "dispatched": 1,
            "successful": 1,
            "failed": 0,
            "rejected": 7,
        }
    finally:
        _restore_gateway_state(gw_main, snap)


def test_wall_deadline_post_body_rejection_ignoring_thread_and_bounded_ops(tmp_path: Path) -> None:
    """Blocker C: Tests body returning after deadline, ignoring abort_event, subprocess/loop abort, and cleanup report."""
    from platform_core.fsm import StageDTimeoutError

    # 1. Body ignores abort_event and returns "pretend_ok" AFTER wall deadline -> rejected via StageDTimeoutError!
    sentinel_1 = tmp_path / "post_body_kill.flag"
    ks1 = StageDKillSwitch(sentinel_path=sentinel_1)
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    fsm1 = DualTrackFSM(run_id="late_return_test")
    guard1 = StageDExecutionGuard(plan=plan, kill_switch=ks1)
    stopped1 = {"n": 0}

    def _late_ignoring_body():
        # Deliberately ignore guard1.abort_event and sleep past wall_deadline_sec=0.08
        time.sleep(0.24)
        return "pretend_ok"

    res1, exc1, td1 = guard1.run_with_guaranteed_teardown(
        body_fn=_late_ignoring_body,
        stop_fn=lambda: stopped1.__setitem__("n", stopped1["n"] + 1),
        fsm=fsm1,
        wall_deadline_sec=0.08,
    )
    assert res1 is None  # Successful completion MUST NOT be recorded
    assert isinstance(exc1, StageDTimeoutError)
    assert td1["completion_recorded"] is False
    assert td1["wall_deadline_triggered"] is True
    assert td1["stop_called"] is True and stopped1["n"] == 1
    assert td1["ports_clean"] is True
    assert td1["processes_clean"] is True
    assert td1["lingering_proxy_processes"] == []
    assert "cannot be forcibly terminated" in td1["thread_termination_limitation"]
    assert sentinel_1.exists()
    assert fsm1.state == FSMState.ESCALATED_MANUAL

    # 2. Subprocess loop & verification loop observe abort_event and clean up bounded within deadline
    sentinel_2 = tmp_path / "loop_subproc_kill.flag"
    ks2 = StageDKillSwitch(sentinel_path=sentinel_2)
    fsm2 = DualTrackFSM(run_id="abort_loop_subproc")
    guard2 = StageDExecutionGuard(plan=plan, kill_switch=ks2)

    body_timings = {}

    def _bounded_loop_and_subproc():
        # Spawn long-sleeping child Python script; wall_deadline_sec=0.15 must abort & terminate child cleanly
        try:
            return guard2.run_subprocess_bounded(
                [sys.executable, "-c", "import time; time.sleep(10.0)"],
                timeout_sec=8.0,
                fsm=fsm2,
                context="sleep_child",
            )
        finally:
            body_timings["end"] = time.monotonic()

    t0 = time.monotonic()
    res2, exc2, td2 = guard2.run_with_guaranteed_teardown(
        body_fn=_bounded_loop_and_subproc,
        stop_fn=lambda: None,
        fsm=fsm2,
        wall_deadline_sec=0.15,
    )
    total_elapsed = time.monotonic() - t0
    body_elapsed = body_timings["end"] - t0
    deadline_events = [e for e in guard2.audit_log if e.get("status") == "WALL_DEADLINE_HALTED"]
    assert deadline_events, "Wall-deadline watchdog event missing from audit log"
    assert body_elapsed < 4.5, f"Wall deadline did not abort 8s/10s subprocess fast enough: {body_elapsed:.2f}s"
    assert total_elapsed < 6.5, f"Teardown cleanup remained unbounded: {total_elapsed:.2f}s"
    assert body_elapsed < total_elapsed
    assert res2 is None
    assert isinstance(exc2, StageDTimeoutError)
    assert td2["wall_deadline_triggered"] is True
    assert td2["ports_clean"] is True and td2["processes_clean"] is True

    # 3. Verification loop observes abort_event immediately via wait_bounded
    sentinel_3 = tmp_path / "verify_loop_kill.flag"
    guard3 = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=sentinel_3))
    fsm3 = DualTrackFSM(run_id="verify_loop_abort")
    iters = {"count": 0}

    def _verify_body():
        return guard3.run_verification_loop(
            lambda idx: (iters.__setitem__("count", idx), False)[1],
            interval_sec=0.5,
            max_duration_sec=30.0,
            fsm=fsm3,
        )

    t_v0 = time.monotonic()
    res3, exc3, td3 = guard3.run_with_guaranteed_teardown(
        body_fn=_verify_body,
        stop_fn=lambda: None,
        fsm=fsm3,
        wall_deadline_sec=0.12,
    )
    assert (time.monotonic() - t_v0) < 2.0
    assert res3 is None and isinstance(exc3, StageDTimeoutError)
    assert td3["completion_recorded"] is False

    # 4. External HTTP timeout clamping + synthetic monotonic clock crossing deadline prior to timer callback
    clock_t = [500.0]
    guard4 = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(), monotonic_fn=lambda: clock_t[0])
    fsm4 = DualTrackFSM(run_id="synthetic_deadline", monotonic_fn=lambda: clock_t[0])
    captured_timeouts = []

    def _mock_http_request(method, url, timeout=None, **kwargs):
        captured_timeouts.append(timeout.read if hasattr(timeout, "read") else timeout)
        return httpx.Response(200, json={"status": "ok"})

    def _advance_clock_past_deadline():
        assert abs(guard4.bounded_timeout(30.0) - 0.25) < 1e-6
        with patch("platform_core.fsm.stage_d_preflight.httpx.request", side_effect=_mock_http_request):
            guard4.http_request_bounded("GET", "http://127.0.0.1:9050/healthz", timeout_sec=10.0, fsm=fsm4)
        clock_t[0] += 0.30
        return "late_synthetic_ok"

    res4, exc4, td4 = guard4.run_with_guaranteed_teardown(
        body_fn=_advance_clock_past_deadline,
        stop_fn=lambda: None,
        fsm=fsm4,
        wall_deadline_sec=0.25,
    )
    assert len(captured_timeouts) == 1 and captured_timeouts[0] <= 0.25
    assert res4 is None and isinstance(exc4, StageDTimeoutError)
    assert td4["completion_recorded"] is False
    assert td4["wall_deadline_triggered"] is True
    assert fsm4.state == FSMState.ESCALATED_MANUAL


def test_non_reentrant_lock_no_deadlock_and_bounded_rejections(tmp_path: Path) -> None:
    """Fix 1: `_throttle_lock` is non-reentrant `Lock`, zero nested `_reject()` calls, all rejections bounded < 2s."""
    import ast
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient

    gw_src = (BASE_DIR / "services" / "gateway" / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(gw_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            uses_throttle_lock = any(
                isinstance(item.context_expr, ast.Name) and item.context_expr.id == "_throttle_lock"
                for item in node.items
            )
            if uses_throttle_lock:
                nested_calls = [
                    sub.func.id
                    for sub in ast.walk(node)
                    if isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id in ("_reject", "_is_consumed", "try_consume_once")
                ]
                assert nested_calls == [], f"Nested lock-acquiring call inside _throttle_lock: {nested_calls}"

    gw_main, snap = _snapshot_and_reset_gateway_state()
    assert type(gw_main._throttle_lock).__name__ == "lock"  # Non-reentrant threading.Lock

    sentinel = tmp_path / "lock_ks.flag"
    client = TestClient(gw_main.app)
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint(idx: int):
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"nr_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
        )

    try:
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ["AHJIN_KILL_SWITCH_FILE"] = str(sentinel)

        # A. Kill-switch inside Phase 2 (triggered right as lock check runs) -> bounded 503 without deadlock
        sentinel.write_text("phase2_halt\n", encoding="utf-8")
        t0 = time.monotonic()
        r_ks = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(1)})
        assert (time.monotonic() - t0) < 2.0 and r_ks.status_code == 503
        sentinel.unlink()

        # B. 1st succeeds (200), replay of same ticket returns 400 in bounded time, 2nd fresh ticket returns 429 in bounded time
        t_first = _mint(2)
        assert client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t_first}).status_code == 200

        t1 = time.monotonic()
        r_replay = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t_first})
        assert (time.monotonic() - t1) < 2.0 and r_replay.status_code == 400

        t2 = time.monotonic()
        r_cap = client.post("/admin/rate_limit?client=bulk_worker&rps=8.0", json={"ticket": _mint(3)})
        assert (time.monotonic() - t2) < 2.0 and r_cap.status_code == 429

        # C. Concurrent multi-thread rejections terminate bounded with zero deadlocks
        def _hit(idx: int) -> int:
            c = TestClient(gw_main.app)
            return c.post("/admin/rate_limit?client=bulk_worker&rps=9.0", json={"ticket": _mint(20 + idx)}).status_code

        t3 = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as ex:
            codes = list(ex.map(_hit, range(4)))
        assert (time.monotonic() - t3) < 4.0 and codes == [429, 429, 429, 429]
    finally:
        _restore_gateway_state(gw_main, snap)


def test_bucket_rollback_cannot_overwrite_concurrent_consume_or_expiry(tmp_path: Path) -> None:
    """Fix 2: Concurrent `handle_order()` consume & expiry updates are atomic with bucket transactions/CAS rollback."""
    import asyncio
    from unittest.mock import AsyncMock

    gw_main, snap = _snapshot_and_reset_gateway_state()
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint(idx: int):
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"tx_atomic_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
        )

    try:
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        orig_configure = gw_main.BULK_BUCKET.__class__.configure

        # 1. Inject configure failure while concurrent /order bulk_worker consume() runs in parallel
        async def _fail_after_sleep(refill_rate: float, capacity=None, reset_tokens: bool = False):
            await asyncio.sleep(0.05)
            await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)
            raise RuntimeError("injected_configure_failure_after_partial_write")

        async def _part_a():
            transport = httpx.ASGITransport(app=gw_main.app)
            mock_upstream = httpx.Response(200, json={"status": "accepted"})
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                with patch.object(gw_main.http_client, "post", new=AsyncMock(return_value=mock_upstream)):
                    with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_fail_after_sleep):
                        r_thr, r_ord = await asyncio.gather(
                            ac.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(1)}),
                            ac.post("/order", json={"item": "SKU"}, headers={"X-Client-ID": "bulk_worker"}),
                        )
                return r_thr, r_ord

        r_thr, r_ord = asyncio.run(_part_a())
        assert r_thr.status_code == 500
        assert r_ord.status_code == 200
        assert gw_main.BULK_BUCKET.refill_rate == 100.0
        assert gw_main.BULK_BUCKET.capacity == 100.0
        # Consume token decrement MUST be preserved (never overwritten back to 100.0 by rollback)
        assert gw_main.BULK_BUCKET.tokens < 100.0
        assert gw_main.THROTTLE_STATE["active"] is False

        # 2. Active expired throttle + concurrent /order expiry reset & failing set_rate_limit rollback in asyncio.gather
        #    Expiry reset to refill_rate=100.0 MUST NOT be overwritten back to pre-expiry refill_rate=5.0.
        gw_main.BULK_BUCKET.refill_rate = 5.0
        gw_main.BULK_BUCKET.capacity = 5.0
        gw_main.BULK_BUCKET.tokens = 5.0
        gw_main.THROTTLE_STATE.update({"active": True, "max_rps": 5.0, "expires_at": time.time() - 10.0})

        async def _fail_on_throttle_only(refill_rate: float, capacity=None, reset_tokens: bool = False):
            await asyncio.sleep(0.04)
            await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)
            if refill_rate != 100.0:
                raise RuntimeError("injected_throttle_failure_after_write")

        async def _part_b():
            transport = httpx.ASGITransport(app=gw_main.app)
            mock_upstream = httpx.Response(200, json={"status": "accepted"})
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                with patch.object(gw_main.http_client, "post", new=AsyncMock(return_value=mock_upstream)):
                    with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_fail_on_throttle_only):
                        r_ord, r_thr = await asyncio.gather(
                            ac.post("/order", json={"item": "SKU"}, headers={"X-Client-ID": "bulk_worker"}),
                            ac.post("/admin/rate_limit?client=bulk_worker&rps=8.0", json={"ticket": _mint(2)}),
                        )
                return r_ord, r_thr

        r_ord_b, r_thr_b = asyncio.run(_part_b())
        assert r_ord_b.status_code == 200
        assert r_thr_b.status_code == 500
        assert gw_main.THROTTLE_STATE["active"] is False
        assert gw_main.BULK_BUCKET.refill_rate == 100.0
        assert gw_main.BULK_BUCKET.capacity == 100.0

        # 3. Direct versioned compare_and_restore conflict test: refuses overwriting newer bucket version
        async def _part_c():
            snap_0 = await gw_main.BULK_BUCKET.snapshot()
            await gw_main.BULK_BUCKET.configure(refill_rate=20.0, capacity=20.0, reset_tokens=True)
            await gw_main.BULK_BUCKET.configure(refill_rate=40.0, capacity=40.0, reset_tokens=True)
            ok, reason = await gw_main.BULK_BUCKET.compare_and_restore(
                snap_0,
                expected_version=snap_0["version"] + 1,
                expected_config_version=snap_0["config_version"] + 1,
            )
            return ok, reason

        ok_c, reason_c = asyncio.run(_part_c())
        assert ok_c is False and "version_conflict" in reason_c
        assert gw_main.BULK_BUCKET.refill_rate == 40.0 and gw_main.BULK_BUCKET.capacity == 40.0
    finally:
        _restore_gateway_state(gw_main, snap)


def test_separate_process_hard_deadline_terminates_hung_body_and_tree(tmp_path: Path) -> None:
    """Fix 3: Separately managed child process stops waiting at hard deadline and kills/reaps full process tree."""
    import psutil
    from platform_core.fsm import StageDTimeoutError

    # Contract validates cooperative-only restriction for in-process plans
    with pytest.raises(StageDPreflightError):
        StageDBoundedExecutionPlan(instance_id=5, prohibit_non_cooperative_blocking_inprocess=False).validate()

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    sentinel = tmp_path / "hard_proc_kill.flag"
    pid_file = tmp_path / "grandchild.pid"
    stop_marker = tmp_path / "hard_proc_stop.txt"
    fsm = DualTrackFSM(run_id="proc_hard_deadline")
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=sentinel))

    # A. Child spawns a sleeping grandchild and blocks indefinitely ignoring cancellation
    hung_script = (
        "import subprocess, sys, time, pathlib\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path(r'{pid_file}').write_text(str(gc.pid), encoding='utf-8')\n"
        "while True:\n"
        "    time.sleep(0.5)\n"
    )

    t0 = time.monotonic()
    res, exc, td = guard.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", hung_script],
        stop_fn=partial(_record_stop_marker, str(stop_marker)),
        fsm=fsm,
        wall_deadline_sec=0.35,
        grace_sec=0.6,
    )
    elapsed = time.monotonic() - t0

    assert elapsed < 4.5, f"Hard deadline teardown waited too long: {elapsed:.2f}s"
    assert res is None
    assert isinstance(exc, StageDTimeoutError)
    assert td["execution_isolation"] == "separate_process"
    assert td["stop_execution_isolation"] == "separate_process"
    assert td["hard_deadline_enforced"] is True
    assert td["completion_recorded"] is False
    assert td["wall_deadline_triggered"] is True
    assert td["child_terminated"] is True
    assert td["lingering_descendant_pids"] == []
    assert td["stop_called"] is True and stop_marker.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td["stop_process_terminated"] is True and td["stop_before_scans_verified"] is True
    assert td["ports_clean"] is True and td["processes_clean"] is True
    assert sentinel.exists()
    assert fsm.state == FSMState.ESCALATED_MANUAL
    if pid_file.exists():
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        assert not psutil.pid_exists(gc_pid)

    # B. Cooperative child completes cleanly before deadline
    plan_b = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard_b = StageDExecutionGuard(plan=plan_b, kill_switch=StageDKillSwitch())
    fsm_b = DualTrackFSM(run_id="proc_ok")
    res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", "print('STAGE_D_CHILD_OK')"],
        stop_fn=noop_stage_d_stop,
        fsm=fsm_b,
        wall_deadline_sec=5.0,
    )
    assert exc_b is None
    assert res_b is not None and res_b["returncode"] == 0 and "STAGE_D_CHILD_OK" in res_b["stdout"]
    assert td_b["completion_recorded"] is True
    assert td_b["ports_clean"] is True and td_b["processes_clean"] is True


def test_gateway_bucket_timeout_cancellation_and_contextvar_child_task_isolation() -> None:
    """Tests CancelledError propagation on unavailable bucket lock and ContextVar child-task isolation."""
    import asyncio

    gw_main, snap = _snapshot_and_reset_gateway_state()
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint(idx: int):
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"cancel_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
        )

    try:
        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ.pop("AHJIN_ADMIN_TOKEN", None)

        # A. Bucket lock held unavailable beyond timeout -> CancelledError propagates cleanly in wait_for,
        #    returns bounded HTTP 504, releases _THROTTLE_IN_FLIGHT, and commits zero partial state.
        async def _run_lock_timeout():
            transport = httpx.ASGITransport(app=gw_main.app)
            holder_ready = asyncio.Event()
            release_holder = asyncio.Event()

            async def _hold_bucket_lock():
                async with gw_main.BULK_BUCKET.lock:
                    holder_ready.set()
                    try:
                        await asyncio.wait_for(release_holder.wait(), timeout=2.5)
                    except asyncio.TimeoutError:
                        pass

            holder_task = asyncio.create_task(_hold_bucket_lock())
            await holder_ready.wait()
            t0 = time.monotonic()
            try:
                async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
                    resp = await ac.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(1)})
                elapsed = time.monotonic() - t0
            finally:
                release_holder.set()
                await holder_task
            return resp, elapsed

        with patch.object(gw_main, "_BUCKET_OP_TIMEOUT_SEC", 0.25):
            resp_to, elapsed_to = asyncio.run(_run_lock_timeout())

        assert resp_to.status_code == 504
        assert elapsed_to < 1.2, f"Bucket lock timeout should not hang in rollback: {elapsed_to:.2f}s"
        assert gw_main._THROTTLE_IN_FLIGHT == 0
        assert gw_main._THROTTLE_SUCCESS_COUNT == 0
        assert gw_main.THROTTLE_STATE["active"] is False
        assert gw_main.THROTTLE_RPS_LIMIT._value.get() == 0.0
        assert [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks] == [
            "GATEWAY_RATE_LIMIT_DISPATCH",
            "GATEWAY_RATE_LIMIT_FAILED",
        ]

        # B. Explicit CancelledError propagation through transaction() releases _tx_lock cleanly
        async def _verify_cancel_prop():
            with pytest.raises(asyncio.CancelledError):
                async with gw_main.BULK_BUCKET.transaction():
                    raise asyncio.CancelledError()
            # _tx_lock MUST be free immediately after cancellation
            async with gw_main.BULK_BUCKET.transaction():
                await gw_main.BULK_BUCKET.configure(refill_rate=25.0, capacity=25.0, reset_tokens=True)
            return gw_main.BULK_BUCKET.refill_rate

        assert asyncio.run(_verify_cancel_prop()) == 25.0

        # C. Child asyncio.Task inherits ContextVar from parent transaction -> MUST NOT bypass _tx_lock!
        gw_main.BULK_BUCKET.version = 0
        gw_main.BULK_BUCKET.config_version = 0

        async def _verify_child_task_isolation():
            child_tasks = []
            async with gw_main.BULK_BUCKET.transaction():
                t_consume = asyncio.create_task(gw_main.BULK_BUCKET.consume(1.0))
                t_config = asyncio.create_task(gw_main.BULK_BUCKET.configure(refill_rate=10.0, capacity=10.0))
                child_tasks.extend([t_consume, t_config])
                await asyncio.sleep(0.06)
                # Both child tasks must remain blocked on _tx_lock while parent owns transaction
                assert not t_consume.done()
                assert not t_config.done()
                assert gw_main.BULK_BUCKET.version == 0
            await asyncio.gather(*child_tasks)
            return gw_main.BULK_BUCKET.version

        ver_after = asyncio.run(_verify_child_task_isolation())
        assert ver_after == 2
        assert gw_main.BULK_BUCKET.refill_rate == 10.0
    finally:
        _restore_gateway_state(gw_main, snap)


def test_normal_exit_descendant_cleanup_and_access_denied_failure(tmp_path: Path) -> None:
    """Tests descendant termination/reap after normal child exit and AccessDenied inspection failure."""
    import psutil

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    gc_pid_file = tmp_path / "normal_exit_gc.pid"

    # A. Child spawns a long-running grandchild and immediately exits cleanly (rc=0)
    spawn_and_exit_script = (
        "import subprocess, sys, pathlib\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path(r'{gc_pid_file}').write_text(str(gc.pid), encoding='utf-8')\n"
        "print('PARENT_EXIT_0')\n"
    )
    fsm_a = DualTrackFSM(run_id="normal_exit_desc_cleanup")
    guard_a = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    stop_marker_a = tmp_path / "normal_exit_stop.txt"
    res_a, exc_a, td_a = guard_a.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", spawn_and_exit_script],
        stop_fn=partial(_record_stop_marker, str(stop_marker_a)),
        fsm=fsm_a,
        wall_deadline_sec=5.0,
        grace_sec=0.6,
    )
    assert exc_a is None
    assert res_a is not None and res_a["returncode"] == 0 and "PARENT_EXIT_0" in res_a["stdout"]
    gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
    assert gc_pid in td_a["cleaned_descendant_pids"]
    assert not psutil.pid_exists(gc_pid)
    assert td_a["descendant_cleanup_verified"] is True
    assert td_a["lingering_descendant_pids"] == []
    assert td_a["processes_clean"] is True
    assert td_a["ports_clean"] is True
    assert stop_marker_a.read_text(encoding="utf-8").splitlines() == ["1"]

    # B. psutil.AccessDenied during descendant discovery must fail verification (processes_clean=False)
    fsm_b = DualTrackFSM(run_id="access_denied_desc")
    guard_b = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch("psutil.Process.children", side_effect=psutil.AccessDenied(pid=9999)):
        res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "import time; time.sleep(0.08); print('DONE')"],
            stop_fn=noop_stage_d_stop,
            fsm=fsm_b,
            wall_deadline_sec=5.0,
        )
    assert res_b is None
    assert isinstance(exc_b, StageDPreflightError)
    assert "descendant_cleanup_unverified" in str(exc_b)
    assert td_b["descendant_cleanup_verified"] is False
    assert td_b["processes_clean"] is False
    assert any("access_denied" in err for err in td_b["process_inspection_errors"])


def test_process_startup_failures_still_execute_teardown_and_report_cleanup(tmp_path: Path) -> None:
    """Tests Popen OSError, 1st/2nd TemporaryFile OSError, and nested stop_fn failure preservation."""
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    real_popen = subprocess.Popen

    # A. Body Popen raises OSError -> managed stop_fn process & port/process scans still execute cleanly
    guard_a = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    marker_a = tmp_path / "popen_fail_stop.txt"
    popen_calls = {"n": 0}

    def _fail_first_popen(*args, **kwargs):
        popen_calls["n"] += 1
        if popen_calls["n"] == 1:
            raise OSError("injected_popen_fail")
        return real_popen(*args, **kwargs)

    with patch("platform_core.fsm.stage_d_preflight.subprocess.Popen", side_effect=_fail_first_popen):
        res_a, exc_a, td_a = guard_a.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('never')"],
            stop_fn=partial(_record_stop_marker, str(marker_a)),
            wall_deadline_sec=5.0,
        )
    assert res_a is None and isinstance(exc_a, OSError) and "injected_popen_fail" in str(exc_a)
    assert td_a["startup_completed"] is False
    assert td_a["stop_called"] is True and marker_a.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td_a["ports_clean"] is True and td_a["processes_clean"] is True

    # B. First TemporaryFile fails -> managed stop_fn raises inside child process -> preserved cleanly
    guard_b = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch("platform_core.fsm.stage_d_preflight.tempfile.TemporaryFile", side_effect=OSError("tmp1_enos")):
        res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('never')"],
            stop_fn=partial(_raise_stop_runtime_error, "stop_fail_after_tmp1"),
            wall_deadline_sec=5.0,
        )
    assert res_b is None and isinstance(exc_b, OSError) and "tmp1_enos" in str(exc_b)
    assert td_b["stop_called"] is True
    assert isinstance(td_b["cleanup_exception"], RuntimeError)
    assert "stop_fail_after_tmp1" in str(td_b["cleanup_exception"])
    assert td_b["ports_clean"] is False and td_b["processes_clean"] is False

    # C. Second TemporaryFile fails -> first temp handle is closed, managed stop_fn + scans execute cleanly
    import tempfile as _real_tf

    created_handles = []
    real_tf_fn = _real_tf.TemporaryFile

    def _fail_second_tf(*args, **kwargs):
        if len(created_handles) == 1:
            raise OSError("tmp2_enos")
        fh = real_tf_fn(*args, **kwargs)
        created_handles.append(fh)
        return fh

    guard_c = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    marker_c = tmp_path / "tmp2_fail_stop.txt"
    with patch("platform_core.fsm.stage_d_preflight.tempfile.TemporaryFile", side_effect=_fail_second_tf):
        res_c, exc_c, td_c = guard_c.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('never')"],
            stop_fn=partial(_record_stop_marker, str(marker_c)),
            wall_deadline_sec=5.0,
        )
    assert res_c is None and isinstance(exc_c, OSError) and "tmp2_enos" in str(exc_c)
    assert len(created_handles) == 1 and created_handles[0].closed is True
    assert td_c["stop_called"] is True and marker_c.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td_c["ports_clean"] is True and td_c["processes_clean"] is True


def test_access_denied_on_username_and_environ_fails_verification() -> None:
    """Gap 1: AccessDenied on username() or environ() for candidate processes marks descendant cleanup unverified."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token

    now = time.time()

    # Fake candidate 1: username() raises AccessDenied, environ() also raises AccessDenied
    p_user_ad = MagicMock()
    p_user_ad.info = {"pid": 77001, "ppid": 1, "create_time": now}
    p_user_ad.username.side_effect = psutil.AccessDenied(pid=77001)
    p_user_ad.environ.side_effect = psutil.AccessDenied(pid=77001)

    # Fake candidate 2: username() matches current user, environ() raises AccessDenied
    current_user = psutil.Process(os.getpid()).username()
    p_env_ad = MagicMock()
    p_env_ad.info = {"pid": 77002, "ppid": 1, "create_time": now}
    p_env_ad.username.return_value = current_user
    p_env_ad.environ.side_effect = psutil.AccessDenied(pid=77002)

    # Old pre-existing unrelated process started long before run -> skipped without error
    p_old = MagicMock()
    p_old.info = {"pid": 77003, "ppid": 1, "create_time": now - 3600.0}
    p_old.username.side_effect = psutil.AccessDenied(pid=77003)

    with patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[p_user_ad, p_env_ad, p_old]):
        found, errs = _collect_descendants_by_token("tok_xyz", parent_pid=77000, min_create_time=now - 1.0)
    assert found == []
    assert any("access_denied_username_pid_77001" in e for e in errs)
    assert any("access_denied_environ_pid_77002" in e for e in errs)
    assert not any("77003" in e for e in errs)

    # Integration through run_process_with_guaranteed_teardown -> must fail verification (processes_clean=False)
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[p_env_ad]):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('OK')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )
    assert res is None
    assert isinstance(exc, StageDPreflightError)
    assert td["descendant_cleanup_verified"] is False
    assert td["processes_clean"] is False
    assert any("access_denied_environ_pid_77002" in e for e in td["process_inspection_errors"])


def test_descendant_discovered_only_in_final_fresh_scan_fails_verification_and_cleans_up() -> None:
    """
    Gap 2: Late-descendant detection & post-late second verification scan:
      A. Late survivor discovered in fresh scan is killed, confirmed dead by a second verification scan
         (`late_termination_confirmed=True`, `post_late_verification_scan_completed=True`), yet still
         fails verification (`descendant_cleanup_verified=False`, `processes_clean=False`).
      B. Late survivor that survives initial `kill()` / persists into the second verification scan sets
         `late_termination_confirmed=False` and preserves `post_late_surviving_pids`.
    """
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token as real_collect

    # A. Late descendant found after initial termination, killed, and confirmed terminated on second scan
    late_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        late_ps = psutil.Process(late_proc.pid)
        calls_a = {"n": 0}

        def _collect_only_on_final_scan(run_token, *, parent_pid=None, **kwargs):
            if str(run_token or "").startswith("stage_d_stop_"):
                return real_collect(run_token, parent_pid=parent_pid, **kwargs)
            calls_a["n"] += 1
            if calls_a["n"] == 1:
                return [], []
            if calls_a["n"] == 2:
                return [late_ps], []
            # 2nd post-late verification scan confirms live process is gone
            return ([late_ps], []) if late_ps.is_running() else ([], [])

        plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
        guard_a = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
        with patch(
            "platform_core.fsm.stage_d_preflight._collect_descendants_by_token",
            side_effect=_collect_only_on_final_scan,
        ):
            res, exc, td = guard_a.run_process_with_guaranteed_teardown(
                cmd=[sys.executable, "-c", "print('PARENT_DONE')"],
                stop_fn=noop_stage_d_stop,
                wall_deadline_sec=5.0,
            )

        assert res is None
        assert isinstance(exc, StageDPreflightError)
        assert "descendant_cleanup_unverified" in str(exc)
        assert td["late_descendant_discovered"] is True
        assert late_proc.pid in td["final_scan_lingering_pids"]
        assert late_proc.pid in td["late_termination_attempted_pids"]
        assert td["late_termination_confirmed"] is True
        assert td["post_late_verification_scan_completed"] is True
        assert td["post_late_surviving_pids"] == []
        assert td["descendant_cleanup_verified"] is False
        assert td["processes_clean"] is False
        assert td["ports_clean"] is True
        assert not psutil.pid_exists(late_proc.pid)
    finally:
        if late_proc.poll() is None:
            late_proc.kill()
            late_proc.wait(timeout=2)

    # B. Late descendant that resists/survives late kill() -> second scan detects survivor & confirmed=False
    now_stub = time.time()
    stubborn = MagicMock()
    stubborn.pid = 88991
    stubborn.info = {"pid": 88991, "ppid": 1, "create_time": now_stub}
    stubborn.create_time.return_value = now_stub
    stubborn.is_running.return_value = True
    stubborn.status.return_value = psutil.STATUS_RUNNING
    calls_b = {"n": 0}

    def _collect_stubborn(run_token, *, parent_pid=None, **kwargs):
        if str(run_token or "").startswith("stage_d_stop_"):
            return real_collect(run_token, parent_pid=parent_pid, **kwargs)
        calls_b["n"] += 1
        if calls_b["n"] == 1:
            return [], []
        # Still alive on both fresh scan (#2) and post-late re-verification scan (#3)
        return [stubborn], []

    guard_b = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with (
        patch("platform_core.fsm.stage_d_preflight._collect_descendants_by_token", side_effect=_collect_stubborn),
        patch("platform_core.fsm.stage_d_preflight.psutil.wait_procs", return_value=([], [stubborn])),
    ):
        res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('PARENT_DONE')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )

    assert res_b is None
    assert isinstance(exc_b, StageDPreflightError)
    assert td_b["late_descendant_discovered"] is True
    assert 88991 in td_b["late_termination_attempted_pids"]
    assert td_b["late_termination_confirmed"] is False
    assert td_b["post_late_verification_scan_completed"] is True
    assert 88991 in td_b["post_late_surviving_pids"]
    assert td_b["descendant_cleanup_verified"] is False
    assert td_b["processes_clean"] is False


def test_teardown_process_tree_exception_still_runs_stop_and_all_scans(tmp_path: Path) -> None:
    """Gap 3a: Unexpected exception inside Stage 1 _terminate_process_tree does not abort stop_fn() or port/proxy scans."""
    from platform_core.fsm.stage_d_preflight import _terminate_process_tree as real_terminate

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    marker = tmp_path / "tree_crash_stop.txt"

    def _fail_body_tree(proc, **kwargs):
        if str(kwargs.get("run_token") or "").startswith("stage_d_stop_"):
            return real_terminate(proc, **kwargs)
        raise RuntimeError("injected_tree_crash")

    with patch(
        "platform_core.fsm.stage_d_preflight._terminate_process_tree",
        side_effect=_fail_body_tree,
    ):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('DONE')"],
            stop_fn=partial(_record_stop_marker, str(marker)),
            wall_deadline_sec=5.0,
        )

    assert res is None and isinstance(exc, RuntimeError) and "injected_tree_crash" in str(exc)
    assert td["stop_called"] is True and marker.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td["isolated_port_scan_ok"] is True
    assert td["default_port_scan_ok"] is True
    assert td["proxy_scan_ok"] is True
    assert "process_tree_termination" in td["teardown_errors"]
    assert td["ports_clean"] is True
    assert td["processes_clean"] is False


def test_teardown_scan_failures_and_stop_timeout_preserve_other_stages(tmp_path: Path) -> None:
    """Gap 3b: Failure in default port scan, proxy scan, or stop_cmd timeout leaves remaining stages running."""
    from platform_core.fsm.stage_d_preflight import DEFAULT_S7_PORTS, find_listening_ports as real_find_ports

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)

    # A. Failure in default S7 port scan -> isolated port scan, stop_fn, and proxy scan still execute
    def _fail_default_ports(ports, **kwargs):
        if tuple(ports) == DEFAULT_S7_PORTS:
            raise OSError("default_port_probe_fail")
        return real_find_ports(ports, **kwargs)

    guard_a = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    marker_a = tmp_path / "scan_fail_a.txt"
    with patch("platform_core.fsm.stage_d_preflight.find_listening_ports", side_effect=_fail_default_ports):
        res_a, exc_a, td_a = guard_a.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('OK')"],
            stop_fn=partial(_record_stop_marker, str(marker_a)),
            wall_deadline_sec=5.0,
        )
    assert exc_a is None and res_a is not None
    assert marker_a.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td_a["isolated_port_scan_ok"] is True
    assert td_a["default_port_scan_ok"] is False
    assert td_a["proxy_scan_ok"] is True
    assert "default_port_scan" in td_a["teardown_errors"]
    assert td_a["ports_clean"] is False
    assert td_a["processes_clean"] is True

    # B. Failure in proxy-process scan -> port scans and stop_fn still succeed accurately
    guard_b = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    marker_b = tmp_path / "scan_fail_b.txt"
    with patch(
        "platform_core.fsm.stage_d_preflight.count_running_proxy_processes",
        side_effect=RuntimeError("proxy_scan_boom"),
    ):
        res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('OK')"],
            stop_fn=partial(_record_stop_marker, str(marker_b)),
            wall_deadline_sec=5.0,
        )
    assert exc_b is None and res_b is not None
    assert marker_b.read_text(encoding="utf-8").splitlines() == ["1"]
    assert td_b["isolated_port_scan_ok"] is True and td_b["default_port_scan_ok"] is True
    assert td_b["proxy_scan_ok"] is False
    assert "proxy_process_scan" in td_b["teardown_errors"]
    assert td_b["ports_clean"] is True
    assert td_b["processes_clean"] is False

    # C. Bounded stop_cmd timeout enforcement -> process killed before scans, timeout recorded, clean=False
    guard_c = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    t0 = time.monotonic()
    res_c, exc_c, td_c = guard_c.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", "print('OK')"],
        stop_cmd=[sys.executable, "-c", "import time; time.sleep(10.0)"],
        wall_deadline_sec=5.0,
        stop_timeout_sec=0.15,
    )
    elapsed_c = time.monotonic() - t0
    assert elapsed_c < 3.5 and td_c["stop_duration_sec"] < 1.5
    assert exc_c is None
    assert td_c["stop_execution_isolation"] == "separate_process"
    assert td_c["stop_timed_out"] is True
    assert td_c["stop_process_terminated"] is True
    assert td_c["stop_before_scans_verified"] is True
    assert "stop_fn" in td_c["teardown_errors"]
    assert td_c["isolated_port_scan_ok"] is True
    assert td_c["default_port_scan_ok"] is True
    assert td_c["proxy_scan_ok"] is True
    assert td_c["ports_clean"] is False and td_c["processes_clean"] is False


def test_stop_fn_timeout_kills_managed_process_tree_before_cleanliness_scans(tmp_path: Path) -> None:
    """
    Verifies stop_fn() runs in a separate managed OS process (never an unkillable daemon thread):
      - Unpicklable closures/lambdas are rejected fail-closed.
      - When stop_fn() hangs past stop_timeout_sec and spawns a rogue ticking child process while
        attempting POST_TIMEOUT_MUTATION writes, the entire stop process tree is killed BEFORE port
        and proxy scans execute, and ZERO post-timeout / post-return execution remains.
    """
    import json as _json
    import psutil
    from platform_core.fsm.stage_d_preflight import (
        count_running_proxy_processes as real_proxy_scan,
        find_listening_ports as real_port_scan,
    )

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)

    # 1. Non-isolatable / unpicklable lambda is rejected fail-closed (no daemon-thread fallback)
    guard_bad = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with pytest.raises(StageDPreflightError, match="picklable"):
        guard_bad.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('NEVER')"],
            stop_fn=lambda: None,
            wall_deadline_sec=5.0,
        )

    # 2. Rogue stop_fn() spawns background ticking child and attempts post-timeout mutations
    pid_log = tmp_path / "stop_pids.json"
    mutation_log = tmp_path / "stop_mutations.log"
    child_tick_log = tmp_path / "stop_child_ticks.log"
    scan_observations: Dict[str, Any] = {"ports_saw_alive": [], "proxy_saw_alive": []}

    def _spy_port_scan(ports, **kwargs):
        if pid_log.exists():
            pids = _json.loads(pid_log.read_text(encoding="utf-8"))
            scan_observations["ports_saw_alive"].append(
                {
                    "stop_alive": psutil.pid_exists(int(pids["stop_pid"])),
                    "child_alive": psutil.pid_exists(int(pids["child_pid"])),
                }
            )
        return real_port_scan(ports, **kwargs)

    def _spy_proxy_scan(**kwargs):
        if pid_log.exists():
            pids = _json.loads(pid_log.read_text(encoding="utf-8"))
            scan_observations["proxy_saw_alive"].append(
                {
                    "stop_alive": psutil.pid_exists(int(pids["stop_pid"])),
                    "child_alive": psutil.pid_exists(int(pids["child_pid"])),
                }
            )
        return real_proxy_scan(**kwargs)

    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    t0 = time.monotonic()
    with (
        patch("platform_core.fsm.stage_d_preflight.find_listening_ports", side_effect=_spy_port_scan),
        patch("platform_core.fsm.stage_d_preflight.count_running_proxy_processes", side_effect=_spy_proxy_scan),
    ):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('BODY_DONE')"],
            stop_fn=partial(
                _rogue_post_timeout_stop_fn,
                str(pid_log),
                str(mutation_log),
                str(child_tick_log),
            ),
            wall_deadline_sec=5.0,
            stop_timeout_sec=0.75,
            grace_sec=0.4,
        )
    elapsed = time.monotonic() - t0

    assert elapsed < 4.5
    assert exc is None and res is not None and "BODY_DONE" in res["stdout"]
    assert td["stop_execution_isolation"] == "separate_process"
    assert td["stop_timed_out"] is True
    assert "stop_fn" in td["teardown_errors"]
    assert td["stop_process_terminated"] is True
    assert td["stop_descendant_cleanup_verified"] is True
    assert td["stop_lingering_descendant_pids"] == []
    assert td["stop_final_scan_lingering_pids"] == []
    assert td["stop_before_scans_verified"] is True
    assert td["ports_clean"] is False and td["processes_clean"] is False

    # Verify stop process & its background child existed and were ALREADY terminated BEFORE scans began
    assert pid_log.exists()
    pids = _json.loads(pid_log.read_text(encoding="utf-8"))
    assert int(pids["child_pid"]) in td["stop_cleaned_descendant_pids"]
    assert not psutil.pid_exists(int(pids["stop_pid"]))
    assert not psutil.pid_exists(int(pids["child_pid"]))
    assert scan_observations["ports_saw_alive"] and all(
        (not obs["stop_alive"] and not obs["child_alive"]) for obs in scan_observations["ports_saw_alive"]
    )
    assert scan_observations["proxy_saw_alive"] and all(
        (not obs["stop_alive"] and not obs["child_alive"]) for obs in scan_observations["proxy_saw_alive"]
    )

    # Snapshot log contents immediately at return, wait 0.6s, and verify zero lingering activity
    mutations_at_return = mutation_log.read_text(encoding="utf-8") if mutation_log.exists() else ""
    child_ticks_at_return = child_tick_log.read_text(encoding="utf-8") if child_tick_log.exists() else ""
    assert "BEFORE_TIMEOUT" in mutations_at_return
    assert "POST_TIMEOUT_MUTATION" not in mutations_at_return
    time.sleep(0.6)
    mutations_after_wait = mutation_log.read_text(encoding="utf-8") if mutation_log.exists() else ""
    child_ticks_after_wait = child_tick_log.read_text(encoding="utf-8") if child_tick_log.exists() else ""
    assert mutations_after_wait == mutations_at_return
    assert child_ticks_after_wait == child_ticks_at_return
    assert td["stop_exception_type"] == "StageDTimeoutError"


def test_env_stripped_grandchild_and_bootstrap_unpickle_failure_diagnostics(tmp_path: Path) -> None:
    """
    Verifies two additional guarantees:
      1. A grandchild spawned by a tracked descendant with AHJIN_STAGE_D_RUN_TOKEN stripped
         from its environment is still killed and reaped via `known_pids` / recursive tree ancestry.
      2. A child bootstrap failure during unpickling/import (before fn() executes) exits nonzero,
         reconstructs the exception, and records `stop_returncode` + `stop_exception_type`.
    """
    import psutil

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    gc_pid_file = tmp_path / "env_stripped_gc.pid"
    body_script = (
        "import os, subprocess, sys, time, pathlib\n"
        "clean_env = {k: v for k, v in os.environ.items() if k != 'AHJIN_STAGE_D_RUN_TOKEN'}\n"
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], env=clean_env)\n"
        f"pathlib.Path(r'{gc_pid_file}').write_text(str(gc.pid), encoding='utf-8')\n"
        "time.sleep(0.1)\n"
        "print('ENV_STRIPPED_PARENT_DONE')\n"
    )
    guard_a = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    res_a, exc_a, td_a = guard_a.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", body_script],
        stop_fn=noop_stage_d_stop,
        wall_deadline_sec=5.0,
        grace_sec=0.5,
    )
    assert exc_a is None and res_a is not None
    assert td_a["child_returncode"] == 0
    assert td_a["stop_returncode"] == 0
    assert td_a["stop_exception_type"] is None
    assert td_a["stop_late_descendant_discovered"] is False
    assert td_a["stop_late_termination_attempted_pids"] == []
    assert td_a["stop_late_termination_confirmed"] is None
    assert td_a["stop_post_late_verification_scan_completed"] is False
    assert td_a["stop_post_late_surviving_pids"] == []
    gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())
    assert gc_pid in td_a["cleaned_descendant_pids"]
    assert not psutil.pid_exists(gc_pid)
    assert td_a["descendant_cleanup_verified"] is True
    assert td_a["processes_clean"] is True

    # Corrupt stop payload before child bootstrap loads it -> caught inside _STOP_CHILD_BOOTSTRAP try/except
    guard_b = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch("platform_core.fsm.stage_d_preflight.pickle.dumps", return_value=b"not_valid_pickle_data"):
        res_b, exc_b, td_b = guard_b.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('BODY_OK')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )
    assert exc_b is None and res_b is not None
    assert td_b["child_returncode"] == 0
    assert td_b["stop_returncode"] == 1
    assert td_b["stop_exception_type"] is not None
    assert "stop_fn" in td_b["teardown_errors"]
    assert td_b["ports_clean"] is False and td_b["processes_clean"] is False


def test_current_user_lookup_access_denied_fails_closed_no_token_match() -> None:
    """Gate A-1: AccessDenied on current-user lookup blocks unrestricted token matching and fails closed."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token

    now = time.time()
    p_tok = MagicMock()
    p_tok.info = {"pid": 77111, "ppid": 1, "create_time": now}
    p_tok.username.return_value = "other_user"
    p_tok.environ.return_value = {"AHJIN_STAGE_D_RUN_TOKEN": "tok_secret"}

    real_proc_cls = psutil.Process

    def _proc_side_effect(pid=None):
        if pid == os.getpid():
            raise psutil.AccessDenied(pid=os.getpid())
        return real_proc_cls(pid)

    with (
        patch("platform_core.fsm.stage_d_preflight.psutil.Process", side_effect=_proc_side_effect),
        patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[p_tok]),
    ):
        found, errs = _collect_descendants_by_token("tok_secret", parent_pid=77100, min_create_time=now - 1.0)

    assert found == []
    assert any("current_user_lookup_failed" in e for e in errs)
    assert p_tok.environ.call_count == 0

    # Integration verify through run_process_with_guaranteed_teardown -> processes_clean=False
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch("platform_core.fsm.stage_d_preflight.psutil.Process.username", side_effect=psutil.AccessDenied(pid=os.getpid())):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('OK')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )
    assert res is None and isinstance(exc, StageDPreflightError)
    assert td["descendant_cleanup_verified"] is False
    assert td["processes_clean"] is False
    assert any("current_user_lookup_failed" in e for e in td["process_inspection_errors"])


def test_pid_reuse_identity_mismatch_protects_unrelated_parent_and_child() -> None:
    """Gate A-2: When a tracked parent exits and its PID is reused, unrelated parent & child are NOT terminated."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token, _terminate_process_tree

    unrelated_parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        unrel_ps = psutil.Process(unrelated_parent.pid)
        unrel_real_ct = float(unrel_ps.create_time())
        stale_expected_ct = unrel_real_ct - 500.0  # Older create_time from an exited earlier owner of this PID

        # Fake candidate claiming ppid == unrelated_parent.pid (the reused PID) with no run_token
        unrel_child = MagicMock()
        unrel_child.info = {"pid": 77889, "ppid": unrelated_parent.pid, "create_time": unrel_real_ct + 0.05}
        unrel_child.username.return_value = psutil.Process(os.getpid()).username()
        unrel_child.environ.return_value = {}

        with patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[unrel_child]):
            found, errs = _collect_descendants_by_token(
                "stage_d_tok_abc",
                parent_pid=999999,
                known_identities={unrelated_parent.pid: stale_expected_ct},
                min_create_time=unrel_real_ct - 10.0,
            )
        assert found == []
        assert errs == []

        # _terminate_process_tree must also reject PID-reused known_descendants without terminating unrelated_parent
        info = _terminate_process_tree(
            None,
            known_descendants={unrelated_parent.pid: unrel_ps},
            known_identities={unrelated_parent.pid: stale_expected_ct},
            run_token="stage_d_tok_abc",
            min_create_time=unrel_real_ct - 10.0,
            grace_sec=0.3,
        )
        assert unrelated_parent.pid not in info["cleaned_descendant_pids"]
        assert unrelated_parent.poll() is None
        assert psutil.pid_exists(unrelated_parent.pid)
    finally:
        if unrelated_parent.poll() is None:
            unrelated_parent.kill()
            unrelated_parent.wait(timeout=2)


def test_stop_process_late_descendant_fields_propagated_to_teardown_report() -> None:
    """Gate A-3: Stop-process late-descendant re-verification fields propagate into teardown_report."""
    import psutil
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token as real_collect

    stop_late_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        late_ps = psutil.Process(stop_late_proc.pid)
        stop_calls = {"n": 0}

        def _collect_with_stop_late_survivor(run_token, *, parent_pid=None, **kwargs):
            if str(run_token or "").startswith("stage_d_stop_"):
                stop_calls["n"] += 1
                if stop_calls["n"] == 1:
                    return [], []
                if stop_calls["n"] == 2:
                    return [late_ps], []
                return ([late_ps], []) if late_ps.is_running() else ([], [])
            return real_collect(run_token, parent_pid=parent_pid, **kwargs)

        plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
        guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
        with patch(
            "platform_core.fsm.stage_d_preflight._collect_descendants_by_token",
            side_effect=_collect_with_stop_late_survivor,
        ):
            res, exc, td = guard.run_process_with_guaranteed_teardown(
                cmd=[sys.executable, "-c", "print('OK')"],
                stop_fn=noop_stage_d_stop,
                wall_deadline_sec=5.0,
            )

        assert exc is None and res is not None
        assert td["stop_late_descendant_discovered"] is True
        assert stop_late_proc.pid in td["stop_final_scan_lingering_pids"]
        assert stop_late_proc.pid in td["stop_late_termination_attempted_pids"]
        assert td["stop_late_termination_confirmed"] is True
        assert td["stop_post_late_verification_scan_completed"] is True
        assert td["stop_post_late_surviving_pids"] == []
        assert td["stop_descendant_cleanup_verified"] is False
        assert td["ports_clean"] is False and td["processes_clean"] is False
        assert not psutil.pid_exists(stop_late_proc.pid)
    finally:
        if stop_late_proc.poll() is None:
            stop_late_proc.kill()
            stop_late_proc.wait(timeout=2)


def test_strict_parent_identity_rejects_reuse_within_50ms_and_earlier_child() -> None:
    """Strict identity: parent PID reused within 10ms (<50ms) or child older than parent is never trusted."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token

    base_ct = 1796645000.0
    reused_pid = 88010
    real_proc_cls = psutil.Process

    # Parent PID reused just 10ms later -> strictly rejected (would have passed 50ms tolerance!)
    reused_parent_mock = MagicMock()
    reused_parent_mock.create_time.return_value = base_ct + 0.010

    child_after = MagicMock()
    child_after.info = {"pid": 88011, "ppid": reused_pid, "create_time": base_ct + 0.015}
    child_after.username.return_value = psutil.Process(os.getpid()).username()
    child_after.environ.return_value = {}

    def _proc_within_50ms(pid=None):
        if pid == reused_pid:
            return reused_parent_mock
        return real_proc_cls(pid)

    with (
        patch("platform_core.fsm.stage_d_preflight.psutil.Process", side_effect=_proc_within_50ms),
        patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[child_after]),
    ):
        found, errs = _collect_descendants_by_token(
            "tok_strict",
            parent_pid=999999,
            known_identities={reused_pid: base_ct},
            min_create_time=base_ct - 5.0,
        )
    assert found == []
    assert errs == []

    # Same parent ct, but child ct is 10ms earlier than parent ct -> rejected
    exact_parent_mock = MagicMock()
    exact_parent_mock.create_time.return_value = base_ct
    child_earlier = MagicMock()
    child_earlier.info = {"pid": 88012, "ppid": reused_pid, "create_time": base_ct - 0.010}
    child_earlier.username.return_value = psutil.Process(os.getpid()).username()
    child_earlier.environ.return_value = {}

    def _proc_exact(pid=None):
        if pid == reused_pid:
            return exact_parent_mock
        return real_proc_cls(pid)

    with (
        patch("platform_core.fsm.stage_d_preflight.psutil.Process", side_effect=_proc_exact),
        patch("platform_core.fsm.stage_d_preflight.psutil.process_iter", return_value=[child_earlier]),
    ):
        found_2, errs_2 = _collect_descendants_by_token(
            "tok_strict",
            parent_pid=999999,
            known_identities={reused_pid: base_ct},
            min_create_time=base_ct - 5.0,
        )
    assert found_2 == []
    assert errs_2 == []


def test_missing_tracked_descendant_ct_and_missing_root_ct_fail_closed_without_adoption() -> None:
    """Missing expected create_time on tracked descendant or root proc fails closed with zero adoption/kill."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _terminate_process_tree

    # 1. Tracked descendant without expected create_time -> no termination, error recorded, verified=False
    untracked_child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        untracked_ps = psutil.Process(untracked_child.pid)
        info_desc = _terminate_process_tree(
            None,
            known_descendants={untracked_child.pid: untracked_ps},
            known_identities={},  # Missing expected create_time!
            run_token="tok_no_adopt",
            min_create_time=time.time() - 5.0,
            grace_sec=0.2,
        )
        assert untracked_child.poll() is None and psutil.pid_exists(untracked_child.pid)
        assert untracked_child.pid not in info_desc["cleaned_descendant_pids"]
        assert any(f"missing_expected_create_time_pid_{untracked_child.pid}" in e for e in info_desc["inspection_errors"])
        assert info_desc["descendant_cleanup_verified"] is False
    finally:
        if untracked_child.poll() is None:
            untracked_child.kill()
            untracked_child.wait(timeout=2)

    # 2. Root process create_time unavailable -> NEVER adopt current PID occupant's create_time
    unrelated_occupant = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        proc_stub = MagicMock()
        proc_stub.pid = unrelated_occupant.pid
        proc_stub.poll.return_value = 0  # Pretend original Popen exited; PID now belongs to unrelated_occupant

        info_root = _terminate_process_tree(
            proc_stub,
            parent_create_time=None,  # Root create_time missing!
            run_token="tok_no_root_adopt",
            min_create_time=time.time() - 5.0,
            grace_sec=0.2,
        )
        assert unrelated_occupant.poll() is None and psutil.pid_exists(unrelated_occupant.pid)
        assert any(
            f"root_identity_unavailable_no_adoption_pid_{unrelated_occupant.pid}" in e
            for e in info_root["inspection_errors"]
        )
        assert info_root["descendant_cleanup_verified"] is False
    finally:
        if unrelated_occupant.poll() is None:
            unrelated_occupant.kill()
            unrelated_occupant.wait(timeout=2)

    # 3. Root lookup failure inside run_process_with_guaranteed_teardown -> processes_clean=False
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    real_proc_cls = psutil.Process

    def _fail_root_ct(pid=None):
        p = real_proc_cls(pid)
        if pid != os.getpid():
            orig_ct = p.create_time
            with patch.object(p, "create_time", side_effect=psutil.AccessDenied(pid=pid)):
                return p
        return p

    mock_p = MagicMock(side_effect=lambda pid=None: real_proc_cls(pid) if pid == os.getpid() else (_ for _ in ()).throw(psutil.AccessDenied(pid=pid)))
    # Narrowly patch Process.create_time for child PID only
    orig_create_time = psutil.Process.create_time

    def _ct_fail_non_self(self_proc):
        if int(self_proc.pid) != os.getpid():
            raise psutil.AccessDenied(pid=self_proc.pid)
        return orig_create_time(self_proc)

    with patch("platform_core.fsm.stage_d_preflight.psutil.Process.create_time", _ct_fail_non_self):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('OK')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )
    assert res is None and isinstance(exc, StageDPreflightError)
    assert td["descendant_cleanup_verified"] is False and td["processes_clean"] is False
    assert any("root_create_time_unavailable" in e or "root_identity_unavailable" in e for e in td["process_inspection_errors"])


def test_pid_change_between_discovery_and_termination_records_error_without_kill() -> None:
    """If a descendant PID changes identity between discovery and terminate/kill, abort signal & record error."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _terminate_process_tree

    base_ct = 1796646000.0
    # Case A: Revalidation catches create_time change immediately before terminate()
    changing_proc = MagicMock()
    changing_proc.pid = 77995
    changing_proc.is_running.return_value = True
    changing_proc.status.return_value = psutil.STATUS_RUNNING
    # First call (pre-tracked check) matches base_ct; later calls (revalidation) reflect PID reuse!
    changing_proc.create_time.side_effect = [base_ct, base_ct + 0.02, base_ct + 0.02, base_ct + 0.02]

    info_a = _terminate_process_tree(
        None,
        known_descendants={77995: changing_proc},
        known_identities={77995: base_ct},
        run_token="tok_pid_change_a",
        min_create_time=base_ct - 5.0,
        grace_sec=0.2,
    )
    changing_proc.terminate.assert_not_called()
    changing_proc.kill.assert_not_called()
    assert any("pid_reuse_detected" in e and "77995" in e for e in info_a["inspection_errors"])
    assert info_a["descendant_cleanup_verified"] is False

    # Case B: psutil itself rejects PID reuse inside terminate() via NoSuchProcess("process PID has been reused")
    race_proc = MagicMock()
    race_proc.pid = 77996
    race_proc.is_running.return_value = True
    race_proc.status.return_value = psutil.STATUS_RUNNING
    race_proc.create_time.return_value = base_ct
    race_proc.terminate.side_effect = psutil.NoSuchProcess(pid=77996, msg="process PID has been reused")

    info_b = _terminate_process_tree(
        None,
        known_descendants={77996: race_proc},
        known_identities={77996: base_ct},
        run_token="tok_pid_change_b",
        min_create_time=base_ct - 5.0,
        grace_sec=0.2,
    )
    race_proc.kill.assert_not_called()
    assert any("pid_reuse_detected_during_terminate_pid_77996" in e for e in info_b["inspection_errors"])
    assert info_b["descendant_cleanup_verified"] is False


def test_late_discovered_child_with_unverified_identity_is_not_killed_and_fails_verification() -> None:
    """Late-discovered child with unverified parent or missing create_time is NOT killed and verification fails."""
    import psutil
    from unittest.mock import MagicMock
    from platform_core.fsm.stage_d_preflight import _collect_descendants_by_token as real_collect

    # 1. Late child in final_found whose create_time() raises AccessDenied -> no kill(), fails verification
    unverified_late = MagicMock()
    unverified_late.pid = 77998
    unverified_late.is_running.return_value = True
    unverified_late.status.return_value = psutil.STATUS_RUNNING
    unverified_late.create_time.side_effect = psutil.AccessDenied(pid=77998)

    calls = {"n": 0}

    def _collect_unverified_late(run_token, *, parent_pid=None, **kwargs):
        if str(run_token or "").startswith("stage_d_stop_"):
            return real_collect(run_token, parent_pid=parent_pid, **kwargs)
        calls["n"] += 1
        if calls["n"] == 1:
            return [], []
        return [unverified_late], ["access_denied_parent_identity_pid_77997: denied"]

    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch())
    with patch(
        "platform_core.fsm.stage_d_preflight._collect_descendants_by_token",
        side_effect=_collect_unverified_late,
    ):
        res, exc, td = guard.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "print('DONE')"],
            stop_fn=noop_stage_d_stop,
            wall_deadline_sec=5.0,
        )

    unverified_late.kill.assert_not_called()
    assert res is None and isinstance(exc, StageDPreflightError)
    assert any("missing_late_descendant_create_time_pid_77998" in e for e in td["process_inspection_errors"])
    assert any("access_denied_parent_identity_pid_77997" in e for e in td["process_inspection_errors"])
    assert td["descendant_cleanup_verified"] is False
    assert td["processes_clean"] is False
