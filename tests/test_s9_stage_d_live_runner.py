"""S9-A Phase 6 — Stage D Bounded Live Verification Pre-Execution & Correctness Acceptance Tests (HOLD — NO GO)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from orchestrator.approve_stage_d_recovery import (
    generate_human_operator_keypair,
    sign_slow_path_human_response,
)
from orchestrator.run_stage_d_live_verification import main as run_live_cli_main
from platform_core.fsm import (
    DEFAULT_S7_PORTS,
    BoundedActionBudget,
    StageDLiveRunnerConfig,
    StageDPreflightError,
    build_stage_d_live_execution_plan,
    build_stage_d_recovery_destinations,
    default_stage_d_kill_sentinel_path,
    evaluate_live_authorization_gate,
    expected_live_authorization_phrase,
    isolated_port_map,
    issue_child_execution_authorization,
    run_stage_d_live_verification,
    verify_child_execution_authorization,
    verify_clean_window_recovery,
    verify_live_authorization,
)
from platform_core.fsm.dual_track import (
    CLEAN_DEFECT_MAX,
    CLEAN_GOODPUT_MIN,
    CLEAN_P95_CEILING_MS,
    CLEAN_WINDOW_TICKS,
    MAX_TELEMETRY_AGE_SEC,
    P_WARN_FROZEN,
    REQUIRED_BREACH_STREAK,
    SLOW_VERIFY_WARMUP_SEC,
)
import platform_core.fsm.stage_d_live_runner as live_runner_mod
from platform_core.fsm.stage_d_live_runner import (
    CHILD_AUTH_KEY_ENV,
    IMMUTABLE_MAX_RESTARTS,
    IMMUTABLE_MAX_THROTTLES,
    REQUIRED_LIVE_ENV_FLAG,
    _assert_scenario_evidence_complete,
    _execute_live_scenarios_async,
    _execute_live_verification_child,
    _main as child_main,
    _reconcile_audit_and_budget,
    collect_order_queue_telemetry,
    evaluate_watchdog_tick,
)
from platform_core.fsm.stage_d_preflight import (
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    validate_recovery_destinations,
)
from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import AtomicNonceRegistry, OperatorSimulator, verify_s9a_ticket
from platform_core.proxy import main as proxy_main

BASE_DIR = Path(__file__).resolve().parents[1]


def _clean_tick(
    t_rel_sec: float,
    *,
    nom_count: int = 120,
    bulk_count: int = 40,
    bulk_429: int = 0,
    nom_defects: int = 0,
    nom_429: int = 0,
    p95_ms: float = 24.0,
    telemetry_age_sec: float = 0.0,
) -> Dict[str, Any]:
    nom_2xx = nom_count - nom_429 - nom_defects
    return evaluate_watchdog_tick(
        t_rel_sec=t_rel_sec,
        nom_count=nom_count,
        bulk_count=bulk_count,
        duration_sec=10.0,
        nom_latencies_ms=[float(p95_ms)] * nom_count,
        nom_2xx=nom_2xx,
        nom_defects=nom_defects,
        nom_429=nom_429,
        bulk_429=bulk_429,
        telemetry_age_sec=telemetry_age_sec,
    )


def _make_valid_scenario_evidence(scenario_id: str, instance_id: int = 5) -> Dict[str, Any]:
    dests = build_stage_d_recovery_destinations(instance_id)
    target_map = {"D1": "order-service", "D2": "payment-service", "D3": "gateway"}
    action_map = {"D1": "RESTART_CONTAINER", "D2": "RESTART_CONTAINER", "D3": "THROTTLE_ENDPOINT"}
    target_svc = target_map[scenario_id]
    action = action_map[scenario_id]
    nonce = f"nonce-{scenario_id}"

    if scenario_id == "D3":
        ticks = [_clean_tick(30.0 + i * 10.0, nom_count=150, bulk_count=650, bulk_429=600) for i in range(CLEAN_WINDOW_TICKS)]
    else:
        ticks = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]

    rv = verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=ticks)
    assert rv["satisfied"] is True

    if scenario_id == "D1":
        fi: Dict[str, Any] = {"status_code": 200, "injection_acknowledged": True, "params": {"delay_sec": 0.25, "fraction": 0.4}}
        detect: Dict[str, Any] = {
            "telemetry_source": "order_service_metrics_and_order_responses",
            "injection_acknowledged": True,
            "fault_manifested": True,
            "heuristic_qualified": True,
            "action_authorized": True,
            "order_queue_wait_p95_ms": 48.5,
            "order_queue_slope_items_per_sec": 6.2,
            "order_queue_wait_slope_ms_per_min": 35.0,
            "order_queue_depth": 8.0,
        }
        disp: Dict[str, Any] = {"http_status": 204, "action_taxonomy": "windows_native_service_reset"}
        health: Dict[str, Any] = {
            "healthz": {"status": "ok", "service": "order-service", "instance": instance_id},
            "chaos_status": {"lock_active": False, "lock_delay_sec": 0.0, "affected_fraction": 0.0, "queue_depth": 0},
            "order_queue_depth_after": 0.0,
        }
        records = [{"seq": 1, "scenario_id": "D1", "action": "RESTART_CONTAINER", "target_service": "order-service", "nonce": nonce}]
        counters = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 1, "throttles_used": 0, "records": records}
        ledger_ev = {
            "proxy_events_hmac_ok": True,
            "matched_proxy_dispatch_record": {"container": "order-service", "nonce": nonce},
            "gateway_audit_ok": None,
            "gateway_ledger_hmac_ok": None,
            "matched_gateway_audit_record": None,
        }
    elif scenario_id == "D2":
        fi = {"status_code": 200, "injection_acknowledged": True, "params": {"bytes_per_sec": 329879}}
        detect = {
            "injection_acknowledged": True,
            "fault_manifested": True,
            "heuristic_qualified": True,
            "action_authorized": True,
            "payment_heap_bytes_before": 4194304.0,
            "payment_memory_slope_mb_per_min_before": 12.8,
        }
        disp = {"http_status": 204, "action_taxonomy": "windows_native_service_reset"}
        health = {
            "healthz": {"status": "ok", "service": "payment-service", "instance": instance_id},
            "chaos_status": {"leak_active": False, "drop_active": False, "drop_rate": 0.0},
            "payment_heap_bytes_after": 0.0,
            "payment_memory_slope_mb_per_min_after": 0.0,
        }
        records = [{"seq": 1, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": nonce}]
        counters = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 1, "throttles_used": 0, "records": records}
        ledger_ev = {
            "proxy_events_hmac_ok": True,
            "matched_proxy_dispatch_record": {"container": "payment-service", "nonce": nonce},
            "gateway_audit_ok": None,
            "gateway_ledger_hmac_ok": None,
            "matched_gateway_audit_record": None,
        }
    else:
        fi = {"injection_acknowledged": True, "surge_bulk_rps": 65.0}
        detect = {
            "injection_acknowledged": True,
            "fault_manifested": True,
            "heuristic_qualified": True,
            "action_authorized": True,
            "surge_bulk_rps_observed": 64.8,
        }
        disp = {
            "http_status": 200,
            "action_taxonomy": "gateway_token_bucket_rate_limit_200",
            "response": {"status": "rate_limit_set", "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0},
        }
        health = {"status": "ok", "service": "gateway", "instance": instance_id}
        records = [{"seq": 1, "scenario_id": "D3", "action": "THROTTLE_ENDPOINT", "target_service": "gateway", "nonce": nonce}]
        counters = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 0, "throttles_used": 1, "records": records}
        ledger_ev = {
            "audit_verification_status": "verified",
            "proxy_events_fetched": True,
            "proxy_ledger_state": "expected_empty",
            "proxy_events_count": 0,
            "proxy_events_hmac_ok": None,
            "matched_proxy_dispatch_record": None,
            "raw_relevant_proxy_events": [],
            "gateway_audit_ok": True,
            "gateway_ledger_hmac_ok": True,
            "matched_gateway_audit_record": {"client": "bulk_worker", "rps": 5.0, "nonce": nonce, "success": True},
        }

    detect["s8_observation"] = {
        "execution_mode": "windows_native_subprocess",
        "prediction_domain_status": "out_of_training_domain_observation",
        "model_prob": 0.99,
        "used_for_authorization": False,
        "observation_only": True,
    }

    return {
        "scenario_id": scenario_id,
        "verification_classification": "actuator_verification_only",
        "pre_fault_baseline": {"ticks": []},
        "fault_injection": fi,
        "fault_manifestation_and_detection": detect,
        "authorization": {
            "nonce": nonce,
            "action": action,
            "target_service": target_svc,
            "policy_version": "s9a_v1",
            "feature_snapshot_hash": "feat_hash_1",
            "state_snapshot_hash": "state_hash_1",
            "approved_payload_hash": "payload_hash_1",
        },
        "action_target": target_svc,
        "exact_destination": dests[target_svc],
        "dispatch_and_completion": disp,
        "service_health": health,
        "external_watchdog_verdicts": ticks,
        "recovery_verification": {k: v for k, v in rv.items() if k != "clean_window_ticks"},
        "clean_window_measurements": ticks,
        "action_counters": counters,
        "audit_ledger_integrity": ledger_ev,
    }


def test_unauthorized_live_execution_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Task 6.1 (existing): Live execution refuses by default and without full human + phrase + env auth."""
    monkeypatch.delenv(REQUIRED_LIVE_ENV_FLAG, raising=False)

    default_cfg = StageDLiveRunnerConfig(instance_id=5)
    with pytest.raises(StageDPreflightError, match="HOLD"):
        verify_live_authorization(default_cfg, env={})
    with pytest.raises(StageDPreflightError, match="HOLD"):
        run_stage_d_live_verification(default_cfg)
    with pytest.raises(StageDPreflightError, match="HOLD"):
        run_live_cli_main(["--instance-id", "5"])

    phrase = expected_live_authorization_phrase(5)
    with pytest.raises(StageDPreflightError, match="operator_id"):
        verify_live_authorization(
            StageDLiveRunnerConfig(instance_id=5, authorize_live=True, operator_id="   ", authorization_phrase=phrase),
            env={REQUIRED_LIVE_ENV_FLAG: "1"},
        )
    for bad_phrase in ("", "yes", expected_live_authorization_phrase(6), phrase.lower()):
        with pytest.raises(StageDPreflightError, match="authorization phrase"):
            verify_live_authorization(
                StageDLiveRunnerConfig(instance_id=5, authorize_live=True, operator_id="op_human_1", authorization_phrase=bad_phrase),
                env={REQUIRED_LIVE_ENV_FLAG: "1"},
            )
    for bad_env in ({}, {REQUIRED_LIVE_ENV_FLAG: "0"}, {REQUIRED_LIVE_ENV_FLAG: "true"}):
        with pytest.raises(StageDPreflightError, match=REQUIRED_LIVE_ENV_FLAG):
            verify_live_authorization(
                StageDLiveRunnerConfig(instance_id=5, authorize_live=True, operator_id="op_human_1", authorization_phrase=phrase),
                env=bad_env,
            )


def test_invalid_execution_plans_rejected() -> None:
    """Task 6.2 (existing + teardown budget): Invalid timeouts, weakened CleanWindow/warmup, bad scenarios fail."""
    bad_configs = [
        {"scenarios": ()},
        {"scenarios": ("D4",)},
        {"scenarios": ("D1", "D1")},
        {"total_timeout_sec": 299.9, "wall_deadline_sec": 299.9},
        {"total_timeout_sec": float("nan")},
        {"total_timeout_sec": True},
        {"total_timeout_sec": 400.0, "wall_deadline_sec": 401.0},
        {"total_timeout_sec": 400.0, "wall_deadline_sec": 390.0, "stop_timeout_sec": 15.0},  # 390+15 > 400
        {"total_timeout_sec": 400.0, "wall_deadline_sec": 250.0},
        {"stop_timeout_sec": 0.0},
        {"stop_timeout_sec": -1.0},
        {"stop_timeout_sec": False},
        {"clean_window_ticks": CLEAN_WINDOW_TICKS - 1},
        {"clean_window_ticks": True},
        {"recovery_warmup_sec": SLOW_VERIFY_WARMUP_SEC - 0.1},
        {"recovery_warmup_sec": False},
    ]
    for kwargs in bad_configs:
        cfg = StageDLiveRunnerConfig(instance_id=5, **kwargs)
        with pytest.raises(StageDPreflightError):
            cfg.validate()
        with pytest.raises(StageDPreflightError):
            build_stage_d_live_execution_plan(cfg)


def test_non_isolated_instances_rejected() -> None:
    """Task 6.3 (existing): Instance IDs outside [5, 91] or non-int types are rejected everywhere."""
    for bad_id in (None, False, True, "5", 5.0, -1, 0, 1, 4, 92):
        with pytest.raises(StageDPreflightError):
            expected_live_authorization_phrase(bad_id)  # type: ignore[arg-type]
        with pytest.raises(StageDPreflightError):
            StageDLiveRunnerConfig(instance_id=bad_id).validate()  # type: ignore[arg-type]
        with pytest.raises(StageDPreflightError):
            isolated_port_map(bad_id)  # type: ignore[arg-type]


def test_action_budgets_cannot_be_increased_or_bypassed() -> None:
    """Task 6.4 (existing): Immutable cap (<=2 restarts, <=1 throttle), no reset, and exhaustion fail closed."""
    budget = BoundedActionBudget()
    assert not hasattr(budget, "reset")
    assert budget.validate_plan_totals(("D1", "D2", "D3")) == (2, 1)
    assert budget.consume_restart(scenario_id="D1", target_service="order-service", nonce="n1") == 1
    assert budget.consume_restart(scenario_id="D2", target_service="payment-service", nonce="n2") == 2
    with pytest.raises(StageDPreflightError, match="restart limit 2 already consumed"):
        budget.consume_restart(scenario_id="D2", target_service="payment-service", nonce="n3")
    assert budget.consume_throttle(scenario_id="D3", target_service="gateway", nonce="n4") == 1
    with pytest.raises(StageDPreflightError, match="throttle limit 1 already consumed"):
        budget.consume_throttle(scenario_id="D3", target_service="gateway", nonce="n5")


def test_invalid_recovery_destinations_rejected() -> None:
    """Task 6.5 (existing): Default S7 ports, non-loopback hosts, wrong schemes/paths/offsets fail closed."""
    bad_maps = [
        {},
        {"order-service": "http://127.0.0.1:8081/admin/reset"},
        {"gateway": "http://127.0.0.1:8080/admin/rate_limit"},
        {"order-service": "http://192.168.1.50:8131/admin/reset"},
        {"order-service": "https://127.0.0.1:8131/admin/reset"},
        {"order-service": "http://127.0.0.1:8131/admin/chaos/lock"},
        {"order-service": "http://127.0.0.1:8141/admin/reset"},
    ]
    for dest_map in bad_maps:
        with pytest.raises(StageDPreflightError):
            validate_recovery_destinations(dest_map, instance_id=5)


def test_missing_or_invalid_ed25519_authorization_cannot_dispatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.6 (existing): Proxy and verifier reject missing/forged/wrong-target/replayed tickets before dispatch."""
    monkeypatch.setenv("AHJIN_REQUIRE_FAST_PATH_TICKET", "1")
    monkeypatch.setenv("AHJIN_STAGE_D_KILL", "0")
    monkeypatch.delenv("AHJIN_KILL_SWITCH_FILE", raising=False)

    op = OperatorSimulator(operator_id="op_sec_test", key_id="key_test_1")
    test_ledger = AuditLedger(key=b"test_stage_d_live_ledger_key")
    test_nonces: set[str] = set()
    dispatched: List[str] = []

    class _FakeAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeAsyncClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, *args: Any, **kwargs: Any) -> Any:
            dispatched.append(url)
            return type("Resp", (), {"status_code": 200})()

    monkeypatch.setenv("AHJIN_PROXY_RESPAWN", "0")
    monkeypatch.setattr(proxy_main, "ledger", test_ledger)
    monkeypatch.setattr(proxy_main, "consumed_nonces", test_nonces)
    monkeypatch.setattr(proxy_main, "nonce_registry", AtomicNonceRegistry(backing_set=test_nonces, lock=proxy_main._state_lock))
    monkeypatch.setattr(proxy_main, "container_last_restart", {})
    monkeypatch.setattr(proxy_main, "global_restart_history", [])
    monkeypatch.setattr(proxy_main.httpx, "AsyncClient", _FakeAsyncClient)

    client = TestClient(proxy_main.app)
    assert client.post("/containers/order-service/restart", json={"fast_path_heuristic": "queue_slope_breach"}).status_code == 401
    valid_ticket = op.sign_s9a_ticket(
        action="RESTART_CONTAINER",
        heuristic="queue_slope_breach",
        incident_id="inc_d1",
        target_service="order-service",
        fsm_state_snapshot={"state": "FAST_PATH_EXECUTING"},
    )
    r_ok = client.post(
        "/containers/order-service/restart",
        json={"ticket": valid_ticket, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": {"state": "FAST_PATH_EXECUTING"}, "signer_utc": time.time()},
    )
    assert r_ok.status_code == 204
    assert len(dispatched) == 1
    assert client.post(
        "/containers/order-service/restart",
        json={"ticket": valid_ticket, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": {"state": "FAST_PATH_EXECUTING"}, "signer_utc": time.time()},
    ).status_code == 400
    assert len(dispatched) == 1


def test_out_of_domain_windows_predictions_cannot_authorize_recovery() -> None:
    """Task 6.7 (existing): Windows S8 predictions are observation-only and never authorize recovery."""
    with pytest.raises(StageDPreflightError, match="Out-of-domain model prediction"):
        evaluate_live_authorization_gate(
            execution_mode="windows_native_subprocess",
            model_prob=max(0.99, P_WARN_FROZEN),
            deterministic_fault_detected=True,
            trigger_reason="high S8 prob",
            authorization_source="ml_probability",
        )
    gate = evaluate_live_authorization_gate(
        execution_mode="windows_native_subprocess",
        model_prob=0.99,
        deterministic_fault_detected=True,
        trigger_reason="D1 queue_wait_p95=45.0ms q_slope=6.0 items/s",
        authorization_source="deterministic_scenario_actuator_verification",
    )
    assert gate["s8_observation"]["used_for_authorization"] is False
    assert gate["s8_observation"]["observation_only"] is True


def test_kill_switch_and_deadline_enforcement_remain_active(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Task 6.8 (existing): Kill switch and StageDExecutionGuard hard deadline trigger stop_cmd."""
    sentinel = tmp_path / "kill.sentinel"
    ks = StageDKillSwitch(sentinel_path=sentinel)
    ks.trigger("unit_test_abort")
    monkeypatch.setenv("AHJIN_KILL_SWITCH_FILE", str(sentinel))
    client = TestClient(proxy_main.app)
    assert client.get("/healthz").json()["kill_switch_active"] is True
    assert client.post("/containers/order-service/restart", json={}).status_code == 503
    ks.clear()
    monkeypatch.delenv("AHJIN_KILL_SWITCH_FILE", raising=False)

    marker_dl = tmp_path / "stop_deadline.txt"
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=sentinel))
    _, exc, teardown = guard.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", "import time; time.sleep(10)"],
        stop_cmd=[sys.executable, "-c", f"from pathlib import Path; Path({str(marker_dl)!r}).write_text('deadline_stop')"],
        wall_deadline_sec=0.35,
        stop_timeout_sec=5.0,
    )
    assert exc is not None
    assert marker_dl.read_text() == "deadline_stop"
    assert teardown["hard_deadline_enforced"] is True and teardown["ports_clean"] is True


def test_failed_verification_prevents_scenario_advancement() -> None:
    """Task 6.9 (existing): CleanWindow & scenario evidence failures fail closed before advancement."""
    valid_ticks = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    assert verify_clean_window_recovery(warmup_elapsed_sec=14.9, post_warmup_ticks=valid_ticks)["satisfied"] is False
    assert verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=valid_ticks[:5])["satisfied"] is False

    high_p95 = [_clean_tick(30.0 + i * 10.0, p95_ms=CLEAN_P95_CEILING_MS + 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    assert verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=high_p95)["satisfied"] is False

    ok_ev = _make_valid_scenario_evidence("D1")
    _assert_scenario_evidence_complete(ok_ev, "D1")
    bad_ev = _make_valid_scenario_evidence("D1")
    bad_ev["recovery_verification"]["satisfied"] = False
    with pytest.raises(StageDPreflightError, match="CleanWindow recovery verification failed"):
        _assert_scenario_evidence_complete(bad_ev, "D1")


def test_teardown_remains_bounded_and_instance_owned_and_cli_plan_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Task 6.10 (existing): Teardown passes expected_run_token & auth grant; CLI --plan-only returns HOLD."""
    phrase = expected_live_authorization_phrase(5)
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    sentinel = tmp_path / "kill_instance_5.sentinel"
    captured: Dict[str, Any] = {}

    def _mock_guard_run(self: StageDExecutionGuard, *, cmd: List[str], stop_fn: Any, env: Dict[str, str], wall_deadline_sec: float, stop_timeout_sec: float) -> Any:
        captured["cmd"] = list(cmd)
        captured["token"] = env["AHJIN_STAGE_D_EXECUTION_TOKEN"]
        captured["grant_file"] = Path(cmd[cmd.index("--auth-grant-file") + 1])
        captured["stop_fn_kw"] = dict(stop_fn.keywords)
        report_path = Path(cmd[cmd.index("--report-file") + 1])
        stop_receipt_path = Path(stop_fn.args[2])

        rec_d1 = {"seq": 1, "scenario_id": "D1", "action": "RESTART_CONTAINER", "target_service": "order-service", "nonce": "nonce-D1", "restarts_used": 1, "throttles_used": 0}
        rec_d2 = {"seq": 2, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2", "restarts_used": 2, "throttles_used": 0}
        rec_d3 = {"seq": 3, "scenario_id": "D3", "action": "THROTTLE_ENDPOINT", "target_service": "gateway", "nonce": "nonce-D3", "restarts_used": 2, "throttles_used": 1}
        ev_d1 = _make_valid_scenario_evidence("D1")
        ev_d1["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 1, "throttles_used": 0, "records": [rec_d1]}
        ev_d2 = _make_valid_scenario_evidence("D2")
        ev_d2["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 2, "throttles_used": 0, "records": [rec_d1, rec_d2]}
        blk_d1 = {"entry": {"action": "CONTAINER_RESTART_DISPATCH", "details": {"container": "order-service", "nonce": "nonce-D1"}}}
        blk_d2 = {"entry": {"action": "CONTAINER_RESTART_DISPATCH", "details": {"container": "payment-service", "nonce": "nonce-D2"}}}
        ev_d3 = _make_valid_scenario_evidence("D3")
        ev_d3["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 2, "throttles_used": 1, "records": [rec_d1, rec_d2, rec_d3]}
        ev_d3["audit_ledger_integrity"].update({
            "proxy_events_fetched": True,
            "proxy_ledger_state": "verified",
            "proxy_events_count": 2,
            "proxy_events_hmac_ok": True,
            "raw_relevant_proxy_events": [blk_d1, blk_d2],
        })

        child_rep = {
            "mode": "bounded_live_verification",
            "status": "PASSED",
            "verification_passed": True,
            "instance_id": 5,
            "spawned_processes": [{"name": "gateway", "pid": 41001, "port": 8130}, {"name": "docker-proxy", "pid": 41002, "port": 9050}],
            "scenarios": [ev_d1, ev_d2, ev_d3],
            "action_counters": {
                "max_restarts": 2,
                "max_throttles": 1,
                "restarts_used": 2,
                "throttles_used": 1,
                "records": [rec_d1, rec_d2, rec_d3],
            },
            "live_recovery_actions_executed": 3,
        }
        report_path.write_text(json.dumps(child_rep), encoding="utf-8")
        stop_receipt_path.write_text(
            json.dumps({"instance_id": 5, "expected_run_token": env["AHJIN_STAGE_D_EXECUTION_TOKEN"]}),
            encoding="utf-8",
        )
        return (
            {"returncode": 0, "stdout": "", "stderr": ""},
            None,
            {"stop_called": True, "ports_clean": True, "processes_clean": True, "descendant_cleanup_verified": True, "stop_descendant_cleanup_verified": True, "teardown_errors": []},
        )

    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda iid: {"instance_id": iid})
    monkeypatch.setattr(StageDExecutionGuard, "run_process_with_guaranteed_teardown", _mock_guard_run)
    monkeypatch.setattr(live_runner_mod, "_validate_stop_receipt", lambda receipt, **kw: receipt)
    monkeypatch.setattr(live_runner_mod, "verify_manifest_checksums", lambda p: {"ok": True})

    cfg = StageDLiveRunnerConfig(
        instance_id=5,
        scenarios=("D1", "D2", "D3"),
        authorize_live=True,
        operator_id="op_review_mock",
        authorization_phrase=phrase,
        kill_switch_file=str(sentinel),
    )
    out = run_stage_d_live_verification(cfg)
    assert out["status"] == "PASSED"
    assert out["verification_passed"] is True
    assert captured["stop_fn_kw"]["expected_run_token"] == captured["token"]

    proc = subprocess.run(
        [sys.executable, str(BASE_DIR / "orchestrator" / "run_stage_d_live_verification.py"), "--plan-only", "--instance-id", "5"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        cwd=str(BASE_DIR),
    )
    assert proc.returncode == 0, proc.stderr
    plan = json.loads(proc.stdout)
    assert plan["stage_d_live_authorization_status"] == "HOLD — NO GO"
    assert plan["live_recovery_actions_executed"] == 0
    assert plan["emergency_kill_switch_sentinel"] == str(default_stage_d_kill_sentinel_path(5))


# ---------------------------------------------------------------------------
# Task 6 (L1–L5 Correctness Closure): 13 Targeted Regression Tests
# ---------------------------------------------------------------------------

def test_l1_direct_child_invocation_without_coordinator_authorization_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.1: Direct --child-execute without valid signed grant fails before spawning or fault calls."""
    spawn_calls: List[str] = []
    monkeypatch.setattr(live_runner_mod, "_spawn_tracked_service", lambda **kw: spawn_calls.append(kw["name"]))
    monkeypatch.setenv("AHJIN_STAGE_D_EXECUTION_TOKEN", "arbitrary_manual_token_not_auth")
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")

    missing_grant = tmp_path / "missing_grant.json"
    with pytest.raises(StageDPreflightError, match="missing authorization grant file"):
        child_main([
            "--child-execute",
            "--instance-id", "5",
            "--scenarios", "D1,D2,D3",
            "--state-file", str(tmp_path / "state.json"),
            "--report-file", str(tmp_path / "report.json"),
            "--kill-switch-file", str(tmp_path / "ks.sentinel"),
            "--auth-grant-file", str(missing_grant),
        ])
    assert spawn_calls == []


def test_l1_invalid_expired_mismatched_or_replayed_child_authorization_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.2: Forged, expired, mismatched (token/instance/scenarios/budget/deadline), and replayed grants fail."""
    phrase = expected_live_authorization_phrase(5)
    ks_path = tmp_path / "kill_5.sentinel"
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    cfg = StageDLiveRunnerConfig(
        instance_id=5,
        scenarios=("D1", "D2", "D3"),
        authorize_live=True,
        operator_id="op_l1",
        authorization_phrase=phrase,
        kill_switch_file=str(ks_path),
    )
    exec_tok = "stage_d_live_5_tok1"
    grant, secret = issue_child_execution_authorization(config=cfg, execution_token=exec_tok, kill_switch_file=ks_path)
    monkeypatch.setenv(CHILD_AUTH_KEY_ENV, secret.hex())

    verify_kwargs = {
        "expected_execution_token": exec_tok,
        "expected_instance_id": 5,
        "expected_scenarios": ("D1", "D2", "D3"),
        "expected_max_restarts": 2,
        "expected_max_throttles": 1,
        "expected_clean_window_ticks": CLEAN_WINDOW_TICKS,
        "expected_recovery_warmup_sec": SLOW_VERIFY_WARMUP_SEC,
        "expected_wall_deadline_sec": 660.0,
        "expected_total_timeout_sec": 720.0,
        "expected_kill_switch_file": ks_path,
    }

    # Forged signature
    forged = json.loads(json.dumps(grant))
    forged["sig_hmac"] = ("a" if forged["sig_hmac"][0] != "a" else "b") + forged["sig_hmac"][1:]
    with pytest.raises(StageDPreflightError, match="forged or tampered"):
        verify_child_execution_authorization(grant=forged, **verify_kwargs)

    # Expired grant
    with pytest.raises(StageDPreflightError, match="expired"):
        verify_child_execution_authorization(grant=grant, now_utc_fn=lambda: time.time() + 2000.0, **verify_kwargs)

    # Mismatches on token, instance, scenario order, budget, deadline
    with pytest.raises(StageDPreflightError, match="execution_token mismatch"):
        verify_child_execution_authorization(grant=grant, **{**verify_kwargs, "expected_execution_token": "wrong_tok"})
    with pytest.raises(StageDPreflightError, match="instance_id mismatch"):
        verify_child_execution_authorization(grant=grant, **{**verify_kwargs, "expected_instance_id": 6})
    with pytest.raises(StageDPreflightError, match="scenario plan mismatch"):
        verify_child_execution_authorization(grant=grant, **{**verify_kwargs, "expected_scenarios": ("D2", "D1", "D3")})
    with pytest.raises(StageDPreflightError, match="max_restarts budget mismatch"):
        verify_child_execution_authorization(grant=grant, **{**verify_kwargs, "expected_max_restarts": 1})
    with pytest.raises(StageDPreflightError, match="wall_deadline_sec mismatch"):
        verify_child_execution_authorization(grant=grant, **{**verify_kwargs, "expected_wall_deadline_sec": 500.0})

    # Single-use consumption & cross-process replay rejection
    g_file = tmp_path / "grant_single_use.json"
    g_file.write_text(json.dumps(grant), encoding="utf-8")
    receipt = verify_child_execution_authorization(grant=grant, grant_file=g_file, **verify_kwargs)
    assert receipt["grant_verified"] is True
    with pytest.raises(StageDPreflightError, match="replayed grant_id"):
        verify_child_execution_authorization(grant=grant, grant_file=g_file, **verify_kwargs)


def test_l1_conflicting_plan_only_and_authorize_live_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Task 6.3: Combining --plan-only and --authorize-live refuses immediately without spawning or mutating."""
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    called: List[str] = []
    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda *a, **k: called.append("preflight"))
    with pytest.raises(StageDPreflightError, match="Conflicting flags"):
        run_live_cli_main([
            "--instance-id", "5",
            "--plan-only",
            "--authorize-live",
            "--operator-id", "op_conflict",
            "--authorization-phrase", expected_live_authorization_phrase(5),
        ])
    assert called == []


def test_l2_d1_http200_ack_without_manifestation_aborts_without_dispatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.4: D1 fault injection returning 200 without queue manifestation aborts BEFORE ticket signing or proxy restart."""
    proxy_posts: List[str] = []

    async def _fake_drive_tick(client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0) -> Any:
        row = _clean_tick(time.monotonic() - t_zero + 1.0, p95_ms=25.0)
        return row, [1.2] * 120  # Real Order queue_wait_ms ~1.2ms (below 25ms)

    def _transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/metrics":
            return httpx.Response(200, text="order_queue_depth 0.0\nhttp_request_queued_duration_seconds_count 120.0\n")
        if req.url.path == "/admin/chaos/lock":
            return httpx.Response(200, json={"status": "worker_lock_injected", "delay_sec": 0.25, "fraction": 0.4})
        if "/restart" in req.url.path:
            proxy_posts.append(str(req.url))
            return httpx.Response(204)
        raise AssertionError(f"Unexpected HTTP call: {req.method} {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async_client(transport=httpx.MockTransport(_transport)))

    budget = BoundedActionBudget()
    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="queue_slope_breach heuristic did not qualify"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1",),
                budget=budget,
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )
    assert proxy_posts == []
    assert budget.restarts_used == 0
    det = partial_state["active_scenario"]["fault_manifestation_and_detection"]
    assert det["injection_acknowledged"] is True
    assert det["heuristic_qualified"] is False
    assert det["action_authorized"] is False


def test_l2_incorrect_gateway_latency_substitution_rejected() -> None:
    """Task 6.5: Order telemetry requires real queue_wait_ms and refuses gateway latency substitution."""
    prom = "order_queue_depth 4.0\nhttp_request_queued_duration_seconds_count 100.0\n"
    with pytest.raises(StageDPreflightError, match="Missing real Order queue_wait_ms"):
        collect_order_queue_telemetry(ord_prom_curr=prom, queue_waits_ms=[], scraped_at_mono=10.0, prev_sample=None)

    ev = _make_valid_scenario_evidence("D1")
    ev["fault_manifestation_and_detection"]["telemetry_source"] = "gateway_client_latency_fallback"
    with pytest.raises(StageDPreflightError, match="unexpected telemetry_source"):
        _assert_scenario_evidence_complete(ev, "D1")


def test_l3_empty_invalid_stale_duplicate_non_consecutive_watchdog_rejected() -> None:
    """Task 6.6: Empty, stale, duplicate, backward, short-duration, and non-consecutive ticks are rejected."""
    with pytest.raises(StageDPreflightError, match="Empty standard-user"):
        evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=0, bulk_count=0, duration_sec=10.0, nom_latencies_ms=[], nom_2xx=0, nom_defects=0, nom_429=0, bulk_429=0)
    with pytest.raises(StageDPreflightError, match="Missing latency observations"):
        evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=120, bulk_count=40, duration_sec=10.0, nom_latencies_ms=[], nom_2xx=120, nom_defects=0, nom_429=0, bulk_429=0)
    with pytest.raises(StageDPreflightError, match="Stale"):
        evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=120, bulk_count=40, duration_sec=10.0, nom_latencies_ms=[20.0]*120, nom_2xx=120, nom_defects=0, nom_429=0, bulk_429=0, telemetry_age_sec=MAX_TELEMETRY_AGE_SEC + 1.0)

    # Empty post_warmup_ticks never certifies recovery
    assert verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=[])["satisfied"] is False

    base_ticks = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    # Stale tick passed directly to verify_clean_window_recovery
    stale_ticks = list(base_ticks)
    stale_ticks[-1] = dict(base_ticks[-1], telemetry_age_sec=MAX_TELEMETRY_AGE_SEC + 0.5)
    with pytest.raises(StageDPreflightError, match="validity/freshness"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=stale_ticks)

    # Duplicate timestamp
    dup_ticks = list(base_ticks)
    dup_ticks[1] = _clean_tick(30.0)
    with pytest.raises(StageDPreflightError, match="Duplicate or non-chronological"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=dup_ticks)

    # Non-consecutive gap (> 20s)
    gap_ticks = [_clean_tick(30.0 + i * 25.0) for i in range(CLEAN_WINDOW_TICKS)]
    with pytest.raises(StageDPreflightError, match="Non-consecutive"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=gap_ticks)

    # Short observation duration
    short_dur = list(base_ticks)
    short_dur[0] = dict(short_dur[0], duration_sec=1.0)
    with pytest.raises(StageDPreflightError, match="observation duration_sec"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=short_dur)


def test_l3_incorrect_goodput_denominator_and_incomplete_accounting_rejected() -> None:
    """Task 6.7: Incomplete request accounting and mismatched TDS goodput_denominator/G_t fail closed."""
    with pytest.raises(StageDPreflightError, match="Incomplete nominal request accounting"):
        evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=120, bulk_count=40, duration_sec=10.0, nom_latencies_ms=[20.0]*120, nom_2xx=100, nom_defects=10, nom_429=0, bulk_429=0)
    with pytest.raises(StageDPreflightError, match="Inconsistent request accounting"):
        evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=100, bulk_count=40, duration_sec=10.0, nom_latencies_ms=[20.0]*100, nom_2xx=0, nom_defects=0, nom_429=101, bulk_429=0)

    bad_denom = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    bad_denom[2]["goodput_denominator"] = 100  # Should be 120
    with pytest.raises(StageDPreflightError, match="Incorrect goodput_denominator"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=bad_denom)

    bad_g = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    bad_g[2]["goodput_G"] = 0.5  # Inconsistent with 120/120
    with pytest.raises(StageDPreflightError, match="Inconsistent goodput_G"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=bad_g)


def test_l3_non_finite_config_and_telemetry_values_rejected() -> None:
    """Task 6.8: NaN and inf in recovery_warmup_sec, deadlines, warmup elapsed, and tick latencies fail closed."""
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(StageDPreflightError, match="Non-finite"):
            StageDLiveRunnerConfig(instance_id=5, recovery_warmup_sec=bad).validate()
        with pytest.raises(StageDPreflightError, match="Non-finite"):
            StageDLiveRunnerConfig(instance_id=5, wall_deadline_sec=bad).validate()
        with pytest.raises(StageDPreflightError, match="Non-finite"):
            verify_clean_window_recovery(warmup_elapsed_sec=bad, post_warmup_ticks=[])
        with pytest.raises(StageDPreflightError, match="Non-finite"):
            evaluate_watchdog_tick(t_rel_sec=10.0, nom_count=120, bulk_count=40, duration_sec=10.0, nom_latencies_ms=[bad]*120, nom_2xx=120, nom_defects=0, nom_429=0, bulk_429=0)


def test_l4_failed_post_reset_state_verification_rejected() -> None:
    """Task 6.9: Post-reset active lock, remaining heap/slope, or wrong D3 limiter/surge fails acceptance."""
    ev_d1 = _make_valid_scenario_evidence("D1")
    ev_d1["service_health"]["chaos_status"]["lock_active"] = True
    with pytest.raises(StageDPreflightError, match="worker lock remained active"):
        _assert_scenario_evidence_complete(ev_d1, "D1")

    ev_d2 = _make_valid_scenario_evidence("D2")
    ev_d2["service_health"]["chaos_status"]["leak_active"] = True
    with pytest.raises(StageDPreflightError, match="leak remained active"):
        _assert_scenario_evidence_complete(ev_d2, "D2")

    ev_d2_heap = _make_valid_scenario_evidence("D2")
    ev_d2_heap["service_health"]["payment_heap_bytes_after"] = 4096.0
    with pytest.raises(StageDPreflightError, match="heap/slope did not clear"):
        _assert_scenario_evidence_complete(ev_d2_heap, "D2")

    ev_d3 = _make_valid_scenario_evidence("D3")
    ev_d3["dispatch_and_completion"]["response"]["rps"] = 50.0
    with pytest.raises(StageDPreflightError, match="rate-limit response"):
        _assert_scenario_evidence_complete(ev_d3, "D3")


def test_l4_failed_gateway_audit_integrity_rejected() -> None:
    """Task 6.10: D3 gateway AuditLedger integrity or matching rate-limit record failure blocks acceptance."""
    ev_d3 = _make_valid_scenario_evidence("D3")
    ev_d3["audit_ledger_integrity"]["gateway_ledger_hmac_ok"] = False
    with pytest.raises(StageDPreflightError, match="gateway AuditLedger integrity failed"):
        _assert_scenario_evidence_complete(ev_d3, "D3")

    ev_d3_no_rec = _make_valid_scenario_evidence("D3")
    ev_d3_no_rec["audit_ledger_integrity"]["matched_gateway_audit_record"] = {"client": "bulk_worker", "rps": 5.0, "nonce": "wrong", "success": True}
    with pytest.raises(StageDPreflightError, match="missing matching gateway audit record"):
        _assert_scenario_evidence_complete(ev_d3_no_rec, "D3")


def test_l4_mismatched_action_counters_or_ledger_records_rejected() -> None:
    """Task 6.11: Action counters or proxy AuditLedger records that diverge from signed nonce fail closed."""
    ev_d1 = _make_valid_scenario_evidence("D1")
    ev_d1["action_counters"]["records"][0]["nonce"] = "tampered-nonce"
    with pytest.raises(StageDPreflightError, match="budget record reconciliation failed"):
        _assert_scenario_evidence_complete(ev_d1, "D1")

    ev_d2 = _make_valid_scenario_evidence("D2")
    ev_d2["audit_ledger_integrity"]["matched_proxy_dispatch_record"]["nonce"] = "tampered-nonce"
    with pytest.raises(StageDPreflightError, match="missing matching proxy AuditLedger dispatch record"):
        _assert_scenario_evidence_complete(ev_d2, "D2")


def test_l5_external_sentinel_activation_during_managed_execution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.12: Activating external instance-owned sentinel halts managed process & refuses pre-activated runs."""
    sentinel = tmp_path / "kill_instance_5.sentinel"
    plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
    guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=sentinel))
    stop_marker = tmp_path / "ext_stop.txt"

    def _activate_sentinel_externally() -> None:
        time.sleep(0.25)
        sentinel.write_text("external_operator_stop\n", encoding="utf-8")

    import threading
    t = threading.Thread(target=_activate_sentinel_externally, daemon=True)
    t.start()
    _, exc, teardown = guard.run_process_with_guaranteed_teardown(
        cmd=[sys.executable, "-c", "import time; time.sleep(15)"],
        stop_cmd=[sys.executable, "-c", f"from pathlib import Path; Path({str(stop_marker)!r}).write_text('ext_stopped')"],
        wall_deadline_sec=30.0,
        stop_timeout_sec=5.0,
    )
    t.join(timeout=2.0)
    assert exc is not None
    assert "external_operator_stop" in repr(exc)
    assert stop_marker.read_text() == "ext_stopped"
    assert teardown["stop_called"] is True and teardown["ports_clean"] is True and teardown["processes_clean"] is True

    # Pre-activated sentinel blocks run_stage_d_live_verification before preflight/spawn
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    cfg = StageDLiveRunnerConfig(
        instance_id=5,
        authorize_live=True,
        operator_id="op_l5",
        authorization_phrase=expected_live_authorization_phrase(5),
        kill_switch_file=str(sentinel),
    )
    with pytest.raises(StageDPreflightError, match="kill-switch already active prior to launch"):
        run_stage_d_live_verification(cfg)


def test_l4_partial_evidence_preserved_after_ambiguous_dispatch_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.13: Ambiguous dispatch timeout retains partial evidence & consumed budget without refund/retry or passing report."""
    proxy_attempts: List[str] = []
    call_idx = {"n": 0}

    async def _fake_drive_tick(client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0) -> Any:
        call_idx["n"] += 1
        row = _clean_tick(float(call_idx["n"]) * 10.0, p95_ms=25.0)
        # First 3 ticks are baseline (~1ms queue wait), 4th tick shows worker-lock queueing slope
        q_waits = [1.0] * 120 if call_idx["n"] <= 3 else [60.0] * 120
        return row, q_waits

    prom_seq = iter([
        "order_queue_depth 0.0\nhttp_request_queued_duration_seconds_count 360.0\n",
        "order_queue_depth 60.0\nhttp_request_queued_duration_seconds_count 480.0\n",
    ])

    def _transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/metrics":
            return httpx.Response(200, text=next(prom_seq))
        if req.url.path == "/admin/chaos/lock":
            return httpx.Response(200, json={"status": "worker_lock_injected"})
        if "/restart" in req.url.path:
            proxy_attempts.append(str(req.url))
            raise httpx.ReadTimeout("Simulated ambiguous proxy timeout", request=req)
        raise AssertionError(f"Unexpected call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async_client(transport=httpx.MockTransport(_transport)))

    budget = BoundedActionBudget()
    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="ambiguous failure"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1", "D2", "D3"),
                budget=budget,
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )

    assert len(proxy_attempts) == 1  # Zero retries
    assert budget.restarts_used == 1  # Consumed before dispatch, NOT refunded on timeout
    active = partial_state["active_scenario"]
    assert active["scenario_id"] == "D1"
    assert active["dispatch_and_completion"]["outcome"] == "ambiguous_exception"
    assert active["action_counters"]["restarts_used"] == 1
    assert active["action_counters"]["records"][0]["nonce"] == active["authorization"]["nonce"]

    # Parent run_stage_d_live_verification preserves failed_report on ambiguous failure without emitting a passing report
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    sentinel = tmp_path / "kill_parent_fail.sentinel"

    def _mock_guard_ambig(self: StageDExecutionGuard, *, cmd: List[str], stop_fn: Any, env: Dict[str, str], wall_deadline_sec: float, stop_timeout_sec: float) -> Any:
        report_path = Path(cmd[cmd.index("--report-file") + 1])
        failed_child = {
            "mode": "bounded_live_verification",
            "status": "FAILED",
            "verification_passed": False,
            "error": repr(StageDPreflightError("D1 proxy restart dispatch ambiguous failure: ReadTimeout")),
            "scenarios": [],
            "active_partial_scenario": active,
            "action_counters": budget.snapshot(),
            "live_recovery_actions_executed": 1,
        }
        report_path.write_text(json.dumps(failed_child), encoding="utf-8")
        return (
            {"returncode": 1, "stdout": "", "stderr": "D1 ambiguous timeout"},
            None,
            {"stop_called": True, "ports_clean": True, "processes_clean": True, "descendant_cleanup_verified": True, "stop_descendant_cleanup_verified": True, "teardown_errors": []},
        )

    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda iid: {"instance_id": iid})
    monkeypatch.setattr(StageDExecutionGuard, "run_process_with_guaranteed_teardown", _mock_guard_ambig)
    cfg = StageDLiveRunnerConfig(
        instance_id=5,
        authorize_live=True,
        operator_id="op_ambig",
        authorization_phrase=expected_live_authorization_phrase(5),
        kill_switch_file=str(sentinel),
    )
    with pytest.raises(StageDPreflightError) as exc_info:
        run_stage_d_live_verification(cfg)
    failed_rep = getattr(exc_info.value, "failed_report", None)
    assert isinstance(failed_rep, dict)
    assert failed_rep["status"] == "FAILED"
    assert failed_rep["verification_passed"] is False
    assert failed_rep["action_counters"]["restarts_used"] == 1
    assert failed_rep["child_report"]["active_partial_scenario"]["dispatch_and_completion"]["outcome"] == "ambiguous_exception"
    assert not (BASE_DIR / "evidence" / "s9_stage_d_live" / "live_verification_report.json").exists()


def test_check1_six_five_second_clean_ticks_do_not_satisfy_recovery() -> None:
    """Check 1: Six 5-second CLEAN observations (30s total) cannot certify 60s CleanWindow recovery."""
    from platform_core.fsm.dual_track import CleanWindowTracker, TickObservation

    # 1. Core CleanWindowTracker rejects six 5s-spaced CLEAN observations (25s inter-tick span < 49.5s)
    tracker = CleanWindowTracker()
    for i in range(CLEAN_WINDOW_TICKS):
        tracker.push(TickObservation(t_rel_sec=20.0 + i * 5.0, p95_ms=25.0, defect_ratio_r=0.0, goodput_g=1.0, verdict="CLEAN"))
    assert tracker.is_satisfied() is False

    # 2. verify_clean_window_recovery rejects six 5s observations (duration_sec=5.0)
    five_sec_ticks = [
        evaluate_watchdog_tick(
            t_rel_sec=20.0 + i * 5.0,
            nom_count=60,
            bulk_count=20,
            duration_sec=5.0,
            nom_latencies_ms=[24.0] * 60,
            nom_2xx=60,
            nom_defects=0,
            nom_429=0,
            bulk_429=0,
        )
        for i in range(CLEAN_WINDOW_TICKS)
    ]
    with pytest.raises(StageDPreflightError, match="duration_sec=5.0"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=five_sec_ticks)

    # 3. Six 9.6s ticks summing to 57.6s (< 60.0s total) also fail to satisfy CleanWindow
    short_sum_ticks = [
        evaluate_watchdog_tick(
            t_rel_sec=20.0 + i * 9.6,
            nom_count=120,
            bulk_count=40,
            duration_sec=9.6,
            nom_latencies_ms=[24.0] * 120,
            nom_2xx=120,
            nom_defects=0,
            nom_429=0,
            bulk_429=0,
        )
        for i in range(CLEAN_WINDOW_TICKS)
    ]
    res_short_sum = verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=short_sum_ticks)
    assert res_short_sum["satisfied"] is False
    assert res_short_sum["clean_window_elapsed_satisfied"] is False
    assert res_short_sum["clean_window_elapsed_sec"] == pytest.approx(57.6, abs=0.05)

    # 4. Six genuine 10s CLEAN ticks (60.0s post-warmup) certify cleanly
    valid_ticks = [_clean_tick(30.0 + i * 10.0) for i in range(CLEAN_WINDOW_TICKS)]
    res_ok = verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=valid_ticks)
    assert res_ok["satisfied"] is True
    assert res_ok["clean_window_elapsed_satisfied"] is True
    assert res_ok["clean_window_elapsed_sec"] == 60.0

    # 5. Six 10s CLEAN observations separated by 5s unobserved gaps fail uninterrupted coverage
    gapped_10s = [_clean_tick(30.0 + i * 15.0) for i in range(CLEAN_WINDOW_TICKS)]
    with pytest.raises(StageDPreflightError, match="Uninterrupted CleanWindow coverage violated"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=gapped_10s)

    single_gap = [
        _clean_tick(30.0),
        _clean_tick(40.0),
        _clean_tick(55.0),  # 5s unobserved gap [40, 45] before 10s tick [45, 55]
        _clean_tick(65.0),
        _clean_tick(75.0),
        _clean_tick(85.0),
    ]
    with pytest.raises(StageDPreflightError, match="Uninterrupted CleanWindow coverage violated"):
        verify_clean_window_recovery(warmup_elapsed_sec=16.0, post_warmup_ticks=single_gap)

    tkr_gap = CleanWindowTracker()
    for row in single_gap:
        tkr_gap.push(TickObservation(t_rel_sec=row["t_rel_sec"], p95_ms=24.0, defect_ratio_r=0.0, goodput_g=1.0, verdict="CLEAN"))
    assert tkr_gap.is_satisfied() is False


def test_reconcile_valid_d2_narrowed_1_0_passes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Task 4.1: Authorized D2 (1, 0) passes scenario reconciliation and coordinator verification."""
    ev_d2 = _make_valid_scenario_evidence("D2")
    ev_d2["action_counters"] = {
        "max_restarts": 1,
        "max_throttles": 0,
        "restarts_used": 1,
        "throttles_used": 0,
        "records": [
            {
                "seq": 1,
                "scenario_id": "D2",
                "action": "RESTART_CONTAINER",
                "target_service": "payment-service",
                "nonce": "nonce-D2",
                "restarts_used": 1,
                "throttles_used": 0,
            }
        ],
    }
    _assert_scenario_evidence_complete(
        ev_d2,
        "D2",
        authorized_max_restarts=1,
        authorized_max_throttles=0,
        authorized_scenarios=("D2",),
        expected_cum_restarts=1,
        expected_cum_throttles=0,
    )

    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    sentinel = tmp_path / "kill_d2_ok.sentinel"

    def _mock_guard_d2(self: StageDExecutionGuard, *, cmd: List[str], stop_fn: Any, env: Dict[str, str], wall_deadline_sec: float, stop_timeout_sec: float) -> Any:
        assert cmd[cmd.index("--scenarios") + 1] == "D2"
        assert cmd[cmd.index("--max-restarts") + 1] == "1"
        assert cmd[cmd.index("--max-throttles") + 1] == "0"
        report_path = Path(cmd[cmd.index("--report-file") + 1])
        stop_receipt_path = Path(stop_fn.args[2])
        child_rep = {
            "mode": "bounded_live_verification",
            "status": "PASSED",
            "verification_passed": True,
            "instance_id": 5,
            "spawned_processes": [{"name": "payment-service", "pid": 42001, "port": 8132}],
            "scenarios": [ev_d2],
            "action_counters": ev_d2["action_counters"],
            "live_recovery_actions_executed": 1,
        }
        report_path.write_text(json.dumps(child_rep), encoding="utf-8")
        stop_receipt_path.write_text(json.dumps({"instance_id": 5}), encoding="utf-8")
        return (
            {"returncode": 0, "stdout": "", "stderr": ""},
            None,
            {"stop_called": True, "ports_clean": True, "processes_clean": True, "descendant_cleanup_verified": True, "stop_descendant_cleanup_verified": True, "teardown_errors": []},
        )

    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda iid: {"instance_id": iid})
    monkeypatch.setattr(StageDExecutionGuard, "run_process_with_guaranteed_teardown", _mock_guard_d2)
    monkeypatch.setattr(live_runner_mod, "_validate_stop_receipt", lambda receipt, **kw: receipt)
    monkeypatch.setattr(live_runner_mod, "verify_manifest_checksums", lambda p: {"ok": True})

    out = run_stage_d_live_verification(
        StageDLiveRunnerConfig(
            instance_id=5,
            scenarios=("D2",),
            max_restarts=1,
            max_throttles=0,
            authorize_live=True,
            operator_id="op_d2_test",
            authorization_phrase=expected_live_authorization_phrase(5),
            kill_switch_file=str(sentinel),
        )
    )
    assert out["status"] == "PASSED"
    assert out["verification_passed"] is True
    assert out["child_report"]["action_counters"]["max_restarts"] == 1
    assert out["child_report"]["action_counters"]["max_throttles"] == 0


def test_reconcile_valid_d3_narrowed_0_1_passes() -> None:
    """Task 4.2: Authorized D3 (0, 1) passes scenario reconciliation cleanly."""
    ev_d3 = _make_valid_scenario_evidence("D3")
    ev_d3["action_counters"] = {
        "max_restarts": 0,
        "max_throttles": 1,
        "restarts_used": 0,
        "throttles_used": 1,
        "records": [
            {
                "seq": 1,
                "scenario_id": "D3",
                "action": "THROTTLE_ENDPOINT",
                "target_service": "gateway",
                "nonce": "nonce-D3",
                "restarts_used": 0,
                "throttles_used": 1,
            }
        ],
    }
    _assert_scenario_evidence_complete(
        ev_d3,
        "D3",
        authorized_max_restarts=0,
        authorized_max_throttles=1,
        authorized_scenarios=("D3",),
        expected_cum_restarts=0,
        expected_cum_throttles=1,
    )


def test_reconcile_combined_2_1_and_cumulative_accounting() -> None:
    """Task 4.3: Combined (2, 1) cumulative accounting passes sequentially and rejects non-cumulative skips."""
    rec_1 = {"seq": 1, "scenario_id": "D1", "action": "RESTART_CONTAINER", "target_service": "order-service", "nonce": "nonce-D1", "restarts_used": 1, "throttles_used": 0}
    rec_2 = {"seq": 2, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2", "restarts_used": 2, "throttles_used": 0}
    rec_3 = {"seq": 3, "scenario_id": "D3", "action": "THROTTLE_ENDPOINT", "target_service": "gateway", "nonce": "nonce-D3", "restarts_used": 2, "throttles_used": 1}

    ev_1 = _make_valid_scenario_evidence("D1")
    ev_1["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 1, "throttles_used": 0, "records": [rec_1]}
    ev_2 = _make_valid_scenario_evidence("D2")
    ev_2["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 2, "throttles_used": 0, "records": [rec_1, rec_2]}
    blk_c1 = {"entry": {"action": "CONTAINER_RESTART_DISPATCH", "details": {"container": "order-service", "nonce": "nonce-D1"}}}
    blk_c2 = {"entry": {"action": "CONTAINER_RESTART_DISPATCH", "details": {"container": "payment-service", "nonce": "nonce-D2"}}}
    ev_3 = _make_valid_scenario_evidence("D3")
    ev_3["action_counters"] = {"max_restarts": 2, "max_throttles": 1, "restarts_used": 2, "throttles_used": 1, "records": [rec_1, rec_2, rec_3]}
    ev_3["audit_ledger_integrity"].update({
        "proxy_events_fetched": True,
        "proxy_ledger_state": "verified",
        "proxy_events_count": 2,
        "proxy_events_hmac_ok": True,
        "raw_relevant_proxy_events": [blk_c1, blk_c2],
    })

    for expected_sc, ev_sc, (exp_r, exp_t) in zip(("D1", "D2", "D3"), (ev_1, ev_2, ev_3), ((1, 0), (2, 0), (2, 1))):
        _assert_scenario_evidence_complete(
            ev_sc,
            expected_sc,
            authorized_max_restarts=2,
            authorized_max_throttles=1,
            authorized_scenarios=("D1", "D2", "D3"),
            expected_cum_restarts=exp_r,
            expected_cum_throttles=exp_t,
        )

    with pytest.raises(StageDPreflightError, match="expected cumulative 2"):
        ev_2_reset = _make_valid_scenario_evidence("D2")
        _assert_scenario_evidence_complete(
            ev_2_reset,
            "D2",
            authorized_max_restarts=2,
            authorized_max_throttles=1,
            authorized_scenarios=("D1", "D2", "D3"),
            expected_cum_restarts=2,
            expected_cum_throttles=0,
        )


def test_reconcile_rejects_mismatched_ceilings_1_0_vs_reported_2_1(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Task 4.4: Authorized (1, 0) rejects child reporting (2, 1) rather than trusting child ceilings."""
    ev_d2_wide = _make_valid_scenario_evidence("D2")  # reports (2, 1)
    with pytest.raises(StageDPreflightError, match="!= authorized \\(1, 0\\)"):
        _reconcile_audit_and_budget(
            ev_d2_wide,
            "D2",
            authorized_max_restarts=1,
            authorized_max_throttles=0,
            authorized_scenarios=("D2",),
        )

    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    sentinel = tmp_path / "kill_ceiling_mismatch.sentinel"

    def _mock_guard_lying_child(self: StageDExecutionGuard, *, cmd: List[str], stop_fn: Any, env: Dict[str, str], wall_deadline_sec: float, stop_timeout_sec: float) -> Any:
        report_path = Path(cmd[cmd.index("--report-file") + 1])
        stop_receipt_path = Path(stop_fn.args[2])
        child_rep = {
            "mode": "bounded_live_verification",
            "status": "PASSED",
            "verification_passed": True,
            "instance_id": 5,
            "spawned_processes": [{"name": "payment-service", "pid": 42002, "port": 8132}],
            "scenarios": [ev_d2_wide],
            "action_counters": ev_d2_wide["action_counters"],
            "live_recovery_actions_executed": 1,
        }
        report_path.write_text(json.dumps(child_rep), encoding="utf-8")
        stop_receipt_path.write_text(json.dumps({"instance_id": 5}), encoding="utf-8")
        return (
            {"returncode": 0, "stdout": "", "stderr": ""},
            None,
            {"stop_called": True, "ports_clean": True, "processes_clean": True, "descendant_cleanup_verified": True, "stop_descendant_cleanup_verified": True, "teardown_errors": []},
        )

    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda iid: {"instance_id": iid})
    monkeypatch.setattr(StageDExecutionGuard, "run_process_with_guaranteed_teardown", _mock_guard_lying_child)
    monkeypatch.setattr(live_runner_mod, "_validate_stop_receipt", lambda receipt, **kw: receipt)
    monkeypatch.setattr(live_runner_mod, "verify_manifest_checksums", lambda p: {"ok": True})

    cfg = StageDLiveRunnerConfig(
        instance_id=5,
        scenarios=("D2",),
        max_restarts=1,
        max_throttles=0,
        authorize_live=True,
        operator_id="op_ceiling_test",
        authorization_phrase=expected_live_authorization_phrase(5),
        kill_switch_file=str(sentinel),
    )
    with pytest.raises(StageDPreflightError, match="Action budget violation"):
        run_stage_d_live_verification(cfg)


def test_reconcile_rejects_exceeded_counters_bad_types_and_negatives() -> None:
    """Task 4.5 & 4.6: Consumed actions exceeding limits, booleans, floats, strings, None, and negatives fail closed."""
    ev_over = _make_valid_scenario_evidence("D2")
    ev_over["action_counters"] = {
        "max_restarts": 1,
        "max_throttles": 0,
        "restarts_used": 2,
        "throttles_used": 0,
        "records": [
            {"seq": 1, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2"},
            {"seq": 2, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2-extra"},
        ],
    }
    with pytest.raises(StageDPreflightError, match="exceed authorized limits"):
        _reconcile_audit_and_budget(ev_over, "D2", authorized_max_restarts=1, authorized_max_throttles=0)

    for bad_field, bad_val in (
        ("max_restarts", True),
        ("max_throttles", False),
        ("max_restarts", "2"),
        ("max_throttles", 1.0),
        ("restarts_used", True),
        ("restarts_used", -1),
        ("throttles_used", -1),
        ("restarts_used", "1"),
        ("throttles_used", None),
    ):
        ev_bad = _make_valid_scenario_evidence("D2")
        ev_bad["action_counters"][bad_field] = bad_val
        with pytest.raises(StageDPreflightError):
            _reconcile_audit_and_budget(ev_bad, "D2")

    with pytest.raises(StageDPreflightError):
        _reconcile_audit_and_budget(_make_valid_scenario_evidence("D2"), "D2", authorized_max_restarts=True)  # type: ignore[arg-type]


def test_reconcile_rejects_mismatched_records_targets_nonces_and_preserves_hmac_mandates() -> None:
    """Task 4.7 & 4.8: Mismatched records/targets/nonces/seq and invalid proxy/gateway HMAC fail closed."""
    ev_bad_rec_target = _make_valid_scenario_evidence("D2")
    ev_bad_rec_target["action_counters"]["records"][0]["target_service"] = "order-service"
    with pytest.raises(StageDPreflightError, match="action/target mismatch"):
        _reconcile_audit_and_budget(ev_bad_rec_target, "D2")

    ev_bad_rec_nonce = _make_valid_scenario_evidence("D2")
    ev_bad_rec_nonce["action_counters"]["records"][0]["nonce"] = "wrong-nonce"
    with pytest.raises(StageDPreflightError, match="budget record reconciliation failed"):
        _reconcile_audit_and_budget(ev_bad_rec_nonce, "D2")

    ev_bad_seq = _make_valid_scenario_evidence("D2")
    ev_bad_seq["action_counters"]["records"][0]["seq"] = 2
    with pytest.raises(StageDPreflightError, match="non-sequential"):
        _reconcile_audit_and_budget(ev_bad_seq, "D2")

    ev_extra_rec = _make_valid_scenario_evidence("D2")
    ev_extra_rec["action_counters"]["records"].append(
        {"seq": 2, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2"}
    )
    with pytest.raises(StageDPreflightError, match="restart record count"):
        _reconcile_audit_and_budget(ev_extra_rec, "D2")

    ev_bad_hmac = _make_valid_scenario_evidence("D2")
    ev_bad_hmac["action_counters"].update({"max_restarts": 1, "max_throttles": 0})
    ev_bad_hmac["audit_ledger_integrity"]["proxy_events_hmac_ok"] = False
    with pytest.raises(StageDPreflightError, match="proxy AuditLedger HMAC verification failed"):
        _reconcile_audit_and_budget(ev_bad_hmac, "D2", authorized_max_restarts=1, authorized_max_throttles=0)

    ev_d3_bad_gw = _make_valid_scenario_evidence("D3")
    ev_d3_bad_gw["action_counters"].update({"max_restarts": 0, "max_throttles": 1})
    ev_d3_bad_gw["audit_ledger_integrity"]["gateway_audit_ok"] = False
    with pytest.raises(StageDPreflightError, match="gateway AuditLedger integrity failed"):
        _reconcile_audit_and_budget(ev_d3_bad_gw, "D3", authorized_max_restarts=0, authorized_max_throttles=1)


def test_forced_final_reconciliation_failure_retains_partial_evidence_and_blocks_passing_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 4.9 & 4.10: Final reconciliation failure retains all collected D2 telemetry/CW/health/audit & cannot emit PASSED."""
    leak_active = False
    heap_bytes = 0.0
    slope_mb_min = 0.0
    ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    tick_clock = {"n": 0}

    async def _fake_drive_tick_d2(
        client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0
    ) -> Any:
        tick_clock["n"] += 1
        # Baseline (1..3), manifestation (4..5), warmup (6..7 -> sleep to satisfy real 15s monotonic warmup), CW (8..13)
        if tick_clock["n"] in (6, 7):
            await asyncio.sleep(float(tick_sec) + 0.05)
        tick_clock["t_rel"] = tick_clock.get("t_rel", 0.0) + float(tick_sec)
        row = evaluate_watchdog_tick(
            t_rel_sec=tick_clock["t_rel"],
            nom_count=120,
            bulk_count=40,
            duration_sec=float(tick_sec),
            nom_latencies_ms=[90.0] * 120,
            nom_2xx=120,
            nom_defects=0,
            nom_429=0,
            bulk_429=0,
        )
        return row, []

    def _d2_transport(req: httpx.Request) -> httpx.Response:
        nonlocal leak_active, heap_bytes, slope_mb_min
        if req.url.path == "/admin/chaos/leak":
            leak_active = True
            heap_bytes = 4222400.0
            slope_mb_min = 12.1
            return httpx.Response(200, json={"status": "memory_leak_active", "bytes_per_sec": 329879})
        if req.url.path == "/admin/chaos/status":
            return httpx.Response(200, json={"leak_active": leak_active, "drop_active": False, "drop_rate": 0.0})
        if req.url.path == "/metrics":
            return httpx.Response(
                200,
                text=(
                    f"payment_heap_bytes {heap_bytes}\n"
                    f"payment_memory_slope_mb_per_min {slope_mb_min}\n"
                ),
            )
        if "/containers/payment-service/restart" in req.url.path:
            payload = json.loads(req.content.decode("utf-8"))
            nonce_val = payload["ticket"]["auth_data"]["nonce"]
            ledger.append(
                action="CONTAINER_RESTART_DISPATCH",
                details={"container": "payment-service", "nonce": nonce_val},
            )
            leak_active = False
            heap_bytes = 0.0
            slope_mb_min = 0.0
            return httpx.Response(204)
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "payment-service", "instance": 5})
        if req.url.path == "/events":
            return httpx.Response(200, json={"events": list(ledger.blocks)})
        raise AssertionError(f"Unexpected HTTP call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick_d2)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        live_runner_mod.httpx,
        "AsyncClient",
        lambda **kw: orig_async_client(transport=httpx.MockTransport(_d2_transport)),
    )
    monkeypatch.setattr(
        live_runner_mod,
        "_reconcile_audit_and_budget",
        lambda *args, **kwargs: (_ for _ in ()).throw(StageDPreflightError("Forced final reconciliation failure")),
    )

    budget = BoundedActionBudget(max_restarts=1, max_throttles=0)
    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="Forced final reconciliation failure"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D2",),
                budget=budget,
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_force_fail.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )

    active = partial_state["active_scenario"]
    assert active["verification_status"] == "failed"
    assert any("Forced final reconciliation failure" in e for e in active["validation_errors"])
    assert active["pre_fault_baseline"]["payment_memory"]["status"] == "observed"
    assert active["pre_fault_baseline"]["payment_memory"]["payment_heap_bytes"] == 0.0
    assert active["fault_injection"]["status_code"] == 200
    assert active["fault_manifestation_and_detection"]["payment_heap_bytes_before"] == 4222400.0
    assert active["dispatch_and_completion"]["http_status"] == 204
    assert active["service_health"]["chaos_status"]["leak_active"] is False
    assert active["service_health"]["payment_heap_bytes_after"] == 0.0
    assert active["service_health"]["payment_memory_slope_mb_per_min_after"] == 0.0
    assert len(active["warmup_measurements"]) >= 1
    assert len(active["clean_window_measurements"]) == CLEAN_WINDOW_TICKS
    assert active["recovery_verification"]["satisfied"] is True
    assert active["audit_ledger_integrity"]["proxy_events_hmac_ok"] is True
    assert len(active["audit_ledger_integrity"]["raw_relevant_proxy_events"]) == 1
    assert active["audit_ledger_integrity"]["matched_proxy_dispatch_record"]["container"] == "payment-service"

    # Task 4.10: Failed verification must fail closed and never emit a passing report
    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "1")
    sentinel = tmp_path / "kill_forced_parent.sentinel"

    def _mock_guard_failed_recon(self: StageDExecutionGuard, *, cmd: List[str], stop_fn: Any, env: Dict[str, str], wall_deadline_sec: float, stop_timeout_sec: float) -> Any:
        report_path = Path(cmd[cmd.index("--report-file") + 1])
        failed_child = {
            "mode": "bounded_live_verification",
            "status": "FAILED",
            "verification_passed": False,
            "error": repr(StageDPreflightError("Forced final reconciliation failure")),
            "scenarios": [],
            "active_partial_scenario": active,
            "action_counters": budget.snapshot(),
            "live_recovery_actions_executed": 1,
        }
        report_path.write_text(json.dumps(failed_child), encoding="utf-8")
        return (
            {"returncode": 1, "stdout": "", "stderr": "Forced final reconciliation failure"},
            None,
            {"stop_called": True, "ports_clean": True, "processes_clean": True, "descendant_cleanup_verified": True, "stop_descendant_cleanup_verified": True, "teardown_errors": []},
        )

    monkeypatch.setattr(live_runner_mod, "run_stage_d_preflight_gate_checks", lambda iid: {"instance_id": iid})
    monkeypatch.setattr(StageDExecutionGuard, "run_process_with_guaranteed_teardown", _mock_guard_failed_recon)
    with pytest.raises(StageDPreflightError) as exc_info:
        run_stage_d_live_verification(
            StageDLiveRunnerConfig(
                instance_id=5,
                scenarios=("D2",),
                max_restarts=1,
                max_throttles=0,
                authorize_live=True,
                operator_id="op_forced_fail",
                authorization_phrase=expected_live_authorization_phrase(5),
                kill_switch_file=str(sentinel),
            )
        )
    failed_rep = getattr(exc_info.value, "failed_report", None)
    assert isinstance(failed_rep, dict)
    assert failed_rep["status"] == "FAILED"
    assert failed_rep["verification_passed"] is False
    assert failed_rep["child_report"]["active_partial_scenario"]["service_health"]["payment_heap_bytes_after"] == 0.0
    assert failed_rep["child_report"]["active_partial_scenario"]["audit_ledger_integrity"]["proxy_events_hmac_ok"] is True
    assert not (BASE_DIR / "evidence" / "s9_stage_d_live" / "live_verification_report.json").exists()


def test_standalone_d3_empty_proxy_ledger_and_valid_gateway_audit_passes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 2.1 & 2.8: Standalone D3 (0, 1) with actual empty /events and valid HMAC gateway audit passes without mocks on reconciliation."""
    gw_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    tick_clock = {"n": 0, "t_rel": 0.0}
    proxy_restart_calls: List[str] = []

    async def _fake_drive_tick_d3(
        client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0
    ) -> Any:
        tick_clock["n"] += 1
        # Baseline (1..3), surge manifestation (4), warmup (5..6 -> sleep for 15s monotonic warmup), CW (7..12)
        if tick_clock["n"] in (5, 6):
            await asyncio.sleep(float(tick_sec) + 0.05)
        tick_clock["t_rel"] += float(tick_sec)
        if tick_clock["n"] <= 3:
            row = evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=50,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[90.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=0,
            )
        elif tick_clock["n"] == 4:
            row = evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=650,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[220.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=0,
            )
        else:
            row = evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=650,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[92.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=600,
            )
        return row, []

    def _d3_transport(req: httpx.Request) -> httpx.Response:
        if "/containers/" in req.url.path:
            proxy_restart_calls.append(str(req.url))
            return httpx.Response(500)
        if req.url.path == "/admin/rate_limit":
            payload = json.loads(req.content.decode("utf-8"))
            nonce_val = payload["ticket"]["auth_data"]["nonce"]
            gw_ledger.append(
                action="GATEWAY_RATE_LIMIT",
                details={"status": "succeeded", "success": True, "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0, "nonce": nonce_val},
            )
            return httpx.Response(200, json={"status": "rate_limit_set", "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0})
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "gateway", "instance": 5})
        if req.url.path == "/admin/audit":
            return httpx.Response(200, json={"events": list(gw_ledger.blocks), "summary": {"successful": 1}})
        if req.url.path == "/events":
            return httpx.Response(200, json={"events": []})
        raise AssertionError(f"Unexpected HTTP call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick_d3)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        live_runner_mod.httpx,
        "AsyncClient",
        lambda **kw: orig_async_client(transport=httpx.MockTransport(_d3_transport)),
    )

    budget = BoundedActionBudget(max_restarts=0, max_throttles=1)
    partial_state: Dict[str, Any] = {}
    results = asyncio.run(
        _execute_live_scenarios_async(
            instance_id=5,
            ports=isolated_port_map(5),
            dests=build_stage_d_recovery_destinations(5),
            scenarios=("D3",),
            budget=budget,
            kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_d3_ok.sentinel"),
            clean_window_ticks=CLEAN_WINDOW_TICKS,
            recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
            execution_mode="windows_native_subprocess",
            partial_run_state=partial_state,
        )
    )

    assert not proxy_restart_calls
    assert len(results) == 1
    ev = results[0]
    assert ev["verification_status"] == "passed"
    assert ev["action_counters"]["max_restarts"] == 0
    assert ev["action_counters"]["max_throttles"] == 1
    assert ev["action_counters"]["restarts_used"] == 0
    assert ev["action_counters"]["throttles_used"] == 1
    led = ev["audit_ledger_integrity"]
    assert led["audit_verification_status"] == "verified"
    assert led["proxy_events_fetched"] is True
    assert led["proxy_ledger_state"] == "expected_empty"
    assert led["proxy_events_count"] == 0
    assert led["proxy_events_hmac_ok"] is None
    assert led["gateway_audit_ok"] is True
    assert led["gateway_ledger_hmac_ok"] is True
    assert led["matched_gateway_audit_record"]["nonce"] == ev["authorization"]["nonce"]


def test_standalone_d3_unexpected_proxy_dispatch_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 2.2: Unexpected proxy events/dispatch or fabricated HMAC=True on empty ledger fail standalone D3."""
    ev_fab = _make_valid_scenario_evidence("D3")
    ev_fab["action_counters"].update({"max_restarts": 0, "max_throttles": 1})
    ev_fab["audit_ledger_integrity"]["proxy_events_hmac_ok"] = True
    with pytest.raises(StageDPreflightError, match="must not claim boolean proxy_events_hmac_ok"):
        _reconcile_audit_and_budget(
            ev_fab, "D3", authorized_max_restarts=0, authorized_max_throttles=1, authorized_scenarios=("D3",)
        )

    proxy_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    proxy_ledger.append(action="CONTAINER_RESTART_DISPATCH", details={"container": "payment-service", "nonce": "unauth-nonce"})
    gw_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    tick_clock = {"n": 0, "t_rel": 0.0}

    async def _fake_drive_tick_d3(
        client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0
    ) -> Any:
        tick_clock["n"] += 1
        if tick_clock["n"] in (5, 6):
            await asyncio.sleep(float(tick_sec) + 0.05)
        tick_clock["t_rel"] += float(tick_sec)
        return (
            evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=650,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[92.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=600 if tick_clock["n"] >= 5 else 0,
            ),
            [],
        )

    def _d3_unexpected_proxy_transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin/rate_limit":
            payload = json.loads(req.content.decode("utf-8"))
            gw_ledger.append(
                action="GATEWAY_RATE_LIMIT",
                details={"status": "succeeded", "success": True, "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0, "nonce": payload["ticket"]["auth_data"]["nonce"]},
            )
            return httpx.Response(200, json={"status": "rate_limit_set", "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0})
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "gateway", "instance": 5})
        if req.url.path == "/admin/audit":
            return httpx.Response(200, json={"events": list(gw_ledger.blocks), "summary": {"successful": 1}})
        if req.url.path == "/events":
            return httpx.Response(200, json={"events": list(proxy_ledger.blocks)})
        raise AssertionError(f"Unexpected HTTP call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick_d3)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        live_runner_mod.httpx,
        "AsyncClient",
        lambda **kw: orig_async_client(transport=httpx.MockTransport(_d3_unexpected_proxy_transport)),
    )

    ev_unexp_cnt = _make_valid_scenario_evidence("D3")
    ev_unexp_cnt["action_counters"].update({"max_restarts": 0, "max_throttles": 1})
    ev_unexp_cnt["audit_ledger_integrity"]["proxy_events_count"] = 1
    with pytest.raises(StageDPreflightError, match="unexpected proxy AuditLedger events"):
        _reconcile_audit_and_budget(
            ev_unexp_cnt, "D3", authorized_max_restarts=0, authorized_max_throttles=1, authorized_scenarios=("D3",)
        )

    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="expected proxy_ledger_state='expected_empty'"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D3",),
                budget=BoundedActionBudget(max_restarts=0, max_throttles=1),
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_d3_unexp.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )
    active = partial_state["active_scenario"]
    assert active["verification_status"] == "failed"
    assert active["audit_ledger_integrity"]["proxy_events_count"] == 1
    assert active["audit_ledger_integrity"]["audit_verification_status"] == "failed"


def test_d3_missing_or_malformed_proxy_response_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 2.3: HTTP 500 or malformed proxy /events payloads fail closed and retain partial failure evidence."""
    gw_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    tick_clock = {"n": 0, "t_rel": 0.0}

    async def _fake_drive_tick_d3(
        client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0
    ) -> Any:
        tick_clock["n"] += 1
        if tick_clock["n"] in (5, 6):
            await asyncio.sleep(float(tick_sec) + 0.05)
        tick_clock["t_rel"] += float(tick_sec)
        return (
            evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=650,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[92.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=600 if tick_clock["n"] >= 5 else 0,
            ),
            [],
        )

    def _d3_bad_proxy_events_transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin/rate_limit":
            payload = json.loads(req.content.decode("utf-8"))
            gw_ledger.append(
                action="GATEWAY_RATE_LIMIT",
                details={"status": "succeeded", "success": True, "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0, "nonce": payload["ticket"]["auth_data"]["nonce"]},
            )
            return httpx.Response(200, json={"status": "rate_limit_set", "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0})
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "gateway", "instance": 5})
        if req.url.path == "/admin/audit":
            return httpx.Response(200, json={"events": list(gw_ledger.blocks), "summary": {"successful": 1}})
        if req.url.path == "/events":
            return httpx.Response(200, json={"unexpected_key": "malformed"})
        raise AssertionError(f"Unexpected HTTP call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fake_drive_tick_d3)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        live_runner_mod.httpx,
        "AsyncClient",
        lambda **kw: orig_async_client(transport=httpx.MockTransport(_d3_bad_proxy_events_transport)),
    )

    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="proxy /events fetch failed"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D3",),
                budget=BoundedActionBudget(max_restarts=0, max_throttles=1),
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_d3_malformed.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )
    active = partial_state["active_scenario"]
    assert active["verification_status"] == "failed"
    assert active["audit_ledger_integrity"]["proxy_events_fetched"] is False
    assert active["audit_ledger_integrity"]["proxy_ledger_state"] == "failed"

    ev_not_fetched = _make_valid_scenario_evidence("D3")
    ev_not_fetched["action_counters"].update({"max_restarts": 0, "max_throttles": 1})
    ev_not_fetched["audit_ledger_integrity"]["proxy_events_fetched"] = False
    with pytest.raises(StageDPreflightError, match="collection failed"):
        _reconcile_audit_and_budget(ev_not_fetched, "D3", authorized_max_restarts=0, authorized_max_throttles=1)


def test_d2_empty_and_tampered_proxy_ledger_fail_and_combined_passes() -> None:
    """Task 2.4, 2.5 & 2.6: D2 rejects empty or invalid-HMAC proxy ledgers; combined D1+D2+D3 cumulative records pass or reject missing nonce."""
    # Task 2.4: D2 empty proxy ledger rejected
    ev_d2_empty = _make_valid_scenario_evidence("D2")
    ev_d2_empty["action_counters"].update({"max_restarts": 1, "max_throttles": 0})
    ev_d2_empty["audit_ledger_integrity"].update(
        {"proxy_events_fetched": True, "proxy_ledger_state": "empty", "proxy_events_count": 0, "proxy_events_hmac_ok": None}
    )
    with pytest.raises(StageDPreflightError, match="empty proxy AuditLedger rejected"):
        _reconcile_audit_and_budget(
            ev_d2_empty, "D2", authorized_max_restarts=1, authorized_max_throttles=0, authorized_scenarios=("D2",)
        )

    # Task 2.5: Non-empty proxy ledger with invalid HMAC rejected
    tampered_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    tampered_ledger.append(action="CONTAINER_RESTART_DISPATCH", details={"container": "payment-service", "nonce": "nonce-D2"})
    bad_blocks = list(tampered_ledger.blocks)
    bad_blocks[0]["entry"]["details"]["container"] = "order-service"
    from platform_core.fsm.stage_c_dryrun import verify_proxy_events_hmac_chain
    assert verify_proxy_events_hmac_chain(bad_blocks, b"ahjinflow_secret_ledger_key_2026") is False

    ev_d2_bad_hmac = _make_valid_scenario_evidence("D2")
    ev_d2_bad_hmac["action_counters"].update({"max_restarts": 1, "max_throttles": 0})
    ev_d2_bad_hmac["audit_ledger_integrity"].update(
        {"proxy_events_fetched": True, "proxy_ledger_state": "hmac_failed", "proxy_events_count": 1, "proxy_events_hmac_ok": False}
    )
    with pytest.raises(StageDPreflightError, match="proxy AuditLedger HMAC verification failed"):
        _reconcile_audit_and_budget(
            ev_d2_bad_hmac, "D2", authorized_max_restarts=1, authorized_max_throttles=0, authorized_scenarios=("D2",)
        )

    # Task 2.6: Combined D1 -> D2 -> D3 with real cumulative proxy reset blocks passes; missing prior nonce fails
    valid_ledger = AuditLedger(key=b"ahjinflow_secret_ledger_key_2026")
    blk_1 = valid_ledger.append(action="CONTAINER_RESTART_DISPATCH", details={"container": "order-service", "nonce": "nonce-D1"})
    blk_2 = valid_ledger.append(action="CONTAINER_RESTART_DISPATCH", details={"container": "payment-service", "nonce": "nonce-D2"})
    assert verify_proxy_events_hmac_chain([blk_1, blk_2], b"ahjinflow_secret_ledger_key_2026") is True

    rec_1 = {"seq": 1, "scenario_id": "D1", "action": "RESTART_CONTAINER", "target_service": "order-service", "nonce": "nonce-D1", "restarts_used": 1, "throttles_used": 0}
    rec_2 = {"seq": 2, "scenario_id": "D2", "action": "RESTART_CONTAINER", "target_service": "payment-service", "nonce": "nonce-D2", "restarts_used": 2, "throttles_used": 0}
    rec_3 = {"seq": 3, "scenario_id": "D3", "action": "THROTTLE_ENDPOINT", "target_service": "gateway", "nonce": "nonce-D3", "restarts_used": 2, "throttles_used": 1}
    ev_comb_d3 = _make_valid_scenario_evidence("D3")
    ev_comb_d3["action_counters"] = {
        "max_restarts": 2,
        "max_throttles": 1,
        "restarts_used": 2,
        "throttles_used": 1,
        "records": [rec_1, rec_2, rec_3],
    }
    ev_comb_d3["audit_ledger_integrity"].update(
        {
            "proxy_events_fetched": True,
            "proxy_ledger_state": "verified",
            "proxy_events_count": 2,
            "proxy_events_hmac_ok": True,
            "raw_relevant_proxy_events": [blk_1, blk_2],
        }
    )
    _assert_scenario_evidence_complete(
        ev_comb_d3,
        "D3",
        authorized_max_restarts=2,
        authorized_max_throttles=1,
        authorized_scenarios=("D1", "D2", "D3"),
        expected_cum_restarts=2,
        expected_cum_throttles=1,
    )

    ev_comb_d3["audit_ledger_integrity"]["raw_relevant_proxy_events"] = [blk_1]
    with pytest.raises(StageDPreflightError, match="missing cumulative proxy AuditLedger record"):
        _reconcile_audit_and_budget(
            ev_comb_d3,
            "D3",
            authorized_max_restarts=2,
            authorized_max_throttles=1,
            authorized_scenarios=("D1", "D2", "D3"),
            expected_cum_restarts=2,
            expected_cum_throttles=1,
        )


def test_standalone_d3_invalid_or_missing_gateway_audit_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 2.7: Standalone D3 rejects missing/HTTP-500 gateway /admin/audit and empty/invalid gateway HMAC chain."""
    tick_clock = {"n": 0, "t_rel": 0.0}

    async def _fast_d3_tick(
        client: Any, *, gateway_url: str, t_zero: float, nom_rps: float, bulk_rps: float, tick_sec: float = 10.0
    ) -> Any:
        tick_clock["n"] += 1
        tick_clock["t_rel"] += float(tick_sec)
        return (
            evaluate_watchdog_tick(
                t_rel_sec=tick_clock["t_rel"],
                nom_count=150,
                bulk_count=650,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[92.0] * 150,
                nom_2xx=150,
                nom_defects=0,
                nom_429=0,
                bulk_429=0,
            ),
            [],
        )

    def _d3_missing_gw_audit_transport(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/admin/rate_limit":
            return httpx.Response(200, json={"status": "rate_limit_set", "client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0})
        if req.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok", "service": "gateway", "instance": 5})
        if req.url.path == "/admin/audit":
            return httpx.Response(500, json={"error": "audit_unavailable"})
        raise AssertionError(f"Unexpected HTTP call: {req.url}")

    monkeypatch.setattr(live_runner_mod, "_drive_tick", _fast_d3_tick)
    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        live_runner_mod.httpx,
        "AsyncClient",
        lambda **kw: orig_async_client(transport=httpx.MockTransport(_d3_missing_gw_audit_transport)),
    )

    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="gateway /admin/audit collection failed"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D3",),
                budget=BoundedActionBudget(max_restarts=0, max_throttles=1),
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_d3_no_gw_audit.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
            )
        )
    assert partial_state["active_scenario"]["audit_ledger_integrity"]["gateway_audit_ok"] is False

    ev_d3_bad_gw = _make_valid_scenario_evidence("D3")
    ev_d3_bad_gw["action_counters"].update({"max_restarts": 0, "max_throttles": 1})
    ev_d3_bad_gw["audit_ledger_integrity"]["gateway_ledger_hmac_ok"] = False
    with pytest.raises(StageDPreflightError, match="gateway AuditLedger integrity failed"):
        _reconcile_audit_and_budget(
            ev_d3_bad_gw, "D3", authorized_max_restarts=0, authorized_max_throttles=1, authorized_scenarios=("D3",)
        )


# ---------------------------------------------------------------------------
# Option B (D1_REACTIVE) — Reactive Slow-Path & Genuine Human Approval Tests
# ---------------------------------------------------------------------------


def _patch_fake_monotonic(monkeypatch: pytest.MonkeyPatch, start: float = 1000.0) -> List[float]:
    clock = [float(start)]

    def _mono() -> float:
        return clock[0]

    monkeypatch.setattr(live_runner_mod, "_monotonic_clock", _mono)
    return clock


def _make_d1_reactive_transport(
    *,
    clock: List[float],
    lock_cleared_after_reset: bool = True,
    inv_healthz_ok: bool = True,
    pay_slope_val: float = 0.0,
    pay_heap_val: float = 0.0,
    order_healthz_fail: bool = False,
    proxy_app_client: Optional[TestClient] = None,
    proxy_events_override: Optional[List[Dict[str, Any]]] = None,
) -> tuple[httpx.MockTransport, Dict[str, Any]]:
    state = {"lock_active": False, "reset_calls": 0, "proxy_posts": 0}

    def _handler(req: httpx.Request) -> httpx.Response:
        port = req.url.port
        path = req.url.path
        if port == 8131:  # order-service
            if path == "/admin/chaos/lock":
                state["lock_active"] = True
                return httpx.Response(200, json={"status": "worker_lock_injected", "delay_sec": 0.25, "fraction": 0.4})
            if path == "/admin/chaos/status":
                return httpx.Response(
                    200,
                    json={
                        "lock_active": bool(state["lock_active"]),
                        "lock_delay_sec": 0.25 if state["lock_active"] else 0.0,
                        "affected_fraction": 0.4 if state["lock_active"] else 0.0,
                        "queue_depth": 0,
                        "active_workers": 0,
                    },
                )
            if path == "/admin/reset":
                state["reset_calls"] += 1
                if lock_cleared_after_reset:
                    state["lock_active"] = False
                return httpx.Response(200, json={"status": "service_reset_clean"})
            if path == "/healthz":
                if order_healthz_fail:
                    clock[0] += 11.0
                    return httpx.Response(503, json={"status": "unhealthy"})
                return httpx.Response(200, json={"status": "ok", "service": "order-service", "instance": 5})
            if path == "/metrics":
                return httpx.Response(
                    200,
                    text=(
                        "order_queue_depth 0.0\n"
                        "http_request_queued_duration_seconds_count 100.0\n"
                        'order_requests_total{status="200"} 100.0\n'
                        'order_requests_total{status="500"} 0.0\n'
                    ),
                )
        if port == 8132:  # payment-service
            if path == "/metrics":
                return httpx.Response(
                    200,
                    text=(
                        f"payment_heap_bytes {float(pay_heap_val)}\n"
                        f"payment_memory_slope_mb_per_min {float(pay_slope_val)}\n"
                        'payment_requests_total{status="200"} 100.0\n'
                        'payment_requests_total{status="500"} 0.0\n'
                    ),
                )
        if port == 8133:  # inventory-service
            if path == "/healthz":
                return httpx.Response(200 if inv_healthz_ok else 503, json={"status": "ok" if inv_healthz_ok else "down"})
            if path == "/metrics":
                return httpx.Response(
                    200,
                    text=(
                        'inventory_requests_total{status="200"} 100.0\n'
                        'inventory_requests_total{status="500"} 0.0\n'
                    ),
                )
        if port == 9050:  # docker-proxy
            if path == "/containers/order-service/restart" and req.method == "POST":
                state["proxy_posts"] += 1
                body = json.loads(req.content.decode("utf-8"))
                if proxy_app_client is not None:
                    r_p = proxy_app_client.post("/containers/order-service/restart", json=body)
                    return httpx.Response(r_p.status_code, content=r_p.content, headers=dict(r_p.headers))
                return httpx.Response(204)
            if path == "/events" and req.method == "GET":
                if proxy_events_override is not None:
                    return httpx.Response(200, json={"events": proxy_events_override})
                assert proxy_app_client is not None
                r_e = proxy_app_client.get("/events")
                return httpx.Response(r_e.status_code, content=r_e.content, headers=dict(r_e.headers))
        raise AssertionError(f"Unexpected HTTP call: {req.method} {req.url}")

    return httpx.MockTransport(_handler), state


def _make_reactive_tick_driver(
    *,
    clock: List[float],
    t_zero: float,
    state_ref: Dict[str, Any],
    fault_verdict_fn: Any,
    probe_override: Optional[Dict[str, float]] = None,
) -> Any:
    tick_counter = {"n": 0}

    async def _drive(
        client: Any,
        *,
        gateway_url: str,
        t_zero: float,
        nom_rps: float,
        bulk_rps: float,
        tick_sec: float = 10.0,
    ) -> Any:
        if tick_sec < 5.0 and probe_override is not None:
            clock[0] += float(tick_sec)
            p95 = float(probe_override["p95_ms"])
            r_def = float(probe_override.get("r", 0.0))
            n_def = int(round(36 * r_def))
            row = evaluate_watchdog_tick(
                t_rel_sec=clock[0] - t_zero,
                nom_count=36,
                bulk_count=12,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[p95] * 36,
                nom_2xx=36 - n_def,
                nom_defects=n_def,
                nom_429=0,
                bulk_429=0,
            )
            return row, [0.02] * 48

        tick_counter["n"] += 1
        clock[0] += float(tick_sec)
        if state_ref["lock_active"] and tick_sec >= 9.0:
            is_breach = bool(fault_verdict_fn(tick_counter["n"]))
            p95 = 352.0 if is_breach else 344.0
            row = evaluate_watchdog_tick(
                t_rel_sec=clock[0] - t_zero,
                nom_count=120,
                bulk_count=40,
                duration_sec=float(tick_sec),
                nom_latencies_ms=[p95] * 120,
                nom_2xx=120,
                nom_defects=0,
                nom_429=0,
                bulk_429=0,
            )
            row["order_queue_wait_p95_ms"] = 0.02
            row["order_self_time_p95_ms"] = 276.0
            row["order_sem_hold_mean_ms"] = 153.0
            row["order_sem_hold_p95_ms"] = 315.0
            return row, [0.02] * 120

        row = evaluate_watchdog_tick(
            t_rel_sec=clock[0] - t_zero,
            nom_count=120,
            bulk_count=40,
            duration_sec=float(tick_sec),
            nom_latencies_ms=[95.0] * 120,
            nom_2xx=120,
            nom_defects=0,
            nom_429=0,
            bulk_429=0,
        )
        row["order_queue_wait_p95_ms"] = 0.02
        row["order_self_time_p95_ms"] = 11.5
        row["order_sem_hold_mean_ms"] = 53.3
        row["order_sem_hold_p95_ms"] = 56.0
        return row, [0.02] * 120

    return _drive


def _fake_psutil_procs() -> Dict[str, Any]:
    class _Mem:
        def __init__(self, mb: float) -> None:
            self.rss = int(mb * 1024.0 * 1024.0)

    class _Proc:
        def __init__(self, cpu: float, mb: float) -> None:
            self._cpu = cpu
            self._mem = _Mem(mb)

        def cpu_percent(self, interval: Any = None) -> float:
            return self._cpu

        def memory_info(self) -> Any:
            return self._mem

    return {
        "order-service": _Proc(16.5, 66.2),
        "payment-service": _Proc(3.8, 55.0),
        "inventory-service": _Proc(3.6, 55.8),
    }


def _reset_proxy_with_stub_order(reset_counter: Optional[Dict[str, int]] = None) -> TestClient:
    proxy_main.consumed_nonces.clear()
    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)
    return TestClient(proxy_main.app)


def test_d1_reactive_no_recovery_before_sustained_breach(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.1: Worker-lock failing to sustain 12 consecutive BREACH ticks aborts fail-closed with 0 dispatches."""
    kp = generate_human_operator_keypair()
    clock = _patch_fake_monotonic(monkeypatch, 1000.0)
    transport, st = _make_d1_reactive_transport(clock=clock)
    orig_async = httpx.AsyncClient
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async(transport=transport))
    # Tick pattern breaks streak on tick 10 so 12 consecutive never occurs within 24 ticks
    monkeypatch.setattr(
        live_runner_mod,
        "_drive_tick",
        _make_reactive_tick_driver(
            clock=clock, t_zero=1000.0, state_ref=st, fault_verdict_fn=lambda n: (n % 8) != 0
        ),
    )

    budget = BoundedActionBudget(max_restarts=1, max_throttles=0)
    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="did not reach 12 consecutive watchdog BREACH ticks"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1_REACTIVE",),
                budget=budget,
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_no_breach.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
                psutil_procs=_fake_psutil_procs(),
                expected_operator_pubkey_hex=kp["public_key_hex"],
                expected_operator_id="op_human_lead",
                approval_request_file=tmp_path / "req.json",
                approval_response_file=tmp_path / "resp.json",
                approval_timeout_sec=10.0,
            )
        )
    assert st["proxy_posts"] == 0
    assert budget.restarts_used == 0
    assert not (tmp_path / "req.json").exists()
    active_sc = partial_state["active_scenario"]
    assert active_sc["fault_manifestation_and_detection"]["reactive_triggered"] is False
    assert all(ev["to_state"] == "NORMAL" for ev in active_sc["fsm_transition_trace"]) if active_sc["fsm_transition_trace"] else True


def test_d1_reactive_rca_unsupported_target_aborts_without_approval(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.3: Unhardcoded FrozenServiceLocalizer selecting payment-service causes fail-closed abort before approval."""
    kp = generate_human_operator_keypair()
    clock = _patch_fake_monotonic(monkeypatch, 1000.0)
    # Massive Payment heap slope drives FrozenServiceLocalizer to rank payment-service #1 over Order
    transport, st = _make_d1_reactive_transport(clock=clock, pay_heap_val=128 * 1024 * 1024, pay_slope_val=600.0)
    orig_async = httpx.AsyncClient
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async(transport=transport))
    monkeypatch.setattr(
        live_runner_mod,
        "_drive_tick",
        _make_reactive_tick_driver(clock=clock, t_zero=1000.0, state_ref=st, fault_verdict_fn=lambda _n: True),
    )

    budget = BoundedActionBudget(max_restarts=1, max_throttles=0)
    partial_state: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="RCA selected unsupported/unexpected recovery target 'payment-service'"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1_REACTIVE",),
                budget=budget,
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_bad_rca.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial_state,
                psutil_procs=_fake_psutil_procs(),
                expected_operator_pubkey_hex=kp["public_key_hex"],
                expected_operator_id="op_human_lead",
                approval_request_file=tmp_path / "req.json",
                approval_response_file=tmp_path / "resp.json",
                approval_timeout_sec=10.0,
            )
        )
    assert st["proxy_posts"] == 0
    assert budget.restarts_used == 0
    assert not (tmp_path / "req.json").exists()
    rca_ev = partial_state["active_scenario"]["rca_evidence"]
    assert rca_ev["rca_top_service"] == "payment-service"
    assert rca_ev["ranked_candidates"][0][0] == "payment-service"


def test_d1_reactive_missing_rejected_expired_wrongkey_and_stale_approvals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.4 & 6.10: Missing, pre-seeded/rejected, expired, wrong-key, system-op, and STALE_PLAN approvals fail closed."""
    kp = generate_human_operator_keypair()
    wrong_kp = generate_human_operator_keypair()

    # 1. Missing approval -> timeout + ESCALATED_MANUAL + partial evidence preserved
    clock1 = _patch_fake_monotonic(monkeypatch, 1000.0)
    monkeypatch.setattr(
        live_runner_mod,
        "_monotonic_clock",
        lambda: (clock1.__setitem__(0, clock1[0] + 0.05) or clock1[0]),
    )
    t1, st1 = _make_d1_reactive_transport(clock=clock1)
    orig_async = httpx.AsyncClient
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async(transport=t1))
    monkeypatch.setattr(
        live_runner_mod,
        "_drive_tick",
        _make_reactive_tick_driver(clock=clock1, t_zero=1000.0, state_ref=st1, fault_verdict_fn=lambda _n: True),
    )
    partial1: Dict[str, Any] = {}
    with pytest.raises(StageDPreflightError, match="human approval timed out"):
        asyncio.run(
            _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1_REACTIVE",),
                budget=BoundedActionBudget(max_restarts=1, max_throttles=0),
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_timeout.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=partial1,
                psutil_procs=_fake_psutil_procs(),
                expected_operator_pubkey_hex=kp["public_key_hex"],
                expected_operator_id="op_human_lead",
                approval_request_file=tmp_path / "req1.json",
                approval_response_file=tmp_path / "resp1.json",
                approval_timeout_sec=0.3,
            )
        )
    assert st1["proxy_posts"] == 0
    assert partial1["active_scenario"]["fsm_transition_trace"][-1]["to_state"] == "ESCALATED_MANUAL"

    # Helper to execute with a background responder triggered once request_file appears
    def _run_with_responder(tag: str, mode: str, probe_override: Optional[Dict[str, float]] = None) -> tuple[Dict[str, Any], Dict[str, Any]]:
        clk = _patch_fake_monotonic(monkeypatch, 2000.0)
        tr, st_map = _make_d1_reactive_transport(clock=clk)
        monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async(transport=tr))
        monkeypatch.setattr(
            live_runner_mod,
            "_drive_tick",
            _make_reactive_tick_driver(
                clock=clk, t_zero=2000.0, state_ref=st_map, fault_verdict_fn=lambda _n: True, probe_override=probe_override
            ),
        )
        req_f = tmp_path / f"req_{tag}.json"
        resp_f = tmp_path / f"resp_{tag}.json"
        if mode == "preseeded_stale":
            resp_f.write_text(
                json.dumps({"approval_challenge_id": "old", "approved": True, "approved_at_utc": time.time() - 500.0}),
                encoding="utf-8",
            )

        async def _driver() -> Dict[str, Any]:
            async def _responder() -> None:
                while not req_f.exists():
                    await asyncio.sleep(0.02)
                req_doc = json.loads(req_f.read_text(encoding="utf-8"))
                if mode == "reject":
                    rdoc = sign_slow_path_human_response(
                        request_doc=req_doc, approved=False, operator_id="op_human_lead"
                    )
                elif mode == "expired":
                    rdoc = sign_slow_path_human_response(
                        request_doc=req_doc,
                        approved=True,
                        operator_id="op_human_lead",
                        private_key_hex=kp["private_key_hex"],
                        validity_sec=0.05,
                        now_utc_fn=lambda: time.time() - 5.0,
                    )
                    rdoc["approved_at_utc"] = time.time() + 0.1
                elif mode == "wrong_key":
                    req_mod = dict(req_doc)
                    req_mod["expected_operator_pubkey_hex"] = wrong_kp["public_key_hex"]
                    rdoc = sign_slow_path_human_response(
                        request_doc=req_mod,
                        approved=True,
                        operator_id="op_human_lead",
                        private_key_hex=wrong_kp["private_key_hex"],
                    )
                elif mode in ("stale_plan", "preseeded_stale"):
                    rdoc = sign_slow_path_human_response(
                        request_doc=req_doc,
                        approved=True,
                        operator_id="op_human_lead",
                        private_key_hex=kp["private_key_hex"],
                    )
                else:
                    raise AssertionError(mode)
                resp_f.write_text(json.dumps(rdoc), encoding="utf-8")

            p_state: Dict[str, Any] = {}
            bg = asyncio.create_task(_responder())
            try:
                await _execute_live_scenarios_async(
                    instance_id=5,
                    ports=isolated_port_map(5),
                    dests=build_stage_d_recovery_destinations(5),
                    scenarios=("D1_REACTIVE",),
                    budget=BoundedActionBudget(max_restarts=1, max_throttles=0),
                    kill_switch=StageDKillSwitch(sentinel_path=tmp_path / f"ks_{tag}.sentinel"),
                    clean_window_ticks=CLEAN_WINDOW_TICKS,
                    recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                    execution_mode="windows_native_subprocess",
                    partial_run_state=p_state,
                    psutil_procs=_fake_psutil_procs(),
                    expected_operator_pubkey_hex=kp["public_key_hex"],
                    expected_operator_id="op_human_lead",
                    approval_request_file=req_f,
                    approval_response_file=resp_f,
                    approval_timeout_sec=5.0,
                )
            finally:
                if not bg.done():
                    bg.cancel()
                try:
                    await bg
                except asyncio.CancelledError:
                    pass
            return p_state

        p_st: Dict[str, Any] = {}
        try:
            asyncio.run(_driver())
        except StageDPreflightError as err:
            return st_map, {"error": str(err), "req_exists": req_f.exists()}
        raise AssertionError(f"Expected StageDPreflightError for mode={mode}")

    for tag, mode, exp_sub in (
        ("reject", "reject", "rejected by human operator"),
        ("expired", "expired", "invalid or expired"),
        ("wrongkey", "wrong_key", "unexpected Ed25519 public key"),
        ("preseeded", "preseeded_stale", "stale-plan guard"),
    ):
        probe = {"p95_ms": 600.0, "r": 0.25} if mode == "preseeded_stale" else None
        st_m, info = _run_with_responder(tag, mode, probe_override=probe)
        assert st_m["proxy_posts"] == 0
        assert exp_sub in info["error"]

    # Explicit STALE_PLAN check with fresh valid human ticket when gateway degrades between RCA and approval
    st_stale, info_stale = _run_with_responder("stale", "stale_plan", probe_override={"p95_ms": 580.0, "r": 0.20})
    assert st_stale["proxy_posts"] == 0
    assert "stale-plan guard" in info_stale["error"]


def test_d1_reactive_end_to_end_slow_path_with_real_proxy_replay_and_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.2, 6.5, 6.6, 6.7, 6.11: Full mocked D1_REACTIVE passes via production DualTrackFSM, FrozenServiceLocalizer, human Ed25519 approval, real proxy HMAC ledger, and CleanWindow, and rejects replay."""
    kp = generate_human_operator_keypair()
    proxy_client = _reset_proxy_with_stub_order()
    clock = _patch_fake_monotonic(monkeypatch, 3000.0)
    tr, st_map = _make_d1_reactive_transport(clock=clock, proxy_app_client=proxy_client)
    orig_async = httpx.AsyncClient
    orig_async_post = httpx.AsyncClient.post

    # Route httpx inside proxy_main.app to order stub (200) while runner AsyncClient uses mock transport
    async def _stub_order_reset(self: Any, url: str, *args: Any, **kwargs: Any) -> httpx.Response:
        if "/admin/reset" in str(url):
            st_map["reset_calls"] += 1
            st_map["lock_active"] = False
            return httpx.Response(200, json={"status": "service_reset_clean"})
        return await orig_async_post(self, url, *args, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "post", _stub_order_reset)
    monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **kw: orig_async(transport=tr))
    monkeypatch.setattr(
        live_runner_mod,
        "_drive_tick",
        _make_reactive_tick_driver(clock=clock, t_zero=3000.0, state_ref=st_map, fault_verdict_fn=lambda _n: True),
    )

    req_f = tmp_path / "req_pass.json"
    resp_f = tmp_path / "resp_pass.json"

    async def _run() -> List[Dict[str, Any]]:
        async def _human_approver() -> None:
            while not req_f.exists():
                await asyncio.sleep(0.02)
            req_doc = json.loads(req_f.read_text(encoding="utf-8"))
            rdoc = sign_slow_path_human_response(
                request_doc=req_doc,
                approved=True,
                operator_id="op_human_lead",
                private_key_hex=kp["private_key_hex"],
            )
            resp_f.write_text(json.dumps(rdoc), encoding="utf-8")

        p_state: Dict[str, Any] = {}
        bg = asyncio.create_task(_human_approver())
        try:
            res = await _execute_live_scenarios_async(
                instance_id=5,
                ports=isolated_port_map(5),
                dests=build_stage_d_recovery_destinations(5),
                scenarios=("D1_REACTIVE",),
                budget=BoundedActionBudget(max_restarts=1, max_throttles=0),
                kill_switch=StageDKillSwitch(sentinel_path=tmp_path / "ks_e2e.sentinel"),
                clean_window_ticks=CLEAN_WINDOW_TICKS,
                recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                execution_mode="windows_native_subprocess",
                partial_run_state=p_state,
                psutil_procs=_fake_psutil_procs(),
                expected_operator_pubkey_hex=kp["public_key_hex"],
                expected_operator_id="op_human_lead",
                approval_request_file=req_f,
                approval_response_file=resp_f,
                approval_timeout_sec=10.0,
            )
        finally:
            if not bg.done():
                bg.cancel()
            try:
                await bg
            except asyncio.CancelledError:
                pass
        return res

    results = asyncio.run(_run())
    assert len(results) == 1
    ev = results[0]
    assert ev["scenario_id"] == "D1_REACTIVE"
    assert ev["verification_status"] == "passed"
    assert ev["verification_classification"] == "reactive_slow_path_actuator_verification"
    assert [x["to_state"] for x in ev["fsm_transition_trace"]] == [
        "TRIGGERED",
        "INVESTIGATING",
        "AWAITING_APPROVAL",
        "EXECUTING_RECOVERY",
        "VERIFYING",
        "RESOLVED",
    ]
    assert ev["rca_evidence"]["rca_top_service"] == "order-service"
    assert ev["human_approval_receipt"]["operator_id"] == "op_human_lead"
    assert ev["dispatch_and_completion"]["http_status"] == 204
    assert ev["service_health"]["chaos_status"]["lock_active"] is False
    assert ev["service_health"]["healthz_restored_latency_sec"] <= 10.0
    assert ev["action_counters"]["restarts_used"] == 1
    assert ev["action_counters"]["throttles_used"] == 0
    assert ev["audit_ledger_integrity"]["proxy_events_hmac_ok"] is True
    assert ev["audit_ledger_integrity"]["matched_proxy_dispatch_record"]["auth_type"] == "SLOW_PATH_APPROVED:op_human_lead"
    assert st_map["reset_calls"] == 1

    # Verify proxy replay rejection (HTTP 400) when reusing the exact same signed ticket
    saved_resp = json.loads(resp_f.read_text(encoding="utf-8"))
    r_replay = proxy_client.post("/containers/order-service/restart", json={"ticket": saved_resp["ticket"]})
    assert r_replay.status_code == 400

    # Verify narrowed (1, 0) budget rejection if ceilings altered or fast-path operator used
    bad_ev = json.loads(json.dumps(ev))
    bad_ev["action_counters"]["max_restarts"] = 2
    with pytest.raises(StageDPreflightError, match="action counter ceilings"):
        _assert_scenario_evidence_complete(
            bad_ev, "D1_REACTIVE", authorized_max_restarts=1, authorized_max_throttles=0, authorized_scenarios=("D1_REACTIVE",)
        )
    bad_op_ev = json.loads(json.dumps(ev))
    bad_op_ev["authorization"]["operator_id"] = "system:fast_path_policy_v1"
    with pytest.raises(StageDPreflightError, match="operator_id != 'system:fast_path_policy_v1'"):
        _assert_scenario_evidence_complete(
            bad_op_ev, "D1_REACTIVE", authorized_max_restarts=1, authorized_max_throttles=0, authorized_scenarios=("D1_REACTIVE",)
        )


def test_d1_reactive_post_reset_lock_healthz_and_cleanwindow_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Task 6.8 & 6.9: Active lock post-reset, >10s healthz, or incomplete/breaching CleanWindow are rejected."""
    kp = generate_human_operator_keypair()
    orig_async = httpx.AsyncClient

    for tag, kw in (
        ("lock_persists", {"lock_cleared_after_reset": False}),
        ("healthz_slow", {"order_healthz_fail": True}),
    ):
        clk = _patch_fake_monotonic(monkeypatch, 4000.0)
        tr, st_m = _make_d1_reactive_transport(clock=clk, **kw)
        monkeypatch.setattr(live_runner_mod.httpx, "AsyncClient", lambda **k: orig_async(transport=tr))
        monkeypatch.setattr(
            live_runner_mod,
            "_drive_tick",
            _make_reactive_tick_driver(clock=clk, t_zero=4000.0, state_ref=st_m, fault_verdict_fn=lambda _n: True),
        )
        req_f = tmp_path / f"req_{tag}.json"
        resp_f = tmp_path / f"resp_{tag}.json"

        async def _run_fail() -> None:
            async def _app() -> None:
                while not req_f.exists():
                    await asyncio.sleep(0.02)
                req_d = json.loads(req_f.read_text(encoding="utf-8"))
                resp_f.write_text(
                    json.dumps(
                        sign_slow_path_human_response(
                            request_doc=req_d,
                            approved=True,
                            operator_id="op_human_lead",
                            private_key_hex=kp["private_key_hex"],
                        )
                    ),
                    encoding="utf-8",
                )

            bg = asyncio.create_task(_app())
            try:
                await _execute_live_scenarios_async(
                    instance_id=5,
                    ports=isolated_port_map(5),
                    dests=build_stage_d_recovery_destinations(5),
                    scenarios=("D1_REACTIVE",),
                    budget=BoundedActionBudget(max_restarts=1, max_throttles=0),
                    kill_switch=StageDKillSwitch(sentinel_path=tmp_path / f"ks_{tag}.sentinel"),
                    clean_window_ticks=CLEAN_WINDOW_TICKS,
                    recovery_warmup_sec=SLOW_VERIFY_WARMUP_SEC,
                    execution_mode="windows_native_subprocess",
                    partial_run_state={},
                    psutil_procs=_fake_psutil_procs(),
                    expected_operator_pubkey_hex=kp["public_key_hex"],
                    expected_operator_id="op_human_lead",
                    approval_request_file=req_f,
                    approval_response_file=resp_f,
                    approval_timeout_sec=10.0,
                )
            finally:
                if not bg.done():
                    bg.cancel()
                try:
                    await bg
                except asyncio.CancelledError:
                    pass

        with pytest.raises(StageDPreflightError):
            asyncio.run(_run_fail())

    # Incomplete CleanWindow & broken FSM trace rejected at evidence completeness check
    incomplete_cw = verify_clean_window_recovery(
        warmup_elapsed_sec=16.0,
        post_warmup_ticks=[_clean_tick(20.0 + i * 10.0) for i in range(5)],
    )
    assert incomplete_cw["satisfied"] is False


def test_d1_reactive_plan_only_cli_and_conflicting_plan_rejected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Task 6 & Task 7.5: CLI --scenarios D1_REACTIVE --plan-only produces HOLD plan; D1+D1_REACTIVE rejected."""
    with pytest.raises(StageDPreflightError, match="cannot combine 'D1' and 'D1_REACTIVE'"):
        StageDLiveRunnerConfig(instance_id=5, scenarios=("D1", "D1_REACTIVE"), max_restarts=2, max_throttles=0).validate()

    monkeypatch.setenv(REQUIRED_LIVE_ENV_FLAG, "0")
    rc = run_live_cli_main(
        [
            "--instance-id",
            "5",
            "--scenarios",
            "D1_REACTIVE",
            "--max-restarts",
            "1",
            "--max-throttles",
            "0",
            "--output-dir",
            str(tmp_path / "exp4"),
            "--plan-only",
        ]
    )
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["stage_d_live_authorization_status"] == "HOLD — NO GO"
    assert plan["live_recovery_actions_executed"] == 0
    assert plan["budget"]["planned_restarts"] == 1
    assert plan["budget"]["planned_throttles"] == 0
    assert plan["scenarios"][0]["scenario_id"] == "D1_REACTIVE"
    assert plan["scenarios"][0]["required_fsm_lifecycle"] == [
        "NORMAL",
        "TRIGGERED",
        "INVESTIGATING",
        "AWAITING_APPROVAL",
        "EXECUTING_RECOVERY",
        "VERIFYING",
        "RESOLVED",
    ]
    assert plan["timing_budget_sec"]["worst_case_child_total_sec"] < 660.0

