"""S9-A Gate B — Isolated Stage D Runner & Instance-Scoped Teardown Validation Tests (HOLD — NO GO)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psutil
import pytest

from platform_core.fsm import (
    DEFAULT_S7_PORTS,
    StageDPreflightError,
    StageDRunnerConfig,
    build_stage_d_recovery_destinations,
    count_running_proxy_processes,
    find_listening_ports,
    isolated_port_map,
    run_stage_d_gate_b_validation,
    run_stage_d_preflight_gate_checks,
    stop_stage_d_isolated_instance,
)
from platform_core.fsm.stage_d_runner import (
    STAGE_D_SERVICE_SCRIPTS,
    _build_isolated_child_env,
    _shutdown_local_procs,
    _spawn_tracked_service,
    _wait_healthz_200,
)

BASE_DIR = Path(__file__).resolve().parents[1]


def test_gate_b_config_and_prelaunch_port_destination_enforcement() -> None:
    """Gate B Req 1, 2 & 6: Enforces instance_id >= 5, blocks 'live' mode, verifies URLs & busy-port abort."""
    for bad_id in (None, False, True, "5", -1, 0, 4, 92):
        with pytest.raises(StageDPreflightError):
            StageDRunnerConfig(instance_id=bad_id, mode="readonly").validate()

    for bad_mode in ("live", "LIVE", "auto", "", "bypass"):
        with pytest.raises(StageDPreflightError, match="HOLD"):
            StageDRunnerConfig(instance_id=5, mode=bad_mode).validate()

    StageDRunnerConfig(instance_id=5, mode="readonly").validate()
    StageDRunnerConfig(instance_id=5, mode="dry_run").validate()

    dests = build_stage_d_recovery_destinations(5)
    assert dests == {
        "gateway": "http://127.0.0.1:8130/admin/rate_limit",
        "order-service": "http://127.0.0.1:8131/admin/reset",
        "payment-service": "http://127.0.0.1:8132/admin/reset",
        "inventory-service": "http://127.0.0.1:8133/admin/reset",
    }

    # If a default S7 port OR an isolated port is occupied, pre-launch validation fails closed
    busy_port = isolated_port_map(7)["gateway"]  # 8150
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", busy_port))
        srv.listen(1)
        with pytest.raises(StageDPreflightError):
            run_stage_d_preflight_gate_checks(7)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as def_srv:
        try:
            def_srv.bind(("127.0.0.1", DEFAULT_S7_PORTS[0]))
            def_srv.listen(1)
            with pytest.raises(StageDPreflightError):
                run_stage_d_preflight_gate_checks(7)
        except OSError:
            pytest.skip("Default port 8080 unavailable for bind conflict test")


def test_instance_scoped_stop_callback_terminates_live_stack_and_proxy_and_protects_unrelated(
    tmp_path: Path,
) -> None:
    """
    Gate B Req 3, 6 & 7: Proves `stop_stage_d_isolated_instance()` directly stops a real live
    5-process isolated stack + proxy (instance_id=6), preserves PID-reuse safety, and leaves
    unrelated & default S7 processes/ports completely untouched.
    """
    for bad_id in (0, 1, 4, False, "6", 92):
        with pytest.raises(ValueError, match="non-isolated"):
            stop_stage_d_isolated_instance(bad_id, str(tmp_path / "missing.json"))  # type: ignore[arg-type]

    inst = 6
    run_tok = "test_gate_b_live_stop_tok_6"
    ports = isolated_port_map(inst)
    state_file = tmp_path / "inst6_state.json"
    receipt_file = tmp_path / "inst6_stop_receipt.json"
    ks_file = tmp_path / "inst6_ks.sentinel"
    env = _build_isolated_child_env(inst, ks_file, run_token=run_tok)

    tracked_entries = []
    spawned_procs = []
    unrelated_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    try:
        # 1. Verify PID-reuse protection on unrelated process BEFORE launching isolated stack (avoids proxy sweep overlap)
        unrelated_ct = float(psutil.Process(unrelated_proc.pid).create_time())
        reuse_state = tmp_path / "reuse_state.json"
        reuse_receipt = tmp_path / "reuse_receipt.json"
        reuse_state.write_text(
            json.dumps(
                {
                    "instance_id": inst,
                    "run_token": run_tok,
                    "processes": [
                        {
                            "name": "order-service",
                            "pid": int(unrelated_proc.pid),
                            "create_time": unrelated_ct - 500.0,  # Stale identity -> reused PID!
                            "port": int(ports["order-service"]),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="pid_reuse_skipped"):
            stop_stage_d_isolated_instance(inst, str(reuse_state), str(reuse_receipt), expected_run_token=run_tok)
        assert unrelated_proc.poll() is None and psutil.pid_exists(unrelated_proc.pid)

        # 2. Launch real 5-process isolated stack + proxy on instance_id=6
        for svc_name, script_path, port_key in STAGE_D_SERVICE_SCRIPTS:
            _spawn_tracked_service(
                name=svc_name,
                script=script_path,
                port=ports[port_key],
                env=env,
                instance_id=inst,
                state_file=state_file,
                tracked_entries=tracked_entries,
                spawned_procs=spawned_procs,
                run_token=run_tok,
            )

        for key in ("inventory-service", "payment-service", "order-service", "gateway", "docker-proxy"):
            _wait_healthz_200(f"http://127.0.0.1:{ports[key]}/healthz", timeout_sec=18.0)

        live_open_before = find_listening_ports(list(ports.values()))
        assert sorted(live_open_before) == sorted(ports.values())

        # 3. Invoke real instance-scoped teardown on the live 5-process isolated stack + proxy
        stop_stage_d_isolated_instance(inst, str(state_file), str(receipt_file), expected_run_token=run_tok)
        receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        expected_pids = {int(e["pid"]) for e in tracked_entries}

        assert receipt["stop_executed"] is True
        assert expected_pids.issubset(set(receipt["stopped_pids"]))
        assert receipt["isolated_open_ports_after"] == []
        assert receipt["default_s7_open_ports_after"] == []
        assert receipt["errors"] == []
        for pid in expected_pids:
            assert not psutil.pid_exists(pid)
        assert unrelated_proc.poll() is None and psutil.pid_exists(unrelated_proc.pid)
        assert find_listening_ports(list(DEFAULT_S7_PORTS) + list(ports.values())) == []
        assert count_running_proxy_processes(instance_id=inst) == []
    finally:
        _shutdown_local_procs(spawned_procs)
        if unrelated_proc.poll() is None:
            unrelated_proc.kill()
            unrelated_proc.wait(timeout=2)


def test_gate_b_readonly_then_dryrun_full_validation_and_host_cleanliness() -> None:
    """
    Gate B Req 1–7 end-to-end:
      - Executes read-only validation first (real 5-process isolated stack on instance_id=5 + S8 parity),
      - Executes authorized dry-run validation second (real isolated proxy + DryRunResetStubPool,
        Ed25519 ticket issuance/validation, HMAC AuditLedger, nonce replay 400, kill switch 503,
        and Stage D gateway throttle cap 200/429/503),
      - Proves 0 live recovery actions, default S7 untouched, frozen S8/S6 intact, and clean host.
    """
    rep = run_stage_d_gate_b_validation(instance_id=5)

    assert rep["stage_d_authorization_status"] == "HOLD — NO GO"
    assert rep["live_recovery_actions_executed"] == 0
    assert rep["instance_id"] == 5

    # Read-only assertions
    ro = rep["readonly_validation"]
    assert ro["live_recovery_actions_executed"] == 0
    assert ro["child_report"]["single_proxy_verified"]["proxy_count"] == 1
    assert ro["child_report"]["single_proxy_verified"]["healthz_instance"] == 5
    assert ro["child_report"]["default_s7_ports_open_during"] == []
    assert ro["child_report"]["default_s7_proxies_during"] == []
    assert all(ro["child_report"]["metrics_ok"].values())
    assert ro["teardown_report"]["stop_called"] is True
    assert ro["teardown_report"]["ports_clean"] is True
    assert ro["teardown_report"]["processes_clean"] is True
    assert ro["stop_receipt"]["stop_executed"] is True
    assert ro["post_run_open_ports"] == []
    assert ro["post_run_proxy_processes"] == []

    # Authorized dry-run assertions
    dr = rep["dryrun_validation"]
    assert dr["live_recovery_actions_executed"] == 0
    assert dr["child_report"]["dryrun_stub_targets"] == [["order-service", "/admin/reset"]]
    px_sec = dr["child_report"]["proxy_security_checks"]
    assert px_sec["unsigned_status"] == 401
    assert px_sec["bad_signature_status"] == 401
    assert px_sec["wrong_target_status"] == 403
    assert px_sec["valid_signed_status"] == 204
    assert px_sec["replay_nonce_status"] == 400
    assert px_sec["healthz_kill_switch_active"] is True
    assert px_sec["kill_switch_dispatch_status"] == 503
    assert px_sec["events_hmac_chain_ok"] is True

    gw_sec = dr["child_report"]["gateway_dryrun_checks"]
    assert gw_sec["missing_ticket_status"] == 401
    assert gw_sec["first_signed_throttle_status"] == 200
    assert gw_sec["replay_status"] == 400
    assert gw_sec["second_throttle_cap_status"] == 429
    assert gw_sec["kill_switch_status"] == 503
    assert gw_sec["ledger_integrity_ok"] is True

    assert dr["child_report"]["default_s7_ports_open_during"] == []
    assert dr["child_report"]["default_s7_proxies_during"] == []
    assert dr["teardown_report"]["stop_called"] is True
    assert dr["teardown_report"]["ports_clean"] is True
    assert dr["teardown_report"]["processes_clean"] is True
    assert dr["stop_receipt"]["stop_executed"] is True
    assert dr["post_run_open_ports"] == []
    assert dr["post_run_proxy_processes"] == []

    # Frozen S8/S6 & host cleanliness after full suite
    assert rep["preserved_artifacts"]["s6_count"] == 11
    assert rep["post_suite_cleanliness"]["open_ports"] == []
    assert rep["post_suite_cleanliness"]["running_proxies"] == []


def _write_fake_gate_b_execution(
    tmp_path: Path,
    *,
    instance_id: int,
    child_report: dict,
    stop_receipt: dict,
    teardown_overrides: dict | None = None,
):
    """Creates a mocked `run_process_with_guaranteed_teardown` side_effect that writes test artifacts."""
    def _fake_run_proc(*, cmd, stop_fn, env=None, wall_deadline_sec=45.0, stop_timeout_sec=15.0, **kwargs):
        state_idx = cmd.index("--state-file") + 1
        rep_idx = cmd.index("--report-file") + 1
        expected_tok = (getattr(stop_fn, "keywords", None) or {}).get("expected_run_token")
        Path(cmd[state_idx]).write_text(
            json.dumps(
                {
                    "instance_id": instance_id,
                    "run_token": expected_tok,
                    "processes": child_report.get("spawned_processes", []),
                }
            ),
            encoding="utf-8",
        )
        Path(cmd[rep_idx]).write_text(json.dumps(child_report), encoding="utf-8")
        # Extract stop_receipt_file from partial(stop_stage_d_isolated_instance, inst, state, receipt)
        receipt_path = Path(stop_fn.args[2])
        receipt_payload = dict(stop_receipt)
        if expected_tok is not None and "expected_run_token" not in receipt_payload:
            receipt_payload["expected_run_token"] = expected_tok
        receipt_path.write_text(json.dumps(receipt_payload), encoding="utf-8")
        teardown = {
            "stop_execution_isolation": "separate_process",
            "stop_called": True,
            "stop_pid": 999001,
            "stop_returncode": 0,
            "stop_duration_sec": 0.05,
            "stop_timed_out": False,
            "stop_process_terminated": True,
            "stop_descendant_cleanup_verified": True,
            "stop_cleaned_descendant_pids": [],
            "stop_lingering_descendant_pids": [],
            "stop_final_scan_lingering_pids": [],
            "stop_inspection_errors": [],
            "stop_before_scans_verified": True,
            "stop_late_descendant_discovered": False,
            "stop_late_termination_attempted_pids": [],
            "stop_late_termination_confirmed": None,
            "stop_post_late_verification_scan_completed": False,
            "stop_post_late_surviving_pids": [],
            "child_pid": 999002,
            "child_returncode": 0,
            "child_terminated": True,
            "descendant_cleanup_verified": True,
            "cleaned_descendant_pids": [],
            "lingering_descendant_pids": [],
            "final_scan_lingering_pids": [],
            "process_inspection_errors": [],
            "late_descendant_discovered": False,
            "late_termination_attempted_pids": [],
            "late_termination_confirmed": None,
            "post_late_verification_scan_completed": False,
            "post_late_surviving_pids": [],
            "ports_clean": True,
            "processes_clean": True,
            "teardown_errors": {},
        }
        if teardown_overrides:
            teardown.update(teardown_overrides)
        return {"returncode": 0, "stderr": "", "stdout": ""}, None, teardown

    return _fake_run_proc


def _valid_dryrun_child_and_receipt(instance_id: int) -> tuple[dict, dict]:
    ports = isolated_port_map(instance_id)
    proxy_pid = 910001
    child_report = {
        "mode": "dry_run",
        "instance_id": instance_id,
        "live_recovery_actions_executed": 0,
        "spawned_processes": [
            {"name": "docker-proxy", "pid": proxy_pid, "create_time": 123456.0, "port": ports["docker-proxy"]}
        ],
        "dryrun_stub_targets": [["order-service", "/admin/reset"]],
        "dryrun_stub_calls": [{"service": "order-service", "path": "/admin/reset", "ts_utc": 1700000000.0}],
        "proxy_security_checks": {
            "unsigned_status": 401,
            "bad_signature_status": 401,
            "wrong_target_status": 403,
            "valid_signed_status": 204,
            "replay_nonce_status": 400,
            "healthz_kill_switch_active": True,
            "kill_switch_dispatch_status": 503,
            "events_count": 2,
            "events_hmac_chain_ok": True,
        },
        "gateway_dryrun_checks": {
            "missing_ticket_status": 401,
            "first_signed_throttle_status": 200,
            "replay_status": 400,
            "second_throttle_cap_status": 429,
            "kill_switch_status": 503,
            "ledger_integrity_ok": True,
            "ledger_blocks_count": 2,
        },
        "default_s7_ports_open_during": [],
        "default_s7_proxies_during": [],
    }
    stop_receipt = {
        "instance_id": instance_id,
        "state_file_present": True,
        "tracked_entries_checked": 1,
        "isolated_ports_checked": sorted(ports.values()),
        "default_ports_checked": list(DEFAULT_S7_PORTS),
        "stopped_pids": [proxy_pid],
        "already_exited_pids": [],
        "pid_reuse_skipped_pids": [],
        "unowned_contamination_pids": [],
        "verified_identities": [
            {
                "name": "docker-proxy",
                "pid": proxy_pid,
                "port": ports["docker-proxy"],
                "create_time": 123456.0,
                "script": str(BASE_DIR / "platform_core" / "proxy" / "main.py"),
                "instance_id": instance_id,
                "source": "manifest",
            }
        ],
        "isolated_open_ports_after": [],
        "default_s7_open_ports_after": [],
        "errors": [],
        "stop_executed": True,
    }
    return child_report, stop_receipt


def test_incorrect_proxy_security_results_prevent_acceptance(tmp_path: Path) -> None:
    """Task 6.1: Incorrect proxy status codes or kill-switch state fail closed with StageDPreflightError."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import _assert_proxy_security_results, run_stage_d_isolated_validation

    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    base_proxy = dict(valid_child["proxy_security_checks"])
    _assert_proxy_security_results(base_proxy)

    bad_mutations = [
        {"unsigned_status": 200},
        {"bad_signature_status": 403},
        {"wrong_target_status": 401},
        {"valid_signed_status": 200},
        {"replay_nonce_status": 204},
        {"healthz_kill_switch_active": False},
        {"kill_switch_dispatch_status": 200},
    ]
    for patch_fields in bad_mutations:
        mutated = {**base_proxy, **patch_fields}
        with pytest.raises(StageDPreflightError, match="proxy security verification failed"):
            _assert_proxy_security_results(mutated)

    # Also verify parent runner rejects an invalid proxy result in child_report
    corrupt_child = json.loads(json.dumps(valid_child))
    corrupt_child["proxy_security_checks"]["unsigned_status"] = 200
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=corrupt_child, stop_receipt=valid_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="unsigned_status"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_incorrect_gateway_security_results_prevent_acceptance(tmp_path: Path) -> None:
    """Task 6.2: Incorrect gateway status codes or throttle cap failures prevent Gate B acceptance."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import _assert_gateway_security_results, run_stage_d_isolated_validation

    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    base_gw = dict(valid_child["gateway_dryrun_checks"])
    _assert_gateway_security_results(base_gw)

    bad_mutations = [
        {"missing_ticket_status": 200},
        {"first_signed_throttle_status": 500},
        {"replay_status": 200},
        {"second_throttle_cap_status": 200},
        {"kill_switch_status": 429},
    ]
    for patch_fields in bad_mutations:
        mutated = {**base_gw, **patch_fields}
        with pytest.raises(StageDPreflightError, match="gateway security verification failed"):
            _assert_gateway_security_results(mutated)

    corrupt_child = json.loads(json.dumps(valid_child))
    corrupt_child["gateway_dryrun_checks"]["second_throttle_cap_status"] = 200
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=corrupt_child, stop_receipt=valid_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="second_throttle_cap_status"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_failed_ledger_integrity_prevents_acceptance(tmp_path: Path) -> None:
    """Task 6.3: Failed proxy HMAC chain, empty proxy events, or failed gateway ledger integrity raises StageDPreflightError."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import (
        _assert_gateway_security_results,
        _assert_proxy_security_results,
        run_stage_d_isolated_validation,
    )

    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    with pytest.raises(StageDPreflightError, match="events_hmac_chain_ok"):
        _assert_proxy_security_results({**valid_child["proxy_security_checks"], "events_hmac_chain_ok": False})
    with pytest.raises(StageDPreflightError, match="events_count"):
        _assert_proxy_security_results({**valid_child["proxy_security_checks"], "events_count": 0})
    with pytest.raises(StageDPreflightError, match="ledger_integrity_ok"):
        _assert_gateway_security_results({**valid_child["gateway_dryrun_checks"], "ledger_integrity_ok": False})
    with pytest.raises(StageDPreflightError, match="ledger_blocks_count"):
        _assert_gateway_security_results({**valid_child["gateway_dryrun_checks"], "ledger_blocks_count": 0})

    corrupt_child = json.loads(json.dumps(valid_child))
    corrupt_child["proxy_security_checks"]["events_hmac_chain_ok"] = False
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=corrupt_child, stop_receipt=valid_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="events_hmac_chain_ok"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_stub_call_violations_missing_duplicate_wrong_target_prevent_acceptance(tmp_path: Path) -> None:
    """Task 6.4: Missing, duplicate, wrong-service, and wrong-path stub invocations are rejected."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import _assert_exact_dryrun_stub_calls, run_stage_d_isolated_validation

    assert _assert_exact_dryrun_stub_calls([{"service": "order-service", "path": "/admin/reset"}]) == [
        ("order-service", "/admin/reset")
    ]

    for bad_calls in (
        [],
        [
            {"service": "order-service", "path": "/admin/reset"},
            {"service": "order-service", "path": "/admin/reset"},
        ],
        [{"service": "payment-service", "path": "/admin/reset"}],
        [{"service": "order-service", "path": "/wrong/path"}],
    ):
        with pytest.raises(StageDPreflightError, match="stub routing violation"):
            _assert_exact_dryrun_stub_calls(bad_calls)

    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    corrupt_child = json.loads(json.dumps(valid_child))
    corrupt_child["dryrun_stub_targets"] = [["payment-service", "/admin/reset"]]
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=corrupt_child, stop_receipt=valid_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="stub routing violation"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_missing_port_manifest_entry_refuses_termination(tmp_path: Path) -> None:
    """Task 6.5: Manifest entries lacking a mandatory port fail closed and never terminate the PID."""
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ct = float(psutil.Process(proc.pid).create_time())
        for bad_port_entry, pat in (
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct}, "missing_port_for_order-service"),
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct, "port": None}, "missing_port_for_order-service"),
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct, "port": True}, "invalid_non_int_port"),
        ):
            state_file = tmp_path / "missing_port_state.json"
            receipt_file = tmp_path / "missing_port_receipt.json"
            state_file.write_text(
                json.dumps({"instance_id": 6, "run_token": "tok_missing_port", "processes": [bad_port_entry]}),
                encoding="utf-8",
            )
            with pytest.raises(RuntimeError, match=pat):
                stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_missing_port")
            assert proc.poll() is None and psutil.pid_exists(proc.pid)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


def test_incorrect_service_name_to_port_mapping_rejected(tmp_path: Path) -> None:
    """Task 6.6: Canonical service-name-to-port mismatches and default ports fail closed without termination."""
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ct = float(psutil.Process(proc.pid).create_time())
        ports_6 = isolated_port_map(6)
        for wrong_port in (ports_6["payment-service"], DEFAULT_S7_PORTS[1], ports_6["docker-proxy"]):
            state_file = tmp_path / "wrong_port_map_state.json"
            receipt_file = tmp_path / "wrong_port_map_receipt.json"
            state_file.write_text(
                json.dumps(
                    {
                        "instance_id": 6,
                        "run_token": "tok_wrong_port",
                        "processes": [
                            {
                                "name": "order-service",
                                "pid": int(proc.pid),
                                "create_time": ct,
                                "port": int(wrong_port),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with pytest.raises(RuntimeError, match="non_canonical_port"):
                stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_wrong_port")
            assert proc.poll() is None and psutil.pid_exists(proc.pid)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)


def test_matching_pid_and_create_time_with_wrong_script_or_instance_rejected(tmp_path: Path) -> None:
    """Task 6.7: Matching PID+create_time cannot authorize termination if script or instance env mismatches."""
    ports_6 = isolated_port_map(6)
    ports_7 = isolated_port_map(7)

    # A. Correct instance_id=6 env + canonical port, but wrong script (-c sleep instead of services/order/main.py)
    env_6 = _build_isolated_child_env(6, tmp_path / "ks6.flag", run_token="tok_ws_6")
    wrong_script_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], env=env_6)

    # B. Real canonical script (services/order/main.py), but scoped to isolated instance_id=7 (not 6)
    env_7 = _build_isolated_child_env(7, tmp_path / "ks7.flag", run_token="tok_wi_6")
    order_script = BASE_DIR / "services" / "order" / "main.py"
    wrong_inst_proc = subprocess.Popen(
        [sys.executable, str(order_script)],
        env=env_7,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ct_ws = float(psutil.Process(wrong_script_proc.pid).create_time())
        state_a = tmp_path / "wrong_script_state.json"
        rec_a = tmp_path / "wrong_script_receipt.json"
        state_a.write_text(
            json.dumps(
                {
                    "instance_id": 6,
                    "run_token": "tok_ws_6",
                    "processes": [
                        {
                            "name": "order-service",
                            "pid": int(wrong_script_proc.pid),
                            "create_time": ct_ws,
                            "port": int(ports_6["order-service"]),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="script_identity_mismatch"):
            stop_stage_d_isolated_instance(6, str(state_a), str(rec_a), expected_run_token="tok_ws_6")
        assert wrong_script_proc.poll() is None

        _wait_healthz_200(f"http://127.0.0.1:{ports_7['order-service']}/healthz", timeout_sec=15.0)
        ct_wi = float(psutil.Process(wrong_inst_proc.pid).create_time())
        state_b = tmp_path / "wrong_inst_state.json"
        rec_b = tmp_path / "wrong_inst_receipt.json"
        state_b.write_text(
            json.dumps(
                {
                    "instance_id": 6,
                    "run_token": "tok_wi_6",
                    "processes": [
                        {
                            "name": "order-service",
                            "pid": int(wrong_inst_proc.pid),
                            "create_time": ct_wi,
                            "port": int(ports_6["order-service"]),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="instance_identity_mismatch"):
            stop_stage_d_isolated_instance(6, str(state_b), str(rec_b), expected_run_token="tok_wi_6")
        assert wrong_inst_proc.poll() is None and psutil.pid_exists(wrong_inst_proc.pid)
    finally:
        _shutdown_local_procs([wrong_script_proc, wrong_inst_proc])


def test_pid_reuse_pre_signal_and_proxy_sweep_protection(tmp_path: Path) -> None:
    """Task 6.8: PID reuse between discovery/check and terminate() skips signaling and fails closed."""
    from unittest.mock import MagicMock, patch

    ports_6 = isolated_port_map(6)
    fake_proc = MagicMock()
    fake_proc.pid = 88881
    fake_proc.is_running.return_value = True
    fake_proc.status.return_value = psutil.STATUS_RUNNING
    fake_proc.cmdline.return_value = [sys.executable, str(BASE_DIR / "services" / "order" / "main.py")]
    fake_proc.environ.return_value = {
        "AHJIN_INSTANCE_ID": "6",
        "AHJIN_REQUIRE_ISOLATED_INSTANCE": "1",
        "AHJIN_STAGE_D_EXECUTION_TOKEN": "tok_reuse_6",
    }
    # 1st create_time() in main check matches expected; 2nd create_time() immediately before terminate() simulates PID reuse
    fake_proc.create_time.side_effect = [5000.0, 9999.0]

    state_file = tmp_path / "pre_signal_reuse.json"
    receipt_file = tmp_path / "pre_signal_reuse_receipt.json"
    state_file.write_text(
        json.dumps(
            {
                "instance_id": 6,
                "run_token": "tok_reuse_6",
                "processes": [
                    {
                        "name": "order-service",
                        "pid": 88881,
                        "create_time": 5000.0,
                        "port": int(ports_6["order-service"]),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    real_proc_cls = psutil.Process
    with patch(
        "platform_core.fsm.stage_d_stop_helpers.psutil.Process",
        side_effect=lambda pid=None: real_proc_cls(pid) if pid == os.getpid() else fake_proc,
    ):
        with pytest.raises(RuntimeError, match="pid_reuse_skipped"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_reuse_6")
    fake_proc.terminate.assert_not_called()
    fake_proc.kill.assert_not_called()
    receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert 88881 in receipt["pid_reuse_skipped_pids"]

    # Also verify secondary proxy sweep detects PID reuse before terminate()
    proxy_script = str(BASE_DIR / "platform_core" / "proxy" / "main.py")
    proxy_cand = MagicMock()
    proxy_cand.pid = 88882
    proxy_cand.info = {"pid": 88882, "name": "python.exe", "cmdline": [sys.executable, proxy_script], "create_time": 6000.0}
    proxy_cand.cmdline.return_value = [sys.executable, proxy_script]
    proxy_cand.environ.return_value = {
        "AHJIN_INSTANCE_ID": "6",
        "AHJIN_REQUIRE_ISOLATED_INSTANCE": "1",
        "AHJIN_STAGE_D_EXECUTION_TOKEN": "tok_reuse_6",
    }
    proxy_cand.create_time.side_effect = [6000.0, 9999.0]

    empty_state = tmp_path / "empty_sweep_reuse.json"
    sweep_receipt = tmp_path / "sweep_reuse_receipt.json"
    empty_state.write_text(json.dumps({"instance_id": 6, "run_token": "tok_reuse_6", "processes": []}), encoding="utf-8")
    with patch("platform_core.fsm.stage_d_stop_helpers.psutil.process_iter", return_value=[proxy_cand]):
        with pytest.raises(RuntimeError, match="pid_reuse_skipped"):
            stop_stage_d_isolated_instance(6, str(empty_state), str(sweep_receipt), expected_run_token="tok_reuse_6")
    proxy_cand.terminate.assert_not_called()
    sweep_rec = json.loads(sweep_receipt.read_text(encoding="utf-8"))
    assert 88882 in sweep_rec["pid_reuse_skipped_pids"]


def test_relevant_access_denied_inspection_fails_closed(tmp_path: Path) -> None:
    """Task 6.9: AccessDenied on potentially relevant proxy-sweep candidates fails closed."""
    from unittest.mock import MagicMock, patch

    proxy_script = str(BASE_DIR / "platform_core" / "proxy" / "main.py")
    p_env_denied = MagicMock()
    p_env_denied.info = {"pid": 77101, "name": "python.exe", "cmdline": [sys.executable, proxy_script], "create_time": 1234.0}
    p_env_denied.pid = 77101
    p_env_denied.cmdline.return_value = [sys.executable, proxy_script]
    p_env_denied.environ.side_effect = psutil.AccessDenied(pid=77101)

    p_cmd_denied_py = MagicMock()
    p_cmd_denied_py.info = {"pid": 77102, "name": "python.exe", "cmdline": None, "create_time": 1235.0}
    p_cmd_denied_py.pid = 77102
    p_cmd_denied_py.name.return_value = "python.exe"
    p_cmd_denied_py.cmdline.side_effect = psutil.AccessDenied(pid=77102)

    state_file = tmp_path / "ad_empty_state.json"
    receipt_file = tmp_path / "ad_receipt.json"
    state_file.write_text(json.dumps({"instance_id": 6, "run_token": "tok_ad_6", "processes": []}), encoding="utf-8")

    with patch("platform_core.fsm.stage_d_stop_helpers.psutil.process_iter", return_value=[p_env_denied, p_cmd_denied_py]):
        with pytest.raises(RuntimeError, match="access_denied_proxy_sweep"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_ad_6")
    p_env_denied.terminate.assert_not_called()
    p_cmd_denied_py.terminate.assert_not_called()
    receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert any("77101" in e for e in receipt["errors"])
    assert any("77102" in e for e in receipt["errors"])


def test_partial_stub_startup_failure_and_proxy_cleanup_isolation(tmp_path: Path) -> None:
    """Task 6.10: Partial DryRunResetStubPool startup failure cleans bound ports; proxy cleanup failure still stops stubs."""
    from unittest.mock import patch
    from platform_core.fsm.stage_c_dryrun import DryRunResetStubPool
    from platform_core.fsm.stage_d_runner import _execute_dryrun_child

    ports_7 = isolated_port_map(7)
    stub_ports = {
        "order-service": ports_7["order-service"],
        "payment-service": ports_7["payment-service"],
        "inventory-service": ports_7["inventory-service"],
    }
    # Occupy the LAST stub port so order-service & payment-service bind cleanly before inventory-service fails
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", ports_7["inventory-service"]))
        blocker.listen(1)
        pool = DryRunResetStubPool(stub_ports)
        with pytest.raises(OSError):
            pool.start()
        assert find_listening_ports([ports_7["order-service"], ports_7["payment-service"]]) == []

    # Now simulate proxy shutdown raising inside _execute_dryrun_child() finally block -> stubs must STILL stop
    real_shutdown = _shutdown_local_procs

    def _shutdown_cleanup_then_raise(procs):
        real_shutdown(procs)
        raise RuntimeError("simulated proxy shutdown failure")

    ks_file = tmp_path / "ks_7.flag"
    with patch(
        "platform_core.fsm.stage_d_runner._wait_healthz_200",
        side_effect=StageDPreflightError("simulated healthz abort"),
    ), patch(
        "platform_core.fsm.stage_d_runner._shutdown_local_procs",
        side_effect=_shutdown_cleanup_then_raise,
    ):
        with pytest.raises(StageDPreflightError, match="simulated healthz abort"):
            _execute_dryrun_child(
                instance_id=7,
                state_file=tmp_path / "st7.json",
                report_file=tmp_path / "rep7.json",
                kill_switch_file=ks_file,
            )
    assert find_listening_ports(list(stub_ports.values())) == []


def test_default_s7_contamination_prevents_acceptance(tmp_path: Path) -> None:
    """Task 6.11: Open default S7 ports or proxy contamination prevents stop receipt and Gate B acceptance."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import run_stage_d_isolated_validation

    ports_6 = isolated_port_map(6)
    state_file = tmp_path / "clean_empty_state.json"
    receipt_file = tmp_path / "def_open_receipt.json"
    state_file.write_text(json.dumps({"instance_id": 6, "run_token": "tok_def_6", "processes": []}), encoding="utf-8")

    # 1. stop_stage_d_isolated_instance rejects any open default S7 port in receipt
    with patch(
        "platform_core.fsm.stage_d_stop_helpers._probe_open_ports",
        side_effect=lambda p: [8080] if 8080 in p else [],
    ):
        with pytest.raises(RuntimeError, match="default_s7_ports_open"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_def_6")
    rec = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert rec["default_s7_open_ports_after"] == [8080]

    # 2. run_stage_d_isolated_validation rejects default S7 contamination reported by child OR stop receipt
    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    bad_receipt = json.loads(json.dumps(valid_receipt))
    bad_receipt["default_s7_open_ports_after"] = [8080]
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=valid_child, stop_receipt=bad_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="default_s7_open_ports_after"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))

    bad_child = json.loads(json.dumps(valid_child))
    bad_child["default_s7_ports_open_during"] = [8080]
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=bad_child, stop_receipt=valid_receipt),
    ):
        with pytest.raises(StageDPreflightError, match="Default S7 contamination"):
            run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_gateway_disposable_child_isolation_and_complete_state_restoration(tmp_path: Path) -> None:
    """Task 6.12: Gateway helper enforces disposable child context AND restores full state including ledger identity."""
    from unittest.mock import patch
    from platform_core.fsm import stage_d_runner
    from platform_core.fsm.stage_d_runner import _verify_gateway_dryrun_stage_d_controls
    from services.gateway import main as gw_main

    ks_file = tmp_path / "gw_ks.flag"

    # 1. Must fail closed when called directly outside disposable isolated dry-run child process
    with pytest.raises(StageDPreflightError, match="disposable isolated Stage D child process"):
        _verify_gateway_dryrun_stage_d_controls(ks_file)

    # 2. Inside simulated disposable child process context, prove complete restoration of all state
    orig_ledger = gw_main.gateway_ledger
    orig_blocks = list(orig_ledger.blocks)
    orig_nonces_set = gw_main._throttle_consumed_nonces
    orig_nonces_copy = set(orig_nonces_set)
    with gw_main._throttle_clock_guard._lock:
        gw_main._throttle_clock_guard._anchor_utc = 123456.75
        gw_main._throttle_clock_guard._anchor_mono = 42.5
    orig_cap = gw_main.BULK_BUCKET.capacity
    orig_refill = gw_main.BULK_BUCKET.refill_rate
    orig_tokens = gw_main.BULK_BUCKET.tokens
    orig_last_upd = gw_main.BULK_BUCKET.last_update
    orig_ver = gw_main.BULK_BUCKET.version
    orig_cfg_ver = gw_main.BULK_BUCKET.config_version

    try:
        with patch.object(stage_d_runner, "_DISPOSABLE_DRYRUN_CHILD_PID", os.getpid()), patch.dict(
            os.environ, {"AHJIN_STAGE_D_DISPOSABLE_CHILD": "1"}
        ):
            res = _verify_gateway_dryrun_stage_d_controls(ks_file)
        assert res["disposable_child_enforced"] is True
        assert gw_main.gateway_ledger is orig_ledger
        assert gw_main.gateway_ledger.blocks == orig_blocks
        assert gw_main._throttle_consumed_nonces is orig_nonces_set
        assert gw_main._throttle_consumed_nonces == orig_nonces_copy
        with gw_main._throttle_clock_guard._lock:
            assert gw_main._throttle_clock_guard._anchor_utc == 123456.75
            assert gw_main._throttle_clock_guard._anchor_mono == 42.5
        assert gw_main.BULK_BUCKET.capacity == orig_cap
        assert gw_main.BULK_BUCKET.refill_rate == orig_refill
        assert gw_main.BULK_BUCKET.tokens == orig_tokens
        assert gw_main.BULK_BUCKET.last_update == orig_last_upd
        assert gw_main.BULK_BUCKET.version == orig_ver
        assert gw_main.BULK_BUCKET.config_version == orig_cfg_ver
    finally:
        with gw_main._throttle_clock_guard._lock:
            gw_main._throttle_clock_guard._anchor_utc = None
            gw_main._throttle_clock_guard._anchor_mono = None


def test_b7_current_user_lookup_failure_fails_closed(tmp_path: Path) -> None:
    """Ownership Closure 1: Failing current-user identity lookup records explicit error and fails closed."""
    from unittest.mock import patch

    state_file = tmp_path / "cu_fail_state.json"
    receipt_file = tmp_path / "cu_fail_receipt.json"
    state_file.write_text(json.dumps({"instance_id": 6, "run_token": "tok_cu_fail", "processes": []}), encoding="utf-8")

    with patch(
        "platform_core.fsm.stage_d_stop_helpers.psutil.Process.username",
        side_effect=psutil.AccessDenied(pid=os.getpid()),
    ):
        with pytest.raises(RuntimeError, match="current_user_lookup_failed"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_cu_fail")
    rec = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert any("current_user_lookup_failed" in e for e in rec["errors"])


def test_b7_empty_current_user_identity_fails_closed(tmp_path: Path) -> None:
    """Ownership Closure 2: Empty current-user identity records explicit error and fails closed."""
    from unittest.mock import patch

    state_file = tmp_path / "cu_empty_state.json"
    receipt_file = tmp_path / "cu_empty_receipt.json"
    state_file.write_text(json.dumps({"instance_id": 6, "run_token": "tok_cu_empty", "processes": []}), encoding="utf-8")

    with patch("platform_core.fsm.stage_d_stop_helpers.psutil.Process.username", return_value=""):
        with pytest.raises(RuntimeError, match="current_user_lookup_empty"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token="tok_cu_empty")
    rec = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert "current_user_lookup_empty" in rec["errors"]


def test_b7_access_denied_ownership_inspection_and_protected_system_exclusion(tmp_path: Path) -> None:
    """
    Ownership Closure 3: AccessDenied on ownership inspection of a potentially relevant process
    fails closed, while positively identified protected Windows system processes stay excluded.
    """
    from unittest.mock import MagicMock, patch

    # Positively identified protected Windows system process -> cleanly excluded
    p_svchost = MagicMock()
    p_svchost.info = {"pid": 1088, "name": "svchost.exe", "cmdline": None, "create_time": 100.0}
    p_svchost.pid = 1088
    p_svchost.name.return_value = "svchost.exe"
    p_svchost.cmdline.side_effect = psutil.AccessDenied(pid=1088)
    p_svchost.username.side_effect = psutil.AccessDenied(pid=1088)
    p_svchost.exe.return_value = r"C:\Windows\System32\svchost.exe"

    # Unverifiable binary whose cmdline, username, AND exe raise AccessDenied -> MUST fail closed
    p_unverifiable = MagicMock()
    p_unverifiable.info = {"pid": 77333, "name": "custom_worker.exe", "cmdline": None, "create_time": 1234.0}
    p_unverifiable.pid = 77333
    p_unverifiable.name.return_value = "custom_worker.exe"
    p_unverifiable.cmdline.side_effect = psutil.AccessDenied(pid=77333)
    p_unverifiable.username.side_effect = psutil.AccessDenied(pid=77333)
    p_unverifiable.exe.side_effect = psutil.AccessDenied(pid=77333)

    state_file = tmp_path / "own_ad_state.json"
    receipt_ok = tmp_path / "own_ad_ok.json"
    receipt_fail = tmp_path / "own_ad_fail.json"
    state_file.write_text(json.dumps({"instance_id": 6, "run_token": "tok_own_ad", "processes": []}), encoding="utf-8")

    with patch("platform_core.fsm.stage_d_stop_helpers.psutil.process_iter", return_value=[p_svchost]):
        stop_stage_d_isolated_instance(6, str(state_file), str(receipt_ok), expected_run_token="tok_own_ad")
    assert json.loads(receipt_ok.read_text(encoding="utf-8"))["errors"] == []

    with patch(
        "platform_core.fsm.stage_d_stop_helpers.psutil.process_iter",
        return_value=[p_svchost, p_unverifiable],
    ):
        with pytest.raises(RuntimeError, match="access_denied_proxy_sweep_cmdline_pid_77333"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_fail), expected_run_token="tok_own_ad")
    p_unverifiable.terminate.assert_not_called()


def test_b8_same_script_suffix_in_different_repo_rejected(tmp_path: Path) -> None:
    """Ownership Closure 4: Identical script suffix under another repository path cannot authorize termination."""
    fake_repo_script = tmp_path / "AnotherProject" / "services" / "order" / "main.py"
    fake_repo_script.parent.mkdir(parents=True, exist_ok=True)
    fake_repo_script.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")

    tok = "tok_other_repo_6"
    ports_6 = isolated_port_map(6)
    env_6 = _build_isolated_child_env(6, tmp_path / "ks_other_repo.flag", run_token=tok)
    proc = subprocess.Popen([sys.executable, str(fake_repo_script)], env=env_6)
    try:
        ct = float(psutil.Process(proc.pid).create_time())
        state_file = tmp_path / "other_repo_state.json"
        receipt_file = tmp_path / "other_repo_receipt.json"
        state_file.write_text(
            json.dumps(
                {
                    "instance_id": 6,
                    "run_token": tok,
                    "processes": [
                        {
                            "name": "order-service",
                            "pid": int(proc.pid),
                            "create_time": ct,
                            "port": int(ports_6["order-service"]),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="script_identity_mismatch"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token=tok)
        assert proc.poll() is None and psutil.pid_exists(proc.pid)
    finally:
        _shutdown_local_procs([proc])


def test_b8_matching_script_as_unrelated_cli_arg_rejected(tmp_path: Path) -> None:
    """Ownership Closure 5: Canonical script appearing only as a trailing CLI argument is rejected."""
    tok = "tok_trailing_arg_6"
    ports_6 = isolated_port_map(6)
    env_6 = _build_isolated_child_env(6, tmp_path / "ks_arg.flag", run_token=tok)
    canonical_order = str((BASE_DIR / "services" / "order" / "main.py").resolve())

    # Subcase A: `python -c ... <canonical_order>`
    proc_c = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", canonical_order], env=env_6)
    # Subcase B: unrelated wrapper script receiving `<canonical_order>` as positional arg
    wrapper = tmp_path / "wrapper.py"
    wrapper.write_text("import sys, time\ntime.sleep(60)\n", encoding="utf-8")
    proc_w = subprocess.Popen([sys.executable, str(wrapper), "--target", canonical_order], env=env_6)
    try:
        for idx, p in enumerate((proc_c, proc_w)):
            ct = float(psutil.Process(p.pid).create_time())
            state_file = tmp_path / f"arg_state_{idx}.json"
            receipt_file = tmp_path / f"arg_receipt_{idx}.json"
            state_file.write_text(
                json.dumps(
                    {
                        "instance_id": 6,
                        "run_token": tok,
                        "processes": [
                            {
                                "name": "order-service",
                                "pid": int(p.pid),
                                "create_time": ct,
                                "port": int(ports_6["order-service"]),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with pytest.raises(RuntimeError, match="script_identity_mismatch"):
                stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token=tok)
            assert p.poll() is None and psutil.pid_exists(p.pid)
    finally:
        _shutdown_local_procs([proc_c, proc_w])


def test_b8_same_canonical_script_and_instance_different_ownership_contamination(tmp_path: Path) -> None:
    """
    Ownership Closure 6: Processes matching canonical script and isolated instance_id=6
    but belonging to another execution token must be reported as contamination and NOT terminated.
    """
    ports_6 = isolated_port_map(6)
    other_tok = "other_execution_tok_6"
    our_tok = "current_execution_tok_6"
    env_other = _build_isolated_child_env(6, tmp_path / "ks_other.flag", run_token=other_tok)

    order_script = BASE_DIR / "services" / "order" / "main.py"
    proxy_script = BASE_DIR / "platform_core" / "proxy" / "main.py"
    order_proc = subprocess.Popen(
        [sys.executable, str(order_script)],
        env=env_other,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proxy_proc = subprocess.Popen(
        [sys.executable, str(proxy_script)],
        env=env_other,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_healthz_200(f"http://127.0.0.1:{ports_6['order-service']}/healthz", timeout_sec=15.0)
        _wait_healthz_200(f"http://127.0.0.1:{ports_6['docker-proxy']}/healthz", timeout_sec=15.0)

        order_ct = float(psutil.Process(order_proc.pid).create_time())
        state_file = tmp_path / "contam_state.json"
        receipt_file = tmp_path / "contam_receipt.json"
        state_file.write_text(
            json.dumps(
                {
                    "instance_id": 6,
                    "run_token": our_tok,
                    "processes": [
                        {
                            "name": "order-service",
                            "pid": int(order_proc.pid),
                            "create_time": order_ct,
                            "port": int(ports_6["order-service"]),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="unowned_contamination"):
            stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token=our_tok)

        rec = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert int(order_proc.pid) in rec["unowned_contamination_pids"]
        assert int(proxy_proc.pid) in rec["unowned_contamination_pids"]
        assert any(f"unowned_contamination_order-service_pid_{order_proc.pid}" == e for e in rec["errors"])
        assert any(f"unowned_proxy_contamination_instance_6_pid_{proxy_proc.pid}" == e for e in rec["errors"])
        # Neither process may be terminated
        assert order_proc.poll() is None and psutil.pid_exists(order_proc.pid)
        assert proxy_proc.poll() is None and psutil.pid_exists(proxy_proc.pid)
    finally:
        _shutdown_local_procs([proxy_proc, order_proc])


def test_b8_valid_current_run_ownership_termination(tmp_path: Path) -> None:
    """Ownership Closure 7: Valid current-run processes terminate cleanly with verified canonical identity & token."""
    ports_6 = isolated_port_map(6)
    tok = "valid_current_run_tok_6"
    env_6 = _build_isolated_child_env(6, tmp_path / "ks_valid.flag", run_token=tok)
    state_file = tmp_path / "valid_own_state.json"
    receipt_file = tmp_path / "valid_own_receipt.json"
    tracked = []
    procs = []
    try:
        for svc_name, rel_script, port_key in (
            ("order-service", BASE_DIR / "services" / "order" / "main.py", "order-service"),
            ("docker-proxy", BASE_DIR / "platform_core" / "proxy" / "main.py", "docker-proxy"),
        ):
            _spawn_tracked_service(
                name=svc_name,
                script=rel_script,
                port=ports_6[port_key],
                env=env_6,
                instance_id=6,
                state_file=state_file,
                tracked_entries=tracked,
                spawned_procs=procs,
                run_token=tok,
            )
            _wait_healthz_200(f"http://127.0.0.1:{ports_6[port_key]}/healthz", timeout_sec=15.0)

        stop_stage_d_isolated_instance(6, str(state_file), str(receipt_file), expected_run_token=tok)
        rec = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert rec["errors"] == []
        assert rec["unowned_contamination_pids"] == []
        assert rec["expected_run_token"] == tok
        assert {item["pid"] for item in tracked}.issubset(set(rec["stopped_pids"]))
        assert len(rec["verified_identities"]) == 2
        assert all(v["run_token"] == tok and v["instance_id"] == 6 for v in rec["verified_identities"])
        assert find_listening_ports([ports_6["order-service"], ports_6["docker-proxy"]]) == []
    finally:
        _shutdown_local_procs(procs)


def test_b8_active_instance_scoped_termination_via_managed_stop_process(tmp_path: Path) -> None:
    """
    Ownership Closure 8: Proves active instance-scoped termination executes inside the real
    separate OS managed stop process (`_execute_stop_in_managed_process()`), actively killing
    all 5 live isolated services + proxy and populating `stopped_pids` & `verified_identities`.
    """
    import pickle
    from functools import partial
    from platform_core.fsm.stage_d_preflight import _execute_stop_in_managed_process

    inst = 6
    tok = "managed_active_stop_tok_6"
    ports = isolated_port_map(inst)
    state_file = tmp_path / "managed_state.json"
    receipt_file = tmp_path / "managed_receipt.json"
    ks_file = tmp_path / "managed_ks.flag"
    env = _build_isolated_child_env(inst, ks_file, run_token=tok)

    tracked = []
    procs = []
    try:
        for svc_name, script_path, port_key in STAGE_D_SERVICE_SCRIPTS:
            _spawn_tracked_service(
                name=svc_name,
                script=script_path,
                port=ports[port_key],
                env=env,
                instance_id=inst,
                state_file=state_file,
                tracked_entries=tracked,
                spawned_procs=procs,
                run_token=tok,
            )
        for pk in ("inventory-service", "payment-service", "order-service", "gateway", "docker-proxy"):
            _wait_healthz_200(f"http://127.0.0.1:{ports[pk]}/healthz", timeout_sec=18.0)

        live_open_before = find_listening_ports(list(ports.values()))
        assert sorted(live_open_before) == sorted(ports.values())

        stop_payload = pickle.dumps(
            partial(
                stop_stage_d_isolated_instance,
                inst,
                str(state_file),
                str(receipt_file),
                expected_run_token=tok,
            )
        )
        stop_info = _execute_stop_in_managed_process(
            instance_id=inst,
            stop_cmd=None,
            stop_fn_payload=stop_payload,
            base_env=env,
            kill_switch_sentinel=ks_file,
            stop_timeout_sec=15.0,
            grace_sec=1.0,
        )
        assert stop_info["stop_pid"] != os.getpid()
        assert stop_info["stop_returncode"] == 0
        assert stop_info["stop_timed_out"] is False
        assert stop_info["stop_error"] is None
        assert stop_info["stop_process_terminated"] is True
        assert stop_info["stop_descendant_cleanup_verified"] is True
        assert stop_info["stop_inspection_errors"] == []

        launched_pids = {int(entry["pid"]) for entry in tracked}
        assert len(launched_pids) == 5
        receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert receipt["stop_executed"] is True
        assert receipt["errors"] == []
        assert receipt["expected_run_token"] == tok
        assert receipt["unowned_contamination_pids"] == []
        assert receipt["pid_reuse_skipped_pids"] == []
        assert launched_pids.issubset(set(receipt["stopped_pids"]))
        assert len(receipt["verified_identities"]) == 5
        assert {item["name"] for item in receipt["verified_identities"]} == {
            "inventory-service",
            "payment-service",
            "order-service",
            "gateway",
            "docker-proxy",
        }
        assert all(item["run_token"] == tok and item["instance_id"] == inst for item in receipt["verified_identities"])
        for pid in launched_pids:
            assert not psutil.pid_exists(pid)
        assert find_listening_ports(list(ports.values()) + list(DEFAULT_S7_PORTS)) == []
        assert count_running_proxy_processes(instance_id=inst) == []
    finally:
        _shutdown_local_procs(procs)


def test_b8_complete_late_descendant_evidence_propagation_and_enforcement(tmp_path: Path) -> None:
    """Ownership Closure 9: Retains full body & stop late-descendant fields and fails closed on discoveries/errors."""
    from unittest.mock import patch
    from platform_core.fsm.stage_d_runner import run_stage_d_isolated_validation

    valid_child, valid_receipt = _valid_dryrun_child_and_receipt(7)
    with patch(
        "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
        side_effect=_write_fake_gate_b_execution(tmp_path, instance_id=7, child_report=valid_child, stop_receipt=valid_receipt),
    ):
        res = run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))
    td = res["teardown_report"]
    for req_key in (
        "stop_inspection_errors",
        "stop_late_descendant_discovered",
        "stop_late_termination_attempted_pids",
        "stop_late_termination_confirmed",
        "stop_post_late_verification_scan_completed",
        "stop_post_late_surviving_pids",
        "process_inspection_errors",
        "late_descendant_discovered",
        "late_termination_attempted_pids",
        "late_termination_confirmed",
        "post_late_verification_scan_completed",
        "post_late_surviving_pids",
    ):
        assert req_key in td

    for bad_override in (
        {"stop_late_descendant_discovered": True},
        {"late_descendant_discovered": True},
        {"stop_post_late_surviving_pids": [777]},
        {"post_late_surviving_pids": [777]},
        {"stop_inspection_errors": ["err_x"]},
        {"process_inspection_errors": ["err_y"]},
    ):
        with patch(
            "platform_core.fsm.stage_d_preflight.StageDExecutionGuard.run_process_with_guaranteed_teardown",
            side_effect=_write_fake_gate_b_execution(
                tmp_path,
                instance_id=7,
                child_report=valid_child,
                stop_receipt=valid_receipt,
                teardown_overrides=bad_override,
            ),
        ):
            with pytest.raises(StageDPreflightError, match="late-descendant / inspection verification failed"):
                run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=7, mode="dry_run"))


def test_b8_malformed_non_integer_manifest_pid_and_port_rejected(tmp_path: Path) -> None:
    """Ownership Closure 10: Non-integer PID/port types (str/float/bool) fail closed without signaling."""
    from platform_core.fsm.stage_d_runner import _validate_stop_receipt

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        ct = float(psutil.Process(proc.pid).create_time())
        ports_6 = isolated_port_map(6)
        tok = "tok_non_int_6"
        bad_entries = [
            ({"name": "order-service", "pid": str(proc.pid), "create_time": ct, "port": int(ports_6["order-service"])}, "invalid_non_int_pid"),
            ({"name": "order-service", "pid": float(proc.pid), "create_time": ct, "port": int(ports_6["order-service"])}, "invalid_non_int_pid"),
            ({"name": "order-service", "pid": False, "create_time": ct, "port": int(ports_6["order-service"])}, "invalid_non_int_pid"),
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct, "port": str(ports_6["order-service"])}, "invalid_non_int_port"),
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct, "port": float(ports_6["order-service"])}, "invalid_non_int_port"),
            ({"name": "order-service", "pid": int(proc.pid), "create_time": ct, "port": True}, "invalid_non_int_port"),
        ]
        for entry, pat in bad_entries:
            sf = tmp_path / "non_int_state.json"
            rf = tmp_path / "non_int_receipt.json"
            sf.write_text(json.dumps({"instance_id": 6, "run_token": tok, "processes": [entry]}), encoding="utf-8")
            with pytest.raises(RuntimeError, match=pat):
                stop_stage_d_isolated_instance(6, str(sf), str(rf), expected_run_token=tok)
            assert proc.poll() is None and psutil.pid_exists(proc.pid)

        _, valid_receipt = _valid_dryrun_child_and_receipt(7)
        bad_rec = json.loads(json.dumps(valid_receipt))
        bad_rec["stopped_pids"] = ["910001"]
        with pytest.raises(StageDPreflightError, match="non-int"):
            _validate_stop_receipt(bad_rec, instance_id=7, expected_tracked_pids=[910001])
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
