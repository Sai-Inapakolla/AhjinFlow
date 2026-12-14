"""
AhjinFlow S9-A Phase 6 — Stage D Preflight Verification & Evidence Runner (Zero Live Service Execution).

Produces verifiable preflight evidence (`evidence/s9_stage_d_preflight/`) confirming all
10 Stage D hardening criteria pass prior to requesting bounded Stage D authorization.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import httpx

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from orchestrator.audit_s9_safety import _verify_sha256sums_file
from orchestrator.run_stage_c_dryrun import _spawn_proxy_process, _stop_proc
from platform_core.fsm import (
    DEFAULT_S7_PORTS,
    DualTrackFSM,
    FSMState,
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    StageDPreflightError,
    WINDOWS_NATIVE_RESTART_TAXONOMY,
    assert_default_and_isolated_ports_free,
    assert_isolated_instance_id,
    detect_harness_execution_mode,
    enforce_single_proxy_process,
    find_listening_ports,
    isolated_port_map,
    validate_recovery_destinations,
)
from platform_core.fsm.stage_c_dryrun import DryRunResetStubPool
from platform_core.ledger.operator_sim import OperatorSimulator


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_preflight_evidence() -> Dict[str, Any]:
    out_dir = BASE_DIR / "evidence" / "s9_stage_d_preflight"
    out_dir.mkdir(parents=True, exist_ok=True)

    s8_sums = _verify_sha256sums_file(BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt")
    s6_sums = _verify_sha256sums_file(BASE_DIR / "evidence" / "s6" / "SHA256SUMS.txt")

    # 1. Negative proxy config tests (missing / malformed / disabled / <5 instance_id)
    proxy_script = str(BASE_DIR / "platform_core" / "proxy" / "main.py")
    neg_startup = {}
    for label, raw_id in [("unset", None), ("empty", ""), ("malformed", "abc"), ("zero", "0"), ("below_min_4", "4")]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(BASE_DIR)
        env["AHJIN_REQUIRE_ISOLATED_INSTANCE"] = "1"
        env["AHJIN_MIN_INSTANCE_ID"] = "5"
        if raw_id is None:
            env.pop("AHJIN_INSTANCE_ID", None)
        else:
            env["AHJIN_INSTANCE_ID"] = raw_id
        r = subprocess.run([sys.executable, proxy_script], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        assert r.returncode != 0
        neg_startup[label] = r.returncode

    # 2. Positive single-proxy + positive 1-to-1 stub routing + sentinel mid-sequence kill switch (instance_id=6)
    with tempfile.TemporaryDirectory() as tmp:
        sentinel = Path(tmp) / "stage_d_kill.sentinel"
        stubs = DryRunResetStubPool({"order-service": 8141, "payment-service": 8142, "inventory-service": 8143})
        stubs.start()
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
            sp_info = enforce_single_proxy_process(instance_id=6, expected_pid=proc.pid, proxy_url=proxy_url, min_instance_id=5)
            op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
            snap = {"state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}
            t_ord = op.sign_s9a_ticket(
                action="RESTART_CONTAINER", heuristic="queue_slope_breach", incident_id="pf_ord",
                target_service="order-service", fsm_state_snapshot=snap,
            )
            r_ord = httpx.post(
                f"{proxy_url}/containers/order-service/restart",
                json={"ticket": t_ord, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()},
                timeout=4.0,
            )
            assert r_ord.status_code == 204
            sentinel.write_text("mid_sequence_halt\n", encoding="utf-8")
            t_pay = op.sign_s9a_ticket(
                action="RESTART_CONTAINER", heuristic="memory_slope_breach", incident_id="pf_pay",
                target_service="payment-service", fsm_state_snapshot=snap,
            )
            r_halt = httpx.post(
                f"{proxy_url}/containers/payment-service/restart",
                json={"ticket": t_pay, "fast_path_heuristic": "memory_slope_breach", "fsm_state_snapshot": snap, "signer_utc": time.time()},
                timeout=3.0,
            )
            assert r_halt.status_code == 503
            stub_calls = stubs.reset_calls()
            default_busy_during = find_listening_ports(DEFAULT_S7_PORTS)
            assert [(c["service"], c["path"]) for c in stub_calls] == [("order-service", "/admin/reset")]
            assert default_busy_during == []
        finally:
            _stop_proc(proc)
            stubs.stop()

    post_ports = find_listening_ports(list(DEFAULT_S7_PORTS) + list(isolated_port_map(5).values()) + list(isolated_port_map(6).values()))
    assert post_ports == []

    # 3. Validate Stage D proposed bounded plan
    plan_5 = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0, max_restarts=2, max_throttles=1)
    plan_5.validate()
    assert_default_and_isolated_ports_free(5)

    evidence = {
        "preflight": "S9A_STAGE_D_SAFETY_HARDENING",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": detect_harness_execution_mode(),
        "live_stage_d_executed": False,
        "frozen_artifacts_intact": {"s8": s8_sums, "s6": s6_sums},
        "negative_proxy_startup_returncodes": neg_startup,
        "positive_stub_routing_and_proxy_kill_switch": {
            "single_proxy_count": sp_info["proxy_count"],
            "proxy_healthz_instance": sp_info["healthz"]["instance"],
            "accepted_order_status": r_ord.status_code,
            "observed_stub_targets": [(c["service"], c["path"]) for c in stub_calls],
            "default_ports_open_during_test": default_busy_during,
            "kill_switch_proxy_status": r_halt.status_code,
        },
        "post_cleanup_open_ports": post_ports,
        "proposed_stage_d_plan": {
            "instance_id": plan_5.instance_id,
            "isolated_ports": isolated_port_map(5),
            "max_restarts": plan_5.max_restarts,
            "max_throttles": plan_5.max_throttles,
            "total_timeout_sec": plan_5.total_timeout_sec,
            "restart_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY,
        },
    }
    rep_path = out_dir / "preflight_report.json"
    rep_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS.txt").write_text(f"{_sha256(rep_path)}  preflight_report.json\n", encoding="utf-8")
    return evidence


if __name__ == "__main__":
    print(json.dumps(run_preflight_evidence(), indent=2))
