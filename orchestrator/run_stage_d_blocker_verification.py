"""
AhjinFlow S9-A — Stage D Authorization Blockers Verification & Evidence Runner (Zero Live Execution).

Produces separate deterministic verification evidence under `evidence/s9_stage_d_authorization_blockers/`
proving Blockers A, B, and C are closed while leaving `evidence/s9_stage_d_preflight/`, `evidence/s6/`,
and `dataset/s8/` 100% preserved and untouched, with ZERO live recovery actions dispatched.
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from orchestrator.audit_s9_safety import _verify_sha256sums_file
from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    StageDTimeoutError,
    detect_harness_execution_mode,
    noop_stage_d_stop,
)
from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import OperatorSimulator
from services.gateway import main as gw_main


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _reset_gw() -> Dict[str, Any]:
    snap = {
        "state": dict(gw_main.THROTTLE_STATE),
        "limiter": gw_main.LIMITER_ENABLED,
        "ledger": gw_main.gateway_ledger,
        "success": gw_main._THROTTLE_SUCCESS_COUNT,
        "inflight": gw_main._THROTTLE_IN_FLIGHT,
        "counters": dict(gw_main._THROTTLE_AUDIT_COUNTERS),
        "attempts": list(gw_main._THROTTLE_ATTEMPT_LOG),
        "cap": gw_main.BULK_BUCKET.capacity,
        "rate": gw_main.BULK_BUCKET.refill_rate,
        "tok": gw_main.BULK_BUCKET.tokens,
        "gauge": gw_main.THROTTLE_RPS_LIMIT._value.get(),
        "env": {
            k: os.environ.get(k)
            for k in (
                "AHJIN_STAGE_D_MODE",
                "AHJIN_REQUIRE_ISOLATED_INSTANCE",
                "AHJIN_REQUIRE_SIGNED_THROTTLE",
                "AHJIN_GATEWAY_MAX_THROTTLES",
                "AHJIN_STAGE_D_KILL",
                "AHJIN_KILL_SWITCH_FILE",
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
    for k in snap["env"]:
        os.environ.pop(k, None)
    return snap


def _restore_gw(snap: Dict[str, Any]) -> None:
    gw_main.THROTTLE_STATE.clear()
    gw_main.THROTTLE_STATE.update(snap["state"])
    gw_main.LIMITER_ENABLED = snap["limiter"]
    gw_main.gateway_ledger = snap["ledger"]
    gw_main._throttle_nonces.clear()
    gw_main._THROTTLE_SUCCESS_COUNT = snap["success"]
    gw_main._THROTTLE_IN_FLIGHT = snap["inflight"]
    gw_main._THROTTLE_AUDIT_COUNTERS.clear()
    gw_main._THROTTLE_AUDIT_COUNTERS.update(snap["counters"])
    gw_main._THROTTLE_ATTEMPT_LOG.clear()
    gw_main._THROTTLE_ATTEMPT_LOG.extend(snap["attempts"])
    gw_main._throttle_clock_guard.reset_anchor()
    gw_main.BULK_BUCKET.capacity = snap["cap"]
    gw_main.BULK_BUCKET.refill_rate = snap["rate"]
    gw_main.BULK_BUCKET.tokens = snap["tok"]
    gw_main.BULK_BUCKET.version = snap.get("ver", 0)
    gw_main.BULK_BUCKET.config_version = snap.get("cver", 0)
    gw_main.BULK_BUCKET.lock = asyncio.Lock()
    gw_main.BULK_BUCKET._tx_lock = asyncio.Lock()
    gw_main.THROTTLE_RPS_LIMIT.set(snap["gauge"])
    for k, v in snap["env"].items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def verify_blockers() -> Dict[str, Any]:
    out_dir = BASE_DIR / "evidence" / "s9_stage_d_authorization_blockers"
    out_dir.mkdir(parents=True, exist_ok=True)

    preserved = {
        "s8": _verify_sha256sums_file(BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt"),
        "s6": _verify_sha256sums_file(BASE_DIR / "evidence" / "s6" / "SHA256SUMS.txt"),
        "stage_b": _verify_sha256sums_file(BASE_DIR / "evidence" / "s9_stage_b" / "SHA256SUMS.txt"),
        "stage_c": _verify_sha256sums_file(BASE_DIR / "evidence" / "s9_stage_c" / "SHA256SUMS.txt"),
        "stage_d_preflight": _verify_sha256sums_file(BASE_DIR / "evidence" / "s9_stage_d_preflight" / "SHA256SUMS.txt"),
    }

    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    def _mint(idx: int) -> Dict[str, Any]:
        return op.sign_s9a_ticket(
            action="THROTTLE_ENDPOINT",
            heuristic="bulk_ingress_surge",
            incident_id=f"ev_blk_{idx}",
            target_service="gateway",
            fsm_state_snapshot={"state": "FAST_PATH_EXECUTING", "idx": idx},
        )

    snap = _reset_gw()
    try:
        # Blocker A verification
        legacy_unset = gw_main._resolve_gateway_max_throttles()
        legacy_vals = {}
        for v in ("1", "2", "5"):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = v
            legacy_vals[v] = gw_main._resolve_gateway_max_throttles()
        legacy_rejected = {}
        for bad in ("0", "abc", ""):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = bad
            try:
                gw_main._resolve_gateway_max_throttles()
                legacy_rejected[bad] = False
            except ValueError:
                legacy_rejected[bad] = True

        os.environ["AHJIN_STAGE_D_MODE"] = "1"
        os.environ.pop("AHJIN_GATEWAY_MAX_THROTTLES", None)
        sd_default = gw_main._resolve_gateway_max_throttles()
        os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
        sd_one = gw_main._resolve_gateway_max_throttles()
        sd_rejected = {}
        for bad in ("2", "5", "0", "abc", ""):
            os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = bad
            try:
                gw_main._resolve_gateway_max_throttles()
                sd_rejected[bad] = False
            except ValueError:
                sd_rejected[bad] = True

        os.environ["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
        client = TestClient(gw_main.app)
        r_first = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(1)}).status_code
        bucket_after_first = (gw_main.BULK_BUCKET.capacity, gw_main.BULK_BUCKET.refill_rate, gw_main.BULK_BUCKET.tokens)
        ledger_after_first = [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks]
        r_second = client.post("/admin/rate_limit?client=bulk_worker&rps=9.0", json={"ticket": _mint(2)}).status_code
        bucket_after_second = (gw_main.BULK_BUCKET.capacity, gw_main.BULK_BUCKET.refill_rate, gw_main.BULK_BUCKET.tokens)
        ledger_after_second = [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks]
        assert r_first == 200 and r_second == 429
        assert bucket_after_first == bucket_after_second
        assert ledger_after_first == ledger_after_second == ["GATEWAY_RATE_LIMIT_DISPATCH", "GATEWAY_RATE_LIMIT"]

        blocker_a = {
            "legacy_unset": legacy_unset,
            "legacy_accepted": legacy_vals,
            "legacy_rejected": legacy_rejected,
            "stage_d_default": sd_default,
            "stage_d_one": sd_one,
            "stage_d_rejected": sd_rejected,
            "first_signed_status": r_first,
            "second_signed_status": r_second,
            "second_request_bucket_unchanged": (bucket_after_first == bucket_after_second),
            "ledger_actions_unchanged": ledger_after_second,
        }

        # Blocker B verification
        _restore_gw(snap)
        snap = _reset_gw()
        os.environ["AHJIN_STAGE_D_MODE"] = "1"

        gw_src = (BASE_DIR / "services" / "gateway" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(gw_src)
        locks_with_await = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.With) and any(
                isinstance(i.context_expr, ast.Name) and i.context_expr.id == "_throttle_lock" for i in node.items
            ):
                if any(isinstance(sub, ast.Await) for sub in ast.walk(node)):
                    locks_with_await += 1
        assert locks_with_await == 0

        async def _boom_configure(*args, **kwargs):
            raise RuntimeError("injected_configure_failure")

        with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_boom_configure):
            r_b_fail = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(10)}).status_code
        b_fail_state_clean = (
            r_b_fail == 500
            and gw_main.THROTTLE_STATE["active"] is False
            and gw_main.THROTTLE_RPS_LIMIT._value.get() == 0.0
            and gw_main._THROTTLE_SUCCESS_COUNT == 0
            and gw_main.BULK_BUCKET.refill_rate == 100.0
        )
        assert b_fail_state_clean

        with tempfile.TemporaryDirectory() as tmp:
            ks_file = Path(tmp) / "kill.flag"
            os.environ["AHJIN_KILL_SWITCH_FILE"] = str(ks_file)
            orig_configure = gw_main.BULK_BUCKET.__class__.configure

            async def _configure_then_kill(refill_rate: float, capacity=None, reset_tokens: bool = False):
                await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)
                ks_file.write_text("mid_await_halt\n", encoding="utf-8")

            with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_configure_then_kill):
                r_b_ks = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(11)}).status_code
            assert r_b_ks == 503 and gw_main.BULK_BUCKET.refill_rate == 100.0 and gw_main.THROTTLE_STATE["active"] is False
            ks_file.unlink()

        os.environ.pop("AHJIN_KILL_SWITCH_FILE", None)
        gw_main._throttle_nonces.clear()
        gw_main.gateway_ledger = AuditLedger(key=gw_main.GATEWAY_LEDGER_KEY)
        gw_main._THROTTLE_AUDIT_COUNTERS.update(
            {"attempted": 0, "dispatched": 0, "successful": 0, "failed": 0, "rejected": 0}
        )
        gw_main._THROTTLE_ATTEMPT_LOG.clear()

        async def _slow_cfg(refill_rate: float, capacity=None, reset_tokens: bool = False):
            await asyncio.sleep(0.04)
            await orig_configure(gw_main.BULK_BUCKET, refill_rate, capacity=capacity, reset_tokens=reset_tokens)

        async def _conc():
            tr = httpx.ASGITransport(app=gw_main.app)
            async with httpx.AsyncClient(transport=tr, base_url="http://testserver") as ac:
                return await asyncio.gather(
                    *(ac.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": _mint(20 + i)}) for i in range(6))
                )

        with patch.object(gw_main.BULK_BUCKET, "configure", side_effect=_slow_cfg):
            conc_res = asyncio.run(_conc())
        conc_codes = sorted(r.status_code for r in conc_res)
        assert conc_codes == [200] + [429] * 5
        conc_audit = client.get("/admin/audit").json()
        blocker_b = {
            "non_reentrant_throttle_lock": (type(gw_main._throttle_lock).__name__ == "lock"),
            "awaits_inside_throttle_lock": locks_with_await,
            "bucket_failure_status": r_b_fail,
            "bucket_failure_state_clean": b_fail_state_clean,
            "mid_await_kill_switch_status": r_b_ks,
            "concurrent_6_request_statuses": conc_codes,
            "concurrent_audit_summary": conc_audit["summary"],
            "ledger_integrity_ok": gw_main.gateway_ledger.verify_integrity(),
            "ledger_actions": [b["entry"]["action"] for b in gw_main.gateway_ledger.blocks],
        }
    finally:
        _restore_gw(snap)

    # Blocker C verification (both post-body monotonic assertion and hard OS process-tree deadline)
    with tempfile.TemporaryDirectory() as tmp:
        ks_path = Path(tmp) / "wall_deadline.flag"
        plan = StageDBoundedExecutionPlan(instance_id=5, total_timeout_sec=360.0)
        fsm_c = DualTrackFSM(run_id="ev_wall_deadline")
        guard_c = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=ks_path))
        res_c, exc_c, td_c = guard_c.run_with_guaranteed_teardown(
            body_fn=lambda: (time.sleep(0.22), "pretend_ok")[1],
            stop_fn=lambda: None,
            fsm=fsm_c,
            wall_deadline_sec=0.08,
        )
        assert res_c is None and isinstance(exc_c, StageDTimeoutError)

        ks_proc = Path(tmp) / "proc_deadline.flag"
        fsm_p = DualTrackFSM(run_id="ev_proc_deadline")
        guard_p = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=ks_proc))
        res_p, exc_p, td_p = guard_p.run_process_with_guaranteed_teardown(
            cmd=[sys.executable, "-c", "import time\nwhile True:\n    time.sleep(0.5)\n"],
            stop_fn=noop_stage_d_stop,
            fsm=fsm_p,
            wall_deadline_sec=0.25,
            grace_sec=0.5,
        )
        assert res_p is None and isinstance(exc_p, StageDTimeoutError)
        assert td_p["hard_deadline_enforced"] is True and td_p["child_terminated"] is True
        blocker_c = {
            "inprocess_late_body_result": res_c,
            "inprocess_raised_exception": type(exc_c).__name__,
            "inprocess_completion_recorded": td_c["completion_recorded"],
            "separate_process_hard_deadline_enforced": td_p["hard_deadline_enforced"],
            "separate_process_child_terminated": td_p["child_terminated"],
            "separate_process_child_returncode": td_p["child_returncode"],
            "separate_process_stop_returncode": td_p["stop_returncode"],
            "separate_process_stop_exception_type": td_p["stop_exception_type"],
            "separate_process_stop_before_scans_verified": td_p["stop_before_scans_verified"],
            "separate_process_late_descendant_discovered": td_p["late_descendant_discovered"],
            "separate_process_lingering_descendants": td_p["lingering_descendant_pids"],
            "separate_process_ports_clean": td_p["ports_clean"],
            "separate_process_processes_clean": td_p["processes_clean"],
            "sentinel_triggered": ks_proc.exists(),
            "fsm_state": fsm_p.state.value,
        }

    report = {
        "verification": "S9A_STAGE_D_AUTHORIZATION_BLOCKERS_CLOSURE",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "execution_mode": detect_harness_execution_mode(),
        "live_stage_d_executed": False,
        "preserved_artifacts": preserved,
        "blocker_a": blocker_a,
        "blocker_b": blocker_b,
        "blocker_c": blocker_c,
    }
    rep_path = out_dir / "blocker_verification_report.json"
    rep_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS.txt").write_text(f"{_sha256(rep_path)}  blocker_verification_report.json\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    print(json.dumps(verify_blockers(), indent=2))
