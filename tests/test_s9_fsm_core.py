"""
Phase 1 Deterministic Simulation Tests for AhjinFlow S9-A Dual-Track FSM.

Uses an injected simulated monotonic clock (no sleeps, no live services, no ML model files)
to verify all 18 canonical states, every transition guard, all 7 stage timeouts,
480s warning latch + 480s post-expiry refractory, 300s cooldown, Priority 1>2>3,
self-induced 10s /healthz accounting, Stale-Plan Guard, suppression/un-suppression,
anti-flap bounds (flap <= 2 vs > 2), and JSONL audit logging.
"""

import json
import os
import sys
from pathlib import Path
from typing import Set

import pytest

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    SPlanSnapshot,
    TickObservation,
    evaluate_stale_plan_guard,
    select_fast_path_action,
)


class FakeMonotonicClock:
    def __init__(self, start: float = 1000.0):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


def _clean_tick(
    t_rel: float,
    model_prob: float = 0.05,
    p95_ms: float = 115.0,
    r: float = 0.0,
    g: float = 1.0,
    bulk_rps: float = 5.0,
    pay_slope: float = 0.0,
    q_slope: float = 0.0,
) -> TickObservation:
    return TickObservation(
        t_rel_sec=t_rel,
        p95_ms=p95_ms,
        defect_ratio_r=r,
        goodput_g=g,
        verdict="CLEAN",
        model_prob=model_prob,
        bulk_rps=bulk_rps,
        pay_heap_slope_mb_per_min=pay_slope,
        order_queue_slope_items_per_sec=q_slope,
    )


def _breach_tick(t_rel: float, model_prob: float = 0.99, refusal_sec: float = 0.0) -> TickObservation:
    return TickObservation(
        t_rel_sec=t_rel,
        p95_ms=420.0,
        defect_ratio_r=0.12,
        goodput_g=0.75,
        verdict="BREACH",
        model_prob=model_prob,
        healthz_refusal_sec=refusal_sec,
    )


def _sample_plan(p95_snap: float = 400.0, r_snap: float = 0.10, target: str = "order-service") -> SPlanSnapshot:
    return SPlanSnapshot(
        plan_id="plan_abc123",
        state_snapshot_hash="snap_hash_01",
        action="RESTART_CONTAINER",
        target_service=target,
        p95_snap_ms=p95_snap,
        r_snap=r_snap,
    )


def test_exact_18_canonical_states():
    assert len(FSMState) == 18


def test_warning_without_heuristic_latches_480s_and_enforces_480s_refractory(tmp_path: Path):
    clk = FakeMonotonicClock(0.0)
    log_path = tmp_path / "fsm_events.jsonl"
    fsm = DualTrackFSM(run_id="r_warn_expire", monotonic_fn=clk, event_log_path=log_path)

    # P=0.9999 crosses threshold but NO heuristic triggers -> stays PRE_BREACH_WARNING, zero actions
    assert fsm.on_tick(_clean_tick(10.0, model_prob=0.9999)) == FSMState.PRE_BREACH_WARNING
    assert fsm.active_fast_action is None

    # Probability dips to 0.10 (and NaN at one tick) inside 480s window -> latch MUST NOT cancel early (Clarification E)
    for t in range(20, 490, 10):
        clk.advance(10.0)
        prob = float("nan") if t == 250 else 0.10
        assert fsm.on_tick(_clean_tick(float(t), model_prob=prob)) == FSMState.PRE_BREACH_WARNING

    # Clock is now 480.0s past state_entered_at (0.0) -> full 480s expired cleanly!
    clk.advance(10.0)  # now = 480.0
    st = fsm.on_tick(_clean_tick(490.0, model_prob=0.99))
    assert st == FSMState.NORMAL
    visited = [e.to_state for e in fsm.events]
    assert FSMState.EXPIRED_NO_BREACH.value in visited

    # Post-expiry refractory (480s): even P=0.9999 immediately after expiry MUST NOT re-warn
    clk.advance(10.0)  # now=490.0 (< 480 + 480 = 960.0)
    assert fsm.on_tick(_clean_tick(500.0, model_prob=0.9999)) == FSMState.NORMAL
    clk.advance(460.0)  # now=950.0 (< 960.0)
    assert fsm.on_tick(_clean_tick(960.0, model_prob=0.9999)) == FSMState.NORMAL

    # Once past 480s post-expiry refractory (now=960.0), P >= 0.9584 may warn again
    clk.advance(10.0)  # now=960.0
    assert fsm.on_tick(_clean_tick(970.0, model_prob=0.96)) == FSMState.PRE_BREACH_WARNING

    # Watchdog breach MUST bypass refractory/cooldown if sustained even after expiry
    fsm2 = DualTrackFSM(run_id="r_bypass", monotonic_fn=clk)
    fsm2.cooldown_until = clk() + 1000.0
    assert fsm2.on_tick(_breach_tick(10.0, refusal_sec=15.0)) == FSMState.INVESTIGATING

    # Verify JSONL file persisted cleanly
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4  # NORMAL->WARN, WARN->EXPIRED, EXPIRED->NORMAL, NORMAL->WARN
    parsed = [json.loads(ln) for ln in lines]
    assert all(p["run_id"] == "r_warn_expire" and "monotonic_sec" in p for p in parsed)


def test_fast_path_priority_throttle_renewal_and_300s_cooldown():
    # Priority arbitration: Priority 1 (bulk) > Priority 2 (memory) > Priority 3 (queue)
    t_all = _clean_tick(10.0, model_prob=0.98, bulk_rps=20.0, pay_slope=15.0, q_slope=10.0)
    a1 = select_fast_path_action(t_all)
    assert a1 is not None and a1.priority == 1 and a1.target_service == "gateway"

    t_mem_q = _clean_tick(10.0, model_prob=0.98, bulk_rps=5.0, pay_slope=15.0, q_slope=10.0)
    a2 = select_fast_path_action(t_mem_q)
    assert a2 is not None and a2.priority == 2 and a2.target_service == "payment-service"

    t_q = _clean_tick(10.0, model_prob=0.98, bulk_rps=5.0, pay_slope=2.0, q_slope=6.0)
    a3 = select_fast_path_action(t_q)
    assert a3 is not None and a3.priority == 3 and a3.target_service == "order-service"

    # Full fast-path resolution + 300s cooldown + throttle renewal (> 10 RPS)
    clk = FakeMonotonicClock(0.0)
    fsm = DualTrackFSM(run_id="r_fp_ok", monotonic_fn=clk)
    assert fsm.on_tick(_clean_tick(10.0, model_prob=0.97)) == FSMState.PRE_BREACH_WARNING
    clk.advance(10.0)
    assert fsm.on_tick(_clean_tick(20.0, model_prob=0.97, bulk_rps=22.0)) == FSMState.FAST_PATH_EXECUTING
    assert fsm.on_fast_path_dispatch_result(success=True, http_status=200) == FSMState.FAST_PATH_VERIFYING

    # Non-terminal throttle renewal when bulk_rps > 10.0 + hysteresis P < 0.50 + CleanWindow
    for i in range(6):
        clk.advance(10.0)
        st = fsm.on_tick(_clean_tick(30.0 + 10.0 * i, model_prob=0.20, bulk_rps=12.0))
    assert st == FSMState.NORMAL
    assert fsm.throttle_renewals == 6
    assert any(e.to_state == FSMState.PRE_BREACH_RESOLVED.value for e in fsm.events)
    assert fsm.self_induced_breach is False

    # 300s cooldown after PRE_BREACH_RESOLVED (resolved at t=80s -> cooldown until 380s)
    clk.advance(290.0)  # t = 370s
    assert fsm.on_tick(_clean_tick(370.0, model_prob=0.99)) == FSMState.NORMAL
    clk.advance(10.0)  # t = 380s
    assert fsm.on_tick(_clean_tick(380.0, model_prob=0.99)) == FSMState.PRE_BREACH_WARNING


def test_fast_path_self_induced_healthz_gt_10s_and_proxy_failures():
    # Restart /healthz latency 10.5s (> 10.0s) triggers self-induced Availability Breach
    clk = FakeMonotonicClock(0.0)
    fsm = DualTrackFSM(run_id="r_self_induced", monotonic_fn=clk)
    fsm.on_tick(_clean_tick(10.0, model_prob=0.98))
    clk.advance(10.0)
    assert fsm.on_tick(_clean_tick(20.0, model_prob=0.98, q_slope=8.0)) == FSMState.FAST_PATH_EXECUTING
    st = fsm.on_fast_path_dispatch_result(success=True, http_status=204, restart_healthz_latency_sec=10.5, nonce="n1")
    assert st == FSMState.INVESTIGATING
    assert fsm.self_induced_breach is True
    assert fsm.fast_path_failed is True
    assert any(e.to_state == FSMState.TRIGGERED.value and e.self_induced_breach for e in fsm.events)

    # Proxy HTTP 429 / 403 / 401 -> immediate ESCALATED_MANUAL without retry loops
    for code in (429, 403, 401, 400):
        clk2 = FakeMonotonicClock(0.0)
        f2 = DualTrackFSM(run_id=f"r_err_{code}", monotonic_fn=clk2)
        f2.on_tick(_clean_tick(10.0, model_prob=0.97))
        clk2.advance(10.0)
        f2.on_tick(_clean_tick(20.0, model_prob=0.97, pay_slope=15.0))
        assert f2.on_fast_path_dispatch_result(success=False, http_status=code) == FSMState.ESCALATED_MANUAL


def test_slow_path_verifying_clock_stale_plan_timeouts_and_anti_flap():
    # Stale-Plan Guard numeric formula checks (TDS §5.3)
    snap = _sample_plan(p95_snap=200.0, r_snap=0.06)
    assert evaluate_stale_plan_guard(258.0, 0.06, snap) is True   # +58 > max(50, 57.78)
    assert evaluate_stale_plan_guard(250.0, 0.06, snap) is False  # +50 <= 57.78
    assert evaluate_stale_plan_guard(200.0, 0.111, snap) is True  # delta_r > 0.05
    assert evaluate_stale_plan_guard(140.0, 0.02, snap) is False  # improved state proceeds

    # Unambiguous VERIFYING 90s clock: 15s warmup + 60s CleanWindow succeeds at 80s <= 90s
    clk = FakeMonotonicClock(0.0)
    fsm = DualTrackFSM(run_id="r_slow_ok", monotonic_fn=clk)
    assert fsm.on_tick(_breach_tick(10.0, refusal_sec=15.0)) == FSMState.INVESTIGATING
    assert fsm.on_rca_plan_ready("order-service", _sample_plan()) == FSMState.AWAITING_APPROVAL
    clk.advance(15.0)
    assert fsm.on_approval_decision(True, True, 390.0, 0.09, nonce="n_slow") == FSMState.EXECUTING_RECOVERY
    assert fsm.on_recovery_dispatch_result(True, 204, nonce="n_slow") == FSMState.VERIFYING

    # Ticks at +10s (<15s warmup) must NOT satisfy CleanWindow early; ticks +20..+70 (6 clean) resolve at 70s
    clk.advance(10.0)
    assert fsm.on_tick(_clean_tick(30.0)) == FSMState.VERIFYING
    for i in range(6):
        clk.advance(10.0)
        st = fsm.on_tick(_clean_tick(40.0 + 10.0 * i))
    assert st == FSMState.RESOLVED

    # Anti-flap protection: <= 2 reopens within 600s re-investigate; 3rd (> 2) escalates!
    for flap_num in (1, 2):
        clk.advance(10.0)
        assert fsm.on_tick(_breach_tick(110.0 + flap_num * 100.0, refusal_sec=15.0)) == FSMState.INVESTIGATING
        assert fsm.flap_count == flap_num
        assert fsm.on_rca_plan_ready("order-service", _sample_plan()) == FSMState.AWAITING_APPROVAL
        assert fsm.on_approval_decision(True, True, 350.0, 0.08, nonce=f"nf_{flap_num}") == FSMState.EXECUTING_RECOVERY
        assert fsm.on_recovery_dispatch_result(True, 204, nonce=f"nf_{flap_num}") == FSMState.VERIFYING
        clk.advance(10.0)
        fsm.on_tick(_clean_tick(120.0 + flap_num * 100.0))
        for j in range(6):
            clk.advance(10.0)
            fsm.on_tick(_clean_tick(130.0 + flap_num * 100.0 + 10.0 * j))
        assert fsm.state == FSMState.RESOLVED

    # 3rd recurrence within 600s -> REOPENED -> ESCALATED_MANUAL
    clk.advance(10.0)
    assert fsm.on_tick(_breach_tick(500.0, refusal_sec=15.0)) == FSMState.ESCALATED_MANUAL
    assert fsm.flap_count == 3
    assert any(e.to_state == FSMState.REOPENED.value for e in fsm.events)


def test_all_stage_timeouts_suppression_unsuppression_and_18_state_coverage():
    visited_states: Set[str] = set()

    def _rec(fsm: DualTrackFSM):
        visited_states.add(FSMState.NORMAL.value)
        for e in fsm.events:
            visited_states.add(e.from_state)
            visited_states.add(e.to_state)

    # 1. Watchdog 12-tick breach with <= 2 intervening NO_VERDICT vs 3rd reset + SUPPRESSED -> CANCELLED
    clk = FakeMonotonicClock(0.0)
    f_sup_ok = DualTrackFSM(run_id="r_sup_ok", monotonic_fn=clk)
    for k in range(1, 11):
        clk.advance(10.0)
        f_sup_ok.on_tick(_breach_tick(float(k * 10)), upstream_parent_incident_id="parent_1")
    # 2 NO_VERDICT preserve streak=10
    for k in (11, 12):
        clk.advance(10.0)
        f_sup_ok.on_tick(TickObservation(float(k * 10), 120.0, 0.0, 1.0, "NO_VERDICT"))
    clk.advance(10.0)
    f_sup_ok.on_tick(_breach_tick(130.0), upstream_parent_incident_id="parent_1")  # streak=11
    clk.advance(10.0)
    assert f_sup_ok.on_tick(_breach_tick(140.0), upstream_parent_incident_id="parent_1") == FSMState.SUPPRESSED
    for i in range(6):
        clk.advance(10.0)
        f_sup_ok.on_tick(_clean_tick(150.0 + 10.0 * i))
    assert f_sup_ok.on_parent_terminal(still_breaching=False) == FSMState.CANCELLED
    _rec(f_sup_ok)

    # 2. SUPPRESSED -> INVESTIGATING when child still breaching -> TIMED_OUT (90s) -> ESCALATED_MANUAL
    clk = FakeMonotonicClock(0.0)
    f_rca_to = DualTrackFSM(run_id="r_rca_to", monotonic_fn=clk)
    f_rca_to.on_tick(_breach_tick(10.0, refusal_sec=15.0), upstream_parent_incident_id="parent_2")
    assert f_rca_to.on_parent_terminal(still_breaching=True) == FSMState.INVESTIGATING
    clk.advance(91.0)
    assert f_rca_to.on_tick(_breach_tick(101.0)) == FSMState.ESCALATED_MANUAL
    _rec(f_rca_to)

    # 3. FAST_PATH_EXECUTING 15s timeout & FAST_PATH_VERIFYING 100s timeout
    clk = FakeMonotonicClock(0.0)
    f_fp_to = DualTrackFSM(run_id="r_fp_to", monotonic_fn=clk)
    f_fp_to.on_tick(_clean_tick(10.0, model_prob=0.98))
    clk.advance(10.0)
    assert f_fp_to.on_tick(_clean_tick(20.0, model_prob=0.98, q_slope=9.0)) == FSMState.FAST_PATH_EXECUTING
    clk.advance(16.0)
    assert f_fp_to.on_tick(_clean_tick(36.0)) == FSMState.ESCALATED_MANUAL
    _rec(f_fp_to)

    clk = FakeMonotonicClock(0.0)
    f_fv_to = DualTrackFSM(run_id="r_fv_to", monotonic_fn=clk)
    f_fv_to.on_tick(_clean_tick(10.0, model_prob=0.98))
    clk.advance(10.0)
    f_fv_to.on_tick(_clean_tick(20.0, model_prob=0.98, q_slope=9.0))
    f_fv_to.on_fast_path_dispatch_result(True, 204, restart_healthz_latency_sec=2.0)
    clk.advance(101.0)
    assert f_fv_to.on_tick(_clean_tick(121.0, model_prob=0.80)) == FSMState.INVESTIGATING
    assert f_fv_to.self_induced_breach is True
    _rec(f_fv_to)

    # 4. AWAITING_APPROVAL 120s timeout & EXECUTING_RECOVERY 30s timeout -> RECOVERY_FAILED
    clk = FakeMonotonicClock(0.0)
    f_app_to = DualTrackFSM(run_id="r_app_to", monotonic_fn=clk)
    f_app_to.on_tick(_breach_tick(10.0, refusal_sec=15.0))
    f_app_to.on_rca_plan_ready("payment-service", _sample_plan(target="payment-service"))
    clk.advance(121.0)
    assert f_app_to.on_tick(_breach_tick(131.0)) == FSMState.ESCALATED_MANUAL
    _rec(f_app_to)

    clk = FakeMonotonicClock(0.0)
    f_rec_to = DualTrackFSM(run_id="r_rec_to", monotonic_fn=clk)
    f_rec_to.on_tick(_breach_tick(10.0, refusal_sec=15.0))
    f_rec_to.on_rca_plan_ready("order-service", _sample_plan())
    f_rec_to.on_approval_decision(True, True, 400.0, 0.10, nonce="nr1")
    clk.advance(31.0)
    assert f_rec_to.on_tick(_breach_tick(41.0)) == FSMState.ESCALATED_MANUAL
    _rec(f_rec_to)

    # 5. VERIFYING 90s timeout & Stale-Plan Guard escalation
    clk = FakeMonotonicClock(0.0)
    f_ver_to = DualTrackFSM(run_id="r_ver_to", monotonic_fn=clk)
    f_ver_to.on_tick(_breach_tick(10.0, refusal_sec=15.0))
    f_ver_to.on_rca_plan_ready("order-service", _sample_plan())
    f_ver_to.on_approval_decision(True, True, 400.0, 0.10, nonce="nv1")
    f_ver_to.on_recovery_dispatch_result(True, 204, nonce="nv1")
    clk.advance(91.0)
    assert f_ver_to.on_tick(_clean_tick(101.0)) == FSMState.ESCALATED_MANUAL
    _rec(f_ver_to)

    # 6. Collect fast-path EXPIRED_NO_BREACH, PRE_BREACH_RESOLVED, and REOPENED/RESOLVED coverage
    clk = FakeMonotonicClock(0.0)
    f_exp = DualTrackFSM(run_id="r_exp", monotonic_fn=clk)
    f_exp.on_tick(_clean_tick(10.0, model_prob=0.99))
    clk.advance(480.0)
    f_exp.on_tick(_clean_tick(490.0, model_prob=0.99))
    _rec(f_exp)

    clk = FakeMonotonicClock(0.0)
    f_res = DualTrackFSM(run_id="r_res", monotonic_fn=clk)
    f_res.on_tick(_clean_tick(10.0, model_prob=0.99))
    clk.advance(10.0)
    f_res.on_tick(_clean_tick(20.0, model_prob=0.99, pay_slope=14.0))
    f_res.on_fast_path_dispatch_result(True, 204, restart_healthz_latency_sec=1.5)
    for i in range(6):
        clk.advance(10.0)
        f_res.on_tick(_clean_tick(30.0 + 10.0 * i, model_prob=0.10))
    _rec(f_res)

    # Reopen path
    clk = FakeMonotonicClock(0.0)
    f_reo = DualTrackFSM(run_id="r_reo", monotonic_fn=clk)
    f_reo.on_tick(_breach_tick(10.0, refusal_sec=15.0))
    f_reo.on_rca_plan_ready("order-service", _sample_plan())
    f_reo.on_approval_decision(True, True, 400.0, 0.10, nonce="nro")
    f_reo.on_recovery_dispatch_result(True, 204, nonce="nro")
    clk.advance(20.0)
    for j in range(6):
        clk.advance(10.0)
        f_reo.on_tick(_clean_tick(30.0 + 10.0 * j))
    clk.advance(10.0)
    f_reo.on_tick(_breach_tick(100.0, refusal_sec=15.0))
    _rec(f_reo)

    expected_all_18 = {s.value for s in FSMState}
    assert visited_states == expected_all_18, f"Missing states: {expected_all_18 - visited_states}"
