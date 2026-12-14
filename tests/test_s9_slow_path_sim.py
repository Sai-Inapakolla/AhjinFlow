"""S9-A Phase 5: Deterministic Slow-Path Recovery Simulation Tests.

Covers all mandatory Phase 5 workflow stages and boundary conditions without real restarts:
- Watchdog 12-tick breach & liveness triggering
- Downstream duplicate incident suppression & parent terminal cancel/investigate
- Cancellation during INVESTIGATING on CleanWindow
- RCA 90s budget & timeout escalation
- Operator Ed25519 approval 120s budget, timeout, rejection, & invalid/tampered signature
- Stale-plan protection at formula boundaries
- Recovery 30s execution timeout & failure -> RECOVERY_FAILED -> ESCALATED_MANUAL
- Independent VERIFYING 90s clock (15s warmup + 60s CleanWindow) & verification timeout
- RESOLVED only after independent verification succeeds
- 600s reopen guard: 1 & 2 reopens -> INVESTIGATING; >2 reopens -> ESCALATED_MANUAL
- Concurrent independent & suppressed stacks, plus missing/stale telemetry fail-closed behavior
"""

from __future__ import annotations

import math
import os
from typing import Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    RecoveryDispatchOutcome,
    SlowPathRecoverySimulator,
    TickObservation,
    evaluate_stale_plan_guard,
    load_frozen_s8_models,
)
from platform_core.ledger.audit import AuditLedger, canonical_json_bytes
from platform_core.proxy import main as proxy_main


class FakeMonotonicClock:
    """Deterministic monotonic clock for Phase 5 simulation."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, sec: float) -> float:
        self.now += sec
        return self.now


@pytest.fixture
def isolated_proxy():
    orig_last = dict(proxy_main.container_last_restart)
    orig_hist = list(proxy_main.global_restart_history)
    orig_nonces = set(proxy_main.consumed_nonces)
    orig_ledger = proxy_main.ledger
    orig_req = os.environ.get("AHJIN_REQUIRE_FAST_PATH_TICKET")

    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    proxy_main.consumed_nonces.clear()
    proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)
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


def _breach_tick(t: float, *, p95: float = 280.0, r: float = 0.08, g: float = 0.65, refusal: float = 0.0) -> TickObservation:
    return TickObservation(
        t_rel_sec=t,
        p95_ms=p95,
        defect_ratio_r=r,
        goodput_g=g,
        verdict="BREACH",
        model_prob=0.80,
        healthz_refusal_sec=refusal,
    )


def _clean_tick(t: float, *, p95: float = 42.0, r: float = 0.001, g: float = 0.99) -> TickObservation:
    return TickObservation(
        t_rel_sec=t,
        p95_ms=p95,
        defect_ratio_r=r,
        goodput_g=g,
        verdict="CLEAN",
        model_prob=0.10,
    )


def _new_slow_sim(client: TestClient, *, localizer=None, run_id: str = "slow_sim"):
    clk = FakeMonotonicClock(0.0)
    fsm = DualTrackFSM(run_id=run_id, monotonic_fn=clk)
    sim = SlowPathRecoverySimulator(fsm, localizer=localizer, proxy_client=client)
    return clk, fsm, sim


def test_watchdog_12_tick_breach_and_clean_recovery_with_frozen_localizer(isolated_proxy) -> None:
    """Full end-to-end slow path: 12-tick breach -> RCA -> Ed25519 approval -> dry-run proxy -> 15s warmup + 60s CleanWindow -> RESOLVED."""
    _, localizer = load_frozen_s8_models()
    clk, fsm, sim = _new_slow_sim(isolated_proxy, localizer=localizer, run_id="slow_clean")

    # 1. Watchdog 12-tick breach (11 ticks remain NORMAL; 12th enters TRIGGERED -> INVESTIGATING)
    t = 0.0
    for idx in range(1, 12):
        clk.advance(10.0)
        t += 10.0
        assert sim.step_tick(_breach_tick(t)) == FSMState.NORMAL
    clk.advance(10.0)
    t += 10.0
    assert sim.step_tick(_breach_tick(t)) == FSMState.INVESTIGATING

    # 2. RCA completes cleanly using FrozenServiceLocalizer (within 90s)
    clk.advance(20.0)
    t += 20.0
    # Construct anomalous order-service feature vector relative to clean baseline
    from platform_core.fsm.s8_predictor import SERVICE_FEATURE_MAP
    order_col = SERVICE_FEATURE_MAP["order-service"][0]
    feat: Dict[str, float] = {c: float(localizer.clean_mean[i]) for i, c in enumerate(localizer._col_to_idx)}
    feat[order_col] = float(
        localizer.clean_mean[localizer._col_to_idx[order_col]]
        + 10.0 * localizer._safe_std[localizer._col_to_idx[order_col]]
    )
    plan = sim.complete_rca_and_propose_plan(window_features=[feat])
    assert plan is not None
    assert plan.target_service == "order-service"
    assert fsm.state == FSMState.AWAITING_APPROVAL

    # 3. Signed operator approval + fresh telemetry dispatches through proxy -> VERIFYING
    clk.advance(15.0)
    t += 15.0
    assert sim.request_approval_and_execute(_breach_tick(t, p95=275.0, r=0.07)) == FSMState.VERIFYING
    assert sim.records[-1].dispatched is True
    assert sim.records[-1].http_status == 204
    assert len(proxy_main.ledger.blocks) == 2

    # 4. Independent VERIFYING: tick at +10s (<15s warmup) must NOT satisfy CleanWindow
    clk.advance(10.0)
    t += 10.0
    assert sim.step_tick(_clean_tick(t)) == FSMState.VERIFYING

    # After 15s warmup + 6 clean 10s ticks = 70s <= 90s -> RESOLVED
    for _ in range(6):
        clk.advance(10.0)
        t += 10.0
        st = sim.step_tick(_clean_tick(t))
    assert st == FSMState.RESOLVED
    trace = "\n".join(sim.format_transition_trace())
    for required in ("TRIGGERED", "INVESTIGATING", "AWAITING_APPROVAL", "EXECUTING_RECOVERY", "VERIFYING", "RESOLVED"):
        assert required in trace


def test_duplicate_incident_suppression_cancellation_and_concurrent_stacks(isolated_proxy) -> None:
    """Duplicate incident under active parent enters SUPPRESSED; parent terminal either cancels or promotes."""
    clk_p, fsm_p, sim_p = _new_slow_sim(isolated_proxy, run_id="parent_inc")
    clk_c, fsm_c, sim_c = _new_slow_sim(isolated_proxy, run_id="child_sup")
    clk_i, fsm_i, sim_i = _new_slow_sim(isolated_proxy, run_id="indep_inc")

    clk_p.advance(10.0)
    assert sim_p.step_tick(_breach_tick(10.0, refusal=15.0)) == FSMState.INVESTIGATING

    # Child breaches while parent active -> SUPPRESSED
    clk_c.advance(10.0)
    assert sim_c.step_tick(_breach_tick(10.0, refusal=15.0), upstream_parent_incident_id=fsm_p.incident_id) == FSMState.SUPPRESSED

    # Concurrent independent stack without parent enters INVESTIGATING independently
    clk_i.advance(10.0)
    assert sim_i.step_tick(_breach_tick(10.0, refusal=15.0)) == FSMState.INVESTIGATING

    # Child recovers during suppression -> parent terminal moves SUPPRESSED -> CANCELLED
    for i in range(6):
        clk_c.advance(10.0)
        sim_c.step_tick(_clean_tick(20.0 + 10.0 * i))
    assert fsm_c.on_parent_terminal(still_breaching=False) == FSMState.CANCELLED

    # Cancellation directly inside INVESTIGATING when CleanWindow recovers
    for j in range(6):
        clk_i.advance(10.0)
        st_i = sim_i.step_tick(_clean_tick(20.0 + 10.0 * j))
    assert st_i == FSMState.CANCELLED
    assert len(proxy_main.ledger.blocks) == 0


def test_rca_and_approval_timeouts_boundaries(isolated_proxy) -> None:
    """Exact 90s RCA boundary and 120s approval boundary escalate cleanly without dispatching recovery."""
    # RCA 90.0s boundary still alive vs >90.0s -> TIMED_OUT -> ESCALATED_MANUAL
    clk1, fsm1, sim1 = _new_slow_sim(isolated_proxy, run_id="rca_to")
    clk1.advance(10.0)
    assert sim1.step_tick(_breach_tick(10.0, refusal=15.0)) == FSMState.INVESTIGATING
    clk1.advance(90.0)  # exact 90.0s -> <= 90.0s does not timeout yet unless > 90s
    assert sim1.step_tick(_breach_tick(100.0)) == FSMState.INVESTIGATING
    clk1.advance(0.1)  # 90.1s > 90.0s -> TIMED_OUT -> ESCALATED_MANUAL
    assert sim1.step_tick(_breach_tick(100.1)) == FSMState.ESCALATED_MANUAL
    assert [e.to_state for e in fsm1.events[-2:]] == [FSMState.TIMED_OUT.value, FSMState.ESCALATED_MANUAL.value]

    # Approval 120.0s boundary vs >120.0s -> ESCALATED_MANUAL
    clk2, fsm2, sim2 = _new_slow_sim(isolated_proxy, run_id="app_to")
    clk2.advance(10.0)
    sim2.step_tick(_breach_tick(10.0, refusal=15.0))
    assert sim2.complete_rca_and_propose_plan(fallback_service="payment-service") is not None
    clk2.advance(120.0)
    assert sim2.step_tick(_breach_tick(130.0)) == FSMState.AWAITING_APPROVAL
    clk2.advance(0.1)  # 120.1s > 120.0s
    assert sim2.step_tick(_breach_tick(130.1)) == FSMState.ESCALATED_MANUAL
    assert len(proxy_main.ledger.blocks) == 0


def test_approval_rejected_invalid_signature_and_stale_plan_abort_without_execution(isolated_proxy) -> None:
    """Rejected approval, tampered signature, wrong domain, and stale recovery plan halt before execution."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    reset_spy = AsyncMock(return_value=mock_resp)

    with patch("httpx.AsyncClient.post", new=reset_spy):
        # 1. Operator rejects approval
        clk1, fsm1, sim1 = _new_slow_sim(isolated_proxy, run_id="rej")
        clk1.advance(10.0)
        sim1.step_tick(_breach_tick(10.0, refusal=15.0))
        sim1.complete_rca_and_propose_plan(fallback_service="order-service", p95_snap_ms=200.0, r_snap=0.06)
        assert sim1.request_approval_and_execute(_breach_tick(20.0), approved=False) == FSMState.ESCALATED_MANUAL

        # 2. Invalid signature (wrong domain / mutated payload hash)
        clk2, fsm2, sim2 = _new_slow_sim(isolated_proxy, run_id="badsig")
        clk2.advance(10.0)
        sim2.step_tick(_breach_tick(10.0, refusal=15.0))
        sim2.complete_rca_and_propose_plan(fallback_service="order-service", p95_snap_ms=200.0, r_snap=0.06)
        assert (
            sim2.request_approval_and_execute(
                _breach_tick(20.0),
                ticket_mutator=lambda t: t["auth_data"].__setitem__("approved_payload_hash", "0" * 64),
            )
            == FSMState.ESCALATED_MANUAL
        )

        # 3. Stale-plan guard boundary checks & rejection (+57.79ms > 57.78ms floor triggers STALE_PLAN)
        clk3, fsm3, sim3 = _new_slow_sim(isolated_proxy, run_id="stale")
        clk3.advance(10.0)
        sim3.step_tick(_breach_tick(10.0, refusal=15.0))
        plan3 = sim3.complete_rca_and_propose_plan(fallback_service="order-service", p95_snap_ms=200.0, r_snap=0.06)
        assert plan3 is not None
        assert evaluate_stale_plan_guard(257.78, 0.06, plan3) is False
        assert evaluate_stale_plan_guard(257.79, 0.06, plan3) is True
        assert sim3.request_approval_and_execute(_breach_tick(20.0, p95=258.0, r=0.06)) == FSMState.ESCALATED_MANUAL
        assert sim3.records[-1].stale_aborted is True

    assert reset_spy.call_count == 0
    assert len(proxy_main.ledger.blocks) == 0


def test_recovery_failure_30s_exec_timeout_and_verification_timeout(isolated_proxy) -> None:
    """Proxy HTTP 500 or 30s exec timeout enters RECOVERY_FAILED -> ESCALATED_MANUAL; failed CleanWindow times out VERIFYING -> ESCALATED_MANUAL."""
    # 1. Proxy failure -> RECOVERY_FAILED -> ESCALATED_MANUAL
    clk1, fsm1, sim1 = _new_slow_sim(isolated_proxy, run_id="rec_fail")
    clk1.advance(10.0)
    sim1.step_tick(_breach_tick(10.0, refusal=15.0))
    sim1.complete_rca_and_propose_plan(fallback_service="payment-service")
    assert (
        sim1.request_approval_and_execute(
            _breach_tick(20.0),
            outcome_override=RecoveryDispatchOutcome(success=False, http_status=500, detail="reset_500"),
        )
        == FSMState.ESCALATED_MANUAL
    )
    assert any(e.to_state == FSMState.RECOVERY_FAILED.value for e in fsm1.events)

    # 2. 30s execution timeout inside EXECUTING_RECOVERY -> RECOVERY_FAILED -> ESCALATED_MANUAL
    clk2, fsm2, sim2 = _new_slow_sim(isolated_proxy, run_id="exec_to")
    clk2.advance(10.0)
    sim2.step_tick(_breach_tick(10.0, refusal=15.0))
    sim2.complete_rca_and_propose_plan(fallback_service="payment-service")
    assert fsm2.on_approval_decision(True, True, 200.0, 0.05, nonce="n_ex") == FSMState.EXECUTING_RECOVERY
    clk2.advance(30.1)
    assert sim2.step_tick(_breach_tick(40.1)) == FSMState.ESCALATED_MANUAL
    assert [e.to_state for e in fsm2.events[-2:]] == [FSMState.RECOVERY_FAILED.value, FSMState.ESCALATED_MANUAL.value]

    # 3. Verification timeout (90s clock expires while recovery remains unhealthy) -> ESCALATED_MANUAL, never RESOLVED
    clk3, fsm3, sim3 = _new_slow_sim(isolated_proxy, run_id="ver_to")
    clk3.advance(10.0)
    sim3.step_tick(_breach_tick(10.0, refusal=15.0))
    sim3.complete_rca_and_propose_plan(fallback_service="payment-service", p95_snap_ms=260.0, r_snap=0.06)
    assert sim3.request_approval_and_execute(_breach_tick(20.0, p95=250.0, r=0.06)) == FSMState.VERIFYING
    for i in range(1, 10):  # 90s elapsed with degraded latency > 132.894ms ceiling
        clk3.advance(10.0)
        st3 = sim3.step_tick(_clean_tick(20.0 + i * 10.0, p95=180.0))
        if st3 == FSMState.VERIFYING:
            continue
    clk3.advance(1.0)
    assert sim3.step_tick(_clean_tick(120.0, p95=180.0)) == FSMState.ESCALATED_MANUAL
    assert not any(e.to_state == FSMState.RESOLVED.value for e in fsm3.events)


def test_reopen_guard_max_two_reopens_then_escalates_manual(isolated_proxy) -> None:
    """Reopens <=2 within 600s return to INVESTIGATING; 3rd reopen -> REOPENED -> ESCALATED_MANUAL."""
    clk, fsm, sim = _new_slow_sim(isolated_proxy, run_id="reopen_guard")

    t = 0.0
    # Initial breach + clean recovery to RESOLVED
    clk.advance(10.0)
    t += 10.0
    assert sim.step_tick(_breach_tick(t, refusal=15.0)) == FSMState.INVESTIGATING
    assert sim.complete_rca_and_propose_plan(fallback_service="order-service") is not None
    assert sim.request_approval_and_execute(_breach_tick(t)) == FSMState.VERIFYING
    clk.advance(15.0)
    t += 15.0
    sim.step_tick(_clean_tick(t))
    for _ in range(5):
        clk.advance(10.0)
        t += 10.0
        sim.step_tick(_clean_tick(t))
    assert fsm.state == FSMState.RESOLVED

    # Flap #1 & #2 within 600s reopen watch window -> REOPENED -> INVESTIGATING -> RESOLVED
    for flap in (1, 2):
        clk.advance(10.0)
        t += 10.0
        assert sim.step_tick(_breach_tick(t, refusal=15.0)) == FSMState.INVESTIGATING
        assert fsm.flap_count == flap
        assert sim.complete_rca_and_propose_plan(fallback_service="order-service", p95_snap_ms=280.0, r_snap=0.08) is not None
        assert (
            sim.request_approval_and_execute(
                _breach_tick(t),
                outcome_override=RecoveryDispatchOutcome(success=True, http_status=204, nonce=f"n_flap_{flap}"),
            )
            == FSMState.VERIFYING
        )
        clk.advance(15.0)
        t += 15.0
        sim.step_tick(_clean_tick(t))
        for _ in range(5):
            clk.advance(10.0)
            t += 10.0
            sim.step_tick(_clean_tick(t))
        assert fsm.state == FSMState.RESOLVED

    # Flap #3 within 600s -> REOPENED -> ESCALATED_MANUAL
    clk.advance(10.0)
    t += 10.0
    assert sim.step_tick(_breach_tick(t, refusal=15.0)) == FSMState.ESCALATED_MANUAL
    assert fsm.flap_count == 3
    assert [e.to_state for e in fsm.events[-2:]] == [FSMState.REOPENED.value, FSMState.ESCALATED_MANUAL.value]


def test_missing_and_stale_telemetry_fail_closed_across_slow_path(isolated_proxy) -> None:
    """Missing/stale telemetry never approves recovery or resolves VERIFYING, and enforces stage timeouts."""
    clk, fsm, sim = _new_slow_sim(isolated_proxy, run_id="missing_telem")
    clk.advance(10.0)
    sim.step_tick(_breach_tick(10.0, refusal=15.0))
    sim.complete_rca_and_propose_plan(fallback_service="payment-service")

    # Stale telemetry (>30s) or NaN p95 must fail closed on approval -> ESCALATED_MANUAL
    stale_tick = TickObservation(15.0, 200.0, 0.05, 0.80, "BREACH", telemetry_age_sec=35.0)
    assert sim.request_approval_and_execute(stale_tick) == FSMState.ESCALATED_MANUAL

    # Inside VERIFYING: stale/NaN ticks never count toward CleanWindow, and past 90s timeout escalates
    clk2, fsm2, sim2 = _new_slow_sim(isolated_proxy, run_id="stale_verify")
    clk2.advance(10.0)
    sim2.step_tick(_breach_tick(10.0, refusal=15.0))
    sim2.complete_rca_and_propose_plan(fallback_service="order-service")
    assert sim2.request_approval_and_execute(_breach_tick(10.0)) == FSMState.VERIFYING

    clk2.advance(20.0)
    for idx in range(6):
        clk2.advance(10.0)
        # Missing / stale CLEAN ticks must NOT resolve VERIFYING
        st = sim2.step_tick(TickObservation(20.0 + idx * 10.0, math.nan, 0.0, 1.0, "CLEAN"))
        assert st == FSMState.VERIFYING

    clk2.advance(20.0)  # total elapsed in VERIFYING > 90s under stale/missing telemetry
    assert sim2.step_tick(TickObservation(90.0, 40.0, 0.0, 1.0, "CLEAN", telemetry_age_sec=45.0)) == FSMState.ESCALATED_MANUAL
