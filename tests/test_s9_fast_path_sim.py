"""S9-A Phase 3: Deterministic Fast-Path Simulation tests.

Covers all Phase 3 acceptance criteria:
- Warning / action separation (high ML probability alone vs. heuristic alone)
- Strict deterministic priority arbitration (Priority 1 > Priority 2 > Priority 3)
- Invalid & stale telemetry fail-closed handling
- Non-cancelling 480s warning latch & 480s post-expiry / 300s post-resolve cooldowns
- Heuristic disappearance before triggering
- Simulated execution success -> CLEAN_WINDOW -> PRE_BREACH_RESOLVED -> NORMAL
- Simulated execution failures (HTTP 500/429 -> ESCALATED_MANUAL; >10s healthz -> TRIGGERED)
- Repeated heuristic signals during verification (single restart vs throttle renewal)
- Simultaneous independent incidents & upstream parent suppression
"""

from __future__ import annotations

import math
from typing import Dict

import pytest

from platform_core.fsm import (
    DualTrackFSM,
    FSMState,
    FastPathSimulator,
    SimulatedActionExecutor,
    SimulatedOutcome,
    TickObservation,
    is_telemetry_valid_and_fresh,
    load_frozen_s8_models,
)


class FakeClock:
    """Deterministic monotonic clock for Phase 3 simulation tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def _healthy_tick(
    t: float,
    *,
    prob: float = 0.05,
    bulk_rps: float = 5.0,
    pay_heap_slope: float = 0.0,
    pay_rss_slope: float = 0.0,
    q_slope: float = 0.0,
    q_wait_p95: float = 5.0,
    q_wait_slope: float = 0.0,
    verdict: str = "CLEAN",
    p95_ms: float = 35.0,
    defect_ratio_r: float = 0.0,
    goodput_g: float = 1.0,
    healthz_refusal_sec: float = 0.0,
    telemetry_age_sec: float = 0.0,
) -> TickObservation:
    return TickObservation(
        t_rel_sec=t,
        p95_ms=p95_ms,
        defect_ratio_r=defect_ratio_r,
        goodput_g=goodput_g,
        verdict=verdict,
        model_prob=prob,
        bulk_rps=bulk_rps,
        pay_heap_slope_mb_per_min=pay_heap_slope,
        pay_rss_slope_60s_mean=pay_rss_slope,
        order_queue_slope_items_per_sec=q_slope,
        order_queue_wait_p95_ms=q_wait_p95,
        order_queue_wait_slope_ms_per_min=q_wait_slope,
        healthz_refusal_sec=healthz_refusal_sec,
        telemetry_age_sec=telemetry_age_sec,
    )


def _new_sim(outcome_resolver=None, predictor=None):
    clock = FakeClock()
    fsm = DualTrackFSM(run_id="phase3_sim", monotonic_fn=clock)
    executor = SimulatedActionExecutor(outcome_resolver=outcome_resolver)
    sim = FastPathSimulator(fsm=fsm, executor=executor, predictor=predictor)
    return clock, fsm, executor, sim


def test_high_ml_probability_no_heuristic_warns_only() -> None:
    """High ML probability (>= 0.9584) without heuristic enters PRE_BREACH_WARNING and takes zero actions."""
    clock, fsm, executor, sim = _new_sim()

    for step in range(1, 5):
        clock.advance(5.0)
        state = sim.step(_healthy_tick(step * 5.0, prob=0.995))
        assert state == FSMState.PRE_BREACH_WARNING

    assert len(executor.actions) == 0


def test_heuristic_qualifies_with_low_ml_prob_never_authorizes_ml_action() -> None:
    """Qualifying heuristics with P < 0.9584 never enter warning or execute ML fast-path actions."""
    clock, fsm, executor, sim = _new_sim()

    for step in range(1, 4):
        clock.advance(5.0)
        state = sim.step(
            _healthy_tick(step * 5.0, prob=0.10, bulk_rps=25.0, pay_heap_slope=18.0, q_slope=12.0)
        )
        assert state == FSMState.NORMAL
    assert len(executor.actions) == 0


def test_priority_arbitration_p1_beats_p2_and_p3() -> None:
    """Priority 1 wins over Priority 2 alone and over Priority 1+2+3 combined; Priority 2 beats Priority 3."""
    # Priority 1 + Priority 2 -> Priority 1 wins
    clock1, _, exec1, sim1 = _new_sim()
    clock1.advance(5.0)
    assert sim1.step(_healthy_tick(5.0, prob=0.98)) == FSMState.PRE_BREACH_WARNING
    clock1.advance(5.0)
    state1 = sim1.step(_healthy_tick(10.0, prob=0.98, bulk_rps=18.0, pay_heap_slope=15.0))
    assert state1 == FSMState.FAST_PATH_VERIFYING
    assert len(exec1.actions) == 1
    assert exec1.actions[0].priority == 1
    assert exec1.actions[0].action == "THROTTLE_ENDPOINT"
    assert exec1.actions[0].target_service == "gateway"
    assert exec1.actions[0].params == {"client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0}

    # Priority 1 + Priority 2 + Priority 3 -> Priority 1 wins
    clock2, _, exec2, sim2 = _new_sim()
    clock2.advance(5.0)
    assert sim2.step(_healthy_tick(5.0, prob=0.99)) == FSMState.PRE_BREACH_WARNING
    clock2.advance(5.0)
    state2 = sim2.step(
        _healthy_tick(
            10.0,
            prob=0.99,
            bulk_rps=15.1,
            pay_rss_slope=12.0,
            q_slope=8.0,
            q_wait_p95=30.0,
            q_wait_slope=2.0,
        )
    )
    assert state2 == FSMState.FAST_PATH_VERIFYING
    assert len(exec2.actions) == 1
    assert exec2.actions[0].priority == 1

    # Priority 2 + Priority 3 -> Priority 2 wins (bulk_rps at boundary 15.0 does not qualify P1)
    clock3, _, exec3, sim3 = _new_sim()
    clock3.advance(5.0)
    assert sim3.step(_healthy_tick(5.0, prob=0.97)) == FSMState.PRE_BREACH_WARNING
    clock3.advance(5.0)
    state3 = sim3.step(
        _healthy_tick(10.0, prob=0.97, bulk_rps=15.0, pay_rss_slope=10.5, q_slope=9.0)
    )
    assert state3 == FSMState.FAST_PATH_VERIFYING
    assert len(exec3.actions) == 1
    assert exec3.actions[0].priority == 2
    assert exec3.actions[0].action == "RESTART_CONTAINER"
    assert exec3.actions[0].target_service == "payment-service"

    # Priority 3 alternative trigger: queue_wait_p95_ms > 25 requires positive slope
    clock4, _, exec4, sim4 = _new_sim()
    clock4.advance(5.0)
    assert sim4.step(_healthy_tick(5.0, prob=0.96)) == FSMState.PRE_BREACH_WARNING
    clock4.advance(5.0)
    # queue_wait_p95=28 without positive slope must NOT trigger P3
    assert (
        sim4.step(_healthy_tick(10.0, prob=0.96, q_wait_p95=28.0, q_slope=0.0, q_wait_slope=0.0))
        == FSMState.PRE_BREACH_WARNING
    )
    assert len(exec4.actions) == 0
    # Adding positive wait slope triggers P3
    clock4.advance(5.0)
    state4 = sim4.step(
        _healthy_tick(
            15.0,
            prob=0.96,
            bulk_rps=5.0,
            pay_heap_slope=10.0,  # boundary <= 10 does not trigger P2
            q_slope=0.0,
            q_wait_p95=28.0,
            q_wait_slope=1.5,
        )
    )
    assert state4 == FSMState.FAST_PATH_VERIFYING
    assert len(exec4.actions) == 1
    assert exec4.actions[0].priority == 3
    assert exec4.actions[0].action == "RESTART_CONTAINER"
    assert exec4.actions[0].target_service == "order-service"


def test_invalid_and_stale_telemetry_fail_closed() -> None:
    """Invalid (NaN/Inf) features or TickObservation fields and stale/out-of-order ticks take no action."""
    predictor, _ = load_frozen_s8_models()
    clock, fsm, executor, sim = _new_sim(predictor=predictor)

    # 1. NaN feature dict passed to FrozenWarningPredictor fails closed (prob=None -> stays NORMAL)
    bad_features: Dict[str, float] = {k: 0.0 for k in predictor.feature_columns}
    bad_features[predictor.feature_columns[0]] = math.nan
    clock.advance(5.0)
    assert sim.step(_healthy_tick(5.0, prob=0.99, bulk_rps=22.0), features=bad_features) == FSMState.NORMAL
    assert len(executor.actions) == 0

    # 2. NaN slope in TickObservation fails validation
    clock.advance(5.0)
    nan_tick = _healthy_tick(10.0, prob=0.99, pay_heap_slope=math.nan)
    assert not is_telemetry_valid_and_fresh(nan_tick, prev_t_rel_sec=0.0)
    assert sim.step(nan_tick) == FSMState.NORMAL
    assert len(executor.actions) == 0

    # 3. Stale telemetry_age_sec > 30.0 fails closed
    clock.advance(5.0)
    stale_tick = _healthy_tick(15.0, prob=0.99, bulk_rps=30.0, telemetry_age_sec=31.0)
    assert not is_telemetry_valid_and_fresh(stale_tick, prev_t_rel_sec=0.0)
    assert sim.step(stale_tick) == FSMState.NORMAL
    assert len(executor.actions) == 0

    # 4. Establish one valid warning tick at t=20.0, then send repeated/out-of-order t=20.0 with heuristic
    clock.advance(5.0)
    assert sim.step(_healthy_tick(20.0, prob=0.97, bulk_rps=5.0)) == FSMState.PRE_BREACH_WARNING
    clock.advance(5.0)
    dup_tick = _healthy_tick(20.0, prob=0.99, bulk_rps=40.0)
    assert not is_telemetry_valid_and_fresh(dup_tick, prev_t_rel_sec=20.0)
    assert sim.step(dup_tick) == FSMState.PRE_BREACH_WARNING
    assert len(executor.actions) == 0


def test_warning_latch_preserved_on_prob_drop_and_refractory_cooldown() -> None:
    """Warning remains latched for 480s even if ML probability drops, then expires with a 480s refractory."""
    clock, fsm, executor, sim = _new_sim()

    clock.advance(5.0)
    assert sim.step(_healthy_tick(5.0, prob=0.97)) == FSMState.PRE_BREACH_WARNING

    # Probability drops sharply to 0.05 at t=65s: non-cancelling latch keeps PRE_BREACH_WARNING
    clock.advance(60.0)
    assert sim.step(_healthy_tick(65.0, prob=0.05)) == FSMState.PRE_BREACH_WARNING

    # Still latched right before 480s boundary (479s elapsed from warning entry at 1005s)
    clock.advance(419.0)
    assert sim.step(_healthy_tick(484.0, prob=0.05)) == FSMState.PRE_BREACH_WARNING

    # At >= 480s elapsed (1005 + 480 = 1485; +1s -> 1486): EXPIRED_NO_BREACH -> NORMAL with 480s refractory
    clock.advance(2.0)
    assert sim.step(_healthy_tick(486.0, prob=0.05)) == FSMState.NORMAL
    assert len(executor.actions) == 0

    # Immediately re-firing high prob + qualifying heuristic during 480s refractory stays NORMAL
    clock.advance(100.0)
    assert sim.step(_healthy_tick(586.0, prob=0.995, bulk_rps=25.0)) == FSMState.NORMAL
    clock.advance(5.0)
    assert sim.step(_healthy_tick(591.0, prob=0.995, bulk_rps=25.0)) == FSMState.NORMAL
    assert len(executor.actions) == 0

    # After 480s refractory passes (since expiry at 1486 -> 1486+480=1966), warning + action authorize cleanly
    clock.advance(385.0)
    assert sim.step(_healthy_tick(976.0, prob=0.995, bulk_rps=5.0)) == FSMState.PRE_BREACH_WARNING
    clock.advance(5.0)
    assert sim.step(_healthy_tick(981.0, prob=0.995, bulk_rps=25.0)) == FSMState.FAST_PATH_VERIFYING
    assert len(executor.actions) == 1


def test_heuristic_disappears_before_action_causes_no_action() -> None:
    """When heuristic blips on warning entry tick and disappears on the next tick, zero actions execute."""
    clock, fsm, executor, sim = _new_sim()

    # Tick 1: enters PRE_BREACH_WARNING on P>=0.9584; blip bulk_rps=20 is not executed before warning settles
    clock.advance(5.0)
    assert sim.step(_healthy_tick(5.0, prob=0.98, bulk_rps=20.0)) == FSMState.PRE_BREACH_WARNING
    # Tick 2: heuristic disappears back below threshold
    clock.advance(5.0)
    assert sim.step(_healthy_tick(10.0, prob=0.98, bulk_rps=5.0)) == FSMState.PRE_BREACH_WARNING
    assert len(executor.actions) == 0


@pytest.mark.parametrize(
    "priority,tick_kwargs,expected_action,expected_service",
    [
        (1, {"bulk_rps": 19.5}, "THROTTLE_ENDPOINT", "gateway"),
        (2, {"pay_heap_slope": 14.2}, "RESTART_CONTAINER", "payment-service"),
        (3, {"q_slope": 6.4}, "RESTART_CONTAINER", "order-service"),
    ],
)
def test_all_three_heuristics_resolve_cleanly_and_enforce_post_resolve_cooldown(
    priority: int,
    tick_kwargs: dict,
    expected_action: str,
    expected_service: str,
) -> None:
    """Each of Priority 1, 2, 3 completes NORMAL->WARNING->EXECUTING->VERIFYING->RESOLVED->NORMAL and blocks repeat during 300s cooldown."""
    clock, fsm, executor, sim = _new_sim()

    # Enter PRE_BREACH_WARNING first, then trigger heuristic
    clock.advance(5.0)
    assert sim.step(_healthy_tick(5.0, prob=0.97)) == FSMState.PRE_BREACH_WARNING

    clock.advance(5.0)
    assert sim.step(_healthy_tick(10.0, prob=0.97, **tick_kwargs)) == FSMState.FAST_PATH_VERIFYING
    assert len(executor.actions) == 1
    assert executor.actions[0].priority == priority
    assert executor.actions[0].action == expected_action
    assert executor.actions[0].target_service == expected_service

    # CleanWindow requires 6 consecutive CLEAN ticks with P < 0.50
    t = 10.0
    for _ in range(6):
        clock.advance(10.0)
        t += 10.0
        state = sim.step(_healthy_tick(t, prob=0.20, bulk_rps=4.0))

    assert state == FSMState.NORMAL
    assert len(executor.actions) == 1

    # Trace covers the entire clean cycle
    trace_text = "\n".join(sim.format_transition_trace())
    for required_state in (
        "PRE_BREACH_WARNING",
        "FAST_PATH_EXECUTING",
        "FAST_PATH_VERIFYING",
        "PRE_BREACH_RESOLVED",
        "NORMAL",
    ):
        assert required_state in trace_text

    # Re-entering immediately within 300s post-resolve cooldown is blocked
    clock.advance(100.0)
    t += 100.0
    assert sim.step(_healthy_tick(t, prob=0.99, **tick_kwargs)) == FSMState.NORMAL
    assert len(executor.actions) == 1

    # After > 300s cooldown elapses, new incident can warn & execute cleanly
    clock.advance(210.0)
    t += 210.0
    assert sim.step(_healthy_tick(t, prob=0.99)) == FSMState.PRE_BREACH_WARNING
    clock.advance(5.0)
    t += 5.0
    assert sim.step(_healthy_tick(t, prob=0.99, **tick_kwargs)) == FSMState.FAST_PATH_VERIFYING
    assert len(executor.actions) == 2


def test_simulated_action_failure_and_self_induced_breach() -> None:
    """HTTP 500/429 escalates to ESCALATED_MANUAL; slow /healthz > 10s triggers self-induced breach."""
    # Case A: HTTP 500 -> ESCALATED_MANUAL
    clock_a, fsm_a, exec_a, sim_a = _new_sim(
        outcome_resolver=lambda action: SimulatedOutcome(
            success=False, http_status=500, detail="proxy_500"
        )
    )
    clock_a.advance(5.0)
    assert sim_a.step(_healthy_tick(5.0, prob=0.98)) == FSMState.PRE_BREACH_WARNING
    clock_a.advance(5.0)
    state_a = sim_a.step(_healthy_tick(10.0, prob=0.98, bulk_rps=20.0))
    assert state_a == FSMState.ESCALATED_MANUAL
    assert len(exec_a.actions) == 1
    assert exec_a.actions[0].outcome.http_status == 500

    # Case B: HTTP 204 but restart healthz latency > 10s -> TRIGGERED(self_induced) -> INVESTIGATING
    clock_b, fsm_b, exec_b, sim_b = _new_sim(
        outcome_resolver=lambda action: SimulatedOutcome(
            success=True,
            http_status=204,
            restart_healthz_latency_sec=11.5,
            detail="restart_slow_healthz",
        )
    )
    clock_b.advance(5.0)
    assert sim_b.step(_healthy_tick(5.0, prob=0.98)) == FSMState.PRE_BREACH_WARNING
    clock_b.advance(5.0)
    state_b = sim_b.step(_healthy_tick(10.0, prob=0.98, pay_heap_slope=15.0))
    assert state_b == FSMState.INVESTIGATING
    assert fsm_b.self_induced_breach is True
    assert len(exec_b.actions) == 1


def test_repeated_heuristic_signals_during_verifying_do_not_duplicate_actions() -> None:
    """Once inside FAST_PATH_VERIFYING, repeated qualifying signals never trigger a second fast-path action."""
    clock, fsm, executor, sim = _new_sim()

    clock.advance(5.0)
    assert sim.step(_healthy_tick(5.0, prob=0.97)) == FSMState.PRE_BREACH_WARNING
    clock.advance(5.0)
    assert sim.step(_healthy_tick(10.0, prob=0.97, pay_heap_slope=16.0)) == FSMState.FAST_PATH_VERIFYING
    assert len(executor.actions) == 1

    # Repeated P1/P2/P3 signals while verifying do not dispatch additional restarts or throttles
    for idx in range(3, 7):
        clock.advance(5.0)
        state = sim.step(
            _healthy_tick(
                idx * 5.0,
                prob=0.99,
                bulk_rps=25.0,
                pay_heap_slope=20.0,
                q_slope=10.0,
            )
        )
        assert state == FSMState.FAST_PATH_VERIFYING

    assert len(executor.actions) == 1


def test_simultaneous_independent_incidents_and_parent_suppression() -> None:
    """Two independent stacks arbitrate independently, while a child hitting breach with active parent is suppressed."""
    clock_p, fsm_parent, exec_parent, sim_parent = _new_sim()
    clock_c, fsm_child, exec_child, sim_child = _new_sim()
    clock_o, fsm_ord, exec_ord, sim_ord = _new_sim()

    # Parent stack hits confirmed breach (>= 15s liveness refusal) -> TRIGGERED -> INVESTIGATING
    clock_p.advance(5.0)
    assert sim_parent.step(_healthy_tick(5.0, prob=0.20, verdict="BREACH", healthz_refusal_sec=16.0)) == FSMState.INVESTIGATING
    assert fsm_parent.incident_id is not None

    # Child stack hitting breach while upstream parent incident is active -> SUPPRESSED
    clock_c.advance(5.0)
    assert (
        sim_child.step(
            _healthy_tick(5.0, prob=0.98, pay_heap_slope=15.0, verdict="BREACH", healthz_refusal_sec=16.0),
            upstream_parent_incident_id=fsm_parent.incident_id,
        )
        == FSMState.SUPPRESSED
    )
    assert len(exec_child.actions) == 0

    # Concurrent independent order stack enters warning and executes Priority 3 cleanly
    clock_o.advance(5.0)
    assert sim_ord.step(_healthy_tick(5.0, prob=0.98)) == FSMState.PRE_BREACH_WARNING
    clock_o.advance(5.0)
    assert sim_ord.step(_healthy_tick(10.0, prob=0.98, q_slope=8.0)) == FSMState.FAST_PATH_VERIFYING
    assert len(exec_ord.actions) == 1
    assert exec_ord.actions[0].target_service == "order-service"
