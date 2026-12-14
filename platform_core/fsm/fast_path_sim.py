"""
AhjinFlow S9-A Phase 3: Deterministic Fast-Path Simulator (No Live Services / No Proxy Calls / No LLM).

Wires:
  - DualTrackFSM (injected monotonic clock)
  - Optional FrozenWarningPredictor (S8 LogisticRegression C=0.01, P_warn = 0.9584)
  - SimulatedActionExecutor (dry-run bounded executor recording decisions without side effects)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from platform_core.fsm.dual_track import (
    DualTrackFSM,
    FastPathAction,
    FSMEventRecord,
    FSMState,
    TickObservation,
    is_telemetry_valid_and_fresh,
)
from platform_core.fsm.s8_predictor import FrozenWarningPredictor


@dataclass(frozen=True)
class SimulatedOutcome:
    """Preconfigured deterministic outcome for simulated fast-path execution."""

    success: bool = True
    http_status: int = 204
    restart_healthz_latency_sec: Optional[float] = 1.5
    detail: str = "simulated_ok"
    nonce: Optional[str] = None


@dataclass(frozen=True)
class RecordedSimulatedAction:
    """Immutable audit record of a simulated fast-path action (no OS/HTTP side effects)."""

    seq: int
    incident_id: Optional[str]
    monotonic_sec: float
    t_rel_sec: float
    priority: int
    action: str
    target_service: str
    heuristic: str
    params: Dict[str, Any]
    outcome: SimulatedOutcome


class SimulatedActionExecutor:
    """Strict dry-run executor; never performs real restarts, throttles, or HTTP calls."""

    def __init__(
        self,
        outcome_resolver: Optional[Callable[[FastPathAction], SimulatedOutcome]] = None,
    ):
        self._resolver = outcome_resolver
        self.actions: List[RecordedSimulatedAction] = []

    def execute(
        self,
        action: FastPathAction,
        incident_id: Optional[str],
        monotonic_sec: float,
        t_rel_sec: float,
    ) -> SimulatedOutcome:
        if self._resolver is not None:
            outcome = self._resolver(action)
        elif action.action == "THROTTLE_ENDPOINT":
            outcome = SimulatedOutcome(success=True, http_status=200, restart_healthz_latency_sec=None, detail="simulated_throttle_ok")
        else:
            outcome = SimulatedOutcome(success=True, http_status=204, restart_healthz_latency_sec=1.5, detail="simulated_restart_ok")

        self.actions.append(
            RecordedSimulatedAction(
                seq=len(self.actions) + 1,
                incident_id=incident_id,
                monotonic_sec=monotonic_sec,
                t_rel_sec=t_rel_sec,
                priority=action.priority,
                action=action.action,
                target_service=action.target_service,
                heuristic=action.heuristic,
                params=dict(action.params),
                outcome=outcome,
            )
        )
        return outcome


@dataclass
class FastPathSimulator:
    """
    Phase 3 closed-loop simulator combining Frozen S8 predictor, DualTrackFSM, and SimulatedActionExecutor.
    Strictly enforces warning vs. action separation and fail-closed telemetry handling.
    """

    fsm: DualTrackFSM
    executor: SimulatedActionExecutor = field(default_factory=SimulatedActionExecutor)
    predictor: Optional[FrozenWarningPredictor] = None
    _prev_t_rel_sec: Optional[float] = None

    def step(
        self,
        tick: TickObservation,
        features: Optional[Mapping[str, Any]] = None,
        upstream_parent_incident_id: Optional[str] = None,
    ) -> FSMState:
        """
        Advances one deterministic step:
          - If `features` is provided and `predictor` is configured, computes `P(Failure)` via
            `safe_score_window(features)` (failing closed to `None` on invalid/missing features).
          - If `tick` is invalid or stale, fails closed without allowing predictor warning entry.
          - When FSM enters `FAST_PATH_EXECUTING`, invokes `SimulatedActionExecutor` once and feeds
            the simulated result immediately back to `fsm.on_fast_path_dispatch_result(...)`.
        """
        fresh_ok = is_telemetry_valid_and_fresh(tick, prev_t_rel_sec=self._prev_t_rel_sec)
        resolved_tick = tick
        if fresh_ok:
            self._prev_t_rel_sec = tick.t_rel_sec
            if features is not None and self.predictor is not None:
                prob = self.predictor.safe_score_window(features)
                resolved_tick = TickObservation(
                    t_rel_sec=tick.t_rel_sec,
                    p95_ms=tick.p95_ms,
                    defect_ratio_r=tick.defect_ratio_r,
                    goodput_g=tick.goodput_g,
                    verdict=tick.verdict,
                    model_prob=prob,
                    bulk_rps=tick.bulk_rps,
                    pay_heap_slope_mb_per_min=tick.pay_heap_slope_mb_per_min,
                    pay_rss_slope_60s_mean=tick.pay_rss_slope_60s_mean,
                    order_queue_slope_items_per_sec=tick.order_queue_slope_items_per_sec,
                    order_queue_wait_p95_ms=tick.order_queue_wait_p95_ms,
                    order_queue_wait_slope_ms_per_min=tick.order_queue_wait_slope_ms_per_min,
                    healthz_refusal_sec=tick.healthz_refusal_sec,
                    telemetry_age_sec=tick.telemetry_age_sec,
                )

        state = self.fsm.on_tick(resolved_tick, upstream_parent_incident_id=upstream_parent_incident_id)
        if state == FSMState.FAST_PATH_EXECUTING and self.fsm.active_fast_action is not None:
            act = self.fsm.active_fast_action
            if hasattr(self.executor, "execute_with_context"):
                outcome = self.executor.execute_with_context(
                    act,
                    fsm=self.fsm,
                    tick=resolved_tick,
                    features=features,
                )
            else:
                outcome = self.executor.execute(
                    act,
                    incident_id=self.fsm.incident_id,
                    monotonic_sec=float(self.fsm._now()),
                    t_rel_sec=tick.t_rel_sec,
                )
            state = self.fsm.on_fast_path_dispatch_result(
                success=outcome.success,
                http_status=outcome.http_status,
                restart_healthz_latency_sec=outcome.restart_healthz_latency_sec,
                nonce=outcome.nonce,
                detail=outcome.detail,
            )
        return state

    def format_transition_trace(self) -> List[str]:
        """Returns readable line-by-line transition trace for reporting & auditing."""
        return [
            f"t={e.t_rel_sec:6.1f}s ({e.from_state} -> {e.to_state}) "
            f"[{e.guard_reason}] action={e.action} target={e.target_service} "
            f"self_induced={e.self_induced_breach}"
            for e in self.fsm.events
        ]
