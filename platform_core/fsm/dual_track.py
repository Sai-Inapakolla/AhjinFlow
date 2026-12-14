"""
AhjinFlow S9-A: Dual-Track Autonomous Remediation FSM Core (TDS v1.6.6 §5, S9-A Spec).

Phase 1 Core Responsibilities:
  - Canonical 18-state machine with explicit Fast-Path and Slow-Path tracks
  - Injected monotonic clock for all deadlines, cooldowns, refractory, & CleanWindow checks
  - Pure deterministic transition guards (no live HTTP/ML inference inside Phase 1)
  - Structured immutable FSMEventRecord history and JSONL audit log persistence
"""

from __future__ import annotations

import json
import math
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional, Tuple


class FSMState(str, Enum):
    """Exact 18 canonical states defined in docs/S9A_DUAL_TRACK_FSM_SPEC.md §2."""

    NORMAL = "NORMAL"
    PRE_BREACH_WARNING = "PRE_BREACH_WARNING"
    FAST_PATH_EXECUTING = "FAST_PATH_EXECUTING"
    FAST_PATH_VERIFYING = "FAST_PATH_VERIFYING"
    PRE_BREACH_RESOLVED = "PRE_BREACH_RESOLVED"
    EXPIRED_NO_BREACH = "EXPIRED_NO_BREACH"
    TRIGGERED = "TRIGGERED"
    SUPPRESSED = "SUPPRESSED"
    INVESTIGATING = "INVESTIGATING"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTING_RECOVERY = "EXECUTING_RECOVERY"
    RECOVERY_FAILED = "RECOVERY_FAILED"
    VERIFYING = "VERIFYING"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"
    ESCALATED_MANUAL = "ESCALATED_MANUAL"


TERMINAL_HALT_STATES = frozenset({FSMState.CANCELLED, FSMState.ESCALATED_MANUAL})

# Calibrated TDS / S8 frozen constants
L_BASE_GATEWAY_MS = 115.56
M_REC = 1.150
CLEAN_P95_CEILING_MS = L_BASE_GATEWAY_MS * M_REC  # 132.894 ms
CLEAN_DEFECT_MAX = 0.005
CLEAN_GOODPUT_MIN = 0.90
STALE_P95_FLOOR_MS = 0.5 * L_BASE_GATEWAY_MS  # 57.78 ms
STALE_DEFECT_DELTA = 0.05

P_WARN_FROZEN = 0.9584
P_HYST_FROZEN = 0.5000

THETA_BULK_INGRESS_RPS = 15.0
THETA_BULK_RENEW_RPS = 10.0
THETA_MEM_SLOPE_MB_MIN = 10.0
THETA_QUEUE_SLOPE_ITEMS_SEC = 5.0

WARN_LATCH_SEC = 480.0
POST_EXPIRY_REFRACTORY_SEC = 480.0
PRE_BREACH_RESOLVED_COOLDOWN_SEC = 300.0
FAST_EXEC_BUDGET_SEC = 15.0
FAST_VERIFY_BUDGET_SEC = 100.0
FAST_RESTART_HEALTHZ_MAX_SEC = 10.0
SLOW_RCA_BUDGET_SEC = 90.0
SLOW_APPROVAL_BUDGET_SEC = 120.0
SLOW_EXEC_BUDGET_SEC = 30.0
SLOW_VERIFY_BUDGET_SEC = 90.0
SLOW_VERIFY_WARMUP_SEC = 15.0
REOPEN_WATCH_WINDOW_SEC = 600.0
MAX_FLAP_REOPENS = 2
REQUIRED_BREACH_STREAK = 12
LIVENESS_REFUSAL_SEC = 15.0
MAX_TELEMETRY_AGE_SEC = 30.0
CLEAN_WINDOW_TICKS = 6


@dataclass(frozen=True)
class TickObservation:
    """Single 10s watchdog + telemetry observation fed into DualTrackFSM.on_tick()."""

    t_rel_sec: float
    p95_ms: float
    defect_ratio_r: float
    goodput_g: float
    verdict: str  # "CLEAN" | "BREACH" | "NO_VERDICT"
    model_prob: Optional[float] = None
    bulk_rps: float = 0.0
    pay_heap_slope_mb_per_min: float = 0.0
    pay_rss_slope_60s_mean: float = 0.0
    order_queue_slope_items_per_sec: float = 0.0
    order_queue_wait_p95_ms: float = 0.0
    order_queue_wait_slope_ms_per_min: float = 0.0
    healthz_refusal_sec: float = 0.0
    telemetry_age_sec: float = 0.0


@dataclass(frozen=True)
class FastPathAction:
    """Deterministic allow-listed fast-path remediation action."""

    priority: int
    action: str           # "THROTTLE_ENDPOINT" | "RESTART_CONTAINER"
    target_service: str   # "gateway" | "payment-service" | "order-service"
    heuristic: str        # e.g. "bulk_ingress_surge", "memory_slope_breach", "queue_slope_breach"
    params: Dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class SPlanSnapshot:
    """Frozen 60s smoothed RCA recovery snapshot for TDS §5.3 Stale-Plan Guard."""

    plan_id: str
    state_snapshot_hash: str
    action: str
    target_service: str
    p95_snap_ms: float
    r_snap: float


@dataclass(frozen=True)
class FSMEventRecord:
    """Immutable audit record emitted on every state transition or renewal."""

    incident_id: Optional[str]
    run_id: str
    t_rel_sec: float
    monotonic_sec: float
    from_state: str
    to_state: str
    guard_reason: str
    p_failure: Optional[float] = None
    p95_60s_ms: Optional[float] = None
    r_60s: Optional[float] = None
    g_60s: Optional[float] = None
    rca_top_service: Optional[str] = None
    action: Optional[str] = None
    target_service: Optional[str] = None
    plan_id: Optional[str] = None
    state_snapshot_hash: Optional[str] = None
    nonce: Optional[str] = None
    http_status: Optional[int] = None
    self_induced_breach: bool = False
    flap_count: int = 0


def is_telemetry_valid_and_fresh(
    tick: TickObservation,
    prev_t_rel_sec: Optional[float] = None,
    max_age_sec: float = MAX_TELEMETRY_AGE_SEC,
) -> bool:
    """Checks finiteness, valid verdict, freshness, and forward t_rel_sec progression."""
    if tick.verdict not in ("CLEAN", "BREACH", "NO_VERDICT"):
        return False
    nums = (
        tick.t_rel_sec,
        tick.p95_ms,
        tick.defect_ratio_r,
        tick.goodput_g,
        tick.bulk_rps,
        tick.pay_heap_slope_mb_per_min,
        tick.pay_rss_slope_60s_mean,
        tick.order_queue_slope_items_per_sec,
        tick.order_queue_wait_p95_ms,
        tick.order_queue_wait_slope_ms_per_min,
        tick.healthz_refusal_sec,
        tick.telemetry_age_sec,
    )
    for val in nums:
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            return False
    if tick.telemetry_age_sec < 0.0 or tick.telemetry_age_sec > max_age_sec:
        return False
    if prev_t_rel_sec is not None and tick.t_rel_sec <= prev_t_rel_sec:
        return False
    return True


def select_fast_path_action(tick: TickObservation) -> Optional[FastPathAction]:
    """
    TDS §5.2 strict priority fast-path heuristic arbitration (Priority 1 -> 2 -> 3).
    Fails closed on invalid/stale telemetry; never authorizes actions from model_prob alone.
    """
    if not is_telemetry_valid_and_fresh(tick):
        return None
    if tick.bulk_rps > THETA_BULK_INGRESS_RPS:
        return FastPathAction(
            priority=1,
            action="THROTTLE_ENDPOINT",
            target_service="gateway",
            heuristic="bulk_ingress_surge",
            params={"client": "bulk_worker", "rps": 5.0, "ttl_sec": 900.0},
        )
    if (
        tick.pay_heap_slope_mb_per_min > THETA_MEM_SLOPE_MB_MIN
        or tick.pay_rss_slope_60s_mean > THETA_MEM_SLOPE_MB_MIN
    ):
        return FastPathAction(
            priority=2,
            action="RESTART_CONTAINER",
            target_service="payment-service",
            heuristic="memory_slope_breach",
        )
    positive_q_slope = (
        tick.order_queue_slope_items_per_sec > 0.0 or tick.order_queue_wait_slope_ms_per_min > 0.0
    )
    if tick.order_queue_slope_items_per_sec > THETA_QUEUE_SLOPE_ITEMS_SEC or (
        tick.order_queue_wait_p95_ms > 25.0 and positive_q_slope
    ):
        return FastPathAction(
            priority=3,
            action="RESTART_CONTAINER",
            target_service="order-service",
            heuristic="queue_slope_breach",
        )
    return None


def evaluate_stale_plan_guard(
    p95_now_ms: float,
    r_now: float,
    snap: SPlanSnapshot,
) -> bool:
    """
    TDS §5.3 Stale-Plan Guard: returns True iff conditions degraded sharply since S_plan capture.
    """
    p95_limit = max(0.25 * snap.p95_snap_ms, STALE_P95_FLOOR_MS)
    if (p95_now_ms - snap.p95_snap_ms) > p95_limit:
        return True
    if (r_now - snap.r_snap) > STALE_DEFECT_DELTA:
        return True
    return False


class CleanWindowTracker:
    """Tracks trailing 6 consecutive 10s ticks (60s) under TDS §3.4 CleanWindow criteria."""

    def __init__(self, required_ticks: int = CLEAN_WINDOW_TICKS):
        self.required_ticks = required_ticks
        self._window: Deque[TickObservation] = deque(maxlen=required_ticks)

    def reset(self) -> None:
        self._window.clear()

    def push(self, tick: TickObservation) -> None:
        self._window.append(tick)

    def window_means(self) -> Tuple[Optional[float], Optional[float], Optional[float]]:
        if not self._window:
            return (None, None, None)
        p95 = sum(t.p95_ms for t in self._window) / len(self._window)
        r_m = sum(t.defect_ratio_r for t in self._window) / len(self._window)
        g_m = sum(t.goodput_g for t in self._window) / len(self._window)
        return (round(p95, 3), round(r_m, 6), round(g_m, 4))

    def is_satisfied(self) -> bool:
        if len(self._window) < self.required_ticks:
            return False
        prev_t: Optional[float] = None
        for t in self._window:
            if t.verdict != "CLEAN":
                return False
            if prev_t is not None:
                dt = t.t_rel_sec - prev_t
                if dt < 9.5 or dt > 14.5:
                    return False
            prev_t = t.t_rel_sec
        if self.required_ticks >= 2:
            # 6 consecutive 10s CLEAN ticks span >= 50s between tick_1 and tick_6 endpoints (60s total window)
            if (self._window[-1].t_rel_sec - self._window[0].t_rel_sec) < float(self.required_ticks - 1) * 10.0 - 0.5:
                return False
        p95_60, r_60, g_60 = self.window_means()
        assert p95_60 is not None and r_60 is not None and g_60 is not None
        return (p95_60 <= CLEAN_P95_CEILING_MS) and (r_60 < CLEAN_DEFECT_MAX) and (g_60 >= CLEAN_GOODPUT_MIN)


class DualTrackFSM:
    """
    Deterministic 18-state Dual-Track Autonomous Remediation FSM.
    All temporal decisions use injected `monotonic_fn`.
    """

    def __init__(
        self,
        run_id: str = "sim_run_01",
        monotonic_fn: Callable[[], float] = time.monotonic,
        event_log_path: Optional[Path] = None,
    ):
        self.run_id = run_id
        self._now = monotonic_fn
        self.event_log_path = event_log_path
        if self.event_log_path is not None:
            self.event_log_path.parent.mkdir(parents=True, exist_ok=True)

        self.state: FSMState = FSMState.NORMAL
        self.incident_id: Optional[str] = None
        self.parent_incident_id: Optional[str] = None
        self.events: List[FSMEventRecord] = []

        # Watchdog streak state
        self.consecutive_breaches: int = 0
        self.no_verdict_streak: int = 0
        self.clean_tracker = CleanWindowTracker()
        self.verify_clean_tracker = CleanWindowTracker()

        # Timers & cooldowns (monotonic domain)
        self.state_entered_at: float = float(self._now())
        self.cooldown_until: float = -float("inf")
        self.resolved_at: Optional[float] = None
        self.healthz_restored_at: Optional[float] = None

        # Fast-path tracking
        self.active_fast_action: Optional[FastPathAction] = None
        self.fast_path_hyst_streak: int = 0
        self.fast_path_failed: bool = False
        self.self_induced_breach: bool = False
        self.throttle_active: bool = False
        self.throttle_renewals: int = 0

        # Slow-path tracking
        self.active_plan: Optional[SPlanSnapshot] = None
        self.rca_top_service: Optional[str] = None
        self.flap_count: int = 0
        self.last_t_rel_sec: float = 0.0
        self._has_seen_valid_tick: bool = False

    def _emit(
        self,
        from_state: FSMState,
        to_state: FSMState,
        reason: str,
        t_rel_sec: Optional[float] = None,
        p_failure: Optional[float] = None,
        action: Optional[str] = None,
        target_service: Optional[str] = None,
        plan_id: Optional[str] = None,
        state_snapshot_hash: Optional[str] = None,
        nonce: Optional[str] = None,
        http_status: Optional[int] = None,
    ) -> FSMEventRecord:
        now = float(self._now())
        p95_60, r_60, g_60 = self.clean_tracker.window_means()
        rec = FSMEventRecord(
            incident_id=self.incident_id,
            run_id=self.run_id,
            t_rel_sec=self.last_t_rel_sec if t_rel_sec is None else t_rel_sec,
            monotonic_sec=round(now, 4),
            from_state=from_state.value,
            to_state=to_state.value,
            guard_reason=reason,
            p_failure=p_failure,
            p95_60s_ms=p95_60,
            r_60s=r_60,
            g_60s=g_60,
            rca_top_service=self.rca_top_service,
            action=action or (self.active_fast_action.action if self.active_fast_action else (self.active_plan.action if self.active_plan else None)),
            target_service=target_service or (self.active_fast_action.target_service if self.active_fast_action else (self.active_plan.target_service if self.active_plan else None)),
            plan_id=plan_id or (self.active_plan.plan_id if self.active_plan else None),
            state_snapshot_hash=state_snapshot_hash or (self.active_plan.state_snapshot_hash if self.active_plan else None),
            nonce=nonce,
            http_status=http_status,
            self_induced_breach=self.self_induced_breach,
            flap_count=self.flap_count,
        )
        self.events.append(rec)
        if self.event_log_path is not None:
            with open(self.event_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(asdict(rec)) + "\n")
        return rec

    def _transition(
        self,
        target: FSMState,
        reason: str,
        t_rel_sec: Optional[float] = None,
        **kwargs,
    ) -> None:
        prev = self.state
        self.state = target
        self.state_entered_at = float(self._now())
        self._emit(prev, target, reason, t_rel_sec=t_rel_sec, **kwargs)

    def _update_watchdog(self, tick: TickObservation) -> Tuple[bool, Optional[str]]:
        self.clean_tracker.push(tick)
        if tick.healthz_refusal_sec >= LIVENESS_REFUSAL_SEC:
            self.consecutive_breaches = max(self.consecutive_breaches, REQUIRED_BREACH_STREAK)
            return (True, f"liveness_refusal_ge_{LIVENESS_REFUSAL_SEC}s")

        if tick.verdict == "NO_VERDICT":
            self.no_verdict_streak += 1
            if self.no_verdict_streak >= 3:
                self.consecutive_breaches = 0
        elif tick.verdict == "BREACH":
            self.no_verdict_streak = 0
            self.consecutive_breaches += 1
            if self.consecutive_breaches >= REQUIRED_BREACH_STREAK:
                return (True, "watchdog_12_tick_breach")
        else:  # CLEAN
            self.no_verdict_streak = 0
            self.consecutive_breaches = 0
        return (False, None)

    def _enter_triggered(
        self,
        reason: str,
        tick: TickObservation,
        parent_incident_id: Optional[str] = None,
    ) -> None:
        if self.incident_id is None:
            self.incident_id = f"inc_{uuid.uuid4().hex[:8]}"
        self._transition(FSMState.TRIGGERED, reason, t_rel_sec=tick.t_rel_sec, p_failure=tick.model_prob)
        if parent_incident_id is not None:
            self.parent_incident_id = parent_incident_id
            self._transition(FSMState.SUPPRESSED, "upstream_parent_active", t_rel_sec=tick.t_rel_sec)
        else:
            self.parent_incident_id = None
            self._transition(FSMState.INVESTIGATING, "root_fault_rca_start", t_rel_sec=tick.t_rel_sec)

    def on_tick(
        self,
        tick: TickObservation,
        upstream_parent_incident_id: Optional[str] = None,
    ) -> FSMState:
        """
        Advances the FSM on each 10s telemetry/watchdog tick + current monotonic clock.
        """
        now = float(self._now())
        prev_t = self.last_t_rel_sec if self._has_seen_valid_tick else None
        if not is_telemetry_valid_and_fresh(tick, prev_t_rel_sec=prev_t):
            # Fail closed on invalid/stale/out-of-order telemetry (check stage timeouts only; never warn, act, or resolve)
            if self.state == FSMState.PRE_BREACH_WARNING and (now - self.state_entered_at) >= WARN_LATCH_SEC:
                self._transition(FSMState.EXPIRED_NO_BREACH, "480s_warning_window_expired_under_stale_telemetry")
                self.cooldown_until = now + POST_EXPIRY_REFRACTORY_SEC
                self.incident_id = None
                self._transition(FSMState.NORMAL, f"post_expiry_refractory_{int(POST_EXPIRY_REFRACTORY_SEC)}s")
            elif self.state == FSMState.FAST_PATH_EXECUTING and (now - self.state_entered_at) > FAST_EXEC_BUDGET_SEC:
                self._transition(FSMState.ESCALATED_MANUAL, "fast_path_exec_15s_timeout")
            elif self.state == FSMState.FAST_PATH_VERIFYING and (now - self.state_entered_at) > FAST_VERIFY_BUDGET_SEC:
                self.fast_path_failed = True
                if self.active_fast_action and self.active_fast_action.action == "RESTART_CONTAINER":
                    self.self_induced_breach = True
                self._enter_triggered("fast_path_verifying_100s_timeout", TickObservation(self.last_t_rel_sec, 3000.0, 1.0, 0.0, "NO_VERDICT"), parent_incident_id=upstream_parent_incident_id)
            elif self.state == FSMState.INVESTIGATING and (now - self.state_entered_at) > SLOW_RCA_BUDGET_SEC:
                self._transition(FSMState.TIMED_OUT, "rca_90s_timeout_under_missing_telemetry")
                self._transition(FSMState.ESCALATED_MANUAL, "rca_timed_out_escalation")
            elif self.state == FSMState.AWAITING_APPROVAL and (now - self.state_entered_at) > SLOW_APPROVAL_BUDGET_SEC:
                self._transition(FSMState.ESCALATED_MANUAL, "approval_120s_timeout_under_missing_telemetry")
            elif self.state == FSMState.EXECUTING_RECOVERY and (now - self.state_entered_at) > SLOW_EXEC_BUDGET_SEC:
                self._transition(FSMState.RECOVERY_FAILED, "recovery_exec_30s_timeout_under_missing_telemetry")
                self._transition(FSMState.ESCALATED_MANUAL, "recovery_failed_escalation")
            elif self.state == FSMState.VERIFYING and (now - self.state_entered_at) > SLOW_VERIFY_BUDGET_SEC:
                self._transition(FSMState.ESCALATED_MANUAL, "verifying_90s_timeout_under_missing_telemetry")
            return self.state

        self._has_seen_valid_tick = True
        self.last_t_rel_sec = tick.t_rel_sec
        breach_confirmed, breach_reason = self._update_watchdog(tick)

        # TDS §5.2: Renew active bulk_worker throttle on non-terminal states
        if (
            self.throttle_active
            and self.state not in TERMINAL_HALT_STATES
            and tick.bulk_rps > THETA_BULK_RENEW_RPS
        ):
            self.throttle_renewals += 1
            self._emit(
                self.state,
                self.state,
                "bulk_throttle_renewed_ttl_900s",
                t_rel_sec=tick.t_rel_sec,
                action="THROTTLE_ENDPOINT",
                target_service="gateway",
                http_status=200,
            )

        # Reject invalid negative/NaN model_prob cleanly (fail closed on prediction side)
        p_val = tick.model_prob
        p_valid = (
            p_val is not None
            and isinstance(p_val, (int, float))
            and not isinstance(p_val, bool)
            and math.isfinite(float(p_val))
        )
        p_float = float(p_val) if (p_valid and p_val is not None) else None

        if self.state == FSMState.NORMAL:
            if breach_confirmed and breach_reason is not None:
                self._enter_triggered(breach_reason, tick, parent_incident_id=upstream_parent_incident_id)
                return self.state

            if p_float is not None and p_float >= P_WARN_FROZEN and now >= self.cooldown_until:
                self.incident_id = f"inc_{uuid.uuid4().hex[:8]}"
                self.active_fast_action = None
                self.fast_path_hyst_streak = 0
                self.fast_path_failed = False
                self.self_induced_breach = False
                self._transition(
                    FSMState.PRE_BREACH_WARNING,
                    f"model_prob_ge_{P_WARN_FROZEN}",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
            return self.state

        if self.state == FSMState.PRE_BREACH_WARNING:
            if breach_confirmed and breach_reason is not None:
                self._enter_triggered(breach_reason, tick, parent_incident_id=upstream_parent_incident_id)
                return self.state

            # Must remain latched through full 480s regardless of P drops unless action or expiry fires
            heuristic_action = select_fast_path_action(tick)
            if heuristic_action is not None:
                self.active_fast_action = heuristic_action
                self._transition(
                    FSMState.FAST_PATH_EXECUTING,
                    f"heuristic_p{heuristic_action.priority}_{heuristic_action.heuristic}",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
                return self.state

            if (now - self.state_entered_at) >= WARN_LATCH_SEC:
                self._transition(
                    FSMState.EXPIRED_NO_BREACH,
                    "480s_warning_window_expired",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
                self.cooldown_until = now + POST_EXPIRY_REFRACTORY_SEC
                self.incident_id = None
                self._transition(
                    FSMState.NORMAL,
                    f"post_expiry_refractory_{int(POST_EXPIRY_REFRACTORY_SEC)}s",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
            return self.state

        if self.state == FSMState.FAST_PATH_EXECUTING:
            if (now - self.state_entered_at) > FAST_EXEC_BUDGET_SEC:
                self._transition(
                    FSMState.ESCALATED_MANUAL,
                    "fast_path_exec_15s_timeout",
                    t_rel_sec=tick.t_rel_sec,
                )
            return self.state

        if self.state == FSMState.FAST_PATH_VERIFYING:
            if breach_confirmed and breach_reason is not None:
                self.fast_path_failed = True
                if self.active_fast_action and self.active_fast_action.action == "RESTART_CONTAINER":
                    self.self_induced_breach = True
                self._enter_triggered(f"fast_path_failed:{breach_reason}", tick, parent_incident_id=upstream_parent_incident_id)
                return self.state

            if (now - self.state_entered_at) > FAST_VERIFY_BUDGET_SEC:
                self.fast_path_failed = True
                if self.active_fast_action and self.active_fast_action.action == "RESTART_CONTAINER":
                    self.self_induced_breach = True
                self._enter_triggered("fast_path_verifying_100s_timeout", tick, parent_incident_id=upstream_parent_incident_id)
                return self.state

            if p_float is not None and p_float < P_HYST_FROZEN and tick.verdict == "CLEAN":
                self.fast_path_hyst_streak += 1
            else:
                self.fast_path_hyst_streak = 0

            if (
                self.fast_path_hyst_streak >= CLEAN_WINDOW_TICKS
                and self.clean_tracker.is_satisfied()
            ):
                self._transition(
                    FSMState.PRE_BREACH_RESOLVED,
                    "hyst_6_ticks_and_clean_window",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
                self.cooldown_until = now + PRE_BREACH_RESOLVED_COOLDOWN_SEC
                self.incident_id = None
                self.active_fast_action = None
                self._transition(
                    FSMState.NORMAL,
                    f"pre_breach_resolved_cooldown_{int(PRE_BREACH_RESOLVED_COOLDOWN_SEC)}s",
                    t_rel_sec=tick.t_rel_sec,
                    p_failure=p_float,
                )
            return self.state

        if self.state == FSMState.INVESTIGATING:
            if self.clean_tracker.is_satisfied():
                self._transition(FSMState.CANCELLED, "clean_window_during_rca", t_rel_sec=tick.t_rel_sec)
                return self.state
            if (now - self.state_entered_at) > SLOW_RCA_BUDGET_SEC:
                self._transition(FSMState.TIMED_OUT, "rca_90s_timeout", t_rel_sec=tick.t_rel_sec)
                self._transition(FSMState.ESCALATED_MANUAL, "rca_timed_out_escalation", t_rel_sec=tick.t_rel_sec)
            return self.state

        if self.state == FSMState.AWAITING_APPROVAL:
            if (now - self.state_entered_at) > SLOW_APPROVAL_BUDGET_SEC:
                self._transition(FSMState.ESCALATED_MANUAL, "approval_120s_timeout", t_rel_sec=tick.t_rel_sec)
            return self.state

        if self.state == FSMState.EXECUTING_RECOVERY:
            if (now - self.state_entered_at) > SLOW_EXEC_BUDGET_SEC:
                self._transition(FSMState.RECOVERY_FAILED, "recovery_exec_30s_timeout", t_rel_sec=tick.t_rel_sec)
                self._transition(FSMState.ESCALATED_MANUAL, "recovery_failed_escalation", t_rel_sec=tick.t_rel_sec)
            return self.state

        if self.state == FSMState.VERIFYING:
            if (now - self.state_entered_at) > SLOW_VERIFY_BUDGET_SEC:
                self._transition(FSMState.ESCALATED_MANUAL, "verifying_90s_timeout", t_rel_sec=tick.t_rel_sec)
                return self.state

            # Warmup grace >= 15s post-/healthz restore before accumulating CleanWindow ticks
            warmup_anchor = self.healthz_restored_at if self.healthz_restored_at is not None else self.state_entered_at
            if now >= (warmup_anchor + SLOW_VERIFY_WARMUP_SEC):
                self.verify_clean_tracker.push(tick)
                if self.verify_clean_tracker.is_satisfied():
                    self.resolved_at = now
                    self._transition(
                        FSMState.RESOLVED,
                        "warmup_15s_and_clean_window_60s_ok",
                        t_rel_sec=tick.t_rel_sec,
                    )
            return self.state

        if self.state == FSMState.RESOLVED:
            if breach_confirmed and breach_reason is not None:
                if self.resolved_at is not None and (now - self.resolved_at) <= REOPEN_WATCH_WINDOW_SEC:
                    self.flap_count += 1
                    self._transition(FSMState.REOPENED, f"breach_recurred_within_600s:{breach_reason}", t_rel_sec=tick.t_rel_sec)
                    if self.flap_count <= MAX_FLAP_REOPENS:
                        self.active_plan = None
                        self._transition(FSMState.INVESTIGATING, f"reopen_flap_{self.flap_count}_le_2", t_rel_sec=tick.t_rel_sec)
                    else:
                        self._transition(FSMState.ESCALATED_MANUAL, f"anti_flap_exceeded_{self.flap_count}_gt_2", t_rel_sec=tick.t_rel_sec)
                else:
                    # Outside 600s reopen watch window -> new independent incident
                    self.flap_count = 0
                    self.incident_id = None
                    self._enter_triggered(f"new_incident_post_600s:{breach_reason}", tick, parent_incident_id=upstream_parent_incident_id)
            return self.state

        return self.state

    # ---- Explicit Phase 1 External / Event Callbacks ----

    def on_fast_path_dispatch_result(
        self,
        success: bool,
        http_status: int,
        restart_healthz_latency_sec: Optional[float] = None,
        nonce: Optional[str] = None,
        detail: str = "",
    ) -> FSMState:
        """Handles proxy/gateway result while in FAST_PATH_EXECUTING."""
        if self.state != FSMState.FAST_PATH_EXECUTING:
            raise RuntimeError(f"Expected FAST_PATH_EXECUTING, got {self.state}")
        now = float(self._now())
        if (now - self.state_entered_at) > FAST_EXEC_BUDGET_SEC:
            self._transition(FSMState.ESCALATED_MANUAL, "fast_path_exec_15s_timeout", http_status=http_status, nonce=nonce)
            return self.state

        if not success or http_status not in (200, 204):
            self._transition(
                FSMState.ESCALATED_MANUAL,
                f"fast_path_dispatch_failed_{http_status}:{detail}",
                http_status=http_status,
                nonce=nonce,
            )
            return self.state

        if self.active_fast_action and self.active_fast_action.action == "THROTTLE_ENDPOINT":
            self.throttle_active = True

        self._transition(FSMState.FAST_PATH_VERIFYING, "fast_path_dispatch_ok", http_status=http_status, nonce=nonce)

        # TDS §3.3 / §5.2: Fast-path restart must restore /healthz <= 10.0s else Self-Induced Availability Breach
        if (
            self.active_fast_action
            and self.active_fast_action.action == "RESTART_CONTAINER"
            and restart_healthz_latency_sec is not None
            and restart_healthz_latency_sec > FAST_RESTART_HEALTHZ_MAX_SEC
        ):
            self.fast_path_failed = True
            self.self_induced_breach = True
            self._transition(
                FSMState.TRIGGERED,
                f"self_induced_healthz_{restart_healthz_latency_sec:.2f}s_gt_10s",
                http_status=http_status,
            )
            self._transition(FSMState.INVESTIGATING, "self_induced_rca_start")
        return self.state

    def on_parent_terminal(self, still_breaching: bool) -> FSMState:
        """Handles un-suppress / cancel transition when parent incident reaches terminal state."""
        if self.state != FSMState.SUPPRESSED:
            raise RuntimeError(f"Expected SUPPRESSED, got {self.state}")
        if still_breaching or not self.clean_tracker.is_satisfied():
            self.parent_incident_id = None
            self._transition(FSMState.INVESTIGATING, "parent_terminal_child_still_breaching")
        else:
            self._transition(FSMState.CANCELLED, "parent_terminal_child_clean_window")
        return self.state

    def on_rca_plan_ready(
        self,
        rca_top_service: str,
        plan: SPlanSnapshot,
    ) -> FSMState:
        """Transitions INVESTIGATING -> AWAITING_APPROVAL when RCA plan is validated within 90s."""
        if self.state != FSMState.INVESTIGATING:
            raise RuntimeError(f"Expected INVESTIGATING, got {self.state}")
        now = float(self._now())
        if (now - self.state_entered_at) > SLOW_RCA_BUDGET_SEC:
            self._transition(FSMState.TIMED_OUT, "rca_90s_timeout")
            self._transition(FSMState.ESCALATED_MANUAL, "rca_timed_out_escalation")
            return self.state

        self.rca_top_service = rca_top_service
        self.active_plan = plan
        self._transition(FSMState.AWAITING_APPROVAL, "rca_plan_validated")
        return self.state

    def on_approval_decision(
        self,
        approved: bool,
        signature_valid: bool,
        p95_now_ms: float,
        r_now: float,
        nonce: Optional[str] = None,
        reason: str = "",
    ) -> FSMState:
        """Handles operator signature arrival + TDS §5.3 Stale-Plan Guard in AWAITING_APPROVAL."""
        if self.state != FSMState.AWAITING_APPROVAL:
            raise RuntimeError(f"Expected AWAITING_APPROVAL, got {self.state}")
        now = float(self._now())
        if (now - self.state_entered_at) > SLOW_APPROVAL_BUDGET_SEC:
            self._transition(FSMState.ESCALATED_MANUAL, "approval_120s_timeout", nonce=nonce)
            return self.state
        if not approved or not signature_valid:
            self._transition(FSMState.ESCALATED_MANUAL, f"AUTH_FAILED:{reason}", nonce=nonce)
            return self.state
        assert self.active_plan is not None
        if evaluate_stale_plan_guard(p95_now_ms, r_now, self.active_plan):
            self._transition(FSMState.ESCALATED_MANUAL, "STALE_PLAN", nonce=nonce)
            return self.state

        self._transition(FSMState.EXECUTING_RECOVERY, "signed_approval_and_fresh_plan_ok", nonce=nonce)
        return self.state

    def on_recovery_dispatch_result(
        self,
        success: bool,
        http_status: int,
        nonce: Optional[str] = None,
        detail: str = "",
    ) -> FSMState:
        """Handles proxy/gateway slow-path dispatch completion in EXECUTING_RECOVERY."""
        if self.state != FSMState.EXECUTING_RECOVERY:
            raise RuntimeError(f"Expected EXECUTING_RECOVERY, got {self.state}")
        now = float(self._now())
        if (now - self.state_entered_at) > SLOW_EXEC_BUDGET_SEC:
            self._transition(FSMState.RECOVERY_FAILED, "recovery_exec_30s_timeout", http_status=http_status, nonce=nonce)
            self._transition(FSMState.ESCALATED_MANUAL, "recovery_failed_escalation", http_status=http_status, nonce=nonce)
            return self.state
        if not success or http_status not in (200, 204):
            self._transition(FSMState.RECOVERY_FAILED, f"proxy_error_{http_status}:{detail}", http_status=http_status, nonce=nonce)
            self._transition(FSMState.ESCALATED_MANUAL, "recovery_failed_escalation", http_status=http_status, nonce=nonce)
            return self.state

        if self.active_plan and self.active_plan.action == "THROTTLE_ENDPOINT":
            self.throttle_active = True

        self.verify_clean_tracker.reset()
        self.healthz_restored_at = now
        self._transition(FSMState.VERIFYING, "recovery_dispatched_ok", http_status=http_status, nonce=nonce)
        return self.state

    def mark_healthz_restored(self) -> None:
        """Updates post-restart /healthz restoration timestamp used for 15s VERIFYING warmup."""
        if self.state == FSMState.VERIFYING:
            self.healthz_restored_at = float(self._now())
            self.verify_clean_tracker.reset()
