"""
AhjinFlow S9-A Phase 6 — Stage B: Shadow-Mode Decision Engine (Strict Zero-Execution Boundary).

Observes validated S7 telemetry (recorded Linux runs, Windows pilot runs, or live read-only
S7StackHarness streams) and records:
  - Per-tick 39 features, Frozen S8 probabilities, and OS execution_mode / prediction_domain_status
  - Watchdog verdicts, FSM state_before / state_after, deterministic heuristics, and RCA rankings
  - Hypothetical `would_be_action` decisions (explicitly flagged authorized=False, executed=False)
  - Fail-closed rejections & suppression counts

NEVER executes container restarts, gateway throttles, fault injections, ticket submissions,
or AuditLedger writes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import httpx
import numpy as np

from orchestrator.s7_dataset import (
    FEATURE_COLUMNS,
    SCRAPE_INTERVAL_SEC,
    TICK_DURATION_SEC,
    S7StackHarness,
)
from platform_core.fsm.dual_track import (
    DualTrackFSM,
    FastPathAction,
    FSMState,
    P_WARN_FROZEN,
    TickObservation,
    is_telemetry_valid_and_fresh,
    select_fast_path_action,
)
from platform_core.fsm.s7_telemetry_adapter import (
    S7TelemetryAdapter,
    detect_harness_execution_mode,
)
from platform_core.fsm.s8_predictor import (
    FrozenServiceLocalizer,
    FrozenWarningPredictor,
)


PREDICTION_DOMAIN_LINUX = "in_training_domain"
PREDICTION_DOMAIN_WINDOWS = "out_of_training_domain_observation"


def classify_prediction_domain(execution_mode: str) -> str:
    if execution_mode == "linux_docker_container":
        return PREDICTION_DOMAIN_LINUX
    return PREDICTION_DOMAIN_WINDOWS


@dataclass(frozen=True)
class ShadowDecisionRecord:
    """Single immutable per-tick shadow observation record (no execution / no ledger write)."""

    run_id: str
    scenario: str
    execution_mode: str
    prediction_domain_status: str
    tick_index: int
    t_rel_sec: float
    telemetry_age_sec: Optional[float]
    features_39: Optional[Dict[str, float]]
    model_prob: Optional[float]
    watchdog_verdict: str
    fsm_state_before: str
    fsm_state_after: str
    selected_heuristic: Optional[str]
    selected_priority: Optional[int]
    guard_reason: str
    would_be_action: Optional[str]
    would_be_target: Optional[str]
    would_be_rca_service: Optional[str]
    decision_status: str
    suppressed: bool
    fail_closed_rejected: bool
    rejection_reason: Optional[str]
    authorized: bool = False
    executed: bool = False


class _StepClock:
    """Deterministic step-synchronized monotonic clock for non-mutating replay."""

    def __init__(self, initial: float = 0.0) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def set(self, val: float) -> None:
        if val >= self.now:
            self.now = float(val)


class ShadowModeRunner:
    """
    Runs DualTrackFSM + Frozen S8 Predictor + Frozen RCA Localizer strictly in shadow mode.
    Hypothetical actions are logged clearly as `authorized=False, executed=False` and NEVER
    dispatched to services, gateway, proxy, or AuditLedger.
    """

    def __init__(
        self,
        *,
        predictor: FrozenWarningPredictor,
        localizer: Optional[FrozenServiceLocalizer] = None,
        run_id: str = "shadow_run",
        scenario: str = "clean",
        execution_mode: str = "linux_docker_container",
        feature_window_sec: float = 600.0,
    ):
        self.predictor = predictor
        self.localizer = localizer
        self.run_id = run_id
        self.scenario = scenario
        self.execution_mode = execution_mode
        self.domain_status = classify_prediction_domain(execution_mode)
        self.adapter = S7TelemetryAdapter(predictor=predictor, feature_window_sec=feature_window_sec)
        self._clock = _StepClock(0.0)
        self.fsm = DualTrackFSM(run_id=run_id, monotonic_fn=self._clock, event_log_path=None)
        self.records: List[ShadowDecisionRecord] = []
        self._prev_t_rel: Optional[float] = None
        self._recent_features: List[Dict[str, float]] = []
        self._recorded_fast_incidents: set = set()
        self._recorded_slow_incidents: set = set()

        # Hard Stage B counters (explicitly verifiable as zero)
        self.proxy_dispatches_attempted: int = 0
        self.service_mutations_attempted: int = 0
        self.ledger_writes_attempted: int = 0

    def observe_raw_tick(
        self,
        ticks_so_far: Sequence[Mapping[str, Any]],
        scrapes_so_far: Sequence[Mapping[str, Any]],
        *,
        tick_index: Optional[int] = None,
        upstream_parent_incident_id: Optional[str] = None,
        model_prob_override: Optional[float] = None,
    ) -> ShadowDecisionRecord:
        """Evaluates one incoming telemetry tick in strict shadow mode without executing actions."""
        idx = tick_index if tick_index is not None else len(self.records)
        if not ticks_so_far:
            return self._record_fail_closed(
                idx=idx,
                t_rel=self._prev_t_rel or 0.0,
                age=None,
                verdict="INVALID",
                reason="empty_tick_stream",
            )

        raw_last = ticks_so_far[-1]
        raw_t = raw_last.get("t_rel_sec")
        t_val = float(raw_t) if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool) and math.isfinite(float(raw_t)) else (self._prev_t_rel or 0.0)
        raw_age = raw_last.get("telemetry_age_sec", 0.0)
        age_val = float(raw_age) if isinstance(raw_age, (int, float)) and not isinstance(raw_age, bool) and math.isfinite(float(raw_age)) else None
        verdict_val = str(raw_last.get("verdict", "INVALID"))

        scored = self.adapter.score_latest(
            ticks_so_far,
            scrapes_so_far,
            prev_t_rel_sec=self._prev_t_rel,
        )
        if scored is None:
            return self._record_fail_closed(
                idx=idx,
                t_rel=t_val,
                age=age_val,
                verdict=verdict_val,
                reason="telemetry_schema_stale_or_non_monotonic",
            )

        obs, feats_39, prob = scored
        if model_prob_override is not None:
            obs = TickObservation(
                t_rel_sec=obs.t_rel_sec,
                p95_ms=obs.p95_ms,
                defect_ratio_r=obs.defect_ratio_r,
                goodput_g=obs.goodput_g,
                verdict=obs.verdict,
                model_prob=float(model_prob_override),
                bulk_rps=obs.bulk_rps,
                pay_heap_slope_mb_per_min=obs.pay_heap_slope_mb_per_min,
                pay_rss_slope_60s_mean=obs.pay_rss_slope_60s_mean,
                order_queue_slope_items_per_sec=obs.order_queue_slope_items_per_sec,
                order_queue_wait_p95_ms=obs.order_queue_wait_p95_ms,
                order_queue_wait_slope_ms_per_min=obs.order_queue_wait_slope_ms_per_min,
                healthz_refusal_sec=obs.healthz_refusal_sec,
                telemetry_age_sec=obs.telemetry_age_sec,
            )
            prob = float(model_prob_override)

        return self.observe_observation(
            obs,
            features_39=feats_39,
            model_prob=prob,
            tick_index=idx,
            upstream_parent_incident_id=upstream_parent_incident_id,
        )

    def observe_observation(
        self,
        obs: TickObservation,
        *,
        features_39: Optional[Dict[str, float]] = None,
        model_prob: Optional[float] = None,
        tick_index: Optional[int] = None,
        upstream_parent_incident_id: Optional[str] = None,
    ) -> ShadowDecisionRecord:
        """Evaluates an already-constructed TickObservation strictly in shadow mode."""
        idx = tick_index if tick_index is not None else len(self.records)
        if not is_telemetry_valid_and_fresh(obs, prev_t_rel_sec=self._prev_t_rel):
            return self._record_fail_closed(
                idx=idx,
                t_rel=obs.t_rel_sec if math.isfinite(obs.t_rel_sec) else (self._prev_t_rel or 0.0),
                age=obs.telemetry_age_sec if math.isfinite(obs.telemetry_age_sec) else None,
                verdict=str(obs.verdict),
                reason="invalid_stale_or_out_of_order_tick",
            )

        self._prev_t_rel = obs.t_rel_sec
        self._clock.set(obs.t_rel_sec)
        if features_39 is not None:
            self._recent_features.append(features_39)
            if len(self._recent_features) > 6:
                self._recent_features = self._recent_features[-6:]

        raw_heuristic = select_fast_path_action(obs)
        state_before = self.fsm.state
        prev_ev_len = len(self.fsm.events)
        state_after = self.fsm.on_tick(obs, upstream_parent_incident_id=upstream_parent_incident_id)
        new_events = self.fsm.events[prev_ev_len:]
        guard_reason = new_events[-1].guard_reason if new_events else "no_transition"

        suppressed = (
            state_after == FSMState.SUPPRESSED
            or (
                raw_heuristic is not None
                and state_after == FSMState.NORMAL
                and state_before == FSMState.NORMAL
            )
            or (
                raw_heuristic is not None
                and state_after in (FSMState.ESCALATED_MANUAL, FSMState.FAST_PATH_EXECUTING)
                and state_before == FSMState.FAST_PATH_EXECUTING
            )
        )

        would_be_action: Optional[str] = None
        would_be_target: Optional[str] = None
        would_be_rca: Optional[str] = None
        sel_heur: Optional[str] = raw_heuristic.heuristic if raw_heuristic else None
        sel_prio: Optional[int] = raw_heuristic.priority if raw_heuristic else None
        decision_status = "OBSERVATION_ONLY"

        inc_key = self.fsm.incident_id or f"anon_{idx}"
        if state_after == FSMState.SUPPRESSED:
            decision_status = "SUPPRESSED_UPSTREAM_PARENT"
            suppressed = True
        elif state_after == FSMState.FAST_PATH_EXECUTING and self.fsm.active_fast_action is not None:
            act = self.fsm.active_fast_action
            sel_heur = act.heuristic
            sel_prio = act.priority
            if inc_key not in self._recorded_fast_incidents:
                self._recorded_fast_incidents.add(inc_key)
                would_be_action = act.action
                would_be_target = act.target_service
                decision_status = "WOULD_BE_FAST_PATH_SHADOW_ONLY"
            else:
                decision_status = "SHADOW_FAST_PATH_PENDING_NO_DUPLICATE"
                suppressed = True
        elif state_after == FSMState.INVESTIGATING:
            if inc_key not in self._recorded_slow_incidents and self.localizer is not None and self._recent_features:
                self._recorded_slow_incidents.add(inc_key)
                ranked = self.localizer.rank_services(self._recent_features)
                would_be_rca = ranked[0][0] if ranked else None
                would_be_action = (
                    "THROTTLE_ENDPOINT" if would_be_rca == "gateway" else "RESTART_CONTAINER"
                )
                would_be_target = would_be_rca
                decision_status = "WOULD_BE_SLOW_PATH_RCA_SHADOW_ONLY"
            else:
                decision_status = "SHADOW_INVESTIGATING_NO_EXEC"
        elif state_after == FSMState.PRE_BREACH_WARNING:
            decision_status = "WARNING_ONLY_NO_ACTION"
        elif raw_heuristic is not None and state_after == FSMState.NORMAL:
            decision_status = "HEURISTIC_NO_ML_AUTH_OR_COOLDOWN"
            suppressed = True
        elif new_events:
            decision_status = f"FSM_TRANSITION_{state_after.value}"

        rec = ShadowDecisionRecord(
            run_id=self.run_id,
            scenario=self.scenario,
            execution_mode=self.execution_mode,
            prediction_domain_status=self.domain_status,
            tick_index=idx,
            t_rel_sec=obs.t_rel_sec,
            telemetry_age_sec=obs.telemetry_age_sec,
            features_39=dict(features_39) if features_39 is not None else None,
            model_prob=model_prob if model_prob is not None else obs.model_prob,
            watchdog_verdict=obs.verdict,
            fsm_state_before=state_before.value,
            fsm_state_after=state_after.value,
            selected_heuristic=sel_heur,
            selected_priority=sel_prio,
            guard_reason=guard_reason,
            would_be_action=would_be_action,
            would_be_target=would_be_target,
            would_be_rca_service=would_be_rca,
            decision_status=decision_status,
            suppressed=suppressed,
            fail_closed_rejected=False,
            rejection_reason=None,
            authorized=False,
            executed=False,
        )
        self.records.append(rec)
        return rec

    def _record_fail_closed(
        self,
        *,
        idx: int,
        t_rel: float,
        age: Optional[float],
        verdict: str,
        reason: str,
    ) -> ShadowDecisionRecord:
        state_before = self.fsm.state
        rec = ShadowDecisionRecord(
            run_id=self.run_id,
            scenario=self.scenario,
            execution_mode=self.execution_mode,
            prediction_domain_status=self.domain_status,
            tick_index=idx,
            t_rel_sec=t_rel,
            telemetry_age_sec=age,
            features_39=None,
            model_prob=None,
            watchdog_verdict=verdict,
            fsm_state_before=state_before.value,
            fsm_state_after=self.fsm.state.value,
            selected_heuristic=None,
            selected_priority=None,
            guard_reason="FAIL_CLOSED_REJECTED",
            would_be_action=None,
            would_be_target=None,
            would_be_rca_service=None,
            decision_status="FAIL_CLOSED_REJECTED",
            suppressed=False,
            fail_closed_rejected=True,
            rejection_reason=reason,
            authorized=False,
            executed=False,
        )
        self.records.append(rec)
        return rec

    def replay_run(
        self,
        run_data: Mapping[str, Any],
        *,
        upstream_parent_incident_id: Optional[str] = None,
    ) -> List[ShadowDecisionRecord]:
        """Replays all ticks/scrapes in an S7 run dict through shadow mode."""
        ticks = list(run_data.get("ticks", []))
        scrapes = list(run_data.get("scrapes", []))
        out: List[ShadowDecisionRecord] = []
        for idx in range(len(ticks)):
            t_now = ticks[idx].get("t_rel_sec")
            t_bound = float(t_now) if isinstance(t_now, (int, float)) else -1.0
            sub_scrapes = [
                s for s in scrapes
                if isinstance(s.get("t_rel_sec"), (int, float)) and float(s["t_rel_sec"]) <= t_bound
            ]
            out.append(
                self.observe_raw_tick(
                    ticks[: idx + 1],
                    sub_scrapes,
                    tick_index=idx,
                    upstream_parent_incident_id=upstream_parent_incident_id,
                )
            )
        return out


async def collect_live_shadow_stage_b(
    *,
    instance_id: int,
    predictor: FrozenWarningPredictor,
    localizer: Optional[FrozenServiceLocalizer] = None,
    duration_sec: float = 60.0,
    nominal_rps: float = 8.0,
) -> Dict[str, Any]:
    """
    Sustained live read-only Stage B shadow observation against an isolated S7StackHarness.
    Monitors service PIDs and proxy `/events` before and after to prove zero mutations.
    """
    harness = S7StackHarness(instance_id=instance_id)
    exec_mode = detect_harness_execution_mode()
    runner = ShadowModeRunner(
        predictor=predictor,
        localizer=localizer,
        run_id=f"stage_b_live_inst{instance_id}",
        scenario="live_windows_clean",
        execution_mode=exec_mode,
    )
    harness.start_stack(mem_limit_mb=256.0)
    try:
        await harness.wait_healthy()
        pids_before = {name: proc.pid for name, proc, _ in harness.processes}
        async with httpx.AsyncClient(timeout=2.0) as client:
            ev_before = (await client.get(f"http://127.0.0.1:{harness.proxy_port}/events")).json().get("events", [])

        t_zero = time.time()
        stop_event = asyncio.Event()
        scrapes: List[Dict[str, Any]] = []
        liveness_event: Dict[str, Any] = {"triggered": False}
        scraper_task = asyncio.create_task(harness._scrape_loop(t_zero, stop_event, scrapes, liveness_event))

        ticks: List[Dict[str, Any]] = []
        n_ticks = max(2, int(duration_sec // TICK_DURATION_SEC))
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                for tick_idx in range(1, n_ticks + 1):
                    tick_recs: List[Dict[str, Any]] = []
                    t_tick_start = time.time()
                    t_tick_end = t_tick_start + TICK_DURATION_SEC
                    tasks = []
                    interval = 1.0 / max(nominal_rps, 1.0)
                    t_next = t_tick_start
                    while time.time() < t_tick_end:
                        now = time.time()
                        if now >= t_next:
                            tasks.append(asyncio.create_task(harness._send_req(client, "standard_user", tick_recs)))
                            t_next += interval
                        await asyncio.sleep(0.02)
                    await asyncio.gather(*tasks)

                    dur = max(0.01, time.time() - t_tick_start)
                    t_rel_end = round(time.time() - t_zero, 2)
                    nom_recs = [r for r in tick_recs if r["client_id"] == "standard_user"]
                    n_nom = len(nom_recs)
                    n_429_nom = sum(1 for r in nom_recs if r["status"] == 429)
                    n_adm_nom = n_nom - n_429_nom
                    n_2xx_nom = sum(1 for r in nom_recs if r["status"] == 200)
                    n_def_nom = sum(1 for r in nom_recs if r["status"] in (500, 502, 503, 504, 0))
                    defect_r = (n_def_nom / max(n_adm_nom, 1)) if n_adm_nom > 0 else 0.0
                    goodput_g = min(1.0, n_2xx_nom / max(min(n_nom, 250), 1))
                    lats = [min(3000.0, r["latency_sec"] * 1000.0) if r["status"] == 200 else 3000.0 for r in nom_recs]
                    p50 = float(np.percentile(lats, 50)) if lats else 0.0
                    p95 = float(np.percentile(lats, 95)) if lats else 0.0
                    q_waits = [r["data"]["queue_wait_ms"] for r in tick_recs if "data" in r and "queue_wait_ms" in r["data"]]
                    self_ts = [r["data"]["self_time_ms"] for r in tick_recs if "data" in r and "self_time_ms" in r["data"]]
                    holds = [r["data"]["semaphore_hold_ms"] for r in tick_recs if "data" in r and "semaphore_hold_ms" in r["data"]]
                    verdict = "CLEAN" if (n_nom >= 30 and defect_r < 0.05 and p95 <= 346.68 and goodput_g >= 0.90) else ("NO_VERDICT" if n_nom < 30 else "BREACH")

                    ticks.append({
                        "tick": tick_idx,
                        "t_rel_sec": t_rel_end,
                        "nom_rps": round(n_nom / dur, 3),
                        "bulk_rps": 0.0,
                        "rate_429_nom": round(n_429_nom / max(n_nom, 1), 4),
                        "rate_429_bulk": 0.0,
                        "defect_ratio_r": round(defect_r, 4),
                        "goodput_G": round(goodput_g, 4),
                        "p50_ms": round(p50, 2),
                        "p95_ms": round(p95, 2),
                        "order_queue_wait_p95_ms": round(float(np.percentile(q_waits, 95)) if q_waits else 0.0, 2),
                        "order_self_time_p95_ms": round(float(np.percentile(self_ts, 95)) if self_ts else 0.0, 2),
                        "order_sem_hold_mean_ms": round(float(np.mean(holds)) if holds else 0.0, 2),
                        "order_sem_hold_p95_ms": round(float(np.percentile(holds, 95)) if holds else 0.0, 2),
                        "pay_dur_mean_ms": 20.0,
                        "inv_dur_mean_ms": 15.0,
                        "order_5xx_rate": round(defect_r, 4),
                        "pay_5xx_rate": 0.0,
                        "inv_5xx_rate": 0.0,
                        "verdict": verdict,
                    })
                    runner.observe_raw_tick(ticks, scrapes, tick_index=tick_idx - 1)

                pids_after = {name: proc.pid for name, proc, _ in harness.processes if proc.poll() is None}
                ev_after = (await client.get(f"http://127.0.0.1:{harness.proxy_port}/events")).json().get("events", [])
        finally:
            stop_event.set()
            await scraper_task

        return {
            "execution_mode": exec_mode,
            "pids_unchanged": pids_before == pids_after and len(pids_after) == len(pids_before),
            "tick_count": len(ticks),
            "scrape_count": len(scrapes),
            "proxy_events_before": len(ev_before),
            "proxy_events_after": len(ev_after),
            "runner": runner,
        }
    finally:
        harness.stop_stack()


def summarize_shadow_records(records: Sequence[ShadowDecisionRecord]) -> Dict[str, Any]:
    """Computes prediction distributions, FSM transition counts, heuristics, and hypothetical actions."""
    dist_by_group: Dict[str, List[float]] = {}
    transition_counts: Counter = Counter()
    heuristic_counts: Counter = Counter()
    would_be_counts: Counter = Counter()
    suppressed_count = 0
    fail_closed_count = 0

    for r in records:
        if r.model_prob is not None:
            grp_key = f"{r.execution_mode}|{r.prediction_domain_status}|{r.scenario}"
            dist_by_group.setdefault(grp_key, []).append(float(r.model_prob))
        if r.fsm_state_before != r.fsm_state_after:
            transition_counts[f"{r.fsm_state_before}->{r.fsm_state_after}"] += 1
        if r.selected_heuristic:
            heuristic_counts[r.selected_heuristic] += 1
        if r.would_be_action and r.would_be_target:
            would_be_counts[f"{r.would_be_target}:{r.would_be_action}"] += 1
        if r.suppressed:
            suppressed_count += 1
        if r.fail_closed_rejected:
            fail_closed_count += 1

    distributions: Dict[str, Dict[str, Any]] = {}
    for grp, vals in sorted(dist_by_group.items()):
        arr = np.asarray(vals, dtype=np.float64)
        distributions[grp] = {
            "count": int(arr.size),
            "min": round(float(np.min(arr)), 6),
            "p50": round(float(np.percentile(arr, 50)), 6),
            "p95": round(float(np.percentile(arr, 95)), 6),
            "max": round(float(np.max(arr)), 6),
            "frac_ge_p_warn": round(float(np.mean(arr >= P_WARN_FROZEN)), 6),
        }

    return {
        "total_records": len(records),
        "prediction_distributions": distributions,
        "fsm_transition_counts": dict(sorted(transition_counts.items())),
        "heuristic_selection_counts": dict(sorted(heuristic_counts.items())),
        "would_be_action_counts": dict(sorted(would_be_counts.items())),
        "suppressed_count": suppressed_count,
        "fail_closed_rejection_counts": fail_closed_count,
        "authorized_action_count": sum(1 for r in records if r.authorized),
        "executed_action_count": sum(1 for r in records if r.executed),
    }


def analyze_linux_vs_windows_domain_shift(
    predictor: FrozenWarningPredictor,
    linux_clean_features: Sequence[Mapping[str, float]],
    windows_clean_features: Sequence[Mapping[str, float]],
) -> Dict[str, Any]:
    """Quantifies Linux container vs Windows-native clean feature offsets and S8 logit contributions."""
    if not linux_clean_features or not windows_clean_features:
        raise ValueError("Both linux and windows clean feature collections must be non-empty")

    rows = []
    for i, col in enumerate(FEATURE_COLUMNS):
        lin_vals = np.asarray([float(f[col]) for f in linux_clean_features], dtype=np.float64)
        win_vals = np.asarray([float(f[col]) for f in windows_clean_features], dtype=np.float64)
        lin_mean = float(np.mean(lin_vals))
        lin_std = float(np.std(lin_vals))
        win_mean = float(np.mean(win_vals))
        win_std = float(np.std(win_vals))
        scale = float(predictor.scaler_scale[i])
        coef = float(predictor.coef[i])
        delta_mean = win_mean - lin_mean
        logit_shift = (delta_mean / scale) * coef
        rows.append({
            "feature": col,
            "is_rss": "rss" in col,
            "linux_mean": round(lin_mean, 4),
            "linux_std": round(lin_std, 4),
            "windows_mean": round(win_mean, 4),
            "windows_std": round(win_std, 4),
            "delta_win_minus_lin": round(delta_mean, 4),
            "s8_scaler_scale": round(scale, 6),
            "s8_coef": round(coef, 6),
            "mean_logit_contribution_shift": round(logit_shift, 4),
        })

    rows.sort(key=lambda r: abs(r["mean_logit_contribution_shift"]), reverse=True)
    lin_probs = np.asarray([predictor.score_window(f) for f in linux_clean_features], dtype=np.float64)
    win_probs = np.asarray([predictor.score_window(f) for f in windows_clean_features], dtype=np.float64)

    rss_logit_shift = sum(r["mean_logit_contribution_shift"] for r in rows if r["is_rss"])
    total_logit_shift = sum(r["mean_logit_contribution_shift"] for r in rows)

    return {
        "linux_clean_samples": int(len(linux_clean_features)),
        "windows_clean_samples": int(len(windows_clean_features)),
        "linux_prob_summary": {
            "min": round(float(np.min(lin_probs)), 6),
            "p50": round(float(np.percentile(lin_probs, 50)), 6),
            "p95": round(float(np.percentile(lin_probs, 95)), 6),
            "max": round(float(np.max(lin_probs)), 6),
            "frac_ge_p_warn": round(float(np.mean(lin_probs >= P_WARN_FROZEN)), 6),
        },
        "windows_prob_summary": {
            "min": round(float(np.min(win_probs)), 6),
            "p50": round(float(np.percentile(win_probs, 50)), 6),
            "p95": round(float(np.percentile(win_probs, 95)), 6),
            "max": round(float(np.max(win_probs)), 6),
            "frac_ge_p_warn": round(float(np.mean(win_probs >= P_WARN_FROZEN)), 6),
        },
        "rss_total_logit_shift": round(float(rss_logit_shift), 4),
        "all_features_total_logit_shift": round(float(total_logit_shift), 4),
        "top_10_shifting_features": rows[:10],
    }
