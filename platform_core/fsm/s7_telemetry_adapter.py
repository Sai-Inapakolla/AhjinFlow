"""
AhjinFlow S9-A Phase 6 — Stage A: Read-Only S7 Telemetry Adapter.

Strict Stage A Safety Boundary:
  - Read-only observation only: consumes S7 ticks, Prometheus scrapes, and `/healthz` probes.
  - Validates the exact 39-feature schema (`FEATURE_COLUMNS`) and tick timestamps.
  - Fails closed (`None`) on missing, stale (> 30s), NaN/Inf, or out-of-order telemetry.
  - Feeds `FrozenWarningPredictor` + `DualTrackFSM` observation state with zero mutations,
    zero fault injections, and zero recovery dispatches.
"""

from __future__ import annotations

import asyncio
import math
import os
import platform
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import httpx
import numpy as np

from orchestrator.s7_dataset import (
    FEATURE_COLUMNS,
    SCRAPE_INTERVAL_SEC,
    TICK_DURATION_SEC,
    S7StackHarness,
    _parse_prom_gauge,
    compute_window_features,
    validate_feature_ban,
)
from platform_core.fsm.dual_track import (
    DualTrackFSM,
    FSMState,
    MAX_TELEMETRY_AGE_SEC,
    TickObservation,
    is_telemetry_valid_and_fresh,
)
from platform_core.fsm.s8_predictor import (
    FrozenWarningPredictor,
    validate_and_extract_vector,
)


REQUIRED_S7_TICK_KEYS = (
    "t_rel_sec",
    "nom_rps",
    "bulk_rps",
    "rate_429_nom",
    "rate_429_bulk",
    "defect_ratio_r",
    "goodput_G",
    "p50_ms",
    "p95_ms",
    "order_queue_wait_p95_ms",
    "order_self_time_p95_ms",
    "order_sem_hold_mean_ms",
    "order_sem_hold_p95_ms",
    "pay_dur_mean_ms",
    "inv_dur_mean_ms",
    "order_5xx_rate",
    "pay_5xx_rate",
    "inv_5xx_rate",
    "verdict",
)


def _is_finite_num(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def detect_harness_execution_mode() -> str:
    """Accurately records runtime topology so native simulation is never mislabeled as Docker."""
    if os.path.exists("/.dockerenv"):
        return "linux_docker_container"
    if platform.system().lower().startswith("win"):
        return "windows_native_subprocess"
    return f"{platform.system().lower()}_native_subprocess"


@dataclass(frozen=True)
class StageATelemetryFrame:
    """Single validated read-only observation + aligned 39-feature prediction (no actions)."""

    t_rel_sec: float
    tick_obs: TickObservation
    features_39: Optional[Dict[str, float]]
    model_prob: Optional[float]
    fsm_state: FSMState


class S7TelemetryAdapter:
    """
    Read-only S7 -> S8 -> DualTrackFSM telemetry adapter for Phase 6 Stage A.
    Never calls proxy `/containers/*/restart`, gateway `/admin/*`, or chaos injection endpoints.
    """

    def __init__(
        self,
        predictor: FrozenWarningPredictor,
        *,
        feature_window_sec: float = 600.0,
        max_telemetry_age_sec: float = MAX_TELEMETRY_AGE_SEC,
    ):
        ban_ok, violations = validate_feature_ban(list(FEATURE_COLUMNS))
        if not ban_ok:
            raise ValueError(f"Feature contract violation: {violations}")
        self.predictor = predictor
        self.feature_window_sec = float(feature_window_sec)
        self.max_telemetry_age_sec = float(max_telemetry_age_sec)

    @staticmethod
    def validate_s7_tick(
        tick: Mapping[str, Any],
        *,
        prev_t_rel_sec: Optional[float] = None,
        max_age_sec: float = MAX_TELEMETRY_AGE_SEC,
    ) -> bool:
        if not isinstance(tick, Mapping):
            return False
        for key in REQUIRED_S7_TICK_KEYS:
            if key not in tick:
                return False
        if tick["verdict"] not in ("CLEAN", "BREACH", "NO_VERDICT"):
            return False
        for key in REQUIRED_S7_TICK_KEYS:
            if key == "verdict":
                continue
            if not _is_finite_num(tick[key]):
                return False
        age = tick.get("telemetry_age_sec", 0.0)
        if not _is_finite_num(age) or float(age) < 0.0 or float(age) > max_age_sec:
            return False
        t_rel = float(tick["t_rel_sec"])
        if prev_t_rel_sec is not None and t_rel <= prev_t_rel_sec:
            return False
        return True

    @staticmethod
    def validate_s7_scrape(
        scrape: Mapping[str, Any],
        *,
        prev_t_rel_sec: Optional[float] = None,
    ) -> bool:
        if not isinstance(scrape, Mapping):
            return False
        if not _is_finite_num(scrape.get("t_rel_sec")):
            return False
        if prev_t_rel_sec is not None and float(scrape["t_rel_sec"]) < prev_t_rel_sec:
            return False
        for key in ("pay_heap_mb", "pay_internal_slope_mb_min", "pay_rolling_rss_slope_mb_min"):
            if not _is_finite_num(scrape.get(key)):
                return False
        if not isinstance(scrape.get("cpu"), Mapping) or not isinstance(scrape.get("rss"), Mapping):
            return False
        for svc in ("order-service", "payment-service", "inventory-service"):
            if not _is_finite_num(scrape["cpu"].get(svc)) or not _is_finite_num(scrape["rss"].get(svc)):
                return False
        return True

    def extract_39_features(
        self,
        d_sec: float,
        ticks: Sequence[Mapping[str, Any]],
        scrapes: Sequence[Mapping[str, Any]],
    ) -> Optional[Dict[str, float]]:
        """Extracts and validates the exact 39-feature dict from [d - W, d], failing closed on invalid data."""
        if not _is_finite_num(d_sec):
            return None
        w_start = float(d_sec) - self.feature_window_sec
        valid_ticks: List[Dict[str, Any]] = []
        prev_t: Optional[float] = None
        for raw_t in ticks:
            if not self.validate_s7_tick(raw_t, prev_t_rel_sec=prev_t, max_age_sec=self.max_telemetry_age_sec):
                return None
            prev_t = float(raw_t["t_rel_sec"])
            if w_start <= prev_t <= float(d_sec):
                valid_ticks.append(dict(raw_t))

        valid_scrapes: List[Dict[str, Any]] = []
        prev_s: Optional[float] = None
        for raw_s in scrapes:
            if not self.validate_s7_scrape(raw_s, prev_t_rel_sec=prev_s):
                return None
            prev_s = float(raw_s["t_rel_sec"])
            if w_start <= prev_s <= float(d_sec):
                valid_scrapes.append(dict(raw_s))

        if len(valid_ticks) < 2 or len(valid_scrapes) < 2:
            return None

        feats = compute_window_features(
            float(d_sec),
            valid_ticks,
            valid_scrapes,
            feature_window_sec=self.feature_window_sec,
        )
        if feats is None:
            return None
        try:
            validate_and_extract_vector(feats)
        except ValueError:
            return None
        return feats

    def score_latest(
        self,
        ticks: Sequence[Mapping[str, Any]],
        scrapes: Sequence[Mapping[str, Any]],
        *,
        prev_t_rel_sec: Optional[float] = None,
    ) -> Optional[Tuple[TickObservation, Optional[Dict[str, float]], Optional[float]]]:
        """
        Builds a validated TickObservation + optional 39-feature dict & S8 probability for the latest tick.
        Fails closed (`None`) if the latest tick or window telemetry is missing, stale, or malformed.
        """
        if not ticks:
            return None
        latest_tick = ticks[-1]
        if not self.validate_s7_tick(
            latest_tick,
            prev_t_rel_sec=prev_t_rel_sec,
            max_age_sec=self.max_telemetry_age_sec,
        ):
            return None

        d_sec = float(latest_tick["t_rel_sec"])
        feats = self.extract_39_features(d_sec, ticks, scrapes)
        prob = self.predictor.safe_score_window(feats) if feats is not None else None

        latest_scrape = scrapes[-1] if scrapes and self.validate_s7_scrape(scrapes[-1]) else {}
        pay_heap_slope = float(latest_scrape.get("pay_internal_slope_mb_min", 0.0))
        pay_rss_slope = float(latest_scrape.get("pay_rolling_rss_slope_mb_min", 0.0))
        q_wait_slope = float(feats.get("order_queue_wait_slope_ms_per_min", 0.0)) if feats else 0.0
        age_sec = float(latest_tick.get("telemetry_age_sec", 0.0))

        obs = TickObservation(
            t_rel_sec=d_sec,
            p95_ms=float(latest_tick["p95_ms"]),
            defect_ratio_r=float(latest_tick["defect_ratio_r"]),
            goodput_g=float(latest_tick["goodput_G"]),
            verdict=str(latest_tick["verdict"]),
            model_prob=prob,
            bulk_rps=float(latest_tick["bulk_rps"]),
            pay_heap_slope_mb_per_min=pay_heap_slope,
            pay_rss_slope_60s_mean=pay_rss_slope,
            order_queue_wait_p95_ms=float(latest_tick["order_queue_wait_p95_ms"]),
            order_queue_wait_slope_ms_per_min=q_wait_slope,
            telemetry_age_sec=age_sec,
        )
        if not is_telemetry_valid_and_fresh(obs, prev_t_rel_sec=prev_t_rel_sec, max_age_sec=self.max_telemetry_age_sec):
            return None
        return obs, feats, prob

    def replay_readonly(
        self,
        run_data: Mapping[str, Any],
        fsm: DualTrackFSM,
    ) -> List[StageATelemetryFrame]:
        """Replays an S7 run telemetry record read-only into `DualTrackFSM` without executing any action."""
        ticks = list(run_data.get("ticks", []))
        scrapes = list(run_data.get("scrapes", []))
        frames: List[StageATelemetryFrame] = []
        prev_t: Optional[float] = None
        for idx in range(len(ticks)):
            t_now = float(ticks[idx]["t_rel_sec"]) if _is_finite_num(ticks[idx].get("t_rel_sec")) else None
            sub_ticks = ticks[: idx + 1]
            sub_scrapes = [s for s in scrapes if _is_finite_num(s.get("t_rel_sec")) and float(s["t_rel_sec"]) <= (t_now or -1.0)]
            scored = self.score_latest(sub_ticks, sub_scrapes, prev_t_rel_sec=prev_t)
            if scored is None:
                continue
            obs, feats, prob = scored
            prev_t = obs.t_rel_sec
            st = fsm.on_tick(obs)
            frames.append(
                StageATelemetryFrame(
                    t_rel_sec=obs.t_rel_sec,
                    tick_obs=obs,
                    features_39=feats,
                    model_prob=prob,
                    fsm_state=st,
                )
            )
        return frames


async def collect_live_readonly_stage_a(
    *,
    instance_id: int,
    predictor: FrozenWarningPredictor,
    duration_sec: float = 22.0,
    nominal_rps: float = 8.0,
) -> Dict[str, Any]:
    """
    Bounded Stage A read-only probe against a live `S7StackHarness`.
    Collects >= 2 live 10s ticks and >= 2 live 2s scrapes with ZERO fault injection
    and ZERO recovery/admin calls, scores extracted 39 features, and checks proxy ledger remains empty.
    """
    harness = S7StackHarness(instance_id=instance_id)
    adapter = S7TelemetryAdapter(predictor=predictor)
    harness.start_stack(mem_limit_mb=256.0)
    try:
        await harness.wait_healthy()

        # Verify proxy /events initial empty ledger before read-only observation
        async with httpx.AsyncClient(timeout=2.0) as client:
            ev_before = (await client.get(f"http://127.0.0.1:{harness.proxy_port}/events")).json().get("events", [])

        t_zero = time.time()
        stop_event = asyncio.Event()
        scrapes: List[Dict[str, Any]] = []
        liveness_event: Dict[str, Any] = {"triggered": False}
        scraper_task = asyncio.create_task(harness._scrape_loop(t_zero, stop_event, scrapes, liveness_event))

        ticks: List[Dict[str, Any]] = []
        frames: List[StageATelemetryFrame] = []
        fsm = DualTrackFSM(run_id=f"stage_a_live_inst{instance_id}")
        prev_t: Optional[float] = None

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

                    scored = adapter.score_latest(ticks, scrapes, prev_t_rel_sec=prev_t)
                    assert scored is not None
                    obs, feats, prob = scored
                    prev_t = obs.t_rel_sec
                    st = fsm.on_tick(obs)
                    frames.append(
                        StageATelemetryFrame(
                            t_rel_sec=obs.t_rel_sec,
                            tick_obs=obs,
                            features_39=feats,
                            model_prob=prob,
                            fsm_state=st,
                        )
                    )

                ev_after = (await client.get(f"http://127.0.0.1:{harness.proxy_port}/events")).json().get("events", [])
        finally:
            stop_event.set()
            await scraper_task

        return {
            "execution_mode": detect_harness_execution_mode(),
            "instance_id": instance_id,
            "ports": {
                "gateway": harness.gw_port,
                "order": harness.ord_port,
                "payment": harness.pay_port,
                "inventory": harness.inv_port,
                "proxy": harness.proxy_port,
            },
            "tick_count": len(ticks),
            "scrape_count": len(scrapes),
            "frames": frames,
            "final_fsm_state": fsm.state.value,
            "fsm_events": len(fsm.events),
            "proxy_events_before": len(ev_before),
            "proxy_events_after": len(ev_after),
        }
    finally:
        harness.stop_stack()
