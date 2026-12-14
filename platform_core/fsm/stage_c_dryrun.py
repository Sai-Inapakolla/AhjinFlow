"""
AhjinFlow S9-A Phase 6 — Stage C: Authorized Dry-Run Recovery Pipeline (Zero Live Service Mutations).

Connects the complete S9-A pipeline:
  S7TelemetryAdapter -> FrozenWarningPredictor / FrozenServiceLocalizer -> DualTrackFSM ->
  OperatorSimulator (Ed25519 AHJINFLOW_RECOVERY_AUTH_V1:) -> Real Proxy Verification ->
  Dry-Run Simulated Verification -> AuditLedger HMAC Integrity Check.

NEVER starts, mutates, or restarts live target microservices. Live proxy HTTP tests target
only harmless ephemeral dry-run HTTP `/admin/reset` recorder stubs on isolated ports.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from platform_core.fsm.dual_track import (
    DualTrackFSM,
    FSMState,
    TickObservation,
    evaluate_stale_plan_guard,
)
from platform_core.fsm.fast_path_sim import FastPathSimulator, SimulatedOutcome
from platform_core.fsm.s7_telemetry_adapter import S7TelemetryAdapter
from platform_core.fsm.s8_predictor import FrozenServiceLocalizer, FrozenWarningPredictor
from platform_core.fsm.security_bridge import (
    AuthorizedFastPathExecutor,
    TicketTraceRecord,
    build_fsm_state_snapshot,
)
from platform_core.fsm.slow_path_sim import (
    RecoveryDispatchOutcome,
    SlowPathRecoverySimulator,
)
from platform_core.ledger.audit import GENESIS_HASH, canonical_json_bytes
from platform_core.ledger.operator_sim import (
    OperatorSimulator,
    POLICY_VERSION_V1,
    verify_s9a_ticket,
)
from platform_core.proxy import main as proxy_main


class DryRunResetStubPool:
    """
    Harmless HTTP/1.1 stub listeners bound on isolated `instance_id` reset ports
    for cross-process live Uvicorn proxy verification without any real service containers.
    """

    def __init__(self, port_map: Mapping[str, int]):
        self.port_map = dict(port_map)
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._servers: List[HTTPServer] = []
        self._threads: List[threading.Thread] = []

    def start(self) -> None:
        pool = self
        try:
            for svc_name, port in self.port_map.items():
                class _Handler(BaseHTTPRequestHandler):
                    _service = svc_name

                    def do_POST(self) -> None:  # noqa: N802
                        length = int(self.headers.get("Content-Length", "0"))
                        _ = self.rfile.read(length) if length > 0 else b""
                        with pool._lock:
                            pool.calls.append(
                                {
                                    "service": self._service,
                                    "path": self.path,
                                    "ts_utc": time.time(),
                                }
                            )
                        body = json.dumps({"status": "dry_run_reset_recorded", "service": self._service}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def log_message(self, format: str, *args: Any) -> None:
                        return

                srv = HTTPServer(("127.0.0.1", port), _Handler)
                try:
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    th.start()
                except BaseException:
                    try:
                        srv.server_close()
                    except Exception:
                        pass
                    raise
                self._servers.append(srv)
                self._threads.append(th)
        except BaseException:
            try:
                self.stop()
            except Exception:
                pass
            raise

    def call_count(self) -> int:
        with self._lock:
            return len(self.calls)

    def reset_calls(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.calls)

    def stop(self) -> None:
        errors: List[str] = []
        servers = list(self._servers)
        threads = list(self._threads)
        try:
            for srv in servers:
                try:
                    srv.shutdown()
                except Exception as exc:
                    errors.append(f"shutdown:{exc!r}")
                try:
                    srv.server_close()
                except Exception as exc:
                    errors.append(f"server_close:{exc!r}")
            for th in threads:
                try:
                    th.join(timeout=1.0)
                except Exception:
                    pass
        finally:
            self._servers.clear()
            self._threads.clear()
        if errors:
            raise RuntimeError(f"DryRunResetStubPool stop errors: {errors}")


def verify_proxy_events_hmac_chain(events: Sequence[Mapping[str, Any]], key: bytes) -> bool:
    """Independently verifies AuditLedger HMAC-SHA256 block chain links from proxy `/events`."""
    if not events:
        return True
    prev_hash: Optional[str] = GENESIS_HASH if events[0]["entry"]["seq"] == 1 else None
    for block in events:
        entry = block["entry"]
        if prev_hash is not None and block["prev_hash"] != prev_hash:
            return False
        e_bytes = canonical_json_bytes(entry)
        p_bytes = block["prev_hash"].encode("ascii")
        s_bytes = str(entry["seq"]).encode("ascii")
        msg = (
            len(p_bytes).to_bytes(4, "big") + p_bytes
            + len(s_bytes).to_bytes(4, "big") + s_bytes
            + len(e_bytes).to_bytes(4, "big") + e_bytes
        )
        expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, block["hash"]):
            return False
        prev_hash = block["hash"]
    return True


class _StepClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> float:
        self.now += float(delta)
        return self.now

    def set(self, val: float) -> float:
        if val >= self.now:
            self.now = float(val)
        return self.now


@dataclass(frozen=True)
class StageCTraceResult:
    """Complete trace bundle returned by Stage C fast-path or slow-path dry-run runs."""

    run_id: str
    track: str  # "fast_path" | "slow_path"
    final_state: str
    transition_trace: List[str]
    ticket_traces: List[TicketTraceRecord]
    dispatched_count: int
    rejected_count: int
    ledger_blocks_delta: int
    ledger_integrity_ok: bool


def run_stage_c_fast_path_trace(
    *,
    run_id: str,
    ticks: Sequence[Mapping[str, Any]],
    scrapes: Sequence[Mapping[str, Any]],
    predictor: FrozenWarningPredictor,
    proxy_client: TestClient,
    utc_now_fn: Callable[[], float] = time.time,
    verify_clean_ticks: int = 6,
    prob_override_on_warning: Optional[float] = None,
    force_priority_tick: Optional[Dict[str, Any]] = None,
) -> StageCTraceResult:
    """
    Feeds validated S7 telemetry through Stage A adapter -> Frozen S8 -> DualTrackFSM ->
    AuthorizedFastPathExecutor (Ed25519 + proxy_main.app dry-run) -> dry-run CleanWindow verification.
    """
    clk = _StepClock(0.0)
    fsm = DualTrackFSM(run_id=run_id, monotonic_fn=clk)
    adapter = S7TelemetryAdapter(predictor=predictor)
    executor = AuthorizedFastPathExecutor(
        utc_now_fn=utc_now_fn,
        proxy_client=proxy_client,
        validity_sec=30.0,
        dry_run_reset=True,
    )
    sim = FastPathSimulator(fsm=fsm, executor=executor)
    ledger_before = len(proxy_main.ledger.blocks)

    prev_t: Optional[float] = None
    last_t: float = 0.0
    dispatched = False

    def _step_raw(sub_ticks: Sequence[Mapping[str, Any]], sub_scrapes: Sequence[Mapping[str, Any]]) -> Optional[FSMState]:
        nonlocal prev_t, last_t, dispatched
        scored = adapter.score_latest(sub_ticks, sub_scrapes, prev_t_rel_sec=prev_t)
        if scored is None:
            return None
        obs, feats, _ = scored
        if prob_override_on_warning is not None and not dispatched:
            obs = TickObservation(
                t_rel_sec=obs.t_rel_sec, p95_ms=obs.p95_ms, defect_ratio_r=obs.defect_ratio_r,
                goodput_g=obs.goodput_g, verdict=obs.verdict, model_prob=prob_override_on_warning,
                bulk_rps=obs.bulk_rps, pay_heap_slope_mb_per_min=obs.pay_heap_slope_mb_per_min,
                pay_rss_slope_60s_mean=obs.pay_rss_slope_60s_mean,
                order_queue_slope_items_per_sec=obs.order_queue_slope_items_per_sec,
                order_queue_wait_p95_ms=obs.order_queue_wait_p95_ms,
                order_queue_wait_slope_ms_per_min=obs.order_queue_wait_slope_ms_per_min,
                telemetry_age_sec=obs.telemetry_age_sec,
            )
        prev_t = obs.t_rel_sec
        last_t = obs.t_rel_sec
        clk.set(obs.t_rel_sec)
        st = sim.step(obs, features=feats)
        if executor.traces:
            dispatched = True
        return st

    all_ticks = list(ticks)
    if force_priority_tick is not None:
        all_ticks.append(force_priority_tick)

    for idx in range(len(all_ticks)):
        t_bound = float(all_ticks[idx]["t_rel_sec"])
        sub_scrapes = [s for s in scrapes if float(s["t_rel_sec"]) <= t_bound]
        st = _step_raw(all_ticks[: idx + 1], sub_scrapes)
        if st == FSMState.FAST_PATH_VERIFYING:
            break

    # Inject post-remediation simulated CleanWindow verification ticks (dry-run only)
    for k in range(1, verify_clean_ticks + 1):
        clk.advance(10.0)
        last_t += 10.0
        sim.step(TickObservation(last_t, 38.0, 0.0, 1.0, "CLEAN", model_prob=0.15, bulk_rps=3.0))

    ledger_after = len(proxy_main.ledger.blocks)
    accepted_n = sum(1 for tr in executor.traces if tr.accepted)
    rejected_n = sum(1 for tr in executor.traces if not tr.accepted)
    return StageCTraceResult(
        run_id=run_id,
        track="fast_path",
        final_state=fsm.state.value,
        transition_trace=sim.format_transition_trace(),
        ticket_traces=list(executor.traces),
        dispatched_count=accepted_n,
        rejected_count=rejected_n,
        ledger_blocks_delta=ledger_after - ledger_before,
        ledger_integrity_ok=proxy_main.ledger.verify_integrity(),
    )


def run_stage_c_slow_path_trace(
    *,
    run_id: str,
    ticks: Sequence[Mapping[str, Any]],
    scrapes: Sequence[Mapping[str, Any]],
    predictor: FrozenWarningPredictor,
    localizer: FrozenServiceLocalizer,
    proxy_client: TestClient,
    fallback_service: str = "order-service",
    verify_clean_ticks: int = 6,
) -> StageCTraceResult:
    """
    Runs Watchdog breach from S7 fault telemetry -> FrozenServiceLocalizer RCA ->
    Signed Operator Approval -> Stale-Plan Guard -> Dry-Run Proxy -> Independent 15s+60s Verify -> RESOLVED.
    """
    clk = _StepClock(0.0)
    fsm = DualTrackFSM(run_id=run_id, monotonic_fn=clk)
    adapter = S7TelemetryAdapter(predictor=predictor)
    slow_sim = SlowPathRecoverySimulator(fsm, localizer=localizer, proxy_client=proxy_client, dry_run_reset=True)
    ledger_before = len(proxy_main.ledger.blocks)

    prev_t: Optional[float] = None
    last_obs: Optional[TickObservation] = None
    recent_feats: List[Dict[str, float]] = []

    for idx in range(len(ticks)):
        t_bound = float(ticks[idx]["t_rel_sec"])
        sub_scrapes = [s for s in scrapes if float(s["t_rel_sec"]) <= t_bound]
        scored = adapter.score_latest(ticks[: idx + 1], sub_scrapes, prev_t_rel_sec=prev_t)
        if scored is None:
            continue
        obs, feats, _ = scored
        # Force clean watchdog tracking without entering fast-path on slow-path test runs
        slow_obs = TickObservation(
            t_rel_sec=obs.t_rel_sec, p95_ms=obs.p95_ms, defect_ratio_r=obs.defect_ratio_r,
            goodput_g=obs.goodput_g, verdict=obs.verdict, model_prob=0.20,
            telemetry_age_sec=obs.telemetry_age_sec,
        )
        prev_t = slow_obs.t_rel_sec
        clk.set(slow_obs.t_rel_sec)
        if feats is not None:
            recent_feats.append(feats)
            if len(recent_feats) > 6:
                recent_feats = recent_feats[-6:]
        last_obs = slow_obs
        st = slow_sim.step_tick(slow_obs)
        if st == FSMState.INVESTIGATING:
            break

    if fsm.state == FSMState.INVESTIGATING and last_obs is not None:
        clk.advance(15.0)
        plan = slow_sim.complete_rca_and_propose_plan(
            window_features=recent_feats if recent_feats else None,
            fallback_service=fallback_service,
            p95_snap_ms=last_obs.p95_ms,
            r_snap=last_obs.defect_ratio_r,
        )
        if plan is not None:
            clk.advance(10.0)
            slow_sim.request_approval_and_execute(last_obs, approved=True)

    if fsm.state == FSMState.VERIFYING and last_obs is not None:
        t_cur = last_obs.t_rel_sec
        clk.advance(15.0)
        t_cur += 15.0
        slow_sim.step_tick(TickObservation(t_cur, 42.0, 0.001, 0.99, "CLEAN", model_prob=0.10))
        for _ in range(verify_clean_ticks - 1):
            clk.advance(10.0)
            t_cur += 10.0
            slow_sim.step_tick(TickObservation(t_cur, 42.0, 0.001, 0.99, "CLEAN", model_prob=0.10))

    ledger_after = len(proxy_main.ledger.blocks)
    dispatched_n = sum(1 for r in slow_sim.records if r.dispatched)
    rejected_n = sum(1 for r in slow_sim.records if not r.dispatched)
    return StageCTraceResult(
        run_id=run_id,
        track="slow_path",
        final_state=fsm.state.value,
        transition_trace=slow_sim.format_transition_trace(),
        ticket_traces=[],
        dispatched_count=dispatched_n,
        rejected_count=rejected_n,
        ledger_blocks_delta=ledger_after - ledger_before,
        ledger_integrity_ok=proxy_main.ledger.verify_integrity(),
    )
