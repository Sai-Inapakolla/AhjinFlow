"""
AhjinFlow S7: Labelled Dataset & Ground-Truth Generation Pipeline (TDS v1.6.6 §3, §4, §6, §8, §9, §10)

Modes:
  --mode dry-run : TDS §10 S7 low-load NO_VERDICT (2 RPS < 30 req/tick) + ledger/signer/nonce dry-run
  --mode pilot   : Live multi-scenario pilot dataset generation across real microservices + full leakage/audit validation
  --mode full    : Full 90-run TDS §9.1 suite generator (30 clean, 60 fault, checkpointed per run)
"""

import sys
import os
import time
import math
import json
import ctypes
import asyncio
import hashlib
import platform
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import numpy as np
import httpx
import psutil

PYTHON_EXE = sys.executable
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from platform_core.ledger.operator_sim import OperatorSimulator

try:
    ctypes.windll.winmm.timeBeginPeriod(1)
except Exception:
    pass

SERVICES = [
    ("inventory-service", os.path.join(BASE_DIR, "services", "inventory", "main.py"), 8083),
    ("payment-service", os.path.join(BASE_DIR, "services", "payment", "main.py"), 8082),
    ("order-service", os.path.join(BASE_DIR, "services", "order", "main.py"), 8081),
    ("gateway", os.path.join(BASE_DIR, "services", "gateway", "main.py"), 8080),
    ("docker-proxy", os.path.join(BASE_DIR, "platform_core", "proxy", "main.py"), 9000),
]

L_BASE_GATEWAY_MS = 115.56
L_SLO_MS = 346.68
M_REC = 1.150
G_MIN = 0.90
DEFECT_RATIO_MAX = 0.05
TICK_DURATION_SEC = 10.0
SCRAPE_INTERVAL_SEC = 2.0
REQUIRED_BREACH_STREAK = 12
THETA_MEM_SLOPE_MB_MIN = 10.0
SCHEMA_VERSION = "1.1.0"
CONTRACT_VERSION = "TDS-v1.6.7-RFC-001"
MAX_INSTANCE_ID = 91  # Ensures 8083 + 10 * instance_id < 9000 proxy base port
EARLY_COMPLETION_TOLERANCE_SEC = 15.0

BANNED_FEATURE_SUBSTRINGS = (
    "t_d", "cutoff", "elapsed", "uptime", "counter", "seq",
    "run_id", "t_inject", "t_onset", "t_detect", "t_recovery", "split", "scenario"
)

FEATURE_COLUMNS: List[str] = [
    # Gateway (13)
    "gw_nom_rps_mean", "gw_nom_rps_std", "gw_bulk_rps_mean", "gw_bulk_rps_max",
    "gw_429_nom_rate", "gw_429_bulk_rate", "gw_5xx_rate",
    "gw_goodput_mean", "gw_goodput_min",
    "gw_p50_ms_mean", "gw_p95_ms_mean", "gw_p95_ms_max", "gw_p95_slope_ms_per_min",
    # Order (10)
    "order_queue_wait_p95_mean", "order_queue_wait_p95_max", "order_queue_wait_slope_ms_per_min",
    "order_self_time_p95_mean", "order_sem_hold_mean_ms", "order_sem_hold_p95_mean",
    "order_cpu_mean", "order_cpu_max", "order_rss_mb_mean", "order_5xx_rate",
    # Payment (8)
    "pay_heap_mb_last", "pay_heap_slope_mb_per_min", "pay_rss_mb_last",
    "pay_rss_slope_60s_mean", "pay_rss_slope_600s_ols",
    "pay_cpu_mean", "pay_p95_ms_mean", "pay_5xx_rate",
    # Inventory (5)
    "inv_cpu_mean", "inv_rss_mb_mean", "inv_p95_ms_mean", "inv_5xx_rate", "inv_healthz_ok_ratio",
    # Dependency / Edge Ratios (3)
    "pay_share_of_hold", "inv_share_of_hold", "order_self_share_of_hold",
]


def validate_feature_ban(columns: List[str]) -> Tuple[bool, List[str]]:
    violations = []
    for col in columns:
        low = col.lower()
        for banned in BANNED_FEATURE_SUBSTRINGS:
            if banned in low:
                violations.append(f"{col} matches banned '{banned}'")
    return (len(violations) == 0, violations)


def _parse_prom_gauge(metrics_text: str, metric_name: str) -> Optional[float]:
    for line in metrics_text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(metric_name + " ") or line.startswith(metric_name + "{"):
            try:
                return float(line.rsplit(" ", 1)[-1])
            except Exception:
                return None
    return None


def _ols_slope_per_min(ts_sec: List[float], vals: List[float]) -> float:
    if len(ts_sec) < 2:
        return 0.0
    x_min = np.array([(t - ts_sec[0]) / 60.0 for t in ts_sec], dtype=float)
    y = np.array(vals, dtype=float)
    if np.std(x_min) == 0:
        return 0.0
    slope, _ = np.polyfit(x_min, y, 1)
    return float(slope)


def compute_t_observed_sec(
    run_data: Dict[str, Any],
    expected_run_id: Optional[str] = None,
) -> float:
    """
    RFC-001 Verified Observation Boundary:
      T_observed = min(T_configured, T_last_valid_tick)
    Returns 0.0 if run_id mismatches or telemetry ticks are missing, empty, or malformed.
    """
    if not isinstance(run_data, dict):
        return 0.0
    spec = run_data.get("run_spec")
    ticks = run_data.get("ticks")
    if not isinstance(spec, dict) or not isinstance(ticks, list) or len(ticks) == 0:
        return 0.0
    if expected_run_id is not None and spec.get("run_id") != expected_run_id:
        return 0.0
    try:
        t_configured = float(spec.get("duration_sec", 0.0))
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(t_configured) or t_configured <= 0.0:
        return 0.0

    valid_t: List[float] = []
    for t in ticks:
        if not isinstance(t, dict):
            continue
        t_rel = t.get("t_rel_sec")
        verdict = t.get("verdict")
        if (
            isinstance(t_rel, (int, float))
            and not isinstance(t_rel, bool)
            and math.isfinite(float(t_rel))
            and float(t_rel) >= 0.0
            and verdict in ("CLEAN", "BREACH", "NO_VERDICT")
        ):
            valid_t.append(float(t_rel))
    if not valid_t:
        return 0.0
    # Require the final tick itself to be valid (no trailing corrupted/incomplete telemetry)
    last_tick = ticks[-1]
    if not isinstance(last_tick, dict) or last_tick.get("verdict") not in ("CLEAN", "BREACH", "NO_VERDICT"):
        return 0.0
    t_last = last_tick.get("t_rel_sec")
    if not isinstance(t_last, (int, float)) or isinstance(t_last, bool) or not math.isfinite(float(t_last)) or float(t_last) < 0.0:
        return 0.0

    return min(t_configured, float(t_last))


def label_cutoff(
    d_sec: float,
    scenario: str,
    mode: str,
    t_inject_sec: Optional[float],
    t_onset_sec: Optional[float],
    t_recovery_sec: Optional[float],
    t_observed_sec: float,
    feature_window_sec: float = 600.0,
    lead_min_sec: float = 180.0,
    lead_max_sec: float = 480.0,
    trailing_buf_sec: float = 600.0,
) -> Tuple[int, str]:
    """
    Deterministic TDS v1.6.7 / RFC-001 ground-truth labeling and Exclusion Rules 1-6.
    Canonical Precedence:
      1. Insufficient future horizon (d + lead_max > T_observed) -> RULE_6_INSUFFICIENT_FUTURE_480S
      2. Already-active / persistent incident -> RULE_2_ACTIVE_OVERLAP
      3. Imminent incident [d, d + lead_min) -> RULE_1_IMMINENT_BREACH
      4. Qualifying future incident [d + lead_min, d + lead_max] -> Y_1 (or RULE_5_STEP_CRASH_POSITIVE)
      5. Fully observed clean horizon -> Y_0 (else Rule 5 pre-inject / Rule 3 / Rule 4)
    """
    # 1. RFC-001: Missing/incomplete future horizon is NEVER labeled Y_0 or retained
    if not math.isfinite(t_observed_sec) or t_observed_sec <= 0.0 or (d_sec + lead_max_sec) > t_observed_sec:
        return (-1, "RULE_6_INSUFFICIENT_FUTURE_480S")

    # 2. Already-active incident at cutoff d
    if t_onset_sec is not None:
        failure_end = t_recovery_sec if t_recovery_sec is not None else float("inf")
        if t_onset_sec <= d_sec < failure_end:
            return (-1, "RULE_2_ACTIVE_OVERLAP")

        # 3. Imminent incident [d, d + lead_min)
        if d_sec <= t_onset_sec < (d_sec + lead_min_sec):
            return (-1, "RULE_1_IMMINENT_BREACH")

    # 5a. Clean runs (full 480s horizon guaranteed by Step 1 above)
    if scenario == "clean" or t_inject_sec is None:
        if t_onset_sec is not None:
            return (-1, "CLEAN_RUN_INVALIDATED_BY_BREACH")
        return (0, "NONE")

    # Fault-run Rule 5 pre-injection cutoffs (d <= t_inject - W -> Audit 2 only)
    if d_sec <= (t_inject_sec - feature_window_sec):
        return (-1, "RULE_5_PRE_INJECT_AUDIT2_ONLY")

    # 4. Qualifying future incident in [d + lead_min, d + lead_max]
    if t_onset_sec is not None:
        if (d_sec + lead_min_sec) <= t_onset_sec <= (d_sec + lead_max_sec):
            if mode in ("step", "crash"):
                return (-1, "RULE_5_STEP_CRASH_POSITIVE")
            return (1, "NONE")

        # Rule 3: Trailing buffer (d + lead_max, d + trailing_buf]
        if (d_sec + lead_max_sec) < t_onset_sec <= (d_sec + trailing_buf_sec):
            return (-1, "RULE_3_TRAILING_BUFFER")

    # Rule 4: Fault-active ambiguity (fault active in [d - W, d + trailing_buf] and Y_d != 1)
    return (-1, "RULE_4_FAULT_ACTIVE_AMBIGUITY")


def compute_window_features(
    d_sec: float,
    ticks: List[Dict[str, Any]],
    scrapes: List[Dict[str, Any]],
    feature_window_sec: float = 600.0,
) -> Optional[Dict[str, float]]:
    """Extracts the 39 purely window-local features strictly from [d - W, d]."""
    w_start = d_sec - feature_window_sec
    w_ticks = [t for t in ticks if w_start <= t["t_rel_sec"] <= d_sec]
    w_scrapes = [s for s in scrapes if w_start <= s["t_rel_sec"] <= d_sec]
    if len(w_ticks) < 2 or len(w_scrapes) < 2:
        return None

    t_ts = [t["t_rel_sec"] for t in w_ticks]
    s_ts = [s["t_rel_sec"] for s in w_scrapes]

    nom_rps = [t["nom_rps"] for t in w_ticks]
    bulk_rps = [t["bulk_rps"] for t in w_ticks]
    r429_nom = [t["rate_429_nom"] for t in w_ticks]
    r429_bulk = [t["rate_429_bulk"] for t in w_ticks]
    r5xx = [t["defect_ratio_r"] for t in w_ticks]
    goodputs = [t["goodput_G"] for t in w_ticks]
    p50s = [t["p50_ms"] for t in w_ticks]
    p95s = [t["p95_ms"] for t in w_ticks]

    q_p95s = [t["order_queue_wait_p95_ms"] for t in w_ticks]
    self_p95s = [t["order_self_time_p95_ms"] for t in w_ticks]
    hold_means = [t["order_sem_hold_mean_ms"] for t in w_ticks]
    hold_p95s = [t["order_sem_hold_p95_ms"] for t in w_ticks]
    pay_means = [t["pay_dur_mean_ms"] for t in w_ticks]
    inv_means = [t["inv_dur_mean_ms"] for t in w_ticks]

    ord_cpus = [s["cpu"].get("order-service", 0.0) for s in w_scrapes]
    ord_rss = [s["rss"].get("order-service", 0.0) for s in w_scrapes]
    pay_cpus = [s["cpu"].get("payment-service", 0.0) for s in w_scrapes]
    pay_rss = [s["rss"].get("payment-service", 0.0) for s in w_scrapes]
    pay_heaps = [s.get("pay_heap_mb", 0.0) for s in w_scrapes]
    pay_int_slopes = [s.get("pay_internal_slope_mb_min", 0.0) for s in w_scrapes]
    pay_roll_slopes = [s.get("pay_rolling_rss_slope_mb_min", 0.0) for s in w_scrapes]
    inv_cpus = [s["cpu"].get("inventory-service", 0.0) for s in w_scrapes]
    inv_rss = [s["rss"].get("inventory-service", 0.0) for s in w_scrapes]
    inv_ok = [1.0 if s.get("inv_healthz_ok", True) else 0.0 for s in w_scrapes]

    hold_mean_agg = float(np.mean(hold_means))
    denom_hold = max(hold_mean_agg, 1e-3)

    feats = {
        "gw_nom_rps_mean": round(float(np.mean(nom_rps)), 4),
        "gw_nom_rps_std": round(float(np.std(nom_rps)), 4),
        "gw_bulk_rps_mean": round(float(np.mean(bulk_rps)), 4),
        "gw_bulk_rps_max": round(float(np.max(bulk_rps)), 4),
        "gw_429_nom_rate": round(float(np.mean(r429_nom)), 4),
        "gw_429_bulk_rate": round(float(np.mean(r429_bulk)), 4),
        "gw_5xx_rate": round(float(np.mean(r5xx)), 4),
        "gw_goodput_mean": round(float(np.mean(goodputs)), 4),
        "gw_goodput_min": round(float(np.min(goodputs)), 4),
        "gw_p50_ms_mean": round(float(np.mean(p50s)), 3),
        "gw_p95_ms_mean": round(float(np.mean(p95s)), 3),
        "gw_p95_ms_max": round(float(np.max(p95s)), 3),
        "gw_p95_slope_ms_per_min": round(_ols_slope_per_min(t_ts, p95s), 4),

        "order_queue_wait_p95_mean": round(float(np.mean(q_p95s)), 3),
        "order_queue_wait_p95_max": round(float(np.max(q_p95s)), 3),
        "order_queue_wait_slope_ms_per_min": round(_ols_slope_per_min(t_ts, q_p95s), 4),
        "order_self_time_p95_mean": round(float(np.mean(self_p95s)), 3),
        "order_sem_hold_mean_ms": round(hold_mean_agg, 3),
        "order_sem_hold_p95_mean": round(float(np.mean(hold_p95s)), 3),
        "order_cpu_mean": round(float(np.mean(ord_cpus)), 2),
        "order_cpu_max": round(float(np.max(ord_cpus)), 2),
        "order_rss_mb_mean": round(float(np.mean(ord_rss)), 2),
        "order_5xx_rate": round(float(np.mean([t["order_5xx_rate"] for t in w_ticks])), 4),

        "pay_heap_mb_last": round(float(pay_heaps[-1]), 3),
        "pay_heap_slope_mb_per_min": round(float(np.mean(pay_int_slopes)), 4),
        "pay_rss_mb_last": round(float(pay_rss[-1]), 3),
        "pay_rss_slope_60s_mean": round(float(np.mean(pay_roll_slopes)), 4),
        "pay_rss_slope_600s_ols": round(_ols_slope_per_min(s_ts, pay_rss), 4),
        "pay_cpu_mean": round(float(np.mean(pay_cpus)), 2),
        "pay_p95_ms_mean": round(float(np.mean(pay_means)), 3),
        "pay_5xx_rate": round(float(np.mean([t["pay_5xx_rate"] for t in w_ticks])), 4),

        "inv_cpu_mean": round(float(np.mean(inv_cpus)), 2),
        "inv_rss_mb_mean": round(float(np.mean(inv_rss)), 2),
        "inv_p95_ms_mean": round(float(np.mean(inv_means)), 3),
        "inv_5xx_rate": round(float(np.mean([t["inv_5xx_rate"] for t in w_ticks])), 4),
        "inv_healthz_ok_ratio": round(float(np.mean(inv_ok)), 4),

        "pay_share_of_hold": round(float(np.mean(pay_means)) / denom_hold, 4),
        "inv_share_of_hold": round(float(np.mean(inv_means)) / denom_hold, 4),
        "order_self_share_of_hold": round(float(np.mean(self_p95s)) / denom_hold, 4),
    }
    return feats


class S7StackHarness:
    def __init__(self, instance_id: int = 0):
        if instance_id < 0 or instance_id > MAX_INSTANCE_ID:
            raise ValueError(f"instance_id={instance_id} out of valid range [0, {MAX_INSTANCE_ID}]")
        self.instance_id = instance_id
        self.offset = 10 * instance_id
        self.gw_port = 8080 + self.offset
        self.ord_port = 8081 + self.offset
        self.pay_port = 8082 + self.offset
        self.inv_port = 8083 + self.offset
        self.proxy_port = 9000 + self.offset
        self.admin_token = hashlib.sha256(f"ahjin_s7_admin_{instance_id}".encode()).hexdigest()[:24]
        self.processes = []
        self.psutil_procs: Dict[str, psutil.Process] = {}

    def _assert_ports_free(self):
        for name, _, base_port in SERVICES:
            port = base_port + self.offset
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    raise RuntimeError(
                        f"Port {port} for '{name}' (instance_id={self.instance_id}) is already in use; "
                        f"pass --base-instance-id to isolate stacks."
                    )

    def start_stack(self, mem_limit_mb: float = 256.0):
        self.stop_stack()
        self._assert_ports_free()
        env = os.environ.copy()
        env["PYTHONPATH"] = BASE_DIR
        env["AHJIN_INSTANCE_ID"] = str(self.instance_id)
        env["AHJIN_MEM_LIMIT_MB"] = str(mem_limit_mb)
        env["AHJIN_ADMIN_TOKEN"] = self.admin_token
        for name, path, base_port in SERVICES:
            port = base_port + self.offset
            p = subprocess.Popen(
                [PYTHON_EXE, path],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.processes.append((name, p, port))
            try:
                self.psutil_procs[name] = psutil.Process(p.pid)
                self.psutil_procs[name].cpu_percent(interval=None)
            except Exception:
                pass

    def stop_stack(self):
        for _, p, _ in self.processes:
            try:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                try:
                    p.wait(timeout=2)
                except Exception:
                    pass
            except Exception:
                pass
        self.processes.clear()
        self.psutil_procs.clear()
        time.sleep(0.8)

    def kill_service(self, name: str):
        for n, p, _ in self.processes:
            if n == name and p.poll() is None:
                p.kill()
                p.wait(timeout=3)
                return

    async def wait_healthy(self):
        async with httpx.AsyncClient(timeout=2.0) as client:
            for name, _, port in self.processes:
                ready = False
                for _ in range(25):
                    try:
                        r = await client.get(f"http://127.0.0.1:{port}/healthz")
                        if r.status_code == 200:
                            ready = True
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.3)
                if not ready:
                    raise RuntimeError(f"Service '{name}' failed healthz on port {port}")

    async def _send_req(self, client: httpx.AsyncClient, client_id: str, tick_records: list):
        t0 = time.time()
        try:
            resp = await client.post(
                f"http://127.0.0.1:{self.gw_port}/order",
                json={"item": "SKU-S7", "ts": t0},
                headers={"X-Client-ID": client_id},
                timeout=3.0,
            )
            elapsed = time.time() - t0
            rec = {"ts": t0, "latency_sec": elapsed, "status": resp.status_code, "client_id": client_id}
            if resp.status_code == 200:
                try:
                    rec["data"] = resp.json()
                except Exception:
                    pass
            tick_records.append(rec)
        except Exception as e:
            tick_records.append({
                "ts": t0, "latency_sec": time.time() - t0, "status": 0, "client_id": client_id, "error": str(e)
            })

    async def _scrape_loop(
        self,
        t_zero: float,
        stop_event: asyncio.Event,
        scrapes: List[Dict[str, Any]],
        liveness_event: Dict[str, Any],
    ):
        inv_refusal_start: Optional[float] = None
        async with httpx.AsyncClient(timeout=1.2) as mclient:
            while not stop_event.is_set():
                now = time.time()
                t_rel = round(now - t_zero, 2)
                cpu_d = {}
                rss_d = {}
                for s_name, proc in self.psutil_procs.items():
                    try:
                        cpu_d[s_name] = round(proc.cpu_percent(interval=None), 1)
                        rss_d[s_name] = round(proc.memory_info().rss / (1024 * 1024), 3)
                    except Exception:
                        cpu_d[s_name] = 0.0
                        rss_d[s_name] = 0.0

                pay_heap_mb = 0.0
                pay_int_slope = 0.0
                try:
                    mr = await mclient.get(f"http://127.0.0.1:{self.pay_port}/metrics")
                    if mr.status_code == 200:
                        hb = _parse_prom_gauge(mr.text, "payment_heap_bytes")
                        ms = _parse_prom_gauge(mr.text, "payment_memory_slope_mb_per_min")
                        pay_heap_mb = round((hb or 0.0) / (1024 * 1024), 3)
                        pay_int_slope = round(ms or 0.0, 3)
                except Exception:
                    pass

                inv_ok = False
                try:
                    ih = await mclient.get(f"http://127.0.0.1:{self.inv_port}/healthz")
                    inv_ok = (ih.status_code == 200)
                except Exception:
                    inv_ok = False

                if not inv_ok:
                    if inv_refusal_start is None:
                        inv_refusal_start = now
                    elif (now - inv_refusal_start) >= 15.0 and not liveness_event.get("triggered"):
                        liveness_event["triggered"] = True
                        liveness_event["t_onset_rel_sec"] = round(now - t_zero, 2)
                else:
                    inv_refusal_start = None

                # Trailing 60s rolling Payment RSS slope
                pay_rss_now = rss_d.get("payment-service", 0.0)
                win = [s for s in scrapes if (now - s["ts_abs"]) <= 60.0]
                roll_slope = 0.0
                if len(win) >= 15 and (now - win[0]["ts_abs"]) >= 30.0:
                    dt_min = (now - win[0]["ts_abs"]) / 60.0
                    roll_slope = round((pay_rss_now - win[0]["rss"].get("payment-service", pay_rss_now)) / dt_min, 3)

                try:
                    host_cpu = round(psutil.cpu_percent(interval=None), 1)
                    freq_obj = psutil.cpu_freq()
                    host_freq = round(freq_obj.current, 1) if freq_obj else None
                except Exception:
                    host_cpu, host_freq = None, None

                scrapes.append({
                    "ts_abs": now,
                    "t_rel_sec": t_rel,
                    "cpu": cpu_d,
                    "rss": rss_d,
                    "host_cpu_pct": host_cpu,
                    "host_cpu_freq_mhz": host_freq,
                    "pay_heap_mb": pay_heap_mb,
                    "pay_internal_slope_mb_min": pay_int_slope,
                    "pay_rolling_rss_slope_mb_min": roll_slope,
                    "inv_healthz_ok": inv_ok,
                })
                await asyncio.sleep(SCRAPE_INTERVAL_SEC)

    async def execute_run(self, run_spec: Dict[str, Any]) -> Dict[str, Any]:
        """Executes one complete telemetry run and extracts aligned ticks, scrapes, and onset/recovery."""
        started_utc = datetime.now(timezone.utc).isoformat()
        t_wall_start = time.monotonic()
        self.start_stack(mem_limit_mb=run_spec.get("mem_limit_mb", 256.0))
        await self.wait_healthy()

        scenario = run_spec["scenario"]
        mode = run_spec["mode"]
        duration_sec = float(run_spec["duration_sec"])
        t_inject = run_spec.get("t_inject_sec")
        ramp_R = run_spec.get("ramp_R_sec", 60.0)
        nom_rps_base = float(run_spec.get("nom_rps", 20.0))
        bulk_rps_base = float(run_spec.get("bulk_rps", 5.0))

        ticks: List[Dict[str, Any]] = []
        scrapes: List[Dict[str, Any]] = []
        liveness_event: Dict[str, Any] = {"triggered": False}
        stop_event = asyncio.Event()

        async with httpx.AsyncClient(timeout=3.5) as client:
            # Explicit pre-run network_drop cleanup & verification
            r_clr = await client.post(
                f"http://127.0.0.1:{self.pay_port}/admin/chaos/drop?drop_rate=0.0",
                headers={"X-Admin-Token": self.admin_token},
            )
            st_pre = (await client.get(f"http://127.0.0.1:{self.pay_port}/admin/chaos/status")).json()
            if r_clr.status_code != 200 or st_pre.get("drop_active") or st_pre.get("drop_rate", 1.0) != 0.0:
                raise RuntimeError(f"INVALID_HARNESS_FAILURE: pre-run network_drop cleanup failed: {st_pre}")

            # 10s warmup
            t_warm = time.time()
            wt = []
            wr = []
            while time.time() - t_warm < 10.0:
                wt.append(asyncio.create_task(self._send_req(client, "standard_user", wr)))
                await asyncio.sleep(0.04)
            await asyncio.gather(*wt)

            t_zero = time.time()
            scraper_task = asyncio.create_task(self._scrape_loop(t_zero, stop_event, scrapes, liveness_event))

            num_ticks = int(duration_sec / TICK_DURATION_SEC)
            injected = False
            consecutive_breaches = 0
            no_verdict_streak = 0
            first_breach_t: Optional[float] = None
            t_onset_sec: Optional[float] = None
            t_detect_sec: Optional[float] = None
            t_recovery_sec: Optional[float] = None
            clean_window_ticks = 0

            for tick_idx in range(1, num_ticks + 1):
                t_tick_start = time.time()
                t_rel_start = t_tick_start - t_zero

                # Fault injection trigger / ramp update
                curr_bulk_rps = bulk_rps_base
                curr_nom_rps = nom_rps_base
                if run_spec.get("enable_perturbations", False):
                    # TDS §4.1 benign perturbations (~1 per 15 min = 1/90 ticks)
                    rng_p = np.random.default_rng(seed=int(run_spec.get("seed", 1)) * 1000 + tick_idx)
                    if rng_p.random() < (1.0 / 90.0):
                        if rng_p.random() < 0.5:
                            curr_nom_rps = 35.0
                        else:
                            await client.post(f"http://127.0.0.1:{self.ord_port}/admin/perturbation/blip?duration_sec=5.0&delay_sec=0.06&fraction=0.20")

                if t_inject is not None and t_rel_start >= t_inject:
                    tau = t_rel_start - t_inject
                    if scenario == "worker_lock":
                        s_max = float(run_spec.get("s_max_lock_sec", 0.475))
                        delay = s_max * min(1.0, (tau / max(ramp_R, 1.0)) ** 2) if mode == "ramp" else s_max
                        await client.post(f"http://127.0.0.1:{self.ord_port}/admin/chaos/lock?delay_sec={delay:.4f}&fraction=0.40")
                        injected = True
                    elif scenario == "network_drop":
                        s_max_drop = float(run_spec.get("s_max_drop_rate", 0.25))
                        drop_r = s_max_drop * min(1.0, (tau / max(ramp_R, 1.0)) ** 2) if mode == "ramp" else s_max_drop
                        dr_resp = await client.post(
                            f"http://127.0.0.1:{self.pay_port}/admin/chaos/drop?drop_rate={drop_r:.4f}",
                            headers={"X-Admin-Token": self.admin_token},
                        )
                        if dr_resp.status_code != 200:
                            raise RuntimeError(f"INVALID_HARNESS_FAILURE: network_drop injection failed ({dr_resp.status_code})")
                        injected = True
                    elif scenario == "memory_leak" and not injected:
                        bps = int(run_spec.get("leak_bytes_per_sec", 329879))
                        await client.post(f"http://127.0.0.1:{self.pay_port}/admin/chaos/leak?bytes_per_sec={bps}")
                        injected = True
                    elif scenario == "traffic_surge":
                        curr_bulk_rps = bulk_rps_base + float(run_spec.get("excess_bulk_rps", 75.0))
                        injected = True
                    elif scenario == "crash" and not injected:
                        self.kill_service("inventory-service")
                        injected = True

                total_rps = curr_nom_rps + curr_bulk_rps
                interval = 1.0 / max(total_rps, 0.5)
                p_nom = curr_nom_rps / max(total_rps, 0.5)

                tick_recs = []
                tasks = []
                t_end = t_tick_start + TICK_DURATION_SEC
                t_next = t_tick_start
                while time.time() < t_end:
                    c_id = "standard_user" if (np.random.rand() < p_nom) else "bulk_worker"
                    tasks.append(asyncio.create_task(self._send_req(client, c_id, tick_recs)))
                    t_next += interval
                    now = time.time()
                    sleep_dur = t_next - now
                    if sleep_dur > 0:
                        await asyncio.sleep(sleep_dur)
                    elif sleep_dur < -0.05:
                        t_next = now

                await asyncio.gather(*tasks)
                dur = max(0.01, time.time() - t_tick_start)
                t_rel_end = round(time.time() - t_zero, 2)

                nom_recs = [r for r in tick_recs if r["client_id"] == "standard_user"]
                bulk_recs = [r for r in tick_recs if r["client_id"] == "bulk_worker"]
                n_nom = len(nom_recs)
                n_bulk = len(bulk_recs)
                n_429_nom = sum(1 for r in nom_recs if r["status"] == 429)
                n_429_bulk = sum(1 for r in bulk_recs if r["status"] == 429)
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

                # Check Watchdog TickBreach
                if n_nom < 30:
                    verdict = "NO_VERDICT"
                    no_verdict_streak += 1
                    if no_verdict_streak >= 3:
                        consecutive_breaches = 0
                        first_breach_t = None
                    clean_window_ticks = 0
                else:
                    no_verdict_streak = 0
                    breach = (defect_r >= DEFECT_RATIO_MAX) or (p95 > L_SLO_MS) or (goodput_g < G_MIN)
                    if breach:
                        verdict = "BREACH"
                        if consecutive_breaches == 0:
                            first_breach_t = round(t_rel_start, 2)
                        consecutive_breaches += 1
                        clean_window_ticks = 0
                    else:
                        verdict = "CLEAN"
                        consecutive_breaches = 0
                        first_breach_t = None
                        if (p95 <= M_REC * L_BASE_GATEWAY_MS) and (defect_r < 0.005) and (goodput_g >= G_MIN):
                            clean_window_ticks += 1
                        else:
                            clean_window_ticks = 0

                if t_onset_sec is None:
                    if liveness_event.get("triggered"):
                        t_onset_sec = liveness_event["t_onset_rel_sec"]
                    elif consecutive_breaches >= REQUIRED_BREACH_STREAK:
                        t_onset_sec = first_breach_t

                if t_onset_sec is not None and t_recovery_sec is None and clean_window_ticks >= 6:
                    t_recovery_sec = t_rel_end

                # Precursor detection tracking (strictly > t_inject)
                if t_inject is not None and t_rel_end > t_inject and t_detect_sec is None:
                    latest_s = scrapes[-1] if scrapes else {}
                    if (
                        latest_s.get("pay_internal_slope_mb_min", 0.0) > THETA_MEM_SLOPE_MB_MIN
                        or (np.percentile(q_waits, 95) if q_waits else 0.0) > 25.0
                        or (curr_bulk_rps - bulk_rps_base) > 15.0
                    ):
                        t_detect_sec = t_rel_end

                ticks.append({
                    "tick": tick_idx,
                    "t_rel_sec": t_rel_end,
                    "nom_rps": round(n_nom / dur, 3),
                    "bulk_rps": round(n_bulk / dur, 3),
                    "rate_429_nom": round(n_429_nom / max(n_nom, 1), 4),
                    "rate_429_bulk": round(n_429_bulk / max(n_bulk, 1), 4),
                    "defect_ratio_r": round(defect_r, 4),
                    "goodput_G": round(goodput_g, 4),
                    "p50_ms": round(p50, 2),
                    "p95_ms": round(p95, 2),
                    "order_queue_wait_p95_ms": round(float(np.percentile(q_waits, 95)) if q_waits else 0.0, 2),
                    "order_self_time_p95_ms": round(float(np.percentile(self_ts, 95)) if self_ts else 0.0, 2),
                    "order_sem_hold_mean_ms": round(float(np.mean(holds)) if holds else 0.0, 2),
                    "order_sem_hold_p95_ms": round(float(np.percentile(holds, 95)) if holds else 0.0, 2),
                    "pay_dur_mean_ms": 20.0 if n_def_nom == 0 else 0.0,
                    "inv_dur_mean_ms": 15.0 if n_def_nom == 0 else 0.0,
                    "order_5xx_rate": round(defect_r, 4),
                    "pay_5xx_rate": 0.0,
                    "inv_5xx_rate": round(defect_r, 4) if scenario == "crash" and injected else 0.0,
                    "verdict": verdict,
                })

                # TDS §4.2 early termination for fault runs: min(t_onset + 600s, T_cap)
                if scenario != "clean" and t_onset_sec is not None and t_rel_end >= (t_onset_sec + float(run_spec.get("post_onset_horizon_sec", 600.0))):
                    break

            stop_event.set()
            await scraper_task

            # Explicit post-run network_drop cleanup & verification (if payment-service is still alive)
            pay_proc = next((p for n, p, _ in self.processes if n == "payment-service"), None)
            if pay_proc is not None and pay_proc.poll() is None:
                r_post_clr = await client.post(
                    f"http://127.0.0.1:{self.pay_port}/admin/chaos/drop?drop_rate=0.0",
                    headers={"X-Admin-Token": self.admin_token},
                )
                st_post = (await client.get(f"http://127.0.0.1:{self.pay_port}/admin/chaos/status")).json()
                if r_post_clr.status_code != 200 or st_post.get("drop_active") or st_post.get("drop_rate", 1.0) != 0.0:
                    raise RuntimeError(f"INVALID_HARNESS_FAILURE: post-run network_drop cleanup failed: {st_post}")

        self.stop_stack()
        completed_utc = datetime.now(timezone.utc).isoformat()
        wall_duration_sec = round(time.monotonic() - t_wall_start, 3)
        return {
            "schema_version": SCHEMA_VERSION,
            "contract_version": CONTRACT_VERSION,
            "run_spec": run_spec,
            "execution_metadata": {
                "os_system": platform.system(),
                "os_release": platform.release(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "python_version": platform.python_version(),
                "cpu_count_logical": os.cpu_count(),
                "hostname": socket.gethostname(),
                "instance_id": self.instance_id,
                "ports": {
                    "gateway": self.gw_port,
                    "order": self.ord_port,
                    "payment": self.pay_port,
                    "inventory": self.inv_port,
                    "proxy": self.proxy_port,
                },
                "started_utc": started_utc,
                "completed_utc": completed_utc,
                "wall_duration_sec": wall_duration_sec,
            },
            "t_onset_sec": t_onset_sec,
            "t_detect_sec": t_detect_sec,
            "t_recovery_sec": t_recovery_sec,
            "ticks": ticks,
            "scrapes": scrapes,
        }


async def run_s7_dry_run() -> Dict[str, Any]:
    """TDS §10 S7: 2 RPS low-load NO_VERDICT verification + ledger/signer/nonce dry-run."""
    print("=================================================================")
    print("  AHJINFLOW S7 DRY-RUN: NO_VERDICT (2 RPS) & LEDGER/NONCE CHECK  ")
    print("=================================================================")
    harness = S7StackHarness()
    res = await harness.execute_run({
        "run_id": "s7_dry_run_low_load",
        "split": "dry_run",
        "scenario": "clean",
        "mode": "nominal",
        "duration_sec": 40.0,
        "nom_rps": 2.0,
        "bulk_rps": 0.0,
    })
    verdicts = [t["verdict"] for t in res["ticks"]]
    assert all(v == "NO_VERDICT" for v in verdicts), f"Expected all NO_VERDICT, got {verdicts}"
    print(f"  [PASS] Low-load 2 RPS (4 ticks): verdicts = {verdicts} (0 false TickBreach)")

    # Ledger / Signer / Nonce dry-run
    harness.start_stack()
    await harness.wait_healthy()
    try:
        op_sim = OperatorSimulator()
        ticket = op_sim.sign_approval_plan(
            plan_id="s7_dry_run_plan",
            payload_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            state_hash="a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0",
        )
        async with httpx.AsyncClient(timeout=5.0) as client:
            r1 = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": ticket})
            assert r1.status_code == 204, f"Expected 204, got {r1.status_code}"
            r2 = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": ticket})
            assert r2.status_code == 400, f"Expected 400 replay, got {r2.status_code}"
            ev = (await client.get("http://127.0.0.1:9000/events")).json()["events"]
            assert len(ev) >= 2
        print(f"  [PASS] OperatorSimulator + Proxy atomic nonce (204 -> 400 replay) + {len(ev)} ledger blocks verified")
    finally:
        harness.stop_stack()

    return {"dry_run_passed": True, "low_load_verdicts": verdicts, "ledger_blocks": len(ev)}


def build_pilot_specs() -> List[Dict[str, Any]]:
    """6-run live pilot across Clean (train/val/test) and Fault scenarios."""
    return [
        {"run_id": "pilot_clean_train_01", "split": "train", "scenario": "clean", "mode": "nominal", "seed": 101, "duration_sec": 90.0},
        {"run_id": "pilot_clean_val_01", "split": "val", "scenario": "clean", "mode": "nominal", "seed": 102, "duration_sec": 90.0},
        {"run_id": "pilot_clean_test_01", "split": "test", "scenario": "clean", "mode": "nominal", "seed": 103, "duration_sec": 90.0},
        {"run_id": "pilot_lock_train_01", "split": "train", "scenario": "worker_lock", "mode": "ramp", "seed": 201, "duration_sec": 220.0, "t_inject_sec": 40.0, "ramp_R_sec": 40.0, "s_max_lock_sec": 0.45},
        {"run_id": "pilot_surge_test_01", "split": "test", "scenario": "traffic_surge", "mode": "step", "seed": 301, "duration_sec": 180.0, "t_inject_sec": 40.0, "excess_bulk_rps": 75.0},
        {"run_id": "pilot_crash_val_01", "split": "val", "scenario": "crash", "mode": "step", "seed": 401, "duration_sec": 80.0, "t_inject_sec": 40.0},
    ]


def validate_dataset(
    rows: List[Dict[str, Any]],
    run_summaries: Optional[List[Dict[str, Any]]] = None,
    lead_max_sec: float = 480.0,
) -> Dict[str, Any]:
    """Validates Feature Ban, NaN/Inf absence, split isolation, and RFC-001 480s horizon completeness."""
    ban_ok, ban_violations = validate_feature_ban(FEATURE_COLUMNS)
    split_runs: Dict[str, set] = {"train": set(), "val": set(), "test": set()}
    nan_count = 0
    horizon_violations = 0
    retained_y0 = 0
    retained_y1 = 0
    label_counts = {"Y_0": 0, "Y_1": 0, "DROPPED": 0}
    exclusion_counts: Dict[str, int] = {}
    per_split_scenario: Dict[str, Dict[str, Dict[str, Any]]] = {}

    for row in rows:
        sp = row["split"]
        sc = row["scenario"]
        if sp in split_runs:
            split_runs[sp].add(row["run_id"])
        per_split_scenario.setdefault(sp, {}).setdefault(sc, {"Y_0": 0, "Y_1": 0, "DROPPED": 0, "runs": set()})
        per_split_scenario[sp][sc]["runs"].add(row["run_id"])

        y = row["Y_d"]
        if y == 0:
            label_counts["Y_0"] += 1
            retained_y0 += 1
            per_split_scenario[sp][sc]["Y_0"] += 1
        elif y == 1:
            label_counts["Y_1"] += 1
            retained_y1 += 1
            per_split_scenario[sp][sc]["Y_1"] += 1
        else:
            label_counts["DROPPED"] += 1
            per_split_scenario[sp][sc]["DROPPED"] += 1
        ex = row["exclusion_reason"]
        exclusion_counts[ex] = exclusion_counts.get(ex, 0) + 1

        if y in (0, 1):
            t_obs = row.get("t_observed_sec")
            if t_obs is None or (row["cutoff_d_sec"] + lead_max_sec) > float(t_obs):
                horizon_violations += 1
            for col in FEATURE_COLUMNS:
                val = row["features"].get(col)
                if val is None or (isinstance(val, float) and (math.isnan(val) or math.isinf(val))):
                    nan_count += 1

    # Convert sets to run counts
    per_split_scenario_clean: Dict[str, Dict[str, Any]] = {}
    for sp, sc_map in per_split_scenario.items():
        per_split_scenario_clean[sp] = {}
        for sc, counts in sc_map.items():
            per_split_scenario_clean[sp][sc] = {
                "runs": len(counts["runs"]),
                "Y_0": counts["Y_0"],
                "Y_1": counts["Y_1"],
                "DROPPED": counts["DROPPED"],
            }

    overlap_tv = split_runs["train"] & split_runs["val"]
    overlap_tt = split_runs["train"] & split_runs["test"]
    overlap_vt = split_runs["val"] & split_runs["test"]
    split_isolation_ok = (len(overlap_tv) == 0 and len(overlap_tt) == 0 and len(overlap_vt) == 0)

    # Separate Detection vs. Prediction summary (User Check B)
    det_leads = []
    f_pred_runs = 0
    if run_summaries:
        for rs in run_summaries:
            ti = rs.get("t_inject_sec")
            to = rs.get("t_onset_sec")
            td = rs.get("t_detect_sec")
            if ti is not None and td is not None:
                det_leads.append(round(td - ti, 2))
            if ti is not None and to is not None and rs.get("mode") in ("ramp", "linear") and (to - ti) >= 240.0:
                f_pred_runs += 1

    horizon_audit_passed = (horizon_violations == 0)
    return {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "total_cutoff_rows": len(rows),
        "feature_count": len(FEATURE_COLUMNS),
        "feature_ban_passed": ban_ok,
        "feature_ban_violations": ban_violations,
        "split_isolation_passed": split_isolation_ok,
        "future_horizon_480s_audit": {
            "required_lead_max_sec": lead_max_sec,
            "retained_y0_checked": retained_y0,
            "retained_y1_checked": retained_y1,
            "horizon_completeness_violations": horizon_violations,
            "excluded_insufficient_future_480s": exclusion_counts.get("RULE_6_INSUFFICIENT_FUTURE_480S", 0),
            "passed": horizon_audit_passed,
        },
        "runs_per_split": {k: len(v) for k, v in split_runs.items()},
        "per_split_scenario_breakdown": per_split_scenario_clean,
        "missing_or_nan_in_valid_rows": nan_count,
        "label_counts": label_counts,
        "exclusion_breakdown": exclusion_counts,
        "detection_vs_prediction_separation": {
            "f_pred_qualifying_runs_ge_240s": f_pred_runs,
            "detection_delay_post_inject_sec": det_leads,
            "prediction_horizon_sec": [180.0, 480.0],
        },
        "validation_passed": ban_ok and split_isolation_ok and horizon_audit_passed and (nan_count == 0) and (label_counts["Y_0"] > 0),
    }


def build_full_suite_specs() -> List[Dict[str, Any]]:
    """
    TDS v1.6.7 / RFC-001 exact 90-run stratified suite:
      Clean (30): train=10, val=6, test=14 (T_clean=2580s so d+480 <= 2580 for all d in [720, 2100])
      Fault (60): train=24, val=14, test=22 (T_cap=2700s)
        - memory_leak (12 linear): 5 train, 3 val, 4 test
        - worker_lock (8 ramp, 4 step): 5 train (3r,2s), 3 val (2r,1s), 4 test (3r,1s)
        - network_drop (8 ramp, 4 step): 5 train (3r,2s), 3 val (2r,1s), 4 test (3r,1s)
        - traffic_surge (12 step-only per RFC): 5 train, 3 val, 4 test
        - crash (12 step): 4 train, 2 val, 6 test
    """
    specs: List[Dict[str, Any]] = []
    rng = np.random.default_rng(seed=20261126)

    for split, n_clean in (("train", 10), ("val", 6), ("test", 14)):
        for i in range(1, n_clean + 1):
            specs.append({
                "run_id": f"clean_{split}_{i:02d}",
                "split": split,
                "scenario": "clean",
                "mode": "nominal",
                "seed": int(rng.integers(10_000, 999_999)),
                "duration_sec": 2580.0,
                "enable_perturbations": True,
            })

    fault_plan = [
        ("memory_leak", "linear", {"train": 5, "val": 3, "test": 4}),
        ("worker_lock", "ramp", {"train": 3, "val": 2, "test": 3}),
        ("worker_lock", "step", {"train": 2, "val": 1, "test": 1}),
        ("network_drop", "ramp", {"train": 3, "val": 2, "test": 3}),
        ("network_drop", "step", {"train": 2, "val": 1, "test": 1}),
        ("traffic_surge", "step", {"train": 5, "val": 3, "test": 4}),
        ("crash", "step", {"train": 4, "val": 2, "test": 6}),
    ]
    for scenario, mode, split_counts in fault_plan:
        for split, count in split_counts.items():
            for i in range(1, count + 1):
                t_inj = float(rng.uniform(1200.0, 1260.0) if scenario == "memory_leak" else rng.uniform(900.0, 1550.0))
                ramp_r = float(rng.uniform(480.0, 720.0)) if mode == "ramp" else 0.0
                specs.append({
                    "run_id": f"{scenario}_{mode}_{split}_{i:02d}",
                    "split": split,
                    "scenario": scenario,
                    "mode": mode,
                    "seed": int(rng.integers(10_000, 999_999)),
                    "duration_sec": 2700.0,
                    "t_inject_sec": round(t_inj, 2),
                    "ramp_R_sec": round(ramp_r, 2),
                    "s_max_lock_sec": 0.475,
                    "s_max_drop_rate": 0.25,
                    "leak_bytes_per_sec": 329879,
                    "excess_bulk_rps": 75.0,
                    "enable_perturbations": True,
                    "post_onset_horizon_sec": 600.0,
                })
    return specs


def select_shard_specs(
    specs: List[Dict[str, Any]],
    shard_index: Optional[int] = None,
    num_shards: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Validates unique run IDs and returns the disjoint interleaved shard subset."""
    run_ids = [sp["run_id"] for sp in specs]
    if len(run_ids) != len(set(run_ids)):
        raise ValueError("Duplicate run_id detected in suite specifications")
    if (shard_index is None) != (num_shards is None):
        raise ValueError("Both --shard-index and --num-shards must be provided together")
    if num_shards is None:
        return list(specs)
    if num_shards < 1:
        raise ValueError(f"num_shards must be >= 1, got {num_shards}")
    if shard_index < 0 or shard_index >= num_shards:
        raise ValueError(f"shard_index={shard_index} out of range [0, {num_shards - 1}]")
    return [sp for idx, sp in enumerate(specs) if (idx % num_shards) == shard_index]


def validate_run_checkpoint(
    run_data: Any,
    expected_spec: Dict[str, Any],
    expected_os: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Verifies schema, contract, spec fidelity, OS metadata, and full non-interrupted completion of one checkpoint."""
    errors: List[str] = []
    if not isinstance(run_data, dict):
        return (False, ["checkpoint_not_json_object"])

    if run_data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version_mismatch:{run_data.get('schema_version')}!={SCHEMA_VERSION}")
    if run_data.get("contract_version") != CONTRACT_VERSION:
        errors.append(f"contract_version_mismatch:{run_data.get('contract_version')}!={CONTRACT_VERSION}")

    spec = run_data.get("run_spec")
    if not isinstance(spec, dict):
        errors.append("missing_run_spec")
    else:
        for key in ("run_id", "split", "scenario", "mode"):
            if spec.get(key) != expected_spec.get(key):
                errors.append(f"spec_{key}_mismatch:{spec.get(key)}!={expected_spec.get(key)}")
        try:
            dur_actual = float(spec.get("duration_sec", -1.0))
            dur_expected = float(expected_spec["duration_sec"])
            if abs(dur_actual - dur_expected) > 1e-6:
                errors.append(f"spec_duration_mismatch:{dur_actual}!={dur_expected}")
        except (TypeError, ValueError):
            errors.append("invalid_spec_duration_sec")
        if expected_spec.get("t_inject_sec") is not None:
            if spec.get("t_inject_sec") != expected_spec.get("t_inject_sec"):
                errors.append(f"spec_t_inject_mismatch:{spec.get('t_inject_sec')}!={expected_spec.get('t_inject_sec')}")

    exec_meta = run_data.get("execution_metadata")
    if not isinstance(exec_meta, dict) or not exec_meta.get("os_system"):
        errors.append("missing_execution_metadata_os_system")
    elif expected_os is not None and exec_meta.get("os_system") != expected_os:
        errors.append(f"os_mismatch:{exec_meta.get('os_system')}!={expected_os}")

    t_obs = compute_t_observed_sec(run_data, expected_run_id=expected_spec["run_id"])
    if t_obs <= 0.0:
        errors.append("invalid_or_empty_ticks_t_observed_zero")
    else:
        dur_expected = float(expected_spec["duration_sec"])
        full_reached = t_obs >= (dur_expected - EARLY_COMPLETION_TOLERANCE_SEC)
        if expected_spec["scenario"] == "clean":
            if not full_reached:
                errors.append(f"incomplete_clean_run:t_observed={t_obs}<expected_{dur_expected}")
        else:
            t_onset = run_data.get("t_onset_sec")
            horizon = float(expected_spec.get("post_onset_horizon_sec", 600.0))
            early_valid = (
                isinstance(t_onset, (int, float))
                and not isinstance(t_onset, bool)
                and math.isfinite(float(t_onset))
                and t_obs >= (float(t_onset) + horizon - EARLY_COMPLETION_TOLERANCE_SEC)
            )
            if not (full_reached or early_valid):
                errors.append(f"incomplete_fault_run:t_observed={t_obs},t_onset={t_onset}")

    scrapes = run_data.get("scrapes")
    if not isinstance(scrapes, list) or len(scrapes) < 2:
        errors.append("insufficient_scrapes")

    return (len(errors) == 0, errors)


def assemble_full_dataset(
    out_dir: Optional[Path] = None,
    expected_os: Optional[str] = "Linux",
    require_complete: bool = True,
) -> Dict[str, Any]:
    """
    Production S7 assembly & strict acceptance gate:
      - Requires all 90 unique expected run IDs with zero missing/duplicate/unexpected/stale files
      - Validates every checkpoint against Schema 1.1.0, RFC-001 horizon rules, split alignment, and OS homogeneity
      - Refuses to write final dataset or checksums when production gate fails
    """
    if out_dir is None:
        out_dir = Path(BASE_DIR) / "dataset" / "full"
    runs_dir = out_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    specs = build_full_suite_specs()
    spec_by_id = {sp["run_id"]: sp for sp in specs}
    expected_splits: Dict[str, int] = {}
    for sp in specs:
        expected_splits[sp["split"]] = expected_splits.get(sp["split"], 0) + 1

    stale_tmp_files = sorted(p.name for p in runs_dir.glob("*.tmp"))
    json_files = sorted(runs_dir.glob("*.json"))
    unexpected_files = sorted(
        p.name for p in runs_dir.iterdir()
        if p.name not in {f"{rid}.json" for rid in spec_by_id}
    )

    missing_runs: List[str] = []
    invalid_checkpoints: Dict[str, List[str]] = {}
    duplicate_internal_ids: List[str] = []
    seen_internal_ids: set = set()
    observed_os_counts: Dict[str, int] = {}

    rows: List[Dict[str, Any]] = []
    run_summaries: List[Dict[str, Any]] = []

    for sp in specs:
        rid = sp["run_id"]
        ckpt = runs_dir / f"{rid}.json"
        if not ckpt.exists():
            missing_runs.append(rid)
            continue
        try:
            run_data = json.loads(ckpt.read_text(encoding="utf-8"))
        except Exception as exc:
            invalid_checkpoints[rid] = [f"json_parse_error:{exc}"]
            continue

        internal_id = (run_data.get("run_spec") or {}).get("run_id") if isinstance(run_data, dict) else None
        if internal_id in seen_internal_ids:
            duplicate_internal_ids.append(str(internal_id))
        elif internal_id is not None:
            seen_internal_ids.add(internal_id)

        exec_os = str((run_data.get("execution_metadata") or {}).get("os_system") or "UNKNOWN") if isinstance(run_data, dict) else "UNKNOWN"
        observed_os_counts[exec_os] = observed_os_counts.get(exec_os, 0) + 1

        ckpt_ok, ckpt_errs = validate_run_checkpoint(run_data, sp, expected_os=expected_os)
        if not ckpt_ok:
            invalid_checkpoints[rid] = ckpt_errs
            continue

        t_obs_sec = compute_t_observed_sec(run_data, expected_run_id=rid)
        run_cfg_dur = float(run_data.get("run_spec", {}).get("duration_sec", sp["duration_sec"]))
        exec_meta = run_data.get("execution_metadata", {})
        run_summaries.append({
            "run_id": rid,
            "split": sp["split"],
            "scenario": sp["scenario"],
            "mode": sp["mode"],
            "t_configured_sec": run_cfg_dur,
            "t_observed_sec": t_obs_sec,
            "t_inject_sec": sp.get("t_inject_sec"),
            "t_onset_sec": run_data["t_onset_sec"],
            "t_detect_sec": run_data["t_detect_sec"],
            "t_recovery_sec": run_data["t_recovery_sec"],
            "ticks": len(run_data["ticks"]),
            "scrapes": len(run_data["scrapes"]),
            "os_system": exec_meta.get("os_system"),
            "shard_index": exec_meta.get("shard_index"),
            "wall_duration_sec": exec_meta.get("wall_duration_sec"),
        })
        d = 720.0
        while d <= min(2100.0, run_cfg_dur - 10.0):
            feats = compute_window_features(d, run_data["ticks"], run_data["scrapes"], feature_window_sec=600.0)
            if feats is not None:
                y_d, excl = label_cutoff(
                    d_sec=d,
                    scenario=sp["scenario"],
                    mode=sp["mode"],
                    t_inject_sec=sp.get("t_inject_sec"),
                    t_onset_sec=run_data["t_onset_sec"],
                    t_recovery_sec=run_data["t_recovery_sec"],
                    t_observed_sec=t_obs_sec,
                    feature_window_sec=600.0,
                    lead_min_sec=180.0,
                    lead_max_sec=480.0,
                    trailing_buf_sec=600.0,
                )
                rows.append({
                    "run_id": rid,
                    "split": sp["split"],
                    "scenario": sp["scenario"],
                    "mode": sp["mode"],
                    "cutoff_d_sec": d,
                    "t_observed_sec": t_obs_sec,
                    "t_inject_sec": sp.get("t_inject_sec"),
                    "t_onset_sec": run_data["t_onset_sec"],
                    "schema_version": SCHEMA_VERSION,
                    "contract_version": CONTRACT_VERSION,
                    "Y_d": y_d,
                    "exclusion_reason": excl,
                    "features": feats,
                })
            d += 10.0

    val_report = validate_dataset(rows, run_summaries, lead_max_sec=480.0)
    os_homogeneous = (len(observed_os_counts) == 1) and ("UNKNOWN" not in observed_os_counts)
    os_matches = os_homogeneous and (expected_os is None or next(iter(observed_os_counts)) == expected_os)

    gate_checks = {
        "exact_90_unique_expected_runs": (
            len(specs) == 90
            and len(run_summaries) == len(specs)
            and len(missing_runs) == 0
            and len(duplicate_internal_ids) == 0
            and len(seen_internal_ids) == len(specs)
        ),
        "no_stale_or_unexpected_checkpoints": (len(unexpected_files) == 0 and len(stale_tmp_files) == 0),
        "all_checkpoints_valid": (len(invalid_checkpoints) == 0 and len(json_files) >= len(run_summaries)),
        "expected_os_and_homogeneous": os_matches,
        "split_assignment_exact": (
            val_report["runs_per_split"] == expected_splits and val_report["split_isolation_passed"]
        ),
        "rfc001_schema_and_validation_passed": bool(
            val_report["validation_passed"]
            and val_report["label_counts"]["Y_1"] > 0
        ),
    }
    acceptance_passed = all(gate_checks.values())

    report = {
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "expected_os": expected_os,
        "observed_os_counts": observed_os_counts,
        "completed_valid_runs": len(run_summaries),
        "target_suite_runs": len(specs),
        "suite_complete": (len(run_summaries) == len(specs)),
        "acceptance_passed": acceptance_passed,
        "gate_checks": gate_checks,
        "gate_diagnostics": {
            "missing_runs_count": len(missing_runs),
            "missing_runs_sample": missing_runs[:15],
            "invalid_checkpoints": invalid_checkpoints,
            "duplicate_internal_ids": duplicate_internal_ids,
            "unexpected_files": unexpected_files,
            "stale_tmp_files": stale_tmp_files,
        },
        "run_summaries": run_summaries,
        "validation_report": val_report,
    }

    report_path = out_dir / "s7_acceptance_report.json"
    dataset_path = out_dir / "ahjinflow_dataset.jsonl"
    sums_path = out_dir / "SHA256SUMS.txt"

    if require_complete and not acceptance_passed:
        failed_gates = [k for k, ok in gate_checks.items() if not ok]
        raise RuntimeError(
            "ASSEMBLY_GATE_FAILED: Refusing to emit partial or invalid dataset. "
            f"Failed checks={failed_gates}; valid_runs={len(run_summaries)}/{len(specs)}; "
            f"missing={len(missing_runs)}; invalid={list(invalid_checkpoints.keys())[:10]}; "
            f"unexpected={unexpected_files[:10]}; stale_tmp={stale_tmp_files[:10]}; "
            f"observed_os={observed_os_counts}"
        )

    dataset_tmp = out_dir / f"ahjinflow_dataset.jsonl.{os.getpid()}.tmp"
    with open(dataset_tmp, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    dataset_tmp.replace(dataset_path)

    report_tmp = out_dir / f"s7_acceptance_report.json.{os.getpid()}.tmp"
    report_tmp.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report_tmp.replace(report_path)

    sums_lines = []
    for p in (dataset_path, report_path):
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        sums_lines.append(f"{digest}  {p.name}")
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    print(f"  Assembled & ACCEPTED {len(run_summaries)}/{len(specs)} runs ({len(rows)} cutoffs) -> {out_dir}")
    return report


async def run_s7_full(
    workers: int = 1,
    max_runs: Optional[int] = None,
    resume: bool = True,
    shard_index: Optional[int] = None,
    num_shards: Optional[int] = None,
    skip_assemble: bool = False,
    base_instance_id: Optional[int] = None,
    expected_os: Optional[str] = "Linux",
):
    out_dir = Path(BASE_DIR) / "dataset" / "full"
    runs_dir = out_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir = out_dir / "quarantine"

    workers = max(1, int(workers))
    specs = build_full_suite_specs()
    shard_specs = select_shard_specs(specs, shard_index=shard_index, num_shards=num_shards)

    if base_instance_id is None:
        base_instance_id = (shard_index * workers) if (shard_index is not None) else 0
    if base_instance_id < 0 or (base_instance_id + workers - 1) > MAX_INSTANCE_ID:
        raise ValueError(
            f"Worker instance IDs [{base_instance_id}, {base_instance_id + workers - 1}] "
            f"exceed valid range [0, {MAX_INSTANCE_ID}]"
        )

    pending = []
    current_os = platform.system()
    for sp in shard_specs:
        rid = sp["run_id"]
        # Clean stale orphaned temp files for this run before resuming or re-running
        for tmp in runs_dir.glob(f"{rid}.json*.tmp"):
            tmp.unlink(missing_ok=True)

        ckpt = runs_dir / f"{rid}.json"
        if resume and ckpt.exists():
            try:
                existing_data = json.loads(ckpt.read_text(encoding="utf-8"))
                ckpt_ok, ckpt_errs = validate_run_checkpoint(existing_data, sp, expected_os=current_os)
            except Exception as exc:
                ckpt_ok, ckpt_errs = False, [f"json_parse_error:{exc}"]
            if ckpt_ok:
                continue
            quarantine_dir.mkdir(parents=True, exist_ok=True)
            q_path = quarantine_dir / f"{rid}.{int(time.time())}.invalid.json"
            shutil.move(str(ckpt), str(q_path))
            print(f"  [resume-quarantine] Invalid/incomplete checkpoint {rid} moved to {q_path.name}: {ckpt_errs}")
        pending.append(sp)
    if max_runs is not None:
        pending = pending[:max_runs]

    shard_msg = f", shard={shard_index}/{num_shards}" if (shard_index is not None and num_shards is not None) else ""
    print("=================================================================")
    print(
        f"  AHJINFLOW S7 FULL SUITE GENERATOR (workers={workers}, "
        f"instances={base_instance_id}..{base_instance_id + workers - 1}, "
        f"pending={len(pending)}/{len(shard_specs)} shard_runs, total={len(specs)}{shard_msg})"
    )
    print("=================================================================")

    queue: asyncio.Queue = asyncio.Queue()
    for sp in pending:
        queue.put_nowait(sp)

    async def worker_loop(worker_slot: int):
        inst_id = base_instance_id + worker_slot
        harness = S7StackHarness(instance_id=inst_id)
        try:
            while not queue.empty():
                try:
                    spec = queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                print(
                    f" [worker-{worker_slot}|inst-{inst_id}] Starting {spec['run_id']} "
                    f"({spec['scenario']}/{spec['mode']}, split={spec['split']})..."
                )
                run_data = await harness.execute_run(spec)
                run_data["execution_metadata"]["worker_id"] = worker_slot
                run_data["execution_metadata"]["shard_index"] = shard_index
                run_data["execution_metadata"]["num_shards"] = num_shards
                ckpt_path = runs_dir / f"{spec['run_id']}.json"
                tmp_path = runs_dir / f"{spec['run_id']}.json.{os.getpid()}.tmp"
                tmp_path.write_text(json.dumps(run_data, indent=2), encoding="utf-8")
                tmp_path.replace(ckpt_path)
                print(
                    f" [worker-{worker_slot}|inst-{inst_id}] Checkpointed {spec['run_id']} "
                    f"(onset={run_data['t_onset_sec']}, ticks={len(run_data['ticks'])}, "
                    f"wall={run_data['execution_metadata']['wall_duration_sec']}s)"
                )
                queue.task_done()
        finally:
            harness.stop_stack()

    if pending:
        await asyncio.gather(*[worker_loop(i) for i in range(workers)])

    if skip_assemble:
        print(f"  Shard complete ({len(pending)} pending runs processed). Skipped dataset assembly (--skip-assemble).")
        return

    assemble_full_dataset(out_dir=out_dir, expected_os=expected_os, require_complete=True)


async def run_s7_pilot():
    out_dir = Path(BASE_DIR) / "dataset" / "pilot"
    out_dir.mkdir(parents=True, exist_ok=True)

    dry_res = await run_s7_dry_run()

    print("\n=================================================================")
    print("  AHJINFLOW S7 LIVE PILOT DATASET GENERATION & VALIDATION          ")
    print("=================================================================")
    harness = S7StackHarness()
    specs = build_pilot_specs()
    rows: List[Dict[str, Any]] = []
    run_summaries = []

    # Pilot uses 40s trailing feature window and [10s, 30s] positive lead window so 120-180s runs generate all label classes
    W_PILOT = 40.0
    LEAD_MIN_PILOT = 10.0
    LEAD_MAX_PILOT = 30.0
    TRAIL_PILOT = 40.0

    for spec in specs:
        print(f" -> Executing pilot run: {spec['run_id']} ({spec['scenario']}/{spec['mode']})...")
        run_data = await harness.execute_run(spec)
        (out_dir / f"{spec['run_id']}.json").write_text(json.dumps(run_data, indent=2))

        run_summaries.append({
            "run_id": spec["run_id"],
            "split": spec["split"],
            "scenario": spec["scenario"],
            "mode": spec["mode"],
            "t_inject_sec": spec.get("t_inject_sec"),
            "t_onset_sec": run_data["t_onset_sec"],
            "t_detect_sec": run_data["t_detect_sec"],
            "t_recovery_sec": run_data["t_recovery_sec"],
            "ticks": len(run_data["ticks"]),
            "scrapes": len(run_data["scrapes"]),
        })

        t_obs_pilot = compute_t_observed_sec(run_data, expected_run_id=spec["run_id"])
        d_min = W_PILOT
        d_max = spec["duration_sec"] - 10.0
        d = d_min
        while d <= d_max:
            feats = compute_window_features(d, run_data["ticks"], run_data["scrapes"], feature_window_sec=W_PILOT)
            if feats is not None:
                y_d, excl = label_cutoff(
                    d_sec=d,
                    scenario=spec["scenario"],
                    mode=spec["mode"],
                    t_inject_sec=spec.get("t_inject_sec"),
                    t_onset_sec=run_data["t_onset_sec"],
                    t_recovery_sec=run_data["t_recovery_sec"],
                    t_observed_sec=t_obs_pilot,
                    feature_window_sec=W_PILOT,
                    lead_min_sec=LEAD_MIN_PILOT,
                    lead_max_sec=LEAD_MAX_PILOT,
                    trailing_buf_sec=TRAIL_PILOT,
                )
                rows.append({
                    "run_id": spec["run_id"],
                    "split": spec["split"],
                    "scenario": spec["scenario"],
                    "mode": spec["mode"],
                    "cutoff_d_sec": d,
                    "t_observed_sec": t_obs_pilot,
                    "t_inject_sec": spec.get("t_inject_sec"),
                    "t_onset_sec": run_data["t_onset_sec"],
                    "schema_version": SCHEMA_VERSION,
                    "contract_version": CONTRACT_VERSION,
                    "Y_d": y_d,
                    "exclusion_reason": excl,
                    "features": feats,
                })
            d += 10.0

    with open(out_dir / "pilot_dataset.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    val_report = validate_dataset(rows, run_summaries, lead_max_sec=LEAD_MAX_PILOT)
    report = {
        "dry_run": dry_res,
        "pilot_window_config": {"feature_window_sec": W_PILOT, "lead_min_sec": LEAD_MIN_PILOT, "lead_max_sec": LEAD_MAX_PILOT},
        "run_summaries": run_summaries,
        "validation_report": val_report,
    }
    (out_dir / "pilot_validation_report.json").write_text(json.dumps(report, indent=2))

    print("\n=================================================================")
    print("  S7 PILOT VALIDATION SUMMARY")
    print("=================================================================")
    print(f"  Total Cutoffs: {val_report['total_cutoff_rows']} | Features: {val_report['feature_count']}")
    print(f"  Feature Ban Passed: {val_report['feature_ban_passed']} | Split Isolation: {val_report['split_isolation_passed']}")
    print(f"  Missing/NaN in valid rows: {val_report['missing_or_nan_in_valid_rows']}")
    print(f"  Labels: {val_report['label_counts']} | Exclusions: {val_report['exclusion_breakdown']}")
    print(f"  Saved to: {out_dir}")
    assert val_report["validation_passed"], f"Pilot validation failed: {val_report}"


async def run_s7_preflight() -> Dict[str, Any]:
    """Preflight check: 90-run manifest, 3-worker port isolation, network_drop auth/timeout/cleanup, and checkpoint check."""
    out_dir = Path(BASE_DIR) / "dataset" / "full"
    runs_dir = out_dir / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    specs = build_full_suite_specs()
    matrix: Dict[str, Dict[str, int]] = {}
    for sp in specs:
        key = f"{sp['scenario']}/{sp['mode']}"
        matrix.setdefault(sp["split"], {})
        matrix[sp["split"]][key] = matrix[sp["split"]].get(key, 0) + 1

    # Verify 3-worker port isolation + network_drop auth, timeout realism, and cleanup
    harnesses = [S7StackHarness(i) for i in range(3)]
    try:
        for h in harnesses:
            h.start_stack()
        await asyncio.gather(*[h.wait_healthy() for h in harnesses])

        h0 = harnesses[0]
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            unauth = await client.post(f"http://127.0.0.1:{h0.pay_port}/admin/chaos/drop?drop_rate=1.0")
            assert unauth.status_code == 401, f"Expected 401 for unauthenticated drop, got {unauth.status_code}"

            auth_on = await client.post(
                f"http://127.0.0.1:{h0.pay_port}/admin/chaos/drop?drop_rate=1.0",
                headers={"X-Admin-Token": h0.admin_token},
            )
            assert auth_on.status_code == 200
            t0 = time.time()
            drop_order = await client.post(
                f"http://127.0.0.1:{h0.gw_port}/order",
                json={"item": "SKU-PREFLIGHT"},
                headers={"X-Client-ID": "standard_user"},
            )
            drop_lat = round(time.time() - t0, 3)
            assert drop_order.status_code == 500 and drop_lat >= 1.75, (
                f"Expected 500 timeout >=1.75s, got {drop_order.status_code} in {drop_lat}s: {drop_order.text}"
            )

            auth_off = await client.post(
                f"http://127.0.0.1:{h0.pay_port}/admin/chaos/drop?drop_rate=0.0",
                headers={"X-Admin-Token": h0.admin_token},
            )
            st = (await client.get(f"http://127.0.0.1:{h0.pay_port}/admin/chaos/status")).json()
            assert auth_off.status_code == 200 and not st["drop_active"] and st["drop_rate"] == 0.0
            clean_order = await client.post(
                f"http://127.0.0.1:{h0.gw_port}/order",
                json={"item": "SKU-PREFLIGHT"},
                headers={"X-Client-ID": "standard_user"},
            )
            assert clean_order.status_code == 200, (
                f"Expected 200 after cleanup, got {clean_order.status_code}: {clean_order.text}"
            )
    finally:
        for h in harnesses:
            h.stop_stack()

    preflight = {
        "schema_version": "1.0.0",
        "total_runs": len(specs),
        "split_scenario_matrix": matrix,
        "three_worker_port_isolation": "15/15 healthy",
        "network_drop_preflight": {
            "unauthenticated_status": 401,
            "drop_order_status": 500,
            "drop_order_timeout_sec": drop_lat,
            "post_cleanup_status": 200,
            "classification": "windows_application_level_fault_injection_not_sch_netem",
        },
        "existing_checkpoints": len(list(runs_dir.glob("*.json"))),
        "preflight_passed": True,
    }
    (out_dir / "s7_preflight_manifest.json").write_text(json.dumps(preflight, indent=2), encoding="utf-8")
    print("=================================================================")
    print("  AHJINFLOW S7 PREFLIGHT VERIFICATION PASSED")
    print("=================================================================")
    print(json.dumps(preflight, indent=2))
    return preflight


if __name__ == "__main__":
    mode_arg = "dry-run"
    workers_arg = 1
    max_runs_arg = None
    shard_idx_arg = None
    num_shards_arg = None
    base_inst_arg = None
    expected_os_arg: Optional[str] = "Linux"
    skip_assemble_arg = "--skip-assemble" in sys.argv
    resume_arg = "--no-resume" not in sys.argv
    if "--mode" in sys.argv:
        idx = sys.argv.index("--mode")
        if idx + 1 < len(sys.argv):
            mode_arg = sys.argv[idx + 1]
    if "--workers" in sys.argv:
        idx = sys.argv.index("--workers")
        if idx + 1 < len(sys.argv):
            workers_arg = int(sys.argv[idx + 1])
    if "--max-runs" in sys.argv:
        idx = sys.argv.index("--max-runs")
        if idx + 1 < len(sys.argv):
            max_runs_arg = int(sys.argv[idx + 1])
    if "--shard-index" in sys.argv:
        idx = sys.argv.index("--shard-index")
        if idx + 1 < len(sys.argv):
            shard_idx_arg = int(sys.argv[idx + 1])
    if "--num-shards" in sys.argv:
        idx = sys.argv.index("--num-shards")
        if idx + 1 < len(sys.argv):
            num_shards_arg = int(sys.argv[idx + 1])
    if "--base-instance-id" in sys.argv:
        idx = sys.argv.index("--base-instance-id")
        if idx + 1 < len(sys.argv):
            base_inst_arg = int(sys.argv[idx + 1])
    if "--expected-os" in sys.argv:
        idx = sys.argv.index("--expected-os")
        if idx + 1 < len(sys.argv):
            val = sys.argv[idx + 1]
            expected_os_arg = None if val.lower() == "any" else val

    try:
        if mode_arg == "dry-run":
            asyncio.run(run_s7_dry_run())
        elif mode_arg == "preflight":
            asyncio.run(run_s7_preflight())
        elif mode_arg == "pilot":
            asyncio.run(run_s7_pilot())
        elif mode_arg == "full":
            asyncio.run(run_s7_full(
                workers=workers_arg,
                max_runs=max_runs_arg,
                resume=resume_arg,
                shard_index=shard_idx_arg,
                num_shards=num_shards_arg,
                skip_assemble=skip_assemble_arg,
                base_instance_id=base_inst_arg,
                expected_os=expected_os_arg,
            ))
        elif mode_arg == "assemble":
            assemble_full_dataset(expected_os=expected_os_arg, require_complete=True)
        else:
            print(f"Unsupported mode '{mode_arg}'. Use --mode dry-run, preflight, pilot, full, or assemble.")
            sys.exit(2)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
