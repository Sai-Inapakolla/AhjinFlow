"""
AhjinFlow Spike S5: Memory Leak Verification & Rate Calibration (TDS v1.6.6 §1.2, §2.1, §3.3, §8.1, §8.2, §10)
Establishes:
1. Clean + Benign Perturbation Control (User Q5 / TDS §1.2):
   - Verifies false trigger rate <= 0.05 for theta_mem_slope = 10.0 MB/min under normal memory variation,
     micro-surges (25 -> 35 RPS), and worker blips (+60ms on 20%).
2. Controlled Leak Rate Sweep & Linearity (User Q1, Q2):
   - Tests multiple bytes_per_sec rates (250 KB/s, 500 KB/s).
   - Verifies both simulated heap growth and real OS RSS growth (page-touching allocator), R^2 linearity,
     and RSS-to-heap proportionality vs actual achieved RPS.
3. Full Leak-to-OOM Calibration & Precursor Lead Time (User Q3, Q4 / TDS §8.1):
   - Runs with AHJIN_MEM_LIMIT_MB=256 (matching TDS §2.1 container mem_limit).
   - Measures exact tau_OOM in [480, 840] s ([8, 14] min), precursor detection time t_detect
     (dM/dt > 10.0 MB/min), warning lead time (tau_OOM - t_detect >= 180 s), and pre-OOM latency vs liveness crash.
4. Fast-Path Restart Recovery & 60s Re-Arm Verification (TDS §8.2, §10):
   - Verifies Docker Proxy restart resets heap/slope cleanly (< 4s / <= 10s /healthz) and tests
     60s re-arm resumption for Time Bought verification.
"""

import sys
import os
import time
import subprocess
import asyncio
import numpy as np
import httpx
import json
import ctypes
import psutil
from typing import Dict, Any, List, Optional

PYTHON_EXE = sys.executable
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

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

THETA_MEM_SLOPE_MB_MIN = 10.0
MEM_LIMIT_MB = 256.0
SCRAPE_INTERVAL_SEC = 2.0
TICK_DURATION_SEC = 10.0
L_SLO_MS = 346.68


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


def _compute_ols_r2_slope(ts_sec: List[float], vals_mb: List[float]) -> Dict[str, float]:
    if len(ts_sec) < 3:
        return {"slope_mb_per_min": 0.0, "r2": 0.0}
    x_min = np.array([(t - ts_sec[0]) / 60.0 for t in ts_sec], dtype=float)
    y = np.array(vals_mb, dtype=float)
    if np.std(x_min) == 0 or np.std(y) == 0:
        return {"slope_mb_per_min": 0.0, "r2": 0.0}
    slope, intercept = np.polyfit(x_min, y, 1)
    y_pred = slope * x_min + intercept
    ss_res = float(np.sum((y - y_pred) ** 2))
    ss_tot = float(np.sum((y - np.mean(y)) ** 2))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 0.0
    return {"slope_mb_per_min": round(float(slope), 4), "r2": round(float(r2), 6)}


class S5Harness:
    def __init__(self):
        self.processes = []
        self.psutil_procs: Dict[str, psutil.Process] = {}

    def start_stack(self, mem_limit_mb: float = 256.0):
        env = os.environ.copy()
        env["PYTHONPATH"] = BASE_DIR
        env["AHJIN_MEM_LIMIT_MB"] = str(mem_limit_mb)
        for name, path, port in SERVICES:
            p = subprocess.Popen([PYTHON_EXE, path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.processes.append((name, p, port))
            try:
                self.psutil_procs[name] = psutil.Process(p.pid)
                self.psutil_procs[name].cpu_percent(interval=None)
            except Exception:
                pass

    def stop_stack(self):
        for name, p, port in self.processes:
            try:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
            except Exception:
                pass
        self.processes.clear()
        self.psutil_procs.clear()
        time.sleep(1.0)

    def get_proc(self, name: str):
        for n, p, _ in self.processes:
            if n == name:
                return p
        return None

    async def wait_healthy(self):
        async with httpx.AsyncClient(timeout=2.0) as client:
            for name, p, port in self.processes:
                ready = False
                for _ in range(25):
                    try:
                        r = await client.get(f"http://127.0.0.1:{port}/healthz")
                        if r.status_code == 200:
                            ready = True
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.4)
                if not ready:
                    raise RuntimeError(f"Service '{name}' failed health check on port {port}")

    async def _send_req(self, client: httpx.AsyncClient, client_id: str, tick_records: list):
        t0 = time.time()
        try:
            resp = await client.post(
                "http://127.0.0.1:8080/order",
                json={"item": "SKU-S5", "ts": t0},
                headers={"X-Client-ID": client_id},
                timeout=3.0
            )
            elapsed = time.time() - t0
            rec = {
                "ts": t0,
                "latency_sec": elapsed,
                "status": resp.status_code,
                "client_id": client_id
            }
            if resp.status_code == 200:
                try:
                    rec["data"] = resp.json()
                except Exception:
                    pass
            tick_records.append(rec)
        except Exception as e:
            tick_records.append({
                "ts": t0,
                "latency_sec": time.time() - t0,
                "status": 0,
                "client_id": client_id,
                "error": str(e)
            })

    async def _sample_memory_loop(
        self,
        t_zero: float,
        stop_event: asyncio.Event,
        samples: List[Dict[str, Any]],
        oom_event: Dict[str, Any]
    ):
        """Scrapes OS RSS (psutil) and Prometheus heap/slope metrics every 2.0s."""
        async with httpx.AsyncClient(timeout=1.5) as mclient:
            while not stop_event.is_set():
                now = time.time()
                rel_t = now - t_zero
                pay_proc = self.get_proc("payment-service")
                pay_alive = (pay_proc is not None and pay_proc.poll() is None)

                rss_mb = None
                cpu_pct = None
                if pay_alive and "payment-service" in self.psutil_procs:
                    try:
                        ps = self.psutil_procs["payment-service"]
                        rss_mb = round(ps.memory_info().rss / (1024 * 1024), 3)
                        cpu_pct = round(ps.cpu_percent(interval=None), 1)
                    except Exception:
                        pay_alive = False

                heap_mb = None
                internal_slope = None
                healthz_ok = False
                if pay_alive:
                    try:
                        mr = await mclient.get("http://127.0.0.1:8082/metrics")
                        if mr.status_code == 200:
                            hb = _parse_prom_gauge(mr.text, "payment_heap_bytes")
                            ms = _parse_prom_gauge(mr.text, "payment_memory_slope_mb_per_min")
                            if hb is not None:
                                heap_mb = round(hb / (1024 * 1024), 3)
                            if ms is not None:
                                internal_slope = round(ms, 3)
                            healthz_ok = True
                    except Exception:
                        healthz_ok = False

                if not pay_alive and not oom_event.get("detected"):
                    rc = pay_proc.poll() if pay_proc is not None else None
                    oom_event["detected"] = True
                    oom_event["t_oom_abs"] = now
                    oom_event["t_oom_rel_sec"] = round(rel_t, 2)
                    oom_event["exit_code"] = rc

                # Compute trailing 60s rolling OS RSS slope (MB/min)
                rolling_rss_slope = None
                if rss_mb is not None:
                    win = [s for s in samples if s["rss_mb"] is not None and (now - s["ts_abs"]) <= 60.0]
                    if len(win) >= 15 and (now - win[0]["ts_abs"]) >= 30.0:
                        dt_min = (now - win[0]["ts_abs"]) / 60.0
                        rolling_rss_slope = round((rss_mb - win[0]["rss_mb"]) / dt_min, 3)

                samples.append({
                    "ts_abs": now,
                    "t_rel_sec": round(rel_t, 2),
                    "alive": pay_alive,
                    "healthz_ok": healthz_ok,
                    "rss_mb": rss_mb,
                    "heap_mb": heap_mb,
                    "internal_slope_mb_min": internal_slope,
                    "rolling_rss_slope_60s_mb_min": rolling_rss_slope,
                    "payment_cpu_pct": cpu_pct
                })

                if oom_event.get("detected"):
                    break
                await asyncio.sleep(SCRAPE_INTERVAL_SEC)

    async def run_clean_perturbed_control(self, duration_sec: float = 180.0) -> Dict[str, Any]:
        """Arm 1: Verifies clean + benign perturbation false trigger rate <= 0.05."""
        self.stop_stack()
        self.start_stack(mem_limit_mb=MEM_LIMIT_MB)
        await self.wait_healthy()

        samples: List[Dict[str, Any]] = []
        oom_event: Dict[str, Any] = {"detected": False}
        stop_event = asyncio.Event()
        all_tick_summaries = []

        async with httpx.AsyncClient(timeout=3.5) as client:
            # 10s warmup
            t_warm = time.time()
            warm_tasks = []
            warm_recs = []
            while time.time() - t_warm < 10.0:
                warm_tasks.append(asyncio.create_task(self._send_req(client, "standard_user", warm_recs)))
                await asyncio.sleep(0.04)
            await asyncio.gather(*warm_tasks)

            t_start = time.time()
            sampler_task = asyncio.create_task(self._sample_memory_loop(t_start, stop_event, samples, oom_event))

            num_ticks = int(duration_sec / TICK_DURATION_SEC)
            for tick_idx in range(1, num_ticks + 1):
                tick_recs = []
                tasks = []
                t_tick_start = time.time()
                t_end = t_tick_start + TICK_DURATION_SEC

                # Inject benign perturbations periodically:
                # Micro-surges at ticks 3, 9, 15 (35 RPS nominal)
                # Worker blips at ticks 6, 12 (+60ms on 20% for 5s)
                is_micro_surge = tick_idx in (3, 9, 15)
                if tick_idx in (6, 12):
                    await client.post("http://127.0.0.1:8081/admin/perturbation/blip?duration_sec=5.0&delay_sec=0.06&fraction=0.20")

                nom_rps = 35.0 if is_micro_surge else 20.0
                bulk_rps = 5.0
                total_rps = nom_rps + bulk_rps
                interval = 1.0 / total_rps
                p_nom = nom_rps / total_rps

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
                dur = time.time() - t_tick_start
                nom_recs = [r for r in tick_recs if r["client_id"] == "standard_user"]
                n_2xx = sum(1 for r in nom_recs if r["status"] == 200)
                lats = [r["latency_sec"] * 1000.0 if r["status"] == 200 else 3000.0 for r in nom_recs]
                all_tick_summaries.append({
                    "tick": tick_idx,
                    "perturbation": "micro_surge_35rps" if is_micro_surge else ("worker_blip_60ms" if tick_idx in (6, 12) else "none"),
                    "achieved_total_rps": round(len(tick_recs) / dur, 2),
                    "nominal_goodput": round(min(1.0, n_2xx / max(min(len(nom_recs), 250), 1)), 4),
                    "p95_ms": round(float(np.percentile(lats, 95)), 2) if lats else 0.0
                })

            stop_event.set()
            await sampler_task

        valid_rss_slopes = [s["rolling_rss_slope_60s_mb_min"] for s in samples if s["rolling_rss_slope_60s_mb_min"] is not None]
        internal_slopes = [s["internal_slope_mb_min"] for s in samples if s["internal_slope_mb_min"] is not None]
        rss_vals = [s["rss_mb"] for s in samples if s["rss_mb"] is not None]

        false_triggers_rss = sum(1 for v in valid_rss_slopes if v > THETA_MEM_SLOPE_MB_MIN)
        false_triggers_int = sum(1 for v in internal_slopes if v > THETA_MEM_SLOPE_MB_MIN)
        ft_rate_rss = (false_triggers_rss / len(valid_rss_slopes)) if valid_rss_slopes else 0.0
        ft_rate_int = (false_triggers_int / len(internal_slopes)) if internal_slopes else 0.0

        return {
            "arm": "clean_plus_perturbations",
            "duration_sec": duration_sec,
            "baseline_rss_start_mb": rss_vals[0] if rss_vals else 0.0,
            "baseline_rss_end_mb": rss_vals[-1] if rss_vals else 0.0,
            "rss_net_change_mb": round(rss_vals[-1] - rss_vals[0], 3) if len(rss_vals) >= 2 else 0.0,
            "rolling_60s_windows_evaluated": len(valid_rss_slopes),
            "rss_slope_mean_mb_min": round(float(np.mean(valid_rss_slopes)), 3) if valid_rss_slopes else 0.0,
            "rss_slope_std_mb_min": round(float(np.std(valid_rss_slopes)), 3) if valid_rss_slopes else 0.0,
            "rss_slope_max_mb_min": round(float(np.max(valid_rss_slopes)), 3) if valid_rss_slopes else 0.0,
            "false_triggers_rss": false_triggers_rss,
            "false_trigger_rate_rss": round(ft_rate_rss, 4),
            "false_triggers_internal": false_triggers_int,
            "false_trigger_rate_internal": round(ft_rate_int, 4),
            "theta_mem_slope_mb_min": THETA_MEM_SLOPE_MB_MIN,
            "acceptance_gate_pass": (ft_rate_rss <= 0.05) and (ft_rate_int <= 0.05),
            "tick_summaries": all_tick_summaries,
            "memory_samples": samples
        }

    async def run_leak_trial(
        self,
        bytes_per_sec: int,
        max_post_inject_sec: float = 120.0,
        pre_inject_warmup_sec: float = 20.0,
        stop_on_oom: bool = False
    ) -> Dict[str, Any]:
        """Runs a controlled leak trial from clean state with optional OOM termination."""
        self.stop_stack()
        self.start_stack(mem_limit_mb=MEM_LIMIT_MB)
        await self.wait_healthy()

        samples: List[Dict[str, Any]] = []
        oom_event: Dict[str, Any] = {"detected": False}
        stop_event = asyncio.Event()
        tick_summaries = []

        async with httpx.AsyncClient(timeout=3.5) as client:
            # 10s connection warmup
            t_warm = time.time()
            warm_tasks = []
            warm_recs = []
            while time.time() - t_warm < 10.0:
                warm_tasks.append(asyncio.create_task(self._send_req(client, "standard_user", warm_recs)))
                await asyncio.sleep(0.04)
            await asyncio.gather(*warm_tasks)

            t_zero = time.time()
            sampler_task = asyncio.create_task(self._sample_memory_loop(t_zero, stop_event, samples, oom_event))

            # Pre-injection clean ticks
            pre_ticks = int(pre_inject_warmup_sec / TICK_DURATION_SEC)
            post_ticks = int(max_post_inject_sec / TICK_DURATION_SEC)
            total_ticks = pre_ticks + post_ticks
            t_inject_rel = None

            nom_rps = 20.0
            bulk_rps = 5.0
            total_rps = nom_rps + bulk_rps
            interval = 1.0 / total_rps
            p_nom = nom_rps / total_rps

            for tick_idx in range(1, total_ticks + 1):
                if tick_idx == pre_ticks + 1:
                    t_inject_rel = round(time.time() - t_zero, 2)
                    await client.post(f"http://127.0.0.1:8082/admin/chaos/leak?bytes_per_sec={bytes_per_sec}")

                tick_recs = []
                tasks = []
                t_tick_start = time.time()
                t_end = t_tick_start + TICK_DURATION_SEC
                t_next = t_tick_start

                while time.time() < t_end:
                    if oom_event.get("detected"):
                        break
                    c_id = "standard_user" if (np.random.rand() < p_nom) else "bulk_worker"
                    tasks.append(asyncio.create_task(self._send_req(client, c_id, tick_recs)))
                    t_next += interval
                    now = time.time()
                    sleep_dur = t_next - now
                    if sleep_dur > 0:
                        await asyncio.sleep(sleep_dur)
                    elif sleep_dur < -0.05:
                        t_next = now

                if tasks:
                    await asyncio.gather(*tasks)
                dur = max(0.01, time.time() - t_tick_start)

                nom_recs = [r for r in tick_recs if r["client_id"] == "standard_user"]
                n_2xx = sum(1 for r in nom_recs if r["status"] == 200)
                n_def = sum(1 for r in nom_recs if r["status"] in (500, 502, 503, 504, 0))
                lats = [min(3000.0, r["latency_sec"] * 1000.0) if r["status"] == 200 else 3000.0 for r in nom_recs]
                latest_mem = samples[-1] if samples else {}

                tick_summaries.append({
                    "tick": tick_idx,
                    "t_rel_sec": round(time.time() - t_zero, 2),
                    "phase": "pre_inject" if tick_idx <= pre_ticks else "post_inject",
                    "achieved_total_rps": round(len(tick_recs) / dur, 2),
                    "nominal_goodput": round(min(1.0, n_2xx / max(min(len(nom_recs), 250), 1)), 4),
                    "defect_ratio": round(n_def / max(len(nom_recs), 1), 4),
                    "p50_ms": round(float(np.percentile(lats, 50)), 2) if lats else 0.0,
                    "p95_ms": round(float(np.percentile(lats, 95)), 2) if lats else 0.0,
                    "p99_ms": round(float(np.percentile(lats, 99)), 2) if lats else 0.0,
                    "rss_mb": latest_mem.get("rss_mb"),
                    "heap_mb": latest_mem.get("heap_mb"),
                    "internal_slope_mb_min": latest_mem.get("internal_slope_mb_min"),
                    "rolling_rss_slope_60s_mb_min": latest_mem.get("rolling_rss_slope_60s_mb_min")
                })

                if stop_on_oom and oom_event.get("detected"):
                    break

            stop_event.set()
            await sampler_task

        # Analyze post-injection linearity and detection times
        post_samples = [s for s in samples if t_inject_rel is not None and s["t_rel_sec"] >= t_inject_rel and s["rss_mb"] is not None]
        ts_heap = [s["ts_abs"] for s in post_samples if s["heap_mb"] is not None]
        vals_heap = [s["heap_mb"] for s in post_samples if s["heap_mb"] is not None]
        ts_rss = [s["ts_abs"] for s in post_samples if s["rss_mb"] is not None]
        vals_rss = [s["rss_mb"] for s in post_samples if s["rss_mb"] is not None]

        heap_fit = _compute_ols_r2_slope(ts_heap, vals_heap)
        rss_fit = _compute_ols_r2_slope(ts_rss, vals_rss)

        t_detect_int = None
        t_detect_rss = None
        for s in post_samples:
            if t_detect_int is None and s["internal_slope_mb_min"] is not None and s["internal_slope_mb_min"] > THETA_MEM_SLOPE_MB_MIN:
                if (s["t_rel_sec"] - t_inject_rel) >= 10.0:  # ignore initial <10s transient
                    t_detect_int = round(s["t_rel_sec"] - t_inject_rel, 2)
            if t_detect_rss is None and s["rolling_rss_slope_60s_mb_min"] is not None and s["rolling_rss_slope_60s_mb_min"] > THETA_MEM_SLOPE_MB_MIN:
                if (s["t_rel_sec"] - t_inject_rel) >= 30.0:
                    t_detect_rss = round(s["t_rel_sec"] - t_inject_rel, 2)

        pre_ticks_list = [t for t in tick_summaries if t["phase"] == "pre_inject"]
        post_alive_ticks = [t for t in tick_summaries if t["phase"] == "post_inject" and t["defect_ratio"] < 0.05]

        tau_oom = round(oom_event["t_oom_rel_sec"] - t_inject_rel, 2) if oom_event.get("detected") and t_inject_rel is not None else None
        lead_time_int = round(tau_oom - t_detect_int, 2) if (tau_oom is not None and t_detect_int is not None) else None
        lead_time_rss = round(tau_oom - t_detect_rss, 2) if (tau_oom is not None and t_detect_rss is not None) else None

        mean_achieved_rps = round(float(np.mean([t["achieved_total_rps"] for t in post_alive_ticks])), 2) if post_alive_ticks else 25.0
        theoretical_slope_at_25rps = round((bytes_per_sec * 60.0) / (1024 * 1024), 3)
        expected_slope_at_achieved = round((max(1024, bytes_per_sec // 25) * mean_achieved_rps * 60.0) / (1024 * 1024), 3)

        return {
            "bytes_per_sec_configured": bytes_per_sec,
            "bytes_per_request": max(1024, bytes_per_sec // 25),
            "t_inject_rel_sec": t_inject_rel,
            "mean_achieved_rps_post": mean_achieved_rps,
            "theoretical_slope_at_25rps_mib_min": theoretical_slope_at_25rps,
            "expected_slope_at_achieved_rps_mib_min": expected_slope_at_achieved,
            "measured_heap_slope_mib_min": heap_fit["slope_mb_per_min"],
            "measured_heap_r2": heap_fit["r2"],
            "measured_rss_slope_mib_min": rss_fit["slope_mb_per_min"],
            "measured_rss_r2": rss_fit["r2"],
            "rss_to_heap_ratio": round(rss_fit["slope_mb_per_min"] / heap_fit["slope_mb_per_min"], 3) if heap_fit["slope_mb_per_min"] > 0 else None,
            "pre_inject_rss_mb": pre_ticks_list[-1]["rss_mb"] if pre_ticks_list else None,
            "peak_rss_mb": max(vals_rss) if vals_rss else None,
            "pre_inject_p95_ms": round(float(np.mean([t["p95_ms"] for t in pre_ticks_list])), 2) if pre_ticks_list else None,
            "pre_oom_alive_p95_ms_mean": round(float(np.mean([t["p95_ms"] for t in post_alive_ticks[:-1]])), 2) if len(post_alive_ticks) > 1 else None,
            "pre_oom_alive_p95_ms_max": max([t["p95_ms"] for t in post_alive_ticks[:-1]]) if len(post_alive_ticks) > 1 else None,
            "t_detect_internal_sec": t_detect_int,
            "t_detect_rss_60s_sec": t_detect_rss,
            "oom_triggered": oom_event.get("detected", False),
            "oom_exit_code": oom_event.get("exit_code"),
            "tau_oom_sec": tau_oom,
            "lead_time_internal_sec": lead_time_int,
            "lead_time_rss_60s_sec": lead_time_rss,
            "tick_summaries": tick_summaries,
            "memory_samples": samples
        }

    async def run_recovery_and_rearm_test(self, bytes_per_sec: int) -> Dict[str, Any]:
        """Arm 4 (TDS §8.2 / §10): Verifies Proxy restart reset + 60s re-arm resumption."""
        self.stop_stack()
        self.start_stack(mem_limit_mb=MEM_LIMIT_MB)
        await self.wait_healthy()

        async with httpx.AsyncClient(timeout=4.0) as client:
            # 10s warmup + inject leak
            t_warm = time.time()
            warm_tasks = []
            warm_recs = []
            while time.time() - t_warm < 10.0:
                warm_tasks.append(asyncio.create_task(self._send_req(client, "standard_user", warm_recs)))
                await asyncio.sleep(0.04)
            await asyncio.gather(*warm_tasks)

            await client.post(f"http://127.0.0.1:8082/admin/chaos/leak?bytes_per_sec={bytes_per_sec}")
            # Run 30s at 25 RPS to accumulate leaked heap and confirm slope > 10 MB/min
            for _ in range(3):
                tasks = []
                recs = []
                t0 = time.time()
                while time.time() - t0 < 10.0:
                    tasks.append(asyncio.create_task(self._send_req(client, "standard_user", recs)))
                    await asyncio.sleep(0.04)
                await asyncio.gather(*tasks)

            mr_pre = await client.get("http://127.0.0.1:8082/metrics")
            heap_pre_mb = round(_parse_prom_gauge(mr_pre.text, "payment_heap_bytes") / (1024 * 1024), 3)
            rss_pre_mb = round(_parse_prom_gauge(mr_pre.text, "payment_process_rss_bytes") / (1024 * 1024), 3)
            slope_pre = round(_parse_prom_gauge(mr_pre.text, "payment_memory_slope_mb_per_min"), 3)

            # Trigger fast-path restart via Docker Socket Proxy
            t_r_start = time.time()
            restart_resp = await client.post(
                "http://127.0.0.1:9000/containers/payment-service/restart",
                json={"fast_path_heuristic": "memory_slope_breach"}
            )
            assert restart_resp.status_code == 204, f"Restart failed: {restart_resp.status_code}"
            health_resp = await client.get("http://127.0.0.1:8082/healthz")
            assert health_resp.status_code == 200
            t_r_elapsed = round(time.time() - t_r_start, 3)

            mr_post = await client.get("http://127.0.0.1:8082/metrics")
            heap_post_mb = round(_parse_prom_gauge(mr_post.text, "payment_heap_bytes") / (1024 * 1024), 3)
            rss_post_mb = round(_parse_prom_gauge(mr_post.text, "payment_process_rss_bytes") / (1024 * 1024), 3)
            slope_post = round(_parse_prom_gauge(mr_post.text, "payment_memory_slope_mb_per_min"), 3)

            # Wait 60s re-arm delay (simulated with nominal traffic continuing), then re-arm leak
            for _ in range(6):
                tasks = []
                recs = []
                t0 = time.time()
                while time.time() - t0 < 10.0:
                    tasks.append(asyncio.create_task(self._send_req(client, "standard_user", recs)))
                    await asyncio.sleep(0.04)
                await asyncio.gather(*tasks)

            await client.post(f"http://127.0.0.1:8082/admin/chaos/leak?bytes_per_sec={bytes_per_sec}")
            for _ in range(2):
                tasks = []
                recs = []
                t0 = time.time()
                while time.time() - t0 < 10.0:
                    tasks.append(asyncio.create_task(self._send_req(client, "standard_user", recs)))
                    await asyncio.sleep(0.04)
                await asyncio.gather(*tasks)

            mr_rearm = await client.get("http://127.0.0.1:8082/metrics")
            heap_rearm_mb = round(_parse_prom_gauge(mr_rearm.text, "payment_heap_bytes") / (1024 * 1024), 3)
            rss_rearm_mb = round(_parse_prom_gauge(mr_rearm.text, "payment_process_rss_bytes") / (1024 * 1024), 3)
            slope_rearm = round(_parse_prom_gauge(mr_rearm.text, "payment_memory_slope_mb_per_min"), 3)

            return {
                "heap_before_restart_mb": heap_pre_mb,
                "rss_before_restart_mb": rss_pre_mb,
                "slope_before_restart_mb_min": slope_pre,
                "restart_and_healthz_restore_sec": t_r_elapsed,
                "heap_after_restart_mb": heap_post_mb,
                "rss_after_restart_mb": rss_post_mb,
                "slope_after_restart_mb_min": slope_post,
                "rearm_delay_sec": 60.0,
                "heap_after_rearm_20s_mb": heap_rearm_mb,
                "rss_after_rearm_20s_mb": rss_rearm_mb,
                "slope_after_rearm_mb_min": slope_rearm,
                "restart_cleared_heap": (heap_post_mb == 0.0 and slope_post == 0.0),
                "rearm_resumed_leak": (heap_rearm_mb > 0.0 and slope_rearm > THETA_MEM_SLOPE_MB_MIN)
            }


async def run_spike_s5():
    harness = S5Harness()
    results: Dict[str, Any] = {
        "scenario": "memory_leak",
        "spike": "S5",
        "description": "Spike S5: Memory Leak Linearity, Rate Sweep, OOM Calibration, False-Trigger Control, and Recovery Verification",
        "parameters": {
            "mem_limit_mb": MEM_LIMIT_MB,
            "theta_mem_slope_mb_per_min": THETA_MEM_SLOPE_MB_MIN,
            "target_tau_oom_range_sec": [480, 840],
            "scrape_interval_sec": SCRAPE_INTERVAL_SEC,
            "pre_breach_lead_target_sec": 180
        }
    }

    print("=========================================================================================")
    print("  AHJINFLOW SPIKE S5: MEMORY LEAK VERIFICATION & RATE CALIBRATION (TDS v1.6.6)           ")
    print("=========================================================================================")

    try:
        # Arm 1: Clean + Perturbations False Trigger Check
        print("\n [Arm 1] Clean + Benign Perturbation Control (180s, micro-surges & worker blips)...")
        res_clean = await harness.run_clean_perturbed_control(duration_sec=180.0)
        results["arm_1_clean_control"] = res_clean
        print(f"   Baseline RSS: {res_clean['baseline_rss_start_mb']:.1f} -> {res_clean['baseline_rss_end_mb']:.1f} MB (Delta: {res_clean['rss_net_change_mb']:+.2f} MB)")
        print(f"   Rolling 60s RSS Slope: mean={res_clean['rss_slope_mean_mb_min']:.2f}, max={res_clean['rss_slope_max_mb_min']:.2f} MB/min")
        print(f"   False Trigger Rate (> {THETA_MEM_SLOPE_MB_MIN} MB/min): RSS={res_clean['false_trigger_rate_rss']:.4f}, Internal={res_clean['false_trigger_rate_internal']:.4f} (Gate <= 0.05: {res_clean['acceptance_gate_pass']})")
        assert res_clean["acceptance_gate_pass"], "Clean false trigger rate exceeded 0.05!"

        # Arm 2: Leak Rate Sweep (250 KB/s and 500 KB/s, 120s each)
        print("\n [Arm 2A] Controlled Leak Rate Sweep: 250,000 B/s (~15 MB/min) for 120s...")
        res_250 = await harness.run_leak_trial(bytes_per_sec=250_000, max_post_inject_sec=120.0, pre_inject_warmup_sec=20.0)
        print(f"   Heap Slope: {res_250['measured_heap_slope_mib_min']:.2f} MiB/min (R^2={res_250['measured_heap_r2']:.5f}) | RSS Slope: {res_250['measured_rss_slope_mib_min']:.2f} MiB/min (R^2={res_250['measured_rss_r2']:.5f})")
        print(f"   Detect Times: Internal={res_250['t_detect_internal_sec']}s, RSS_60s={res_250['t_detect_rss_60s_sec']}s")

        print("\n [Arm 2B] Controlled Leak Rate Sweep: 500,000 B/s (~30 MB/min) for 120s...")
        res_500 = await harness.run_leak_trial(bytes_per_sec=500_000, max_post_inject_sec=120.0, pre_inject_warmup_sec=20.0)
        print(f"   Heap Slope: {res_500['measured_heap_slope_mib_min']:.2f} MiB/min (R^2={res_500['measured_heap_r2']:.5f}) | RSS Slope: {res_500['measured_rss_slope_mib_min']:.2f} MiB/min (R^2={res_500['measured_rss_r2']:.5f})")
        print(f"   Detect Times: Internal={res_500['t_detect_internal_sec']}s, RSS_60s={res_500['t_detect_rss_60s_sec']}s")
        results["arm_2_rate_sweep"] = [res_250, res_500]

        # Dynamically compute calibrated leak rate targeting tau_OOM ~ 600s (10 min, center of [480, 840] s)
        baseline_rss = res_250["pre_inject_rss_mb"] or res_clean["baseline_rss_start_mb"] or 55.0
        headroom_mb = MEM_LIMIT_MB - baseline_rss
        rss_overhead = res_250.get("rss_to_heap_ratio") or 1.0
        target_tau_sec = 600.0
        calibrated_bps = int((headroom_mb * 1024 * 1024) / (target_tau_sec * max(0.8, min(1.3, rss_overhead))))
        calibrated_bps = max(250_000, min(400_000, calibrated_bps))

        # Arm 3: Full Leak-to-OOM Trial (up to 900s max safety cap)
        print(f"\n [Arm 3] Full Leak-to-OOM Verification at calibrated rate {calibrated_bps:,} B/s (baseline RSS={baseline_rss:.1f} MB, limit={MEM_LIMIT_MB:.0f} MB, target tau_OOM ~600s)...")
        res_oom = await harness.run_leak_trial(bytes_per_sec=calibrated_bps, max_post_inject_sec=900.0, pre_inject_warmup_sec=20.0, stop_on_oom=True)
        results["arm_3_oom_trial"] = res_oom
        tau_min_str = f"{res_oom['tau_oom_sec']/60.0:.2f} min" if res_oom["tau_oom_sec"] is not None else "N/A"
        print(f"   OOM Triggered: {res_oom['oom_triggered']} (exit_code={res_oom['oom_exit_code']}) | Peak RSS: {res_oom['peak_rss_mb']} MB")
        print(f"   tau_OOM: {res_oom['tau_oom_sec']}s ({tau_min_str}) | Target [480, 840]s")
        print(f"   Pre-OOM P95 Latency: baseline={res_oom['pre_inject_p95_ms']}ms, pre-OOM alive mean={res_oom['pre_oom_alive_p95_ms_mean']}ms (max={res_oom['pre_oom_alive_p95_ms_max']}ms)")
        print(f"   Lead Times: Internal={res_oom['lead_time_internal_sec']}s, RSS_60s={res_oom['lead_time_rss_60s_sec']}s (Target >= 180s)")

        # Arm 4: Recovery Restart & 60s Re-Arm Verification
        print(f"\n [Arm 4] Fast-Path Restart & 60s Re-Arm Verification (rate={calibrated_bps:,} B/s)...")
        res_rec = await harness.run_recovery_and_rearm_test(bytes_per_sec=calibrated_bps)
        results["arm_4_recovery_and_rearm"] = res_rec
        print(f"   Pre-restart Heap={res_rec['heap_before_restart_mb']} MB, Slope={res_rec['slope_before_restart_mb_min']} MB/min")
        print(f"   Restart & /healthz restore: {res_rec['restart_and_healthz_restore_sec']}s -> Heap={res_rec['heap_after_restart_mb']} MB, Slope={res_rec['slope_after_restart_mb_min']} MB/min")
        print(f"   After 60s re-arm + 20s leak: Heap={res_rec['heap_after_rearm_20s_mb']} MB, Slope={res_rec['slope_after_rearm_mb_min']} MB/min")

        # Summary
        results["s5_calibration_summary"] = {
            "calibrated_leak_rate_bytes_per_sec": calibrated_bps,
            "calibrated_bytes_per_request": max(1024, calibrated_bps // 25),
            "baseline_payment_rss_mb": baseline_rss,
            "tau_oom_sec": res_oom["tau_oom_sec"],
            "tau_oom_in_target_480_840_sec": (res_oom["tau_oom_sec"] is not None and 480.0 <= res_oom["tau_oom_sec"] <= 840.0),
            "lead_time_internal_sec": res_oom["lead_time_internal_sec"],
            "lead_time_rss_60s_sec": res_oom["lead_time_rss_60s_sec"],
            "clean_false_trigger_rate_rss": res_clean["false_trigger_rate_rss"],
            "clean_false_trigger_rate_internal": res_clean["false_trigger_rate_internal"],
            "linearity_r2_250k_rss": res_250["measured_rss_r2"],
            "linearity_r2_500k_rss": res_500["measured_rss_r2"],
            "linearity_r2_oom_rss": res_oom["measured_rss_r2"],
            "restart_restore_sec": res_rec["restart_and_healthz_restore_sec"],
            "rearm_verified": res_rec["rearm_resumed_leak"]
        }

        out_file = os.path.join(BASE_DIR, "calibration_s5_results.json")
        with open(out_file, "w") as f:
            json.dump(results, f, indent=2)
        print("\n=========================================================================================")
        print(f"  SPIKE S5 COMPLETE -> Saved full telemetry & analysis to {out_file}")
        print("=========================================================================================")

    finally:
        harness.stop_stack()


if __name__ == "__main__":
    asyncio.run(run_spike_s5())
