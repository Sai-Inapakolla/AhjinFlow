"""
AhjinFlow Spike S3 Part 2: EWMA Precursor Detectability Verification (TDS v1.6.6 §10)
Verifies precursor detectability at >= 180s lead time under quadratic ramp profiles:
R = 480s and R = 720s with s_max = s* / 0.50 = 0.4750s.
Evaluates EWMA detection against baseline noise at 14%, 22%, 34%, and 42% of s*.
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
from typing import Dict, Any, List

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

S_STAR = 0.2375  # Empirical point estimate from bisection
F_DEFAULT = 0.50
S_MAX = S_STAR / F_DEFAULT  # 0.4750s
L_BASE_MS = 115.56
L_SLO_MS = 346.68

class RampEvaluator:
    def __init__(self):
        self.processes = []

    def start_stack(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = BASE_DIR
        for name, path, port in SERVICES:
            p = subprocess.Popen([PYTHON_EXE, path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.processes.append((name, p, port))

    def stop_stack(self):
        for name, p, port in self.processes:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        self.processes.clear()
        time.sleep(1.0)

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

    async def _send_req(self, client: httpx.AsyncClient, client_id: str, results_list: list):
        t0 = time.time()
        try:
            resp = await client.post(
                "http://127.0.0.1:8080/order",
                json={"item": "SKU-S3-EWMA", "ts": t0},
                headers={"X-Client-ID": client_id},
                timeout=3.0
            )
            elapsed = time.time() - t0
            rec = {"ts": t0, "latency_sec": elapsed, "status": resp.status_code, "client_id": client_id}
            if resp.status_code == 200:
                try:
                    rec["data"] = resp.json()
                except Exception:
                    pass
            results_list.append(rec)
        except Exception as e:
            results_list.append({"ts": t0, "latency_sec": time.time() - t0, "status": 0, "client_id": client_id, "error": str(e)})

    async def evaluate_ramp(self, R_sec: float = 480.0, simulated_duration_sec: float = 240.0) -> Dict[str, Any]:
        """
        Tests precursor detectability during quadratic ramp.
        """
        self.stop_stack()
        self.start_stack()
        await self.wait_healthy()

        async with httpx.AsyncClient(timeout=3.0) as client:
            # 1. Warm-up (10s)
            t_warm = time.time()
            warm_tasks = []
            warm_records = []
            while time.time() - t_warm < 10.0:
                warm_tasks.append(asyncio.create_task(self._send_req(client, "standard_user", warm_records)))
                await asyncio.sleep(0.04)
            await asyncio.gather(*warm_tasks)

            # Expected onset
            t_onset_rel = R_sec * np.sqrt(F_DEFAULT)
            t_warn_target = t_onset_rel - 180.0
            print(f"\n -> Testing Quadratic Ramp R = {R_sec:.0f}s:")
            print(f"    Expected Onset: tau = {t_onset_rel:.1f}s | Target Warning Time (>=180s lead): tau <= {t_warn_target:.1f}s")

            # 2. Ramp loop
            t_inj = time.time()
            ewma_p95 = L_BASE_MS
            alpha = 0.30
            # 6-sigma threshold above clean baseline noise (+15ms above 115.56ms)
            threshold_ewma = L_BASE_MS + 15.0
            
            first_detection_tau = None
            tick_evals = []
            
            tau = 0.0
            tick_idx = 1
            while tau < simulated_duration_sec:
                t_tick_start = time.time()
                tick_records = []
                tasks = []
                
                # Active quadratic severity at current tau
                s_curr = S_MAX * min(1.0, (tau / R_sec) ** 2)
                await client.post(f"http://127.0.0.1:8081/admin/chaos/lock?delay_sec={s_curr:.4f}&fraction=0.40")

                # 10s tick load
                while time.time() - t_tick_start < 10.0:
                    tasks.append(asyncio.create_task(self._send_req(client, "standard_user", tick_records)))
                    await asyncio.sleep(0.04)
                await asyncio.gather(*tasks)

                nom_lats = [r["latency_sec"] * 1000.0 for r in tick_records if r["status"] == 200]
                p95 = float(np.percentile(nom_lats, 95)) if nom_lats else L_BASE_MS
                ewma_p95 = alpha * p95 + (1 - alpha) * ewma_p95

                sev_frac = s_curr / S_STAR
                print(f"    Tick {tick_idx:2d} (tau={tau:5.1f}s): Severity={s_curr*1000:5.1f}ms ({sev_frac*100:4.1f}% s*) | P95={p95:5.1f}ms | EWMA={ewma_p95:5.1f}ms")

                tick_evals.append({
                    "tau": round(tau, 1),
                    "severity_ms": round(s_curr * 1000, 1),
                    "severity_pct_s_star": round(sev_frac * 100, 1),
                    "p95_ms": round(p95, 2),
                    "ewma_ms": round(ewma_p95, 2)
                })

                if ewma_p95 >= threshold_ewma and first_detection_tau is None:
                    first_detection_tau = tau
                    lead_time = t_onset_rel - first_detection_tau
                    print(f"    *** PRECURSOR DETECTED at tau = {tau:.1f}s! Achieved Lead Time = {lead_time:.1f}s (Gate: >= 180s) ***")

                tau = time.time() - t_inj
                tick_idx += 1

            achieved_lead = (t_onset_rel - first_detection_tau) if first_detection_tau is not None else 0.0
            gate_pass = bool(achieved_lead >= 180.0)
            return {
                "R_sec": float(R_sec),
                "t_onset_rel_sec": round(float(t_onset_rel), 1),
                "first_detection_tau_sec": round(float(first_detection_tau), 1) if first_detection_tau else None,
                "achieved_lead_time_sec": round(float(achieved_lead), 1),
                "gate_passed": gate_pass,
                "threshold_ewma_ms": round(float(threshold_ewma), 2),
                "ticks": tick_evals
            }

async def main():
    evaluator = RampEvaluator()
    try:
        print("=================================================================")
        print("  AHJINFLOW SPIKE S3 PART 2: PRECURSOR DETECTABILITY EVALUATION  ")
        print("=================================================================")
        
        # Test R = 480s (tightest lead time horizon, tau_warn = 159.4s)
        res_480 = await evaluator.evaluate_ramp(R_sec=480.0, simulated_duration_sec=170.0)
        
        # Test R = 720s (upper bound horizon, tau_warn = 329.1s)
        res_720 = await evaluator.evaluate_ramp(R_sec=720.0, simulated_duration_sec=340.0)

        # Append to calibration_s3_results.json
        s3_file = os.path.join(BASE_DIR, "calibration_s3_results.json")
        with open(s3_file, "r") as f:
            data = json.load(f)

        data["precursor_detectability"] = {
            "R_480": res_480,
            "R_720": res_720
        }

        with open(s3_file, "w") as f:
            json.dump(data, f, indent=2)

        print("\n=================================================================")
        print(f"  PRECURSOR DETECTABILITY EVALUATION COMPLETE")
        print(f"  R=480s Lead Time: {res_480['achieved_lead_time_sec']}s (Gate: >= 180s, Passed: {res_480['gate_passed']})")
        print(f"  R=720s Lead Time: {res_720['achieved_lead_time_sec']}s (Gate: >= 180s, Passed: {res_720['gate_passed']})")
        print("=================================================================")

    finally:
        evaluator.stop_stack()

if __name__ == "__main__":
    asyncio.run(main())
