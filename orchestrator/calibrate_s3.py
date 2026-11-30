"""
AhjinFlow Spike S3: Worker Lock Bisection & Precursor Detectability (TDS v1.6.6 §1.2, §3.2, §8.1, §10)
Identifies critical severity s*(lock) and tests precursor detectability:
1. Strict Clean-State Isolation:
   - Full service process restart before EVERY bisection trial.
   - Verifies /healthz and primes connection pools with 10s warm-up.
2. Predefined Failure Condition (TDS §3.1, §3.2):
   - Evaluation tick: exact 10.0s monotonic ticks.
   - TickBreach = 1 iff (r >= 0.05 OR lP95,nom > L_SLO OR G_t < 0.90).
   - Sustained Breach = 12 consecutive violating ticks.
   - Clean tick resets the streak to 0.
3. Bisection Search:
   - Bounded bisection to find critical severity interval [s_pass, s_fail].
   - Width tolerance <= 0.03s (30ms).
4. Validation & Reproducibility:
   - Re-tests s_pass (must PASS) and s_fail (must FAIL) from clean state.
5. Telemetry & Precursor Detectability:
   - Records client P50/P90/P95/P99, queue wait P95, Order self-time P95, CPU, r(t), G_t.
   - Saves full results to calibration_s3_results.json.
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
from pathlib import Path
from typing import Dict, Any, List, Tuple

PYTHON_EXE = sys.executable
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# Set Windows multimedia timer resolution to 1ms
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
L_SLO_MS = 346.68  # 3.0 * L_base
G_MIN = 0.90
DEFECT_RATIO_MAX = 0.05
TICK_DURATION_SEC = 10.0
REQUIRED_BREACH_STREAK = 12  # 12 consecutive violating ticks = 120s

class BisectionHarness:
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
        time.sleep(1.0)  # Allow sockets to close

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
                json={"item": "SKU-S3", "ts": t0},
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

    async def run_trial(self, lock_delay_sec: float, max_ticks: int = 14) -> Dict[str, Any]:
        """
        Executes a single bisection trial starting from a clean baseline.
        Returns detailed per-tick telemetry and final classification (PASS or FAIL).
        """
        # 1. Clean restart
        self.stop_stack()
        self.start_stack()
        await self.wait_healthy()

        async with httpx.AsyncClient(timeout=3.0) as client:
            # 2. Warm-up (10s at nominal 25 RPS)
            t_warm = time.time()
            interval = 1.0 / 25.0
            warm_tasks = []
            warm_records = []
            while time.time() - t_warm < 10.0:
                warm_tasks.append(asyncio.create_task(self._send_req(client, "standard_user", warm_records)))
                await asyncio.sleep(interval)
            await asyncio.gather(*warm_tasks)

            # 3. Inject fault
            r_inj = await client.post(f"http://127.0.0.1:8081/admin/chaos/lock?delay_sec={lock_delay_sec:.4f}&fraction=0.40")
            assert r_inj.status_code == 200, "Failed to inject lock delay"

            # 4. Evaluation Loop (10-second ticks)
            tick_summaries = []
            consecutive_breaches = 0
            sustained_breach = False

            t_trial_start = time.time()
            target_rps = 25.0
            interval = 1.0 / target_rps
            interactive_ratio = 0.80

            for tick_idx in range(1, max_ticks + 1):
                tick_records = []
                tasks = []
                t_tick_start = time.time()

                # Generate load for exact 10.0s tick
                while (time.time() - t_tick_start) < TICK_DURATION_SEC:
                    c_id = "standard_user" if (np.random.rand() < interactive_ratio) else "bulk_worker"
                    tasks.append(asyncio.create_task(self._send_req(client, c_id, tick_records)))
                    await asyncio.sleep(interval)

                await asyncio.gather(*tasks)
                t_tick_end = time.time()
                actual_tick_duration = t_tick_end - t_tick_start

                # Filter nominal requests (standard_user) for watchdog failure evaluation
                nom_recs = [r for r in tick_records if r["client_id"] == "standard_user"]
                n_sent_nom = len(nom_recs)
                n_429_nom = sum(1 for r in nom_recs if r["status"] == 429)
                n_adm_nom = n_sent_nom - n_429_nom
                n_2xx_nom = sum(1 for r in nom_recs if r["status"] == 200)
                n_defects = sum(1 for r in nom_recs if r["status"] in (500, 502, 503, 504, 0))

                defect_ratio = (n_defects / max(n_adm_nom, 1)) if n_adm_nom > 0 else 0.0
                goodput_G = min(1.0, n_2xx_nom / max(min(n_sent_nom, 250), 1))

                # TDS §3.1: Latencies over tau_cli (3.0s) and errors clamped to 3000ms
                all_nom_lats = [
                    min(3000.0, r["latency_sec"] * 1000.0) if r["status"] == 200 else 3000.0
                    for r in nom_recs
                ]
                p50 = float(np.percentile(all_nom_lats, 50)) if all_nom_lats else 0.0
                p90 = float(np.percentile(all_nom_lats, 90)) if all_nom_lats else 0.0
                p95 = float(np.percentile(all_nom_lats, 95)) if all_nom_lats else 0.0
                p99 = float(np.percentile(all_nom_lats, 99)) if all_nom_lats else 0.0

                # Queue wait and self time
                q_waits = [r["data"]["queue_wait_ms"] for r in nom_recs if "data" in r and "queue_wait_ms" in r["data"]]
                q_p95 = float(np.percentile(q_waits, 95)) if q_waits else 0.0
                self_times = [r["data"]["self_time_ms"] for r in nom_recs if "data" in r and "self_time_ms" in r["data"]]
                self_p95 = float(np.percentile(self_times, 95)) if self_times else 0.0

                # Evaluate TickBreach (TDS §3.2)
                # If N_sent,nom < 30 -> NO_VERDICT
                if n_sent_nom < 30:
                    tick_verdict = "NO_VERDICT"
                    # Preserve streak (up to 2 times)
                else:
                    is_breach = (defect_ratio >= DEFECT_RATIO_MAX) or (p95 > L_SLO_MS) or (goodput_G < G_MIN)
                    if is_breach:
                        tick_verdict = "BREACH"
                        consecutive_breaches += 1
                    else:
                        tick_verdict = "CLEAN"
                        consecutive_breaches = 0

                tick_data = {
                    "tick": tick_idx,
                    "duration_sec": round(actual_tick_duration, 2),
                    "n_sent_nom": n_sent_nom,
                    "n_2xx_nom": n_2xx_nom,
                    "n_defects": n_defects,
                    "defect_ratio_r": round(defect_ratio, 4),
                    "goodput_G": round(goodput_G, 4),
                    "p50_ms": round(p50, 2),
                    "p90_ms": round(p90, 2),
                    "p95_ms": round(p95, 2),
                    "p99_ms": round(p99, 2),
                    "queue_wait_p95_ms": round(q_p95, 2),
                    "self_time_p95_ms": round(self_p95, 2),
                    "verdict": tick_verdict,
                    "breach_streak": consecutive_breaches
                }
                tick_summaries.append(tick_data)

                # Check sustained breach condition: 12 consecutive violating ticks
                if consecutive_breaches >= REQUIRED_BREACH_STREAK:
                    sustained_breach = True
                    break

            trial_outcome = "FAIL" if sustained_breach else "PASS"
            return {
                "lock_delay_sec": lock_delay_sec,
                "outcome": trial_outcome,
                "ticks_evaluated": len(tick_summaries),
                "sustained_breach": sustained_breach,
                "final_breach_streak": consecutive_breaches,
                "tick_history": tick_summaries
            }

async def run_bisection():
    harness = BisectionHarness()
    results = {
        "scenario": "worker_lock",
        "methodology": "bounded_bisection",
        "constants": {
            "L_base_ms": L_BASE_GATEWAY_MS,
            "L_SLO_ms": L_SLO_MS,
            "g_min": G_MIN,
            "defect_ratio_max": DEFECT_RATIO_MAX,
            "tick_duration_sec": TICK_DURATION_SEC,
            "required_streak": REQUIRED_BREACH_STREAK,
            "affected_fraction": 0.40
        },
        "trials": [],
        "reproducibility": {}
    }

    print("=================================================================")
    print("  AHJINFLOW SPIKE S3: WORKER LOCK BISECTION CALIBRATION          ")
    print("=================================================================")
    print(f" Target SLO: L_SLO = {L_SLO_MS:.2f} ms, g_min = {G_MIN}, r_max = {DEFECT_RATIO_MAX}")
    print(f" Sustained Breach Rule: {REQUIRED_BREACH_STREAK} consecutive violating 10s ticks (120s)")

    # Initial brackets based on theoretical boundaries
    # s = 0.15s: expected clean (P95 < 315 ms, queue wait ~0ms)
    # s = 0.35s: expected fail (P95 ~ 455 ms > 347 ms)
    s_pass = 0.15
    s_fail = 0.35
    tolerance = 0.03  # 30 ms uncertainty target

    try:
        # Step 1: Verify lower bound s_pass
        print(f"\n [Trial 1] Testing lower bound s = {s_pass:.3f}s...")
        res_low = await harness.run_trial(s_pass, max_ticks=14)
        results["trials"].append(res_low)
        print(f"   Outcome: {res_low['outcome']} (Streak: {res_low['final_breach_streak']}/{REQUIRED_BREACH_STREAK})")
        assert res_low["outcome"] == "PASS", f"Initial lower bound s={s_pass} failed!"

        # Step 2: Verify upper bound s_fail
        print(f"\n [Trial 2] Testing upper bound s = {s_fail:.3f}s...")
        res_high = await harness.run_trial(s_fail, max_ticks=14)
        results["trials"].append(res_high)
        print(f"   Outcome: {res_high['outcome']} (Streak: {res_high['final_breach_streak']}/{REQUIRED_BREACH_STREAK})")
        assert res_high["outcome"] == "FAIL", f"Initial upper bound s={s_fail} did not fail!"

        # Step 3: Bisection Loop
        iteration = 3
        while (s_fail - s_pass) > tolerance:
            s_mid = round((s_pass + s_fail) / 2.0, 4)
            print(f"\n [Trial {iteration}] Bisection step: s = {s_mid:.4f}s (Bracket: [{s_pass:.4f}, {s_fail:.4f}], delta = {s_fail - s_pass:.4f}s)...")
            res_mid = await harness.run_trial(s_mid, max_ticks=14)
            results["trials"].append(res_mid)
            print(f"   Outcome: {res_mid['outcome']} (Streak: {res_mid['final_breach_streak']}/{REQUIRED_BREACH_STREAK})")

            if res_mid["outcome"] == "FAIL":
                s_fail = s_mid
            else:
                s_pass = s_mid
            iteration += 1

        results["critical_bracket"] = {
            "s_pass": s_pass,
            "s_fail": s_fail,
            "delta": round(s_fail - s_pass, 4),
            "s_star_point_estimate": round((s_pass + s_fail) / 2.0, 4)
        }

        print("\n=================================================================")
        print(f"  BISECTION CONVERGED: s* in [{s_pass:.4f}s, {s_fail:.4f}s] (delta = {s_fail - s_pass:.4f}s)")
        print(f"  Point estimate s*(lock) = {(s_pass + s_fail) / 2.0:.4f}s")
        print("=================================================================")

        # Step 4: Reproducibility Validation Runs (User Gate 3)
        print("\n [Validation 1] Re-running s_pass boundary from clean state...")
        val_pass = await harness.run_trial(s_pass, max_ticks=14)
        results["reproducibility"]["val_pass"] = val_pass
        print(f"   Reproducibility s_pass: {val_pass['outcome']} (Matches expected: {val_pass['outcome'] == 'PASS'})")
        assert val_pass["outcome"] == "PASS", "s_pass failed reproducibility validation!"

        print("\n [Validation 2] Re-running s_fail boundary from clean state...")
        val_fail = await harness.run_trial(s_fail, max_ticks=14)
        results["reproducibility"]["val_fail"] = val_fail
        print(f"   Reproducibility s_fail: {val_fail['outcome']} (Matches expected: {val_fail['outcome'] == 'FAIL'})")
        assert val_fail["outcome"] == "FAIL", "s_fail failed reproducibility validation!"

        # Save results
        out_file = os.path.join(BASE_DIR, "calibration_s3_results.json")
        with open(out_file, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nSaved S3 calibration results to {out_file}")

    finally:
        harness.stop_stack()

if __name__ == "__main__":
    asyncio.run(run_bisection())
