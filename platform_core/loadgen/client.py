"""
AhjinFlow Load Generator Client (TDS v1.6.6 §2.3, §4.1, §4.2)
Features:
- Open-loop client generation at nominal 25 RPS (20 interactive, 5 bulk_worker)
- Sends X-Client-ID header per TDS §2.4 (standard_user / bulk_worker)
- Real Poisson benign perturbations:
  - Micro-surge: 25 -> 35 RPS for 10s
  - Worker blip: +60ms on 20% requests for 5s
- Calculates client-side out-of-band Goodput G_t and Defect Ratio r(t)
"""

import time
import os
import asyncio
import random
import httpx
from typing import Dict, Any, List

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID
GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{8080 + BASE_PORT_OFFSET}")

class LoadGenerator:
    def __init__(self, target_url: str = GATEWAY_URL, nominal_rps: float = 25.0):
        self.target_url = target_url
        self.nominal_rps = nominal_rps
        self.is_running = False
        
        # Traffic splits: 80% interactive (20 RPS), 20% bulk_worker (5 RPS)
        self.interactive_ratio = 0.80
        
        # Real-time client-side stats in 10s windows
        self.window_stats = {
            "sent_interactive": 0,
            "success_interactive": 0,
            "error_interactive": 0,
            "latencies_interactive": [],
            "sent_bulk": 0,
            "success_bulk": 0,
            "error_bulk": 0
        }
        self.history = []

    async def _send_request(self, client, client_type: str):
        t_start = time.time()
        is_interactive = (client_type == "interactive")
        
        if is_interactive:
            self.window_stats["sent_interactive"] += 1
        else:
            self.window_stats["sent_bulk"] += 1
            
        try:
            # TDS §2.4: Nominal traffic sends X-Client-ID: standard_user, bulk sends bulk_worker
            client_id = "standard_user" if is_interactive else "bulk_worker"
            resp = await client.post(
                f"{self.target_url}/order",
                json={"items": [{"sku": "SKU-1", "qty": 1}], "ts": t_start},
                headers={"X-Client-ID": client_id},
                timeout=3.0
            )
            elapsed = time.time() - t_start
            
            if resp.status_code == 200:
                if is_interactive:
                    self.window_stats["success_interactive"] += 1
                    self.window_stats["latencies_interactive"].append(elapsed)
                else:
                    self.window_stats["success_bulk"] += 1
            else:
                if is_interactive:
                    self.window_stats["error_interactive"] += 1
                else:
                    self.window_stats["error_bulk"] += 1
        except Exception:
            if is_interactive:
                self.window_stats["error_interactive"] += 1
            else:
                self.window_stats["error_bulk"] += 1

    async def run(self, duration_sec: float = 60.0):
        """Runs the load generator for specified duration."""
        self.is_running = True
        t_start = time.time()
        
        # Poisson perturbation timers (mean 1 per 15 min = 900s)
        next_perturbation_t = t_start + random.expovariate(1.0 / 900.0)
        
        async with httpx.AsyncClient(timeout=3.0) as client:
            while self.is_running and (time.time() - t_start < duration_sec):
                now = time.time()
                
                # Check for Poisson benign perturbations
                current_rps = self.nominal_rps
                if now >= next_perturbation_t:
                    # Alternate between micro-surge and worker blip (TDS §4.1)
                    if not hasattr(self, '_last_perturbation') or self._last_perturbation == "blip":
                        # Micro-surge: 25 -> 35 RPS for 10s
                        current_rps = 35.0
                        if now >= next_perturbation_t + 10.0:
                            self._last_perturbation = "surge"
                            next_perturbation_t = now + random.expovariate(1.0 / 900.0)
                    else:
                        # Worker blip: trigger +60ms on 20% of Order requests for 5s
                        if not hasattr(self, '_blip_triggered') or not self._blip_triggered:
                            try:
                                await client.post(
                                    f"http://127.0.0.1:{8081 + BASE_PORT_OFFSET}/admin/perturbation/blip?duration_sec=5.0&delay_sec=0.060&fraction=0.20",
                                    timeout=2.0
                                )
                            except Exception:
                                pass
                            self._blip_triggered = True
                        if now >= next_perturbation_t + 5.0:
                            self._last_perturbation = "blip"
                            self._blip_triggered = False
                            next_perturbation_t = now + random.expovariate(1.0 / 900.0)
                        
                interval = 1.0 / current_rps
                client_type = "interactive" if random.random() < self.interactive_ratio else "bulk_worker"
                
                # Fire async request
                asyncio.create_task(self._send_request(client, client_type))
                await asyncio.sleep(interval)
                
        self.is_running = False

    def compute_window_metrics(self) -> Dict[str, Any]:
        """Calculates out-of-band Goodput G_t, Defect Ratio r(t), and P95 latency.
        TDS §3.1: r(t) = defects / max(N_adm,nom, 1) where N_adm = N_sent - N_429.
        """
        sent_int = self.window_stats["sent_interactive"]
        succ_int = self.window_stats["success_interactive"]
        err_int = self.window_stats["error_interactive"]
        
        goodput = (succ_int / sent_int) if sent_int > 0 else 1.0
        # TDS §3.1: N_adm = N_sent - N_429; defect_ratio = defects / max(N_adm, 1)
        # 429s are excluded from defect denominator
        n_429 = max(0, sent_int - succ_int - err_int)  # infer 429 count
        n_adm = max(sent_int - n_429, 1)
        defect_ratio = (err_int / n_adm) if n_adm > 0 else 0.0
        
        lats = sorted(self.window_stats["latencies_interactive"])
        p95 = lats[int(0.95 * len(lats))] if lats else 0.0
        p50 = lats[int(0.50 * len(lats))] if lats else 0.0
        
        return {
            "goodput_G": round(goodput, 4),
            "defect_ratio_r": round(defect_ratio, 4),
            "p95_sec": round(p95, 4),
            "p50_sec": round(p50, 4),
            "sent_interactive": sent_int,
            "sent_bulk": self.window_stats["sent_bulk"]
        }

if __name__ == "__main__":
    loadgen = LoadGenerator()
    print(f"Load generator initialized for {GATEWAY_URL} at {loadgen.nominal_rps} nominal RPS.")
