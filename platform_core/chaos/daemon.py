"""
AhjinFlow Chaos Daemon (TDS v1.6.6 §8.1, §8.2)
Controls reproducible fault injection across the 5 scenarios:
1. Memory Leak (Payment heap allocator)
2. Worker Lock (Order semaphore delay) with Quadratic Convex Ramp: s(tau) = s_max * (tau/R)^2
3. Network Drop (Interface netem)
4. Traffic Surge (Excess open-loop traffic up to s_max = 75 RPS above nominal)
5. Service Crash (Container termination)
"""

import time
import os
import asyncio
import httpx
from typing import Dict, Any, Optional

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID

GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{8080 + BASE_PORT_OFFSET}")
ORDER_SERVICE_URL = os.getenv("ORDER_SERVICE_URL", f"http://127.0.0.1:{8081 + BASE_PORT_OFFSET}")
PAYMENT_SERVICE_URL = os.getenv("PAYMENT_SERVICE_URL", f"http://127.0.0.1:{8082 + BASE_PORT_OFFSET}")

class ChaosDaemon:
    def __init__(self):
        self.active_fault: Optional[Dict[str, Any]] = None
        self._task: Optional[asyncio.Task] = None

    async def inject_memory_leak(self, bytes_per_sec: int = 500_000):
        """Scenario 1: Triggers page-touching memory leak on Payment service."""
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(f"{PAYMENT_SERVICE_URL}/admin/chaos/leak?bytes_per_sec={bytes_per_sec}")
            self.active_fault = {"scenario": "leak", "bytes_per_sec": bytes_per_sec, "t_start": time.time()}
            return resp.json()

    async def inject_worker_lock_ramp(self, s_max_delay: float = 0.50, R_sec: float = 600.0, f: float = 0.50):
        """
        Scenario 2: Worker lock with quadratic convex ramp profile:
        s(tau) = s_max * (tau / R)^2
        """
        self.active_fault = {
            "scenario": "lock",
            "mode": "ramp",
            "s_max": s_max_delay,
            "R": R_sec,
            "f": f,
            "t_start": time.time()
        }
        
        async def _ramp_loop():
            t_inj = time.time()
            async with httpx.AsyncClient(timeout=3.0) as client:
                while self.active_fault and self.active_fault["scenario"] == "lock":
                    now = time.time()
                    tau = now - t_inj
                    if tau > R_sec:
                        curr_delay = s_max_delay
                    else:
                        # Quadratic ramp formula
                        curr_delay = s_max_delay * ((tau / R_sec) ** 2)
                        
                    await client.post(f"{ORDER_SERVICE_URL}/admin/chaos/lock?delay_sec={curr_delay:.4f}&fraction=0.40")
                    await asyncio.sleep(2.0)  # update severity every 2 seconds
                    
        self._task = asyncio.create_task(_ramp_loop())
        return {"status": "worker_lock_ramp_started", "s_max": s_max_delay, "R": R_sec}

    async def inject_traffic_surge_ramp(self, s_max_excess_rps: float = 75.0, R_sec: float = 600.0):
        """
        Scenario 4: Traffic surge scaling excess open-loop traffic above nominal 25 RPS:
        s(tau) = s_max * (tau/R)^2
        """
        self.active_fault = {
            "scenario": "surge",
            "mode": "ramp",
            "s_max": s_max_excess_rps,
            "R": R_sec,
            "t_start": time.time()
        }
        
        async def _surge_loop():
            t_inj = time.time()
            async with httpx.AsyncClient(timeout=3.0) as client:
                while self.active_fault and self.active_fault["scenario"] == "surge":
                    now = time.time()
                    tau = now - t_inj
                    curr_excess = s_max_excess_rps if tau > R_sec else s_max_excess_rps * ((tau / R_sec) ** 2)
                    
                    # Fire excess background bulk requests
                    interval = 1.0 / max(1.0, curr_excess)
                    asyncio.create_task(client.post(
                        f"{GATEWAY_URL}/order",
                        json={"items": [{"sku": "SKU-SURGE", "qty": 1}], "ts": now},
                        headers={"X-Client-ID": "bulk_worker"}  # TDS §2.4: bulk_worker identity
                    ))
                    await asyncio.sleep(interval)
                    
        self._task = asyncio.create_task(_surge_loop())
        return {"status": "surge_ramp_started", "s_max_excess_rps": s_max_excess_rps, "R": R_sec}

    async def reset_all(self):
        """Stops active faults and resets all services."""
        if self._task:
            self._task.cancel()
            self._task = None
        self.active_fault = None
        
        async with httpx.AsyncClient(timeout=3.0) as client:
            try:
                await client.post(f"{ORDER_SERVICE_URL}/admin/reset")
            except Exception:
                pass
            try:
                await client.post(f"{PAYMENT_SERVICE_URL}/admin/reset")
            except Exception:
                pass
        return {"status": "all_faults_cleared"}

if __name__ == "__main__":
    daemon = ChaosDaemon()
    print("Chaos Daemon initialized.")
