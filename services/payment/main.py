"""
AhjinFlow Payment Service (TDS v1.6.6)
Payment processing, linear page-touching memory leak simulator,
and heap slope telemetry tracking.
"""

import time
import os
import gc
import random
import asyncio
from collections import deque
from typing import List
import psutil
from fastapi import FastAPI, Request, Response, status
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI(title="AhjinFlow Payment Service", version="1.6.6")

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID
MEM_LIMIT_MB = float(os.getenv("AHJIN_MEM_LIMIT_MB", "0"))  # Set e.g. 256 to simulate Docker mem_limit
_PROC = psutil.Process(os.getpid())
_REQ_COUNTER = 0

# Metrics
PAYMENT_REQUESTS = Counter("payment_requests_total", "Total payment requests", ["status"])
PAYMENT_LATENCY = Histogram(
    "payment_processing_seconds",
    "Internal payment processing duration",
    buckets=[0.005, 0.01, 0.015, 0.02, 0.025, 0.03, 0.05, 0.1, 0.5]
)
HEAP_ALLOCATED_BYTES = Gauge("payment_heap_bytes", "Simulated uncollected heap memory in bytes")
PROCESS_RSS_BYTES = Gauge("payment_process_rss_bytes", "Actual OS process Resident Set Size in bytes")
MEMORY_SLOPE = Gauge("payment_memory_slope_mb_per_min", "Observed memory growth rate in MB/min")

# Memory Leak State (TDS §8.1 / §8.2)
MEMORY_LEAK_STATE = {
    "active": False,
    "bytes_per_request": 0,
    "total_allocated_bytes": 0,
    "buffers": []  # List holding page-touched byte buffers
}
memory_history: deque = deque()  # deque of (timestamp, total_bytes) for O(1) popleft

# Simulated Network Drop State (TDS §8.2 Scenario 3 fallback on Windows without sch_netem)
CHAOS_DROP_STATE = {
    "active": False,
    "drop_rate": 0.0
}

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "service": "payment-service", "instance": INSTANCE_ID}

@app.get("/metrics")
async def metrics():
    PROCESS_RSS_BYTES.set(_PROC.memory_info().rss)
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/admin/chaos/leak")
async def inject_memory_leak(bytes_per_sec: int = 500_000):
    """
    TDS §8.2: Memory leak injection targeting tau_OOM in [8, 14] min.
    Allocates byte buffers on each request.
    """
    MEMORY_LEAK_STATE["active"] = True
    # At 25 RPS nominal, bytes_per_req = bytes_per_sec / 25
    MEMORY_LEAK_STATE["bytes_per_request"] = max(1024, bytes_per_sec // 25)
    return {"status": "memory_leak_active", "bytes_per_sec": bytes_per_sec}

@app.post("/admin/chaos/drop")
async def inject_network_drop(request: Request, drop_rate: float = 0.0):
    """TDS §8.2 Scenario 3: Windows application-level fault injection causing caller ReadTimeout (>1.8s)."""
    expected_token = os.getenv("AHJIN_ADMIN_TOKEN", "")
    if expected_token:
        provided = request.headers.get("X-Admin-Token", "")
        if provided != expected_token:
            return Response(status_code=status.HTTP_401_UNAUTHORIZED, content="Unauthorized")
    rate = max(0.0, min(1.0, float(drop_rate)))
    CHAOS_DROP_STATE["active"] = (rate > 0.0)
    CHAOS_DROP_STATE["drop_rate"] = rate
    return {"status": "network_drop_updated", "active": CHAOS_DROP_STATE["active"], "drop_rate": rate}

@app.get("/admin/chaos/status")
async def chaos_status():
    return {
        "leak_active": MEMORY_LEAK_STATE["active"],
        "drop_active": CHAOS_DROP_STATE["active"],
        "drop_rate": CHAOS_DROP_STATE["drop_rate"],
    }

@app.post("/admin/reset")
async def reset_service():
    """Simulates container restart clearing the heap."""
    MEMORY_LEAK_STATE["active"] = False
    MEMORY_LEAK_STATE["bytes_per_request"] = 0
    MEMORY_LEAK_STATE["total_allocated_bytes"] = 0
    MEMORY_LEAK_STATE["buffers"].clear()
    memory_history.clear()
    gc.collect()
    HEAP_ALLOCATED_BYTES.set(0)
    PROCESS_RSS_BYTES.set(_PROC.memory_info().rss)
    MEMORY_SLOPE.set(0.0)
    return {"status": "payment_heap_cleared"}

@app.post("/pay")
async def process_payment(request: Request):
    global _REQ_COUNTER
    t_start = time.time()

    if CHAOS_DROP_STATE["active"] and random.random() < CHAOS_DROP_STATE["drop_rate"]:
        # Simulate dropped packet causing Order->Payment 1.8s hop timeout
        await asyncio.sleep(2.0)
        PAYMENT_REQUESTS.labels(status="504").inc()
        return Response(status_code=status.HTTP_504_GATEWAY_TIMEOUT, content="Simulated packet drop timeout")
    
    # Nominal payment computation delay (L_base ~ 20ms)
    await asyncio.sleep(0.020)
    
    # Memory leak execution: allocate page-touching byte buffer
    if MEMORY_LEAK_STATE["active"]:
        alloc_size = MEMORY_LEAK_STATE["bytes_per_request"]
        # Allocate and touch memory to ensure real RSS impact
        buf = bytearray(alloc_size)
        for idx in range(0, alloc_size, 4096):
            buf[idx] = 1
        MEMORY_LEAK_STATE["buffers"].append(buf)
        MEMORY_LEAK_STATE["total_allocated_bytes"] += alloc_size
        
        current_total = MEMORY_LEAK_STATE["total_allocated_bytes"]
        HEAP_ALLOCATED_BYTES.set(current_total)
        
        # Update slope
        now = time.time()
        memory_history.append((now, current_total))
        # Keep last 60 seconds
        cutoff = now - 60.0
        while memory_history and memory_history[0][0] < cutoff:
            memory_history.popleft()
            
        if len(memory_history) >= 2:
            dt_min = (memory_history[-1][0] - memory_history[0][0]) / 60.0
            if dt_min > 0.05:  # at least 3 seconds
                d_mb = (memory_history[-1][1] - memory_history[0][1]) / (1024 * 1024)
                slope = d_mb / dt_min
                MEMORY_SLOPE.set(slope)

        _REQ_COUNTER += 1
        if MEM_LIMIT_MB > 0 and (_REQ_COUNTER % 10 == 0):
            rss_mb = _PROC.memory_info().rss / (1024 * 1024)
            PROCESS_RSS_BYTES.set(rss_mb * 1024 * 1024)
            if rss_mb >= MEM_LIMIT_MB:
                # Simulate Linux cgroup OOM killer (exit code 137)
                os._exit(137)
                
    duration = time.time() - t_start
    PAYMENT_LATENCY.observe(duration)
    PAYMENT_REQUESTS.labels(status="200").inc()
    
    return {"status": "paid", "duration_ms": round(duration * 1000, 2)}

if __name__ == "__main__":
    import uvicorn
    port = 8082 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
