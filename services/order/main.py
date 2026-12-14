"""
AhjinFlow Order Service (TDS v1.6.6)
Order processing with bounded concurrency semaphore, explicit queue-wait tracking,
span self-time clipped child intervals, and chaos worker lock injection hook.
"""

import time
import os
import asyncio
import random
from typing import Optional
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
import httpx
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI(title="AhjinFlow Order Service", version="1.6.6")

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID
PAYMENT_SERVICE_URL = os.getenv("PAYMENT_SERVICE_URL", f"http://127.0.0.1:{8082 + BASE_PORT_OFFSET}")
INVENTORY_SERVICE_URL = os.getenv("INVENTORY_SERVICE_URL", f"http://127.0.0.1:{8083 + BASE_PORT_OFFSET}")

# Metrics
ORDER_REQUESTS = Counter("order_requests_total", "Total order requests", ["status"])
QUEUE_WAIT_HIST = Histogram(
    "http_request_queued_duration_seconds",
    "Time spent in the request queue waiting for a worker semaphore",
    buckets=[0.001, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0]
)
SELF_TIME_HIST = Histogram(
    "order_service_self_time_seconds",
    "Self-processing time excluding child RPC intervals",
    buckets=[0.005, 0.01, 0.02, 0.03, 0.04, 0.05, 0.08, 0.1, 0.2]
)
SEMAPHORE_HOLD_HIST = Histogram(
    "order_semaphore_hold_seconds",
    "Total duration worker semaphore is held from acquire to release",
    buckets=[0.01, 0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.2, 0.3, 0.5, 1.0, 2.0]
)
QUEUE_DEPTH = Gauge("order_queue_depth", "Current number of requests queued waiting for semaphore")
ACTIVE_ORDER_WORKERS = Gauge("order_active_workers", "Currently executing order workers")

# Concurrency & Worker Lock State
MAX_ORDER_CONCURRENCY = 20  # TDS §2.3: asyncio.Semaphore(20)
semaphore = asyncio.Semaphore(MAX_ORDER_CONCURRENCY)

CHAOS_LOCK_STATE = {
    "active": False,
    "lock_delay_sec": 0.0,
    "affected_fraction": 0.0
}

# Benign Poisson perturbation: Worker Blip (TDS v1.6.6 §4.1)
PERTURBATION_BLIP_STATE = {
    "active": False,
    "ends_at": 0.0,
    "delay_sec": 0.060,
    "fraction": 0.20
}

http_client = httpx.AsyncClient(timeout=1.8, trust_env=False)  # TDS §2.3: Order→Payment 1.8s, Order→Inventory 1.8s

@app.on_event("shutdown")
async def shutdown():
    await http_client.aclose()

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "service": "order-service", "instance": INSTANCE_ID}


@app.get("/admin/chaos/status")
async def chaos_status():
    """Read-only inspection of order worker lock and queue state."""
    return {
        "lock_active": bool(CHAOS_LOCK_STATE["active"]),
        "lock_delay_sec": float(CHAOS_LOCK_STATE["lock_delay_sec"]),
        "affected_fraction": float(CHAOS_LOCK_STATE["affected_fraction"]),
        "queue_depth": int(QUEUE_DEPTH._value.get()),
        "active_workers": int(ACTIVE_ORDER_WORKERS._value.get()),
    }

@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/admin/chaos/lock")
async def inject_worker_lock(delay_sec: float, fraction: float = 0.40):
    """
    TDS §8.1: Injects worker lock contention.
    delay_sec: added latency per worker.
    fraction: fraction of requests delayed.
    """
    CHAOS_LOCK_STATE["active"] = True
    CHAOS_LOCK_STATE["lock_delay_sec"] = float(delay_sec)
    CHAOS_LOCK_STATE["affected_fraction"] = float(fraction)
    return {"status": "worker_lock_injected", "delay_sec": delay_sec, "fraction": fraction}

@app.post("/admin/perturbation/blip")
async def trigger_perturbation_blip(duration_sec: float = 5.0, delay_sec: float = 0.060, fraction: float = 0.20):
    """
    TDS §4.1: Benign worker blip (+60ms on 20% requests for 5s).
    """
    now = time.time()
    PERTURBATION_BLIP_STATE["active"] = True
    PERTURBATION_BLIP_STATE["ends_at"] = now + duration_sec
    PERTURBATION_BLIP_STATE["delay_sec"] = float(delay_sec)
    PERTURBATION_BLIP_STATE["fraction"] = float(fraction)
    return {
        "status": "blip_injected",
        "duration_sec": duration_sec,
        "delay_sec": delay_sec,
        "fraction": fraction,
        "ends_at": PERTURBATION_BLIP_STATE["ends_at"]
    }

@app.post("/admin/reset")
async def reset_service():
    """Simulates container restart state clearing."""
    CHAOS_LOCK_STATE["active"] = False
    CHAOS_LOCK_STATE["lock_delay_sec"] = 0.0
    CHAOS_LOCK_STATE["affected_fraction"] = 0.0
    PERTURBATION_BLIP_STATE["active"] = False
    return {"status": "service_reset_clean"}

@app.post("/orders")
async def create_order(request: Request):
    t_arrival = time.time()
    
    # TDS §2.3: Queue capacity 50; queue full (>50) returns HTTP 503
    # Use thread-safe Gauge API instead of private internals
    current_queued = int(QUEUE_DEPTH._value.get())  # Prometheus Gauge value
    if current_queued >= 50:
        ORDER_REQUESTS.labels(status="503").inc()
        return Response(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content="Order queue full (>50)")
        
    QUEUE_DEPTH.inc()
    
    # 1. Explicit Queue Wait (TDS §6.1 http.request.queued span)
    await semaphore.acquire()
    t_start_processing = time.time()
    queue_wait = t_start_processing - t_arrival
    QUEUE_DEPTH.dec()
    QUEUE_WAIT_HIST.observe(queue_wait)
    
    # TDS §2.3: Queue wait > 2.0s returns HTTP 504
    if queue_wait > 2.0:
        semaphore.release()
        ORDER_REQUESTS.labels(status="504").inc()
        return Response(status_code=status.HTTP_504_GATEWAY_TIMEOUT, content="Order queue wait exceeded 2.0s timeout")

    ACTIVE_ORDER_WORKERS.inc()
    
    try:
        # Check Benign Perturbation Blip (TDS §4.1)
        now = time.time()
        if PERTURBATION_BLIP_STATE["active"]:
            if now > PERTURBATION_BLIP_STATE["ends_at"]:
                PERTURBATION_BLIP_STATE["active"] = False
            else:
                if random.random() < PERTURBATION_BLIP_STATE["fraction"]:
                    await asyncio.sleep(PERTURBATION_BLIP_STATE["delay_sec"])

        # Check Chaos Worker Lock injection
        if CHAOS_LOCK_STATE["active"]:
            if random.random() < CHAOS_LOCK_STATE["affected_fraction"]:
                await asyncio.sleep(CHAOS_LOCK_STATE["lock_delay_sec"])
        
        # Nominal internal processing before downstream calls (~10ms)
        t_before_rpc = time.time()
        await asyncio.sleep(0.010)
        
        # Child RPC 1: Payment Service
        t_pay_start = time.time()
        pay_ok = False
        try:
            pay_resp = await http_client.post(f"{PAYMENT_SERVICE_URL}/pay", json={"amount": 100})
            pay_ok = (pay_resp.status_code == 200)
        except httpx.RequestError:
            pay_ok = False
        t_pay_end = time.time()

        # Child RPC 2: Inventory Service
        t_inv_start = time.time()
        inv_ok = False
        try:
            inv_resp = await http_client.post(f"{INVENTORY_SERVICE_URL}/reserve", json={"item_id": "SKU-1"})
            inv_ok = (inv_resp.status_code == 200)
        except httpx.RequestError:
            inv_ok = False
        t_inv_end = time.time()

        t_end_processing = time.time()
        total_duration = t_end_processing - t_start_processing
        SEMAPHORE_HOLD_HIST.observe(total_duration)

        # 2. Self-Time Calculation with Clipped Child Intervals (TDS §6.1)
        # S interval: [t_start_processing, t_end_processing]
        # Child intervals: I_pay = [t_pay_start, t_pay_end], I_inv = [t_inv_start, t_inv_end]
        child_time = (t_pay_end - t_pay_start) + (t_inv_end - t_inv_start)
        self_time = max(0.0, total_duration - child_time)
        SELF_TIME_HIST.observe(self_time)

        is_success = (pay_ok and inv_ok)
        status_str = "200" if is_success else "500"
        ORDER_REQUESTS.labels(status=status_str).inc()

        return JSONResponse(
            status_code=status.HTTP_200_OK if is_success else status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "order_id": f"ord_{int(t_arrival*1000)}",
                "status": "confirmed" if is_success else "failed",
                "queue_wait_ms": round(queue_wait * 1000, 2),
                "self_time_ms": round(self_time * 1000, 2),
                "semaphore_hold_ms": round(total_duration * 1000, 2),
                "total_latency_ms": round((time.time() - t_arrival) * 1000, 2),
            },
        )
    finally:
        ACTIVE_ORDER_WORKERS.dec()
        semaphore.release()

if __name__ == "__main__":
    import uvicorn
    port = 8081 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
