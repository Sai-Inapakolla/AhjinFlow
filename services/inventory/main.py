"""
AhjinFlow Inventory Service (TDS v1.6.6)
Inventory lookup and reservation with nominal latency calibration.
"""

import time
import os
import gc
import asyncio
from fastapi import FastAPI, Request, Response
from prometheus_client import Counter, Histogram, generate_latest, CONTENT_TYPE_LATEST

app = FastAPI(title="AhjinFlow Inventory Service", version="1.6.6")

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID

INVENTORY_REQUESTS = Counter("inventory_requests_total", "Total inventory requests", ["status"])
INVENTORY_LATENCY = Histogram(
    "inventory_processing_seconds",
    "Internal inventory lookup duration",
    buckets=[0.005, 0.01, 0.015, 0.02, 0.025, 0.05, 0.1]
)

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "service": "inventory-service", "instance": INSTANCE_ID}

@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/reserve")
async def reserve_inventory(request: Request):
    t_start = time.time()
    # Nominal inventory lookup delay (L_base ~ 15ms)
    await asyncio.sleep(0.015)
    
    duration = time.time() - t_start
    INVENTORY_LATENCY.observe(duration)
    INVENTORY_REQUESTS.labels(status="200").inc()
    
    return {"status": "reserved", "duration_ms": round(duration * 1000, 2)}

@app.post("/admin/reset")
async def reset_service():
    """Simulates container restart state clearing (parity with order and payment)."""
    gc.collect()
    return {"status": "inventory_reset_clean"}

if __name__ == "__main__":
    import uvicorn
    port = 8083 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
