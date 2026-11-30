"""
AhjinFlow Gateway Service (TDS v1.6.6)
Ingress routing, worker concurrency tracking, adaptive shedding,
bulk_worker endpoint throttling (/admin/rate_limit), and OpenTelemetry tracing.
"""

import time
import os
import sys
import math
import hmac
import asyncio
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
import httpx
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.ledger.audit import AuditLedger

app = FastAPI(title="AhjinFlow Gateway", version="1.6.6")

# Environment & Ports
INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID
ORDER_SERVICE_URL = os.getenv("ORDER_SERVICE_URL", f"http://127.0.0.1:{8081 + BASE_PORT_OFFSET}")

# Metrics
REQUEST_COUNT = Counter("gateway_requests_total", "Total gateway requests", ["client_type", "status"])
REQUEST_LATENCY = Histogram(
    "gateway_request_duration_seconds",
    "Gateway request duration in seconds",
    ["endpoint"],
    buckets=[0.01, 0.025, 0.05, 0.075, 0.1, 0.12, 0.15, 0.2, 0.3, 0.5, 1.0, 3.0]
)
ACTIVE_WORKERS = Gauge("gateway_active_workers", "Active concurrent workers handling requests")
THROTTLE_RPS_LIMIT = Gauge("gateway_bulk_throttle_rps", "Active throttle limit for bulk_worker (RPS)")
LIMITER_ENABLED = True  # TDS §2.3: Toggleable for S4 unthrottled bisection

# Throttling & Adaptive Shedding State
THROTTLE_STATE = {
    "active": False,
    "max_rps": 0.0,
    "expires_at": 0.0,
    "client_id": "bulk_worker"
}
WORKER_CONCURRENCY_LIMIT = 50
CONCURRENT_REQUESTS = 0
concurrency_lock = asyncio.Lock()

MAX_THROTTLE_RPS = 100.0  # TDS §2.3 / params.yaml calibrated_baselines.token_bucket.bulk_worker_refill_rps
GATEWAY_LEDGER_KEY = os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode()
gateway_ledger = AuditLedger(key=GATEWAY_LEDGER_KEY)


def _check_admin_auth(request: Request) -> bool:
    expected_token = os.getenv("AHJIN_ADMIN_TOKEN", "")
    require_auth = bool(expected_token) or (os.getenv("AHJIN_REQUIRE_ADMIN_AUTH", "0") == "1")
    if not require_auth:
        return True
    provided = request.headers.get("X-Admin-Token", "")
    if not provided:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            provided = auth_hdr[7:].strip()
    if not expected_token or not provided:
        return False
    return hmac.compare_digest(provided, expected_token)

# Token Bucket Limiter (TDS v1.6.6 §2.3)
# Nominal tier: Capacity = 100, Refill = 40.0 tokens/s
# Bulk tier: Capacity = 100, Refill = 100.0 tokens/s (or throttled limit)
class TokenBucket:
    def __init__(self, capacity: float, refill_rate: float):
        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self.tokens = float(capacity)
        self.last_update = time.time()
        self.lock = asyncio.Lock()

    async def consume(self, amount: float = 1.0) -> bool:
        async with self.lock:
            now = time.time()
            elapsed = now - self.last_update
            self.last_update = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
            if self.tokens >= amount:
                self.tokens -= amount
                return True
            return False

    async def configure(self, refill_rate: float, capacity: Optional[float] = None, reset_tokens: bool = False):
        async with self.lock:
            now = time.time()
            elapsed = now - self.last_update
            self.last_update = now
            self.refill_rate = float(refill_rate)
            if capacity is not None:
                self.capacity = float(capacity)
            if reset_tokens:
                self.tokens = min(self.capacity, float(refill_rate))
            else:
                self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)

NOMINAL_BUCKET = TokenBucket(capacity=100.0, refill_rate=40.0)
BULK_BUCKET = TokenBucket(capacity=100.0, refill_rate=100.0)

http_client = httpx.AsyncClient(timeout=2.5, trust_env=False)  # TDS §2.3: Gateway→Order 2.5s

@app.on_event("shutdown")
async def shutdown():
    await http_client.aclose()

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "service": "gateway", "instance": INSTANCE_ID}

@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/admin/limiter")
async def toggle_limiter(enabled: bool):
    """TDS §2.3: Disables token bucket limiter during unthrottled arm of S4."""
    global LIMITER_ENABLED
    LIMITER_ENABLED = enabled
    return {"status": "limiter_toggled", "enabled": LIMITER_ENABLED}

@app.post("/admin/rate_limit")
async def set_rate_limit(request: Request, client: str, rps: float):
    """
    TDS §5.2 / §7.4: POST /admin/rate_limit?client=bulk_worker&rps=N
    Authenticated admin endpoint on non-public port. TTL = 900s (renewable while excess bulk load persists).
    """
    if not _check_admin_auth(request):
        gateway_ledger.append(
            action="GATEWAY_RATE_LIMIT_DENIED",
            details={"reason": "unauthorized", "client": client, "rps": str(rps)},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized admin rate_limit request")

    if client != "bulk_worker":
        gateway_ledger.append(
            action="GATEWAY_RATE_LIMIT_DENIED",
            details={"reason": "disallowed_client", "client": client, "rps": str(rps)},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only 'bulk_worker' client can be throttled")

    if not math.isfinite(rps) or rps < 0.0 or rps > MAX_THROTTLE_RPS:
        gateway_ledger.append(
            action="GATEWAY_RATE_LIMIT_DENIED",
            details={"reason": "invalid_rps", "client": client, "rps": str(rps)},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"rps must be finite and within [0.0, {MAX_THROTTLE_RPS}]",
        )

    now = time.time()
    THROTTLE_STATE["active"] = (rps > 0)
    THROTTLE_STATE["max_rps"] = float(rps)
    THROTTLE_STATE["expires_at"] = now + 900.0  # 900s TTL
    THROTTLE_RPS_LIMIT.set(rps)

    if rps > 0:
        await BULK_BUCKET.configure(refill_rate=float(rps), capacity=max(5.0, float(rps)), reset_tokens=True)
    else:
        # Reset to nominal bulk unthrottled capacity
        await BULK_BUCKET.configure(refill_rate=100.0, capacity=100.0, reset_tokens=False)

    gateway_ledger.append(
        action="GATEWAY_RATE_LIMIT",
        details={
            "client": client,
            "rps": float(rps),
            "ttl_sec": 900.0,
            "expires_at": THROTTLE_STATE["expires_at"],
            "active": THROTTLE_STATE["active"],
        },
    )

    return {
        "status": "rate_limit_set",
        "client": client,
        "rps": rps,
        "expires_at": THROTTLE_STATE["expires_at"],
        "ttl_sec": 900.0
    }


@app.get("/admin/audit")
async def get_admin_audit(request: Request):
    """Returns recent HMAC-chained gateway admin audit blocks."""
    if not _check_admin_auth(request):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized admin audit request")
    return {"events": gateway_ledger.blocks[-20:]}

@app.post("/order")
async def handle_order(request: Request):
    """
    Gateway Ingress Route:
    - Token Bucket Limiter for standard_user and bulk_worker (TDS §2.3)
    - Adaptive shedding when concurrency threshold is breached
    - Enforces rate limiting on throttled bulk_worker requests
    - Proxies down to Order Service
    """
    global CONCURRENT_REQUESTS
    start_time = time.time()
    
    # Internal client tagging from client-id or query (TDS §2.4)
    client_id = request.headers.get("X-Client-ID") or request.headers.get("X-Client-Type") or "standard_user"
    
    now = time.time()
    # Check if throttle expired
    if THROTTLE_STATE["active"] and now > THROTTLE_STATE["expires_at"]:
        THROTTLE_STATE["active"] = False
        THROTTLE_RPS_LIMIT.set(0.0)
        await BULK_BUCKET.configure(refill_rate=100.0, capacity=100.0)

    # Token Bucket Rate Limiting (TDS §2.3: disabled during unthrottled arm of S4)
    if LIMITER_ENABLED:
        bucket = BULK_BUCKET if client_id == "bulk_worker" else NOMINAL_BUCKET
        allowed = await bucket.consume(1.0)
        if not allowed:
            REQUEST_COUNT.labels(client_type=client_id, status="429_rate_limited").inc()
            return Response(status_code=status.HTTP_429_TOO_MANY_REQUESTS, content=f"Client '{client_id}' rate limited")

    # Adaptive Concurrency Check
    async with concurrency_lock:
        if CONCURRENT_REQUESTS >= WORKER_CONCURRENCY_LIMIT:
            # TDS §2.3: Shed all traffic when concurrency limit reached
            REQUEST_COUNT.labels(client_type=client_id, status="429_concurrency_shed").inc()
            return Response(status_code=status.HTTP_429_TOO_MANY_REQUESTS, content="Gateway concurrency shedding")
        CONCURRENT_REQUESTS += 1
        ACTIVE_WORKERS.set(CONCURRENT_REQUESTS)

    try:
        payload = await request.body()
        resp = await http_client.post(
            f"{ORDER_SERVICE_URL}/orders",
            content=payload,
            headers={"Content-Type": "application/json"}
        )
        duration = time.time() - start_time
        REQUEST_LATENCY.labels(endpoint="/order").observe(duration)
        REQUEST_COUNT.labels(client_type=client_id, status=str(resp.status_code)).inc()
        return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")
    except httpx.RequestError as e:
        REQUEST_COUNT.labels(client_type=client_id, status="503_upstream_error").inc()
        return Response(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=f"Upstream order service error: {str(e)}")
    finally:
        async with concurrency_lock:
            CONCURRENT_REQUESTS -= 1
            ACTIVE_WORKERS.set(CONCURRENT_REQUESTS)

if __name__ == "__main__":
    import uvicorn
    port = 8080 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
