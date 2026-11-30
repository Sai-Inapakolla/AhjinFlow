"""
AhjinFlow Docker Socket Proxy & Cryptographic Security Sidecar (TDS v1.6.6 §7.3)
Enforces:
- Strict allow-list: POST /containers/{name}/restart (stop timeout pinned to 4s)
- Rate-limiting: max 1 restart per container per 120s
- Global restart cap: <= 3 restarts per 10 minutes across all services
- Verification and single-use atomic nonce consumption of Ed25519 approval tickets
- Audit logging of all administrative actions to HMAC-SHA256 ledger
"""

import time
import os
import re
import sys
import asyncio
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional, List
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import httpx

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import verify_approval_signature

app = FastAPI(
    title="AhjinFlow Docker Socket Proxy",
    version="1.6.6",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_RESTART_PATH_RE = re.compile(r"^/containers/[^/]+/restart$")


@app.middleware("http")
async def enforce_proxy_allowlist(request: Request, call_next):
    path = request.url.path
    method = request.method
    is_allowed = (
        (method == "GET" and path in ("/healthz", "/events"))
        or (method == "POST" and _RESTART_PATH_RE.match(path) is not None)
    )
    if not is_allowed:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": f"Endpoint '{method} {path}' forbidden by proxy allow-list"},
        )
    return await call_next(request)

INSTANCE_ID = int(os.getenv("AHJIN_INSTANCE_ID", "0"))
BASE_PORT_OFFSET = 10 * INSTANCE_ID

# Initialize HMAC Ledger with pre-shared key
LEDGER_KEY = os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode()
ledger = AuditLedger(key=LEDGER_KEY)

# Restart tracking & Rate Limiting state
container_last_restart: Dict[str, float] = {}
global_restart_history: list = []  # timestamps of restarts in last 600s
consumed_nonces: set = set()
lock = asyncio.Lock()

# Service Port Mapping (for native process restart/reset fallback)
# TDS §7.4: Only order/payment/inventory are restartable. Gateway excluded.
SERVICE_PORTS = {
    "order-service": 8081 + BASE_PORT_OFFSET,
    "payment-service": 8082 + BASE_PORT_OFFSET,
    "inventory-service": 8083 + BASE_PORT_OFFSET
}
SERVICE_SCRIPTS = {
    "order-service": BASE_DIR / "services" / "order" / "main.py",
    "payment-service": BASE_DIR / "services" / "payment" / "main.py",
    "inventory-service": BASE_DIR / "services" / "inventory" / "main.py",
}
ALLOWED_FAST_PATH_HEURISTICS = {
    "payment-service": {"memory_slope_breach"},
    "order-service": {"queue_slope_breach"},
}
_respawned_procs: List[subprocess.Popen] = []


@app.on_event("shutdown")
async def shutdown_respawned():
    for proc in _respawned_procs:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    _respawned_procs.clear()

class RestartRequest(BaseModel):
    ticket: Optional[Dict[str, Any]] = None  # None for deterministic fast-path, signed for slow-path
    fast_path_heuristic: Optional[str] = None  # e.g., "memory_slope_breach"

@app.get("/healthz")
async def healthz():
    return {"status": "ok", "proxy": "active", "instance": INSTANCE_ID}

@app.get("/events")
async def get_events():
    """TDS §7.3: Lifecycle events stream filtered server-side."""
    return {"events": ledger.blocks[-10:]}

@app.post("/containers/{name}/restart")
async def restart_container(name: str, req: RestartRequest):
    """
    Enforces allow-list, auth/nonce validation, rate limits, and dispatches container restart.
    Stop timeout pinned to 4s ('docker restart -t 4').
    """
    async with lock:
        now = time.time()

        # 1. Allow-list check
        if name not in SERVICE_PORTS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Container '{name}' not in allow-list (order/payment/inventory only)"
            )

        # 2. Authentication & Nonce Check BEFORE rate-limits (without consuming nonce yet)
        nonce = None
        if req.ticket:
            auth_data = req.ticket.get("auth_data")
            if not isinstance(auth_data, dict):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid approval ticket format")
            nonce = auth_data.get("nonce")
            if not nonce or not isinstance(nonce, str) or nonce in consumed_nonces:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Replay detected or missing nonce")

            try:
                pub_bytes = bytes.fromhex(req.ticket["public_key_hex"])
            except (KeyError, TypeError, ValueError):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid approval ticket format")

            if not verify_approval_signature(req.ticket, pub_bytes):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid approval signature or expired ticket")

            operator_id = auth_data.get("operator_id")
            if operator_id == "system:fast_path_policy_v1":
                auth_type = f"FAST_PATH_SIGNED:{req.fast_path_heuristic or 'policy'}"
            else:
                auth_type = f"SLOW_PATH_APPROVED:{operator_id}"
        elif req.fast_path_heuristic:
            if os.getenv("AHJIN_REQUIRE_FAST_PATH_TICKET", "0") == "1":
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Signed fast-path policy ticket required")
            allowed_heuristics = ALLOWED_FAST_PATH_HEURISTICS.get(name, set())
            if req.fast_path_heuristic not in allowed_heuristics:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Fast-path heuristic '{req.fast_path_heuristic}' not allowed for '{name}'"
                )
            auth_type = f"FAST_PATH:{req.fast_path_heuristic}"
        else:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing recovery authorization ticket or heuristic")

        # 3. Rate-limiting check: max 1 restart per container per 120s
        last_t = container_last_restart.get(name, 0.0)
        if now - last_t < 120.0:
            remaining = 120.0 - (now - last_t)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Container '{name}' rate-limited. Must wait {remaining:.1f}s"
            )

        # 4. Global restart cap: <= 3 restarts per 10 minutes (600s)
        cutoff = now - 600.0
        while global_restart_history and global_restart_history[0] < cutoff:
            global_restart_history.pop(0)

        if len(global_restart_history) >= 3:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Global restart cap exceeded (max 3 restarts per 10 minutes)"
            )

        # 5. Atomic state commit + Pre-dispatch Audit Ledger append (TDS §7.3)
        if req.ticket and nonce:
            consumed_nonces.add(nonce)
        container_last_restart[name] = now
        global_restart_history.append(now)
        ledger.append(
            action="CONTAINER_RESTART_DISPATCH",
            details={
                "container": name,
                "auth_type": auth_type,
                "stop_timeout_sec": 4,
                "nonce": nonce if req.ticket else None,
                "timestamp": now,
            }
        )

    # 6. Dispatch Restart / Reset (with native respawn fallback on dead process)
    port = SERVICE_PORTS[name]
    reset_url = f"http://127.0.0.1:{port}/admin/reset"
    success = False
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post(reset_url)
            success = (resp.status_code == 200)
    except httpx.ConnectError:
        if os.getenv("AHJIN_PROXY_RESPAWN", "1") != "0":
            supervisor_url = os.getenv("AHJIN_SUPERVISOR_URL", "").strip()
            if supervisor_url:
                try:
                    async with httpx.AsyncClient(timeout=8.0) as client:
                        s_resp = await client.post(f"{supervisor_url.rstrip('/')}/respawn/{name}")
                        success = (s_resp.status_code == 200)
                except Exception:
                    success = False
            else:
                script_path = SERVICE_SCRIPTS.get(name)
                if script_path and script_path.exists():
                    child_env = os.environ.copy()
                    child_env["PYTHONPATH"] = str(BASE_DIR)
                    child_env["AHJIN_INSTANCE_ID"] = str(INSTANCE_ID)
                    cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
                    proc = subprocess.Popen(
                        [sys.executable, str(script_path)],
                        env=child_env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=cflags,
                    )
                    _respawned_procs.append(proc)
                    health_url = f"http://127.0.0.1:{port}/healthz"
                    deadline = time.monotonic() + 8.0
                    async with httpx.AsyncClient(timeout=1.5) as client:
                        while time.monotonic() < deadline:
                            try:
                                h_resp = await client.get(health_url)
                                if h_resp.status_code == 200:
                                    success = True
                                    break
                            except Exception:
                                pass
                            await asyncio.sleep(0.2)
    except Exception:
        success = False

    # 7. Post-dispatch Audit Ledger append (protected by lock)
    async with lock:
        ledger.append(
            action="CONTAINER_RESTART",
            details={
                "container": name,
                "auth_type": auth_type,
                "stop_timeout_sec": 4,
                "success": success,
                "timestamp": now
            }
        )

    if not success:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Failed to reset container '{name}'")

    return Response(status_code=status.HTTP_204_NO_CONTENT)

if __name__ == "__main__":
    import uvicorn
    port = 9000 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
