"""
AhjinFlow Docker Socket Proxy & Cryptographic Security Sidecar (TDS v1.6.6 §7.3, S9-A §6.1)
Enforces:
- Strict allow-list: POST /containers/{name}/restart (stop timeout pinned to 4s)
- Fail-closed fast-path ticket enforcement by default (AHJIN_REQUIRE_FAST_PATH_TICKET=1)
- Independent Ed25519 + AHJINFLOW_RECOVERY_AUTH_V1: verification, target/action/policy/payload/state bindings
- Unix Epoch UTC clock security: <= 1.0s signer/proxy clock offset, wall-clock jump guard, trusted sync check
- Thread-safe atomic nonce consumption & replay rejection
- Rate-limiting: max 1 restart per container per 120s; global cap <= 3 restarts per 10 minutes
- Audit logging of authorized dispatch actions only (failed auth never mutates ledger)
"""

import asyncio
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import (
    AtomicNonceRegistry,
    ClockSecurityGuard,
    POLICY_VERSION_V1,
    verify_approval_signature,
    verify_s9a_ticket,
)

app = FastAPI(
    title="AhjinFlow Docker Socket Proxy",
    version="1.6.6",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_RESTART_PATH_RE = re.compile(r"^/containers/[^/]+/restart$")
_S9A_BINDING_KEYS = frozenset(
    {"action", "heuristic", "incident_id", "policy_version", "target_service", "feature_snapshot_hash"}
)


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


def _parse_instance_id(require_isolated: bool = False, min_instance_id: int = 5) -> int:
    raw = os.getenv("AHJIN_INSTANCE_ID")
    if require_isolated:
        if raw is None or not raw.strip():
            raise ValueError("AHJIN_INSTANCE_ID must be explicitly set when AHJIN_REQUIRE_ISOLATED_INSTANCE=1")
        try:
            inst = int(raw.strip())
        except ValueError as exc:
            raise ValueError(f"Malformed AHJIN_INSTANCE_ID={raw!r}") from exc
        if inst < min_instance_id or inst > 91:
            raise ValueError(
                f"AHJIN_INSTANCE_ID={inst} violates required isolated bounds [{min_instance_id}, 91]"
            )
        return inst
    if raw is None or not raw.strip():
        return 0
    return int(raw.strip())


def validate_proxy_isolation_config(
    *,
    instance_id: int,
    min_instance_id: int = 5,
    ports: Dict[str, int],
) -> Dict[str, str]:
    """Validates proxy target reset destinations are loopback-only, isolated, and never default S7 ports."""
    if isinstance(instance_id, bool) or not isinstance(instance_id, int) or instance_id < min_instance_id or instance_id > 91:
        raise ValueError(f"Invalid isolated proxy instance_id={instance_id} (require [{min_instance_id}, 91])")
    default_ports = {8080, 8081, 8082, 8083, 9000}
    expected_bases = {"order-service": 8081, "payment-service": 8082, "inventory-service": 8083}
    if set(ports.keys()) != set(expected_bases.keys()):
        raise ValueError(f"Unexpected SERVICE_PORTS keys: {sorted(ports.keys())}")
    dest_urls: Dict[str, str] = {}
    for svc, base in expected_bases.items():
        port = ports[svc]
        if port in default_ports or port != base + 10 * instance_id:
            raise ValueError(f"Non-isolated port {port} for {svc} (expected {base + 10 * instance_id})")
        dest_urls[svc] = f"http://127.0.0.1:{port}/admin/reset"
    return dest_urls


_REQUIRE_ISOLATED = os.getenv("AHJIN_REQUIRE_ISOLATED_INSTANCE", "0").strip().lower() in ("1", "true", "yes")
_MIN_ISOLATED_ID = int(os.getenv("AHJIN_MIN_INSTANCE_ID", "5"))
INSTANCE_ID = _parse_instance_id(require_isolated=_REQUIRE_ISOLATED, min_instance_id=_MIN_ISOLATED_ID)
BASE_PORT_OFFSET = 10 * INSTANCE_ID


def resolve_proxy_max_restarts() -> int:
    """
    Resolves and strictly validates AHJIN_PROXY_MAX_RESTARTS:
      - Stage D / isolated mode: default 2, allowed [1, 2]
      - Non-Stage-D (S6 legacy): default 3, allowed [1, 3]
      - Invalid, empty, negative, 0, or excessive values fail closed with ValueError.
    """
    stage_d_or_isolated = (
        _REQUIRE_ISOLATED
        or os.getenv("AHJIN_STAGE_D_MODE", "0").strip().lower() in ("1", "true", "yes")
    )
    ceiling = 2 if stage_d_or_isolated else 3
    raw = os.getenv("AHJIN_PROXY_MAX_RESTARTS")
    if raw is None:
        return ceiling
    stripped = raw.strip()
    if not stripped:
        raise ValueError("Empty AHJIN_PROXY_MAX_RESTARTS is invalid")
    try:
        val = int(stripped)
    except ValueError as exc:
        raise ValueError(f"Malformed AHJIN_PROXY_MAX_RESTARTS={raw!r}") from exc
    if val < 1 or val > ceiling:
        raise ValueError(
            f"Invalid AHJIN_PROXY_MAX_RESTARTS={val}; must be in [1, {ceiling}]"
        )
    return val


PROXY_MAX_RESTARTS = resolve_proxy_max_restarts()

# Initialize HMAC Ledger with pre-shared key
LEDGER_KEY = os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode()
ledger = AuditLedger(key=LEDGER_KEY)

# Thread-safe synchronization state (prevents concurrent async/multi-thread nonce TOCTOU races)
container_last_restart: Dict[str, float] = {}
global_restart_history: list = []  # UTC timestamps of restarts in last 600s
consumed_nonces: set = set()
_state_lock = threading.Lock()
nonce_registry = AtomicNonceRegistry(backing_set=consumed_nonces, lock=_state_lock)
clock_guard = ClockSecurityGuard()

# Service Port Mapping (for native process restart/reset fallback)
# TDS §7.4: Only order/payment/inventory are restartable. Gateway excluded.
SERVICE_PORTS = {
    "order-service": 8081 + BASE_PORT_OFFSET,
    "payment-service": 8082 + BASE_PORT_OFFSET,
    "inventory-service": 8083 + BASE_PORT_OFFSET,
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


def configure_proxy_clock(
    *,
    utc_now_fn: Callable[[], float] = time.time,
    mono_now_fn: Callable[[], float] = time.monotonic,
    clock_sync_trusted_fn: Optional[Callable[[], bool]] = None,
) -> None:
    """Configures proxy Unix Epoch UTC & monotonic jump guards (primarily for deterministic clock tests)."""
    clock_guard.utc_now_fn = utc_now_fn
    clock_guard.mono_now_fn = mono_now_fn
    clock_guard.clock_sync_trusted_fn = clock_sync_trusted_fn
    clock_guard.reset_anchor()


@app.on_event("shutdown")
async def shutdown_respawned():
    for proc in _respawned_procs:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
    _respawned_procs.clear()


class RestartRequest(BaseModel):
    ticket: Optional[Dict[str, Any]] = None
    fast_path_heuristic: Optional[str] = None
    fsm_state_snapshot: Optional[Dict[str, Any]] = None
    signer_utc: Optional[float] = None


def _is_fast_path_ticket_required() -> bool:
    """Fail-closed default: AHJIN_REQUIRE_FAST_PATH_TICKET=1 unless explicitly opted out with '0'."""
    return os.getenv("AHJIN_REQUIRE_FAST_PATH_TICKET", "1").strip() != "0"


def _is_kill_switch_active() -> bool:
    """Independent proxy-side kill switch checked via env flag or sentinel file."""
    if os.getenv("AHJIN_STAGE_D_KILL", "0").strip().lower() in ("1", "true", "yes"):
        return True
    sentinel = os.getenv("AHJIN_KILL_SWITCH_FILE", "").strip()
    if sentinel and Path(sentinel).exists():
        return True
    return False


@app.get("/healthz")
async def healthz():
    return {
        "status": "ok",
        "proxy": "active",
        "instance": INSTANCE_ID,
        "pid": os.getpid(),
        "service_ports": dict(SERVICE_PORTS),
        "max_restarts": resolve_proxy_max_restarts(),
        "kill_switch_active": _is_kill_switch_active(),
        "execution_mode": "windows_native_subprocess" if os.name == "nt" else "posix_process",
    }


@app.get("/events")
async def get_events():
    """TDS §7.3: Lifecycle events stream filtered server-side."""
    with _state_lock:
        return {"events": ledger.blocks[-10:]}


@app.post("/containers/{name}/restart")
async def restart_container(name: str, req: RestartRequest, request: Request):
    """
    Enforces allow-list, independent Ed25519 + S9-A bindings + UTC clock security,
    atomic nonce consumption, rate limits, and dispatches container restart.
    Failed authorizations return immediately before nonce consumption, rate limits, or ledger writes.
    """
    signer_utc_val = req.signer_utc
    if signer_utc_val is None:
        hdr_utc = request.headers.get("X-Ahjin-Signer-UTC")
        if hdr_utc is not None:
            try:
                signer_utc_val = float(hdr_utc)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid X-Ahjin-Signer-UTC header",
                )

    # Atomic synchronous critical section: zero await points between kill switch, allow-list,
    # verification, nonce check, rate-limiting, nonce commit, and pre-dispatch AuditLedger append.
    with _state_lock:
        if _is_kill_switch_active():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Kill switch active: recovery halted",
            )

        # 1. Container allow-list check
        if name not in SERVICE_PORTS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Container '{name}' not in allow-list (order/payment/inventory only)",
            )

        # 2. Clock health check (trust & runtime wall-clock jump guard)
        sync_ok, now_utc, sync_reason = clock_guard.check_clock_health()
        if not sync_ok:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=sync_reason,
            )

        # 3. Ticket presence, Ed25519 signature, domain prefix, binding & non-consumed nonce checks
        nonce: Optional[str] = None
        auth_type: str = ""
        if req.ticket is not None:
            auth_data = req.ticket.get("auth_data")
            if not isinstance(auth_data, dict):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid approval ticket format",
                )

            operator_id = auth_data.get("operator_id")
            is_s9a = (
                operator_id == "system:fast_path_policy_v1"
                or req.fast_path_heuristic is not None
                or req.fsm_state_snapshot is not None
                or signer_utc_val is not None
                or any(k in auth_data for k in _S9A_BINDING_KEYS)
            )

            if is_s9a:
                res = verify_s9a_ticket(
                    req.ticket,
                    expected_target=name,
                    expected_action="RESTART_CONTAINER",
                    expected_policy_version=POLICY_VERSION_V1,
                    request_heuristic=req.fast_path_heuristic,
                    fsm_state_snapshot=req.fsm_state_snapshot,
                    signer_utc=signer_utc_val,
                    clock_guard=clock_guard,
                )
                if not res.valid:
                    raise HTTPException(status_code=res.status_code, detail=res.reason)
                nonce = res.nonce
                auth_type = res.auth_type
            else:
                nonce = auth_data.get("nonce")
                if not nonce or not isinstance(nonce, str):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Replay detected or missing nonce",
                    )
                try:
                    pub_bytes = bytes.fromhex(req.ticket["public_key_hex"])
                except (KeyError, TypeError, ValueError):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid approval ticket format",
                    )
                if not verify_approval_signature(req.ticket, pub_bytes):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid approval signature or expired ticket",
                    )
                auth_type = f"SLOW_PATH_APPROVED:{operator_id}"

            # Replay check precedes rate-limits so replayed tickets never bypass 400
            if not nonce or nonce in consumed_nonces:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Replay detected or missing nonce",
                )

        elif req.fast_path_heuristic:
            if _is_fast_path_ticket_required():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Signed fast-path policy ticket required",
                )
            allowed_heuristics = ALLOWED_FAST_PATH_HEURISTICS.get(name, set())
            if req.fast_path_heuristic not in allowed_heuristics:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Fast-path heuristic '{req.fast_path_heuristic}' not allowed for '{name}'",
                )
            auth_type = f"FAST_PATH:{req.fast_path_heuristic}"
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing recovery authorization ticket or heuristic",
            )

        # 4. Rate-limiting check: max 1 restart per container per 120s
        last_t = container_last_restart.get(name, 0.0)
        if now_utc - last_t < 120.0:
            remaining = 120.0 - (now_utc - last_t)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Container '{name}' rate-limited. Must wait {remaining:.1f}s",
            )

        # 5. Global restart cap: <= max_restarts per 10 minutes (600s)
        try:
            max_restarts = resolve_proxy_max_restarts()
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Invalid proxy restart cap config: {exc}",
            )
        cutoff = now_utc - 600.0
        while global_restart_history and global_restart_history[0] < cutoff:
            global_restart_history.pop(0)

        if len(global_restart_history) >= max_restarts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Global restart cap exceeded (max {max_restarts} restarts per 10 minutes)",
            )

        # 6. Atomic commit (single mutex hold -> zero TOCTOU race) + Pre-dispatch Audit Ledger append
        if req.ticket is not None and nonce:
            if nonce in consumed_nonces:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Replay detected or missing nonce",
                )
            consumed_nonces.add(nonce)

        container_last_restart[name] = now_utc
        global_restart_history.append(now_utc)
        ledger.append(
            action="CONTAINER_RESTART_DISPATCH",
            details={
                "container": name,
                "auth_type": auth_type,
                "stop_timeout_sec": 4,
                "nonce": nonce if req.ticket else None,
                "timestamp": now_utc,
            },
        )

    # 7. Dispatch Restart / Reset (with kill-switch re-check + native respawn fallback on dead process)
    if _is_kill_switch_active():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kill switch active before reset dispatch",
        )
    if _REQUIRE_ISOLATED:
        validate_proxy_isolation_config(
            instance_id=INSTANCE_ID,
            min_instance_id=_MIN_ISOLATED_ID,
            ports=SERVICE_PORTS,
        )
    port = SERVICE_PORTS[name]
    reset_url = f"http://127.0.0.1:{port}/admin/reset"
    success = False
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post(reset_url)
            success = resp.status_code == 200
    except httpx.ConnectError:
        if os.getenv("AHJIN_PROXY_RESPAWN", "1") != "0":
            supervisor_url = os.getenv("AHJIN_SUPERVISOR_URL", "").strip()
            if supervisor_url:
                try:
                    async with httpx.AsyncClient(timeout=8.0) as client:
                        s_resp = await client.post(f"{supervisor_url.rstrip('/')}/respawn/{name}")
                        success = s_resp.status_code == 200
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
                            if _is_kill_switch_active():
                                proc.terminate()
                                try:
                                    proc.wait(timeout=2)
                                except subprocess.TimeoutExpired:
                                    proc.kill()
                                raise HTTPException(
                                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                    detail="Kill switch active during respawn poll",
                                )
                            try:
                                h_resp = await client.get(health_url)
                                if h_resp.status_code == 200:
                                    success = True
                                    break
                            except Exception:
                                pass
                            await asyncio.sleep(0.2)
    except HTTPException:
        raise
    except Exception:
        success = False

    # 8. Post-dispatch Audit Ledger append (protected by _state_lock)
    with _state_lock:
        ledger.append(
            action="CONTAINER_RESTART",
            details={
                "container": name,
                "auth_type": auth_type,
                "stop_timeout_sec": 4,
                "success": success,
                "timestamp": now_utc,
            },
        )

    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to reset container '{name}'",
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)


if __name__ == "__main__":
    import uvicorn

    if _REQUIRE_ISOLATED:
        validate_proxy_isolation_config(
            instance_id=INSTANCE_ID,
            min_instance_id=_MIN_ISOLATED_ID,
            ports=SERVICE_PORTS,
        )
    port = 9000 + BASE_PORT_OFFSET
    uvicorn.run(app, host="127.0.0.1" if _REQUIRE_ISOLATED else "0.0.0.0", port=port, log_level="warning")
