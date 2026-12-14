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
import json
import asyncio
import contextlib
import contextvars
import threading
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Optional, Tuple
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
import httpx
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import (
    AtomicNonceRegistry,
    ClockSecurityGuard,
    POLICY_VERSION_V1,
    verify_s9a_ticket,
)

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
_throttle_lock = threading.Lock()
_throttle_consumed_nonces: set = set()
_throttle_nonces = AtomicNonceRegistry(backing_set=_throttle_consumed_nonces, lock=_throttle_lock)
_throttle_clock_guard = ClockSecurityGuard()
_THROTTLE_SUCCESS_COUNT = 0
_THROTTLE_IN_FLIGHT = 0
_BUCKET_OP_TIMEOUT_SEC = 2.0
_THROTTLE_AUDIT_COUNTERS: Dict[str, int] = {
    "attempted": 0,
    "dispatched": 0,
    "successful": 0,
    "failed": 0,
    "rejected": 0,
}
_THROTTLE_ATTEMPT_LOG: list = []


def _record_attempt_entry(entry: Dict[str, Any]) -> None:
    """Appends an attempt lifecycle entry inside `_throttle_lock` (bounded to 200 entries)."""
    _THROTTLE_ATTEMPT_LOG.append(entry)
    if len(_THROTTLE_ATTEMPT_LOG) > 200:
        del _THROTTLE_ATTEMPT_LOG[:-200]


def _is_kill_switch_active() -> bool:
    """Equivalent gateway-side kill switch checked via env flag or sentinel file."""
    if os.getenv("AHJIN_STAGE_D_KILL", "0").strip().lower() in ("1", "true", "yes"):
        return True
    sentinel = os.getenv("AHJIN_KILL_SWITCH_FILE", "").strip()
    if sentinel and Path(sentinel).exists():
        return True
    return False


def _is_stage_d_mode() -> bool:
    return (
        os.getenv("AHJIN_STAGE_D_MODE", "0").strip().lower() in ("1", "true", "yes")
        or os.getenv("AHJIN_REQUIRE_ISOLATED_INSTANCE", "0").strip().lower() in ("1", "true", "yes")
        or os.getenv("AHJIN_REQUIRE_SIGNED_THROTTLE", "0").strip().lower() in ("1", "true", "yes")
    )


def _resolve_gateway_max_throttles() -> Optional[int]:
    """
    Resolves and strictly validates AHJIN_GATEWAY_MAX_THROTTLES:
      - Stage D mode: immutable ceiling of 1 (default 1; explicit values != 1, empty, or malformed raise ValueError).
      - Outside Stage D (legacy): unset returns None (unlimited); explicit values must be in [1, 5];
        empty, malformed, or out-of-range values raise ValueError.
    """
    stage_d = _is_stage_d_mode()
    ceiling = 1 if stage_d else 5
    raw = os.getenv("AHJIN_GATEWAY_MAX_THROTTLES")
    if raw is None:
        return 1 if stage_d else None
    stripped = raw.strip()
    if not stripped:
        raise ValueError("Empty AHJIN_GATEWAY_MAX_THROTTLES is invalid")
    try:
        val = int(stripped)
    except ValueError as exc:
        raise ValueError(f"Malformed AHJIN_GATEWAY_MAX_THROTTLES={raw!r}") from exc
    if val < 1 or val > ceiling:
        mode_note = " in Stage D mode" if stage_d else ""
        raise ValueError(
            f"Invalid AHJIN_GATEWAY_MAX_THROTTLES={val} (must be in [1, {ceiling}]{mode_note})"
        )
    return val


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
        self.version: int = 0
        self.config_version: int = 0
        self.lock = asyncio.Lock()
        self._tx_lock = asyncio.Lock()
        self._active_tx_var: contextvars.ContextVar[Optional[Tuple[int, Optional[asyncio.Task[Any]], int]]] = (
            contextvars.ContextVar(f"ahjin_bucket_tx_{id(self)}", default=None)
        )

    @staticmethod
    def _tx_owner_token(bucket_id: int) -> Tuple[int, Optional[asyncio.Task[Any]], int]:
        try:
            task = asyncio.current_task()
        except RuntimeError:
            task = None
        return (bucket_id, task, threading.get_ident())

    @contextlib.asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        """
        Serializes bucket transactions relative to consume(), expiry, and concurrent configure().
        Includes `asyncio.current_task()` in ownership so child tasks spawned from inside a
        parent transaction cannot mistake inherited ContextVars for re-entrant lock ownership.
        """
        owner_key = self._tx_owner_token(id(self))
        current = self._active_tx_var.get()
        if current is not None and current[0] == id(self) and current[1] is owner_key[1] and current[2] == owner_key[2]:
            yield
            return
        async with self._tx_lock:
            token = self._active_tx_var.set(owner_key)
            try:
                yield
            finally:
                self._active_tx_var.reset(token)

    async def consume(self, amount: float = 1.0) -> bool:
        async with self.transaction():
            async with self.lock:
                now = time.time()
                elapsed = now - self.last_update
                self.last_update = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
                self.version += 1
                if self.tokens >= amount:
                    self.tokens -= amount
                    return True
                return False

    async def configure(self, refill_rate: float, capacity: Optional[float] = None, reset_tokens: bool = False):
        async with self.transaction():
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
                self.version += 1
                self.config_version += 1

    async def snapshot(self) -> Dict[str, Any]:
        async with self.lock:
            return {
                "capacity": self.capacity,
                "refill_rate": self.refill_rate,
                "tokens": self.tokens,
                "last_update": self.last_update,
                "version": self.version,
                "config_version": self.config_version,
            }

    async def compare_and_restore(
        self,
        snap: Dict[str, Any],
        *,
        expected_version: Optional[int] = None,
        expected_config_version: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """Restores `snap` only if bucket version matches expectations (prevents clobbering newer state)."""
        async with self.lock:
            if expected_version is not None and self.version != expected_version:
                return (False, f"version_conflict:current={self.version},expected={expected_version}")
            if expected_config_version is not None and self.config_version != expected_config_version:
                return (
                    False,
                    f"config_version_conflict:current={self.config_version},expected={expected_config_version}",
                )
            self.capacity = float(snap["capacity"])
            self.refill_rate = float(snap["refill_rate"])
            self.tokens = float(snap["tokens"])
            self.last_update = float(snap["last_update"])
            self.version += 1
            self.config_version += 1
            return (True, "restored")

    async def restore(self, snap: Dict[str, Any]) -> None:
        ok, reason = await self.compare_and_restore(snap)
        if not ok:
            raise RuntimeError(reason)

NOMINAL_BUCKET = TokenBucket(capacity=100.0, refill_rate=40.0)
BULK_BUCKET = TokenBucket(capacity=100.0, refill_rate=100.0)

http_client = httpx.AsyncClient(timeout=2.5, trust_env=False)  # TDS §2.3: Gateway→Order 2.5s

@app.on_event("shutdown")
async def shutdown():
    await http_client.aclose()

@app.get("/healthz")
async def healthz():
    try:
        max_thr = _resolve_gateway_max_throttles()
        max_thr_err = None
    except ValueError as exc:
        max_thr = None
        max_thr_err = str(exc)
    return {
        "status": "ok" if max_thr_err is None else "misconfigured",
        "service": "gateway",
        "instance": INSTANCE_ID,
        "kill_switch_active": _is_kill_switch_active(),
        "stage_d_mode": _is_stage_d_mode(),
        "max_throttles": max_thr,
        "max_throttles_error": max_thr_err,
    }

@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/admin/limiter")
async def toggle_limiter(request: Request, enabled: bool):
    """TDS §2.3: Disables token bucket limiter during unthrottled arm of S4; blocked in Stage D mode."""
    global LIMITER_ENABLED
    if _is_kill_switch_active():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kill switch active: limiter mutation halted",
        )
    if _is_stage_d_mode():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="/admin/limiter is disabled in Stage D mode",
        )
    if not _check_admin_auth(request):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized admin limiter request")
    LIMITER_ENABLED = enabled
    return {"status": "limiter_toggled", "enabled": LIMITER_ENABLED}

@app.post("/admin/rate_limit")
async def set_rate_limit(request: Request, client: str, rps: float):
    """
    TDS §5.2 / §7.4: POST /admin/rate_limit?client=bulk_worker&rps=N
    Transactionally enforces kill switch (HTTP 503), admin auth, Stage D signed Ed25519 ticket,
    atomic nonce + action cap BEFORE bucket dispatch, never holds `_throttle_lock` across `await`,
    and commits `THROTTLE_STATE` / `THROTTLE_RPS_LIMIT` / `_THROTTLE_SUCCESS_COUNT` / `GATEWAY_RATE_LIMIT`
    ONLY after `BULK_BUCKET.configure()` succeeds and kill switch remains inactive.
    """
    global _THROTTLE_SUCCESS_COUNT, _THROTTLE_IN_FLIGHT

    def _reject(status_code: int, detail: str, *, nonce_val: Optional[str] = None) -> HTTPException:
        with _throttle_lock:
            _THROTTLE_AUDIT_COUNTERS["attempted"] += 1
            _THROTTLE_AUDIT_COUNTERS["rejected"] += 1
            _record_attempt_entry(
                {
                    "stage": "attempted",
                    "outcome": "rejected",
                    "status_code": status_code,
                    "client": client,
                    "rps": float(rps) if math.isfinite(rps) else None,
                    "reason": detail,
                    "nonce": nonce_val,
                    "ts": time.time(),
                }
            )
        return HTTPException(status_code=status_code, detail=detail)

    if _is_kill_switch_active():
        raise _reject(status.HTTP_503_SERVICE_UNAVAILABLE, "Kill switch active: rate_limit mutation halted")

    if not _check_admin_auth(request):
        raise _reject(status.HTTP_401_UNAUTHORIZED, "Unauthorized admin rate_limit request")

    if client != "bulk_worker":
        raise _reject(status.HTTP_403_FORBIDDEN, "Only 'bulk_worker' client can be throttled")

    if not math.isfinite(rps) or rps < 0.0 or rps > MAX_THROTTLE_RPS:
        raise _reject(
            status.HTTP_400_BAD_REQUEST,
            f"rps must be finite and within [0.0, {MAX_THROTTLE_RPS}]",
        )

    # Extract optional signed Ed25519 S9-A throttle ticket BEFORE acquiring _throttle_lock
    ticket_obj: Optional[Dict[str, Any]] = None
    hdr_ticket = request.headers.get("X-Ahjin-Recovery-Ticket")
    if hdr_ticket:
        try:
            ticket_obj = json.loads(hdr_ticket)
        except Exception:
            raise _reject(status.HTTP_401_UNAUTHORIZED, "Malformed X-Ahjin-Recovery-Ticket header")
    else:
        raw_body = await request.body()
        if raw_body and raw_body.strip():
            try:
                body_json = json.loads(raw_body)
                if isinstance(body_json, dict) and "ticket" in body_json:
                    ticket_obj = body_json["ticket"]
            except Exception:
                raise _reject(status.HTTP_401_UNAUTHORIZED, "Malformed throttle request body")

    stage_d_auth_required = _is_stage_d_mode()
    if stage_d_auth_required or ticket_obj is not None:
        if ticket_obj is None:
            raise _reject(status.HTTP_401_UNAUTHORIZED, "Signed THROTTLE_ENDPOINT ticket required")
        signer_utc_hdr = request.headers.get("X-Ahjin-Signer-UTC")
        signer_utc_val = None
        if signer_utc_hdr is not None:
            try:
                signer_utc_val = float(signer_utc_hdr)
            except ValueError:
                raise _reject(status.HTTP_401_UNAUTHORIZED, "Invalid X-Ahjin-Signer-UTC header")

        ver = verify_s9a_ticket(
            ticket_obj,
            expected_target="gateway",
            expected_action="THROTTLE_ENDPOINT",
            expected_policy_version=POLICY_VERSION_V1,
            request_heuristic="bulk_ingress_surge",
            signer_utc=signer_utc_val,
            clock_guard=_throttle_clock_guard,
        )
        if not ver.valid or not ver.nonce:
            raise _reject(ver.status_code, ver.reason)

    try:
        max_throttles = _resolve_gateway_max_throttles()
    except ValueError as exc:
        raise _reject(status.HTTP_500_INTERNAL_SERVER_ERROR, str(exc))

    ticket_nonce = ticket_obj["auth_data"]["nonce"] if ticket_obj is not None else None

    # Phase 2 (non-reentrant _throttle_lock, ZERO nested lock calls, ZERO awaits):
    # Determine rejection reason inside lock, release lock, then call _reject().
    reject_info: Optional[Tuple[int, str]] = None
    with _throttle_lock:
        if _is_kill_switch_active():
            reject_info = (
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Kill switch active immediately prior to throttle dispatch",
            )
        elif ticket_nonce is not None and ticket_nonce in _throttle_consumed_nonces:
            reject_info = (status.HTTP_400_BAD_REQUEST, "Replay detected on throttle ticket")
        elif max_throttles is not None and (_THROTTLE_SUCCESS_COUNT + _THROTTLE_IN_FLIGHT) >= max_throttles:
            reject_info = (
                status.HTTP_429_TOO_MANY_REQUESTS,
                f"Gateway throttle cap exceeded (max {max_throttles})",
            )
        else:
            if ticket_nonce is not None:
                _throttle_consumed_nonces.add(ticket_nonce)
            _THROTTLE_IN_FLIGHT += 1
            _THROTTLE_AUDIT_COUNTERS["attempted"] += 1
            _THROTTLE_AUDIT_COUNTERS["dispatched"] += 1
            _record_attempt_entry(
                {
                    "stage": "dispatched",
                    "outcome": "dispatched",
                    "status_code": None,
                    "client": client,
                    "rps": float(rps),
                    "nonce": ticket_nonce,
                    "ts": time.time(),
                }
            )
            gateway_ledger.append(
                action="GATEWAY_RATE_LIMIT_DISPATCH",
                details={
                    "status": "dispatched",
                    "client": client,
                    "rps": float(rps),
                    "nonce": ticket_nonce,
                },
            )

    if reject_info is not None:
        raise _reject(reject_info[0], reject_info[1], nonce_val=ticket_nonce)

    # Phase 3 (atomic BULK_BUCKET.transaction() outside _throttle_lock):
    # Serializes snapshot -> configure -> kill-switch check -> CAS rollback against consume() & expiry.
    fail_status: Optional[int] = None
    fail_reason: Optional[str] = None
    rollback_ok = False
    rollback_err: Optional[str] = None
    committed_expires_at: Optional[float] = None

    async def _execute_bucket_tx() -> None:
        nonlocal fail_status, fail_reason, rollback_ok, rollback_err, committed_expires_at
        global _THROTTLE_SUCCESS_COUNT, _THROTTLE_IN_FLIGHT
        async with BULK_BUCKET.transaction():
            bucket_snap: Optional[Dict[str, Any]] = None
            try:
                bucket_snap = await BULK_BUCKET.snapshot()
                if rps > 0:
                    await BULK_BUCKET.configure(refill_rate=float(rps), capacity=max(5.0, float(rps)), reset_tokens=True)
                else:
                    await BULK_BUCKET.configure(refill_rate=100.0, capacity=100.0, reset_tokens=False)
                if _is_kill_switch_active():
                    fail_status = status.HTTP_503_SERVICE_UNAVAILABLE
                    fail_reason = "Kill switch active during throttle bucket configuration; state rolled back"
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                fail_status = status.HTTP_500_INTERNAL_SERVER_ERROR
                fail_reason = f"Bucket configuration failed: {exc}"

            if fail_reason is None:
                # Synchronous commit under _throttle_lock (no awaits inside lock)
                with _throttle_lock:
                    if _is_kill_switch_active():
                        fail_status = status.HTTP_503_SERVICE_UNAVAILABLE
                        fail_reason = "Kill switch active immediately prior to throttle commit; state rolled back"
                    else:
                        now = time.time()
                        THROTTLE_STATE["active"] = (rps > 0)
                        THROTTLE_STATE["max_rps"] = float(rps)
                        THROTTLE_STATE["expires_at"] = now + 900.0  # 900s TTL
                        THROTTLE_RPS_LIMIT.set(rps)
                        _THROTTLE_SUCCESS_COUNT += 1
                        _THROTTLE_IN_FLIGHT = max(0, _THROTTLE_IN_FLIGHT - 1)
                        _THROTTLE_AUDIT_COUNTERS["successful"] += 1
                        _record_attempt_entry(
                            {
                                "stage": "successful",
                                "outcome": "succeeded",
                                "status_code": status.HTTP_200_OK,
                                "client": client,
                                "rps": float(rps),
                                "nonce": ticket_nonce,
                                "ts": now,
                            }
                        )
                        gateway_ledger.append(
                            action="GATEWAY_RATE_LIMIT",
                            details={
                                "status": "succeeded",
                                "success": True,
                                "client": client,
                                "rps": float(rps),
                                "ttl_sec": 900.0,
                                "expires_at": THROTTLE_STATE["expires_at"],
                                "active": THROTTLE_STATE["active"],
                                "nonce": ticket_nonce,
                            },
                        )
                        committed_expires_at = THROTTLE_STATE["expires_at"]
                        return

            # Versioned compare-and-restore while still inside BULK_BUCKET.transaction()
            if bucket_snap is not None:
                try:
                    cur_snap = await BULK_BUCKET.snapshot()
                    if (
                        cur_snap["version"] in (bucket_snap["version"], bucket_snap["version"] + 1)
                        and cur_snap["config_version"] in (bucket_snap["config_version"], bucket_snap["config_version"] + 1)
                    ):
                        ok_cas, cas_msg = await BULK_BUCKET.compare_and_restore(
                            bucket_snap,
                            expected_version=cur_snap["version"],
                            expected_config_version=cur_snap["config_version"],
                        )
                        rollback_ok = ok_cas
                        rollback_err = None if ok_cas else cas_msg
                    else:
                        rollback_ok = False
                        rollback_err = (
                            f"version_conflict:snap=({bucket_snap['version']},{bucket_snap['config_version']}),"
                            f"current=({cur_snap['version']},{cur_snap['config_version']})"
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as r_exc:
                    rollback_ok = False
                    rollback_err = str(r_exc)
            else:
                rollback_ok = True

    try:
        await asyncio.wait_for(_execute_bucket_tx(), timeout=_BUCKET_OP_TIMEOUT_SEC)
    except asyncio.TimeoutError:
        if fail_reason is None:
            fail_status = status.HTTP_504_GATEWAY_TIMEOUT
            fail_reason = f"Bucket configuration timed out after {_BUCKET_OP_TIMEOUT_SEC}s"
    except asyncio.CancelledError:
        with _throttle_lock:
            _THROTTLE_IN_FLIGHT = max(0, _THROTTLE_IN_FLIGHT - 1)
        raise
    except Exception as tx_exc:
        if fail_reason is None:
            fail_status = status.HTTP_500_INTERNAL_SERVER_ERROR
            fail_reason = f"Bucket transaction failed: {tx_exc}"

    if fail_reason is None and committed_expires_at is not None:
        return {
            "status": "rate_limit_set",
            "client": client,
            "rps": rps,
            "expires_at": committed_expires_at,
            "ttl_sec": 900.0,
        }

    with _throttle_lock:
        _THROTTLE_IN_FLIGHT = max(0, _THROTTLE_IN_FLIGHT - 1)
        _THROTTLE_AUDIT_COUNTERS["failed"] += 1
        _record_attempt_entry(
            {
                "stage": "failed",
                "outcome": "failed",
                "status_code": fail_status or status.HTTP_500_INTERNAL_SERVER_ERROR,
                "client": client,
                "rps": float(rps),
                "reason": fail_reason,
                "rollback_ok": rollback_ok,
                "rollback_error": rollback_err,
                "nonce": ticket_nonce,
                "ts": time.time(),
            }
        )
        gateway_ledger.append(
            action="GATEWAY_RATE_LIMIT_FAILED",
            details={
                "status": "failed",
                "success": False,
                "client": client,
                "rps": float(rps),
                "reason": fail_reason,
                "rollback_ok": rollback_ok,
                "rollback_error": rollback_err,
                "nonce": ticket_nonce,
            },
        )
    raise HTTPException(
        status_code=fail_status or status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=fail_reason or "Throttle configuration failed",
    )


@app.get("/admin/audit")
async def get_admin_audit(request: Request):
    """Returns recent HMAC-chained gateway admin audit blocks and attempt/dispatch/outcome counts."""
    if not _check_admin_auth(request):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized admin audit request")
    with _throttle_lock:
        return {
            "events": gateway_ledger.blocks[-20:],
            "summary": dict(_THROTTLE_AUDIT_COUNTERS),
            "attempts": list(_THROTTLE_ATTEMPT_LOG[-50:]),
        }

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
    # Check if throttle expired atomically inside BULK_BUCKET.transaction() so expiry never races with set_rate_limit()
    with _throttle_lock:
        maybe_expired = THROTTLE_STATE["active"] and now > THROTTLE_STATE["expires_at"]
    if maybe_expired:
        async def _expire_tx() -> None:
            async with BULK_BUCKET.transaction():
                with _throttle_lock:
                    still_expired = THROTTLE_STATE["active"] and time.time() > THROTTLE_STATE["expires_at"]
                if still_expired:
                    await BULK_BUCKET.configure(refill_rate=100.0, capacity=100.0)
                    with _throttle_lock:
                        if THROTTLE_STATE["active"] and time.time() > THROTTLE_STATE["expires_at"]:
                            THROTTLE_STATE["active"] = False
                            THROTTLE_STATE["max_rps"] = 0.0
                            THROTTLE_RPS_LIMIT.set(0.0)
        await asyncio.wait_for(_expire_tx(), timeout=_BUCKET_OP_TIMEOUT_SEC)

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
    if _is_stage_d_mode():
        _resolve_gateway_max_throttles()
    port = 8080 + BASE_PORT_OFFSET
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
