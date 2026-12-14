"""
AhjinFlow Scripted Operator Simulator & S9-A Cryptographic Ticket Contract (TDS v1.6.6 §7.2, S9-A §6.1)
Generates Ed25519 cryptographic keypairs and signs recovery authorization tickets:
SignPayload = "AHJINFLOW_RECOVERY_AUTH_V1:" || RFC8785(E_auth)

Supports both:
- Slow-path operator approvals (`sign_approval_plan` / `verify_approval_signature`)
- S9-A bound fast-path policy tickets (`sign_s9a_ticket` / `verify_s9a_ticket`) with:
  * Full 11-field binding (`action`, `heuristic`, `incident_id`, `policy_version`, `target_service`,
    `feature_snapshot_hash`, `nonce`, `expires_at`, `approved_payload_hash`, `plan_id`, `state_snapshot_hash`)
  * Unix Epoch UTC expiry bounds & clock-skew / wall-clock-jump protection (<= 1.0s)
  * Thread-safe atomic nonce consumption (`AtomicNonceRegistry`)
"""

import asyncio
import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Set, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from platform_core.ledger.audit import canonical_json_bytes

DOMAIN_PREFIX = b"AHJINFLOW_RECOVERY_AUTH_V1:"

POLICY_VERSION_V1 = "v1"
FAST_PATH_DEFAULT_TTL_SEC = 30.0
FAST_PATH_MIN_TTL_SEC = 15.0
FAST_PATH_MAX_TTL_SEC = 300.0
MAX_CLOCK_SKEW_SEC = 1.0

ALLOWED_FAST_PATH_ACTIONS = frozenset({"RESTART_CONTAINER", "THROTTLE_ENDPOINT"})
ALLOWED_RESTART_HEURISTICS: Dict[str, frozenset] = {
    "payment-service": frozenset({"memory_slope_breach"}),
    "order-service": frozenset({"queue_slope_breach"}),
    "inventory-service": frozenset(),
}
ALLOWED_POLICY_HEURISTICS: Dict[str, frozenset] = {
    **ALLOWED_RESTART_HEURISTICS,
    "gateway": frozenset({"bulk_ingress_surge"}),
}

REQUIRED_S9A_TICKET_FIELDS = (
    "action",
    "heuristic",
    "incident_id",
    "policy_version",
    "target_service",
    "feature_snapshot_hash",
    "nonce",
    "expires_at",
    "approved_payload_hash",
    "plan_id",
    "state_snapshot_hash",
)


def sha256_canonical_hex(obj: Mapping[str, Any]) -> str:
    """Computes lowercase hex SHA-256 over RFC 8785 canonical JSON."""
    return hashlib.sha256(canonical_json_bytes(dict(obj))).hexdigest()


def compute_fast_path_payload_hash(
    *,
    action: str,
    heuristic: str,
    incident_id: str,
    policy_version: str,
    target_service: str,
    feature_snapshot_hash: str,
    state_snapshot_hash: str,
) -> str:
    """Computes canonical approved_payload_hash binding action, target, policy, features, and state."""
    return sha256_canonical_hex(
        {
            "action": action,
            "heuristic": heuristic,
            "incident_id": incident_id,
            "policy_version": policy_version,
            "target_service": target_service,
            "feature_snapshot_hash": feature_snapshot_hash,
            "state_snapshot_hash": state_snapshot_hash,
        }
    )


def compute_fast_path_plan_id(
    *,
    incident_id: str,
    target_service: str,
    heuristic: str,
    policy_version: str,
) -> str:
    """Deterministically derives fast-path plan_id bound to incident, target, heuristic, and policy."""
    raw = f"fast_path:{incident_id}:{target_service}:{heuristic}:{policy_version}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AtomicNonceRegistry:
    """Thread-safe atomic check-and-insert nonce tracker preventing concurrent TOCTOU replays."""

    def __init__(self, backing_set: Optional[Set[str]] = None, lock: Optional[threading.Lock] = None):
        self._consumed: Set[str] = backing_set if backing_set is not None else set()
        self._lock: threading.Lock = lock if lock is not None else threading.Lock()

    def try_consume_once(self, nonce: str) -> bool:
        """Atomically consumes `nonce`; returns True exactly once across concurrent callers."""
        if not nonce or not isinstance(nonce, str):
            return False
        with self._lock:
            if nonce in self._consumed:
                return False
            self._consumed.add(nonce)
            return True

    def is_consumed(self, nonce: str) -> bool:
        if not nonce or not isinstance(nonce, str):
            return False
        with self._lock:
            return nonce in self._consumed

    def clear(self) -> None:
        with self._lock:
            self._consumed.clear()


class ClockSecurityGuard:
    """
    Validates Unix Epoch UTC ticket timing against clock sync trust, wall-clock jumps,
    and max signer/proxy offset (<= 1.0s). Monotonic time is used ONLY for local jump detection,
    never as a cross-process expiry timestamp.
    """

    def __init__(
        self,
        *,
        max_clock_skew_sec: float = MAX_CLOCK_SKEW_SEC,
        utc_now_fn: Callable[[], float] = time.time,
        mono_now_fn: Callable[[], float] = time.monotonic,
        clock_sync_trusted_fn: Optional[Callable[[], bool]] = None,
    ):
        self.max_clock_skew_sec = float(max_clock_skew_sec)
        self.utc_now_fn = utc_now_fn
        self.mono_now_fn = mono_now_fn
        self.clock_sync_trusted_fn = clock_sync_trusted_fn
        self._lock = threading.Lock()
        self._anchor_utc: Optional[float] = None
        self._anchor_mono: Optional[float] = None

    def reset_anchor(self) -> None:
        with self._lock:
            self._anchor_utc = None
            self._anchor_mono = None

    def is_sync_trusted(self) -> bool:
        if self.clock_sync_trusted_fn is not None:
            return bool(self.clock_sync_trusted_fn())
        return os.getenv("AHJIN_CLOCK_SYNC_TRUSTED", "1").strip().lower() not in ("0", "false", "no")

    def check_clock_health(self) -> Tuple[bool, float, str]:
        """Checks external clock sync trust and runtime wall-clock jumps (> max_clock_skew_sec)."""
        now_utc = float(self.utc_now_fn())
        now_mono = float(self.mono_now_fn())
        if not self.is_sync_trusted():
            return (False, now_utc, "Untrusted clock synchronization")

        with self._lock:
            if self._anchor_utc is not None and self._anchor_mono is not None:
                delta_utc = now_utc - self._anchor_utc
                delta_mono = now_mono - self._anchor_mono
                if abs(delta_utc - delta_mono) > self.max_clock_skew_sec:
                    return (
                        False,
                        now_utc,
                        f"Wall-clock jump detected (|d_utc-d_mono|={abs(delta_utc - delta_mono):.3f}s > {self.max_clock_skew_sec}s)",
                    )
            self._anchor_utc = now_utc
            self._anchor_mono = now_mono
        return (True, now_utc, "ok")


@dataclass(frozen=True)
class TicketVerificationResult:
    """Structured result from independent S9-A ticket verification (prior to nonce consume)."""

    valid: bool
    status_code: int
    reason: str
    auth_type: str = ""
    nonce: Optional[str] = None


class OperatorSimulator:
    """Ed25519 signer for both S6/slow-path operator approvals and S9-A bound fast-path tickets."""

    def __init__(self, operator_id: str = "op_sec_01", key_id: str = "key_2026_q4"):
        self.operator_id = operator_id
        self.key_id = key_id
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()

    def get_public_bytes(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign_approval_plan(
        self,
        plan_id: str,
        payload_hash: str,
        state_hash: str,
        validity_sec: float = 180.0,
    ) -> Dict[str, Any]:
        """
        Signs a slow-path operator approval ticket binding plan, payload, state snapshot, and UTC expiry.
        """
        now = time.time()
        nonce = str(uuid.uuid4())
        expires_at = now + validity_sec

        auth_data = {
            "operator_id": self.operator_id,
            "key_id": self.key_id,
            "nonce": nonce,
            "expires_at": expires_at,
            "approved_payload_hash": payload_hash,
            "plan_id": plan_id,
            "state_snapshot_hash": state_hash,
        }

        canon_bytes = canonical_json_bytes(auth_data)
        message = DOMAIN_PREFIX + canon_bytes
        signature = self.private_key.sign(message)

        return {
            "auth_data": auth_data,
            "signature_hex": signature.hex(),
            "public_key_hex": self.get_public_bytes().hex(),
        }

    def sign_s9a_ticket(
        self,
        *,
        action: str,
        heuristic: str,
        incident_id: str,
        target_service: str,
        feature_snapshot: Optional[Mapping[str, Any]] = None,
        fsm_state_snapshot: Optional[Mapping[str, Any]] = None,
        feature_snapshot_hash: Optional[str] = None,
        state_snapshot_hash: Optional[str] = None,
        policy_version: str = POLICY_VERSION_V1,
        validity_sec: float = FAST_PATH_DEFAULT_TTL_SEC,
        utc_now_fn: Callable[[], float] = time.time,
        enforce_ttl_bounds: bool = True,
        nonce: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Signs an S9-A bound authorization ticket containing all 11 required bindings
        under the shared Ed25519 AHJINFLOW_RECOVERY_AUTH_V1: domain and Unix Epoch UTC clock.
        """
        if enforce_ttl_bounds and (
            validity_sec < FAST_PATH_MIN_TTL_SEC or validity_sec > FAST_PATH_MAX_TTL_SEC
        ):
            raise ValueError(
                f"Fast-path TTL must be in [{FAST_PATH_MIN_TTL_SEC}, {FAST_PATH_MAX_TTL_SEC}]s, got {validity_sec}"
            )

        feat_hash = (
            feature_snapshot_hash
            if feature_snapshot_hash is not None
            else sha256_canonical_hex(feature_snapshot if feature_snapshot is not None else {})
        )
        state_hash = (
            state_snapshot_hash
            if state_snapshot_hash is not None
            else sha256_canonical_hex(fsm_state_snapshot if fsm_state_snapshot is not None else {})
        )
        issued_at = float(utc_now_fn())
        expires_at = issued_at + float(validity_sec)
        ticket_nonce = nonce if nonce is not None else str(uuid.uuid4())

        approved_payload_hash = compute_fast_path_payload_hash(
            action=action,
            heuristic=heuristic,
            incident_id=incident_id,
            policy_version=policy_version,
            target_service=target_service,
            feature_snapshot_hash=feat_hash,
            state_snapshot_hash=state_hash,
        )
        plan_id = compute_fast_path_plan_id(
            incident_id=incident_id,
            target_service=target_service,
            heuristic=heuristic,
            policy_version=policy_version,
        )

        auth_data: Dict[str, Any] = {
            "operator_id": self.operator_id,
            "key_id": self.key_id,
            "action": action,
            "heuristic": heuristic,
            "incident_id": incident_id,
            "policy_version": policy_version,
            "target_service": target_service,
            "feature_snapshot_hash": feat_hash,
            "nonce": ticket_nonce,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "approved_payload_hash": approved_payload_hash,
            "plan_id": plan_id,
            "state_snapshot_hash": state_hash,
        }

        canon_bytes = canonical_json_bytes(auth_data)
        message = DOMAIN_PREFIX + canon_bytes
        signature = self.private_key.sign(message)

        return {
            "auth_data": auth_data,
            "signature_hex": signature.hex(),
            "public_key_hex": self.get_public_bytes().hex(),
        }

    async def review_and_sign(
        self,
        plan_id: str,
        payload_hash: str,
        state_hash: str,
        response_delay_sec: float = 15.0,
    ) -> Dict[str, Any]:
        """Simulates operator review delay tau_resp in [10, 45]s."""
        await asyncio.sleep(response_delay_sec)
        return self.sign_approval_plan(plan_id, payload_hash, state_hash)


def verify_approval_signature(ticket: Dict[str, Any], public_key_bytes: bytes) -> bool:
    """Verifies an Ed25519 approval ticket against its canonical JSON payload."""
    try:
        auth_data = ticket["auth_data"]
        signature = bytes.fromhex(ticket["signature_hex"])

        # Check two-sided expiry: now < expires_at <= now + 300s
        now = time.time()
        expires_at = auth_data["expires_at"]
        if not (now < expires_at <= now + 300.0):
            return False

        canon_bytes = canonical_json_bytes(auth_data)
        message = DOMAIN_PREFIX + canon_bytes

        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
        pub_key.verify(signature, message)
        return True
    except Exception:
        return False


def verify_s9a_ticket(
    ticket: Any,
    *,
    expected_target: str,
    expected_action: str = "RESTART_CONTAINER",
    expected_policy_version: str = POLICY_VERSION_V1,
    request_heuristic: Optional[str] = None,
    fsm_state_snapshot: Optional[Mapping[str, Any]] = None,
    signer_utc: Optional[float] = None,
    clock_guard: Optional[ClockSecurityGuard] = None,
    require_min_ttl: bool = True,
) -> TicketVerificationResult:
    """
    Independent fail-closed verifier for S9-A bound tickets.
    Verifies target/action/policy/heuristic bindings, payload & state snapshot hashes,
    UTC expiry & <=1.0s clock skew, Ed25519 signature + AHJINFLOW_RECOVERY_AUTH_V1: domain.
    Does NOT consume nonces so callers can perform atomic consume after validation passes.
    """
    if not isinstance(ticket, dict):
        return TicketVerificationResult(False, 401, "Malformed ticket object")

    auth_data = ticket.get("auth_data")
    sig_hex = ticket.get("signature_hex")
    pub_hex = ticket.get("public_key_hex")
    if not isinstance(auth_data, dict) or not isinstance(sig_hex, str) or not isinstance(pub_hex, str):
        return TicketVerificationResult(False, 401, "Invalid ticket envelope format")

    # 1. Presence of all 11 required bindings
    for field_name in REQUIRED_S9A_TICKET_FIELDS:
        val = auth_data.get(field_name)
        if val is None or (isinstance(val, str) and not val.strip()):
            status_code = 400 if field_name == "nonce" else 401
            return TicketVerificationResult(False, status_code, f"Missing required ticket field '{field_name}'")

    nonce = auth_data["nonce"]
    if not isinstance(nonce, str) or not nonce.strip():
        return TicketVerificationResult(False, 400, "Invalid or empty nonce")

    # 2. Action & Target binding
    action = auth_data["action"]
    target = auth_data["target_service"]
    heuristic = auth_data["heuristic"]
    policy_version = auth_data["policy_version"]
    incident_id = auth_data["incident_id"]
    feat_hash = auth_data["feature_snapshot_hash"]
    state_hash = auth_data["state_snapshot_hash"]

    if action not in ALLOWED_FAST_PATH_ACTIONS or action != expected_action:
        return TicketVerificationResult(False, 403, f"Disallowed or mismatched action '{action}'", nonce=nonce)

    if target != expected_target:
        return TicketVerificationResult(
            False, 403, f"Target binding mismatch: ticket '{target}' != '{expected_target}'", nonce=nonce
        )

    allowed_heuristics = (
        ALLOWED_RESTART_HEURISTICS.get(expected_target, frozenset())
        if expected_action == "RESTART_CONTAINER"
        else ALLOWED_POLICY_HEURISTICS.get(expected_target, frozenset())
    )
    if heuristic not in allowed_heuristics:
        return TicketVerificationResult(
            False, 401, f"Heuristic '{heuristic}' not permitted for '{expected_target}'", nonce=nonce
        )
    if request_heuristic is not None and request_heuristic != heuristic:
        return TicketVerificationResult(
            False, 401, f"Request heuristic '{request_heuristic}' != signed '{heuristic}'", nonce=nonce
        )

    # 3. Policy version check
    if policy_version != expected_policy_version:
        return TicketVerificationResult(
            False, 401, f"Unsupported policy_version '{policy_version}'", nonce=nonce
        )

    # 4. Payload & FSM state snapshot integrity checks
    if fsm_state_snapshot is not None:
        observed_state_hash = sha256_canonical_hex(fsm_state_snapshot)
        if not hmac.compare_digest(observed_state_hash, str(state_hash)):
            return TicketVerificationResult(
                False, 401, "FSM state snapshot modified after ticket signing", nonce=nonce
            )

    expected_payload_hash = compute_fast_path_payload_hash(
        action=action,
        heuristic=heuristic,
        incident_id=str(incident_id),
        policy_version=policy_version,
        target_service=target,
        feature_snapshot_hash=str(feat_hash),
        state_snapshot_hash=str(state_hash),
    )
    if not hmac.compare_digest(expected_payload_hash, str(auth_data["approved_payload_hash"])):
        return TicketVerificationResult(
            False, 401, "Ticket approved_payload_hash integrity mismatch", nonce=nonce
        )

    # 5. Clock security, clock skew, and Unix Epoch UTC expiry checks
    guard = clock_guard if clock_guard is not None else ClockSecurityGuard()
    sync_ok, now_utc, sync_reason = guard.check_clock_health()
    if not sync_ok:
        return TicketVerificationResult(False, 401, sync_reason, nonce=nonce)

    expires_at = auth_data.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        return TicketVerificationResult(False, 401, "Invalid expires_at timestamp", nonce=nonce)
    expires_at_f = float(expires_at)

    issued_at_raw = auth_data.get("issued_at")
    if issued_at_raw is not None:
        if isinstance(issued_at_raw, bool) or not isinstance(issued_at_raw, (int, float)):
            return TicketVerificationResult(False, 401, "Invalid issued_at timestamp", nonce=nonce)
        issued_at_f = float(issued_at_raw)
        if (issued_at_f - now_utc) > guard.max_clock_skew_sec:
            return TicketVerificationResult(
                False,
                401,
                f"Clock skew exceeds {guard.max_clock_skew_sec:.1f}s bound (issued_at ahead by {issued_at_f - now_utc:.3f}s)",
                nonce=nonce,
            )
        ttl_span = expires_at_f - issued_at_f
        if require_min_ttl and ttl_span < FAST_PATH_MIN_TTL_SEC:
            return TicketVerificationResult(
                False,
                401,
                f"Ticket TTL {ttl_span:.2f}s below {FAST_PATH_MIN_TTL_SEC:.1f}s minimum",
                nonce=nonce,
            )
        if ttl_span > FAST_PATH_MAX_TTL_SEC:
            return TicketVerificationResult(
                False, 401, f"Ticket TTL {ttl_span:.2f}s exceeds {FAST_PATH_MAX_TTL_SEC:.1f}s limit", nonce=nonce
            )

    if signer_utc is not None:
        skew = abs(float(signer_utc) - now_utc)
        if skew > guard.max_clock_skew_sec:
            return TicketVerificationResult(
                False,
                401,
                f"Signer/proxy clock offset {skew:.3f}s exceeds {guard.max_clock_skew_sec:.1f}s maximum",
                nonce=nonce,
            )

    if expires_at_f > now_utc + FAST_PATH_MAX_TTL_SEC:
        return TicketVerificationResult(False, 401, "Ticket expiry exceeds 300s ceiling", nonce=nonce)

    # Reject expired tickets, tickets at the expiry boundary, or within the max clock-skew ambiguity margin
    if now_utc >= expires_at_f:
        return TicketVerificationResult(False, 401, "Ticket expired or at expiry boundary", nonce=nonce)
    if (expires_at_f - now_utc) <= guard.max_clock_skew_sec:
        return TicketVerificationResult(
            False,
            401,
            f"Ticket within {guard.max_clock_skew_sec:.1f}s clock-skew expiry safety margin",
            nonce=nonce,
        )

    # 6. Ed25519 signature verification with domain prefix AHJINFLOW_RECOVERY_AUTH_V1:
    try:
        signature = bytes.fromhex(sig_hex)
        pub_bytes = bytes.fromhex(pub_hex)
        canon_bytes = canonical_json_bytes(auth_data)
        message = DOMAIN_PREFIX + canon_bytes
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(signature, message)
    except Exception:
        return TicketVerificationResult(False, 401, "Invalid Ed25519 signature or wrong domain prefix", nonce=nonce)

    operator_id = str(auth_data.get("operator_id", "unknown"))
    auth_prefix = "FAST_PATH_SIGNED" if operator_id == "system:fast_path_policy_v1" else "SLOW_PATH_APPROVED"
    return TicketVerificationResult(True, 200, "ok", auth_type=f"{auth_prefix}:{heuristic}", nonce=nonce)
