"""
AhjinFlow S9-A Phase 6 — Standalone Human Ed25519 Slow-Path Recovery Approval CLI.

Runs independently in an operator's shell AFTER D1_REACTIVE reaches AWAITING_APPROVAL.
Initial experiment launch authorization never auto-signs recovery; this tool presents
the incident, target service, action, RCA evidence, and concrete plan identity,
requires human confirmation matching the plan identity, and signs a bound Ed25519
ticket under `AHJINFLOW_RECOVERY_AUTH_V1:` using the human operator's private key.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.fsm.stage_d_live_runner import (
    HUMAN_PRIVKEY_ENV_FLAG,
    StageDPreflightError,
    default_stage_d_approval_request_path,
    default_stage_d_approval_response_path,
    validate_operator_pubkey_hex,
)
from platform_core.ledger.audit import canonical_json_bytes
from platform_core.ledger.operator_sim import DOMAIN_PREFIX, sha256_canonical_hex


def generate_human_operator_keypair() -> Dict[str, str]:
    """Generates a fresh Ed25519 keypair for human slow-path approval."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return {
        "private_key_hex": priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex(),
        "public_key_hex": pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex(),
    }


def sign_slow_path_human_response(
    *,
    request_doc: Mapping[str, Any],
    approved: bool,
    operator_id: str,
    private_key_hex: Optional[str] = None,
    key_id: str = "human_op_ed25519_v1",
    validity_sec: float = 120.0,
    now_utc_fn: Callable[[], float] = time.time,
) -> Dict[str, Any]:
    """
    Produces a bound Ed25519 slow-path human approval (or explicit rejection) response for a
    presented Stage D incident request. Validates plan/payload/state bindings and rejects
    system fast-path operator identities.
    """
    if request_doc.get("schema") != "AHJINFLOW_STAGE_D_SLOW_PATH_APPROVAL_REQUEST_V1":
        raise StageDPreflightError(f"Unsupported approval request schema: {request_doc.get('schema')!r}")
    op_clean = str(operator_id or "").strip()
    if not op_clean or op_clean == "system:fast_path_policy_v1":
        raise StageDPreflightError(
            f"Human slow-path approval requires human operator_id != 'system:fast_path_policy_v1', got {operator_id!r}"
        )
    exp_op = request_doc.get("expected_operator_id")
    if isinstance(exp_op, str) and exp_op.strip() and op_clean != exp_op.strip():
        raise StageDPreflightError(
            f"Approval operator_id={op_clean!r} does not match expected session operator_id={exp_op!r}"
        )

    plan_id = str(request_doc["plan_id"])
    state_hash = str(request_doc["state_snapshot_hash"])
    action = str(request_doc["action"])
    target_service = str(request_doc["target_service"])
    expected_payload_hash = sha256_canonical_hex(
        {
            "plan_id": plan_id,
            "action": action,
            "target_service": target_service,
            "state_snapshot_hash": state_hash,
        }
    )
    if request_doc.get("approved_payload_hash") != expected_payload_hash:
        raise StageDPreflightError("Approval request approved_payload_hash does not match canonical plan fields")

    now_utc = float(now_utc_fn())
    base_resp: Dict[str, Any] = {
        "schema": "AHJINFLOW_STAGE_D_SLOW_PATH_APPROVAL_RESPONSE_V1",
        "approval_challenge_id": request_doc["approval_challenge_id"],
        "incident_id": request_doc["incident_id"],
        "plan_id": plan_id,
        "target_service": target_service,
        "action": action,
        "state_snapshot_hash": state_hash,
        "approved_payload_hash": expected_payload_hash,
        "operator_id": op_clean,
        "approved": bool(approved),
        "approved_at_utc": now_utc,
    }
    if not approved:
        base_resp["ticket"] = None
        return base_resp

    if validity_sec <= 0.0 or validity_sec > 300.0:
        raise StageDPreflightError(f"Slow-path ticket validity_sec={validity_sec!r} must be in (0, 300.0]")
    if not isinstance(private_key_hex, str) or not private_key_hex.strip():
        raise StageDPreflightError(
            f"Missing human Ed25519 private key (set {HUMAN_PRIVKEY_ENV_FLAG} or pass --private-key-file)"
        )
    try:
        priv_bytes = bytes.fromhex(private_key_hex.strip())
        priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
    except Exception as exc:
        raise StageDPreflightError(f"Malformed Ed25519 private key: {exc!r}") from exc

    pub_hex = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex().lower()
    exp_pub_hex = validate_operator_pubkey_hex(request_doc["expected_operator_pubkey_hex"])
    if pub_hex != exp_pub_hex:
        raise StageDPreflightError("Human private key does not match request expected_operator_pubkey_hex")

    nonce = str(uuid.uuid4())
    auth_data = {
        "operator_id": op_clean,
        "key_id": key_id,
        "nonce": nonce,
        "expires_at": now_utc + float(validity_sec),
        "approved_payload_hash": expected_payload_hash,
        "plan_id": plan_id,
        "state_snapshot_hash": state_hash,
    }
    signature = priv_key.sign(DOMAIN_PREFIX + canonical_json_bytes(auth_data))
    base_resp["ticket"] = {
        "auth_data": auth_data,
        "signature_hex": signature.hex(),
        "public_key_hex": pub_hex,
    }
    return base_resp


def _atomic_write(path: Path, doc: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="AhjinFlow S9-A Stage D Post-RCA Slow-Path Human Approval CLI"
    )
    parser.add_argument("--generate-keypair", action="store_true", help="Generate fresh human Ed25519 keypair JSON")
    parser.add_argument("--instance-id", type=int, default=5)
    parser.add_argument("--request-file", default=None)
    parser.add_argument("--response-file", default=None)
    parser.add_argument("--operator-id", default="op_human_lead")
    parser.add_argument("--key-id", default="human_op_ed25519_v1")
    parser.add_argument("--validity-sec", type=float, default=120.0)
    parser.add_argument("--private-key-file", default=None)
    parser.add_argument("--decision", choices=("approve", "reject"), default=None)
    parser.add_argument("--confirm-plan-id", default=None, help="Required when --decision approve is used non-interactively")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.generate_keypair:
        print(json.dumps(generate_human_operator_keypair(), indent=2))
        return 0

    req_path = Path(args.request_file) if args.request_file else default_stage_d_approval_request_path(args.instance_id)
    resp_path = Path(args.response_file) if args.response_file else default_stage_d_approval_response_path(args.instance_id)
    if not req_path.exists():
        raise StageDPreflightError(f"Approval request file not found: {req_path}")
    req_doc = json.loads(req_path.read_text(encoding="utf-8"))

    print("=== STAGE D POST-RCA SLOW-PATH RECOVERY PROPOSAL ===", flush=True)
    print(f"Incident ID        : {req_doc.get('incident_id')}", flush=True)
    print(f"Target Service     : {req_doc.get('target_service')}", flush=True)
    print(f"Action             : {req_doc.get('action')}", flush=True)
    print(f"Plan ID            : {req_doc.get('plan_id')}", flush=True)
    print(f"State Snapshot Hash: {req_doc.get('state_snapshot_hash')}", flush=True)
    print(f"RCA Candidates     : {req_doc.get('rca_evidence', {}).get('ranked_candidates')}", flush=True)
    print(f"Detection Summary  : {req_doc.get('detection_summary')}", flush=True)
    print("======================================================", flush=True)

    approved: bool
    if args.decision is None:
        entered = input(f"Type 'APPROVE {req_doc['plan_id']}' to authorize reset, or 'REJECT' to abort: ").strip()
        if entered == f"APPROVE {req_doc['plan_id']}":
            approved = True
        elif entered.upper() == "REJECT":
            approved = False
        else:
            raise StageDPreflightError("Interactive confirmation did not match required plan_id; aborting without approval")
    elif args.decision == "approve":
        if str(args.confirm_plan_id or "").strip() != str(req_doc["plan_id"]):
            raise StageDPreflightError("--confirm-plan-id must exactly match request plan_id for --decision approve")
        approved = True
    else:
        approved = False

    priv_hex: Optional[str] = None
    if approved:
        if args.private_key_file:
            priv_hex = Path(args.private_key_file).read_text(encoding="utf-8").strip()
        else:
            priv_hex = os.getenv(HUMAN_PRIVKEY_ENV_FLAG, "").strip()

    resp_doc = sign_slow_path_human_response(
        request_doc=req_doc,
        approved=approved,
        operator_id=args.operator_id,
        private_key_hex=priv_hex,
        key_id=args.key_id,
        validity_sec=args.validity_sec,
    )
    _atomic_write(resp_path, resp_doc)
    print(json.dumps({k: v for k, v in resp_doc.items() if k != "ticket"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
