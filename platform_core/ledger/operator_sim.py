"""
AhjinFlow Scripted Operator Simulator (TDS v1.6.6 §7.2)
Generates Ed25519 cryptographic keypairs and signs recovery authorization tickets:
SignPayload = "AHJINFLOW_RECOVERY_AUTH_V1:" || RFC8785(E_auth)
E_auth = { operator_id, key_id, nonce, expires_at, approved_payload_hash, plan_id, state_snapshot_hash }
"""

import time
import uuid
import json
import asyncio
from typing import Dict, Any, Tuple
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from platform_core.ledger.audit import canonical_json_bytes

DOMAIN_PREFIX = b"AHJINFLOW_RECOVERY_AUTH_V1:"

class OperatorSimulator:
    def __init__(self, operator_id: str = "op_sec_01", key_id: str = "key_2026_q4"):
        self.operator_id = operator_id
        self.key_id = key_id
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        
    def get_public_bytes(self) -> bytes:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )

    def sign_approval_plan(
        self,
        plan_id: str,
        payload_hash: str,
        state_hash: str,
        validity_sec: float = 180.0
    ) -> Dict[str, Any]:
        """
        Signs an approval ticket binding plan, payload, state snapshot, and two-sided expiry.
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
            "state_snapshot_hash": state_hash
        }
        
        canon_bytes = canonical_json_bytes(auth_data)
        message = DOMAIN_PREFIX + canon_bytes
        signature = self.private_key.sign(message)
        
        return {
            "auth_data": auth_data,
            "signature_hex": signature.hex(),
            "public_key_hex": self.get_public_bytes().hex()
        }

    async def review_and_sign(
        self,
        plan_id: str,
        payload_hash: str,
        state_hash: str,
        response_delay_sec: float = 15.0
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
