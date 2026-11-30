"""
AhjinFlow Independent Cryptographic & Security Verification Suite
Tests:
1. HMAC-SHA256 hash-chain creation, link verification, and tampering detection (RFC 8785)
2. Ed25519 signature generation and verification
3. Replay attack rejection (nonce reuse)
4. Two-sided expiry bounds (now < expires_at <= now + 300s)
5. Domain separation prefix enforcement (AHJINFLOW_RECOVERY_AUTH_V1:)
6. State-binding verification (plan_id, payload_hash, state_snapshot_hash)
"""

import sys
import os
import time
import uuid
import hashlib
from unittest.mock import patch, AsyncMock, MagicMock

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from fastapi.testclient import TestClient
from platform_core.ledger.audit import AuditLedger, GENESIS_HASH, canonical_json_bytes
from platform_core.ledger.operator_sim import OperatorSimulator, verify_approval_signature, DOMAIN_PREFIX
from platform_core.proxy import main as proxy_main
from cryptography.hazmat.primitives.asymmetric import ed25519

def test_audit_ledger_integrity():
    print(" [TEST 1/7] Verifying HMAC-SHA256 Audit Ledger chaining...")
    expected_genesis = hashlib.sha256(b"AHJINFLOW_GENESIS_BLOCK_V1").hexdigest()
    assert GENESIS_HASH == expected_genesis, f"GENESIS_HASH mismatch: {GENESIS_HASH} != {expected_genesis}"

    key = b"test_secret_key_12345"
    ledger = AuditLedger(key=key)
    
    # Append 5 sequential action blocks
    for i in range(1, 6):
        ledger.append(action=f"ACTION_{i}", details={"param": i, "data": f"test_{i}"})
        
    assert len(ledger.blocks) == 5
    assert ledger.head_seq == 5
    assert ledger.blocks[0]["prev_hash"] == expected_genesis
    assert ledger.verify_integrity(), "Audit ledger failed integrity verification!"
    print("   [PASS] 5 blocks correctly chained with length-prefixed HMAC-SHA256 & TDS §7.1 GENESIS_HASH")

def test_audit_ledger_tampering_detection():
    print(" [TEST 2/7] Verifying audit ledger tampering detection...")
    key = b"test_secret_key_12345"
    ledger = AuditLedger(key=key)
    for i in range(3):
        ledger.append(action=f"EVENT_{i}", details={"idx": i})
        
    # Tamper with block 1's details
    ledger.blocks[1]["entry"]["details"]["idx"] = 9999
    assert not ledger.verify_integrity(), "Ledger accepted tampered block!"
    print("   [PASS] Tampered block caught immediately: verify_integrity() returned False")

def test_ed25519_valid_signature():
    print(" [TEST 3/7] Verifying Ed25519 recovery ticket signing & verification...")
    op_sim = OperatorSimulator(operator_id="op_admin", key_id="key_01")
    pub_bytes = op_sim.get_public_bytes()
    
    ticket = op_sim.sign_approval_plan(
        plan_id="plan_abc_123",
        payload_hash="abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
        state_hash="1111222233334444111122223333444411112222333344441111222233334444",
        validity_sec=120.0
    )
    assert verify_approval_signature(ticket, pub_bytes), "Valid signature rejected!"
    print("   [PASS] Valid Ed25519 ticket verified successfully")

def test_ed25519_expired_ticket():
    print(" [TEST 4/7] Verifying two-sided expiry bounds rejection...")
    op_sim = OperatorSimulator()
    pub_bytes = op_sim.get_public_bytes()
    
    # 1. Past expiration
    ticket_expired = op_sim.sign_approval_plan("p1", "h1", "s1", validity_sec=-10.0)
    assert not verify_approval_signature(ticket_expired, pub_bytes), "Expired ticket accepted!"
    
    # 2. Excessive TTL (>300s)
    ticket_too_long = op_sim.sign_approval_plan("p2", "h2", "s2", validity_sec=500.0)
    assert not verify_approval_signature(ticket_too_long, pub_bytes), "Excessive TTL ticket (>300s) accepted!"
    print("   [PASS] Two-sided expiry strictly enforced: both expired and >300s tickets rejected")

def test_ed25519_payload_tampering():
    print(" [TEST 5/7] Verifying state-binding tampering rejection...")
    op_sim = OperatorSimulator()
    pub_bytes = op_sim.get_public_bytes()
    
    ticket = op_sim.sign_approval_plan("plan_orig", "hash_orig", "state_orig")
    # Tamper with approved_payload_hash
    ticket["auth_data"]["approved_payload_hash"] = "hash_forged"
    assert not verify_approval_signature(ticket, pub_bytes), "Tampered payload hash accepted!"
    print("   [PASS] Payload tampering caught: signature check failed")

def test_ed25519_domain_separation():
    print(" [TEST 6/7] Verifying domain separation enforcement...")
    op_sim = OperatorSimulator()
    pub_bytes = op_sim.get_public_bytes()
    
    auth_data = {
        "operator_id": "op_test",
        "key_id": "key_test",
        "nonce": str(uuid.uuid4()),
        "expires_at": time.time() + 60.0,
        "approved_payload_hash": "h",
        "plan_id": "p",
        "state_snapshot_hash": "s"
    }
    canon = canonical_json_bytes(auth_data)
    # Sign WITHOUT domain prefix (simulating cross-protocol signature)
    bad_sig = op_sim.private_key.sign(canon)
    ticket = {
        "auth_data": auth_data,
        "signature_hex": bad_sig.hex(),
        "public_key_hex": pub_bytes.hex()
    }
    assert not verify_approval_signature(ticket, pub_bytes), "Signature without domain prefix accepted!"
    print("   [PASS] Domain prefix AHJINFLOW_RECOVERY_AUTH_V1: strictly enforced")

def test_nonce_replay_rejection():
    print(" [TEST 7/7] Verifying atomic nonce consumption & replay rejection via proxy...")
    orig_last_restart = dict(proxy_main.container_last_restart)
    orig_history = list(proxy_main.global_restart_history)
    orig_nonces = set(proxy_main.consumed_nonces)
    orig_ledger = proxy_main.ledger

    try:
        proxy_main.container_last_restart.clear()
        proxy_main.global_restart_history.clear()
        proxy_main.consumed_nonces.clear()
        proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)

        op_sim = OperatorSimulator(operator_id="op_replay_test", key_id="key_2026_q4")
        ticket = op_sim.sign_approval_plan(
            plan_id="plan_replay_01",
            payload_hash="a" * 64,
            state_hash="b" * 64,
            validity_sec=120.0,
        )

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        client = TestClient(proxy_main.app)

        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
            # 1. First use on order-service succeeds (204) and consumes nonce
            r1 = client.post("/containers/order-service/restart", json={"ticket": ticket})
            assert r1.status_code == 204, f"Expected 204 on initial ticket use, got {r1.status_code}: {r1.text}"

            # 2. Replay on same container within 120s must return 400 (nonce check precedes 429)
            r2 = client.post("/containers/order-service/restart", json={"ticket": ticket})
            assert r2.status_code == 400, f"Expected 400 on same-container replay, got {r2.status_code}: {r2.text}"
            assert "Replay" in r2.json().get("detail", "")

            # 3. Replay on different container (payment-service, not rate-limited) must also return 400
            r3 = client.post("/containers/payment-service/restart", json={"ticket": ticket})
            assert r3.status_code == 400, f"Expected 400 on cross-container replay, got {r3.status_code}: {r3.text}"
            assert "Replay" in r3.json().get("detail", "")

        assert proxy_main.ledger.verify_integrity(), "Proxy ledger failed integrity check!"
        print("   [PASS] Nonce replay rejected with HTTP 400 on both same-container and cross-container requests")
    finally:
        proxy_main.container_last_restart.clear()
        proxy_main.container_last_restart.update(orig_last_restart)
        proxy_main.global_restart_history.clear()
        proxy_main.global_restart_history.extend(orig_history)
        proxy_main.consumed_nonces.clear()
        proxy_main.consumed_nonces.update(orig_nonces)
        proxy_main.ledger = orig_ledger

def run_all():
    print("=================================================================")
    print("  AHJINFLOW SECURITY & CRYPTOGRAPHY INDEPENDENT VERIFIER         ")
    print("=================================================================")
    test_audit_ledger_integrity()
    test_audit_ledger_tampering_detection()
    test_ed25519_valid_signature()
    test_ed25519_expired_ticket()
    test_ed25519_payload_tampering()
    test_ed25519_domain_separation()
    test_nonce_replay_rejection()
    print("=================================================================")
    print("  RESULT: ALL 7/7 CRYPTOGRAPHIC SECURITY TESTS PASSED CLEANLY   ")
    print("=================================================================")

if __name__ == "__main__":
    run_all()
