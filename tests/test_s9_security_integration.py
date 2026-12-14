"""S9-A Phase 4: Cryptographic Authorization, Proxy Security & Clock Security Tests.

Verifies all Phase 4 mandatory scenarios without live container restarts or S8 changes:
- Full 11-field S9-A ticket contract using Ed25519 + AHJINFLOW_RECOVERY_AUTH_V1:
- Independent proxy validation under fail-closed default AHJIN_REQUIRE_FAST_PATH_TICKET=1
- Clock separation (monotonic for FSM durations; Unix Epoch UTC for cross-process tickets)
- Clock-skew (>1.0s), wall-clock jumps, untrusted clock sync, TTL bounds (default 30s, min 15s), expiry boundary
- Atomic concurrency nonce consumption (at most one accepted under parallel requests)
- Failed authorization never mutates AuditLedger or invokes reset handler
"""

from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from platform_core.fsm import (
    AuthorizedFastPathExecutor,
    DualTrackFSM,
    FSMState,
    FastPathSimulator,
    TickObservation,
    build_fsm_state_snapshot,
)
from platform_core.ledger.audit import AuditLedger, canonical_json_bytes
from platform_core.ledger.operator_sim import (
    AtomicNonceRegistry,
    FAST_PATH_DEFAULT_TTL_SEC,
    FAST_PATH_MIN_TTL_SEC,
    MAX_CLOCK_SKEW_SEC,
    OperatorSimulator,
    POLICY_VERSION_V1,
    REQUIRED_S9A_TICKET_FIELDS,
    verify_s9a_ticket,
)
from platform_core.proxy import main as proxy_main


class FakeMonotonicClock:
    """Deterministic monotonic clock strictly for FSM intra-process durations."""

    def __init__(self, start: float = 500.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, sec: float) -> float:
        self.now += sec
        return self.now


class FakeUtcClock:
    """Deterministic Unix Epoch UTC clock strictly for cross-process ticket validation."""

    def __init__(self, start_epoch: float = 1796700000.0) -> None:
        self.now = start_epoch

    def __call__(self) -> float:
        return self.now

    def advance(self, sec: float) -> float:
        self.now += sec
        return self.now


@pytest.fixture
def isolated_proxy():
    """Isolates proxy global state and restores production defaults on teardown."""
    orig_last = dict(proxy_main.container_last_restart)
    orig_hist = list(proxy_main.global_restart_history)
    orig_nonces = set(proxy_main.consumed_nonces)
    orig_ledger = proxy_main.ledger
    orig_env_req = os.environ.get("AHJIN_REQUIRE_FAST_PATH_TICKET")
    orig_env_sync = os.environ.get("AHJIN_CLOCK_SYNC_TRUSTED")

    fake_utc = FakeUtcClock()
    fake_mono = FakeMonotonicClock()
    sync_flag = {"trusted": True}

    proxy_main.container_last_restart.clear()
    proxy_main.global_restart_history.clear()
    proxy_main.consumed_nonces.clear()
    proxy_main.ledger = AuditLedger(key=proxy_main.LEDGER_KEY)
    os.environ.pop("AHJIN_REQUIRE_FAST_PATH_TICKET", None)
    os.environ.pop("AHJIN_CLOCK_SYNC_TRUSTED", None)
    proxy_main.configure_proxy_clock(
        utc_now_fn=fake_utc,
        mono_now_fn=fake_mono,
        clock_sync_trusted_fn=lambda: sync_flag["trusted"],
    )

    yield {
        "client": TestClient(proxy_main.app),
        "utc": fake_utc,
        "mono": fake_mono,
        "sync": sync_flag,
    }

    proxy_main.configure_proxy_clock()
    proxy_main.container_last_restart.clear()
    proxy_main.container_last_restart.update(orig_last)
    proxy_main.global_restart_history.clear()
    proxy_main.global_restart_history.extend(orig_hist)
    proxy_main.consumed_nonces.clear()
    proxy_main.consumed_nonces.update(orig_nonces)
    proxy_main.ledger = orig_ledger
    if orig_env_req is not None:
        os.environ["AHJIN_REQUIRE_FAST_PATH_TICKET"] = orig_env_req
    else:
        os.environ.pop("AHJIN_REQUIRE_FAST_PATH_TICKET", None)
    if orig_env_sync is not None:
        os.environ["AHJIN_CLOCK_SYNC_TRUSTED"] = orig_env_sync
    else:
        os.environ.pop("AHJIN_CLOCK_SYNC_TRUSTED", None)


def _sample_snapshot(incident_id: str = "inc_sec_01") -> Dict[str, Any]:
    return {
        "run_id": "phase4_test",
        "incident_id": incident_id,
        "state": "FAST_PATH_EXECUTING",
        "t_rel_sec": 10.0,
        "p95_ms": 140.0,
        "defect_ratio_r": 0.002,
        "goodput_g": 0.99,
        "model_prob": 0.985,
        "feature_snapshot_hash": "a" * 64,
    }


def _mint_valid_ticket(
    utc_clock: FakeUtcClock,
    *,
    action: str = "RESTART_CONTAINER",
    heuristic: str = "queue_slope_breach",
    target_service: str = "order-service",
    incident_id: str = "inc_sec_01",
    policy_version: str = POLICY_VERSION_V1,
    validity_sec: float = FAST_PATH_DEFAULT_TTL_SEC,
    enforce_ttl_bounds: bool = True,
    signer: OperatorSimulator | None = None,
    state_snapshot: Dict[str, Any] | None = None,
):
    op = signer or OperatorSimulator(
        operator_id="system:fast_path_policy_v1",
        key_id="fast_path_policy_v1_key",
    )
    snap = state_snapshot if state_snapshot is not None else _sample_snapshot(incident_id)
    ticket = op.sign_s9a_ticket(
        action=action,
        heuristic=heuristic,
        incident_id=incident_id,
        target_service=target_service,
        feature_snapshot={"order_queue_slope": 7.5},
        fsm_state_snapshot=snap,
        policy_version=policy_version,
        validity_sec=validity_sec,
        utc_now_fn=utc_clock,
        enforce_ttl_bounds=enforce_ttl_bounds,
    )
    return op, snap, ticket


def _post_restart(
    client: TestClient,
    target: str,
    body: Dict[str, Any],
    *,
    headers: Dict[str, str] | None = None,
):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    reset_mock = AsyncMock(return_value=mock_resp)
    with patch("httpx.AsyncClient.post", new=reset_mock):
        resp = client.post(f"/containers/{target}/restart", json=body, headers=headers or {})
    return resp, reset_mock.call_count


def test_s9a_ticket_contract_fields_and_valid_acceptance(isolated_proxy) -> None:
    """Valid 11-binding Ed25519 ticket succeeds (204), dispatches once, and logs cleanly."""
    client = isolated_proxy["client"]
    utc = isolated_proxy["utc"]

    _, snap, ticket = _mint_valid_ticket(utc)
    for field_name in REQUIRED_S9A_TICKET_FIELDS:
        assert field_name in ticket["auth_data"]

    resp, reset_calls = _post_restart(
        client,
        "order-service",
        {
            "ticket": ticket,
            "fast_path_heuristic": "queue_slope_breach",
            "fsm_state_snapshot": snap,
            "signer_utc": utc(),
        },
    )
    assert resp.status_code == 204
    assert reset_calls == 1
    assert len(proxy_main.ledger.blocks) == 2
    assert proxy_main.ledger.verify_integrity()


def test_missing_ticket_default_fail_closed_http_401(isolated_proxy) -> None:
    """Under default AHJIN_REQUIRE_FAST_PATH_TICKET=1, bare fast_path_heuristic and empty payloads return 401 and mutate nothing."""
    client = isolated_proxy["client"]
    assert "AHJIN_REQUIRE_FAST_PATH_TICKET" not in os.environ

    for payload in ({}, {"fast_path_heuristic": "queue_slope_breach"}):
        resp, reset_calls = _post_restart(client, "order-service", payload)
        assert resp.status_code == 401
        assert reset_calls == 0
        assert len(proxy_main.ledger.blocks) == 0


def test_rejected_tickets_cover_all_tamper_domain_target_policy_and_snapshot_cases(isolated_proxy) -> None:
    """All forged/invalid/mismatched/tampered tickets are rejected with 0 dispatches and 0 ledger changes."""
    client = isolated_proxy["client"]
    utc = isolated_proxy["utc"]
    mono = isolated_proxy["mono"]

    # 1. Expired ticket
    _, snap_exp, t_exp = _mint_valid_ticket(utc)
    utc.advance(31.0)
    mono.advance(31.0)
    r, c = _post_restart(client, "order-service", {"ticket": t_exp, "fsm_state_snapshot": snap_exp})
    assert r.status_code == 401 and c == 0

    # 2. Tampered payload hash
    _, snap_tamper, t_tamper = _mint_valid_ticket(utc)
    t_tamper["auth_data"]["approved_payload_hash"] = "f" * 64
    r, c = _post_restart(client, "order-service", {"ticket": t_tamper, "fsm_state_snapshot": snap_tamper})
    assert r.status_code == 401 and c == 0

    # 3. Invalid Ed25519 signature
    _, snap_sig, t_sig = _mint_valid_ticket(utc)
    t_sig["signature_hex"] = ("00" if not t_sig["signature_hex"].startswith("00") else "ff") + t_sig["signature_hex"][2:]
    r, c = _post_restart(client, "order-service", {"ticket": t_sig, "fsm_state_snapshot": snap_sig})
    assert r.status_code == 401 and c == 0

    # 4. Wrong domain prefix
    op_dom, snap_dom, t_dom = _mint_valid_ticket(utc)
    wrong_domain_msg = b"WRONG_DOMAIN_V1:" + canonical_json_bytes(t_dom["auth_data"])
    t_dom["signature_hex"] = op_dom.private_key.sign(wrong_domain_msg).hex()
    r, c = _post_restart(client, "order-service", {"ticket": t_dom, "fsm_state_snapshot": snap_dom})
    assert r.status_code == 401 and c == 0

    # 5. Wrong target_service (signed for payment-service, sent to order-service -> 403)
    _, snap_tgt, t_tgt = _mint_valid_ticket(
        utc, heuristic="memory_slope_breach", target_service="payment-service"
    )
    r, c = _post_restart(client, "order-service", {"ticket": t_tgt, "fsm_state_snapshot": snap_tgt})
    assert r.status_code == 403 and c == 0

    # 6. Wrong action (THROTTLE_ENDPOINT signed for gateway sent to order-service or gateway restart -> 403)
    _, snap_act, t_act = _mint_valid_ticket(
        utc, action="THROTTLE_ENDPOINT", heuristic="bulk_ingress_surge", target_service="gateway"
    )
    r, c = _post_restart(client, "order-service", {"ticket": t_act, "fsm_state_snapshot": snap_act})
    assert r.status_code == 403 and c == 0
    r_gw, c_gw = _post_restart(client, "gateway", {"ticket": t_act, "fsm_state_snapshot": snap_act})
    assert r_gw.status_code == 403 and c_gw == 0

    # 7. Wrong policy version
    _, snap_pol, t_pol = _mint_valid_ticket(utc, policy_version="v0")
    r, c = _post_restart(client, "order-service", {"ticket": t_pol, "fsm_state_snapshot": snap_pol})
    assert r.status_code == 401 and c == 0

    # 8. Modified FSM state snapshot after signing
    _, snap_mod, t_mod = _mint_valid_ticket(utc)
    modified_snapshot = dict(snap_mod)
    modified_snapshot["p95_ms"] = 999.9  # altered after Ed25519 signature
    r, c = _post_restart(client, "order-service", {"ticket": t_mod, "fsm_state_snapshot": modified_snapshot})
    assert r.status_code == 401 and c == 0

    assert len(proxy_main.ledger.blocks) == 0


def test_clock_skew_wall_jump_untrusted_sync_and_expiry_boundary(isolated_proxy) -> None:
    """Enforces <=1.0s clock skew, wall-clock jump rejection, untrusted sync rejection, >=15s min TTL, and expiry boundaries."""
    client = isolated_proxy["client"]
    utc = isolated_proxy["utc"]
    mono = isolated_proxy["mono"]
    sync = isolated_proxy["sync"]

    # Signer enforces 15s minimum TTL
    with pytest.raises(ValueError):
        _mint_valid_ticket(utc, validity_sec=10.0)

    # 1. Clock skew above 1.0s (+1.2s and -1.2s) fails closed
    signer_ahead = FakeUtcClock(utc() + 1.2)
    _, snap_ahead, t_ahead = _mint_valid_ticket(signer_ahead)
    r, c = _post_restart(
        client,
        "order-service",
        {"ticket": t_ahead, "fsm_state_snapshot": snap_ahead, "signer_utc": signer_ahead()},
    )
    assert r.status_code == 401 and c == 0

    signer_behind = FakeUtcClock(utc() - 1.2)
    _, snap_behind, t_behind = _mint_valid_ticket(signer_behind)
    r, c = _post_restart(
        client,
        "order-service",
        {"ticket": t_behind, "fsm_state_snapshot": snap_behind, "signer_utc": signer_behind()},
    )
    assert r.status_code == 401 and c == 0

    # 2. Untrusted clock synchronization fails closed
    _, snap_unsync, t_unsync = _mint_valid_ticket(utc)
    sync["trusted"] = False
    r, c = _post_restart(client, "order-service", {"ticket": t_unsync, "fsm_state_snapshot": snap_unsync})
    assert r.status_code == 401 and c == 0
    sync["trusted"] = True

    # 3. Runtime wall-clock jump (+5.0s UTC while monotonic moves only +0.5s) fails closed
    # First anchor clock cleanly via one rejected check or accepted call; use check_clock_health via invalid/valid setup
    proxy_main.clock_guard.check_clock_health()
    utc.advance(5.0)
    mono.advance(0.5)
    _, snap_jump, t_jump = _mint_valid_ticket(utc)
    r, c = _post_restart(client, "order-service", {"ticket": t_jump, "fsm_state_snapshot": snap_jump})
    assert r.status_code == 401 and "Wall-clock jump" in r.json()["detail"] and c == 0
    proxy_main.clock_guard.reset_anchor()

    # 4. Expiry boundary & within-skew margin tests with minimum 15s TTL
    #    a) Exact expiry boundary (now_utc == expires_at) -> rejected
    _, snap_bnd, t_bnd = _mint_valid_ticket(utc, validity_sec=FAST_PATH_MIN_TTL_SEC)
    utc.advance(FAST_PATH_MIN_TTL_SEC)
    mono.advance(FAST_PATH_MIN_TTL_SEC)
    r, c = _post_restart(client, "order-service", {"ticket": t_bnd, "fsm_state_snapshot": snap_bnd})
    assert r.status_code == 401 and c == 0

    #    b) Inside 1.0s skew uncertainty zone before expiry (14.5s elapsed on 15.0s TTL) -> rejected
    _, snap_near, t_near = _mint_valid_ticket(utc, validity_sec=FAST_PATH_MIN_TTL_SEC)
    utc.advance(14.5)
    mono.advance(14.5)
    r, c = _post_restart(client, "order-service", {"ticket": t_near, "fsm_state_snapshot": snap_near})
    assert r.status_code == 401 and c == 0

    #    c) Close to expiry but safely outside 1.0s skew margin (13.0s elapsed on 15.0s TTL, 2.0s remaining) AND 0.5s skew -> accepted!
    _, snap_close_ok, t_close_ok = _mint_valid_ticket(utc, validity_sec=FAST_PATH_MIN_TTL_SEC)
    utc.advance(13.0)
    mono.advance(13.0)
    r, c = _post_restart(
        client,
        "order-service",
        {"ticket": t_close_ok, "fsm_state_snapshot": snap_close_ok, "signer_utc": utc() - 0.5},
    )
    assert r.status_code == 204 and c == 1

    # Ledger has strictly the 2 blocks from the single accepted request (no failed attempts logged as dispatches)
    assert len(proxy_main.ledger.blocks) == 2


def test_atomic_concurrent_duplicate_nonce_requests_accept_at_most_one(isolated_proxy) -> None:
    """Simultaneous parallel requests sharing identical nonce accept at most one (1x 204, N-1x 400)."""
    # 1. Direct AtomicNonceRegistry contention test across 32 threads at barrier
    registry = AtomicNonceRegistry()
    barrier_reg = threading.Barrier(32)

    def hit_registry(_: int) -> bool:
        barrier_reg.wait()
        return registry.try_consume_once("shared_nonce_barrier_01")

    with ThreadPoolExecutor(max_workers=32) as pool:
        reg_results = list(pool.map(hit_registry, range(32)))
    assert sum(1 for r in reg_results if r) == 1

    # 2. Live FastAPI proxy concurrency test across 16 simultaneous threads hitting TestClient
    utc = isolated_proxy["utc"]
    _, snap, ticket = _mint_valid_ticket(
        utc,
        target_service="payment-service",
        heuristic="memory_slope_breach",
    )
    barrier_http = threading.Barrier(16)
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    reset_mock = AsyncMock(return_value=mock_resp)

    def send_duplicate(_: int) -> int:
        local_client = TestClient(proxy_main.app)
        barrier_http.wait()
        resp = local_client.post(
            "/containers/payment-service/restart",
            json={
                "ticket": ticket,
                "fast_path_heuristic": "memory_slope_breach",
                "fsm_state_snapshot": snap,
                "signer_utc": utc(),
            },
        )
        return resp.status_code

    with patch("httpx.AsyncClient.post", new=reset_mock):
        with ThreadPoolExecutor(max_workers=16) as pool:
            statuses: List[int] = list(pool.map(send_duplicate, range(16)))

    assert statuses.count(204) == 1, f"Expected exactly one 204, got {statuses}"
    assert statuses.count(400) == 15, f"Expected 15 HTTP 400 replay rejections, got {statuses}"
    assert reset_mock.call_count == 1
    assert len(proxy_main.ledger.blocks) == 2
    assert proxy_main.ledger.verify_integrity()


def test_end_to_end_fsm_with_authorized_proxy_bridge_and_monotonic_utc_separation(isolated_proxy) -> None:
    """DualTrackFSM uses monotonic time while AuthorizedFastPathExecutor signs UTC tickets verified by proxy."""
    mono_fsm = FakeMonotonicClock(start=100.0)
    utc = isolated_proxy["utc"]  # ~1.796e9 Unix Epoch seconds (completely distinct clock domain)
    client = isolated_proxy["client"]

    fsm = DualTrackFSM(run_id="phase4_bridge_e2e", monotonic_fn=mono_fsm)
    executor = AuthorizedFastPathExecutor(
        utc_now_fn=utc,
        proxy_client=client,
        validity_sec=30.0,
    )
    sim = FastPathSimulator(fsm=fsm, executor=executor)

    # Tick 1: warning entry at t=5s
    mono_fsm.advance(5.0)
    utc.advance(5.0)
    assert sim.step(TickObservation(5.0, 40.0, 0.0, 1.0, "CLEAN", model_prob=0.98)) == FSMState.PRE_BREACH_WARNING

    # Tick 2: Priority 2 triggers RESTART_CONTAINER on payment-service via Ed25519 + proxy verification
    mono_fsm.advance(5.0)
    utc.advance(5.0)
    assert (
        sim.step(
            TickObservation(10.0, 40.0, 0.0, 1.0, "CLEAN", model_prob=0.98, pay_heap_slope_mb_per_min=15.5),
            features={"pay_heap_slope_mb_per_min": 15.5},
        )
        == FSMState.FAST_PATH_VERIFYING
    )

    assert len(executor.traces) == 1
    tr = executor.traces[0]
    assert tr.accepted is True
    assert tr.http_status == 204
    assert tr.ttl_sec == 30.0
    assert tr.policy_version == "v1"
    assert len(proxy_main.ledger.blocks) == 2

    # CleanWindow completes in monotonic domain even past 30s ticket TTL (60s verification succeeds)
    for i in range(1, 7):
        mono_fsm.advance(10.0)
        utc.advance(10.0)
        state = sim.step(TickObservation(10.0 + i * 10.0, 35.0, 0.0, 1.0, "CLEAN", model_prob=0.10))
    assert state == FSMState.NORMAL
    assert any(ev.nonce == tr.nonce for ev in fsm.events)


def test_s9a_sequential_nonce_replay_rejected(isolated_proxy) -> None:
    """Replaying a previously consumed S9-A ticket returns HTTP 400 with zero duplicate dispatch or ledger entry."""
    client = isolated_proxy["client"]
    utc = isolated_proxy["utc"]

    _, snap, ticket = _mint_valid_ticket(utc)
    r1, c1 = _post_restart(
        client,
        "order-service",
        {"ticket": ticket, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap},
    )
    assert r1.status_code == 204 and c1 == 1
    assert len(proxy_main.ledger.blocks) == 2

    # Sequential replay must return 400 without adding ledger blocks or calling reset
    r2, c2 = _post_restart(
        client,
        "order-service",
        {"ticket": ticket, "fast_path_heuristic": "queue_slope_breach", "fsm_state_snapshot": snap},
    )
    assert r2.status_code == 400 and "Replay" in r2.json()["detail"] and c2 == 0
    assert len(proxy_main.ledger.blocks) == 2


def test_fsm_bridge_failed_ticket_escalates_without_reset_or_ledger_mutation(isolated_proxy) -> None:
    """Invalid authorization forwarded by bridge fails closed -> ESCALATED_MANUAL, 0 resets, 0 ledger blocks."""
    mono_fsm = FakeMonotonicClock(start=200.0)
    utc = isolated_proxy["utc"]
    client = isolated_proxy["client"]

    fsm = DualTrackFSM(run_id="phase4_fail_closed", monotonic_fn=mono_fsm)
    # Deliberately configure wrong policy version v0 -> proxy rejects 401
    executor = AuthorizedFastPathExecutor(
        utc_now_fn=utc,
        proxy_client=client,
        validity_sec=30.0,
        policy_version="v0",
    )
    sim = FastPathSimulator(fsm=fsm, executor=executor)

    mono_fsm.advance(5.0)
    utc.advance(5.0)
    assert sim.step(TickObservation(5.0, 40.0, 0.0, 1.0, "CLEAN", model_prob=0.98)) == FSMState.PRE_BREACH_WARNING

    mono_fsm.advance(5.0)
    utc.advance(5.0)
    final_state = sim.step(
        TickObservation(10.0, 40.0, 0.0, 1.0, "CLEAN", model_prob=0.98, order_queue_slope_items_per_sec=7.0),
        features={"order_queue_slope_items_per_sec": 7.0},
    )
    assert final_state == FSMState.ESCALATED_MANUAL
    assert len(executor.traces) == 1
    assert executor.traces[0].accepted is False
    assert executor.traces[0].http_status == 401
    assert len(proxy_main.ledger.blocks) == 0
