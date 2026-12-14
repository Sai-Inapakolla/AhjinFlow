"""
AhjinFlow S9-A Phase 4: Authorized Fast-Path Security Bridge (No Live Containers / No LLM).

Wires DualTrackFSM fast-path decisions to:
  1. Single Ed25519 signing authority (`OperatorSimulator` with `AHJINFLOW_RECOVERY_AUTH_V1:`)
  2. Strict Unix Epoch UTC ticket issuance (`utc_now_fn`) decoupled from FSM `monotonic()` clock
  3. Independent proxy verification (`platform_core.proxy.main.app`) for RESTART_CONTAINER
     and independent policy verification (`verify_s9a_ticket`) for THROTTLE_ENDPOINT
  4. Non-destructive dry-run transport stub so Phase 4 never executes real container restarts
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from platform_core.fsm.dual_track import DualTrackFSM, FastPathAction, TickObservation
from platform_core.fsm.fast_path_sim import SimulatedOutcome
from platform_core.ledger.operator_sim import (
    ClockSecurityGuard,
    FAST_PATH_DEFAULT_TTL_SEC,
    OperatorSimulator,
    POLICY_VERSION_V1,
    sha256_canonical_hex,
    verify_s9a_ticket,
)
from platform_core.proxy import main as proxy_main


def build_fsm_state_snapshot(
    fsm: DualTrackFSM,
    tick: TickObservation,
    features: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds canonical immutable state snapshot bound into S9-A ticket state_snapshot_hash."""
    feat_hash = sha256_canonical_hex(features if features is not None else {})
    return {
        "run_id": fsm.run_id,
        "incident_id": fsm.incident_id,
        "state": fsm.state.value,
        "t_rel_sec": float(tick.t_rel_sec),
        "p95_ms": float(tick.p95_ms),
        "defect_ratio_r": float(tick.defect_ratio_r),
        "goodput_g": float(tick.goodput_g),
        "model_prob": float(tick.model_prob) if tick.model_prob is not None else None,
        "feature_snapshot_hash": feat_hash,
    }


@dataclass(frozen=True)
class TicketTraceRecord:
    """Captured audit trace of ticket issuance and independent proxy/verifier decision."""

    seq: int
    incident_id: Optional[str]
    action: str
    target_service: str
    heuristic: str
    policy_version: str
    nonce: str
    issued_at_utc: float
    expires_at_utc: float
    ttl_sec: float
    plan_id: str
    feature_snapshot_hash: str
    state_snapshot_hash: str
    approved_payload_hash: str
    http_status: int
    accepted: bool
    detail: str
    ticket: Dict[str, Any]
    fsm_state_snapshot: Dict[str, Any]

    def format_summary(self) -> str:
        status_label = "ACCEPTED" if self.accepted else "REJECTED"
        return (
            f"[#{self.seq}] {status_label} HTTP={self.http_status} action={self.action} "
            f"target={self.target_service} heuristic={self.heuristic} policy={self.policy_version} "
            f"nonce={self.nonce[:8]}.. ttl={self.ttl_sec:.1f}s "
            f"exp_utc={self.expires_at_utc:.3f} detail={self.detail}"
        )


class AuthorizedFastPathExecutor:
    """
    Phase 4 executor signing S9-A Ed25519 tickets and routing them through independent
    proxy verification (`platform_core.proxy.main.app`) in dry-run mode (zero real restarts).
    """

    def __init__(
        self,
        *,
        signer: Optional[OperatorSimulator] = None,
        utc_now_fn: Callable[[], float] = time.time,
        proxy_client: Optional[TestClient] = None,
        validity_sec: float = FAST_PATH_DEFAULT_TTL_SEC,
        policy_version: str = POLICY_VERSION_V1,
        clock_guard: Optional[ClockSecurityGuard] = None,
        dry_run_reset: bool = True,
        restart_healthz_latency_sec: float = 1.5,
    ):
        self.signer = signer or OperatorSimulator(
            operator_id="system:fast_path_policy_v1",
            key_id="fast_path_policy_v1_key",
        )
        self.utc_now_fn = utc_now_fn
        self.proxy_client = proxy_client or TestClient(proxy_main.app)
        self.validity_sec = float(validity_sec)
        self.policy_version = policy_version
        self.clock_guard = clock_guard or proxy_main.clock_guard
        self.dry_run_reset = dry_run_reset
        self.restart_healthz_latency_sec = restart_healthz_latency_sec
        self.traces: List[TicketTraceRecord] = []

    def execute_with_context(
        self,
        action: FastPathAction,
        *,
        fsm: DualTrackFSM,
        tick: TickObservation,
        features: Optional[Mapping[str, Any]] = None,
        ticket_mutator: Optional[Callable[[Dict[str, Any], Dict[str, Any]], None]] = None,
    ) -> SimulatedOutcome:
        incident_id = fsm.incident_id or "inc_unknown"
        feat_dict = dict(features) if features is not None else {}
        state_snap = build_fsm_state_snapshot(fsm, tick, feat_dict)

        ticket = self.signer.sign_s9a_ticket(
            action=action.action,
            heuristic=action.heuristic,
            incident_id=incident_id,
            target_service=action.target_service,
            feature_snapshot=feat_dict,
            fsm_state_snapshot=state_snap,
            policy_version=self.policy_version,
            validity_sec=self.validity_sec,
            utc_now_fn=self.utc_now_fn,
        )

        if ticket_mutator is not None:
            ticket_mutator(ticket, state_snap)

        auth = ticket["auth_data"]
        signer_utc = float(self.utc_now_fn())

        if action.action == "RESTART_CONTAINER":
            req_body = {
                "ticket": ticket,
                "fast_path_heuristic": action.heuristic,
                "fsm_state_snapshot": state_snap,
                "signer_utc": signer_utc,
            }
            if self.dry_run_reset:
                mock_resp = MagicMock()
                mock_resp.status_code = 200
                with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
                    resp = self.proxy_client.post(
                        f"/containers/{action.target_service}/restart",
                        json=req_body,
                    )
            else:
                resp = self.proxy_client.post(
                    f"/containers/{action.target_service}/restart",
                    json=req_body,
                )

            accepted = resp.status_code in (200, 204)
            detail = "proxy_verified_ok" if accepted else str(resp.json().get("detail", resp.text))
            http_status = resp.status_code
            healthz_latency: Optional[float] = self.restart_healthz_latency_sec if accepted else None
        else:
            # Priority 1 THROTTLE_ENDPOINT (gateway is excluded from proxy container restarts;
            # verify independent S9-A policy ticket before simulated throttle).
            ver = verify_s9a_ticket(
                ticket,
                expected_target=action.target_service,
                expected_action="THROTTLE_ENDPOINT",
                expected_policy_version=self.policy_version,
                request_heuristic=action.heuristic,
                fsm_state_snapshot=state_snap,
                signer_utc=signer_utc,
                clock_guard=self.clock_guard,
            )
            accepted = ver.valid and proxy_main.nonce_registry.try_consume_once(auth["nonce"])
            http_status = 200 if accepted else (400 if ver.valid else ver.status_code)
            detail = ver.reason if not accepted else "gateway_policy_ticket_verified"
            healthz_latency = None

        self.traces.append(
            TicketTraceRecord(
                seq=len(self.traces) + 1,
                incident_id=incident_id,
                action=action.action,
                target_service=action.target_service,
                heuristic=action.heuristic,
                policy_version=str(auth.get("policy_version", "")),
                nonce=str(auth.get("nonce", "")),
                issued_at_utc=float(auth.get("issued_at", signer_utc)),
                expires_at_utc=float(auth.get("expires_at", 0.0)),
                ttl_sec=float(auth.get("expires_at", 0.0)) - float(auth.get("issued_at", signer_utc)),
                plan_id=str(auth.get("plan_id", "")),
                feature_snapshot_hash=str(auth.get("feature_snapshot_hash", "")),
                state_snapshot_hash=str(auth.get("state_snapshot_hash", "")),
                approved_payload_hash=str(auth.get("approved_payload_hash", "")),
                http_status=http_status,
                accepted=accepted,
                detail=detail,
                ticket=ticket,
                fsm_state_snapshot=state_snap,
            )
        )
        return SimulatedOutcome(
            success=accepted,
            http_status=http_status,
            restart_healthz_latency_sec=healthz_latency,
            detail=detail,
            nonce=str(auth.get("nonce", "")) if accepted else None,
        )
