"""
AhjinFlow S9-A Phase 5: Deterministic Slow-Path Recovery Simulator (No Live Containers / No LLM).

Orchestrates the complete slow-path workflow:
  1. Watchdog breach -> TRIGGERED -> SUPPRESSED or INVESTIGATING
  2. Deterministic RCA (`FrozenServiceLocalizer` or supplied ranking) within 90s budget
  3. Recovery plan snapshot (`SPlanSnapshot`) -> AWAITING_APPROVAL (120s budget)
  4. Operator Ed25519 approval (`OperatorSimulator`, Unix Epoch UTC) + Stale-Plan Guard
  5. Dry-run proxy dispatch (`platform_core.proxy.main.app`, 30s budget) with atomic nonce & HMAC ledger
  6. Independent VERIFYING (90s clock = 15s warmup + 60s CleanWindow) -> RESOLVED
  7. 600s reopen guard: <= 2 reopens -> INVESTIGATING; > 2 -> ESCALATED_MANUAL
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from platform_core.fsm.dual_track import (
    DualTrackFSM,
    FSMState,
    SPlanSnapshot,
    TickObservation,
    evaluate_stale_plan_guard,
    is_telemetry_valid_and_fresh,
)
from platform_core.fsm.s8_predictor import FrozenServiceLocalizer
from platform_core.ledger.operator_sim import (
    ClockSecurityGuard,
    OperatorSimulator,
    sha256_canonical_hex,
    verify_approval_signature,
)
from platform_core.proxy import main as proxy_main


_SERVICE_TO_ACTION = {
    "order-service": ("RESTART_CONTAINER", "order-service"),
    "payment-service": ("RESTART_CONTAINER", "payment-service"),
    "inventory-service": ("RESTART_CONTAINER", "inventory-service"),
    "gateway": ("THROTTLE_ENDPOINT", "gateway"),
}


@dataclass(frozen=True)
class RecoveryDispatchOutcome:
    """Simulated slow-path execution result (never restarts real services)."""

    success: bool = True
    http_status: int = 204
    healthz_restore_delay_sec: float = 0.0
    detail: str = "simulated_slow_recovery_ok"
    nonce: Optional[str] = None


@dataclass(frozen=True)
class RecordedSlowPathStep:
    """Audit record for a completed slow-path RCA / approval / dispatch step."""

    seq: int
    incident_id: Optional[str]
    plan_id: str
    rca_top_service: str
    action: str
    target_service: str
    approved: bool
    signature_valid: bool
    stale_aborted: bool
    dispatched: bool
    http_status: Optional[int]
    nonce: Optional[str]
    resulting_state: str
    detail: str


class SlowPathRecoverySimulator:
    """
    Deterministic closed-loop orchestrator for S9-A Slow-Path Recovery.
    Keeps FSM monotonic durations decoupled from Unix Epoch UTC operator tickets,
    routes restart authorizations through independent proxy verification in dry-run mode,
    and requires independent VERIFYING (15s warmup + 60s CleanWindow) before RESOLVED.
    """

    def __init__(
        self,
        fsm: DualTrackFSM,
        *,
        operator: Optional[OperatorSimulator] = None,
        localizer: Optional[FrozenServiceLocalizer] = None,
        proxy_client: Optional[TestClient] = None,
        utc_now_fn: Callable[[], float] = time.time,
        clock_guard: Optional[ClockSecurityGuard] = None,
        dry_run_reset: bool = True,
    ):
        self.fsm = fsm
        self.operator = operator or OperatorSimulator(operator_id="op_sec_01", key_id="key_2026_q4")
        self.localizer = localizer
        self.proxy_client = proxy_client or TestClient(proxy_main.app)
        self.utc_now_fn = utc_now_fn
        self.clock_guard = clock_guard or proxy_main.clock_guard
        self.dry_run_reset = dry_run_reset
        self.records: List[RecordedSlowPathStep] = []
        self._last_valid_tick: Optional[TickObservation] = None

    def step_tick(
        self,
        tick: TickObservation,
        *,
        upstream_parent_incident_id: Optional[str] = None,
    ) -> FSMState:
        """Advances watchdog, stage timeouts, warmup & CleanWindow, and 600s reopen guard."""
        prev_t = self._last_valid_tick.t_rel_sec if self._last_valid_tick is not None else None
        if is_telemetry_valid_and_fresh(tick, prev_t_rel_sec=prev_t):
            self._last_valid_tick = tick
        return self.fsm.on_tick(tick, upstream_parent_incident_id=upstream_parent_incident_id)

    def complete_rca_and_propose_plan(
        self,
        *,
        window_features: Optional[Sequence[Mapping[str, Any]]] = None,
        fallback_service: str = "order-service",
        p95_snap_ms: Optional[float] = None,
        r_snap: Optional[float] = None,
    ) -> Optional[SPlanSnapshot]:
        """
        Runs deterministic RCA (FrozenServiceLocalizer when `window_features` provided) and builds SPlanSnapshot.
        Returns None if INVESTIGATING timed out or was cancelled.
        """
        if self.fsm.state != FSMState.INVESTIGATING:
            raise RuntimeError(f"Expected INVESTIGATING, got {self.fsm.state}")

        if window_features and self.localizer is not None:
            ranked = self.localizer.rank_services(window_features)
            top_service = ranked[0][0] if ranked else fallback_service
        else:
            top_service = fallback_service

        action, target_service = _SERVICE_TO_ACTION.get(
            top_service, ("RESTART_CONTAINER", fallback_service)
        )

        p95_m, r_m, _ = self.fsm.clean_tracker.window_means()
        resolved_p95 = float(p95_snap_ms if p95_snap_ms is not None else (p95_m if p95_m is not None else (self._last_valid_tick.p95_ms if self._last_valid_tick else 150.0)))
        resolved_r = float(r_snap if r_snap is not None else (r_m if r_m is not None else (self._last_valid_tick.defect_ratio_r if self._last_valid_tick else 0.05)))

        state_snap_obj = {
            "run_id": self.fsm.run_id,
            "incident_id": self.fsm.incident_id,
            "flap_count": self.fsm.flap_count,
            "rca_top_service": top_service,
            "action": action,
            "target_service": target_service,
            "p95_snap_ms": resolved_p95,
            "r_snap": resolved_r,
        }
        state_hash = sha256_canonical_hex(state_snap_obj)
        inc_tag = self.fsm.incident_id or "inc_unknown"
        plan_id = hashlib.sha256(
            f"slow_plan:{inc_tag}:{self.fsm.flap_count}:{target_service}:{state_hash}".encode("utf-8")
        ).hexdigest()[:24]

        plan = SPlanSnapshot(
            plan_id=plan_id,
            state_snapshot_hash=state_hash,
            action=action,
            target_service=target_service,
            p95_snap_ms=resolved_p95,
            r_snap=resolved_r,
        )
        new_state = self.fsm.on_rca_plan_ready(top_service, plan)
        if new_state != FSMState.AWAITING_APPROVAL:
            return None
        return plan

    def request_approval_and_execute(
        self,
        latest_tick: TickObservation,
        *,
        approved: bool = True,
        ticket_validity_sec: float = 120.0,
        ticket_mutator: Optional[Callable[[Dict[str, Any]], None]] = None,
        outcome_override: Optional[RecoveryDispatchOutcome] = None,
        check_fresh_telemetry: bool = True,
    ) -> FSMState:
        """
        Obtains signed Ed25519 operator approval, checks clock health & signature,
        revalidates telemetry & Stale-Plan Guard immediately before execution,
        and dispatches recovery through independent proxy verification (dry-run).
        """
        if self.fsm.state != FSMState.AWAITING_APPROVAL or self.fsm.active_plan is None:
            raise RuntimeError(f"Expected AWAITING_APPROVAL with active_plan, got {self.fsm.state}")

        plan = self.fsm.active_plan
        payload_hash = sha256_canonical_hex(
            {
                "plan_id": plan.plan_id,
                "action": plan.action,
                "target_service": plan.target_service,
                "state_snapshot_hash": plan.state_snapshot_hash,
            }
        )

        ticket: Optional[Dict[str, Any]] = None
        nonce: Optional[str] = None
        sig_valid = False
        reason = ""

        # Check fresh telemetry before permitting approval -> execution
        prev_t = self._last_valid_tick.t_rel_sec if self._last_valid_tick is not None else None
        if check_fresh_telemetry and not is_telemetry_valid_and_fresh(latest_tick, prev_t_rel_sec=None):
            # Missing or non-finite telemetry fails closed (cannot dispatch)
            st = self.fsm.on_approval_decision(
                approved=False,
                signature_valid=False,
                p95_now_ms=0.0,
                r_now=1.0,
                reason="missing_or_invalid_telemetry_before_exec",
            )
            self._record(plan, approved=False, sig_valid=False, stale=False, dispatched=False, status=None, nonce=None, state=st, detail="missing_or_invalid_telemetry")
            return st

        if approved:
            ticket = self.operator.sign_approval_plan(
                plan_id=plan.plan_id,
                payload_hash=payload_hash,
                state_hash=plan.state_snapshot_hash,
                validity_sec=ticket_validity_sec,
            )
            if ticket_mutator is not None:
                ticket_mutator(ticket)

            sync_ok, _, sync_msg = self.clock_guard.check_clock_health()
            if not sync_ok:
                sig_valid = False
                reason = sync_msg
            else:
                try:
                    pub_bytes = bytes.fromhex(ticket["public_key_hex"])
                    sig_valid = (
                        verify_approval_signature(ticket, pub_bytes)
                        and ticket["auth_data"].get("approved_payload_hash") == payload_hash
                        and ticket["auth_data"].get("state_snapshot_hash") == plan.state_snapshot_hash
                        and ticket["auth_data"].get("plan_id") == plan.plan_id
                    )
                    reason = "ok" if sig_valid else "invalid_signature_or_binding"
                    nonce = ticket["auth_data"].get("nonce")
                except Exception:
                    sig_valid = False
                    reason = "malformed_ticket"
        else:
            reason = "operator_rejected"

        # Approval + Stale-Plan Guard transition
        st = self.fsm.on_approval_decision(
            approved=approved,
            signature_valid=sig_valid,
            p95_now_ms=latest_tick.p95_ms,
            r_now=latest_tick.defect_ratio_r,
            nonce=nonce,
            reason=reason,
        )
        if st != FSMState.EXECUTING_RECOVERY:
            stale = any(
                ev.guard_reason == "STALE_PLAN" for ev in self.fsm.events[-2:]
            )
            self._record(
                plan,
                approved=approved,
                sig_valid=sig_valid,
                stale=stale,
                dispatched=False,
                status=None,
                nonce=nonce,
                state=st,
                detail=reason if reason != "ok" else ("STALE_PLAN" if stale else "approval_halted"),
            )
            return st

        # Final pre-dispatch Stale-Plan Guard check (catches drift right before execution)
        if evaluate_stale_plan_guard(latest_tick.p95_ms, latest_tick.defect_ratio_r, plan):
            st = self.fsm.on_recovery_dispatch_result(
                success=False,
                http_status=409,
                nonce=nonce,
                detail="STALE_PLAN_PRE_DISPATCH",
            )
            self._record(plan, approved=True, sig_valid=True, stale=True, dispatched=False, status=409, nonce=nonce, state=st, detail="STALE_PLAN_PRE_DISPATCH")
            return st

        # Dispatch simulated/dry-run recovery
        if outcome_override is not None:
            out = outcome_override
        elif plan.action == "RESTART_CONTAINER" and plan.target_service in proxy_main.SERVICE_PORTS:
            assert ticket is not None
            if self.dry_run_reset:
                mock_resp = MagicMock()
                mock_resp.status_code = 200
                with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=mock_resp)):
                    resp = self.proxy_client.post(
                        f"/containers/{plan.target_service}/restart",
                        json={"ticket": ticket},
                    )
            else:
                resp = self.proxy_client.post(
                    f"/containers/{plan.target_service}/restart",
                    json={"ticket": ticket},
                )
            ok = resp.status_code in (200, 204)
            detail = "proxy_slow_recovery_ok" if ok else str(resp.json().get("detail", resp.text))
            out = RecoveryDispatchOutcome(success=ok, http_status=resp.status_code, detail=detail, nonce=nonce)
        else:
            out = RecoveryDispatchOutcome(success=True, http_status=200, detail="simulated_throttle_recovery_ok", nonce=nonce)

        st = self.fsm.on_recovery_dispatch_result(
            success=out.success,
            http_status=out.http_status,
            nonce=out.nonce or nonce,
            detail=out.detail,
        )
        self._record(
            plan,
            approved=True,
            sig_valid=True,
            stale=False,
            dispatched=out.success,
            status=out.http_status,
            nonce=nonce,
            state=st,
            detail=out.detail,
        )
        return st

    def _record(
        self,
        plan: SPlanSnapshot,
        *,
        approved: bool,
        sig_valid: bool,
        stale: bool,
        dispatched: bool,
        status: Optional[int],
        nonce: Optional[str],
        state: FSMState,
        detail: str,
    ) -> None:
        self.records.append(
            RecordedSlowPathStep(
                seq=len(self.records) + 1,
                incident_id=self.fsm.incident_id,
                plan_id=plan.plan_id,
                rca_top_service=self.fsm.rca_top_service or plan.target_service,
                action=plan.action,
                target_service=plan.target_service,
                approved=approved,
                signature_valid=sig_valid,
                stale_aborted=stale,
                dispatched=dispatched,
                http_status=status,
                nonce=nonce,
                resulting_state=state.value,
                detail=detail,
            )
        )

    def format_transition_trace(self) -> List[str]:
        """Returns readable line-by-line slow-path state transition trace for reporting."""
        return [
            f"t={e.t_rel_sec:6.1f}s ({e.from_state} -> {e.to_state}) "
            f"[{e.guard_reason}] rca={e.rca_top_service} action={e.action} "
            f"target={e.target_service} flap={e.flap_count}"
            for e in self.fsm.events
        ]
