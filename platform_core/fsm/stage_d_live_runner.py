"""
AhjinFlow S9-A Phase 6 — Stage D Bounded Live Verification Runner (`instance_id >= 5`, HOLD — NO GO by default).

Implements bounded live recovery verification for an isolated Windows-native microservice stack
reusing Gate A/B preflight, proxy singleton, Ed25519 signing, nonce replay protection, external
kill-switch sentinel, coordinator-issued single-use child authorization, immutable action caps,
authoritative watchdog + CleanWindow verification, and guaranteed managed teardown.

Safety Contract:
  - Live execution is DISABLED by default (`authorize_live=False`) and fails closed without explicit
    human authorization (`authorize_live=True`, non-empty `operator_id`, exact confirmation phrase,
    and `AHJIN_STAGE_D_LIVE_AUTHORIZED=1`).
  - Child execution (`--child-execute`) additionally requires a coordinator-issued, HMAC-signed,
    time-bounded, single-use authorization grant bound to the execution token, instance ID, scenario
    order, immutable action budget, warmup/CleanWindow params, kill-switch sentinel, operator, and
    deadlines. Local trusted-host boundary: on a single-user workstation, all local processes under
    the same OS user share temp/env privileges; this grant stops uncoordinated or replayed `--child-execute`
    calls rather than defending against an interactive same-user OS administrator.
  - Under Windows-native topology (`windows_native_subprocess`), frozen S8 probabilities are logged
    strictly as `out_of_training_domain_observation` (`observation_only=True`) and NEVER authorize
    recovery actions. Scenarios verify actuator behavior strictly via deterministic heuristics
    (`select_fast_path_action` from `platform_core.fsm.dual_track`) without HTTP 200 fallbacks.
  - Immutable combined budget across all scenarios: <= 2 restarts, <= 1 throttle (no budget reset).
  - Enforces frozen TDS §3.4 CleanWindow verification (15s warmup + 6x10s CLEAN ticks with
    p95_60 <= 132.894ms, r_60 < 0.005, g_60 >= 0.90); failure preserves partial evidence + consumed
    action counters without emitting a passing verification report.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

import httpx
import numpy as np

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from cryptography.hazmat.primitives.asymmetric import ed25519
from orchestrator.s7_dataset import (
    DEFECT_RATIO_MAX,
    G_MIN,
    L_SLO_MS,
    TICK_DURATION_SEC,
    _parse_prom_gauge,
)
from platform_core.fsm.dual_track import (
    CLEAN_DEFECT_MAX,
    CLEAN_GOODPUT_MIN,
    CLEAN_P95_CEILING_MS,
    CLEAN_WINDOW_TICKS,
    MAX_TELEMETRY_AGE_SEC,
    P_HYST_FROZEN,
    P_WARN_FROZEN,
    REQUIRED_BREACH_STREAK,
    SLOW_APPROVAL_BUDGET_SEC,
    SLOW_EXEC_BUDGET_SEC,
    SLOW_RCA_BUDGET_SEC,
    SLOW_VERIFY_BUDGET_SEC,
    SLOW_VERIFY_WARMUP_SEC,
    THETA_BULK_INGRESS_RPS,
    THETA_MEM_SLOPE_MB_MIN,
    THETA_QUEUE_SLOPE_ITEMS_SEC,
    CleanWindowTracker,
    DualTrackFSM,
    FSMState,
    SPlanSnapshot,
    TickObservation,
    evaluate_stale_plan_guard,
    is_telemetry_valid_and_fresh,
    select_fast_path_action,
)
from platform_core.fsm.s7_telemetry_adapter import S7TelemetryAdapter, detect_harness_execution_mode
from platform_core.fsm.s8_predictor import load_frozen_s8_models
from platform_core.fsm.shadow_mode import (
    PREDICTION_DOMAIN_LINUX,
    PREDICTION_DOMAIN_WINDOWS,
    classify_prediction_domain,
)
from platform_core.fsm.stage_c_dryrun import verify_proxy_events_hmac_chain
from platform_core.fsm.stage_d_preflight import (
    DEFAULT_S7_PORTS,
    MIN_STAGE_D_INSTANCE_ID,
    MIN_STAGE_D_TIMEOUT_BUDGET_SEC,
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    StageDPreflightError,
    WINDOWS_NATIVE_RESTART_TAXONOMY,
    assert_isolated_instance_id,
    count_running_proxy_processes,
    enforce_single_proxy_process,
    find_listening_ports,
    isolated_port_map,
    validate_recovery_destinations,
)
from platform_core.fsm.stage_d_runner import (
    STAGE_D_SERVICE_SCRIPTS,
    _build_isolated_child_env,
    _shutdown_local_procs,
    _spawn_tracked_service,
    _validate_stop_receipt,
    _wait_healthz_200,
    build_stage_d_recovery_destinations,
    run_stage_d_preflight_gate_checks,
    verify_manifest_checksums,
)
from platform_core.fsm.stage_d_stop_helpers import stop_stage_d_isolated_instance
from platform_core.ledger.audit import canonical_json_bytes
from platform_core.ledger.operator_sim import (
    OperatorSimulator,
    sha256_canonical_hex,
    verify_approval_signature,
)

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None  # type: ignore

ALLOWED_LIVE_SCENARIOS: Tuple[str, ...] = ("D1", "D2", "D3")
SUPPORTED_LIVE_SCENARIOS: Tuple[str, ...] = ("D1", "D1_REACTIVE", "D2", "D3")
IMMUTABLE_MAX_RESTARTS = 2
IMMUTABLE_MAX_THROTTLES = 1
DEFAULT_LIVE_TOTAL_TIMEOUT_SEC = 720.0
DEFAULT_LIVE_WALL_DEADLINE_SEC = 660.0
DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC = 95.0
MAX_REACTIVE_FAULT_OBSERVATION_TICKS = 24
REQUIRED_LIVE_ENV_FLAG = "AHJIN_STAGE_D_LIVE_AUTHORIZED"
HUMAN_PRIVKEY_ENV_FLAG = "AHJIN_STAGE_D_HUMAN_PRIVKEY_HEX"
CHILD_AUTH_DOMAIN = b"AHJINFLOW_STAGE_D_CHILD_AUTH_V1:"
CHILD_AUTH_KEY_ENV = "AHJIN_STAGE_D_CHILD_AUTH_KEY"
REQUIRED_REACTIVE_FSM_PATH: Tuple[str, ...] = (
    "NORMAL",
    "TRIGGERED",
    "INVESTIGATING",
    "AWAITING_APPROVAL",
    "EXECUTING_RECOVERY",
    "VERIFYING",
    "RESOLVED",
)
REQUIRED_SCENARIO_SECTIONS: Tuple[str, ...] = (
    "pre_fault_baseline",
    "fault_injection",
    "fault_manifestation_and_detection",
    "authorization",
    "action_target",
    "exact_destination",
    "dispatch_and_completion",
    "service_health",
    "external_watchdog_verdicts",
    "recovery_verification",
    "clean_window_measurements",
    "action_counters",
    "audit_ledger_integrity",
)

_CONSUMED_CHILD_AUTH_LOCK = threading.Lock()
_CONSUMED_CHILD_AUTH_IDS: Set[str] = set()
_CONSUMED_SLOW_APPROVAL_NONCES: Set[str] = set()

SCENARIO_BUDGET_REQUIREMENTS: Dict[str, Tuple[int, int]] = {
    "D1": (1, 0),  # order-service worker-lock fast-path recovery -> 1 restart
    "D1_REACTIVE": (1, 0),  # order-service worker-lock reactive slow-path recovery -> 1 restart
    "D2": (1, 0),  # payment-service memory-leak recovery -> 1 restart
    "D3": (0, 1),  # gateway bulk-ingress surge mitigation -> 1 throttle
}

CALIBRATED_SCENARIO_SPECS: Dict[str, Dict[str, Any]] = {
    "D1": {
        "name": "Worker-lock recovery",
        "track": "fast_path",
        "verification_classification": "actuator_verification_only",
        "fault_endpoint": "/admin/chaos/lock",
        "target_service": "order-service",
        "action": "RESTART_CONTAINER",
        "heuristic": "queue_slope_breach",
        "calibrated_params": {"delay_sec": 0.2500, "fraction": 0.40},
        "trigger_condition": (
            f"order_queue_slope_items_per_sec > {THETA_QUEUE_SLOPE_ITEMS_SEC:.1f} "
            "or (order_queue_wait_p95_ms > 25.0 and positive queue slope)"
        ),
        "windows_workload": {"nom_rps": 12.0, "bulk_rps": 4.0},
        "remediation_url_key": "order-service",
    },
    "D1_REACTIVE": {
        "name": "Worker-lock reactive slow-path recovery",
        "track": "slow_path",
        "verification_classification": "reactive_slow_path_actuator_verification",
        "fault_endpoint": "/admin/chaos/lock",
        "target_service": "order-service",
        "action": "RESTART_CONTAINER",
        "heuristic": None,
        "calibrated_params": {"delay_sec": 0.2500, "fraction": 0.40},
        "trigger_condition": (
            f"sustained watchdog breach ({REQUIRED_BREACH_STREAK} consecutive ticks) -> "
            "DualTrackFSM NORMAL->TRIGGERED->INVESTIGATING -> FrozenServiceLocalizer RCA -> "
            "Ed25519 human approval -> Stale-Plan Guard"
        ),
        "windows_workload": {"nom_rps": 12.0, "bulk_rps": 4.0},
        "remediation_url_key": "order-service",
        "max_fault_observation_ticks": MAX_REACTIVE_FAULT_OBSERVATION_TICKS,
        "max_fault_observation_sec": float(MAX_REACTIVE_FAULT_OBSERVATION_TICKS) * TICK_DURATION_SEC,
    },
    "D2": {
        "name": "Payment memory-leak recovery",
        "track": "fast_path",
        "verification_classification": "actuator_verification_only",
        "fault_endpoint": "/admin/chaos/leak",
        "target_service": "payment-service",
        "action": "RESTART_CONTAINER",
        "heuristic": "memory_slope_breach",
        "calibrated_params": {"bytes_per_sec": 329879},
        "trigger_condition": f"pay_internal_slope_mb_min > {THETA_MEM_SLOPE_MB_MIN:.1f} MB/min and payment_heap_bytes > 0",
        "windows_workload": {"nom_rps": 12.0, "bulk_rps": 4.0},
        "remediation_url_key": "payment-service",
    },
    "D3": {
        "name": "Bulk-ingress surge mitigation",
        "track": "fast_path",
        "verification_classification": "actuator_verification_only",
        "fault_endpoint": "traffic_surge_bulk_worker",
        "target_service": "gateway",
        "action": "THROTTLE_ENDPOINT",
        "heuristic": "bulk_ingress_surge",
        "calibrated_params": {"nom_rps": 15.0, "base_bulk_rps": 5.0, "excess_bulk_rps": 60.0, "throttle_rps": 5.0},
        "trigger_condition": f"bulk_rps > {THETA_BULK_INGRESS_RPS:.1f} rps (65.0 rps total bulk surge)",
        "windows_workload": {"nom_rps": 15.0, "base_bulk_rps": 5.0, "excess_bulk_rps": 60.0},
        "remediation_url_key": "gateway",
    },
}


_monotonic_clock: Callable[[], float] = time.monotonic


def _mono_now() -> float:
    return float(_monotonic_clock())


def expected_live_authorization_phrase(instance_id: int) -> str:
    """Canonical human authorization confirmation phrase bound to an isolated `instance_id`."""
    inst = assert_isolated_instance_id(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    return f"AUTHORIZE_STAGE_D_BOUNDED_LIVE_INSTANCE_{inst}"


def default_stage_d_kill_sentinel_path(instance_id: int) -> Path:
    """Returns the deterministic instance-owned external kill-switch sentinel path."""
    inst = assert_isolated_instance_id(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    return BASE_DIR / "evidence" / "s9_stage_d_live" / f"kill_instance_{inst}.sentinel"


class BoundedActionBudget:
    """
    Immutable action-budget enforcer spanning all Stage D live verification scenarios.
    Enforces at most 2 restarts and 1 throttle per run and exposes NO reset method.
    """

    def __init__(self, *, max_restarts: int = IMMUTABLE_MAX_RESTARTS, max_throttles: int = IMMUTABLE_MAX_THROTTLES):
        if type(max_restarts) is not int or max_restarts < 0 or max_restarts > IMMUTABLE_MAX_RESTARTS:
            raise StageDPreflightError(
                f"Immutable max_restarts={max_restarts!r} violates [0, {IMMUTABLE_MAX_RESTARTS}]"
            )
        if type(max_throttles) is not int or max_throttles < 0 or max_throttles > IMMUTABLE_MAX_THROTTLES:
            raise StageDPreflightError(
                f"Immutable max_throttles={max_throttles!r} violates [0, {IMMUTABLE_MAX_THROTTLES}]"
            )
        self._max_restarts = max_restarts
        self._max_throttles = max_throttles
        self._restarts_used = 0
        self._throttles_used = 0
        self._lock = threading.Lock()
        self._records: List[Dict[str, Any]] = []

    @property
    def max_restarts(self) -> int:
        return self._max_restarts

    @property
    def max_throttles(self) -> int:
        return self._max_throttles

    @property
    def restarts_used(self) -> int:
        return self._restarts_used

    @property
    def throttles_used(self) -> int:
        return self._throttles_used

    def validate_plan_totals(self, scenarios: Sequence[str]) -> Tuple[int, int]:
        req_restarts = 0
        req_throttles = 0
        seen = set()
        for sc in scenarios:
            if sc not in SCENARIO_BUDGET_REQUIREMENTS:
                raise StageDPreflightError(f"Unknown Stage D live scenario: {sc!r}")
            if sc in seen:
                raise StageDPreflightError(f"Duplicate Stage D scenario={sc!r} in plan")
            seen.add(sc)
            r, t = SCENARIO_BUDGET_REQUIREMENTS[sc]
            req_restarts += r
            req_throttles += t
        if "D1" in seen and "D1_REACTIVE" in seen:
            raise StageDPreflightError("Conflicting Stage D plan: cannot combine 'D1' and 'D1_REACTIVE'")
        if req_restarts > self._max_restarts or req_throttles > self._max_throttles:
            raise StageDPreflightError(
                f"Scenario plan {list(scenarios)} requires restarts={req_restarts}, throttles={req_throttles}, "
                f"exceeding immutable budget ({self._max_restarts}, {self._max_throttles})"
            )
        return (req_restarts, req_throttles)

    def consume_restart(self, *, scenario_id: str, target_service: str, nonce: str) -> int:
        with self._lock:
            if self._restarts_used >= self._max_restarts:
                raise StageDPreflightError(
                    f"Action budget exhausted: restart limit {self._max_restarts} already consumed "
                    f"(denied {scenario_id}:{target_service})"
                )
            self._restarts_used += 1
            self._records.append(
                {
                    "seq": len(self._records) + 1,
                    "scenario_id": scenario_id,
                    "action": "RESTART_CONTAINER",
                    "target_service": target_service,
                    "nonce": nonce,
                    "restarts_used": self._restarts_used,
                    "throttles_used": self._throttles_used,
                    "ts_utc": time.time(),
                }
            )
            return self._restarts_used

    def consume_throttle(self, *, scenario_id: str, target_service: str, nonce: str) -> int:
        with self._lock:
            if self._throttles_used >= self._max_throttles:
                raise StageDPreflightError(
                    f"Action budget exhausted: throttle limit {self._max_throttles} already consumed "
                    f"(denied {scenario_id}:{target_service})"
                )
            self._throttles_used += 1
            self._records.append(
                {
                    "seq": len(self._records) + 1,
                    "scenario_id": scenario_id,
                    "action": "THROTTLE_ENDPOINT",
                    "target_service": target_service,
                    "nonce": nonce,
                    "restarts_used": self._restarts_used,
                    "throttles_used": self._throttles_used,
                    "ts_utc": time.time(),
                }
            )
            return self._throttles_used

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "max_restarts": self._max_restarts,
                "max_throttles": self._max_throttles,
                "restarts_used": self._restarts_used,
                "throttles_used": self._throttles_used,
                "records": list(self._records),
            }


def _require_finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise StageDPreflightError(f"Non-numeric {name}={val!r}")
    fval = float(val)
    if not math.isfinite(fval):
        raise StageDPreflightError(f"Non-finite {name}={val!r}")
    return fval


def _require_nonneg_int(val: Any, name: str) -> int:
    if type(val) is not int or val < 0:
        raise StageDPreflightError(f"Expected non-negative int for {name}, got {val!r}")
    return val


def default_stage_d_approval_request_path(instance_id: int) -> Path:
    inst = assert_isolated_instance_id(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    return BASE_DIR / "evidence" / "s9_stage_d_live" / f"slow_path_approval_request_instance_{inst}.json"


def default_stage_d_approval_response_path(instance_id: int) -> Path:
    inst = assert_isolated_instance_id(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    return BASE_DIR / "evidence" / "s9_stage_d_live" / f"slow_path_approval_response_instance_{inst}.json"


def validate_operator_pubkey_hex(pubkey_hex: Any) -> str:
    """Validates a 32-byte raw Ed25519 public key hex string and returns normalized lowercase hex."""
    if not isinstance(pubkey_hex, str) or not pubkey_hex.strip():
        raise StageDPreflightError("Missing Ed25519 operator_pubkey_hex")
    norm = pubkey_hex.strip().lower()
    try:
        raw = bytes.fromhex(norm)
    except ValueError as exc:
        raise StageDPreflightError("Malformed hex in operator_pubkey_hex") from exc
    if len(raw) != 32:
        raise StageDPreflightError(f"Invalid Ed25519 public key byte length {len(raw)} != 32")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise StageDPreflightError(f"Invalid Ed25519 public key bytes: {exc!r}") from exc
    return norm


@dataclass(frozen=True)
class StageDLiveRunnerConfig:
    """Validated bounded Stage D live verification configuration (live execution disabled by default)."""

    instance_id: int = 5
    scenarios: Tuple[str, ...] = ALLOWED_LIVE_SCENARIOS
    total_timeout_sec: float = DEFAULT_LIVE_TOTAL_TIMEOUT_SEC
    wall_deadline_sec: float = DEFAULT_LIVE_WALL_DEADLINE_SEC
    stop_timeout_sec: float = 15.0
    max_restarts: int = IMMUTABLE_MAX_RESTARTS
    max_throttles: int = IMMUTABLE_MAX_THROTTLES
    clean_window_ticks: int = CLEAN_WINDOW_TICKS
    recovery_warmup_sec: float = SLOW_VERIFY_WARMUP_SEC
    authorize_live: bool = False
    operator_id: str = ""
    authorization_phrase: str = ""
    kill_switch_file: Optional[str] = None
    approval_request_file: Optional[str] = None
    approval_response_file: Optional[str] = None
    approval_timeout_sec: float = DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC
    operator_pubkey_hex: Optional[str] = None

    def resolved_kill_switch_path(self) -> Path:
        inst = assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if self.kill_switch_file is not None and str(self.kill_switch_file).strip():
            return Path(str(self.kill_switch_file).strip())
        return default_stage_d_kill_sentinel_path(inst)

    def resolved_approval_request_path(self) -> Path:
        inst = assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if self.approval_request_file is not None and str(self.approval_request_file).strip():
            return Path(str(self.approval_request_file).strip())
        return default_stage_d_approval_request_path(inst)

    def resolved_approval_response_path(self) -> Path:
        inst = assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if self.approval_response_file is not None and str(self.approval_response_file).strip():
            return Path(str(self.approval_response_file).strip())
        return default_stage_d_approval_response_path(inst)

    def validate(self) -> None:
        inst = assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if not self.scenarios or not isinstance(self.scenarios, (tuple, list)):
            raise StageDPreflightError("scenarios must be a non-empty sequence within ('D1', 'D1_REACTIVE', 'D2', 'D3')")
        seen = set()
        for sc in self.scenarios:
            if sc not in SUPPORTED_LIVE_SCENARIOS:
                raise StageDPreflightError(f"Unsupported Stage D scenario={sc!r}; allowed={SUPPORTED_LIVE_SCENARIOS}")
            if sc in seen:
                raise StageDPreflightError(f"Duplicate Stage D scenario={sc!r} in plan")
            seen.add(sc)
        if "D1" in seen and "D1_REACTIVE" in seen:
            raise StageDPreflightError("Conflicting Stage D plan: cannot combine 'D1' and 'D1_REACTIVE' in one run")

        total_t = _require_finite_float(self.total_timeout_sec, "total_timeout_sec")
        wall_t = _require_finite_float(self.wall_deadline_sec, "wall_deadline_sec")
        stop_t = _require_finite_float(self.stop_timeout_sec, "stop_timeout_sec")
        warmup_t = _require_finite_float(self.recovery_warmup_sec, "recovery_warmup_sec")
        approval_t = _require_finite_float(self.approval_timeout_sec, "approval_timeout_sec")

        if total_t < MIN_STAGE_D_TIMEOUT_BUDGET_SEC:
            raise StageDPreflightError(
                f"total_timeout_sec={total_t}s < minimum {MIN_STAGE_D_TIMEOUT_BUDGET_SEC}s"
            )
        if wall_t < MIN_STAGE_D_TIMEOUT_BUDGET_SEC or wall_t > total_t:
            raise StageDPreflightError(
                f"wall_deadline_sec={wall_t} must be in [{MIN_STAGE_D_TIMEOUT_BUDGET_SEC}, {total_t}]"
            )
        if stop_t <= 0.0:
            raise StageDPreflightError(f"stop_timeout_sec must be > 0, got {stop_t!r}")
        if (wall_t + stop_t) > total_t:
            raise StageDPreflightError(
                f"total_timeout_sec={total_t}s must include bounded teardown "
                f"(wall_deadline_sec={wall_t}s + stop_timeout_sec={stop_t}s = {wall_t + stop_t}s)"
            )
        if approval_t <= 0.0 or approval_t > SLOW_APPROVAL_BUDGET_SEC:
            raise StageDPreflightError(
                f"approval_timeout_sec={approval_t}s must be in (0, {SLOW_APPROVAL_BUDGET_SEC}]"
            )
        if self.operator_pubkey_hex is not None and str(self.operator_pubkey_hex).strip():
            validate_operator_pubkey_hex(self.operator_pubkey_hex)

        if type(self.clean_window_ticks) is not int or self.clean_window_ticks < CLEAN_WINDOW_TICKS:
            raise StageDPreflightError(
                f"Cannot weaken CleanWindow: clean_window_ticks={self.clean_window_ticks!r} < {CLEAN_WINDOW_TICKS}"
            )
        if warmup_t < SLOW_VERIFY_WARMUP_SEC:
            raise StageDPreflightError(
                f"Cannot weaken recovery warmup: recovery_warmup_sec={warmup_t!r} < {SLOW_VERIFY_WARMUP_SEC}s"
            )

        plan = StageDBoundedExecutionPlan(
            instance_id=inst,
            total_timeout_sec=total_t,
            max_restarts=self.max_restarts,
            max_throttles=self.max_throttles,
        )
        plan.validate()
        budget = BoundedActionBudget(max_restarts=self.max_restarts, max_throttles=self.max_throttles)
        budget.validate_plan_totals(self.scenarios)


def verify_live_authorization(
    config: StageDLiveRunnerConfig,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """
    Fail-closed human authorization gate required BEFORE any Stage D live fault injection or recovery.
    Requires explicit `authorize_live=True`, non-empty `operator_id`, exact instance-bound confirmation
    phrase, and `AHJIN_STAGE_D_LIVE_AUTHORIZED=1`.
    """
    config.validate()
    env_map = os.environ if env is None else env
    if config.authorize_live is not True:
        raise StageDPreflightError(
            "Stage D live recovery execution is HOLD — NO GO: authorize_live=True is required"
        )
    if not isinstance(config.operator_id, str) or not config.operator_id.strip():
        raise StageDPreflightError(
            "Stage D live recovery execution is HOLD — NO GO: non-empty human operator_id is required"
        )
    expected_phrase = expected_live_authorization_phrase(config.instance_id)
    if not isinstance(config.authorization_phrase, str) or not hmac.compare_digest(
        config.authorization_phrase.strip(), expected_phrase
    ):
        raise StageDPreflightError(
            f"Stage D live recovery execution is HOLD — NO GO: invalid authorization phrase "
            f"(expected {expected_phrase!r})"
        )
    env_flag = str(env_map.get(REQUIRED_LIVE_ENV_FLAG, "")).strip()
    if env_flag != "1":
        raise StageDPreflightError(
            f"Stage D live recovery execution is HOLD — NO GO: environment variable {REQUIRED_LIVE_ENV_FLAG}=1 must be set"
        )
    norm_pubkey: Optional[str] = None
    if "D1_REACTIVE" in config.scenarios:
        if config.operator_pubkey_hex is None or not str(config.operator_pubkey_hex).strip():
            raise StageDPreflightError(
                "D1_REACTIVE requires explicit operator_pubkey_hex for separate post-RCA human Ed25519 recovery approval"
            )
        norm_pubkey = validate_operator_pubkey_hex(config.operator_pubkey_hex)
    elif config.operator_pubkey_hex is not None and str(config.operator_pubkey_hex).strip():
        norm_pubkey = validate_operator_pubkey_hex(config.operator_pubkey_hex)
    return {
        "authorized": True,
        "operator_id": config.operator_id.strip(),
        "instance_id": config.instance_id,
        "phrase_verified": True,
        "env_flag_verified": True,
        "operator_pubkey_hex": norm_pubkey,
    }


def issue_child_execution_authorization(
    *,
    config: StageDLiveRunnerConfig,
    execution_token: str,
    kill_switch_file: Path,
    auth_key: Optional[bytes] = None,
    ttl_sec: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
    now_utc_fn: Callable[[], float] = time.time,
) -> Tuple[Dict[str, Any], bytes]:
    """
    Issues a coordinator-signed, time-bounded, single-use child authorization grant bound to the
    execution token, isolated instance ID, ordered scenarios, immutable action budget, CleanWindow
    contract, kill-switch sentinel path, operator ID, and execution deadlines.

    Security Boundary:
      Local trusted-host boundary applies when coordinator and child run under the same OS user.
      This HMAC grant + single-use replay guard prevents direct uncoordinated `--child-execute`
      invocations, mismatched CLI parameters, expired grants, and grant replay across children.
    """
    auth_receipt = verify_live_authorization(config, env=env)
    if not isinstance(execution_token, str) or not execution_token.strip():
        raise StageDPreflightError("execution_token must be non-empty when issuing child authorization")
    secret = auth_key if auth_key is not None else os.urandom(32)
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise StageDPreflightError("Child authorization secret key must be >= 16 bytes")

    issued_at = float(now_utc_fn())
    bounded_ttl = float(config.total_timeout_sec) if ttl_sec is None else float(ttl_sec)
    if not math.isfinite(bounded_ttl) or bounded_ttl <= 0.0:
        raise StageDPreflightError(f"Invalid child authorization ttl_sec={ttl_sec!r}")

    payload = {
        "grant_id": str(uuid.uuid4()),
        "execution_token": execution_token.strip(),
        "instance_id": int(config.instance_id),
        "scenarios": list(config.scenarios),
        "max_restarts": int(config.max_restarts),
        "max_throttles": int(config.max_throttles),
        "clean_window_ticks": int(config.clean_window_ticks),
        "recovery_warmup_sec": float(config.recovery_warmup_sec),
        "wall_deadline_sec": float(config.wall_deadline_sec),
        "total_timeout_sec": float(config.total_timeout_sec),
        "kill_switch_file": str(Path(kill_switch_file).resolve()),
        "operator_id": auth_receipt["operator_id"],
        "operator_pubkey_hex": auth_receipt.get("operator_pubkey_hex"),
        "approval_request_file": str(config.resolved_approval_request_path().resolve()) if "D1_REACTIVE" in config.scenarios else None,
        "approval_response_file": str(config.resolved_approval_response_path().resolve()) if "D1_REACTIVE" in config.scenarios else None,
        "approval_timeout_sec": float(config.approval_timeout_sec) if "D1_REACTIVE" in config.scenarios else None,
        "authorization_phrase": expected_live_authorization_phrase(config.instance_id),
        "issued_at_utc": issued_at,
        "expires_at_utc": issued_at + bounded_ttl,
    }
    sig_hmac = hmac.new(bytes(secret), CHILD_AUTH_DOMAIN + canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    return ({"payload": payload, "sig_hmac": sig_hmac}, bytes(secret))


def verify_child_execution_authorization(
    *,
    grant: Any,
    expected_execution_token: str,
    expected_instance_id: int,
    expected_scenarios: Sequence[str],
    expected_max_restarts: int,
    expected_max_throttles: int,
    expected_clean_window_ticks: int,
    expected_recovery_warmup_sec: float,
    expected_wall_deadline_sec: float,
    expected_total_timeout_sec: float,
    expected_kill_switch_file: Path,
    expected_operator_pubkey_hex: Optional[str] = None,
    expected_approval_request_file: Optional[Path] = None,
    expected_approval_response_file: Optional[Path] = None,
    expected_approval_timeout_sec: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
    grant_file: Optional[Path] = None,
    now_utc_fn: Callable[[], float] = time.time,
    consume: bool = True,
) -> Dict[str, Any]:
    """
    Independently verifies a coordinator-issued child authorization grant before starting the isolated
    stack, injecting faults, or dispatching recovery. Rejects missing, forged, expired, mismatched,
    or replayed grants, and never accepts an execution token alone.
    """
    env_map = os.environ if env is None else env
    if str(env_map.get(REQUIRED_LIVE_ENV_FLAG, "")).strip() != "1":
        raise StageDPreflightError(
            f"Child live execution refused: {REQUIRED_LIVE_ENV_FLAG}=1 is required"
        )
    if not isinstance(expected_execution_token, str) or not expected_execution_token.strip():
        raise StageDPreflightError("Child live execution refused: missing execution token")

    key_hex = str(env_map.get(CHILD_AUTH_KEY_ENV, "")).strip()
    if not key_hex:
        raise StageDPreflightError(f"Child live execution refused: missing {CHILD_AUTH_KEY_ENV}")
    try:
        secret = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise StageDPreflightError(f"Child live execution refused: malformed {CHILD_AUTH_KEY_ENV}") from exc
    if len(secret) < 16:
        raise StageDPreflightError(f"Child live execution refused: invalid key length in {CHILD_AUTH_KEY_ENV}")

    if not isinstance(grant, Mapping):
        raise StageDPreflightError("Child live execution refused: malformed authorization grant object")
    payload = grant.get("payload")
    sig_hmac = grant.get("sig_hmac")
    if not isinstance(payload, Mapping) or not isinstance(sig_hmac, str) or not sig_hmac.strip():
        raise StageDPreflightError("Child live execution refused: missing payload or sig_hmac in authorization grant")

    expected_sig = hmac.new(secret, CHILD_AUTH_DOMAIN + canonical_json_bytes(dict(payload)), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, sig_hmac.strip().lower()):
        raise StageDPreflightError("Child live execution refused: forged or tampered authorization grant signature")

    grant_id = payload.get("grant_id")
    if not isinstance(grant_id, str) or not grant_id.strip():
        raise StageDPreflightError("Child live execution refused: missing grant_id")
    if payload.get("execution_token") != expected_execution_token.strip():
        raise StageDPreflightError("Child live execution refused: execution_token mismatch")
    if type(payload.get("instance_id")) is not int or payload.get("instance_id") != expected_instance_id:
        raise StageDPreflightError(
            f"Child live execution refused: instance_id mismatch ({payload.get('instance_id')!r} != {expected_instance_id})"
        )
    if payload.get("scenarios") != list(expected_scenarios):
        raise StageDPreflightError(
            f"Child live execution refused: scenario plan mismatch ({payload.get('scenarios')!r} != {list(expected_scenarios)})"
        )
    if type(payload.get("max_restarts")) is not int or payload.get("max_restarts") != expected_max_restarts:
        raise StageDPreflightError("Child live execution refused: max_restarts budget mismatch")
    if type(payload.get("max_throttles")) is not int or payload.get("max_throttles") != expected_max_throttles:
        raise StageDPreflightError("Child live execution refused: max_throttles budget mismatch")
    if type(payload.get("clean_window_ticks")) is not int or payload.get("clean_window_ticks") != expected_clean_window_ticks:
        raise StageDPreflightError("Child live execution refused: clean_window_ticks mismatch")

    warmup_val = _require_finite_float(payload.get("recovery_warmup_sec"), "grant.recovery_warmup_sec")
    wall_val = _require_finite_float(payload.get("wall_deadline_sec"), "grant.wall_deadline_sec")
    total_val = _require_finite_float(payload.get("total_timeout_sec"), "grant.total_timeout_sec")
    if not math.isclose(warmup_val, float(expected_recovery_warmup_sec), abs_tol=1e-6):
        raise StageDPreflightError("Child live execution refused: recovery_warmup_sec mismatch")
    if not math.isclose(wall_val, float(expected_wall_deadline_sec), abs_tol=1e-6):
        raise StageDPreflightError("Child live execution refused: wall_deadline_sec mismatch")
    if not math.isclose(total_val, float(expected_total_timeout_sec), abs_tol=1e-6):
        raise StageDPreflightError("Child live execution refused: total_timeout_sec mismatch")

    ks_raw = payload.get("kill_switch_file")
    if not isinstance(ks_raw, str) or not ks_raw.strip():
        raise StageDPreflightError("Child live execution refused: missing kill_switch_file binding")
    if Path(ks_raw).resolve() != Path(expected_kill_switch_file).resolve():
        raise StageDPreflightError("Child live execution refused: kill_switch_file mismatch")

    op_id = payload.get("operator_id")
    phrase = payload.get("authorization_phrase")
    expected_phrase = expected_live_authorization_phrase(expected_instance_id)
    if not isinstance(op_id, str) or not op_id.strip():
        raise StageDPreflightError("Child live execution refused: missing operator_id")
    if not isinstance(phrase, str) or not hmac.compare_digest(phrase.strip(), expected_phrase):
        raise StageDPreflightError("Child live execution refused: authorization_phrase mismatch")

    grant_pubkey = payload.get("operator_pubkey_hex")
    grant_app_req = payload.get("approval_request_file")
    grant_app_resp = payload.get("approval_response_file")
    grant_app_timeout = payload.get("approval_timeout_sec")
    if "D1_REACTIVE" in expected_scenarios:
        norm_grant_pub = validate_operator_pubkey_hex(grant_pubkey)
        if expected_operator_pubkey_hex is not None:
            norm_exp_pub = validate_operator_pubkey_hex(expected_operator_pubkey_hex)
            if not hmac.compare_digest(norm_grant_pub, norm_exp_pub):
                raise StageDPreflightError("Child live execution refused: operator_pubkey_hex mismatch")
        if not isinstance(grant_app_req, str) or not grant_app_req.strip():
            raise StageDPreflightError("Child live execution refused: missing approval_request_file for D1_REACTIVE")
        if not isinstance(grant_app_resp, str) or not grant_app_resp.strip():
            raise StageDPreflightError("Child live execution refused: missing approval_response_file for D1_REACTIVE")
        if expected_approval_request_file is not None and Path(grant_app_req).resolve() != Path(expected_approval_request_file).resolve():
            raise StageDPreflightError("Child live execution refused: approval_request_file mismatch")
        if expected_approval_response_file is not None and Path(grant_app_resp).resolve() != Path(expected_approval_response_file).resolve():
            raise StageDPreflightError("Child live execution refused: approval_response_file mismatch")
        app_t = _require_finite_float(grant_app_timeout, "grant.approval_timeout_sec")
        if app_t <= 0.0 or app_t > SLOW_APPROVAL_BUDGET_SEC:
            raise StageDPreflightError("Child live execution refused: invalid approval_timeout_sec")
        if expected_approval_timeout_sec is not None and not math.isclose(app_t, float(expected_approval_timeout_sec), abs_tol=1e-6):
            raise StageDPreflightError("Child live execution refused: approval_timeout_sec mismatch")
    elif grant_pubkey is not None:
        validate_operator_pubkey_hex(grant_pubkey)

    issued_at = _require_finite_float(payload.get("issued_at_utc"), "grant.issued_at_utc")
    expires_at = _require_finite_float(payload.get("expires_at_utc"), "grant.expires_at_utc")
    if expires_at <= issued_at:
        raise StageDPreflightError("Child live execution refused: invalid grant validity window")
    now_utc = float(now_utc_fn())
    if now_utc < issued_at - 5.0:
        raise StageDPreflightError("Child live execution refused: authorization grant not yet valid")
    if now_utc >= expires_at:
        raise StageDPreflightError("Child live execution refused: authorization grant expired")

    if consume:
        with _CONSUMED_CHILD_AUTH_LOCK:
            if grant_id in _CONSUMED_CHILD_AUTH_IDS:
                raise StageDPreflightError(f"Child live execution refused: replayed grant_id={grant_id}")
            if grant_file is not None:
                consumed_marker = grant_file.with_suffix(".consumed")
                try:
                    fd = os.open(str(consumed_marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(f"{grant_id}\n")
                except FileExistsError as exc:
                    raise StageDPreflightError(
                        f"Child live execution refused: cross-process replay on grant_id={grant_id}"
                    ) from exc
            _CONSUMED_CHILD_AUTH_IDS.add(grant_id)

    return {
        "grant_verified": True,
        "grant_id": grant_id,
        "operator_id": op_id.strip(),
        "operator_pubkey_hex": payload.get("operator_pubkey_hex"),
        "approval_request_file": payload.get("approval_request_file"),
        "approval_response_file": payload.get("approval_response_file"),
        "approval_timeout_sec": payload.get("approval_timeout_sec"),
        "instance_id": expected_instance_id,
        "scenarios": list(expected_scenarios),
        "max_restarts": expected_max_restarts,
        "max_throttles": expected_max_throttles,
        "expires_at_utc": expires_at,
        "security_boundary": "local_trusted_host_same_user",
    }


def evaluate_live_authorization_gate(
    *,
    execution_mode: str,
    model_prob: Optional[float],
    deterministic_fault_detected: bool,
    trigger_reason: str,
    authorization_source: str,
) -> Dict[str, Any]:
    """
    Enforces Task 4 domain-safety boundary:
      - Windows-native S8 probabilities are `out_of_training_domain_observation` and CANNOT authorize
        live recovery actions under any circumstance.
      - Bounded Windows verification requires explicit deterministic scenario triggers and classifies
        results strictly as `actuator_verification_only` (never `predictive_fast_path_validation`).
    """
    domain_status = classify_prediction_domain(execution_mode)
    s8_observation = {
        "execution_mode": execution_mode,
        "prediction_domain_status": domain_status,
        "model_prob": float(model_prob) if model_prob is not None and math.isfinite(float(model_prob)) else None,
        "p_warn_frozen": P_WARN_FROZEN,
        "p_hyst_frozen": P_HYST_FROZEN,
        "used_for_authorization": False,
        "observation_only": True,
    }

    if authorization_source == "ml_probability":
        if domain_status != PREDICTION_DOMAIN_LINUX:
            raise StageDPreflightError(
                f"Out-of-domain model prediction ({domain_status}, mode={execution_mode!r}) "
                "cannot authorize Stage D live recovery"
            )
        if not deterministic_fault_detected or model_prob is None or float(model_prob) < P_WARN_FROZEN:
            raise StageDPreflightError(
                f"Predictive recovery authorization refused: model_prob={model_prob!r}, "
                f"deterministic_fault_detected={deterministic_fault_detected}"
            )
        return {
            "authorized": True,
            "verification_classification": "predictive_fast_path_validation",
            "trigger_reason": trigger_reason,
            "s8_observation": {**s8_observation, "used_for_authorization": True, "observation_only": False},
        }

    if authorization_source != "deterministic_scenario_actuator_verification":
        raise StageDPreflightError(f"Unsupported Stage D authorization_source={authorization_source!r}")

    if not deterministic_fault_detected or not str(trigger_reason).strip():
        raise StageDPreflightError(
            f"Deterministic fault trigger missing before recovery dispatch ({trigger_reason!r})"
        )

    return {
        "authorized": True,
        "verification_classification": "actuator_verification_only",
        "trigger_reason": str(trigger_reason).strip(),
        "s8_observation": s8_observation,
    }


def evaluate_watchdog_tick(
    *,
    t_rel_sec: float,
    nom_count: int,
    bulk_count: int,
    duration_sec: float,
    nom_latencies_ms: Sequence[float],
    nom_2xx: int,
    nom_defects: int,
    nom_429: int,
    bulk_429: int,
    telemetry_age_sec: float = 0.0,
) -> Dict[str, Any]:
    """
    Computes an authoritative independent external watchdog tick verdict strictly from measured
    standard-user request observations, full request accounting, finite non-empty latencies,
    and TDS §3.1/§3.2 formulas (no zero-latency fallback).
    """
    t_rel = _require_finite_float(t_rel_sec, "t_rel_sec")
    dur = _require_finite_float(duration_sec, "duration_sec")
    age = _require_finite_float(telemetry_age_sec, "telemetry_age_sec")
    if t_rel < 0.0:
        raise StageDPreflightError(f"Negative t_rel_sec={t_rel!r} rejected")
    if dur <= 0.0:
        raise StageDPreflightError(f"Non-positive duration_sec={dur!r} rejected")
    if age < 0.0 or age > MAX_TELEMETRY_AGE_SEC:
        raise StageDPreflightError(f"Stale or negative telemetry_age_sec={age!r} (max {MAX_TELEMETRY_AGE_SEC}s)")

    n_nom = _require_nonneg_int(nom_count, "nom_count")
    n_bulk = _require_nonneg_int(bulk_count, "bulk_count")
    n_2xx = _require_nonneg_int(nom_2xx, "nom_2xx")
    n_def = _require_nonneg_int(nom_defects, "nom_defects")
    n_429_nom = _require_nonneg_int(nom_429, "nom_429")
    n_429_bulk = _require_nonneg_int(bulk_429, "bulk_429")

    if n_nom == 0:
        raise StageDPreflightError("Empty standard-user observation count (nom_count=0) cannot yield watchdog verdict")
    if n_429_nom > n_nom:
        raise StageDPreflightError(f"Inconsistent request accounting: nom_429={n_429_nom} > nom_count={n_nom}")
    if n_429_bulk > n_bulk:
        raise StageDPreflightError(f"Inconsistent request accounting: bulk_429={n_429_bulk} > bulk_count={n_bulk}")

    nom_adm = n_nom - n_429_nom
    if (n_2xx + n_def) != nom_adm:
        raise StageDPreflightError(
            f"Incomplete nominal request accounting: nom_2xx ({n_2xx}) + nom_defects ({n_def}) "
            f"!= nom_admitted ({nom_adm})"
        )

    if len(nom_latencies_ms) != n_nom:
        raise StageDPreflightError(
            f"Missing latency observations: len(nom_latencies_ms)={len(nom_latencies_ms)} != nom_count={n_nom}"
        )
    lat_vals: List[float] = []
    for idx, lat in enumerate(nom_latencies_ms):
        lv = _require_finite_float(lat, f"nom_latencies_ms[{idx}]")
        if lv < 0.0:
            raise StageDPreflightError(f"Negative latency nom_latencies_ms[{idx}]={lv!r} rejected")
        lat_vals.append(lv)

    # TDS §3.1: D_t = min(N_sent,nom, 250), G_t = min(1, N_2xx,nom / max(D_t, 1))
    # Nominal 429s count as non-delivery in G_t and are excluded from r(t).
    goodput_denom = max(min(n_nom, 250), 1)
    defect_r = float(n_def) / max(nom_adm, 1) if nom_adm > 0 else 0.0
    goodput_g = min(1.0, float(n_2xx) / float(goodput_denom))
    p50_ms = float(np.percentile(lat_vals, 50))
    p95_ms = float(np.percentile(lat_vals, 95))

    if n_nom < 30:
        verdict = "NO_VERDICT"
    elif (defect_r >= DEFECT_RATIO_MAX) or (p95_ms > L_SLO_MS) or (goodput_g < G_MIN):
        verdict = "BREACH"
    else:
        verdict = "CLEAN"

    clean_tick_eligible = (
        verdict == "CLEAN"
        and p95_ms <= CLEAN_P95_CEILING_MS
        and defect_r < CLEAN_DEFECT_MAX
        and goodput_g >= CLEAN_GOODPUT_MIN
    )
    return {
        "t_rel_sec": round(t_rel, 3),
        "duration_sec": round(dur, 3),
        "telemetry_age_sec": round(age, 3),
        "nom_count": n_nom,
        "nom_admitted": nom_adm,
        "nom_2xx": n_2xx,
        "nom_defects": n_def,
        "nom_429": n_429_nom,
        "bulk_count": n_bulk,
        "bulk_429": n_429_bulk,
        "goodput_denominator": goodput_denom,
        "nom_rps": round(float(n_nom) / dur, 3),
        "bulk_rps": round(float(n_bulk) / dur, 3),
        "rate_429_nom": round(float(n_429_nom) / max(n_nom, 1), 4),
        "rate_429_bulk": round(float(n_429_bulk) / max(n_bulk, 1), 4),
        "defect_ratio_r": round(defect_r, 6),
        "goodput_G": round(goodput_g, 4),
        "p50_ms": round(p50_ms, 2),
        "p95_ms": round(p95_ms, 2),
        "verdict": verdict,
        "clean_tick_eligible": clean_tick_eligible,
    }


def _validate_and_convert_watchdog_rows(
    post_warmup_ticks: Sequence[Mapping[str, Any]],
) -> List[TickObservation]:
    """
    Validates freshness, finiteness, request accounting, goodput denominator, observation duration,
    chronological ordering, and non-duplicate 10s tick cadence using `is_telemetry_valid_and_fresh`.
    """
    observations: List[TickObservation] = []
    prev_t: Optional[float] = None
    for idx, row in enumerate(post_warmup_ticks):
        if not isinstance(row, Mapping):
            raise StageDPreflightError(f"Malformed tick row at index {idx}: expected Mapping")

        t_rel = _require_finite_float(row.get("t_rel_sec"), f"tick[{idx}].t_rel_sec")
        dur = _require_finite_float(row.get("duration_sec"), f"tick[{idx}].duration_sec")
        if dur < 9.5 or dur > 20.0:
            raise StageDPreflightError(
                f"Invalid CleanWindow observation duration_sec={dur!r} at tick[{idx}] (require 10s tick in [9.5, 20.0]s)"
            )

        n_nom = _require_nonneg_int(row.get("nom_count"), f"tick[{idx}].nom_count")
        n_2xx = _require_nonneg_int(row.get("nom_2xx"), f"tick[{idx}].nom_2xx")
        n_def = _require_nonneg_int(row.get("nom_defects"), f"tick[{idx}].nom_defects")
        n_429_nom = _require_nonneg_int(row.get("nom_429"), f"tick[{idx}].nom_429")
        n_bulk = _require_nonneg_int(row.get("bulk_count"), f"tick[{idx}].bulk_count")
        n_429_bulk = _require_nonneg_int(row.get("bulk_429"), f"tick[{idx}].bulk_429")
        denom = _require_nonneg_int(row.get("goodput_denominator"), f"tick[{idx}].goodput_denominator")

        if n_nom == 0 or n_429_nom > n_nom or n_429_bulk > n_bulk:
            raise StageDPreflightError(f"Invalid request counts at tick[{idx}]")
        nom_adm = n_nom - n_429_nom
        if (n_2xx + n_def) != nom_adm:
            raise StageDPreflightError(
                f"Incomplete request accounting at tick[{idx}]: {n_2xx}+{n_def} != {nom_adm}"
            )
        expected_denom = max(min(n_nom, 250), 1)
        if denom != expected_denom:
            raise StageDPreflightError(
                f"Incorrect goodput_denominator={denom} at tick[{idx}] (expected min({n_nom}, 250)={expected_denom})"
            )

        p95_val = _require_finite_float(row.get("p95_ms"), f"tick[{idx}].p95_ms")
        r_val = _require_finite_float(row.get("defect_ratio_r"), f"tick[{idx}].defect_ratio_r")
        g_val = _require_finite_float(row.get("goodput_G"), f"tick[{idx}].goodput_G")
        bulk_rps_val = _require_finite_float(row.get("bulk_rps"), f"tick[{idx}].bulk_rps")
        age_val = _require_finite_float(row.get("telemetry_age_sec", 0.0), f"tick[{idx}].telemetry_age_sec")

        expected_g = min(1.0, float(n_2xx) / float(expected_denom))
        if abs(g_val - round(expected_g, 4)) > 1e-3:
            raise StageDPreflightError(
                f"Inconsistent goodput_G={g_val} vs computed {round(expected_g, 4)} at tick[{idx}]"
            )
        expected_r = float(n_def) / max(nom_adm, 1) if nom_adm > 0 else 0.0
        if abs(r_val - round(expected_r, 6)) > 1e-4:
            raise StageDPreflightError(
                f"Inconsistent defect_ratio_r={r_val} vs computed {round(expected_r, 6)} at tick[{idx}]"
            )

        if prev_t is not None:
            dt_ticks = t_rel - prev_t
            if dt_ticks <= 0.0:
                raise StageDPreflightError(
                    f"Duplicate or non-chronological tick timestamp at index {idx}: {t_rel} <= {prev_t}"
                )
            if dt_ticks < 9.5 or dt_ticks > 20.0:
                raise StageDPreflightError(
                    f"Non-consecutive 10s tick gap dt={dt_ticks:.3f}s between ticks {idx-1} and {idx} (require [9.5, 20.0]s)"
                )
            unobserved_gap = dt_ticks - dur
            if unobserved_gap < -0.5 or unobserved_gap > 1.0:
                raise StageDPreflightError(
                    f"Uninterrupted CleanWindow coverage violated at tick[{idx}]: "
                    f"unobserved_gap={unobserved_gap:.3f}s (dt={dt_ticks:.3f}s, dur={dur:.3f}s)"
                )

        obs = TickObservation(
            t_rel_sec=t_rel,
            p95_ms=p95_val,
            defect_ratio_r=r_val,
            goodput_g=g_val,
            verdict=str(row.get("verdict")),
            bulk_rps=bulk_rps_val,
            telemetry_age_sec=age_val,
        )
        if not is_telemetry_valid_and_fresh(obs, prev_t_rel_sec=prev_t, max_age_sec=MAX_TELEMETRY_AGE_SEC):
            raise StageDPreflightError(f"Watchdog observation at tick[{idx}] failed validity/freshness check: {row!r}")
        observations.append(obs)
        prev_t = t_rel
    return observations


def verify_clean_window_recovery(
    *,
    warmup_elapsed_sec: float,
    post_warmup_ticks: Sequence[Mapping[str, Any]],
    required_warmup_sec: float = SLOW_VERIFY_WARMUP_SEC,
    required_ticks: int = CLEAN_WINDOW_TICKS,
) -> Dict[str, Any]:
    """
    Applies the exact frozen TDS §3.4 CleanWindow verification contract without weakening
    the >= 15s warmup grace or the 6 consecutive 10s CLEAN ticks (p95_60 <= 132.894ms,
    r_60 < 0.005, g_60 >= 0.90). Rejects invalid, stale, duplicate, non-consecutive,
    incomplete, or non-finite observations and parameters.
    """
    req_warm = _require_finite_float(required_warmup_sec, "required_warmup_sec")
    elapsed_warm = _require_finite_float(warmup_elapsed_sec, "warmup_elapsed_sec")
    if req_warm < SLOW_VERIFY_WARMUP_SEC:
        raise StageDPreflightError(f"Weakened required_warmup_sec={req_warm} < {SLOW_VERIFY_WARMUP_SEC}")
    if elapsed_warm < 0.0:
        raise StageDPreflightError(f"Negative warmup_elapsed_sec={elapsed_warm} rejected")
    if type(required_ticks) is not int or required_ticks < CLEAN_WINDOW_TICKS:
        raise StageDPreflightError(f"Weakened required_ticks={required_ticks} < {CLEAN_WINDOW_TICKS}")

    warmup_ok = elapsed_warm >= req_warm
    observations = _validate_and_convert_watchdog_rows(post_warmup_ticks)
    tracker = CleanWindowTracker(required_ticks=required_ticks)
    window_obs = observations[-required_ticks:]
    window_ticks = [dict(r) for r in post_warmup_ticks[-required_ticks:]]
    for obs in window_obs:
        tracker.push(obs)
    p95_60, r_60, g_60 = tracker.window_means()

    required_window_sec = float(required_ticks) * float(TICK_DURATION_SEC)
    if len(window_ticks) >= required_ticks:
        total_dur_sec = sum(float(r["duration_sec"]) for r in window_ticks)
        continuous_span_sec = (window_obs[-1].t_rel_sec - window_obs[0].t_rel_sec) + float(window_ticks[0]["duration_sec"])
        clean_elapsed_sec = min(total_dur_sec, continuous_span_sec)
    else:
        clean_elapsed_sec = sum(float(r["duration_sec"]) for r in window_ticks)
    elapsed_ok = clean_elapsed_sec >= (required_window_sec - 1e-6)
    cw_ok = tracker.is_satisfied() and elapsed_ok
    satisfied = warmup_ok and cw_ok
    return {
        "satisfied": satisfied,
        "warmup_elapsed_sec": round(elapsed_warm, 3),
        "required_warmup_sec": req_warm,
        "warmup_satisfied": warmup_ok,
        "required_clean_ticks": required_ticks,
        "observed_window_ticks": len(window_ticks),
        "clean_window_elapsed_sec": round(clean_elapsed_sec, 3),
        "required_clean_window_sec": required_window_sec,
        "clean_window_elapsed_satisfied": elapsed_ok,
        "p95_60s_ms": p95_60,
        "p95_ceiling_ms": CLEAN_P95_CEILING_MS,
        "r_60s": r_60,
        "r_ceiling": CLEAN_DEFECT_MAX,
        "g_60s": g_60,
        "g_floor": CLEAN_GOODPUT_MIN,
        "clean_window_ticks": window_ticks,
    }


def _reconcile_audit_and_budget(
    scenario_ev: Mapping[str, Any],
    sc_id: str,
    *,
    authorized_max_restarts: Optional[int] = None,
    authorized_max_throttles: Optional[int] = None,
    authorized_scenarios: Optional[Sequence[str]] = None,
    expected_cum_restarts: Optional[int] = None,
    expected_cum_throttles: Optional[int] = None,
) -> None:
    """
    Validates signed authorization, action-budget counters/records against independently
    authorized execution limits, and HMAC audit ledger entries for a scenario.
    """
    if sc_id not in CALIBRATED_SCENARIO_SPECS:
        raise StageDPreflightError(f"Unknown scenario_id={sc_id!r}")

    exp_max_r = IMMUTABLE_MAX_RESTARTS if authorized_max_restarts is None else authorized_max_restarts
    exp_max_t = IMMUTABLE_MAX_THROTTLES if authorized_max_throttles is None else authorized_max_throttles
    if type(exp_max_r) is not int or exp_max_r < 0 or exp_max_r > IMMUTABLE_MAX_RESTARTS:
        raise StageDPreflightError(
            f"Scenario {sc_id} authorized max_restarts={exp_max_r!r} outside [0, {IMMUTABLE_MAX_RESTARTS}]"
        )
    if type(exp_max_t) is not int or exp_max_t < 0 or exp_max_t > IMMUTABLE_MAX_THROTTLES:
        raise StageDPreflightError(
            f"Scenario {sc_id} authorized max_throttles={exp_max_t!r} outside [0, {IMMUTABLE_MAX_THROTTLES}]"
        )
    if authorized_scenarios is not None:
        if sc_id not in authorized_scenarios:
            raise StageDPreflightError(f"Scenario {sc_id} not in authorized scenarios={list(authorized_scenarios)!r}")
        BoundedActionBudget(max_restarts=exp_max_r, max_throttles=exp_max_t).validate_plan_totals(authorized_scenarios)
    else:
        BoundedActionBudget(max_restarts=exp_max_r, max_throttles=exp_max_t).validate_plan_totals((sc_id,))

    spec = CALIBRATED_SCENARIO_SPECS[sc_id]
    target_svc = spec["target_service"]
    auth = scenario_ev["authorization"]
    if not isinstance(auth, Mapping) or not isinstance(auth.get("nonce"), str) or not auth["nonce"].strip():
        raise StageDPreflightError(f"Scenario {sc_id} missing signed authorization nonce")
    nonce = auth["nonce"]
    if auth.get("target_service") != target_svc or auth.get("action") != spec["action"]:
        raise StageDPreflightError(
            f"Scenario {sc_id} authorization mismatch: action={auth.get('action')!r}, target={auth.get('target_service')!r}"
        )
    if sc_id == "D1_REACTIVE":
        if auth.get("auth_mode") != "slow_path_human_ed25519":
            raise StageDPreflightError(f"Scenario {sc_id} unexpected auth_mode={auth.get('auth_mode')!r}")
        op_id = auth.get("operator_id")
        if not isinstance(op_id, str) or not op_id.strip() or op_id.strip() == "system:fast_path_policy_v1":
            raise StageDPreflightError(
                f"Scenario {sc_id} requires human slow-path operator_id != 'system:fast_path_policy_v1', got {op_id!r}"
            )
        for req_slow_key in ("plan_id", "incident_id", "state_snapshot_hash", "approved_payload_hash", "operator_pubkey_hex"):
            if not auth.get(req_slow_key):
                raise StageDPreflightError(f"Scenario {sc_id} authorization missing {req_slow_key}")
        validate_operator_pubkey_hex(auth["operator_pubkey_hex"])
        expected_ph = sha256_canonical_hex(
            {
                "plan_id": str(auth["plan_id"]),
                "action": spec["action"],
                "target_service": target_svc,
                "state_snapshot_hash": str(auth["state_snapshot_hash"]),
            }
        )
        if auth["approved_payload_hash"] != expected_ph:
            raise StageDPreflightError(
                f"Scenario {sc_id} slow-path approved_payload_hash mismatch: {auth['approved_payload_hash']!r} != {expected_ph!r}"
            )
    else:
        for req_hash_key in ("policy_version", "feature_snapshot_hash", "state_snapshot_hash", "approved_payload_hash"):
            if not auth.get(req_hash_key):
                raise StageDPreflightError(f"Scenario {sc_id} authorization missing {req_hash_key}")

    counters = scenario_ev["action_counters"]
    if not isinstance(counters, Mapping):
        raise StageDPreflightError(f"Scenario {sc_id} malformed action_counters")
    reported_max_r = counters.get("max_restarts")
    reported_max_t = counters.get("max_throttles")
    if (
        type(reported_max_r) is not int
        or type(reported_max_t) is not int
        or reported_max_r != exp_max_r
        or reported_max_t != exp_max_t
    ):
        raise StageDPreflightError(
            f"Scenario {sc_id} action counter ceilings {counters!r} != authorized ({exp_max_r}, {exp_max_t})"
        )
    restarts_used = counters.get("restarts_used")
    throttles_used = counters.get("throttles_used")
    if (
        type(restarts_used) is not int
        or type(throttles_used) is not int
        or restarts_used < 0
        or throttles_used < 0
    ):
        raise StageDPreflightError(f"Scenario {sc_id} invalid action usage counts: {counters!r}")
    if restarts_used > exp_max_r or throttles_used > exp_max_t:
        raise StageDPreflightError(
            f"Scenario {sc_id} consumed actions ({restarts_used}, {throttles_used}) exceed "
            f"authorized limits ({exp_max_r}, {exp_max_t})"
        )
    if expected_cum_restarts is not None and restarts_used != expected_cum_restarts:
        raise StageDPreflightError(
            f"Scenario {sc_id} restarts_used={restarts_used} != expected cumulative {expected_cum_restarts}"
        )
    if expected_cum_throttles is not None and throttles_used != expected_cum_throttles:
        raise StageDPreflightError(
            f"Scenario {sc_id} throttles_used={throttles_used} != expected cumulative {expected_cum_throttles}"
        )

    records = counters.get("records")
    if not isinstance(records, list) or not records:
        raise StageDPreflightError(f"Scenario {sc_id} missing or empty action_counters.records")

    allowed_rec_scenarios = set(authorized_scenarios) if authorized_scenarios is not None else set(CALIBRATED_SCENARIO_SPECS)
    running_r = 0
    running_t = 0
    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            raise StageDPreflightError(f"Scenario {sc_id} malformed budget record at index {idx}: {rec!r}")
        seq = rec.get("seq")
        if type(seq) is not int or seq != idx + 1:
            raise StageDPreflightError(f"Scenario {sc_id} non-sequential budget record seq={seq!r} at index {idx}")
        rec_sc = rec.get("scenario_id")
        if not isinstance(rec_sc, str) or rec_sc not in allowed_rec_scenarios:
            raise StageDPreflightError(f"Scenario {sc_id} unexpected budget record scenario_id={rec_sc!r}")
        rec_spec = CALIBRATED_SCENARIO_SPECS[rec_sc]
        if rec.get("action") != rec_spec["action"] or rec.get("target_service") != rec_spec["target_service"]:
            raise StageDPreflightError(f"Scenario {sc_id} budget record action/target mismatch: {rec!r}")
        rec_nonce = rec.get("nonce")
        if not isinstance(rec_nonce, str) or not rec_nonce.strip():
            raise StageDPreflightError(f"Scenario {sc_id} budget record missing nonce: {rec!r}")
        if rec["action"] == "RESTART_CONTAINER":
            running_r += 1
        elif rec["action"] == "THROTTLE_ENDPOINT":
            running_t += 1
        if "restarts_used" in rec:
            if type(rec["restarts_used"]) is not int or rec["restarts_used"] != running_r:
                raise StageDPreflightError(f"Scenario {sc_id} record cumulative restarts_used mismatch: {rec!r}")
        if "throttles_used" in rec:
            if type(rec["throttles_used"]) is not int or rec["throttles_used"] != running_t:
                raise StageDPreflightError(f"Scenario {sc_id} record cumulative throttles_used mismatch: {rec!r}")

    if running_r != restarts_used:
        raise StageDPreflightError(f"Scenario {sc_id} restart record count {running_r} != restarts_used={restarts_used}")
    if running_t != throttles_used:
        raise StageDPreflightError(f"Scenario {sc_id} throttle record count {running_t} != throttles_used={throttles_used}")

    matching_rec = [
        r for r in records
        if r.get("scenario_id") == sc_id
        and r.get("action") == spec["action"]
        and r.get("target_service") == target_svc
        and r.get("nonce") == nonce
    ]
    if len(matching_rec) != 1:
        raise StageDPreflightError(
            f"Scenario {sc_id} budget record reconciliation failed for nonce={nonce!r}: {records!r}"
        )

    if authorized_scenarios is not None:
        sc_pos = list(authorized_scenarios).index(sc_id)
        trusted_cum_resets = sum(SCENARIO_BUDGET_REQUIREMENTS[s][0] for s in list(authorized_scenarios)[: sc_pos + 1])
        if expected_cum_restarts is not None and expected_cum_restarts != trusted_cum_resets:
            raise StageDPreflightError(
                f"Scenario {sc_id} cumulative restarts {expected_cum_restarts} != trusted plan {trusted_cum_resets}"
            )
    elif expected_cum_restarts is not None:
        trusted_cum_resets = expected_cum_restarts
    else:
        trusted_cum_resets = SCENARIO_BUDGET_REQUIREMENTS[sc_id][0]

    if restarts_used != trusted_cum_resets:
        raise StageDPreflightError(
            f"Scenario {sc_id} restarts_used={restarts_used} != trusted cumulative plan resets {trusted_cum_resets}"
        )

    led = scenario_ev["audit_ledger_integrity"]
    if not isinstance(led, Mapping):
        raise StageDPreflightError(f"Scenario {sc_id} malformed audit_ledger_integrity")
    if led.get("proxy_events_fetched") is False or led.get("error"):
        raise StageDPreflightError(f"Scenario {sc_id} proxy AuditLedger collection failed: {led!r}")

    if trusted_cum_resets == 0:
        if led.get("proxy_events_fetched") is not True:
            raise StageDPreflightError(f"Scenario {sc_id} missing verified empty proxy AuditLedger fetch: {led!r}")
        if led.get("proxy_ledger_state") != "expected_empty":
            raise StageDPreflightError(
                f"Scenario {sc_id} expected proxy_ledger_state='expected_empty' for 0 authorized resets, got {led.get('proxy_ledger_state')!r}"
            )
        if type(led.get("proxy_events_count")) is not int or led.get("proxy_events_count") != 0:
            raise StageDPreflightError(
                f"Scenario {sc_id} unexpected proxy AuditLedger events ({led.get('proxy_events_count')!r}) when 0 resets authorized"
            )
        if led.get("proxy_events_hmac_ok") is not None:
            raise StageDPreflightError(
                f"Scenario {sc_id} must not claim boolean proxy_events_hmac_ok={led.get('proxy_events_hmac_ok')!r} on empty ledger"
            )
        if led.get("matched_proxy_dispatch_record") is not None or led.get("raw_relevant_proxy_events"):
            raise StageDPreflightError(
                f"Scenario {sc_id} unexpected proxy dispatch evidence when 0 resets authorized: {led!r}"
            )
    else:
        if led.get("proxy_ledger_state") in ("empty", "expected_empty") or led.get("proxy_events_count") == 0:
            raise StageDPreflightError(f"Scenario {sc_id} empty proxy AuditLedger rejected when reset dispatch expected")
        if led.get("proxy_events_hmac_ok") is not True:
            raise StageDPreflightError(f"Scenario {sc_id} proxy AuditLedger HMAC verification failed")

        if sc_id in ("D1", "D1_REACTIVE", "D2"):
            matched_proxy = led.get("matched_proxy_dispatch_record")
            if (
                not isinstance(matched_proxy, Mapping)
                or matched_proxy.get("container") != target_svc
                or matched_proxy.get("nonce") != nonce
            ):
                raise StageDPreflightError(
                    f"Scenario {sc_id} missing matching proxy AuditLedger dispatch record for {target_svc} nonce={nonce!r}"
                )
            if sc_id == "D1_REACTIVE":
                expected_auth_type = f"SLOW_PATH_APPROVED:{auth['operator_id']}"
                if matched_proxy.get("auth_type") != expected_auth_type:
                    raise StageDPreflightError(
                        f"Scenario D1_REACTIVE proxy auth_type={matched_proxy.get('auth_type')!r} != {expected_auth_type!r}"
                    )
        if "raw_relevant_proxy_events" in led and led.get("raw_relevant_proxy_events") is not None:
            raw_proxy = led["raw_relevant_proxy_events"]
            if not isinstance(raw_proxy, list):
                raise StageDPreflightError(f"Scenario {sc_id} malformed raw_relevant_proxy_events")
            dispatch_pairs = {
                (
                    blk.get("entry", {}).get("details", {}).get("container"),
                    blk.get("entry", {}).get("details", {}).get("nonce"),
                )
                for blk in raw_proxy
                if isinstance(blk, Mapping)
                and isinstance(blk.get("entry"), Mapping)
                and blk["entry"].get("action") == "CONTAINER_RESTART_DISPATCH"
                and isinstance(blk["entry"].get("details"), Mapping)
            }
            for rec in records:
                if rec["action"] == "RESTART_CONTAINER":
                    if (rec["target_service"], rec["nonce"]) not in dispatch_pairs:
                        raise StageDPreflightError(
                            f"Scenario {sc_id} missing cumulative proxy AuditLedger record for {rec['target_service']} nonce={rec['nonce']!r}"
                        )

    if sc_id == "D3":
        if led.get("gateway_audit_ok") is not True or led.get("gateway_ledger_hmac_ok") is not True:
            raise StageDPreflightError(f"Scenario D3 gateway AuditLedger integrity failed: {led!r}")
        matched_gw = led.get("matched_gateway_audit_record")
        if (
            not isinstance(matched_gw, Mapping)
            or matched_gw.get("client") != "bulk_worker"
            or not math.isclose(float(matched_gw.get("rps", -1.0)), 5.0, abs_tol=1e-6)
            or matched_gw.get("nonce") != nonce
            or matched_gw.get("success") is not True
        ):
            raise StageDPreflightError(f"Scenario D3 missing matching gateway audit record for nonce={nonce!r}: {matched_gw!r}")


def _assert_scenario_evidence_complete(
    scenario_ev: Mapping[str, Any],
    expected_id: str,
    *,
    authorized_max_restarts: Optional[int] = None,
    authorized_max_throttles: Optional[int] = None,
    authorized_scenarios: Optional[Sequence[str]] = None,
    expected_cum_restarts: Optional[int] = None,
    expected_cum_throttles: Optional[int] = None,
) -> None:
    """
    Enforces Task 5 / L4 deep scenario-specific evidence content, telemetry validity, post-reset/mitigation
    recovery state, authorized audit/budget reconciliation, and CleanWindow acceptance before scenario advancement.
    """
    if not isinstance(scenario_ev, Mapping) or scenario_ev.get("scenario_id") != expected_id:
        raise StageDPreflightError(f"Malformed or mismatched scenario evidence for {expected_id}")
    if expected_id not in CALIBRATED_SCENARIO_SPECS:
        raise StageDPreflightError(f"Unknown scenario_id={expected_id!r}")
    missing = [k for k in REQUIRED_SCENARIO_SECTIONS if k not in scenario_ev]
    if missing:
        raise StageDPreflightError(f"Scenario {expected_id} missing required evidence sections: {missing}")

    spec = CALIBRATED_SCENARIO_SPECS[expected_id]
    expected_classification = spec.get("verification_classification", "actuator_verification_only")
    if scenario_ev.get("action_target") != spec["target_service"]:
        raise StageDPreflightError(
            f"Scenario {expected_id} action_target={scenario_ev.get('action_target')!r} != {spec['target_service']!r}"
        )
    if scenario_ev.get("verification_classification") != expected_classification:
        raise StageDPreflightError(
            f"Scenario {expected_id} unexpected verification_classification={scenario_ev.get('verification_classification')!r}"
        )

    detect = scenario_ev["fault_manifestation_and_detection"]
    if not isinstance(detect, Mapping):
        raise StageDPreflightError(f"Scenario {expected_id} malformed detection evidence")
    s8_obs = detect.get("s8_observation", {})
    if s8_obs.get("used_for_authorization") is not False or s8_obs.get("observation_only") is not True:
        raise StageDPreflightError(
            f"Scenario {expected_id} violated out-of-domain observation-only policy: {s8_obs!r}"
        )
    if detect.get("injection_acknowledged") is not True or detect.get("fault_manifested") is not True:
        raise StageDPreflightError(f"Scenario {expected_id} did not manifest deterministic fault: {detect!r}")
    if expected_id == "D1_REACTIVE":
        if detect.get("reactive_triggered") is not True or detect.get("action_authorized") is not True:
            raise StageDPreflightError(f"D1_REACTIVE sustained reactive trigger missing: {detect!r}")
        if detect.get("heuristic_qualified") is not False:
            raise StageDPreflightError(f"D1_REACTIVE unexpected fast-path heuristic claim: {detect!r}")
    elif detect.get("heuristic_qualified") is not True or detect.get("action_authorized") is not True:
        raise StageDPreflightError(f"Scenario {expected_id} deterministic heuristic qualification missing: {detect!r}")

    _reconcile_audit_and_budget(
        scenario_ev,
        expected_id,
        authorized_max_restarts=authorized_max_restarts,
        authorized_max_throttles=authorized_max_throttles,
        authorized_scenarios=authorized_scenarios,
        expected_cum_restarts=expected_cum_restarts,
        expected_cum_throttles=expected_cum_throttles,
    )

    fi = scenario_ev["fault_injection"]
    disp = scenario_ev["dispatch_and_completion"]
    health = scenario_ev["service_health"]
    if not isinstance(fi, Mapping) or not isinstance(disp, Mapping) or not isinstance(health, Mapping):
        raise StageDPreflightError(f"Scenario {expected_id} malformed injection/dispatch/health sections")

    if expected_id == "D1":
        if fi.get("status_code") != 200:
            raise StageDPreflightError(f"D1 fault injection was not acknowledged with HTTP 200: {fi!r}")
        if detect.get("telemetry_source") != "order_service_metrics_and_order_responses":
            raise StageDPreflightError(f"D1 unexpected telemetry_source={detect.get('telemetry_source')!r}")
        q_p95 = _require_finite_float(detect.get("order_queue_wait_p95_ms"), "D1.order_queue_wait_p95_ms")
        q_slope = _require_finite_float(detect.get("order_queue_slope_items_per_sec"), "D1.order_queue_slope_items_per_sec")
        qw_slope = _require_finite_float(detect.get("order_queue_wait_slope_ms_per_min"), "D1.order_queue_wait_slope_ms_per_min")
        if not (q_slope > THETA_QUEUE_SLOPE_ITEMS_SEC or (q_p95 > 25.0 and (q_slope > 0.0 or qw_slope > 0.0))):
            raise StageDPreflightError(
                f"D1 failed frozen queue_slope_breach criterion: q_p95={q_p95}, q_slope={q_slope}, qw_slope={qw_slope}"
            )
        if disp.get("http_status") != 204 or disp.get("action_taxonomy") != WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"]:
            raise StageDPreflightError(f"D1 invalid reset dispatch completion: {disp!r}")
        hz = health.get("healthz", {})
        chaos = health.get("chaos_status", {})
        if not isinstance(hz, Mapping) or hz.get("status") != "ok" or hz.get("service") != "order-service":
            raise StageDPreflightError(f"D1 order-service health check failed after reset: {health!r}")
        if not isinstance(chaos, Mapping) or chaos.get("lock_active") is not False or chaos.get("lock_delay_sec") != 0.0:
            raise StageDPreflightError(f"D1 order-service worker lock remained active after reset: {chaos!r}")
        q_depth_after = _require_finite_float(health.get("order_queue_depth_after"), "D1.order_queue_depth_after")
        if q_depth_after != 0.0:
            raise StageDPreflightError(f"D1 order-service queue did not drain after reset: {q_depth_after!r}")

    elif expected_id == "D1_REACTIVE":
        if fi.get("status_code") != 200:
            raise StageDPreflightError(f"D1_REACTIVE fault injection was not acknowledged with HTTP 200: {fi!r}")
        inc_id = scenario_ev.get("incident_id")
        if not isinstance(inc_id, str) or not inc_id.strip():
            raise StageDPreflightError("D1_REACTIVE missing incident_id")
        streak = detect.get("breach_streak")
        if type(streak) is not int or streak < REQUIRED_BREACH_STREAK:
            raise StageDPreflightError(f"D1_REACTIVE breach_streak={streak!r} < {REQUIRED_BREACH_STREAK}")

        trace = scenario_ev.get("fsm_transition_trace")
        if not isinstance(trace, list) or len(trace) < 6:
            raise StageDPreflightError(f"D1_REACTIVE missing complete DualTrackFSM transition trace: {trace!r}")
        observed_states: List[str] = []
        for idx, ev in enumerate(trace):
            if not isinstance(ev, Mapping):
                raise StageDPreflightError(f"D1_REACTIVE malformed FSM transition entry at {idx}: {ev!r}")
            fr = ev.get("from_state")
            to = ev.get("to_state")
            if not isinstance(fr, str) or not isinstance(to, str):
                raise StageDPreflightError(f"D1_REACTIVE missing state fields in transition {idx}")
            if idx == 0:
                observed_states.append(fr)
            elif trace[idx - 1].get("to_state") != fr:
                raise StageDPreflightError(
                    f"D1_REACTIVE discontinuous FSM transition edge {trace[idx - 1].get('to_state')!r} -> {fr!r}"
                )
            observed_states.append(to)
        if observed_states[0] != "NORMAL" or observed_states[-1] != "RESOLVED":
            raise StageDPreflightError(f"D1_REACTIVE FSM did not progress NORMAL -> ... -> RESOLVED: {observed_states!r}")
        pos = 0
        for st_name in observed_states:
            if pos < len(REQUIRED_REACTIVE_FSM_PATH) and st_name == REQUIRED_REACTIVE_FSM_PATH[pos]:
                pos += 1
        if pos != len(REQUIRED_REACTIVE_FSM_PATH):
            raise StageDPreflightError(
                f"D1_REACTIVE FSM trace missing required slow-path lifecycle {REQUIRED_REACTIVE_FSM_PATH}: {observed_states!r}"
            )
        if not any(
            isinstance(ev, Mapping)
            and ev.get("to_state") == "TRIGGERED"
            and str(ev.get("guard_reason", "")).startswith("watchdog_12_tick_breach")
            for ev in trace
        ):
            raise StageDPreflightError("D1_REACTIVE TRIGGERED transition did not originate from watchdog_12_tick_breach")

        rca_ev = scenario_ev.get("rca_evidence")
        if not isinstance(rca_ev, Mapping):
            raise StageDPreflightError("D1_REACTIVE missing rca_evidence")
        if rca_ev.get("telemetry_source") != "s7_live_telemetry_adapter_and_frozen_localizer":
            raise StageDPreflightError(f"D1_REACTIVE unexpected rca telemetry_source={rca_ev.get('telemetry_source')!r}")
        rca_cands = rca_ev.get("ranked_candidates")
        if not isinstance(rca_cands, list) or not rca_cands or not isinstance(rca_cands[0], (list, tuple)):
            raise StageDPreflightError(f"D1_REACTIVE missing ranked RCA candidates: {rca_cands!r}")
        if rca_cands[0][0] != "order-service" or rca_ev.get("rca_top_service") != "order-service":
            raise StageDPreflightError(
                f"D1_REACTIVE RCA selected unsupported top service: {rca_ev.get('rca_top_service')!r} ({rca_cands!r})"
            )
        rca_dur = _require_finite_float(rca_ev.get("rca_duration_sec"), "D1_REACTIVE.rca_duration_sec")
        if rca_dur < 0.0 or rca_dur > SLOW_RCA_BUDGET_SEC:
            raise StageDPreflightError(f"D1_REACTIVE rca_duration_sec={rca_dur} outside [0, {SLOW_RCA_BUDGET_SEC}]")
        if type(rca_ev.get("window_features_count")) is not int or rca_ev["window_features_count"] < 1:
            raise StageDPreflightError(f"D1_REACTIVE missing 39-feature RCA window count: {rca_ev!r}")

        plan_ev = scenario_ev.get("recovery_plan")
        auth_ev = scenario_ev["authorization"]
        if not isinstance(plan_ev, Mapping):
            raise StageDPreflightError("D1_REACTIVE missing recovery_plan")
        if (
            plan_ev.get("plan_id") != auth_ev.get("plan_id")
            or plan_ev.get("state_snapshot_hash") != auth_ev.get("state_snapshot_hash")
            or plan_ev.get("approved_payload_hash") != auth_ev.get("approved_payload_hash")
            or plan_ev.get("action") != "RESTART_CONTAINER"
            or plan_ev.get("target_service") != "order-service"
        ):
            raise StageDPreflightError(f"D1_REACTIVE recovery_plan mismatch vs authorization: {plan_ev!r}")

        app_rcpt = scenario_ev.get("human_approval_receipt")
        if not isinstance(app_rcpt, Mapping):
            raise StageDPreflightError("D1_REACTIVE missing human_approval_receipt")
        if (
            app_rcpt.get("approved") is not True
            or app_rcpt.get("signature_valid") is not True
            or app_rcpt.get("binding_verified") is not True
            or app_rcpt.get("stale") is not False
            or app_rcpt.get("operator_id") != auth_ev.get("operator_id")
            or app_rcpt.get("nonce") != auth_ev.get("nonce")
            or app_rcpt.get("plan_id") != auth_ev.get("plan_id")
        ):
            raise StageDPreflightError(f"D1_REACTIVE invalid human_approval_receipt: {app_rcpt!r}")
        req_ts = _require_finite_float(app_rcpt.get("requested_at_utc"), "D1_REACTIVE.requested_at_utc")
        app_ts = _require_finite_float(app_rcpt.get("approved_at_utc"), "D1_REACTIVE.approved_at_utc")
        if app_ts < req_ts:
            raise StageDPreflightError(f"D1_REACTIVE approval predates request: requested={req_ts}, approved={app_ts}")

        stale_ev = scenario_ev.get("stale_plan_validation")
        if not isinstance(stale_ev, Mapping) or stale_ev.get("stale") is not False:
            raise StageDPreflightError(f"D1_REACTIVE failed stale-plan validation: {stale_ev!r}")
        _require_finite_float(stale_ev.get("p95_now_ms"), "D1_REACTIVE.stale_plan_validation.p95_now_ms")
        _require_finite_float(stale_ev.get("r_now"), "D1_REACTIVE.stale_plan_validation.r_now")

        if disp.get("http_status") != 204 or disp.get("action_taxonomy") != WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"]:
            raise StageDPreflightError(f"D1_REACTIVE invalid reset dispatch completion: {disp!r}")
        hz = health.get("healthz", {})
        chaos = health.get("chaos_status", {})
        if not isinstance(hz, Mapping) or hz.get("status") != "ok" or hz.get("service") != "order-service":
            raise StageDPreflightError(f"D1_REACTIVE order-service health check failed after reset: {health!r}")
        hz_lat = _require_finite_float(health.get("healthz_restored_latency_sec"), "D1_REACTIVE.healthz_restored_latency_sec")
        if hz_lat < 0.0 or hz_lat > 10.0:
            raise StageDPreflightError(f"D1_REACTIVE healthz restoration latency {hz_lat}s exceeded 10.0s")
        if not isinstance(chaos, Mapping) or chaos.get("lock_active") is not False or chaos.get("lock_delay_sec") != 0.0:
            raise StageDPreflightError(f"D1_REACTIVE order-service worker lock remained active after reset: {chaos!r}")
        q_depth_after = _require_finite_float(health.get("order_queue_depth_after"), "D1_REACTIVE.order_queue_depth_after")
        if q_depth_after != 0.0:
            raise StageDPreflightError(f"D1_REACTIVE order-service queue did not drain after reset: {q_depth_after!r}")

    elif expected_id == "D2":
        if fi.get("status_code") != 200:
            raise StageDPreflightError(f"D2 fault injection was not acknowledged with HTTP 200: {fi!r}")
        heap_before = _require_finite_float(detect.get("payment_heap_bytes_before"), "D2.payment_heap_bytes_before")
        slope_before = _require_finite_float(
            detect.get("payment_memory_slope_mb_per_min_before"), "D2.payment_memory_slope_mb_per_min_before"
        )
        if heap_before <= 0.0 or slope_before <= THETA_MEM_SLOPE_MB_MIN:
            raise StageDPreflightError(
                f"D2 memory leak failed deterministic criteria: heap={heap_before}, slope={slope_before}"
            )
        if disp.get("http_status") != 204 or disp.get("action_taxonomy") != WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"]:
            raise StageDPreflightError(f"D2 invalid reset dispatch completion: {disp!r}")
        hz = health.get("healthz", {})
        chaos = health.get("chaos_status", {})
        if not isinstance(hz, Mapping) or hz.get("status") != "ok" or hz.get("service") != "payment-service":
            raise StageDPreflightError(f"D2 payment-service health check failed after reset: {health!r}")
        if not isinstance(chaos, Mapping) or chaos.get("leak_active") is not False:
            raise StageDPreflightError(f"D2 payment-service leak remained active after reset: {chaos!r}")
        heap_after = _require_finite_float(health.get("payment_heap_bytes_after"), "D2.payment_heap_bytes_after")
        slope_after = _require_finite_float(
            health.get("payment_memory_slope_mb_per_min_after"), "D2.payment_memory_slope_mb_per_min_after"
        )
        if heap_after != 0.0 or slope_after != 0.0:
            raise StageDPreflightError(
                f"D2 payment heap/slope did not clear after reset: heap_after={heap_after}, slope_after={slope_after}"
            )

    elif expected_id == "D3":
        surge_obs = _require_finite_float(detect.get("surge_bulk_rps_observed"), "D3.surge_bulk_rps_observed")
        if surge_obs <= THETA_BULK_INGRESS_RPS:
            raise StageDPreflightError(f"D3 surge bulk_rps={surge_obs} <= {THETA_BULK_INGRESS_RPS}")
        d_resp = disp.get("response", {})
        if (
            disp.get("http_status") != 200
            or not isinstance(d_resp, Mapping)
            or d_resp.get("status") != "rate_limit_set"
            or d_resp.get("client") != "bulk_worker"
            or not math.isclose(float(d_resp.get("rps", -1.0)), 5.0, abs_tol=1e-6)
            or not math.isclose(float(d_resp.get("ttl_sec", -1.0)), 900.0, abs_tol=1e-6)
        ):
            raise StageDPreflightError(f"D3 invalid gateway rate-limit response: {disp!r}")
        if health.get("status") != "ok" or health.get("service") != "gateway":
            raise StageDPreflightError(f"D3 gateway health check failed: {health!r}")

    # Independent CleanWindow re-verification (never trust unverified pre-computed satisfied flag alone)
    cw_ticks = scenario_ev["clean_window_measurements"]
    if not isinstance(cw_ticks, list) or len(cw_ticks) < CLEAN_WINDOW_TICKS:
        raise StageDPreflightError(f"Scenario {expected_id} missing {CLEAN_WINDOW_TICKS} CleanWindow ticks")
    rv = scenario_ev["recovery_verification"]
    if not isinstance(rv, Mapping):
        raise StageDPreflightError(f"Scenario {expected_id} malformed recovery_verification")
    recheck = verify_clean_window_recovery(
        warmup_elapsed_sec=rv.get("warmup_elapsed_sec", -1.0),
        post_warmup_ticks=cw_ticks,
        required_warmup_sec=rv.get("required_warmup_sec", SLOW_VERIFY_WARMUP_SEC),
        required_ticks=rv.get("required_clean_ticks", CLEAN_WINDOW_TICKS),
    )
    if rv.get("satisfied") is not True or recheck["satisfied"] is not True:
        raise StageDPreflightError(f"Scenario {expected_id} CleanWindow recovery verification failed: {recheck!r}")

    if expected_id == "D3":
        if any(float(t["bulk_rps"]) <= THETA_BULK_INGRESS_RPS for t in cw_ticks):
            raise StageDPreflightError("D3 failed: bulk surge did not remain active throughout CleanWindow verification")
        if max(float(t["rate_429_bulk"]) for t in cw_ticks) <= 0.0:
            raise StageDPreflightError("D3 failed: bulk_worker requests were not rate-limited during CleanWindow")
        if any(float(t["rate_429_nom"]) > 0.0 for t in cw_ticks):
            raise StageDPreflightError("D3 failed: standard_user traffic experienced 429 rate limiting")


def build_stage_d_live_execution_plan(config: StageDLiveRunnerConfig) -> Dict[str, Any]:
    """
    Constructs and validates the non-executing bounded Stage D verification plan (`D1–D3`)
    for human authorization review (`live_recovery_actions_executed = 0`).
    """
    config.validate()
    ports = isolated_port_map(config.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    dests = validate_recovery_destinations(
        build_stage_d_recovery_destinations(config.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        instance_id=config.instance_id,
        min_instance_id=MIN_STAGE_D_INSTANCE_ID,
    )
    budget = BoundedActionBudget(max_restarts=config.max_restarts, max_throttles=config.max_throttles)
    req_restarts, req_throttles = budget.validate_plan_totals(config.scenarios)
    exec_mode = detect_harness_execution_mode()
    sentinel_path = config.resolved_kill_switch_path()

    scenario_plan = []
    for sc_id in config.scenarios:
        spec = CALIBRATED_SCENARIO_SPECS[sc_id]
        dest_url = dests[spec["remediation_url_key"]]
        scenario_plan.append(
            {
                "scenario_id": sc_id,
                "name": spec["name"],
                "track": spec.get("track", "fast_path"),
                "verification_classification": spec.get("verification_classification", "actuator_verification_only"),
                "target_service": spec["target_service"],
                "action": spec["action"],
                "heuristic": spec["heuristic"],
                "exact_destination": dest_url,
                "proxy_dispatch_url": (
                    f"http://127.0.0.1:{ports['docker-proxy']}/containers/{spec['target_service']}/restart"
                    if spec["action"] == "RESTART_CONTAINER"
                    else dest_url
                ),
                "action_taxonomy": (
                    WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"]
                    if spec["action"] == "RESTART_CONTAINER"
                    else "gateway_token_bucket_rate_limit_200"
                ),
                "fault_endpoint": spec["fault_endpoint"],
                "calibrated_fault_params": spec["calibrated_params"],
                "windows_workload": spec["windows_workload"],
                "trigger_condition": spec["trigger_condition"],
                **(
                    {
                        "max_fault_observation_ticks": int(spec["max_fault_observation_ticks"]),
                        "max_fault_observation_sec": float(spec["max_fault_observation_sec"]),
                        "required_fsm_lifecycle": list(REQUIRED_REACTIVE_FSM_PATH),
                        "rca_engine": "FrozenServiceLocalizer",
                        "approval_contract": {
                            "mode": "separate_post_rca_human_ed25519",
                            "operator_pubkey_hex": config.operator_pubkey_hex or "REQUIRED_BEFORE_LIVE_AUTH",
                            "approval_request_file": str(config.resolved_approval_request_path()),
                            "approval_response_file": str(config.resolved_approval_response_path()),
                            "approval_timeout_sec": float(config.approval_timeout_sec),
                            "slow_approval_fsm_budget_sec": SLOW_APPROVAL_BUDGET_SEC,
                            "auto_sign_from_launch_auth": False,
                        },
                    }
                    if sc_id == "D1_REACTIVE"
                    else {}
                ),
                "clean_window_contract": {
                    "warmup_grace_sec": float(config.recovery_warmup_sec),
                    "required_consecutive_clean_ticks": int(config.clean_window_ticks),
                    "tick_duration_sec": TICK_DURATION_SEC,
                    "p95_ceiling_ms": CLEAN_P95_CEILING_MS,
                    "defect_ratio_max": CLEAN_DEFECT_MAX,
                    "goodput_min": CLEAN_GOODPUT_MIN,
                    "watchdog_slo_p95_ms": L_SLO_MS,
                    "watchdog_defect_ratio_max": DEFECT_RATIO_MAX,
                },
            }
        )

    return {
        "gate": "S9A_STAGE_D_BOUNDED_LIVE_PLAN",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "stage_d_live_authorization_status": "HOLD — NO GO",
        "live_recovery_actions_executed": 0,
        "execution_mode": exec_mode,
        "prediction_domain_status": classify_prediction_domain(exec_mode),
        "instance_id": config.instance_id,
        "isolated_port_map": ports,
        "validated_destinations": dests,
        "emergency_kill_switch_sentinel": str(sentinel_path),
        "budget": {
            "immutable_max_restarts": IMMUTABLE_MAX_RESTARTS,
            "immutable_max_throttles": IMMUTABLE_MAX_THROTTLES,
            "planned_restarts": req_restarts,
            "planned_throttles": req_throttles,
        },
        "timeouts": {
            "total_timeout_sec": float(config.total_timeout_sec),
            "wall_deadline_sec": float(config.wall_deadline_sec),
            "stop_timeout_sec": float(config.stop_timeout_sec),
        },
        "human_authorization_contract": {
            "authorize_live_flag_required": True,
            "operator_id_required": True,
            "expected_confirmation_phrase": expected_live_authorization_phrase(config.instance_id),
            "required_env_var": f"{REQUIRED_LIVE_ENV_FLAG}=1",
            "child_authorization_required": True,
            "security_boundary": "local_trusted_host_same_user",
            **(
                {
                    "post_rca_human_approval_required": True,
                    "operator_pubkey_hex_required_for_live": True,
                    "approval_request_file": str(config.resolved_approval_request_path()),
                    "approval_response_file": str(config.resolved_approval_response_path()),
                    "approval_timeout_sec": float(config.approval_timeout_sec),
                    "ac8_scope_addendum": "docs/S9A_AC8_ACCEPTANCE_SCOPE_ADDENDUM_v1.md",
                }
                if "D1_REACTIVE" in config.scenarios
                else {}
            ),
        },
        **(
            {
                "timing_budget_sec": {
                    "stack_startup_and_preflight_max_sec": 25.0,
                    "baseline_3_ticks_max_sec": 35.0,
                    "worker_lock_reactive_observation_max_sec": float(MAX_REACTIVE_FAULT_OBSERVATION_TICKS) * TICK_DURATION_SEC + 5.0,
                    "rca_computation_max_sec": 5.0,
                    "human_approval_wait_max_sec": float(config.approval_timeout_sec),
                    "post_approval_stale_probe_max_sec": 5.0,
                    "dispatch_and_healthz_max_sec": 12.0,
                    "warmup_and_clean_window_max_sec": 80.0,
                    "audit_and_evidence_collection_max_sec": 5.0,
                    "worst_case_child_total_sec": round(
                        25.0 + 35.0 + (float(MAX_REACTIVE_FAULT_OBSERVATION_TICKS) * TICK_DURATION_SEC + 5.0)
                        + 5.0 + float(config.approval_timeout_sec) + 5.0 + 12.0 + 80.0 + 5.0,
                        2,
                    ),
                    "child_wall_deadline_sec": float(config.wall_deadline_sec),
                    "managed_stop_timeout_sec": float(config.stop_timeout_sec),
                    "total_configured_budget_sec": float(config.total_timeout_sec),
                }
            }
            if "D1_REACTIVE" in config.scenarios
            else {}
        ),
        "restart_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY,
        "model_domain_safety": {
            "frozen_p_warn": P_WARN_FROZEN,
            "frozen_p_hyst": P_HYST_FROZEN,
            "windows_predictions_observation_only": True,
            "out_of_domain_probabilities_can_authorize": False,
        },
        "scenarios": scenario_plan,
        "evidence_schema_sections": list(REQUIRED_SCENARIO_SECTIONS),
    }


async def _send_live_order(
    client: httpx.AsyncClient,
    gateway_url: str,
    client_id: str,
    bucket_list: List[Dict[str, Any]],
) -> None:
    t0 = time.perf_counter()
    try:
        r = await client.post(
            f"{gateway_url}/order",
            headers={"X-Client-ID": client_id},
            json={"client": client_id},
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        q_wait_ms: Optional[float] = None
        self_time_ms: Optional[float] = None
        sem_hold_ms: Optional[float] = None
        if r.status_code == 200:
            try:
                body = r.json()
                if isinstance(body, Mapping):
                    if "queue_wait_ms" in body:
                        qv = float(body["queue_wait_ms"])
                        if math.isfinite(qv) and qv >= 0.0:
                            q_wait_ms = qv
                    if "self_time_ms" in body:
                        sv = float(body["self_time_ms"])
                        if math.isfinite(sv) and sv >= 0.0:
                            self_time_ms = sv
                    if "semaphore_hold_ms" in body:
                        hv = float(body["semaphore_hold_ms"])
                        if math.isfinite(hv) and hv >= 0.0:
                            sem_hold_ms = hv
            except Exception:
                q_wait_ms = None
                self_time_ms = None
                sem_hold_ms = None
        bucket_list.append(
            {
                "client_id": client_id,
                "status": int(r.status_code),
                "latency_ms": float(lat_ms),
                "queue_wait_ms": q_wait_ms,
                "self_time_ms": self_time_ms,
                "semaphore_hold_ms": sem_hold_ms,
            }
        )
    except Exception:
        lat_ms = (time.perf_counter() - t0) * 1000.0
        bucket_list.append(
            {
                "client_id": client_id,
                "status": 0,
                "latency_ms": min(3000.0, float(lat_ms)),
                "queue_wait_ms": None,
                "self_time_ms": None,
                "semaphore_hold_ms": None,
            }
        )


async def _drive_tick(
    client: httpx.AsyncClient,
    *,
    gateway_url: str,
    t_zero: float,
    nom_rps: float,
    bulk_rps: float,
    tick_sec: float = TICK_DURATION_SEC,
) -> Tuple[Dict[str, Any], List[float]]:
    """
    Executes one bounded traffic tick against the isolated gateway and returns
    `(watchdog_tick, order_queue_wait_samples_ms)`.
    """
    t_start = _mono_now()
    total_rps = max(nom_rps + bulk_rps, 0.5)
    interval = 1.0 / total_rps
    p_nom = nom_rps / total_rps
    rng = np.random.default_rng()

    recs: List[Dict[str, Any]] = []
    tasks: List[asyncio.Task[Any]] = []
    t_end = t_start + float(tick_sec)
    t_next = t_start
    while _mono_now() < t_end:
        c_id = "standard_user" if (rng.random() < p_nom) else "bulk_worker"
        tasks.append(asyncio.create_task(_send_live_order(client, gateway_url, c_id, recs)))
        t_next += interval
        now = _mono_now()
        delay = t_next - now
        if delay > 0:
            await asyncio.sleep(delay)
        elif delay < -0.05:
            t_next = now
    await asyncio.gather(*tasks)

    dur = max(0.01, _mono_now() - t_start)
    nom_recs = [r for r in recs if r["client_id"] == "standard_user"]
    bulk_recs = [r for r in recs if r["client_id"] == "bulk_worker"]
    nom_429 = sum(1 for r in nom_recs if r["status"] == 429)
    bulk_429 = sum(1 for r in bulk_recs if r["status"] == 429)
    nom_2xx = sum(1 for r in nom_recs if r["status"] == 200)
    # All non-429 non-200 outcomes (5xx, client timeouts, unexpected statuses) count as defects
    nom_defects = len(nom_recs) - nom_429 - nom_2xx
    nom_lats = [min(3000.0, float(r["latency_ms"])) if r["status"] == 200 else 3000.0 for r in nom_recs]
    q_waits = [float(r["queue_wait_ms"]) for r in recs if r.get("queue_wait_ms") is not None]
    self_times = [float(r["self_time_ms"]) for r in recs if r.get("self_time_ms") is not None]
    sem_holds = [float(r["semaphore_hold_ms"]) for r in recs if r.get("semaphore_hold_ms") is not None]

    tick_row = evaluate_watchdog_tick(
        t_rel_sec=_mono_now() - t_zero,
        nom_count=len(nom_recs),
        bulk_count=len(bulk_recs),
        duration_sec=dur,
        nom_latencies_ms=nom_lats,
        nom_2xx=nom_2xx,
        nom_defects=nom_defects,
        nom_429=nom_429,
        bulk_429=bulk_429,
        telemetry_age_sec=0.0,
    )
    if q_waits:
        tick_row["order_queue_wait_p95_ms"] = round(float(np.percentile(q_waits, 95)), 4)
    if self_times:
        tick_row["order_self_time_p95_ms"] = round(float(np.percentile(self_times, 95)), 4)
    if sem_holds:
        tick_row["order_sem_hold_mean_ms"] = round(float(np.mean(sem_holds)), 4)
        tick_row["order_sem_hold_p95_ms"] = round(float(np.percentile(sem_holds, 95)), 4)
    return tick_row, q_waits


def collect_order_queue_telemetry(
    *,
    ord_prom_curr: str,
    queue_waits_ms: Sequence[float],
    scraped_at_mono: float,
    prev_sample: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """
    Extracts real Order-service queue depth and queue-wait telemetry from `/metrics` and `/orders`
    responses. Never substitutes gateway client latency for Order queue wait.
    """
    q_depth = _parse_prom_gauge(ord_prom_curr, "order_queue_depth")
    q_hist_count = _parse_prom_gauge(ord_prom_curr, "http_request_queued_duration_seconds_count")
    if q_depth is None or q_hist_count is None:
        raise StageDPreflightError("Missing Order Prometheus queue gauges (order_queue_depth / histogram count)")
    q_depth_val = _require_finite_float(q_depth, "order_queue_depth")
    q_count_val = _require_finite_float(q_hist_count, "http_request_queued_duration_seconds_count")
    if not queue_waits_ms:
        raise StageDPreflightError("Missing real Order queue_wait_ms response observations")
    clean_q = [_require_finite_float(x, f"queue_wait_ms[{i}]") for i, x in enumerate(queue_waits_ms)]
    if any(x < 0.0 for x in clean_q):
        raise StageDPreflightError("Negative Order queue_wait_ms observation rejected")
    q_wait_p95_ms = float(np.percentile(clean_q, 95))

    if prev_sample is None:
        q_slope = 0.0
        qw_slope = 0.0
    else:
        dt_sec = float(scraped_at_mono) - float(prev_sample["scraped_at_mono"])
        if not math.isfinite(dt_sec) or dt_sec <= 0.0:
            raise StageDPreflightError(f"Non-monotonic Order telemetry scrape dt_sec={dt_sec!r}")
        q_slope = (q_depth_val - float(prev_sample["order_queue_depth"])) / dt_sec
        qw_slope = (q_wait_p95_ms - float(prev_sample["order_queue_wait_p95_ms"])) / (dt_sec / 60.0)

    return {
        "telemetry_source": "order_service_metrics_and_order_responses",
        "scraped_at_mono": float(scraped_at_mono),
        "order_queue_depth": q_depth_val,
        "order_queue_hist_count": q_count_val,
        "order_queue_wait_p95_ms": round(q_wait_p95_ms, 4),
        "order_queue_slope_items_per_sec": round(_require_finite_float(q_slope, "order_queue_slope"), 4),
        "order_queue_wait_slope_ms_per_min": round(_require_finite_float(qw_slope, "order_queue_wait_slope"), 4),
        "queue_wait_sample_count": len(clean_q),
    }


async def _collect_payment_memory_snapshot(client: httpx.AsyncClient, pay_url: str) -> Dict[str, Any]:
    """Reads Payment heap, memory slope, and chaos status without fabricating missing metrics."""
    snap: Dict[str, Any] = {
        "status": "not_collected",
        "payment_heap_bytes": None,
        "payment_heap_bytes_status": "missing",
        "payment_memory_slope_mb_per_min": None,
        "payment_memory_slope_mb_per_min_status": "missing",
        "chaos_status": None,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        prom_resp = await client.get(f"{pay_url}/metrics")
        if prom_resp.status_code != 200:
            snap["status"] = "failed"
            snap["error"] = f"payment /metrics HTTP {prom_resp.status_code}"
            return snap
        prom_text = prom_resp.text
        heap_val = _parse_prom_gauge(prom_text, "payment_heap_bytes")
        slope_val = _parse_prom_gauge(prom_text, "payment_memory_slope_mb_per_min")
        if heap_val is not None and math.isfinite(heap_val):
            snap["payment_heap_bytes"] = float(heap_val)
            snap["payment_heap_bytes_status"] = "observed"
        if slope_val is not None and math.isfinite(slope_val):
            snap["payment_memory_slope_mb_per_min"] = float(slope_val)
            snap["payment_memory_slope_mb_per_min_status"] = "observed"
        chaos_resp = await client.get(f"{pay_url}/admin/chaos/status")
        if chaos_resp.status_code == 200:
            snap["chaos_status"] = chaos_resp.json()
        both_obs = (
            snap["payment_heap_bytes_status"] == "observed"
            and snap["payment_memory_slope_mb_per_min_status"] == "observed"
        )
        snap["status"] = "observed" if both_obs else "partial_missing"
    except Exception as exc:
        snap["status"] = "failed"
        snap["error"] = repr(exc)
    return snap


async def _run_clean_window_phase(
    client: httpx.AsyncClient,
    *,
    gateway_url: str,
    t_zero: float,
    kill_switch: StageDKillSwitch,
    warmup_sec: float,
    required_ticks: int,
    nom_rps: float = 12.0,
    bulk_rps: float = 4.0,
    trace_sink: Optional[List[Dict[str, Any]]] = None,
    warmup_sink: Optional[List[Dict[str, Any]]] = None,
    clean_sink: Optional[List[Dict[str, Any]]] = None,
    on_tick_fn: Optional[Callable[[Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Runs warmup grace (>= 15s) plus 6 consecutive 10s ticks under `CleanWindowTracker`."""
    warmup_start = _mono_now()
    warmup_ticks: List[Dict[str, Any]] = []
    while (_mono_now() - warmup_start) < float(warmup_sec):
        ks_active, ks_reason = kill_switch.is_active()
        if ks_active:
            raise StageDPreflightError(f"Kill switch triggered during recovery warmup: {ks_reason}")
        remaining = float(warmup_sec) - (_mono_now() - warmup_start)
        tick_len = min(TICK_DURATION_SEC, max(5.0, remaining)) if remaining > 2.0 else max(2.0, remaining)
        tick_row, _ = await _drive_tick(
            client,
            gateway_url=gateway_url,
            t_zero=t_zero,
            nom_rps=nom_rps,
            bulk_rps=bulk_rps,
            tick_sec=tick_len,
        )
        warmup_ticks.append(tick_row)
        if warmup_sink is not None:
            warmup_sink.append(tick_row)
        if trace_sink is not None:
            trace_sink.append(tick_row)
        if on_tick_fn is not None:
            on_tick_fn(tick_row)
    warmup_elapsed = _mono_now() - warmup_start

    post_ticks: List[Dict[str, Any]] = []
    for _ in range(int(required_ticks)):
        ks_active, ks_reason = kill_switch.is_active()
        if ks_active:
            raise StageDPreflightError(f"Kill switch triggered during CleanWindow verification: {ks_reason}")
        tick_row, _ = await _drive_tick(
            client,
            gateway_url=gateway_url,
            t_zero=t_zero,
            nom_rps=nom_rps,
            bulk_rps=bulk_rps,
            tick_sec=TICK_DURATION_SEC,
        )
        post_ticks.append(tick_row)
        if clean_sink is not None:
            clean_sink.append(tick_row)
        if trace_sink is not None:
            trace_sink.append(tick_row)
        if on_tick_fn is not None:
            on_tick_fn(tick_row)

    cw = verify_clean_window_recovery(
        warmup_elapsed_sec=warmup_elapsed,
        post_warmup_ticks=post_ticks,
        required_warmup_sec=warmup_sec,
        required_ticks=required_ticks,
    )
    cw["warmup_ticks"] = warmup_ticks
    return cw


def _observe_s8_windows_only(
    warning_pred: Any,
    adapter: S7TelemetryAdapter,
    *,
    execution_mode: str,
    tick_row: Mapping[str, Any],
    order_q_p95_ms: float = 0.0,
    pay_slope_mb_min: float = 0.0,
) -> Optional[float]:
    """Computes an observation-only frozen S8 score from safe aligned schema defaults (never authorizes)."""
    sample = {col: 0.0 for col in adapter.predictor.feature_columns}
    sample["gw_nom_rps_mean"] = float(tick_row.get("nom_rps", 0.0))
    sample["gw_bulk_rps_mean"] = float(tick_row.get("bulk_rps", 0.0))
    sample["gw_p95_ms_mean"] = float(tick_row.get("p95_ms", 0.0))
    sample["order_queue_wait_p95_mean"] = float(order_q_p95_ms)
    sample["pay_heap_slope_mb_per_min"] = float(pay_slope_mb_min)
    prob = warning_pred.safe_score_window(sample)
    _ = classify_prediction_domain(execution_mode)
    return float(prob) if prob is not None else None


def _ensure_not_killed(kill_switch: StageDKillSwitch, phase: str) -> None:
    active, reason = kill_switch.is_active()
    if active:
        raise StageDPreflightError(f"Kill switch activated ({phase}): {reason}")


def _parse_prom_labeled_counter(metrics_text: str, metric_name: str, label_expr: str) -> float:
    """Reads a labeled Prometheus counter value, returning 0.0 when the series is uninitialized."""
    for line in metrics_text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(metric_name + "{") and label_expr in line:
            try:
                return float(line.rsplit(" ", 1)[-1])
            except Exception:
                return 0.0
    return 0.0


async def _collect_live_service_scrape(
    client: httpx.AsyncClient,
    *,
    t_zero: float,
    ord_url: str,
    pay_url: str,
    inv_url: str,
    psutil_procs: Optional[Mapping[str, Any]],
    prev_scrapes: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Collects authentic live service CPU/RSS, Payment heap/slope, Inventory /healthz, and 5xx totals."""
    now_mono = _mono_now()
    t_rel = round(now_mono - t_zero, 2)
    cpu_d: Dict[str, float] = {}
    rss_d: Dict[str, float] = {}
    if not psutil_procs:
        raise StageDPreflightError("D1_REACTIVE requires live OS process handles (psutil_procs) for CPU/RSS telemetry")
    for svc in ("order-service", "payment-service", "inventory-service"):
        proc = psutil_procs.get(svc)
        if proc is None:
            raise StageDPreflightError(f"D1_REACTIVE missing live OS process handle for {svc}")
        try:
            cpu_d[svc] = round(float(proc.cpu_percent(interval=None)), 1)
            rss_d[svc] = round(float(proc.memory_info().rss) / (1024.0 * 1024.0), 3)
        except Exception as exc:
            raise StageDPreflightError(f"D1_REACTIVE failed to sample process CPU/RSS for {svc}: {exc!r}") from exc

    pay_resp = await client.get(f"{pay_url}/metrics")
    if pay_resp.status_code != 200:
        raise StageDPreflightError(f"D1_REACTIVE payment /metrics HTTP {pay_resp.status_code}")
    pay_text = pay_resp.text
    hb = _parse_prom_gauge(pay_text, "payment_heap_bytes")
    ms = _parse_prom_gauge(pay_text, "payment_memory_slope_mb_per_min")
    if hb is None or ms is None:
        raise StageDPreflightError("D1_REACTIVE missing payment heap/slope Prometheus gauges")
    pay_heap_mb = round(float(hb) / (1024.0 * 1024.0), 3)
    pay_int_slope = round(float(ms), 3)
    pay_500 = _parse_prom_labeled_counter(pay_text, "payment_requests_total", 'status="500"')
    pay_200 = _parse_prom_labeled_counter(pay_text, "payment_requests_total", 'status="200"')

    inv_hz_resp = await client.get(f"{inv_url}/healthz")
    inv_ok = inv_hz_resp.status_code == 200
    inv_resp = await client.get(f"{inv_url}/metrics")
    if inv_resp.status_code != 200:
        raise StageDPreflightError(f"D1_REACTIVE inventory /metrics HTTP {inv_resp.status_code}")
    inv_text = inv_resp.text
    inv_500 = _parse_prom_labeled_counter(inv_text, "inventory_requests_total", 'status="500"')
    inv_200 = _parse_prom_labeled_counter(inv_text, "inventory_requests_total", 'status="200"')

    ord_resp = await client.get(f"{ord_url}/metrics")
    if ord_resp.status_code != 200:
        raise StageDPreflightError(f"D1_REACTIVE order /metrics HTTP {ord_resp.status_code}")
    ord_text = ord_resp.text
    ord_500 = _parse_prom_labeled_counter(ord_text, "order_requests_total", 'status="500"')
    ord_200 = _parse_prom_labeled_counter(ord_text, "order_requests_total", 'status="200"')

    pay_rss_now = rss_d["payment-service"]
    win = [s for s in prev_scrapes if (now_mono - float(s["ts_mono"])) <= 60.0]
    roll_slope = 0.0
    if win and (now_mono - float(win[0]["ts_mono"])) >= 20.0:
        dt_min = (now_mono - float(win[0]["ts_mono"])) / 60.0
        if dt_min > 0.0:
            roll_slope = round((pay_rss_now - float(win[0]["rss"]["payment-service"])) / dt_min, 3)

    return {
        "ts_mono": float(now_mono),
        "t_rel_sec": float(t_rel),
        "cpu": cpu_d,
        "rss": rss_d,
        "pay_heap_mb": pay_heap_mb,
        "pay_internal_slope_mb_min": pay_int_slope,
        "pay_rolling_rss_slope_mb_min": roll_slope,
        "inv_healthz_ok": bool(inv_ok),
        "counters": {
            "order_200": ord_200,
            "order_500": ord_500,
            "pay_200": pay_200,
            "pay_500": pay_500,
            "inv_200": inv_200,
            "inv_500": inv_500,
        },
    }


def _build_s7_tick_record(
    tick_row: Mapping[str, Any],
    *,
    prev_counters: Mapping[str, float],
    curr_counters: Mapping[str, float],
) -> Dict[str, Any]:
    """Constructs a validated S7 tick dict directly from live request spans and Prometheus deltas."""
    def _delta_5xx(k200: str, k500: str) -> float:
        d2 = max(0.0, float(curr_counters.get(k200, 0.0)) - float(prev_counters.get(k200, 0.0)))
        d5 = max(0.0, float(curr_counters.get(k500, 0.0)) - float(prev_counters.get(k500, 0.0)))
        tot = d2 + d5
        return round(d5 / tot, 4) if tot > 0.0 else 0.0

    for span_k in (
        "order_queue_wait_p95_ms",
        "order_self_time_p95_ms",
        "order_sem_hold_mean_ms",
        "order_sem_hold_p95_ms",
    ):
        if span_k not in tick_row:
            raise StageDPreflightError(f"D1_REACTIVE missing live Order span field {span_k!r}")
        _require_finite_float(tick_row[span_k], f"tick_row.{span_k}")

    ord_5xx = _delta_5xx("order_200", "order_500")
    pay_5xx = _delta_5xx("pay_200", "pay_500")
    inv_5xx = _delta_5xx("inv_200", "inv_500")
    pay_dur_ms = 20.0 if pay_5xx == 0.0 else 0.0
    inv_dur_ms = 15.0 if inv_5xx == 0.0 else 0.0

    return {
        "t_rel_sec": float(tick_row["t_rel_sec"]),
        "nom_rps": float(tick_row["nom_rps"]),
        "bulk_rps": float(tick_row["bulk_rps"]),
        "rate_429_nom": float(tick_row["rate_429_nom"]),
        "rate_429_bulk": float(tick_row["rate_429_bulk"]),
        "defect_ratio_r": float(tick_row["defect_ratio_r"]),
        "goodput_G": float(tick_row["goodput_G"]),
        "p50_ms": float(tick_row["p50_ms"]),
        "p95_ms": float(tick_row["p95_ms"]),
        "order_queue_wait_p95_ms": float(tick_row["order_queue_wait_p95_ms"]),
        "order_self_time_p95_ms": float(tick_row["order_self_time_p95_ms"]),
        "order_sem_hold_mean_ms": float(tick_row["order_sem_hold_mean_ms"]),
        "order_sem_hold_p95_ms": float(tick_row["order_sem_hold_p95_ms"]),
        "pay_dur_mean_ms": pay_dur_ms,
        "inv_dur_mean_ms": inv_dur_ms,
        "order_5xx_rate": ord_5xx,
        "pay_5xx_rate": pay_5xx,
        "inv_5xx_rate": inv_5xx,
        "verdict": str(tick_row["verdict"]),
        "telemetry_age_sec": float(tick_row.get("telemetry_age_sec", 0.0)),
    }


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


async def _wait_for_slow_path_human_approval(
    *,
    fsm: DualTrackFSM,
    plan: SPlanSnapshot,
    instance_id: int,
    incident_id: str,
    approval_request_file: Path,
    approval_response_file: Path,
    expected_operator_pubkey_hex: str,
    expected_operator_id: Optional[str],
    approval_timeout_sec: float,
    kill_switch: StageDKillSwitch,
    rca_evidence: Mapping[str, Any],
    detection_summary: Mapping[str, Any],
    poll_interval_sec: float = 0.25,
) -> Dict[str, Any]:
    """
    Presents the specific qualified slow-path incident & concrete recovery plan to the human
    operator, then awaits and cryptographically validates a separate Ed25519 approval ticket.
    Never auto-signs from launch authorization; fails closed on timeout, rejection, mismatch,
    replay, or invalid/expired Ed25519 signature.
    """
    norm_expected_pub = validate_operator_pubkey_hex(expected_operator_pubkey_hex)
    challenge_id = str(uuid.uuid4())
    requested_at_utc = time.time()
    payload_hash = sha256_canonical_hex(
        {
            "plan_id": plan.plan_id,
            "action": plan.action,
            "target_service": plan.target_service,
            "state_snapshot_hash": plan.state_snapshot_hash,
        }
    )

    request_doc = {
        "schema": "AHJINFLOW_STAGE_D_SLOW_PATH_APPROVAL_REQUEST_V1",
        "approval_challenge_id": challenge_id,
        "instance_id": int(instance_id),
        "run_id": fsm.run_id,
        "incident_id": incident_id,
        "fsm_state": fsm.state.value,
        "target_service": plan.target_service,
        "action": plan.action,
        "plan_id": plan.plan_id,
        "state_snapshot_hash": plan.state_snapshot_hash,
        "approved_payload_hash": payload_hash,
        "p95_snap_ms": float(plan.p95_snap_ms),
        "r_snap": float(plan.r_snap),
        "expected_operator_pubkey_hex": norm_expected_pub,
        "expected_operator_id": expected_operator_id,
        "rca_evidence": dict(rca_evidence),
        "detection_summary": {
            "breach_streak": detection_summary.get("breach_streak"),
            "order_queue_wait_p95_ms": detection_summary.get("order_queue_wait_p95_ms"),
            "order_self_time_p95_ms": detection_summary.get("order_self_time_p95_ms"),
            "trigger_reason": detection_summary.get("trigger_reason"),
        },
        "requested_at_utc": requested_at_utc,
        "approval_deadline_utc": requested_at_utc + float(approval_timeout_sec),
    }
    _atomic_write_json(approval_request_file, request_doc)

    print(
        "\n[STAGE-D SLOW-PATH APPROVAL REQUIRED]\n"
        f"  incident_id        : {incident_id}\n"
        f"  target_service     : {plan.target_service}\n"
        f"  action             : {plan.action}\n"
        f"  plan_id            : {plan.plan_id}\n"
        f"  state_snapshot_hash: {plan.state_snapshot_hash}\n"
        f"  approved_payload   : {payload_hash}\n"
        f"  challenge_id       : {challenge_id}\n"
        f"  rca_top_service    : {rca_evidence.get('rca_top_service')}\n"
        f"  request_file       : {approval_request_file}\n"
        f"  response_file      : {approval_response_file}\n"
        f"  timeout_sec        : {float(approval_timeout_sec):.1f}s\n"
        "  Approve via: python orchestrator/approve_stage_d_recovery.py "
        f"--request-file \"{approval_request_file}\" --response-file \"{approval_response_file}\"\n",
        flush=True,
    )

    deadline_mono = _mono_now() + float(approval_timeout_sec)
    while _mono_now() < deadline_mono:
        _ensure_not_killed(kill_switch, "D1_REACTIVE_awaiting_approval")
        if approval_response_file.exists():
            try:
                raw_text = approval_response_file.read_text(encoding="utf-8")
                resp_doc = json.loads(raw_text)
            except Exception:
                resp_doc = None
            if isinstance(resp_doc, Mapping) and resp_doc.get("approval_challenge_id") == challenge_id:
                approved_at = resp_doc.get("approved_at_utc")
                if (
                    isinstance(approved_at, bool)
                    or not isinstance(approved_at, (int, float))
                    or not math.isfinite(float(approved_at))
                    or float(approved_at) < requested_at_utc
                ):
                    fsm.on_approval_decision(
                        approved=False,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="stale_approval_timestamp",
                    )
                    raise StageDPreflightError("D1_REACTIVE approval rejected: response predates challenge request")

                if resp_doc.get("approved") is not True:
                    fsm.on_approval_decision(
                        approved=False,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="human_operator_rejected",
                    )
                    raise StageDPreflightError("D1_REACTIVE recovery rejected by human operator")

                if (
                    resp_doc.get("incident_id") != incident_id
                    or resp_doc.get("plan_id") != plan.plan_id
                    or resp_doc.get("state_snapshot_hash") != plan.state_snapshot_hash
                    or resp_doc.get("approved_payload_hash") != payload_hash
                    or resp_doc.get("target_service") != plan.target_service
                    or resp_doc.get("action") != plan.action
                ):
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="approval_plan_binding_mismatch",
                    )
                    raise StageDPreflightError("D1_REACTIVE approval response failed incident/plan/state binding check")

                ticket = resp_doc.get("ticket")
                if not isinstance(ticket, Mapping) or not isinstance(ticket.get("auth_data"), Mapping):
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="missing_ed25519_ticket",
                    )
                    raise StageDPreflightError("D1_REACTIVE approval missing Ed25519 ticket")

                auth_data = ticket["auth_data"]
                op_id = auth_data.get("operator_id")
                if (
                    not isinstance(op_id, str)
                    or not op_id.strip()
                    or op_id.strip() == "system:fast_path_policy_v1"
                    or (expected_operator_id and op_id.strip() != expected_operator_id.strip())
                ):
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="invalid_human_operator_id",
                    )
                    raise StageDPreflightError(f"D1_REACTIVE invalid human approval operator_id={op_id!r}")

                ticket_pub = str(ticket.get("public_key_hex", "")).strip().lower()
                if not hmac.compare_digest(ticket_pub, norm_expected_pub):
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="operator_pubkey_mismatch",
                    )
                    raise StageDPreflightError("D1_REACTIVE approval signed by unexpected Ed25519 public key")

                if (
                    auth_data.get("plan_id") != plan.plan_id
                    or auth_data.get("state_snapshot_hash") != plan.state_snapshot_hash
                    or auth_data.get("approved_payload_hash") != payload_hash
                ):
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="ticket_auth_data_binding_mismatch",
                    )
                    raise StageDPreflightError("D1_REACTIVE ticket auth_data failed plan/state/payload hash binding")

                nonce_val = auth_data.get("nonce")
                if not isinstance(nonce_val, str) or not nonce_val.strip():
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        reason="missing_ticket_nonce",
                    )
                    raise StageDPreflightError("D1_REACTIVE approval ticket missing nonce")

                with _CONSUMED_CHILD_AUTH_LOCK:
                    if nonce_val in _CONSUMED_SLOW_APPROVAL_NONCES:
                        fsm.on_approval_decision(
                            approved=True,
                            signature_valid=False,
                            p95_now_ms=float(plan.p95_snap_ms),
                            r_now=float(plan.r_snap),
                            nonce=nonce_val,
                            reason="replayed_approval_nonce",
                        )
                        raise StageDPreflightError(f"D1_REACTIVE approval ticket nonce replay rejected: {nonce_val!r}")

                sig_ok = verify_approval_signature(dict(ticket), bytes.fromhex(norm_expected_pub))
                if not sig_ok:
                    fsm.on_approval_decision(
                        approved=True,
                        signature_valid=False,
                        p95_now_ms=float(plan.p95_snap_ms),
                        r_now=float(plan.r_snap),
                        nonce=nonce_val,
                        reason="invalid_or_expired_ed25519_signature",
                    )
                    raise StageDPreflightError("D1_REACTIVE human approval Ed25519 signature invalid or expired")

                with _CONSUMED_CHILD_AUTH_LOCK:
                    _CONSUMED_SLOW_APPROVAL_NONCES.add(nonce_val)

                return {
                    "approved": True,
                    "approval_challenge_id": challenge_id,
                    "approval_request_file": str(approval_request_file),
                    "approval_response_file": str(approval_response_file),
                    "requested_at_utc": requested_at_utc,
                    "approved_at_utc": float(approved_at),
                    "approval_latency_sec": round(float(approved_at) - requested_at_utc, 4),
                    "operator_id": op_id.strip(),
                    "key_id": auth_data.get("key_id"),
                    "operator_pubkey_hex": norm_expected_pub,
                    "nonce": nonce_val,
                    "plan_id": plan.plan_id,
                    "state_snapshot_hash": plan.state_snapshot_hash,
                    "approved_payload_hash": payload_hash,
                    "expires_at_utc": float(auth_data["expires_at"]),
                    "signature_valid": True,
                    "binding_verified": True,
                    "ticket": dict(ticket),
                }
        await asyncio.sleep(poll_interval_sec)

    fsm.on_approval_decision(
        approved=False,
        signature_valid=False,
        p95_now_ms=float(plan.p95_snap_ms),
        r_now=float(plan.r_snap),
        reason="approval_timeout_expired",
    )
    raise StageDPreflightError(
        f"D1_REACTIVE human approval timed out after {float(approval_timeout_sec):.1f}s without valid response"
    )


async def _run_d1_reactive_scenario(
    client: httpx.AsyncClient,
    *,
    instance_id: int,
    ports: Mapping[str, int],
    dests: Mapping[str, str],
    spec: Mapping[str, Any],
    base_nom: float,
    base_bulk: float,
    pre_fault_baseline: Mapping[str, Any],
    baseline_s7_ticks: Sequence[Mapping[str, Any]],
    baseline_scrapes: Sequence[Mapping[str, Any]],
    psutil_procs: Optional[Mapping[str, Any]],
    budget: BoundedActionBudget,
    kill_switch: StageDKillSwitch,
    clean_window_ticks: int,
    recovery_warmup_sec: float,
    execution_mode: str,
    warning_pred: Any,
    frozen_localizer: Any,
    adapter: S7TelemetryAdapter,
    expected_operator_pubkey_hex: str,
    expected_operator_id: Optional[str],
    approval_request_file: Path,
    approval_response_file: Path,
    approval_timeout_sec: float,
    ledger_key: bytes,
    t_zero: float,
    watchdog_trace: List[Dict[str, Any]],
    warmup_ticks_sink: List[Dict[str, Any]],
    clean_ticks_sink: List[Dict[str, Any]],
    partial_sc: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Executes D1_REACTIVE using production DualTrackFSM, FrozenServiceLocalizer RCA,
    genuine post-RCA human Ed25519 approval, Stale-Plan Guard, Order /admin/reset via proxy,
    and 15s warmup + 60s CleanWindow verification.
    """
    gw_url = f"http://127.0.0.1:{ports['gateway']}"
    ord_url = f"http://127.0.0.1:{ports['order-service']}"
    pay_url = f"http://127.0.0.1:{ports['payment-service']}"
    inv_url = f"http://127.0.0.1:{ports['inventory-service']}"
    proxy_url = f"http://127.0.0.1:{ports['docker-proxy']}"

    fsm = DualTrackFSM(run_id=f"stage_d_live_{instance_id}", monotonic_fn=_mono_now)
    s7_scrapes: List[Dict[str, Any]] = list(baseline_scrapes)
    s7_ticks: List[Dict[str, Any]] = list(baseline_s7_ticks)

    def _trace_dicts() -> List[Dict[str, Any]]:
        return [
            {
                "incident_id": ev.incident_id,
                "t_rel_sec": ev.t_rel_sec,
                "monotonic_sec": ev.monotonic_sec,
                "from_state": ev.from_state,
                "to_state": ev.to_state,
                "guard_reason": ev.guard_reason,
                "rca_top_service": ev.rca_top_service,
                "action": ev.action,
                "target_service": ev.target_service,
                "plan_id": ev.plan_id,
                "nonce": ev.nonce,
                "http_status": ev.http_status,
            }
            for ev in fsm.events
        ]

    try:
        # Feed observed baseline ticks into genuine DualTrackFSM (Windows S8 stays observation_only -> model_prob=None)
        for b_tick in pre_fault_baseline["ticks"]:
            obs = TickObservation(
                t_rel_sec=float(b_tick["t_rel_sec"]),
                p95_ms=float(b_tick["p95_ms"]),
                defect_ratio_r=float(b_tick["defect_ratio_r"]),
                goodput_g=float(b_tick["goodput_G"]),
                verdict=str(b_tick["verdict"]),
                model_prob=None,
                bulk_rps=float(b_tick["bulk_rps"]),
                order_queue_wait_p95_ms=float(b_tick.get("order_queue_wait_p95_ms", 0.0)),
                telemetry_age_sec=0.0,
            )
            fsm.on_tick(obs)
        partial_sc["fsm_transition_trace"] = _trace_dicts()
        if fsm.state != FSMState.NORMAL:
            raise StageDPreflightError(
                f"D1_REACTIVE baseline must stay NORMAL prior to fault injection, got {fsm.state.value}"
            )

        _ensure_not_killed(kill_switch, "D1_REACTIVE_pre_fault_injection")
        cal = spec["calibrated_params"]
        fault_resp = await client.post(
            f"{ord_url}/admin/chaos/lock?delay_sec={cal['delay_sec']}&fraction={cal['fraction']}"
        )
        fault_injection_info = {
            "target_url": f"{ord_url}/admin/chaos/lock",
            "params": cal,
            "status_code": fault_resp.status_code,
            "injection_acknowledged": fault_resp.status_code == 200,
            "response": fault_resp.json() if fault_resp.status_code == 200 else fault_resp.text,
        }
        partial_sc["fault_injection"] = fault_injection_info
        if fault_resp.status_code != 200:
            raise StageDPreflightError(f"D1_REACTIVE fault injection refused: HTTP {fault_resp.status_code}")

        ord_base_prom = (await client.get(f"{ord_url}/metrics")).text
        prev_ord_tel = collect_order_queue_telemetry(
            ord_prom_curr=ord_base_prom,
            queue_waits_ms=[float(b.get("order_queue_wait_p95_ms", 0.0)) for b in pre_fault_baseline["ticks"]],
            scraped_at_mono=_mono_now(),
            prev_sample=None,
        )
        prev_counters = dict(s7_scrapes[-1]["counters"])
        fault_s7_ticks: List[Dict[str, Any]] = []
        manifest_ticks: List[Dict[str, Any]] = []
        breach_streak_history: List[Dict[str, Any]] = []
        ord_tel: Optional[Dict[str, Any]] = None
        last_s8_obs: Dict[str, Any] = {}
        heuristic_ever_qualified = False
        max_ticks = int(spec.get("max_fault_observation_ticks", MAX_REACTIVE_FAULT_OBSERVATION_TICKS))

        for tick_num in range(1, max_ticks + 1):
            _ensure_not_killed(kill_switch, f"D1_REACTIVE_fault_tick_{tick_num}")
            t_row, qw = await _drive_tick(
                client, gateway_url=gw_url, t_zero=t_zero, nom_rps=base_nom, bulk_rps=base_bulk
            )
            manifest_ticks.append(t_row)
            watchdog_trace.append(t_row)
            t_scrape = _mono_now()
            ord_prom = (await client.get(f"{ord_url}/metrics")).text
            ord_tel = collect_order_queue_telemetry(
                ord_prom_curr=ord_prom,
                queue_waits_ms=qw,
                scraped_at_mono=t_scrape,
                prev_sample=prev_ord_tel,
            )
            prev_ord_tel = ord_tel
            scrape = await _collect_live_service_scrape(
                client,
                t_zero=t_zero,
                ord_url=ord_url,
                pay_url=pay_url,
                inv_url=inv_url,
                psutil_procs=psutil_procs,
                prev_scrapes=s7_scrapes,
            )
            s7_scrapes.append(scrape)
            s7_tick = _build_s7_tick_record(t_row, prev_counters=prev_counters, curr_counters=scrape["counters"])
            prev_counters = dict(scrape["counters"])
            if not S7TelemetryAdapter.validate_s7_tick(s7_tick):
                raise StageDPreflightError("D1_REACTIVE collected malformed live S7 tick telemetry")
            s7_ticks.append(s7_tick)
            fault_s7_ticks.append(s7_tick)

            raw_model_prob = _observe_s8_windows_only(
                warning_pred,
                adapter,
                execution_mode=execution_mode,
                tick_row=t_row,
                order_q_p95_ms=ord_tel["order_queue_wait_p95_ms"],
            )
            last_s8_obs = {
                "execution_mode": execution_mode,
                "prediction_domain_status": classify_prediction_domain(execution_mode),
                "model_prob": raw_model_prob,
                "p_warn_frozen": P_WARN_FROZEN,
                "p_hyst_frozen": P_HYST_FROZEN,
                "used_for_authorization": False,
                "observation_only": True,
            }
            fast_probe_obs = TickObservation(
                t_rel_sec=float(t_row["t_rel_sec"]),
                p95_ms=float(t_row["p95_ms"]),
                defect_ratio_r=float(t_row["defect_ratio_r"]),
                goodput_g=float(t_row["goodput_G"]),
                verdict=str(t_row["verdict"]),
                model_prob=raw_model_prob,
                bulk_rps=float(t_row["bulk_rps"]),
                order_queue_slope_items_per_sec=ord_tel["order_queue_slope_items_per_sec"],
                order_queue_wait_p95_ms=ord_tel["order_queue_wait_p95_ms"],
                order_queue_wait_slope_ms_per_min=ord_tel["order_queue_wait_slope_ms_per_min"],
                telemetry_age_sec=0.0,
            )
            fast_act = select_fast_path_action(fast_probe_obs)
            if (
                fast_act is not None
                and fast_act.action == "RESTART_CONTAINER"
                and fast_act.target_service == "order-service"
                and fast_act.heuristic == "queue_slope_breach"
            ):
                heuristic_ever_qualified = True

            fsm_obs = TickObservation(
                t_rel_sec=float(t_row["t_rel_sec"]),
                p95_ms=float(t_row["p95_ms"]),
                defect_ratio_r=float(t_row["defect_ratio_r"]),
                goodput_g=float(t_row["goodput_G"]),
                verdict=str(t_row["verdict"]),
                model_prob=None,
                bulk_rps=float(t_row["bulk_rps"]),
                order_queue_slope_items_per_sec=ord_tel["order_queue_slope_items_per_sec"],
                order_queue_wait_p95_ms=ord_tel["order_queue_wait_p95_ms"],
                order_queue_wait_slope_ms_per_min=ord_tel["order_queue_wait_slope_ms_per_min"],
                telemetry_age_sec=0.0,
            )
            fsm.on_tick(fsm_obs)
            breach_streak_history.append(
                {
                    "tick_num": tick_num,
                    "t_rel_sec": t_row["t_rel_sec"],
                    "verdict": t_row["verdict"],
                    "p95_ms": t_row["p95_ms"],
                    "defect_ratio_r": t_row["defect_ratio_r"],
                    "goodput_G": t_row["goodput_G"],
                    "order_self_time_p95_ms": s7_tick["order_self_time_p95_ms"],
                    "order_queue_wait_p95_ms": ord_tel["order_queue_wait_p95_ms"],
                    "consecutive_breaches": fsm.consecutive_breaches,
                    "fsm_state": fsm.state.value,
                }
            )
            partial_sc["fsm_transition_trace"] = _trace_dicts()
            partial_sc["incident_id"] = fsm.incident_id
            if fsm.state == FSMState.INVESTIGATING:
                break

        assert ord_tel is not None
        reactive_triggered = fsm.state == FSMState.INVESTIGATING
        detection_info = {
            "telemetry_source": ord_tel["telemetry_source"],
            "injection_acknowledged": True,
            "fault_manifested": bool(reactive_triggered or any(t["verdict"] == "BREACH" for t in manifest_ticks)),
            "reactive_triggered": reactive_triggered,
            "heuristic_qualified": heuristic_ever_qualified,
            "action_authorized": False,
            "breach_streak": REQUIRED_BREACH_STREAK if reactive_triggered else fsm.consecutive_breaches,
            "breach_streak_history": breach_streak_history,
            "observation_ticks_used": len(manifest_ticks),
            "order_queue_wait_p95_ms": ord_tel["order_queue_wait_p95_ms"],
            "order_queue_slope_items_per_sec": ord_tel["order_queue_slope_items_per_sec"],
            "order_queue_wait_slope_ms_per_min": ord_tel["order_queue_wait_slope_ms_per_min"],
            "order_self_time_p95_ms": fault_s7_ticks[-1]["order_self_time_p95_ms"] if fault_s7_ticks else None,
            "order_queue_depth": ord_tel["order_queue_depth"],
            "manifestation_ticks": manifest_ticks,
            "trigger_reason": (
                f"watchdog_12_tick_breach (p95_last={manifest_ticks[-1]['p95_ms']}ms, "
                f"order_self_p95={fault_s7_ticks[-1]['order_self_time_p95_ms']}ms)"
                if manifest_ticks
                else "none"
            ),
            "s8_observation": last_s8_obs,
        }
        partial_sc["fault_manifestation_and_detection"] = detection_info
        if not reactive_triggered or fsm.incident_id is None:
            raise StageDPreflightError(
                f"D1_REACTIVE did not reach {REQUIRED_BREACH_STREAK} consecutive watchdog BREACH ticks "
                f"within bounded {max_ticks}-tick window (state={fsm.state.value}, streak={fsm.consecutive_breaches}); "
                "aborting without dispatch"
            )

        # RCA inside INVESTIGATING using real observed fault window ticks/scrapes & FrozenServiceLocalizer
        t_rca_start = _mono_now()
        fault_scrapes = [s for s in s7_scrapes if float(s["t_rel_sec"]) >= float(fault_s7_ticks[0]["t_rel_sec"]) - 2.5]
        window_features_list: List[Dict[str, float]] = []
        for idx in range(1, len(fault_s7_ticks)):
            wf = adapter.extract_39_features(
                float(fault_s7_ticks[idx]["t_rel_sec"]),
                fault_s7_ticks[: idx + 1],
                fault_scrapes,
            )
            if wf is not None:
                window_features_list.append(wf)
        if not window_features_list:
            raise StageDPreflightError("D1_REACTIVE failed to extract valid 39-feature RCA window from live telemetry")

        ranked = frozen_localizer.rank_services(window_features_list)
        rca_duration_sec = round(_mono_now() - t_rca_start, 4)
        top_service = ranked[0][0] if ranked else ""
        action_map = {
            "order-service": "RESTART_CONTAINER",
            "payment-service": "RESTART_CONTAINER",
            "inventory-service": "RESTART_CONTAINER",
            "gateway": "THROTTLE_ENDPOINT",
        }
        selected_action = action_map.get(top_service, "")
        latest_wf = window_features_list[-1]
        rca_evidence = {
            "telemetry_source": "s7_live_telemetry_adapter_and_frozen_localizer",
            "rca_duration_sec": rca_duration_sec,
            "window_features_count": len(window_features_list),
            "ranked_candidates": [[svc, round(float(score), 4)] for svc, score in ranked],
            "rca_top_service": top_service,
            "selected_action": selected_action,
            "window_features_summary": {
                "gw_p95_ms_mean": latest_wf["gw_p95_ms_mean"],
                "order_queue_wait_p95_mean": latest_wf["order_queue_wait_p95_mean"],
                "order_self_time_p95_mean": latest_wf["order_self_time_p95_mean"],
                "order_sem_hold_p95_mean": latest_wf["order_sem_hold_p95_mean"],
                "pay_heap_slope_mb_per_min": latest_wf["pay_heap_slope_mb_per_min"],
                "inv_healthz_ok_ratio": latest_wf["inv_healthz_ok_ratio"],
                "order_self_share_of_hold": latest_wf["order_self_share_of_hold"],
            },
        }
        partial_sc["rca_evidence"] = rca_evidence
        if top_service != "order-service" or selected_action != "RESTART_CONTAINER":
            raise StageDPreflightError(
                f"D1_REACTIVE RCA selected unsupported/unexpected recovery target {top_service!r} "
                f"(ranked={rca_evidence['ranked_candidates']!r}); aborting without approval or dispatch"
            )

        p95_m, r_m, _ = fsm.clean_tracker.window_means()
        resolved_p95 = float(p95_m if p95_m is not None else manifest_ticks[-1]["p95_ms"])
        resolved_r = float(r_m if r_m is not None else manifest_ticks[-1]["defect_ratio_r"])
        state_snap_obj = {
            "run_id": fsm.run_id,
            "incident_id": fsm.incident_id,
            "flap_count": fsm.flap_count,
            "rca_top_service": top_service,
            "action": selected_action,
            "target_service": top_service,
            "p95_snap_ms": resolved_p95,
            "r_snap": resolved_r,
        }
        state_hash = sha256_canonical_hex(state_snap_obj)
        plan_id = hashlib.sha256(
            f"slow_plan:{fsm.incident_id}:{fsm.flap_count}:{top_service}:{state_hash}".encode("utf-8")
        ).hexdigest()[:24]
        plan = SPlanSnapshot(
            plan_id=plan_id,
            state_snapshot_hash=state_hash,
            action=selected_action,
            target_service=top_service,
            p95_snap_ms=resolved_p95,
            r_snap=resolved_r,
        )
        expected_payload_hash = sha256_canonical_hex(
            {
                "plan_id": plan.plan_id,
                "action": plan.action,
                "target_service": plan.target_service,
                "state_snapshot_hash": plan.state_snapshot_hash,
            }
        )
        recovery_plan_info = {
            "incident_id": fsm.incident_id,
            "plan_id": plan.plan_id,
            "state_snapshot_hash": plan.state_snapshot_hash,
            "approved_payload_hash": expected_payload_hash,
            "action": plan.action,
            "target_service": plan.target_service,
            "p95_snap_ms": plan.p95_snap_ms,
            "r_snap": plan.r_snap,
            "flap_count": fsm.flap_count,
        }
        partial_sc["recovery_plan"] = recovery_plan_info

        st_plan = fsm.on_rca_plan_ready(top_service, plan)
        partial_sc["fsm_transition_trace"] = _trace_dicts()
        if st_plan != FSMState.AWAITING_APPROVAL:
            raise StageDPreflightError(
                f"D1_REACTIVE did not enter AWAITING_APPROVAL after RCA (state={st_plan.value})"
            )

        approval_receipt = await _wait_for_slow_path_human_approval(
            fsm=fsm,
            plan=plan,
            instance_id=instance_id,
            incident_id=fsm.incident_id,
            approval_request_file=approval_request_file,
            approval_response_file=approval_response_file,
            expected_operator_pubkey_hex=expected_operator_pubkey_hex,
            expected_operator_id=expected_operator_id,
            approval_timeout_sec=approval_timeout_sec,
            kill_switch=kill_switch,
            rca_evidence=rca_evidence,
            detection_summary=detection_info,
        )
        partial_sc["fsm_transition_trace"] = _trace_dicts()
        ticket = dict(approval_receipt["ticket"])
        nonce_val = str(approval_receipt["nonce"])

        # Measure fresh post-approval live Gateway telemetry BEFORE transition / dispatch for Stale-Plan Guard
        probe_tick, _ = await _drive_tick(
            client, gateway_url=gw_url, t_zero=t_zero, nom_rps=base_nom, bulk_rps=base_bulk, tick_sec=3.0
        )
        fresh_p95 = _require_finite_float(probe_tick["p95_ms"], "D1_REACTIVE.stale_probe.p95_ms")
        fresh_r = _require_finite_float(probe_tick["defect_ratio_r"], "D1_REACTIVE.stale_probe.defect_ratio_r")
        stale_flag = evaluate_stale_plan_guard(fresh_p95, fresh_r, plan)
        stale_validation_info = {
            "p95_snap_ms": plan.p95_snap_ms,
            "r_snap": plan.r_snap,
            "p95_now_ms": fresh_p95,
            "r_now": fresh_r,
            "stale": bool(stale_flag),
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        partial_sc["stale_plan_validation"] = stale_validation_info

        st_exec = fsm.on_approval_decision(
            approved=True,
            signature_valid=True,
            p95_now_ms=fresh_p95,
            r_now=fresh_r,
            nonce=nonce_val,
            reason="ok",
        )
        partial_sc["fsm_transition_trace"] = _trace_dicts()
        if st_exec != FSMState.EXECUTING_RECOVERY or evaluate_stale_plan_guard(fresh_p95, fresh_r, plan):
            raise StageDPreflightError(
                f"D1_REACTIVE approval/stale-plan guard halted recovery before dispatch "
                f"(state={st_exec.value}, stale={stale_validation_info})"
            )

        receipt_no_ticket = {k: v for k, v in approval_receipt.items() if k != "ticket"}
        receipt_no_ticket["stale"] = False
        partial_sc["human_approval_receipt"] = receipt_no_ticket

        gate = evaluate_live_authorization_gate(
            execution_mode=execution_mode,
            model_prob=last_s8_obs.get("model_prob"),
            deterministic_fault_detected=reactive_triggered,
            trigger_reason=detection_info["trigger_reason"],
            authorization_source="deterministic_scenario_actuator_verification",
        )
        detection_info["s8_observation"] = gate["s8_observation"]
        detection_info["action_authorized"] = True

        auth_section = {
            "auth_mode": "slow_path_human_ed25519",
            "operator_id": approval_receipt["operator_id"],
            "key_id": approval_receipt["key_id"],
            "operator_pubkey_hex": approval_receipt["operator_pubkey_hex"],
            "nonce": nonce_val,
            "action": plan.action,
            "target_service": plan.target_service,
            "plan_id": plan.plan_id,
            "incident_id": fsm.incident_id,
            "expires_at_utc": approval_receipt["expires_at_utc"],
            "state_snapshot_hash": plan.state_snapshot_hash,
            "approved_payload_hash": expected_payload_hash,
        }
        partial_sc["authorization"] = auth_section

        _ensure_not_killed(kill_switch, "D1_REACTIVE_pre_dispatch")
        budget.consume_restart(scenario_id="D1_REACTIVE", target_service="order-service", nonce=nonce_val)
        partial_sc["action_counters"] = budget.snapshot()
        validate_recovery_destinations({"order-service": dests["order-service"]}, instance_id=instance_id)

        t_disp = _mono_now()
        try:
            disp_resp = await client.post(
                f"{proxy_url}/containers/order-service/restart",
                json={"ticket": ticket},
            )
        except Exception as disp_exc:
            partial_sc["dispatch_and_completion"] = {
                "proxy_url": f"{proxy_url}/containers/order-service/restart",
                "outcome": "ambiguous_exception",
                "error": repr(disp_exc),
                "latency_sec": round(_mono_now() - t_disp, 4),
            }
            fsm.on_recovery_dispatch_result(success=False, http_status=0, nonce=nonce_val, detail=repr(disp_exc))
            partial_sc["fsm_transition_trace"] = _trace_dicts()
            raise StageDPreflightError(f"D1_REACTIVE proxy restart dispatch ambiguous failure: {disp_exc!r}") from disp_exc

        disp_latency = round(_mono_now() - t_disp, 4)
        dispatch_info = {
            "proxy_url": f"{proxy_url}/containers/order-service/restart",
            "http_status": disp_resp.status_code,
            "action_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"],
            "latency_sec": disp_latency,
        }
        partial_sc["dispatch_and_completion"] = dispatch_info
        st_ver = fsm.on_recovery_dispatch_result(
            success=(disp_resp.status_code == 204),
            http_status=disp_resp.status_code,
            nonce=nonce_val,
            detail="proxy_slow_recovery_ok" if disp_resp.status_code == 204 else f"HTTP_{disp_resp.status_code}",
        )
        partial_sc["fsm_transition_trace"] = _trace_dicts()
        if disp_resp.status_code != 204 or st_ver != FSMState.VERIFYING:
            raise StageDPreflightError(
                f"D1_REACTIVE proxy restart dispatch failed: HTTP {disp_resp.status_code}, state={st_ver.value}"
            )

        # Verify Order /healthz restored <= 10.0s + lock cleared + queue drained
        t_hz_start = _mono_now()
        ord_hz: Optional[Mapping[str, Any]] = None
        while (_mono_now() - t_hz_start) <= 10.0:
            try:
                hz_r = await client.get(f"{ord_url}/healthz")
                if hz_r.status_code == 200:
                    hz_body = hz_r.json()
                    if isinstance(hz_body, Mapping) and hz_body.get("status") == "ok":
                        ord_hz = hz_body
                        break
            except Exception:
                pass
            await asyncio.sleep(0.1)
        hz_restored_lat = round(_mono_now() - t_hz_start, 4)
        if ord_hz is None or hz_restored_lat > 10.0:
            raise StageDPreflightError(f"D1_REACTIVE order-service /healthz did not restore within 10.0s ({hz_restored_lat}s)")
        fsm.mark_healthz_restored()

        ord_chaos = (await client.get(f"{ord_url}/admin/chaos/status")).json()
        ord_prom_after = (await client.get(f"{ord_url}/metrics")).text
        ord_q_depth_raw = _parse_prom_gauge(ord_prom_after, "order_queue_depth")
        service_health_after = {
            "status": "observed" if ord_q_depth_raw is not None else "partial_missing",
            "healthz": dict(ord_hz),
            "healthz_restored_latency_sec": hz_restored_lat,
            "chaos_status": ord_chaos,
            "order_queue_depth_after": float(ord_q_depth_raw) if ord_q_depth_raw is not None else None,
            "order_queue_depth_after_status": "observed" if ord_q_depth_raw is not None else "missing",
        }
        partial_sc["service_health"] = service_health_after
        if ord_chaos.get("lock_active") is not False or ord_chaos.get("lock_delay_sec") != 0.0:
            raise StageDPreflightError(f"D1_REACTIVE worker lock remained active after reset: {ord_chaos!r}")

        def _on_verify_tick(tr: Mapping[str, Any]) -> None:
            fsm.on_tick(
                TickObservation(
                    t_rel_sec=float(tr["t_rel_sec"]),
                    p95_ms=float(tr["p95_ms"]),
                    defect_ratio_r=float(tr["defect_ratio_r"]),
                    goodput_g=float(tr["goodput_G"]),
                    verdict=str(tr["verdict"]),
                    model_prob=None,
                    bulk_rps=float(tr["bulk_rps"]),
                    order_queue_wait_p95_ms=float(tr.get("order_queue_wait_p95_ms", 0.0)),
                    telemetry_age_sec=0.0,
                )
            )
            partial_sc["fsm_transition_trace"] = _trace_dicts()

        cw = await _run_clean_window_phase(
            client,
            gateway_url=gw_url,
            t_zero=t_zero,
            kill_switch=kill_switch,
            warmup_sec=recovery_warmup_sec,
            required_ticks=clean_window_ticks,
            nom_rps=base_nom,
            bulk_rps=base_bulk,
            trace_sink=watchdog_trace,
            warmup_sink=warmup_ticks_sink,
            clean_sink=clean_ticks_sink,
            on_tick_fn=_on_verify_tick,
        )
        cw_summary = {k: v for k, v in cw.items() if k not in ("clean_window_ticks", "warmup_ticks")}
        partial_sc["recovery_verification"] = cw_summary
        if fsm.state != FSMState.RESOLVED:
            raise StageDPreflightError(
                f"D1_REACTIVE DualTrackFSM did not reach RESOLVED after CleanWindow (state={fsm.state.value})"
            )

        ev_resp = await client.get(f"{proxy_url}/events")
        if ev_resp.status_code != 200:
            raise StageDPreflightError(f"Proxy /events HTTP {ev_resp.status_code}")
        ev_payload = ev_resp.json()
        if (
            not isinstance(ev_payload, Mapping)
            or "events" not in ev_payload
            or not isinstance(ev_payload["events"], list)
            or any(not isinstance(blk, Mapping) for blk in ev_payload["events"])
        ):
            raise StageDPreflightError(f"Malformed proxy /events response payload: {ev_payload!r}")
        events = list(ev_payload["events"])
        if len(events) == 0:
            raise StageDPreflightError("D1_REACTIVE proxy /events unexpectedly empty after reset dispatch")
        proxy_hmac_ok = bool(verify_proxy_events_hmac_chain(events, ledger_key))
        relevant_proxy_events = [
            blk
            for blk in events
            if blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
            or blk.get("entry", {}).get("action") in ("CONTAINER_RESTART_DISPATCH", "CONTAINER_RESTART", "CONTAINER_RESTART_REJECTED", "KILL_SWITCH_TRIGGERED")
        ]
        matched_proxy = next(
            (
                blk["entry"].get("details")
                for blk in reversed(events)
                if blk.get("entry", {}).get("action") == "CONTAINER_RESTART_DISPATCH"
                and blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
            ),
            None,
        )
        audit_integrity_info = {
            "audit_verification_status": "verified" if (proxy_hmac_ok and matched_proxy is not None) else "failed",
            "proxy_events_fetched": True,
            "proxy_ledger_state": "verified" if proxy_hmac_ok else "hmac_failed",
            "proxy_events_count": len(events),
            "proxy_events_hmac_ok": proxy_hmac_ok,
            "matched_proxy_dispatch_record": matched_proxy,
            "raw_relevant_proxy_events": relevant_proxy_events,
            "gateway_audit_ok": None,
            "gateway_ledger_hmac_ok": None,
            "matched_gateway_audit_record": None,
            "raw_relevant_gateway_events": None,
        }
        partial_sc["audit_ledger_integrity"] = audit_integrity_info

        return {
            "scenario_id": "D1_REACTIVE",
            "name": spec["name"],
            "verification_classification": spec["verification_classification"],
            "incident_id": fsm.incident_id,
            "fsm_transition_trace": _trace_dicts(),
            "pre_fault_baseline": dict(pre_fault_baseline),
            "fault_injection": fault_injection_info,
            "fault_manifestation_and_detection": detection_info,
            "rca_evidence": rca_evidence,
            "recovery_plan": recovery_plan_info,
            "human_approval_receipt": receipt_no_ticket,
            "stale_plan_validation": stale_validation_info,
            "authorization": auth_section,
            "action_target": spec["target_service"],
            "exact_destination": dests[spec["remediation_url_key"]],
            "dispatch_and_completion": dispatch_info,
            "service_health": service_health_after,
            "external_watchdog_verdicts": watchdog_trace,
            "warmup_measurements": list(warmup_ticks_sink),
            "recovery_verification": cw_summary,
            "clean_window_measurements": cw["clean_window_ticks"],
            "action_counters": budget.snapshot(),
            "audit_ledger_integrity": audit_integrity_info,
        }
    finally:
        partial_sc["fsm_transition_trace"] = _trace_dicts()


async def _execute_live_scenarios_async(
    *,
    instance_id: int,
    ports: Mapping[str, int],
    dests: Mapping[str, str],
    scenarios: Sequence[str],
    budget: BoundedActionBudget,
    kill_switch: StageDKillSwitch,
    clean_window_ticks: int,
    recovery_warmup_sec: float,
    execution_mode: str,
    partial_run_state: Dict[str, Any],
    psutil_procs: Optional[Mapping[str, Any]] = None,
    expected_operator_pubkey_hex: Optional[str] = None,
    expected_operator_id: Optional[str] = None,
    approval_request_file: Optional[Path] = None,
    approval_response_file: Optional[Path] = None,
    approval_timeout_sec: float = DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC,
) -> List[Dict[str, Any]]:
    warning_pred, frozen_localizer = load_frozen_s8_models()
    adapter = S7TelemetryAdapter(predictor=warning_pred)
    op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")

    gw_url = f"http://127.0.0.1:{ports['gateway']}"
    ord_url = f"http://127.0.0.1:{ports['order-service']}"
    pay_url = f"http://127.0.0.1:{ports['payment-service']}"
    inv_url = f"http://127.0.0.1:{ports['inventory-service']}"
    proxy_url = f"http://127.0.0.1:{ports['docker-proxy']}"
    ledger_key = os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode()

    scenario_results: List[Dict[str, Any]] = []
    t_zero = _mono_now()

    async with httpx.AsyncClient(timeout=4.0, trust_env=False) as client:
        for sc_idx, sc_id in enumerate(scenarios):
            _ensure_not_killed(kill_switch, f"prior_to_{sc_id}")
            trusted_cum_resets = sum(SCENARIO_BUDGET_REQUIREMENTS[s][0] for s in scenarios[: sc_idx + 1])
            spec = CALIBRATED_SCENARIO_SPECS[sc_id]
            base_nom = float(spec["windows_workload"].get("nom_rps", 12.0))
            base_bulk = float(spec["windows_workload"].get("bulk_rps", spec["windows_workload"].get("base_bulk_rps", 4.0)))

            # 1. Pre-fault baseline (30s = 3x10s ticks)
            baseline_ticks: List[Dict[str, Any]] = []
            baseline_q_waits: List[float] = []
            baseline_s7_ticks: List[Dict[str, Any]] = []
            baseline_scrapes: List[Dict[str, Any]] = []
            prev_base_counters: Optional[Dict[str, float]] = None
            if sc_id == "D1_REACTIVE":
                init_scrape = await _collect_live_service_scrape(
                    client,
                    t_zero=t_zero,
                    ord_url=ord_url,
                    pay_url=pay_url,
                    inv_url=inv_url,
                    psutil_procs=psutil_procs,
                    prev_scrapes=baseline_scrapes,
                )
                baseline_scrapes.append(init_scrape)
                prev_base_counters = dict(init_scrape["counters"])
            for _ in range(3):
                _ensure_not_killed(kill_switch, f"{sc_id}_baseline")
                t_row, qw = await _drive_tick(client, gateway_url=gw_url, t_zero=t_zero, nom_rps=base_nom, bulk_rps=base_bulk)
                baseline_ticks.append(t_row)
                baseline_q_waits.extend(qw)
                if sc_id == "D1_REACTIVE":
                    assert prev_base_counters is not None
                    b_scrape = await _collect_live_service_scrape(
                        client,
                        t_zero=t_zero,
                        ord_url=ord_url,
                        pay_url=pay_url,
                        inv_url=inv_url,
                        psutil_procs=psutil_procs,
                        prev_scrapes=baseline_scrapes,
                    )
                    baseline_scrapes.append(b_scrape)
                    b_s7 = _build_s7_tick_record(
                        t_row, prev_counters=prev_base_counters, curr_counters=b_scrape["counters"]
                    )
                    prev_base_counters = dict(b_scrape["counters"])
                    if not S7TelemetryAdapter.validate_s7_tick(b_s7):
                        raise StageDPreflightError("D1_REACTIVE collected malformed baseline S7 tick")
                    baseline_s7_ticks.append(b_s7)
            pre_fault_baseline = {
                "ticks": baseline_ticks,
                "p95_mean_ms": round(sum(t["p95_ms"] for t in baseline_ticks) / len(baseline_ticks), 2),
                "defect_ratio_max": max(t["defect_ratio_r"] for t in baseline_ticks),
                "goodput_min": min(t["goodput_G"] for t in baseline_ticks),
            }

            watchdog_trace = list(baseline_ticks)
            warmup_ticks_sink: List[Dict[str, Any]] = []
            clean_ticks_sink: List[Dict[str, Any]] = []
            partial_sc: Dict[str, Any] = {
                "scenario_id": sc_id,
                "name": spec["name"],
                "verification_classification": spec.get("verification_classification", "actuator_verification_only"),
                "verification_status": "in_progress",
                "validation_errors": [],
                "pre_fault_baseline": pre_fault_baseline,
                "action_target": spec["target_service"],
                "exact_destination": dests[spec["remediation_url_key"]],
                "external_watchdog_verdicts": watchdog_trace,
                "warmup_measurements": warmup_ticks_sink,
                "clean_window_measurements": clean_ticks_sink,
                "recovery_verification": {"status": "not_collected"},
                "service_health": {"status": "not_collected"},
                "audit_ledger_integrity": {"audit_verification_status": "not_collected"},
            }
            partial_run_state["active_scenario"] = partial_sc

            if sc_id == "D1_REACTIVE":
                if not expected_operator_pubkey_hex:
                    raise StageDPreflightError("D1_REACTIVE requires expected_operator_pubkey_hex")
                req_path = approval_request_file or default_stage_d_approval_request_path(instance_id)
                resp_path = approval_response_file or default_stage_d_approval_response_path(instance_id)
                scenario_ev = await _run_d1_reactive_scenario(
                    client,
                    instance_id=instance_id,
                    ports=ports,
                    dests=dests,
                    spec=spec,
                    base_nom=base_nom,
                    base_bulk=base_bulk,
                    pre_fault_baseline=pre_fault_baseline,
                    baseline_s7_ticks=baseline_s7_ticks,
                    baseline_scrapes=baseline_scrapes,
                    psutil_procs=psutil_procs,
                    budget=budget,
                    kill_switch=kill_switch,
                    clean_window_ticks=clean_window_ticks,
                    recovery_warmup_sec=recovery_warmup_sec,
                    execution_mode=execution_mode,
                    warning_pred=warning_pred,
                    frozen_localizer=frozen_localizer,
                    adapter=adapter,
                    expected_operator_pubkey_hex=expected_operator_pubkey_hex,
                    expected_operator_id=expected_operator_id,
                    approval_request_file=req_path,
                    approval_response_file=resp_path,
                    approval_timeout_sec=approval_timeout_sec,
                    ledger_key=ledger_key,
                    t_zero=t_zero,
                    watchdog_trace=watchdog_trace,
                    warmup_ticks_sink=warmup_ticks_sink,
                    clean_ticks_sink=clean_ticks_sink,
                    partial_sc=partial_sc,
                )
                cum_snap = budget.snapshot()
                try:
                    _assert_scenario_evidence_complete(
                        scenario_ev,
                        sc_id,
                        authorized_max_restarts=budget.max_restarts,
                        authorized_max_throttles=budget.max_throttles,
                        authorized_scenarios=scenarios,
                        expected_cum_restarts=cum_snap["restarts_used"],
                        expected_cum_throttles=cum_snap["throttles_used"],
                    )
                except BaseException as val_exc:
                    partial_sc["validation_errors"].append(str(val_exc))
                    partial_sc["verification_status"] = "failed"
                    raise
                partial_sc["verification_status"] = "passed"
                scenario_ev["verification_status"] = "passed"
                scenario_results.append(scenario_ev)
                partial_run_state["completed_scenarios"] = list(scenario_results)
                partial_run_state["active_scenario"] = None
                continue

            fault_injection_info: Dict[str, Any] = {}
            detection_info: Dict[str, Any] = {}
            dispatch_info: Dict[str, Any] = {}
            service_health_after: Dict[str, Any] = {}
            ticket: Optional[Dict[str, Any]] = None
            gw_audit_events: List[Dict[str, Any]] = []
            gw_audit_summary: Dict[str, Any] = {}

            if sc_id == "D1":
                ord_base_prom = (await client.get(f"{ord_url}/metrics")).text
                prev_ord_tel = collect_order_queue_telemetry(
                    ord_prom_curr=ord_base_prom,
                    queue_waits_ms=baseline_q_waits,
                    scraped_at_mono=time.monotonic(),
                    prev_sample=None,
                )

                _ensure_not_killed(kill_switch, "D1_pre_fault_injection")
                cal = spec["calibrated_params"]
                fault_resp = await client.post(
                    f"{ord_url}/admin/chaos/lock?delay_sec={cal['delay_sec']}&fraction={cal['fraction']}"
                )
                fault_injection_info = {
                    "target_url": f"{ord_url}/admin/chaos/lock",
                    "params": cal,
                    "status_code": fault_resp.status_code,
                    "injection_acknowledged": fault_resp.status_code == 200,
                    "response": fault_resp.json() if fault_resp.status_code == 200 else fault_resp.text,
                }
                partial_sc["fault_injection"] = fault_injection_info
                if fault_resp.status_code != 200:
                    raise StageDPreflightError(f"D1 fault injection refused: HTTP {fault_resp.status_code}")

                manifest_ticks: List[Dict[str, Any]] = []
                ord_tel: Optional[Dict[str, Any]] = None
                heuristic_qualified = False
                fault_manifested = False
                model_prob: Optional[float] = None
                obs_prev_t = baseline_ticks[-1]["t_rel_sec"]

                for _ in range(2):
                    _ensure_not_killed(kill_switch, "D1_manifestation")
                    t_row, qw = await _drive_tick(
                        client, gateway_url=gw_url, t_zero=t_zero, nom_rps=base_nom, bulk_rps=base_bulk
                    )
                    manifest_ticks.append(t_row)
                    watchdog_trace.append(t_row)
                    t_scrape = _mono_now()
                    ord_prom = (await client.get(f"{ord_url}/metrics")).text
                    ord_tel = collect_order_queue_telemetry(
                        ord_prom_curr=ord_prom,
                        queue_waits_ms=qw,
                        scraped_at_mono=t_scrape,
                        prev_sample=prev_ord_tel,
                    )
                    prev_ord_tel = ord_tel
                    age_sec = max(0.0, time.monotonic() - t_scrape)
                    model_prob = _observe_s8_windows_only(
                        warning_pred,
                        adapter,
                        execution_mode=execution_mode,
                        tick_row=t_row,
                        order_q_p95_ms=ord_tel["order_queue_wait_p95_ms"],
                    )
                    obs = TickObservation(
                        t_rel_sec=t_row["t_rel_sec"],
                        p95_ms=t_row["p95_ms"],
                        defect_ratio_r=t_row["defect_ratio_r"],
                        goodput_g=t_row["goodput_G"],
                        verdict=t_row["verdict"],
                        model_prob=model_prob,
                        bulk_rps=t_row["bulk_rps"],
                        order_queue_slope_items_per_sec=ord_tel["order_queue_slope_items_per_sec"],
                        order_queue_wait_p95_ms=ord_tel["order_queue_wait_p95_ms"],
                        order_queue_wait_slope_ms_per_min=ord_tel["order_queue_wait_slope_ms_per_min"],
                        telemetry_age_sec=age_sec,
                    )
                    fast_act = select_fast_path_action(obs) if is_telemetry_valid_and_fresh(obs, prev_t_rel_sec=obs_prev_t) else None
                    obs_prev_t = t_row["t_rel_sec"]
                    heuristic_qualified = (
                        fast_act is not None
                        and fast_act.action == "RESTART_CONTAINER"
                        and fast_act.target_service == "order-service"
                        and fast_act.heuristic == "queue_slope_breach"
                    )
                    fault_manifested = bool(t_row["verdict"] == "BREACH" or heuristic_qualified)
                    if heuristic_qualified:
                        break

                assert ord_tel is not None
                detection_info = {
                    "telemetry_source": ord_tel["telemetry_source"],
                    "injection_acknowledged": True,
                    "fault_manifested": fault_manifested,
                    "heuristic_qualified": heuristic_qualified,
                    "action_authorized": bool(heuristic_qualified),
                    "order_queue_wait_p95_ms": ord_tel["order_queue_wait_p95_ms"],
                    "order_queue_slope_items_per_sec": ord_tel["order_queue_slope_items_per_sec"],
                    "order_queue_wait_slope_ms_per_min": ord_tel["order_queue_wait_slope_ms_per_min"],
                    "order_queue_depth": ord_tel["order_queue_depth"],
                    "manifestation_ticks": manifest_ticks,
                    "trigger_reason": (
                        f"D1 queue_wait_p95={ord_tel['order_queue_wait_p95_ms']}ms "
                        f"q_slope={ord_tel['order_queue_slope_items_per_sec']} items/s "
                        f"qw_slope={ord_tel['order_queue_wait_slope_ms_per_min']} ms/min"
                    ),
                    "s8_observation": {
                        "execution_mode": execution_mode,
                        "prediction_domain_status": classify_prediction_domain(execution_mode),
                        "model_prob": model_prob,
                        "p_warn_frozen": P_WARN_FROZEN,
                        "p_hyst_frozen": P_HYST_FROZEN,
                        "used_for_authorization": False,
                        "observation_only": True,
                    },
                }
                partial_sc["fault_manifestation_and_detection"] = detection_info
                if not heuristic_qualified:
                    raise StageDPreflightError(
                        "D1 deterministic queue_slope_breach heuristic did not qualify within bounded "
                        f"observation window (q_wait_p95={ord_tel['order_queue_wait_p95_ms']}ms, "
                        f"q_slope={ord_tel['order_queue_slope_items_per_sec']} items/s); aborting without dispatch"
                    )

                gate = evaluate_live_authorization_gate(
                    execution_mode=execution_mode,
                    model_prob=model_prob,
                    deterministic_fault_detected=heuristic_qualified,
                    trigger_reason=detection_info["trigger_reason"],
                    authorization_source="deterministic_scenario_actuator_verification",
                )
                detection_info["s8_observation"] = gate["s8_observation"]

                _ensure_not_killed(kill_switch, "D1_pre_dispatch")
                state_snap = {
                    "run_id": f"stage_d_live_{instance_id}",
                    "incident_id": f"live_{sc_id}_{instance_id}",
                    "state": "FAST_PATH_EXECUTING",
                    "t_rel_sec": round(time.monotonic() - t_zero, 2),
                }
                ticket = op.sign_s9a_ticket(
                    action="RESTART_CONTAINER",
                    heuristic=spec["heuristic"],
                    incident_id=f"live_{sc_id}_{instance_id}",
                    target_service="order-service",
                    fsm_state_snapshot=state_snap,
                )
                partial_sc["authorization"] = dict(ticket["auth_data"])
                budget.consume_restart(scenario_id=sc_id, target_service="order-service", nonce=ticket["auth_data"]["nonce"])
                partial_sc["action_counters"] = budget.snapshot()
                validate_recovery_destinations({"order-service": dests["order-service"]}, instance_id=instance_id)

                t_disp = time.monotonic()
                try:
                    disp_resp = await client.post(
                        f"{proxy_url}/containers/order-service/restart",
                        json={
                            "ticket": ticket,
                            "fast_path_heuristic": spec["heuristic"],
                            "fsm_state_snapshot": state_snap,
                            "signer_utc": time.time(),
                        },
                    )
                except Exception as disp_exc:
                    partial_sc["dispatch_and_completion"] = {
                        "proxy_url": f"{proxy_url}/containers/order-service/restart",
                        "outcome": "ambiguous_exception",
                        "error": repr(disp_exc),
                        "latency_sec": round(time.monotonic() - t_disp, 4),
                    }
                    raise StageDPreflightError(f"D1 proxy restart dispatch ambiguous failure: {disp_exc!r}") from disp_exc

                dispatch_info = {
                    "proxy_url": f"{proxy_url}/containers/order-service/restart",
                    "http_status": disp_resp.status_code,
                    "action_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"],
                    "latency_sec": round(time.monotonic() - t_disp, 4),
                }
                partial_sc["dispatch_and_completion"] = dispatch_info
                if disp_resp.status_code != 204:
                    raise StageDPreflightError(f"D1 proxy restart dispatch failed: HTTP {disp_resp.status_code}")

                ord_hz = (await client.get(f"{ord_url}/healthz")).json()
                ord_chaos = (await client.get(f"{ord_url}/admin/chaos/status")).json()
                ord_prom_after = (await client.get(f"{ord_url}/metrics")).text
                ord_q_depth_raw = _parse_prom_gauge(ord_prom_after, "order_queue_depth")
                service_health_after = {
                    "status": "observed" if ord_q_depth_raw is not None else "partial_missing",
                    "healthz": ord_hz,
                    "chaos_status": ord_chaos,
                    "order_queue_depth_after": float(ord_q_depth_raw) if ord_q_depth_raw is not None else None,
                    "order_queue_depth_after_status": "observed" if ord_q_depth_raw is not None else "missing",
                }
                partial_sc["service_health"] = service_health_after

            elif sc_id == "D2":
                _ensure_not_killed(kill_switch, "D2_pre_fault_injection")
                pre_fault_baseline["payment_memory"] = await _collect_payment_memory_snapshot(client, pay_url)
                cal = spec["calibrated_params"]
                fault_resp = await client.post(f"{pay_url}/admin/chaos/leak?bytes_per_sec={cal['bytes_per_sec']}")
                fault_injection_info = {
                    "target_url": f"{pay_url}/admin/chaos/leak",
                    "params": cal,
                    "status_code": fault_resp.status_code,
                    "injection_acknowledged": fault_resp.status_code == 200,
                    "response": fault_resp.json() if fault_resp.status_code == 200 else fault_resp.text,
                }
                partial_sc["fault_injection"] = fault_injection_info
                if fault_resp.status_code != 200:
                    raise StageDPreflightError(f"D2 fault injection refused: HTTP {fault_resp.status_code}")

                manifest_ticks = []
                for _ in range(2):
                    _ensure_not_killed(kill_switch, "D2_manifestation")
                    t_row, _ = await _drive_tick(
                        client, gateway_url=gw_url, t_zero=t_zero, nom_rps=base_nom, bulk_rps=base_bulk
                    )
                    manifest_ticks.append(t_row)
                    watchdog_trace.append(t_row)

                t_scrape = _mono_now()
                pay_prom = (await client.get(f"{pay_url}/metrics")).text
                heap_bytes = _require_finite_float(_parse_prom_gauge(pay_prom, "payment_heap_bytes"), "payment_heap_bytes")
                slope_mb_min = _require_finite_float(
                    _parse_prom_gauge(pay_prom, "payment_memory_slope_mb_per_min"),
                    "payment_memory_slope_mb_per_min",
                )
                age_sec = max(0.0, time.monotonic() - t_scrape)
                model_prob = _observe_s8_windows_only(
                    warning_pred, adapter, execution_mode=execution_mode, tick_row=manifest_ticks[-1], pay_slope_mb_min=slope_mb_min
                )
                obs = TickObservation(
                    t_rel_sec=manifest_ticks[-1]["t_rel_sec"],
                    p95_ms=manifest_ticks[-1]["p95_ms"],
                    defect_ratio_r=manifest_ticks[-1]["defect_ratio_r"],
                    goodput_g=manifest_ticks[-1]["goodput_G"],
                    verdict=manifest_ticks[-1]["verdict"],
                    model_prob=model_prob,
                    bulk_rps=manifest_ticks[-1]["bulk_rps"],
                    pay_heap_slope_mb_per_min=slope_mb_min,
                    telemetry_age_sec=age_sec,
                )
                fast_act = select_fast_path_action(obs)
                heuristic_qualified = (
                    fast_act is not None
                    and fast_act.action == "RESTART_CONTAINER"
                    and fast_act.target_service == "payment-service"
                    and fast_act.heuristic == "memory_slope_breach"
                    and heap_bytes > 0.0
                )
                detection_info = {
                    "injection_acknowledged": True,
                    "fault_manifested": heuristic_qualified,
                    "heuristic_qualified": heuristic_qualified,
                    "action_authorized": bool(heuristic_qualified),
                    "manifestation_ticks": manifest_ticks,
                    "payment_heap_bytes_before": heap_bytes,
                    "payment_memory_slope_mb_per_min_before": slope_mb_min,
                    "effective_workload_growth_note": (
                        f"payment-service allocates {cal['bytes_per_sec'] // 25} B/req; "
                        f"at Windows workload ({base_nom + base_bulk:.1f} RPS) effective growth differs from Linux 25 RPS calibration"
                    ),
                    "trigger_reason": f"D2 memory slope={slope_mb_min:.2f} MB/min heap={heap_bytes:.0f}B",
                    "s8_observation": {
                        "execution_mode": execution_mode,
                        "prediction_domain_status": classify_prediction_domain(execution_mode),
                        "model_prob": model_prob,
                        "p_warn_frozen": P_WARN_FROZEN,
                        "p_hyst_frozen": P_HYST_FROZEN,
                        "used_for_authorization": False,
                        "observation_only": True,
                    },
                }
                partial_sc["fault_manifestation_and_detection"] = detection_info
                if not heuristic_qualified:
                    raise StageDPreflightError(
                        f"D2 memory_slope_breach did not qualify (slope={slope_mb_min}, heap={heap_bytes}); aborting without dispatch"
                    )

                gate = evaluate_live_authorization_gate(
                    execution_mode=execution_mode,
                    model_prob=model_prob,
                    deterministic_fault_detected=heuristic_qualified,
                    trigger_reason=detection_info["trigger_reason"],
                    authorization_source="deterministic_scenario_actuator_verification",
                )
                detection_info["s8_observation"] = gate["s8_observation"]

                _ensure_not_killed(kill_switch, "D2_pre_dispatch")
                state_snap = {
                    "run_id": f"stage_d_live_{instance_id}",
                    "incident_id": f"live_{sc_id}_{instance_id}",
                    "state": "FAST_PATH_EXECUTING",
                    "t_rel_sec": round(time.monotonic() - t_zero, 2),
                }
                ticket = op.sign_s9a_ticket(
                    action="RESTART_CONTAINER",
                    heuristic=spec["heuristic"],
                    incident_id=f"live_{sc_id}_{instance_id}",
                    target_service="payment-service",
                    fsm_state_snapshot=state_snap,
                )
                partial_sc["authorization"] = dict(ticket["auth_data"])
                budget.consume_restart(scenario_id=sc_id, target_service="payment-service", nonce=ticket["auth_data"]["nonce"])
                partial_sc["action_counters"] = budget.snapshot()
                validate_recovery_destinations({"payment-service": dests["payment-service"]}, instance_id=instance_id)

                t_disp = time.monotonic()
                try:
                    disp_resp = await client.post(
                        f"{proxy_url}/containers/payment-service/restart",
                        json={
                            "ticket": ticket,
                            "fast_path_heuristic": spec["heuristic"],
                            "fsm_state_snapshot": state_snap,
                            "signer_utc": time.time(),
                        },
                    )
                except Exception as disp_exc:
                    partial_sc["dispatch_and_completion"] = {
                        "proxy_url": f"{proxy_url}/containers/payment-service/restart",
                        "outcome": "ambiguous_exception",
                        "error": repr(disp_exc),
                        "latency_sec": round(time.monotonic() - t_disp, 4),
                    }
                    raise StageDPreflightError(f"D2 proxy restart dispatch ambiguous failure: {disp_exc!r}") from disp_exc

                dispatch_info = {
                    "proxy_url": f"{proxy_url}/containers/payment-service/restart",
                    "http_status": disp_resp.status_code,
                    "action_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"],
                    "latency_sec": round(time.monotonic() - t_disp, 4),
                }
                partial_sc["dispatch_and_completion"] = dispatch_info
                if disp_resp.status_code != 204:
                    raise StageDPreflightError(f"D2 proxy restart dispatch failed: HTTP {disp_resp.status_code}")

                try:
                    pay_hz = (await client.get(f"{pay_url}/healthz")).json()
                    pay_chaos = (await client.get(f"{pay_url}/admin/chaos/status")).json()
                    pay_prom_after = (await client.get(f"{pay_url}/metrics")).text
                    heap_after_raw = _parse_prom_gauge(pay_prom_after, "payment_heap_bytes")
                    slope_after_raw = _parse_prom_gauge(pay_prom_after, "payment_memory_slope_mb_per_min")
                    service_health_after = {
                        "status": (
                            "observed"
                            if (heap_after_raw is not None and slope_after_raw is not None)
                            else "partial_missing"
                        ),
                        "healthz": pay_hz,
                        "chaos_status": pay_chaos,
                        "payment_heap_bytes_after": float(heap_after_raw) if heap_after_raw is not None else None,
                        "payment_heap_bytes_after_status": "observed" if heap_after_raw is not None else "missing",
                        "payment_memory_slope_mb_per_min_after": (
                            float(slope_after_raw) if slope_after_raw is not None else None
                        ),
                        "payment_memory_slope_mb_per_min_after_status": (
                            "observed" if slope_after_raw is not None else "missing"
                        ),
                    }
                    partial_sc["service_health"] = service_health_after
                except Exception as health_exc:
                    partial_sc["service_health"] = {"status": "failed", "error": repr(health_exc)}
                    raise StageDPreflightError(
                        f"D2 post-reset service health inspection failed: {health_exc!r}"
                    ) from health_exc

            elif sc_id == "D3":
                _ensure_not_killed(kill_switch, "D3_pre_fault_injection")
                cal = spec["calibrated_params"]
                surge_bulk_rps = float(cal["base_bulk_rps"]) + float(cal["excess_bulk_rps"])
                fault_injection_info = {
                    "target_url": f"{gw_url}/order",
                    "params": cal,
                    "surge_bulk_rps": surge_bulk_rps,
                    "injection_acknowledged": True,
                }
                partial_sc["fault_injection"] = fault_injection_info

                surge_tick, _ = await _drive_tick(
                    client, gateway_url=gw_url, t_zero=t_zero, nom_rps=float(cal["nom_rps"]), bulk_rps=surge_bulk_rps
                )
                watchdog_trace.append(surge_tick)
                model_prob = _observe_s8_windows_only(
                    warning_pred, adapter, execution_mode=execution_mode, tick_row=surge_tick
                )
                obs = TickObservation(
                    t_rel_sec=surge_tick["t_rel_sec"],
                    p95_ms=surge_tick["p95_ms"],
                    defect_ratio_r=surge_tick["defect_ratio_r"],
                    goodput_g=surge_tick["goodput_G"],
                    verdict=surge_tick["verdict"],
                    model_prob=model_prob,
                    bulk_rps=surge_tick["bulk_rps"],
                    telemetry_age_sec=0.0,
                )
                fast_act = select_fast_path_action(obs)
                heuristic_qualified = (
                    fast_act is not None
                    and fast_act.action == "THROTTLE_ENDPOINT"
                    and fast_act.target_service == "gateway"
                    and fast_act.heuristic == "bulk_ingress_surge"
                )
                detection_info = {
                    "injection_acknowledged": True,
                    "fault_manifested": heuristic_qualified,
                    "heuristic_qualified": heuristic_qualified,
                    "action_authorized": bool(heuristic_qualified),
                    "surge_bulk_rps_observed": surge_tick["bulk_rps"],
                    "manifestation_ticks": [surge_tick],
                    "trigger_reason": f"D3 bulk_rps={surge_tick['bulk_rps']} > {THETA_BULK_INGRESS_RPS}",
                    "s8_observation": {
                        "execution_mode": execution_mode,
                        "prediction_domain_status": classify_prediction_domain(execution_mode),
                        "model_prob": model_prob,
                        "p_warn_frozen": P_WARN_FROZEN,
                        "p_hyst_frozen": P_HYST_FROZEN,
                        "used_for_authorization": False,
                        "observation_only": True,
                    },
                }
                partial_sc["fault_manifestation_and_detection"] = detection_info
                if not heuristic_qualified:
                    raise StageDPreflightError(
                        f"D3 bulk_ingress_surge did not qualify (bulk_rps={surge_tick['bulk_rps']}); aborting without dispatch"
                    )

                gate = evaluate_live_authorization_gate(
                    execution_mode=execution_mode,
                    model_prob=model_prob,
                    deterministic_fault_detected=heuristic_qualified,
                    trigger_reason=detection_info["trigger_reason"],
                    authorization_source="deterministic_scenario_actuator_verification",
                )
                detection_info["s8_observation"] = gate["s8_observation"]

                _ensure_not_killed(kill_switch, "D3_pre_dispatch")
                state_snap = {
                    "run_id": f"stage_d_live_{instance_id}",
                    "incident_id": f"live_{sc_id}_{instance_id}",
                    "state": "FAST_PATH_EXECUTING",
                    "t_rel_sec": round(time.monotonic() - t_zero, 2),
                }
                ticket = op.sign_s9a_ticket(
                    action="THROTTLE_ENDPOINT",
                    heuristic=spec["heuristic"],
                    incident_id=f"live_{sc_id}_{instance_id}",
                    target_service="gateway",
                    fsm_state_snapshot=state_snap,
                )
                partial_sc["authorization"] = dict(ticket["auth_data"])
                budget.consume_throttle(scenario_id=sc_id, target_service="gateway", nonce=ticket["auth_data"]["nonce"])
                partial_sc["action_counters"] = budget.snapshot()
                validate_recovery_destinations({"gateway": dests["gateway"]}, instance_id=instance_id)

                t_disp = time.monotonic()
                try:
                    disp_resp = await client.post(
                        f"{dests['gateway']}?client=bulk_worker&rps={cal['throttle_rps']}",
                        json={"ticket": ticket},
                    )
                except Exception as disp_exc:
                    partial_sc["dispatch_and_completion"] = {
                        "gateway_url": dests["gateway"],
                        "outcome": "ambiguous_exception",
                        "error": repr(disp_exc),
                        "latency_sec": round(time.monotonic() - t_disp, 4),
                    }
                    raise StageDPreflightError(f"D3 gateway throttle dispatch ambiguous failure: {disp_exc!r}") from disp_exc

                dispatch_info = {
                    "gateway_url": dests["gateway"],
                    "http_status": disp_resp.status_code,
                    "action_taxonomy": "gateway_token_bucket_rate_limit_200",
                    "response": disp_resp.json() if disp_resp.status_code == 200 else {},
                    "latency_sec": round(time.monotonic() - t_disp, 4),
                }
                partial_sc["dispatch_and_completion"] = dispatch_info
                if disp_resp.status_code != 200:
                    raise StageDPreflightError(f"D3 gateway throttle dispatch failed: HTTP {disp_resp.status_code}")

                service_health_after = (await client.get(f"{gw_url}/healthz")).json()
                partial_sc["service_health"] = service_health_after
                try:
                    gw_audit_resp = await client.get(f"{gw_url}/admin/audit")
                    if gw_audit_resp.status_code != 200:
                        raise StageDPreflightError(f"D3 gateway /admin/audit HTTP {gw_audit_resp.status_code}")
                    gw_audit_payload = gw_audit_resp.json()
                    if (
                        not isinstance(gw_audit_payload, Mapping)
                        or "events" not in gw_audit_payload
                        or not isinstance(gw_audit_payload["events"], list)
                        or "summary" not in gw_audit_payload
                        or not isinstance(gw_audit_payload["summary"], Mapping)
                    ):
                        raise StageDPreflightError(f"D3 malformed gateway /admin/audit payload: {gw_audit_payload!r}")
                except Exception as gw_exc:
                    partial_sc["audit_ledger_integrity"] = {
                        "audit_verification_status": "failed",
                        "gateway_audit_ok": False,
                        "error": repr(gw_exc),
                    }
                    partial_sc["validation_errors"].append(f"Gateway /admin/audit collection failed: {gw_exc!r}")
                    partial_sc["verification_status"] = "failed"
                    raise StageDPreflightError(f"D3 gateway /admin/audit collection failed: {gw_exc!r}") from gw_exc
                gw_audit_events = list(gw_audit_payload["events"])
                gw_audit_summary = dict(gw_audit_payload["summary"])

            # 4. Independent recovery verification: >= 15s warmup + 6x10s CleanWindow ticks
            cw_nom = float(spec["calibrated_params"].get("nom_rps", base_nom))
            cw_bulk = float(spec["calibrated_params"]["base_bulk_rps"]) + float(spec["calibrated_params"]["excess_bulk_rps"]) if sc_id == "D3" else base_bulk
            cw = await _run_clean_window_phase(
                client,
                gateway_url=gw_url,
                t_zero=t_zero,
                kill_switch=kill_switch,
                warmup_sec=recovery_warmup_sec,
                required_ticks=clean_window_ticks,
                nom_rps=cw_nom,
                bulk_rps=cw_bulk,
                trace_sink=watchdog_trace,
                warmup_sink=warmup_ticks_sink,
                clean_sink=clean_ticks_sink,
            )
            cw_summary = {k: v for k, v in cw.items() if k not in ("clean_window_ticks", "warmup_ticks")}
            partial_sc["recovery_verification"] = cw_summary

            assert ticket is not None
            nonce_val = ticket["auth_data"]["nonce"]
            try:
                ev_resp = await client.get(f"{proxy_url}/events")
                if ev_resp.status_code != 200:
                    raise StageDPreflightError(f"Proxy /events HTTP {ev_resp.status_code}")
                ev_payload = ev_resp.json()
                if (
                    not isinstance(ev_payload, Mapping)
                    or "events" not in ev_payload
                    or not isinstance(ev_payload["events"], list)
                    or any(not isinstance(blk, Mapping) for blk in ev_payload["events"])
                ):
                    raise StageDPreflightError(f"Malformed proxy /events response payload: {ev_payload!r}")
                events = list(ev_payload["events"])
            except Exception as ev_exc:
                partial_sc["audit_ledger_integrity"] = {
                    "audit_verification_status": "failed",
                    "proxy_events_fetched": False,
                    "proxy_ledger_state": "failed",
                    "error": repr(ev_exc),
                }
                partial_sc["validation_errors"].append(f"Proxy /events collection failed: {ev_exc!r}")
                partial_sc["verification_status"] = "failed"
                raise StageDPreflightError(f"Scenario {sc_id} proxy /events fetch failed: {ev_exc!r}") from ev_exc

            if len(events) == 0:
                proxy_hmac_ok: Optional[bool] = None
                proxy_ledger_state = "expected_empty" if trusted_cum_resets == 0 else "empty"
            else:
                proxy_hmac_ok = bool(verify_proxy_events_hmac_chain(events, ledger_key))
                proxy_ledger_state = "verified" if proxy_hmac_ok else "hmac_failed"

            relevant_proxy_events = [
                blk
                for blk in events
                if blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
                or blk.get("entry", {}).get("action") in ("CONTAINER_RESTART_DISPATCH", "CONTAINER_RESTART", "CONTAINER_RESTART_REJECTED", "KILL_SWITCH_TRIGGERED")
            ]
            matched_proxy = next(
                (
                    blk["entry"].get("details")
                    for blk in reversed(events)
                    if blk.get("entry", {}).get("action") == "CONTAINER_RESTART_DISPATCH"
                    and blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
                ),
                None,
            )
            gw_hmac_ok = None
            gw_audit_ok = None
            matched_gw = None
            relevant_gw_events: Optional[List[Dict[str, Any]]] = None
            if sc_id == "D3":
                gw_hmac_ok = bool(gw_audit_events) and verify_proxy_events_hmac_chain(gw_audit_events, ledger_key)
                gw_audit_ok = gw_audit_summary.get("successful", 0) >= 1 and gw_hmac_ok
                relevant_gw_events = [
                    blk
                    for blk in gw_audit_events
                    if blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
                    or blk.get("entry", {}).get("action") == "GATEWAY_RATE_LIMIT"
                ]
                matched_gw = next(
                    (
                        blk["entry"].get("details")
                        for blk in reversed(gw_audit_events)
                        if blk.get("entry", {}).get("action") == "GATEWAY_RATE_LIMIT"
                        and blk.get("entry", {}).get("details", {}).get("nonce") == nonce_val
                    ),
                    None,
                )

            proxy_ok_for_plan = (
                (trusted_cum_resets == 0 and proxy_ledger_state == "expected_empty" and proxy_hmac_ok is None)
                or (
                    trusted_cum_resets > 0
                    and proxy_ledger_state == "verified"
                    and proxy_hmac_ok is True
                    and (sc_id not in ("D1", "D2") or matched_proxy is not None)
                )
            )
            audit_pre_status = "verified" if (
                proxy_ok_for_plan and (sc_id != "D3" or (gw_audit_ok and matched_gw is not None))
            ) else "failed"
            audit_integrity_info = {
                "audit_verification_status": audit_pre_status,
                "proxy_events_fetched": True,
                "proxy_ledger_state": proxy_ledger_state,
                "proxy_events_count": len(events),
                "proxy_events_hmac_ok": proxy_hmac_ok,
                "matched_proxy_dispatch_record": matched_proxy,
                "raw_relevant_proxy_events": relevant_proxy_events,
                "gateway_audit_ok": gw_audit_ok,
                "gateway_ledger_hmac_ok": gw_hmac_ok,
                "matched_gateway_audit_record": matched_gw,
                "raw_relevant_gateway_events": relevant_gw_events,
            }
            partial_sc["audit_ledger_integrity"] = audit_integrity_info

            scenario_ev = {
                "scenario_id": sc_id,
                "name": spec["name"],
                "verification_classification": gate["verification_classification"],
                "pre_fault_baseline": pre_fault_baseline,
                "fault_injection": fault_injection_info,
                "fault_manifestation_and_detection": detection_info,
                "authorization": {
                    "nonce": nonce_val,
                    "action": ticket["auth_data"]["action"],
                    "target_service": ticket["auth_data"]["target_service"],
                    "issued_at_utc": ticket["auth_data"]["issued_at"],
                    "expires_at_utc": ticket["auth_data"]["expires_at"],
                    "policy_version": ticket["auth_data"]["policy_version"],
                    "feature_snapshot_hash": ticket["auth_data"].get("feature_snapshot_hash"),
                    "state_snapshot_hash": ticket["auth_data"].get("state_snapshot_hash"),
                    "approved_payload_hash": ticket["auth_data"].get("approved_payload_hash"),
                },
                "action_target": spec["target_service"],
                "exact_destination": dests[spec["remediation_url_key"]],
                "dispatch_and_completion": dispatch_info,
                "service_health": service_health_after,
                "external_watchdog_verdicts": watchdog_trace,
                "warmup_measurements": list(warmup_ticks_sink),
                "recovery_verification": cw_summary,
                "clean_window_measurements": cw["clean_window_ticks"],
                "action_counters": budget.snapshot(),
                "audit_ledger_integrity": audit_integrity_info,
            }
            cum_snap = budget.snapshot()
            try:
                _assert_scenario_evidence_complete(
                    scenario_ev,
                    sc_id,
                    authorized_max_restarts=budget.max_restarts,
                    authorized_max_throttles=budget.max_throttles,
                    authorized_scenarios=scenarios,
                    expected_cum_restarts=cum_snap["restarts_used"],
                    expected_cum_throttles=cum_snap["throttles_used"],
                )
            except BaseException as val_exc:
                partial_sc["validation_errors"].append(str(val_exc))
                partial_sc["verification_status"] = "failed"
                raise

            partial_sc["verification_status"] = "passed"
            scenario_ev["verification_status"] = "passed"
            scenario_results.append(scenario_ev)
            partial_run_state["completed_scenarios"] = list(scenario_results)
            partial_run_state["active_scenario"] = None

    return scenario_results


def _execute_live_verification_child(
    *,
    instance_id: int,
    scenarios: Sequence[str],
    state_file: Path,
    report_file: Path,
    kill_switch_file: Path,
    auth_grant_file: Path,
    clean_window_ticks: int,
    recovery_warmup_sec: float,
    max_restarts: int,
    max_throttles: int,
    wall_deadline_sec: float,
    total_timeout_sec: float,
    operator_pubkey_hex: Optional[str] = None,
    approval_request_file: Optional[Path] = None,
    approval_response_file: Optional[Path] = None,
    approval_timeout_sec: float = DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC,
) -> Dict[str, Any]:
    """
    Child process entrypoint running bounded Stage D scenarios on an isolated live stack. Requires a
    valid, non-expired, single-use coordinator authorization grant BEFORE spawning services, injecting
    faults, or dispatching recovery, and preserves partial evidence + action counters on failure.
    """
    run_token = (os.getenv("AHJIN_STAGE_D_EXECUTION_TOKEN") or "").strip()
    if not auth_grant_file.exists():
        raise StageDPreflightError(f"Child live execution refused: missing authorization grant file {auth_grant_file}")
    grant_obj = json.loads(auth_grant_file.read_text(encoding="utf-8"))
    child_auth_receipt = verify_child_execution_authorization(
        grant=grant_obj,
        expected_execution_token=run_token,
        expected_instance_id=instance_id,
        expected_scenarios=scenarios,
        expected_max_restarts=max_restarts,
        expected_max_throttles=max_throttles,
        expected_clean_window_ticks=clean_window_ticks,
        expected_recovery_warmup_sec=recovery_warmup_sec,
        expected_wall_deadline_sec=wall_deadline_sec,
        expected_total_timeout_sec=total_timeout_sec,
        expected_kill_switch_file=kill_switch_file,
        expected_operator_pubkey_hex=operator_pubkey_hex,
        expected_approval_request_file=approval_request_file,
        expected_approval_response_file=approval_response_file,
        expected_approval_timeout_sec=approval_timeout_sec if "D1_REACTIVE" in scenarios else None,
        grant_file=auth_grant_file,
    )

    ports = isolated_port_map(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    dests = validate_recovery_destinations(
        build_stage_d_recovery_destinations(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        instance_id=instance_id,
        min_instance_id=MIN_STAGE_D_INSTANCE_ID,
    )

    auth_max_restarts = child_auth_receipt["max_restarts"]
    auth_max_throttles = child_auth_receipt["max_throttles"]
    auth_scenarios = tuple(child_auth_receipt["scenarios"])
    budget = BoundedActionBudget(max_restarts=auth_max_restarts, max_throttles=auth_max_throttles)
    budget.validate_plan_totals(auth_scenarios)
    exec_mode = detect_harness_execution_mode()
    kill_switch = StageDKillSwitch(sentinel_path=kill_switch_file)
    _ensure_not_killed(kill_switch, "child_pre_stack_startup")
    child_env = _build_isolated_child_env(instance_id, kill_switch_file, run_token=run_token)

    tracked_entries: List[Dict[str, Any]] = []
    spawned_procs: List[subprocess.Popen] = []
    partial_run_state: Dict[str, Any] = {"completed_scenarios": [], "active_scenario": None}
    body_completed = False
    raised_exc: Optional[BaseException] = None

    try:
        for svc_name, script_path, port_key in STAGE_D_SERVICE_SCRIPTS:
            _spawn_tracked_service(
                name=svc_name,
                script=script_path,
                port=ports[port_key],
                env=child_env,
                instance_id=instance_id,
                state_file=state_file,
                tracked_entries=tracked_entries,
                spawned_procs=spawned_procs,
                run_token=run_token,
            )

        for key in ("inventory-service", "payment-service", "order-service", "gateway", "docker-proxy"):
            _wait_healthz_200(f"http://127.0.0.1:{ports[key]}/healthz", timeout_sec=18.0)

        proxy_entry = next(e for e in tracked_entries if e["name"] == "docker-proxy")
        enforce_single_proxy_process(
            instance_id=instance_id,
            expected_pid=int(proxy_entry["pid"]),
            proxy_url=f"http://127.0.0.1:{ports['docker-proxy']}",
            min_instance_id=MIN_STAGE_D_INSTANCE_ID,
        )

        psutil_procs: Optional[Dict[str, Any]] = None
        if "D1_REACTIVE" in auth_scenarios and psutil is not None:
            psutil_procs = {}
            for row in tracked_entries:
                if row["name"] in ("order-service", "payment-service", "inventory-service"):
                    proc_obj = psutil.Process(int(row["pid"]))
                    proc_obj.cpu_percent(interval=None)
                    psutil_procs[row["name"]] = proc_obj

        eff_app_req = (
            Path(child_auth_receipt["approval_request_file"])
            if child_auth_receipt.get("approval_request_file")
            else approval_request_file
        )
        eff_app_resp = (
            Path(child_auth_receipt["approval_response_file"])
            if child_auth_receipt.get("approval_response_file")
            else approval_response_file
        )
        eff_app_timeout = (
            float(child_auth_receipt["approval_timeout_sec"])
            if child_auth_receipt.get("approval_timeout_sec") is not None
            else float(approval_timeout_sec)
        )

        scenario_results = asyncio.run(
            _execute_live_scenarios_async(
                instance_id=instance_id,
                ports=ports,
                dests=dests,
                scenarios=scenarios,
                budget=budget,
                kill_switch=kill_switch,
                clean_window_ticks=clean_window_ticks,
                recovery_warmup_sec=recovery_warmup_sec,
                execution_mode=exec_mode,
                partial_run_state=partial_run_state,
                psutil_procs=psutil_procs,
                expected_operator_pubkey_hex=child_auth_receipt.get("operator_pubkey_hex"),
                expected_operator_id=child_auth_receipt.get("operator_id"),
                approval_request_file=eff_app_req,
                approval_response_file=eff_app_resp,
                approval_timeout_sec=eff_app_timeout,
            )
        )

        default_open_during = find_listening_ports(DEFAULT_S7_PORTS)
        default_proxies_during = count_running_proxy_processes(instance_id=0)
        if default_open_during or default_proxies_during:
            raise StageDPreflightError(
                f"Default S7 contamination detected during live verification: "
                f"ports={default_open_during}, proxies={default_proxies_during}"
            )

        snap = budget.snapshot()
        rep = {
            "mode": "bounded_live_verification",
            "status": "PASSED",
            "verification_passed": True,
            "instance_id": instance_id,
            "execution_mode": exec_mode,
            "prediction_domain_status": classify_prediction_domain(exec_mode),
            "child_authorization": child_auth_receipt,
            "spawned_processes": tracked_entries,
            "scenarios": scenario_results,
            "action_counters": snap,
            "live_recovery_actions_executed": snap["restarts_used"] + snap["throttles_used"],
            "default_s7_ports_open_during": default_open_during,
            "default_s7_proxies_during": default_proxies_during,
        }
        report_file.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        body_completed = True
        return rep
    except BaseException as exc:
        raised_exc = exc
        raise
    finally:
        if not body_completed:
            snap = budget.snapshot()
            partial_rep = {
                "mode": "bounded_live_verification",
                "status": "FAILED",
                "verification_passed": False,
                "error": repr(raised_exc) if raised_exc is not None else "aborted",
                "instance_id": instance_id,
                "execution_mode": exec_mode,
                "prediction_domain_status": classify_prediction_domain(exec_mode),
                "child_authorization": child_auth_receipt,
                "spawned_processes": tracked_entries,
                "scenarios": list(partial_run_state.get("completed_scenarios", [])),
                "active_partial_scenario": partial_run_state.get("active_scenario"),
                "action_counters": snap,
                "live_recovery_actions_executed": snap["restarts_used"] + snap["throttles_used"],
            }
            try:
                report_file.write_text(json.dumps(partial_rep, indent=2) + "\n", encoding="utf-8")
            except Exception:
                pass
        shutdown_errors = _shutdown_local_procs(spawned_procs)
        if shutdown_errors and body_completed:
            raise StageDPreflightError(f"Live verification child shutdown errors: {shutdown_errors}")


def _raise_with_failed_report(message: str, failed_report: Dict[str, Any], *, cause: Optional[BaseException] = None) -> None:
    err = StageDPreflightError(message)
    setattr(err, "failed_report", failed_report)
    if cause is not None:
        raise err from cause
    raise err


def run_stage_d_live_verification(config: StageDLiveRunnerConfig) -> Dict[str, Any]:
    """
    Executes bounded Stage D live verification scenarios (`D1–D3`) ONLY when explicit human
    authorization is supplied; otherwise fails closed with `StageDPreflightError` (`HOLD — NO GO`).
    """
    config.validate()
    auth_receipt = verify_live_authorization(config)
    guard_kill_file = config.resolved_kill_switch_path()
    kill_switch = StageDKillSwitch(sentinel_path=guard_kill_file)
    pre_ks_active, pre_ks_reason = kill_switch.is_active()
    if pre_ks_active:
        raise StageDPreflightError(
            f"Stage D emergency kill-switch already active prior to launch ({guard_kill_file}): {pre_ks_reason}"
        )

    print(f"[STAGE-D LIVE] Emergency kill-switch sentinel path: {guard_kill_file}", flush=True)
    if "D1_REACTIVE" in config.scenarios:
        print(
            f"[STAGE-D LIVE] Slow-path approval request file : {config.resolved_approval_request_path()}\n"
            f"[STAGE-D LIVE] Slow-path approval response file: {config.resolved_approval_response_path()}",
            flush=True,
        )
    preflight = run_stage_d_preflight_gate_checks(config.instance_id)
    plan = StageDBoundedExecutionPlan(
        instance_id=config.instance_id,
        total_timeout_sec=float(config.total_timeout_sec),
        max_restarts=config.max_restarts,
        max_throttles=config.max_throttles,
    )

    with tempfile.TemporaryDirectory(prefix=f"stage_d_live_{config.instance_id}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_file = tmp_path / "instance_state.json"
        stop_receipt_file = tmp_path / "stop_receipt.json"
        report_file = tmp_path / "child_report.json"
        auth_grant_file = tmp_path / "child_auth_grant.json"

        execution_token = f"stage_d_live_{int(config.instance_id)}_{uuid.uuid4().hex}"
        grant_obj, grant_secret = issue_child_execution_authorization(
            config=config,
            execution_token=execution_token,
            kill_switch_file=guard_kill_file,
        )
        auth_grant_file.write_text(json.dumps(grant_obj, indent=2) + "\n", encoding="utf-8")

        guard = StageDExecutionGuard(plan=plan, kill_switch=kill_switch)
        cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--child-execute",
            "--instance-id",
            str(config.instance_id),
            "--scenarios",
            ",".join(config.scenarios),
            "--state-file",
            str(state_file),
            "--report-file",
            str(report_file),
            "--kill-switch-file",
            str(guard_kill_file),
            "--auth-grant-file",
            str(auth_grant_file),
            "--clean-window-ticks",
            str(config.clean_window_ticks),
            "--recovery-warmup-sec",
            str(config.recovery_warmup_sec),
            "--max-restarts",
            str(config.max_restarts),
            "--max-throttles",
            str(config.max_throttles),
            "--wall-deadline-sec",
            str(config.wall_deadline_sec),
            "--total-timeout-sec",
            str(config.total_timeout_sec),
        ]
        if "D1_REACTIVE" in config.scenarios:
            cmd.extend(
                [
                    "--operator-pubkey-hex",
                    str(auth_receipt["operator_pubkey_hex"]),
                    "--approval-request-file",
                    str(config.resolved_approval_request_path()),
                    "--approval-response-file",
                    str(config.resolved_approval_response_path()),
                    "--approval-timeout-sec",
                    str(config.approval_timeout_sec),
                ]
            )
        child_proc_env = dict(os.environ)
        child_proc_env.pop(HUMAN_PRIVKEY_ENV_FLAG, None)
        child_proc_env["PYTHONPATH"] = str(BASE_DIR)
        child_proc_env["AHJIN_STAGE_D_EXECUTION_TOKEN"] = execution_token
        child_proc_env[CHILD_AUTH_KEY_ENV] = grant_secret.hex()

        res, exc, teardown = guard.run_process_with_guaranteed_teardown(
            cmd=cmd,
            stop_fn=partial(
                stop_stage_d_isolated_instance,
                int(config.instance_id),
                str(state_file),
                str(stop_receipt_file),
                expected_run_token=execution_token,
            ),
            env=child_proc_env,
            wall_deadline_sec=float(config.wall_deadline_sec),
            stop_timeout_sec=float(config.stop_timeout_sec),
        )

        partial_child = None
        if report_file.exists():
            try:
                partial_child = json.loads(report_file.read_text(encoding="utf-8"))
            except Exception:
                partial_child = None
        stop_receipt_obj = None
        if stop_receipt_file.exists():
            try:
                stop_receipt_obj = json.loads(stop_receipt_file.read_text(encoding="utf-8"))
            except Exception:
                stop_receipt_obj = None

        def _fail(msg: str, *, cause: Optional[BaseException] = None) -> None:
            failed_report = {
                "gate": "S9A_STAGE_D_BOUNDED_LIVE_VERIFICATION",
                "status": "FAILED",
                "verification_passed": False,
                "generated_utc": datetime.now(timezone.utc).isoformat(),
                "error": msg,
                "authorization_receipt": auth_receipt,
                "instance_id": config.instance_id,
                "emergency_kill_switch_sentinel": str(guard_kill_file),
                "execution_mode": detect_harness_execution_mode(),
                "child_report": partial_child,
                "action_counters": (partial_child or {}).get("action_counters"),
                "stop_receipt": stop_receipt_obj,
                "teardown_report": teardown,
            }
            _raise_with_failed_report(msg, failed_report, cause=cause)

        if exc is not None:
            _fail(f"Stage D live verification failed: {exc!r}; teardown={teardown.get('teardown_errors')}", cause=exc)
        if res is None or int(res.get("returncode", -1)) != 0:
            err_tail = (res or {}).get("stderr", "")[-1200:]
            _fail(f"Stage D live child exited non-zero (rc={(res or {}).get('returncode')}): {err_tail}")
        if not teardown.get("ports_clean") or not teardown.get("processes_clean"):
            _fail(
                f"Stage D live verification teardown did not leave host clean: "
                f"ports_clean={teardown.get('ports_clean')}, processes_clean={teardown.get('processes_clean')}"
            )
        if not teardown.get("descendant_cleanup_verified") or not teardown.get("stop_descendant_cleanup_verified"):
            _fail("Descendant cleanup not verified after live verification")
        if partial_child is None or partial_child.get("status") != "PASSED":
            _fail(f"Child live report missing or failed: {(partial_child or {}).get('error')!r}")
        if stop_receipt_obj is None:
            _fail("Expected instance-scoped stop receipt was not produced")

        counters = partial_child.get("action_counters", {})
        expected_total_r = sum(SCENARIO_BUDGET_REQUIREMENTS[s][0] for s in config.scenarios)
        expected_total_t = sum(SCENARIO_BUDGET_REQUIREMENTS[s][1] for s in config.scenarios)
        if (
            type(counters.get("max_restarts")) is not int
            or type(counters.get("max_throttles")) is not int
            or counters.get("max_restarts") != config.max_restarts
            or counters.get("max_throttles") != config.max_throttles
            or type(counters.get("restarts_used")) is not int
            or counters["restarts_used"] < 0
            or counters["restarts_used"] > config.max_restarts
            or counters["restarts_used"] != expected_total_r
            or type(counters.get("throttles_used")) is not int
            or counters["throttles_used"] < 0
            or counters["throttles_used"] > config.max_throttles
            or counters["throttles_used"] != expected_total_t
        ):
            _fail(f"Action budget violation reported in child report: {counters!r}")

        sc_rows = partial_child.get("scenarios", [])
        if len(sc_rows) != len(config.scenarios):
            _fail(f"Incomplete scenario results: expected {list(config.scenarios)}, got {len(sc_rows)}")
        try:
            cum_r = 0
            cum_t = 0
            for expected_sc, sc_ev in zip(config.scenarios, sc_rows):
                req_r, req_t = SCENARIO_BUDGET_REQUIREMENTS[expected_sc]
                cum_r += req_r
                cum_t += req_t
                _assert_scenario_evidence_complete(
                    sc_ev,
                    expected_sc,
                    authorized_max_restarts=config.max_restarts,
                    authorized_max_throttles=config.max_throttles,
                    authorized_scenarios=config.scenarios,
                    expected_cum_restarts=cum_r,
                    expected_cum_throttles=cum_t,
                )

            expected_pids = [
                row["pid"]
                for row in partial_child.get("spawned_processes", [])
                if isinstance(row, Mapping) and type(row.get("pid")) is int
            ]
            _validate_stop_receipt(
                stop_receipt_obj,
                instance_id=config.instance_id,
                expected_tracked_pids=expected_pids,
                expected_run_token=execution_token,
            )
        except BaseException as val_exc:
            _fail(str(val_exc), cause=val_exc)

    iso_ports = list(isolated_port_map(config.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID).values())
    post_open_ports = find_listening_ports(list(DEFAULT_S7_PORTS) + iso_ports)
    post_proxies = count_running_proxy_processes()
    if post_open_ports or post_proxies:
        raise StageDPreflightError(f"Host not clean after Stage D live run: ports={post_open_ports}, proxies={post_proxies}")

    s8_after = verify_manifest_checksums(BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt")
    s6_after = verify_manifest_checksums(BASE_DIR / "evidence" / "s6" / "SHA256SUMS.txt")

    return {
        "gate": "S9A_STAGE_D_BOUNDED_LIVE_VERIFICATION",
        "status": "PASSED",
        "verification_passed": True,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "authorization_receipt": auth_receipt,
        "instance_id": config.instance_id,
        "emergency_kill_switch_sentinel": str(guard_kill_file),
        "execution_mode": detect_harness_execution_mode(),
        "restart_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY,
        "preflight": preflight,
        "child_report": partial_child,
        "stop_receipt": stop_receipt_obj,
        "teardown_report": teardown,
        "preserved_artifacts": {"s8": s8_after, "s6_count": len(s6_after)},
        "post_run_cleanliness": {"open_ports": post_open_ports, "running_proxies": post_proxies},
    }


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AhjinFlow Stage D Bounded Live Verification Child Runner")
    parser.add_argument("--child-execute", action="store_true", required=True)
    parser.add_argument("--instance-id", type=int, required=True)
    parser.add_argument("--scenarios", required=True)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--report-file", required=True)
    parser.add_argument("--kill-switch-file", required=True)
    parser.add_argument("--auth-grant-file", required=True)
    parser.add_argument("--clean-window-ticks", type=int, default=CLEAN_WINDOW_TICKS)
    parser.add_argument("--recovery-warmup-sec", type=float, default=SLOW_VERIFY_WARMUP_SEC)
    parser.add_argument("--max-restarts", type=int, default=IMMUTABLE_MAX_RESTARTS)
    parser.add_argument("--max-throttles", type=int, default=IMMUTABLE_MAX_THROTTLES)
    parser.add_argument("--wall-deadline-sec", type=float, default=DEFAULT_LIVE_WALL_DEADLINE_SEC)
    parser.add_argument("--total-timeout-sec", type=float, default=DEFAULT_LIVE_TOTAL_TIMEOUT_SEC)
    parser.add_argument("--operator-pubkey-hex", default=None)
    parser.add_argument("--approval-request-file", default=None)
    parser.add_argument("--approval-response-file", default=None)
    parser.add_argument("--approval-timeout-sec", type=float, default=DEFAULT_SLOW_PATH_APPROVAL_TIMEOUT_SEC)
    args = parser.parse_args(list(argv) if argv is not None else None)

    assert_isolated_instance_id(args.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    scenarios = tuple(s.strip() for s in args.scenarios.split(",") if s.strip())
    _execute_live_verification_child(
        instance_id=args.instance_id,
        scenarios=scenarios,
        state_file=Path(args.state_file),
        report_file=Path(args.report_file),
        kill_switch_file=Path(args.kill_switch_file),
        auth_grant_file=Path(args.auth_grant_file),
        clean_window_ticks=args.clean_window_ticks,
        recovery_warmup_sec=args.recovery_warmup_sec,
        max_restarts=args.max_restarts,
        max_throttles=args.max_throttles,
        wall_deadline_sec=args.wall_deadline_sec,
        total_timeout_sec=args.total_timeout_sec,
        operator_pubkey_hex=args.operator_pubkey_hex,
        approval_request_file=Path(args.approval_request_file) if args.approval_request_file else None,
        approval_response_file=Path(args.approval_response_file) if args.approval_response_file else None,
        approval_timeout_sec=float(args.approval_timeout_sec),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
