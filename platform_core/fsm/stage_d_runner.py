"""
AhjinFlow S9-A Gate B — Isolated Stage D Validation Runner (Read-Only & Authorized Dry-Run Only).

Implements Gate B without executing ANY live Stage D service recovery actions:
  1. Isolated instance enforcement (`instance_id >= 5`, default S7 ports 8080-8083/9000 untouched).
  2. Pre-launch port cleanliness & exact loopback destination URL verification.
  3. Real instance-scoped stack & proxy teardown callback (`stop_stage_d_isolated_instance`) executed
     inside a separately managed teardown OS process via `run_process_with_guaranteed_teardown()`.
  4. Read-only validation against real isolated stack + proxy processes (5 processes on isolated ports),
     telemetry collection, and frozen S8 predictor parity (0 recovery mutations).
  5. Authorized dry-run validation against real isolated cross-process `platform_core/proxy/main.py`
     over TCP/HTTP loopback backed by harmless `DryRunResetStubPool`: validates signed-ticket issuance,
     independent Ed25519 verification, HMAC AuditLedger events, nonce replay (`400`), kill switch
     (`503`), and Stage D gateway throttle cap (`1` -> `200`/`429`/`503`).
  6. Fail-closed rejection of any `"live"` mode execution (`HOLD — NO GO`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import patch

import httpx
import psutil
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parents[2]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.fsm.s7_telemetry_adapter import S7TelemetryAdapter, detect_harness_execution_mode
from platform_core.fsm.s8_predictor import load_frozen_s8_models
from platform_core.fsm.stage_c_dryrun import DryRunResetStubPool, verify_proxy_events_hmac_chain
from platform_core.fsm.stage_d_preflight import (
    DEFAULT_S7_PORTS,
    MIN_STAGE_D_INSTANCE_ID,
    MIN_STAGE_D_TIMEOUT_BUDGET_SEC,
    StageDBoundedExecutionPlan,
    StageDExecutionGuard,
    StageDKillSwitch,
    StageDPreflightError,
    WINDOWS_NATIVE_RESTART_TAXONOMY,
    assert_default_and_isolated_ports_free,
    assert_isolated_instance_id,
    count_running_proxy_processes,
    enforce_single_proxy_process,
    find_listening_ports,
    isolated_port_map,
    validate_recovery_destinations,
)
from platform_core.fsm.stage_d_stop_helpers import stop_stage_d_isolated_instance
from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import OperatorSimulator

ALLOWED_GATE_B_MODES = frozenset({"readonly", "dry_run"})
_DISPOSABLE_DRYRUN_CHILD_PID: Optional[int] = None
EXPECTED_DRYRUN_STUB_TARGET: Tuple[str, str] = ("order-service", "/admin/reset")

STAGE_D_SERVICE_SCRIPTS = (
    ("inventory-service", BASE_DIR / "services" / "inventory" / "main.py", "inventory-service"),
    ("payment-service", BASE_DIR / "services" / "payment" / "main.py", "payment-service"),
    ("order-service", BASE_DIR / "services" / "order" / "main.py", "order-service"),
    ("gateway", BASE_DIR / "services" / "gateway" / "main.py", "gateway"),
    ("docker-proxy", BASE_DIR / "platform_core" / "proxy" / "main.py", "docker-proxy"),
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_manifest_checksums(manifest_path: Path) -> Dict[str, str]:
    """Verifies every entry in a frozen `SHA256SUMS.txt` manifest against disk."""
    if not manifest_path.exists():
        raise StageDPreflightError(f"Missing frozen manifest: {manifest_path}")
    verified: Dict[str, str] = {}
    base_dir = manifest_path.parent
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        expected_hash, rel_path = line.split(None, 1)
        rel_path = rel_path.lstrip("*").strip()
        target = base_dir / rel_path
        if not target.exists():
            raise StageDPreflightError(f"Missing frozen artifact listed in manifest: {target}")
        actual_hash = _sha256_file(target)
        if actual_hash != expected_hash:
            raise StageDPreflightError(
                f"Frozen checksum mismatch for {target}: expected {expected_hash}, got {actual_hash}"
            )
        verified[rel_path] = actual_hash
    return verified


def build_stage_d_recovery_destinations(
    instance_id: int,
    *,
    min_instance_id: int = MIN_STAGE_D_INSTANCE_ID,
) -> Dict[str, str]:
    """Constructs canonical Stage D isolated loopback URLs for `instance_id >= 5`."""
    ports = isolated_port_map(instance_id, min_instance_id=min_instance_id)
    return {
        "gateway": f"http://127.0.0.1:{ports['gateway']}/admin/rate_limit",
        "order-service": f"http://127.0.0.1:{ports['order-service']}/admin/reset",
        "payment-service": f"http://127.0.0.1:{ports['payment-service']}/admin/reset",
        "inventory-service": f"http://127.0.0.1:{ports['inventory-service']}/admin/reset",
    }


@dataclass(frozen=True)
class StageDRunnerConfig:
    """Validated Gate B Stage D isolated runner configuration."""

    instance_id: int = 5
    mode: str = "readonly"  # "readonly" | "dry_run" (live recovery strictly prohibited here)
    total_timeout_sec: float = 360.0
    wall_deadline_sec: float = 45.0
    stop_timeout_sec: float = 15.0

    def validate(self) -> None:
        assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if self.mode not in ALLOWED_GATE_B_MODES:
            raise StageDPreflightError(
                f"Unauthorized Stage D runner mode={self.mode!r}; Gate B permits only {sorted(ALLOWED_GATE_B_MODES)} "
                "(Stage D live execution remains HOLD — NO GO)"
            )
        plan = StageDBoundedExecutionPlan(
            instance_id=self.instance_id,
            total_timeout_sec=float(self.total_timeout_sec),
            max_restarts=2,
            max_throttles=1,
        )
        plan.validate()
        if self.wall_deadline_sec <= 0.0 or self.wall_deadline_sec > self.total_timeout_sec:
            raise StageDPreflightError(
                f"wall_deadline_sec={self.wall_deadline_sec} must be in (0, {self.total_timeout_sec}]"
            )
        if self.stop_timeout_sec <= 0.0:
            raise StageDPreflightError(f"stop_timeout_sec must be > 0, got {self.stop_timeout_sec}")


def run_stage_d_preflight_gate_checks(instance_id: int) -> Dict[str, Any]:
    """
    Runs pre-launch Gate B validation:
      - instance_id >= 5,
      - default S7 & isolated ports free,
      - exact loopback destination allowlist verified,
      - frozen S8 and S6 checksums verified intact.
    """
    inst = assert_isolated_instance_id(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    default_ports, iso_ports = assert_default_and_isolated_ports_free(inst, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    dests = validate_recovery_destinations(
        build_stage_d_recovery_destinations(inst, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        instance_id=inst,
        min_instance_id=MIN_STAGE_D_INSTANCE_ID,
    )
    default_proxies = count_running_proxy_processes(instance_id=0)
    if default_proxies:
        raise StageDPreflightError(f"Default S7 proxy processes running unexpectedly: {default_proxies}")
    s8_sums = verify_manifest_checksums(BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt")
    s6_sums = verify_manifest_checksums(BASE_DIR / "evidence" / "s6" / "SHA256SUMS.txt")
    return {
        "instance_id": inst,
        "isolated_port_map": isolated_port_map(inst, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        "isolated_ports": iso_ports,
        "default_s7_ports": default_ports,
        "validated_destinations": dests,
        "frozen_s8_checksums": s8_sums,
        "frozen_s6_count": len(s6_sums),
    }


def _write_state_manifest(
    state_file: Path,
    *,
    instance_id: int,
    entries: Sequence[Mapping[str, Any]],
    run_token: Optional[str] = None,
) -> None:
    payload: Dict[str, Any] = {
        "instance_id": int(instance_id),
        "updated_utc": datetime.now(timezone.utc).isoformat(),
        "processes": list(entries),
    }
    if run_token:
        payload["run_token"] = str(run_token)
    state_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _wait_healthz_200(url: str, *, timeout_sec: float = 15.0) -> Dict[str, Any]:
    deadline = time.monotonic() + float(timeout_sec)
    last_err: Optional[str] = None
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=1.5)
            if r.status_code == 200:
                return dict(r.json())
            last_err = f"status={r.status_code}"
        except Exception as exc:
            last_err = repr(exc)
        time.sleep(0.15)
    raise StageDPreflightError(f"Timed out waiting for {url} healthy ({last_err})")


def _build_isolated_child_env(
    instance_id: int,
    kill_switch_file: Path,
    *,
    run_token: Optional[str] = None,
) -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)
    env["AHJIN_INSTANCE_ID"] = str(instance_id)
    env["AHJIN_REQUIRE_ISOLATED_INSTANCE"] = "1"
    env["AHJIN_MIN_INSTANCE_ID"] = str(MIN_STAGE_D_INSTANCE_ID)
    env["AHJIN_STAGE_D_MODE"] = "1"
    env["AHJIN_PROXY_MAX_RESTARTS"] = "2"
    env["AHJIN_GATEWAY_MAX_THROTTLES"] = "1"
    env["AHJIN_PROXY_RESPAWN"] = "0"
    env["AHJIN_KILL_SWITCH_FILE"] = str(kill_switch_file)
    resolved_token = (run_token or os.environ.get("AHJIN_STAGE_D_EXECUTION_TOKEN") or "").strip()
    if not resolved_token:
        resolved_token = f"stage_d_exec_{int(instance_id)}_{uuid.uuid4().hex}"
    env["AHJIN_STAGE_D_EXECUTION_TOKEN"] = resolved_token
    env.pop("AHJIN_REQUIRE_FAST_PATH_TICKET", None)
    return env


def _spawn_tracked_service(
    *,
    name: str,
    script: Path,
    port: int,
    env: Mapping[str, str],
    instance_id: int,
    state_file: Path,
    tracked_entries: List[Dict[str, Any]],
    spawned_procs: List[subprocess.Popen],
    run_token: Optional[str] = None,
) -> subprocess.Popen:
    cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    proc = subprocess.Popen(
        [sys.executable, str(script)],
        env=dict(env),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=cflags,
    )
    spawned_procs.append(proc)
    ct = float(psutil.Process(proc.pid).create_time())
    tracked_entries.append({"name": name, "pid": int(proc.pid), "create_time": ct, "port": int(port)})
    tok = run_token if run_token is not None else env.get("AHJIN_STAGE_D_EXECUTION_TOKEN")
    _write_state_manifest(state_file, instance_id=instance_id, entries=tracked_entries, run_token=tok)
    return proc


def _shutdown_local_procs(procs: Sequence[subprocess.Popen]) -> List[str]:
    """Terminates tracked local child processes and returns any recorded shutdown errors."""
    errors: List[str] = []
    for proc in reversed(list(procs)):
        pid = getattr(proc, "pid", None)
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1.5)
                    except Exception as wait_exc:
                        errors.append(f"pid_{pid}_kill_wait_error:{wait_exc!r}")
                if proc.poll() is None:
                    errors.append(f"pid_{pid}_still_alive_after_kill")
        except Exception as exc:
            errors.append(f"pid_{pid}_shutdown_error:{exc!r}")
    return errors


def _assert_proxy_security_results(sec: Mapping[str, Any]) -> None:
    """Enforces mandatory Gate B proxy security status codes, kill switch, and non-empty HMAC ledger."""
    if not isinstance(sec, Mapping):
        raise StageDPreflightError("Missing or malformed proxy_security_checks mapping")
    checks = [
        ("unsigned_status", sec.get("unsigned_status"), 401),
        ("bad_signature_status", sec.get("bad_signature_status"), 401),
        ("wrong_target_status", sec.get("wrong_target_status"), 403),
        ("valid_signed_status", sec.get("valid_signed_status"), 204),
        ("replay_nonce_status", sec.get("replay_nonce_status"), 400),
        ("healthz_kill_switch_active", sec.get("healthz_kill_switch_active"), True),
        ("kill_switch_dispatch_status", sec.get("kill_switch_dispatch_status"), 503),
        ("events_hmac_chain_ok", sec.get("events_hmac_chain_ok"), True),
    ]
    failures = [
        f"{key}={actual!r} (expected {expected!r})"
        for key, actual, expected in checks
        if actual != expected or type(actual) is not type(expected)
    ]
    ev_count = sec.get("events_count")
    if isinstance(ev_count, bool) or not isinstance(ev_count, int) or ev_count < 2:
        failures.append(f"events_count={ev_count!r} (expected int >= 2)")
    if failures:
        raise StageDPreflightError(f"Gate B proxy security verification failed: {failures}")


def _assert_gateway_security_results(gw: Mapping[str, Any]) -> None:
    """Enforces mandatory Gate B gateway security status codes, cap, kill switch, and ledger integrity."""
    if not isinstance(gw, Mapping):
        raise StageDPreflightError("Missing or malformed gateway_dryrun_checks mapping")
    checks = [
        ("missing_ticket_status", gw.get("missing_ticket_status"), 401),
        ("first_signed_throttle_status", gw.get("first_signed_throttle_status"), 200),
        ("replay_status", gw.get("replay_status"), 400),
        ("second_throttle_cap_status", gw.get("second_throttle_cap_status"), 429),
        ("kill_switch_status", gw.get("kill_switch_status"), 503),
        ("ledger_integrity_ok", gw.get("ledger_integrity_ok"), True),
    ]
    failures = [
        f"{key}={actual!r} (expected {expected!r})"
        for key, actual, expected in checks
        if actual != expected or type(actual) is not type(expected)
    ]
    blk_count = gw.get("ledger_blocks_count")
    if isinstance(blk_count, bool) or not isinstance(blk_count, int) or blk_count < 2:
        failures.append(f"ledger_blocks_count={blk_count!r} (expected int >= 2)")
    if failures:
        raise StageDPreflightError(f"Gate B gateway security verification failed: {failures}")


def _assert_exact_dryrun_stub_calls(stub_calls: Any, *, context: str = "dry_run") -> List[Tuple[str, str]]:
    """Enforces exact 1-invocation routing `[('order-service', '/admin/reset')]` during dry-run."""
    if not isinstance(stub_calls, (list, tuple)):
        raise StageDPreflightError(f"Malformed dry-run stub calls in {context}: {stub_calls!r}")
    normalized: List[Tuple[str, str]] = []
    for item in stub_calls:
        if isinstance(item, Mapping):
            normalized.append((str(item.get("service", "")), str(item.get("path", ""))))
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            normalized.append((str(item[0]), str(item[1])))
        else:
            raise StageDPreflightError(f"Malformed dry-run stub call entry in {context}: {item!r}")
    if len(normalized) != 1 or normalized[0] != EXPECTED_DRYRUN_STUB_TARGET:
        raise StageDPreflightError(
            f"Dry-run stub routing violation in {context}: observed={normalized!r}, "
            f"expected=[{EXPECTED_DRYRUN_STUB_TARGET!r}]"
        )
    return normalized


def _validate_stop_receipt(
    stop_receipt: Any,
    *,
    instance_id: int,
    expected_tracked_pids: Sequence[int],
    expected_run_token: Optional[str] = None,
) -> None:
    """Validates instance-scoped stop receipt contents, strict integer types, and execution ownership."""
    if not isinstance(stop_receipt, Mapping):
        raise StageDPreflightError("Stop receipt must be a JSON object")
    expected_iso_ports = sorted(isolated_port_map(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID).values())
    failures: List[str] = []
    if stop_receipt.get("stop_executed") is not True:
        failures.append(f"stop_executed={stop_receipt.get('stop_executed')!r}")
    if stop_receipt.get("state_file_present") is not True:
        failures.append(f"state_file_present={stop_receipt.get('state_file_present')!r}")
    if type(stop_receipt.get("instance_id")) is not int or stop_receipt.get("instance_id") != instance_id:
        failures.append(f"instance_id={stop_receipt.get('instance_id')!r}!={instance_id}")
    if expected_run_token is not None and stop_receipt.get("expected_run_token") != expected_run_token:
        failures.append("expected_run_token_mismatch")
    if stop_receipt.get("isolated_ports_checked") != expected_iso_ports:
        failures.append(f"isolated_ports_checked={stop_receipt.get('isolated_ports_checked')!r}")
    if stop_receipt.get("default_ports_checked") != list(DEFAULT_S7_PORTS):
        failures.append(f"default_ports_checked={stop_receipt.get('default_ports_checked')!r}")
    if stop_receipt.get("isolated_open_ports_after") != []:
        failures.append(f"isolated_open_ports_after={stop_receipt.get('isolated_open_ports_after')!r}")
    if stop_receipt.get("default_s7_open_ports_after") != []:
        failures.append(f"default_s7_open_ports_after={stop_receipt.get('default_s7_open_ports_after')!r}")
    if stop_receipt.get("pid_reuse_skipped_pids") != []:
        failures.append(f"pid_reuse_skipped_pids={stop_receipt.get('pid_reuse_skipped_pids')!r}")
    if stop_receipt.get("unowned_contamination_pids") != []:
        failures.append(f"unowned_contamination_pids={stop_receipt.get('unowned_contamination_pids')!r}")
    if stop_receipt.get("errors") != []:
        failures.append(f"errors={stop_receipt.get('errors')!r}")

    stopped_pids = stop_receipt.get("stopped_pids")
    exited_pids = stop_receipt.get("already_exited_pids")
    verified_identities = stop_receipt.get("verified_identities")
    if not isinstance(stopped_pids, list) or not isinstance(exited_pids, list):
        failures.append("stopped_pids/already_exited_pids must be lists")
    elif any(type(p) is not int for p in stopped_pids + exited_pids):
        failures.append("stopped_pids/already_exited_pids contain non-int entry")
    else:
        accounted = set(stopped_pids + exited_pids)
        missing_pids = [p for p in expected_tracked_pids if p not in accounted]
        if not expected_tracked_pids:
            failures.append("expected_tracked_pids empty")
        elif missing_pids:
            failures.append(f"unaccounted_spawned_pids={missing_pids}")
        if stopped_pids:
            if not isinstance(verified_identities, list):
                failures.append("verified_identities must be list")
            else:
                verified_pids = {
                    item["pid"]
                    for item in verified_identities
                    if isinstance(item, Mapping)
                    and type(item.get("pid")) is int
                    and type(item.get("port")) is int
                    and type(item.get("instance_id")) is int
                    and item.get("instance_id") == instance_id
                }
                unverified_stopped = [p for p in stopped_pids if p not in verified_pids]
                if unverified_stopped:
                    failures.append(f"unverified_stopped_pids={unverified_stopped}")

    if failures:
        raise StageDPreflightError(f"Stop receipt validation failed: {failures}")


def _execute_readonly_child(
    *,
    instance_id: int,
    state_file: Path,
    report_file: Path,
    kill_switch_file: Path,
) -> Dict[str, Any]:
    """Starts full isolated stack + proxy on `instance_id >= 5`, scrapes read-only metrics, 0 mutations."""
    ports = isolated_port_map(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    validate_recovery_destinations(
        build_stage_d_recovery_destinations(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        instance_id=instance_id,
        min_instance_id=MIN_STAGE_D_INSTANCE_ID,
    )
    child_env = _build_isolated_child_env(instance_id, kill_switch_file)
    tracked_entries: List[Dict[str, Any]] = []
    spawned_procs: List[subprocess.Popen] = []
    body_completed = False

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
            )

        healthz_results: Dict[str, Any] = {}
        for port_key in ("inventory-service", "payment-service", "order-service", "gateway", "docker-proxy"):
            healthz_results[port_key] = _wait_healthz_200(f"http://127.0.0.1:{ports[port_key]}/healthz", timeout_sec=18.0)

        proxy_entry = next(e for e in tracked_entries if e["name"] == "docker-proxy")
        proxy_url = f"http://127.0.0.1:{ports['docker-proxy']}"
        proxy_check = enforce_single_proxy_process(
            instance_id=instance_id,
            expected_pid=int(proxy_entry["pid"]),
            proxy_url=proxy_url,
            min_instance_id=MIN_STAGE_D_INSTANCE_ID,
        )

        # Read-only scrapes across isolated services (GET /metrics only)
        metrics_ok: Dict[str, bool] = {}
        for svc_key in ("gateway", "order-service", "payment-service", "inventory-service"):
            resp = httpx.get(f"http://127.0.0.1:{ports[svc_key]}/metrics", timeout=3.0)
            if resp.status_code != 200 or not resp.text.strip():
                raise StageDPreflightError(f"Read-only /metrics check failed for {svc_key}: {resp.status_code}")
            metrics_ok[svc_key] = True

        # Verify frozen S8 model & adapter contract unchanged in read-only path (zero mutations)
        warning_pred, _ = load_frozen_s8_models()
        adapter = S7TelemetryAdapter(predictor=warning_pred)
        zero_sample = {col: 0.0 for col in adapter.predictor.feature_columns}
        prob_zero = float(warning_pred.score_window(zero_sample))
        pred_zero = int(prob_zero >= warning_pred.p_warn)

        # Verify default S7 ports & instance_id=0 proxy processes remain untouched while isolated stack runs
        default_open_during = find_listening_ports(DEFAULT_S7_PORTS)
        default_proxies_during = count_running_proxy_processes(instance_id=0)
        if default_open_during or default_proxies_during:
            raise StageDPreflightError(
                f"Default S7 contamination detected during readonly run: ports={default_open_during}, proxies={default_proxies_during}"
            )

        rep = {
            "mode": "readonly",
            "instance_id": instance_id,
            "execution_mode": detect_harness_execution_mode(),
            "proxy_reported_execution_mode": proxy_check["healthz"].get("execution_mode"),
            "live_recovery_actions_executed": 0,
            "isolated_ports": ports,
            "spawned_processes": tracked_entries,
            "single_proxy_verified": {
                "proxy_count": proxy_check["proxy_count"],
                "expected_pid": int(proxy_entry["pid"]),
                "healthz_instance": proxy_check["healthz"].get("instance"),
                "max_restarts": proxy_check["healthz"].get("max_restarts"),
            },
            "metrics_ok": metrics_ok,
            "frozen_s8_readonly_probe": {
                "p_warn": float(warning_pred.p_warn),
                "p_hyst": float(warning_pred.p_hyst),
                "zero_sample_prob": prob_zero,
                "zero_sample_pred": pred_zero,
            },
            "default_s7_ports_open_during": default_open_during,
            "default_s7_proxies_during": default_proxies_during,
        }
        report_file.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        body_completed = True
        return rep
    finally:
        shutdown_errors = _shutdown_local_procs(spawned_procs)
        if shutdown_errors and body_completed:
            raise StageDPreflightError(f"Readonly child shutdown errors: {shutdown_errors}")


def _verify_gateway_dryrun_stage_d_controls(kill_switch_file: Path) -> Dict[str, Any]:
    """
    Exercises gateway `/admin/rate_limit` signed-ticket, replay (`400`), Stage D throttle cap (`1`),
    and kill-switch (`503`) invariants inside the disposable isolated dry-run child process.

    Contract:
      - Enforces execution exclusively inside the disposable isolated child process spawned by `_main`.
      - Enforces every expected gateway HTTP status and ledger integrity (raises `StageDPreflightError` on mismatch).
      - Also completely snapshots and restores all mutated gateway globals in `finally` (including ledger
        object identity, clock guard anchors, token-bucket fields, nonces, counters, and attempt log).
    """
    if _DISPOSABLE_DRYRUN_CHILD_PID != os.getpid() or os.getenv("AHJIN_STAGE_D_DISPOSABLE_CHILD") != "1":
        raise StageDPreflightError(
            "_verify_gateway_dryrun_stage_d_controls() may run ONLY inside a disposable isolated Stage D child process"
        )

    from services.gateway import main as gw_main

    with gw_main._throttle_clock_guard._lock:
        cg_anchor_utc = gw_main._throttle_clock_guard._anchor_utc
        cg_anchor_mono = gw_main._throttle_clock_guard._anchor_mono

    snap = {
        "throttle_state": dict(gw_main.THROTTLE_STATE),
        "rps": gw_main.THROTTLE_RPS_LIMIT._value.get(),
        "limiter_enabled": gw_main.LIMITER_ENABLED,
        "success_count": gw_main._THROTTLE_SUCCESS_COUNT,
        "in_flight": gw_main._THROTTLE_IN_FLIGHT,
        "nonces": set(gw_main._throttle_consumed_nonces),
        "ledger_obj": gw_main.gateway_ledger,
        "blocks": list(gw_main.gateway_ledger.blocks),
        "counters": dict(gw_main._THROTTLE_AUDIT_COUNTERS),
        "log": list(gw_main._THROTTLE_ATTEMPT_LOG),
        "clock_anchor_utc": cg_anchor_utc,
        "clock_anchor_mono": cg_anchor_mono,
        "bucket_capacity": gw_main.BULK_BUCKET.capacity,
        "bucket_refill_rate": gw_main.BULK_BUCKET.refill_rate,
        "bucket_tokens": gw_main.BULK_BUCKET.tokens,
        "bucket_last_update": gw_main.BULK_BUCKET.last_update,
        "bucket_version": gw_main.BULK_BUCKET.version,
        "bucket_config_version": gw_main.BULK_BUCKET.config_version,
    }
    try:
        gw_main.THROTTLE_STATE.update({"active": False, "max_rps": 0.0, "expires_at": 0.0, "client_id": "bulk_worker"})
        gw_main._THROTTLE_SUCCESS_COUNT = 0
        gw_main._THROTTLE_IN_FLIGHT = 0
        gw_main._throttle_consumed_nonces.clear()
        gw_main.gateway_ledger = AuditLedger(key=gw_main.GATEWAY_LEDGER_KEY)
        gw_main._throttle_clock_guard.reset_anchor()
        gw_main._THROTTLE_AUDIT_COUNTERS.update({"attempted": 0, "dispatched": 0, "successful": 0, "failed": 0, "rejected": 0})
        gw_main._THROTTLE_ATTEMPT_LOG.clear()

        op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
        snap_fsm = {"run_id": "gate_b_gw", "state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}
        with patch.dict(
            os.environ,
            {
                "AHJIN_STAGE_D_MODE": "1",
                "AHJIN_GATEWAY_MAX_THROTTLES": "1",
                "AHJIN_KILL_SWITCH_FILE": str(kill_switch_file),
            },
        ):
            client = TestClient(gw_main.app)
            r_unauth = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={}).status_code
            t1 = op.sign_s9a_ticket(
                action="THROTTLE_ENDPOINT",
                heuristic="bulk_ingress_surge",
                incident_id="gb_gw_1",
                target_service="gateway",
                fsm_state_snapshot=snap_fsm,
            )
            r_ok = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t1}).status_code
            r_replay = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t1}).status_code
            t2 = op.sign_s9a_ticket(
                action="THROTTLE_ENDPOINT",
                heuristic="bulk_ingress_surge",
                incident_id="gb_gw_2",
                target_service="gateway",
                fsm_state_snapshot=snap_fsm,
            )
            r_cap = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t2}).status_code
            kill_switch_file.write_text("gateway_gate_b_halt\n", encoding="utf-8")
            t3 = op.sign_s9a_ticket(
                action="THROTTLE_ENDPOINT",
                heuristic="bulk_ingress_surge",
                incident_id="gb_gw_3",
                target_service="gateway",
                fsm_state_snapshot=snap_fsm,
            )
            r_kill = client.post("/admin/rate_limit?client=bulk_worker&rps=5.0", json={"ticket": t3}).status_code

        ledger_ok = bool(gw_main.gateway_ledger.verify_integrity())
        blocks_count = len(gw_main.gateway_ledger.blocks)
        result = {
            "disposable_child_enforced": True,
            "disposable_child_pid": os.getpid(),
            "missing_ticket_status": r_unauth,
            "first_signed_throttle_status": r_ok,
            "replay_status": r_replay,
            "second_throttle_cap_status": r_cap,
            "kill_switch_status": r_kill,
            "ledger_integrity_ok": ledger_ok,
            "ledger_blocks_count": blocks_count,
        }
        _assert_gateway_security_results(result)
        return result
    finally:
        gw_main.THROTTLE_STATE.clear()
        gw_main.THROTTLE_STATE.update(snap["throttle_state"])
        gw_main.THROTTLE_RPS_LIMIT.set(snap["rps"])
        gw_main.LIMITER_ENABLED = snap["limiter_enabled"]
        gw_main._THROTTLE_SUCCESS_COUNT = snap["success_count"]
        gw_main._THROTTLE_IN_FLIGHT = snap["in_flight"]
        gw_main._throttle_consumed_nonces.clear()
        gw_main._throttle_consumed_nonces.update(snap["nonces"])
        gw_main.gateway_ledger = snap["ledger_obj"]
        gw_main.gateway_ledger.blocks[:] = snap["blocks"]
        gw_main._THROTTLE_AUDIT_COUNTERS.clear()
        gw_main._THROTTLE_AUDIT_COUNTERS.update(snap["counters"])
        gw_main._THROTTLE_ATTEMPT_LOG[:] = snap["log"]
        with gw_main._throttle_clock_guard._lock:
            gw_main._throttle_clock_guard._anchor_utc = snap["clock_anchor_utc"]
            gw_main._throttle_clock_guard._anchor_mono = snap["clock_anchor_mono"]
        gw_main.BULK_BUCKET.capacity = snap["bucket_capacity"]
        gw_main.BULK_BUCKET.refill_rate = snap["bucket_refill_rate"]
        gw_main.BULK_BUCKET.tokens = snap["bucket_tokens"]
        gw_main.BULK_BUCKET.last_update = snap["bucket_last_update"]
        gw_main.BULK_BUCKET.version = snap["bucket_version"]
        gw_main.BULK_BUCKET.config_version = snap["bucket_config_version"]


def _execute_dryrun_child(
    *,
    instance_id: int,
    state_file: Path,
    report_file: Path,
    kill_switch_file: Path,
) -> Dict[str, Any]:
    """
    Runs authorized dry-run Stage D validation on `instance_id >= 5`:
      - Harmless isolated `DryRunResetStubPool` (`8081+10*id..8083+10*id`), 0 live service restarts
      - Real cross-process `platform_core/proxy/main.py` (`9000+10*id`)
      - Enforces exact proxy security codes, exact 1x `("order-service", "/admin/reset")` stub routing,
        HMAC AuditLedger integrity, replay rejection (`400`), kill switch (`503`), and gateway controls.
    """
    ports = isolated_port_map(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    validate_recovery_destinations(
        build_stage_d_recovery_destinations(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID),
        instance_id=instance_id,
        min_instance_id=MIN_STAGE_D_INSTANCE_ID,
    )
    proxy_sentinel = kill_switch_file.parent / f"dryrun_proxy_kill_{instance_id}.flag"
    gw_sentinel = kill_switch_file.parent / f"dryrun_gw_kill_{instance_id}.flag"
    child_env = _build_isolated_child_env(instance_id, proxy_sentinel)

    stubs = DryRunResetStubPool(
        {
            "order-service": ports["order-service"],
            "payment-service": ports["payment-service"],
            "inventory-service": ports["inventory-service"],
        }
    )
    tracked_entries: List[Dict[str, Any]] = []
    spawned_procs: List[subprocess.Popen] = []
    body_completed = False

    try:
        stubs.start()
        proxy_script = BASE_DIR / "platform_core" / "proxy" / "main.py"
        proxy_proc = _spawn_tracked_service(
            name="docker-proxy",
            script=proxy_script,
            port=ports["docker-proxy"],
            env=child_env,
            instance_id=instance_id,
            state_file=state_file,
            tracked_entries=tracked_entries,
            spawned_procs=spawned_procs,
        )
        proxy_url = f"http://127.0.0.1:{ports['docker-proxy']}"
        _wait_healthz_200(f"{proxy_url}/healthz", timeout_sec=15.0)
        proxy_check = enforce_single_proxy_process(
            instance_id=instance_id,
            expected_pid=int(proxy_proc.pid),
            proxy_url=proxy_url,
            min_instance_id=MIN_STAGE_D_INSTANCE_ID,
        )

        op = OperatorSimulator("system:fast_path_policy_v1", "fast_path_policy_v1_key")
        fsm_snap = {"run_id": f"stage_d_dryrun_{instance_id}", "state": "FAST_PATH_EXECUTING", "t_rel_sec": 10.0}

        # 1. Negative fail-closed rejections (unsigned, forged sig, wrong target)
        st_unsigned = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"fast_path_heuristic": "queue_slope_breach"},
            timeout=3.0,
        ).status_code

        t_bad = op.sign_s9a_ticket(
            action="RESTART_CONTAINER",
            heuristic="queue_slope_breach",
            incident_id="gb_bad",
            target_service="order-service",
            fsm_state_snapshot=fsm_snap,
        )
        t_bad["signature_hex"] = ("00" if not t_bad["signature_hex"].startswith("00") else "ff") + t_bad["signature_hex"][2:]
        st_bad_sig = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_bad, "fsm_state_snapshot": fsm_snap, "signer_utc": time.time()},
            timeout=3.0,
        ).status_code

        t_wrong_tgt = op.sign_s9a_ticket(
            action="RESTART_CONTAINER",
            heuristic="memory_slope_breach",
            incident_id="gb_wt",
            target_service="payment-service",
            fsm_state_snapshot=fsm_snap,
        )
        st_wrong_tgt = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={"ticket": t_wrong_tgt, "fsm_state_snapshot": fsm_snap, "signer_utc": time.time()},
            timeout=3.0,
        ).status_code

        if stubs.call_count() != 0:
            raise StageDPreflightError(f"Rejected requests mutated isolated stub pool: {stubs.reset_calls()}")

        # 2. Valid signed ticket acceptance (204) + immediate exact stub routing assertion
        t_valid = op.sign_s9a_ticket(
            action="RESTART_CONTAINER",
            heuristic="queue_slope_breach",
            incident_id="gb_ord_1",
            target_service="order-service",
            fsm_state_snapshot=fsm_snap,
        )
        r_valid = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={
                "ticket": t_valid,
                "fast_path_heuristic": "queue_slope_breach",
                "fsm_state_snapshot": fsm_snap,
                "signer_utc": time.time(),
            },
            timeout=4.0,
        )
        if r_valid.status_code != 204:
            raise StageDPreflightError(f"Expected 204 on valid Stage D dry-run ticket, got {r_valid.status_code}")
        _assert_exact_dryrun_stub_calls(stubs.reset_calls(), context="after_valid_dispatch")

        # 3. Duplicate-nonce replay rejection (400) -> 0 additional stub calls
        st_replay = httpx.post(
            f"{proxy_url}/containers/order-service/restart",
            json={
                "ticket": t_valid,
                "fast_path_heuristic": "queue_slope_breach",
                "fsm_state_snapshot": fsm_snap,
                "signer_utc": time.time(),
            },
            timeout=3.0,
        ).status_code
        _assert_exact_dryrun_stub_calls(stubs.reset_calls(), context="after_replay_attempt")

        # 4. Kill-switch enforcement (503) via isolated sentinel file -> 0 additional stub calls
        proxy_sentinel.write_text("gate_b_dryrun_halt\n", encoding="utf-8")
        hz_killed = httpx.get(f"{proxy_url}/healthz", timeout=2.0).json()
        t_after_kill = op.sign_s9a_ticket(
            action="RESTART_CONTAINER",
            heuristic="memory_slope_breach",
            incident_id="gb_pay_kill",
            target_service="payment-service",
            fsm_state_snapshot=fsm_snap,
        )
        st_kill = httpx.post(
            f"{proxy_url}/containers/payment-service/restart",
            json={
                "ticket": t_after_kill,
                "fast_path_heuristic": "memory_slope_breach",
                "fsm_state_snapshot": fsm_snap,
                "signer_utc": time.time(),
            },
            timeout=3.0,
        ).status_code

        events = httpx.get(f"{proxy_url}/events", timeout=3.0).json()["events"]
        hmac_ok = verify_proxy_events_hmac_chain(events, os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode())
        stub_calls = stubs.reset_calls()
        _assert_exact_dryrun_stub_calls(stub_calls, context="post_kill_switch")

        proxy_security_checks = {
            "unsigned_status": st_unsigned,
            "bad_signature_status": st_bad_sig,
            "wrong_target_status": st_wrong_tgt,
            "valid_signed_status": r_valid.status_code,
            "replay_nonce_status": st_replay,
            "healthz_kill_switch_active": bool(hz_killed.get("kill_switch_active", False)),
            "kill_switch_dispatch_status": st_kill,
            "events_count": len(events),
            "events_hmac_chain_ok": bool(hmac_ok),
        }
        _assert_proxy_security_results(proxy_security_checks)

        # 5. Gateway Stage D throttle + cap + kill switch dry-run check
        gw_dryrun = _verify_gateway_dryrun_stage_d_controls(gw_sentinel)

        # 6. Default S7 ports & processes untouched
        default_open_during = find_listening_ports(DEFAULT_S7_PORTS)
        default_proxies_during = count_running_proxy_processes(instance_id=0)
        if default_open_during or default_proxies_during:
            raise StageDPreflightError(
                f"Default S7 contamination detected during dryrun: ports={default_open_during}, proxies={default_proxies_during}"
            )

        rep = {
            "mode": "dry_run",
            "instance_id": instance_id,
            "execution_mode": detect_harness_execution_mode(),
            "proxy_reported_execution_mode": proxy_check["healthz"].get("execution_mode"),
            "live_recovery_actions_executed": 0,
            "spawned_processes": tracked_entries,
            "dryrun_stub_targets": [[c["service"], c["path"]] for c in stub_calls],
            "dryrun_stub_calls": stub_calls,
            "single_proxy_verified": {
                "proxy_count": proxy_check["proxy_count"],
                "expected_pid": int(proxy_proc.pid),
                "healthz_instance": proxy_check["healthz"].get("instance"),
            },
            "proxy_security_checks": proxy_security_checks,
            "gateway_dryrun_checks": gw_dryrun,
            "default_s7_ports_open_during": default_open_during,
            "default_s7_proxies_during": default_proxies_during,
        }
        report_file.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        body_completed = True
        return rep
    finally:
        cleanup_errors: List[str] = []
        try:
            cleanup_errors.extend(_shutdown_local_procs(spawned_procs))
        except BaseException as exc:
            cleanup_errors.append(f"proxy_shutdown_error:{exc!r}")
        try:
            stubs.stop()
        except BaseException as exc:
            cleanup_errors.append(f"stubs_stop_error:{exc!r}")
        if cleanup_errors and body_completed:
            raise StageDPreflightError(f"Dry-run child cleanup failed: {cleanup_errors}")


def run_stage_d_isolated_validation(config: StageDRunnerConfig) -> Dict[str, Any]:
    """
    Executes one isolated Stage D validation run (`readonly` OR `dry_run`) through
    `StageDExecutionGuard.run_process_with_guaranteed_teardown()` using the real instance-scoped
    teardown callback `stop_stage_d_isolated_instance()`.
    """
    config.validate()
    preflight = run_stage_d_preflight_gate_checks(config.instance_id)
    plan = StageDBoundedExecutionPlan(
        instance_id=config.instance_id,
        total_timeout_sec=float(config.total_timeout_sec),
        max_restarts=2,
        max_throttles=1,
    )

    with tempfile.TemporaryDirectory(prefix=f"stage_d_gate_b_{config.mode}_{config.instance_id}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_file = tmp_path / "instance_state.json"
        stop_receipt_file = tmp_path / "stop_receipt.json"
        report_file = tmp_path / "child_report.json"
        guard_kill_file = tmp_path / "guard_kill.sentinel"

        guard = StageDExecutionGuard(plan=plan, kill_switch=StageDKillSwitch(sentinel_path=guard_kill_file))
        cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--child-mode",
            config.mode,
            "--instance-id",
            str(config.instance_id),
            "--state-file",
            str(state_file),
            "--report-file",
            str(report_file),
            "--kill-switch-file",
            str(guard_kill_file),
        ]
        child_proc_env = dict(os.environ)
        child_proc_env["PYTHONPATH"] = str(BASE_DIR)
        execution_token = f"stage_d_exec_{int(config.instance_id)}_{uuid.uuid4().hex}"
        child_proc_env["AHJIN_STAGE_D_EXECUTION_TOKEN"] = execution_token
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
        if exc is not None:
            raise StageDPreflightError(
                f"Stage D Gate B {config.mode} execution failed: {exc!r}; teardown={teardown.get('teardown_errors')}"
            ) from exc
        if res is None or int(res.get("returncode", -1)) != 0:
            err_tail = (res or {}).get("stderr", "")[-1200:]
            raise StageDPreflightError(
                f"Stage D Gate B {config.mode} child exited non-zero "
                f"(rc={(res or {}).get('returncode')}): {err_tail}"
            )
        if not teardown.get("ports_clean") or not teardown.get("processes_clean"):
            raise StageDPreflightError(
                f"Stage D Gate B {config.mode} teardown did not leave host clean: "
                f"ports_clean={teardown.get('ports_clean')}, processes_clean={teardown.get('processes_clean')}, "
                f"errors={teardown.get('teardown_errors')}"
            )
        late_failures: List[str] = []
        if not teardown.get("descendant_cleanup_verified") or not teardown.get("stop_descendant_cleanup_verified"):
            late_failures.append(
                f"descendant_cleanup_verified=({teardown.get('descendant_cleanup_verified')},"
                f"{teardown.get('stop_descendant_cleanup_verified')})"
            )
        if not teardown.get("stop_before_scans_verified"):
            late_failures.append("stop_before_scans_verified=False")
        for err_key in ("process_inspection_errors", "stop_inspection_errors"):
            if teardown.get(err_key) != []:
                late_failures.append(f"{err_key}={teardown.get(err_key)!r}")
        for surv_key in (
            "lingering_descendant_pids",
            "final_scan_lingering_pids",
            "late_termination_attempted_pids",
            "post_late_surviving_pids",
            "stop_lingering_descendant_pids",
            "stop_final_scan_lingering_pids",
            "stop_late_termination_attempted_pids",
            "stop_post_late_surviving_pids",
        ):
            if teardown.get(surv_key) != []:
                late_failures.append(f"{surv_key}={teardown.get(surv_key)!r}")
        for disc_key in ("late_descendant_discovered", "stop_late_descendant_discovered"):
            if teardown.get(disc_key) is not False:
                late_failures.append(f"{disc_key}={teardown.get(disc_key)!r}")
        if late_failures:
            raise StageDPreflightError(f"Gate B late-descendant / inspection verification failed: {late_failures}")
        if not stop_receipt_file.exists():
            raise StageDPreflightError("Expected instance-scoped stop receipt was not produced")

        child_report = json.loads(report_file.read_text(encoding="utf-8"))
        stop_receipt = json.loads(stop_receipt_file.read_text(encoding="utf-8"))

        if child_report.get("live_recovery_actions_executed") != 0:
            raise StageDPreflightError(
                f"Unauthorized live recovery count in child report: {child_report.get('live_recovery_actions_executed')!r}"
            )
        if child_report.get("default_s7_ports_open_during") != [] or child_report.get("default_s7_proxies_during") != []:
            raise StageDPreflightError(
                f"Default S7 contamination reported during {config.mode} run: "
                f"ports={child_report.get('default_s7_ports_open_during')}, "
                f"proxies={child_report.get('default_s7_proxies_during')}"
            )
        if config.mode == "dry_run":
            _assert_proxy_security_results(child_report.get("proxy_security_checks", {}))
            _assert_gateway_security_results(child_report.get("gateway_dryrun_checks", {}))
            _assert_exact_dryrun_stub_calls(child_report.get("dryrun_stub_targets"), context="parent_stub_targets")
            _assert_exact_dryrun_stub_calls(child_report.get("dryrun_stub_calls"), context="parent_stub_calls")

        spawned_rows = child_report.get("spawned_processes", [])
        expected_tracked_pids = [
            row["pid"]
            for row in spawned_rows
            if isinstance(row, Mapping) and type(row.get("pid")) is int
        ]
        _validate_stop_receipt(
            stop_receipt,
            instance_id=config.instance_id,
            expected_tracked_pids=expected_tracked_pids,
            expected_run_token=execution_token,
        )

    # Independent post-run host & frozen-artifact checks outside tempdir
    iso_ports = list(isolated_port_map(config.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID).values())
    post_open_ports = find_listening_ports(list(DEFAULT_S7_PORTS) + iso_ports)
    post_proxies = count_running_proxy_processes()
    if post_open_ports or post_proxies:
        raise StageDPreflightError(f"Host not clean after Gate B {config.mode}: ports={post_open_ports}, proxies={post_proxies}")

    return {
        "mode": config.mode,
        "instance_id": config.instance_id,
        "live_recovery_actions_executed": 0,
        "preflight": preflight,
        "child_report": child_report,
        "stop_receipt": stop_receipt,
        "teardown_report": {
            "stop_execution_isolation": teardown["stop_execution_isolation"],
            "stop_called": teardown["stop_called"],
            "stop_pid": teardown.get("stop_pid"),
            "stop_returncode": teardown["stop_returncode"],
            "stop_duration_sec": teardown.get("stop_duration_sec"),
            "stop_timed_out": teardown["stop_timed_out"],
            "stop_process_terminated": teardown["stop_process_terminated"],
            "stop_descendant_cleanup_verified": teardown["stop_descendant_cleanup_verified"],
            "stop_cleaned_descendant_pids": list(teardown.get("stop_cleaned_descendant_pids", [])),
            "stop_lingering_descendant_pids": list(teardown.get("stop_lingering_descendant_pids", [])),
            "stop_final_scan_lingering_pids": list(teardown.get("stop_final_scan_lingering_pids", [])),
            "stop_inspection_errors": list(teardown.get("stop_inspection_errors", [])),
            "stop_before_scans_verified": teardown["stop_before_scans_verified"],
            "stop_late_descendant_discovered": bool(teardown.get("stop_late_descendant_discovered", False)),
            "stop_late_termination_attempted_pids": list(teardown.get("stop_late_termination_attempted_pids", [])),
            "stop_late_termination_confirmed": teardown.get("stop_late_termination_confirmed"),
            "stop_post_late_verification_scan_completed": bool(
                teardown.get("stop_post_late_verification_scan_completed", False)
            ),
            "stop_post_late_surviving_pids": list(teardown.get("stop_post_late_surviving_pids", [])),
            "child_pid": teardown.get("child_pid"),
            "child_returncode": teardown.get("child_returncode"),
            "child_terminated": bool(teardown.get("child_terminated", False)),
            "descendant_cleanup_verified": bool(teardown.get("descendant_cleanup_verified", False)),
            "cleaned_descendant_pids": list(teardown.get("cleaned_descendant_pids", [])),
            "lingering_descendant_pids": list(teardown.get("lingering_descendant_pids", [])),
            "final_scan_lingering_pids": list(teardown.get("final_scan_lingering_pids", [])),
            "process_inspection_errors": list(teardown.get("process_inspection_errors", [])),
            "late_descendant_discovered": bool(teardown.get("late_descendant_discovered", False)),
            "late_termination_attempted_pids": list(teardown.get("late_termination_attempted_pids", [])),
            "late_termination_confirmed": teardown.get("late_termination_confirmed"),
            "post_late_verification_scan_completed": bool(
                teardown.get("post_late_verification_scan_completed", False)
            ),
            "post_late_surviving_pids": list(teardown.get("post_late_surviving_pids", [])),
            "ports_clean": teardown["ports_clean"],
            "processes_clean": teardown["processes_clean"],
            "teardown_errors": teardown["teardown_errors"],
        },
        "post_run_open_ports": post_open_ports,
        "post_run_proxy_processes": post_proxies,
    }


def run_stage_d_gate_b_validation(instance_id: int = 5) -> Dict[str, Any]:
    """
    Runs complete Gate B validation sequence:
      1. Read-only validation against real isolated stack + proxy (`instance_id >= 5`).
      2. Authorized dry-run validation against isolated proxy + harmless stubs (`0` live service restarts).
      3. Preserves Stage D `HOLD — NO GO` and verifies S8/S6 baselines & host cleanliness.
    """
    readonly_res = run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=instance_id, mode="readonly"))
    dryrun_res = run_stage_d_isolated_validation(StageDRunnerConfig(instance_id=instance_id, mode="dry_run"))

    s8_after = verify_manifest_checksums(BASE_DIR / "dataset" / "s8" / "SHA256SUMS.txt")
    s6_after = verify_manifest_checksums(BASE_DIR / "evidence" / "s6" / "SHA256SUMS.txt")
    post_all_ports = find_listening_ports(
        list(DEFAULT_S7_PORTS) + list(isolated_port_map(instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID).values())
    )
    post_all_proxies = count_running_proxy_processes()

    return {
        "gate": "S9A_STAGE_D_GATE_B_ISOLATED_RUNNER",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "stage_d_authorization_status": "HOLD — NO GO",
        "live_recovery_actions_executed": 0,
        "execution_mode": detect_harness_execution_mode(),
        "restart_taxonomy": WINDOWS_NATIVE_RESTART_TAXONOMY,
        "instance_id": int(instance_id),
        "readonly_validation": readonly_res,
        "dryrun_validation": dryrun_res,
        "preserved_artifacts": {"s8": s8_after, "s6_count": len(s6_after)},
        "post_suite_cleanliness": {
            "open_ports": post_all_ports,
            "running_proxies": post_all_proxies,
        },
    }


def _main(argv: Optional[Sequence[str]] = None) -> int:
    global _DISPOSABLE_DRYRUN_CHILD_PID
    parser = argparse.ArgumentParser(description="AhjinFlow Stage D Isolated Runner Child/CLI")
    parser.add_argument("--child-mode", required=True, choices=["readonly", "dry_run"])
    parser.add_argument("--instance-id", required=True, type=int)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--report-file", required=True)
    parser.add_argument("--kill-switch-file", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)

    assert_isolated_instance_id(args.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
    if args.child_mode == "readonly":
        _execute_readonly_child(
            instance_id=args.instance_id,
            state_file=Path(args.state_file),
            report_file=Path(args.report_file),
            kill_switch_file=Path(args.kill_switch_file),
        )
    else:
        _DISPOSABLE_DRYRUN_CHILD_PID = os.getpid()
        os.environ["AHJIN_STAGE_D_DISPOSABLE_CHILD"] = "1"
        try:
            _execute_dryrun_child(
                instance_id=args.instance_id,
                state_file=Path(args.state_file),
                report_file=Path(args.report_file),
                kill_switch_file=Path(args.kill_switch_file),
            )
        finally:
            _DISPOSABLE_DRYRUN_CHILD_PID = None
            os.environ.pop("AHJIN_STAGE_D_DISPOSABLE_CHILD", None)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
