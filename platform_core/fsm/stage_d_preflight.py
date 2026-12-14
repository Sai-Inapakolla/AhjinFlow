"""
AhjinFlow S9-A Phase 6 — Stage D Preflight Safety Hardening (No Live Execution).

Enforces fail-closed operational boundaries prior to any bounded Stage D authorization:
  1. Isolated instance enforcement (instance_id >= 5, no silent fallback to 0).
  2. Exactly-one proxy process check (psutil process inspection + /healthz handshake).
  3. Recovery destination URL allowlist (loopback-only, exact isolated port & path,
     zero default S7 ports 8080-8083/9000, zero alternate bypass routes).
  4. Multi-layer kill switch (FSM gate + sentinel file + proxy 503 pre-dispatch halt)
     transitioning active FSM to ESCALATED_MANUAL and blocking all further dispatches.
  5. Bounded mutation & timeout budgets (<=2 live restarts, <=1 gateway throttle, >=300s
     verification-preserving total timeout, Windows-native action taxonomy).
  6. Guaranteed `try ... finally: stop_stack()` teardown + port-cleanliness check across
     success, failure, timeout, and kill-switch interruption.
"""

from __future__ import annotations

import json
import os
import pickle
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

import httpx
import psutil

from platform_core.fsm.dual_track import DualTrackFSM, FSMState
from platform_core.fsm.stage_d_stop_helpers import noop_stage_d_stop
from platform_core.proxy import main as proxy_main

DEFAULT_S7_PORTS = (8080, 8081, 8082, 8083, 9000)
MIN_STAGE_D_INSTANCE_ID = 5
MAX_STAGE_D_INSTANCE_ID = 91
MIN_STAGE_D_TIMEOUT_BUDGET_SEC = 300.0
DEFAULT_STAGE_D_TIMEOUT_BUDGET_SEC = 360.0

WINDOWS_NATIVE_RESTART_TAXONOMY = {
    "admin_reset_204": "windows_native_service_reset",
    "process_respawn": "process_termination_and_respawn",
    "docker_restart": "linux_docker_container_restart",
    "healthz_restored": "service_health_restoration",
}

ALLOWED_STAGE_D_SERVICES = frozenset({"gateway", "payment-service", "order-service"})
ALLOWED_STAGE_D_PATHS = {
    "gateway": "/admin/rate_limit",
    "order-service": "/admin/reset",
    "payment-service": "/admin/reset",
    "inventory-service": "/admin/reset",
}
_BASE_SERVICE_PORTS = {
    "gateway": 8080,
    "order-service": 8081,
    "payment-service": 8082,
    "inventory-service": 8083,
    "docker-proxy": 9000,
}


class StageDPreflightError(RuntimeError):
    """Raised fail-closed when Stage D isolation, proxy, destination, or budget checks fail."""


class StageDTimeoutError(StageDPreflightError):
    """Raised when Stage D wall-clock deadline expires even without new dispatch attempts."""


def assert_isolated_instance_id(
    instance_id: Any,
    *,
    min_instance_id: int = MIN_STAGE_D_INSTANCE_ID,
) -> int:
    """Rejects missing, boolean, malformed, or < min_instance_id IDs with zero silent fallback."""
    if isinstance(instance_id, bool) or not isinstance(instance_id, int):
        raise StageDPreflightError(
            f"Stage D instance_id must be int in [{min_instance_id}, {MAX_STAGE_D_INSTANCE_ID}], got {instance_id!r}"
        )
    if instance_id < min_instance_id or instance_id > MAX_STAGE_D_INSTANCE_ID:
        raise StageDPreflightError(
            f"Stage D instance_id={instance_id} rejected; requires isolated range [{min_instance_id}, {MAX_STAGE_D_INSTANCE_ID}]"
        )
    return instance_id


def isolated_port_map(instance_id: int, *, min_instance_id: int = MIN_STAGE_D_INSTANCE_ID) -> Dict[str, int]:
    inst = assert_isolated_instance_id(instance_id, min_instance_id=min_instance_id)
    offset = 10 * inst
    return {name: base + offset for name, base in _BASE_SERVICE_PORTS.items()}


def find_listening_ports(ports: Sequence[int], *, host: str = "127.0.0.1", timeout_sec: float = 0.15) -> List[int]:
    listening: List[int] = []
    for p in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_sec)
            if s.connect_ex((host, int(p))) == 0:
                listening.append(int(p))
    return listening


def assert_default_and_isolated_ports_free(
    instance_id: int,
    *,
    min_instance_id: int = MIN_STAGE_D_INSTANCE_ID,
) -> Tuple[List[int], List[int]]:
    """Checks both default S7 ports (8080-8083, 9000) and isolated ports have 0 listeners."""
    iso_map = isolated_port_map(instance_id, min_instance_id=min_instance_id)
    default_busy = find_listening_ports(DEFAULT_S7_PORTS)
    if default_busy:
        raise StageDPreflightError(f"Default S7 ports are not free: {default_busy}")
    iso_ports = list(iso_map.values())
    iso_busy = find_listening_ports(iso_ports)
    if iso_busy:
        raise StageDPreflightError(f"Isolated instance_id={instance_id} ports are not free: {iso_busy}")
    return (list(DEFAULT_S7_PORTS), iso_ports)


def validate_recovery_destinations(
    destinations: Mapping[str, str],
    *,
    instance_id: int,
    min_instance_id: int = MIN_STAGE_D_INSTANCE_ID,
) -> Dict[str, str]:
    """
    Validates every recovery destination URL is:
      - http on loopback (127.0.0.1 / ::1)
      - strictly bound to instance_id's isolated port (never default 8080-8083/9000)
      - strictly limited to the canonical recovery path (/admin/reset or gateway /admin/rate_limit)
    """
    port_map = isolated_port_map(instance_id, min_instance_id=min_instance_id)
    if not destinations:
        raise StageDPreflightError("Empty recovery destination map rejected")
    validated: Dict[str, str] = {}
    default_port_set = set(DEFAULT_S7_PORTS)

    for svc, url in destinations.items():
        if svc not in ALLOWED_STAGE_D_PATHS or svc not in port_map:
            raise StageDPreflightError(f"Service '{svc}' is outside Stage D destination allowlist")
        parsed = urlparse(str(url))
        if parsed.scheme != "http":
            raise StageDPreflightError(f"Invalid scheme in recovery URL '{url}' (require http)")
        host = parsed.hostname
        if host not in ("127.0.0.1", "::1"):
            raise StageDPreflightError(
                f"Non-loopback host '{host}' rejected for '{svc}' ({url}); require 127.0.0.1 or ::1"
            )
        port = parsed.port
        if port is None or port in default_port_set:
            raise StageDPreflightError(
                f"Recovery URL '{url}' targets missing or default S7 port {port}; rejected fail-closed"
            )
        expected_port = port_map[svc]
        if port != expected_port:
            raise StageDPreflightError(
                f"Port mismatch for '{svc}': got {port}, expected isolated port {expected_port}"
            )
        expected_path = ALLOWED_STAGE_D_PATHS[svc]
        if parsed.path != expected_path:
            raise StageDPreflightError(
                f"Alternate/unauthorized recovery path '{parsed.path}' rejected for '{svc}' (expected '{expected_path}')"
            )
        validated[svc] = str(url)
    return validated


def count_running_proxy_processes(instance_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """Inspects live OS processes running `platform_core/proxy/main.py` cleanly."""
    matches: List[Dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "cmdline"]):
        try:
            cmdline = proc.info.get("cmdline") or []
            joined = " ".join(cmdline).replace("\\", "/")
            if "platform_core/proxy/main.py" not in joined:
                continue
            proc_inst: Optional[int] = None
            try:
                env = proc.environ()
                if "AHJIN_INSTANCE_ID" in env and str(env["AHJIN_INSTANCE_ID"]).strip():
                    proc_inst = int(str(env["AHJIN_INSTANCE_ID"]).strip())
            except (psutil.AccessDenied, psutil.ZombieProcess, ValueError):
                proc_inst = None
            if instance_id is not None and proc_inst != instance_id:
                continue
            matches.append({"pid": int(proc.info["pid"]), "instance_id": proc_inst, "cmdline": joined})
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return matches


def enforce_single_proxy_process(
    *,
    instance_id: int,
    expected_pid: Optional[int] = None,
    proxy_url: Optional[str] = None,
    min_instance_id: int = MIN_STAGE_D_INSTANCE_ID,
    timeout_sec: float = 2.0,
) -> Dict[str, Any]:
    """
    Verifies exactly ONE running proxy process exists for the isolated instance and,
    if `proxy_url` is supplied, validates `/healthz` reports isolated instance config & ports
    within a bounded HTTP timeout.
    """
    if timeout_sec <= 0.0:
        raise StageDPreflightError(f"timeout_sec must be > 0, got {timeout_sec}")
    inst = assert_isolated_instance_id(instance_id, min_instance_id=min_instance_id)
    procs = count_running_proxy_processes(instance_id=inst)
    if len(procs) != 1:
        raise StageDPreflightError(
            f"Expected exactly 1 proxy process for instance_id={inst}, found {len(procs)}: {procs}"
        )
    proc_info = procs[0]
    if expected_pid is not None and proc_info["pid"] != expected_pid:
        raise StageDPreflightError(
            f"Proxy PID mismatch: observed {proc_info['pid']} != expected {expected_pid}"
        )

    health_info: Optional[Dict[str, Any]] = None
    if proxy_url is not None:
        resp = httpx.get(f"{proxy_url.rstrip('/')}/healthz", timeout=httpx.Timeout(float(timeout_sec)))
        if resp.status_code != 200:
            raise StageDPreflightError(f"Proxy /healthz failed: HTTP {resp.status_code}")
        data = resp.json()
        if data.get("instance") != inst:
            raise StageDPreflightError(f"Proxy reported instance={data.get('instance')} != expected {inst}")
        if data.get("pid") != proc_info["pid"]:
            raise StageDPreflightError(f"Proxy /healthz PID {data.get('pid')} != process PID {proc_info['pid']}")
        if data.get("kill_switch_active") is True:
            raise StageDPreflightError("Proxy reports kill_switch_active=True during preflight")
        max_restarts = data.get("max_restarts")
        if max_restarts is not None and (isinstance(max_restarts, bool) or int(max_restarts) > 2 or int(max_restarts) < 1):
            raise StageDPreflightError(
                f"Proxy /healthz max_restarts={max_restarts} violates Stage D isolated cap [1, 2]"
            )
        srv_ports = data.get("service_ports")
        if not isinstance(srv_ports, dict):
            raise StageDPreflightError("Proxy /healthz missing service_ports map")
        dests = proxy_main.validate_proxy_isolation_config(
            instance_id=inst,
            min_instance_id=min_instance_id,
            ports={k: int(v) for k, v in srv_ports.items()},
        )
        validate_recovery_destinations(dests, instance_id=inst, min_instance_id=min_instance_id)
        health_info = data

    return {"proxy_count": len(procs), "process": proc_info, "healthz": health_info}


class StageDKillSwitch:
    """Multi-layer halt switch shared across Stage D orchestrator, env flag, and proxy sentinel file."""

    def __init__(
        self,
        *,
        sentinel_path: Optional[Path] = None,
        env_var: str = "AHJIN_STAGE_D_KILL",
    ):
        self.sentinel_path = sentinel_path
        self.env_var = env_var
        self._latched: bool = False
        self.reason: Optional[str] = None

    def trigger(self, reason: str = "manual_stage_d_halt") -> None:
        self._latched = True
        self.reason = reason
        if self.sentinel_path is not None:
            self.sentinel_path.parent.mkdir(parents=True, exist_ok=True)
            self.sentinel_path.write_text(f"{reason}\n", encoding="utf-8")

    def clear(self) -> None:
        self._latched = False
        self.reason = None
        os.environ.pop(self.env_var, None)
        if self.sentinel_path is not None and self.sentinel_path.exists():
            self.sentinel_path.unlink()

    def is_active(self) -> Tuple[bool, Optional[str]]:
        if self._latched:
            return (True, self.reason or "latched_kill_switch")
        if os.getenv(self.env_var, "0").strip().lower() in ("1", "true", "yes"):
            return (True, f"env:{self.env_var}=1")
        if self.sentinel_path is not None and self.sentinel_path.exists():
            txt = self.sentinel_path.read_text(encoding="utf-8").strip() or "sentinel_file"
            return (True, f"sentinel:{txt}")
        return (False, None)


def _is_preexisting_unrelated_parent(
    ppid: Optional[int],
    *,
    root_pid: Optional[int],
    min_create_time: Optional[float],
) -> bool:
    """
    Returns True only when `ppid` is a live process distinct from `root_pid` and `(0, 1)` whose
    `create_time` strictly predates `min_create_time` (cannot descend from `root_pid`).
    Orphaned (`NoSuchProcess`) or `AccessDenied` parents return False so candidates are never skipped.
    """
    if min_create_time is None or ppid is None or ppid in (0, 1) or (root_pid is not None and ppid == root_pid):
        return False
    try:
        parent_proc = psutil.Process(int(ppid))
        return float(parent_proc.create_time()) < float(min_create_time)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return False


def _capture_proc_create_time(proc_obj: psutil.Process) -> Optional[float]:
    """Captures `create_time()` for `(pid, create_time)` reuse detection, returning None if gone/inaccessible."""
    try:
        return float(proc_obj.create_time())
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return None


def _is_pid_reused_after_nsp(pid: int, expected_ct: Optional[float], exc: BaseException) -> bool:
    """Distinguishes psutil PID-reuse NoSuchProcess rejections from normal process exits."""
    if "reused" in str(exc).lower():
        return True
    if expected_ct is None:
        return False
    try:
        return float(psutil.Process(pid).create_time()) != float(expected_ct)
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return False


def _revalidate_proc_identity(
    proc_obj: psutil.Process,
    expected_ct: Optional[float],
    *,
    stage: str,
    errors: List[str],
) -> bool:
    """Revalidates exact `(pid, create_time)` identity immediately before issuing a signal."""
    pid = int(proc_obj.pid)
    if expected_ct is None:
        errors.append(f"missing_identity_before_{stage}_pid_{pid}")
        return False
    try:
        live_ct = float(proc_obj.create_time())
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_identity_before_{stage}_pid_{pid}: {exc}")
        return False
    except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
        if _is_pid_reused_after_nsp(pid, expected_ct, exc):
            errors.append(f"pid_reuse_detected_before_{stage}_pid_{pid}")
        return False
    if live_ct != float(expected_ct):
        errors.append(f"pid_reuse_detected_before_{stage}_pid_{pid}:{live_ct}!={expected_ct}")
        return False
    return True


def _collect_descendants_by_token(
    run_token: Optional[str],
    *,
    parent_pid: Optional[int] = None,
    parent_create_time: Optional[float] = None,
    known_identities: Optional[Mapping[int, float]] = None,
    min_create_time: Optional[float] = None,
) -> Tuple[List[psutil.Process], List[str]]:
    """
    Finds surviving child/descendant processes by:
      - strict verified parent identity ancestry (`ppid` matches a live tracked `(pid, create_time)`
        with exact `live_parent_ct == expected_ct` and `child_ct >= verified_parent_ct`), or
      - matching `AHJIN_STAGE_D_RUN_TOKEN` in same-user processes created at/after `min_create_time`.
    Fail-closed guarantees:
      - If current-user identity cannot be determined, records an inspection error and refuses
        unrestricted token-based discovery/termination.
      - Never accepts an unverified `parent_pid` without `parent_create_time` or a candidate
        without a verifiable `create_time`.
    """
    found: List[psutil.Process] = []
    errors: List[str] = []
    trusted_identities: Dict[int, float] = {int(k): float(v) for k, v in (known_identities or {}).items()}
    if parent_pid is not None and parent_create_time is not None:
        trusted_identities.setdefault(int(parent_pid), float(parent_create_time))
    if not run_token and parent_pid is None and not trusted_identities:
        return found, errors

    current_user: Optional[str] = None
    try:
        resolved_user = psutil.Process(os.getpid()).username()
        if resolved_user:
            current_user = resolved_user
        else:
            errors.append("current_user_lookup_empty")
    except Exception as exc:
        errors.append(f"current_user_lookup_failed: {exc}")

    # Cache live parent identity checks per scan so each unique ppid is verified at most once
    parent_identity_cache: Dict[int, Tuple[bool, Optional[float]]] = {}

    def _is_verified_tracked_parent(ppid_val: Any, child_ct: Optional[float]) -> bool:
        if ppid_val is None or child_ct is None:
            return False
        try:
            ppid_int = int(ppid_val)
        except (TypeError, ValueError):
            return False
        expected_ct = trusted_identities.get(ppid_int)
        if expected_ct is None:
            return False
        cached = parent_identity_cache.get(ppid_int)
        if cached is None:
            try:
                live_parent_ct = float(psutil.Process(ppid_int).create_time())
                verified = (live_parent_ct == float(expected_ct))
                cached = (verified, float(expected_ct) if verified else None)
            except psutil.AccessDenied as exc:
                errors.append(f"access_denied_parent_identity_pid_{ppid_int}: {exc}")
                cached = (False, None)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                cached = (False, None)
            parent_identity_cache[ppid_int] = cached
        is_ok, verified_parent_ct = cached
        if not is_ok or verified_parent_ct is None:
            return False
        if float(child_ct) < verified_parent_ct:
            return False
        return True

    for p in psutil.process_iter(["pid", "ppid", "create_time"]):
        pid = -1
        try:
            pid = int(p.info["pid"])
            if pid == os.getpid() or (parent_pid is not None and pid == parent_pid):
                continue
            ppid = p.info.get("ppid")

            ct = p.info.get("create_time")
            if ct is None:
                try:
                    ct = p.create_time()
                except psutil.AccessDenied as exc:
                    errors.append(f"access_denied_create_time_pid_{pid}: {exc}")
                    ct = None
                except (psutil.NoSuchProcess, psutil.ZombieProcess):
                    continue

            if ct is None:
                # Without a candidate create_time, never match/adopt the process via ancestry or token
                continue

            if _is_verified_tracked_parent(ppid, float(ct)):
                found.append(p)
                continue

            # Fail closed on token-based discovery if current-user identity could not be established
            if current_user is None:
                continue

            # Skip unrelated pre-existing OS/system processes that started strictly before this run
            if min_create_time is not None and float(ct) < min_create_time:
                continue

            # Skip recent OS daemon spawns whose live parent strictly predates this Stage D run
            if _is_preexisting_unrelated_parent(
                ppid, root_pid=parent_pid, min_create_time=min_create_time
            ):
                continue

            try:
                if p.username() != current_user:
                    continue
            except psutil.AccessDenied as exc:
                errors.append(f"access_denied_username_pid_{pid}: {exc}")
                continue
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue

            if run_token:
                try:
                    env_map = p.environ()
                    if env_map.get("AHJIN_STAGE_D_RUN_TOKEN") == run_token:
                        found.append(p)
                except psutil.AccessDenied as exc:
                    errors.append(f"access_denied_environ_pid_{pid}: {exc}")
                except (psutil.NoSuchProcess, psutil.ZombieProcess):
                    continue
        except psutil.AccessDenied as exc:
            errors.append(f"access_denied_descendant_pid_{pid}: {exc}")
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
    return found, errors


def _terminate_process_tree(
    proc: Optional[subprocess.Popen],
    *,
    known_descendants: Optional[Dict[int, psutil.Process]] = None,
    known_identities: Optional[Mapping[int, float]] = None,
    parent_create_time: Optional[float] = None,
    run_token: Optional[str] = None,
    min_create_time: Optional[float] = None,
    grace_sec: float = 1.0,
) -> Dict[str, Any]:
    """
    Terminates `proc` (if still running), cleans up all identity-verified descendants, and performs
    a fresh system-wide post-reap `_collect_descendants_by_token()` verification scan (plus a second
    verification scan if late survivors required cleanup).
    """
    inspection_errors: List[str] = []
    desc_map: Dict[int, psutil.Process] = {}
    id_map: Dict[int, float] = {int(k): float(v) for k, v in (known_identities or {}).items()}

    # Validate each pre-tracked descendant's exact (pid, create_time) identity (fail-closed if missing)
    for kpid, kproc in (known_descendants or {}).items():
        kpid_int = int(kpid)
        expected_ct = id_map.get(kpid_int)
        if expected_ct is None:
            inspection_errors.append(f"missing_expected_create_time_pid_{kpid_int}")
            continue
        try:
            live_ct = float(kproc.create_time())
            if live_ct != float(expected_ct):
                inspection_errors.append(f"pid_reuse_detected_known_descendant_pid_{kpid_int}")
                continue
            desc_map[kpid_int] = kproc
        except psutil.AccessDenied as exc:
            inspection_errors.append(f"access_denied_known_identity_pid_{kpid_int}: {exc}")
        except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
            if _is_pid_reused_after_nsp(kpid_int, expected_ct, exc):
                inspection_errors.append(f"pid_reuse_detected_known_descendant_pid_{kpid_int}")

    if proc is not None:
        if parent_create_time is None:
            # Never adopt current occupant of proc.pid when original root create_time is unavailable
            inspection_errors.append(f"root_identity_unavailable_no_adoption_pid_{proc.pid}")
        else:
            try:
                parent = psutil.Process(proc.pid)
                live_root_ct = float(parent.create_time())
                if live_root_ct != float(parent_create_time):
                    inspection_errors.append(f"root_pid_reuse_detected_pid_{proc.pid}")
                else:
                    try:
                        for child in parent.children(recursive=True):
                            ch_pid = int(child.pid)
                            ch_ct = _capture_proc_create_time(child)
                            if ch_ct is None:
                                inspection_errors.append(f"missing_child_create_time_pid_{ch_pid}")
                                continue
                            desc_map[ch_pid] = child
                            id_map.setdefault(ch_pid, ch_ct)
                    except psutil.AccessDenied as exc:
                        inspection_errors.append(f"access_denied_parent_children_pid_{proc.pid}: {exc}")
            except psutil.NoSuchProcess as exc:
                if _is_pid_reused_after_nsp(int(proc.pid), parent_create_time, exc):
                    inspection_errors.append(f"root_pid_reuse_detected_pid_{proc.pid}")
            except psutil.AccessDenied as exc:
                inspection_errors.append(f"access_denied_parent_pid_{proc.pid}: {exc}")

    # Expand known descendants recursively after verifying each tracked parent's live identity
    for known_pid, known_proc in list(desc_map.items()):
        if not _revalidate_proc_identity(
            known_proc, id_map.get(known_pid), stage="expand_children", errors=inspection_errors
        ):
            continue
        try:
            for ch in known_proc.children(recursive=True):
                ch_pid = int(ch.pid)
                if ch_pid in desc_map:
                    continue
                ch_ct = _capture_proc_create_time(ch)
                if ch_ct is None:
                    inspection_errors.append(f"missing_grandchild_create_time_pid_{ch_pid}")
                    continue
                desc_map[ch_pid] = ch
                id_map[ch_pid] = ch_ct
        except psutil.AccessDenied as exc:
            inspection_errors.append(f"access_denied_known_children_pid_{known_proc.pid}: {exc}")
        except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
            if _is_pid_reused_after_nsp(known_pid, id_map.get(known_pid), exc):
                inspection_errors.append(f"pid_reuse_detected_expand_pid_{known_pid}")

    token_found, token_errs = _collect_descendants_by_token(
        run_token,
        parent_pid=(int(proc.pid) if proc is not None else None),
        parent_create_time=parent_create_time,
        known_identities=id_map,
        min_create_time=min_create_time,
    )
    inspection_errors.extend(token_errs)
    for child in token_found:
        ch_pid = int(child.pid)
        ch_ct = _capture_proc_create_time(child)
        if ch_ct is None:
            inspection_errors.append(f"missing_discovered_create_time_pid_{ch_pid}")
            continue
        if ch_pid in id_map and id_map[ch_pid] != ch_ct:
            inspection_errors.append(f"pid_reuse_detected_discovered_pid_{ch_pid}")
            continue
        desc_map.setdefault(ch_pid, child)
        id_map.setdefault(ch_pid, ch_ct)

    descendants = list(desc_map.values())
    for child in descendants:
        ch_pid = int(child.pid)
        expected_ct = id_map.get(ch_pid)
        if not _revalidate_proc_identity(child, expected_ct, stage="terminate", errors=inspection_errors):
            continue
        try:
            if child.is_running():
                child.terminate()
        except psutil.AccessDenied as exc:
            inspection_errors.append(f"access_denied_terminate_pid_{ch_pid}: {exc}")
        except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
            if _is_pid_reused_after_nsp(ch_pid, expected_ct, exc):
                inspection_errors.append(f"pid_reuse_detected_during_terminate_pid_{ch_pid}")

    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=grace_sec)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=grace_sec)
            except Exception as exc:
                inspection_errors.append(f"proc_kill_wait_error_pid_{proc.pid}: {exc}")
        except Exception as exc:
            inspection_errors.append(f"proc_terminate_error_pid_{proc.pid}: {exc}")

    if descendants:
        try:
            _, alive = psutil.wait_procs(descendants, timeout=grace_sec)
        except Exception as exc:
            alive = descendants
            inspection_errors.append(f"wait_procs_error: {exc}")
        kill_targets: List[psutil.Process] = []
        for child in alive:
            ch_pid = int(child.pid)
            expected_ct = id_map.get(ch_pid)
            if not _revalidate_proc_identity(child, expected_ct, stage="kill", errors=inspection_errors):
                continue
            try:
                child.kill()
                kill_targets.append(child)
            except psutil.AccessDenied as exc:
                inspection_errors.append(f"access_denied_kill_pid_{ch_pid}: {exc}")
            except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
                if _is_pid_reused_after_nsp(ch_pid, expected_ct, exc):
                    inspection_errors.append(f"pid_reuse_detected_during_kill_pid_{ch_pid}")
        if kill_targets:
            try:
                psutil.wait_procs(kill_targets, timeout=grace_sec)
            except Exception as exc:
                inspection_errors.append(f"wait_procs_post_kill_error: {exc}")

    reaped_rc: Optional[int] = None
    if proc is not None:
        reaped_rc = proc.poll()
        if reaped_rc is None:
            try:
                reaped_rc = proc.wait(timeout=0.5)
            except Exception:
                reaped_rc = proc.poll()

    lingering_desc: List[int] = []
    for child in descendants:
        ch_pid = int(child.pid)
        expected_ct = id_map.get(ch_pid)
        try:
            if child.is_running() and child.status() != psutil.STATUS_ZOMBIE:
                live_ct = float(child.create_time())
                if expected_ct is None or live_ct != float(expected_ct):
                    inspection_errors.append(f"pid_reuse_detected_verify_pid_{ch_pid}")
                else:
                    lingering_desc.append(ch_pid)
        except psutil.AccessDenied as exc:
            inspection_errors.append(f"access_denied_verify_pid_{ch_pid}: {exc}")
        except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
            if _is_pid_reused_after_nsp(ch_pid, expected_ct, exc):
                inspection_errors.append(f"pid_reuse_detected_verify_pid_{ch_pid}")

    # Final fresh system-wide discovery scan after termination and reaping
    final_found, final_errs = _collect_descendants_by_token(
        run_token,
        parent_pid=(int(proc.pid) if proc is not None else None),
        parent_create_time=parent_create_time,
        known_identities=id_map,
        min_create_time=min_create_time,
    )
    inspection_errors.extend(final_errs)
    final_scan_pids: List[int] = []
    late_attempted_pids: List[int] = []
    late_kill_targets: List[psutil.Process] = []
    late_kill_errs: List[str] = []

    for late_child in final_found:
        try:
            if late_child.is_running() and late_child.status() != psutil.STATUS_ZOMBIE:
                late_pid = int(late_child.pid)
                final_scan_pids.append(late_pid)
                if late_pid not in lingering_desc:
                    lingering_desc.append(late_pid)
                late_ct = _capture_proc_create_time(late_child)
                if late_ct is None:
                    msg = f"missing_late_descendant_create_time_pid_{late_pid}"
                    late_kill_errs.append(msg)
                    inspection_errors.append(msg)
                    continue
                if late_pid in id_map and id_map[late_pid] != late_ct:
                    msg = f"pid_reuse_detected_late_descendant_pid_{late_pid}"
                    late_kill_errs.append(msg)
                    inspection_errors.append(msg)
                    continue
                desc_map.setdefault(late_pid, late_child)
                id_map.setdefault(late_pid, late_ct)
                if not _revalidate_proc_identity(
                    late_child, id_map.get(late_pid), stage="late_kill", errors=inspection_errors
                ):
                    late_kill_errs.append(f"late_identity_revalidation_failed_pid_{late_pid}")
                    continue
                late_attempted_pids.append(late_pid)
                late_kill_targets.append(late_child)
                try:
                    late_child.kill()
                except psutil.AccessDenied as exc:
                    msg = f"access_denied_late_kill_pid_{late_pid}: {exc}"
                    late_kill_errs.append(msg)
                    inspection_errors.append(msg)
                except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
                    if _is_pid_reused_after_nsp(late_pid, id_map.get(late_pid), exc):
                        msg = f"pid_reuse_detected_during_late_kill_pid_{late_pid}"
                        late_kill_errs.append(msg)
                        inspection_errors.append(msg)
                except Exception as exc:
                    msg = f"late_kill_error_pid_{late_pid}: {exc}"
                    late_kill_errs.append(msg)
                    inspection_errors.append(msg)
        except psutil.AccessDenied as exc:
            msg = f"access_denied_final_scan_pid_{late_child.pid}: {exc}"
            late_kill_errs.append(msg)
            inspection_errors.append(msg)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            pass

    late_unterminated_pids: List[int] = []
    post_late_scan_completed = False
    post_late_surviving_pids: List[int] = []
    late_term_confirmed: Optional[bool] = None

    if late_kill_targets:
        try:
            _, still_alive = psutil.wait_procs(late_kill_targets, timeout=0.5)
        except Exception as exc:
            still_alive = late_kill_targets
            msg = f"late_wait_procs_error: {exc}"
            late_kill_errs.append(msg)
            inspection_errors.append(msg)
        for rem_child in still_alive:
            try:
                if rem_child.is_running() and rem_child.status() != psutil.STATUS_ZOMBIE:
                    rem_pid = int(rem_child.pid)
                    late_unterminated_pids.append(rem_pid)
                    inspection_errors.append(f"late_descendant_survived_kill_pid_{rem_pid}")
            except psutil.AccessDenied as exc:
                msg = f"access_denied_late_wait_pid_{rem_child.pid}: {exc}"
                late_kill_errs.append(msg)
                inspection_errors.append(msg)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                pass

        # Bounded second verification scan after late-process cleanup to prove zero survivors remain
        post_late_found, post_late_errs = _collect_descendants_by_token(
            run_token,
            parent_pid=(int(proc.pid) if proc is not None else None),
            parent_create_time=parent_create_time,
            known_identities=id_map,
            min_create_time=min_create_time,
        )
        post_late_scan_completed = True
        inspection_errors.extend(post_late_errs)
        for rem_child in post_late_found:
            try:
                if rem_child.is_running() and rem_child.status() != psutil.STATUS_ZOMBIE:
                    rem_pid = int(rem_child.pid)
                    post_late_surviving_pids.append(rem_pid)
                    inspection_errors.append(f"post_late_scan_survivor_pid_{rem_pid}")
            except psutil.AccessDenied as exc:
                msg = f"access_denied_post_late_scan_pid_{rem_child.pid}: {exc}"
                late_kill_errs.append(msg)
                inspection_errors.append(msg)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                pass

        late_term_confirmed = (
            len(late_attempted_pids) > 0
            and len(late_kill_errs) == 0
            and len(late_unterminated_pids) == 0
            and post_late_scan_completed
            and len(post_late_errs) == 0
            and len(post_late_surviving_pids) == 0
        )

    dedup_errors = list(dict.fromkeys(inspection_errors))
    known_verified = len(lingering_desc) == 0 and len(dedup_errors) == 0
    fresh_scan_verified = len(final_scan_pids) == 0 and len(final_errs) == 0
    return {
        "pid": int(proc.pid) if proc is not None else None,
        "returncode": reaped_rc,
        "child_terminated": (proc is None) or (reaped_rc is not None),
        "cleaned_descendant_pids": [int(c.pid) for c in descendants],
        "lingering_descendant_pids": lingering_desc,
        "final_scan_lingering_pids": final_scan_pids,
        "late_descendant_discovered": len(final_scan_pids) > 0,
        "late_termination_attempted_pids": late_attempted_pids,
        "late_termination_confirmed": late_term_confirmed,
        "post_late_verification_scan_completed": post_late_scan_completed,
        "post_late_surviving_pids": post_late_surviving_pids,
        "inspection_errors": dedup_errors,
        "known_process_verified": known_verified,
        "fresh_scan_verified": fresh_scan_verified,
        "descendant_cleanup_verified": (known_verified and fresh_scan_verified),
    }


_STOP_CHILD_BOOTSTRAP = """
import json, pathlib, pickle, sys

tmp_dir = pathlib.Path(sys.argv[1])
try:
    sys_paths = json.loads((tmp_dir / "sys_path.json").read_text(encoding="utf-8"))
    for p in reversed(sys_paths):
        if p and p not in sys.path:
            sys.path.insert(0, p)

    with open(tmp_dir / "stop_fn.pkl", "rb") as f:
        fn = pickle.load(f)

    fn()
except BaseException as exc:
    try:
        (tmp_dir / "stop_exc.pkl").write_bytes(pickle.dumps(exc))
    except Exception:
        (tmp_dir / "stop_exc.json").write_text(
            json.dumps({"type": type(exc).__name__, "message": str(exc)}),
            encoding="utf-8",
        )
    sys.exit(1)
"""


def _read_stop_child_exception(stop_tmpdir: Path, rc: int, err_text: str) -> BaseException:
    """Reconstructs a structured exception raised inside the managed teardown child process."""
    pkl_path = stop_tmpdir / "stop_exc.pkl"
    if pkl_path.exists():
        try:
            loaded = pickle.loads(pkl_path.read_bytes())
            if isinstance(loaded, BaseException):
                return loaded
        except Exception:
            pass
    json_path = stop_tmpdir / "stop_exc.json"
    if json_path.exists():
        try:
            info = json.loads(json_path.read_text(encoding="utf-8"))
            return RuntimeError(f"{info.get('type', 'StopError')}: {info.get('message', '')}")
        except Exception:
            pass
    summary = err_text.strip()[:400] if err_text.strip() else f"exit_code_{rc}"
    return StageDPreflightError(f"stop_process_failed_rc_{rc}:{summary}")


def _execute_stop_in_managed_process(
    *,
    instance_id: int,
    stop_cmd: Optional[Sequence[str]],
    stop_fn_payload: Optional[bytes],
    base_env: Optional[Mapping[str, str]],
    kill_switch_sentinel: Optional[Path],
    stop_timeout_sec: float,
    grace_sec: float,
) -> Dict[str, Any]:
    """
    Executes Stage D teardown (`stop_cmd` or serialized `stop_fn`) inside a separately
    managed OS child process with hard deadline enforcement and full process-tree cleanup.
    """
    stop_t0 = time.monotonic()
    stop_min_create_time = time.time() - 1.0
    stop_run_token = f"stage_d_stop_{instance_id}_{uuid.uuid4().hex}"
    stop_env = dict(os.environ if base_env is None else base_env)
    stop_env["AHJIN_INSTANCE_ID"] = str(instance_id)
    stop_env["AHJIN_STAGE_D_RUN_TOKEN"] = stop_run_token
    stop_env["AHJIN_STAGE_D_STOP_PHASE"] = "1"
    if kill_switch_sentinel is not None:
        stop_env["AHJIN_KILL_SWITCH_FILE"] = str(kill_switch_sentinel)

    stop_tmpdir = Path(tempfile.mkdtemp(prefix="ahjin_stage_d_stop_"))
    out_fh = None
    err_fh = None
    stop_proc: Optional[subprocess.Popen] = None
    known_stop_descendants: Dict[int, psutil.Process] = {}
    known_stop_identities: Dict[int, float] = {}
    stop_parent_create_time: Optional[float] = None
    stop_poll_errors: List[str] = []
    stop_term_info: Optional[Dict[str, Any]] = None
    stop_timed_out = False
    stop_error: Optional[BaseException] = None
    stop_rc: Optional[int] = None
    stop_pid: Optional[int] = None

    try:
        out_path = stop_tmpdir / "stdout.log"
        err_path = stop_tmpdir / "stderr.log"
        out_fh = open(out_path, "w+", encoding="utf-8", errors="replace")
        err_fh = open(err_path, "w+", encoding="utf-8", errors="replace")

        if stop_cmd is not None:
            effective_cmd = list(stop_cmd)
        else:
            if stop_fn_payload is None:
                raise StageDPreflightError("stop_fn_payload missing for managed teardown process")
            (stop_tmpdir / "sys_path.json").write_text(json.dumps(list(sys.path)), encoding="utf-8")
            (stop_tmpdir / "stop_fn.pkl").write_bytes(stop_fn_payload)
            effective_cmd = [sys.executable, "-c", _STOP_CHILD_BOOTSTRAP, str(stop_tmpdir)]

        cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        stop_proc = subprocess.Popen(
            effective_cmd,
            env=stop_env,
            stdin=subprocess.DEVNULL,
            stdout=out_fh,
            stderr=err_fh,
            creationflags=cflags,
        )
        stop_pid = int(stop_proc.pid)
        try:
            stop_parent_create_time = float(psutil.Process(stop_pid).create_time())
        except Exception as exc:
            stop_parent_create_time = None
            stop_poll_errors.append(f"root_create_time_unavailable_pid_{stop_pid}: {exc}")
        stop_deadline = stop_t0 + float(stop_timeout_sec)

        while True:
            try:
                for ch in psutil.Process(stop_proc.pid).children(recursive=True):
                    ch_pid = int(ch.pid)
                    if ch_pid not in known_stop_identities:
                        ch_ct = _capture_proc_create_time(ch)
                        if ch_ct is None:
                            stop_poll_errors.append(f"missing_stop_poll_child_create_time_pid_{ch_pid}")
                            continue
                        known_stop_identities[ch_pid] = ch_ct
                        known_stop_descendants[ch_pid] = ch
            except psutil.AccessDenied as exc:
                stop_poll_errors.append(f"access_denied_stop_poll_children_pid_{stop_proc.pid}: {exc}")
            except psutil.NoSuchProcess:
                pass

            rc = stop_proc.poll()
            if rc is not None:
                stop_rc = int(rc)
                stop_term_info = _terminate_process_tree(
                    stop_proc,
                    known_descendants=known_stop_descendants,
                    known_identities=known_stop_identities,
                    parent_create_time=stop_parent_create_time,
                    run_token=stop_run_token,
                    min_create_time=stop_min_create_time,
                    grace_sec=min(0.5, float(grace_sec)),
                )
                err_fh.flush()
                err_fh.seek(0)
                err_txt = err_fh.read(65536)
                if rc != 0:
                    stop_error = _read_stop_child_exception(stop_tmpdir, rc, err_txt)
                break

            rem = stop_deadline - time.monotonic()
            if rem <= 0.0:
                stop_timed_out = True
                stop_term_info = _terminate_process_tree(
                    stop_proc,
                    known_descendants=known_stop_descendants,
                    known_identities=known_stop_identities,
                    parent_create_time=stop_parent_create_time,
                    run_token=stop_run_token,
                    min_create_time=stop_min_create_time,
                    grace_sec=min(0.25, float(grace_sec)),
                )
                stop_rc = stop_term_info.get("returncode")
                stop_error = StageDTimeoutError(f"stop_fn_timeout_{stop_timeout_sec:.2f}s_exceeded")
                break

            time.sleep(min(0.02, max(0.002, rem)))
    finally:
        try:
            if stop_proc is not None and (stop_term_info is None or stop_proc.poll() is None):
                stop_term_info = _terminate_process_tree(
                    stop_proc,
                    known_descendants=known_stop_descendants,
                    known_identities=known_stop_identities,
                    parent_create_time=stop_parent_create_time,
                    run_token=stop_run_token,
                    min_create_time=stop_min_create_time,
                    grace_sec=min(0.25, float(grace_sec)),
                )
        finally:
            for fh in (out_fh, err_fh):
                if fh is not None:
                    try:
                        fh.close()
                    except Exception:
                        pass
            shutil.rmtree(stop_tmpdir, ignore_errors=True)

    stop_completed_monotonic = time.monotonic()
    stop_duration_sec = round(stop_completed_monotonic - stop_t0, 4)
    insp_errors = list(
        dict.fromkeys(stop_poll_errors + list((stop_term_info or {}).get("inspection_errors", [])))
    )
    lingering_desc = list((stop_term_info or {}).get("lingering_descendant_pids", []))
    final_scan_alive = list((stop_term_info or {}).get("final_scan_lingering_pids", []))
    child_term = bool((stop_term_info or {}).get("child_terminated", False))
    desc_verified = bool((stop_term_info or {}).get("descendant_cleanup_verified", False)) and (
        len(stop_poll_errors) == 0
    )

    if stop_error is None and (not desc_verified or not child_term):
        stop_error = StageDPreflightError(
            f"stop_descendant_cleanup_unverified:{insp_errors or lingering_desc or final_scan_alive}"
        )

    return {
        "stop_pid": stop_pid,
        "stop_returncode": stop_rc,
        "stop_timed_out": stop_timed_out,
        "stop_error": stop_error,
        "stop_duration_sec": stop_duration_sec,
        "stop_completed_monotonic": stop_completed_monotonic,
        "stop_process_terminated": child_term,
        "stop_descendant_cleanup_verified": desc_verified,
        "stop_cleaned_descendant_pids": list((stop_term_info or {}).get("cleaned_descendant_pids", [])),
        "stop_lingering_descendant_pids": lingering_desc,
        "stop_final_scan_lingering_pids": final_scan_alive,
        "stop_late_descendant_discovered": bool((stop_term_info or {}).get("late_descendant_discovered", False)),
        "stop_late_termination_attempted_pids": list(
            (stop_term_info or {}).get("late_termination_attempted_pids", [])
        ),
        "stop_late_termination_confirmed": (stop_term_info or {}).get("late_termination_confirmed"),
        "stop_post_late_verification_scan_completed": bool(
            (stop_term_info or {}).get("post_late_verification_scan_completed", False)
        ),
        "stop_post_late_surviving_pids": list((stop_term_info or {}).get("post_late_surviving_pids", [])),
        "stop_inspection_errors": insp_errors,
    }


@dataclass
class StageDBoundedExecutionPlan:
    """Explicit bounded Stage D execution contract & guardrail enforcer."""

    instance_id: int
    total_timeout_sec: float = DEFAULT_STAGE_D_TIMEOUT_BUDGET_SEC
    max_restarts: int = 2
    max_throttles: int = 1
    allowed_targets: frozenset = ALLOWED_STAGE_D_SERVICES
    restart_taxonomy: str = WINDOWS_NATIVE_RESTART_TAXONOMY["admin_reset_204"]
    prohibit_non_cooperative_blocking_inprocess: bool = True

    def validate(self) -> None:
        assert_isolated_instance_id(self.instance_id, min_instance_id=MIN_STAGE_D_INSTANCE_ID)
        if self.total_timeout_sec < MIN_STAGE_D_TIMEOUT_BUDGET_SEC:
            raise StageDPreflightError(
                f"Stage D timeout {self.total_timeout_sec}s < minimum {MIN_STAGE_D_TIMEOUT_BUDGET_SEC}s "
                "(must not shorten 15s warmup + 60s CleanWindow verification)"
            )
        if self.max_restarts > 2 or self.max_restarts < 0:
            raise StageDPreflightError(f"Stage D max_restarts={self.max_restarts} must be in [0, 2]")
        if self.max_throttles > 1 or self.max_throttles < 0:
            raise StageDPreflightError(f"Stage D max_throttles={self.max_throttles} must be in [0, 1]")
        if not self.allowed_targets.issubset(ALLOWED_STAGE_D_SERVICES):
            raise StageDPreflightError(f"Unauthorized targets in plan: {self.allowed_targets}")
        if not self.prohibit_non_cooperative_blocking_inprocess:
            raise StageDPreflightError(
                "Stage D authorization contract prohibits non-cooperative blocking operations in-process"
            )


class StageDExecutionGuard:
    """
    Enforces kill switch, mutation caps, mandatory non-ML gates under Windows domain shift,
    total timeout budget, and guaranteed `stop_stack()` + port cleanup teardown.
    """

    def __init__(
        self,
        *,
        plan: StageDBoundedExecutionPlan,
        kill_switch: StageDKillSwitch,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ):
        plan.validate()
        self.plan = plan
        self.kill_switch = kill_switch
        self._now = monotonic_fn
        self.started_at: float = float(self._now())
        self.restarts_executed: int = 0
        self.throttles_executed: int = 0
        self.halted: bool = False
        self.halt_reason: Optional[str] = None
        self.audit_log: List[Dict[str, Any]] = []
        self._lock = threading.RLock()
        self.abort_event = threading.Event()
        self._watchdog_timer: Optional[threading.Timer] = None
        self._active_deadline_at: Optional[float] = None
        self._deadline_exceeded: bool = False
        self._halted_by_check: bool = False

    def remaining_sec(self) -> float:
        """Returns remaining monotonic seconds inside Stage D plan budget and active wall deadline."""
        now_val = float(self._now())
        plan_rem = self.plan.total_timeout_sec - (now_val - self.started_at)
        if self._active_deadline_at is not None:
            plan_rem = min(plan_rem, self._active_deadline_at - now_val)
        return max(0.0, plan_rem)

    def assert_within_deadline(self, fsm: Optional[DualTrackFSM] = None, *, context: str = "") -> float:
        """Checks monotonic deadline and wall-deadline abort state; halts and raises StageDTimeoutError on expiry."""
        with self._lock:
            rem = self.remaining_sec()
            deadline_abort = self._deadline_exceeded or rem <= 0.0 or (self.abort_event.is_set() and not self._halted_by_check)
            if deadline_abort:
                default_reason = f"stage_d_deadline_exceeded:{context}" if context else "stage_d_deadline_exceeded"
                reason = (self.halt_reason if self._deadline_exceeded else None) or default_reason
                self._deadline_exceeded = True
                self.kill_switch.trigger(reason)
                self.halted = True
                self.halt_reason = reason
                self.abort_event.set()
                self.audit_log.append({"status": "TIMEOUT_HALTED", "reason": reason, "context": context})
                if fsm is not None and fsm.state not in (FSMState.ESCALATED_MANUAL, FSMState.CANCELLED):
                    fsm._transition(FSMState.ESCALATED_MANUAL, reason)
                raise StageDTimeoutError(reason)
            return rem

    def bounded_timeout(
        self,
        requested_sec: float,
        fsm: Optional[DualTrackFSM] = None,
        *,
        context: str = "bounded_op",
    ) -> float:
        """Clamps `requested_sec` strictly inside remaining monotonic Stage D budget."""
        if requested_sec <= 0.0:
            raise StageDPreflightError(f"Requested timeout must be > 0, got {requested_sec}")
        rem = self.assert_within_deadline(fsm, context=context)
        return max(0.001, min(float(requested_sec), rem))

    def wait_bounded(self, duration_sec: float, fsm: Optional[DualTrackFSM] = None, *, context: str = "wait") -> None:
        """Waits up to `min(duration_sec, remaining_sec())`, waking immediately if deadline/kill-switch fires."""
        rem = self.assert_within_deadline(fsm, context=context)
        step = min(float(duration_sec), rem)
        if step > 0.0:
            self.abort_event.wait(timeout=step)
        self.assert_within_deadline(fsm, context=context)

    def http_request_bounded(
        self,
        method: str,
        url: str,
        *,
        timeout_sec: float = 4.0,
        fsm: Optional[DualTrackFSM] = None,
        context: str = "http_request",
        **kwargs: Any,
    ) -> httpx.Response:
        """Executes an external HTTP request strictly bounded by `min(timeout_sec, remaining_sec())`."""
        op_timeout = self.bounded_timeout(timeout_sec, fsm=fsm, context=context)
        resp = httpx.request(method, url, timeout=httpx.Timeout(op_timeout), **kwargs)
        self.assert_within_deadline(fsm, context=f"{context}_post")
        return resp

    def run_subprocess_bounded(
        self,
        cmd: Sequence[str],
        *,
        timeout_sec: float = 10.0,
        env: Optional[Mapping[str, str]] = None,
        fsm: Optional[DualTrackFSM] = None,
        context: str = "subprocess",
    ) -> subprocess.CompletedProcess:
        """
        Runs an external subprocess with cooperative `abort_event` observation and hard kill on
        deadline/kill-switch expiry.
        """
        op_timeout = self.bounded_timeout(timeout_sec, fsm=fsm, context=context)
        proc = subprocess.Popen(
            list(cmd),
            env=dict(env) if env is not None else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        parent_ct = _capture_proc_create_time(psutil.Process(proc.pid)) if psutil.pid_exists(proc.pid) else None
        op_deadline = float(self._now()) + op_timeout
        try:
            while True:
                rc = proc.poll()
                if rc is not None:
                    out, err = proc.communicate(timeout=1.0)
                    self.assert_within_deadline(fsm, context=f"{context}_post")
                    return subprocess.CompletedProcess(list(cmd), rc, out, err)
                active, _ = self.kill_switch.is_active()
                rem_total = self.remaining_sec()
                rem_op = op_deadline - float(self._now())
                if self.abort_event.is_set() or active or rem_total <= 0.0 or rem_op <= 0.0:
                    _terminate_process_tree(proc, parent_create_time=parent_ct, grace_sec=1.0)
                    if rem_op <= 0.0 and not self.abort_event.is_set() and rem_total > 0.0:
                        raise StageDTimeoutError(f"subprocess_timeout_{op_timeout:.2f}s:{context}")
                    self.assert_within_deadline(fsm, context=f"{context}_aborted")
                self.abort_event.wait(timeout=min(0.05, max(0.005, min(rem_op, rem_total))))
        except BaseException:
            if proc.poll() is None:
                _terminate_process_tree(proc, parent_create_time=parent_ct, grace_sec=0.5)
            raise

    def run_verification_loop(
        self,
        step_fn: Callable[[int], bool],
        *,
        interval_sec: float = 2.0,
        max_duration_sec: float = 60.0,
        max_iterations: Optional[int] = None,
        fsm: Optional[DualTrackFSM] = None,
        context: str = "verification_loop",
    ) -> Dict[str, Any]:
        """
        Bounded verification loop observing `abort_event`, `kill_switch`, monotonic deadline,
        and explicit `max_duration_sec` / `max_iterations` ceilings on every iteration.
        """
        loop_start = float(self._now())
        iterations = 0
        while True:
            self.assert_within_deadline(fsm, context=context)
            elapsed_loop = float(self._now()) - loop_start
            if elapsed_loop >= max_duration_sec:
                raise StageDTimeoutError(f"verification_loop_max_duration_{max_duration_sec:.2f}s:{context}")
            if max_iterations is not None and iterations >= max_iterations:
                raise StageDTimeoutError(f"verification_loop_max_iterations_{max_iterations}:{context}")
            iterations += 1
            if step_fn(iterations):
                self.assert_within_deadline(fsm, context=f"{context}_complete")
                return {"completed": True, "iterations": iterations}
            rem_loop = max(0.0, max_duration_sec - (float(self._now()) - loop_start))
            self.wait_bounded(min(float(interval_sec), rem_loop), fsm=fsm, context=f"{context}_wait")

    def check_or_halt(
        self,
        fsm: DualTrackFSM,
        *,
        action: str,
        target_service: str,
        has_deterministic_gate: bool,
        has_valid_signature: bool,
    ) -> Tuple[bool, str]:
        """
        Fail-closed pre-dispatch gate enforcing:
          - Kill switch not active (and no prior halt)
          - Elapsed <= total_timeout_sec
          - Mandatory non-ML gates (Windows model P=1.0 never sufficient alone)
          - Target & mutation caps
        On failure, latches `halted=True` and transitions `fsm` to `ESCALATED_MANUAL`.
        """
        with self._lock:
            active, k_reason = self.kill_switch.is_active()
            if self.halted or active:
                reason = self.halt_reason or k_reason or "kill_switch_halted"
                self._halt_fsm(fsm, f"kill_switch_activated:{reason}", action=action, target=target_service)
                return (False, reason)

            elapsed = float(self._now()) - self.started_at
            if elapsed > self.plan.total_timeout_sec:
                reason = f"stage_d_timeout_exceeded_{elapsed:.1f}s_gt_{self.plan.total_timeout_sec:.1f}s"
                self._halt_fsm(fsm, reason, action=action, target=target_service)
                return (False, reason)

            if target_service not in self.plan.allowed_targets:
                reason = f"target_not_in_stage_d_allowlist:{target_service}"
                self._halt_fsm(fsm, reason, action=action, target=target_service)
                return (False, reason)

            if not has_deterministic_gate:
                reason = "missing_deterministic_heuristic_or_watchdog_gate"
                self._halt_fsm(fsm, reason, action=action, target=target_service)
                return (False, reason)

            if not has_valid_signature:
                reason = "missing_or_invalid_ed25519_authorization"
                self._halt_fsm(fsm, reason, action=action, target=target_service)
                return (False, reason)

            if action == "THROTTLE_ENDPOINT":
                if self.throttles_executed >= self.plan.max_throttles:
                    reason = f"stage_d_throttle_cap_exceeded:{self.throttles_executed}>={self.plan.max_throttles}"
                    self._halt_fsm(fsm, reason, action=action, target=target_service)
                    return (False, reason)
                self.throttles_executed += 1
            elif action == "RESTART_CONTAINER":
                if self.restarts_executed >= self.plan.max_restarts:
                    reason = f"stage_d_restart_cap_exceeded:{self.restarts_executed}>={self.plan.max_restarts}"
                    self._halt_fsm(fsm, reason, action=action, target=target_service)
                    return (False, reason)
                self.restarts_executed += 1
            else:
                reason = f"unsupported_stage_d_action:{action}"
                self._halt_fsm(fsm, reason, action=action, target=target_service)
                return (False, reason)

            self.audit_log.append(
                {
                    "status": "PERMITTED",
                    "action": action,
                    "target": target_service,
                    "taxonomy": self.plan.restart_taxonomy if action == "RESTART_CONTAINER" else "gateway_bulk_rate_limit",
                    "elapsed_sec": round(elapsed, 3),
                }
            )
            return (True, "ok")

    def _halt_fsm(self, fsm: DualTrackFSM, reason: str, *, action: str, target: str) -> None:
        with self._lock:
            self.halted = True
            self._halted_by_check = True
            self.halt_reason = reason
            self.abort_event.set()
            self.audit_log.append({"status": "HALTED", "reason": reason, "action": action, "target": target})
            if fsm.state not in (FSMState.ESCALATED_MANUAL, FSMState.CANCELLED):
                fsm._transition(FSMState.ESCALATED_MANUAL, reason, action=action, target_service=target)

    def _on_wall_deadline(self, fsm: Optional[DualTrackFSM], reason: str) -> None:
        with self._lock:
            self._deadline_exceeded = True
            if not self.halted:
                self.halted = True
                self.halt_reason = reason
                self.kill_switch.trigger(reason)
                self.abort_event.set()
                self.audit_log.append({"status": "WALL_DEADLINE_HALTED", "reason": reason})
                if fsm is not None and fsm.state not in (FSMState.ESCALATED_MANUAL, FSMState.CANCELLED):
                    fsm._transition(FSMState.ESCALATED_MANUAL, reason)
            else:
                self.halt_reason = reason
                self.kill_switch.trigger(reason)
                self.abort_event.set()

    def run_with_guaranteed_teardown(
        self,
        *,
        body_fn: Callable[[], Any],
        stop_fn: Callable[[], None],
        fsm: Optional[DualTrackFSM] = None,
        wall_deadline_sec: Optional[float] = None,
    ) -> Tuple[Optional[Any], Optional[BaseException], Dict[str, Any]]:
        """
        Executes a **cooperative** in-process guarded sequence with:
          1. Active background wall-deadline `threading.Timer` triggering kill-switch sentinel & FSM halt.
          2. Post-body monotonic deadline check AFTER `body_fn()` returns and BEFORE completion is recorded.
          3. Unconditional `finally: stop_fn()` + isolated/default port scan + proxy process scan.

        Contract restriction: Non-cooperative blocking operations are prohibited in `body_fn()`; all
        Stage D execution paths run via `run_with_guaranteed_teardown` MUST observe `abort_event`
        (`wait_bounded`, `run_verification_loop`, `run_subprocess_bounded`, `http_request_bounded`).
        For hard OS deadline termination regardless of cooperation, use `run_process_with_guaranteed_teardown()`.
        """
        deadline_sec = float(self.plan.total_timeout_sec if wall_deadline_sec is None else wall_deadline_sec)
        result = None
        raised: Optional[BaseException] = None
        cleanup_error: Optional[BaseException] = None
        run_started_at = float(self._now())
        plan_deadline_at = self.started_at + float(self.plan.total_timeout_sec)
        self._active_deadline_at = min(plan_deadline_at, run_started_at + deadline_sec)

        timer = threading.Timer(
            deadline_sec,
            self._on_wall_deadline,
            args=(fsm, f"stage_d_wall_deadline_{deadline_sec:.2f}s_exceeded"),
        )
        timer.daemon = True
        self._watchdog_timer = timer
        timer.start()
        try:
            raw_result = body_fn()
            # Final monotonic deadline check AFTER body_fn() returns and BEFORE completion is recorded:
            self.assert_within_deadline(fsm, context="post_body_completion")
            self.audit_log.append(
                {
                    "status": "COMPLETED_WITHIN_DEADLINE",
                    "elapsed_sec": round(float(self._now()) - self.started_at, 3),
                }
            )
            result = raw_result
        except BaseException as exc:
            raised = exc
        finally:
            timer.cancel()
            self._watchdog_timer = None
            self._active_deadline_at = None
            try:
                stop_fn()
            except BaseException as c_exc:
                cleanup_error = c_exc
            ports_info = isolated_port_map(self.plan.instance_id)
            lingering_iso = find_listening_ports(list(ports_info.values()))
            lingering_def = find_listening_ports(DEFAULT_S7_PORTS)
            lingering_proxies = count_running_proxy_processes(instance_id=self.plan.instance_id)
        halt_txt = self.halt_reason or ""
        teardown_report = {
            "execution_isolation": "inprocess_cooperative_only",
            "stop_called": True,
            "cleanup_error": repr(cleanup_error) if cleanup_error is not None else None,
            "cleanup_exception": cleanup_error,
            "completion_recorded": (raised is None),
            "wall_deadline_triggered": bool(
                self.abort_event.is_set() and ("deadline" in halt_txt or "timeout" in halt_txt)
            ),
            "lingering_isolated_ports": lingering_iso,
            "lingering_default_ports": lingering_def,
            "lingering_proxy_processes": lingering_proxies,
            "ports_clean": (len(lingering_iso) == 0 and len(lingering_def) == 0 and cleanup_error is None),
            "processes_clean": (len(lingering_proxies) == 0 and cleanup_error is None),
            "thread_termination_limitation": (
                "Arbitrary Python threads ignoring abort_event cannot be forcibly terminated; "
                "in-process cooperative contract prohibits non-cooperative blocking, and "
                "run_process_with_guaranteed_teardown() enforces hard OS process-tree termination."
            ),
        }
        return result, raised, teardown_report

    def run_process_with_guaranteed_teardown(
        self,
        *,
        cmd: Sequence[str],
        stop_fn: Optional[Callable[[], None]] = None,
        stop_cmd: Optional[Sequence[str]] = None,
        fsm: Optional[DualTrackFSM] = None,
        wall_deadline_sec: Optional[float] = None,
        env: Optional[Mapping[str, str]] = None,
        grace_sec: float = 1.0,
        stop_timeout_sec: float = 15.0,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[BaseException], Dict[str, Any]]:
        """
        Executes a Stage D execution body inside a separately managed OS child process with:
          1. Outer resource/startup boundary covering TemporaryFile creation and `Popen()`.
          2. Hard wall-deadline polling that stops waiting immediately at expiry and reaps the tree.
          3. Fresh post-reap system-wide descendant verification even when the child exits normally.
          4. Independently protected `finally` cleanup stages (process-tree termination, file-handle
             closure, separately managed `stop_cmd`/`stop_fn` process with hard tree termination,
             isolated/default port scans, and proxy-process scan).

        Bounded Teardown Contract:
          Stage D teardown (`stop_cmd` or a picklable `stop_fn`) MUST execute in a separately
          managed OS child process capped at `stop_timeout_sec` (default 15.0s) — never an
          uninterruptible Python daemon thread. On expiry or completion, `_terminate_process_tree()`
          terminates/reaps the stop process and all descendants BEFORE port and proxy scans begin.
        """
        if stop_timeout_sec <= 0.0:
            raise StageDPreflightError(f"stop_timeout_sec must be > 0, got {stop_timeout_sec}")
        if stop_fn is None and stop_cmd is None:
            raise StageDPreflightError("run_process_with_guaranteed_teardown requires stop_cmd or a picklable stop_fn")
        if stop_fn is not None and stop_cmd is not None:
            raise StageDPreflightError("Provide either stop_cmd or stop_fn, not both")

        stop_fn_payload: Optional[bytes] = None
        if stop_fn is not None:
            try:
                stop_fn_payload = pickle.dumps(stop_fn)
            except Exception as exc:
                raise StageDPreflightError(
                    f"stop_fn must be picklable for separate-process execution (or supply stop_cmd): {exc}"
                ) from exc

        deadline_sec = float(self.plan.total_timeout_sec if wall_deadline_sec is None else wall_deadline_sec)
        run_started_wall = time.time()
        min_create_time = run_started_wall - 1.0
        run_token = f"stage_d_{self.plan.instance_id}_{uuid.uuid4().hex}"
        child_env = dict(os.environ if env is None else env)
        child_env["AHJIN_INSTANCE_ID"] = str(self.plan.instance_id)
        child_env["AHJIN_STAGE_D_RUN_TOKEN"] = run_token
        if self.kill_switch.sentinel_path is not None:
            child_env["AHJIN_KILL_SWITCH_FILE"] = str(self.kill_switch.sentinel_path)

        cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        stdout_f = None
        stderr_f = None
        proc: Optional[subprocess.Popen] = None
        known_descendants: Dict[int, psutil.Process] = {}
        known_identities: Dict[int, float] = {}
        parent_create_time: Optional[float] = None
        poll_inspection_errors: List[str] = []

        result: Optional[Dict[str, Any]] = None
        raised: Optional[BaseException] = None
        cleanup_error: Optional[BaseException] = None
        term_info: Optional[Dict[str, Any]] = None
        hard_deadline_enforced = False
        startup_completed = False

        try:
            run_started_at = float(self._now())
            plan_deadline_at = self.started_at + float(self.plan.total_timeout_sec)
            self._active_deadline_at = min(plan_deadline_at, run_started_at + deadline_sec)

            stdout_f = tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace")
            stderr_f = tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace")
            proc = subprocess.Popen(
                list(cmd),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=stdout_f,
                stderr=stderr_f,
                creationflags=cflags,
            )
            startup_completed = True
            try:
                parent_create_time = float(psutil.Process(proc.pid).create_time())
            except Exception as exc:
                parent_create_time = None
                poll_inspection_errors.append(f"root_create_time_unavailable_pid_{proc.pid}: {exc}")

            while True:
                # Sample live descendants before normal exit so fast-exiting children are never missed
                try:
                    for ch in psutil.Process(proc.pid).children(recursive=True):
                        ch_pid = int(ch.pid)
                        if ch_pid not in known_identities:
                            ch_ct = _capture_proc_create_time(ch)
                            if ch_ct is None:
                                poll_inspection_errors.append(f"missing_poll_child_create_time_pid_{ch_pid}")
                                continue
                            known_identities[ch_pid] = ch_ct
                            known_descendants[ch_pid] = ch
                except psutil.AccessDenied as exc:
                    poll_inspection_errors.append(f"access_denied_poll_children_pid_{proc.pid}: {exc}")
                except psutil.NoSuchProcess:
                    pass

                rc = proc.poll()
                if rc is not None:
                    self.assert_within_deadline(fsm, context="post_process_completion")
                    stdout_f.seek(0)
                    stderr_f.seek(0)
                    out_txt = stdout_f.read(65536)
                    err_txt = stderr_f.read(65536)
                    # Unconditionally inspect & clean up any surviving descendants + fresh final scan
                    term_info = _terminate_process_tree(
                        proc,
                        known_descendants=known_descendants,
                        known_identities=known_identities,
                        parent_create_time=parent_create_time,
                        run_token=run_token,
                        min_create_time=min_create_time,
                        grace_sec=grace_sec,
                    )
                    if not term_info["descendant_cleanup_verified"] or poll_inspection_errors:
                        all_errs = list(dict.fromkeys(poll_inspection_errors + list(term_info["inspection_errors"])))
                        raise StageDPreflightError(
                            f"descendant_cleanup_unverified:{all_errs or term_info['lingering_descendant_pids']}"
                        )
                    self.audit_log.append(
                        {
                            "status": "PROCESS_COMPLETED_WITHIN_DEADLINE",
                            "pid": int(proc.pid),
                            "returncode": int(rc),
                            "cleaned_descendants": term_info["cleaned_descendant_pids"],
                            "elapsed_sec": round(float(self._now()) - self.started_at, 3),
                        }
                    )
                    result = {"pid": int(proc.pid), "returncode": int(rc), "stdout": out_txt, "stderr": err_txt}
                    break

                active_ks, ks_reason = self.kill_switch.is_active()
                rem = self.remaining_sec()
                if rem <= 0.0 or self.abort_event.is_set() or active_ks:
                    hard_deadline_enforced = True
                    reason = (
                        f"stage_d_process_wall_deadline_{deadline_sec:.2f}s_exceeded"
                        if rem <= 0.0
                        else (ks_reason or self.halt_reason or "stage_d_process_aborted")
                    )
                    self._on_wall_deadline(fsm, reason)
                    term_info = _terminate_process_tree(
                        proc,
                        known_descendants=known_descendants,
                        known_identities=known_identities,
                        parent_create_time=parent_create_time,
                        run_token=run_token,
                        min_create_time=min_create_time,
                        grace_sec=grace_sec,
                    )
                    raise (
                        StageDTimeoutError(reason)
                        if (rem <= 0.0 or "deadline" in reason or "timeout" in reason)
                        else StageDPreflightError(reason)
                    )

                self.abort_event.wait(timeout=min(0.025, max(0.005, rem)))
        except BaseException as exc:
            raised = exc
        finally:
            self._active_deadline_at = None
            teardown_errors: Dict[str, str] = {}
            teardown_exceptions: Dict[str, BaseException] = {}

            # Stage 1: Process-tree termination & fresh final scan (independently protected)
            process_tree_ok = False
            try:
                if term_info is None or (proc is not None and proc.poll() is None):
                    term_info = _terminate_process_tree(
                        proc,
                        known_descendants=known_descendants,
                        known_identities=known_identities,
                        parent_create_time=parent_create_time,
                        run_token=run_token,
                        min_create_time=min_create_time,
                        grace_sec=grace_sec,
                    )
                process_tree_ok = True
            except BaseException as pt_exc:
                teardown_errors["process_tree_termination"] = repr(pt_exc)
                teardown_exceptions["process_tree_termination"] = pt_exc

            # Stage 2: File-handle closure (independently protected)
            fh_errs: List[str] = []
            for label, fh in (("stdout", stdout_f), ("stderr", stderr_f)):
                if fh is not None:
                    try:
                        fh.close()
                    except BaseException as fh_exc:
                        fh_errs.append(f"{label}:{fh_exc!r}")
                        teardown_exceptions[f"file_handle_{label}"] = fh_exc
            if fh_errs:
                teardown_errors["file_handle_closure"] = "; ".join(fh_errs)

            # Stage 3: Managed separate-process teardown with hard tree kill BEFORE scans run
            stop_info: Dict[str, Any] = {}
            stop_stage_ok = False
            stop_completed_at = time.monotonic()
            try:
                stop_info = _execute_stop_in_managed_process(
                    instance_id=self.plan.instance_id,
                    stop_cmd=stop_cmd,
                    stop_fn_payload=stop_fn_payload,
                    base_env=env,
                    kill_switch_sentinel=self.kill_switch.sentinel_path,
                    stop_timeout_sec=float(stop_timeout_sec),
                    grace_sec=float(grace_sec),
                )
                stop_completed_at = float(stop_info["stop_completed_monotonic"])
                stop_stage_ok = True
                if stop_info.get("stop_error") is not None:
                    cleanup_error = stop_info["stop_error"]
                    teardown_errors["stop_fn"] = repr(cleanup_error)
                    teardown_exceptions["stop_fn"] = cleanup_error
            except BaseException as s_exc:
                stop_completed_at = time.monotonic()
                cleanup_error = s_exc
                teardown_errors["stop_fn"] = repr(s_exc)
                teardown_exceptions["stop_fn"] = s_exc

            # Strict ordering gate: cleanliness scans start ONLY after managed stop process finishes/is killed
            scans_started_at = time.monotonic()
            stop_before_scans_verified = (
                stop_stage_ok
                and bool(stop_info.get("stop_process_terminated", False))
                and bool(stop_info.get("stop_descendant_cleanup_verified", False))
                and stop_completed_at <= scans_started_at
            )

            # Stage 4a: Isolated port scan (independently protected)
            iso_scan_ok = False
            lingering_iso: List[int] = []
            try:
                ports_info = isolated_port_map(self.plan.instance_id)
                lingering_iso = find_listening_ports(list(ports_info.values()))
                iso_scan_ok = True
            except BaseException as iso_exc:
                teardown_errors["isolated_port_scan"] = repr(iso_exc)
                teardown_exceptions["isolated_port_scan"] = iso_exc

            # Stage 4b: Default S7 port scan (independently protected)
            def_scan_ok = False
            lingering_def: List[int] = []
            try:
                lingering_def = find_listening_ports(DEFAULT_S7_PORTS)
                def_scan_ok = True
            except BaseException as def_exc:
                teardown_errors["default_port_scan"] = repr(def_exc)
                teardown_exceptions["default_port_scan"] = def_exc

            # Stage 5: Proxy-process scan (independently protected)
            proxy_scan_ok = False
            lingering_proxies: List[Dict[str, Any]] = []
            try:
                lingering_proxies = count_running_proxy_processes(instance_id=self.plan.instance_id)
                proxy_scan_ok = True
            except BaseException as px_exc:
                teardown_errors["proxy_process_scan"] = repr(px_exc)
                teardown_exceptions["proxy_process_scan"] = px_exc

        halt_txt = self.halt_reason or ""
        desc_alive = list((term_info or {}).get("lingering_descendant_pids", []))
        final_scan_alive = list((term_info or {}).get("final_scan_lingering_pids", []))
        insp_errors = list(dict.fromkeys(poll_inspection_errors + list((term_info or {}).get("inspection_errors", []))))
        child_term = process_tree_ok and bool((term_info or {}).get("child_terminated", False))
        desc_verified = (
            process_tree_ok
            and bool((term_info or {}).get("descendant_cleanup_verified", False))
            and len(insp_errors) == 0
        )

        stop_term = stop_stage_ok and bool(stop_info.get("stop_process_terminated", False))
        stop_desc_verified = stop_stage_ok and bool(stop_info.get("stop_descendant_cleanup_verified", False))
        stop_desc_alive = list(stop_info.get("stop_lingering_descendant_pids", []))
        stop_final_alive = list(stop_info.get("stop_final_scan_lingering_pids", []))
        stop_insp_errors = list(stop_info.get("stop_inspection_errors", []))

        teardown_report = {
            "execution_isolation": "separate_process",
            "stop_execution_isolation": "separate_process",
            "startup_completed": startup_completed,
            "hard_deadline_enforced": hard_deadline_enforced,
            "stop_called": True,
            "stop_pid": stop_info.get("stop_pid"),
            "stop_returncode": stop_info.get("stop_returncode"),
            "stop_timeout_sec": float(stop_timeout_sec),
            "stop_duration_sec": stop_info.get("stop_duration_sec"),
            "stop_timed_out": bool(stop_info.get("stop_timed_out", False)),
            "stop_process_terminated": stop_term,
            "stop_descendant_cleanup_verified": stop_desc_verified,
            "stop_cleaned_descendant_pids": list(stop_info.get("stop_cleaned_descendant_pids", [])),
            "stop_lingering_descendant_pids": stop_desc_alive,
            "stop_final_scan_lingering_pids": stop_final_alive,
            "stop_inspection_errors": stop_insp_errors,
            "stop_before_scans_verified": stop_before_scans_verified,
            "stop_late_descendant_discovered": bool(stop_info.get("stop_late_descendant_discovered", False)),
            "stop_late_termination_attempted_pids": list(
                stop_info.get("stop_late_termination_attempted_pids", [])
            ),
            "stop_late_termination_confirmed": stop_info.get("stop_late_termination_confirmed"),
            "stop_post_late_verification_scan_completed": bool(
                stop_info.get("stop_post_late_verification_scan_completed", False)
            ),
            "stop_post_late_surviving_pids": list(stop_info.get("stop_post_late_surviving_pids", [])),
            "stop_exception_type": (type(cleanup_error).__name__ if cleanup_error is not None else None),
            "cleanup_error": repr(cleanup_error) if cleanup_error is not None else None,
            "cleanup_exception": cleanup_error,
            "teardown_errors": teardown_errors,
            "teardown_exceptions": teardown_exceptions,
            "completion_recorded": (raised is None),
            "wall_deadline_triggered": bool(
                self.abort_event.is_set() and ("deadline" in halt_txt or "timeout" in halt_txt)
            ),
            "child_pid": (term_info or {}).get("pid"),
            "child_returncode": (term_info or {}).get("returncode"),
            "child_terminated": child_term,
            "cleaned_descendant_pids": list((term_info or {}).get("cleaned_descendant_pids", [])),
            "lingering_descendant_pids": desc_alive,
            "final_scan_lingering_pids": final_scan_alive,
            "late_descendant_discovered": bool((term_info or {}).get("late_descendant_discovered", False)),
            "late_termination_attempted_pids": list((term_info or {}).get("late_termination_attempted_pids", [])),
            "late_termination_confirmed": (term_info or {}).get("late_termination_confirmed"),
            "post_late_verification_scan_completed": bool(
                (term_info or {}).get("post_late_verification_scan_completed", False)
            ),
            "post_late_surviving_pids": list((term_info or {}).get("post_late_surviving_pids", [])),
            "process_inspection_errors": insp_errors,
            "descendant_cleanup_verified": desc_verified,
            "isolated_port_scan_ok": iso_scan_ok,
            "default_port_scan_ok": def_scan_ok,
            "proxy_scan_ok": proxy_scan_ok,
            "lingering_isolated_ports": lingering_iso,
            "lingering_default_ports": lingering_def,
            "lingering_proxy_processes": lingering_proxies,
            "ports_clean": (
                iso_scan_ok
                and def_scan_ok
                and len(lingering_iso) == 0
                and len(lingering_def) == 0
                and stop_before_scans_verified
                and cleanup_error is None
                and "stop_fn" not in teardown_errors
            ),
            "processes_clean": (
                process_tree_ok
                and proxy_scan_ok
                and child_term
                and desc_verified
                and len(desc_alive) == 0
                and len(final_scan_alive) == 0
                and len(insp_errors) == 0
                and len(lingering_proxies) == 0
                and stop_before_scans_verified
                and stop_term
                and stop_desc_verified
                and len(stop_desc_alive) == 0
                and len(stop_final_alive) == 0
                and len(stop_insp_errors) == 0
                and cleanup_error is None
                and "stop_fn" not in teardown_errors
            ),
        }
        return result, raised, teardown_report
