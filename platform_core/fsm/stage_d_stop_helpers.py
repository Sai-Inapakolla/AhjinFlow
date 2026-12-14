"""Lightweight Stage D stop helpers (fast separate-process startup)."""

from __future__ import annotations

import hmac
import json
import math
import os
import socket
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import psutil

_REAL_PSUTIL_PROCESS = psutil.Process
REPO_ROOT = Path(__file__).resolve().parents[2].resolve()
DEFAULT_S7_PORTS = (8080, 8081, 8082, 8083, 9000)

CANONICAL_STAGE_D_PORT_OFFSETS: Dict[str, int] = {
    "gateway": 8080,
    "order-service": 8081,
    "payment-service": 8082,
    "inventory-service": 8083,
    "docker-proxy": 9000,
}

CANONICAL_STAGE_D_SCRIPTS: Dict[str, Path] = {
    "inventory-service": (REPO_ROOT / "services" / "inventory" / "main.py").resolve(),
    "payment-service": (REPO_ROOT / "services" / "payment" / "main.py").resolve(),
    "order-service": (REPO_ROOT / "services" / "order" / "main.py").resolve(),
    "gateway": (REPO_ROOT / "services" / "gateway" / "main.py").resolve(),
    "docker-proxy": (REPO_ROOT / "platform_core" / "proxy" / "main.py").resolve(),
}

_PYTHON_BOOL_FLAGS = frozenset({"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-s", "-u", "-v", "-vv", "-q"})
_PROTECTED_SYSTEM_NAMES = frozenset({"system", "system idle process", "registry", "memcompression"})
_PROTECTED_SYSTEM_PATH_MARKERS = (
    "/windows/system32/",
    "/windows/syswow64/",
    "/windows/",
    "/program files/",
    "/program files (x86)/",
    "/programdata/microsoft/",
    "/programdata/lenovo/",
    "/system/library/",
    "/usr/sbin/",
    "/sbin/",
)


def noop_stage_d_stop() -> None:
    """Picklable top-level no-op teardown callable for unit/body-only tests."""
    return None


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_python_executable(exe_tok: str) -> bool:
    name = Path(str(exe_tok)).name.lower()
    return name.startswith("python") or name in ("py", "py.exe")


def _cmdline_matches_canonical_script(cmdline: Optional[Sequence[str]], expected_script: Path) -> bool:
    """
    Returns True strictly when `cmdline` is a direct Python invocation of the exact
    canonical repository script path `expected_script` (never `-c`, `-m`, another repo,
    or a trailing non-script argument).
    """
    if not cmdline or len(cmdline) < 2:
        return False
    if not _is_python_executable(str(cmdline[0])):
        return False

    expected_norm = os.path.normcase(str(expected_script.resolve()))
    idx = 1
    while idx < len(cmdline):
        tok = str(cmdline[idx]).strip()
        if not tok:
            return False
        if tok.startswith("-"):
            if tok == "-c" or tok.startswith("-c") or tok == "-m" or tok.startswith("-m"):
                return False
            if tok not in _PYTHON_BOOL_FLAGS:
                return False
            idx += 1
            continue
        script_path = Path(tok)
        if not script_path.is_absolute():
            return False
        try:
            resolved_norm = os.path.normcase(str(script_path.resolve()))
        except Exception:
            return False
        return resolved_norm == expected_norm
    return False


def _environ_matches_instance(env: Mapping[str, str], instance_id: int) -> bool:
    """Returns True strictly when `AHJIN_INSTANCE_ID` matches isolated `instance_id >= 5`."""
    raw_id = str(env.get("AHJIN_INSTANCE_ID", "")).strip()
    if not raw_id:
        return False
    try:
        parsed_id = int(raw_id)
    except ValueError:
        return False
    if parsed_id != int(instance_id) or parsed_id < 5:
        return False
    req_iso = env.get("AHJIN_REQUIRE_ISOLATED_INSTANCE")
    if req_iso is not None and str(req_iso).strip().lower() in ("0", "false", "no"):
        return False
    return True


def _environ_matches_run_token(env: Mapping[str, str], expected_run_token: str) -> bool:
    """Returns True strictly when live env carries the current execution's exact run token."""
    exec_tok = str(env.get("AHJIN_STAGE_D_EXECUTION_TOKEN", "")).strip()
    run_tok = str(env.get("AHJIN_STAGE_D_RUN_TOKEN", "")).strip()
    if exec_tok:
        return hmac.compare_digest(exec_tok, expected_run_token)
    if run_tok:
        return hmac.compare_digest(run_tok, expected_run_token)
    return False


def _is_instance_proxy_process(proc: psutil.Process, instance_id: int) -> bool:
    """Returns True strictly when `proc` is canonical `platform_core/proxy/main.py` scoped to `instance_id`."""
    try:
        cmdline = proc.cmdline()
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return False
    if not _cmdline_matches_canonical_script(cmdline, CANONICAL_STAGE_D_SCRIPTS["docker-proxy"]):
        return False
    try:
        env = proc.environ()
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied):
        return False
    return _environ_matches_instance(env, instance_id)


def _probe_open_ports(ports: Sequence[int], timeout_sec: float = 0.15) -> List[int]:
    open_ports: List[int] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout_sec)
            if s.connect_ex(("127.0.0.1", int(port))) == 0:
                open_ports.append(int(port))
    return open_ports


def _fresh_create_time(pid: int, proc_obj: Any) -> float:
    """Reads live process create_time, bypassing psutil.Process's internal cache when possible."""
    if isinstance(proc_obj, _REAL_PSUTIL_PROCESS):
        return float(psutil.Process(pid).create_time())
    return float(proc_obj.create_time())


def _capture_finite_create_time(proc_obj: Any) -> Optional[float]:
    info = getattr(proc_obj, "info", None)
    ct_val: Any = None
    if isinstance(info, dict) and info.get("create_time") is not None:
        ct_val = info.get("create_time")
    else:
        ct_val = proc_obj.create_time()
    if ct_val is None or isinstance(ct_val, bool):
        return None
    ct_float = float(ct_val)
    if not math.isfinite(ct_float) or ct_float <= 0.0:
        return None
    return ct_float


def _revalidate_before_signal(
    pid: int,
    proc_obj: Any,
    expected_ct: float,
    *,
    label: str,
    stage: str,
    pid_reuse_skipped_pids: List[int],
    already_exited_pids: List[int],
    errors: List[str],
) -> bool:
    """Revalidates exact `(pid, create_time)` identity immediately before issuing a termination signal."""
    try:
        live_ct = _fresh_create_time(pid, proc_obj)
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_recheck_{stage}_{label}_pid_{pid}:{exc}")
        return False
    except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
        if "reused" in str(exc).lower():
            if pid not in pid_reuse_skipped_pids:
                pid_reuse_skipped_pids.append(pid)
            errors.append(f"pid_reuse_skipped_{stage}_{label}_pid_{pid}")
        elif pid not in already_exited_pids:
            already_exited_pids.append(pid)
        return False
    if not math.isfinite(live_ct) or live_ct != float(expected_ct):
        if pid not in pid_reuse_skipped_pids:
            pid_reuse_skipped_pids.append(pid)
        errors.append(f"pid_reuse_skipped_{stage}_{label}_pid_{pid}")
        return False
    return True


def _terminate_verified_process(
    pid: int,
    proc_obj: Any,
    expected_ct: float,
    *,
    label: str,
    wait_grace: float,
    stopped_pids: List[int],
    already_exited_pids: List[int],
    pid_reuse_skipped_pids: List[int],
    errors: List[str],
) -> bool:
    """Terminates `proc_obj` only after pre-terminate and pre-kill `(pid, create_time)` verification."""
    if not _revalidate_before_signal(
        pid,
        proc_obj,
        expected_ct,
        label=label,
        stage="terminate",
        pid_reuse_skipped_pids=pid_reuse_skipped_pids,
        already_exited_pids=already_exited_pids,
        errors=errors,
    ):
        return False

    try:
        proc_obj.terminate()
    except (psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
        if "reused" in str(exc).lower():
            if pid not in pid_reuse_skipped_pids:
                pid_reuse_skipped_pids.append(pid)
            errors.append(f"pid_reuse_skipped_terminate_{label}_pid_{pid}")
        elif pid not in already_exited_pids:
            already_exited_pids.append(pid)
        return False
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_terminate_{label}_pid_{pid}:{exc}")
        return False

    try:
        proc_obj.wait(timeout=wait_grace)
    except psutil.TimeoutExpired:
        if not _revalidate_before_signal(
            pid,
            proc_obj,
            expected_ct,
            label=label,
            stage="kill",
            pid_reuse_skipped_pids=pid_reuse_skipped_pids,
            already_exited_pids=already_exited_pids,
            errors=errors,
        ):
            return False
        try:
            proc_obj.kill()
            proc_obj.wait(timeout=1.0)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            pass
        except psutil.TimeoutExpired:
            errors.append(f"kill_timeout_{label}_pid_{pid}")
            return False
        except psutil.AccessDenied as exc:
            errors.append(f"access_denied_kill_{label}_pid_{pid}:{exc}")
            return False

    if pid not in stopped_pids:
        stopped_pids.append(pid)
    return True


def _is_potentially_relevant_denied_process(
    proc_obj: Any,
    pid: int,
    *,
    current_user: Optional[str],
    boot_time: Optional[float],
) -> bool:
    """
    Fail-closed relevance classification when `cmdline()` raises `AccessDenied`.
    Returns True (potentially relevant) by default unless positively proven to be an
    unrelated protected OS/system process.
    """
    try:
        info = getattr(proc_obj, "info", None)
        raw_name = info.get("name") if isinstance(info, dict) and "name" in info else proc_obj.name()
        if not isinstance(raw_name, str):
            return True
        name_lower = raw_name.strip().lower()
    except psutil.AccessDenied:
        return True
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False

    # Any Python / Uvicorn / py launcher executable is always potentially relevant.
    if "python" in name_lower or "uvicorn" in name_lower or name_lower in ("py", "py.exe"):
        return True

    # Windows kernel `Secure System` (PID 140) and built-in kernel pseudo-processes.
    if name_lower in _PROTECTED_SYSTEM_NAMES:
        try:
            if int(proc_obj.ppid()) in (0, 4):
                return False
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return False
        except Exception:
            return True

    if not name_lower:
        try:
            ppid = int(proc_obj.ppid())
            ct = _capture_finite_create_time(proc_obj)
            if ppid == 4 and boot_time is not None and ct is not None and abs(ct - boot_time) <= 120.0:
                return False
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return False
        except Exception:
            return True
        return True

    # Check ownership: fail closed unless positively proven to belong to another OS user or protected system exe.
    try:
        proc_user = proc_obj.username()
        if current_user is not None and isinstance(proc_user, str) and proc_user and proc_user != current_user:
            return False
        return True
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except psutil.AccessDenied:
        # Username unreadable: exclude only positively identified protected system binaries outside user/repo paths.
        try:
            raw_exe = proc_obj.exe()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return False
        except Exception:
            return True
        if not isinstance(raw_exe, str) or not raw_exe.strip():
            return True
        exe_norm = raw_exe.replace("\\", "/").lower()
        repo_norm = str(REPO_ROOT).replace("\\", "/").lower()
        if repo_norm in exe_norm or "python" in exe_norm or "uvicorn" in exe_norm:
            return True
        if any(marker in exe_norm for marker in _PROTECTED_SYSTEM_PATH_MARKERS):
            return False
        return True


def _inspect_secondary_proxy_candidate(
    proc_obj: Any,
    instance_id: int,
    expected_run_token: str,
    *,
    current_user: Optional[str],
    boot_time: Optional[float],
    pid_reuse_skipped_pids: List[int],
    unowned_contamination_pids: List[int],
    errors: List[str],
) -> Optional[Tuple[int, float, Any]]:
    """
    Inspects one OS process for secondary proxy cleanup.
    Fails closed on `AccessDenied` for potentially relevant processes, reports unowned
    instance-matching processes as contamination without terminating them, and retains
    verified `create_time` for current-run proxies.
    """
    try:
        info = getattr(proc_obj, "info", None)
        raw_pid = info.get("pid") if isinstance(info, dict) and info.get("pid") is not None else proc_obj.pid
        if not _is_strict_int(raw_pid):
            errors.append(f"invalid_non_int_proxy_sweep_pid:{raw_pid!r}")
            return None
        pid = raw_pid
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_proxy_sweep_pid:{exc}")
        return None

    if pid <= 0 or pid == os.getpid():
        return None

    try:
        cmdline = proc_obj.cmdline()
    except psutil.AccessDenied as exc:
        if _is_potentially_relevant_denied_process(
            proc_obj,
            pid,
            current_user=current_user,
            boot_time=boot_time,
        ):
            errors.append(f"access_denied_proxy_sweep_cmdline_pid_{pid}:{exc}")
        return None
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None

    if not _cmdline_matches_canonical_script(cmdline, CANONICAL_STAGE_D_SCRIPTS["docker-proxy"]):
        return None

    try:
        env = proc_obj.environ()
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_proxy_sweep_environ_pid_{pid}:{exc}")
        return None
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None

    if not _environ_matches_instance(env, instance_id):
        return None

    if not _environ_matches_run_token(env, expected_run_token):
        if pid not in unowned_contamination_pids:
            unowned_contamination_pids.append(pid)
        errors.append(f"unowned_proxy_contamination_instance_{instance_id}_pid_{pid}")
        return None

    try:
        expected_ct = _capture_finite_create_time(proc_obj)
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_proxy_sweep_create_time_pid_{pid}:{exc}")
        return None
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None

    if expected_ct is None:
        errors.append(f"invalid_create_time_proxy_sweep_pid_{pid}")
        return None

    try:
        live_ct = _fresh_create_time(pid, proc_obj)
    except psutil.AccessDenied as exc:
        errors.append(f"access_denied_proxy_sweep_create_time_pid_{pid}:{exc}")
        return None
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None

    if not math.isfinite(live_ct) or live_ct != expected_ct:
        if pid not in pid_reuse_skipped_pids:
            pid_reuse_skipped_pids.append(pid)
        errors.append(f"pid_reuse_skipped_proxy_sweep_pid_{pid}")
        return None

    return (pid, expected_ct, proc_obj)


def stop_stage_d_isolated_instance(
    instance_id: int,
    state_file: str,
    stop_receipt_file: Optional[str] = None,
    timeout_sec: float = 8.0,
    expected_run_token: Optional[str] = None,
) -> None:
    """
    Picklable instance-scoped teardown callback executed inside Stage D's managed stop process.
    Strictly scoped to `instance_id >= 5` and owned exclusively by `expected_run_token`:
      - Enforces strict integer `pid` & canonical `port`, finite `create_time`, exact canonical
        repository script invocation, matching isolated `AHJIN_INSTANCE_ID`, and current-run token.
      - Reports matching-instance/script processes lacking current-run token as contamination without terminating them.
      - Revalidates `(pid, create_time)` immediately before `terminate()` and `kill()`.
      - Fails closed if current-user lookup fails/is empty or if `AccessDenied` occurs on potentially
        relevant processes during secondary proxy discovery.
      - Rejects open isolated OR default S7 ports and writes an auditable stop receipt JSON.
    """
    if not _is_strict_int(instance_id) or instance_id < 5 or instance_id > 91:
        raise ValueError(f"Refusing non-isolated Stage D teardown instance_id={instance_id!r} (require [5, 91])")
    if isinstance(timeout_sec, bool) or not math.isfinite(float(timeout_sec)) or float(timeout_sec) <= 0.0:
        raise ValueError(f"Invalid stop timeout_sec={timeout_sec!r}")
    if not isinstance(expected_run_token, str) or not expected_run_token.strip():
        raise ValueError("Refusing Stage D teardown without an independent expected_run_token")
    run_token = expected_run_token.strip()

    offset = 10 * int(instance_id)
    expected_canonical_ports = {svc: base + offset for svc, base in CANONICAL_STAGE_D_PORT_OFFSETS.items()}
    expected_iso_ports = set(expected_canonical_ports.values())
    default_port_set = set(DEFAULT_S7_PORTS)

    stopped_pids: List[int] = []
    already_exited_pids: List[int] = []
    pid_reuse_skipped_pids: List[int] = []
    unowned_contamination_pids: List[int] = []
    verified_identities: List[Dict[str, Any]] = []
    errors: List[str] = []

    current_user: Optional[str] = None
    try:
        resolved_user = psutil.Process(os.getpid()).username()
        if isinstance(resolved_user, str) and resolved_user.strip():
            current_user = resolved_user.strip()
        else:
            errors.append("current_user_lookup_empty")
    except Exception as exc:
        errors.append(f"current_user_lookup_failed:{exc}")

    try:
        boot_time: Optional[float] = float(psutil.boot_time())
    except Exception:
        boot_time = None

    state_path = Path(state_file)
    state_file_present = state_path.exists()
    recorded_entries: List[Dict[str, Any]] = []
    if state_file_present:
        try:
            payload = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                errors.append("state_file_malformed_root")
            else:
                state_inst = payload.get("instance_id")
                state_tok = payload.get("run_token")
                if not _is_strict_int(state_inst) or state_inst != instance_id:
                    errors.append(f"state_file_instance_mismatch:{state_inst}!={instance_id}")
                elif state_tok is not None and (not isinstance(state_tok, str) or not hmac.compare_digest(state_tok, run_token)):
                    errors.append("state_file_run_token_mismatch")
                else:
                    raw_procs = payload.get("processes")
                    if not isinstance(raw_procs, list):
                        errors.append("state_file_processes_not_list")
                    else:
                        for idx, item in enumerate(raw_procs):
                            if not isinstance(item, dict):
                                errors.append(f"state_file_malformed_entry_{idx}")
                            else:
                                recorded_entries.append(item)
        except Exception as exc:
            errors.append(f"state_file_read_error:{exc}")

    wait_grace = max(0.5, min(2.0, float(timeout_sec) / 4.0))
    for entry in recorded_entries:
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or raw_name not in CANONICAL_STAGE_D_PORT_OFFSETS:
            errors.append(f"invalid_service_name_{raw_name!r}")
            continue
        name = raw_name

        # Mandatory strict integer port + strict canonical service-name-to-port mapping
        port_raw = entry.get("port")
        if port_raw is None:
            errors.append(f"missing_port_for_{name}")
            continue
        if not _is_strict_int(port_raw):
            errors.append(f"invalid_non_int_port_{port_raw!r}_for_{name}")
            continue
        p_int = port_raw
        expected_port = expected_canonical_ports[name]
        if p_int in default_port_set or p_int not in expected_iso_ports or p_int != expected_port:
            errors.append(f"non_canonical_port_{p_int}_for_{name}_expected_{expected_port}")
            continue

        # Strict positive integer PID
        pid_raw = entry.get("pid")
        if pid_raw is None:
            errors.append(f"missing_pid_for_{name}")
            continue
        if not _is_strict_int(pid_raw):
            errors.append(f"invalid_non_int_pid_{pid_raw!r}_for_{name}")
            continue
        pid = pid_raw
        if pid <= 0 or pid == os.getpid():
            errors.append(f"invalid_pid_{pid}_for_{name}")
            continue

        # Valid finite create_time
        expected_ct_raw = entry.get("create_time")
        if expected_ct_raw is None or isinstance(expected_ct_raw, bool):
            errors.append(f"missing_expected_create_time_for_{name}_pid_{pid}")
            continue
        try:
            expected_ct = float(expected_ct_raw)
        except (TypeError, ValueError):
            errors.append(f"invalid_expected_create_time_{expected_ct_raw!r}_for_{name}_pid_{pid}")
            continue
        if not math.isfinite(expected_ct) or expected_ct <= 0.0:
            errors.append(f"non_finite_create_time_{expected_ct_raw!r}_for_{name}_pid_{pid}")
            continue

        # Live process identity + current-run ownership verification before authorizing termination
        expected_script = CANONICAL_STAGE_D_SCRIPTS[name]
        try:
            proc = psutil.Process(pid)
            live_ct = _fresh_create_time(pid, proc)
            if not math.isfinite(live_ct) or live_ct != expected_ct:
                if pid not in pid_reuse_skipped_pids:
                    pid_reuse_skipped_pids.append(pid)
                errors.append(f"pid_reuse_skipped_{name}_pid_{pid}")
                continue
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                if pid not in already_exited_pids:
                    already_exited_pids.append(pid)
                continue

            cmdline = proc.cmdline()
            if not _cmdline_matches_canonical_script(cmdline, expected_script):
                errors.append(f"script_identity_mismatch_{name}_pid_{pid}")
                continue

            env = proc.environ()
            if not _environ_matches_instance(env, instance_id):
                errors.append(f"instance_identity_mismatch_{name}_pid_{pid}")
                continue

            if not _environ_matches_run_token(env, run_token):
                if pid not in unowned_contamination_pids:
                    unowned_contamination_pids.append(pid)
                errors.append(f"unowned_contamination_{name}_pid_{pid}")
                continue
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            if pid not in already_exited_pids:
                already_exited_pids.append(pid)
            continue
        except psutil.AccessDenied as exc:
            errors.append(f"access_denied_{name}_pid_{pid}:{exc}")
            continue

        terminated = _terminate_verified_process(
            pid,
            proc,
            expected_ct,
            label=name,
            wait_grace=wait_grace,
            stopped_pids=stopped_pids,
            already_exited_pids=already_exited_pids,
            pid_reuse_skipped_pids=pid_reuse_skipped_pids,
            errors=errors,
        )
        if terminated:
            verified_identities.append(
                {
                    "name": name,
                    "pid": pid,
                    "port": p_int,
                    "create_time": expected_ct,
                    "script": str(expected_script),
                    "instance_id": instance_id,
                    "run_token": run_token,
                    "source": "manifest",
                }
            )

    # Secondary sweep: inspect live OS processes for instance proxies owned by this run (or report contamination)
    proxy_candidates: List[Tuple[int, float, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "cmdline", "create_time"]):
        cand = _inspect_secondary_proxy_candidate(
            proc,
            instance_id,
            run_token,
            current_user=current_user,
            boot_time=boot_time,
            pid_reuse_skipped_pids=pid_reuse_skipped_pids,
            unowned_contamination_pids=unowned_contamination_pids,
            errors=errors,
        )
        if cand is not None:
            proxy_candidates.append(cand)

    for pid, expected_ct, proc in proxy_candidates:
        terminated = _terminate_verified_process(
            pid,
            proc,
            expected_ct,
            label="proxy_sweep",
            wait_grace=wait_grace,
            stopped_pids=stopped_pids,
            already_exited_pids=already_exited_pids,
            pid_reuse_skipped_pids=pid_reuse_skipped_pids,
            errors=errors,
        )
        if terminated:
            verified_identities.append(
                {
                    "name": "docker-proxy",
                    "pid": pid,
                    "port": expected_canonical_ports["docker-proxy"],
                    "create_time": expected_ct,
                    "script": str(CANONICAL_STAGE_D_SCRIPTS["docker-proxy"]),
                    "instance_id": instance_id,
                    "run_token": run_token,
                    "source": "secondary_proxy_sweep",
                }
            )

    # Brief settle window for OS socket release, then verify isolated AND default S7 ports are closed
    deadline = time.monotonic() + min(1.5, float(timeout_sec) / 4.0)
    iso_open = _probe_open_ports(sorted(expected_iso_ports))
    while iso_open and time.monotonic() < deadline:
        time.sleep(0.1)
        iso_open = _probe_open_ports(sorted(expected_iso_ports))

    default_open = _probe_open_ports(DEFAULT_S7_PORTS)
    if iso_open:
        errors.append(f"isolated_ports_still_open:{iso_open}")
    if default_open:
        errors.append(f"default_s7_ports_open:{default_open}")

    receipt = {
        "instance_id": instance_id,
        "expected_run_token": run_token,
        "state_file_present": state_file_present,
        "tracked_entries_checked": len(recorded_entries),
        "isolated_ports_checked": sorted(expected_iso_ports),
        "default_ports_checked": list(DEFAULT_S7_PORTS),
        "stopped_pids": stopped_pids,
        "already_exited_pids": already_exited_pids,
        "pid_reuse_skipped_pids": pid_reuse_skipped_pids,
        "unowned_contamination_pids": unowned_contamination_pids,
        "verified_identities": verified_identities,
        "isolated_open_ports_after": iso_open,
        "default_s7_open_ports_after": default_open,
        "errors": errors,
        "stop_executed": True,
    }
    if stop_receipt_file:
        rpath = Path(stop_receipt_file)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    if errors:
        raise RuntimeError(f"stage_d_instance_stop_failed:{errors}")
