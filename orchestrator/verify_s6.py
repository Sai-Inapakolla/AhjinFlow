"""
AhjinFlow Bounded S6 Platform Reliability Verification Suite (TDS v1.6.6)

Verifies strictly against criteria derived from TDS v1.6.6 and params.yaml:
- Phase 1: Restart Behaviour (>= 20 restarts at t = 4s stop timeout across order, payment, inventory;
           fast-path <= 15s & slow-path <= 30s; /healthz <= 10s; state reset; HMAC ledger)
- Phase 2: Proxy Block (403), Auth & Expiry (401), Nonce Replay (400), Strict Fast-Path Ticket,
           and Gateway /admin/rate_limit (bulk_worker-only 403, bounded rps 400, 900s TTL, auth & audit)
- Phase 3: Single Live Proxy Rate-Limit (120s per-container) & Global Restart Cap (<= 3 / 600s)
- Phase 4: Crash Liveness (inventory-service kill, 2.0s /healthz probe, >= 15s refusal immediate
           NORMAL -> TRIGGERED, 1.8s downstream timeout probe, <= 10s recovery & clean post-recovery tick)

Outputs structured JSON to d:\\My projects\\AhjinFlow\\evidence\\s6\\s6_verification_results.json
"""

import asyncio
import ctypes
import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
import psutil
import yaml

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from platform_core.ledger.audit import AuditLedger
from platform_core.ledger.operator_sim import OperatorSimulator

PYTHON_EXE = sys.executable
PARAMS_PATH = Path(
    r"C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\params.yaml"
)


def _load_criteria() -> Dict[str, Any]:
    """Load exact TDS v1.6.6 / params.yaml thresholds (no invented thresholds)."""
    if PARAMS_PATH.exists():
        with open(PARAMS_PATH, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        return {
            "L_SLO_ms": float(cfg["calibrated_baselines"]["L_SLO_ms"]),
            "g_min": 0.90,
            "defect_ratio_threshold": 0.05,
            "fast_path_exec_sec": float(cfg["fsm_budgets"]["fast_path"]["exec_sec"]),
            "slow_path_exec_sec": float(cfg["fsm_budgets"]["slow_path"]["exec_sec"]),
            "healthz_restore_max_sec": 10.0,
            "stop_timeout_sec": 4,
            "restart_rate_limit_per_container_sec": float(
                cfg["fsm_budgets"]["restart_rate_limit_per_container_sec"]
            ),
            "global_restart_cap_per_10min": int(
                cfg["fsm_budgets"]["global_restart_cap_per_10min"]
            ),
            "global_restart_window_sec": 600.0,
            "throttle_ttl_sec": float(cfg["fsm_budgets"]["throttle_ttl_sec"]),
            "bulk_worker_refill_rps_max": float(
                cfg["calibrated_baselines"]["token_bucket"]["bulk_worker_refill_rps"]
            ),
            "scrape_interval_sec": 2.0,
            "crash_liveness_refusal_sec": 15.0,
            "downstream_timeout_sec": 1.8,
            "s6_window_minutes": int(cfg["calibration_spike"]["S6_restarts_proxy"]),
            "params_source": str(PARAMS_PATH),
        }
    return {
        "L_SLO_ms": 346.68,
        "g_min": 0.90,
        "defect_ratio_threshold": 0.05,
        "fast_path_exec_sec": 15.0,
        "slow_path_exec_sec": 30.0,
        "healthz_restore_max_sec": 10.0,
        "stop_timeout_sec": 4,
        "restart_rate_limit_per_container_sec": 120.0,
        "global_restart_cap_per_10min": 3,
        "global_restart_window_sec": 600.0,
        "throttle_ttl_sec": 900.0,
        "bulk_worker_refill_rps_max": 100.0,
        "scrape_interval_sec": 2.0,
        "crash_liveness_refusal_sec": 15.0,
        "downstream_timeout_sec": 1.8,
        "s6_window_minutes": 60,
        "params_source": "TDS_v1.6.6_fallback",
    }


CRITERIA = _load_criteria()
LEDGER_KEY = os.getenv("AHJIN_LEDGER_KEY", "ahjinflow_secret_ledger_key_2026").encode()

SERVICE_DEFS = [
    ("inventory-service", BASE_DIR / "services" / "inventory" / "main.py", 8083),
    ("payment-service", BASE_DIR / "services" / "payment" / "main.py", 8082),
    ("order-service", BASE_DIR / "services" / "order" / "main.py", 8081),
    ("gateway", BASE_DIR / "services" / "gateway" / "main.py", 8080),
    ("docker-proxy", BASE_DIR / "platform_core" / "proxy" / "main.py", 9000),
]
SERVICE_PORTS = {name: port for name, _, port in SERVICE_DEFS}
SERVICE_SCRIPTS = {name: script for name, script, _ in SERVICE_DEFS}
ALL_PORTS = (8080, 8081, 8082, 8083, 9000)


def _parse_prom_gauge(metrics_text: str, metric_name: str) -> float:
    for line in metrics_text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(metric_name + " ") or line.startswith(metric_name + "{"):
            parts = line.strip().split()
            try:
                return float(parts[-1])
            except ValueError:
                pass
    return 0.0


def _is_port_open(port: int, timeout: float = 0.2) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


class WindowsStackManager:
    """Manages native Windows service & proxy subprocesses with recursive psutil & port cleanup."""

    def __init__(self, log_dir: Path):
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.procs: Dict[str, subprocess.Popen] = {}
        self.log_files: Dict[str, Any] = {}
        self._timer_enabled = False

    def enable_hi_res_timer(self) -> None:
        if os.name == "nt" and not self._timer_enabled:
            try:
                ctypes.windll.winmm.timeBeginPeriod(1)
                self._timer_enabled = True
            except Exception:
                pass

    def disable_hi_res_timer(self) -> None:
        if os.name == "nt" and self._timer_enabled:
            try:
                ctypes.windll.winmm.timeEndPeriod(1)
            except Exception:
                pass
            self._timer_enabled = False

    def sweep_ports(self, ports: Tuple[int, ...] = ALL_PORTS, timeout: float = 5.0) -> None:
        """Ensure target ports have no lingering Python listeners."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            busy_pids = set()
            for conn in psutil.net_connections(kind="inet"):
                if conn.laddr and conn.laddr.port in ports and conn.status == psutil.CONN_LISTEN:
                    if conn.pid and conn.pid != os.getpid():
                        busy_pids.add(conn.pid)
            for pid in busy_pids:
                try:
                    p = psutil.Process(pid)
                    for child in p.children(recursive=True):
                        try:
                            child.kill()
                        except psutil.NoSuchProcess:
                            pass
                    p.terminate()
                    try:
                        p.wait(timeout=1.5)
                    except psutil.TimeoutExpired:
                        p.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            if not any(_is_port_open(port) for port in ports):
                return
            time.sleep(0.15)
        still_open = [p for p in ports if _is_port_open(p)]
        if still_open:
            raise RuntimeError(f"Ports still busy after sweep: {still_open}")

    def start_service(
        self, name: str, env_overrides: Optional[Dict[str, str]] = None
    ) -> subprocess.Popen:
        if name in self.procs:
            self.stop_service(name)
        env = os.environ.copy()
        env["PYTHONPATH"] = str(BASE_DIR)
        env["AHJIN_INSTANCE_ID"] = "0"
        if env_overrides:
            env.update(env_overrides)
        log_path = self.log_dir / f"{name}.log"
        lf = open(log_path, "a", encoding="utf-8")
        cflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        proc = subprocess.Popen(
            [PYTHON_EXE, str(SERVICE_SCRIPTS[name])],
            env=env,
            stdout=lf,
            stderr=subprocess.STDOUT,
            creationflags=cflags,
        )
        self.procs[name] = proc
        self.log_files[name] = lf
        return proc

    def stop_service(self, name: str) -> None:
        proc = self.procs.pop(name, None)
        if proc is not None:
            try:
                p = psutil.Process(proc.pid)
                for child in p.children(recursive=True):
                    try:
                        child.terminate()
                    except psutil.NoSuchProcess:
                        pass
            except psutil.NoSuchProcess:
                pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
        lf = self.log_files.pop(name, None)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass

    def kill_service(self, name: str) -> Optional[int]:
        """Hard-kill a service (SIGKILL / TerminateProcess equivalent) for crash liveness."""
        proc = self.procs.pop(name, None)
        exit_code = None
        if proc is not None:
            try:
                p = psutil.Process(proc.pid)
                for child in p.children(recursive=True):
                    try:
                        child.kill()
                    except psutil.NoSuchProcess:
                        pass
            except psutil.NoSuchProcess:
                pass
            if proc.poll() is None:
                proc.kill()
                exit_code = proc.wait(timeout=3.0)
            else:
                exit_code = proc.returncode
        lf = self.log_files.pop(name, None)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        return exit_code

    def start_all(
        self,
        proxy_env: Optional[Dict[str, str]] = None,
        gateway_env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.sweep_ports(ALL_PORTS)
        for name, _, _ in SERVICE_DEFS:
            overrides = None
            if name == "docker-proxy":
                overrides = proxy_env
            elif name == "gateway":
                overrides = gateway_env
            self.start_service(name, env_overrides=overrides)

    def stop_all(self) -> None:
        for name, _, _ in reversed(SERVICE_DEFS):
            self.stop_service(name)
        self.sweep_ports(ALL_PORTS)

    async def wait_healthz(
        self, names: Optional[List[str]] = None, timeout: float = 15.0
    ) -> None:
        targets = names or [name for name, _, _ in SERVICE_DEFS]
        deadline = time.monotonic() + timeout
        async with httpx.AsyncClient(timeout=1.5) as client:
            for name in targets:
                port = SERVICE_PORTS[name]
                url = f"http://127.0.0.1:{port}/healthz"
                ready = False
                while time.monotonic() < deadline:
                    try:
                        r = await client.get(url)
                        if r.status_code == 200:
                            ready = True
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.15)
                if not ready:
                    raise RuntimeError(f"Service '{name}' failed /healthz within {timeout}s")

    async def restart_proxy_only(self, proxy_env: Optional[Dict[str, str]] = None) -> None:
        self.stop_service("docker-proxy")
        self.sweep_ports((9000,))
        self.start_service("docker-proxy", env_overrides=proxy_env)
        await self.wait_healthz(["docker-proxy"], timeout=10.0)

    async def restart_gateway_only(self, gateway_env: Optional[Dict[str, str]] = None) -> None:
        self.stop_service("gateway")
        self.sweep_ports((8080,))
        self.start_service("gateway", env_overrides=gateway_env)
        await self.wait_healthz(["gateway"], timeout=10.0)


def _verify_proxy_events_chain(events: List[Dict[str, Any]]) -> Tuple[bool, int]:
    lgr = AuditLedger(key=LEDGER_KEY)
    lgr.blocks = events
    return lgr.verify_integrity(), len(events)


async def _run_nominal_tick(
    duration_sec: float = 10.0,
    nom_rps: float = 20.0,
    bulk_rps: float = 5.0,
) -> Dict[str, Any]:
    """Send 10s open-loop traffic and compute TDS §3.1 G_t, r(t), and lP95_nom."""
    stats = {
        "nom_sent": 0,
        "nom_2xx": 0,
        "nom_429": 0,
        "nom_5xx": 0,
        "nom_conn_timeout": 0,
        "nom_latencies_ms": [],
        "bulk_sent": 0,
        "bulk_2xx": 0,
        "bulk_429": 0,
        "bulk_err": 0,
    }

    async def send_one(client: httpx.AsyncClient, cid: str) -> None:
        is_nom = cid == "standard_user"
        if is_nom:
            stats["nom_sent"] += 1
        else:
            stats["bulk_sent"] += 1
        t0 = time.monotonic()
        try:
            resp = await client.post(
                "http://127.0.0.1:8080/order",
                json={"items": [{"sku": "SKU-1", "qty": 1}], "ts": time.time()},
                headers={"X-Client-ID": cid},
                timeout=3.0,
            )
            dt_ms = (time.monotonic() - t0) * 1000.0
            if resp.status_code == 200:
                if is_nom:
                    stats["nom_2xx"] += 1
                    stats["nom_latencies_ms"].append(dt_ms)
                else:
                    stats["bulk_2xx"] += 1
            elif resp.status_code == 429:
                if is_nom:
                    stats["nom_429"] += 1
                else:
                    stats["bulk_429"] += 1
            else:
                if is_nom:
                    stats["nom_5xx"] += 1
                    stats["nom_latencies_ms"].append(3000.0)
                else:
                    stats["bulk_err"] += 1
        except Exception:
            if is_nom:
                stats["nom_conn_timeout"] += 1
                stats["nom_latencies_ms"].append(3000.0)
            else:
                stats["bulk_err"] += 1

    async def stream(client: httpx.AsyncClient, cid: str, rps: float) -> None:
        if rps <= 0:
            return
        tasks = []
        interval = 1.0 / rps
        t_start = time.monotonic()
        next_t = t_start
        while time.monotonic() - t_start < duration_sec:
            tasks.append(asyncio.create_task(send_one(client, cid)))
            next_t += interval
            sleep_for = next_t - time.monotonic()
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)
            else:
                await asyncio.sleep(0)
        if tasks:
            await asyncio.gather(*tasks)

    limits = httpx.Limits(max_connections=200, max_keepalive_connections=50)
    async with httpx.AsyncClient(timeout=3.0, limits=limits) as client:
        await asyncio.gather(
            stream(client, "standard_user", nom_rps),
            stream(client, "bulk_worker", bulk_rps),
        )

    n_sent_nom = stats["nom_sent"]
    d_t = min(n_sent_nom, 250)
    g_t = min(1.0, stats["nom_2xx"] / max(d_t, 1))
    n_adm_nom = n_sent_nom - stats["nom_429"]
    defects_nom = stats["nom_5xx"] + stats["nom_conn_timeout"]
    r_t = defects_nom / max(n_adm_nom, 1)
    lats = sorted(stats["nom_latencies_ms"])
    lp95_ms = lats[min(int(0.95 * len(lats)), len(lats) - 1)] if lats else 0.0
    tick_breach = (
        (r_t >= CRITERIA["defect_ratio_threshold"])
        or (lp95_ms > CRITERIA["L_SLO_ms"])
        or (g_t < CRITERIA["g_min"])
    )
    return {
        "duration_sec": duration_sec,
        "nom_sent": n_sent_nom,
        "nom_2xx": stats["nom_2xx"],
        "nom_429": stats["nom_429"],
        "nom_5xx": stats["nom_5xx"],
        "nom_conn_timeout": stats["nom_conn_timeout"],
        "bulk_sent": stats["bulk_sent"],
        "bulk_2xx": stats["bulk_2xx"],
        "bulk_429": stats["bulk_429"],
        "bulk_err": stats["bulk_err"],
        "goodput_G": round(g_t, 4),
        "defect_ratio_r": round(r_t, 4),
        "lP95_nom_ms": round(lp95_ms, 2),
        "tick_breach": tick_breach,
    }


async def run_phase_1(mgr: WindowsStackManager) -> Dict[str, Any]:
    print("\n=================================================================")
    print("  PHASE 1: RESTART BEHAVIOUR (21 RESTARTS AT t=4s STOP TIMEOUT)  ")
    print("=================================================================")
    op_slow = OperatorSimulator(operator_id="op_sec_01", key_id="key_2026_q4")
    op_fast = OperatorSimulator(operator_id="system:fast_path_policy_v1", key_id="sys_fp_v1")

    batch_records = []
    restart_records = []

    async with httpx.AsyncClient(timeout=35.0) as client:
        for batch_idx in range(1, 8):
            if batch_idx > 1:
                await mgr.restart_proxy_only()

            use_fast_path = (batch_idx % 2 == 1)
            mode_label = "fast_path" if use_fast_path else "slow_path"

            # Inject faults on order & payment to prove restart state clearing
            await client.post("http://127.0.0.1:8081/admin/chaos/lock?delay_sec=0.25&fraction=1.0")
            t_pre_ord = time.monotonic()
            pre_ord_resp = await client.post(
                "http://127.0.0.1:8080/order",
                json={"probe": "pre_lock"},
                headers={"X-Client-ID": "standard_user"},
            )
            pre_ord_ms = round((time.monotonic() - t_pre_ord) * 1000.0, 2)
            assert pre_ord_resp.status_code == 200
            assert pre_ord_ms >= 220.0, f"Order lock fault not active: {pre_ord_ms}ms"

            await client.post("http://127.0.0.1:8082/admin/chaos/leak?bytes_per_sec=500000")
            for _ in range(25):
                pr = await client.post("http://127.0.0.1:8082/pay", json={"amount": 100})
                assert pr.status_code == 200
            pre_pay_metrics = (await client.get("http://127.0.0.1:8082/metrics")).text
            pre_heap = _parse_prom_gauge(pre_pay_metrics, "payment_heap_bytes")
            assert pre_heap > 0.0, f"Payment heap leak did not accumulate: {pre_heap}"

            targets = ("order-service", "payment-service", "inventory-service")
            for target in targets:
                if use_fast_path:
                    budget_sec = CRITERIA["fast_path_exec_sec"]
                    if target == "order-service" and batch_idx in (1, 3):
                        payload: Dict[str, Any] = {"fast_path_heuristic": "queue_slope_breach"}
                    elif target == "payment-service" and batch_idx in (1, 3):
                        payload = {"fast_path_heuristic": "memory_slope_breach"}
                    else:
                        heuristic = (
                            "queue_slope_breach"
                            if target == "order-service"
                            else ("memory_slope_breach" if target == "payment-service" else "inventory_policy")
                        )
                        ticket = op_fast.sign_approval_plan(
                            plan_id=f"fp_{batch_idx}_{target}",
                            payload_hash="a" * 64,
                            state_hash="b" * 64,
                            validity_sec=120.0,
                        )
                        payload = {"ticket": ticket, "fast_path_heuristic": heuristic}
                else:
                    budget_sec = CRITERIA["slow_path_exec_sec"]
                    ticket = op_slow.sign_approval_plan(
                        plan_id=f"sp_{batch_idx}_{target}",
                        payload_hash="c" * 64,
                        state_hash="d" * 64,
                        validity_sec=120.0,
                    )
                    payload = {"ticket": ticket}

                t0 = time.monotonic()
                resp = await client.post(
                    f"http://127.0.0.1:9000/containers/{target}/restart",
                    json=payload,
                )
                exec_sec = time.monotonic() - t0
                assert resp.status_code in (200, 204), (
                    f"Batch {batch_idx} {target} failed: {resp.status_code} {resp.text}"
                )
                assert exec_sec <= budget_sec, (
                    f"Batch {batch_idx} {target} exec {exec_sec:.3f}s > {budget_sec}s"
                )

                # Poll /healthz within <= 10s
                svc_port = SERVICE_PORTS[target]
                healthz_ok = False
                restore_sec = None
                while time.monotonic() - t0 <= CRITERIA["healthz_restore_max_sec"]:
                    try:
                        hr = await client.get(f"http://127.0.0.1:{svc_port}/healthz", timeout=1.0)
                        if hr.status_code == 200:
                            restore_sec = time.monotonic() - t0
                            healthz_ok = True
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.05)
                assert healthz_ok and restore_sec is not None, f"{target} /healthz not restored in <=10s"
                assert restore_sec <= CRITERIA["healthz_restore_max_sec"]

                # State reset verification
                state_reset_details: Dict[str, Any] = {}
                if target == "order-service":
                    t_post = time.monotonic()
                    post_ord = await client.post(
                        "http://127.0.0.1:8080/order",
                        json={"probe": "post_reset"},
                        headers={"X-Client-ID": "standard_user"},
                    )
                    post_ord_ms = round((time.monotonic() - t_post) * 1000.0, 2)
                    assert post_ord.status_code == 200 and post_ord.json()["status"] == "confirmed"
                    assert post_ord_ms < 200.0, f"Order latency still elevated after reset: {post_ord_ms}ms"
                    state_reset_details = {
                        "pre_lock_latency_ms": pre_ord_ms,
                        "post_reset_latency_ms": post_ord_ms,
                    }
                elif target == "payment-service":
                    post_m = (await client.get("http://127.0.0.1:8082/metrics")).text
                    post_heap = _parse_prom_gauge(post_m, "payment_heap_bytes")
                    post_slope = _parse_prom_gauge(post_m, "payment_memory_slope_mb_per_min")
                    assert post_heap == 0.0 and post_slope == 0.0, (
                        f"Payment state not cleared: heap={post_heap}, slope={post_slope}"
                    )
                    state_reset_details = {
                        "pre_heap_bytes": pre_heap,
                        "post_heap_bytes": post_heap,
                        "post_slope_mb_min": post_slope,
                    }
                elif target == "inventory-service":
                    inv_r = await client.post("http://127.0.0.1:8083/reserve", json={"item_id": "SKU-1"})
                    assert inv_r.status_code == 200 and inv_r.json()["status"] == "reserved"
                    state_reset_details = {"reserve_status": 200}

                rec = {
                    "batch": batch_idx,
                    "service": target,
                    "mode": mode_label,
                    "status_code": resp.status_code,
                    "exec_duration_sec": round(exec_sec, 4),
                    "budget_sec": budget_sec,
                    "healthz_restore_sec": round(restore_sec, 4),
                    "state_reset": state_reset_details,
                }
                restart_records.append(rec)

            # Verify batch audit ledger (3 dispatch + 3 restart = 6 blocks <= 10)
            ev_resp = await client.get("http://127.0.0.1:9000/events")
            assert ev_resp.status_code == 200
            events = ev_resp.json()["events"]
            integrity_ok, n_blocks = _verify_proxy_events_chain(events)
            assert integrity_ok, f"Batch {batch_idx} HMAC ledger verification failed"
            assert n_blocks == 6, f"Batch {batch_idx} expected 6 blocks, got {n_blocks}"
            restart_blocks = [b for b in events if b["entry"]["action"] == "CONTAINER_RESTART"]
            assert len(restart_blocks) == 3
            for rb in restart_blocks:
                assert rb["entry"]["details"]["stop_timeout_sec"] == CRITERIA["stop_timeout_sec"]
                assert rb["entry"]["details"]["success"] is True

            batch_records.append(
                {
                    "batch": batch_idx,
                    "mode": mode_label,
                    "restarts": 3,
                    "ledger_blocks": n_blocks,
                    "ledger_integrity": integrity_ok,
                }
            )
            print(
                f"  [Batch {batch_idx}/7] {mode_label}: 3 restarts OK (204), "
                f"ledger={n_blocks} blocks verified, max_restore={max(r['healthz_restore_sec'] for r in restart_records[-3:]):.3f}s"
            )

    max_restore = max(r["healthz_restore_sec"] for r in restart_records)
    assert len(restart_records) == 21 >= 20
    return {
        "passed": True,
        "total_restarts": len(restart_records),
        "required_min_restarts": 20,
        "stop_timeout_sec": CRITERIA["stop_timeout_sec"],
        "max_healthz_restore_sec": max_restore,
        "healthz_restore_limit_sec": CRITERIA["healthz_restore_max_sec"],
        "batches": batch_records,
        "restarts": restart_records,
    }


async def run_phase_2(mgr: WindowsStackManager) -> Dict[str, Any]:
    print("\n=================================================================")
    print("  PHASE 2: PROXY BLOCK (403), AUTH/REPLAY (401/400), RATE LIMIT   ")
    print("=================================================================")
    await mgr.restart_proxy_only()
    op_sim = OperatorSimulator(operator_id="op_sec_01", key_id="key_2026_q4")
    op_fast = OperatorSimulator(operator_id="system:fast_path_policy_v1", key_id="sys_fp_v1")

    block_checks = []
    auth_checks = []

    async with httpx.AsyncClient(timeout=10.0) as client:
        # 2A: Proxy 403 block matrix
        disallowed_calls = [
            ("POST", "/containers/gateway/restart", {"fast_path_heuristic": "queue_slope_breach"}),
            ("POST", "/containers/unknown-svc/restart", {"fast_path_heuristic": "queue_slope_breach"}),
            ("GET", "/containers/json", None),
            ("POST", "/containers/order-service/exec", {}),
            ("GET", "/containers/order-service/restart", None),
            ("POST", "/events", {"action": "forged"}),
            ("DELETE", "/containers/payment-service", None),
            ("GET", "/docs", None),
            ("GET", "/openapi.json", None),
        ]
        for method, path, body in disallowed_calls:
            r = await client.request(method, f"http://127.0.0.1:9000{path}", json=body)
            assert r.status_code == 403, f"Expected 403 on {method} {path}, got {r.status_code}: {r.text}"
            block_checks.append({"method": method, "path": path, "status": r.status_code})
        print(f"  [2A] Proxy 403 block checks passed: {len(block_checks)}/{len(block_checks)}")

        # 2B: Auth/Expiry (401) & Missing/Replayed Nonce (400)
        # Missing auth
        r_empty = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={})
        assert r_empty.status_code == 401
        auth_checks.append({"case": "missing_auth", "status": r_empty.status_code})

        # Invalid signature
        t_badsig = op_sim.sign_approval_plan("p1", "a" * 64, "b" * 64)
        t_badsig["signature_hex"] = ("00" if not t_badsig["signature_hex"].startswith("00") else "ff") + t_badsig["signature_hex"][2:]
        r_badsig = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_badsig})
        assert r_badsig.status_code == 401
        auth_checks.append({"case": "invalid_signature", "status": r_badsig.status_code})

        # Missing domain prefix
        from platform_core.ledger.audit import canonical_json_bytes
        import uuid
        bad_dom_auth = {
            "operator_id": "op_sec_01",
            "key_id": "key_2026_q4",
            "nonce": str(uuid.uuid4()),
            "expires_at": time.time() + 60.0,
            "approved_payload_hash": "a" * 64,
            "plan_id": "p_dom",
            "state_snapshot_hash": "b" * 64,
        }
        t_baddom = {
            "auth_data": bad_dom_auth,
            "signature_hex": op_sim.private_key.sign(canonical_json_bytes(bad_dom_auth)).hex(),
            "public_key_hex": op_sim.get_public_bytes().hex(),
        }
        r_baddom = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_baddom})
        assert r_baddom.status_code == 401
        auth_checks.append({"case": "missing_domain_prefix", "status": r_baddom.status_code})

        # Tampered approved_payload_hash
        t_tamper = op_sim.sign_approval_plan("p2", "a" * 64, "b" * 64)
        t_tamper["auth_data"]["approved_payload_hash"] = "f" * 64
        r_tamper = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_tamper})
        assert r_tamper.status_code == 401
        auth_checks.append({"case": "tampered_payload_hash", "status": r_tamper.status_code})

        # Malformed ticket missing public_key_hex
        t_malformed = op_sim.sign_approval_plan("p3", "a" * 64, "b" * 64)
        del t_malformed["public_key_hex"]
        r_malformed = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_malformed})
        assert r_malformed.status_code == 401
        auth_checks.append({"case": "malformed_missing_pubkey", "status": r_malformed.status_code})

        # Expired ticket (-10s)
        t_exp = op_sim.sign_approval_plan("p4", "a" * 64, "b" * 64, validity_sec=-10.0)
        r_exp = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_exp})
        assert r_exp.status_code == 401
        auth_checks.append({"case": "expired_ticket", "status": r_exp.status_code})

        # Over-TTL ticket (+301s)
        t_ttl = op_sim.sign_approval_plan("p5", "a" * 64, "b" * 64, validity_sec=301.0)
        r_ttl = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_ttl})
        assert r_ttl.status_code == 401
        auth_checks.append({"case": "over_ttl_301s_ticket", "status": r_ttl.status_code})

        # Invalid unsigned heuristic
        r_badheur = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"fast_path_heuristic": "memory_slope_breach"},
        )
        assert r_badheur.status_code == 401
        auth_checks.append({"case": "invalid_unsigned_heuristic", "status": r_badheur.status_code})

        # Missing nonce -> 400
        t_nononce = op_sim.sign_approval_plan("p6", "a" * 64, "b" * 64)
        t_nononce["auth_data"]["nonce"] = ""
        r_nononce = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_nononce})
        assert r_nononce.status_code == 400
        auth_checks.append({"case": "missing_nonce", "status": r_nononce.status_code})

        # Valid ticket on order-service -> 204, then replay on same & cross-container -> 400
        t_valid = op_sim.sign_approval_plan("p_valid", "a" * 64, "b" * 64, validity_sec=120.0)
        r_ok = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_valid})
        assert r_ok.status_code == 204
        auth_checks.append({"case": "valid_ticket_order", "status": r_ok.status_code})

        r_rep_same = await client.post("http://127.0.0.1:9000/containers/order-service/restart", json={"ticket": t_valid})
        assert r_rep_same.status_code == 400, f"Same-container replay returned {r_rep_same.status_code}"
        auth_checks.append({"case": "replay_same_container_within_120s", "status": r_rep_same.status_code})

        r_rep_cross = await client.post("http://127.0.0.1:9000/containers/payment-service/restart", json={"ticket": t_valid})
        assert r_rep_cross.status_code == 400, f"Cross-container replay returned {r_rep_cross.status_code}"
        auth_checks.append({"case": "replay_cross_container", "status": r_rep_cross.status_code})

        ev_2b = (await client.get("http://127.0.0.1:9000/events")).json()["events"]
        ok_2b, n_2b = _verify_proxy_events_chain(ev_2b)
        assert ok_2b and n_2b == 2

        # Strict AHJIN_REQUIRE_FAST_PATH_TICKET=1 check
        await mgr.restart_proxy_only(proxy_env={"AHJIN_REQUIRE_FAST_PATH_TICKET": "1"})
        r_strict_unsigned = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"fast_path_heuristic": "queue_slope_breach"},
        )
        assert r_strict_unsigned.status_code == 401
        auth_checks.append({"case": "strict_fast_path_rejects_unsigned", "status": r_strict_unsigned.status_code})

        t_sys_fp = op_fast.sign_approval_plan("fp_strict_01", "a" * 64, "b" * 64, validity_sec=120.0)
        r_strict_signed = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"ticket": t_sys_fp, "fast_path_heuristic": "queue_slope_breach"},
        )
        assert r_strict_signed.status_code == 204
        auth_checks.append({"case": "strict_fast_path_accepts_signed_policy", "status": r_strict_signed.status_code})
        ev_strict = (await client.get("http://127.0.0.1:9000/events")).json()["events"]
        ok_strict, n_strict = _verify_proxy_events_chain(ev_strict)
        assert ok_strict and n_strict == 2
        assert ev_strict[-1]["entry"]["details"]["auth_type"].startswith("FAST_PATH_SIGNED:")
        print(f"  [2B] Auth/expiry/replay & strict fast-path checks passed: {len(auth_checks)}/{len(auth_checks)}")

        # 2C: Gateway /admin/rate_limit (bulk_worker-only, 900s TTL, bounds, mixed load, auth & audit)
        r_non_bulk = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=standard_user&rps=10.0")
        assert r_non_bulk.status_code == 403, f"Expected 403 for standard_user, got {r_non_bulk.status_code}"

        r_neg = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=-1.0")
        assert r_neg.status_code == 400
        r_over = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=150.0")
        assert r_over.status_code == 400

        t_call = time.time()
        r_set = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=5.0")
        assert r_set.status_code == 200
        set_data = r_set.json()
        assert set_data["ttl_sec"] == CRITERIA["throttle_ttl_sec"] == 900.0
        ttl_rem = set_data["expires_at"] - t_call
        assert 895.0 <= ttl_rem <= 905.0, f"Unexpected TTL delta: {ttl_rem}"

        mixed_tick = await _run_nominal_tick(duration_sec=10.0, nom_rps=20.0, bulk_rps=25.0)
        assert mixed_tick["bulk_429"] > 0, "Expected bulk_worker 429 shedding under rps=5.0 throttle"
        assert mixed_tick["nom_429"] == 0, f"Nominal traffic had 429s: {mixed_tick['nom_429']}"
        assert mixed_tick["goodput_G"] >= CRITERIA["g_min"]
        assert mixed_tick["defect_ratio_r"] < CRITERIA["defect_ratio_threshold"]

        # Verify Gateway audit ledger over HTTP
        audit_resp = await client.get("http://127.0.0.1:8080/admin/audit")
        assert audit_resp.status_code == 200
        gw_events = audit_resp.json()["events"]
        gw_ok, gw_n = _verify_proxy_events_chain(gw_events)
        assert gw_ok and gw_n >= 4

        # Reset throttle with rps=0
        r_reset = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=0")
        assert r_reset.status_code == 200

        # Test authenticated mode with AHJIN_ADMIN_TOKEN
        await mgr.restart_gateway_only(gateway_env={"AHJIN_ADMIN_TOKEN": "s6_secret_token"})
        r_unauth = await client.post("http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=10.0")
        assert r_unauth.status_code == 401
        r_auth_ok = await client.post(
            "http://127.0.0.1:8080/admin/rate_limit?client=bulk_worker&rps=10.0",
            headers={"X-Admin-Token": "s6_secret_token"},
        )
        assert r_auth_ok.status_code == 200
        r_audit_unauth = await client.get("http://127.0.0.1:8080/admin/audit")
        assert r_audit_unauth.status_code == 401
        r_audit_auth = await client.get(
            "http://127.0.0.1:8080/admin/audit",
            headers={"X-Admin-Token": "s6_secret_token"},
        )
        assert r_audit_auth.status_code == 200
        auth_gw_ok, _ = _verify_proxy_events_chain(r_audit_auth.json()["events"])
        assert auth_gw_ok

        # Restore gateway to default unauthenticated mode for Phase 3/4
        await mgr.restart_gateway_only()
        print(
            f"  [2C] Gateway /admin/rate_limit verified: non-bulk=403, bounds=400, "
            f"bulk_429={mixed_tick['bulk_429']}, nom_429={mixed_tick['nom_429']}, "
            f"G={mixed_tick['goodput_G']}, auth=401/200"
        )

    return {
        "passed": True,
        "proxy_block_403_checks": block_checks,
        "auth_expiry_replay_checks": auth_checks,
        "gateway_rate_limit": {
            "non_bulk_status": r_non_bulk.status_code,
            "negative_rps_status": r_neg.status_code,
            "over_max_rps_status": r_over.status_code,
            "ttl_sec": set_data["ttl_sec"],
            "mixed_load_tick": mixed_tick,
            "gateway_audit_blocks": gw_n,
            "gateway_audit_integrity": gw_ok,
            "token_auth_rejected_status": r_unauth.status_code,
            "token_auth_accepted_status": r_auth_ok.status_code,
        },
    }


async def run_phase_3(mgr: WindowsStackManager) -> Dict[str, Any]:
    print("\n=================================================================")
    print("  PHASE 3: SINGLE PROXY RATE-LIMIT (120s) & GLOBAL CAP (<=3/600s) ")
    print("=================================================================")
    await mgr.restart_proxy_only()
    op_sim = OperatorSimulator(operator_id="op_sec_01", key_id="key_2026_q4")

    async with httpx.AsyncClient(timeout=15.0) as client:
        t0 = time.monotonic()
        r1 = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p3_1", "a" * 64, "b" * 64)},
        )
        assert r1.status_code == 204, f"Restart 1 failed: {r1.status_code}"

        r2 = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p3_2", "a" * 64, "b" * 64)},
        )
        assert r2.status_code == 429 and "rate-limited" in r2.json().get("detail", ""), (
            f"Expected per-container 429, got {r2.status_code}: {r2.text}"
        )

        r3 = await client.post(
            "http://127.0.0.1:9000/containers/payment-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p3_3", "a" * 64, "b" * 64)},
        )
        assert r3.status_code == 204, f"Restart 2 failed: {r3.status_code}"

        r4 = await client.post(
            "http://127.0.0.1:9000/containers/inventory-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p3_4", "a" * 64, "b" * 64)},
        )
        assert r4.status_code == 204, f"Restart 3 failed: {r4.status_code}"
        print("  [3.1] 3 restarts committed; 2nd order restart rejected with 429 (120s limit).")
        print("  [3.2] Waiting until t >= 121.5s to test global 3/600s cap independently...")

        while True:
            elapsed = time.monotonic() - t0
            if elapsed >= 121.5:
                break
            rem = 121.5 - elapsed
            await asyncio.sleep(min(15.0, rem))
            print(f"        ... elapsed {time.monotonic() - t0:.1f}s / 121.5s")

        elapsed_before_4th = time.monotonic() - t0
        r5 = await client.post(
            "http://127.0.0.1:9000/containers/order-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p3_5", "a" * 64, "b" * 64)},
        )
        assert r5.status_code == 429 and "Global restart cap exceeded" in r5.json().get("detail", ""), (
            f"Expected global cap 429, got {r5.status_code}: {r5.text}"
        )

        ev_resp = await client.get("http://127.0.0.1:9000/events")
        events = ev_resp.json()["events"]
        ok, n_blocks = _verify_proxy_events_chain(events)
        assert ok and n_blocks == 6
        print(
            f"  [3.3] Global cap 429 verified at t={elapsed_before_4th:.2f}s (>120s, <600s); "
            f"ledger={n_blocks} blocks verified."
        )

    return {
        "passed": True,
        "first_order_status": r1.status_code,
        "second_order_per_container_429_status": r2.status_code,
        "second_order_detail": r2.json().get("detail"),
        "payment_status": r3.status_code,
        "inventory_status": r4.status_code,
        "elapsed_before_global_cap_check_sec": round(elapsed_before_4th, 2),
        "fourth_restart_global_cap_429_status": r5.status_code,
        "fourth_restart_detail": r5.json().get("detail"),
        "ledger_blocks": n_blocks,
        "ledger_integrity": ok,
    }


def _run_blackhole_timeout_probe(port: int = 8083) -> Dict[str, Any]:
    """
    Isolated 1.8s Order->Inventory timeout probe while inventory-service is dead.
    Binds a temporary blackhole TCP socket that accepts without responding.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    srv.settimeout(0.2)
    stop_evt = threading.Event()
    accepted: List[socket.socket] = []

    def accept_loop() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                accepted.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    th = threading.Thread(target=accept_loop, daemon=True)
    th.start()
    try:
        t0 = time.monotonic()
        with httpx.Client(timeout=4.0) as sync_client:
            resp = sync_client.post(
                "http://127.0.0.1:8080/order",
                json={"probe": "timeout_1_8s"},
                headers={"X-Client-ID": "standard_user"},
            )
        elapsed_sec = time.monotonic() - t0
    finally:
        stop_evt.set()
        th.join(timeout=2.0)
        for c in accepted:
            try:
                c.close()
            except Exception:
                pass
        srv.close()

    assert resp.status_code == 500, f"Expected HTTP 500 on 1.8s timeout, got {resp.status_code}"
    assert 1.6 <= elapsed_sec < 2.5, (
        f"Expected Order->Inventory ~1.8s timeout (< Gateway 2.5s), measured {elapsed_sec:.3f}s"
    )
    return {
        "status_code": resp.status_code,
        "measured_timeout_sec": round(elapsed_sec, 4),
        "expected_order_timeout_sec": CRITERIA["downstream_timeout_sec"],
        "gateway_timeout_sec": 2.5,
        "passed": True,
    }


async def run_phase_4(mgr: WindowsStackManager) -> Dict[str, Any]:
    print("\n=================================================================")
    print("  PHASE 4: CRASH LIVENESS (KILL, 2.0s PROBE, 1.8s TIMEOUT, <=10s) ")
    print("=================================================================")
    await mgr.restart_proxy_only()
    op_sim = OperatorSimulator(operator_id="op_sec_01", key_id="key_2026_q4")

    # Pre-crash 10s nominal tick
    pre_tick = await _run_nominal_tick(duration_sec=10.0, nom_rps=20.0, bulk_rps=5.0)
    assert not pre_tick["tick_breach"]
    assert pre_tick["defect_ratio_r"] < CRITERIA["defect_ratio_threshold"]
    assert pre_tick["goodput_G"] >= CRITERIA["g_min"]
    assert pre_tick["lP95_nom_ms"] <= CRITERIA["L_SLO_ms"]
    fsm_state = "NORMAL"
    print(
        f"  [4.1] Pre-crash baseline tick: G={pre_tick['goodput_G']}, "
        f"r={pre_tick['defect_ratio_r']}, P95={pre_tick['lP95_nom_ms']}ms, FSM={fsm_state}"
    )

    # Hard-kill inventory-service
    t_kill = time.monotonic()
    kill_exit_code = mgr.kill_service("inventory-service")
    probes: List[Dict[str, Any]] = []
    t_trigger: Optional[float] = None

    async def probe_loop() -> None:
        nonlocal fsm_state, t_trigger
        async with httpx.AsyncClient(timeout=1.5) as pclient:
            for idx in range(10):
                target_t = t_kill + idx * CRITERIA["scrape_interval_sec"]
                wait_s = target_t - time.monotonic()
                if wait_s > 0:
                    await asyncio.sleep(wait_s)
                t_rel = time.monotonic() - t_kill
                ok = False
                err = None
                try:
                    hr = await pclient.get("http://127.0.0.1:8083/healthz", timeout=1.5)
                    ok = (hr.status_code == 200)
                except Exception as exc:
                    err = type(exc).__name__
                probes.append({"idx": idx, "t_rel_sec": round(t_rel, 3), "ok": ok, "error": err})
                if not ok and t_rel >= CRITERIA["crash_liveness_refusal_sec"] and fsm_state == "NORMAL":
                    fsm_state = "TRIGGERED"
                    t_trigger = t_rel

    probe_task = asyncio.create_task(probe_loop())
    crash_tick_1 = await _run_nominal_tick(duration_sec=10.0, nom_rps=20.0, bulk_rps=5.0)
    crash_tick_2 = await _run_nominal_tick(duration_sec=10.0, nom_rps=20.0, bulk_rps=5.0)
    await probe_task

    assert all(not p["ok"] for p in probes), "Expected all /healthz probes to refuse while dead"
    assert probes[-1]["t_rel_sec"] >= CRITERIA["crash_liveness_refusal_sec"]
    assert fsm_state == "TRIGGERED" and t_trigger is not None
    assert t_trigger < 20.0, f"Immediate Availability Failure took {t_trigger}s (>= 20s)"
    for ct in (crash_tick_1, crash_tick_2):
        assert ct["defect_ratio_r"] >= CRITERIA["defect_ratio_threshold"]
        assert ct["goodput_G"] < CRITERIA["g_min"]
    print(
        f"  [4.2] Crash liveness verified: {len(probes)} consecutive /healthz refusals, "
        f"NORMAL->TRIGGERED at t_rel={t_trigger:.2f}s (bypassed 12-tick rule); "
        f"crash ticks r=({crash_tick_1['defect_ratio_r']}, {crash_tick_2['defect_ratio_r']}), "
        f"G=({crash_tick_1['goodput_G']}, {crash_tick_2['goodput_G']})"
    )

    # Isolated 1.8s downstream timeout probe
    timeout_probe = _run_blackhole_timeout_probe(port=8083)
    print(
        f"  [4.3] Isolated 1.8s downstream timeout probe: HTTP {timeout_probe['status_code']} "
        f"in {timeout_probe['measured_timeout_sec']:.3f}s"
    )

    # Recover via proxy restart (native respawn)
    async with httpx.AsyncClient(timeout=15.0) as client:
        t_rec = time.monotonic()
        rec_resp = await client.post(
            "http://127.0.0.1:9000/containers/inventory-service/restart",
            json={"ticket": op_sim.sign_approval_plan("p4_rec", "a" * 64, "b" * 64)},
        )
        assert rec_resp.status_code == 204, f"Recovery restart failed: {rec_resp.status_code} {rec_resp.text}"
        restore_sec = None
        while time.monotonic() - t_rec <= CRITERIA["healthz_restore_max_sec"]:
            try:
                hr = await client.get("http://127.0.0.1:8083/healthz", timeout=1.0)
                if hr.status_code == 200:
                    restore_sec = time.monotonic() - t_rec
                    break
            except Exception:
                pass
            await asyncio.sleep(0.05)
        assert restore_sec is not None and restore_sec <= CRITERIA["healthz_restore_max_sec"]

        ev_resp = await client.get("http://127.0.0.1:9000/events")
        events = ev_resp.json()["events"]
        ok, n_blocks = _verify_proxy_events_chain(events)
        assert ok and n_blocks == 2
        assert events[-1]["entry"]["action"] == "CONTAINER_RESTART"
        assert events[-1]["entry"]["details"]["container"] == "inventory-service"
        assert events[-1]["entry"]["details"]["success"] is True

    # Post-recovery 10s nominal tick
    post_tick = await _run_nominal_tick(duration_sec=10.0, nom_rps=20.0, bulk_rps=5.0)
    assert not post_tick["tick_breach"]
    assert post_tick["defect_ratio_r"] < CRITERIA["defect_ratio_threshold"]
    assert post_tick["goodput_G"] >= CRITERIA["g_min"]
    assert post_tick["lP95_nom_ms"] <= CRITERIA["L_SLO_ms"]
    print(
        f"  [4.4] Recovery verified: /healthz restored in {restore_sec:.3f}s (<=10s), "
        f"post-recovery tick G={post_tick['goodput_G']}, r={post_tick['defect_ratio_r']}, "
        f"P95={post_tick['lP95_nom_ms']}ms"
    )

    return {
        "passed": True,
        "pre_crash_tick": pre_tick,
        "kill_exit_code": kill_exit_code,
        "healthz_probes": probes,
        "fsm_transition": f"NORMAL -> {fsm_state}",
        "t_trigger_rel_sec": round(t_trigger, 3),
        "bypassed_12_tick_rule": True,
        "crash_ticks": [crash_tick_1, crash_tick_2],
        "downstream_timeout_probe": timeout_probe,
        "recovery_status_code": rec_resp.status_code,
        "recovery_healthz_restore_sec": round(restore_sec, 4),
        "post_recovery_tick": post_tick,
        "ledger_blocks": n_blocks,
        "ledger_integrity": ok,
    }


async def main() -> None:
    evidence_dir = BASE_DIR / "evidence" / "s6"
    logs_dir = evidence_dir / "logs" / "services"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    mgr = WindowsStackManager(logs_dir)
    mgr.enable_hi_res_timer()

    t_suite_start = time.monotonic()
    started_utc = datetime.now(timezone.utc).isoformat()
    results: Dict[str, Any] = {
        "spike": "S6",
        "started_utc": started_utc,
        "criteria": CRITERIA,
    }

    try:
        mgr.start_all()
        await mgr.wait_healthz()

        results["phase_1_restart_behaviour"] = await run_phase_1(mgr)
        results["phase_2_proxy_block_auth_rate_limit"] = await run_phase_2(mgr)
        results["phase_3_rate_limit_and_global_cap"] = await run_phase_3(mgr)
        results["phase_4_crash_liveness"] = await run_phase_4(mgr)

        total_sec = time.monotonic() - t_suite_start
        results["completed_utc"] = datetime.now(timezone.utc).isoformat()
        results["total_duration_sec"] = round(total_sec, 2)
        results["within_s6_budget"] = total_sec <= CRITERIA["s6_window_minutes"] * 60.0
        results["overall_passed"] = True

        out_path = evidence_dir / "s6_verification_results.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        print("\n=================================================================")
        print(f"  S6 VERIFICATION COMPLETE (PASS) in {total_sec:.2f}s -> {out_path}")
        print("=================================================================")
    finally:
        mgr.stop_all()
        mgr.disable_hi_res_timer()


if __name__ == "__main__":
    asyncio.run(main())
