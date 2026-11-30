# AhjinFlow Calibration Closure Record: S4-R2 & S5 (Pre-S6)

- **Document Status:** Closed for Milestone M1 (Pre-S6 Closure)
- **Target System:** AhjinFlow (`d:\My projects\AhjinFlow`)
- **Reference Governance:**
  - Technical Design Specification (TDS v1.6.6, FROZEN): `C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\ahjinflow_technical_design_specification.md`
  - Machine-Readable Parameters: `C:\Users\Lenovo\.gemini\antigravity\brain\e2345120-79d4-4f4f-b374-a969b190dd64\params.yaml`
- **Immutable Primary Telemetry Artifacts (Preserved Byte-for-Byte):**
  - `d:\My projects\AhjinFlow\calibration_s4_results.json` — `127,826` bytes, SHA-256: `b2349236fd10f266779c2da323b80b0492bb156350ee3faa84e2a6f80b54b34d`
  - `d:\My projects\AhjinFlow\calibration_s5_results.json` — `225,504` bytes, SHA-256: `52a2102f80a750fd1913a3a3cf78413c91ad85d6999553e76d4b023cd02e9886`
- **No-Re-Execution Governance Attestation:** Zero additional S4-R2 repetitions and zero additional S5 clean-control or memory-leak experiments were executed during this closure. Both root calibration JSON files (`calibration_s4_results.json` and `calibration_s5_results.json`) and all service/orchestrator source files remain completely unmodified.

---

## Part I — R1: S4-R2 Calibration Record Qualifications

### 1. Provisional Empirical Bracket (`60.00 < s* <= 63.75`) & Metastability

In `calibration_s4_results.json` (`s_star_calibration` lines `2776–2780`, `s4_r2_narrowing_and_semaphore.measured_bracket_excess_rps` lines `4369–4372`), `params.yaml:99–102`, and `evidence/s4/logs/task-965.log:16`, the narrowed S4-R2 empirical bracket is:

- **Provisional bracket:** `60.00 < s*(surge) <= 63.75` excess bulk RPS (`uncertainty_width_rps = 3.75` RPS; `s_pass_excess_rps = 60.0`, `s_fail_excess_rps = 63.75`).
- **Estimated midpoint (NOT directly measured):** **`61.88` excess RPS** (`round((60.0 + 63.75) / 2.0, 2)` in `orchestrator/calibrate_s4.py:528`, exact arithmetic midpoint `61.875`; recorded at `calibration_s4_results.json:2783, 2801, 4374` and `params.yaml:103`). No calibration trial in `calibration_s4_results.json` or any S4 task log directly executed `61.88` excess RPS.
- **Qualification:** The bracket `60.00 < s* <= 63.75` is recorded strictly as **provisional** until independent clean-state repetitions at both `60.00` and `63.75` excess RPS are documented. Across prior S4/S4-R1 runs and diagnostic probes, the `[50, 60+]` excess-RPS region exhibits pronounced queuing metastability:

| Trial / Log Source | Excess Bulk RPS | Configured Total RPS | Achieved Total RPS | Outcome (`REQUIRED_BREACH_STREAK = 12`) | Key Telemetry / Notes |
|---|---:|---:|---:|---|---|
| `evidence/s4/logs/task-813.log` (`test_clean_levels.py`) | `50.0` | `75.0` | — | **PASS** (3/3 ticks) | `Breach=False` across all 3 ticks |
| `evidence/s4/logs/task-820.log` (`test_clean_levels.py`) | `50.0` | `75.0` | — | **FAIL** (3/3 ticks) | `Nom P95 = 3000.0ms, 511.8ms, 3000.0ms`, `Breach=True` |
| `evidence/s4/logs/task-699.log` (Initial S4 harness) | `60.0` | `85.0` | — | **PASS** (`Streak: 0/12`) | Triggered `AssertionError: Initial upper bound s=60.0 did not fail!` |
| `evidence/s4/logs/task-832.log` (S4-R1 aborted) | `60.0` | `85.0` | `81.2` | **PASS** (`Streak: 4/12`) | `P95: 162.9ms`, `Q_wait: 0.0ms`; triggered `AssertionError: Trial 2 (s=60) unexpectedly passed!` |
| `evidence/s4/logs/task-852.log` (S4-R1 aborted) | `60.0` | `85.0` | `80.05` | **FAIL** (`Streak: 12/12`) | `P95: 3000.0ms`, `Q_wait: 466.8ms`; triggered `AssertionError: Trial 2 (s=60) unexpectedly failed!` |
| `evidence/s4/logs/task-880.log` & `calibration_s4_results.json:311–1260` | `60.0` | `85.0` | `80.9` | **PASS** (`Streak: 6/12`) | `ticks_evaluated=14`, `sustained_breach=false`; **11 of 14 individual ticks were `BREACH`**, interrupted by 3 single-tick `CLEAN` resets at ticks 1, 5, and 8 (`verdicts=['CLEAN', 'BREACH', 'BREACH', 'BREACH', 'CLEAN', 'BREACH', 'BREACH', 'CLEAN', 'BREACH', 'BREACH', 'BREACH', 'BREACH', 'BREACH', 'BREACH']`, `streaks=[0, 1, 2, 3, 0, 1, 2, 0, 1, 2, 3, 4, 5, 6]`), preventing `consecutive_breaches` (`orchestrator/calibrate_s4.py:53, 305`) from reaching `12` |
| `evidence/s4/logs/task-965.log` & `calibration_s4_results.json:3684–4366` | `63.75` | `88.75` | `80.95` | **FAIL** (`Streak: 12/12`) | Single S4-R2 trial; deterministic breach on all 12 evaluated ticks (`goodput_G` in `[0.4096, 0.5376]`, `p95_ms = 3000.0` on all 12 ticks) |

Because `s = 60.0` produced both a `12/12` sustained breach (`task-852.log`) and a `6/12`-streak `PASS` containing `11/14` breaching ticks (`task-880.log`), and `s = 63.75` rests on a single clean-state run (`task-965.log`), `60.00 < s* <= 63.75` remains strictly **provisional** and `61.88` excess RPS remains strictly an **estimated midpoint**, not a tested threshold.

---

### 2. Direct Semaphore Hold-Time & CPU Saturation Instrumentation

In `services/order/main.py:35–45, 128–196`, Order Service bounds worker concurrency via `MAX_ORDER_CONCURRENCY = 20` (`asyncio.Semaphore(20)`). `t_start_processing = time.time()` is recorded immediately after `await semaphore.acquire()` (line `129`), and `t_end_processing = time.time()` is recorded after sequential `payment` (`:8082/pay`) and `inventory` (`:8083/reserve`) HTTP calls (line `171`), yielding `semaphore_hold_ms = round((t_end_processing - t_start_processing) * 1000, 2)` (line `191`). Implied Order capacity is computed in `orchestrator/calibrate_s4.py:237` as `20.0 / (hold_mean / 1000.0)`.

| Regime (`calibration_s4_results.json`) | Excess Bulk RPS | Configured / Achieved Total RPS | Mean Semaphore Hold Time | Implied Order Capacity | Order Service CPU (`service_cpu_percent.order-service`) |
|---|---:|---:|---:|---:|---|
| **Baseline** (`s=0.0`, 3 ticks, lines `2807–2996`, `task-965.log:6`) | `0.0` | `25.00` / `24.82` | **`86.99 ms`** (per-tick: `86.72`, `87.35`, `86.89`) | **`229.91 RPS`** | `33.6%–37.4%` (ticks 1–3: `35.6%`, `37.4%`, `33.6%`) |
| **Heavy Load — Bracket Ceiling** (`s=63.75`, 12 ticks, lines `3684–4366`, `task-965.log:12`) | `63.75` | `88.75` / `80.95` | **`478.71 ms`** (per-tick range: `456.37–518.98`) | **`41.78 RPS`** | Tick 1 warmup: `63.6%`; ticks 2–12: `94.0%–97.8%` (**peak `97.8%`** at tick 3, line `3848`) |
| **Heavy Load — Bisection Step 1** (`s=67.5`, 12 ticks, lines `2998–3682`, `task-965.log:9`) | `67.50` | `92.50` / `84.54` | **`472.56 ms`** (per-tick range: `458.28–487.72`) | **`42.32 RPS`** | Tick 1 warmup: `63.5%`; ticks 2–12: **`97.0%–98.0%`** (ticks 2–11: `97.3%–98.0%`, **peak `98.0%`** at tick 4, line `3219`) |

*(Note: At `s = 75.0` in `part2_trial_3`, Order CPU across ticks 2–12 ranged `95.8%–98.1%`. `params.yaml:112` summarizes heavy-load Order CPU as `97-98%` and the requirement brief summarizes it as `97.5–98%`; exact per-trial ranges and peaks are preserved above.)*

**Root-Cause Causal Chain:**
1. Under baseline load (`24.82` achieved RPS), Order Service holds each semaphore slot for `86.99 ms` (`~229.91 RPS` implied capacity) at `33.6%–37.4%` CPU.
2. As offered load rises into the `[80, 85]` achieved-RPS regime, Order Service's single-process Python `asyncio` event loop reaches CPU saturation (`94.0%–97.8%` at `s=63.75`, `97.0%–98.0%` at `s=67.5`), inflating mean semaphore hold time **`5.50x`** (`86.99 ms` → `478.71 ms`).
3. Implied Order throughput collapses from `229.91 RPS` to `41.78 RPS`—roughly half of the `80.95 RPS` offered load—causing requests to back up behind `asyncio.Semaphore(20)` (Order queue wait rising to `~450–550 ms` and breaching `>2.0 s` HTTP `504` timeouts).
4. In-flight requests accumulate at Gateway (`services/gateway/main.py:42, 165–171`) until `CONCURRENT_REQUESTS >= WORKER_CONCURRENCY_LIMIT` (`50`), causing Gateway to return `HTTP 429` (`429_concurrency_shed`) across both `bulk_worker` and nominal `standard_user` traffic.

---

### 3. Configured vs. Achieved Traffic Rates & Immutable JSON Reconciliation

Both configured offered rates and actual achieved client rates must be recorded distinctly because client-loop concurrency and scheduling under heavy load clamp achieved RPS below configured RPS:

| Excess Bulk RPS (`s`) | Configured Nominal + Bulk = Total RPS | Achieved Total RPS (`achieved_total_rps_mean`) | Source Reference |
|---:|---:|---:|---|
| `0.00` | `20.0 + 5.0 = 25.00` | **`24.82`** | `calibration_s4_results.json:2810–2811` (`task-965.log:6`) |
| `60.00` | `20.0 + 65.0 = 85.00` | **`80.90`** (`80.05` in `task-852.log`; `81.2` in `task-832.log`) | `calibration_s4_results.json:312–313` (`task-880.log:8`) |
| `63.75` | `20.0 + 68.75 = 88.75` | **`80.95`** | `calibration_s4_results.json:3685–3686` (`task-965.log:11–12`) |
| `67.50` | `20.0 + 72.50 = 92.50` | **`84.54`** | `calibration_s4_results.json:3000–3001` (`task-965.log:8–9`) |

**Reconciliation of Stale Field in Immutable `calibration_s4_results.json`:**
- At `calibration_s4_results.json:2784`, `s_star_calibration` contains `"total_achieved_rps_at_s_star": 92.5`.
- Code inspection confirms `run_spike_s4_r1()` (`orchestrator/calibrate_s4.py:445`) wrote `"total_achieved_rps_at_s_star": round(25.0 + s_star_point, 2)` when `s_star_point = 67.5` (`25.0 + 67.5 = 92.5`, a misnamed configured-total rate from S4-R1).
- Subsequently, `run_s4_r2_narrowing()` (`orchestrator/calibrate_s4.py:546–564`) called `results["s_star_calibration"].update({...})`, adding `"total_configured_rps_at_midpoint": 86.88` (`25.0 + 61.88`, `calibration_s4_results.json:2802`) without removing or overwriting the legacy `92.5` key.
- Because `calibration_s4_results.json` is preserved verbatim without mutation, **`92.5` at line `2784` is explicitly flagged as a stale S4-R1 configured-total field**, whereas at the S4-R2 ceiling (`s = 63.75`), configured traffic is **`88.75` RPS** and achieved traffic is **`80.95` RPS**, and at the unmeasured S4-R2 midpoint (`61.88`), configured traffic is **`86.88` RPS**.

---

### 4. RFC Surge-Ramp Contingency Ruling

- Under TDS §8.1 (`s_max = 75.0` excess bulk RPS above `25.0` nominal RPS), the provisional bracket `[60.00, 63.75]` yields **`f_eff` in `[0.800, 0.850]`** (`calibration_s4_results.json:2787–2788, 4376–4377`; `params.yaml:105`).
- The midpoint estimate is `0.825` (`params.yaml:106`, `61.875 / 75.0`) / `0.8251` (`calibration_s4_results.json:2785, 4379`, `61.88 / 75.0`).
- Both endpoints and midpoint strictly exceed the TDS §8.1 allowed range `[0.40, 0.55]` (`params.yaml:22, 107`, `f_eff_in_range: false`).
- **RFC Ruling:** `CONFIRMED_INFEASIBLE` → `rfc_surge_ramp_contingency: step_only` (`params.yaml:109`, `calibration_s4_results.json:2792–2799`).

---

## Part II — R2: S5 Closure Verification & Documentation (Pre-S6)

### 5. Runtime Environment & 256 MB Termination Mechanism Verification (R2.1)

#### 5.1 Host Constraint & Unavailable Linux/Container Telemetry

| Inspection Dimension | Observed Host / Code State |
|---|---|
| **Operating System & Python** | `Microsoft Windows NT 10.0.26300.0` (PowerShell `5.1.26100.9818`), native Python `3.14.6` (`C:\Users\Lenovo\AppData\Local\Python\bin\python.exe`) |
| **Docker CLI** | Absent (`Get-Command docker -ErrorAction SilentlyContinue` returns nothing) |
| **WSL1 / WSL2** | `wsl --status` confirms both **WSL1 and WSL2 are unsupported** on the current machine configuration (`Windows Subsystem for Linux` and `Virtual Machine Platform` optional components / BIOS virtualization not enabled) |
| **Linux Cgroup / Kernel / Container Telemetry (UNAVAILABLE)** | None of the following exist on native Windows: cgroup v2 `memory.max`, `memory.current`, `memory.swap.max`, `memory.events` (`oom`, `oom_kill`, `oom_group_kill`), Linux kernel OOM killer `dmesg` / `journald` entries, Docker Engine `docker inspect` (`State.OOMKilled`) / `docker events` (`die` / `oom`), or cAdvisor `container_memory_working_set_bytes`. Additionally, `docker-compose.yml:26–41` defines `payment-service-0` without `mem_limit` or `memswap_limit` directives. |
| **Windows Process / Job Object Limits** | `orchestrator/calibrate_s5.py:94` spawns each service via `subprocess.Popen([PYTHON_EXE, path], env=env, ...)`. Recursive search across `d:\My projects\AhjinFlow\**\*.py` confirms zero uses of `CreateJobObject` / `JobObject` memory caps. Win32 `QueryInformationJobObject(None, JobObjectExtendedLimitInformation)` on a `Popen` child reports `LimitFlags: 0x2000` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` only), **`ProcessMemoryLimit: 0`**, **`JobMemoryLimit: 0`**. |

#### 5.2 Application-Enforced Termination Code Trace

1. `orchestrator/calibrate_s5.py:51, 89–95`: Sets `MEM_LIMIT_MB = 256.0` and passes `env["AHJIN_MEM_LIMIT_MB"] = str(mem_limit_mb)` when spawning `payment-service` via `subprocess.Popen`.
2. `services/payment/main.py:21–23`: Reads `MEM_LIMIT_MB = float(os.getenv("AHJIN_MEM_LIMIT_MB", "0"))` and initializes `_PROC = psutil.Process(os.getpid())`, `_REQ_COUNTER = 0`.
3. `services/payment/main.py:115–121`: Inside `@app.post("/pay")` (only when `MEMORY_LEAK_STATE["active"]` is `True`), every 10th request (`_REQ_COUNTER % 10 == 0`):
   ```python
   rss_mb = _PROC.memory_info().rss / (1024 * 1024)
   PROCESS_RSS_BYTES.set(rss_mb * 1024 * 1024)
   if rss_mb >= MEM_LIMIT_MB:
       # Simulate Linux cgroup OOM killer (exit code 137)
       os._exit(137)
   ```
4. `orchestrator/calibrate_s5.py:182–216, 238–239`: `_sample_memory_loop` polls `pay_proc.poll()` every `SCRAPE_INTERVAL_SEC = 2.0` (`lines 52, 240`). When `pay_alive` becomes `False`, it records `oom_event["exit_code"] = pay_proc.poll()` (`137`) and `t_oom_rel_sec`. Because `os._exit(137)` terminates immediately without writing a self-reported exit log, `tau_oom_sec` is quantized to the `2.0s` scrape cadence (`614.05 < tau_actual <= 616.07` s post-inject).

#### 5.3 Collected Arm 3 Memory-Limit, Termination, and Exit Metadata

| Metadata Field | Observed Value | Source |
|---|---|---|
| `mem_limit_mb` (env `AHJIN_MEM_LIMIT_MB`) | `256.0` MB | `calibration_s5_results.json` (`parameters`), `calibrate_s5.py:51,92` |
| `calibrated_leak_rate_bytes_per_sec` | `329,879` B/s | `calibration_s5_results.json` (`s5_calibration_summary`), `params.yaml:122` |
| `calibrated_bytes_per_request` | `13,195` B/req (`mean_achieved_rps_post = 24.83` RPS) | `calibration_s5_results.json` (`arm_3_oom_trial`), `params.yaml:123` |
| `baseline_payment_rss_mb` (calibration reference) | `59.125` MB (`59.13` in `params.yaml:121`, `59.1 MB` in `task-990.log:18`) | `arm_2_rate_sweep[0].pre_inject_rss_mb` (`calibrate_s5.py:632`) |
| Arm 3 `pre_inject_rss_mb` | `58.848` MB (`idx=10`, `t_rel_sec = 20.08s`) | `calibration_s5_results.json` (`arm_3_oom_trial`) |
| `t_inject_rel_sec` | `20.09` s | `calibration_s5_results.json` (`arm_3_oom_trial`) |
| `measured_heap_slope_mib_min` / `R^2` | `18.7475` MiB/min / `0.999999` | `calibration_s5_results.json` (`arm_3_oom_trial`) |
| `measured_rss_slope_mib_min` / `R^2` | `19.2463` MiB/min / `0.999986` (`19.25` in `params.yaml:127`) | `calibration_s5_results.json` (`arm_3_oom_trial`), `params.yaml:126–127` |
| `rss_to_heap_ratio` | `1.027` | `calibration_s5_results.json` (`arm_3_oom_trial`) |
| Last alive scrape (`memory_samples[315]`) | `ts_abs = 1795588447.5264103`, `t_rel_sec = 634.14s`, `dt_post = 614.05s`, `alive = True`, `healthz_ok = True`, `rss_mb = 256.117`, `heap_mb = 191.852`, `internal_slope_mb_min = 18.732`, `rolling_rss_slope_60s_mb_min = 19.553`, `payment_cpu_pct = 7.8` | `calibration_s5_results.json` (`arm_3_oom_trial.memory_samples[315]`) |
| First dead scrape (`memory_samples[316]`) | `ts_abs = 1795588449.5433545`, `t_rel_sec = 636.16s`, `dt_post = 616.07s` (`+2.017s`), `alive = False`, `healthz_ok = False`, all gauges `None` | `calibration_s5_results.json` (`arm_3_oom_trial.memory_samples[316]`) |
| `peak_rss_mb` | `256.117` MB (at `idx=315`, `tick_summaries[62]`) | `calibration_s5_results.json`, `evidence/s5/logs/task-990.log:19` |
| `oom_triggered` / `oom_exit_code` | `True` / `137` | `calibration_s5_results.json` (`arm_3_oom_trial`) |
| `tau_oom_sec` | `616.07` s (`10.27` min; inside `[480, 840]` s target; quantized `614.05 < tau_actual <= 616.07` s) | `calibration_s5_results.json`, `params.yaml:124–125` |
| Detection & Lead Times | `t_detect_internal_sec = 10.02s` (`lead = 606.05s`); `t_detect_rss_60s_sec = 30.09s` (`lead = 585.98s`) | `calibration_s5_results.json`, `params.yaml:130–133` |
| Pre-OOM Latency (`tick_summaries` 1–63 vs tick 64) | `pre_inject_p95_ms = 108.23 ms`; `pre_oom_alive_p95_ms_mean = 118.90 ms` (`max = 173.32 ms < L_SLO = 346.68 ms`); Tick 64 (`t_rel = 638.7s`) drops to `10.83 RPS`, `nominal_goodput = 0.0`, `defect_ratio = 1.0`, `p95_ms = 3000.0 ms` | `calibration_s5_results.json` (`arm_3_oom_trial`), `evidence/s5/logs/task-990.log:21` |

#### 5.4 Mandatory Classification Statement

> **Classification:** The 256 MB termination observed in S5 Arm 3 (`oom_exit_code = 137`, `peak_rss_mb = 256.117 MB`, `tau_oom_sec = 616.07 s`) is strictly **application-enforced** (`os._exit(137)` executed inside `services/payment/main.py:121` upon polling `psutil.Process.memory_info().rss >= 256.0` every 10th `/pay` request), **not** a Linux kernel OOM kill or container cgroup OOM kill. **No OS-level or container-level OOM verification is claimed.**

---

### 6. 60-Second Rolling RSS Slope Detector & `30.09s` Trigger Analysis (R2.2)

#### 6.1 Line-by-Line Code Mechanics (`orchestrator/calibrate_s5.py`)

- **Constants (`lines 50, 52`):** `THETA_MEM_SLOPE_MB_MIN = 10.0`, `SCRAPE_INTERVAL_SEC = 2.0`.
- **Sampler startup during pre-inject warmup (`lines 347, 370–374, 387`):** `run_leak_trial` runs with `pre_inject_warmup_sec = 20.0` (passed at `lines 621, 626, 641`). `t_zero = time.time()` and `_sample_memory_loop` start **before** the 20s pre-inject warmup (`pre_ticks = 2`), so sample `idx=0` is collected at `t_rel_sec = 0.02s` (`ts_abs = 1795587813.403871`, `rss_mb = 58.73`), `20.07s` before leak injection (`t_inject_rel_sec = 20.09s`).
- **Partial-window rolling slope (`lines 218–224`):** Before appending the current sample (at `line 226`), `_sample_memory_loop` computes:
  ```python
  win = [s for s in samples if s["rss_mb"] is not None and (now - s["ts_abs"]) <= 60.0]
  if len(win) >= 15 and (now - win[0]["ts_abs"]) >= 30.0:
      dt_min = (now - win[0]["ts_abs"]) / 60.0
      rolling_rss_slope = round((rss_mb - win[0]["rss_mb"]) / dt_min, 3)
  ```
  Thus, the detector **does not wait for a full 60-second window**: as soon as `len(win) >= 15` prior samples exist and the partial-window span reaches `(now - win[0]["ts_abs"]) >= 30.0` seconds, it computes the endpoint secant slope against `win[0]` (which in Arm 3 is anchored at `idx=0`, `t_rel = 0.02s` in the pre-inject baseline).
- **Post-hoc `dt_post >= 30.0s` detection gate (`lines 451–459`):** When computing `t_detect_rss_60s_sec` over `post_samples` (`s["t_rel_sec"] >= t_inject_rel`), the script enforces:
  ```python
  if t_detect_rss is None and s["rolling_rss_slope_60s_mb_min"] is not None and s["rolling_rss_slope_60s_mb_min"] > THETA_MEM_SLOPE_MB_MIN:
      if (s["t_rel_sec"] - t_inject_rel) >= 30.0:
          t_detect_rss = round(s["t_rel_sec"] - t_inject_rel, 2)
  ```

#### 6.2 Sample-by-Sample Arm 3 Trace (`idx = 14..25`, `t_inject_rel_sec = 20.09s`, `win[0] = idx 0`)

| Sample `idx` | `t_rel_sec` (s) | `dt_post = t_rel - 20.09` (s) | `len(win)` | Window Span (s) | `rss_mb` (MB) | `rolling_rss_slope_60s_mb_min` | Gate / Detector Status |
|---:|---:|---:|---:|---:|---:|---:|---|
| `14` | `28.10` | `8.01` | `14` | `28.08` | `61.445` | `None` | `len(win) < 15` and `span < 30.0s` |
| `15` | `30.11` | `10.02` | `15` | `30.09` | `62.051` | `6.623` | First non-null partial window (`<= 10.0`) |
| `16` | `32.12` | `12.03` | `16` | `32.10` | `62.703` | `7.427` | `<= 10.0` |
| `17` | `34.13` | `14.04` | `17` | `34.10` | `63.305` | `8.049` | `<= 10.0` |
| `18` | `36.13` | `16.04` | `18` | `36.11` | `63.977` | `8.719` | `<= 10.0` |
| `19` | `38.14` | `18.05` | `19` | `38.12` | `64.660` | `9.334` | `<= 10.0` |
| `20` | `40.15` | `20.06` | `20` | `40.13` | `65.262` | `9.767` | `<= 10.0` |
| `21` | `42.15` | `22.06` | `21` | `42.13` | `65.926` | `10.248` | `> 10.0`, **suppressed** (`dt_post < 30.0s`) |
| `22` | `44.16` | `24.07` | `22` | `44.14` | `66.609` | `10.710` | `> 10.0`, **suppressed** (`dt_post < 30.0s`) |
| `23` | `46.17` | `26.08` | `23` | `46.15` | `67.195` | `11.007` | `> 10.0`, **suppressed** (`dt_post < 30.0s`) |
| `24` | `48.17` | `28.08` | `24` | `48.15` | `67.816` | `11.322` | `> 10.0`, **suppressed** (`dt_post < 30.0s`) |
| **`25`** | **`50.18`** | **`30.09`** | **`25`** | **`50.16`** | **`68.504`** | **`11.692`** | **`> 10.0` and `dt_post >= 30.0s` -> TRIGGERS (`lead = 585.98s`)** |

**Summary of why `30.09s` occurs:** Because the scraper starts during the `20.09s` pre-inject warmup and partial windows activate at `len(win) >= 15` and `span >= 30.0s` (`idx=15`, only `10.02s` post-inject), the partial-window slope already crosses `10.0 MB/min` at `idx=21` (`dt_post = 22.06s`). The post-hoc `dt_post >= 30.0s` gate (`calibrate_s5.py:458`) suppresses `idx=21..24`, so detection fires on the **very first `2.0s` scrape satisfying `dt_post >= 30.0s`**: `idx=25` at `50.18 - 20.09 = 30.09s` (`11.692 MB/min`).

#### 6.3 Arm 2 Rate-Sweep & Arm 4 Recovery Corroboration (`calibration_s5_results.json`)

- **Arm 2A (`250,000` B/s, `t_inject = 20.11s`):** `measured_rss_slope_mib_min = 14.8462` (`R^2 = 0.999971`); rolling slope goes non-null at `idx=15` (`dt_post = 10.00s`, `4.843 MB/min`) and genuinely crosses `10.0 MB/min` after the `30s` gate at `idx=30` (`t_rel = 60.20s`, **`t_detect_rss_60s_sec = 40.09s`**, `10.168 MB/min`).
- **Arm 2B (`500,000` B/s, `t_inject = 20.10s`):** `measured_rss_slope_mib_min = 28.4144` (`R^2 = 0.999983`); rolling slope exceeds `10.0 MB/min` at `idx=16` (`dt_post = 12.06s`, `11.107 MB/min`), is suppressed through `idx=24` (`28.14s`), and fires on the first sample `>= 30.0s` at `idx=25` (`t_rel = 50.25s`, **`t_detect_rss_60s_sec = 30.15s`**, `17.283 MB/min`).
- **Arm 4 (`arm_4_recovery_and_rearm`):** Restart/reset restores `/healthz` in **`0.364s`**, clearing heap (`8.041 -> 0.0 MB`), RSS (`67.262 -> 59.422 MB`), and slope (`15.969 -> 0.0 MB/min`); after `60.0s` re-arm delay, `payment-service` resumes leaking (`heap_after_rearm_20s_mb = 5.386 MB`, `rss = 64.84 MB`, `slope_after_rearm_mb_min = 16.121 MB/min`).

---

### 7. 180-Second Clean/Benign Control Preservation & Statistical Qualification (R2.3)

From `calibration_s5_results.json` (`arm_1_clean_control`), `orchestrator/calibrate_s5.py:242–341, 611–617`, and `evidence/s5/logs/task-990.log:5–7`:

| Clean-Control Metric (`arm_1_clean_control`) | Observed Value |
|---|---|
| Run duration & cadence | `180.0 s` (`18` ticks × `10.0 s`, preceded by `10.0 s` connection warmup) |
| Benign perturbations injected | `3` `micro_surge_35rps` ticks (ticks 3, 9, 15: `39.67`, `39.62`, `39.76` RPS, `goodput = 1.0`, `p95 = 133.23`, `136.44`, `106.39` ms); `2` `worker_blip_60ms` ticks (ticks 6, 12: `24.84`, `24.84` RPS, `goodput = 1.0`, `p95 = 171.62`, `154.39` ms); `13` `"none"` ticks |
| Total RSS scrape samples (`memory_samples`) | `90` (`t_rel = 0.06s` to `179.25s`, ~`2.0s` cadence); `idx=0..14` have `rolling_rss_slope_60s_mb_min = None` |
| Rolling 60s windows evaluated (`idx=15..89`) | **`75`** (`t_rel = 30.35s` to `179.25s`) |
| RSS trajectory | `baseline_rss_start_mb = 58.746` → `baseline_rss_end_mb = 59.348` (`rss_net_change_mb = +0.602 MB`) |
| Rolling 60s RSS slope summary | `mean = 0.21 MB/min`, `std = 0.113 MB/min`, **`max = 0.418 MB/min`** (`4.18%` of `THETA_MEM_SLOPE_MB_MIN = 10.0`; `min = 0.016 MB/min`) |
| Observed false triggers | **`0`** rolling RSS triggers (`0/75`, `false_trigger_rate_rss = 0.0`); **`0`** internal heap-slope triggers (`0/90`, `false_trigger_rate_internal = 0.0`) |

> **Required Statistical Qualification:** This `180.0`-second run is preserved strictly as an **observed single-run control experiment (`N = 1`)** with zero false triggers (`max = 0.418 MB/min` vs. `10.0 MB/min` threshold). The `75` evaluated rolling windows stride by `SCRAPE_INTERVAL_SEC = 2.0 s` over `60.0 s` trailing spans (`~96.7%` sample overlap across adjacent full windows, and `idx=15..29` all share the identical start anchor `idx=0`), making them **temporally overlapping and autocorrelated (non-independent)**. Accordingly, **no statistically established false-positive rate, population FPR bound, or independent-trial confidence interval is claimed** from `n = 75` windows, nor does this single run replace TDS §9.2's multi-run `<= 1.0/h` false-alert gate (`14` clean test runs = `5.37 h`). Zero additional S5 clean-control runs were executed.

---

### 8. Raw Evidence & Checksum Inventory (R2.4)

All raw S4 and S5 task logs, S4 diagnostic probes, and SHA-256 manifests are archived byte-for-byte (`shutil.copy2`) without altering the immutable root JSON files:

- **S4-R2 Raw Evidence Archive:** `d:\My projects\AhjinFlow\evidence\s4\`
  - Manifest: `d:\My projects\AhjinFlow\evidence\s4\manifest.json`
  - Checksums: `d:\My projects\AhjinFlow\evidence\s4\SHA256SUMS.txt`
  - Contents: `../../calibration_s4_results.json` (`b2349236fd10f266779c2da323b80b0492bb156350ee3faa84e2a6f80b54b34d`), all **15** S4 task logs in `logs/` (`task-699.log`, `task-708.log`, `task-714.log`, `task-721.log`, `task-728.log`, `task-765.log`, `task-792.log`, `task-799.log`, `task-806.log`, `task-813.log`, `task-820.log`, `task-832.log`, `task-852.log`, `task-880.log`, `task-965.log` — including all failed assertions and metastability trials), and all **4** S4 diagnostic scripts in `scratch_probes/` (`test_surge_capacity.py`, `test_downstream_bottleneck.py`, `test_s4_r1_investigation.py`, `test_clean_levels.py`).
- **S5 Raw Evidence Archive:** `d:\My projects\AhjinFlow\evidence\s5\`
  - Manifest: `d:\My projects\AhjinFlow\evidence\s5\manifest.json`
  - Checksums: `d:\My projects\AhjinFlow\evidence\s5\SHA256SUMS.txt`
  - Contents: `../../calibration_s5_results.json` (`52a2102f80a750fd1913a3a3cf78413c91ad85d6999553e76d4b023cd02e9886`) and `logs/task-990.log` (`72d0ce5c7530f1b5538b54c65c6917a2678f281215e89237c7f2b5164665200e`). Audit of all 32 task logs in `.system_generated/tasks/` and all files in `scratch/` confirmed **`failed_or_aborted_s5_logs_found: 0`** (`task-990.log` is the sole S5 log).

**Pre-S6 Closure Status:** All R1 (S4-R2 qualifications) and R2 (S5 closure items 1–4) requirements are verified and documented with raw evidence preserved, clearing the prerequisite gate to proceed to Milestone M2 (bounded S6 platform reliability verification).
