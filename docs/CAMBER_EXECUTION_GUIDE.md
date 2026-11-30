# AhjinFlow on Camber Cloud: Parallel S7 Dataset Generation Guide

- **Contract:** `TDS v1.6.7 / RFC-001` (`Schema 1.1.0`, `90` unique runs total, `T_clean = 2580 s`)
- **Projected Compute:** `~56.6` machine-hours total across `90` runs *(time projection until measured on a Camber Linux shard pilot)*
- **Windows Provenance Preserved:** The earlier `8` Windows checkpoints (`clean_train_01..08`) and partial assembly artifacts are archived in `dataset/archive/windows_partial_8runs/` with SHA-256 checksums (`windows_record.json`, `ARCHIVE_SHA256SUMS.txt`). Contended 3-worker Windows evidence remains separate in `dataset/full/contended_evidence/batch1_3worker/`. Do **not** mix Windows checkpoints into the Linux `dataset/full/runs/` directory.

---

## Step 1 — Clean Environment Setup on Camber

```bash
cd /path/to/AhjinFlow
pip install -r requirements.txt
pip install lightgbm shap  # needed later for S8

# Ensure dataset/full/runs/ starts clean for homogeneous Linux runs (archives are preserved separately)
mkdir -p dataset/full/runs
rm -f dataset/full/runs/*.json dataset/full/runs/*.tmp
rm -f dataset/full/ahjinflow_dataset.jsonl dataset/full/s7_acceptance_report.json dataset/full/SHA256SUMS.txt

python orchestrator/s7_dataset.py --mode preflight
```

---

## Step 2 — Run One Shard First (Measured Camber Pilot)

Do **not** launch all shards simultaneously before measuring real Camber resource usage, runtime per run, and concurrency quota behavior (`6 × Micro = 24 vCPUs total` or `3 × Xsmall = 24 vCPUs total`).

Launch **Shard 0 only** first (`15` runs = `5` clean + `2` each of `memory_leak`, `worker_lock`, `network_drop`, `traffic_surge`, `crash`):

```bash
# Micro (4 CPU / 16 GB RAM, 2 concurrent stacks):
python orchestrator/s7_dataset.py --mode full --workers 2 --num-shards 6 --shard-index 0 --skip-assemble
```

*(Alternatively, on `Xsmall` (`8 CPU / 32 GB RAM`): `python orchestrator/s7_dataset.py --mode full --workers 4 --num-shards 3 --shard-index 0 --skip-assemble`.)*

Before launching remaining shards, verify on Shard 0 outputs in `dataset/full/runs/`:
1. All `15` expected checkpoint `.json` files completed (`schema_version: "1.1.0"`, `execution_metadata.os_system: "Linux"`).
2. Measured `wall_duration_sec`, host CPU headroom, and RAM usage (confirm zero host-saturation spikes).
3. RFC-001 onset/label sanity and checkpoint resume behavior (any truncated checkpoint is automatically quarantined and re-run on resume rather than silently accepted).

---

## Step 3 — Launch Remaining Shards (Same Frozen Commit/Env)

Once Shard 0 passes inspection and you confirm your Camber plan's parallel vCPU allowance:

- **Option A — Remainder of 6-shard `Micro` plan (`workers=2` per job):**
  ```bash
  # Launch shards 1..5 in separate Micro jobs (replace $SHARD with 1, 2, 3, 4, 5):
  python orchestrator/s7_dataset.py --mode full --workers 2 --num-shards 6 --shard-index $SHARD --skip-assemble
  ```
- **Option B — Remainder of 3-shard `Xsmall` plan (`workers=4` per job, if restarting as 3 shards):**
  ```bash
  # Replace $SHARD with 1, 2 (matching --num-shards 3 used in Step 2):
  python orchestrator/s7_dataset.py --mode full --workers 4 --num-shards 3 --shard-index $SHARD --skip-assemble
  ```

Each shard writes strictly disjoint run IDs using process-scoped atomic writes (`<run_id>.json.<pid>.tmp -> <run_id>.json`) and isolated instance ports (`base_instance_id = shard_index * workers`), so neither checkpoints nor service ports can collide even on shared storage or a shared host namespace. Re-submitting an interrupted shard resumes safely and quarantines incomplete runs.

---

## Step 4 — Strict Final Assembly & Acceptance Gate

Once `90` complete run checkpoints exist in `dataset/full/runs/`:

```bash
python orchestrator/s7_dataset.py --mode assemble
```

`--mode assemble` enforces the **production Linux acceptance gate** and **exits non-zero without writing `ahjinflow_dataset.jsonl` or `SHA256SUMS.txt`** unless ALL checks pass:
1. Exactly `90` unique expected `run_id`s present (zero missing, zero duplicates).
2. Zero stale `.tmp` files or unexpected `.json` files in `dataset/full/runs/`.
3. Every checkpoint valid, non-truncated, Schema `1.1.0`, Contract `TDS-v1.6.7-RFC-001`.
4. Homogeneous `execution_metadata.os_system == "Linux"` on every single run.
5. Exact split allocation (`train=34`, `val=20`, `test=36`) and zero cross-split run leakage.
6. Zero Feature Ban violations, zero NaN/Inf in retained rows, `future_horizon_480s_audit.passed == true` (`0` violations), and `Y_0 > 0`, `Y_1 > 0`.

When accepted, the gate writes `dataset/full/ahjinflow_dataset.jsonl`, `dataset/full/s7_acceptance_report.json`, and `dataset/full/SHA256SUMS.txt`.
