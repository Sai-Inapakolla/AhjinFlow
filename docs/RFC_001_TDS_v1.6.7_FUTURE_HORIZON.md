# AhjinFlow RFC-001: TDS v1.6.7 Future-Horizon Completeness Amendment

- **Amendment ID:** `RFC-001`
- **Target Specification:** Updates TDS `v1.6.6` (preserved verbatim at `ahjinflow_technical_design_specification.md`) to **`TDS v1.6.7`**
- **Schema Version Bump:** `1.0.0` → **`1.1.0`** (`dataset/s7_schema.json`)
- **Status:** Approved & Enacted Prior to S7 Full Generation

---

## 1. Motivation & Defect Identified in TDS v1.6.6

Under `TDS v1.6.6 §4.1` and `§4.3`:
- Clean runs ended at `T_clean = 2400 s` while prediction cutoffs spanned `d in [720, 2100] s`.
- Prediction targets use a `[d + 180 s, d + 480 s]` future horizon (`Y_d = 1` iff `t_onset in [d + 180, d + 480]`).
- Consequently, for `d in [1930, 2100] s` on a `2400 s` run (`18` cutoffs per run), `d + 480 s in [2410, 2580] s > 2400 s`—meaning the negative label `Y_d = 0` relied on unobserved future time ("by construction") rather than complete empirical observation.

**Governing Principle:** A missing or incomplete future observation is **never** evidence of a negative (`Y_d = 0`) outcome.

---

## 2. Amended Specifications (TDS v1.6.7)

1. **Clean-Run Duration (`§4.1`, `§4.2`, `params.yaml`):**
   - `T_clean` is extended from `2400 s` to **`2580 s` (`43.0 min`)**.
   - Guarantees `d + 480 <= 2580` across the entire `d in [720, 2100] s` grid (`2100 + 480 = 2580`), preserving `139` empirically verified cutoffs per clean run and maintaining `5.37` clean test hours (`>= 5.0 h` Invariant 6; Poisson upper bound `1.71/h <= 1.8/h` Invariant 7) with zero relaxation of evaluation gates.
2. **Verified Observation Boundary (`T_observed`):**
   - For every run (clean and fault), `T_observed` is computed strictly as:
     $$T_{\text{observed}} = \min(T_{\text{configured}}, T_{\text{last\_valid\_tick}})$$
   - `T_last_valid_tick` requires validated telemetry belonging to the matching `run_id` with valid numeric `t_rel_sec >= 0` and valid watchdog verdict (`CLEAN`, `BREACH`, or `NO_VERDICT`). Missing, malformed, or mismatched telemetry yields `T_observed = 0.0`, excluding all cutoffs.
3. **Exclusion Rule 6 (`RULE_6_INSUFFICIENT_FUTURE_480S`):**
   - Any cutoff `d` satisfying `d + 480.0 > T_observed` is excluded across **all scenarios and splits** with `Y_d = -1` and `exclusion_reason = "RULE_6_INSUFFICIENT_FUTURE_480S"`.
4. **Canonical Label Precedence:**
   1. Insufficient future horizon (`d + 480 > T_observed`) → `RULE_6_INSUFFICIENT_FUTURE_480S`
   2. Already-active incident (`RULE_2_ACTIVE_OVERLAP`)
   3. Imminent incident (`RULE_1_IMMINENT_BREACH`)
   4. Qualifying future incident in `[d + 180, d + 480]` → `Y_d = 1` (or `RULE_5_STEP_CRASH_POSITIVE` for step/crash; pre-injection `d <= t_inject - W` remains `RULE_5_PRE_INJECT_AUDIT2_ONLY`)
   5. Fully observed horizon (`d + 480 <= T_observed`) without fault injection or qualifying/active incident → `Y_d = 0`
5. **Preservation of Prior `v1.6.6` Runs (`clean_train_01..05`):**
   - The `5` existing clean checkpoints (`T_configured = 2400 s`) are preserved byte-for-byte in `dataset/full/runs/`.
   - Under `RFC-001` / Schema `1.1.0`, their `90` truncated cutoffs (`18 × 5` for `d in [1930, 2100] s`) are excluded as `RULE_6_INSUFFICIENT_FUTURE_480S`, retaining **`605` valid `Y_0` negatives** (`121 × 5` for `d in [720, 1920] s`).
6. **Unchanged Frozen `v1.6.6` Contracts:**
   - Stratified `90`-run split counts (`10+6+14=30` clean, `24+14+22=60` fault), Feature Ban, FSM transitions, cryptography/ledger standards, Audit 1/Audit 2 gates, and evaluation thresholds remain completely unchanged.
