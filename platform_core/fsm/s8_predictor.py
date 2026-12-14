"""
AhjinFlow S9-A Phase 2: Frozen S8 Logistic Regression & Z-Score RCA Adapter.

Reproduces and packages the exact frozen S8 `logistic_regression` (C=0.01) model and
per-service Z-score RCA localizer defined in docs/S8_CLOSURE_AND_MODEL_FREEZE.md without
modifying any dataset/s8/* artifact or retraining/re-tuning hyperparameters.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from orchestrator.s7_dataset import (
    CONTRACT_VERSION,
    FEATURE_COLUMNS,
    SCHEMA_VERSION,
    validate_feature_ban,
)
from platform_core.fsm.dual_track import P_HYST_FROZEN, P_WARN_FROZEN

DEFAULT_BUNDLE_PATH = Path(__file__).resolve().parent / "frozen_s8_bundle.json"

SERVICE_FEATURE_MAP: Dict[str, List[str]] = {
    "gateway": [c for c in FEATURE_COLUMNS if c.startswith("gw_")],
    "order-service": [c for c in FEATURE_COLUMNS if c.startswith("order_") and "share" not in c],
    "payment-service": [c for c in FEATURE_COLUMNS if c.startswith("pay_") and "share" not in c],
    "inventory-service": [c for c in FEATURE_COLUMNS if c.startswith("inv_") and "share" not in c],
}

S8_FROZEN_LR_PARAMS = {
    "C": 0.01,
    "class_weight": "balanced",
    "max_iter": 2000,
    "random_state": 20261207,
}


def validate_and_extract_vector(features: Mapping[str, Any]) -> np.ndarray:
    """Validates all 39 canonical features are present and finite, returning float64 vector."""
    if not isinstance(features, Mapping):
        raise ValueError("FEATURE_CONTRACT_ERROR: features must be a Mapping")
    extra_check_ok, violations = validate_feature_ban(FEATURE_COLUMNS)
    if not extra_check_ok:
        raise ValueError(f"FEATURE_CONTRACT_ERROR: banned features present: {violations}")

    vec = np.empty(len(FEATURE_COLUMNS), dtype=np.float64)
    for idx, col in enumerate(FEATURE_COLUMNS):
        if col not in features:
            raise ValueError(f"FEATURE_CONTRACT_ERROR: missing required feature '{col}'")
        val = features[col]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"FEATURE_CONTRACT_ERROR: invalid type for '{col}': {type(val).__name__}")
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"FEATURE_CONTRACT_ERROR: non-finite value for '{col}': {fval}")
        vec[idx] = fval
    return vec


class FrozenWarningPredictor:
    """Frozen S8 L2-Regularized Logistic Regression predictor (`P_warn = 0.9584`, `P_hyst = 0.5000`)."""

    def __init__(
        self,
        scaler_mean: Sequence[float],
        scaler_scale: Sequence[float],
        coef: Sequence[float],
        intercept: float,
        p_warn: float = P_WARN_FROZEN,
        p_hyst: float = P_HYST_FROZEN,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        ok, violations = validate_feature_ban(FEATURE_COLUMNS)
        if not ok:
            raise ValueError(f"FEATURE_CONTRACT_ERROR: {violations}")

        self.feature_columns: Tuple[str, ...] = tuple(FEATURE_COLUMNS)
        n_feat = len(self.feature_columns)
        self.scaler_mean = np.asarray(scaler_mean, dtype=np.float64)
        self.scaler_scale = np.asarray(scaler_scale, dtype=np.float64)
        self.coef = np.asarray(coef, dtype=np.float64)
        self.intercept = float(intercept)
        self.p_warn = float(p_warn)
        self.p_hyst = float(p_hyst)
        self.metadata = dict(metadata or {})

        for name, arr in (("scaler_mean", self.scaler_mean), ("scaler_scale", self.scaler_scale), ("coef", self.coef)):
            if arr.shape != (n_feat,) or not np.all(np.isfinite(arr)):
                raise ValueError(f"Invalid frozen weight array '{name}' with shape {arr.shape}")
        if not math.isfinite(self.intercept):
            raise ValueError("Invalid non-finite intercept")
        # Zero-variance safeguard matches sklearn StandardScaler (scale == 0 -> 1.0)
        self._safe_scale = np.where(self.scaler_scale > 0.0, self.scaler_scale, 1.0)

    def score_window(self, features: Mapping[str, Any]) -> float:
        """Scores one 39-feature window mapping -> P(Failure) in [0.0, 1.0], raising ValueError on contract error."""
        x = validate_and_extract_vector(features)
        z = (x - self.scaler_mean) / self._safe_scale
        logit = float(np.dot(z, self.coef) + self.intercept)
        # Stable sigmoid matching IEEE-754 probability semantics
        if logit >= 0.0:
            ez = math.exp(-logit)
            return 1.0 / (1.0 + ez)
        ez = math.exp(logit)
        return ez / (1.0 + ez)

    def safe_score_window(self, features: Optional[Mapping[str, Any]]) -> Optional[float]:
        """Fail-closed wrapper returning None if feature contract fails (never throws inside FSM loop)."""
        if features is None:
            return None
        try:
            return self.score_window(features)
        except Exception:
            return None


class FrozenServiceLocalizer:
    """Frozen S8 Standardized Per-Service Z-Score Ranker (`Hit@1 = 0.9375`, `MRR = 0.9688` on non-crash test)."""

    def __init__(self, clean_mean: Sequence[float], clean_std: Sequence[float]):
        n_feat = len(FEATURE_COLUMNS)
        self.clean_mean = np.asarray(clean_mean, dtype=np.float64)
        self.clean_std = np.asarray(clean_std, dtype=np.float64)
        if self.clean_mean.shape != (n_feat,) or self.clean_std.shape != (n_feat,):
            raise ValueError("Invalid clean statistics shape for FrozenServiceLocalizer")
        self._safe_std = np.maximum(self.clean_std, 1e-6)
        self._col_to_idx = {c: i for i, c in enumerate(FEATURE_COLUMNS)}
        self._svc_indices = {
            svc: [self._col_to_idx[c] for c in cols]
            for svc, cols in SERVICE_FEATURE_MAP.items()
        }

    def rank_services(self, window_features: Sequence[Mapping[str, Any]]) -> List[Tuple[str, float]]:
        """Ranks services descending by mean per-window max standardized |Z|-score."""
        if not window_features:
            raise ValueError("window_features must be non-empty")
        mat = np.vstack([validate_and_extract_vector(w) for w in window_features])
        z_mat = np.abs((mat - self.clean_mean) / self._safe_std)
        scores: Dict[str, float] = {
            svc: float(np.mean(np.max(z_mat[:, idxs], axis=1)))
            for svc, idxs in self._svc_indices.items()
        }
        return sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))


def fit_frozen_s8_bundle_from_train(
    dataset_path: Optional[Path] = None,
    acceptance_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Fits exact frozen S8 LogisticRegression(C=0.01) & TRAIN clean Z-score stats strictly on S7 TRAIN split.
    Verifies S7 acceptance without mutating dataset/full or dataset/s8.
    """
    full_dir = Path(BASE_DIR) / "dataset" / "full"
    dataset_path = dataset_path or (full_dir / "ahjinflow_dataset.jsonl")
    acceptance_path = acceptance_path or (full_dir / "s7_acceptance_report.json")
    s8_rep_path = Path(BASE_DIR) / "dataset" / "s8" / "s8_evaluation_report.json"

    acc = json.loads(acceptance_path.read_text(encoding="utf-8"))
    if not acc.get("acceptance_passed") or acc.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError("S7 acceptance gate did not pass cleanly")

    train_rows: List[Dict[str, Any]] = []
    with open(dataset_path, "r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["split"] == "train" and r["Y_d"] in (0, 1):
                train_rows.append(r)

    X_tr = np.vstack([validate_and_extract_vector(r["features"]) for r in train_rows])
    y_tr = np.asarray([int(r["Y_d"]) for r in train_rows], dtype=np.int64)
    X_tr_clean = X_tr[y_tr == 0]

    scaler = StandardScaler().fit(X_tr)
    clf = LogisticRegression(**S8_FROZEN_LR_PARAMS)
    clf.fit(scaler.transform(X_tr), y_tr)

    clean_mean = np.mean(X_tr_clean, axis=0)
    clean_std = np.std(X_tr_clean, axis=0)

    bundle = {
        "bundle_version": "s9a-phase2-frozen-s8-v1",
        "schema_version": SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "feature_columns": list(FEATURE_COLUMNS),
        "p_warn": P_WARN_FROZEN,
        "p_hyst": P_HYST_FROZEN,
        "lr_params": dict(S8_FROZEN_LR_PARAMS),
        "scaler_mean": [float(v) for v in scaler.mean_],
        "scaler_scale": [float(v) for v in scaler.scale_],
        "coef": [float(v) for v in clf.coef_[0]],
        "intercept": float(clf.intercept_[0]),
        "clean_mean": [float(v) for v in clean_mean],
        "clean_std": [float(v) for v in clean_std],
        "provenance": {
            "train_retained_rows": len(train_rows),
            "train_clean_rows": int((y_tr == 0).sum()),
            "train_pos_rows": int((y_tr == 1).sum()),
            "s7_dataset_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
            "s8_report_sha256": hashlib.sha256(s8_rep_path.read_bytes()).hexdigest() if s8_rep_path.exists() else None,
        },
    }
    return bundle


def export_frozen_s8_bundle(out_path: Path = DEFAULT_BUNDLE_PATH) -> Path:
    bundle = fit_frozen_s8_bundle_from_train()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    return out_path


def load_frozen_s8_models(
    bundle_path: Path = DEFAULT_BUNDLE_PATH,
) -> Tuple[FrozenWarningPredictor, FrozenServiceLocalizer]:
    """Loads frozen S8 predictor & RCA localizer from pure JSON bundle (zero retraining, zero pickle)."""
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    if data.get("schema_version") != SCHEMA_VERSION or data.get("contract_version") != CONTRACT_VERSION:
        raise RuntimeError(f"Frozen S8 bundle schema mismatch: {data.get('schema_version')}")
    if list(data.get("feature_columns", [])) != list(FEATURE_COLUMNS):
        raise RuntimeError("Frozen S8 bundle feature column ordering mismatch")

    predictor = FrozenWarningPredictor(
        scaler_mean=data["scaler_mean"],
        scaler_scale=data["scaler_scale"],
        coef=data["coef"],
        intercept=data["intercept"],
        p_warn=data["p_warn"],
        p_hyst=data["p_hyst"],
        metadata=data.get("provenance"),
    )
    localizer = FrozenServiceLocalizer(
        clean_mean=data["clean_mean"],
        clean_std=data["clean_std"],
    )
    return predictor, localizer
