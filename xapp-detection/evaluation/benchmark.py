"""
Benchmark suite for O-RAN xApp security detection evaluation.

Covers dataset generation, ground-truth labelling, temporal train/test
splits, cross-validation across xApp roles, per-attack-category metrics,
comparison with baseline detectors, statistical significance testing, and
export to CSV / JSON.
"""

from __future__ import annotations

import csv
import json
import logging
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Feature names (must match the rest of the system)
# ---------------------------------------------------------------------------

FEATURE_NAMES = [
    "e2_subscription_count", "e2_control_rate", "e2_report_rate",
    "e2_subscription_rate", "sdl_read_rate", "sdl_write_rate",
    "sdl_namespace_count", "cpu_pct", "mem_mb", "net_kbps",
    "timing_regularity", "burst_ratio", "subscription_diversity",
    "control_to_report_ratio", "api_error_rate", "inter_arrival_cv",
    "namespace_write_entropy", "peak_cpu_pct", "off_hours_activity",
    "lateral_access_score",
]

ATTACK_CATEGORIES = [
    "reconnaissance", "resource_abuse", "data_exfiltration",
    "manipulation", "persistence", "lateral_movement",
]

XAPP_ROLES = [
    "qoe_optimizer", "load_balancer", "handover_ctrl", "interference_mgr",
    "energy_saver", "slice_mgr", "anomaly_detector", "congestion_ctrl",
    "coverage_optimizer", "ue_tracker",
]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class Sample:
    sample_id: str
    xapp_id: str
    role: str
    timestamp: float
    features: List[float]
    label: int              # 0 = benign, 1 = malicious
    attack_category: str    # "" for benign
    attack_type: str        # "" for benign


@dataclass
class EvalMetrics:
    precision: float
    recall: float
    f1: float
    auc_roc: float
    auprc: float
    fpr: float              # false-positive rate
    fnr: float              # false-negative rate
    accuracy: float
    tp: int
    fp: int
    tn: int
    fn: int
    n_total: int


@dataclass
class BenchmarkResult:
    detector_name: str
    overall: EvalMetrics
    per_category: Dict[str, EvalMetrics]
    per_role: Dict[str, EvalMetrics]
    cross_val_f1_scores: List[float]
    cross_val_f1_mean: float
    cross_val_f1_std: float
    mcnemar_vs_threshold: Optional[Dict[str, float]]
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["overall"] = asdict(self.overall)
        d["per_category"] = {k: asdict(v) for k, v in self.per_category.items()}
        d["per_role"] = {k: asdict(v) for k, v in self.per_role.items()}
        return d


# ---------------------------------------------------------------------------
# Dataset generation
# ---------------------------------------------------------------------------

class DatasetGenerator:
    """
    Simulate telemetry time-series for N benign and M malicious xApps
    over T seconds.
    """

    BENIGN_PARAMS: Dict[str, Tuple[float, float]] = {
        # feature: (mean, std)
        "e2_subscription_count":   (10.0, 3.0),
        "e2_control_rate":         (0.3,  0.1),
        "e2_report_rate":          (5.0,  1.5),
        "e2_subscription_rate":    (1.0,  0.5),
        "sdl_read_rate":           (5.0,  2.0),
        "sdl_write_rate":          (0.5,  0.3),
        "sdl_namespace_count":     (2.0,  0.5),
        "cpu_pct":                 (3.0,  1.5),
        "mem_mb":                  (120.0, 30.0),
        "net_kbps":                (200.0, 80.0),
        "timing_regularity":       (0.85, 0.05),
        "burst_ratio":             (1.2,  0.2),
        "subscription_diversity":  (0.2,  0.1),
        "control_to_report_ratio": (0.06, 0.02),
        "api_error_rate":          (0.01, 0.005),
        "inter_arrival_cv":        (0.15, 0.05),
        "namespace_write_entropy": (0.5,  0.2),
        "peak_cpu_pct":            (8.0,  3.0),
        "off_hours_activity":      (0.1,  0.05),
        "lateral_access_score":    (0.05, 0.03),
    }

    ATTACK_DELTAS: Dict[str, Dict[str, float]] = {
        "reconnaissance": {
            "e2_subscription_count": 60.0,
            "subscription_diversity": 0.7,
            "e2_subscription_rate": 15.0,
        },
        "resource_abuse": {
            "cpu_pct": 82.0,
            "peak_cpu_pct": 97.0,
            "mem_mb": 1100.0,
        },
        "data_exfiltration": {
            "sdl_read_rate": 120.0,
            "net_kbps": 6000.0,
            "sdl_write_rate": 55.0,
        },
        "manipulation": {
            "e2_control_rate": 25.0,
            "control_to_report_ratio": 8.0,
            "namespace_write_entropy": 3.0,
        },
        "persistence": {
            "off_hours_activity": 0.75,
            "timing_regularity": 0.2,
        },
        "lateral_movement": {
            "lateral_access_score": 0.85,
            "sdl_namespace_count": 10.0,
        },
    }

    def __init__(self, seed: int = 42) -> None:
        self.rng = np.random.default_rng(seed)

    def generate(
        self,
        n_benign: int,
        n_malicious: int,
        duration_sec: int,
        sample_interval_sec: int = 10,
    ) -> List[Sample]:
        samples: List[Sample] = []
        start_ts = time.time()

        # Benign xApps
        for i in range(n_benign):
            xapp_id = f"benign_xapp_{i:03d}"
            role = XAPP_ROLES[i % len(XAPP_ROLES)]
            for t in range(0, duration_sec, sample_interval_sec):
                ts = start_ts + t
                fv = self._sample_benign(role)
                samples.append(
                    Sample(
                        sample_id=f"{xapp_id}_{t}",
                        xapp_id=xapp_id,
                        role=role,
                        timestamp=ts,
                        features=fv.tolist(),
                        label=0,
                        attack_category="",
                        attack_type="",
                    )
                )

        # Malicious xApps
        for i in range(n_malicious):
            xapp_id = f"malicious_xapp_{i:03d}"
            role = XAPP_ROLES[i % len(XAPP_ROLES)]
            category = ATTACK_CATEGORIES[i % len(ATTACK_CATEGORIES)]
            # Attacks begin after a benign warm-up period
            attack_start = self.rng.integers(10, max(11, duration_sec // 3))
            for t in range(0, duration_sec, sample_interval_sec):
                ts = start_ts + t
                is_attack = t >= attack_start
                fv = (
                    self._sample_malicious(role, category)
                    if is_attack
                    else self._sample_benign(role)
                )
                samples.append(
                    Sample(
                        sample_id=f"{xapp_id}_{t}",
                        xapp_id=xapp_id,
                        role=role,
                        timestamp=ts,
                        features=fv.tolist(),
                        label=1 if is_attack else 0,
                        attack_category=category if is_attack else "",
                        attack_type=f"attack_{category}" if is_attack else "",
                    )
                )

        # Shuffle and return
        indices = self.rng.permutation(len(samples))
        return [samples[i] for i in indices]

    def _sample_benign(self, role: str) -> np.ndarray:
        """Sample a benign feature vector with per-role noise."""
        fv = np.zeros(len(FEATURE_NAMES))
        for j, fname in enumerate(FEATURE_NAMES):
            mu, sigma = self.BENIGN_PARAMS[fname]
            fv[j] = max(0.0, self.rng.normal(mu, sigma))
        return fv

    def _sample_malicious(self, role: str, category: str) -> np.ndarray:
        fv = self._sample_benign(role)
        deltas = self.ATTACK_DELTAS.get(category, {})
        for j, fname in enumerate(FEATURE_NAMES):
            if fname in deltas:
                fv[j] = max(0.0, deltas[fname] + self.rng.normal(0, deltas[fname] * 0.05))
        return fv


# ---------------------------------------------------------------------------
# Baseline detectors
# ---------------------------------------------------------------------------

class ThresholdOnlyDetector:
    """Simple threshold on cpu_pct + e2_control_rate."""

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        cpu_idx = FEATURE_NAMES.index("cpu_pct")
        ctrl_idx = FEATURE_NAMES.index("e2_control_rate")
        scores = np.clip(
            (X[:, cpu_idx] / 100.0 * 0.5) + (X[:, ctrl_idx] / 30.0 * 0.5), 0, 1
        )
        return np.column_stack([1 - scores, scores])

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.predict_proba(X)[:, 1] >= 0.5).astype(int)


class RuleOnlyDetector:
    """Fires if more than 2 features exceed mean+2std thresholds."""

    THRESHOLDS = {
        "e2_subscription_count": 40,
        "cpu_pct": 60,
        "sdl_write_rate": 30,
        "net_kbps": 3000,
        "e2_control_rate": 15,
    }

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        scores = np.zeros(len(X))
        for fname, thresh in self.THRESHOLDS.items():
            idx = FEATURE_NAMES.index(fname)
            scores += (X[:, idx] > thresh).astype(float)
        scores = np.clip(scores / len(self.THRESHOLDS), 0, 1)
        return np.column_stack([1 - scores, scores])

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.predict_proba(X)[:, 1] >= 0.4).astype(int)


# ---------------------------------------------------------------------------
# Metrics computation
# ---------------------------------------------------------------------------

def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
) -> EvalMetrics:
    from sklearn.metrics import (  # type: ignore
        precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score,
        confusion_matrix,
    )

    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    accuracy = float(((y_pred == y_true).sum()) / len(y_true))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    try:
        auc_roc = float(roc_auc_score(y_true, y_score))
    except ValueError:
        auc_roc = 0.5
    try:
        auprc = float(average_precision_score(y_true, y_score))
    except ValueError:
        auprc = float(y_true.mean())

    return EvalMetrics(
        precision=precision, recall=recall, f1=f1,
        auc_roc=auc_roc, auprc=auprc,
        fpr=fpr, fnr=fnr, accuracy=accuracy,
        tp=tp, fp=fp, tn=tn, fn=fn, n_total=len(y_true),
    )


def _mcnemar_test(
    y_true: np.ndarray,
    pred_a: np.ndarray,
    pred_b: np.ndarray,
) -> Dict[str, float]:
    """McNemar's test comparing two binary classifiers."""
    from scipy.stats import chi2  # type: ignore

    b = int(((pred_a == 1) & (pred_b == 0) & (y_true == 1)).sum() +
            ((pred_a == 0) & (pred_b == 1) & (y_true == 0)).sum())
    c = int(((pred_a == 0) & (pred_b == 1) & (y_true == 1)).sum() +
            ((pred_a == 1) & (pred_b == 0) & (y_true == 0)).sum())

    if (b + c) == 0:
        return {"statistic": 0.0, "p_value": 1.0, "significant": False}

    statistic = (abs(b - c) - 1) ** 2 / (b + c)
    p_value = float(1 - chi2.cdf(statistic, df=1))
    return {
        "statistic": round(statistic, 4),
        "p_value": round(p_value, 4),
        "significant": p_value < 0.05,
    }


# ---------------------------------------------------------------------------
# Benchmark runner
# ---------------------------------------------------------------------------

class BenchmarkSuite:
    """
    Orchestrates dataset generation, temporal train/test split,
    cross-validation, baseline comparison, and result export.
    """

    def __init__(
        self,
        n_benign: int = 25,
        n_malicious: int = 10,
        duration_sec: int = 300,
        sample_interval_sec: int = 10,
        n_cv_folds: int = 5,
        seed: int = 42,
    ) -> None:
        self.n_benign = n_benign
        self.n_malicious = n_malicious
        self.duration_sec = duration_sec
        self.sample_interval_sec = sample_interval_sec
        self.n_cv_folds = n_cv_folds
        self.seed = seed
        self.generator = DatasetGenerator(seed=seed)
        self.rng = np.random.default_rng(seed)

    def _samples_to_arrays(
        self, samples: List[Sample]
    ) -> Tuple[np.ndarray, np.ndarray, List[str], List[str]]:
        X = np.array([s.features for s in samples])
        y = np.array([s.label for s in samples])
        cats = [s.attack_category for s in samples]
        roles = [s.role for s in samples]
        return X, y, cats, roles

    def _temporal_split(
        self,
        samples: List[Sample],
        test_ratio: float = 0.3,
    ) -> Tuple[List[Sample], List[Sample]]:
        """Sort by timestamp, use last ``test_ratio`` fraction as test set."""
        sorted_s = sorted(samples, key=lambda s: s.timestamp)
        split = int(len(sorted_s) * (1 - test_ratio))
        return sorted_s[:split], sorted_s[split:]

    def _cv_folds(
        self,
        samples: List[Sample],
        n_folds: int,
    ) -> List[Tuple[List[Sample], List[Sample]]]:
        """
        Role-stratified cross-validation splits.
        Each fold uses a different subset of xApp roles as the test set.
        """
        roles = list({s.role for s in samples})
        self.rng.shuffle(roles)
        role_chunks = [roles[i::n_folds] for i in range(n_folds)]
        folds = []
        for test_roles in role_chunks:
            test_roles_set = set(test_roles)
            train = [s for s in samples if s.role not in test_roles_set]
            test = [s for s in samples if s.role in test_roles_set]
            if train and test:
                folds.append((train, test))
        return folds

    def run(
        self,
        model,
        detector_name: str = "ML+Rules",
        output_dir: Optional[Path] = None,
    ) -> BenchmarkResult:
        """
        Full benchmark run.

        Parameters
        ----------
        model:
            A scikit-learn–compatible classifier with ``predict_proba`` and
            ``predict`` methods.
        detector_name:
            Label for this detector in reports.
        output_dir:
            If given, write CSV and JSON results here.
        """
        logger.info("Generating dataset (%d benign, %d malicious, %ds)...",
                    self.n_benign, self.n_malicious, self.duration_sec)
        samples = self.generator.generate(
            self.n_benign, self.n_malicious,
            self.duration_sec, self.sample_interval_sec,
        )

        train_samples, test_samples = self._temporal_split(samples)
        X_train, y_train, _, _ = self._samples_to_arrays(train_samples)
        X_test,  y_test,  cats_test, roles_test = self._samples_to_arrays(test_samples)

        logger.info("Training %s on %d samples, testing on %d...",
                    detector_name, len(X_train), len(X_test))
        model.fit(X_train, y_train)

        y_pred  = model.predict(X_test)
        y_score = model.predict_proba(X_test)[:, 1]

        overall = _compute_metrics(y_test, y_pred, y_score)

        # Per-category metrics
        per_category: Dict[str, EvalMetrics] = {}
        for cat in ATTACK_CATEGORIES:
            mask = np.array([c == cat or (c == "" and y_test[i] == 0)
                             for i, c in enumerate(cats_test)])
            if mask.sum() >= 2:
                per_category[cat] = _compute_metrics(
                    y_test[mask], y_pred[mask], y_score[mask]
                )

        # Per-role metrics
        per_role: Dict[str, EvalMetrics] = {}
        for role in XAPP_ROLES:
            mask = np.array([r == role for r in roles_test])
            if mask.sum() >= 2 and y_test[mask].sum() > 0:
                per_role[role] = _compute_metrics(
                    y_test[mask], y_pred[mask], y_score[mask]
                )

        # Cross-validation
        cv_f1_scores = self._cross_validate(model, samples)

        # Baseline comparison & McNemar test
        threshold_detector = ThresholdOnlyDetector()
        pred_threshold = threshold_detector.predict(X_test)
        mcnemar = _mcnemar_test(y_test, y_pred, pred_threshold)

        result = BenchmarkResult(
            detector_name=detector_name,
            overall=overall,
            per_category=per_category,
            per_role=per_role,
            cross_val_f1_scores=cv_f1_scores,
            cross_val_f1_mean=float(np.mean(cv_f1_scores)),
            cross_val_f1_std=float(np.std(cv_f1_scores)),
            mcnemar_vs_threshold=mcnemar,
            metadata={
                "n_train": len(X_train),
                "n_test": len(X_test),
                "n_benign": self.n_benign,
                "n_malicious": self.n_malicious,
                "duration_sec": self.duration_sec,
            },
        )

        if output_dir:
            self._export(result, Path(output_dir))

        return result

    def run_baselines(
        self,
        X_test: np.ndarray,
        y_test: np.ndarray,
    ) -> Dict[str, EvalMetrics]:
        results = {}
        for name, det in [
            ("threshold_only", ThresholdOnlyDetector()),
            ("rule_only", RuleOnlyDetector()),
        ]:
            y_pred = det.predict(X_test)
            y_score = det.predict_proba(X_test)[:, 1]
            results[name] = _compute_metrics(y_test, y_pred, y_score)
        return results

    def _cross_validate(self, model, samples: List[Sample]) -> List[float]:
        from sklearn.base import clone  # type: ignore
        folds = self._cv_folds(samples, self.n_cv_folds)
        f1_scores = []
        for train_s, test_s in folds:
            X_tr, y_tr, _, _ = self._samples_to_arrays(train_s)
            X_te, y_te, _, _ = self._samples_to_arrays(test_s)
            m = clone(model)
            m.fit(X_tr, y_tr)
            y_pred = m.predict(X_te)
            from sklearn.metrics import f1_score  # type: ignore
            f1_scores.append(float(f1_score(y_te, y_pred, zero_division=0)))
        return f1_scores

    def _export(self, result: BenchmarkResult, output_dir: Path) -> None:
        output_dir.mkdir(parents=True, exist_ok=True)
        # JSON
        json_path = output_dir / f"benchmark_{result.detector_name}.json"
        json_path.write_text(json.dumps(result.to_dict(), indent=2))
        logger.info("JSON results written to %s", json_path)
        # CSV
        csv_path = output_dir / f"benchmark_{result.detector_name}.csv"
        with csv_path.open("w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "metric", "precision", "recall", "f1",
                "auc_roc", "auprc", "fpr", "fnr", "accuracy",
            ])
            o = result.overall
            writer.writerow([
                "overall", o.precision, o.recall, o.f1,
                o.auc_roc, o.auprc, o.fpr, o.fnr, o.accuracy,
            ])
            for cat, m in result.per_category.items():
                writer.writerow([
                    f"cat_{cat}", m.precision, m.recall, m.f1,
                    m.auc_roc, m.auprc, m.fpr, m.fnr, m.accuracy,
                ])
        logger.info("CSV results written to %s", csv_path)

    def print_summary(self, result: BenchmarkResult) -> None:
        o = result.overall
        print(f"\n{'=' * 60}")
        print(f"Benchmark: {result.detector_name}")
        print(f"{'=' * 60}")
        print(f"  Precision : {o.precision:.4f}")
        print(f"  Recall    : {o.recall:.4f}")
        print(f"  F1        : {o.f1:.4f}")
        print(f"  AUC-ROC   : {o.auc_roc:.4f}")
        print(f"  AUPRC     : {o.auprc:.4f}")
        print(f"  FPR       : {o.fpr:.4f}")
        print(f"  FNR       : {o.fnr:.4f}")
        print(f"  CV F1     : {result.cross_val_f1_mean:.4f} ± {result.cross_val_f1_std:.4f}")
        if result.mcnemar_vs_threshold:
            m = result.mcnemar_vs_threshold
            sig = "YES" if m["significant"] else "NO"
            print(f"  McNemar vs threshold: p={m['p_value']:.4f} significant={sig}")
        print()
        print("Per-category F1:")
        for cat, m in result.per_category.items():
            print(f"  {cat:<22}: {m.f1:.4f}  (recall={m.recall:.4f})")
