"""
Evaluation metrics for O-RAN xApp security detection.

Includes standard classification metrics, detection latency, false-alarm
rate over time, per-role detection rates, overhead metrics, statistical
tests (McNemar, DeLong AUC comparison), and matplotlib visualisation helpers
that return base64-encoded PNG images for dashboard embedding.
"""

from __future__ import annotations

import base64
import io
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ClassificationMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    auc_roc: float
    auprc: float
    fpr: float
    fnr: float
    n_total: int


@dataclass
class LatencyMetrics:
    mean_ms: float
    median_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    samples_measured: int


@dataclass
class OverheadMetrics:
    cpu_overhead_pct: float
    memory_overhead_mb: float
    inference_latency_mean_ms: float
    inference_latency_p99_ms: float
    throughput_samples_per_sec: float


@dataclass
class RoleMetrics:
    role: str
    precision: float
    recall: float
    f1: float
    n_samples: int
    n_malicious: int


@dataclass
class StatTestResult:
    test_name: str
    statistic: float
    p_value: float
    significant: bool
    interpretation: str


# ---------------------------------------------------------------------------
# Classification metrics
# ---------------------------------------------------------------------------

def compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: Optional[np.ndarray] = None,
) -> ClassificationMetrics:
    """Compute all standard binary classification metrics."""
    from sklearn.metrics import (  # type: ignore
        precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score, accuracy_score,
    )

    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)

    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall    = float(recall_score(y_true, y_pred, zero_division=0))
    f1        = float(f1_score(y_true, y_pred, zero_division=0))
    accuracy  = float(accuracy_score(y_true, y_pred))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    if y_score is not None:
        y_score = np.asarray(y_score, dtype=float)
        try:
            auc_roc = float(roc_auc_score(y_true, y_score))
        except ValueError:
            auc_roc = 0.5
        try:
            auprc = float(average_precision_score(y_true, y_score))
        except ValueError:
            auprc = float(y_true.mean())
    else:
        auc_roc = 0.5
        auprc = float(y_true.mean())

    return ClassificationMetrics(
        tp=tp, fp=fp, tn=tn, fn=fn,
        precision=precision, recall=recall, f1=f1,
        accuracy=accuracy, auc_roc=auc_roc, auprc=auprc,
        fpr=fpr, fnr=fnr, n_total=len(y_true),
    )


# ---------------------------------------------------------------------------
# Detection latency
# ---------------------------------------------------------------------------

def compute_detection_latency(
    attack_start_times: List[float],
    detection_times: List[float],
) -> LatencyMetrics:
    """
    Compute statistics on the delay between an xApp becoming malicious and
    the detector first raising an alert.

    Parameters
    ----------
    attack_start_times:
        Unix timestamps when each xApp's attack behaviour began.
    detection_times:
        Unix timestamps when the system first detected each attack.
        Use float('inf') for missed detections.
    """
    if not attack_start_times:
        return LatencyMetrics(0, 0, 0, 0, 0, 0)

    latencies_ms = []
    for t_atk, t_det in zip(attack_start_times, detection_times):
        if t_det < float("inf"):
            latencies_ms.append((t_det - t_atk) * 1000.0)

    if not latencies_ms:
        return LatencyMetrics(
            mean_ms=float("inf"), median_ms=float("inf"),
            p95_ms=float("inf"), p99_ms=float("inf"),
            max_ms=float("inf"), samples_measured=0,
        )

    arr = np.array(latencies_ms)
    return LatencyMetrics(
        mean_ms=float(arr.mean()),
        median_ms=float(np.median(arr)),
        p95_ms=float(np.percentile(arr, 95)),
        p99_ms=float(np.percentile(arr, 99)),
        max_ms=float(arr.max()),
        samples_measured=len(arr),
    )


# ---------------------------------------------------------------------------
# False-alarm rate over time
# ---------------------------------------------------------------------------

def false_alarm_rate_over_time(
    timestamps: List[float],
    y_true: List[int],
    y_pred: List[int],
    window_sec: float = 60.0,
) -> Tuple[List[float], List[float]]:
    """
    Compute false-alarm rate in sliding windows.

    Returns (window_centers, far_values) where FAR = FP / (FP + TN) per window.
    """
    if not timestamps:
        return [], []

    t_arr = np.asarray(timestamps)
    y_t   = np.asarray(y_true, dtype=int)
    y_p   = np.asarray(y_pred, dtype=int)

    t_min, t_max = t_arr.min(), t_arr.max()
    centers: List[float] = []
    far_vals: List[float] = []

    t = t_min + window_sec / 2
    while t <= t_max:
        mask = np.abs(t_arr - t) <= window_sec / 2
        if mask.sum() > 0:
            fp = int(((y_p[mask] == 1) & (y_t[mask] == 0)).sum())
            tn = int(((y_p[mask] == 0) & (y_t[mask] == 0)).sum())
            far = fp / (fp + tn) if (fp + tn) > 0 else 0.0
            centers.append(t)
            far_vals.append(far)
        t += window_sec / 2

    return centers, far_vals


# ---------------------------------------------------------------------------
# Per-role detection rates
# ---------------------------------------------------------------------------

def per_role_metrics(
    roles: List[str],
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> Dict[str, RoleMetrics]:
    """Return per-xApp-role precision, recall, and F1."""
    from sklearn.metrics import precision_score, recall_score, f1_score  # type: ignore

    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    role_arr = np.asarray(roles)

    result: Dict[str, RoleMetrics] = {}
    for role in np.unique(role_arr):
        mask = role_arr == role
        yt = y_true[mask]
        yp = y_pred[mask]
        result[str(role)] = RoleMetrics(
            role=str(role),
            precision=float(precision_score(yt, yp, zero_division=0)),
            recall=float(recall_score(yt, yp, zero_division=0)),
            f1=float(f1_score(yt, yp, zero_division=0)),
            n_samples=int(mask.sum()),
            n_malicious=int(yt.sum()),
        )
    return result


# ---------------------------------------------------------------------------
# Overhead metrics
# ---------------------------------------------------------------------------

def measure_overhead(
    model,
    X: np.ndarray,
    n_repeats: int = 200,
) -> OverheadMetrics:
    """Measure inference latency, CPU usage, and throughput."""
    import tracemalloc

    tracemalloc.start()
    latencies: List[float] = []
    batch_size = min(32, len(X))

    for _ in range(n_repeats):
        idx = int(np.random.randint(0, max(1, len(X) - batch_size)))
        batch = X[idx : idx + batch_size]
        t0 = time.perf_counter()
        model.predict_proba(batch)
        latencies.append((time.perf_counter() - t0) * 1000 / batch_size)

    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    arr = np.array(latencies)
    mean_ms = float(arr.mean())
    p99_ms  = float(np.percentile(arr, 99))

    # CPU overhead: fraction of wall time used
    t_start = time.perf_counter()
    for _ in range(n_repeats):
        model.predict_proba(X[:1])
    elapsed = time.perf_counter() - t_start
    cpu_est = round(min(100.0, mean_ms * n_repeats / (elapsed * 1000) * 100), 2)

    return OverheadMetrics(
        cpu_overhead_pct=cpu_est,
        memory_overhead_mb=round(peak_mem / (1024 * 1024), 3),
        inference_latency_mean_ms=round(mean_ms, 3),
        inference_latency_p99_ms=round(p99_ms, 3),
        throughput_samples_per_sec=round(1000.0 / max(mean_ms, 0.001), 1),
    )


# ---------------------------------------------------------------------------
# Statistical tests
# ---------------------------------------------------------------------------

def mcnemar_test(
    y_true: np.ndarray,
    pred_a: np.ndarray,
    pred_b: np.ndarray,
    label_a: str = "A",
    label_b: str = "B",
) -> StatTestResult:
    """McNemar's test comparing two binary classifiers on the same test set."""
    from scipy.stats import chi2  # type: ignore

    y_true = np.asarray(y_true, dtype=int)
    pred_a = np.asarray(pred_a, dtype=int)
    pred_b = np.asarray(pred_b, dtype=int)

    correct_a = (pred_a == y_true)
    correct_b = (pred_b == y_true)

    b = int(( correct_a & ~correct_b).sum())
    c = int((~correct_a &  correct_b).sum())

    if (b + c) == 0:
        return StatTestResult("McNemar", 0.0, 1.0, False,
                              f"{label_a} and {label_b} make identical errors.")

    statistic = (abs(b - c) - 1) ** 2 / (b + c)
    p_value   = float(1 - chi2.cdf(statistic, df=1))
    sig = p_value < 0.05
    interp = (
        f"{label_a} and {label_b} differ significantly (p={p_value:.4f})."
        if sig else
        f"No significant difference between {label_a} and {label_b} (p={p_value:.4f})."
    )
    return StatTestResult("McNemar", round(statistic, 4), round(p_value, 6), sig, interp)


def delong_auc_test(
    y_true: np.ndarray,
    score_a: np.ndarray,
    score_b: np.ndarray,
    label_a: str = "A",
    label_b: str = "B",
) -> StatTestResult:
    """
    DeLong test for comparing two AUC values on the same test set.

    Implements the variance estimator from DeLong et al. (1988).
    """
    from scipy.stats import norm  # type: ignore
    from sklearn.metrics import roc_auc_score  # type: ignore

    y_true  = np.asarray(y_true,  dtype=float)
    score_a = np.asarray(score_a, dtype=float)
    score_b = np.asarray(score_b, dtype=float)

    auc_a = float(roc_auc_score(y_true, score_a))
    auc_b = float(roc_auc_score(y_true, score_b))

    pos_mask = y_true == 1
    neg_mask = y_true == 0
    n_pos = pos_mask.sum()
    n_neg = neg_mask.sum()

    if n_pos == 0 or n_neg == 0:
        return StatTestResult("DeLong", 0.0, 1.0, False, "Cannot compute — one class absent.")

    def _placement(scores: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        v10 = np.array([
            np.mean(scores[pos_mask] > s) + 0.5 * np.mean(scores[pos_mask] == s)
            for s in scores[neg_mask]
        ])
        v01 = np.array([
            np.mean(scores[neg_mask] < s) + 0.5 * np.mean(scores[neg_mask] == s)
            for s in scores[pos_mask]
        ])
        return v10, v01

    v10_a, v01_a = _placement(score_a)
    v10_b, v01_b = _placement(score_b)

    var_a = (np.var(v10_a) / n_neg + np.var(v01_a) / n_pos)
    var_b = (np.var(v10_b) / n_neg + np.var(v01_b) / n_pos)
    cov   = (np.cov(v10_a, v10_b)[0, 1] / n_neg +
             np.cov(v01_a, v01_b)[0, 1] / n_pos)

    var_diff = var_a + var_b - 2 * cov
    if var_diff <= 0:
        return StatTestResult("DeLong", 0.0, 1.0, False, "Variance estimate non-positive.")

    z = (auc_a - auc_b) / np.sqrt(var_diff)
    p_value = float(2 * (1 - norm.cdf(abs(z))))
    sig = p_value < 0.05
    interp = (
        f"{label_a} (AUC={auc_a:.4f}) vs {label_b} (AUC={auc_b:.4f}): "
        f"{'significantly different' if sig else 'not significantly different'} "
        f"(p={p_value:.4f})."
    )
    return StatTestResult("DeLong", round(float(z), 4), round(p_value, 6), sig, interp)


# ---------------------------------------------------------------------------
# Visualisation helpers — return base64-encoded PNG
# ---------------------------------------------------------------------------

def _fig_to_b64(fig) -> str:
    import matplotlib  # type: ignore
    matplotlib.use("Agg")
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=100)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode("utf-8")


def plot_roc_curve(
    y_true: np.ndarray,
    y_score: np.ndarray,
    label: str = "Detector",
) -> str:
    """Return ROC curve as base64 PNG."""
    import matplotlib.pyplot as plt  # type: ignore
    from sklearn.metrics import roc_curve, roc_auc_score  # type: ignore

    fpr, tpr, _ = roc_curve(y_true, y_score)
    auc = roc_auc_score(y_true, y_score)

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(fpr, tpr, label=f"{label} (AUC={auc:.3f})")
    ax.plot([0, 1], [0, 1], "k--", alpha=0.5)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve")
    ax.legend()
    b64 = _fig_to_b64(fig)
    plt.close(fig)
    return b64


def plot_precision_recall_curve(
    y_true: np.ndarray,
    y_score: np.ndarray,
    label: str = "Detector",
) -> str:
    """Return Precision-Recall curve as base64 PNG."""
    import matplotlib.pyplot as plt  # type: ignore
    from sklearn.metrics import precision_recall_curve, average_precision_score  # type: ignore

    precision, recall, _ = precision_recall_curve(y_true, y_score)
    ap = average_precision_score(y_true, y_score)

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(recall, precision, label=f"{label} (AP={ap:.3f})")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Precision-Recall Curve")
    ax.legend()
    b64 = _fig_to_b64(fig)
    plt.close(fig)
    return b64


def plot_confusion_matrix(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: Optional[List[str]] = None,
) -> str:
    """Return confusion matrix heatmap as base64 PNG."""
    import matplotlib.pyplot as plt  # type: ignore
    from sklearn.metrics import confusion_matrix  # type: ignore

    cm = confusion_matrix(y_true, y_pred)
    labels = class_names or ["Benign", "Malicious"]

    fig, ax = plt.subplots(figsize=(4, 4))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Confusion Matrix")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    plt.colorbar(im, ax=ax)
    b64 = _fig_to_b64(fig)
    plt.close(fig)
    return b64


def plot_far_over_time(
    centers: List[float],
    far_vals: List[float],
) -> str:
    """Return false-alarm-rate-over-time chart as base64 PNG."""
    import matplotlib.pyplot as plt  # type: ignore

    fig, ax = plt.subplots(figsize=(6, 3))
    ax.plot(centers, far_vals, marker="o", linewidth=1)
    ax.axhline(0.05, color="red", linestyle="--", alpha=0.7, label="5 % target")
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("False Alarm Rate")
    ax.set_title("False Alarm Rate Over Time")
    ax.legend()
    b64 = _fig_to_b64(fig)
    plt.close(fig)
    return b64


def plot_ablation_bar(
    variant_names: List[str],
    f1_scores: List[float],
) -> str:
    """Return ablation bar chart as base64 PNG."""
    import matplotlib.pyplot as plt  # type: ignore

    fig, ax = plt.subplots(figsize=(8, 4))
    y_pos = range(len(variant_names))
    bars = ax.barh(list(y_pos), f1_scores, color="steelblue")
    ax.set_yticks(list(y_pos))
    ax.set_yticklabels(variant_names, fontsize=8)
    ax.set_xlabel("F1 Score")
    ax.set_title("Ablation Study — F1 per Variant")
    ax.set_xlim(0, 1.0)
    for bar, f1 in zip(bars, f1_scores):
        ax.text(f1 + 0.01, bar.get_y() + bar.get_height() / 2,
                f"{f1:.3f}", va="center", fontsize=7)
    fig.tight_layout()
    b64 = _fig_to_b64(fig)
    plt.close(fig)
    return b64


def build_metrics_dashboard_payload(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
    roles: Optional[List[str]] = None,
    timestamps: Optional[List[float]] = None,
) -> Dict[str, Any]:
    """
    Build a comprehensive metrics payload (with embedded charts) suitable for
    the dashboard /api/metrics endpoint.
    """
    metrics = compute_classification_metrics(y_true, y_pred, y_score)

    payload: Dict[str, Any] = {
        "timestamp": time.time(),
        "metrics": {
            "precision": round(metrics.precision, 4),
            "recall": round(metrics.recall, 4),
            "f1": round(metrics.f1, 4),
            "auc_roc": round(metrics.auc_roc, 4),
            "auprc": round(metrics.auprc, 4),
            "fpr": round(metrics.fpr, 4),
            "fnr": round(metrics.fnr, 4),
            "accuracy": round(metrics.accuracy, 4),
            "tp": metrics.tp, "fp": metrics.fp,
            "tn": metrics.tn, "fn": metrics.fn,
        },
        "charts": {},
    }

    try:
        payload["charts"]["roc"] = plot_roc_curve(y_true, y_score)
        payload["charts"]["prc"] = plot_precision_recall_curve(y_true, y_score)
        payload["charts"]["confusion"] = plot_confusion_matrix(y_true, y_pred)
    except Exception as exc:
        logger.warning("Could not generate charts: %s", exc)

    if roles is not None:
        role_m = per_role_metrics(roles, y_true, y_pred)
        payload["per_role"] = {
            r: {"precision": m.precision, "recall": m.recall, "f1": m.f1}
            for r, m in role_m.items()
        }

    if timestamps is not None:
        centers, far_vals = false_alarm_rate_over_time(timestamps, y_true.tolist(), y_pred.tolist())
        payload["far_over_time"] = {
            "timestamps": centers,
            "far_values": far_vals,
        }
        try:
            payload["charts"]["far"] = plot_far_over_time(centers, far_vals)
        except Exception:
            pass

    return payload
