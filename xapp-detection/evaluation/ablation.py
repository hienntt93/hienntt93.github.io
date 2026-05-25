"""
Ablation study framework for O-RAN xApp security detection.

Tests system performance when individual telemetry sources or components are
removed, measures detection latency and CPU overhead, and evaluates
scalability from 10 to 50 xApps.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from evaluation.benchmark import (
    DatasetGenerator,
    FEATURE_NAMES,
    XAPP_ROLES,
    ATTACK_CATEGORIES,
    _compute_metrics,
    EvalMetrics,
    Sample,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Feature groups (which indices belong to each telemetry source)
# ---------------------------------------------------------------------------

E2_FEATURES = [
    "e2_subscription_count", "e2_control_rate", "e2_report_rate",
    "e2_subscription_rate", "subscription_diversity", "control_to_report_ratio",
]
RESOURCE_FEATURES = [
    "cpu_pct", "mem_mb", "net_kbps", "peak_cpu_pct",
]
TIMING_FEATURES = [
    "timing_regularity", "burst_ratio", "inter_arrival_cv", "off_hours_activity",
]
SDL_FEATURES = [
    "sdl_read_rate", "sdl_write_rate", "sdl_namespace_count",
    "namespace_write_entropy", "lateral_access_score",
]


def _feature_indices(names: List[str]) -> List[int]:
    return [FEATURE_NAMES.index(n) for n in names if n in FEATURE_NAMES]


E2_IDX      = _feature_indices(E2_FEATURES)
RESOURCE_IDX = _feature_indices(RESOURCE_FEATURES)
TIMING_IDX  = _feature_indices(TIMING_FEATURES)
SDL_IDX     = _feature_indices(SDL_FEATURES)


# ---------------------------------------------------------------------------
# Ablation variant definitions
# ---------------------------------------------------------------------------

@dataclass
class AblationVariant:
    name: str
    description: str
    masked_indices: List[int] = field(default_factory=list)  # set to zero
    use_ml: bool = True
    use_rules: bool = True
    use_profile: bool = True


ABLATION_VARIANTS: List[AblationVariant] = [
    AblationVariant(
        name="full_system",
        description="Full system with all telemetry and both ML + rules",
    ),
    AblationVariant(
        name="no_e2_telemetry",
        description="E2 telemetry features zeroed out",
        masked_indices=E2_IDX,
    ),
    AblationVariant(
        name="no_resource_telemetry",
        description="CPU/memory/network features zeroed out",
        masked_indices=RESOURCE_IDX,
    ),
    AblationVariant(
        name="no_timing_features",
        description="Timing and periodicity features zeroed out",
        masked_indices=TIMING_IDX,
    ),
    AblationVariant(
        name="no_sdl_features",
        description="SDL read/write/namespace features zeroed out",
        masked_indices=SDL_IDX,
    ),
    AblationVariant(
        name="rules_only",
        description="ML disabled; rule engine only",
        use_ml=False,
        use_rules=True,
    ),
    AblationVariant(
        name="ml_only",
        description="Rule engine disabled; ML only",
        use_ml=True,
        use_rules=False,
    ),
    AblationVariant(
        name="no_profile_context",
        description="Behavioural profile baselines not used",
        use_profile=False,
    ),
]


# ---------------------------------------------------------------------------
# Result structures
# ---------------------------------------------------------------------------

@dataclass
class AblationResult:
    variant_name: str
    description: str
    metrics: EvalMetrics
    mean_detection_latency_ms: float
    p95_detection_latency_ms: float
    cpu_overhead_pct: float
    memory_overhead_mb: float


@dataclass
class ScalabilityResult:
    n_xapps: int
    mean_eval_latency_ms: float
    p99_eval_latency_ms: float
    cpu_overhead_pct: float
    throughput_samples_per_sec: float


@dataclass
class AblationReport:
    ablation_results: List[AblationResult]
    scalability_results: List[ScalabilityResult]
    overhead_results: Dict[str, Any]
    summary_table: List[Dict[str, Any]]
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "ablation": [asdict(r) for r in self.ablation_results],
            "scalability": [asdict(r) for r in self.scalability_results],
            "overhead": self.overhead_results,
            "summary_table": self.summary_table,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ---------------------------------------------------------------------------
# Simple rule-only predictor (for ablation use)
# ---------------------------------------------------------------------------

class _SimpleRulePredictor:
    """Threshold-based predictor used when ML is disabled."""

    THRESHOLDS: Dict[str, float] = {
        "e2_subscription_count": 40.0,
        "cpu_pct": 60.0,
        "sdl_write_rate": 30.0,
        "net_kbps": 3000.0,
        "e2_control_rate": 15.0,
        "lateral_access_score": 0.6,
    }

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        scores = np.zeros(len(X))
        for fname, thresh in self.THRESHOLDS.items():
            if fname in FEATURE_NAMES:
                idx = FEATURE_NAMES.index(fname)
                scores += (X[:, idx] > thresh).astype(float)
        scores = np.clip(scores / len(self.THRESHOLDS), 0, 1)
        return np.column_stack([1 - scores, scores])

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.predict_proba(X)[:, 1] >= 0.4).astype(int)

    def fit(self, X: np.ndarray, y: np.ndarray) -> "_SimpleRulePredictor":
        return self  # no training needed


# ---------------------------------------------------------------------------
# Overhead measurement
# ---------------------------------------------------------------------------

def _measure_latency(
    model,
    X: np.ndarray,
    n_repeats: int = 100,
) -> Tuple[float, float]:
    """Return (mean_ms, p95_ms) for a single-sample inference."""
    latencies: List[float] = []
    for _ in range(n_repeats):
        idx = int(np.random.randint(0, len(X)))
        t0 = time.perf_counter()
        model.predict_proba(X[idx : idx + 1])
        latencies.append((time.perf_counter() - t0) * 1000)
    arr = np.array(latencies)
    return float(arr.mean()), float(np.percentile(arr, 95))


def _measure_cpu_overhead(
    model,
    X: np.ndarray,
    n_repeats: int = 200,
) -> float:
    """
    Approximate CPU overhead as fraction of wall-time spent in inference
    vs a baseline no-op, expressed as a percentage.
    """
    try:
        import resource as _resource
        start_ru = _resource.getrusage(_resource.RUSAGE_SELF)
        t_start = time.perf_counter()
        for _ in range(n_repeats):
            idx = int(np.random.randint(0, len(X)))
            model.predict_proba(X[idx : idx + 1])
        elapsed = time.perf_counter() - t_start
        end_ru = _resource.getrusage(_resource.RUSAGE_SELF)
        cpu_used = (end_ru.ru_utime - start_ru.ru_utime) + \
                   (end_ru.ru_stime - start_ru.ru_stime)
        return round(100.0 * cpu_used / max(elapsed, 1e-9), 2)
    except Exception:
        # Fallback: estimate based on inference time
        mean_ms, _ = _measure_latency(model, X, n_repeats=50)
        return round(mean_ms * n_repeats / 1000 * 100, 2)


# ---------------------------------------------------------------------------
# Main ablation study runner
# ---------------------------------------------------------------------------

class AblationStudy:
    """
    Runs ablation experiments across all variants and scalability levels.
    """

    SCALE_LEVELS = [10, 25, 50]

    def __init__(
        self,
        base_model,
        n_benign: int = 25,
        n_malicious: int = 10,
        duration_sec: int = 300,
        sample_interval_sec: int = 10,
        seed: int = 42,
    ) -> None:
        self.base_model = base_model
        self.n_benign = n_benign
        self.n_malicious = n_malicious
        self.duration_sec = duration_sec
        self.sample_interval_sec = sample_interval_sec
        self.seed = seed
        self.gen = DatasetGenerator(seed=seed)

    def run(self, output_dir: Optional[Path] = None) -> AblationReport:
        logger.info("Starting ablation study...")

        # Generate base dataset once
        samples = self.gen.generate(
            self.n_benign, self.n_malicious,
            self.duration_sec, self.sample_interval_sec,
        )
        X_all, y_all = self._to_arrays(samples)

        # Temporal split
        split = int(len(samples) * 0.7)
        samples_sorted = sorted(samples, key=lambda s: s.timestamp)
        train_s, test_s = samples_sorted[:split], samples_sorted[split:]
        X_tr, y_tr = self._to_arrays(train_s)
        X_te, y_te = self._to_arrays(test_s)

        # Train the base model once on the full feature set
        from sklearn.base import clone  # type: ignore
        base = clone(self.base_model)
        base.fit(X_tr, y_tr)

        ablation_results: List[AblationResult] = []
        for variant in ABLATION_VARIANTS:
            logger.info("  Running variant: %s", variant.name)
            result = self._run_variant(
                variant, X_tr.copy(), y_tr, X_te.copy(), y_te
            )
            ablation_results.append(result)

        # Scalability study
        scalability_results = self._run_scalability(base)

        # Overhead study
        overhead = self._run_overhead_study(base, X_te)

        # Summary table
        summary_table = self._build_summary_table(ablation_results)

        report = AblationReport(
            ablation_results=ablation_results,
            scalability_results=scalability_results,
            overhead_results=overhead,
            summary_table=summary_table,
        )

        if output_dir:
            out = Path(output_dir)
            out.mkdir(parents=True, exist_ok=True)
            (out / "ablation_report.json").write_text(report.to_json())
            self._write_table_txt(summary_table, out / "ablation_table.txt")
            logger.info("Ablation report written to %s", out)

        return report

    # ------------------------------------------------------------------
    # Variant runner
    # ------------------------------------------------------------------

    def _run_variant(
        self,
        variant: AblationVariant,
        X_tr: np.ndarray,
        y_tr: np.ndarray,
        X_te: np.ndarray,
        y_te: np.ndarray,
    ) -> AblationResult:
        from sklearn.base import clone  # type: ignore

        # Apply feature masking
        if variant.masked_indices:
            X_tr[:, variant.masked_indices] = 0.0
            X_te[:, variant.masked_indices] = 0.0

        # Choose predictor
        if not variant.use_ml:
            model = _SimpleRulePredictor()
        else:
            model = clone(self.base_model)

        model.fit(X_tr, y_tr)

        # Predictions
        y_pred  = model.predict(X_te)
        y_score = model.predict_proba(X_te)[:, 1]
        metrics = _compute_metrics(y_te, y_pred, y_score)

        # Detection latency: simulate "time from attack start to detection"
        latencies = self._simulate_detection_latency(model, X_te, y_te)
        mean_lat = float(np.mean(latencies)) if latencies else 0.0
        p95_lat  = float(np.percentile(latencies, 95)) if latencies else 0.0

        # CPU and memory overhead
        cpu_oh = _measure_cpu_overhead(model, X_te, n_repeats=100)
        mem_oh = self._estimate_memory_overhead(model)

        return AblationResult(
            variant_name=variant.name,
            description=variant.description,
            metrics=metrics,
            mean_detection_latency_ms=round(mean_lat, 2),
            p95_detection_latency_ms=round(p95_lat, 2),
            cpu_overhead_pct=cpu_oh,
            memory_overhead_mb=mem_oh,
        )

    def _simulate_detection_latency(
        self,
        model,
        X: np.ndarray,
        y: np.ndarray,
        interval_ms: float = 10_000,
    ) -> List[float]:
        """
        For each malicious sample, record the detection latency as the number
        of intervals elapsed until the model first predicts malicious.
        Simulates a sliding window over the test set.
        """
        latencies: List[float] = []
        mal_indices = np.where(y == 1)[0]
        for idx in mal_indices[:50]:  # limit to 50 for speed
            # Check if detected at this step
            prob = float(model.predict_proba(X[idx : idx + 1])[0, 1])
            if prob >= 0.5:
                latencies.append(interval_ms)  # detected immediately
            else:
                # Simulate sliding detection: check subsequent samples
                for delay in range(1, 6):
                    next_idx = min(idx + delay, len(X) - 1)
                    prob2 = float(model.predict_proba(X[next_idx : next_idx + 1])[0, 1])
                    if prob2 >= 0.5:
                        latencies.append(interval_ms * (delay + 1))
                        break
                else:
                    latencies.append(interval_ms * 6)  # not detected
        return latencies

    def _estimate_memory_overhead(self, model) -> float:
        """Estimate model memory footprint in MB via pickle size."""
        try:
            import pickle
            size_bytes = len(pickle.dumps(model))
            return round(size_bytes / (1024 * 1024), 3)
        except Exception:
            return 0.0

    # ------------------------------------------------------------------
    # Scalability study
    # ------------------------------------------------------------------

    def _run_scalability(self, model) -> List[ScalabilityResult]:
        results: List[ScalabilityResult] = []
        for n_xapps in self.SCALE_LEVELS:
            logger.info("  Scalability: %d xApps", n_xapps)
            n_mal = max(1, n_xapps // 4)
            n_ben = n_xapps - n_mal
            samples = self.gen.generate(
                n_ben, n_mal, self.duration_sec, self.sample_interval_sec
            )
            X, y = self._to_arrays(samples)

            # Measure batch inference latency
            latencies: List[float] = []
            batch_size = n_xapps
            for start in range(0, min(len(X), 500), batch_size):
                batch = X[start : start + batch_size]
                t0 = time.perf_counter()
                model.predict_proba(batch)
                latencies.append((time.perf_counter() - t0) * 1000)

            arr = np.array(latencies)
            mean_lat = float(arr.mean())
            p99_lat  = float(np.percentile(arr, 99))
            throughput = n_xapps / (mean_lat / 1000) if mean_lat > 0 else 0.0
            cpu_oh = _measure_cpu_overhead(model, X, n_repeats=50)

            results.append(
                ScalabilityResult(
                    n_xapps=n_xapps,
                    mean_eval_latency_ms=round(mean_lat, 2),
                    p99_eval_latency_ms=round(p99_lat, 2),
                    cpu_overhead_pct=cpu_oh,
                    throughput_samples_per_sec=round(throughput, 1),
                )
            )
        return results

    # ------------------------------------------------------------------
    # Overhead study
    # ------------------------------------------------------------------

    def _run_overhead_study(
        self, model, X_test: np.ndarray
    ) -> Dict[str, Any]:
        mean_ms, p95_ms = _measure_latency(model, X_test, n_repeats=200)
        cpu_oh = _measure_cpu_overhead(model, X_test, n_repeats=200)
        mem_oh = self._estimate_memory_overhead(model)
        return {
            "single_inference_mean_ms": round(mean_ms, 3),
            "single_inference_p95_ms": round(p95_ms, 3),
            "cpu_overhead_pct": cpu_oh,
            "model_memory_mb": mem_oh,
            "latency_budget_ok": mean_ms < 100.0,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _to_arrays(
        self, samples: List[Sample]
    ) -> Tuple[np.ndarray, np.ndarray]:
        X = np.array([s.features for s in samples])
        y = np.array([s.label for s in samples])
        return X, y

    def _build_summary_table(
        self, results: List[AblationResult]
    ) -> List[Dict[str, Any]]:
        rows = []
        for r in results:
            rows.append({
                "variant": r.variant_name,
                "description": r.description,
                "f1": round(r.metrics.f1, 4),
                "precision": round(r.metrics.precision, 4),
                "recall": round(r.metrics.recall, 4),
                "auc_roc": round(r.metrics.auc_roc, 4),
                "fpr": round(r.metrics.fpr, 4),
                "mean_latency_ms": r.mean_detection_latency_ms,
                "cpu_overhead_pct": r.cpu_overhead_pct,
                "memory_mb": r.memory_overhead_mb,
            })
        return rows

    def _write_table_txt(
        self, table: List[Dict[str, Any]], path: Path
    ) -> None:
        header = (
            f"{'Variant':<30} {'F1':>6} {'Prec':>6} {'Rec':>6} "
            f"{'AUC':>6} {'FPR':>6} {'LatMs':>8} {'CPU%':>6}"
        )
        lines = [header, "-" * len(header)]
        for row in table:
            lines.append(
                f"{row['variant']:<30} {row['f1']:>6.4f} {row['precision']:>6.4f} "
                f"{row['recall']:>6.4f} {row['auc_roc']:>6.4f} {row['fpr']:>6.4f} "
                f"{row['mean_latency_ms']:>8.1f} {row['cpu_overhead_pct']:>6.2f}"
            )
        path.write_text("\n".join(lines))

    def print_report(self, report: AblationReport) -> None:
        print("\n" + "=" * 80)
        print("ABLATION STUDY RESULTS")
        print("=" * 80)
        self._write_table_txt(report.summary_table, Path("/dev/stdout"))

        print("\nSCALABILITY:")
        for s in report.scalability_results:
            print(
                f"  {s.n_xapps:>3} xApps: "
                f"mean={s.mean_eval_latency_ms:.2f}ms  "
                f"p99={s.p99_eval_latency_ms:.2f}ms  "
                f"throughput={s.throughput_samples_per_sec:.1f}/s"
            )

        print("\nOVERALL OVERHEAD:")
        for k, v in report.overhead_results.items():
            print(f"  {k}: {v}")
