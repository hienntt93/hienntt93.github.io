"""
SHAP-based explainability system for O-RAN xApp security detection.

Provides feature attribution, human-readable explanations, counterfactual
reasoning, and confidence intervals for each detection decision.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Feature metadata
# ---------------------------------------------------------------------------

FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "e2_subscription_count":   "number of active E2 subscriptions",
    "e2_control_rate":         "E2 control messages per second",
    "e2_report_rate":          "E2 report messages per second",
    "e2_subscription_rate":    "new subscriptions per minute",
    "sdl_read_rate":           "SDL reads per second",
    "sdl_write_rate":          "SDL writes per second",
    "sdl_namespace_count":     "distinct SDL namespaces accessed",
    "cpu_pct":                 "CPU usage percentage",
    "mem_mb":                  "memory usage in MB",
    "net_kbps":                "network throughput in kbps",
    "timing_regularity":       "periodicity regularity score (0-1)",
    "burst_ratio":             "burst-to-baseline traffic ratio",
    "subscription_diversity":  "variety of subscription service models",
    "control_to_report_ratio": "ratio of control to report messages",
    "api_error_rate":          "fraction of API calls resulting in errors",
    "inter_arrival_cv":        "coefficient of variation of message inter-arrivals",
    "namespace_write_entropy": "Shannon entropy over namespace write distribution",
    "peak_cpu_pct":            "peak CPU spike in observation window",
    "off_hours_activity":      "fraction of activity outside normal hours",
    "lateral_access_score":    "cross-xApp namespace access score",
}


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FeatureAttribution:
    feature: str
    shap_value: float
    feature_value: float
    base_value: float
    description: str
    human_direction: str   # "higher than normal" | "lower than normal"
    impact_label: str      # "high" | "medium" | "low"


@dataclass
class CounterfactualFeature:
    feature: str
    current_value: float
    required_value: float
    change_direction: str   # "reduce" | "increase"
    change_magnitude: float


@dataclass
class ExplanationResult:
    xapp_id: str
    timestamp: float
    prediction: str                     # "benign" | "suspicious" | "malicious"
    confidence: float
    shap_base_value: float
    top_attributions: List[FeatureAttribution]
    summary_sentence: str
    why_malicious: List[str]
    counterfactuals: List[CounterfactualFeature]
    confidence_interval: Tuple[float, float]
    feature_importance_rank: List[str]
    raw_shap_values: List[float]
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["top_attributions"] = [asdict(a) for a in self.top_attributions]
        d["counterfactuals"] = [asdict(c) for c in self.counterfactuals]
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ---------------------------------------------------------------------------
# Core explainer
# ---------------------------------------------------------------------------

class XAppExplainer:
    """
    SHAP-based explainability engine for xApp detection decisions.

    Uses TreeExplainer when the underlying model is a RandomForest / tree
    ensemble, falling back to a gradient-approximation when SHAP is absent.
    """

    N_BOOTSTRAP = 50          # samples for bootstrap confidence intervals
    TOP_K_FEATURES = 5        # features shown in the main explanation
    CF_SEARCH_STEPS = 20      # binary-search steps for counterfactuals

    def __init__(
        self,
        model,
        feature_names: List[str],
        background_data: Optional[np.ndarray] = None,
        class_names: Optional[List[str]] = None,
    ) -> None:
        self.model = model
        self.feature_names = feature_names
        self.background_data = background_data
        self.class_names = class_names or ["benign", "malicious"]
        self._shap_explainer = None
        self._explainer_type: str = "none"
        self._initialize_explainer()

    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------

    def _initialize_explainer(self) -> None:
        try:
            import shap  # type: ignore

            tree_types = {
                "RandomForestClassifier",
                "GradientBoostingClassifier",
                "ExtraTreesClassifier",
                "DecisionTreeClassifier",
                "XGBClassifier",
                "LGBMClassifier",
            }
            model_type = type(self.model).__name__

            if model_type in tree_types:
                self._shap_explainer = shap.TreeExplainer(self.model)
                self._explainer_type = "tree"
                logger.info("Initialized SHAP TreeExplainer for %s", model_type)
            else:
                bg = (
                    shap.sample(self.background_data, min(100, len(self.background_data)))
                    if self.background_data is not None
                    else np.zeros((1, len(self.feature_names)))
                )
                self._shap_explainer = shap.KernelExplainer(
                    self.model.predict_proba, bg
                )
                self._explainer_type = "kernel"
                logger.info("Initialized SHAP KernelExplainer for %s", model_type)

        except ImportError:
            logger.warning("shap not installed — using gradient-approximation fallback")
            self._explainer_type = "gradient_approx"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def explain(
        self,
        xapp_id: str,
        feature_vector: np.ndarray,
        profile_baseline: Optional[Dict[str, float]] = None,
    ) -> ExplanationResult:
        """
        Generate a full explanation for a single xApp observation.

        Parameters
        ----------
        xapp_id:
            Identifier of the xApp being explained.
        feature_vector:
            1-D array of feature values (same order as ``feature_names``).
        profile_baseline:
            Optional dict mapping feature name -> expected baseline value from
            the xApp's behavioural profile.
        """
        t0 = time.time()
        x = np.asarray(feature_vector, dtype=float).reshape(1, -1)

        # Raw model prediction
        proba = self.model.predict_proba(x)[0]
        malicious_idx = (
            1 if len(proba) == 2
            else self.class_names.index("malicious")
        )
        confidence = float(proba[malicious_idx])
        prediction = self._confidence_to_label(confidence)

        # SHAP values
        shap_values, base_value = self._compute_shap(x, malicious_idx)

        # Bootstrap confidence interval on the malicious probability
        ci = self._bootstrap_confidence_interval(x, malicious_idx)

        # Build per-feature attribution objects
        attributions = self._build_attributions(
            shap_values, feature_vector, profile_baseline
        )

        # Top-K features by absolute SHAP magnitude
        top_k = sorted(
            attributions, key=lambda a: abs(a.shap_value), reverse=True
        )[: self.TOP_K_FEATURES]

        # Human-readable summaries
        summary = self._build_summary(xapp_id, prediction, confidence, top_k)
        why_malicious = self._build_why_malicious(top_k, prediction)
        counterfactuals = self._build_counterfactuals(
            x, feature_vector, shap_values, confidence, malicious_idx
        )

        rank = [
            a.feature
            for a in sorted(
                attributions, key=lambda a: abs(a.shap_value), reverse=True
            )
        ]

        logger.debug("Explanation for %s done in %.3fs", xapp_id, time.time() - t0)

        return ExplanationResult(
            xapp_id=xapp_id,
            timestamp=time.time(),
            prediction=prediction,
            confidence=confidence,
            shap_base_value=float(base_value),
            top_attributions=top_k,
            summary_sentence=summary,
            why_malicious=why_malicious,
            counterfactuals=counterfactuals,
            confidence_interval=ci,
            feature_importance_rank=rank,
            raw_shap_values=shap_values.tolist(),
            metadata={"explainer_type": self._explainer_type},
        )

    def explain_batch(
        self,
        records: List[Tuple[str, np.ndarray]],
        profile_baselines: Optional[Dict[str, Dict[str, float]]] = None,
    ) -> List[ExplanationResult]:
        """Explain a list of (xapp_id, feature_vector) pairs."""
        results = []
        for xapp_id, fv in records:
            baseline = (profile_baselines or {}).get(xapp_id)
            results.append(self.explain(xapp_id, fv, baseline))
        return results

    def export_batch_json(self, results: List[ExplanationResult]) -> str:
        """Serialize a list of ExplanationResults to a JSON string."""
        payload = {
            "generated_at": time.time(),
            "count": len(results),
            "explanations": [r.to_dict() for r in results],
        }
        return json.dumps(payload, indent=2)

    # ------------------------------------------------------------------
    # Internal computation helpers
    # ------------------------------------------------------------------

    def _compute_shap(
        self, x: np.ndarray, malicious_idx: int
    ) -> Tuple[np.ndarray, float]:
        """Return (shap_values_1d, base_value) for the malicious class."""
        if self._explainer_type == "tree":
            sv = self._shap_explainer.shap_values(x)
            if isinstance(sv, list):
                values = np.array(sv[malicious_idx]).flatten()
                base = float(self._shap_explainer.expected_value[malicious_idx])
            else:
                values = np.array(sv).flatten()
                base = float(self._shap_explainer.expected_value)
            return values, base

        if self._explainer_type == "kernel":
            sv = self._shap_explainer.shap_values(x, nsamples=100)
            if isinstance(sv, list):
                values = np.array(sv[malicious_idx]).flatten()
            else:
                values = np.array(sv).flatten()
            base = float(self._shap_explainer.expected_value)
            return values, base

        # Gradient-approximation fallback
        return self._gradient_approx_shap(x, malicious_idx)

    def _gradient_approx_shap(
        self, x: np.ndarray, malicious_idx: int
    ) -> Tuple[np.ndarray, float]:
        eps = 1e-3
        base_pred = float(self.model.predict_proba(x)[0][malicious_idx])
        grads = np.zeros(x.shape[1])
        for i in range(x.shape[1]):
            x_plus = x.copy()
            x_plus[0, i] += eps
            grads[i] = (
                float(self.model.predict_proba(x_plus)[0][malicious_idx]) - base_pred
            ) / eps
        shap_approx = grads * x[0]
        base_value = base_pred - float(shap_approx.sum())
        return shap_approx, base_value

    def _bootstrap_confidence_interval(
        self,
        x: np.ndarray,
        malicious_idx: int,
        alpha: float = 0.05,
    ) -> Tuple[float, float]:
        """95 % bootstrap CI on the malicious-class probability."""
        rng = np.random.default_rng(seed=42)
        preds: List[float] = []
        noise_scale = 0.01
        for _ in range(self.N_BOOTSTRAP):
            x_p = x + rng.normal(0, noise_scale, size=x.shape)
            preds.append(float(self.model.predict_proba(x_p)[0][malicious_idx]))
        lo = float(np.percentile(preds, 100 * alpha / 2))
        hi = float(np.percentile(preds, 100 * (1 - alpha / 2)))
        return (lo, hi)

    def _build_attributions(
        self,
        shap_values: np.ndarray,
        feature_vector: np.ndarray,
        profile_baseline: Optional[Dict[str, float]],
    ) -> List[FeatureAttribution]:
        attributions: List[FeatureAttribution] = []
        for i, fname in enumerate(self.feature_names):
            sv = float(shap_values[i])
            fval = float(feature_vector[i])
            baseline = (profile_baseline or {}).get(fname, 0.0)
            desc = FEATURE_DESCRIPTIONS.get(fname, fname.replace("_", " "))
            direction = (
                "higher than normal" if fval > baseline else "lower than normal"
            )
            magnitude = abs(sv)
            impact = (
                "high" if magnitude > 0.1
                else ("medium" if magnitude > 0.03 else "low")
            )
            attributions.append(
                FeatureAttribution(
                    feature=fname,
                    shap_value=sv,
                    feature_value=fval,
                    base_value=baseline,
                    description=desc,
                    human_direction=direction,
                    impact_label=impact,
                )
            )
        return attributions

    def _confidence_to_label(self, confidence: float) -> str:
        if confidence >= 0.7:
            return "malicious"
        if confidence >= 0.4:
            return "suspicious"
        return "benign"

    def _build_summary(
        self,
        xapp_id: str,
        prediction: str,
        confidence: float,
        top_k: List[FeatureAttribution],
    ) -> str:
        if not top_k:
            return (
                f"xApp '{xapp_id}' classified as {prediction} "
                f"with {confidence:.1%} confidence."
            )
        primary = top_k[0]
        return (
            f"xApp '{xapp_id}' is classified as {prediction.upper()} "
            f"(confidence {confidence:.1%}). "
            f"The primary driver is its {primary.description} "
            f"({primary.human_direction}), "
            f"which {'raises' if primary.shap_value > 0 else 'lowers'} "
            f"the malicious score by {abs(primary.shap_value):.3f}."
        )

    def _build_why_malicious(
        self,
        top_k: List[FeatureAttribution],
        prediction: str,
    ) -> List[str]:
        if prediction == "benign":
            return ["No strong malicious indicators detected."]
        lines: List[str] = []
        for attr in top_k:
            if attr.shap_value > 0:
                lines.append(
                    f"[{attr.impact_label.upper()}] "
                    f"The {attr.description} is {attr.feature_value:.3g} "
                    f"({attr.human_direction}), "
                    f"contributing +{attr.shap_value:.3f} to the malicious score."
                )
        return lines or ["No dominant malicious features identified; borderline case."]

    def _build_counterfactuals(
        self,
        x: np.ndarray,
        feature_vector: np.ndarray,
        shap_values: np.ndarray,
        confidence: float,
        malicious_idx: int,
        target_confidence: float = 0.35,
    ) -> List[CounterfactualFeature]:
        """
        Greedily find the smallest feature changes that would flip the
        prediction from malicious to benign.

        For each positively-contributing feature the method binary-searches
        for the value at which the malicious probability drops below
        ``target_confidence``.  The sentence template is:
        "xApp would be benign if <feature> were reduced/increased by X."
        """
        if confidence < target_confidence:
            return []

        # Features sorted by positive SHAP contribution
        pos_feats = sorted(
            [
                (i, float(shap_values[i]))
                for i in range(len(self.feature_names))
                if shap_values[i] > 0
            ],
            key=lambda t: t[1],
            reverse=True,
        )

        counterfactuals: List[CounterfactualFeature] = []
        x_cf = x.copy()

        for feat_idx, _sv in pos_feats[:5]:
            fname = self.feature_names[feat_idx]
            current_val = float(feature_vector[feat_idx])

            # Binary search for required value (always searching downward)
            lo, hi = 0.0, current_val
            for _ in range(self.CF_SEARCH_STEPS):
                mid = (lo + hi) / 2.0
                x_cf[0, feat_idx] = mid
                p = float(self.model.predict_proba(x_cf)[0][malicious_idx])
                if p < target_confidence:
                    lo = mid
                else:
                    hi = mid

            required = (lo + hi) / 2.0
            change = abs(current_val - required)
            if change > 1e-6:
                direction = "reduce" if required < current_val else "increase"
                counterfactuals.append(
                    CounterfactualFeature(
                        feature=fname,
                        current_value=round(current_val, 4),
                        required_value=round(required, 4),
                        change_direction=direction,
                        change_magnitude=round(change, 4),
                    )
                )

            # Stop as soon as the cumulative modification already flips
            if float(self.model.predict_proba(x_cf)[0][malicious_idx]) < target_confidence:
                break

        return counterfactuals


# ---------------------------------------------------------------------------
# Dashboard export helper
# ---------------------------------------------------------------------------

def build_dashboard_payload(results: List[ExplanationResult]) -> Dict[str, Any]:
    """
    Convert a list of ExplanationResults into a compact JSON-serialisable
    structure suitable for the monitoring dashboard REST endpoint.
    """
    return {
        "timestamp": time.time(),
        "summary": {
            "total": len(results),
            "malicious": sum(1 for r in results if r.prediction == "malicious"),
            "suspicious": sum(1 for r in results if r.prediction == "suspicious"),
            "benign": sum(1 for r in results if r.prediction == "benign"),
        },
        "xapps": [
            {
                "xapp_id": r.xapp_id,
                "prediction": r.prediction,
                "confidence": round(r.confidence, 4),
                "confidence_interval": [round(v, 4) for v in r.confidence_interval],
                "summary": r.summary_sentence,
                "why_malicious": r.why_malicious,
                "top_features": [
                    {
                        "feature": a.feature,
                        "shap_value": round(a.shap_value, 4),
                        "value": round(a.feature_value, 4),
                        "impact": a.impact_label,
                        "direction": a.human_direction,
                    }
                    for a in r.top_attributions
                ],
                "counterfactuals": [
                    {
                        "feature": c.feature,
                        "current": round(c.current_value, 4),
                        "required": round(c.required_value, 4),
                        "action": (
                            f"{c.change_direction} by {c.change_magnitude:.3g}"
                        ),
                    }
                    for c in r.counterfactuals
                ],
            }
            for r in results
        ],
    }
