"""
Telemetry fusion: weighted combination of ML + profile + rule scores into a final
DetectionResult. Handles confidence estimation, alert deduplication, and running
score history per xApp.
"""
from __future__ import annotations

import math
import statistics
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from detection.rule_detector import RuleMatch


# Severity ordering for the rule engine's levels
SEVERITY_LEVELS = {"INFO": 1, "WARNING": 2, "CRITICAL": 3}
SEVERITY_WEIGHTS = {"INFO": 0.2, "WARNING": 0.6, "CRITICAL": 1.0}


@dataclass
class DetectionResult:
    xapp_id: str
    role: str
    is_malicious: bool
    confidence: float           # 0.0–1.0
    anomaly_score: float        # raw fused score 0.0–1.0
    attack_category: str        # benign / data_theft / dos / integrity / …
    severity: str               # NONE / LOW / MEDIUM / HIGH / CRITICAL
    triggered_rules: List[str] = field(default_factory=list)
    rule_explanations: List[str] = field(default_factory=list)
    ml_score: float = 0.0
    profile_deviation: float = 0.0
    rule_score: float = 0.0
    timestamp: float = field(default_factory=time.time)


class _AlertSuppressor:
    """Prevents the same (xapp_id, rule_id) pair from flooding alerts."""

    def __init__(self, cooldown_sec: float = 30.0) -> None:
        self._cooldown = cooldown_sec
        self._last: Dict[str, float] = {}

    def should_emit(self, xapp_id: str, rule_id: str) -> bool:
        key = f"{xapp_id}:{rule_id}"
        now = time.time()
        if now - self._last.get(key, 0.0) > self._cooldown:
            self._last[key] = now
            return True
        return False

    def clear(self, xapp_id: str) -> None:
        for k in [k for k in self._last if k.startswith(f"{xapp_id}:")]:
            del self._last[k]


class TelemetryFusion:
    """
    Weighted fusion of three detection signals:

      • ML anomaly score       (IsolationForest + One-Class SVM ensemble)
      • Profile deviation score (per-role expected behaviour vs observed)
      • Rule engine score       (aggregate of triggered rule severities)

    Weights default to (0.40, 0.25, 0.35) and must sum to 1.0.
    """

    def __init__(
        self,
        ml_weight: float = 0.40,
        profile_weight: float = 0.25,
        rule_weight: float = 0.35,
        decision_threshold: float = 0.55,
    ) -> None:
        assert abs(ml_weight + profile_weight + rule_weight - 1.0) < 1e-6, \
            "Weights must sum to 1.0"
        self.ml_weight = ml_weight
        self.profile_weight = profile_weight
        self.rule_weight = rule_weight
        self.decision_threshold = decision_threshold
        self._suppressor = _AlertSuppressor()
        self._history: Dict[str, List[DetectionResult]] = {}

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def fuse(
        self,
        profile_deviation: float,
        ml_anomaly_score: float,
        rule_alerts: List[RuleMatch],
        xapp_id: str,
        role: str,
        attack_category: str = "unknown",
        category_probs: Optional[Dict[str, float]] = None,
    ) -> DetectionResult:
        """
        Combine telemetry signals and return a DetectionResult.

        Args:
            profile_deviation: from ProfileMatcher (0 = perfect match, >5 = extreme)
            ml_anomaly_score:  from MLDetector in [0, 1]
            rule_alerts:       list of triggered RuleAlert objects
            xapp_id / role:    xApp identity
            attack_category:   predicted category from the RF classifier
            category_probs:    per-category probability dict from RF
        """
        # 1. Normalise each signal to [0, 1]
        profile_score = float(min(profile_deviation / 5.0, 1.0))
        ml_score = float(max(0.0, min(ml_anomaly_score, 1.0)))
        rule_score = self._aggregate_rule_score(rule_alerts)

        # 2. Weighted sum
        fused = (
            self.ml_weight * ml_score
            + self.profile_weight * profile_score
            + self.rule_weight * rule_score
        )

        # 3. Confidence: 1 − stdev of the three normalised components
        three = [ml_score, profile_score, rule_score]
        confidence = float(max(0.0, 1.0 - statistics.stdev(three)))

        # 4. Classify
        is_malicious = fused >= self.decision_threshold
        severity = self._severity(fused, rule_alerts)

        # 5. Determine attack category
        final_category = self._resolve_category(
            is_malicious, attack_category, category_probs, rule_alerts
        )

        result = DetectionResult(
            xapp_id=xapp_id,
            role=role,
            is_malicious=is_malicious,
            confidence=min(confidence, 1.0),
            anomaly_score=round(fused, 4),
            attack_category=final_category,
            severity=severity,
            triggered_rules=[a.rule_id for a in rule_alerts],
            rule_explanations=[a.explanation for a in rule_alerts],
            ml_score=ml_score,
            profile_deviation=profile_deviation,
            rule_score=rule_score,
        )

        # 6. History (keep last 200 per xApp)
        bucket = self._history.setdefault(xapp_id, [])
        bucket.append(result)
        if len(bucket) > 200:
            self._history[xapp_id] = bucket[-200:]

        return result

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _aggregate_rule_score(alerts: List[RuleMatch]) -> float:
        """Weighted sum of severity×confidence, mapped through 1−exp(−x/2)."""
        if not alerts:
            return 0.0
        raw = sum(SEVERITY_WEIGHTS.get(a.severity, 0.5) * a.confidence for a in alerts)
        return float(min(1.0 - math.exp(-raw / 2.0), 1.0))

    @staticmethod
    def _severity(fused: float, alerts: List[RuleMatch]) -> str:
        if fused < 0.3:
            return "NONE"
        max_sev = max((SEVERITY_LEVELS.get(a.severity, 0) for a in alerts), default=0)
        if fused > 0.80 or max_sev >= SEVERITY_LEVELS.get("CRITICAL", 4):
            return "CRITICAL"
        if fused > 0.65 or max_sev >= SEVERITY_LEVELS.get("HIGH", 3):
            return "HIGH"
        if fused > 0.50 or max_sev >= SEVERITY_LEVELS.get("MEDIUM", 2):
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _resolve_category(
        is_malicious: bool,
        ml_category: str,
        category_probs: Optional[Dict[str, float]],
        alerts: List[RuleMatch],
    ) -> str:
        if not is_malicious:
            return "benign"
        if category_probs:
            benign_p = category_probs.get("benign", 0.5)
            if benign_p < 0.4 and ml_category not in ("benign", "unknown"):
                return ml_category
        # Fall back to rule-based inference
        rule_category_map = {
            "SDL-007": "data_theft", "NET-002": "data_theft",
            "NET-003": "persistence", "BEH-006": "resource_abuse",
            "BEH-004": "privilege_escalation", "SDL-003": "privilege_escalation",
            "CTRL":    "integrity",   "SDL-006": "integrity",
            "SUB":     "dos",         "RES":     "dos",
        }
        for alert in sorted(alerts,
                            key=lambda a: SEVERITY_LEVELS.get(a.severity, 0),
                            reverse=True):
            for prefix, cat in rule_category_map.items():
                if alert.rule_id.startswith(prefix):
                    return cat
        return ml_category if ml_category not in ("benign", "unknown") else "unknown"

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_history(self, xapp_id: str) -> List[DetectionResult]:
        return list(self._history.get(xapp_id, []))

    def running_score(self, xapp_id: str, window: int = 10) -> float:
        h = self.get_history(xapp_id)
        if not h:
            return 0.0
        recent = h[-window:]
        return float(sum(r.anomaly_score for r in recent) / len(recent))
