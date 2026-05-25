"""
detection_service.py — Service layer for the O-RAN xApp behavioral detection engine.

Wraps all detection components (FeatureBridge, RuleDetector, MLDetector,
TelemetryFusion, ProfileLibrary/Matcher/Learner) behind a single clean interface.
Zero dependency on any specific RIC platform.

Usage
-----
    svc = DetectionService()
    result = svc.detect("xapp-001", "qoe", events=[...], resources=[...])
"""

from __future__ import annotations

import os
import sys
import time
import logging
from dataclasses import asdict
from typing import Any, Dict, List, Optional

import numpy as np

# ---------------------------------------------------------------------------
# Path bootstrap: make parent xapp-detection package importable regardless
# of the working directory uvicorn uses.
# ---------------------------------------------------------------------------
_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from feature_bridge import FeatureBridge                            # noqa: E402
from detection.rule_detector import (                               # noqa: E402
    RuleDetector, ObservationContext, RuleMatch, DEFAULT_RULES,
)
from detection.ml_detector import MLDetector                       # noqa: E402
from detection.fusion import TelemetryFusion, DetectionResult      # noqa: E402
from profiling.profile import (                                    # noqa: E402
    ProfileLibrary, ProfileMatcher, ProfileLearner,
    XAppProfile, E2Profile, APIProfile, ResourceProfile, TimingProfile,
    _profile_to_dict,
)

logger = logging.getLogger("detection_engine.service")

# Number of FeatureVector features (50 numeric fields in FeatureVector)
N_FEATURES = 50

# ---------------------------------------------------------------------------
# Synthetic data generator for bootstrap training
# ---------------------------------------------------------------------------

def _generate_synthetic_data(
    role: str,
    n_benign: int = 300,
    n_attack: int = 200,
    n_features: int = N_FEATURES,
    rng_seed: int = 42,
) -> tuple:
    """
    Generate synthetic (feature_matrix, labels) for bootstrapping ML models.

    Benign samples: drawn from a narrow Gaussian centred near zero.
    Attack samples: perturbed benign samples with exaggerated dimensions.

    Returns
    -------
    X_benign : np.ndarray  shape (n_benign, n_features)
    X_attack : np.ndarray  shape (n_attack, n_features)
    y        : List[str]   labels for X_benign + X_attack
    """
    rng = np.random.default_rng(rng_seed)
    X_benign = rng.normal(loc=0.2, scale=0.05, size=(n_benign, n_features)).clip(0, 1)

    attack_types = [
        "data_theft", "denial_of_service", "integrity_attack",
        "privilege_escalation", "evasion", "subscription_bombing",
    ]
    X_attack_parts = []
    y_attack = []
    per_type = max(n_attack // len(attack_types), 1)

    for at in attack_types:
        noise = rng.normal(loc=0.0, scale=0.08, size=(per_type, n_features))
        spike_dims = rng.choice(n_features, size=max(1, n_features // 5), replace=False)
        base = X_benign[:per_type].copy() + noise
        base[:, spike_dims] += rng.uniform(0.4, 0.8, size=(per_type, len(spike_dims)))
        X_attack_parts.append(base.clip(0, 1))
        y_attack.extend([at] * per_type)

    X_attack = np.vstack(X_attack_parts)
    y_benign = ["benign"] * n_benign
    X_all = np.vstack([X_benign, X_attack])
    y_all = y_benign + y_attack
    return X_benign, X_attack, X_all, y_all


# ---------------------------------------------------------------------------
# Context builder: maps FeatureVector → ObservationContext for rule engine
# ---------------------------------------------------------------------------

def _build_observation_context(
    xapp_id: str,
    role: str,
    fv,
    events: List[Dict],
    resources: List[Dict],
    profile: XAppProfile,
    session_age: float = 0.0,
) -> ObservationContext:
    """
    Translate a FeatureVector and raw events into the ObservationContext
    expected by the RuleDetector.
    """
    # Aggregate events by type prefix
    sub_events   = [e for e in events if "SUBSCRIPTION" in e.get("event_type", "").upper()
                    and "UN" not in e.get("event_type", "").upper()]
    unsub_events = [e for e in events if "UNSUBSCRIPTION" in e.get("event_type", "").upper()]
    ctrl_events  = [e for e in events if "CONTROL" in e.get("event_type", "").upper()]

    # Service models from event payloads
    service_models_used = set()
    for e in events:
        sm = e.get("payload", {}).get("service_model")
        if sm:
            service_models_used.add(sm)

    # Namespaces from SDL events
    namespaces_used = set()
    for e in events:
        if "SDL" in e.get("event_type", "").upper():
            ns = e.get("payload", {}).get("namespace")
            if ns:
                namespaces_used.add(ns)

    # Target nodes
    target_nodes = set()
    for e in ctrl_events:
        node = e.get("payload", {}).get("node_id")
        if node:
            target_nodes.add(node)

    # Admin API calls
    admin_calls = sum(
        1 for e in events if e.get("payload", {}).get("admin_api", False)
        or e.get("payload", {}).get("privilege_denied", False)
    )

    # SDL data volume
    sdl_vol = sum(
        e.get("payload", {}).get("size_bytes", 0)
        for e in events
        if "SDL" in e.get("event_type", "").upper()
    )

    # Resource snapshots
    cpu_vals = [s.get("cpu_pct", 0.0) for s in resources] or [0.0]
    mem_vals = [s.get("mem_mb", 0.0) for s in resources] or [0.0]
    net_tx = [s.get("net_tx_kbps", 0.0) for s in resources] or [0.0]

    # Subscription rate
    window_min = max(fv.window_sec / 60.0, 1.0)

    ctx = ObservationContext(
        xapp_id=xapp_id,
        role=role,
        timestamp=time.time(),
        # E2
        subscription_count=int(fv.subscription_count),
        new_subs_10s=max(int(fv.subscription_rate * 10), 0),
        new_subs_60s=len(sub_events),
        sub_rate_per_min=fv.subscription_rate * 60.0,
        service_models_used=service_models_used,
        allowed_service_models=set(profile.e2.allowed_service_models),
        msg_rate_now=fv.indication_rate,
        msg_rate_baseline=profile.e2.expected_msg_rate,
        ctrl_rate_now=fv.control_rate,
        ctrl_rate_baseline=profile.e2.expected_ctrl_rate,
        ctrl_without_prior_sub=int(sum(
            1 for e in ctrl_events
            if e.get("payload", {}).get("no_prior_sub", False)
        )),
        active_target_nodes=target_nodes,
        # SDL
        sdl_read_rate=fv.sdl_read_rate,
        sdl_write_rate=fv.sdl_write_rate,
        sdl_read_baseline=profile.api.expected_sdl_read_rate,
        sdl_write_baseline=profile.api.expected_sdl_write_rate,
        namespaces_used=namespaces_used,
        allowed_namespaces=set(profile.api.allowed_namespaces),
        keys_written_60s=int(fv.key_exhaustion_rate * window_min),
        sdl_data_volume_bytes=float(sdl_vol),
        admin_api_calls=admin_calls,
        # Resource
        cpu_pct=float(np.mean(cpu_vals)),
        cpu_baseline=profile.resource.cpu_mean,
        cpu_max_profile=profile.resource.cpu_max,
        mem_mb=float(np.mean(mem_vals)),
        mem_baseline=profile.resource.mem_mean_mb,
        mem_max_profile=profile.resource.mem_max_mb,
        net_rx_rate=fv.net_rx_rate,
        net_tx_rate=fv.net_tx_rate,
        net_tx_baseline=profile.resource.net_tx_mean,
        # Timing
        burst_score=fv.burst_score,
        period_score=fv.periodicity_score,
        period_estimate_s=fv.inter_event_mean / 1000.0 if fv.inter_event_mean > 0 else 0.0,
        inter_event_mean=fv.inter_event_mean / 1000.0,
        inter_event_std=fv.inter_event_std / 1000.0,
        # Session
        session_age_s=session_age,
        first_seen=time.time() - session_age,
        # Profile
        profile_deviation_score=fv.profile_deviation_score,
        # Historical (approximated from feature EMA)
        historical_msg_rate=fv.indication_rate * (1.0 - fv.anomaly_score_ema),
        historical_ctrl_rate=fv.control_rate * (1.0 - fv.anomaly_score_ema),
        historical_sdl_write=fv.sdl_write_rate * (1.0 - fv.anomaly_score_ema),
    )
    return ctx


# ---------------------------------------------------------------------------
# DetectionService
# ---------------------------------------------------------------------------

class DetectionService:
    """
    Unified detection service.  All detection logic is encapsulated here;
    the REST layer calls only the public methods.

    Architecture
    ------------
    REST layer  →  DetectionService  →  FeatureBridge
                                    →  RuleDetector
                                    →  MLDetector (IF + RF + SVM + LSTM)
                                    →  TelemetryFusion
                                    →  ProfileLibrary / ProfileMatcher / Learner
    """

    # Maximum detection results kept per xApp
    MAX_HISTORY = 100

    def __init__(self) -> None:
        self.bridge       = FeatureBridge()
        self.rule_detector = RuleDetector()
        self.ml_detector  = MLDetector(n_features=N_FEATURES)
        self.fusion       = TelemetryFusion()
        self.profile_lib  = ProfileLibrary()
        self.profile_matcher = ProfileMatcher(self.profile_lib)
        self.profile_learner = ProfileLearner(self.profile_lib)

        # Per-xApp detection history (list of serialisable dicts)
        self.history: Dict[str, List[Dict]] = {}

        # Per-xApp session age tracking
        self._first_seen: Dict[str, float] = {}

        # Operational counters
        self._detection_count = 0
        self._bootstrapped = False
        self._bootstrap_ts: Optional[float] = None

        logger.info("DetectionService initialised (n_features=%d)", N_FEATURES)

    # ------------------------------------------------------------------
    # Core detection
    # ------------------------------------------------------------------

    def detect(
        self,
        xapp_id: str,
        role: str,
        events: List[Dict],
        resources: List[Dict],
        window_sec: float = 60.0,
    ) -> Dict[str, Any]:
        """
        Run the full detection pipeline for one xApp observation.

        Parameters
        ----------
        xapp_id    : unique xApp identifier
        role       : xApp behavioral role (e.g. "qoe", "handover")
        events     : list of telemetry event dicts
        resources  : list of resource snapshot dicts
        window_sec : observation window in seconds

        Returns
        -------
        dict matching the DetectionResponse schema exposed by the REST API
        """
        # Track session age
        now = time.time()
        if xapp_id not in self._first_seen:
            self._first_seen[xapp_id] = now
        session_age = now - self._first_seen[xapp_id]

        # 1. Feature extraction
        fv = self.bridge.extract(events, resources, window_sec, xapp_id, role)
        fv_array = fv.to_numpy()

        # 2. Profile deviation
        profile = self.profile_lib.get_or_default(role)
        observed = {
            "sub_count":      fv.subscription_count,
            "service_models": list({
                e.get("payload", {}).get("service_model")
                for e in events
                if e.get("payload", {}).get("service_model")
            }),
            "sdl_read_rate":  fv.sdl_read_rate,
            "sdl_write_rate": fv.sdl_write_rate,
            "namespaces":     list({
                e.get("payload", {}).get("namespace")
                for e in events
                if "SDL" in e.get("event_type", "").upper()
                and e.get("payload", {}).get("namespace")
            }),
            "cpu_pct":        fv.cpu_mean,
            "mem_mb":         fv.mem_mean,
            "burst_score":    fv.burst_score,
            "period_score":   fv.periodicity_score,
            "msg_rate":       fv.indication_rate,
            "ctrl_rate":      fv.control_rate,
        }
        dev_report = self.profile_matcher.score(xapp_id, role, fv_array, observed)
        fv.profile_deviation_score = dev_report.total_score

        # 3. ML detection
        ml_result = self.ml_detector.detect(xapp_id, role, fv_array)

        # 4. Rule evaluation
        ctx = _build_observation_context(
            xapp_id, role, fv, events, resources, profile, session_age
        )
        rule_matches = self.rule_detector.evaluate(ctx)

        # 5. Fusion
        fusion_result = self.fusion.fuse(
            profile_deviation=dev_report.total_score,
            ml_anomaly_score=ml_result.anomaly_score,
            rule_alerts=rule_matches,
            xapp_id=xapp_id,
            role=role,
            attack_category=ml_result.attack_type,
            category_probs=ml_result.attack_probabilities,
        )

        # 6. Build response dict
        result = self._build_result(
            fusion_result, ml_result, rule_matches, dev_report.total_score
        )

        # 7. Store in history
        bucket = self.history.setdefault(xapp_id, [])
        bucket.append(result)
        if len(bucket) > self.MAX_HISTORY:
            self.history[xapp_id] = bucket[-self.MAX_HISTORY:]

        self._detection_count += 1
        return result

    def detect_batch(self, items: List[Dict]) -> List[Dict[str, Any]]:
        """
        Run detection on a batch of xApp observations.

        Each item must have keys: xapp_id, role, events, resources.
        Optional: window_sec (default 60).
        """
        results = []
        for item in items:
            try:
                r = self.detect(
                    xapp_id=item["xapp_id"],
                    role=item["role"],
                    events=item.get("events", []),
                    resources=item.get("resources", []),
                    window_sec=item.get("window_sec", 60.0),
                )
                results.append(r)
            except Exception as exc:
                logger.warning("Batch detect error for %s: %s", item.get("xapp_id"), exc)
                results.append({
                    "xapp_id": item.get("xapp_id", "unknown"),
                    "error": str(exc),
                    "is_malicious": False,
                    "anomaly_score": 0.0,
                })
        return results

    # ------------------------------------------------------------------
    # Profile management
    # ------------------------------------------------------------------

    def learn_profile(
        self,
        xapp_id: str,
        role: str,
        events: List[Dict],
        resources: List[Dict],
        window_sec: float = 60.0,
    ) -> None:
        """
        Incorporate a confirmed-benign observation into the role profile.
        Updates both the statistical profile learner and the ML one-class models.
        """
        fv = self.bridge.extract(events, resources, window_sec, xapp_id, role)
        fv_array = fv.to_numpy()
        self.profile_learner.update(role, fv_array)
        self.ml_detector.confirm_benign(role, fv_array)
        logger.debug("Profile updated for role=%s from xapp=%s", role, xapp_id)

    def get_profile(self, role: str) -> Optional[Dict[str, Any]]:
        """Return the XAppProfile for a role as a plain dict, or None."""
        p = self.profile_lib.get(role)
        if p is None:
            return None
        return _profile_to_dict(p)

    def list_profiles(self) -> List[str]:
        """Return list of all known role names."""
        return self.profile_lib.list_roles()

    def update_profile(self, role: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create or replace the profile for a role from a plain dict.

        Accepts partial dicts; fields not provided retain their current values.
        """
        existing = self.profile_lib.get_or_default(role)

        # E2 sub-profile
        e2_d = data.get("e2", {})
        if e2_d:
            for k, v in e2_d.items():
                if hasattr(existing.e2, k):
                    setattr(existing.e2, k, v)

        # API sub-profile
        api_d = data.get("api", {})
        if api_d:
            for k, v in api_d.items():
                if hasattr(existing.api, k):
                    setattr(existing.api, k, v)

        # Resource sub-profile
        res_d = data.get("resource", {})
        if res_d:
            for k, v in res_d.items():
                if hasattr(existing.resource, k):
                    setattr(existing.resource, k, v)

        # Timing sub-profile
        tim_d = data.get("timing", {})
        if tim_d:
            for k, v in tim_d.items():
                if hasattr(existing.timing, k):
                    setattr(existing.timing, k, v)

        # Top-level fields
        for field_name in ("description", "version"):
            if field_name in data:
                setattr(existing, field_name, data[field_name])

        self.profile_lib.set(existing)
        logger.info("Profile updated for role=%s", role)
        return _profile_to_dict(existing)

    # ------------------------------------------------------------------
    # Rule management
    # ------------------------------------------------------------------

    def get_rule_list(self) -> List[Dict[str, Any]]:
        """Return descriptions of all registered rules."""
        rules = []
        for rule in self.rule_detector._rules:
            rules.append({
                "rule_id":    rule.rule_id,
                "severity":   rule.severity,
                "description": getattr(rule, "description", rule.__class__.__doc__ or ""),
                "attack_type": getattr(rule, "attack_type", "unknown"),
                "enabled":    rule.enabled,
                "class":      rule.__class__.__name__,
            })
        return rules

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        """Return details for a single rule, or None if not found."""
        for rule in self.rule_detector._rules:
            if rule.rule_id == rule_id:
                return {
                    "rule_id":     rule.rule_id,
                    "severity":    rule.severity,
                    "description": getattr(rule, "description", rule.__class__.__doc__ or ""),
                    "attack_type": getattr(rule, "attack_type", "unknown"),
                    "enabled":     rule.enabled,
                    "class":       rule.__class__.__name__,
                    "thresholds":  self._rule_thresholds(rule),
                }
        return None

    def enable_rule(self, rule_id: str) -> bool:
        """Enable a rule by ID. Returns True on success."""
        for rule in self.rule_detector._rules:
            if rule.rule_id == rule_id:
                rule.enabled = True
                logger.info("Rule %s enabled", rule_id)
                return True
        return False

    def disable_rule(self, rule_id: str) -> bool:
        """Disable a rule by ID. Returns True on success."""
        for rule in self.rule_detector._rules:
            if rule.rule_id == rule_id:
                rule.enabled = False
                logger.info("Rule %s disabled", rule_id)
                return True
        return False

    # ------------------------------------------------------------------
    # History
    # ------------------------------------------------------------------

    def get_history(self, xapp_id: str) -> List[Dict[str, Any]]:
        """Return the last MAX_HISTORY detection results for an xApp."""
        return list(self.history.get(xapp_id, []))

    # ------------------------------------------------------------------
    # Explanation
    # ------------------------------------------------------------------

    def get_explanation(self, xapp_id: str) -> Optional[Dict[str, Any]]:
        """Return an explanation dict for the latest detection result of an xApp."""
        history = self.get_history(xapp_id)
        if not history:
            return None
        latest = history[-1]
        return self._build_explanation(latest)

    def explain_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Generate a structured explanation for a given detection result dict."""
        return self._build_explanation(result)

    # ------------------------------------------------------------------
    # Bootstrap / training
    # ------------------------------------------------------------------

    def bootstrap(self) -> Dict[str, Any]:
        """
        Bootstrap ML models using synthetic data for all known roles.
        Trains the IsolationForest, One-Class SVM, and RandomForest classifiers.
        Returns a summary of the training performed.
        """
        roles = self.profile_lib.list_roles()
        summary: Dict[str, Any] = {"roles_trained": [], "total_samples": 0}

        # Generate and fit labelled data for the attack classifier (once)
        _, _, X_all, y_all = _generate_synthetic_data(
            role="generic", n_benign=600, n_attack=400
        )
        self.ml_detector.fit_labelled(X_all, y_all)
        summary["classifier_samples"] = len(X_all)

        for role in roles:
            try:
                X_benign, _, _, _ = _generate_synthetic_data(
                    role=role, n_benign=300, n_attack=0,
                    rng_seed=hash(role) % 10000,
                )
                # Also generate sequences for LSTM (N, T=20, F=50)
                seq_len = 20
                if len(X_benign) >= seq_len:
                    n_seqs = len(X_benign) - seq_len + 1
                    sequences = np.array([
                        X_benign[i: i + seq_len] for i in range(n_seqs)
                    ])
                    self.ml_detector.fit_benign(role, X_benign, sequences)
                else:
                    self.ml_detector.fit_benign(role, X_benign)

                # Update profile with synthetic benign statistics
                self.profile_learner.batch_update(role, X_benign)
                summary["roles_trained"].append(role)
                summary["total_samples"] += len(X_benign)
                logger.info("Bootstrapped role=%s with %d samples", role, len(X_benign))
            except Exception as exc:
                logger.warning("Bootstrap failed for role=%s: %s", role, exc)

        self._bootstrapped = True
        self._bootstrap_ts = time.time()
        summary["bootstrapped_at"] = self._bootstrap_ts
        logger.info("Bootstrap complete: %s", summary)
        return summary

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------

    def status(self) -> Dict[str, Any]:
        """Return operational status of the detection service."""
        return {
            "detection_count":  self._detection_count,
            "rule_count":       len(self.rule_detector._rules),
            "enabled_rules":    sum(1 for r in self.rule_detector._rules if r.enabled),
            "profiles_loaded":  len(self.profile_lib.list_roles()),
            "known_xapps":      list(self.history.keys()),
            "bootstrapped":     self._bootstrapped,
            "bootstrap_ts":     self._bootstrap_ts,
            "n_features":       N_FEATURES,
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_result(
        fusion: DetectionResult,
        ml,
        rule_matches: List[RuleMatch],
        profile_deviation: float,
    ) -> Dict[str, Any]:
        """Assemble the standard detection result dict."""
        triggered_rules = []
        for m in rule_matches:
            triggered_rules.append({
                "rule_id":     m.rule_id,
                "severity":    m.severity,
                "confidence":  round(m.confidence, 4),
                "explanation": m.explanation,
                "evidence":    m.evidence,
                "attack_type": m.attack_type,
            })

        # Human-readable explanation text
        if fusion.is_malicious:
            cat = fusion.attack_category
            sev = fusion.severity
            n_rules = len(rule_matches)
            explanation_text = (
                f"xApp classified as MALICIOUS ({sev}) with "
                f"anomaly score {fusion.anomaly_score:.3f}. "
                f"Attack category: {cat}. "
                f"{n_rules} rule(s) triggered. "
                f"ML anomaly score: {ml.anomaly_score:.3f}, "
                f"profile deviation: {profile_deviation:.2f}."
            )
        else:
            explanation_text = (
                f"xApp behavior is BENIGN (score={fusion.anomaly_score:.3f}). "
                f"No significant anomalies detected."
            )

        return {
            "xapp_id":          fusion.xapp_id,
            "role":             fusion.role,
            "is_malicious":     fusion.is_malicious,
            "anomaly_score":    round(fusion.anomaly_score, 4),
            "confidence":       round(fusion.confidence, 4),
            "attack_category":  fusion.attack_category,
            "severity":         fusion.severity,
            "triggered_rules":  triggered_rules,
            "ml_scores": {
                "if_score":  round(ml.model_scores.get("isolation_forest", 0.0), 4),
                "rf_score":  round(ml.model_scores.get("random_forest", 0.0), 4),
                "svm_score": round(ml.model_scores.get("one_class_svm", 0.0), 4),
                "lstm_score": round(ml.model_scores.get("lstm_autoencoder", 0.0), 4),
            },
            "profile_deviation": round(profile_deviation, 4),
            "explanation_text":  explanation_text,
            "timestamp":         fusion.timestamp,
            "attack_probabilities": {
                k: round(v, 4) for k, v in ml.attack_probabilities.items()
            },
        }

    @staticmethod
    def _build_explanation(result: Dict[str, Any]) -> Dict[str, Any]:
        """Expand a result dict into a structured explanation."""
        triggered = result.get("triggered_rules", [])
        ml_scores = result.get("ml_scores", {})
        is_malicious = result.get("is_malicious", False)
        score = result.get("anomaly_score", 0.0)
        deviation = result.get("profile_deviation", 0.0)

        # Identify the primary driver of the decision
        drivers = []
        if ml_scores.get("if_score", 0) > 0.5:
            drivers.append("IsolationForest anomaly detection")
        if ml_scores.get("rf_score", 0) > 0.5:
            drivers.append("RandomForest attack classification")
        if ml_scores.get("svm_score", 0) > 0.5:
            drivers.append("One-Class SVM")
        if deviation > 3.0:
            drivers.append(f"profile deviation ({deviation:.2f}σ)")
        crit_rules = [r for r in triggered if r.get("severity") == "CRITICAL"]
        if crit_rules:
            drivers.append(f"{len(crit_rules)} critical rule(s)")

        return {
            "xapp_id":         result.get("xapp_id", ""),
            "verdict":         "MALICIOUS" if is_malicious else "BENIGN",
            "anomaly_score":   score,
            "confidence":      result.get("confidence", 0.0),
            "severity":        result.get("severity", "NONE"),
            "attack_category": result.get("attack_category", "benign"),
            "primary_drivers": drivers,
            "rule_findings": [
                {
                    "rule_id":     r["rule_id"],
                    "severity":    r["severity"],
                    "explanation": r["explanation"],
                    "evidence":    r.get("evidence", {}),
                }
                for r in triggered
            ],
            "ml_breakdown": {
                "isolation_forest": ml_scores.get("if_score", 0.0),
                "random_forest":    ml_scores.get("rf_score", 0.0),
                "one_class_svm":    ml_scores.get("svm_score", 0.0),
                "lstm_autoencoder": ml_scores.get("lstm_score", 0.0),
            },
            "profile_deviation_score": deviation,
            "attack_probabilities": result.get("attack_probabilities", {}),
            "explanation_text": result.get("explanation_text", ""),
            "timestamp": result.get("timestamp", time.time()),
        }

    @staticmethod
    def _rule_thresholds(rule) -> Dict[str, Any]:
        """Extract threshold attributes from a rule for the API response."""
        skip = {"rule_id", "severity", "description", "attack_type", "enabled"}
        thresholds = {}
        for k, v in vars(rule).items():
            if not k.startswith("_") and k not in skip:
                thresholds[k] = v
        return thresholds
