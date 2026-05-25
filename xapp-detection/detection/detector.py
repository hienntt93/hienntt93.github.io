"""
Main detection engine: orchestrates telemetry → profiling → ML → rules → fusion.
Supports per-xApp evaluation, batch evaluation, and background streaming.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Optional, TYPE_CHECKING

from telemetry.extractor import FeatureExtractor, FeatureVector
from detection.rule_detector import RuleDetector, ObservationContext
from detection.ml_detector import MLDetector
from detection.fusion import TelemetryFusion, DetectionResult

if TYPE_CHECKING:
    from core.ric import SimulationRIC


class DetectionEngine:
    """
    Full detection pipeline per xApp:

      1.  Pull raw telemetry from the RIC (events + resource samples)
      2.  Extract FeatureVector  (50+ features, multi-window)
      3.  Compute profile deviation from role's expected behaviour profile
      4.  Score with the ML detector  (IF + SVM ensemble)
      5.  Evaluate the rule engine   (30+ behavioural rules)
      6.  Fuse all signals            (weighted ensemble → DetectionResult)
      7.  Store result / emit alert
    """

    def __init__(
        self,
        ric: "SimulationRIC",
        detection_window_sec: float = 30.0,
    ) -> None:
        self._ric = ric
        self._window = detection_window_sec
        self._extractor = FeatureExtractor()
        self._rules = RuleDetector()
        n_features = len(FeatureVector.feature_names())
        self._ml = MLDetector(n_features=n_features)
        self._fusion = TelemetryFusion()
        self._results: Dict[str, List[DetectionResult]] = {}
        self._alerts: List[DetectionResult] = []
        self._lock = threading.Lock()
        # Bootstrap per-role IF/SVM with synthetic benign data
        self._bootstrap_ml()

    # ------------------------------------------------------------------
    # Core evaluation
    # ------------------------------------------------------------------

    def evaluate_xapp(self, xapp_id: str) -> Optional[DetectionResult]:
        """Run the full pipeline for one xApp. Returns None if xApp unknown."""
        xapp = self._ric.get_xapp(xapp_id)
        if xapp is None:
            return None

        role = getattr(xapp, "ROLE", "default")

        # 1. Pull telemetry
        events = self._ric.get_telemetry_events(xapp_id, window_sec=self._window)
        resources = self._ric.get_resource_samples(xapp_id, window_sec=self._window)

        # 2. Feature extraction
        fv = self._extractor.extract(
            events=events,
            window_sec=self._window,
            xapp_id=xapp_id,
            role=role,
            resource_samples=resources,
        )

        # 3. Profile deviation
        profile_deviation = self._profile_deviation(fv, role)

        # 4. ML scoring
        ml_result = self._ml.detect(xapp_id=xapp_id, role=role, fv=fv.to_numpy())

        # 5. Rule evaluation — build ObservationContext from FeatureVector
        ctx = _fv_to_ctx(fv, xapp_id, role)
        rule_alerts = self._rules.evaluate(ctx)

        # 6. Fusion
        result = self._fusion.fuse(
            profile_deviation=profile_deviation,
            ml_anomaly_score=ml_result.anomaly_score,
            rule_alerts=rule_alerts,
            xapp_id=xapp_id,
            role=role,
            attack_category=getattr(ml_result, "attack_type", "unknown"),
            category_probs=getattr(ml_result, "attack_probabilities", None),
        )

        # 7. Store
        with self._lock:
            self._results.setdefault(xapp_id, []).append(result)
            if result.is_malicious:
                self._alerts.append(result)

        return result

    def evaluate_all(self) -> Dict[str, DetectionResult]:
        """Evaluate every registered xApp; return {xapp_id: latest_result}."""
        out: Dict[str, DetectionResult] = {}
        for xapp_id in list(self._ric.registered_xapps):
            r = self.evaluate_xapp(xapp_id)
            if r:
                out[xapp_id] = r
        return out

    # ------------------------------------------------------------------
    # Streaming / background monitoring
    # ------------------------------------------------------------------

    def run_streaming(
        self,
        interval_sec: float = 5.0,
        duration_sec: float = 300.0,
    ) -> None:
        """Block the calling thread, evaluating all xApps every `interval_sec`."""
        deadline = time.time() + duration_sec
        while time.time() < deadline:
            self.evaluate_all()
            time.sleep(interval_sec)

    def start_background_monitoring(
        self,
        interval_sec: float = 5.0,
    ) -> threading.Thread:
        """Start a daemon thread that evaluates xApps indefinitely."""
        def _loop() -> None:
            while True:
                try:
                    self.evaluate_all()
                except Exception:
                    pass
                time.sleep(interval_sec)

        t = threading.Thread(target=_loop, daemon=True, name="xapp-detector")
        t.start()
        return t

    # ------------------------------------------------------------------
    # Results / alerts API
    # ------------------------------------------------------------------

    def get_alerts(self, limit: int = 50) -> List[DetectionResult]:
        with self._lock:
            return list(self._alerts[-limit:])

    def get_history(self, xapp_id: str) -> List[DetectionResult]:
        with self._lock:
            return list(self._results.get(xapp_id, []))

    def get_latest(self, xapp_id: str) -> Optional[DetectionResult]:
        h = self.get_history(xapp_id)
        return h[-1] if h else None

    def summary(self) -> Dict:
        with self._lock:
            total = sum(len(v) for v in self._results.values())
            xapp_states: Dict = {}
            for xid, hist in self._results.items():
                if hist:
                    r = hist[-1]
                    xapp_states[xid] = {
                        "is_malicious":    r.is_malicious,
                        "anomaly_score":   r.anomaly_score,
                        "severity":        r.severity,
                        "attack_category": r.attack_category,
                    }
            return {
                "total_evaluations": total,
                "total_alerts":      len(self._alerts),
                "xapp_states":       xapp_states,
            }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _bootstrap_ml(self) -> None:
        """Pre-train per-role models with synthetic benign samples."""
        import numpy as np
        from xapps import registry as _reg
        rng = np.random.RandomState(42)
        n_features = len(FeatureVector.feature_names())
        roles = list(set(cls.ROLE for cls in _reg.get_all_benign()))
        for i, role in enumerate(roles):
            X = rng.randn(200, n_features) * 0.5
            # Realistic cpu / mem / subscription ranges
            X[:, 0] = rng.uniform(1, 20, 200)    # subscription_count
            X[:, 1] = rng.uniform(0.01, 2.0, 200) # subscription_rate
            X[:, 20] = rng.uniform(0.5, 10.0, 200) # cpu_mean
            X[:, 24] = rng.uniform(50, 300, 200)   # mem_mean
            try:
                self._ml.fit_benign(role, X)
            except Exception:
                pass

    def _profile_deviation(self, fv, role: str) -> float:
        """Compute profile deviation score; falls back to heuristics."""
        try:
            from profiling.profile import ProfileLibrary, ProfileMatcher
            lib = ProfileLibrary()
            matcher = ProfileMatcher(lib)
            profile = lib.get_profile(role)
            if profile:
                return matcher.compute_deviation(fv, profile)
        except Exception:
            pass
        # Heuristic fallback
        deviation = 0.0
        if fv.subscription_count > 100:
            deviation += fv.subscription_count / 50
        if fv.cpu_mean > 50:
            deviation += fv.cpu_mean / 20
        if fv.external_conn_rate > 0:
            deviation += 2.0
        if fv.cross_namespace_access > 0:
            deviation += 3.0
        return deviation


# ---------------------------------------------------------------------------
# Bridge: FeatureVector → ObservationContext
# ---------------------------------------------------------------------------

def _fv_to_ctx(fv: "FeatureVector", xapp_id: str, role: str) -> "ObservationContext":
    """
    Convert a FeatureVector (extractor output) to an ObservationContext
    (rule engine input). Maps the feature fields onto the flat context fields.
    """
    import time as _time
    return ObservationContext(
        xapp_id=xapp_id,
        role=role,
        timestamp=_time.time(),
        subscription_count=int(fv.subscription_count),
        new_subs_10s=max(0, int(fv.subscription_rate * 10)),
        new_subs_60s=max(0, int(fv.subscription_rate * 60)),
        sub_rate_per_min=fv.subscription_rate * 60,
        service_models_used=set(),          # not decomposed at feature level
        allowed_service_models={"KPM", "RC"},
        msg_rate_now=fv.indication_rate,
        msg_rate_baseline=1.0,
        ctrl_rate_now=fv.control_rate,
        ctrl_rate_baseline=0.5,
        ctrl_without_prior_sub=int(fv.sequence_anomaly_score * 5),
        active_target_nodes=set(),
        sdl_read_rate=fv.sdl_read_rate,
        sdl_write_rate=fv.sdl_write_rate,
        sdl_read_baseline=2.0,
        sdl_write_baseline=1.0,
        namespaces_used=set(),
        allowed_namespaces={"ue_context", "cell_config", "qoe"},
        keys_written_60s=int(fv.key_exhaustion_rate * 60),
        sdl_data_volume_bytes=fv.write_volume_bytes,
        admin_api_calls=int(fv.privilege_violation_rate * 60),
        cpu_pct=fv.cpu_mean,
        cpu_baseline=5.0,
        cpu_max_profile=20.0,
        mem_mb=fv.mem_mean,
        mem_baseline=64.0,
        mem_max_profile=256.0,
        net_rx_rate=fv.net_rx_rate,
        net_tx_rate=fv.net_tx_rate,
        net_tx_baseline=512.0,
        burst_score=fv.burst_score,
        period_score=fv.periodicity_score,
        period_estimate_s=fv.inter_event_mean / 1000.0 if fv.inter_event_mean > 0 else 0,
        inter_event_mean=fv.inter_event_mean / 1000.0,
        inter_event_std=fv.inter_event_std / 1000.0,
        ext_conn_intervals=[fv.external_conn_rate] * max(1, int(fv.external_conn_rate)),
        session_age_s=fv.window_sec,
        first_seen=_time.time() - fv.window_sec,
        profile_deviation_score=fv.profile_deviation_score,
        historical_msg_rate=max(fv.indication_rate * 0.8, 0),
        historical_ctrl_rate=max(fv.control_rate * 0.8, 0),
        historical_sdl_write=max(fv.sdl_write_rate * 0.8, 0),
    )
