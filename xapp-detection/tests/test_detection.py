"""
Tests for the xApp malicious detection system.
Run with: pytest tests/ -v
"""
import sys
import os
import pytest
import numpy as np
import time
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ─── Core RIC Tests ────────────────────────────────────────────────────────

class TestRICPlatform:
    def test_ric_initialization(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        assert ric is not None
        assert ric.sdl is not None

    def test_xapp_registration(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        mock_xapp = MagicMock()
        mock_xapp.XAPP_ID = "test_xapp"
        mock_xapp.ROLE = "test_role"
        ric.register_xapp(mock_xapp)
        assert "test_xapp" in ric.registered_xapps

    def test_sdl_read_write(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        ric.sdl_write("test_ns", "key1", {"value": 42})
        result = ric.sdl_read("test_ns", "key1")
        assert result is not None
        assert result["value"] == 42

    def test_sdl_isolation(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        ric.sdl_write("ns1", "shared_key", "value_ns1")
        ric.sdl_write("ns2", "shared_key", "value_ns2")
        assert ric.sdl_read("ns1", "shared_key") == "value_ns1"
        assert ric.sdl_read("ns2", "shared_key") == "value_ns2"

    def test_subscription_routing(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        received = []
        mock_xapp = MagicMock()
        mock_xapp.XAPP_ID = "sub_test"
        mock_xapp.ROLE = "monitor"
        mock_xapp.on_indication = lambda msg: received.append(msg)
        ric.register_xapp(mock_xapp)
        ric.subscribe_xapp("sub_test", "gnb001", "KPM", period_ms=100)
        ric.dispatch_indication("gnb001", "KPM", {"ue_count": 5})
        assert len(received) == 1

    def test_xapp_resource_tracking(self):
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        mock_xapp = MagicMock()
        mock_xapp.XAPP_ID = "res_test"
        mock_xapp.ROLE = "test"
        ric.register_xapp(mock_xapp)
        usage = ric.get_resource_usage("res_test")
        assert "cpu_pct" in usage
        assert "mem_mb" in usage


# ─── E2 Interface Tests ─────────────────────────────────────────────────────

class TestE2Interface:
    def test_e2_node_registration(self):
        from core.e2_interface import E2Interface
        e2 = E2Interface()
        e2.register_node("gnb001", {"cells": 3, "ues": 100})
        assert "gnb001" in e2.nodes

    def test_kpm_report_generation(self):
        from core.e2_interface import E2Interface
        e2 = E2Interface()
        e2.register_node("gnb001", {"cells": 3, "ues": 100})
        report = e2.generate_kpm_report("gnb001")
        assert "rsrp" in report or "ue_count" in report or "prb_utilization" in report

    def test_subscription_limit(self):
        from core.e2_interface import E2Interface
        e2 = E2Interface()
        e2.register_node("gnb001", {})
        # Normal subscriptions should succeed
        for i in range(10):
            result = e2.subscribe("xapp_test", "gnb001", "KPM", period_ms=1000)
            assert result is True

    def test_subscription_quota_enforcement(self):
        from core.e2_interface import E2Interface
        e2 = E2Interface(max_subscriptions_per_xapp=5)
        e2.register_node("gnb001", {})
        for i in range(5):
            e2.subscribe(f"xapp_test", f"gnb00{i}", "KPM", period_ms=1000)
        # 6th subscription should be rejected
        result = e2.subscribe("xapp_test", "gnb_extra", "KPM", period_ms=1000)
        assert result is False


# ─── xApp Tests ─────────────────────────────────────────────────────────────

class TestBenignXApps:
    def test_qoe_optimizer_initialization(self):
        from xapps.benign import QoEOptimizer
        xapp = QoEOptimizer()
        assert xapp.XAPP_ID == "qoe_optimizer"
        assert xapp.ROLE == "qoe_optimizer"
        assert hasattr(xapp, "EXPECTED_CPU_PCT")
        assert hasattr(xapp, "SUBSCRIPTION_TYPES")

    def test_load_balancer_initialization(self):
        from xapps.benign import LoadBalancer
        xapp = LoadBalancer()
        assert xapp.XAPP_ID == "load_balancer"

    def test_all_benign_xapps_have_required_attrs(self):
        from xapps import registry
        benign_xapps = registry.get_all_benign()
        required_attrs = ["XAPP_ID", "ROLE", "DESCRIPTION", "EXPECTED_CPU_PCT",
                         "EXPECTED_MEM_MB", "SUBSCRIPTION_TYPES"]
        for xapp_cls in benign_xapps:
            xapp = xapp_cls()
            for attr in required_attrs:
                assert hasattr(xapp, attr), f"{xapp_cls.__name__} missing {attr}"

    def test_benign_xapp_run_cycle(self):
        from xapps.benign import QoEOptimizer
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        xapp = QoEOptimizer()
        xapp.attach_ric(ric)
        ric.register_xapp(xapp)
        # Should not raise
        xapp.run_cycle()


class TestMaliciousXApps:
    def test_data_exfiltrator_has_attack_attrs(self):
        from xapps.malicious import DataExfiltrator
        xapp = DataExfiltrator()
        assert hasattr(xapp, "ATTACK_CATEGORY")
        assert hasattr(xapp, "MITRE_TECHNIQUE")
        assert hasattr(xapp, "stealth_mode")
        assert hasattr(xapp, "attack_intensity")

    def test_all_malicious_xapps_have_required_attrs(self):
        from xapps import registry
        malicious_xapps = registry.get_all_malicious()
        required_attrs = ["XAPP_ID", "ROLE", "ATTACK_CATEGORY", "MITRE_TECHNIQUE",
                         "stealth_mode", "attack_intensity"]
        assert len(malicious_xapps) >= 20, f"Expected >= 20 malicious xApps, got {len(malicious_xapps)}"
        for xapp_cls in malicious_xapps:
            xapp = xapp_cls()
            for attr in required_attrs:
                assert hasattr(xapp, attr), f"{xapp_cls.__name__} missing {attr}"

    def test_registry_total_count(self):
        from xapps import registry
        all_xapps = registry.get_all()
        assert len(all_xapps) >= 45, f"Expected >= 45 xApps, got {len(all_xapps)}"


# ─── Telemetry Tests ─────────────────────────────────────────────────────────

class TestTelemetryCollector:
    def test_collector_initialization(self):
        from telemetry.collector import TelemetryCollector
        collector = TelemetryCollector()
        assert collector is not None

    def test_record_e2_event(self):
        from telemetry.collector import TelemetryCollector
        collector = TelemetryCollector()
        collector.record_e2_event("xapp_test", "SUBSCRIPTION", {"node": "gnb001"})
        events = collector.get_events("xapp_test", window_sec=10)
        assert len(events) > 0

    def test_record_api_call(self):
        from telemetry.collector import TelemetryCollector
        collector = TelemetryCollector()
        collector.record_api_call("xapp_test", "sdl_write", {"ns": "test", "key": "k1"})
        events = collector.get_events("xapp_test", window_sec=10)
        assert len(events) > 0

    def test_feature_extraction(self):
        from telemetry.collector import TelemetryCollector
        collector = TelemetryCollector()
        # Simulate some events
        for i in range(10):
            collector.record_e2_event("xapp_test", "SUBSCRIPTION", {"node": f"gnb00{i}"})
            collector.record_api_call("xapp_test", "sdl_read", {"ns": "ue_ctx", "key": f"ue_{i}"})
        features = collector.extract_features("xapp_test", window_sec=60)
        assert features is not None
        assert len(features) > 0

    def test_multi_xapp_isolation(self):
        from telemetry.collector import TelemetryCollector
        collector = TelemetryCollector()
        collector.record_e2_event("xapp_a", "SUBSCRIPTION", {})
        collector.record_e2_event("xapp_b", "CONTROL", {})
        events_a = collector.get_events("xapp_a", window_sec=10)
        events_b = collector.get_events("xapp_b", window_sec=10)
        assert all(e["xapp_id"] == "xapp_a" for e in events_a)
        assert all(e["xapp_id"] == "xapp_b" for e in events_b)


# ─── Profiling Tests ─────────────────────────────────────────────────────────

class TestBehavioralProfiling:
    def test_profile_loading(self):
        from profiling.profile import ProfileLibrary
        lib = ProfileLibrary()
        profile = lib.get_profile("qoe_optimizer")
        assert profile is not None
        assert profile.role == "qoe_optimizer"

    def test_profile_deviation_benign(self):
        from profiling.profile import ProfileLibrary, ProfileMatcher
        from telemetry.extractor import FeatureVector
        lib = ProfileLibrary()
        matcher = ProfileMatcher(lib)
        profile = lib.get_profile("qoe_optimizer")
        # Simulate features within normal range
        features = FeatureVector(
            subscription_count=5,
            subscription_rate=0.5,
            sdl_read_rate=2.0,
            sdl_write_rate=0.5,
            cpu_mean=2.0,
            cpu_max=5.0,
            mem_mean=100.0,
            net_tx_rate=50.0,
        )
        deviation = matcher.compute_deviation(features, profile)
        assert deviation < 1.0  # Within normal range

    def test_profile_deviation_malicious(self):
        from profiling.profile import ProfileLibrary, ProfileMatcher
        from telemetry.extractor import FeatureVector
        lib = ProfileLibrary()
        matcher = ProfileMatcher(lib)
        profile = lib.get_profile("qoe_optimizer")
        # Simulate anomalous features
        features = FeatureVector(
            subscription_count=500,  # Way too many
            subscription_rate=50.0,  # Way too high
            sdl_read_rate=200.0,  # Data exfiltration pattern
            sdl_write_rate=0.5,
            cpu_mean=80.0,  # Resource exhaustion
            cpu_max=99.0,
            mem_mean=2000.0,  # Memory exhaustion
            net_tx_rate=10000.0,  # Large outbound transfer
        )
        deviation = matcher.compute_deviation(features, profile)
        assert deviation > 2.0  # Significantly anomalous


# ─── Detection Tests ─────────────────────────────────────────────────────────

class TestDetectionEngine:
    def test_rule_engine_subscription_bombing(self):
        from detection.rule_detector import RuleDetector
        from telemetry.extractor import FeatureVector
        detector = RuleDetector()
        features = FeatureVector(
            subscription_count=200,
            subscription_rate=20.0,
            sdl_read_rate=1.0,
            sdl_write_rate=0.1,
            cpu_mean=2.0,
            cpu_max=5.0,
            mem_mean=100.0,
            net_tx_rate=10.0,
        )
        alerts = detector.evaluate(features, xapp_id="test_xapp", role="qoe_optimizer")
        rule_ids = [a.rule_id for a in alerts]
        assert any("SUB" in rid for rid in rule_ids)

    def test_rule_engine_resource_exhaustion(self):
        from detection.rule_detector import RuleDetector
        from telemetry.extractor import FeatureVector
        detector = RuleDetector()
        features = FeatureVector(
            subscription_count=3,
            subscription_rate=0.1,
            sdl_read_rate=1.0,
            sdl_write_rate=0.1,
            cpu_mean=90.0,  # High CPU
            cpu_max=99.0,
            mem_mean=3000.0,  # High memory
            net_tx_rate=100.0,
        )
        alerts = detector.evaluate(features, xapp_id="test_xapp", role="qoe_optimizer")
        rule_ids = [a.rule_id for a in alerts]
        assert any("RES" in rid for rid in rule_ids)

    def test_ml_detector_training(self):
        from detection.ml_detector import MLDetector
        import numpy as np
        detector = MLDetector()
        # Generate synthetic benign training data
        np.random.seed(42)
        benign_features = np.random.randn(100, 20) * 0.5
        detector.fit(benign_features, role="qoe_optimizer")
        # Benign sample should have low anomaly score
        benign_sample = np.random.randn(1, 20) * 0.5
        score = detector.score(benign_sample, role="qoe_optimizer")
        assert score < 0.7  # Should be low
        # Anomalous sample
        anomalous = np.random.randn(1, 20) * 10 + 5
        score_anom = detector.score(anomalous, role="qoe_optimizer")
        assert score_anom > score  # Should be higher

    def test_fusion_combines_scores(self):
        from detection.fusion import TelemetryFusion, DetectionResult
        fusion = TelemetryFusion()
        result = fusion.fuse(
            profile_deviation=2.5,
            ml_anomaly_score=0.8,
            rule_alerts=[MagicMock(severity="HIGH", confidence=0.9)],
            xapp_id="test_xapp",
            role="qoe_optimizer"
        )
        assert isinstance(result, DetectionResult)
        assert result.is_malicious is not None
        assert 0.0 <= result.confidence <= 1.0

    def test_full_detection_pipeline(self):
        from detection.detector import DetectionEngine
        from core.ric import NearRTRIC
        ric = NearRTRIC()
        engine = DetectionEngine(ric)
        # Register and run a benign xApp
        from xapps.benign import QoEOptimizer
        xapp = QoEOptimizer()
        xapp.attach_ric(ric)
        ric.register_xapp(xapp)
        for _ in range(5):
            xapp.run_cycle()
        result = engine.evaluate_xapp("qoe_optimizer")
        assert result is not None
        assert result.xapp_id == "qoe_optimizer"


# ─── Explainability Tests ─────────────────────────────────────────────────────

class TestExplainability:
    def test_explanation_generation(self):
        from explainability.rule_engine import RuleExplainer
        explainer = RuleExplainer()
        rule_mock = MagicMock()
        rule_mock.rule_id = "SUB-001"
        rule_mock.severity = "HIGH"
        rule_mock.confidence = 0.9
        explanation = explainer.explain_rule(rule_mock, context={"subscription_count": 200})
        assert isinstance(explanation, str)
        assert len(explanation) > 10

    def test_audit_trail(self):
        from explainability.rule_engine import RuleExplainer
        explainer = RuleExplainer()
        trail = explainer.generate_audit_trail(
            xapp_id="test_xapp",
            detections=[MagicMock(rule_id="RES-001", severity="HIGH")],
            timestamp=time.time()
        )
        assert "xapp_id" in trail
        assert "test_xapp" in str(trail)


# ─── Evaluation Tests ─────────────────────────────────────────────────────────

class TestEvaluation:
    def test_benchmark_dataset_generation(self):
        from evaluation.benchmark import BenchmarkSuite
        suite = BenchmarkSuite()
        dataset = suite.generate_dataset(
            n_benign=5,
            n_malicious=5,
            duration_sec=10,
            seed=42
        )
        assert "features" in dataset
        assert "labels" in dataset
        assert len(dataset["features"]) > 0
        assert len(dataset["features"]) == len(dataset["labels"])

    def test_metrics_computation(self):
        from evaluation.metrics import DetectionMetrics
        metrics = DetectionMetrics()
        y_true = np.array([0, 0, 1, 1, 0, 1, 0, 1])
        y_pred = np.array([0, 0, 1, 1, 1, 1, 0, 0])
        results = metrics.compute(y_true, y_pred)
        assert "precision" in results
        assert "recall" in results
        assert "f1" in results
        assert "auc_roc" in results

    def test_ablation_study_runs(self):
        from evaluation.ablation import AblationStudy
        study = AblationStudy()
        # Quick ablation with minimal data
        results = study.run(
            n_xapps=3,
            duration_sec=5,
            seed=42
        )
        assert isinstance(results, dict)
        expected_conditions = ["full", "no_e2", "no_resource", "no_timing", "ml_only", "rules_only"]
        for cond in expected_conditions:
            assert cond in results, f"Missing ablation condition: {cond}"


# ─── Integration Tests ────────────────────────────────────────────────────────

class TestIntegration:
    def test_end_to_end_detection(self):
        """Full pipeline: spawn xApps → collect telemetry → detect → explain."""
        from core.ric import NearRTRIC
        from detection.detector import DetectionEngine
        from xapps.benign import QoEOptimizer
        from xapps.malicious import ResourceExhauster

        ric = NearRTRIC()
        engine = DetectionEngine(ric)

        # Register one benign, one malicious
        benign = QoEOptimizer()
        benign.attach_ric(ric)
        ric.register_xapp(benign)

        malicious = ResourceExhauster()
        malicious.attach_ric(ric)
        ric.register_xapp(malicious)

        # Run for several cycles
        for _ in range(20):
            benign.run_cycle()
            malicious.run_cycle()

        # Evaluate both
        benign_result = engine.evaluate_xapp("qoe_optimizer")
        malicious_result = engine.evaluate_xapp("resource_exhauster")

        # Benign should have lower anomaly score
        assert benign_result.anomaly_score < malicious_result.anomaly_score

    def test_50_xapps_scalability(self):
        """Test system handles 50 concurrent xApps without errors."""
        from xapps.registry import XAppRegistry
        from core.ric import NearRTRIC

        ric = NearRTRIC()
        registry = XAppRegistry(ric)
        xapps = registry.create_experiment_set(n_benign=30, n_malicious=20)

        assert len(xapps) == 50
        # Run one cycle for all
        for xapp in xapps:
            xapp.run_cycle()


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
