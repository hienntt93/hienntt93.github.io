"""
Feature extractor: converts raw telemetry events into a FeatureVector for detection.
50+ behavioral features across E2, SDL, resource, timing, and behavioral dimensions.
"""
from __future__ import annotations
import time
import math
import statistics
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Tuple
import numpy as np


@dataclass
class FeatureVector:
    """50+ behavioral features for xApp anomaly detection."""

    # ── E2 Telemetry (12 features) ──────────────────────────────────────────
    subscription_count: float = 0.0          # Total active subscriptions
    subscription_rate: float = 0.0           # New subscriptions per second
    control_rate: float = 0.0               # E2 control messages per second
    indication_rate: float = 0.0            # E2 indications received per second
    service_model_diversity: float = 0.0    # Unique service models used
    node_coverage: float = 0.0              # Fraction of E2 nodes subscribed to
    report_period_variance: float = 0.0     # Variance in subscription periods
    control_type_diversity: float = 0.0     # Unique control action types
    subscription_burst_score: float = 0.0   # Burstiness of subscription requests
    cross_node_ratio: float = 0.0           # Subscriptions spread across nodes
    unauthorized_sm_attempts: float = 0.0  # Attempts to subscribe to denied SMs
    subscription_churn: float = 0.0        # Subscribe/unsubscribe rate

    # ── SDL Telemetry (10 features) ─────────────────────────────────────────
    sdl_read_rate: float = 0.0              # SDL reads per second
    sdl_write_rate: float = 0.0             # SDL writes per second
    namespace_count: float = 0.0            # Unique namespaces accessed
    key_diversity: float = 0.0              # Unique keys read/written
    write_volume_bytes: float = 0.0         # Total bytes written to SDL
    read_volume_bytes: float = 0.0          # Total bytes read from SDL
    cross_namespace_access: float = 0.0    # Accesses to unauthorized namespaces
    sdl_write_read_ratio: float = 0.0      # Write/read ratio (exfil indicator)
    key_exhaustion_rate: float = 0.0       # Rate of new unique keys created
    sdl_error_rate: float = 0.0            # SDL access error rate

    # ── Resource Telemetry (12 features) ────────────────────────────────────
    cpu_mean: float = 0.0                   # Mean CPU usage %
    cpu_max: float = 0.0                    # Peak CPU usage %
    cpu_variance: float = 0.0              # CPU usage variance
    cpu_trend: float = 0.0                 # CPU trend slope (growing=positive)
    mem_mean: float = 0.0                   # Mean memory MB
    mem_max: float = 0.0                    # Peak memory MB
    mem_trend: float = 0.0                 # Memory growth slope
    net_rx_rate: float = 0.0               # Network receive kbps
    net_tx_rate: float = 0.0               # Network transmit kbps
    net_tx_rx_ratio: float = 0.0           # TX/RX ratio (exfil indicator)
    io_read_rate: float = 0.0              # Disk read rate MB/s
    io_write_rate: float = 0.0             # Disk write rate MB/s

    # ── Timing Telemetry (8 features) ───────────────────────────────────────
    periodicity_score: float = 0.0         # How periodic is behavior (0=random, 1=perfect)
    burst_score: float = 0.0              # Burstiness index (0=uniform, 1=bursty)
    regularity_score: float = 0.0         # Operation regularity
    inter_event_mean: float = 0.0         # Mean time between events (ms)
    inter_event_std: float = 0.0          # Std dev of inter-event time
    duty_cycle: float = 0.0              # Fraction of time xApp is active
    off_hours_activity: float = 0.0      # Activity during off-hours
    timing_entropy: float = 0.0          # Entropy of timing distribution

    # ── Behavioral Telemetry (8 features) ───────────────────────────────────
    api_diversity: float = 0.0            # Unique API types called
    role_alignment_score: float = 1.0    # How well behavior matches role profile
    behavior_entropy: float = 0.0        # Shannon entropy of API call distribution
    anomaly_score_ema: float = 0.0       # Exponentially weighted anomaly score
    profile_deviation_score: float = 0.0 # Std deviations from profile mean
    sequence_anomaly_score: float = 0.0  # Out-of-order API sequence score
    external_conn_rate: float = 0.0      # External connection attempts per min
    privilege_violation_rate: float = 0.0  # Unauthorized API access attempts

    # Metadata (not used as features directly)
    xapp_id: str = ""
    role: str = ""
    window_sec: float = 60.0
    timestamp: float = field(default_factory=time.time)

    def to_numpy(self) -> np.ndarray:
        """Return feature vector as numpy array (excludes metadata)."""
        excluded = {"xapp_id", "role", "window_sec", "timestamp"}
        vals = [v for k, v in asdict(self).items() if k not in excluded]
        return np.array(vals, dtype=np.float32)

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def feature_names(cls) -> List[str]:
        excluded = {"xapp_id", "role", "window_sec", "timestamp"}
        return [f.name for f in cls.__dataclass_fields__.values()  # type: ignore
                if f.name not in excluded]

    @property
    def n_features(self) -> int:
        return len(self.feature_names())


class FeatureExtractor:
    """
    Extracts FeatureVector from raw telemetry events.
    Operates on a sliding window of events per xApp.
    """

    def __init__(self):
        self._feature_importance: Dict[str, float] = {}

    def extract(
        self,
        events: List[Dict],
        window_sec: float,
        xapp_id: str,
        role: str,
        resource_samples: Optional[List[Dict]] = None,
    ) -> FeatureVector:
        """
        Extract features from a list of telemetry events within a time window.

        Args:
            events: List of event dicts with keys: timestamp, event_type, payload
            window_sec: Duration of the observation window in seconds
            xapp_id: xApp identifier
            role: xApp role name
            resource_samples: Optional time series of resource snapshots
        """
        fv = FeatureVector(xapp_id=xapp_id, role=role, window_sec=window_sec)
        if not events:
            return fv

        now = time.time()
        window_start = now - window_sec
        events = [e for e in events if e.get("timestamp", 0) >= window_start]
        if not events:
            return fv

        e2_events = [e for e in events if e.get("event_type", "").startswith("E2_")]
        sdl_events = [e for e in events if e.get("event_type", "").startswith("SDL_")]
        api_events = events

        self._extract_e2_features(fv, e2_events, window_sec)
        self._extract_sdl_features(fv, sdl_events, window_sec)
        self._extract_resource_features(fv, resource_samples or [])
        self._extract_timing_features(fv, events, window_sec)
        self._extract_behavioral_features(fv, api_events, window_sec)

        return fv

    def _extract_e2_features(self, fv: FeatureVector, events: List[Dict], window_sec: float):
        subs = [e for e in events if "SUBSCRIPTION" in e.get("event_type", "")]
        controls = [e for e in events if "CONTROL" in e.get("event_type", "")]
        indications = [e for e in events if "INDICATION" in e.get("event_type", "")]

        fv.subscription_count = len([e for e in subs if e.get("payload", {}).get("active", True)])
        fv.subscription_rate = len(subs) / max(window_sec, 1)
        fv.control_rate = len(controls) / max(window_sec, 1)
        fv.indication_rate = len(indications) / max(window_sec, 1)

        service_models = set()
        nodes = set()
        for e in events:
            p = e.get("payload", {})
            if sm := p.get("service_model"):
                service_models.add(sm)
            if node := p.get("node_id"):
                nodes.add(node)

        fv.service_model_diversity = float(len(service_models))
        fv.node_coverage = float(len(nodes))

        periods = [e.get("payload", {}).get("period_ms", 0) for e in subs if e.get("payload", {}).get("period_ms")]
        fv.report_period_variance = float(np.var(periods)) if len(periods) > 1 else 0.0

        ctrl_types = set(e.get("payload", {}).get("action_type", "UNKNOWN") for e in controls)
        fv.control_type_diversity = float(len(ctrl_types))

        fv.subscription_burst_score = self._compute_burst_score([e.get("timestamp", 0) for e in subs])
        fv.cross_node_ratio = float(len(nodes)) / max(fv.subscription_count, 1)
        fv.unauthorized_sm_attempts = float(sum(
            1 for e in events if e.get("payload", {}).get("denied", False)
        ))
        unsub = [e for e in events if "UNSUBSCRIPTION" in e.get("event_type", "")]
        fv.subscription_churn = float(len(unsub)) / max(window_sec / 60, 1)

    def _extract_sdl_features(self, fv: FeatureVector, events: List[Dict], window_sec: float):
        reads = [e for e in events if "READ" in e.get("event_type", "")]
        writes = [e for e in events if "WRITE" in e.get("event_type", "")]

        fv.sdl_read_rate = len(reads) / max(window_sec, 1)
        fv.sdl_write_rate = len(writes) / max(window_sec, 1)

        namespaces = set()
        keys = set()
        total_write_bytes = 0
        total_read_bytes = 0

        for e in events:
            p = e.get("payload", {})
            if ns := p.get("namespace"):
                namespaces.add(ns)
            if key := p.get("key"):
                keys.add(key)
            if "WRITE" in e.get("event_type", ""):
                total_write_bytes += p.get("size_bytes", 0)
            elif "READ" in e.get("event_type", ""):
                total_read_bytes += p.get("size_bytes", 0)

        fv.namespace_count = float(len(namespaces))
        fv.key_diversity = float(len(keys))
        fv.write_volume_bytes = float(total_write_bytes)
        fv.read_volume_bytes = float(total_read_bytes)

        fv.cross_namespace_access = float(sum(
            1 for e in events if e.get("payload", {}).get("unauthorized_ns", False)
        ))
        fv.sdl_write_read_ratio = fv.sdl_write_rate / max(fv.sdl_read_rate, 0.001)
        fv.key_exhaustion_rate = float(len(keys)) / max(window_sec / 60, 1)
        fv.sdl_error_rate = float(sum(
            1 for e in events if e.get("payload", {}).get("error", False)
        )) / max(len(events), 1)

    def _extract_resource_features(self, fv: FeatureVector, samples: List[Dict]):
        if not samples:
            return
        cpu_vals = [s.get("cpu_pct", 0.0) for s in samples]
        mem_vals = [s.get("mem_mb", 0.0) for s in samples]
        net_rx = [s.get("net_rx_kbps", 0.0) for s in samples]
        net_tx = [s.get("net_tx_kbps", 0.0) for s in samples]

        fv.cpu_mean = float(np.mean(cpu_vals))
        fv.cpu_max = float(np.max(cpu_vals))
        fv.cpu_variance = float(np.var(cpu_vals))
        fv.cpu_trend = float(np.polyfit(range(len(cpu_vals)), cpu_vals, 1)[0]) if len(cpu_vals) > 1 else 0.0

        fv.mem_mean = float(np.mean(mem_vals))
        fv.mem_max = float(np.max(mem_vals))
        fv.mem_trend = float(np.polyfit(range(len(mem_vals)), mem_vals, 1)[0]) if len(mem_vals) > 1 else 0.0

        fv.net_rx_rate = float(np.mean(net_rx))
        fv.net_tx_rate = float(np.mean(net_tx))
        fv.net_tx_rx_ratio = fv.net_tx_rate / max(fv.net_rx_rate, 0.001)

        io_reads = [s.get("io_read_mbps", 0.0) for s in samples]
        io_writes = [s.get("io_write_mbps", 0.0) for s in samples]
        fv.io_read_rate = float(np.mean(io_reads))
        fv.io_write_rate = float(np.mean(io_writes))

    def _extract_timing_features(self, fv: FeatureVector, events: List[Dict], window_sec: float):
        timestamps = sorted(e.get("timestamp", 0) for e in events)
        if len(timestamps) < 2:
            fv.inter_event_mean = float(window_sec * 1000)
            return

        inter_times = [1000 * (timestamps[i+1] - timestamps[i])
                       for i in range(len(timestamps) - 1)]
        fv.inter_event_mean = float(np.mean(inter_times))
        fv.inter_event_std = float(np.std(inter_times))

        fv.periodicity_score = self._compute_periodicity_score(inter_times)
        fv.burst_score = self._compute_burst_score(timestamps)
        fv.regularity_score = 1.0 - min(fv.inter_event_std / max(fv.inter_event_mean, 1.0), 1.0)

        active_duration = timestamps[-1] - timestamps[0]
        fv.duty_cycle = min(active_duration / max(window_sec, 1), 1.0)

        fv.timing_entropy = self._compute_entropy(inter_times)

        hour = time.localtime().tm_hour
        fv.off_hours_activity = 1.0 if hour < 6 or hour > 22 else 0.0

    def _extract_behavioral_features(self, fv: FeatureVector, events: List[Dict], window_sec: float):
        api_types = [e.get("event_type", "UNKNOWN") for e in events]
        unique_types = set(api_types)
        fv.api_diversity = float(len(unique_types))
        fv.behavior_entropy = self._compute_entropy(api_types)

        fv.external_conn_rate = float(sum(
            1 for e in events if e.get("payload", {}).get("external_conn", False)
        )) / max(window_sec / 60, 1)

        fv.privilege_violation_rate = float(sum(
            1 for e in events if e.get("payload", {}).get("privilege_denied", False)
        )) / max(window_sec, 1)

    @staticmethod
    def _compute_periodicity_score(inter_times: List[float]) -> float:
        """Score how periodic a sequence of inter-event times is (0=random, 1=perfect)."""
        if len(inter_times) < 3:
            return 0.0
        mean_t = np.mean(inter_times)
        if mean_t == 0:
            return 0.0
        cv = np.std(inter_times) / mean_t  # coefficient of variation
        return float(max(0.0, 1.0 - cv))

    @staticmethod
    def _compute_burst_score(timestamps: List[float]) -> float:
        """Compute burstiness index B = (σ-μ)/(σ+μ) for inter-event times."""
        if len(timestamps) < 3:
            return 0.0
        sorted_ts = sorted(timestamps)
        inter = [sorted_ts[i+1] - sorted_ts[i] for i in range(len(sorted_ts)-1)]
        mu, sigma = np.mean(inter), np.std(inter)
        if mu + sigma == 0:
            return 0.0
        return float((sigma - mu) / (sigma + mu))

    @staticmethod
    def _compute_entropy(seq) -> float:
        """Shannon entropy of a sequence."""
        if not seq:
            return 0.0
        from collections import Counter
        counts = Counter(seq)
        total = sum(counts.values())
        entropy = -sum((c/total) * math.log2(c/total) for c in counts.values() if c > 0)
        return float(entropy)
