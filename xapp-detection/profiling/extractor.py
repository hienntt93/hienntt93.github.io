"""
Behavioral feature extractor for O-RAN xApp security research.
Extracts 50+ normalized features from raw telemetry for use by
ML detectors and profile matchers.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# ---------------------------------------------------------------------------
# Feature catalogue
# ---------------------------------------------------------------------------

# Each entry: (name, description, category)
FEATURE_CATALOGUE: List[Tuple[str, str, str]] = [
    # --- E2 features (13) ---
    ("e2_subscription_count",   "Total active E2 subscriptions",          "e2"),
    ("e2_sub_rate_1m",          "New subscriptions per minute (1m window)","e2"),
    ("e2_msg_rate_1s",          "E2 message rate – 1s window",            "e2"),
    ("e2_msg_rate_10s",         "E2 message rate – 10s window",           "e2"),
    ("e2_msg_rate_60s",         "E2 message rate – 60s window",           "e2"),
    ("e2_ctrl_rate_1s",         "E2 control rate – 1s window",            "e2"),
    ("e2_ctrl_rate_10s",        "E2 control rate – 10s window",           "e2"),
    ("e2_ctrl_rate_60s",        "E2 control rate – 60s window",           "e2"),
    ("e2_service_model_diversity", "Number of distinct service models",   "e2"),
    ("e2_ctrl_to_msg_ratio",    "Control-to-message ratio",               "e2"),
    ("e2_sub_to_ctrl_ratio",    "Subscription-to-control ratio",          "e2"),
    ("e2_msg_rate_delta",       "Rate change between 1s and 60s windows", "e2"),
    ("e2_ctrl_rate_delta",      "Control rate change across windows",     "e2"),

    # --- SDL / API features (12) ---
    ("sdl_read_rate_1s",        "SDL reads per second – 1s",              "sdl"),
    ("sdl_read_rate_10s",       "SDL reads per second – 10s",             "sdl"),
    ("sdl_read_rate_60s",       "SDL reads per second – 60s",             "sdl"),
    ("sdl_write_rate_1s",       "SDL writes per second – 1s",             "sdl"),
    ("sdl_write_rate_10s",      "SDL writes per second – 10s",            "sdl"),
    ("sdl_write_rate_60s",      "SDL writes per second – 60s",            "sdl"),
    ("sdl_namespace_count",     "Distinct namespaces accessed",           "sdl"),
    ("sdl_key_diversity",       "Unique keys per write (mean)",           "sdl"),
    ("sdl_write_volume_60s",    "Total keys written in 60 s",             "sdl"),
    ("sdl_read_write_ratio",    "SDL read/write ratio",                   "sdl"),
    ("sdl_write_rate_delta",    "Write rate change across windows",       "sdl"),
    ("sdl_namespace_entropy",   "Namespace access entropy",               "sdl"),

    # --- Resource features (10) ---
    ("res_cpu_mean",            "CPU mean % (30s)",                       "resource"),
    ("res_cpu_max",             "CPU max % (30s)",                        "resource"),
    ("res_cpu_variance",        "CPU variance (30s)",                     "resource"),
    ("res_cpu_spike_score",     "CPU spike: max/mean ratio",              "resource"),
    ("res_mem_mean",            "Memory mean MB (30s)",                   "resource"),
    ("res_mem_max",             "Memory max MB (30s)",                    "resource"),
    ("res_mem_growth",          "Memory growth rate (MB/s)",              "resource"),
    ("res_net_rx_rate",         "Net RX bytes/s (30s mean)",              "resource"),
    ("res_net_tx_rate",         "Net TX bytes/s (30s mean)",              "resource"),
    ("res_net_tx_rx_ratio",     "Network TX/RX ratio",                    "resource"),

    # --- Timing features (10) ---
    ("tim_periodicity_score",   "Periodicity score [0,1]",                "timing"),
    ("tim_burst_score",         "Burst score: fraction of fast ops",      "timing"),
    ("tim_regularity_score",    "Regularity (inverse gap entropy)",       "timing"),
    ("tim_inter_event_mean",    "Mean inter-event interval (s)",          "timing"),
    ("tim_inter_event_std",     "Std dev of inter-event interval (s)",    "timing"),
    ("tim_inter_event_cv",      "Coefficient of variation of gaps",       "timing"),
    ("tim_burst_count",         "Number of detected bursts",              "timing"),
    ("tim_burst_rate",          "Bursts per minute",                      "timing"),
    ("tim_period_estimate",     "Estimated period in seconds (0=none)",   "timing"),
    ("tim_jitter",              "Timing jitter (std / mean gap)",         "timing"),

    # --- Behavioral / composite features (11) ---
    ("beh_api_diversity",       "Number of distinct API call types",      "behavioral"),
    ("beh_role_alignment",      "Fraction of activity matching role profile","behavioral"),
    ("beh_behavior_entropy",    "Entropy over event-type distribution",   "behavioral"),
    ("beh_ctrl_without_sub",    "Control msgs sent without prior sub",    "behavioral"),
    ("beh_sub_churn_rate",      "Sub create/delete churn rate",           "behavioral"),
    ("beh_combined_rate",       "Total E2+SDL ops per second",            "behavioral"),
    ("beh_write_to_read_ratio", "SDL write/read ratio",                   "behavioral"),
    ("beh_sdl_api_ratio",       "SDL ops / total E2 msgs",                "behavioral"),
    ("beh_activity_concentration","Gini coefficient over event types",    "behavioral"),
    ("beh_session_age",         "Seconds since first observed activity",  "behavioral"),
    ("beh_event_acceleration",  "Rate change vs historical mean",         "behavioral"),
]

FEATURE_NAMES: List[str]        = [f[0] for f in FEATURE_CATALOGUE]
FEATURE_DESCRIPTIONS: List[str] = [f[1] for f in FEATURE_CATALOGUE]
FEATURE_CATEGORIES: List[str]   = [f[2] for f in FEATURE_CATALOGUE]
N_FEATURES: int                  = len(FEATURE_CATALOGUE)   # 56


# ---------------------------------------------------------------------------
# Input telemetry snapshot (passed to extractor)
# ---------------------------------------------------------------------------

@dataclass
class TelemetrySnapshot:
    """All raw data needed for feature extraction at one moment in time."""
    xapp_id: str
    timestamp: float = field(default_factory=time.time)

    # E2
    subscription_count: int       = 0
    new_subs_last_60s: int        = 0
    new_subs_last_1s: int         = 0
    msg_count_1s: int             = 0
    msg_count_10s: int            = 0
    msg_count_60s: int            = 0
    ctrl_count_1s: int            = 0
    ctrl_count_10s: int           = 0
    ctrl_count_60s: int           = 0
    service_models: List[str]     = field(default_factory=list)
    ctrl_without_prior_sub: int   = 0
    sub_deletes_last_60s: int     = 0

    # SDL
    sdl_reads_1s: int             = 0
    sdl_reads_10s: int            = 0
    sdl_reads_60s: int            = 0
    sdl_writes_1s: int            = 0
    sdl_writes_10s: int           = 0
    sdl_writes_60s: int           = 0
    namespaces_accessed: List[str]= field(default_factory=list)
    keys_written_60s: int         = 0
    keys_per_write_mean: float    = 1.0
    api_call_types: List[str]     = field(default_factory=list)

    # Resource
    cpu_samples: List[float]      = field(default_factory=list)
    mem_samples: List[float]      = field(default_factory=list)
    net_rx_samples: List[float]   = field(default_factory=list)
    net_tx_samples: List[float]   = field(default_factory=list)
    mem_samples_prev: List[float] = field(default_factory=list)  # for growth

    # Timing
    op_timestamps: List[float]    = field(default_factory=list)

    # Session
    first_seen: Optional[float]   = None

    # Historical context
    historical_event_rate: float  = 0.0  # baseline events/s


# ---------------------------------------------------------------------------
# Normalization parameters
# ---------------------------------------------------------------------------

@dataclass
class NormParams:
    """Min-max normalization bounds per feature."""
    mins: np.ndarray
    maxs: np.ndarray

    def normalize(self, fv: np.ndarray) -> np.ndarray:
        rng = self.maxs - self.mins
        rng = np.where(rng < 1e-9, 1.0, rng)
        return np.clip((fv - self.mins) / rng, 0.0, 1.0)

    @classmethod
    def fit(cls, matrix: np.ndarray) -> "NormParams":
        return cls(
            mins=matrix.min(axis=0),
            maxs=matrix.max(axis=0),
        )

    @classmethod
    def default(cls) -> "NormParams":
        """Heuristic bounds for common xApp feature ranges."""
        mins = np.zeros(N_FEATURES, dtype=float)
        maxs = np.array([
            # E2 (13)
            50.0, 20.0, 500.0, 200.0, 100.0, 100.0, 50.0, 20.0, 10.0,
            5.0, 5.0, 100.0, 50.0,
            # SDL (12)
            100.0, 50.0, 20.0, 50.0, 20.0, 10.0, 20.0, 50.0, 1000.0,
            10.0, 10.0, 4.0,
            # Resource (10)
            100.0, 100.0, 500.0, 10.0, 1024.0, 1024.0, 10.0, 1e7, 1e7, 10.0,
            # Timing (10)
            1.0, 1.0, 1.0, 10.0, 5.0, 5.0, 50.0, 10.0, 300.0, 5.0,
            # Behavioral (11)
            20.0, 1.0, 4.0, 100.0, 5.0, 500.0, 10.0, 10.0, 1.0, 86400.0, 10.0,
        ], dtype=float)
        return cls(mins=mins, maxs=maxs)


# ---------------------------------------------------------------------------
# Feature importance tracker
# ---------------------------------------------------------------------------

class FeatureImportanceTracker:
    """Accumulates feature importance scores from trained classifiers."""

    def __init__(self) -> None:
        self._importances: Dict[str, np.ndarray] = {}
        self._counts: Dict[str, int]             = {}

    def update(self, model_name: str, importances: np.ndarray) -> None:
        if len(importances) != N_FEATURES:
            return
        if model_name not in self._importances:
            self._importances[model_name] = np.zeros(N_FEATURES, dtype=float)
            self._counts[model_name] = 0
        n = self._counts[model_name]
        self._importances[model_name] = (
            self._importances[model_name] * n + importances
        ) / (n + 1)
        self._counts[model_name] += 1

    def aggregate(self) -> np.ndarray:
        """Return mean importance across all registered models."""
        if not self._importances:
            return np.ones(N_FEATURES, dtype=float) / N_FEATURES
        stacked = np.stack(list(self._importances.values()), axis=0)
        return stacked.mean(axis=0)

    def top_k(self, k: int = 10) -> List[Tuple[str, float]]:
        agg = self.aggregate()
        idx = np.argsort(agg)[::-1][:k]
        return [(FEATURE_NAMES[i], float(agg[i])) for i in idx]

    def report(self) -> Dict[str, float]:
        agg = self.aggregate()
        return {FEATURE_NAMES[i]: float(agg[i]) for i in range(N_FEATURES)}


# ---------------------------------------------------------------------------
# Main feature extractor
# ---------------------------------------------------------------------------

class BehavioralFeatureExtractor:
    """
    Extracts 56 behavioral features from a TelemetrySnapshot.

    Usage
    -----
    extractor = BehavioralFeatureExtractor()
    snapshot  = TelemetrySnapshot(xapp_id="xapp-qoe", ...)
    fv        = extractor.extract(snapshot)              # np.ndarray shape (56,)
    fv_norm   = extractor.extract_normalized(snapshot)   # clipped to [0,1]
    """

    def __init__(
        self,
        norm_params: Optional[NormParams] = None,
        importance_tracker: Optional[FeatureImportanceTracker] = None,
    ) -> None:
        self._norm   = norm_params or NormParams.default()
        self._tracker = importance_tracker or FeatureImportanceTracker()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def extract(self, snap: TelemetrySnapshot) -> np.ndarray:
        """Return raw (unnormalized) feature vector of length N_FEATURES."""
        feats: List[float] = []
        feats += self._e2_features(snap)
        feats += self._sdl_features(snap)
        feats += self._resource_features(snap)
        feats += self._timing_features(snap)
        feats += self._behavioral_features(snap, feats)
        assert len(feats) == N_FEATURES, (
            f"Feature count mismatch: got {len(feats)}, expected {N_FEATURES}"
        )
        return np.array(feats, dtype=np.float32)

    def extract_normalized(self, snap: TelemetrySnapshot) -> np.ndarray:
        """Return min-max normalized feature vector clipped to [0, 1]."""
        raw = self.extract(snap)
        return self._norm.normalize(raw.astype(float)).astype(np.float32)

    def fit_normalization(self, feature_matrix: np.ndarray) -> None:
        """Fit normalization parameters from a matrix of benign feature vectors."""
        self._norm = NormParams.fit(feature_matrix.astype(float))

    @property
    def feature_names(self) -> List[str]:
        return FEATURE_NAMES

    @property
    def importance_tracker(self) -> FeatureImportanceTracker:
        return self._tracker

    # ------------------------------------------------------------------
    # E2 features  (13)
    # ------------------------------------------------------------------

    def _e2_features(self, s: TelemetrySnapshot) -> List[float]:
        sub_count = float(s.subscription_count)
        sub_rate  = s.new_subs_last_60s / 60.0   # per second

        msg_rate_1s  = float(s.msg_count_1s)
        msg_rate_10s = s.msg_count_10s  / 10.0
        msg_rate_60s = s.msg_count_60s  / 60.0
        ctrl_rate_1s  = float(s.ctrl_count_1s)
        ctrl_rate_10s = s.ctrl_count_10s / 10.0
        ctrl_rate_60s = s.ctrl_count_60s / 60.0

        sm_diversity  = float(len(set(s.service_models)))

        # Ratios (clamped to avoid division-by-zero)
        ctrl_to_msg   = ctrl_rate_60s / max(msg_rate_60s, 1e-6)
        sub_to_ctrl   = sub_rate     / max(ctrl_rate_60s, 1e-6)

        # Rate deltas (how much the short-term rate exceeds the long-term mean)
        msg_delta  = msg_rate_1s  - msg_rate_60s
        ctrl_delta = ctrl_rate_1s - ctrl_rate_60s

        return [
            sub_count, sub_rate,
            msg_rate_1s, msg_rate_10s, msg_rate_60s,
            ctrl_rate_1s, ctrl_rate_10s, ctrl_rate_60s,
            sm_diversity, ctrl_to_msg, sub_to_ctrl,
            msg_delta, ctrl_delta,
        ]

    # ------------------------------------------------------------------
    # SDL / API features  (12)
    # ------------------------------------------------------------------

    def _sdl_features(self, s: TelemetrySnapshot) -> List[float]:
        r1  = float(s.sdl_reads_1s)
        r10 = s.sdl_reads_10s  / 10.0
        r60 = s.sdl_reads_60s  / 60.0
        w1  = float(s.sdl_writes_1s)
        w10 = s.sdl_writes_10s / 10.0
        w60 = s.sdl_writes_60s / 60.0

        ns_count = float(len(set(s.namespaces_accessed)))

        # Key diversity = mean keys per write
        key_div  = float(s.keys_per_write_mean)

        write_vol = float(s.keys_written_60s)

        rw_ratio     = r60 / max(w60, 1e-6)
        write_delta  = w1  - w60

        # Namespace access entropy
        ns_entropy   = _shannon_entropy(s.namespaces_accessed)

        return [r1, r10, r60, w1, w10, w60, ns_count, key_div,
                write_vol, rw_ratio, write_delta, ns_entropy]

    # ------------------------------------------------------------------
    # Resource features  (10)
    # ------------------------------------------------------------------

    def _resource_features(self, s: TelemetrySnapshot) -> List[float]:
        cpu_arr = np.array(s.cpu_samples, dtype=float) if s.cpu_samples else np.array([0.0])
        mem_arr = np.array(s.mem_samples, dtype=float) if s.mem_samples else np.array([0.0])
        rx_arr  = np.array(s.net_rx_samples, dtype=float) if s.net_rx_samples else np.array([0.0])
        tx_arr  = np.array(s.net_tx_samples, dtype=float) if s.net_tx_samples else np.array([0.0])

        cpu_mean = float(cpu_arr.mean())
        cpu_max  = float(cpu_arr.max())
        cpu_var  = float(cpu_arr.var())
        cpu_spike = cpu_max / max(cpu_mean, 1e-6)

        mem_mean = float(mem_arr.mean())
        mem_max  = float(mem_arr.max())

        # Memory growth (MB/s) – compare current to previous window
        prev_mem = np.array(s.mem_samples_prev, dtype=float) if s.mem_samples_prev else mem_arr
        mem_growth = float(mem_arr.mean() - prev_mem.mean()) / 30.0  # assume 30s window

        net_rx = float(rx_arr.mean())
        net_tx = float(tx_arr.mean())
        tx_rx  = net_tx / max(net_rx, 1e-6)

        return [cpu_mean, cpu_max, cpu_var, cpu_spike,
                mem_mean, mem_max, mem_growth,
                net_rx, net_tx, tx_rx]

    # ------------------------------------------------------------------
    # Timing features  (10)
    # ------------------------------------------------------------------

    def _timing_features(self, s: TelemetrySnapshot) -> List[float]:
        ts = np.array(s.op_timestamps, dtype=float)
        if len(ts) < 2:
            return [0.0] * 10

        ts   = np.sort(ts)
        gaps = np.diff(ts)

        iev_mean = float(gaps.mean())
        iev_std  = float(gaps.std())
        iev_cv   = iev_std / max(iev_mean, 1e-9)

        # Burst score: fraction of sub-50ms gaps
        burst_score = float(np.mean(gaps < 0.05))

        # Periodicity: inverse coefficient of variation, clipped
        period_score = float(np.clip(1.0 - iev_cv, 0.0, 1.0))

        # Regularity: 1 − normalised gap entropy
        bins   = np.histogram(gaps, bins=min(10, len(gaps)))[0]
        bins_p = bins[bins > 0]
        probs  = bins_p / bins_p.sum()
        entropy = -float(np.sum(probs * np.log(probs + 1e-12)))
        max_e   = math.log(len(probs) + 1)
        regularity = 1.0 - entropy / max(max_e, 1e-9)

        # Burst count (groups of events with internal gaps < 50ms)
        burst_starts = np.where(
            np.concatenate([[True], gaps[:-1] >= 0.05, [False]])
            & (gaps < 0.05)
        )[0]
        burst_count = int(len(burst_starts))

        # Observation window duration (seconds)
        obs_window = float(ts[-1] - ts[0]) if len(ts) > 1 else 1.0
        burst_rate = burst_count / max(obs_window / 60.0, 1e-6)  # bursts/min

        # Estimated period
        period_est = iev_mean if period_score > 0.8 else 0.0

        # Jitter
        jitter = iev_std / max(iev_mean, 1e-9)

        return [period_score, burst_score, regularity, iev_mean, iev_std,
                iev_cv, float(burst_count), burst_rate, period_est, jitter]

    # ------------------------------------------------------------------
    # Behavioral / composite features  (11)
    # ------------------------------------------------------------------

    def _behavioral_features(
        self, s: TelemetrySnapshot, preceding_feats: List[float]
    ) -> List[float]:
        # API diversity: distinct call types
        api_div = float(len(set(s.api_call_types)))

        # Role alignment: fraction of service models expected by a generic role
        # (Placeholder — proper scoring done in ProfileMatcher)
        role_align = 1.0 if s.service_models else 0.0

        # Behaviour entropy over event-type distribution
        all_types = list(s.api_call_types) + list(s.service_models)
        beh_entropy = _shannon_entropy(all_types)

        # Control without prior subscription
        ctrl_no_sub = float(s.ctrl_without_prior_sub)

        # Subscription churn
        sub_churn = (s.new_subs_last_60s + s.sub_deletes_last_60s) / 60.0

        # Combined rate: E2 msgs + SDL ops per second
        e2_rate   = preceding_feats[4]   # e2_msg_rate_60s (index in e2 block)
        sdl_rate  = preceding_feats[15]  # sdl_read_rate_60s (index 13+2)
        combined  = e2_rate + sdl_rate

        # Write / read ratio
        w60 = preceding_feats[18]        # sdl_write_rate_60s
        r60 = preceding_feats[15]        # sdl_read_rate_60s
        wr_ratio = w60 / max(r60, 1e-6)

        # SDL ops per E2 message
        sdl_e2 = (s.sdl_reads_60s + s.sdl_writes_60s) / max(s.msg_count_60s, 1)

        # Activity concentration: Gini coefficient over event types
        counts = _type_counts(all_types)
        gini   = _gini(list(counts.values()))

        # Session age
        age = (s.timestamp - s.first_seen) if s.first_seen else 0.0

        # Event acceleration: current rate vs historical baseline
        curr_rate = e2_rate + sdl_rate
        hist_rate = s.historical_event_rate
        accel     = (curr_rate - hist_rate) / max(hist_rate, 1e-6)

        return [api_div, role_align, beh_entropy, ctrl_no_sub, sub_churn,
                combined, wr_ratio, sdl_e2, gini, age, accel]


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(items: List[str]) -> float:
    """Shannon entropy of a categorical sequence."""
    if not items:
        return 0.0
    counts = _type_counts(items)
    total  = sum(counts.values())
    probs  = np.array(list(counts.values()), dtype=float) / total
    return float(-np.sum(probs * np.log(probs + 1e-12)))


def _type_counts(items: List[str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return counts


def _gini(values: List[float]) -> float:
    """Gini coefficient of a list of counts (0 = equal, 1 = concentrated)."""
    if not values:
        return 0.0
    arr = np.sort(np.array(values, dtype=float))
    n   = len(arr)
    idx = np.arange(1, n + 1)
    return float((2 * np.sum(idx * arr) / (n * arr.sum())) - (n + 1) / n)
