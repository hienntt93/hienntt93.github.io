"""
Multi-modal telemetry collector for O-RAN xApp security research.
Collects E2, API, resource, and timing telemetry with sliding-window
feature extraction for downstream ML and rule-based detectors.
"""

from __future__ import annotations

import collections
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

import numpy as np

# ---------------------------------------------------------------------------
# Raw event / telemetry record types
# ---------------------------------------------------------------------------

@dataclass
class RawEvent:
    """Timestamped log entry for a single xApp operation."""
    timestamp: float          # Unix epoch seconds
    xapp_id: str
    category: str             # e2 | api | resource | timing
    event_type: str           # e.g. "subscribe", "sdl_write", "cpu_sample"
    value: float              # primary numeric payload
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class E2Telemetry:
    """Snapshot of E2-layer metrics for one xApp at one instant."""
    timestamp: float
    xapp_id: str
    subscription_count: int   = 0
    msg_rate: float           = 0.0   # messages / second
    control_rate: float       = 0.0   # control msgs / second
    service_models: List[str] = field(default_factory=list)
    sub_attempt_rate: float   = 0.0   # subscription attempts / second


@dataclass
class APITelemetry:
    """Snapshot of xApp SDK / SDL API metrics."""
    timestamp: float
    xapp_id: str
    sdl_read_rate: float           = 0.0
    sdl_write_rate: float          = 0.0
    sub_attempt_rate: float        = 0.0
    control_msg_rate: float        = 0.0
    namespaces_accessed: List[str] = field(default_factory=list)
    keys_written: int              = 0


@dataclass
class ResourceTelemetry:
    """CPU / memory / network snapshot."""
    timestamp: float
    xapp_id: str
    cpu_pct: float       = 0.0
    mem_mb: float        = 0.0
    net_rx_bytes_s: float = 0.0
    net_tx_bytes_s: float = 0.0


@dataclass
class TimingTelemetry:
    """Inter-operation interval and burst characteristics."""
    timestamp: float
    xapp_id: str
    inter_op_intervals: List[float] = field(default_factory=list)  # seconds
    burst_size: int                 = 0
    burst_duration: float           = 0.0   # seconds
    periodicity_detected: bool      = False
    period_estimate: float          = 0.0   # seconds


# ---------------------------------------------------------------------------
# Sliding-window ring buffer
# ---------------------------------------------------------------------------

class SlidingWindowBuffer:
    """
    Thread-safe ring buffer retaining events within the last `max_age_seconds`.
    Supports multiple named windows backed by the same underlying deque.
    """

    WINDOWS = [1, 5, 30, 300]   # seconds: 1s, 5s, 30s, 5min

    def __init__(self, max_age_seconds: float = 360.0):
        self._max_age = max_age_seconds
        self._buf: Deque[RawEvent] = collections.deque()
        self._lock = threading.Lock()

    def append(self, event: RawEvent) -> None:
        with self._lock:
            self._buf.append(event)
            self._evict()

    def _evict(self) -> None:
        """Drop events older than max_age from the left end."""
        cutoff = time.time() - self._max_age
        while self._buf and self._buf[0].timestamp < cutoff:
            self._buf.popleft()

    def events_in_window(
        self,
        window_seconds: float,
        xapp_id: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[RawEvent]:
        """Return events within the last `window_seconds`."""
        cutoff = time.time() - window_seconds
        with self._lock:
            out: List[RawEvent] = []
            for ev in self._buf:
                if ev.timestamp < cutoff:
                    continue
                if xapp_id is not None and ev.xapp_id != xapp_id:
                    continue
                if category is not None and ev.category != category:
                    continue
                out.append(ev)
        return out

    def all_xapp_ids(self) -> List[str]:
        with self._lock:
            return list({ev.xapp_id for ev in self._buf})


# ---------------------------------------------------------------------------
# Per-xApp accumulator (counters between snapshots)
# ---------------------------------------------------------------------------

class XAppAccumulator:
    """Accumulates raw incremental counts between telemetry snapshots."""

    def __init__(self, xapp_id: str):
        self.xapp_id = xapp_id
        self._lock = threading.Lock()
        self.reset_time: float = time.time()

        # E2
        self.subscription_count: int   = 0
        self.msg_count: int            = 0
        self.control_count: int        = 0
        self.sub_attempts: int         = 0
        self.service_models: List[str] = []

        # API / SDL
        self.sdl_reads: int            = 0
        self.sdl_writes: int           = 0
        self.namespaces: List[str]     = []
        self.keys_written: int         = 0

        # Resource (lists of samples for the current window)
        self.cpu_samples: List[float]  = []
        self.mem_samples: List[float]  = []
        self.net_rx_samples: List[float] = []
        self.net_tx_samples: List[float] = []

        # All operation timestamps (for timing analysis)
        self.op_timestamps: List[float] = []

    def record_e2(
        self,
        event_type: str,
        value: float = 1.0,
        service_model: Optional[str] = None,
    ) -> None:
        with self._lock:
            if event_type == "subscribe":
                self.subscription_count += int(value)
                self.sub_attempts += 1
                if service_model and service_model not in self.service_models:
                    self.service_models.append(service_model)
            elif event_type == "message":
                self.msg_count += 1
            elif event_type == "control":
                self.control_count += 1
            self.op_timestamps.append(time.time())

    def record_api(
        self,
        event_type: str,
        namespace: Optional[str] = None,
        keys: int = 0,
    ) -> None:
        with self._lock:
            if event_type == "sdl_read":
                self.sdl_reads += 1
            elif event_type == "sdl_write":
                self.sdl_writes += 1
                self.keys_written += keys
            if namespace and namespace not in self.namespaces:
                self.namespaces.append(namespace)
            self.op_timestamps.append(time.time())

    def record_resource(
        self, cpu: float, mem: float, net_rx: float, net_tx: float
    ) -> None:
        with self._lock:
            self.cpu_samples.append(cpu)
            self.mem_samples.append(mem)
            self.net_rx_samples.append(net_rx)
            self.net_tx_samples.append(net_tx)

    def flush(
        self,
    ) -> Tuple[E2Telemetry, APITelemetry, ResourceTelemetry, TimingTelemetry]:
        """Return telemetry snapshots and reset all counters."""
        with self._lock:
            now = time.time()
            elapsed = max(now - self.reset_time, 1e-6)

            e2 = E2Telemetry(
                timestamp=now,
                xapp_id=self.xapp_id,
                subscription_count=self.subscription_count,
                msg_rate=self.msg_count / elapsed,
                control_rate=self.control_count / elapsed,
                service_models=list(self.service_models),
                sub_attempt_rate=self.sub_attempts / elapsed,
            )

            api = APITelemetry(
                timestamp=now,
                xapp_id=self.xapp_id,
                sdl_read_rate=self.sdl_reads / elapsed,
                sdl_write_rate=self.sdl_writes / elapsed,
                sub_attempt_rate=self.sub_attempts / elapsed,
                control_msg_rate=self.control_count / elapsed,
                namespaces_accessed=list(self.namespaces),
                keys_written=self.keys_written,
            )

            def _stats(lst: List[float]) -> Tuple[float, float]:
                if not lst:
                    return 0.0, 0.0
                arr = np.array(lst, dtype=float)
                return float(arr.mean()), float(arr.max())

            cpu_mean, _ = _stats(self.cpu_samples)
            mem_mean, _ = _stats(self.mem_samples)
            rx_mean, _  = _stats(self.net_rx_samples)
            tx_mean, _  = _stats(self.net_tx_samples)

            resource = ResourceTelemetry(
                timestamp=now,
                xapp_id=self.xapp_id,
                cpu_pct=cpu_mean,
                mem_mb=mem_mean,
                net_rx_bytes_s=rx_mean,
                net_tx_bytes_s=tx_mean,
            )

            ts = self.op_timestamps
            intervals = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)] if len(ts) >= 2 else []
            burst_size, burst_dur, period, period_flag = _analyze_timing(ts)

            timing = TimingTelemetry(
                timestamp=now,
                xapp_id=self.xapp_id,
                inter_op_intervals=intervals,
                burst_size=burst_size,
                burst_duration=burst_dur,
                periodicity_detected=period_flag,
                period_estimate=period,
            )

            # Reset all counters
            self.reset_time = now
            self.subscription_count = 0
            self.msg_count = 0
            self.control_count = 0
            self.sub_attempts = 0
            self.service_models = []
            self.sdl_reads = 0
            self.sdl_writes = 0
            self.namespaces = []
            self.keys_written = 0
            self.cpu_samples = []
            self.mem_samples = []
            self.net_rx_samples = []
            self.net_tx_samples = []
            self.op_timestamps = []

        return e2, api, resource, timing


# ---------------------------------------------------------------------------
# Timing analysis helpers
# ---------------------------------------------------------------------------

def _analyze_timing(ts: List[float]) -> Tuple[int, float, float, bool]:
    """Detect bursts and periodicity from a list of operation timestamps."""
    if len(ts) < 2:
        return 0, 0.0, 0.0, False

    ts_arr = np.sort(np.array(ts, dtype=float))
    gaps   = np.diff(ts_arr)

    # Burst: consecutive events separated by less than 50 ms
    burst_mask  = gaps < 0.05
    burst_size  = int(np.sum(burst_mask)) + 1
    burst_dur   = float(np.sum(gaps[burst_mask]))

    # Periodicity via coefficient of variation
    period     = 0.0
    is_periodic = False
    if len(gaps) >= 8:
        mean_gap = float(gaps.mean())
        std_gap  = float(gaps.std())
        cv = std_gap / (mean_gap + 1e-9)
        if cv < 0.15:           # CV < 15% → regular / periodic
            is_periodic = True
            period = mean_gap

    return burst_size, burst_dur, period, is_periodic


def _timing_features(ts_arr: np.ndarray) -> Tuple[float, float, float, float, float]:
    """Return (burst_score, period_score, regularity, iev_mean, iev_std)."""
    if len(ts_arr) < 2:
        return 0.0, 0.0, 1.0, 0.0, 0.0

    ts_arr   = np.sort(ts_arr)
    gaps     = np.diff(ts_arr)
    iev_mean = float(gaps.mean())
    iev_std  = float(gaps.std())
    cv       = iev_std / (iev_mean + 1e-9)

    burst_score  = float(np.mean(gaps < 0.05))
    period_score = float(np.clip(1.0 - cv, 0.0, 1.0))

    # Regularity via gap-distribution entropy
    bins  = np.histogram(gaps, bins=min(10, len(gaps)))[0]
    bins  = bins[bins > 0]
    probs = bins / bins.sum()
    entropy     = -float(np.sum(probs * np.log(probs + 1e-12)))
    max_entropy = math.log(len(probs) + 1)
    regularity  = 1.0 - entropy / (max_entropy + 1e-9)

    return burst_score, period_score, float(regularity), iev_mean, iev_std


def _safe_feat_stats(vals: List[float], include_var: bool = False) -> List[float]:
    if not vals:
        return [0.0, 0.0, 0.0] if include_var else [0.0, 0.0]
    arr = np.array(vals, dtype=float)
    out: List[float] = [float(arr.mean()), float(arr.max())]
    if include_var:
        out.append(float(arr.var()))
    return out


# ---------------------------------------------------------------------------
# Feature names (must stay in sync with FeatureExtractor.extract())
# ---------------------------------------------------------------------------

FEATURE_NAMES: List[str] = [
    # E2 – subscription counts at 4 window sizes
    "e2_sub_count_1s", "e2_sub_count_5s", "e2_sub_count_30s", "e2_sub_count_300s",
    # E2 – message rates at 4 window sizes
    "e2_msg_rate_1s",  "e2_msg_rate_5s",  "e2_msg_rate_30s",  "e2_msg_rate_300s",
    # E2 – control rates at 4 window sizes
    "e2_ctrl_rate_1s", "e2_ctrl_rate_5s", "e2_ctrl_rate_30s", "e2_ctrl_rate_300s",
    # E2 – service-model diversity (from 30 s window)
    "e2_sm_diversity",
    # API / SDL read rates (3 windows)
    "api_sdl_read_1s",  "api_sdl_read_5s",  "api_sdl_read_30s",
    # API / SDL write rates (3 windows)
    "api_sdl_write_1s", "api_sdl_write_5s", "api_sdl_write_30s",
    # SDL namespace count (30 s window)
    "api_ns_count",
    # Resource – CPU (mean, max, variance over 30 s)
    "res_cpu_mean", "res_cpu_max", "res_cpu_var",
    # Resource – memory (mean, max over 30 s)
    "res_mem_mean", "res_mem_max",
    # Resource – network rates
    "res_net_rx", "res_net_tx",
    # Timing
    "tim_burst_score", "tim_period_score", "tim_regularity",
    "tim_iev_mean",    "tim_iev_std",
]


# ---------------------------------------------------------------------------
# Feature extractor
# ---------------------------------------------------------------------------

class FeatureExtractor:
    """Extracts sliding-window aggregate features from the ring buffer."""

    def __init__(self, buffer: SlidingWindowBuffer):
        self._buf = buffer

    def extract(self, xapp_id: str) -> np.ndarray:
        """Return a 1-D float32 feature vector for `xapp_id`."""
        feats: List[float] = []

        # ---- E2 subscription counts at each window ----
        for w in [1, 5, 30, 300]:
            evs  = self._buf.events_in_window(w, xapp_id=xapp_id, category="e2")
            subs = sum(1 for e in evs if e.event_type == "subscribe")
            feats.append(float(subs))

        # ---- E2 message rates at each window ----
        for w in [1, 5, 30, 300]:
            evs  = self._buf.events_in_window(w, xapp_id=xapp_id, category="e2")
            msgs = sum(1 for e in evs if e.event_type == "message")
            feats.append(msgs / max(float(w), 1.0))

        # ---- E2 control rates at each window ----
        for w in [1, 5, 30, 300]:
            evs   = self._buf.events_in_window(w, xapp_id=xapp_id, category="e2")
            ctrls = sum(1 for e in evs if e.event_type == "control")
            feats.append(ctrls / max(float(w), 1.0))

        # ---- E2 service-model diversity (30 s) ----
        evs30  = self._buf.events_in_window(30, xapp_id=xapp_id, category="e2")
        sm_set = {e.metadata.get("service_model", "") for e in evs30}
        feats.append(float(len(sm_set)))

        # ---- SDL read rates ----
        for w in [1, 5, 30]:
            evs   = self._buf.events_in_window(w, xapp_id=xapp_id, category="api")
            reads = sum(1 for e in evs if e.event_type == "sdl_read")
            feats.append(reads / max(float(w), 1.0))

        # ---- SDL write rates ----
        for w in [1, 5, 30]:
            evs    = self._buf.events_in_window(w, xapp_id=xapp_id, category="api")
            writes = sum(1 for e in evs if e.event_type == "sdl_write")
            feats.append(writes / max(float(w), 1.0))

        # ---- SDL namespace count (30 s) ----
        api30  = self._buf.events_in_window(30, xapp_id=xapp_id, category="api")
        ns_set = {e.metadata.get("namespace", "") for e in api30}
        feats.append(float(len(ns_set)))

        # ---- Resource features (30 s) ----
        res30   = self._buf.events_in_window(30, xapp_id=xapp_id, category="resource")
        cpu_v   = [e.value for e in res30 if e.event_type == "cpu"]
        mem_v   = [e.value for e in res30 if e.event_type == "mem"]
        rx_v    = [e.value for e in res30 if e.event_type == "net_rx"]
        tx_v    = [e.value for e in res30 if e.event_type == "net_tx"]

        feats += _safe_feat_stats(cpu_v, include_var=True)    # mean, max, var
        feats += _safe_feat_stats(mem_v, include_var=False)   # mean, max
        feats.append(float(np.mean(rx_v)) if rx_v else 0.0)
        feats.append(float(np.mean(tx_v)) if tx_v else 0.0)

        # ---- Timing features (30 s, all categories) ----
        all30  = self._buf.events_in_window(30, xapp_id=xapp_id)
        ts_arr = np.array([e.timestamp for e in all30], dtype=float)
        bs, ps, reg, iev_m, iev_s = _timing_features(ts_arr)
        feats += [bs, ps, reg, iev_m, iev_s]

        return np.array(feats, dtype=np.float32)

    @property
    def feature_names(self) -> List[str]:
        return FEATURE_NAMES


# ---------------------------------------------------------------------------
# Main Telemetry Collector
# ---------------------------------------------------------------------------

class TelemetryCollector:
    """
    Central telemetry hub for O-RAN xApp security monitoring.

    Usage
    -----
    collector = TelemetryCollector()
    collector.start()                               # start background snapshot thread

    collector.record_e2_event("xapp-qoe", "subscribe", service_model="RC")
    collector.record_api_event("xapp-qoe", "sdl_write", namespace="qoe", keys=3)
    collector.record_resource("xapp-qoe", cpu=12.5, mem=128.0, net_rx=1024, net_tx=512)

    fv = collector.get_feature_vector("xapp-qoe")  # np.ndarray shape (31,)
    mat = collector.export_numpy("xapp-qoe")        # dict with arrays for ML training
    """

    SNAPSHOT_INTERVAL = 1.0   # seconds between automatic flushes

    def __init__(self) -> None:
        self._buffer        = SlidingWindowBuffer(max_age_seconds=360.0)
        self._accumulators: Dict[str, XAppAccumulator] = {}
        self._acc_lock      = threading.Lock()
        self._history: Dict[str, List[np.ndarray]] = collections.defaultdict(list)
        self._extractor     = FeatureExtractor(self._buffer)
        self._running       = False
        self._snapshot_thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Public recording API
    # ------------------------------------------------------------------

    def record_e2_event(
        self,
        xapp_id: str,
        event_type: str,
        value: float = 1.0,
        service_model: Optional[str] = None,
    ) -> None:
        """Record a single E2-layer event (subscribe / message / control)."""
        acc = self._get_accumulator(xapp_id)
        acc.record_e2(event_type, value, service_model)
        self._buffer.append(RawEvent(
            timestamp=time.time(),
            xapp_id=xapp_id,
            category="e2",
            event_type=event_type,
            value=value,
            metadata={"service_model": service_model or ""},
        ))

    def record_api_event(
        self,
        xapp_id: str,
        event_type: str,
        namespace: Optional[str] = None,
        keys: int = 0,
    ) -> None:
        """Record a single SDL / API event (sdl_read / sdl_write / ...)."""
        acc = self._get_accumulator(xapp_id)
        acc.record_api(event_type, namespace, keys)
        self._buffer.append(RawEvent(
            timestamp=time.time(),
            xapp_id=xapp_id,
            category="api",
            event_type=event_type,
            value=float(keys),
            metadata={"namespace": namespace or ""},
        ))

    def record_resource(
        self,
        xapp_id: str,
        cpu: float,
        mem: float,
        net_rx: float = 0.0,
        net_tx: float = 0.0,
    ) -> None:
        """Record a resource snapshot (CPU %, memory MB, network bytes/s)."""
        acc = self._get_accumulator(xapp_id)
        acc.record_resource(cpu, mem, net_rx, net_tx)
        now = time.time()
        for evt_type, val in [("cpu", cpu), ("mem", mem),
                               ("net_rx", net_rx), ("net_tx", net_tx)]:
            self._buffer.append(RawEvent(
                timestamp=now,
                xapp_id=xapp_id,
                category="resource",
                event_type=evt_type,
                value=val,
            ))

    # ------------------------------------------------------------------
    # Feature extraction
    # ------------------------------------------------------------------

    def get_feature_vector(self, xapp_id: str) -> np.ndarray:
        """Extract and cache the current feature vector for `xapp_id`."""
        fv = self._extractor.extract(xapp_id)
        history = self._history[xapp_id]
        history.append(fv)
        # Cap stored history at 10 000 samples to bound memory usage
        if len(history) > 10_000:
            self._history[xapp_id] = history[-10_000:]
        return fv

    def get_feature_matrix(self, xapp_id: str) -> np.ndarray:
        """Return all stored feature vectors as a 2-D numpy array (N × F)."""
        h = self._history.get(xapp_id, [])
        if not h:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32)
        return np.stack(h, axis=0)

    def get_raw_events(
        self, xapp_id: str, window_seconds: float = 30.0
    ) -> List[RawEvent]:
        return self._buffer.events_in_window(window_seconds, xapp_id=xapp_id)

    def known_xapps(self) -> List[str]:
        with self._acc_lock:
            return list(self._accumulators.keys())

    @property
    def feature_names(self) -> List[str]:
        return FEATURE_NAMES

    # ------------------------------------------------------------------
    # Background snapshot loop
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the background snapshot / feature-extraction thread."""
        self._running = True
        self._snapshot_thread = threading.Thread(
            target=self._snapshot_loop,
            daemon=True,
            name="telemetry-snapshot",
        )
        self._snapshot_thread.start()

    def stop(self) -> None:
        """Stop the background thread gracefully."""
        self._running = False
        if self._snapshot_thread:
            self._snapshot_thread.join(timeout=5.0)

    def _snapshot_loop(self) -> None:
        while self._running:
            time.sleep(self.SNAPSHOT_INTERVAL)
            with self._acc_lock:
                xapp_ids = list(self._accumulators.keys())
            for xid in xapp_ids:
                try:
                    self._accumulators[xid].flush()
                    self.get_feature_vector(xid)
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_accumulator(self, xapp_id: str) -> XAppAccumulator:
        with self._acc_lock:
            if xapp_id not in self._accumulators:
                self._accumulators[xapp_id] = XAppAccumulator(xapp_id)
            return self._accumulators[xapp_id]

    # ------------------------------------------------------------------
    # Export for ML pipelines
    # ------------------------------------------------------------------

    def export_numpy(self, xapp_id: str) -> Dict[str, np.ndarray]:
        """
        Export feature matrix and raw event arrays for offline ML training.

        Returns a dict with keys:
          feature_matrix   – shape (N, F) float32
          event_timestamps – shape (M,)   float64
          event_categories – shape (M,)   object (str)
          event_types      – shape (M,)   object (str)
          event_values     – shape (M,)   float32
          feature_names    – shape (F,)   object (str)
        """
        mat    = self.get_feature_matrix(xapp_id)
        events = self._buffer.events_in_window(360.0, xapp_id=xapp_id)
        return {
            "feature_matrix":    mat,
            "event_timestamps":  np.array([e.timestamp  for e in events], dtype=np.float64),
            "event_categories":  np.array([e.category   for e in events]),
            "event_types":       np.array([e.event_type for e in events]),
            "event_values":      np.array([e.value      for e in events], dtype=np.float32),
            "feature_names":     np.array(FEATURE_NAMES),
        }
