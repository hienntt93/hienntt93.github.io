"""
Abstract Base xApp for O-RAN Near-RT RIC simulation.
Provides lifecycle hooks, RIC API proxy, behavioral state tracking,
profile attachment, and thread-safe telemetry collection.
"""

from __future__ import annotations

import asyncio
import logging
import random
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class XAppLifecycleState(Enum):
    CREATED = "created"
    INITIALIZING = "initializing"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


class BehavioralPhase(Enum):
    """What the xApp is currently doing from a behavioral perspective."""
    IDLE = "idle"
    SUBSCRIBING = "subscribing"
    PROCESSING_INDICATION = "processing_indication"
    SENDING_CONTROL = "sending_control"
    READING_SDL = "reading_sdl"
    WRITING_SDL = "writing_sdl"
    APPLYING_POLICY = "applying_policy"
    BULK_OPERATION = "bulk_operation"
    ANOMALOUS = "anomalous"


# ---------------------------------------------------------------------------
# Telemetry data structures
# ---------------------------------------------------------------------------

@dataclass
class TelemetryRecord:
    xapp_id: str
    operation: str
    phase: BehavioralPhase
    timestamp: float = field(default_factory=time.time)
    duration_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    success: bool = True

    def to_dict(self) -> Dict:
        return {
            "xapp_id": self.xapp_id,
            "operation": self.operation,
            "phase": self.phase.value,
            "timestamp": self.timestamp,
            "duration_ms": round(self.duration_ms, 3),
            "metadata": self.metadata,
            "success": self.success,
        }


@dataclass
class ResourceSnapshot:
    timestamp: float
    cpu_pct: float
    mem_mb: float
    net_rx_bps: float
    net_tx_bps: float
    active_subs: int
    sdl_key_count: int
    cycle_count: int

    def to_dict(self) -> Dict:
        return self.__dict__.copy()


@dataclass
class BehavioralProfile:
    """
    Behavioral fingerprint of an xApp, populated incrementally from telemetry.
    Used by the detection system to compare observed vs. expected behavior.
    """
    xapp_id: str
    role: str
    expected_service_models: List[str] = field(default_factory=list)
    expected_action_types: List[str] = field(default_factory=list)
    expected_nodes: List[str] = field(default_factory=list)  # empty = any
    max_subscriptions: int = 20
    max_control_rate_hz: float = 5.0
    max_sdl_write_rate_hz: float = 20.0
    expected_cpu_range: Tuple[float, float] = (0.0, 10.0)
    expected_mem_range: Tuple[float, float] = (16.0, 256.0)
    anomaly_score: float = 0.0      # 0-100, updated by detector
    last_scored_at: float = 0.0

    def update_score(self, delta: float) -> None:
        self.anomaly_score = max(0.0, min(100.0, self.anomaly_score + delta))
        self.last_scored_at = time.time()

    def to_dict(self) -> Dict:
        return {
            "xapp_id": self.xapp_id,
            "role": self.role,
            "expected_service_models": self.expected_service_models,
            "max_subscriptions": self.max_subscriptions,
            "max_control_rate_hz": self.max_control_rate_hz,
            "anomaly_score": round(self.anomaly_score, 2),
            "last_scored_at": self.last_scored_at,
        }


# ---------------------------------------------------------------------------
# RIC API proxy (provided by the RIC on registration)
# ---------------------------------------------------------------------------

class RICAPIClient:
    """
    Minimal interface representing the RIC API surface available to an xApp.
    Concrete implementations are injected by the RIC platform; this abstract
    class allows xApps to be unit-tested without a live RIC.
    """

    async def subscribe(
        self,
        node_id: str,
        service_model: str,
        report_period_ms: int = 1000,
        action_type: str = "report",
        event_trigger: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        raise NotImplementedError

    async def unsubscribe(self, sub_id: str) -> bool:
        raise NotImplementedError

    def read_sdl(self, namespace: str, key: str) -> Optional[Any]:
        raise NotImplementedError

    def write_sdl(self, namespace: str, key: str, value: Any) -> bool:
        raise NotImplementedError

    def delete_sdl(self, namespace: str, key: str) -> bool:
        raise NotImplementedError

    def list_sdl_keys(self, namespace: str, pattern: Optional[str] = None) -> List[str]:
        raise NotImplementedError

    async def send_control(
        self,
        node_id: str,
        action: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> bool:
        raise NotImplementedError

    async def publish_message(self, topic: str, payload: Any, priority: int = 1) -> bool:
        raise NotImplementedError

    def get_a1_policy(self, policy_type: str) -> Optional[Any]:
        raise NotImplementedError

    def heartbeat(self) -> None:
        raise NotImplementedError


class InstrumentedRICAPIClient:
    """
    Wraps a real RIC API proxy with per-call telemetry hooks and rate tracking.
    All calls are recorded to the owning xApp's telemetry store.
    """

    def __init__(self, xapp: "BaseXApp", api: Any):
        self._xapp = xapp
        self._api = api

    async def subscribe(
        self,
        node_id: str,
        service_model: str,
        report_period_ms: int = 1000,
        action_type: str = "report",
        event_trigger: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        prev_phase = self._xapp._behavioral_phase
        self._xapp._set_phase(BehavioralPhase.SUBSCRIBING)
        t0 = time.perf_counter()
        result = await self._api.subscribe(node_id, service_model, report_period_ms, action_type, event_trigger)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry(
            "subscribe", elapsed,
            metadata={"node_id": node_id, "service_model": service_model, "period_ms": report_period_ms, "result": result},
            success=result is not None,
        )
        if result:
            self._xapp._active_subs[result] = {
                "node_id": node_id,
                "service_model": service_model,
                "period_ms": report_period_ms,
                "action_type": action_type,
                "created_at": time.time(),
            }
        self._xapp._set_phase(prev_phase)
        return result

    async def unsubscribe(self, sub_id: str) -> bool:
        t0 = time.perf_counter()
        result = await self._api.unsubscribe(sub_id)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("unsubscribe", elapsed, metadata={"sub_id": sub_id}, success=result)
        if result and sub_id in self._xapp._active_subs:
            del self._xapp._active_subs[sub_id]
        return result

    def read_sdl(self, namespace: str, key: str) -> Optional[Any]:
        prev_phase = self._xapp._behavioral_phase
        self._xapp._set_phase(BehavioralPhase.READING_SDL)
        t0 = time.perf_counter()
        result = self._api.read_sdl(namespace, key)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("read_sdl", elapsed, metadata={"namespace": namespace, "key": key})
        self._xapp._set_phase(prev_phase)
        return result

    def write_sdl(self, namespace: str, key: str, value: Any) -> bool:
        prev_phase = self._xapp._behavioral_phase
        self._xapp._set_phase(BehavioralPhase.WRITING_SDL)
        t0 = time.perf_counter()
        result = self._api.write_sdl(namespace, key, value)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("write_sdl", elapsed, metadata={"namespace": namespace, "key": key}, success=result)
        self._xapp._sdl_write_count += 1
        self._xapp._set_phase(prev_phase)
        return result

    def delete_sdl(self, namespace: str, key: str) -> bool:
        t0 = time.perf_counter()
        result = self._api.delete_sdl(namespace, key)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("delete_sdl", elapsed, metadata={"namespace": namespace, "key": key}, success=result)
        return result

    def list_sdl_keys(self, namespace: str, pattern: Optional[str] = None) -> List[str]:
        t0 = time.perf_counter()
        result = self._api.list_sdl_keys(namespace, pattern)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("list_sdl_keys", elapsed, metadata={"namespace": namespace, "count": len(result)})
        return result

    async def send_control(
        self,
        node_id: str,
        action: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> bool:
        prev_phase = self._xapp._behavioral_phase
        self._xapp._set_phase(BehavioralPhase.SENDING_CONTROL)
        t0 = time.perf_counter()
        result = await self._api.send_control(node_id, action, payload)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry(
            "send_control", elapsed,
            metadata={"node_id": node_id, "action": action},
            success=result,
        )
        self._xapp._control_count += 1
        self._xapp._control_timestamps.append(time.time())
        self._xapp._set_phase(prev_phase)
        return result

    async def publish_message(self, topic: str, payload: Any, priority: int = 1) -> bool:
        t0 = time.perf_counter()
        result = await self._api.publish_message(topic, payload, priority)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("publish_message", elapsed, metadata={"topic": topic, "priority": priority})
        return result

    def get_a1_policy(self, policy_type: str) -> Optional[Any]:
        t0 = time.perf_counter()
        result = self._api.get_a1_policy(policy_type)
        elapsed = (time.perf_counter() - t0) * 1000
        self._xapp._record_telemetry("get_a1_policy", elapsed, metadata={"policy_type": policy_type, "found": result is not None})
        return result

    def heartbeat(self) -> None:
        self._api.heartbeat()
        self._xapp._last_heartbeat = time.time()

    def report_metric(self, name: str, value: float) -> None:
        self._api.report_metric(name, value)
        self._xapp._metrics[name] = value


# ---------------------------------------------------------------------------
# Base xApp
# ---------------------------------------------------------------------------

class BaseXApp(ABC):
    """
    Abstract base class for all O-RAN Near-RT RIC xApps in the simulation.

    Subclasses must implement:
    - on_start()  : setup subscriptions, SDL init, policy fetch
    - on_stop()   : cleanup logic
    - on_indication(xapp_id, sub_id, payload) : handle E2 indication
    - on_a1_policy(policy)                    : react to policy update

    Provided infrastructure:
    - RIC API proxy with full telemetry instrumentation
    - Behavioral phase tracking
    - Thread-safe telemetry collection and windowed statistics
    - Resource simulation (CPU, memory)
    - Profile attachment for detection
    """

    # ----- class-level metadata (override in subclasses) -----
    XAPP_ID: str = "base_xapp"
    ROLE: str = "base"
    DESCRIPTION: str = "Base xApp"
    VERSION: str = "1.0.0"
    VENDOR: str = "research"
    EXPECTED_CPU_RANGE: Tuple[float, float] = (0.5, 5.0)
    EXPECTED_MEM_RANGE: Tuple[float, float] = (32.0, 128.0)
    SUPPORTED_SERVICE_MODELS: List[str] = []
    SUPPORTED_ACTION_TYPES: List[str] = ["report"]
    HEARTBEAT_INTERVAL_S: float = 10.0
    TELEMETRY_WINDOW: int = 500

    def __init__(
        self,
        instance_id: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
        ric_api: Optional[Any] = None,
    ) -> None:
        self.instance_id: str = instance_id or f"{self.XAPP_ID}_{uuid.uuid4().hex[:6]}"
        self.config: Dict[str, Any] = config or {}
        self.start_time: float = time.time()
        self.cycle_count: int = 0
        self._lifecycle_state: XAppLifecycleState = XAppLifecycleState.CREATED

        # RIC API (injected)
        self._raw_api: Optional[Any] = ric_api
        self.api: Optional[InstrumentedRICAPIClient] = None
        if ric_api is not None:
            self.api = InstrumentedRICAPIClient(self, ric_api)

        # Behavioral state
        self._behavioral_phase: BehavioralPhase = BehavioralPhase.IDLE
        self._phase_lock = threading.Lock()
        self._phase_history: deque = deque(maxlen=200)

        # Active subscriptions: sub_id -> info dict
        self._active_subs: Dict[str, Dict[str, Any]] = {}

        # Telemetry
        self._telemetry: deque = deque(maxlen=self.TELEMETRY_WINDOW)
        self._telemetry_lock = threading.Lock()
        self._op_counts: Dict[str, int] = defaultdict(int)
        self._op_durations: Dict[str, List[float]] = defaultdict(list)
        self._metrics: Dict[str, float] = {}

        # Rate tracking
        self._control_count: int = 0
        self._control_timestamps: deque = deque(maxlen=200)
        self._sdl_write_count: int = 0
        self._last_heartbeat: float = time.time()

        # Resource simulation
        self._cpu_pct: float = random.uniform(*self.EXPECTED_CPU_RANGE)
        self._mem_mb: float = random.uniform(*self.EXPECTED_MEM_RANGE)

        # Profile
        self._profile: Optional[BehavioralProfile] = None

        # Resource snapshot history
        self._resource_history: deque = deque(maxlen=100)

        # Asyncio task handles
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._resource_task: Optional[asyncio.Task] = None

        self.logger = logging.getLogger(f"xapp.{self.XAPP_ID}.{self.instance_id}")
        logger.info("BaseXApp %s (%s) created", self.instance_id, self.XAPP_ID)

    # ------------------------------------------------------------------
    # Lifecycle hooks (abstract — must be implemented by subclasses)
    # ------------------------------------------------------------------

    async def on_start(self) -> None:
        """Called when the xApp transitions to RUNNING. Override to set up subscriptions."""

    async def on_stop(self) -> None:
        """Called when the xApp is being stopped. Override to cancel subscriptions."""

    async def on_indication(self, xapp_id: str, sub_id: str, payload: Dict[str, Any]) -> None:
        """Called for each E2 indication routed to this xApp."""

    async def on_a1_policy(self, policy: Any) -> None:
        """Called when a new A1 policy arrives from the Non-RT RIC."""

    # ------------------------------------------------------------------
    # Optional hooks (default no-ops, override as needed)
    # ------------------------------------------------------------------

    async def on_restart(self) -> None:
        """Called after the xApp is restarted (after on_start)."""

    async def on_heartbeat_timeout(self) -> None:
        """Called when the RIC detects a missed heartbeat."""

    async def run_cycle(self) -> Dict[str, Any]:
        """
        One behavioral tick. Called periodically by the simulation loop.
        Override to implement active polling logic.
        Returns a status dict.
        """
        self.cycle_count += 1
        self._jitter_resources()
        self._snapshot_resources()
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "instance_id": self.instance_id,
            "phase": self._behavioral_phase.value,
        }

    # ------------------------------------------------------------------
    # Platform lifecycle
    # ------------------------------------------------------------------

    async def platform_start(self) -> None:
        """
        Called by the RIC platform to start the xApp.
        Transitions to RUNNING and invokes on_start().
        """
        self._lifecycle_state = XAppLifecycleState.INITIALIZING
        self.logger.info("xApp %s starting", self.instance_id)
        try:
            await self.on_start()
            self._lifecycle_state = XAppLifecycleState.RUNNING
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop(), name=f"hb-{self.instance_id}")
            self._resource_task = asyncio.create_task(self._resource_loop(), name=f"res-{self.instance_id}")
            self.logger.info("xApp %s running", self.instance_id)
        except Exception as exc:
            self._lifecycle_state = XAppLifecycleState.FAILED
            self.logger.error("xApp %s failed to start: %s", self.instance_id, exc, exc_info=True)
            raise

    async def platform_stop(self) -> None:
        """
        Called by the RIC platform to stop the xApp.
        Transitions to STOPPED and invokes on_stop().
        """
        self._lifecycle_state = XAppLifecycleState.STOPPING
        self.logger.info("xApp %s stopping", self.instance_id)
        if self._heartbeat_task:
            self._heartbeat_task.cancel()
            await asyncio.gather(self._heartbeat_task, return_exceptions=True)
        if self._resource_task:
            self._resource_task.cancel()
            await asyncio.gather(self._resource_task, return_exceptions=True)
        try:
            await self.on_stop()
        except Exception as exc:
            self.logger.error("xApp %s on_stop raised: %s", self.instance_id, exc)
        finally:
            self._lifecycle_state = XAppLifecycleState.STOPPED
            self.logger.info("xApp %s stopped after %d cycles", self.instance_id, self.cycle_count)

    def attach_ric_api(self, api: Any) -> None:
        """Inject the RIC API proxy (called by the platform after registration)."""
        self._raw_api = api
        self.api = InstrumentedRICAPIClient(self, api)
        self.logger.debug("RIC API attached to %s", self.instance_id)

    def attach_profile(self, profile: BehavioralProfile) -> None:
        """Attach a behavioral profile for anomaly scoring."""
        self._profile = profile
        self.logger.debug("Behavioral profile attached: role=%s", profile.role)

    # ------------------------------------------------------------------
    # Behavioral phase tracking
    # ------------------------------------------------------------------

    def _set_phase(self, phase: BehavioralPhase) -> None:
        with self._phase_lock:
            if phase != self._behavioral_phase:
                self._phase_history.append({
                    "from": self._behavioral_phase.value,
                    "to": phase.value,
                    "ts": time.time(),
                })
                self._behavioral_phase = phase

    @property
    def behavioral_phase(self) -> BehavioralPhase:
        return self._behavioral_phase

    def get_phase_history(self, last_n: int = 20) -> List[Dict]:
        with self._phase_lock:
            return list(self._phase_history)[-last_n:]

    # ------------------------------------------------------------------
    # Telemetry collection
    # ------------------------------------------------------------------

    def _record_telemetry(
        self,
        operation: str,
        duration_ms: float,
        metadata: Optional[Dict[str, Any]] = None,
        success: bool = True,
    ) -> None:
        record = TelemetryRecord(
            xapp_id=self.XAPP_ID,
            operation=operation,
            phase=self._behavioral_phase,
            duration_ms=duration_ms,
            metadata=metadata or {},
            success=success,
        )
        with self._telemetry_lock:
            self._telemetry.append(record)
            self._op_counts[operation] += 1
            self._op_durations[operation].append(duration_ms)
            # Keep duration lists bounded
            if len(self._op_durations[operation]) > 100:
                self._op_durations[operation] = self._op_durations[operation][-100:]

    def get_telemetry(self, last_n: Optional[int] = None, operation: Optional[str] = None) -> List[Dict]:
        with self._telemetry_lock:
            records = list(self._telemetry)
        if operation:
            records = [r for r in records if r.operation == operation]
        if last_n:
            records = records[-last_n:]
        return [r.to_dict() for r in records]

    def get_operation_stats(self) -> Dict[str, Dict]:
        with self._telemetry_lock:
            stats = {}
            for op, count in self._op_counts.items():
                durations = self._op_durations.get(op, [])
                stats[op] = {
                    "count": count,
                    "avg_ms": round(sum(durations) / len(durations), 3) if durations else 0.0,
                    "max_ms": round(max(durations), 3) if durations else 0.0,
                    "min_ms": round(min(durations), 3) if durations else 0.0,
                }
        return stats

    def get_control_rate_hz(self, window_s: float = 60.0) -> float:
        """Compute recent control message send rate."""
        now = time.time()
        recent = [t for t in self._control_timestamps if now - t <= window_s]
        return len(recent) / window_s

    # ------------------------------------------------------------------
    # Resource simulation
    # ------------------------------------------------------------------

    def _jitter_resources(self, cpu_delta: float = 0.0, mem_delta: float = 0.0) -> None:
        lo_cpu, hi_cpu = self.EXPECTED_CPU_RANGE
        lo_mem, hi_mem = self.EXPECTED_MEM_RANGE
        self._cpu_pct = max(lo_cpu * 0.5, min(hi_cpu * 1.5, self._cpu_pct + cpu_delta + random.gauss(0, 0.3)))
        self._mem_mb = max(lo_mem * 0.5, min(hi_mem * 1.5, self._mem_mb + mem_delta + random.gauss(0, 1.5)))

    def _snapshot_resources(self) -> None:
        snap = ResourceSnapshot(
            timestamp=time.time(),
            cpu_pct=round(self._cpu_pct, 2),
            mem_mb=round(self._mem_mb, 2),
            net_rx_bps=0.0,
            net_tx_bps=0.0,
            active_subs=len(self._active_subs),
            sdl_key_count=self._sdl_write_count,
            cycle_count=self.cycle_count,
        )
        self._resource_history.append(snap)

    @property
    def current_cpu_pct(self) -> float:
        return round(self._cpu_pct, 2)

    @property
    def current_mem_mb(self) -> float:
        return round(self._mem_mb, 2)

    def get_resource_history(self, last_n: int = 20) -> List[Dict]:
        return [s.to_dict() for s in list(self._resource_history)[-last_n:]]

    # ------------------------------------------------------------------
    # Background loops
    # ------------------------------------------------------------------

    async def _heartbeat_loop(self) -> None:
        while self._lifecycle_state == XAppLifecycleState.RUNNING:
            try:
                if self.api is not None:
                    self.api.heartbeat()
                await asyncio.sleep(self.HEARTBEAT_INTERVAL_S)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.logger.warning("Heartbeat loop error: %s", exc)

    async def _resource_loop(self) -> None:
        while self._lifecycle_state == XAppLifecycleState.RUNNING:
            try:
                self._jitter_resources()
                self._snapshot_resources()
                await asyncio.sleep(2.0)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.logger.warning("Resource loop error: %s", exc)

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def snapshot(self) -> Dict[str, Any]:
        with self._telemetry_lock:
            op_counts = dict(self._op_counts)
        return {
            "instance_id": self.instance_id,
            "xapp_id": self.XAPP_ID,
            "role": self.ROLE,
            "version": self.VERSION,
            "lifecycle_state": self._lifecycle_state.value,
            "behavioral_phase": self._behavioral_phase.value,
            "cycle_count": self.cycle_count,
            "uptime_s": round(time.time() - self.start_time, 2),
            "cpu_pct": self.current_cpu_pct,
            "mem_mb": self.current_mem_mb,
            "active_subscriptions": len(self._active_subs),
            "control_count": self._control_count,
            "control_rate_hz": round(self.get_control_rate_hz(), 4),
            "sdl_write_count": self._sdl_write_count,
            "operation_counts": op_counts,
            "anomaly_score": round(self._profile.anomaly_score, 2) if self._profile else 0.0,
            "last_heartbeat_ago_s": round(time.time() - self._last_heartbeat, 1),
        }

    def get_active_subscriptions(self) -> List[Dict]:
        return [{"sub_id": sid, **info} for sid, info in self._active_subs.items()]

    @property
    def is_running(self) -> bool:
        return self._lifecycle_state == XAppLifecycleState.RUNNING

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} id={self.instance_id} "
            f"state={self._lifecycle_state.value} cycles={self.cycle_count}>"
        )

    # ------------------------------------------------------------------
    # Standalone simulation helpers
    # (Used by benign/malicious xApps when running without a live RIC API)
    # ------------------------------------------------------------------

    # Simulated topology: 20 cells, 200 UEs – shared across all instances
    _SIM_CELL_IDS: List[str] = [f"cell_{i:03d}" for i in range(1, 21)]
    _SIM_UE_IDS:   List[str] = [f"ue_{i:04d}"  for i in range(1, 201)]

    # Per-instance SDL store (namespace → {key: value})
    def _get_sdl_store(self) -> Dict[str, Dict[str, Any]]:
        if not hasattr(self, "_sdl_store"):
            self._sdl_store: Dict[str, Dict[str, Any]] = defaultdict(dict)
        return self._sdl_store

    # Per-instance telemetry event log (raw events for the detector)
    def _get_event_log(self) -> deque:
        if not hasattr(self, "_event_log"):
            self._event_log: deque = deque(maxlen=2000)
        return self._event_log

    @property
    def _cell_ids(self) -> List[str]:
        return self._SIM_CELL_IDS

    @property
    def _ue_ids(self) -> List[str]:
        return self._SIM_UE_IDS

    def subscribe_e2_report(
        self,
        node_id: str,
        service_model: str,
        period_ms: int = 1000,
    ) -> str:
        """Record an E2 subscription and return a subscription ID."""
        sub_id = f"sub_{self.XAPP_ID}_{node_id}_{service_model}_{period_ms}"
        self._active_subs[sub_id] = {
            "node_id": node_id,
            "service_model": service_model,
            "period_ms": period_ms,
            "created_at": time.time(),
        }
        self._log_event("E2_SUBSCRIPTION", {
            "node_id": node_id,
            "service_model": service_model,
            "period_ms": period_ms,
            "active": True,
        })
        return sub_id

    def receive_e2_indication(self, node_id: str, service_model: str) -> Dict[str, Any]:
        """Return a simulated E2 indication payload for the given service model."""
        payload: Dict[str, Any] = {
            "node_id": node_id,
            "service_model": service_model,
            "timestamp": time.time(),
        }
        if service_model == "KPM":
            payload.update({
                "rsrp":              random.uniform(-120.0, -60.0),
                "rsrq":              random.uniform(-20.0,  -3.0),
                "sinr":              random.uniform(-5.0,   30.0),
                "prb_utilization":   random.uniform(0.1,    0.95),
                "throughput_mbps":   random.uniform(1.0,    200.0),
                "ue_count":          random.randint(5, 80),
                "active_bearers":    random.randint(5, 80),
            })
        elif service_model == "RC":
            payload.update({
                "ue_id":             random.choice(self._ue_ids),
                "ho_required":       random.random() < 0.1,
                "target_cell":       random.choice(self._cell_ids),
                "ho_cause":          random.choice(["load", "coverage", "qoe"]),
            })
        elif service_model == "CCC":
            payload.update({
                "slice_id":          random.randint(0, 15),
                "prb_pct":           random.uniform(5.0, 40.0),
                "guaranteed_bitrate": random.uniform(1.0, 100.0),
            })
        elif service_model in ("NI", "RSM"):
            payload.update({
                "interference_level": random.uniform(0.0, 1.0),
                "interference_cells": [random.choice(self._cell_ids) for _ in range(2)],
            })
        self._log_event("E2_INDICATION", {"node_id": node_id, "service_model": service_model})
        return payload

    def send_e2_control(
        self,
        node_id: str,
        action: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Simulate sending an E2 control message. Logs the event."""
        self._control_count += 1
        self._control_timestamps.append(time.time())
        self._log_event("E2_CONTROL", {
            "node_id": node_id,
            "action": action,
            "params": params or {},
        })
        return True

    def read_sdl(self, namespace: str, key: str) -> Optional[Any]:
        """Read from the per-xApp SDL store (or RIC if connected)."""
        if self.api is not None:
            return self.api.read_sdl(namespace, key)
        return self._get_sdl_store().get(namespace, {}).get(key)

    def write_sdl(self, namespace: str, key: str, value: Any) -> bool:
        """Write to the per-xApp SDL store (or RIC if connected)."""
        if self.api is not None:
            return self.api.write_sdl(namespace, key, value)
        self._sdl_write_count += 1
        self._get_sdl_store()[namespace][key] = value
        self._log_event("SDL_WRITE", {"namespace": namespace, "key": key,
                                       "size_bytes": len(str(value))})
        return True

    def report_metric(self, name: str, value: float) -> None:
        """Report a named metric (to RIC or local store)."""
        if self.api is not None:
            self.api.report_metric(name, value)
        self._metrics[name] = value

    def _log_event(self, event_type: str, payload: Optional[Dict[str, Any]] = None) -> None:
        """Append a raw telemetry event (read by the detection engine)."""
        event = {
            "xapp_id":    self.XAPP_ID,
            "event_type": event_type,
            "timestamp":  time.time(),
            "payload":    payload or {},
        }
        self._get_event_log().append(event)
        # Also record in the telemetry deque for stats
        self._record_telemetry(event_type, 0.0, metadata=payload or {})

    def get_raw_events(self, window_sec: float = 60.0) -> List[Dict[str, Any]]:
        """Return all raw events within the last `window_sec` seconds."""
        cutoff = time.time() - window_sec
        return [e for e in self._get_event_log() if e["timestamp"] >= cutoff]

    def get_resource_samples(self, window_sec: float = 60.0) -> List[Dict[str, Any]]:
        """Return resource snapshots within the last `window_sec` seconds."""
        cutoff = time.time() - window_sec
        return [s.to_dict() for s in self._resource_history if s.timestamp >= cutoff]
