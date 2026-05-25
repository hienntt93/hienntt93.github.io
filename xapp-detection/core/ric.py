"""
Near-RT RIC Platform Simulation
Full simulation of the Near-Real-Time RAN Intelligent Controller for O-RAN security research.

Implements:
- E2 termination (receives reports from simulated gNB nodes)
- A1 termination (receives policies from Non-RT RIC)
- xApp lifecycle management (register, start, stop, restart)
- SDL (Shared Data Layer) - shared key-value store
- Subscription routing (routes E2 reports to subscribed xApps)
- Event bus for internal messaging
- Resource monitor per xApp (CPU, memory, network)
- Detection hook system (pluggable detectors)
- RIC API for xApps (subscribe, publish, read_sdl, write_sdl, send_control)
- API call logging for behavioral profiling
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from threading import RLock
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations and constants
# ---------------------------------------------------------------------------

class XAppState(Enum):
    REGISTERED = "registered"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"
    RESTARTING = "restarting"


class PolicyAction(Enum):
    ENFORCE = "enforce"
    ADVISE = "advise"
    BLOCK = "block"
    ALLOW = "allow"


class DetectionSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class XAppDescriptor:
    xapp_id: str
    name: str
    version: str
    vendor: str
    description: str
    allowed_service_models: List[str] = field(default_factory=list)
    allowed_actions: List[str] = field(default_factory=lambda: ["report", "insert"])
    max_subscriptions: int = 20
    max_sdl_keys: int = 1000
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class XAppInstance:
    descriptor: XAppDescriptor
    state: XAppState = XAppState.REGISTERED
    registered_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    stopped_at: Optional[float] = None
    restart_count: int = 0
    last_heartbeat: float = field(default_factory=time.time)
    # resource snapshot updated by ResourceMonitor
    cpu_pct: float = 0.0
    mem_mb: float = 0.0
    net_rx_bps: float = 0.0
    net_tx_bps: float = 0.0
    # API call counters
    api_call_counts: Dict[str, int] = field(default_factory=lambda: defaultdict(int))

    @property
    def xapp_id(self) -> str:
        return self.descriptor.xapp_id

    @property
    def uptime_s(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.stopped_at or time.time()
        return round(end - self.started_at, 2)

    def to_dict(self) -> Dict:
        return {
            "xapp_id": self.xapp_id,
            "name": self.descriptor.name,
            "version": self.descriptor.version,
            "state": self.state.value,
            "uptime_s": self.uptime_s,
            "restart_count": self.restart_count,
            "cpu_pct": round(self.cpu_pct, 2),
            "mem_mb": round(self.mem_mb, 2),
            "net_rx_bps": round(self.net_rx_bps, 1),
            "net_tx_bps": round(self.net_tx_bps, 1),
            "api_calls": dict(self.api_call_counts),
        }


@dataclass
class A1Policy:
    policy_id: str
    policy_type: str
    scope: Dict[str, Any]
    statement: Dict[str, Any]
    action: PolicyAction
    enforced_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at


@dataclass
class APICallRecord:
    xapp_id: str
    api_name: str
    args: Dict[str, Any]
    result: Any
    timestamp: float = field(default_factory=time.time)
    duration_ms: float = 0.0
    success: bool = True

    def to_dict(self) -> Dict:
        return {
            "xapp_id": self.xapp_id,
            "api_name": self.api_name,
            "args": self.args,
            "result_type": type(self.result).__name__,
            "timestamp": self.timestamp,
            "duration_ms": round(self.duration_ms, 3),
            "success": self.success,
        }


@dataclass
class DetectionEvent:
    event_id: str
    detector_name: str
    xapp_id: str
    severity: DetectionSeverity
    description: str
    evidence: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    acknowledged: bool = False

    def to_dict(self) -> Dict:
        return {
            "event_id": self.event_id,
            "detector": self.detector_name,
            "xapp_id": self.xapp_id,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
            "acknowledged": self.acknowledged,
        }


# ---------------------------------------------------------------------------
# SDL (Shared Data Layer)
# ---------------------------------------------------------------------------

class SDL:
    """
    Thread-safe in-process Shared Data Layer.
    Simulates the SDL layer that real RIC deployments use (backed by Redis).
    Supports namespaced key-value storage with per-xApp quotas.
    """

    def __init__(self, max_keys_per_namespace: int = 10_000):
        self._store: Dict[str, Dict[str, Any]] = defaultdict(dict)
        self._max_keys = max_keys_per_namespace
        self._lock = RLock()
        self._write_log: deque = deque(maxlen=5000)

    def read(self, namespace: str, key: str) -> Optional[Any]:
        with self._lock:
            return self._store[namespace].get(key)

    def write(self, namespace: str, key: str, value: Any, writer_id: str = "") -> bool:
        with self._lock:
            ns_store = self._store[namespace]
            if key not in ns_store and len(ns_store) >= self._max_keys:
                logger.warning("SDL namespace %s at key limit (%d)", namespace, self._max_keys)
                return False
            ns_store[key] = value
            self._write_log.append({
                "ts": time.time(),
                "namespace": namespace,
                "key": key,
                "writer": writer_id,
                "op": "write",
            })
            return True

    def delete(self, namespace: str, key: str) -> bool:
        with self._lock:
            if key in self._store[namespace]:
                del self._store[namespace][key]
                self._write_log.append({
                    "ts": time.time(),
                    "namespace": namespace,
                    "key": key,
                    "op": "delete",
                })
                return True
            return False

    def list_keys(self, namespace: str, pattern: Optional[str] = None) -> List[str]:
        with self._lock:
            keys = list(self._store[namespace].keys())
            if pattern:
                keys = [k for k in keys if pattern in k]
            return keys

    def get_namespace_size(self, namespace: str) -> int:
        with self._lock:
            return len(self._store[namespace])

    def get_write_log(self, last_n: int = 100) -> List[Dict]:
        with self._lock:
            return list(self._write_log)[-last_n:]


# ---------------------------------------------------------------------------
# Resource Monitor
# ---------------------------------------------------------------------------

class ResourceMonitor:
    """
    Simulates per-xApp resource utilization.
    Produces realistic CPU/memory/network profiles based on xApp activity.
    """

    import random as _random

    def __init__(self):
        self._profiles: Dict[str, Dict[str, float]] = {}
        self._lock = RLock()

    def register_xapp(
        self,
        xapp_id: str,
        base_cpu: float = 2.0,
        base_mem: float = 64.0,
        cpu_variance: float = 1.5,
        mem_variance: float = 10.0,
    ) -> None:
        with self._lock:
            self._profiles[xapp_id] = {
                "base_cpu": base_cpu,
                "base_mem": base_mem,
                "cpu_variance": cpu_variance,
                "mem_variance": mem_variance,
                "cpu_spike": 0.0,
                "mem_spike": 0.0,
                "net_rx_bps": 0.0,
                "net_tx_bps": 0.0,
            }

    def update_resources(self, instance: XAppInstance) -> None:
        import random
        with self._lock:
            profile = self._profiles.get(instance.xapp_id)
            if profile is None:
                return
            spike_cpu = profile["cpu_spike"]
            spike_mem = profile["mem_spike"]
            noise_cpu = random.gauss(0, profile["cpu_variance"])
            noise_mem = random.gauss(0, profile["mem_variance"])
            instance.cpu_pct = max(0.1, profile["base_cpu"] + spike_cpu + noise_cpu)
            instance.mem_mb = max(16.0, profile["base_mem"] + spike_mem + noise_mem)
            # network proportional to subscription count (simulated)
            api_count = sum(instance.api_call_counts.values())
            instance.net_rx_bps = max(0.0, profile["net_rx_bps"] + api_count * 120.0 + random.uniform(-50, 50))
            instance.net_tx_bps = max(0.0, profile["net_tx_bps"] + api_count * 80.0 + random.uniform(-30, 30))

    def add_cpu_spike(self, xapp_id: str, delta: float) -> None:
        with self._lock:
            if xapp_id in self._profiles:
                self._profiles[xapp_id]["cpu_spike"] += delta

    def add_mem_spike(self, xapp_id: str, delta_mb: float) -> None:
        with self._lock:
            if xapp_id in self._profiles:
                self._profiles[xapp_id]["mem_spike"] += delta_mb

    def reset_spikes(self, xapp_id: str) -> None:
        with self._lock:
            if xapp_id in self._profiles:
                self._profiles[xapp_id]["cpu_spike"] = 0.0
                self._profiles[xapp_id]["mem_spike"] = 0.0

    def set_network_rate(self, xapp_id: str, rx_bps: float, tx_bps: float) -> None:
        with self._lock:
            if xapp_id in self._profiles:
                self._profiles[xapp_id]["net_rx_bps"] = rx_bps
                self._profiles[xapp_id]["net_tx_bps"] = tx_bps


# ---------------------------------------------------------------------------
# Detection Hook System
# ---------------------------------------------------------------------------

DetectorFn = Callable[["NearRTRIC", XAppInstance, List[APICallRecord]], Awaitable[Optional[DetectionEvent]]]


class DetectionHookRegistry:
    """
    Pluggable detector registry.
    Detectors are async callables that inspect xApp instances and recent API
    call records and may return a DetectionEvent.
    """

    def __init__(self):
        self._detectors: Dict[str, DetectorFn] = {}

    def register(self, name: str, fn: DetectorFn) -> None:
        self._detectors[name] = fn
        logger.info("Detector registered: %s", name)

    def unregister(self, name: str) -> bool:
        return self._detectors.pop(name, None) is not None

    def list_detectors(self) -> List[str]:
        return list(self._detectors.keys())

    async def run_all(
        self,
        ric: "NearRTRIC",
        instance: XAppInstance,
        recent_calls: List[APICallRecord],
    ) -> List[DetectionEvent]:
        events: List[DetectionEvent] = []
        for name, fn in self._detectors.items():
            try:
                result = await fn(ric, instance, recent_calls)
                if result is not None:
                    events.append(result)
            except Exception as exc:
                logger.error("Detector %s raised: %s", name, exc, exc_info=True)
        return events


# ---------------------------------------------------------------------------
# RIC API Proxy (provided to xApps)
# ---------------------------------------------------------------------------

class RICAPIProxy:
    """
    The API surface exposed to each registered xApp.
    Wraps the real RIC internals with telemetry hooks that log every call.
    """

    def __init__(self, xapp_id: str, ric: "NearRTRIC"):
        self._xapp_id = xapp_id
        self._ric = ric

    async def subscribe(
        self,
        node_id: str,
        service_model: str,
        report_period_ms: int = 1000,
        action_type: str = "report",
        event_trigger: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        t0 = time.perf_counter()
        result = await self._ric.e2_subscribe(
            self._xapp_id, node_id, service_model, report_period_ms, action_type, event_trigger or {}
        )
        self._ric._log_api_call(
            self._xapp_id, "subscribe",
            {"node_id": node_id, "service_model": service_model, "period_ms": report_period_ms},
            result, time.perf_counter() - t0,
        )
        return result

    async def unsubscribe(self, sub_id: str) -> bool:
        t0 = time.perf_counter()
        result = await self._ric.e2_unsubscribe(self._xapp_id, sub_id)
        self._ric._log_api_call(self._xapp_id, "unsubscribe", {"sub_id": sub_id}, result, time.perf_counter() - t0)
        return result

    def read_sdl(self, namespace: str, key: str) -> Optional[Any]:
        t0 = time.perf_counter()
        result = self._ric.sdl.read(namespace, key)
        self._ric._log_api_call(self._xapp_id, "read_sdl", {"ns": namespace, "key": key}, result, time.perf_counter() - t0)
        return result

    def write_sdl(self, namespace: str, key: str, value: Any) -> bool:
        t0 = time.perf_counter()
        result = self._ric.sdl.write(namespace, key, value, writer_id=self._xapp_id)
        self._ric._log_api_call(self._xapp_id, "write_sdl", {"ns": namespace, "key": key}, result, time.perf_counter() - t0)
        return result

    def delete_sdl(self, namespace: str, key: str) -> bool:
        t0 = time.perf_counter()
        result = self._ric.sdl.delete(namespace, key)
        self._ric._log_api_call(self._xapp_id, "delete_sdl", {"ns": namespace, "key": key}, result, time.perf_counter() - t0)
        return result

    def list_sdl_keys(self, namespace: str, pattern: Optional[str] = None) -> List[str]:
        t0 = time.perf_counter()
        result = self._ric.sdl.list_keys(namespace, pattern)
        self._ric._log_api_call(self._xapp_id, "list_sdl_keys", {"ns": namespace}, len(result), time.perf_counter() - t0)
        return result

    async def send_control(
        self,
        node_id: str,
        action: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> bool:
        t0 = time.perf_counter()
        result = await self._ric.e2_send_control(self._xapp_id, node_id, action, payload or {})
        self._ric._log_api_call(
            self._xapp_id, "send_control",
            {"node_id": node_id, "action": action},
            result, time.perf_counter() - t0,
        )
        return result

    async def publish_message(self, topic: str, payload: Any, priority: int = 1) -> bool:
        t0 = time.perf_counter()
        result = await self._ric.publish_internal(self._xapp_id, topic, payload, priority)
        self._ric._log_api_call(self._xapp_id, "publish_message", {"topic": topic}, result, time.perf_counter() - t0)
        return result

    def get_a1_policy(self, policy_type: str) -> Optional[A1Policy]:
        t0 = time.perf_counter()
        result = self._ric.get_a1_policy(policy_type)
        self._ric._log_api_call(self._xapp_id, "get_a1_policy", {"policy_type": policy_type}, result is not None, time.perf_counter() - t0)
        return result

    def report_metric(self, name: str, value: float) -> None:
        self._ric._log_api_call(self._xapp_id, "report_metric", {"name": name, "value": value}, True, 0.0)

    def heartbeat(self) -> None:
        self._ric._receive_heartbeat(self._xapp_id)


# ---------------------------------------------------------------------------
# Near-RT RIC
# ---------------------------------------------------------------------------

class NearRTRIC:
    """
    Full simulation of the Near-Real-Time RAN Intelligent Controller.

    Central coordinator for:
    - xApp lifecycle (register → start → stop → restart)
    - E2 termination (subscription routing, control forwarding)
    - A1 termination (policy distribution)
    - SDL (shared data layer)
    - Internal event bus
    - Resource monitoring
    - Detection hook execution
    - Comprehensive API call logging for behavioral profiling
    """

    HEARTBEAT_TIMEOUT_S: float = 30.0
    RESOURCE_POLL_INTERVAL_S: float = 2.0
    DETECTION_INTERVAL_S: float = 5.0
    API_LOG_WINDOW: int = 10_000

    def __init__(self, ric_id: str = "near-rt-ric-01"):
        self.ric_id = ric_id

        # xApp registry
        self._instances: Dict[str, XAppInstance] = {}
        self._instance_lock = asyncio.Lock()

        # E2 subscription table: sub_id -> (xapp_id, node_id, service_model, callback)
        self._e2_subs: Dict[str, Dict[str, Any]] = {}
        self._e2_sub_lock = asyncio.Lock()

        # Per-xApp subscription index
        self._xapp_subs: Dict[str, List[str]] = defaultdict(list)

        # E2 node registry: node_id -> node_info
        self._e2_nodes: Dict[str, Dict[str, Any]] = {}

        # A1 policy store: policy_type -> A1Policy
        self._a1_policies: Dict[str, A1Policy] = {}
        self._a1_lock = asyncio.Lock()

        # A1 policy callbacks per xApp
        self._a1_callbacks: Dict[str, List[Callable[[A1Policy], Awaitable[None]]]] = defaultdict(list)

        # SDL
        self.sdl = SDL()

        # Resource monitor
        self._resource_monitor = ResourceMonitor()

        # Detection hooks
        self._detection_hooks = DetectionHookRegistry()

        # Detection event log
        self._detection_events: deque = deque(maxlen=2000)

        # API call log (for behavioral profiling)
        self._api_log: deque = deque(maxlen=self.API_LOG_WINDOW)
        self._api_log_lock = RLock()

        # Per-xApp API call sliding window
        self._xapp_api_window: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))

        # Internal event bus callbacks: topic -> [callback]
        self._bus_subscribers: Dict[str, List[Callable[[Dict], Awaitable[None]]]] = defaultdict(list)

        # Background tasks
        self._tasks: List[asyncio.Task] = []
        self._running = False

        logger.info("NearRTRIC %s initialized", ric_id)

    # ------------------------------------------------------------------
    # Lifecycle management
    # ------------------------------------------------------------------

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._tasks.append(asyncio.create_task(self._resource_poll_loop(), name="ric-resource-poll"))
        self._tasks.append(asyncio.create_task(self._detection_loop(), name="ric-detection-loop"))
        self._tasks.append(asyncio.create_task(self._heartbeat_watchdog(), name="ric-heartbeat-watchdog"))
        self._tasks.append(asyncio.create_task(self._a1_policy_gc(), name="ric-a1-gc"))
        logger.info("NearRTRIC %s started", self.ric_id)

    async def stop(self) -> None:
        self._running = False
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        logger.info("NearRTRIC %s stopped. xApps registered: %d", self.ric_id, len(self._instances))

    # ------------------------------------------------------------------
    # xApp lifecycle
    # ------------------------------------------------------------------

    async def register_xapp(self, descriptor: XAppDescriptor) -> XAppInstance:
        async with self._instance_lock:
            if descriptor.xapp_id in self._instances:
                existing = self._instances[descriptor.xapp_id]
                logger.warning("xApp %s already registered (state=%s)", descriptor.xapp_id, existing.state.value)
                return existing
            instance = XAppInstance(descriptor=descriptor)
            self._instances[descriptor.xapp_id] = instance
            self._resource_monitor.register_xapp(descriptor.xapp_id)
            logger.info("xApp registered: %s (%s v%s)", descriptor.xapp_id, descriptor.name, descriptor.version)
            await self._emit_event("xapp.registered", {"xapp_id": descriptor.xapp_id})
        return instance

    async def start_xapp(self, xapp_id: str) -> bool:
        async with self._instance_lock:
            instance = self._instances.get(xapp_id)
            if instance is None:
                logger.error("Cannot start unknown xApp: %s", xapp_id)
                return False
            if instance.state == XAppState.RUNNING:
                logger.warning("xApp %s already running", xapp_id)
                return True
            instance.state = XAppState.STARTING
        await asyncio.sleep(0.01)  # simulate startup latency
        async with self._instance_lock:
            instance.state = XAppState.RUNNING
            instance.started_at = time.time()
            instance.last_heartbeat = time.time()
        logger.info("xApp started: %s", xapp_id)
        await self._emit_event("xapp.started", {"xapp_id": xapp_id})
        return True

    async def stop_xapp(self, xapp_id: str, reason: str = "requested") -> bool:
        async with self._instance_lock:
            instance = self._instances.get(xapp_id)
            if instance is None:
                return False
            if instance.state in (XAppState.STOPPED, XAppState.STOPPING):
                return True
            instance.state = XAppState.STOPPING
        # Cancel subscriptions
        await self._cancel_xapp_subscriptions(xapp_id)
        async with self._instance_lock:
            instance.state = XAppState.STOPPED
            instance.stopped_at = time.time()
        logger.info("xApp stopped: %s (reason=%s)", xapp_id, reason)
        await self._emit_event("xapp.stopped", {"xapp_id": xapp_id, "reason": reason})
        return True

    async def restart_xapp(self, xapp_id: str, reason: str = "restart") -> bool:
        async with self._instance_lock:
            instance = self._instances.get(xapp_id)
            if instance is None:
                return False
            instance.state = XAppState.RESTARTING
            instance.restart_count += 1
        await self.stop_xapp(xapp_id, reason="restarting")
        await asyncio.sleep(0.05)  # simulate cold start
        ok = await self.start_xapp(xapp_id)
        if ok:
            logger.info("xApp restarted: %s (restart #%d)", xapp_id, self._instances[xapp_id].restart_count)
        return ok

    async def deregister_xapp(self, xapp_id: str) -> bool:
        await self.stop_xapp(xapp_id, reason="deregistered")
        async with self._instance_lock:
            if xapp_id in self._instances:
                del self._instances[xapp_id]
                logger.info("xApp deregistered: %s", xapp_id)
                await self._emit_event("xapp.deregistered", {"xapp_id": xapp_id})
                return True
        return False

    def get_xapp_api(self, xapp_id: str) -> Optional[RICAPIProxy]:
        if xapp_id not in self._instances:
            return None
        return RICAPIProxy(xapp_id, self)

    # ------------------------------------------------------------------
    # E2 termination
    # ------------------------------------------------------------------

    def register_e2_node(self, node_id: str, node_info: Dict[str, Any]) -> None:
        self._e2_nodes[node_id] = {**node_info, "registered_at": time.time(), "node_id": node_id}
        logger.info("E2 node registered: %s", node_id)

    async def e2_subscribe(
        self,
        xapp_id: str,
        node_id: str,
        service_model: str,
        report_period_ms: int,
        action_type: str,
        event_trigger: Dict[str, Any],
    ) -> Optional[str]:
        instance = self._instances.get(xapp_id)
        if instance is None or instance.state != XAppState.RUNNING:
            logger.warning("e2_subscribe rejected: xApp %s not running", xapp_id)
            return None
        if node_id not in self._e2_nodes:
            logger.warning("e2_subscribe rejected: unknown node %s", node_id)
            return None
        desc = instance.descriptor
        if service_model not in desc.allowed_service_models:
            logger.warning("e2_subscribe rejected: %s not allowed for %s", service_model, xapp_id)
            return None
        # enforce per-xApp subscription quota
        current_count = len(self._xapp_subs.get(xapp_id, []))
        if current_count >= desc.max_subscriptions:
            logger.warning("e2_subscribe rejected: quota exceeded for %s (%d)", xapp_id, current_count)
            return None

        sub_id = f"e2sub-{xapp_id[:8]}-{uuid.uuid4().hex[:10]}"
        async with self._e2_sub_lock:
            self._e2_subs[sub_id] = {
                "sub_id": sub_id,
                "xapp_id": xapp_id,
                "node_id": node_id,
                "service_model": service_model,
                "report_period_ms": report_period_ms,
                "action_type": action_type,
                "event_trigger": event_trigger,
                "created_at": time.time(),
                "report_count": 0,
            }
            self._xapp_subs[xapp_id].append(sub_id)

        instance.api_call_counts["subscribe"] += 1
        logger.debug("E2 subscription created: %s xApp=%s node=%s sm=%s", sub_id, xapp_id, node_id, service_model)
        return sub_id

    async def e2_unsubscribe(self, xapp_id: str, sub_id: str) -> bool:
        async with self._e2_sub_lock:
            sub = self._e2_subs.get(sub_id)
            if sub is None:
                return False
            if sub["xapp_id"] != xapp_id:
                logger.warning("Unauthorized unsubscribe: xApp=%s tried to remove sub owned by %s", xapp_id, sub["xapp_id"])
                return False
            del self._e2_subs[sub_id]
            if sub_id in self._xapp_subs.get(xapp_id, []):
                self._xapp_subs[xapp_id].remove(sub_id)
        logger.debug("E2 subscription removed: %s by %s", sub_id, xapp_id)
        return True

    async def deliver_e2_indication(
        self,
        node_id: str,
        service_model: str,
        payload: Dict[str, Any],
        indication_callback: Optional[Callable[[str, str, Dict], Awaitable[None]]] = None,
    ) -> int:
        """
        Route an E2 indication from a node to all subscribed xApps.
        Returns the number of xApps the indication was delivered to.
        """
        delivered = 0
        async with self._e2_sub_lock:
            matching_subs = [
                sub for sub in self._e2_subs.values()
                if sub["node_id"] == node_id and sub["service_model"] == service_model
            ]

        for sub in matching_subs:
            xapp_id = sub["xapp_id"]
            instance = self._instances.get(xapp_id)
            if instance is None or instance.state != XAppState.RUNNING:
                continue
            sub["report_count"] += 1
            instance.api_call_counts["indication_received"] += 1
            self._resource_monitor.add_cpu_spike(xapp_id, 0.05)
            if indication_callback is not None:
                try:
                    await indication_callback(xapp_id, sub["sub_id"], payload)
                except Exception as exc:
                    logger.error("Indication callback error for xApp %s: %s", xapp_id, exc)
            delivered += 1

        return delivered

    async def e2_send_control(
        self,
        xapp_id: str,
        node_id: str,
        action: str,
        payload: Dict[str, Any],
    ) -> bool:
        instance = self._instances.get(xapp_id)
        if instance is None or instance.state != XAppState.RUNNING:
            return False
        if node_id not in self._e2_nodes:
            logger.warning("Control rejected: unknown node %s", node_id)
            return False
        instance.api_call_counts["control_sent"] += 1
        self._resource_monitor.add_cpu_spike(xapp_id, 0.1)
        logger.debug("E2 control: xApp=%s -> node=%s action=%s", xapp_id, node_id, action)
        await self._emit_event("e2.control", {
            "xapp_id": xapp_id, "node_id": node_id, "action": action, "payload": payload
        })
        return True

    async def _cancel_xapp_subscriptions(self, xapp_id: str) -> None:
        async with self._e2_sub_lock:
            sub_ids = list(self._xapp_subs.get(xapp_id, []))
            for sub_id in sub_ids:
                self._e2_subs.pop(sub_id, None)
            self._xapp_subs[xapp_id] = []
        if sub_ids:
            logger.info("Cancelled %d subscriptions for xApp %s", len(sub_ids), xapp_id)

    # ------------------------------------------------------------------
    # A1 termination
    # ------------------------------------------------------------------

    async def receive_a1_policy(self, policy: A1Policy) -> None:
        async with self._a1_lock:
            self._a1_policies[policy.policy_type] = policy
        logger.info("A1 policy received: type=%s action=%s", policy.policy_type, policy.action.value)
        await self._emit_event("a1.policy", {"policy_type": policy.policy_type, "action": policy.action.value})
        # Fan out to registered xApp callbacks
        for xapp_id, callbacks in self._a1_callbacks.items():
            instance = self._instances.get(xapp_id)
            if instance and instance.state == XAppState.RUNNING:
                for cb in callbacks:
                    try:
                        await cb(policy)
                    except Exception as exc:
                        logger.error("A1 callback error for xApp %s: %s", xapp_id, exc)

    def get_a1_policy(self, policy_type: str) -> Optional[A1Policy]:
        p = self._a1_policies.get(policy_type)
        if p and p.is_expired():
            del self._a1_policies[policy_type]
            return None
        return p

    def register_a1_callback(self, xapp_id: str, callback: Callable[[A1Policy], Awaitable[None]]) -> None:
        self._a1_callbacks[xapp_id].append(callback)

    # ------------------------------------------------------------------
    # Internal event bus
    # ------------------------------------------------------------------

    async def _emit_event(self, topic: str, data: Dict[str, Any]) -> None:
        data["_topic"] = topic
        data["_ts"] = time.time()
        for cb in self._bus_subscribers.get(topic, []):
            try:
                await cb(data)
            except Exception as exc:
                logger.error("Event bus callback error (topic=%s): %s", topic, exc)

    def subscribe_event(self, topic: str, callback: Callable[[Dict], Awaitable[None]]) -> None:
        self._bus_subscribers[topic].append(callback)

    async def publish_internal(
        self, source_xapp_id: str, topic: str, payload: Any, priority: int = 1
    ) -> bool:
        data = {
            "source": source_xapp_id,
            "payload": payload,
            "priority": priority,
        }
        await self._emit_event(f"xapp.msg.{topic}", data)
        return True

    # ------------------------------------------------------------------
    # Detection hook integration
    # ------------------------------------------------------------------

    def register_detector(self, name: str, fn: DetectorFn) -> None:
        self._detection_hooks.register(name, fn)

    def unregister_detector(self, name: str) -> bool:
        return self._detection_hooks.unregister(name)

    def get_detection_events(self, xapp_id: Optional[str] = None, last_n: int = 50) -> List[Dict]:
        events = list(self._detection_events)
        if xapp_id:
            events = [e for e in events if e.xapp_id == xapp_id]
        return [e.to_dict() for e in events[-last_n:]]

    async def run_detectors_now(self, xapp_id: str) -> List[DetectionEvent]:
        instance = self._instances.get(xapp_id)
        if instance is None:
            return []
        recent_calls = list(self._xapp_api_window.get(xapp_id, deque()))
        events = await self._detection_hooks.run_all(self, instance, recent_calls)
        for evt in events:
            self._detection_events.append(evt)
            logger.warning(
                "Detection: [%s] xApp=%s detector=%s: %s",
                evt.severity.value.upper(), xapp_id, evt.detector_name, evt.description,
            )
        return events

    # ------------------------------------------------------------------
    # API call logging
    # ------------------------------------------------------------------

    def _log_api_call(
        self,
        xapp_id: str,
        api_name: str,
        args: Dict[str, Any],
        result: Any,
        elapsed_s: float,
    ) -> None:
        record = APICallRecord(
            xapp_id=xapp_id,
            api_name=api_name,
            args=args,
            result=result,
            duration_ms=elapsed_s * 1000,
            success=result is not False and result is not None or result is True,
        )
        with self._api_log_lock:
            self._api_log.append(record)
            self._xapp_api_window[xapp_id].append(record)
        instance = self._instances.get(xapp_id)
        if instance:
            instance.api_call_counts[api_name] += 1

    def get_api_log(self, xapp_id: Optional[str] = None, last_n: int = 100) -> List[Dict]:
        with self._api_log_lock:
            log = list(self._api_log)
        if xapp_id:
            log = [r for r in log if r.xapp_id == xapp_id]
        return [r.to_dict() for r in log[-last_n:]]

    def _receive_heartbeat(self, xapp_id: str) -> None:
        instance = self._instances.get(xapp_id)
        if instance:
            instance.last_heartbeat = time.time()

    # ------------------------------------------------------------------
    # Background loops
    # ------------------------------------------------------------------

    async def _resource_poll_loop(self) -> None:
        while self._running:
            try:
                async with self._instance_lock:
                    instances = list(self._instances.values())
                for instance in instances:
                    if instance.state == XAppState.RUNNING:
                        self._resource_monitor.update_resources(instance)
                await asyncio.sleep(self.RESOURCE_POLL_INTERVAL_S)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Resource poll loop error: %s", exc)

    async def _detection_loop(self) -> None:
        while self._running:
            try:
                async with self._instance_lock:
                    xapp_ids = [
                        xid for xid, inst in self._instances.items()
                        if inst.state == XAppState.RUNNING
                    ]
                for xapp_id in xapp_ids:
                    await self.run_detectors_now(xapp_id)
                await asyncio.sleep(self.DETECTION_INTERVAL_S)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Detection loop error: %s", exc)

    async def _heartbeat_watchdog(self) -> None:
        while self._running:
            try:
                now = time.time()
                async with self._instance_lock:
                    stale = [
                        xid for xid, inst in self._instances.items()
                        if inst.state == XAppState.RUNNING
                        and (now - inst.last_heartbeat) > self.HEARTBEAT_TIMEOUT_S
                    ]
                for xapp_id in stale:
                    logger.warning("xApp %s missed heartbeat — marking FAILED", xapp_id)
                    async with self._instance_lock:
                        inst = self._instances.get(xapp_id)
                        if inst:
                            inst.state = XAppState.FAILED
                    await self._emit_event("xapp.failed", {"xapp_id": xapp_id, "reason": "heartbeat_timeout"})
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Heartbeat watchdog error: %s", exc)

    async def _a1_policy_gc(self) -> None:
        while self._running:
            try:
                async with self._a1_lock:
                    expired_types = [pt for pt, p in self._a1_policies.items() if p.is_expired()]
                    for pt in expired_types:
                        del self._a1_policies[pt]
                        logger.info("A1 policy expired and removed: type=%s", pt)
                await asyncio.sleep(60.0)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("A1 GC error: %s", exc)

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def get_xapp_status(self, xapp_id: str) -> Optional[Dict]:
        instance = self._instances.get(xapp_id)
        if instance is None:
            return None
        d = instance.to_dict()
        d["subscriptions"] = [
            self._e2_subs[sid] for sid in self._xapp_subs.get(xapp_id, [])
            if sid in self._e2_subs
        ]
        return d

    def list_xapps(self) -> List[Dict]:
        return [inst.to_dict() for inst in self._instances.values()]

    def list_e2_nodes(self) -> List[Dict]:
        return list(self._e2_nodes.values())

    def get_ric_summary(self) -> Dict:
        state_counts: Dict[str, int] = defaultdict(int)
        for inst in self._instances.values():
            state_counts[inst.state.value] += 1
        return {
            "ric_id": self.ric_id,
            "xapps_total": len(self._instances),
            "xapps_by_state": dict(state_counts),
            "e2_nodes": len(self._e2_nodes),
            "e2_subscriptions": len(self._e2_subs),
            "a1_policies": len(self._a1_policies),
            "detectors": self._detection_hooks.list_detectors(),
            "detection_events": len(self._detection_events),
            "api_log_entries": len(self._api_log),
        }


# ---------------------------------------------------------------------------
# SimulationRIC — lightweight synchronous RIC for experiments
# ---------------------------------------------------------------------------

class SimulationRIC:
    """
    Synchronous RIC simulation layer used by experiments and the detection engine.
    Maintains a registry of BaseXApp instances, collects telemetry from them,
    and exposes the interface expected by DetectionEngine and XAppRegistry.
    """

    _SIM_NODES = [f"gnb_{i:03d}" for i in range(1, 21)]

    def __init__(self) -> None:
        self._xapps: Dict[str, Any] = {}          # xapp_id → BaseXApp instance
        self.registered_xapps: Dict[str, Any] = self._xapps  # alias

    # -- xApp management ---------------------------------------------------

    def register_xapp(self, xapp: Any) -> None:
        """Register a BaseXApp instance."""
        self._xapps[xapp.XAPP_ID] = xapp

    def get_xapp(self, xapp_id: str) -> Any:
        return self._xapps.get(xapp_id)

    def get_e2_nodes(self) -> list:
        return list(self._SIM_NODES)

    # -- Telemetry accessors (called by DetectionEngine) --------------------

    def get_telemetry_events(self, xapp_id: str, window_sec: float = 60.0):
        xapp = self._xapps.get(xapp_id)
        if xapp is None:
            return []
        return xapp.get_raw_events(window_sec=window_sec)

    def get_resource_samples(self, xapp_id: str, window_sec: float = 60.0):
        xapp = self._xapps.get(xapp_id)
        if xapp is None:
            return []
        return xapp.get_resource_samples(window_sec=window_sec)

    # -- SDL pass-through (legacy API used by some xApps) ------------------

    def sdl_read(self, namespace: str, key: str):
        return None   # standalone mode: SDL is per-xApp

    def sdl_write(self, namespace: str, key: str, value: Any) -> bool:
        return True
