"""
E2 interface monitor for O-RAN xApp security research.
Provides per-xApp subscription pattern analysis, anomaly detection on
message rates, control message classification, and quota enforcement.
"""

from __future__ import annotations

import collections
import time
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import numpy as np

# ---------------------------------------------------------------------------
# Known service model registry
# ---------------------------------------------------------------------------

# Map from xApp role → expected / allowed service models
ROLE_SERVICE_MODEL_MAP: Dict[str, Set[str]] = {
    "qoe":           {"RC", "KPM"},
    "anomaly":       {"KPM"},
    "handover":      {"RC", "E2SM-HO"},
    "load_balance":  {"RC", "KPM"},
    "slice_mgmt":    {"RC", "NI"},
    "monitor":       {"KPM", "NI"},
    "ts":            {"RC", "KPM"},
    "default":       {"KPM"},
}

ALL_SERVICE_MODELS: Set[str] = {"RC", "KPM", "E2SM-HO", "NI", "CCC", "RSM"}


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class SubscriptionRecord:
    """Tracks a single E2 subscription created by an xApp."""
    xapp_id: str
    sub_id: str
    service_model: str
    target_node: str
    created_at: float = field(default_factory=time.time)
    message_count: int = 0
    last_msg_time: float = field(default_factory=time.time)
    is_active: bool = True


@dataclass
class E2AnomalyAlert:
    """Alert produced by the E2 monitor."""
    timestamp: float
    xapp_id: str
    alert_type: str          # sub_bomb | cross_sm | msg_rate | ctrl_flood | quota
    severity: str            # INFO | WARNING | CRITICAL
    description: str
    evidence: Dict           # supporting numeric evidence
    confidence: float = 0.8  # [0, 1]


# ---------------------------------------------------------------------------
# Per-xApp E2 state tracker
# ---------------------------------------------------------------------------

class XAppE2State:
    """
    Maintains rolling counters and subscription inventory for one xApp.
    All public methods are thread-safe via a reentrant lock.
    """

    MSG_RATE_WINDOW   = 10.0   # seconds
    CTRL_RATE_WINDOW  = 10.0
    SUB_RATE_WINDOW   = 60.0
    MAX_HISTORY       = 500    # max timestamps kept per counter

    def __init__(self, xapp_id: str, role: str = "default"):
        self.xapp_id      = xapp_id
        self.role         = role
        self._lock        = threading.RLock()

        # Inventory
        self.subscriptions: Dict[str, SubscriptionRecord] = {}

        # Rolling timestamp lists (one entry per event)
        self._msg_times:  List[float] = []
        self._ctrl_times: List[float] = []
        self._sub_times:  List[float] = []

        # Rate baselines (updated by monitor)
        self.baseline_msg_rate:  float = 0.0
        self.baseline_ctrl_rate: float = 0.0

    # -- Subscription management ------------------------------------------

    def add_subscription(self, sub_id: str, service_model: str,
                         target_node: str) -> None:
        with self._lock:
            now = time.time()
            self.subscriptions[sub_id] = SubscriptionRecord(
                xapp_id=self.xapp_id,
                sub_id=sub_id,
                service_model=service_model,
                target_node=target_node,
                created_at=now,
            )
            self._sub_times.append(now)
            self._trim(self._sub_times, self.SUB_RATE_WINDOW)

    def remove_subscription(self, sub_id: str) -> None:
        with self._lock:
            if sub_id in self.subscriptions:
                self.subscriptions[sub_id].is_active = False

    def record_message(self, sub_id: Optional[str] = None) -> None:
        with self._lock:
            now = time.time()
            self._msg_times.append(now)
            self._trim(self._msg_times, self.MSG_RATE_WINDOW)
            if sub_id and sub_id in self.subscriptions:
                rec = self.subscriptions[sub_id]
                rec.message_count  += 1
                rec.last_msg_time   = now

    def record_control(self, sub_id: Optional[str] = None) -> None:
        with self._lock:
            now = time.time()
            self._ctrl_times.append(now)
            self._trim(self._ctrl_times, self.CTRL_RATE_WINDOW)

    # -- Rate accessors ----------------------------------------------------

    def msg_rate(self) -> float:
        """Messages / second over the last MSG_RATE_WINDOW seconds."""
        with self._lock:
            self._trim(self._msg_times, self.MSG_RATE_WINDOW)
            return len(self._msg_times) / self.MSG_RATE_WINDOW

    def ctrl_rate(self) -> float:
        """Control messages / second over the last CTRL_RATE_WINDOW seconds."""
        with self._lock:
            self._trim(self._ctrl_times, self.CTRL_RATE_WINDOW)
            return len(self._ctrl_times) / self.CTRL_RATE_WINDOW

    def sub_rate(self) -> float:
        """Subscription attempts / second over the last SUB_RATE_WINDOW."""
        with self._lock:
            self._trim(self._sub_times, self.SUB_RATE_WINDOW)
            return len(self._sub_times) / self.SUB_RATE_WINDOW

    def active_subscription_count(self) -> int:
        with self._lock:
            return sum(1 for s in self.subscriptions.values() if s.is_active)

    def service_models_in_use(self) -> Set[str]:
        with self._lock:
            return {s.service_model for s in self.subscriptions.values()
                    if s.is_active}

    def subscriptions_per_model(self) -> Dict[str, int]:
        with self._lock:
            counts: Dict[str, int] = collections.defaultdict(int)
            for s in self.subscriptions.values():
                if s.is_active:
                    counts[s.service_model] += 1
            return dict(counts)

    def recent_sub_count(self, window: float = 10.0) -> int:
        """Number of subscriptions created in the last `window` seconds."""
        with self._lock:
            cutoff = time.time() - window
            return sum(1 for t in self._sub_times if t >= cutoff)

    # -- Internal helpers --------------------------------------------------

    @staticmethod
    def _trim(lst: List[float], window: float) -> None:
        cutoff = time.time() - window
        while lst and lst[0] < cutoff:
            lst.pop(0)


# ---------------------------------------------------------------------------
# Quota configuration
# ---------------------------------------------------------------------------

@dataclass
class SubscriptionQuota:
    max_total_subscriptions: int = 20
    max_subscriptions_per_model: int = 10
    max_sub_rate_per_min: float = 5.0    # new subscriptions / minute
    max_msg_rate: float = 500.0          # messages / second
    max_ctrl_rate: float = 50.0          # control msgs / second
    allowed_service_models: Set[str] = field(default_factory=lambda: ALL_SERVICE_MODELS.copy())


DEFAULT_QUOTAS: Dict[str, SubscriptionQuota] = {
    "qoe":          SubscriptionQuota(max_total_subscriptions=5,  max_msg_rate=200.0, max_ctrl_rate=10.0),
    "anomaly":      SubscriptionQuota(max_total_subscriptions=3,  max_msg_rate=100.0, max_ctrl_rate=2.0),
    "handover":     SubscriptionQuota(max_total_subscriptions=10, max_msg_rate=300.0, max_ctrl_rate=50.0),
    "load_balance": SubscriptionQuota(max_total_subscriptions=8,  max_msg_rate=200.0, max_ctrl_rate=20.0),
    "monitor":      SubscriptionQuota(max_total_subscriptions=15, max_msg_rate=500.0, max_ctrl_rate=5.0),
    "default":      SubscriptionQuota(),
}


# ---------------------------------------------------------------------------
# E2 Interface Monitor
# ---------------------------------------------------------------------------

class E2Monitor:
    """
    Monitors E2 subscription patterns and message rates per xApp.

    Integrates with TelemetryCollector to receive E2 events and emits
    E2AnomalyAlert objects for downstream consumption.

    Usage
    -----
    monitor = E2Monitor()
    monitor.on_subscribe("xapp-qoe", "sub-001", "RC", "gnb-1", role="qoe")
    monitor.on_message("xapp-qoe", "sub-001")
    alerts = monitor.evaluate("xapp-qoe")
    """

    # Thresholds
    SUB_BOMB_WINDOW    = 10.0    # seconds
    SUB_BOMB_THRESHOLD = 5       # subscriptions in window → alert
    MSG_RATE_MULTIPLIER = 3.0    # N× baseline → anomaly
    CTRL_RATE_MULTIPLIER = 5.0
    BASELINE_ALPHA     = 0.1     # EWMA smoothing factor for baseline

    def __init__(self) -> None:
        self._states: Dict[str, XAppE2State]  = {}
        self._quotas: Dict[str, SubscriptionQuota] = {}
        self._lock   = threading.Lock()
        self._alert_history: List[E2AnomalyAlert] = []

    # ------------------------------------------------------------------
    # Event ingestion
    # ------------------------------------------------------------------

    def on_subscribe(
        self,
        xapp_id: str,
        sub_id: str,
        service_model: str,
        target_node: str,
        role: str = "default",
    ) -> List[E2AnomalyAlert]:
        """Call when an xApp creates a new E2 subscription."""
        state = self._get_state(xapp_id, role)
        state.add_subscription(sub_id, service_model, target_node)
        return self.evaluate(xapp_id)

    def on_unsubscribe(self, xapp_id: str, sub_id: str) -> None:
        state = self._states.get(xapp_id)
        if state:
            state.remove_subscription(sub_id)

    def on_message(
        self, xapp_id: str, sub_id: Optional[str] = None
    ) -> List[E2AnomalyAlert]:
        """Call when an E2 indication message is received."""
        state = self._states.get(xapp_id)
        if state:
            state.record_message(sub_id)
            self._update_baseline(state, "msg")
        return []

    def on_control(
        self, xapp_id: str, sub_id: Optional[str] = None
    ) -> List[E2AnomalyAlert]:
        """Call when an E2 control message is sent."""
        state = self._states.get(xapp_id)
        if state:
            state.record_control(sub_id)
            self._update_baseline(state, "ctrl")
        return self._check_ctrl_flood(xapp_id)

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------

    def evaluate(self, xapp_id: str) -> List[E2AnomalyAlert]:
        """Run all checks for `xapp_id` and return any new alerts."""
        state = self._states.get(xapp_id)
        if not state:
            return []

        alerts: List[E2AnomalyAlert] = []
        alerts += self._check_sub_bombing(state)
        alerts += self._check_cross_service_model(state)
        alerts += self._check_msg_rate_anomaly(state)
        alerts += self._check_quota(state)

        self._alert_history.extend(alerts)
        return alerts

    def evaluate_all(self) -> Dict[str, List[E2AnomalyAlert]]:
        """Evaluate all tracked xApps."""
        with self._lock:
            xapp_ids = list(self._states.keys())
        return {xid: self.evaluate(xid) for xid in xapp_ids}

    # ------------------------------------------------------------------
    # Check implementations
    # ------------------------------------------------------------------

    def _check_sub_bombing(self, state: XAppE2State) -> List[E2AnomalyAlert]:
        recent = state.recent_sub_count(self.SUB_BOMB_WINDOW)
        if recent < self.SUB_BOMB_THRESHOLD:
            return []
        severity = "CRITICAL" if recent >= self.SUB_BOMB_THRESHOLD * 2 else "WARNING"
        return [E2AnomalyAlert(
            timestamp=time.time(),
            xapp_id=state.xapp_id,
            alert_type="sub_bomb",
            severity=severity,
            description=(
                f"{state.xapp_id} created {recent} subscriptions in "
                f"the last {self.SUB_BOMB_WINDOW:.0f} s "
                f"(threshold: {self.SUB_BOMB_THRESHOLD})"
            ),
            evidence={"recent_sub_count": recent, "window_s": self.SUB_BOMB_WINDOW},
            confidence=min(0.6 + (recent - self.SUB_BOMB_THRESHOLD) * 0.05, 1.0),
        )]

    def _check_cross_service_model(self, state: XAppE2State) -> List[E2AnomalyAlert]:
        allowed   = ROLE_SERVICE_MODEL_MAP.get(state.role, ROLE_SERVICE_MODEL_MAP["default"])
        in_use    = state.service_models_in_use()
        violating = in_use - allowed
        if not violating:
            return []
        return [E2AnomalyAlert(
            timestamp=time.time(),
            xapp_id=state.xapp_id,
            alert_type="cross_sm",
            severity="WARNING",
            description=(
                f"{state.xapp_id} (role={state.role}) is subscribed to "
                f"unexpected service models: {violating}"
            ),
            evidence={
                "allowed_models": list(allowed),
                "used_models":    list(in_use),
                "violating":      list(violating),
            },
            confidence=0.85,
        )]

    def _check_msg_rate_anomaly(self, state: XAppE2State) -> List[E2AnomalyAlert]:
        current  = state.msg_rate()
        baseline = state.baseline_msg_rate
        if baseline < 1.0:       # not enough history
            return []
        if current <= baseline * self.MSG_RATE_MULTIPLIER:
            return []
        ratio = current / (baseline + 1e-9)
        return [E2AnomalyAlert(
            timestamp=time.time(),
            xapp_id=state.xapp_id,
            alert_type="msg_rate",
            severity="WARNING",
            description=(
                f"{state.xapp_id} message rate {current:.1f} msg/s is "
                f"{ratio:.1f}× above baseline {baseline:.1f} msg/s"
            ),
            evidence={"current_rate": current, "baseline": baseline, "ratio": ratio},
            confidence=min(0.5 + (ratio - self.MSG_RATE_MULTIPLIER) * 0.1, 0.95),
        )]

    def _check_ctrl_flood(self, xapp_id: str) -> List[E2AnomalyAlert]:
        state = self._states.get(xapp_id)
        if not state:
            return []
        current  = state.ctrl_rate()
        baseline = state.baseline_ctrl_rate
        quota    = self._get_quota(state.role)
        # Check absolute quota
        if current > quota.max_ctrl_rate:
            return [E2AnomalyAlert(
                timestamp=time.time(),
                xapp_id=xapp_id,
                alert_type="ctrl_flood",
                severity="CRITICAL",
                description=(
                    f"{xapp_id} control rate {current:.1f}/s exceeds "
                    f"quota {quota.max_ctrl_rate}/s"
                ),
                evidence={"ctrl_rate": current, "quota": quota.max_ctrl_rate},
                confidence=0.9,
            )]
        # Check relative to baseline
        if baseline >= 1.0 and current > baseline * self.CTRL_RATE_MULTIPLIER:
            ratio = current / (baseline + 1e-9)
            return [E2AnomalyAlert(
                timestamp=time.time(),
                xapp_id=xapp_id,
                alert_type="ctrl_flood",
                severity="WARNING",
                description=(
                    f"{xapp_id} control rate {current:.1f}/s is "
                    f"{ratio:.1f}× above baseline"
                ),
                evidence={"ctrl_rate": current, "baseline": baseline, "ratio": ratio},
                confidence=min(0.6 + ratio * 0.05, 0.9),
            )]
        return []

    def _check_quota(self, state: XAppE2State) -> List[E2AnomalyAlert]:
        quota  = self._get_quota(state.role)
        alerts: List[E2AnomalyAlert] = []
        total  = state.active_subscription_count()
        if total > quota.max_total_subscriptions:
            alerts.append(E2AnomalyAlert(
                timestamp=time.time(),
                xapp_id=state.xapp_id,
                alert_type="quota",
                severity="WARNING",
                description=(
                    f"{state.xapp_id} has {total} active subscriptions, "
                    f"exceeding quota of {quota.max_total_subscriptions}"
                ),
                evidence={"active_subs": total, "quota": quota.max_total_subscriptions},
                confidence=0.95,
            ))
        per_model = state.subscriptions_per_model()
        for sm, cnt in per_model.items():
            if cnt > quota.max_subscriptions_per_model:
                alerts.append(E2AnomalyAlert(
                    timestamp=time.time(),
                    xapp_id=state.xapp_id,
                    alert_type="quota",
                    severity="WARNING",
                    description=(
                        f"{state.xapp_id} has {cnt} subscriptions to {sm}, "
                        f"exceeding per-model quota of "
                        f"{quota.max_subscriptions_per_model}"
                    ),
                    evidence={"service_model": sm, "count": cnt,
                              "quota": quota.max_subscriptions_per_model},
                    confidence=0.9,
                ))
        return alerts

    # ------------------------------------------------------------------
    # Baseline management
    # ------------------------------------------------------------------

    def _update_baseline(self, state: XAppE2State, kind: str) -> None:
        """EWMA update of message-rate or control-rate baseline."""
        if kind == "msg":
            current = state.msg_rate()
            if state.baseline_msg_rate == 0.0:
                state.baseline_msg_rate = current
            else:
                state.baseline_msg_rate = (
                    self.BASELINE_ALPHA * current
                    + (1 - self.BASELINE_ALPHA) * state.baseline_msg_rate
                )
        elif kind == "ctrl":
            current = state.ctrl_rate()
            if state.baseline_ctrl_rate == 0.0:
                state.baseline_ctrl_rate = current
            else:
                state.baseline_ctrl_rate = (
                    self.BASELINE_ALPHA * current
                    + (1 - self.BASELINE_ALPHA) * state.baseline_ctrl_rate
                )

    # ------------------------------------------------------------------
    # Accessors / helpers
    # ------------------------------------------------------------------

    def get_state(self, xapp_id: str) -> Optional[XAppE2State]:
        return self._states.get(xapp_id)

    def alert_history(
        self, xapp_id: Optional[str] = None
    ) -> List[E2AnomalyAlert]:
        if xapp_id is None:
            return list(self._alert_history)
        return [a for a in self._alert_history if a.xapp_id == xapp_id]

    def set_quota(self, role: str, quota: SubscriptionQuota) -> None:
        self._quotas[role] = quota

    def _get_state(self, xapp_id: str, role: str = "default") -> XAppE2State:
        with self._lock:
            if xapp_id not in self._states:
                self._states[xapp_id] = XAppE2State(xapp_id, role)
            return self._states[xapp_id]

    def _get_quota(self, role: str) -> SubscriptionQuota:
        return self._quotas.get(role) or DEFAULT_QUOTAS.get(role) or DEFAULT_QUOTAS["default"]

    def subscription_summary(self) -> Dict[str, Dict]:
        """Return a dict summary of all xApps' subscription states."""
        with self._lock:
            return {
                xid: {
                    "role":              state.role,
                    "active_subs":       state.active_subscription_count(),
                    "service_models":    list(state.service_models_in_use()),
                    "msg_rate":          round(state.msg_rate(), 3),
                    "ctrl_rate":         round(state.ctrl_rate(), 3),
                    "sub_rate_per_min":  round(state.sub_rate() * 60, 3),
                }
                for xid, state in self._states.items()
            }
