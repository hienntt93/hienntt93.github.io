"""
Subscription Manager for Near-RT RIC
Handles xApp subscription requests, validation, quotas, rate limiting,
and anomaly detection for unusual subscription patterns.
"""

import asyncio
import time
import logging
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


class SubscriptionState(Enum):
    PENDING = "pending"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ServiceModel(Enum):
    KPM = "KPM"       # Key Performance Metrics
    RC = "RC"         # RAN Control
    CCC = "CCC"       # Cell Configuration and Control
    NI = "NI"         # Network Interface
    E2SM_RSM = "RSM"  # Resource Status Monitoring


class AnomalySeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class SubscriptionRequest:
    xapp_id: str
    node_id: str              # gNB node ID
    service_model: ServiceModel
    report_period_ms: int     # desired reporting period in ms
    granularity_period: int   # granularity period for aggregation
    action_type: str          # "report", "insert", "control", "policy"
    event_trigger: Dict[str, Any] = field(default_factory=dict)
    ric_action_id: int = field(default_factory=lambda: int(uuid.uuid4().int % 65535))
    requested_at: float = field(default_factory=time.time)
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def validate(self) -> Tuple[bool, str]:
        if self.report_period_ms < 10:
            return False, f"report_period_ms {self.report_period_ms} below minimum 10ms"
        if self.report_period_ms > 60000:
            return False, f"report_period_ms {self.report_period_ms} exceeds maximum 60000ms"
        if self.action_type not in ("report", "insert", "control", "policy"):
            return False, f"unknown action_type: {self.action_type}"
        if not self.node_id:
            return False, "node_id must not be empty"
        if self.granularity_period < 0:
            return False, "granularity_period must be non-negative"
        return True, "ok"

    def to_dict(self) -> Dict:
        return {
            "request_id": self.request_id,
            "xapp_id": self.xapp_id,
            "node_id": self.node_id,
            "service_model": self.service_model.value,
            "report_period_ms": self.report_period_ms,
            "action_type": self.action_type,
            "requested_at": self.requested_at,
        }


@dataclass
class ActiveSubscription:
    sub_id: str
    request: SubscriptionRequest
    state: SubscriptionState = SubscriptionState.PENDING
    created_at: float = field(default_factory=time.time)
    last_report_at: float = 0.0
    report_count: int = 0
    missed_reports: int = 0
    rate_limit_hits: int = 0
    ttl_seconds: float = 3600.0  # 1 hour default
    suspend_reason: str = ""

    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > self.ttl_seconds

    def record_report(self) -> None:
        self.last_report_at = time.time()
        self.report_count += 1

    def suspend(self, reason: str) -> None:
        self.state = SubscriptionState.SUSPENDED
        self.suspend_reason = reason
        logger.info("Subscription %s suspended: %s", self.sub_id, reason)

    def resume(self) -> None:
        if self.state == SubscriptionState.SUSPENDED:
            self.state = SubscriptionState.ACTIVE
            self.suspend_reason = ""

    def to_dict(self) -> Dict:
        return {
            "sub_id": self.sub_id,
            "xapp_id": self.request.xapp_id,
            "node_id": self.request.node_id,
            "service_model": self.request.service_model.value,
            "action_type": self.request.action_type,
            "report_period_ms": self.request.report_period_ms,
            "state": self.state.value,
            "report_count": self.report_count,
            "missed_reports": self.missed_reports,
            "rate_limit_hits": self.rate_limit_hits,
            "age_s": round(time.time() - self.created_at, 1),
            "last_report_ago_s": round(time.time() - self.last_report_at, 1) if self.last_report_at else None,
        }


@dataclass
class XAppQuota:
    xapp_id: str
    max_subscriptions: int = 20
    max_subscriptions_per_node: int = 5
    max_rate_hz: float = 100.0        # max total incoming reports/sec
    allowed_service_models: Set[ServiceModel] = field(
        default_factory=lambda: {sm for sm in ServiceModel}
    )
    allowed_action_types: Set[str] = field(
        default_factory=lambda: {"report", "insert"}
    )
    burst_allowance: int = 20
    min_report_period_ms: int = 10    # floor on reporting frequency
    max_report_period_ms: int = 60000

    def allows(self, request: SubscriptionRequest) -> Tuple[bool, str]:
        if request.service_model not in self.allowed_service_models:
            return False, f"service model {request.service_model.value} not in quota allowlist"
        if request.action_type not in self.allowed_action_types:
            return False, f"action type '{request.action_type}' not in quota allowlist"
        if request.report_period_ms < self.min_report_period_ms:
            return False, f"report_period_ms {request.report_period_ms} below quota minimum {self.min_report_period_ms}ms"
        if request.report_period_ms > self.max_report_period_ms:
            return False, f"report_period_ms {request.report_period_ms} exceeds quota maximum {self.max_report_period_ms}ms"
        return True, "ok"


@dataclass
class AnomalyRecord:
    xapp_id: str
    anomaly_type: str
    detail: str
    severity: AnomalySeverity
    timestamp: float = field(default_factory=time.time)
    sub_id: Optional[str] = None
    node_id: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "xapp_id": self.xapp_id,
            "anomaly_type": self.anomaly_type,
            "detail": self.detail,
            "severity": self.severity.value,
            "timestamp": self.timestamp,
            "sub_id": self.sub_id,
            "node_id": self.node_id,
        }


@dataclass
class SubscriptionPattern:
    """Tracks xApp subscription behaviour over time for anomaly scoring."""
    xapp_id: str
    request_timestamps: deque = field(default_factory=lambda: deque(maxlen=100))
    service_model_counts: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    node_counts: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    cancel_count: int = 0
    reject_count: int = 0

    def record_request(self, request: SubscriptionRequest) -> None:
        self.request_timestamps.append(time.time())
        self.service_model_counts[request.service_model.value] += 1
        self.node_counts[request.node_id] += 1

    def request_rate_last_n_sec(self, window: float = 10.0) -> float:
        now = time.time()
        recent = [t for t in self.request_timestamps if now - t <= window]
        return len(recent) / window

    def unique_node_count(self) -> int:
        return len(self.node_counts)

    def dominant_service_model(self) -> Optional[str]:
        if not self.service_model_counts:
            return None
        return max(self.service_model_counts, key=lambda k: self.service_model_counts[k])


# ---------------------------------------------------------------------------
# Token bucket rate limiter
# ---------------------------------------------------------------------------

class TokenBucket:
    """Simple token bucket for rate limiting."""

    def __init__(self, rate: float, burst: int):
        self.rate = rate
        self.burst = burst
        self._tokens = float(burst)
        self._last = time.time()

    def consume(self, tokens: int = 1) -> bool:
        now = time.time()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now
        if self._tokens >= tokens:
            self._tokens -= tokens
            return True
        return False

    def available(self) -> float:
        now = time.time()
        return min(self.burst, self._tokens + (now - self._last) * self.rate)

    def refill(self) -> None:
        """Force-refill tokens (e.g. after a suspend period)."""
        self._tokens = float(self.burst)
        self._last = time.time()


# ---------------------------------------------------------------------------
# Anomaly detection rules
# ---------------------------------------------------------------------------

class SubscriptionAnomalyDetector:
    """
    Stateful anomaly detector for subscription behaviour.
    Runs a set of heuristic checks after each subscription event.
    """

    def __init__(self):
        self._rules: List[Tuple[str, Any, AnomalySeverity]] = [
            # (name, threshold, severity)
            ("burst_rate", 2.0, AnomalySeverity.HIGH),           # > 2 requests/sec over 10s
            ("high_node_spread", 15, AnomalySeverity.MEDIUM),    # subscribed to > 15 distinct nodes
            ("rejection_accumulation", 5, AnomalySeverity.MEDIUM),  # > 5 rejections
        ]

    def check(self, pattern: SubscriptionPattern) -> List[AnomalyRecord]:
        findings: List[AnomalyRecord] = []
        rate = pattern.request_rate_last_n_sec(10.0)
        if rate > 2.0:
            findings.append(AnomalyRecord(
                xapp_id=pattern.xapp_id,
                anomaly_type="subscription_burst",
                detail=f"Subscription request rate {rate:.2f}/s over last 10s",
                severity=AnomalySeverity.HIGH,
            ))
        if pattern.unique_node_count() > 15:
            findings.append(AnomalyRecord(
                xapp_id=pattern.xapp_id,
                anomaly_type="excessive_node_spread",
                detail=f"xApp subscribed to {pattern.unique_node_count()} distinct nodes",
                severity=AnomalySeverity.MEDIUM,
            ))
        if pattern.reject_count > 5:
            findings.append(AnomalyRecord(
                xapp_id=pattern.xapp_id,
                anomaly_type="repeated_rejections",
                detail=f"xApp has accumulated {pattern.reject_count} rejected subscription requests",
                severity=AnomalySeverity.MEDIUM,
            ))
        return findings


# ---------------------------------------------------------------------------
# Subscription Manager
# ---------------------------------------------------------------------------

class SubscriptionManager:
    """
    Manages all xApp subscription lifecycle within the Near-RT RIC.

    Responsibilities:
    - Accept and validate subscription requests from xApps
    - Enforce per-xApp quotas (count, node, service model, action type)
    - Rate-limit report delivery per xApp
    - Detect anomalous subscription behaviour (burst requests, unusual models, etc.)
    - Maintain subscription state machine
    - Provide introspection API
    """

    def __init__(self, anomaly_window: int = 500):
        # sub_id -> ActiveSubscription
        self._subscriptions: Dict[str, ActiveSubscription] = {}
        # xapp_id -> [sub_id]
        self._xapp_index: Dict[str, List[str]] = defaultdict(list)
        # node_id -> [sub_id]
        self._node_index: Dict[str, List[str]] = defaultdict(list)
        # xapp_id -> XAppQuota
        self._quotas: Dict[str, XAppQuota] = {}
        # xapp_id -> TokenBucket (report delivery)
        self._rate_limiters: Dict[str, TokenBucket] = {}
        # xapp_id -> SubscriptionPattern (behavioural tracking)
        self._patterns: Dict[str, SubscriptionPattern] = defaultdict(
            lambda: SubscriptionPattern(xapp_id="")
        )
        # Anomaly log
        self._anomalies: deque = deque(maxlen=anomaly_window)
        # Lifecycle event log
        self._event_log: deque = deque(maxlen=1000)
        # Anomaly detector
        self._detector = SubscriptionAnomalyDetector()
        self._lock = asyncio.Lock()
        logger.info("SubscriptionManager initialized")

    # ------------------------------------------------------------------
    # Quota management
    # ------------------------------------------------------------------

    def set_quota(self, xapp_id: str, quota: XAppQuota) -> None:
        self._quotas[xapp_id] = quota
        self._rate_limiters[xapp_id] = TokenBucket(quota.max_rate_hz, quota.burst_allowance)
        logger.debug(
            "Quota set for xApp %s: max_subs=%d, rate=%.1f/s",
            xapp_id, quota.max_subscriptions, quota.max_rate_hz,
        )

    def get_quota(self, xapp_id: str) -> XAppQuota:
        return self._quotas.get(xapp_id, XAppQuota(xapp_id=xapp_id))

    def update_quota(self, xapp_id: str, **kwargs: Any) -> None:
        quota = self._quotas.get(xapp_id, XAppQuota(xapp_id=xapp_id))
        for k, v in kwargs.items():
            if hasattr(quota, k):
                setattr(quota, k, v)
        self._quotas[xapp_id] = quota
        self._rate_limiters[xapp_id] = TokenBucket(quota.max_rate_hz, quota.burst_allowance)

    # ------------------------------------------------------------------
    # Subscription lifecycle
    # ------------------------------------------------------------------

    async def request_subscription(
        self, request: SubscriptionRequest
    ) -> Tuple[Optional[str], str]:
        """
        Process a subscription request from an xApp.
        Returns (sub_id, reason). sub_id is None on rejection.
        """
        async with self._lock:
            pattern = self._get_pattern(request.xapp_id)
            pattern.record_request(request)

            # Step 1: structural validation
            valid, reason = request.validate()
            if not valid:
                pattern.reject_count += 1
                self._log_anomaly(request.xapp_id, "invalid_request", reason, AnomalySeverity.LOW)
                self._log_event("rejected", request.xapp_id, reason=reason)
                return None, reason

            quota = self.get_quota(request.xapp_id)

            # Step 2: quota field checks
            allowed, qreason = quota.allows(request)
            if not allowed:
                pattern.reject_count += 1
                self._log_anomaly(request.xapp_id, "quota_policy_violation", qreason, AnomalySeverity.HIGH)
                self._log_event("rejected", request.xapp_id, reason=qreason)
                return None, qreason

            # Step 3: count-based quota checks
            current_subs = self._xapp_index[request.xapp_id]
            if len(current_subs) >= quota.max_subscriptions:
                msg = f"xApp {request.xapp_id} at subscription limit ({quota.max_subscriptions})"
                pattern.reject_count += 1
                self._log_anomaly(request.xapp_id, "quota_exceeded", msg, AnomalySeverity.MEDIUM)
                return None, msg

            per_node = sum(
                1 for sid in current_subs
                if sid in self._subscriptions and self._subscriptions[sid].request.node_id == request.node_id
            )
            if per_node >= quota.max_subscriptions_per_node:
                msg = (
                    f"xApp {request.xapp_id} at per-node limit ({quota.max_subscriptions_per_node}) "
                    f"for node {request.node_id}"
                )
                pattern.reject_count += 1
                self._log_anomaly(request.xapp_id, "per_node_quota_exceeded", msg, AnomalySeverity.MEDIUM)
                return None, msg

            # Step 4: duplicate detection
            dup = self._find_duplicate(request)
            if dup is not None:
                msg = f"Duplicate subscription: existing={dup}"
                self._log_anomaly(request.xapp_id, "duplicate_subscription", msg, AnomalySeverity.LOW, sub_id=dup)
                return dup, "duplicate - returning existing sub_id"

            # Step 5: create subscription
            sub_id = f"sub-{request.xapp_id[:8]}-{uuid.uuid4().hex[:10]}"
            active = ActiveSubscription(
                sub_id=sub_id,
                request=request,
                state=SubscriptionState.ACTIVE,
            )
            self._subscriptions[sub_id] = active
            self._xapp_index[request.xapp_id].append(sub_id)
            self._node_index[request.node_id].append(sub_id)

            # Step 6: run anomaly checks on updated pattern
            findings = self._detector.check(pattern)
            for finding in findings:
                self._anomalies.append(finding)
                log_fn = logger.warning if finding.severity in (AnomalySeverity.HIGH, AnomalySeverity.CRITICAL) else logger.debug
                log_fn("Anomaly [%s] xApp=%s: %s", finding.severity.value.upper(), finding.xapp_id, finding.detail)

            self._log_event("created", request.xapp_id, sub_id=sub_id, node_id=request.node_id, service_model=request.service_model.value)
            logger.info(
                "Subscription created: %s xApp=%s node=%s sm=%s period=%dms",
                sub_id, request.xapp_id, request.node_id,
                request.service_model.value, request.report_period_ms,
            )
            return sub_id, "ok"

    async def cancel_subscription(self, sub_id: str, xapp_id: str) -> Tuple[bool, str]:
        async with self._lock:
            sub = self._subscriptions.get(sub_id)
            if sub is None:
                return False, f"subscription {sub_id} not found"
            if sub.request.xapp_id != xapp_id:
                self._log_anomaly(
                    xapp_id, "unauthorized_cancel",
                    f"xApp {xapp_id} attempted to cancel sub {sub_id} owned by {sub.request.xapp_id}",
                    AnomalySeverity.HIGH, sub_id=sub_id,
                )
                return False, "permission denied"
            sub.state = SubscriptionState.EXPIRED
            del self._subscriptions[sub_id]
            self._xapp_index[xapp_id] = [s for s in self._xapp_index[xapp_id] if s != sub_id]
            node_list = self._node_index.get(sub.request.node_id, [])
            if sub_id in node_list:
                node_list.remove(sub_id)
            pattern = self._get_pattern(xapp_id)
            pattern.cancel_count += 1
            self._log_event("cancelled", xapp_id, sub_id=sub_id)
            logger.info("Subscription cancelled: %s by xApp %s", sub_id, xapp_id)
            return True, "cancelled"

    async def suspend_subscription(self, sub_id: str, reason: str) -> bool:
        async with self._lock:
            sub = self._subscriptions.get(sub_id)
            if sub is None:
                return False
            sub.suspend(reason)
            return True

    async def resume_subscription(self, sub_id: str) -> bool:
        async with self._lock:
            sub = self._subscriptions.get(sub_id)
            if sub is None:
                return False
            sub.resume()
            return True

    # ------------------------------------------------------------------
    # Report delivery control
    # ------------------------------------------------------------------

    def record_report(self, sub_id: str) -> bool:
        """
        Called when a report is delivered for a subscription.
        Returns False if rate-limited or subscription suspended, True if accepted.
        """
        sub = self._subscriptions.get(sub_id)
        if sub is None:
            return False
        if sub.state != SubscriptionState.ACTIVE:
            sub.missed_reports += 1
            return False
        xapp_id = sub.request.xapp_id
        limiter = self._rate_limiters.get(xapp_id)
        if limiter is not None and not limiter.consume():
            sub.missed_reports += 1
            sub.rate_limit_hits += 1
            return False
        sub.record_report()
        return True

    def check_rate_limit(self, xapp_id: str) -> bool:
        """Check whether the xApp's report rate limiter would allow a message now."""
        limiter = self._rate_limiters.get(xapp_id)
        if limiter is None:
            return True
        return limiter.available() >= 1.0

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_subscriptions_for_xapp(self, xapp_id: str) -> List[ActiveSubscription]:
        return [
            self._subscriptions[sid]
            for sid in self._xapp_index.get(xapp_id, [])
            if sid in self._subscriptions
        ]

    def get_subscriptions_for_node(self, node_id: str) -> List[ActiveSubscription]:
        return [
            self._subscriptions[sid]
            for sid in self._node_index.get(node_id, [])
            if sid in self._subscriptions
        ]

    def get_subscription(self, sub_id: str) -> Optional[ActiveSubscription]:
        return self._subscriptions.get(sub_id)

    def count_active_for_xapp(self, xapp_id: str) -> int:
        return sum(
            1 for sid in self._xapp_index.get(xapp_id, [])
            if sid in self._subscriptions and self._subscriptions[sid].state == SubscriptionState.ACTIVE
        )

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------

    async def expire_stale_subscriptions(self) -> int:
        expired_ids = []
        async with self._lock:
            for sub_id, sub in list(self._subscriptions.items()):
                if sub.is_expired():
                    sub.state = SubscriptionState.EXPIRED
                    expired_ids.append((sub_id, sub.request.xapp_id, sub.request.node_id))
            for sub_id, xapp_id, node_id in expired_ids:
                del self._subscriptions[sub_id]
                self._xapp_index[xapp_id] = [s for s in self._xapp_index[xapp_id] if s != sub_id]
                node_list = self._node_index.get(node_id, [])
                if sub_id in node_list:
                    node_list.remove(sub_id)
                self._log_event("expired", xapp_id, sub_id=sub_id)
        if expired_ids:
            logger.info("Expired %d stale subscriptions", len(expired_ids))
        return len(expired_ids)

    async def cancel_all_for_xapp(self, xapp_id: str) -> int:
        """Cancel all subscriptions for an xApp (e.g. on xApp shutdown)."""
        sub_ids = list(self._xapp_index.get(xapp_id, []))
        cancelled = 0
        for sub_id in sub_ids:
            ok, _ = await self.cancel_subscription(sub_id, xapp_id)
            if ok:
                cancelled += 1
        return cancelled

    # ------------------------------------------------------------------
    # Anomaly detection helpers
    # ------------------------------------------------------------------

    def _find_duplicate(self, request: SubscriptionRequest) -> Optional[str]:
        for sub_id in self._xapp_index.get(request.xapp_id, []):
            sub = self._subscriptions.get(sub_id)
            if sub is None:
                continue
            r = sub.request
            if (r.node_id == request.node_id
                    and r.service_model == request.service_model
                    and r.action_type == request.action_type
                    and sub.state == SubscriptionState.ACTIVE):
                return sub_id
        return None

    def _get_pattern(self, xapp_id: str) -> SubscriptionPattern:
        if xapp_id not in self._patterns:
            self._patterns[xapp_id] = SubscriptionPattern(xapp_id=xapp_id)
        return self._patterns[xapp_id]

    def _log_anomaly(
        self,
        xapp_id: str,
        anomaly_type: str,
        detail: str,
        severity: AnomalySeverity,
        sub_id: Optional[str] = None,
        node_id: Optional[str] = None,
    ) -> None:
        record = AnomalyRecord(
            xapp_id=xapp_id,
            anomaly_type=anomaly_type,
            detail=detail,
            severity=severity,
            sub_id=sub_id,
            node_id=node_id,
        )
        self._anomalies.append(record)
        log_fn = logger.warning if severity in (AnomalySeverity.HIGH, AnomalySeverity.CRITICAL) else logger.debug
        log_fn("Sub anomaly [%s] xApp=%s: %s", severity.value.upper(), xapp_id, detail)

    def _log_event(self, event: str, xapp_id: str, **kwargs: Any) -> None:
        self._event_log.append({
            "ts": time.time(),
            "event": event,
            "xapp_id": xapp_id,
            **kwargs,
        })

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def get_anomalies(
        self,
        xapp_id: Optional[str] = None,
        last_n: Optional[int] = None,
        min_severity: Optional[AnomalySeverity] = None,
    ) -> List[Dict]:
        severity_order = [AnomalySeverity.LOW, AnomalySeverity.MEDIUM, AnomalySeverity.HIGH, AnomalySeverity.CRITICAL]
        records = list(self._anomalies)
        if xapp_id:
            records = [r for r in records if r.xapp_id == xapp_id]
        if min_severity:
            min_idx = severity_order.index(min_severity)
            records = [r for r in records if severity_order.index(r.severity) >= min_idx]
        if last_n:
            records = records[-last_n:]
        return [r.to_dict() for r in records]

    def get_event_log(self, last_n: int = 50) -> List[Dict]:
        return list(self._event_log)[-last_n:]

    def get_xapp_pattern(self, xapp_id: str) -> Optional[Dict]:
        pattern = self._patterns.get(xapp_id)
        if pattern is None:
            return None
        return {
            "xapp_id": xapp_id,
            "request_rate_10s": round(pattern.request_rate_last_n_sec(10.0), 3),
            "unique_nodes": pattern.unique_node_count(),
            "cancel_count": pattern.cancel_count,
            "reject_count": pattern.reject_count,
            "dominant_service_model": pattern.dominant_service_model(),
            "service_model_counts": dict(pattern.service_model_counts),
        }

    def get_summary(self) -> Dict:
        total = len(self._subscriptions)
        by_xapp = {k: len(v) for k, v in self._xapp_index.items() if v}
        by_node = {k: len(v) for k, v in self._node_index.items() if v}
        by_sm: Dict[str, int] = defaultdict(int)
        by_state: Dict[str, int] = defaultdict(int)
        for sub in self._subscriptions.values():
            by_sm[sub.request.service_model.value] += 1
            by_state[sub.state.value] += 1
        return {
            "total_active": total,
            "by_xapp": by_xapp,
            "by_node": dict(by_node),
            "by_service_model": dict(by_sm),
            "by_state": dict(by_state),
            "total_anomalies": len(self._anomalies),
            "high_severity_anomalies": sum(
                1 for a in self._anomalies
                if a.severity in (AnomalySeverity.HIGH, AnomalySeverity.CRITICAL)
            ),
        }

    def get_all_subscriptions(self) -> List[Dict]:
        return [sub.to_dict() for sub in self._subscriptions.values()]
