"""
xApp SDK — Type definitions
============================
Dataclasses for the core data structures exchanged between xApps and the
Near-RT RIC via the SDK.  All fields use plain Python types so they can be
serialised to / deserialised from JSON without extra libraries.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Indication
# ---------------------------------------------------------------------------


@dataclass
class Indication:
    """
    An E2 indication received from a node via a subscription.

    The *payload* field carries the service-model-specific data as a raw
    dict (KPM, RC, CCC or NI measurement block).
    """

    indication_id: str
    """Unique identifier assigned by the RIC platform."""

    node_id: str
    """E2 node that produced this indication (e.g. 'gnb_001')."""

    cell_id: str
    """Cell within the node (e.g. 'gnb_001_cell_001')."""

    service_model: str
    """Service model tag: 'KPM', 'RC', 'CCC', or 'NI'."""

    timestamp: float = field(default_factory=time.time)
    """UNIX epoch seconds when the indication was generated at the node."""

    received_at: float = field(default_factory=time.time)
    """UNIX epoch seconds when the SDK received/polled this indication."""

    subscription_id: str = ""
    """Subscription that triggered this indication."""

    payload: Dict[str, Any] = field(default_factory=dict)
    """Raw measurement data from the service model."""

    sequence_number: int = 0
    """Monotonically increasing counter per subscription."""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Indication":
        return cls(
            indication_id=data.get("indication_id", ""),
            node_id=data.get("node_id", ""),
            cell_id=data.get("cell_id", ""),
            service_model=data.get("service_model", "KPM"),
            timestamp=data.get("timestamp", time.time()),
            received_at=data.get("received_at", time.time()),
            subscription_id=data.get("subscription_id", ""),
            payload=data.get("payload", {}),
            sequence_number=data.get("sequence_number", 0),
        )


# ---------------------------------------------------------------------------
# ControlResult
# ---------------------------------------------------------------------------


@dataclass
class ControlResult:
    """
    Result returned by the RIC platform after an E2 control message is sent.
    """

    node_id: str
    """Target E2 node."""

    action_type: str
    """Control action that was requested (e.g. 'SET_HO_THRESHOLD')."""

    success: bool
    """True if the control was accepted and applied."""

    status_code: int = 200
    """HTTP status code from the RIC platform or E2 node."""

    message: str = ""
    """Human-readable outcome or error description."""

    applied_params: Dict[str, Any] = field(default_factory=dict)
    """Parameters as actually applied by the node (may differ from requested)."""

    timestamp: float = field(default_factory=time.time)
    """When the control result was received."""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ControlResult":
        return cls(
            node_id=data.get("node_id", ""),
            action_type=data.get("action_type", ""),
            success=data.get("success", False),
            status_code=data.get("status_code", 200),
            message=data.get("message", ""),
            applied_params=data.get("applied_params", {}),
            timestamp=data.get("timestamp", time.time()),
        )


# ---------------------------------------------------------------------------
# SDLEntry
# ---------------------------------------------------------------------------


@dataclass
class SDLEntry:
    """
    A single key-value record stored in the Shared Data Layer (SDL).

    The SDL is a distributed key-value store shared between the RIC platform
    and all registered xApps.  Values are stored as arbitrary Python objects
    (must be JSON-serialisable for persistence).
    """

    namespace: str
    """Logical namespace / bucket (e.g. 'ho-xapp', 'detection-xapp')."""

    key: str
    """Key within the namespace."""

    value: Any
    """Stored value.  Must be JSON-serialisable."""

    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    ttl_seconds: Optional[float] = None
    """Optional time-to-live.  None means the entry never expires."""

    def is_expired(self) -> bool:
        """Return True if this entry has passed its TTL."""
        if self.ttl_seconds is None:
            return False
        return time.time() > self.updated_at + self.ttl_seconds

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# SubscriptionInfo
# ---------------------------------------------------------------------------


@dataclass
class SubscriptionInfo:
    """
    Metadata about an active E2 subscription managed by the SDK.
    """

    subscription_id: str
    """Unique ID returned by the RIC platform at subscription time."""

    node_id: str
    """Target E2 node."""

    service_model: str
    """Service model being subscribed to: 'KPM', 'RC', 'CCC', or 'NI'."""

    period_ms: int
    """Reporting period in milliseconds."""

    created_at: float = field(default_factory=time.time)
    """When the subscription was created."""

    active: bool = True
    """Whether the subscription is currently active."""

    indication_count: int = 0
    """Total number of indications received on this subscription."""

    last_indication_at: Optional[float] = None
    """Timestamp of the most recent indication."""

    def record_indication(self) -> None:
        """Update counters when an indication arrives."""
        self.indication_count += 1
        self.last_indication_at = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SubscriptionInfo":
        return cls(
            subscription_id=data.get("subscription_id", ""),
            node_id=data.get("node_id", ""),
            service_model=data.get("service_model", "KPM"),
            period_ms=data.get("period_ms", 1000),
            created_at=data.get("created_at", time.time()),
            active=data.get("active", True),
            indication_count=data.get("indication_count", 0),
            last_indication_at=data.get("last_indication_at"),
        )


# ---------------------------------------------------------------------------
# Convenience: list of all exported symbols
# ---------------------------------------------------------------------------

__all__ = [
    "Indication",
    "ControlResult",
    "SDLEntry",
    "SubscriptionInfo",
]
