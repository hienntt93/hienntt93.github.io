"""
Pydantic models for Near-RT RIC platform API.
All request/response bodies for E2 nodes, xApps, SDL, subscriptions, telemetry.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class XAppRole(str, Enum):
    detection = "detection"
    optimization = "optimization"
    monitoring = "monitoring"
    control = "control"
    generic = "generic"


class ServiceModel(str, Enum):
    kpm = "KPM"
    rc = "RC"
    ccc = "CCC"
    ni = "NI"
    e2sm_kpm = "E2SM-KPM"
    e2sm_rc = "E2SM-RC"


class E2NodeStatus(str, Enum):
    connected = "connected"
    disconnected = "disconnected"
    degraded = "degraded"


class XAppStatus(str, Enum):
    active = "active"
    idle = "idle"
    degraded = "degraded"
    deregistered = "deregistered"


class ControlActionType(str, Enum):
    handover = "HANDOVER"
    slice_throttle = "SLICE_THROTTLE"
    bearer_modify = "BEARER_MODIFY"
    cell_block = "CELL_BLOCK"
    resource_alloc = "RESOURCE_ALLOC"
    policy_update = "POLICY_UPDATE"
    custom = "CUSTOM"


# ---------------------------------------------------------------------------
# E2 Node models
# ---------------------------------------------------------------------------

class E2NodeRegistration(BaseModel):
    node_id: str = Field(..., description="Unique E2 node identifier (e.g. gNB-001)")
    cell_ids: List[str] = Field(default_factory=list, description="List of cell IDs served by this node")
    plmn_id: Optional[str] = Field(None, description="PLMN identity (MCC-MNC)")
    supported_service_models: List[ServiceModel] = Field(
        default_factory=lambda: [ServiceModel.kpm],
        description="Service models supported by this E2 node",
    )
    ip_address: Optional[str] = Field(None, description="Management IP of the E2 node")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Arbitrary node metadata")


class E2NodeInfo(BaseModel):
    node_id: str
    cell_ids: List[str]
    plmn_id: Optional[str]
    supported_service_models: List[ServiceModel]
    ip_address: Optional[str]
    status: E2NodeStatus = E2NodeStatus.connected
    registered_at: datetime
    last_seen: datetime
    indication_count: int = 0
    metadata: Optional[Dict[str, Any]] = None


class E2IndicationRequest(BaseModel):
    service_model: ServiceModel = Field(..., description="Service model producing this indication")
    sequence_number: Optional[int] = Field(None, description="Sequence number for deduplication")
    cell_id: Optional[str] = Field(None, description="Source cell ID")
    ric_indication_type: Optional[str] = Field(None, description="REPORT or INSERT")
    payload: Dict[str, Any] = Field(..., description="KPM/RC/CCC measurement payload")
    timestamp: Optional[datetime] = Field(None, description="Measurement timestamp; defaults to server receive time")


class E2Indication(BaseModel):
    indication_id: str
    node_id: str
    service_model: ServiceModel
    sequence_number: Optional[int]
    cell_id: Optional[str]
    ric_indication_type: Optional[str]
    payload: Dict[str, Any]
    received_at: datetime


# ---------------------------------------------------------------------------
# xApp models
# ---------------------------------------------------------------------------

class XAppRegistration(BaseModel):
    xapp_id: str = Field(..., description="Unique xApp identifier")
    name: str = Field(..., description="Human-readable xApp name")
    role: XAppRole = Field(XAppRole.generic, description="Functional role of the xApp")
    version: str = Field("1.0.0", description="xApp version string")
    capabilities: List[str] = Field(
        default_factory=list,
        description="Declared capabilities (e.g. ['KPM', 'anomaly_detection'])",
    )
    callback_url: Optional[str] = Field(
        None, description="Optional webhook URL for push-mode notifications"
    )
    metadata: Optional[Dict[str, Any]] = Field(None, description="Arbitrary xApp metadata")


class XAppInfo(BaseModel):
    xapp_id: str
    name: str
    role: XAppRole
    version: str
    capabilities: List[str]
    callback_url: Optional[str]
    status: XAppStatus = XAppStatus.active
    api_token: str
    registered_at: datetime
    last_active: datetime
    subscription_count: int = 0
    indication_queue_depth: int = 0
    metadata: Optional[Dict[str, Any]] = None


class XAppRegistrationResponse(BaseModel):
    xapp_id: str
    api_token: str
    message: str = "xApp registered successfully"


# ---------------------------------------------------------------------------
# Subscription models
# ---------------------------------------------------------------------------

class SubscriptionRequest(BaseModel):
    xapp_id: str = Field(..., description="xApp requesting the subscription")
    node_id: str = Field(..., description="E2 node to subscribe to")
    service_model: ServiceModel = Field(..., description="Service model to subscribe")
    period_ms: int = Field(
        1000,
        ge=100,
        le=60000,
        description="Reporting period in milliseconds (100–60000)",
    )
    event_triggers: Optional[List[str]] = Field(
        None, description="Optional list of event trigger conditions"
    )
    action_definitions: Optional[List[Dict[str, Any]]] = Field(
        None, description="Optional list of action definitions"
    )


class SubscriptionInfo(BaseModel):
    sub_id: str
    xapp_id: str
    node_id: str
    service_model: ServiceModel
    period_ms: int
    event_triggers: Optional[List[str]]
    action_definitions: Optional[List[Dict[str, Any]]]
    created_at: datetime
    active: bool = True


# ---------------------------------------------------------------------------
# E2 Control models
# ---------------------------------------------------------------------------

class E2ControlRequest(BaseModel):
    xapp_id: str = Field(..., description="xApp issuing the control")
    node_id: str = Field(..., description="Target E2 node")
    action_type: ControlActionType = Field(..., description="Type of RAN control action")
    cell_id: Optional[str] = Field(None, description="Target cell ID, if applicable")
    ue_id: Optional[str] = Field(None, description="Target UE ID, if applicable")
    params: Dict[str, Any] = Field(default_factory=dict, description="Action-specific parameters")
    priority: int = Field(5, ge=1, le=10, description="Control priority (1=low, 10=critical)")


class E2ControlResponse(BaseModel):
    control_id: str
    xapp_id: str
    node_id: str
    action_type: ControlActionType
    status: str = "accepted"
    message: Optional[str] = None
    issued_at: datetime


# ---------------------------------------------------------------------------
# SDL models
# ---------------------------------------------------------------------------

class SDLWriteRequest(BaseModel):
    value: Any = Field(..., description="Value to store (any JSON-serialisable type)")
    xapp_id: str = Field(..., description="xApp writing this value")
    ttl_seconds: Optional[int] = Field(
        None, ge=1, description="Optional time-to-live in seconds"
    )


class SDLEntry(BaseModel):
    namespace: str
    key: str
    value: Any
    xapp_id: str
    written_at: datetime
    expires_at: Optional[datetime] = None


class SDLNamespaceListing(BaseModel):
    namespace: str
    keys: List[str]
    entry_count: int


# ---------------------------------------------------------------------------
# Metrics models
# ---------------------------------------------------------------------------

class MetricReport(BaseModel):
    xapp_id: str = Field(..., description="xApp reporting the metric")
    name: str = Field(..., description="Metric name (e.g. 'anomaly_score')")
    value: float = Field(..., description="Metric value")
    labels: Optional[Dict[str, str]] = Field(
        None, description="Optional key-value labels for this metric"
    )
    timestamp: Optional[datetime] = Field(
        None, description="Metric timestamp; defaults to server receive time"
    )


class MetricEntry(BaseModel):
    xapp_id: str
    name: str
    value: float
    labels: Optional[Dict[str, str]]
    reported_at: datetime


# ---------------------------------------------------------------------------
# Telemetry models (for detection engine)
# ---------------------------------------------------------------------------

class EventType(str, Enum):
    xapp_register = "XAPP_REGISTER"
    xapp_deregister = "XAPP_DEREGISTER"
    subscribe = "SUBSCRIBE"
    unsubscribe = "UNSUBSCRIBE"
    indication_pull = "INDICATION_PULL"
    e2_control = "E2_CONTROL"
    sdl_read = "SDL_READ"
    sdl_write = "SDL_WRITE"
    metric_report = "METRIC_REPORT"


class TelemetryEvent(BaseModel):
    event_id: str
    xapp_id: str
    event_type: EventType
    timestamp: datetime
    payload: Dict[str, Any] = Field(default_factory=dict)
    source_ip: Optional[str] = None


class TelemetryResponse(BaseModel):
    xapp_id: str
    event_count: int
    events: List[TelemetryEvent]
    window_start: Optional[datetime] = None
    window_end: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Health models
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    status: str = "ok"
    timestamp: datetime
    uptime_seconds: float
    xapp_count: int
    e2_node_count: int
    subscription_count: int
    total_indications_buffered: int
    sdl_namespace_count: int
    version: str = "1.0.0"
