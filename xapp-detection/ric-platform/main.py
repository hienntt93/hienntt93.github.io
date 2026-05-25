"""
Near-RT RIC Platform — FastAPI microservice for O-RAN security research.

Responsibilities
----------------
- E2 nodes (gNBs) register and push KPM / RC / CCC indications.
- xApps register, subscribe to E2 reports, read/write SDL, send E2 control.
- Detection engine polls telemetry via GET /telemetry/{xapp_id}.
- All communication is HTTP/REST (no asyncio internal coupling).

In-memory stores only — no external database required.
Thread-safety provided by asyncio.Lock instances.
"""

from __future__ import annotations

import asyncio
import secrets
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse

from models import (
    # E2 nodes
    E2NodeRegistration,
    E2NodeInfo,
    E2NodeStatus,
    E2IndicationRequest,
    E2Indication,
    # xApps
    XAppRegistration,
    XAppInfo,
    XAppRegistrationResponse,
    XAppStatus,
    # Subscriptions
    SubscriptionRequest,
    SubscriptionInfo,
    # Control
    E2ControlRequest,
    E2ControlResponse,
    ControlActionType,
    # SDL
    SDLWriteRequest,
    SDLEntry,
    SDLNamespaceListing,
    # Metrics
    MetricReport,
    MetricEntry,
    # Telemetry
    EventType,
    TelemetryEvent,
    TelemetryResponse,
    # Health
    HealthResponse,
)

# ---------------------------------------------------------------------------
# Application bootstrap
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Near-RT RIC Platform",
    description=(
        "O-RAN Near-RT RIC microservice for security research. "
        "Provides E2 node management, xApp lifecycle, E2 subscriptions, "
        "SDL storage, E2 control, and telemetry collection."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

_START_TIME: float = time.monotonic()

# ---------------------------------------------------------------------------
# In-memory stores
# ---------------------------------------------------------------------------

# E2 nodes: node_id -> E2NodeInfo
_e2_nodes: Dict[str, E2NodeInfo] = {}
_e2_nodes_lock: asyncio.Lock = asyncio.Lock()

# xApps: xapp_id -> XAppInfo
_xapps: Dict[str, XAppInfo] = {}
_xapps_lock: asyncio.Lock = asyncio.Lock()

# Subscriptions: sub_id -> SubscriptionInfo
_subscriptions: Dict[str, SubscriptionInfo] = {}
_subscriptions_lock: asyncio.Lock = asyncio.Lock()

# Indication buffers: xapp_id -> deque[E2Indication]  (max 500 per xApp)
_INDICATION_BUFFER_MAX = 500
_indication_buffers: Dict[str, Deque[E2Indication]] = {}
_indication_lock: asyncio.Lock = asyncio.Lock()

# SDL store: namespace -> key -> SDLEntry
_sdl_store: Dict[str, Dict[str, SDLEntry]] = {}
_sdl_lock: asyncio.Lock = asyncio.Lock()

# Metrics log: xapp_id -> list[MetricEntry]
_metrics: Dict[str, List[MetricEntry]] = {}
_metrics_lock: asyncio.Lock = asyncio.Lock()

# Telemetry ring-buffer: xapp_id -> deque[TelemetryEvent]  (max 2000 per xApp)
_TELEMETRY_BUFFER_MAX = 2000
_telemetry: Dict[str, Deque[TelemetryEvent]] = {}
_telemetry_lock: asyncio.Lock = asyncio.Lock()

# E2 control log: list[E2ControlResponse]
_control_log: List[E2ControlResponse] = []
_control_lock: asyncio.Lock = asyncio.Lock()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


async def _log_telemetry(
    xapp_id: str,
    event_type: EventType,
    payload: Dict[str, Any],
    source_ip: Optional[str] = None,
) -> None:
    """Append a telemetry event to the per-xApp ring buffer."""
    event = TelemetryEvent(
        event_id=_new_id("evt-"),
        xapp_id=xapp_id,
        event_type=event_type,
        timestamp=_utcnow(),
        payload=payload,
        source_ip=source_ip,
    )
    async with _telemetry_lock:
        if xapp_id not in _telemetry:
            _telemetry[xapp_id] = deque(maxlen=_TELEMETRY_BUFFER_MAX)
        _telemetry[xapp_id].append(event)


def _get_client_ip(request: Request) -> Optional[str]:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return None


async def _require_xapp(xapp_id: str) -> XAppInfo:
    """Return xApp info or raise 404."""
    async with _xapps_lock:
        xapp = _xapps.get(xapp_id)
    if xapp is None or xapp.status == XAppStatus.deregistered:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"xApp '{xapp_id}' not found or deregistered",
        )
    return xapp


async def _require_e2_node(node_id: str) -> E2NodeInfo:
    """Return E2 node info or raise 404."""
    async with _e2_nodes_lock:
        node = _e2_nodes.get(node_id)
    if node is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"E2 node '{node_id}' not found",
        )
    return node


async def _touch_xapp(xapp_id: str) -> None:
    """Update last_active timestamp for an xApp."""
    async with _xapps_lock:
        xapp = _xapps.get(xapp_id)
        if xapp:
            _xapps[xapp_id] = xapp.model_copy(update={"last_active": _utcnow()})


# ---------------------------------------------------------------------------
# Lifecycle events
# ---------------------------------------------------------------------------

@app.on_event("startup")
async def _on_startup() -> None:
    global _START_TIME
    _START_TIME = time.monotonic()


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get(
    "/health",
    response_model=HealthResponse,
    summary="Platform health check",
    tags=["Platform"],
)
async def health_check() -> HealthResponse:
    async with _indication_lock:
        total_buffered = sum(len(q) for q in _indication_buffers.values())
    async with _subscriptions_lock:
        sub_count = len(_subscriptions)
    async with _sdl_lock:
        ns_count = len(_sdl_store)
    async with _e2_nodes_lock:
        node_count = len(_e2_nodes)
    async with _xapps_lock:
        xapp_count = sum(
            1 for x in _xapps.values() if x.status != XAppStatus.deregistered
        )
    return HealthResponse(
        status="ok",
        timestamp=_utcnow(),
        uptime_seconds=round(time.monotonic() - _START_TIME, 2),
        xapp_count=xapp_count,
        e2_node_count=node_count,
        subscription_count=sub_count,
        total_indications_buffered=total_buffered,
        sdl_namespace_count=ns_count,
    )


# ---------------------------------------------------------------------------
# E2 Node endpoints
# ---------------------------------------------------------------------------

@app.post(
    "/e2/nodes/{node_id}/register",
    response_model=E2NodeInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Register or refresh an E2 node",
    tags=["E2 Nodes"],
)
async def e2_node_register(node_id: str, body: E2NodeRegistration) -> E2NodeInfo:
    now = _utcnow()
    async with _e2_nodes_lock:
        existing = _e2_nodes.get(node_id)
        if existing:
            # Refresh registration
            updated = existing.model_copy(
                update={
                    "cell_ids": body.cell_ids or existing.cell_ids,
                    "plmn_id": body.plmn_id or existing.plmn_id,
                    "supported_service_models": body.supported_service_models,
                    "ip_address": body.ip_address or existing.ip_address,
                    "status": E2NodeStatus.connected,
                    "last_seen": now,
                    "metadata": body.metadata or existing.metadata,
                }
            )
            _e2_nodes[node_id] = updated
            return updated
        node = E2NodeInfo(
            node_id=node_id,
            cell_ids=body.cell_ids,
            plmn_id=body.plmn_id,
            supported_service_models=body.supported_service_models,
            ip_address=body.ip_address,
            status=E2NodeStatus.connected,
            registered_at=now,
            last_seen=now,
            indication_count=0,
            metadata=body.metadata,
        )
        _e2_nodes[node_id] = node
    return node


@app.get(
    "/e2/nodes",
    response_model=List[E2NodeInfo],
    summary="List all E2 nodes",
    tags=["E2 Nodes"],
)
async def list_e2_nodes() -> List[E2NodeInfo]:
    async with _e2_nodes_lock:
        return list(_e2_nodes.values())


@app.post(
    "/e2/nodes/{node_id}/indication",
    response_model=Dict[str, Any],
    summary="E2 node pushes a KPM/RC/CCC indication",
    tags=["E2 Nodes"],
)
async def e2_node_indication(
    node_id: str, body: E2IndicationRequest, request: Request
) -> Dict[str, Any]:
    now = _utcnow()

    # Ensure the node is registered
    async with _e2_nodes_lock:
        node = _e2_nodes.get(node_id)
        if node is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"E2 node '{node_id}' not registered",
            )
        _e2_nodes[node_id] = node.model_copy(
            update={"last_seen": now, "indication_count": node.indication_count + 1}
        )

    indication = E2Indication(
        indication_id=_new_id("ind-"),
        node_id=node_id,
        service_model=body.service_model,
        sequence_number=body.sequence_number,
        cell_id=body.cell_id,
        ric_indication_type=body.ric_indication_type,
        payload=body.payload,
        received_at=body.timestamp or now,
    )

    # Fan-out: find all active subscriptions for this node + service model
    async with _subscriptions_lock:
        matching_xapps = [
            sub.xapp_id
            for sub in _subscriptions.values()
            if sub.active
            and sub.node_id == node_id
            and sub.service_model == body.service_model
        ]

    fanned_out = 0
    async with _indication_lock:
        for xapp_id in matching_xapps:
            if xapp_id not in _indication_buffers:
                _indication_buffers[xapp_id] = deque(maxlen=_INDICATION_BUFFER_MAX)
            _indication_buffers[xapp_id].append(indication)
            fanned_out += 1

    return {
        "indication_id": indication.indication_id,
        "fanned_out_to": fanned_out,
        "xapps_notified": matching_xapps,
        "received_at": now.isoformat(),
    }


# ---------------------------------------------------------------------------
# xApp lifecycle endpoints
# ---------------------------------------------------------------------------

@app.post(
    "/xapps/register",
    response_model=XAppRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new xApp",
    tags=["xApps"],
)
async def xapp_register(body: XAppRegistration, request: Request) -> XAppRegistrationResponse:
    now = _utcnow()
    api_token = secrets.token_hex(32)

    async with _xapps_lock:
        existing = _xapps.get(body.xapp_id)
        if existing and existing.status != XAppStatus.deregistered:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"xApp '{body.xapp_id}' is already registered",
            )
        xapp = XAppInfo(
            xapp_id=body.xapp_id,
            name=body.name,
            role=body.role,
            version=body.version,
            capabilities=body.capabilities,
            callback_url=body.callback_url,
            status=XAppStatus.active,
            api_token=api_token,
            registered_at=now,
            last_active=now,
            subscription_count=0,
            indication_queue_depth=0,
            metadata=body.metadata,
        )
        _xapps[body.xapp_id] = xapp

    # Initialise telemetry + indication buffers
    async with _telemetry_lock:
        if body.xapp_id not in _telemetry:
            _telemetry[body.xapp_id] = deque(maxlen=_TELEMETRY_BUFFER_MAX)
    async with _indication_lock:
        if body.xapp_id not in _indication_buffers:
            _indication_buffers[body.xapp_id] = deque(maxlen=_INDICATION_BUFFER_MAX)

    await _log_telemetry(
        body.xapp_id,
        EventType.xapp_register,
        {"name": body.name, "role": body.role, "version": body.version},
        source_ip=_get_client_ip(request),
    )

    return XAppRegistrationResponse(
        xapp_id=body.xapp_id,
        api_token=api_token,
    )


@app.delete(
    "/xapps/{xapp_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Deregister an xApp",
    tags=["xApps"],
)
async def xapp_deregister(xapp_id: str, request: Request) -> None:
    await _require_xapp(xapp_id)

    # Cancel all active subscriptions
    async with _subscriptions_lock:
        for sub in _subscriptions.values():
            if sub.xapp_id == xapp_id and sub.active:
                _subscriptions[sub.sub_id] = sub.model_copy(update={"active": False})

    async with _xapps_lock:
        xapp = _xapps[xapp_id]
        _xapps[xapp_id] = xapp.model_copy(update={"status": XAppStatus.deregistered})

    await _log_telemetry(
        xapp_id,
        EventType.xapp_deregister,
        {},
        source_ip=_get_client_ip(request),
    )


@app.get(
    "/xapps",
    response_model=List[XAppInfo],
    summary="List all registered xApps",
    tags=["xApps"],
)
async def list_xapps() -> List[XAppInfo]:
    async with _xapps_lock:
        xapps = list(_xapps.values())
    # Enrich queue depth
    result = []
    async with _indication_lock:
        for x in xapps:
            depth = len(_indication_buffers.get(x.xapp_id, []))
            result.append(x.model_copy(update={"indication_queue_depth": depth}))
    return result


@app.get(
    "/xapps/{xapp_id}",
    response_model=XAppInfo,
    summary="Get xApp details",
    tags=["xApps"],
)
async def get_xapp(xapp_id: str) -> XAppInfo:
    xapp = await _require_xapp(xapp_id)
    async with _indication_lock:
        depth = len(_indication_buffers.get(xapp_id, []))
    async with _subscriptions_lock:
        sub_count = sum(
            1
            for s in _subscriptions.values()
            if s.xapp_id == xapp_id and s.active
        )
    return xapp.model_copy(
        update={"indication_queue_depth": depth, "subscription_count": sub_count}
    )


# ---------------------------------------------------------------------------
# E2 Subscription endpoints
# ---------------------------------------------------------------------------

@app.post(
    "/e2/subscriptions",
    response_model=SubscriptionInfo,
    status_code=status.HTTP_201_CREATED,
    summary="Create an E2 subscription",
    tags=["Subscriptions"],
)
async def create_subscription(body: SubscriptionRequest, request: Request) -> SubscriptionInfo:
    # Validate xApp and node exist
    await _require_xapp(body.xapp_id)
    await _require_e2_node(body.node_id)

    now = _utcnow()
    sub_id = _new_id("sub-")

    # Check for duplicate subscription
    async with _subscriptions_lock:
        for sub in _subscriptions.values():
            if (
                sub.active
                and sub.xapp_id == body.xapp_id
                and sub.node_id == body.node_id
                and sub.service_model == body.service_model
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"xApp '{body.xapp_id}' already has an active subscription "
                        f"to node '{body.node_id}' for service model '{body.service_model}'"
                    ),
                )

        subscription = SubscriptionInfo(
            sub_id=sub_id,
            xapp_id=body.xapp_id,
            node_id=body.node_id,
            service_model=body.service_model,
            period_ms=body.period_ms,
            event_triggers=body.event_triggers,
            action_definitions=body.action_definitions,
            created_at=now,
            active=True,
        )
        _subscriptions[sub_id] = subscription

    await _touch_xapp(body.xapp_id)
    await _log_telemetry(
        body.xapp_id,
        EventType.subscribe,
        {
            "sub_id": sub_id,
            "node_id": body.node_id,
            "service_model": body.service_model,
            "period_ms": body.period_ms,
        },
        source_ip=_get_client_ip(request),
    )

    return subscription


@app.delete(
    "/e2/subscriptions/{sub_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Cancel an E2 subscription",
    tags=["Subscriptions"],
)
async def cancel_subscription(sub_id: str, request: Request) -> None:
    async with _subscriptions_lock:
        sub = _subscriptions.get(sub_id)
        if sub is None or not sub.active:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Subscription '{sub_id}' not found or already cancelled",
            )
        _subscriptions[sub_id] = sub.model_copy(update={"active": False})

    await _touch_xapp(sub.xapp_id)
    await _log_telemetry(
        sub.xapp_id,
        EventType.unsubscribe,
        {"sub_id": sub_id, "node_id": sub.node_id, "service_model": sub.service_model},
        source_ip=_get_client_ip(request),
    )


@app.get(
    "/e2/subscriptions/{xapp_id}",
    response_model=List[SubscriptionInfo],
    summary="List subscriptions for an xApp",
    tags=["Subscriptions"],
)
async def list_subscriptions(xapp_id: str) -> List[SubscriptionInfo]:
    await _require_xapp(xapp_id)
    async with _subscriptions_lock:
        return [s for s in _subscriptions.values() if s.xapp_id == xapp_id]


# ---------------------------------------------------------------------------
# E2 Indication pull endpoint
# ---------------------------------------------------------------------------

@app.get(
    "/e2/indications/{xapp_id}",
    response_model=List[E2Indication],
    summary="Poll pending E2 indications for an xApp (drains the buffer)",
    tags=["Subscriptions"],
)
async def get_indications(
    xapp_id: str,
    request: Request,
    limit: int = 100,
    drain: bool = True,
) -> List[E2Indication]:
    """
    Returns up to `limit` buffered indications.
    If `drain=True` (default), consumed items are removed from the buffer.
    If `drain=False`, items remain for re-reading.
    """
    await _require_xapp(xapp_id)
    await _touch_xapp(xapp_id)

    results: List[E2Indication] = []
    async with _indication_lock:
        buf = _indication_buffers.get(xapp_id, deque())
        if drain:
            count = min(limit, len(buf))
            for _ in range(count):
                results.append(buf.popleft())
        else:
            results = list(buf)[:limit]

    await _log_telemetry(
        xapp_id,
        EventType.indication_pull,
        {"count": len(results), "drain": drain},
        source_ip=_get_client_ip(request),
    )

    return results


# ---------------------------------------------------------------------------
# E2 Control endpoint
# ---------------------------------------------------------------------------

@app.post(
    "/e2/control",
    response_model=E2ControlResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="xApp sends an E2 control message",
    tags=["E2 Control"],
)
async def e2_control(body: E2ControlRequest, request: Request) -> E2ControlResponse:
    await _require_xapp(body.xapp_id)
    await _require_e2_node(body.node_id)

    now = _utcnow()
    control_id = _new_id("ctrl-")

    response = E2ControlResponse(
        control_id=control_id,
        xapp_id=body.xapp_id,
        node_id=body.node_id,
        action_type=body.action_type,
        status="accepted",
        message=f"Control action '{body.action_type}' accepted for node '{body.node_id}'",
        issued_at=now,
    )

    async with _control_lock:
        _control_log.append(response)

    await _touch_xapp(body.xapp_id)
    await _log_telemetry(
        body.xapp_id,
        EventType.e2_control,
        {
            "control_id": control_id,
            "node_id": body.node_id,
            "action_type": body.action_type,
            "cell_id": body.cell_id,
            "ue_id": body.ue_id,
            "priority": body.priority,
            "params": body.params,
        },
        source_ip=_get_client_ip(request),
    )

    return response


# ---------------------------------------------------------------------------
# SDL (Shared Data Layer) endpoints
# ---------------------------------------------------------------------------

@app.get(
    "/sdl/{namespace}/{key}",
    response_model=SDLEntry,
    summary="Read a value from SDL",
    tags=["SDL"],
)
async def sdl_read(namespace: str, key: str, request: Request) -> SDLEntry:
    async with _sdl_lock:
        ns = _sdl_store.get(namespace)
        if ns is None or key not in ns:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"SDL key '{key}' not found in namespace '{namespace}'",
            )
        entry = ns[key]

    # Check TTL expiry
    if entry.expires_at and entry.expires_at < _utcnow():
        async with _sdl_lock:
            _sdl_store.get(namespace, {}).pop(key, None)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"SDL key '{key}' in namespace '{namespace}' has expired",
        )

    # Log telemetry for the reading xApp if identifiable via query param
    # (SDL reads are unauthenticated in this research prototype)
    return entry


@app.put(
    "/sdl/{namespace}/{key}",
    response_model=SDLEntry,
    summary="Write a value to SDL",
    tags=["SDL"],
)
async def sdl_write(
    namespace: str, key: str, body: SDLWriteRequest, request: Request
) -> SDLEntry:
    await _require_xapp(body.xapp_id)

    now = _utcnow()
    expires_at = None
    if body.ttl_seconds:
        from datetime import timedelta
        expires_at = now + timedelta(seconds=body.ttl_seconds)

    entry = SDLEntry(
        namespace=namespace,
        key=key,
        value=body.value,
        xapp_id=body.xapp_id,
        written_at=now,
        expires_at=expires_at,
    )

    async with _sdl_lock:
        if namespace not in _sdl_store:
            _sdl_store[namespace] = {}
        _sdl_store[namespace][key] = entry

    await _touch_xapp(body.xapp_id)
    await _log_telemetry(
        body.xapp_id,
        EventType.sdl_write,
        {
            "namespace": namespace,
            "key": key,
            "ttl_seconds": body.ttl_seconds,
        },
        source_ip=_get_client_ip(request),
    )

    return entry


@app.get(
    "/sdl/{namespace}",
    response_model=SDLNamespaceListing,
    summary="List all keys in an SDL namespace",
    tags=["SDL"],
)
async def sdl_list_namespace(namespace: str) -> SDLNamespaceListing:
    now = _utcnow()
    async with _sdl_lock:
        ns = _sdl_store.get(namespace, {})
        # Filter out expired entries on read
        live_keys = [
            k for k, v in ns.items()
            if v.expires_at is None or v.expires_at >= now
        ]
    return SDLNamespaceListing(
        namespace=namespace,
        keys=live_keys,
        entry_count=len(live_keys),
    )


# ---------------------------------------------------------------------------
# Metrics endpoint
# ---------------------------------------------------------------------------

@app.post(
    "/metrics/report",
    status_code=status.HTTP_201_CREATED,
    summary="xApp reports a metric value",
    tags=["Metrics"],
)
async def report_metric(body: MetricReport, request: Request) -> Dict[str, Any]:
    await _require_xapp(body.xapp_id)

    now = _utcnow()
    entry = MetricEntry(
        xapp_id=body.xapp_id,
        name=body.name,
        value=body.value,
        labels=body.labels,
        reported_at=body.timestamp or now,
    )

    async with _metrics_lock:
        if body.xapp_id not in _metrics:
            _metrics[body.xapp_id] = []
        _metrics[body.xapp_id].append(entry)

    await _touch_xapp(body.xapp_id)
    await _log_telemetry(
        body.xapp_id,
        EventType.metric_report,
        {"name": body.name, "value": body.value, "labels": body.labels},
        source_ip=_get_client_ip(request),
    )

    return {"status": "accepted", "reported_at": entry.reported_at.isoformat()}


# ---------------------------------------------------------------------------
# Telemetry endpoint (for detection engine)
# ---------------------------------------------------------------------------

@app.get(
    "/telemetry/{xapp_id}",
    response_model=TelemetryResponse,
    summary="Get all logged API-call telemetry for an xApp",
    tags=["Telemetry"],
)
async def get_telemetry(
    xapp_id: str,
    limit: int = 500,
    event_type: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
) -> TelemetryResponse:
    """
    Returns the telemetry ring-buffer for the given xApp.
    Supports optional filtering by event_type, since, and until timestamps.
    Intended for the detection engine to pull behavioural telemetry.
    """
    # Allow reads even for deregistered xApps (historical data)
    async with _xapps_lock:
        if xapp_id not in _xapps:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"xApp '{xapp_id}' has no telemetry records",
            )

    async with _telemetry_lock:
        events: List[TelemetryEvent] = list(_telemetry.get(xapp_id, []))

    # Apply filters
    if event_type:
        events = [e for e in events if e.event_type == event_type]
    if since:
        events = [e for e in events if e.timestamp >= since]
    if until:
        events = [e for e in events if e.timestamp <= until]

    events = events[-limit:]

    window_start = events[0].timestamp if events else None
    window_end = events[-1].timestamp if events else None

    return TelemetryResponse(
        xapp_id=xapp_id,
        event_count=len(events),
        events=events,
        window_start=window_start,
        window_end=window_end,
    )


# ---------------------------------------------------------------------------
# Exception handlers
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": f"Internal server error: {str(exc)}"},
    )


# ---------------------------------------------------------------------------
# Entry point (for direct execution)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8001,
        reload=True,
        log_level="info",
    )
