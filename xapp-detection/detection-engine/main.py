"""
main.py — O-RAN xApp Behavioral Detection Engine
FastAPI microservice exposing a platform-agnostic REST API for xApp anomaly detection.

Design principles
-----------------
- Zero coupling to any specific Near-RT RIC implementation.
- Works with O-RAN SC, SD-RAN (Aether), FlexRIC, or any custom RIC.
- Accepts telemetry via REST push (POST /api/v1/telemetry/ingest)
  or inline with detection requests (POST /api/v1/detect).
- All detection logic lives in the DetectionService; this file is pure routing.

Run
---
    uvicorn detection-engine.main:app --host 0.0.0.0 --port 8003
"""

from __future__ import annotations

import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional, Union

# ---------------------------------------------------------------------------
# Path bootstrap
# ---------------------------------------------------------------------------
_ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
_PARENT_DIR = os.path.dirname(_ENGINE_DIR)
for _p in [_PARENT_DIR, _ENGINE_DIR]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi import FastAPI, HTTPException, Path, Body, Request, status  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware                       # noqa: E402
from fastapi.responses import JSONResponse                               # noqa: E402
from pydantic import BaseModel, Field, validator                        # noqa: E402

from detection_service import DetectionService                          # noqa: E402

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("detection_engine.main")

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
app = FastAPI(
    title="O-RAN xApp Behavioral Detection Engine",
    description=(
        "Platform-agnostic REST microservice for real-time behavioral anomaly "
        "detection of O-RAN Near-RT RIC xApps. Compatible with O-RAN SC, SD-RAN "
        "(Aether), FlexRIC, and custom RIC implementations."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Singleton service — initialised at startup
_svc: Optional[DetectionService] = None


@app.on_event("startup")
async def _startup() -> None:
    global _svc
    logger.info("Initialising DetectionService …")
    _svc = DetectionService()
    # Auto-bootstrap so the service is immediately usable
    try:
        summary = _svc.bootstrap()
        logger.info("Auto-bootstrap complete: %s", summary)
    except Exception as exc:
        logger.warning("Auto-bootstrap failed (service still usable): %s", exc)
    logger.info("Detection engine ready.")


def _service() -> DetectionService:
    if _svc is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Detection service not yet initialised.",
        )
    return _svc


# ===========================================================================
# Pydantic models
# ===========================================================================

class TelemetryEvent(BaseModel):
    """A single telemetry event emitted by an xApp."""
    event_type: str = Field(..., description="Event type, e.g. E2_SUBSCRIPTION, SDL_READ")
    timestamp: Optional[float] = Field(None, description="Unix timestamp; defaults to server time")
    payload: Dict[str, Any] = Field(default_factory=dict)


class ResourceSample(BaseModel):
    """A resource usage snapshot."""
    cpu_pct: float = Field(0.0, ge=0.0, le=100.0)
    mem_mb: float = Field(0.0, ge=0.0)
    net_rx_kbps: float = Field(0.0, ge=0.0)
    net_tx_kbps: float = Field(0.0, ge=0.0)
    io_read_mbps: float = Field(0.0, ge=0.0)
    io_write_mbps: float = Field(0.0, ge=0.0)
    timestamp: Optional[float] = None


class TelemetryPayload(BaseModel):
    """Combined telemetry for one xApp observation window."""
    events: List[TelemetryEvent] = Field(default_factory=list)
    resources: List[ResourceSample] = Field(default_factory=list)


class DetectRequest(BaseModel):
    """Input for POST /api/v1/detect."""
    xapp_id: str = Field(..., description="Unique xApp identifier")
    role: str = Field(..., description="Behavioral role, e.g. qoe, handover, monitor")
    window_sec: float = Field(60.0, gt=0, description="Observation window in seconds")
    telemetry: TelemetryPayload = Field(default_factory=TelemetryPayload)


class BatchDetectRequest(BaseModel):
    """Input for POST /api/v1/detect/batch."""
    items: List[DetectRequest] = Field(..., min_items=1, max_items=100)


class TelemetryIngestRequest(BaseModel):
    """Input for POST /api/v1/telemetry/ingest (push model)."""
    xapp_id: str
    role: str
    events: List[TelemetryEvent] = Field(default_factory=list)
    resources: List[ResourceSample] = Field(default_factory=list)
    window_sec: float = Field(60.0, gt=0)


class ProfileUpdateRequest(BaseModel):
    """Partial or full profile update for PUT /api/v1/profiles/{role}."""
    description: Optional[str] = None
    version: Optional[str] = None
    e2: Optional[Dict[str, Any]] = None
    api: Optional[Dict[str, Any]] = None
    resource: Optional[Dict[str, Any]] = None
    timing: Optional[Dict[str, Any]] = None


class LearnRequest(BaseModel):
    """Input for POST /api/v1/profiles/learn."""
    xapp_id: str
    role: str
    telemetry: TelemetryPayload = Field(default_factory=TelemetryPayload)
    window_sec: float = Field(60.0, gt=0)


class ExplainRequest(BaseModel):
    """Input for POST /api/v1/explain."""
    xapp_id: str
    role: str
    is_malicious: bool
    anomaly_score: float
    confidence: float
    attack_category: str
    severity: str
    triggered_rules: List[Dict[str, Any]] = Field(default_factory=list)
    ml_scores: Dict[str, float] = Field(default_factory=dict)
    profile_deviation: float = 0.0
    explanation_text: str = ""
    attack_probabilities: Dict[str, float] = Field(default_factory=dict)
    timestamp: Optional[float] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _events_to_dicts(events: List[TelemetryEvent]) -> List[Dict[str, Any]]:
    return [
        {
            "event_type": e.event_type,
            "timestamp":  e.timestamp or time.time(),
            "payload":    e.payload,
        }
        for e in events
    ]


def _resources_to_dicts(resources: List[ResourceSample]) -> List[Dict[str, Any]]:
    return [r.dict() for r in resources]


# ===========================================================================
# System endpoints
# ===========================================================================

@app.get("/health", tags=["System"], summary="Health check")
async def health() -> Dict[str, Any]:
    """Returns 200 OK when the service is ready to handle requests."""
    svc = _service()
    st = svc.status()
    return {
        "status":    "healthy",
        "service":   "detection-engine",
        "version":   "1.0.0",
        "bootstrapped": st["bootstrapped"],
        "timestamp": time.time(),
    }


@app.get(
    "/api/v1/status",
    tags=["System"],
    summary="Detection engine operational status",
)
async def get_status() -> Dict[str, Any]:
    """
    Returns operational metrics: detection count, rule count, known xApps,
    model training status, etc.
    """
    return _service().status()


@app.post(
    "/api/v1/models/bootstrap",
    tags=["System"],
    summary="Retrain ML models with synthetic data",
)
async def bootstrap_models() -> Dict[str, Any]:
    """
    (Re)trains the IsolationForest, One-Class SVM, and RandomForest classifiers
    using synthetic benign/attack feature data derived from all loaded role profiles.

    Safe to call at any time; does not disrupt in-flight detections.
    """
    svc = _service()
    summary = svc.bootstrap()
    return {"status": "ok", "summary": summary}


# ===========================================================================
# Detection endpoints
# ===========================================================================

@app.post(
    "/api/v1/detect",
    tags=["Detection"],
    summary="Run behavioral detection for one xApp",
)
async def detect(req: DetectRequest) -> Dict[str, Any]:
    """
    Run the full detection pipeline for a single xApp observation.

    **Input**
    - `xapp_id`: unique xApp identifier
    - `role`: behavioral role (qoe | handover | monitor | anomaly | …)
    - `window_sec`: telemetry window duration in seconds
    - `telemetry.events`: list of xApp telemetry events
    - `telemetry.resources`: list of resource snapshots

    **Output**
    - `is_malicious`, `anomaly_score`, `confidence`
    - `attack_category`, `severity`
    - `triggered_rules`: rule matches with evidence
    - `ml_scores`: per-model anomaly scores
    - `profile_deviation`: behavioural drift from role profile
    - `explanation_text`: human-readable verdict
    """
    svc = _service()
    events    = _events_to_dicts(req.telemetry.events)
    resources = _resources_to_dicts(req.telemetry.resources)
    try:
        result = svc.detect(
            xapp_id=req.xapp_id,
            role=req.role,
            events=events,
            resources=resources,
            window_sec=req.window_sec,
        )
    except Exception as exc:
        logger.exception("Detection error for xapp=%s", req.xapp_id)
        raise HTTPException(status_code=500, detail=str(exc))
    return result


@app.post(
    "/api/v1/detect/batch",
    tags=["Detection"],
    summary="Run detection for multiple xApps in one request",
)
async def detect_batch(req: BatchDetectRequest) -> List[Dict[str, Any]]:
    """
    Run detection for up to 100 xApp observations in a single call.
    Results are returned in the same order as the input items.

    Errors for individual items are captured as `{"xapp_id": ..., "error": ...}`
    without aborting the remaining items.
    """
    svc = _service()
    items = []
    for item in req.items:
        items.append({
            "xapp_id":    item.xapp_id,
            "role":       item.role,
            "window_sec": item.window_sec,
            "events":     _events_to_dicts(item.telemetry.events),
            "resources":  _resources_to_dicts(item.telemetry.resources),
        })
    return svc.detect_batch(items)


@app.get(
    "/api/v1/detect/history/{xapp_id}",
    tags=["Detection"],
    summary="Get detection history for an xApp",
)
async def get_history(
    xapp_id: str = Path(..., description="xApp identifier"),
) -> List[Dict[str, Any]]:
    """
    Returns the last 100 detection results recorded for the specified xApp.
    Results are ordered oldest-first.
    """
    svc = _service()
    history = svc.get_history(xapp_id)
    if not history:
        raise HTTPException(
            status_code=404,
            detail=f"No detection history found for xapp_id='{xapp_id}'.",
        )
    return history


# ===========================================================================
# Telemetry ingestion (push model)
# ===========================================================================

@app.post(
    "/api/v1/telemetry/ingest",
    tags=["Telemetry"],
    summary="Ingest telemetry and run detection (push model)",
)
async def ingest_telemetry(req: TelemetryIngestRequest) -> Dict[str, Any]:
    """
    Push telemetry directly to the detection engine.

    The engine extracts features, runs detection, stores the result, and
    returns both the extracted feature summary and the detection verdict.

    This endpoint is the primary integration point for RIC platforms that
    push telemetry rather than being polled.

    **Compatible with**
    - O-RAN SC xApp manager telemetry webhooks
    - SD-RAN / Aether event streams
    - FlexRIC control plane callbacks
    - Any custom RIC via HTTP POST
    """
    svc = _service()
    events    = _events_to_dicts(req.events)
    resources = _resources_to_dicts(req.resources)

    try:
        # Extract features for the response summary
        fv   = svc.bridge.extract(events, resources, req.window_sec, req.xapp_id, req.role)
        fv_dict = svc.bridge.events_to_dict(fv)

        # Full detection
        result = svc.detect(
            xapp_id=req.xapp_id,
            role=req.role,
            events=events,
            resources=resources,
            window_sec=req.window_sec,
        )
    except Exception as exc:
        logger.exception("Ingest error for xapp=%s", req.xapp_id)
        raise HTTPException(status_code=500, detail=str(exc))

    return {
        "xapp_id":  req.xapp_id,
        "features": fv_dict,
        "result":   result,
    }


# ===========================================================================
# Profile management
# ===========================================================================

@app.get(
    "/api/v1/profiles",
    tags=["Profiles"],
    summary="List all known role profiles",
)
async def list_profiles() -> Dict[str, Any]:
    """Returns the list of all role names that have a loaded profile."""
    svc = _service()
    roles = svc.list_profiles()
    return {"roles": roles, "count": len(roles)}


@app.get(
    "/api/v1/profiles/{role}",
    tags=["Profiles"],
    summary="Get the behavioral profile for a role",
)
async def get_profile(
    role: str = Path(..., description="xApp role name"),
) -> Dict[str, Any]:
    """
    Returns the full behavioral profile for the specified role, including:
    - Expected E2 subscription and message rates
    - Allowed service models and SDL namespaces
    - Resource usage bounds (CPU, memory, network)
    - Timing characteristics (periodicity, burst score)
    - Learned statistical baseline (if available)
    """
    svc = _service()
    profile = svc.get_profile(role)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"No profile found for role='{role}'.")
    return profile


@app.put(
    "/api/v1/profiles/{role}",
    tags=["Profiles"],
    summary="Create or update a role profile",
)
async def update_profile(
    role: str = Path(..., description="xApp role name"),
    req: ProfileUpdateRequest = Body(...),
) -> Dict[str, Any]:
    """
    Create a new profile or update an existing one for the given role.

    Only the fields provided in the request body are updated; omitted fields
    retain their current values.  This allows incremental profile tuning.
    """
    svc = _service()
    updated = svc.update_profile(role, req.dict(exclude_none=True))
    return {"status": "updated", "role": role, "profile": updated}


@app.post(
    "/api/v1/profiles/learn",
    tags=["Profiles"],
    summary="Update profile from confirmed-benign telemetry",
)
async def learn_profile(req: LearnRequest) -> Dict[str, Any]:
    """
    Incorporate a confirmed-benign telemetry observation into the role profile.

    Updates both the statistical feature baseline (Welford online algorithm)
    and the ML one-class models (IsolationForest, One-Class SVM).

    Use this endpoint to continuously refine the profile as new benign
    behaviour is confirmed by operators or automated validation.
    """
    svc = _service()
    events    = _events_to_dicts(req.telemetry.events)
    resources = _resources_to_dicts(req.telemetry.resources)
    try:
        svc.learn_profile(
            xapp_id=req.xapp_id,
            role=req.role,
            events=events,
            resources=resources,
            window_sec=req.window_sec,
        )
    except Exception as exc:
        logger.exception("Profile learn error for xapp=%s", req.xapp_id)
        raise HTTPException(status_code=500, detail=str(exc))
    return {
        "status":  "learned",
        "xapp_id": req.xapp_id,
        "role":    req.role,
        "message": f"Profile for role='{req.role}' updated from xapp='{req.xapp_id}'.",
    }


# ===========================================================================
# Rule management
# ===========================================================================

@app.get(
    "/api/v1/rules",
    tags=["Rules"],
    summary="List all detection rules",
)
async def list_rules() -> Dict[str, Any]:
    """
    Returns all 30+ registered detection rules with their IDs, severities,
    descriptions, attack types, and enabled/disabled status.
    """
    svc = _service()
    rules = svc.get_rule_list()
    return {
        "rules": rules,
        "total": len(rules),
        "enabled": sum(1 for r in rules if r["enabled"]),
    }


@app.get(
    "/api/v1/rules/{rule_id}",
    tags=["Rules"],
    summary="Get details for a specific rule",
)
async def get_rule(
    rule_id: str = Path(..., description="Rule ID, e.g. R001"),
) -> Dict[str, Any]:
    """
    Returns full details for a detection rule including its thresholds and
    attack type classification.
    """
    svc  = _service()
    rule = svc.get_rule(rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return rule


@app.put(
    "/api/v1/rules/{rule_id}/enable",
    tags=["Rules"],
    summary="Enable a detection rule",
)
async def enable_rule(
    rule_id: str = Path(..., description="Rule ID to enable"),
) -> Dict[str, Any]:
    """Enables a previously-disabled detection rule."""
    svc = _service()
    ok  = svc.enable_rule(rule_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return {"status": "enabled", "rule_id": rule_id}


@app.put(
    "/api/v1/rules/{rule_id}/disable",
    tags=["Rules"],
    summary="Disable a detection rule",
)
async def disable_rule(
    rule_id: str = Path(..., description="Rule ID to disable"),
) -> Dict[str, Any]:
    """
    Disables a detection rule.  Disabled rules are skipped during evaluation
    but remain registered and can be re-enabled at any time.
    """
    svc = _service()
    ok  = svc.disable_rule(rule_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return {"status": "disabled", "rule_id": rule_id}


# ===========================================================================
# Explanation endpoints
# ===========================================================================

@app.get(
    "/api/v1/explain/{xapp_id}",
    tags=["Explanation"],
    summary="Get the latest explanation for an xApp",
)
async def get_explanation(
    xapp_id: str = Path(..., description="xApp identifier"),
) -> Dict[str, Any]:
    """
    Returns a structured explanation for the most recent detection result
    for the specified xApp.

    The explanation includes:
    - Verdict (MALICIOUS / BENIGN)
    - Primary decision drivers (which model or rule triggered)
    - Per-rule findings with evidence
    - Per-model anomaly score breakdown
    - Profile deviation details
    - Attack probability distribution
    """
    svc = _service()
    exp = svc.get_explanation(xapp_id)
    if exp is None:
        raise HTTPException(
            status_code=404,
            detail=f"No detection results found for xapp_id='{xapp_id}'.",
        )
    return exp


@app.post(
    "/api/v1/explain",
    tags=["Explanation"],
    summary="Generate explanation for a given detection result",
)
async def explain_result(req: ExplainRequest) -> Dict[str, Any]:
    """
    Generate a structured explanation for any detection result dict.

    This endpoint is useful for:
    - Explaining results fetched from the history API
    - Post-hoc analysis of stored results
    - Integration with external dashboards that store raw result JSON

    The input schema mirrors the detection response format.
    """
    svc = _service()
    result_dict = req.dict()
    return svc.explain_result(result_dict)


# ===========================================================================
# Exception handlers
# ===========================================================================

@app.exception_handler(Exception)
async def _generic_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled exception: %s", exc)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "error": str(exc)},
    )


# ===========================================================================
# Entry point
# ===========================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8003")),
        reload=os.getenv("RELOAD", "false").lower() == "true",
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
