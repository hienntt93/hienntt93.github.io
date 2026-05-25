"""
E2 Node Simulator
=================
FastAPI service that simulates 5 gNB E2 nodes for an O-RAN Near-RT RIC
research environment.

Each simulated node:
- Registers with the RIC platform at startup.
- Periodically generates realistic RAN metrics and pushes them as E2
  indications to the RIC platform.
- Exposes an endpoint to receive E2 control messages from the RIC.

Run with:
    uvicorn main:app --host 0.0.0.0 --port 8002
"""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Body
from pydantic import BaseModel, Field

from metrics_generator import MetricsGenerator

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("e2-simulator")

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

RIC_PLATFORM_URL: str = "http://ric-platform:8001"
INDICATION_PUSH_INTERVAL_S: float = 0.1   # 100 ms
REGISTRATION_RETRY_DELAY_S: float = 3.0
MAX_REGISTRATION_RETRIES: int = 10
NUM_NODES: int = 5
CELLS_PER_NODE: int = 3
SLICES: List[str] = ["slice_embb", "slice_urllc", "slice_mmtc"]

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------

# Internal control parameters that xApps may modify via E2 control messages
_control_state: Dict[str, Any] = {
    "ho_threshold_rsrp": -105.0,    # dBm
    "ho_threshold_sinr": 0.0,       # dB
    "prb_limit": 1.0,               # fraction [0, 1]
}

# Latest cached metrics per cell, keyed by "node_id:cell_id"
_latest_metrics: Dict[str, dict] = {}

# Subscription tracking: node_id → list of subscription records
_subscriptions: Dict[str, List[dict]] = {}

# Tracks when each node last pushed an indication (epoch seconds)
_last_indication: Dict[str, float] = {}

# Shared metrics generator
_metrics_gen = MetricsGenerator(seed=42)

# ---------------------------------------------------------------------------
# Node / Cell helpers
# ---------------------------------------------------------------------------


def _node_ids() -> List[str]:
    return [f"gnb_{i:03d}" for i in range(1, NUM_NODES + 1)]


def _cell_ids(node_id: str) -> List[str]:
    return [f"{node_id}_cell_{j:03d}" for j in range(1, CELLS_PER_NODE + 1)]


def _all_cells() -> List[tuple[str, str]]:
    """Return a flat list of (node_id, cell_id) tuples."""
    pairs = []
    for nid in _node_ids():
        for cid in _cell_ids(nid):
            pairs.append((nid, cid))
    return pairs


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


async def _register_node(client: httpx.AsyncClient, node_id: str) -> bool:
    """
    Register a single simulated node with the RIC platform.
    Returns True on success, False otherwise.
    """
    url = f"{RIC_PLATFORM_URL}/e2/nodes/{node_id}/register"
    payload = {
        "node_id": node_id,
        "node_type": "gNB",
        "cells": _cell_ids(node_id),
        "supported_service_models": ["KPM", "RC", "CCC", "NI"],
        "simulator_address": "http://e2-nodes:8002",
    }
    try:
        resp = await client.post(url, json=payload, timeout=5.0)
        if resp.status_code in (200, 201, 409):   # 409 = already registered
            logger.info("Registered node %s (HTTP %s)", node_id, resp.status_code)
            return True
        logger.warning(
            "Registration of %s failed: HTTP %s %s",
            node_id, resp.status_code, resp.text[:200],
        )
        return False
    except httpx.RequestError as exc:
        logger.warning("Registration of %s error: %s", node_id, exc)
        return False


async def _register_all_nodes() -> None:
    """Attempt to register all nodes, retrying on failures."""
    async with httpx.AsyncClient() as client:
        pending = set(_node_ids())
        for attempt in range(1, MAX_REGISTRATION_RETRIES + 1):
            if not pending:
                break
            logger.info(
                "Registration attempt %d/%d for nodes: %s",
                attempt, MAX_REGISTRATION_RETRIES, sorted(pending),
            )
            succeeded = set()
            for node_id in list(pending):
                ok = await _register_node(client, node_id)
                if ok:
                    succeeded.add(node_id)
            pending -= succeeded
            if pending:
                await asyncio.sleep(REGISTRATION_RETRY_DELAY_S)

    if pending:
        logger.error("Could not register nodes after %d attempts: %s",
                     MAX_REGISTRATION_RETRIES, sorted(pending))
    else:
        logger.info("All %d nodes registered successfully.", NUM_NODES)


# ---------------------------------------------------------------------------
# Indication generation and push
# ---------------------------------------------------------------------------


def _build_indication(node_id: str, cell_id: str) -> dict:
    """Build a composite E2 indication for a cell covering all service models."""
    ts = time.time()
    ue_id = f"ue_{node_id}_{cell_id}_001"

    kpm = _metrics_gen.generate_kpm(node_id, cell_id, ts)
    rc = _metrics_gen.generate_rc(node_id, cell_id, ue_id)
    ccc_reports = [_metrics_gen.generate_ccc(node_id, s) for s in SLICES]
    ni = _metrics_gen.generate_ni(node_id, cell_id)

    indication = {
        "node_id": node_id,
        "cell_id": cell_id,
        "timestamp": ts,
        "service_models": {
            "KPM": kpm,
            "RC": rc,
            "CCC": ccc_reports,
            "NI": ni,
        },
    }
    # Cache latest metrics
    _latest_metrics[f"{node_id}:{cell_id}"] = indication
    return indication


async def _push_indication(
    client: httpx.AsyncClient,
    node_id: str,
    indication: dict,
) -> None:
    """Push a single indication to the RIC platform (best-effort)."""
    url = f"{RIC_PLATFORM_URL}/e2/nodes/{node_id}/indication"
    try:
        await client.post(url, json=indication, timeout=3.0)
    except httpx.RequestError:
        # Silently drop failed pushes to avoid log spam at 100 ms rate
        pass


async def _indication_loop() -> None:
    """
    Background task: every 100 ms generate and push indications for all
    cells across all simulated nodes.
    """
    async with httpx.AsyncClient() as client:
        while True:
            loop_start = time.monotonic()

            tasks = []
            for node_id, cell_id in _all_cells():
                indication = _build_indication(node_id, cell_id)
                tasks.append(_push_indication(client, node_id, indication))
                _last_indication[node_id] = time.time()

            await asyncio.gather(*tasks)

            elapsed = time.monotonic() - loop_start
            sleep_s = max(0.0, INDICATION_PUSH_INTERVAL_S - elapsed)
            await asyncio.sleep(sleep_s)


# ---------------------------------------------------------------------------
# Application lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("E2 Node Simulator starting up…")
    # Register all nodes first, then start the indication loop
    await _register_all_nodes()
    indication_task = asyncio.create_task(_indication_loop())
    logger.info("Indication loop started.")
    try:
        yield
    finally:
        indication_task.cancel()
        try:
            await indication_task
        except asyncio.CancelledError:
            pass
        logger.info("E2 Node Simulator shut down.")


app = FastAPI(
    title="E2 Node Simulator",
    description="Simulates 5 gNB E2 nodes for an O-RAN Near-RT RIC environment.",
    version="1.0.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# Pydantic request / response models
# ---------------------------------------------------------------------------


class NodeInfo(BaseModel):
    node_id: str
    cells: List[str]
    supported_service_models: List[str]
    last_indication_ts: Optional[float]
    latest_kpm: Optional[dict]


class E2ControlRequest(BaseModel):
    action_type: str = Field(
        ...,
        description=(
            "Control action type. Supported: "
            "SET_HO_THRESHOLD, SET_PRB_LIMIT, RESET_DEFAULTS"
        ),
    )
    params: Dict[str, Any] = Field(default_factory=dict)


class E2ControlResponse(BaseModel):
    status: str
    action_type: str
    applied_params: Dict[str, Any]
    current_control_state: Dict[str, Any]


# ---------------------------------------------------------------------------
# Endpoint: GET /nodes
# ---------------------------------------------------------------------------


@app.get("/nodes", response_model=List[NodeInfo], summary="List simulated nodes")
async def list_nodes() -> List[NodeInfo]:
    """Return the current state of all 5 simulated gNB E2 nodes."""
    result: List[NodeInfo] = []
    for node_id in _node_ids():
        cells = _cell_ids(node_id)
        # Grab KPM metrics for the first cell as a representative sample
        first_cell_key = f"{node_id}:{cells[0]}"
        latest = _latest_metrics.get(first_cell_key)
        kpm = latest["service_models"]["KPM"] if latest else None
        result.append(NodeInfo(
            node_id=node_id,
            cells=cells,
            supported_service_models=["KPM", "RC", "CCC", "NI"],
            last_indication_ts=_last_indication.get(node_id),
            latest_kpm=kpm,
        ))
    return result


# ---------------------------------------------------------------------------
# Endpoint: POST /e2/control
# ---------------------------------------------------------------------------


@app.post(
    "/e2/control",
    response_model=E2ControlResponse,
    summary="Receive E2 control message from RIC",
)
async def receive_e2_control(
    request: E2ControlRequest = Body(...),
) -> E2ControlResponse:
    """
    Apply an E2 control action to the simulated node cluster.

    Supported action_type values:
    - **SET_HO_THRESHOLD**: Adjust handover RSRP/SINR thresholds.
      params: `{"rsrp": float, "sinr": float}`
    - **SET_PRB_LIMIT**: Set the maximum PRB utilisation fraction.
      params: `{"prb_limit": float}`  (0.0 … 1.0)
    - **RESET_DEFAULTS**: Reset all control parameters to defaults.
    """
    action = request.action_type.upper()
    applied: Dict[str, Any] = {}

    if action == "SET_HO_THRESHOLD":
        if "rsrp" in request.params:
            val = float(request.params["rsrp"])
            if not (-130.0 <= val <= -50.0):
                raise HTTPException(
                    status_code=422,
                    detail="rsrp must be in [-130, -50] dBm",
                )
            _control_state["ho_threshold_rsrp"] = val
            applied["ho_threshold_rsrp"] = val

        if "sinr" in request.params:
            val = float(request.params["sinr"])
            if not (-10.0 <= val <= 30.0):
                raise HTTPException(
                    status_code=422,
                    detail="sinr must be in [-10, 30] dB",
                )
            _control_state["ho_threshold_sinr"] = val
            applied["ho_threshold_sinr"] = val

        if not applied:
            raise HTTPException(
                status_code=422,
                detail="SET_HO_THRESHOLD requires at least one of: rsrp, sinr",
            )

    elif action == "SET_PRB_LIMIT":
        if "prb_limit" not in request.params:
            raise HTTPException(
                status_code=422,
                detail="SET_PRB_LIMIT requires params.prb_limit",
            )
        val = float(request.params["prb_limit"])
        if not (0.0 < val <= 1.0):
            raise HTTPException(
                status_code=422,
                detail="prb_limit must be in (0, 1]",
            )
        _control_state["prb_limit"] = val
        applied["prb_limit"] = val

    elif action == "RESET_DEFAULTS":
        _control_state["ho_threshold_rsrp"] = -105.0
        _control_state["ho_threshold_sinr"] = 0.0
        _control_state["prb_limit"] = 1.0
        applied = dict(_control_state)

    else:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unknown action_type '{request.action_type}'. "
                "Supported: SET_HO_THRESHOLD, SET_PRB_LIMIT, RESET_DEFAULTS"
            ),
        )

    logger.info("E2 control applied: action=%s params=%s", action, applied)

    return E2ControlResponse(
        status="ok",
        action_type=action,
        applied_params=applied,
        current_control_state=dict(_control_state),
    )


# ---------------------------------------------------------------------------
# Endpoint: GET /health
# ---------------------------------------------------------------------------


@app.get("/health", summary="Health check")
async def health() -> dict:
    """Return a basic health status and indication loop statistics."""
    now = time.time()
    node_statuses = {}
    for node_id in _node_ids():
        last_ts = _last_indication.get(node_id)
        node_statuses[node_id] = {
            "last_indication_ts": last_ts,
            "seconds_since_last_indication": (
                round(now - last_ts, 3) if last_ts else None
            ),
        }
    return {
        "status": "healthy",
        "timestamp": now,
        "num_nodes": NUM_NODES,
        "cells_per_node": CELLS_PER_NODE,
        "indication_interval_s": INDICATION_PUSH_INTERVAL_S,
        "control_state": dict(_control_state),
        "nodes": node_statuses,
    }


# ---------------------------------------------------------------------------
# Entry point (dev/debug only — use uvicorn in production)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8002,
        log_level="info",
        reload=False,
    )
