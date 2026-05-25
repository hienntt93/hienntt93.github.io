#!/usr/bin/env python3
"""
QoE Optimizer xApp — standalone service using the xApp SDK.
Connects to the Near-RT RIC platform via HTTP.
Can run locally or as a Docker container.

Usage:
  python xapps/services/qoe_optimizer.py
  RIC_URL=http://localhost:8001 python xapps/services/qoe_optimizer.py
  RIC_URL=http://ric-platform:8001 CYCLE_INTERVAL=2.0 python xapps/services/qoe_optimizer.py

Environment variables:
  RIC_URL          Near-RT RIC platform base URL (default: http://localhost:8001)
  DETECTION_URL    Detection engine base URL      (default: http://localhost:8003)
  CYCLE_INTERVAL   xApp cycle interval in seconds (default: 1.0)
  LOG_LEVEL        Logging level                  (default: INFO)
"""
from __future__ import annotations

import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

# Ensure project root on path when running as a script
_root = Path(__file__).resolve().parent.parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

import requests

from xapps.benign import QoEOptimizer
from xapp_sdk.types import SubscriptionInfo

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("qoe-optimizer-service")

# ---------------------------------------------------------------------------
# Configuration (from environment)
# ---------------------------------------------------------------------------

RIC_URL: str = os.getenv("RIC_URL", "http://localhost:8001").rstrip("/")
DETECTION_URL: str = os.getenv("DETECTION_URL", "http://localhost:8003").rstrip("/")
CYCLE_INTERVAL: float = float(os.getenv("CYCLE_INTERVAL", "1.0"))
TELEMETRY_PUSH_INTERVAL: int = int(os.getenv("TELEMETRY_PUSH_INTERVAL", "5"))

# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _post_json(url: str, payload: Dict[str, Any], timeout: float = 5.0) -> bool:
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
        return resp.status_code in (200, 201)
    except Exception as exc:
        logger.debug("POST %s failed: %s", url, exc)
        return False


def _get_json(url: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    try:
        resp = requests.get(url, timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
    except Exception as exc:
        logger.debug("GET %s failed: %s", url, exc)
    return None


def register_with_ric(xapp: QoEOptimizer) -> bool:
    """Register this xApp with the RIC platform."""
    payload = {
        "xapp_id": xapp.XAPP_ID,
        "instance_id": xapp.instance_id,
        "role": xapp.ROLE,
        "version": xapp.VERSION,
        "vendor": xapp.VENDOR,
        "description": xapp.DESCRIPTION,
        "service_url": f"http://qoe-optimizer:{8100}",
    }
    ok = _post_json(f"{RIC_URL}/xapps/register", payload)
    if ok:
        logger.info("Registered with RIC at %s as %s", RIC_URL, xapp.instance_id)
    else:
        logger.warning("RIC registration failed — running in standalone mode")
    return ok


def deregister_from_ric(xapp: QoEOptimizer) -> None:
    """Deregister this xApp from the RIC platform."""
    try:
        requests.delete(f"{RIC_URL}/xapps/{xapp.XAPP_ID}", timeout=3)
        logger.info("Deregistered from RIC")
    except Exception:
        pass


def push_telemetry(xapp: QoEOptimizer) -> None:
    """Push a telemetry snapshot to the detection engine."""
    snap = xapp.snapshot()
    ok = _post_json(f"{DETECTION_URL}/telemetry", {
        "xapp_id": xapp.XAPP_ID,
        "instance_id": xapp.instance_id,
        "snapshot": snap,
        "events": xapp.get_raw_events(window_sec=30.0),
    })
    if not ok:
        logger.debug("Telemetry push to detection engine skipped (not reachable)")


def health_check() -> Dict[str, Any]:
    """Check RIC and detection engine health."""
    ric_health = _get_json(f"{RIC_URL}/health")
    det_health = _get_json(f"{DETECTION_URL}/health")
    return {
        "ric_reachable": ric_health is not None,
        "detection_reachable": det_health is not None,
        "ric_url": RIC_URL,
        "detection_url": DETECTION_URL,
    }

# ---------------------------------------------------------------------------
# Main service loop
# ---------------------------------------------------------------------------

def main() -> None:
    logger.info("QoE Optimizer xApp service starting")
    logger.info("RIC URL       : %s", RIC_URL)
    logger.info("Detection URL : %s", DETECTION_URL)
    logger.info("Cycle interval: %.1fs", CYCLE_INTERVAL)

    # Instantiate the QoE Optimizer xApp (standalone — no live RIC API)
    xapp = QoEOptimizer()
    logger.info("xApp instance : %s", xapp.instance_id)

    # Register with the RIC (non-blocking — fails gracefully if RIC is down)
    connected = register_with_ric(xapp)

    # Initial health check
    hc = health_check()
    logger.info("Health: RIC=%s  Detection=%s",
                "UP" if hc["ric_reachable"] else "DOWN",
                "UP" if hc["detection_reachable"] else "DOWN")

    # Graceful shutdown handler
    _shutdown = [False]

    def _handle_signal(sig: int, frame: Any) -> None:
        logger.info("Received signal %d — shutting down gracefully", sig)
        _shutdown[0] = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    cycle_count = 0
    last_telemetry_push = time.time()

    logger.info("Entering main cycle loop")

    while not _shutdown[0]:
        t0 = time.perf_counter()

        try:
            result = xapp.run_cycle()
            cycle_count += 1

            if cycle_count % 10 == 0:
                logger.info(
                    "cycle=%d  avg_mos=%.2f  ho_threshold=%.1f dBm  "
                    "cpu=%.1f%%  mem=%.0f MB",
                    cycle_count,
                    result.get("avg_mos", 0.0),
                    result.get("ho_threshold_dbm", -110.0),
                    xapp.current_cpu_pct,
                    xapp.current_mem_mb,
                )

        except Exception as exc:
            logger.error("Cycle error: %s", exc, exc_info=True)

        # Push telemetry on schedule
        now = time.time()
        if now - last_telemetry_push >= TELEMETRY_PUSH_INTERVAL:
            push_telemetry(xapp)
            last_telemetry_push = now

        # Sleep for the remainder of the cycle interval
        elapsed = time.perf_counter() - t0
        sleep_for = max(0.0, CYCLE_INTERVAL - elapsed)
        if sleep_for > 0:
            time.sleep(sleep_for)

    # Cleanup
    logger.info("Shutting down after %d cycles", cycle_count)
    deregister_from_ric(xapp)
    logger.info("QoE Optimizer xApp service stopped")


if __name__ == "__main__":
    main()
