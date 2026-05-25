"""
feature_bridge.py — Bridges raw REST telemetry payloads into FeatureVector objects.

Accepts events in the generic format:
    {xapp_id, event_type, timestamp, payload: {...}}
and resource samples in:
    {cpu_pct, mem_mb, net_rx_kbps, net_tx_kbps, io_read_mbps, io_write_mbps, timestamp}

Then delegates to the upstream FeatureExtractor that already lives in
telemetry/extractor.py, so ALL feature engineering logic remains in one place.
This module is purely a translation layer — zero detection logic here.
"""

from __future__ import annotations

import os
import sys
import time
from dataclasses import asdict
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Path bootstrap: make the parent xapp-detection package importable regardless
# of the working directory that uvicorn uses.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from telemetry.extractor import FeatureExtractor, FeatureVector  # noqa: E402


# ---------------------------------------------------------------------------
# Field name mappings: REST payload key → internal event payload key
# The REST API may use slightly different names; normalise them here.
# ---------------------------------------------------------------------------

_EVENT_TYPE_ALIASES: Dict[str, str] = {
    # REST clients may send short-form names; map to canonical forms
    "subscription":       "E2_SUBSCRIPTION",
    "unsubscription":     "E2_UNSUBSCRIPTION",
    "control":            "E2_CONTROL",
    "indication":         "E2_INDICATION",
    "sdl_read":           "SDL_READ",
    "sdl_write":          "SDL_WRITE",
    "sdl_delete":         "SDL_DELETE",
    "api_call":           "API_CALL",
    "external_connect":   "EXT_CONNECT",
}

_RESOURCE_KEY_ALIASES: Dict[str, str] = {
    # Normalize alternate spellings from different RIC platforms
    "cpu":          "cpu_pct",
    "cpu_percent":  "cpu_pct",
    "cpu_usage":    "cpu_pct",
    "memory_mb":    "mem_mb",
    "memory":       "mem_mb",
    "mem_usage_mb": "mem_mb",
    "rx_kbps":      "net_rx_kbps",
    "tx_kbps":      "net_tx_kbps",
    "net_rx":       "net_rx_kbps",
    "net_tx":       "net_tx_kbps",
    "disk_read":    "io_read_mbps",
    "disk_write":   "io_write_mbps",
}


class FeatureBridge:
    """
    Converts raw REST telemetry into a FeatureVector by:

    1. Normalising event_type names to the canonical internal names.
    2. Normalising resource sample field names.
    3. Delegating extraction to FeatureExtractor.

    This class is the single point of coupling between the REST API
    and the feature engineering code. If the upstream extractor changes
    its interface, only this class needs updating.
    """

    def __init__(self) -> None:
        self._extractor = FeatureExtractor()

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def extract(
        self,
        events: List[Dict[str, Any]],
        resources: List[Dict[str, Any]],
        window_sec: float,
        xapp_id: str,
        role: str,
    ) -> FeatureVector:
        """
        Extract features from a telemetry window.

        Parameters
        ----------
        events      : list of event dicts —
                        {event_type, timestamp, payload: {...}, ...}
        resources   : list of resource snapshot dicts —
                        {cpu_pct, mem_mb, net_rx_kbps, net_tx_kbps, ...}
        window_sec  : observation window in seconds
        xapp_id     : xApp identifier
        role        : xApp behavioral role

        Returns
        -------
        FeatureVector populated by the upstream FeatureExtractor.
        """
        norm_events    = self._normalise_events(events, xapp_id)
        norm_resources = self._normalise_resources(resources)

        return self._extractor.extract(
            events=norm_events,
            window_sec=window_sec,
            xapp_id=xapp_id,
            role=role,
            resource_samples=norm_resources,
        )

    def events_to_dict(self, fv: FeatureVector) -> Dict[str, Any]:
        """
        Serialise a FeatureVector to a plain dict suitable for JSON responses.
        Metadata fields (xapp_id, role, window_sec, timestamp) are included.
        """
        d = asdict(fv)
        # Convert numpy types to native Python for JSON serialisation
        return {k: _to_python(v) for k, v in d.items()}

    # ------------------------------------------------------------------
    # Normalisation helpers
    # ------------------------------------------------------------------

    def _normalise_events(
        self,
        events: List[Dict[str, Any]],
        xapp_id: str,
    ) -> List[Dict[str, Any]]:
        """
        Return a copy of the event list with:
        - Canonical event_type names
        - Guaranteed timestamp field (fills in time.time() if missing)
        - Guaranteed xapp_id in payload for rules that inspect it
        """
        now = time.time()
        normalised = []
        for raw in events:
            evt = dict(raw)  # shallow copy; payload is kept as-is

            # Normalise event_type
            etype = str(evt.get("event_type", "UNKNOWN")).strip()
            evt["event_type"] = _EVENT_TYPE_ALIASES.get(etype.lower(), etype.upper())

            # Ensure timestamp
            if "timestamp" not in evt or evt["timestamp"] is None:
                evt["timestamp"] = now

            # Ensure payload exists and xapp_id is present in it
            payload = dict(evt.get("payload", {}))
            payload.setdefault("xapp_id", xapp_id)
            evt["payload"] = payload

            normalised.append(evt)
        return normalised

    def _normalise_resources(
        self,
        resources: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Return a copy of the resource sample list with canonical field names.
        Handles alternate field names sent by different RIC platforms.
        """
        normalised = []
        for raw in resources:
            sample: Dict[str, Any] = {}
            for k, v in raw.items():
                canonical = _RESOURCE_KEY_ALIASES.get(k.lower(), k)
                sample[canonical] = v
            # Guarantee numeric defaults for the fields FeatureExtractor accesses
            sample.setdefault("cpu_pct",       0.0)
            sample.setdefault("mem_mb",        0.0)
            sample.setdefault("net_rx_kbps",   0.0)
            sample.setdefault("net_tx_kbps",   0.0)
            sample.setdefault("io_read_mbps",  0.0)
            sample.setdefault("io_write_mbps", 0.0)
            normalised.append(sample)
        return normalised


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def _to_python(value: Any) -> Any:
    """Recursively convert numpy/non-JSON-serialisable types to Python natives."""
    # Import numpy lazily to avoid a hard dependency at module load
    try:
        import numpy as np  # type: ignore
        if isinstance(value, np.generic):
            return value.item()
        if isinstance(value, np.ndarray):
            return value.tolist()
    except ImportError:
        pass
    if isinstance(value, dict):
        return {k: _to_python(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_python(v) for v in value]
    return value
