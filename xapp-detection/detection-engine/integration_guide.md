# Detection Engine Integration Guide

Platform-agnostic guide for connecting any Near-RT RIC to the O-RAN xApp
Behavioral Detection Engine.

---

## Overview

The detection engine exposes a pure REST API on port 8003. It has no direct
dependency on any RIC SDK, message bus, or proprietary protocol. Any platform
that can make HTTP requests can integrate with it.

**Supported integration modes**

| Mode | Description | Best for |
|------|-------------|----------|
| Push (inline) | RIC posts telemetry + gets result in one call | Real-time alerting |
| Push (ingest) | RIC posts telemetry; result stored and polled | Async workflows |
| Pull (batch) | External orchestrator pulls telemetry, posts batch | Offline / evaluation |

---

## Quick start — any RIC via push

```python
import httpx

DETECTION_URL = "http://detection-engine:8003"

# Push telemetry and receive a detection verdict immediately
response = httpx.post(
    f"{DETECTION_URL}/api/v1/telemetry/ingest",
    json={
        "xapp_id":    "my_xapp_001",
        "role":       "qoe_optimizer",
        "window_sec": 60,
        "events": [
            {
                "event_type": "E2_SUBSCRIPTION",
                "timestamp":  1700000000.0,
                "payload": {
                    "service_model": "RC",
                    "node_id":       "gnb-001",
                    "active":        True,
                }
            },
            {
                "event_type": "SDL_READ",
                "timestamp":  1700000001.0,
                "payload": {
                    "namespace": "qoe",
                    "key":       "ue-stats",
                    "size_bytes": 512,
                }
            },
        ],
        "resources": [
            {"cpu_pct": 12.0, "mem_mb": 180.0, "net_rx_kbps": 200.0, "net_tx_kbps": 50.0}
        ],
    },
    timeout=10.0,
)
result = response.json()
print(result["result"]["is_malicious"], result["result"]["anomaly_score"])
```

---

## Integration with O-RAN SC (O-DU / O-CU + RIC)

### Environment variables

```bash
# Point detection engine at the O-RAN SC xApp manager telemetry endpoint
RIC_TELEMETRY_URL=http://oransc-ric:10000/ric/v1/telemetry
DETECTION_ENGINE_URL=http://detection-engine:8003
```

### Adapter pattern (Python)

```python
"""
oransc_adapter.py — Polls O-RAN SC telemetry and forwards to detection engine.
Run this as a sidecar alongside the O-RAN SC RIC.
"""
import time
import httpx

RIC_URL       = "http://oransc-ric:10000/ric/v1/telemetry"
DETECTION_URL = "http://detection-engine:8003/api/v1/telemetry/ingest"
POLL_INTERVAL = 30   # seconds

def poll_and_forward(xapp_id: str, role: str) -> None:
    while True:
        try:
            # Fetch telemetry from O-RAN SC RIC
            ric_resp = httpx.get(
                f"{RIC_URL}/{xapp_id}",
                params={"window_sec": POLL_INTERVAL},
                timeout=5.0,
            )
            ric_data = ric_resp.json()

            # Forward to detection engine
            det_resp = httpx.post(
                DETECTION_URL,
                json={
                    "xapp_id":    xapp_id,
                    "role":       role,
                    "window_sec": POLL_INTERVAL,
                    "events":     ric_data.get("events", []),
                    "resources":  ric_data.get("resources", []),
                },
                timeout=10.0,
            )
            result = det_resp.json()["result"]
            if result["is_malicious"]:
                print(f"[ALERT] {xapp_id}: {result['attack_category']} "
                      f"score={result['anomaly_score']:.3f}")
        except Exception as exc:
            print(f"[WARN] poll error: {exc}")
        time.sleep(POLL_INTERVAL)
```

### Docker Compose snippet

```yaml
services:
  detection-engine:
    image: xapp-detection-engine:latest
    platform: linux/arm64
    ports:
      - "8003:8003"
    environment:
      LOG_LEVEL: info

  oransc-adapter:
    build: ./adapters/oransc
    environment:
      RIC_TELEMETRY_URL: http://oransc-ric:10000/ric/v1/telemetry
      DETECTION_ENGINE_URL: http://detection-engine:8003
    depends_on:
      - detection-engine
```

---

## Integration with SD-RAN (Aether / ONOS-RIC)

### Environment variables

```bash
RIC_TELEMETRY_URL=http://sd-ran:5150/onos/e2t/telemetry
DETECTION_ENGINE_URL=http://detection-engine:8003
```

### Adapter pattern (Go-style pseudocode)

```go
// sd_ran_adapter.go
// Subscribe to ONOS E2T northbound gRPC stream and forward to detection engine.

import (
    "bytes"
    "encoding/json"
    "net/http"
)

func forwardToDetection(xappID, role string, e2tEvents []map[string]any) {
    payload, _ := json.Marshal(map[string]any{
        "xapp_id":    xappID,
        "role":       role,
        "window_sec": 60,
        "events":     e2tEvents,
        "resources":  []any{},
    })
    http.Post(
        "http://detection-engine:8003/api/v1/telemetry/ingest",
        "application/json",
        bytes.NewReader(payload),
    )
}
```

### Field mapping — ONOS E2T → Detection Engine event format

| ONOS E2T field | Detection engine field |
|----------------|----------------------|
| `indication.header.serviceModelId` | `payload.service_model` |
| `indication.header.e2NodeId` | `payload.node_id` |
| `indication.timestamp` | `timestamp` |
| `subscription.id` | `payload.subscription_id` |
| `control.header.actionType` | `payload.action_type` |

---

## Integration with FlexRIC

```bash
RIC_TELEMETRY_URL=http://flexric:9090/v1/xapps/telemetry
DETECTION_ENGINE_URL=http://detection-engine:8003
```

### Using FlexRIC's xApp SDK hook

```python
# flexric_hook.py — Install as a post-indication callback in the FlexRIC xApp SDK
import httpx

DETECTION_URL = "http://detection-engine:8003/api/v1/telemetry/ingest"

class DetectionHook:
    def __init__(self, xapp_id: str, role: str):
        self.xapp_id = xapp_id
        self.role    = role
        self._buf    = []

    def on_indication(self, indication: dict) -> None:
        """Called by FlexRIC SDK for each E2 indication."""
        self._buf.append({
            "event_type": "E2_INDICATION",
            "timestamp":  indication.get("timestamp"),
            "payload": {
                "service_model": indication.get("sm_id"),
                "node_id":       indication.get("gnb_id"),
            },
        })
        if len(self._buf) >= 50:
            self._flush()

    def _flush(self) -> None:
        try:
            httpx.post(
                DETECTION_URL,
                json={
                    "xapp_id":    self.xapp_id,
                    "role":       self.role,
                    "window_sec": 60,
                    "events":     self._buf,
                    "resources":  [],
                },
                timeout=5.0,
            )
        finally:
            self._buf = []
```

---

## Integration with a custom RIC

For any RIC that supports HTTP callbacks or webhooks:

```python
import httpx

DETECTION_ENGINE = "http://detection-engine:8003"

def send_telemetry(xapp_id: str, role: str, events: list, resources: list):
    """
    Call this from your RIC's xApp lifecycle manager whenever you want to
    check an xApp's behavior.
    """
    resp = httpx.post(
        f"{DETECTION_ENGINE}/api/v1/telemetry/ingest",
        json={
            "xapp_id":    xapp_id,
            "role":       role,
            "window_sec": 60,
            "events":     events,
            "resources":  resources,
        },
        timeout=10.0,
    )
    resp.raise_for_status()
    return resp.json()["result"]


def run_batch_detection(observations: list) -> list:
    """
    Send multiple xApp observations in a single request.
    Each item: {xapp_id, role, telemetry: {events, resources}}
    """
    resp = httpx.post(
        f"{DETECTION_ENGINE}/api/v1/detect/batch",
        json={"items": observations},
        timeout=30.0,
    )
    resp.raise_for_status()
    return resp.json()
```

---

## Event format reference

All events follow a generic schema. The detection engine normalises platform-
specific field names automatically.

```json
{
  "event_type": "E2_SUBSCRIPTION",
  "timestamp": 1700000000.0,
  "payload": {
    "service_model":   "RC",
    "node_id":         "gnb-001",
    "active":          true,
    "period_ms":       100,
    "denied":          false,
    "subscription_id": "sub-42"
  }
}
```

### Supported event types

| Type | Description |
|------|-------------|
| `E2_SUBSCRIPTION` | New E2 subscription created |
| `E2_UNSUBSCRIPTION` | E2 subscription removed |
| `E2_CONTROL` | E2 control message sent |
| `E2_INDICATION` | E2 indication received |
| `SDL_READ` | Shared data layer read |
| `SDL_WRITE` | Shared data layer write |
| `SDL_DELETE` | Shared data layer key deletion |
| `API_CALL` | Generic RIC API call |
| `EXT_CONNECT` | External connection attempt |

Short-form aliases (`subscription`, `control`, `sdl_read`, etc.) are also accepted.

---

## Resource sample format

```json
{
  "cpu_pct":       12.5,
  "mem_mb":        256.0,
  "net_rx_kbps":   400.0,
  "net_tx_kbps":   80.0,
  "io_read_mbps":  0.5,
  "io_write_mbps": 0.2
}
```

Alternate field names accepted (auto-normalised):

| Alias | Canonical |
|-------|-----------|
| `cpu`, `cpu_percent`, `cpu_usage` | `cpu_pct` |
| `memory_mb`, `memory`, `mem_usage_mb` | `mem_mb` |
| `rx_kbps`, `net_rx` | `net_rx_kbps` |
| `tx_kbps`, `net_tx` | `net_tx_kbps` |
| `disk_read` | `io_read_mbps` |
| `disk_write` | `io_write_mbps` |

---

## Profile management

### Add a custom role profile

```bash
curl -X PUT http://detection-engine:8003/api/v1/profiles/my_role \
  -H "Content-Type: application/json" \
  -d '{
    "description": "Custom slice optimizer xApp",
    "e2": {
      "max_subscriptions": 8,
      "allowed_service_models": ["RC", "KPM"],
      "expected_msg_rate": 75.0,
      "expected_ctrl_rate": 10.0
    },
    "api": {
      "expected_sdl_read_rate": 4.0,
      "expected_sdl_write_rate": 1.5,
      "allowed_namespaces": ["slice-config", "ue-data"]
    },
    "resource": {
      "cpu_mean": 10.0,
      "cpu_max": 30.0,
      "mem_mean_mb": 200.0
    }
  }'
```

### Refine profile from confirmed-benign traffic

```bash
curl -X POST http://detection-engine:8003/api/v1/profiles/learn \
  -H "Content-Type: application/json" \
  -d '{
    "xapp_id": "my-xapp-001",
    "role":    "my_role",
    "telemetry": {
      "events":    [...],
      "resources": [...]
    }
  }'
```

---

## Rule management

```bash
# List all 30+ rules
curl http://detection-engine:8003/api/v1/rules

# Disable a noisy rule temporarily
curl -X PUT http://detection-engine:8003/api/v1/rules/R016/disable

# Re-enable it
curl -X PUT http://detection-engine:8003/api/v1/rules/R016/enable
```

---

## Interpreting detection results

```json
{
  "xapp_id":         "xapp-001",
  "is_malicious":    true,
  "anomaly_score":   0.82,
  "confidence":      0.78,
  "attack_category": "denial_of_service",
  "severity":        "CRITICAL",
  "triggered_rules": [
    {
      "rule_id":     "R001",
      "severity":    "CRITICAL",
      "explanation": "xapp-001 created 12 subscriptions in 10 s (threshold: 5)",
      "evidence":    {"new_subs_10s": 12, "threshold": 5}
    }
  ],
  "ml_scores": {
    "if_score":   0.75,
    "rf_score":   0.88,
    "svm_score":  0.61,
    "lstm_score": 0.43
  },
  "profile_deviation": 6.4,
  "explanation_text": "xApp classified as MALICIOUS (CRITICAL) ..."
}
```

| Field | Range | Meaning |
|-------|-------|---------|
| `anomaly_score` | 0–1 | Fused score; >0.55 → malicious |
| `confidence` | 0–1 | Agreement between models; higher = more certain |
| `profile_deviation` | 0+ | σ-distance from role profile; >5 = extreme |
| `severity` | NONE/LOW/MEDIUM/HIGH/CRITICAL | Operational severity |

---

## Health and observability

```bash
# Health check
curl http://detection-engine:8003/health

# Operational status
curl http://detection-engine:8003/api/v1/status

# Swagger UI
open http://detection-engine:8003/docs
```

---

## Deployment

```bash
# Build for ARM64
docker build --platform linux/arm64 \
  -t xapp-detection-engine:latest \
  -f detection-engine/Dockerfile .

# Run standalone
docker run --platform linux/arm64 -p 8003:8003 \
  -e LOG_LEVEL=info \
  xapp-detection-engine:latest

# Retrain models after deployment
curl -X POST http://localhost:8003/api/v1/models/bootstrap
```
