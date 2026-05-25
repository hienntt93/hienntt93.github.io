"""
Flask-based monitoring dashboard for O-RAN xApp security detection.

Provides a real-time web UI showing xApp statuses, detection alerts,
telemetry graphs, SHAP explanations, rule triggers, and ablation results.
Also exposes a REST API for programmatic access.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from flask import Flask, jsonify, render_template_string, request, abort
from flask_cors import CORS  # type: ignore

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# In-memory state store (replace with Redis / DB in production)
# ---------------------------------------------------------------------------

_lock = threading.Lock()

# xapp_id -> dict with keys: status, confidence, last_seen, telemetry_history, explanation, rules
_xapp_state: Dict[str, Dict[str, Any]] = {}
_alert_feed: Deque[Dict[str, Any]] = deque(maxlen=500)
_ablation_results: List[Dict[str, Any]] = []
_metrics_payload: Dict[str, Any] = {}


def _now() -> float:
    return time.time()


def update_xapp(
    xapp_id: str,
    status: str,
    confidence: float,
    telemetry: Dict[str, float],
    explanation: Optional[Dict[str, Any]] = None,
    rules: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Update in-memory state for one xApp. Thread-safe."""
    with _lock:
        if xapp_id not in _xapp_state:
            _xapp_state[xapp_id] = {
                "xapp_id": xapp_id,
                "status": "benign",
                "confidence": 0.0,
                "first_seen": _now(),
                "last_seen": _now(),
                "telemetry_history": deque(maxlen=60),
                "explanation": None,
                "rules": [],
            }
        state = _xapp_state[xapp_id]
        prev_status = state["status"]
        state["status"] = status
        state["confidence"] = confidence
        state["last_seen"] = _now()
        state["telemetry_history"].append({"t": _now(), **telemetry})
        if explanation:
            state["explanation"] = explanation
        if rules:
            state["rules"] = rules

        # Raise alert on status escalation
        if prev_status != status and status in ("suspicious", "malicious"):
            _alert_feed.appendleft({
                "alert_id": f"{xapp_id}_{int(_now())}",
                "xapp_id": xapp_id,
                "timestamp": _now(),
                "severity": status,
                "confidence": confidence,
                "message": (
                    f"xApp '{xapp_id}' transitioned from {prev_status} → {status} "
                    f"(confidence {confidence:.1%})"
                ),
            })


def ingest_metrics(payload: Dict[str, Any]) -> None:
    """Store the latest system-wide metrics payload."""
    global _metrics_payload
    with _lock:
        _metrics_payload = payload


def ingest_ablation(results: List[Dict[str, Any]]) -> None:
    """Store ablation study results."""
    global _ablation_results
    with _lock:
        _ablation_results = results


# ---------------------------------------------------------------------------
# Flask application
# ---------------------------------------------------------------------------

app = Flask(__name__)
CORS(app)
app.config["JSON_SORT_KEYS"] = False


# ---------------------------------------------------------------------------
# REST API
# ---------------------------------------------------------------------------

@app.route("/api/status")
def api_status():
    """Return current status for all monitored xApps."""
    with _lock:
        rows = [
            {
                "xapp_id": s["xapp_id"],
                "status": s["status"],
                "confidence": round(s["confidence"], 4),
                "last_seen": s["last_seen"],
                "uptime_sec": round(_now() - s["first_seen"], 1),
            }
            for s in _xapp_state.values()
        ]
    rows.sort(key=lambda r: r["confidence"], reverse=True)
    return jsonify({"timestamp": _now(), "xapps": rows, "total": len(rows)})


@app.route("/api/alerts")
def api_alerts():
    """Return recent detection alerts."""
    limit = min(int(request.args.get("limit", 50)), 500)
    with _lock:
        alerts = list(_alert_feed)[:limit]
    return jsonify({"timestamp": _now(), "count": len(alerts), "alerts": alerts})


@app.route("/api/xapp/<xapp_id>/telemetry")
def api_xapp_telemetry(xapp_id: str):
    """Return telemetry time-series for a specific xApp."""
    with _lock:
        state = _xapp_state.get(xapp_id)
    if not state:
        abort(404, description=f"xApp '{xapp_id}' not found")
    history = list(state["telemetry_history"])
    return jsonify({
        "xapp_id": xapp_id,
        "status": state["status"],
        "n_points": len(history),
        "telemetry": history,
    })


@app.route("/api/xapp/<xapp_id>/explanation")
def api_xapp_explanation(xapp_id: str):
    """Return the latest SHAP explanation for a specific xApp."""
    with _lock:
        state = _xapp_state.get(xapp_id)
    if not state:
        abort(404, description=f"xApp '{xapp_id}' not found")
    return jsonify({
        "xapp_id": xapp_id,
        "status": state["status"],
        "explanation": state.get("explanation"),
        "rules": state.get("rules", []),
    })


@app.route("/api/xapp/<xapp_id>/rules")
def api_xapp_rules(xapp_id: str):
    """Return the fired rules for a specific xApp."""
    with _lock:
        state = _xapp_state.get(xapp_id)
    if not state:
        abort(404, description=f"xApp '{xapp_id}' not found")
    return jsonify({"xapp_id": xapp_id, "rules": state.get("rules", [])})


@app.route("/api/metrics")
def api_metrics():
    """Return the latest system-wide evaluation metrics."""
    with _lock:
        payload = dict(_metrics_payload)
    return jsonify(payload)


@app.route("/api/ablation")
def api_ablation():
    """Return ablation study results table."""
    with _lock:
        results = list(_ablation_results)
    return jsonify({"timestamp": _now(), "results": results})


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """
    Ingest a batch of xApp detection results from the detection engine.

    Expected JSON body:
    {
      "xapps": [
        {
          "xapp_id": "...",
          "status": "benign|suspicious|malicious",
          "confidence": 0.95,
          "telemetry": {...},
          "explanation": {...},   // optional
          "rules": [...]          // optional
        }
      ]
    }
    """
    data = request.get_json(force=True, silent=True)
    if not data or "xapps" not in data:
        abort(400, description="Missing 'xapps' field")
    for rec in data["xapps"]:
        update_xapp(
            xapp_id=rec["xapp_id"],
            status=rec.get("status", "benign"),
            confidence=float(rec.get("confidence", 0.0)),
            telemetry=rec.get("telemetry", {}),
            explanation=rec.get("explanation"),
            rules=rec.get("rules"),
        )
    return jsonify({"ok": True, "ingested": len(data["xapps"])})


@app.route("/api/health")
def api_health():
    return jsonify({"status": "ok", "timestamp": _now()})


# ---------------------------------------------------------------------------
# HTML dashboard
# ---------------------------------------------------------------------------

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta http-equiv="refresh" content="10"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>O-RAN xApp Security Dashboard</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body  { font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #e0e0e0; }
    header{ background: #1a1d27; padding: 14px 24px; display: flex;
            align-items: center; justify-content: space-between;
            border-bottom: 2px solid #2e3250; }
    header h1 { font-size: 1.3rem; color: #7eb8f7; }
    .ts   { font-size: .75rem; color: #888; }
    main  { padding: 16px 24px; }
    section { margin-bottom: 24px; }
    h2    { font-size: 1rem; color: #aac4ff; margin-bottom: 8px;
            text-transform: uppercase; letter-spacing: .05em; }
    table { width: 100%; border-collapse: collapse; font-size: .82rem; }
    th, td{ padding: 7px 10px; border-bottom: 1px solid #2a2d3e; text-align: left; }
    th    { background: #1e2133; color: #8ca6d4; }
    tr:hover { background: #1c1f30; }
    .badge{ display: inline-block; padding: 2px 8px; border-radius: 10px;
            font-size: .74rem; font-weight: 600; }
    .benign    { background: #1a3a2a; color: #4ade80; }
    .suspicious{ background: #3b2a00; color: #fbbf24; }
    .malicious { background: #3a0a0a; color: #f87171; }
    .alert-row { padding: 8px 12px; margin-bottom: 6px; border-radius: 6px;
                 background: #1a1d27; border-left: 4px solid #888; }
    .alert-row.malicious  { border-color: #f87171; }
    .alert-row.suspicious { border-color: #fbbf24; }
    .alert-msg { font-size: .82rem; }
    .alert-ts  { font-size: .70rem; color: #666; }
    .conf-bar-wrap { width: 80px; background: #2a2d3e; border-radius: 4px;
                     height: 8px; display: inline-block; vertical-align: middle; }
    .conf-bar { height: 8px; border-radius: 4px; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .card { background: #1a1d27; border: 1px solid #2a2d3e; border-radius: 8px;
            padding: 14px; }
    .card h3 { font-size: .85rem; color: #7eb8f7; margin-bottom: 8px; }
    pre  { font-size: .72rem; color: #b0c4de; white-space: pre-wrap; }
    .summary-nums { display: flex; gap: 24px; margin-bottom: 12px; }
    .num-box { text-align: center; }
    .num-box .n { font-size: 1.8rem; font-weight: 700; }
    .num-box .l { font-size: .72rem; color: #888; }
    .green { color: #4ade80; } .yellow { color: #fbbf24; } .red { color: #f87171; }
    .ablation-table td, .ablation-table th { font-size: .78rem; }
    @media(max-width:700px){ .grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
<header>
  <h1>O-RAN xApp Security Monitor</h1>
  <span class="ts" id="ts">Loading...</span>
</header>
<main>

  <!-- Summary numbers -->
  <section>
    <div class="summary-nums" id="summary-nums">
      <div class="num-box"><div class="n green" id="n-benign">-</div><div class="l">Benign</div></div>
      <div class="num-box"><div class="n yellow" id="n-suspicious">-</div><div class="l">Suspicious</div></div>
      <div class="num-box"><div class="n red" id="n-malicious">-</div><div class="l">Malicious</div></div>
      <div class="num-box"><div class="n" id="n-total">-</div><div class="l">Total xApps</div></div>
    </div>
  </section>

  <!-- xApp status table -->
  <section>
    <h2>xApp Status</h2>
    <table id="xapp-table">
      <thead><tr>
        <th>xApp ID</th><th>Status</th><th>Confidence</th><th>Last Seen</th><th>Uptime</th>
      </tr></thead>
      <tbody id="xapp-tbody"><tr><td colspan="5">Loading...</td></tr></tbody>
    </table>
  </section>

  <div class="grid">
    <!-- Alert feed -->
    <section>
      <h2>Detection Alerts</h2>
      <div id="alert-feed"><p style="color:#666">No alerts.</p></div>
    </section>

    <!-- Explanation panel -->
    <section>
      <h2>Latest Explanation</h2>
      <div class="card" id="explanation-panel">
        <p style="color:#666">Select an xApp row to view its SHAP explanation.</p>
      </div>
    </section>
  </div>

  <!-- Ablation results -->
  <section>
    <h2>Ablation Study Results</h2>
    <table class="ablation-table" id="ablation-table">
      <thead><tr>
        <th>Variant</th><th>F1</th><th>Precision</th><th>Recall</th>
        <th>AUC-ROC</th><th>FPR</th><th>Latency (ms)</th><th>CPU %</th>
      </tr></thead>
      <tbody id="ablation-tbody"><tr><td colspan="8">No ablation data loaded.</td></tr></tbody>
    </table>
  </section>

</main>

<script>
const fmtTs = ts => ts ? new Date(ts*1000).toLocaleTimeString() : '—';
const fmtUptime = sec => {
  if (sec < 60) return sec.toFixed(0) + 's';
  return (sec/60).toFixed(1) + 'm';
};
const badge = s => `<span class="badge ${s}">${s}</span>`;
const confBar = v => {
  const pct = Math.round(v*100);
  const col = v>=0.7?'#f87171':v>=0.4?'#fbbf24':'#4ade80';
  return `<div class="conf-bar-wrap"><div class="conf-bar" style="width:${pct}%;background:${col}"></div></div> ${pct}%`;
};

async function loadStatus(){
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    document.getElementById('ts').textContent = 'Updated: ' + fmtTs(d.timestamp);
    const benign = d.xapps.filter(x=>x.status==='benign').length;
    const susp   = d.xapps.filter(x=>x.status==='suspicious').length;
    const mal    = d.xapps.filter(x=>x.status==='malicious').length;
    document.getElementById('n-benign').textContent    = benign;
    document.getElementById('n-suspicious').textContent = susp;
    document.getElementById('n-malicious').textContent = mal;
    document.getElementById('n-total').textContent     = d.total;
    const tbody = document.getElementById('xapp-tbody');
    tbody.innerHTML = d.xapps.map(x=>`
      <tr onclick="loadExplanation('${x.xapp_id}')" style="cursor:pointer">
        <td><code>${x.xapp_id}</code></td>
        <td>${badge(x.status)}</td>
        <td>${confBar(x.confidence)}</td>
        <td>${fmtTs(x.last_seen)}</td>
        <td>${fmtUptime(x.uptime_sec)}</td>
      </tr>`).join('');
  } catch(e){ console.warn('status error', e); }
}

async function loadAlerts(){
  try {
    const r = await fetch('/api/alerts?limit=20');
    const d = await r.json();
    const feed = document.getElementById('alert-feed');
    if (!d.alerts.length){ feed.innerHTML='<p style="color:#666">No alerts.</p>'; return; }
    feed.innerHTML = d.alerts.map(a=>`
      <div class="alert-row ${a.severity}">
        <div class="alert-msg">${a.message}</div>
        <div class="alert-ts">${fmtTs(a.timestamp)} &bull; id: ${a.alert_id}</div>
      </div>`).join('');
  } catch(e){ console.warn('alerts error', e); }
}

async function loadExplanation(xappId){
  try {
    const r = await fetch('/api/xapp/'+xappId+'/explanation');
    const d = await r.json();
    const panel = document.getElementById('explanation-panel');
    const exp = d.explanation;
    if (!exp){ panel.innerHTML='<p style="color:#666">No explanation available.</p>'; return; }
    const featRows = (exp.top_features||[]).map(f=>`
      <tr>
        <td>${f.feature}</td>
        <td style="color:${f.shap_value>0?'#f87171':'#4ade80'}">${(f.shap_value>0?'+':'')+f.shap_value.toFixed(4)}</td>
        <td>${f.value.toFixed(3)}</td>
        <td><span class="badge ${f.impact}">${f.impact}</span></td>
      </tr>`).join('');
    panel.innerHTML = `
      <h3>${xappId} — ${badge(exp.prediction||d.status)}</h3>
      <p style="margin:6px 0;font-size:.78rem;color:#9ab">${exp.summary||''}</p>
      <table style="margin-top:8px"><thead><tr>
        <th>Feature</th><th>SHAP</th><th>Value</th><th>Impact</th>
      </tr></thead><tbody>${featRows}</tbody></table>
      ${(exp.counterfactuals||[]).length?`
        <p style="margin-top:10px;font-size:.78rem;color:#fbbf24">
        Counterfactuals: ${exp.counterfactuals.map(c=>
          c.feature+' ('+c.action+')'
        ).join(' | ')}</p>`:''}
      <details style="margin-top:8px"><summary style="font-size:.75rem;color:#666;cursor:pointer">Why malicious?</summary>
        <ul style="margin-top:6px;padding-left:16px;font-size:.75rem;color:#b0b0b0">
          ${(exp.why_malicious||[]).map(w=>`<li>${w}</li>`).join('')}
        </ul>
      </details>
      ${(d.rules||[]).length?`
        <details style="margin-top:8px"><summary style="font-size:.75rem;color:#666;cursor:pointer">Rules fired (${d.rules.length})</summary>
          <ul style="margin-top:6px;padding-left:16px;font-size:.75rem;color:#b0b0b0">
            ${d.rules.map(r=>`<li>[${r.severity}] ${r.rule_name}: ${r.explanation}</li>`).join('')}
          </ul>
        </details>`:''
      }`;
  } catch(e){ console.warn('explanation error', e); }
}

async function loadAblation(){
  try {
    const r = await fetch('/api/ablation');
    const d = await r.json();
    const tbody = document.getElementById('ablation-tbody');
    if (!d.results.length){ return; }
    tbody.innerHTML = d.results.map(row=>`
      <tr>
        <td>${row.variant_name||row.variant||'—'}</td>
        <td>${(row.f1||0).toFixed(4)}</td>
        <td>${(row.precision||0).toFixed(4)}</td>
        <td>${(row.recall||0).toFixed(4)}</td>
        <td>${(row.auc_roc||0).toFixed(4)}</td>
        <td>${(row.fpr||0).toFixed(4)}</td>
        <td>${(row.mean_latency_ms||0).toFixed(1)}</td>
        <td>${(row.cpu_overhead_pct||0).toFixed(1)}</td>
      </tr>`).join('');
  } catch(e){ console.warn('ablation error', e); }
}

async function refresh(){
  await Promise.all([loadStatus(), loadAlerts(), loadAblation()]);
}

refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>"""


@app.route("/")
@app.route("/dashboard")
def dashboard():
    return render_template_string(_DASHBOARD_HTML)


# ---------------------------------------------------------------------------
# Background demo data injector (used when running standalone)
# ---------------------------------------------------------------------------

def _inject_demo_data() -> None:
    """Periodically inject synthetic xApp data for demo purposes."""
    import random
    import math

    rng = random.Random(42)
    xapp_ids = [
        "qoe_optimizer_01", "load_balancer_01", "handover_ctrl_01",
        "interference_mgr_01", "energy_saver_01", "slice_mgr_01",
        "anomaly_detector_01", "congestion_ctrl_01", "coverage_optimizer_01",
        "ue_tracker_01", "malicious_recon_01", "malicious_exfil_01",
    ]
    t = 0
    while True:
        for xapp_id in xapp_ids:
            is_mal = "malicious" in xapp_id
            if is_mal:
                status = "malicious" if t > 30 else "benign"
                conf = rng.uniform(0.72, 0.98) if t > 30 else rng.uniform(0.0, 0.3)
            else:
                conf = rng.uniform(0.0, 0.25)
                status = "benign"

            telemetry = {
                "cpu_pct": rng.uniform(70, 95) if is_mal else rng.uniform(1, 8),
                "mem_mb": rng.uniform(800, 1200) if is_mal else rng.uniform(60, 200),
                "net_kbps": rng.uniform(4000, 7000) if is_mal else rng.uniform(50, 500),
                "e2_control_rate": rng.uniform(18, 30) if is_mal else rng.uniform(0.1, 1),
            }
            explanation = {
                "prediction": status,
                "confidence": conf,
                "summary": (
                    f"xApp '{xapp_id}' shows {'abnormal' if is_mal else 'normal'} behaviour."
                ),
                "top_features": [
                    {"feature": "cpu_pct", "shap_value": 0.35 if is_mal else -0.05,
                     "value": telemetry["cpu_pct"], "impact": "high" if is_mal else "low"},
                ],
                "why_malicious": (
                    ["[HIGH] CPU usage is 85% (higher than normal), contributing +0.35."]
                    if is_mal else ["No strong malicious indicators detected."]
                ),
                "counterfactuals": (
                    [{"feature": "cpu_pct", "current": telemetry["cpu_pct"],
                      "required": 12.0, "action": "reduce by 73"}]
                    if is_mal else []
                ),
            } if is_mal or rng.random() > 0.5 else None

            update_xapp(
                xapp_id=xapp_id,
                status=status,
                confidence=conf,
                telemetry=telemetry,
                explanation=explanation,
            )
        t += 10
        time.sleep(10)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def create_app(demo_mode: bool = False) -> Flask:
    """Application factory."""
    if demo_mode:
        t = threading.Thread(target=_inject_demo_data, daemon=True)
        t.start()
        logger.info("Demo data injector started")
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = int(os.environ.get("DASHBOARD_PORT", 8080))
    demo = os.environ.get("DEMO_MODE", "1") == "1"
    application = create_app(demo_mode=demo)
    logger.info("Starting dashboard on port %d (demo=%s)", port, demo)
    application.run(host="0.0.0.0", port=port, debug=False, threaded=True)
