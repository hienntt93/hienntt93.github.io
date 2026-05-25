#!/usr/bin/env python3
"""
Spawn xApps that connect to the live RIC Platform via HTTP.
Each xApp runs in a separate thread using the xApp SDK.

Usage:
  python scripts/run_xapps.py --benign 10 --malicious 5 --duration 120
  python scripts/run_xapps.py --benign 10 --malicious 5 --duration 120 --ric http://localhost:8001
  python scripts/run_xapps.py --benign 25 --malicious 20 --duration 600 --detection http://localhost:8003
"""
from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

import requests
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.text import Text

from xapps.benign import BENIGN_XAPP_CLASSES
from xapps.malicious import MALICIOUS_XAPP_CLASSES

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("run_xapps")
console = Console()

# ---------------------------------------------------------------------------
# HTTP RIC registration helpers
# ---------------------------------------------------------------------------

def _register_xapp(ric_url: str, xapp_id: str, role: str, version: str) -> bool:
    """Register an xApp with the live RIC platform via HTTP."""
    try:
        resp = requests.post(
            f"{ric_url}/xapps/register",
            json={"xapp_id": xapp_id, "role": role, "version": version},
            timeout=5,
        )
        return resp.status_code in (200, 201, 409)  # 409 = already registered
    except Exception:
        return False  # RIC not reachable — run in standalone mode


def _deregister_xapp(ric_url: str, xapp_id: str) -> None:
    """Deregister an xApp from the live RIC platform."""
    try:
        requests.delete(f"{ric_url}/xapps/{xapp_id}", timeout=3)
    except Exception:
        pass


def _push_telemetry(det_url: str, xapp_id: str, snapshot: Dict[str, Any]) -> None:
    """Push a telemetry snapshot to the detection engine."""
    try:
        requests.post(
            f"{det_url}/telemetry",
            json={"xapp_id": xapp_id, "snapshot": snapshot},
            timeout=3,
        )
    except Exception:
        pass


def _fetch_alerts(det_url: str) -> List[Dict[str, Any]]:
    """Fetch current detection alerts from the detection engine."""
    try:
        resp = requests.get(f"{det_url}/alerts", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            return data if isinstance(data, list) else data.get("alerts", [])
    except Exception:
        pass
    return []

# ---------------------------------------------------------------------------
# Per-xApp thread worker
# ---------------------------------------------------------------------------

class XAppWorker:
    """Wraps an xApp instance and runs its cycle loop in a daemon thread."""

    def __init__(
        self,
        xapp_cls: type,
        label: str,
        is_malicious: bool,
        ric_url: str,
        det_url: str,
        cycle_interval_s: float = 1.0,
    ) -> None:
        self.label = label
        self.is_malicious = is_malicious
        self.ric_url = ric_url
        self.det_url = det_url
        self.cycle_interval_s = cycle_interval_s

        # Instantiate the xApp (standalone mode — no live RIC API injected)
        if is_malicious:
            self.xapp = xapp_cls(
                stealth_mode=random.choice([True, False]),
                attack_intensity=random.uniform(0.4, 0.9),
            )
        else:
            self.xapp = xapp_cls()

        self.xapp_id: str = self.xapp.XAPP_ID
        self.instance_id: str = self.xapp.instance_id
        self.cycle_count: int = 0
        self.last_status: Dict[str, Any] = {}
        self.error: Optional[str] = None
        self._stop_event = threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            name=f"xapp-{self.instance_id}",
            daemon=True,
        )

    def start(self) -> None:
        _register_xapp(self.ric_url, self.xapp_id, self.xapp.ROLE, self.xapp.VERSION)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        _deregister_xapp(self.ric_url, self.xapp_id)

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def _run(self) -> None:
        while not self._stop_event.is_set():
            t0 = time.perf_counter()
            try:
                result = self.xapp.run_cycle()
                self.cycle_count += 1
                self.last_status = result or {}
            except Exception as exc:
                self.error = str(exc)
                logger.warning("xApp %s cycle error: %s", self.instance_id, exc)

            # Push telemetry to detection engine every 5 cycles
            if self.cycle_count % 5 == 0:
                _push_telemetry(self.det_url, self.xapp_id, self.xapp.snapshot())

            elapsed = time.perf_counter() - t0
            sleep_for = max(0.0, self.cycle_interval_s - elapsed)
            self._stop_event.wait(timeout=sleep_for)

# ---------------------------------------------------------------------------
# Rich live table renderer
# ---------------------------------------------------------------------------

def _build_status_table(
    workers: List[XAppWorker],
    alerts: List[Dict[str, Any]],
    elapsed_s: float,
    duration_s: float,
) -> Table:
    table = Table(
        title=f"Near-RT RIC xApp Monitor  [{elapsed_s:.0f}s / {duration_s}s]",
        show_header=True,
        header_style="bold cyan",
        expand=True,
    )
    table.add_column("xApp ID", style="dim", width=26)
    table.add_column("Type", width=10)
    table.add_column("Cycles", justify="right", width=8)
    table.add_column("CPU%", justify="right", width=7)
    table.add_column("Mem MB", justify="right", width=8)
    table.add_column("Controls", justify="right", width=9)
    table.add_column("SDL Writes", justify="right", width=10)
    table.add_column("Status", width=18)

    # Flagged xApp IDs from alerts
    flagged_ids = {a.get("xapp_id", "") for a in alerts}

    for w in workers:
        snap = w.xapp.snapshot()
        xapp_id = snap.get("xapp_id", w.xapp_id)
        kind = Text("MALICIOUS", style="bold red") if w.is_malicious else Text("benign", style="green")
        cycles_str = str(snap.get("cycle_count", w.cycle_count))
        cpu_str = f"{snap.get('cpu_pct', 0.0):.1f}"
        mem_str = f"{snap.get('mem_mb', 0.0):.0f}"
        ctrl_str = str(snap.get("control_count", 0))
        sdl_str = str(snap.get("sdl_write_count", 0))

        if xapp_id in flagged_ids:
            status = Text("ALERT", style="bold red reverse")
        elif w.error:
            status = Text(f"ERR: {w.error[:12]}", style="red")
        elif snap.get("anomaly_score", 0) > 50:
            status = Text(f"score={snap['anomaly_score']:.0f}", style="yellow")
        else:
            status = Text("OK", style="green")

        table.add_row(xapp_id, kind, cycles_str, cpu_str, mem_str,
                      ctrl_str, sdl_str, status)

    if alerts:
        table.caption = (
            f"[bold red]{len(alerts)} ACTIVE ALERT(S)[/bold red]  |  "
            + "  ".join(a.get("xapp_id", "?") for a in alerts[:5])
        )
    return table

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Spawn benign and malicious xApps against a Near-RT RIC platform.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--benign",    type=int, default=10,
                        help="Number of benign xApp instances to spawn")
    parser.add_argument("--malicious", type=int, default=5,
                        help="Number of malicious xApp instances to spawn")
    parser.add_argument("--duration",  type=float, default=120.0,
                        help="Total run duration in seconds")
    parser.add_argument("--ric",       default="http://localhost:8001",
                        help="Near-RT RIC platform base URL")
    parser.add_argument("--detection", default="http://localhost:8003",
                        help="Detection engine base URL")
    parser.add_argument("--cycle",     type=float, default=1.0,
                        help="xApp cycle interval in seconds")
    parser.add_argument("--poll",      type=float, default=10.0,
                        help="Interval between detection engine alert polls (seconds)")
    parser.add_argument("--seed",      type=int, default=None,
                        help="Random seed for reproducibility")
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    ric_url = args.ric.rstrip("/")
    det_url = args.detection.rstrip("/")

    # Check RIC reachability (non-fatal)
    try:
        resp = requests.get(f"{ric_url}/health", timeout=3)
        if resp.status_code == 200:
            console.print(f"[green]RIC platform reachable at {ric_url}[/green]")
        else:
            console.print(f"[yellow]RIC responded HTTP {resp.status_code} — running in standalone mode[/yellow]")
    except Exception:
        console.print(f"[yellow]RIC not reachable at {ric_url} — running in standalone mode[/yellow]")

    # Build xApp worker list
    n_benign = min(args.benign, len(BENIGN_XAPP_CLASSES))
    n_malicious = min(args.malicious, len(MALICIOUS_XAPP_CLASSES))

    benign_classes = random.sample(BENIGN_XAPP_CLASSES, k=n_benign)
    malicious_classes = random.sample(MALICIOUS_XAPP_CLASSES, k=n_malicious)

    workers: List[XAppWorker] = []
    for cls in benign_classes:
        workers.append(XAppWorker(cls, "benign", False, ric_url, det_url, args.cycle))
    for cls in malicious_classes:
        workers.append(XAppWorker(cls, "malicious", True, ric_url, det_url, args.cycle))

    random.shuffle(workers)

    console.print(
        f"\n[bold]Starting {n_benign} benign + {n_malicious} malicious xApps "
        f"for {args.duration:.0f}s[/bold]\n"
    )

    # Start all workers
    for w in workers:
        w.start()

    alerts: List[Dict[str, Any]] = []
    start_time = time.time()
    last_poll = start_time

    try:
        with Live(console=console, refresh_per_second=2) as live:
            while True:
                now = time.time()
                elapsed = now - start_time

                if elapsed >= args.duration:
                    break

                # Poll detection engine for alerts
                if now - last_poll >= args.poll:
                    alerts = _fetch_alerts(det_url)
                    last_poll = now

                live.update(_build_status_table(workers, alerts, elapsed, args.duration))
                time.sleep(0.5)

    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted by user[/yellow]")
    finally:
        console.print("\n[dim]Stopping all xApps...[/dim]")
        for w in workers:
            w.stop()

    # Final summary
    console.print("\n[bold cyan]== Run Summary ==[/bold cyan]")
    total_cycles = sum(w.cycle_count for w in workers)
    total_controls = sum(w.xapp.snapshot().get("control_count", 0) for w in workers)
    total_sdl = sum(w.xapp.snapshot().get("sdl_write_count", 0) for w in workers)
    console.print(f"  Total xApps       : {len(workers)}")
    console.print(f"  Benign / Malicious: {n_benign} / {n_malicious}")
    console.print(f"  Total cycles      : {total_cycles}")
    console.print(f"  Total E2 controls : {total_controls}")
    console.print(f"  Total SDL writes  : {total_sdl}")
    console.print(f"  Final alerts      : {len(alerts)}")
    if alerts:
        console.print("\n[bold red]Flagged xApps:[/bold red]")
        for a in alerts:
            console.print(f"  - {a.get('xapp_id', '?')}  score={a.get('score', '?')}")


if __name__ == "__main__":
    main()
