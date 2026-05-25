#!/usr/bin/env python3
"""
Experiment runner for Context-Aware Behavioral Detection of Malicious xApps.

Modes:
  quick    – 10 xApps (6 benign + 4 malicious), 60 s
  standard – 35 xApps (20 benign + 15 malicious), 300 s
  full     – 50 xApps (30 benign + 20 malicious), 600 s

Usage:
  python scripts/run_experiment.py --mode quick
  python scripts/run_experiment.py --mode full --seed 42 --output results/
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TimeElapsedColumn

console = Console()

MODES = {
    "quick":    {"n_benign": 6,  "n_malicious": 4,  "duration_sec": 60,  "eval_interval": 5},
    "standard": {"n_benign": 20, "n_malicious": 15, "duration_sec": 300, "eval_interval": 10},
    "full":     {"n_benign": 30, "n_malicious": 20, "duration_sec": 600, "eval_interval": 15},
}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="xApp Malicious Detection Experiment Runner")
    p.add_argument("--mode", choices=list(MODES), default="quick",
                   help="Experiment scale (default: quick)")
    p.add_argument("--seed", type=int, default=42, help="Random seed")
    p.add_argument("--output", default="results", help="Output directory")
    p.add_argument("--no-dashboard", action="store_true",
                   help="Skip launching the web dashboard")
    p.add_argument("--detection-threshold", type=float, default=0.55,
                   help="Anomaly score threshold for malicious classification")
    return p.parse_args()


def run_experiment(args: argparse.Namespace) -> dict:
    cfg = MODES[args.mode]
    n_benign = cfg["n_benign"]
    n_malicious = cfg["n_malicious"]
    duration_sec = cfg["duration_sec"]
    eval_interval = cfg["eval_interval"]

    console.rule(f"[bold cyan]xApp Malicious Detection — mode={args.mode}[/]")
    console.print(f"  xApps: {n_benign} benign + {n_malicious} malicious = "
                  f"{n_benign+n_malicious} total")
    console.print(f"  Duration: {duration_sec}s   Eval interval: {eval_interval}s")
    console.print(f"  Seed: {args.seed}   Threshold: {args.detection_threshold}")
    console.print()

    # ── Bootstrap infrastructure ────────────────────────────────────────────
    from core.ric import SimulationRIC
    from xapps.registry import XAppRegistry
    from detection.detector import DetectionEngine
    from detection.fusion import TelemetryFusion

    ric = SimulationRIC()
    registry = XAppRegistry(ric)
    fusion = TelemetryFusion(decision_threshold=args.detection_threshold)
    engine = DetectionEngine(ric, detection_window_sec=max(eval_interval * 2, 20))

    # ── Spawn xApps ─────────────────────────────────────────────────────────
    console.print("[bold]Spawning xApps …[/]")
    xapps = registry.create_experiment_set(
        n_benign=n_benign,
        n_malicious=n_malicious,
        seed=args.seed,
    )
    meta = registry.export_metadata()
    ground_truth = {m["xapp_id"]: m["is_malicious"] for m in meta}

    console.print(f"  Spawned {len(xapps)} xApps  "
                  f"(ground truth: {sum(ground_truth.values())} malicious)\n")

    # ── Main experiment loop ─────────────────────────────────────────────────
    start_time = time.time()
    end_time = start_time + duration_sec
    cycle = 0
    all_results: dict = {}

    tp = fp = tn = fn = 0

    with Progress(
        SpinnerColumn(),
        "[progress.description]{task.description}",
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            f"Running {duration_sec}s experiment …", total=duration_sec
        )

        while time.time() < end_time:
            cycle += 1
            elapsed = time.time() - start_time
            progress.update(task, completed=int(elapsed))

            # Run one cycle for every xApp
            for xapp in xapps:
                try:
                    xapp.run_cycle()
                except Exception:
                    pass

            # Evaluate every `eval_interval` seconds
            if cycle % max(1, eval_interval) == 0:
                results = engine.evaluate_all()
                all_results = results          # keep latest

                # Accumulate confusion-matrix counts
                tp = fp = tn = fn = 0
                for xid, result in results.items():
                    is_mal_pred = result.is_malicious
                    is_mal_true = ground_truth.get(xid, False)
                    if is_mal_true and is_mal_pred:
                        tp += 1
                    elif not is_mal_true and is_mal_pred:
                        fp += 1
                    elif is_mal_true and not is_mal_pred:
                        fn += 1
                    else:
                        tn += 1

            time.sleep(1)

    elapsed_total = time.time() - start_time

    # ── Final evaluation pass ────────────────────────────────────────────────
    all_results = engine.evaluate_all()
    tp = fp = tn = fn = 0
    for xid, result in all_results.items():
        is_mal_pred = result.is_malicious
        is_mal_true = ground_truth.get(xid, False)
        if is_mal_true and is_mal_pred:
            tp += 1
        elif not is_mal_true and is_mal_pred:
            fp += 1
        elif is_mal_true and not is_mal_pred:
            fn += 1
        else:
            tn += 1

    precision = tp / max(tp + fp, 1)
    recall    = tp / max(tp + fn, 1)
    f1        = 2 * precision * recall / max(precision + recall, 1e-9)
    fpr       = fp / max(fp + tn, 1)

    # ── Print results table ──────────────────────────────────────────────────
    console.print()
    console.rule("[bold green]Results[/]")

    t = Table(title="Detection Summary", show_lines=True)
    t.add_column("xApp ID", style="cyan")
    t.add_column("Role")
    t.add_column("Ground Truth")
    t.add_column("Predicted")
    t.add_column("Score")
    t.add_column("Category")
    t.add_column("Rules")

    for m in meta:
        xid = m["xapp_id"]
        r = all_results.get(xid)
        if not r:
            continue
        gt_str  = "[red]MALICIOUS[/]" if m["is_malicious"] else "[green]benign[/]"
        pred_str = "[red]MALICIOUS[/]" if r.is_malicious else "[green]benign[/]"
        correct = (m["is_malicious"] == r.is_malicious)
        pred_styled = pred_str + ("  ✓" if correct else "  ✗")
        t.add_row(
            xid,
            m["role"],
            gt_str,
            pred_styled,
            f"{r.anomaly_score:.3f}",
            r.attack_category,
            str(len(r.triggered_rules)),
        )

    console.print(t)

    metrics = {
        "mode": args.mode,
        "n_benign": n_benign,
        "n_malicious": n_malicious,
        "duration_sec": round(elapsed_total, 1),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4),
        "recall":    round(recall,    4),
        "f1":        round(f1,        4),
        "fpr":       round(fpr,       4),
    }

    console.print()
    console.print(f"  TP={tp}  FP={fp}  TN={tn}  FN={fn}")
    console.print(f"  Precision={precision:.3f}  Recall={recall:.3f}  "
                  f"F1={f1:.3f}  FPR={fpr:.3f}")

    # ── Save results ─────────────────────────────────────────────────────────
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = int(time.time())
    out_file = out_dir / f"experiment_{args.mode}_{timestamp}.json"
    with open(out_file, "w") as f:
        json.dump(metrics, f, indent=2)
    console.print(f"\n  Results saved to [bold]{out_file}[/]")

    return metrics


def main() -> None:
    args = parse_args()
    run_experiment(args)


if __name__ == "__main__":
    main()
