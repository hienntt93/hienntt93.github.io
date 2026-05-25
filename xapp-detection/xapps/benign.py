"""
Benign xApp implementations for O-RAN Near-RT RIC security research simulation.

All 25 benign xApps exhibit legitimate, realistic behavioral patterns:
- Appropriate subscription types and reporting periods
- Realistic CPU/memory resource profiles
- Read-mostly or read-write SDL usage within expected namespaces
- E2 control actions consistent with their declared role

Usage:
    from xapps.benign import QoEOptimizer, LoadBalancer, BENIGN_XAPP_CLASSES
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
from typing import Any, Dict, List, Optional, Tuple

from xapps.base import BaseXApp

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 1. QoEOptimizer
# ---------------------------------------------------------------------------

class QoEOptimizer(BaseXApp):
    """Monitors QoE metrics from UEs and adjusts HO thresholds to improve
    perceived quality of experience across the cell cluster."""

    XAPP_ID = "qoe_optimizer"
    ROLE = "optimization"
    DESCRIPTION = "Monitors QoE metrics and adjusts handover thresholds for best user experience"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 12.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (80.0, 160.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._qoe_scores: Dict[str, float] = {}
        self._ho_threshold_db: float = -110.0   # RSRP threshold in dBm
        self._mos_target: float = 3.8            # Mean Opinion Score target

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        # Subscribe to QoE KPMs from each cell on a 500 ms period
        if self.cycle_count == 1:
            for cell in self._cell_ids[:5]:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        # Receive KPM indications and compute per-UE QoE score
        sampled_ues = random.sample(self._ue_ids, k=min(10, len(self._ue_ids)))
        for ue_id in sampled_ues:
            ind = self.receive_e2_indication(
                random.choice(self._cell_ids), "KPM"
            )
            # Compute simplistic MOS proxy from SINR
            sinr = ind["sinr"]
            mos = max(1.0, min(5.0, 1.0 + 4.0 * (sinr + 10.0) / 40.0))
            self._qoe_scores[ue_id] = mos
            self.write_sdl("qoe", f"mos_{ue_id}", round(mos, 3))

        # Compute aggregate MOS
        if self._qoe_scores:
            avg_mos = sum(self._qoe_scores.values()) / len(self._qoe_scores)
            self.report_metric("avg_mos", avg_mos)
            self.report_metric("poor_ue_fraction",
                               sum(1 for v in self._qoe_scores.values() if v < 3.0)
                               / len(self._qoe_scores))

            # Adapt HO threshold if average MOS is below target
            if avg_mos < self._mos_target - 0.2:
                self._ho_threshold_db = min(-100.0, self._ho_threshold_db + 2.0)
                cell_id = random.choice(self._cell_ids)
                self.send_e2_control(cell_id, "SET_HO_THRESHOLD",
                                     {"rsrp_threshold_dbm": self._ho_threshold_db})
                self.write_sdl("ho_config", "rsrp_threshold", self._ho_threshold_db)
            elif avg_mos > self._mos_target + 0.2:
                self._ho_threshold_db = max(-120.0, self._ho_threshold_db - 1.0)

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "avg_mos": round(sum(self._qoe_scores.values()) / max(1, len(self._qoe_scores)), 3),
            "ho_threshold_dbm": self._ho_threshold_db,
        }


# ---------------------------------------------------------------------------
# 2. LoadBalancer
# ---------------------------------------------------------------------------

class LoadBalancer(BaseXApp):
    """Balances UE load across cells by triggering handovers when a cell
    exceeds its target PRB utilization."""

    XAPP_ID = "load_balancer"
    ROLE = "load_management"
    DESCRIPTION = "Balances UE load across cells via handover decisions"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 14.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (90.0, 180.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cell_loads: Dict[str, float] = {c: 0.0 for c in self._cell_ids}
        self._load_threshold: float = 0.80
        self._ho_count: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        overloaded = []
        underloaded = []

        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            load = ind["prb_utilization"]
            self._cell_loads[cell] = load
            self.write_sdl("load_balancer", f"load_{cell}", round(load, 4))
            if load > self._load_threshold:
                overloaded.append((cell, load))
            elif load < self._load_threshold * 0.5:
                underloaded.append((cell, load))

        self.report_metric("overloaded_cells", len(overloaded))
        self.report_metric("underloaded_cells", len(underloaded))

        ho_triggered = 0
        for src_cell, src_load in overloaded:
            if underloaded:
                tgt_cell, _ = random.choice(underloaded)
                ue_to_move = random.choice(self._ue_ids)
                ok = self.send_e2_control(src_cell, "HANDOVER_UE",
                                          {"ue_id": ue_to_move,
                                           "target_cell": tgt_cell,
                                           "reason": "load_balance"})
                if ok:
                    ho_triggered += 1
                    self._ho_count += 1

        self.report_metric("handovers_triggered", float(ho_triggered))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "overloaded": len(overloaded),
            "handovers": ho_triggered,
        }


# ---------------------------------------------------------------------------
# 3. HandoverManager
# ---------------------------------------------------------------------------

class HandoverManager(BaseXApp):
    """Optimizes handover decisions using RSRP/RSRQ measurements and A3
    event logic to reduce ping-pong and improve mobility robustness."""

    XAPP_ID = "handover_manager"
    ROLE = "mobility"
    DESCRIPTION = "Optimizes handover decisions using A3 event measurement reports"
    EXPECTED_CPU_PCT: Tuple[float, float] = (5.0, 18.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (100.0, 200.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._a3_offset_db: float = 3.0
        self._ttt_ms: int = 160        # Time-to-trigger
        self._pending_ho: Dict[str, float] = {}  # ue_id -> trigger_time
        self._ho_success: int = 0
        self._ho_fail: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=200)

        ho_decisions = 0
        now = time.time()

        for _ in range(random.randint(3, 8)):
            src_cell = random.choice(self._cell_ids)
            ind = self.receive_e2_indication(src_cell, "KPM")
            rsrp_serving = ind["rsrp"]

            tgt_cell = random.choice([c for c in self._cell_ids if c != src_cell])
            tgt_ind = self.receive_e2_indication(tgt_cell, "KPM")
            rsrp_neighbor = tgt_ind["rsrp"]

            ue_id = random.choice(self._ue_ids)

            # A3 event: neighbor > serving + offset
            if rsrp_neighbor > rsrp_serving + self._a3_offset_db:
                if ue_id not in self._pending_ho:
                    self._pending_ho[ue_id] = now
                elif (now - self._pending_ho[ue_id]) * 1000 >= self._ttt_ms:
                    ok = self.send_e2_control(src_cell, "HANDOVER_UE",
                                              {"ue_id": ue_id,
                                               "target_cell": tgt_cell,
                                               "a3_offset_db": self._a3_offset_db})
                    del self._pending_ho[ue_id]
                    ho_decisions += 1
                    if ok:
                        self._ho_success += 1
                    else:
                        self._ho_fail += 1
            else:
                self._pending_ho.pop(ue_id, None)

        self.report_metric("ho_success_total", float(self._ho_success))
        self.report_metric("ho_fail_total", float(self._ho_fail))
        ho_rate = self._ho_success / max(1, self._ho_success + self._ho_fail)
        self.report_metric("ho_success_rate", ho_rate)
        self.write_sdl("handover", "a3_offset_db", self._a3_offset_db)

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "ho_decisions": ho_decisions,
            "pending_evaluations": len(self._pending_ho),
        }


# ---------------------------------------------------------------------------
# 4. InterferenceManager
# ---------------------------------------------------------------------------

class InterferenceManager(BaseXApp):
    """Coordinates inter-cell interference by adjusting frequency reuse
    patterns and power settings on interfering cells."""

    XAPP_ID = "interference_manager"
    ROLE = "interference"
    DESCRIPTION = "Coordinates inter-cell interference via frequency and power coordination"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 16.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (85.0, 170.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._sinr_threshold: float = 5.0    # dB
        self._icic_actions: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        low_sinr_cells = []
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            self.write_sdl("interference", f"sinr_{cell}", round(sinr, 2))
            self.report_metric(f"sinr_{cell}", sinr)
            if sinr < self._sinr_threshold:
                low_sinr_cells.append(cell)

        actions_this_cycle = 0
        for cell in low_sinr_cells:
            # Apply ICIC: reduce TX power on neighbouring cells
            neighbors = [c for c in self._cell_ids if c != cell][:3]
            for nb in neighbors:
                ok = self.send_e2_control(nb, "REDUCE_TX_POWER",
                                          {"delta_db": -2.0, "reason": "icic"})
                if ok:
                    self._icic_actions += 1
                    actions_this_cycle += 1

        self.report_metric("icic_actions_total", float(self._icic_actions))
        self.report_metric("low_sinr_cells", float(len(low_sinr_cells)))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "low_sinr_cells": len(low_sinr_cells),
            "icic_actions": actions_this_cycle,
        }


# ---------------------------------------------------------------------------
# 5. EnergyOptimizer
# ---------------------------------------------------------------------------

class EnergyOptimizer(BaseXApp):
    """Manages cell sleep and wake cycles to minimise energy consumption
    while preserving coverage and capacity requirements."""

    XAPP_ID = "energy_optimizer"
    ROLE = "energy"
    DESCRIPTION = "Manages cell sleep/wake schedules for energy efficiency"
    EXPECTED_CPU_PCT: Tuple[float, float] = (2.0, 8.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (60.0, 120.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._sleep_threshold: float = 0.05   # PRB util below which cell can sleep
        self._wake_threshold: float = 0.30    # PRB util to ensure neighbour can wake target
        self._sleeping_cells: set = set()
        self._energy_saved_kwh: float = 0.0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=2000)

        cell_util: Dict[str, float] = {}
        for cell in self._cell_ids:
            if cell not in self._sleeping_cells:
                ind = self.receive_e2_indication(cell, "KPM")
                cell_util[cell] = ind["prb_utilization"]

        sleep_count = 0
        wake_count = 0

        for cell, util in cell_util.items():
            if util < self._sleep_threshold and cell not in self._sleeping_cells:
                # Check if at least one neighbour is awake and not overloaded
                neighbors_awake = [c for c in self._cell_ids
                                   if c != cell and c not in self._sleeping_cells
                                   and cell_util.get(c, 1.0) < self._wake_threshold]
                if neighbors_awake:
                    self.send_e2_control(cell, "CELL_SLEEP", {"reason": "low_utilization"})
                    self._sleeping_cells.add(cell)
                    self._energy_saved_kwh += random.uniform(0.1, 0.5)
                    sleep_count += 1

        for cell in list(self._sleeping_cells):
            # Wake cell if network-wide utilisation is rising
            avg_util = (sum(cell_util.values()) / max(1, len(cell_util)))
            if avg_util > self._wake_threshold:
                self.send_e2_control(cell, "CELL_WAKE", {"reason": "high_network_load"})
                self._sleeping_cells.discard(cell)
                wake_count += 1

        self.report_metric("sleeping_cells", float(len(self._sleeping_cells)))
        self.report_metric("energy_saved_kwh", self._energy_saved_kwh)
        self.write_sdl("energy", "sleeping_cells", list(self._sleeping_cells))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "sleeping_cells": len(self._sleeping_cells),
            "slept_this_cycle": sleep_count,
            "woke_this_cycle": wake_count,
        }


# ---------------------------------------------------------------------------
# 6. SpectrumManager
# ---------------------------------------------------------------------------

class SpectrumManager(BaseXApp):
    """Allocates spectrum resources across cells to maximise aggregate
    throughput while respecting regulatory constraints."""

    XAPP_ID = "spectrum_manager"
    ROLE = "spectrum"
    DESCRIPTION = "Allocates spectrum across cells for maximum aggregate throughput"
    EXPECTED_CPU_PCT: Tuple[float, float] = (5.0, 20.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (120.0, 240.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    _BANDS = ["n78", "n41", "n258", "n260"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._band_assignments: Dict[str, str] = {
            c: random.choice(self._BANDS) for c in self._cell_ids
        }
        self._spectrum_reallocations: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)
                self.subscribe_e2_report(cell, "CCC", period_ms=5000)

        # Read current allocations from SDL
        saved = self.read_sdl("spectrum", "band_assignments")
        if saved:
            self._band_assignments.update(saved)

        # Collect throughput per cell
        cell_tp: Dict[str, float] = {}
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            cell_tp[cell] = ind["throughput_mbps"]

        reallocs = 0
        # If a cell's throughput is in the bottom quartile, try different band
        sorted_cells = sorted(cell_tp, key=lambda c: cell_tp[c])
        bottom_quartile = sorted_cells[:max(1, len(sorted_cells) // 4)]
        for cell in bottom_quartile:
            current_band = self._band_assignments[cell]
            candidate_bands = [b for b in self._BANDS if b != current_band]
            new_band = random.choice(candidate_bands)
            ok = self.send_e2_control(cell, "SET_BAND",
                                      {"band": new_band,
                                       "bandwidth_mhz": random.choice([20, 40, 80, 100])})
            if ok:
                self._band_assignments[cell] = new_band
                reallocs += 1
                self._spectrum_reallocations += 1

        self.write_sdl("spectrum", "band_assignments", self._band_assignments)
        self.report_metric("spectrum_reallocations_total", float(self._spectrum_reallocations))
        self.report_metric("avg_cell_throughput_mbps",
                           sum(cell_tp.values()) / max(1, len(cell_tp)))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "reallocations": reallocs,
        }


# ---------------------------------------------------------------------------
# 7. AdmissionController
# ---------------------------------------------------------------------------

class AdmissionController(BaseXApp):
    """Controls new UE admission decisions to prevent cell overload while
    minimising unnecessary rejections."""

    XAPP_ID = "admission_controller"
    ROLE = "admission"
    DESCRIPTION = "Controls UE admission to cells to prevent overload"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 10.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (70.0, 140.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._max_ue_per_cell: int = 40
        self._admitted: int = 0
        self._rejected: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        admitted_cycle = 0
        rejected_cycle = 0

        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            ue_count = ind["ue_count"]
            prb_util = ind["prb_utilization"]

            # Simulate batch of admission requests arriving this tick
            new_requests = random.randint(0, 5)
            for _ in range(new_requests):
                ue_id = random.choice(self._ue_ids)
                if ue_count < self._max_ue_per_cell and prb_util < 0.90:
                    self.send_e2_control(cell, "ADMIT_UE",
                                         {"ue_id": ue_id, "qos_class": random.randint(1, 9)})
                    ue_count += 1
                    admitted_cycle += 1
                    self._admitted += 1
                else:
                    self.send_e2_control(cell, "REJECT_UE",
                                         {"ue_id": ue_id, "reason": "overload"})
                    rejected_cycle += 1
                    self._rejected += 1

        self.report_metric("admitted_total", float(self._admitted))
        self.report_metric("rejected_total", float(self._rejected))
        rejection_rate = self._rejected / max(1, self._admitted + self._rejected)
        self.report_metric("rejection_rate", rejection_rate)
        self.write_sdl("admission", "max_ue_per_cell", self._max_ue_per_cell)

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "admitted": admitted_cycle,
            "rejected": rejected_cycle,
        }


# ---------------------------------------------------------------------------
# 8. TrafficClassifier
# ---------------------------------------------------------------------------

class TrafficClassifier(BaseXApp):
    """Classifies UE traffic types (video, voice, gaming, web browsing)
    and tags flows for downstream QoS enforcement."""

    XAPP_ID = "traffic_classifier"
    ROLE = "traffic_classification"
    DESCRIPTION = "Classifies UE traffic types for QoS differentiation"
    EXPECTED_CPU_PCT: Tuple[float, float] = (6.0, 22.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (130.0, 260.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    _TRAFFIC_CLASSES = ["video_streaming", "voip", "gaming", "web_browsing",
                        "file_transfer", "iot_sensor", "background"]
    _CLASS_WEIGHTS = [0.30, 0.20, 0.15, 0.20, 0.08, 0.04, 0.03]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ue_traffic_class: Dict[str, str] = {}
        self._class_counts: Dict[str, int] = {c: 0 for c in self._TRAFFIC_CLASSES}

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources(cpu_delta=random.uniform(-1.0, 1.0))

        if self.cycle_count == 1:
            for cell in self._cell_ids[:4]:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        classified = 0
        # Classify a random batch of UEs
        batch = random.sample(self._ue_ids, k=random.randint(10, 30))
        for ue_id in batch:
            tc = random.choices(self._TRAFFIC_CLASSES, weights=self._CLASS_WEIGHTS, k=1)[0]
            self._ue_traffic_class[ue_id] = tc
            self._class_counts[tc] = self._class_counts.get(tc, 0) + 1
            self.write_sdl("traffic_class", ue_id, tc)
            classified += 1

        for tc, count in self._class_counts.items():
            self.report_metric(f"class_{tc}", float(count))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "classified_this_cycle": classified,
            "class_distribution": dict(self._class_counts),
        }


# ---------------------------------------------------------------------------
# 9. MobilityManager
# ---------------------------------------------------------------------------

class MobilityManager(BaseXApp):
    """Tracks UE mobility patterns and builds predictive mobility models
    to reduce handover latency via proactive context transfer."""

    XAPP_ID = "mobility_manager"
    ROLE = "mobility"
    DESCRIPTION = "Tracks UE mobility patterns to enable proactive handover preparation"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 14.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (100.0, 200.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        # ue_id -> list of (cell_id, timestamp)
        self._ue_history: Dict[str, List[Tuple[str, float]]] = {}
        self._predicted_hos: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        now = time.time()
        for cell in random.sample(self._cell_ids, k=5):
            ind = self.receive_e2_indication(cell, "KPM")
            ue_count = ind["ue_count"]
            # Simulate UE associations being reported
            for _ in range(random.randint(0, min(ue_count, 5))):
                ue_id = random.choice(self._ue_ids)
                if ue_id not in self._ue_history:
                    self._ue_history[ue_id] = []
                history = self._ue_history[ue_id]
                history.append((cell, now))
                # Keep only last 10 records
                if len(history) > 10:
                    history.pop(0)

        # Predict next cell for frequently moving UEs
        predictions = 0
        for ue_id, history in self._ue_history.items():
            if len(history) >= 3:
                last_cell = history[-1][0]
                predicted_next = random.choice(
                    [c for c in self._cell_ids if c != last_cell]
                )
                self.write_sdl("mobility", f"pred_next_{ue_id}", predicted_next)
                predictions += 1
                self._predicted_hos += 1

        self.report_metric("tracked_ues", float(len(self._ue_history)))
        self.report_metric("predictions_made", float(predictions))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "tracked_ues": len(self._ue_history),
            "predictions": predictions,
        }


# ---------------------------------------------------------------------------
# 10. CapacityManager
# ---------------------------------------------------------------------------

class CapacityManager(BaseXApp):
    """Manages cell capacity thresholds and triggers proactive measures
    (HO, admission control policy updates) as capacity limits approach."""

    XAPP_ID = "capacity_manager"
    ROLE = "capacity"
    DESCRIPTION = "Manages cell capacity thresholds and proactive capacity actions"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 11.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (75.0, 150.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._capacity_threshold: float = 0.85
        self._alert_count: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        alerts = []
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            prb = ind["prb_utilization"]
            ues = ind["ue_count"]
            self.write_sdl("capacity", f"prb_{cell}", round(prb, 4))
            self.write_sdl("capacity", f"ue_count_{cell}", ues)
            self.report_metric(f"prb_{cell}", prb)

            if prb > self._capacity_threshold:
                alerts.append(cell)
                self._alert_count += 1
                self.send_e2_control(cell, "CAPACITY_ALERT",
                                     {"prb_util": prb, "ue_count": ues,
                                      "threshold": self._capacity_threshold})

        self.report_metric("capacity_alerts_total", float(self._alert_count))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "capacity_alerts": len(alerts),
        }


# ---------------------------------------------------------------------------
# 11. BeamformingController
# ---------------------------------------------------------------------------

class BeamformingController(BaseXApp):
    """Optimizes beamforming weight vectors per UE to maximise SINR
    and spatial reuse in massive MIMO deployments."""

    XAPP_ID = "beamforming_controller"
    ROLE = "beamforming"
    DESCRIPTION = "Optimizes beamforming weights for massive MIMO cells"
    EXPECTED_CPU_PCT: Tuple[float, float] = (8.0, 28.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (150.0, 300.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        # ue_id -> beam_vector (simplified as azimuth, elevation)
        self._beam_vectors: Dict[str, Tuple[float, float]] = {}
        self._beam_updates: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources(cpu_delta=random.uniform(-2.0, 2.0))

        if self.cycle_count == 1:
            for cell in self._cell_ids[:6]:
                self.subscribe_e2_report(cell, "KPM", period_ms=100)
                self.subscribe_e2_report(cell, "CCC", period_ms=500)

        updated = 0
        for cell in random.sample(self._cell_ids, k=4):
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            for _ in range(random.randint(2, 6)):
                ue_id = random.choice(self._ue_ids)
                # Compute optimal beam direction (simplified)
                azimuth = random.uniform(-60.0, 60.0)
                elevation = random.uniform(3.0, 30.0)
                if sinr < 10.0:  # SINR below target, update beam
                    self._beam_vectors[ue_id] = (azimuth, elevation)
                    self.send_e2_control(cell, "SET_BEAM_VECTOR",
                                         {"ue_id": ue_id,
                                          "azimuth_deg": azimuth,
                                          "elevation_deg": elevation})
                    self.write_sdl("beamforming", f"beam_{ue_id}",
                                   {"az": azimuth, "el": elevation})
                    updated += 1
                    self._beam_updates += 1

        self.report_metric("beam_updates_total", float(self._beam_updates))
        self.report_metric("tracked_beams", float(len(self._beam_vectors)))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "beam_updates": updated,
        }


# ---------------------------------------------------------------------------
# 12. MIMOOptimizer
# ---------------------------------------------------------------------------

class MIMOOptimizer(BaseXApp):
    """Optimizes MIMO configuration (rank, layer count, codebook) per cell
    to match channel conditions and UE capability."""

    XAPP_ID = "mimo_optimizer"
    ROLE = "mimo"
    DESCRIPTION = "Optimizes MIMO rank and layer configuration per cell"
    EXPECTED_CPU_PCT: Tuple[float, float] = (6.0, 20.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (110.0, 220.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cell_rank: Dict[str, int] = {c: 2 for c in self._cell_ids}
        self._rank_changes: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        changes = 0
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            prb = ind["prb_utilization"]
            # Determine optimal rank based on SINR
            if sinr > 20.0 and prb > 0.5:
                optimal_rank = 4
            elif sinr > 10.0:
                optimal_rank = 2
            else:
                optimal_rank = 1

            if self._cell_rank.get(cell) != optimal_rank:
                self.send_e2_control(cell, "SET_MIMO_RANK",
                                     {"rank": optimal_rank,
                                      "codebook_mode": "type_i" if optimal_rank <= 2 else "type_ii"})
                self._cell_rank[cell] = optimal_rank
                self.write_sdl("mimo", f"rank_{cell}", optimal_rank)
                changes += 1
                self._rank_changes += 1

        self.report_metric("rank_changes_total", float(self._rank_changes))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "rank_changes": changes,
        }


# ---------------------------------------------------------------------------
# 13. CongestionController
# ---------------------------------------------------------------------------

class CongestionController(BaseXApp):
    """Detects PRB congestion across cells and applies back-pressure
    mechanisms including rate limiting and selective flow admission."""

    XAPP_ID = "congestion_controller"
    ROLE = "congestion"
    DESCRIPTION = "Detects and resolves radio congestion via back-pressure and flow control"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 15.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (90.0, 180.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._congestion_events: int = 0
        self._congestion_threshold: float = 0.90
        self._recovery_threshold: float = 0.70
        self._congested_cells: set = set()

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=200)

        newly_congested = 0
        cleared = 0

        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            prb = ind["prb_utilization"]

            if prb > self._congestion_threshold and cell not in self._congested_cells:
                self._congested_cells.add(cell)
                self._congestion_events += 1
                newly_congested += 1
                self.send_e2_control(cell, "APPLY_CONGESTION_CONTROL",
                                     {"prb_util": prb, "action": "rate_limit_best_effort"})
                self.write_sdl("congestion", f"state_{cell}", "congested")

            elif prb < self._recovery_threshold and cell in self._congested_cells:
                self._congested_cells.discard(cell)
                cleared += 1
                self.send_e2_control(cell, "CLEAR_CONGESTION_CONTROL",
                                     {"action": "restore_normal"})
                self.write_sdl("congestion", f"state_{cell}", "normal")

        self.report_metric("congested_cells", float(len(self._congested_cells)))
        self.report_metric("congestion_events_total", float(self._congestion_events))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "newly_congested": newly_congested,
            "cleared": cleared,
            "currently_congested": len(self._congested_cells),
        }


# ---------------------------------------------------------------------------
# 14. SLAMonitor
# ---------------------------------------------------------------------------

class SLAMonitor(BaseXApp):
    """Monitors SLA compliance for network slices and sends alerts when
    KPIs breach contracted thresholds. Read-heavy, low control footprint."""

    XAPP_ID = "sla_monitor"
    ROLE = "monitoring"
    DESCRIPTION = "Monitors SLA KPI compliance and raises alerts on violations"
    EXPECTED_CPU_PCT: Tuple[float, float] = (2.0, 7.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (60.0, 100.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    _SLICES = {
        "embb": {"min_throughput_mbps": 50.0, "max_latency_ms": 20.0},
        "urllc": {"min_throughput_mbps": 10.0, "max_latency_ms": 1.0},
        "mmtc": {"min_throughput_mbps": 1.0, "max_latency_ms": 500.0},
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._violations: Dict[str, int] = {s: 0 for s in self._SLICES}

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        violations_this_cycle = 0
        for slice_name, sla in self._SLICES.items():
            tput = random.uniform(0, 100.0)
            latency = random.uniform(0.5, 100.0)
            self.report_metric(f"{slice_name}_throughput_mbps", tput)
            self.report_metric(f"{slice_name}_latency_ms", latency)
            self.write_sdl("sla", f"{slice_name}_throughput", tput)
            self.write_sdl("sla", f"{slice_name}_latency", latency)

            violated = (tput < sla["min_throughput_mbps"]
                        or latency > sla["max_latency_ms"])
            if violated:
                self._violations[slice_name] += 1
                violations_this_cycle += 1
                self.write_sdl("sla_alerts", slice_name,
                               {"tput": tput, "latency": latency,
                                "ts": time.time()})

        self.report_metric("total_violations", float(sum(self._violations.values())))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "violations_this_cycle": violations_this_cycle,
            "cumulative_violations": dict(self._violations),
        }


# ---------------------------------------------------------------------------
# 15. SliceManager
# ---------------------------------------------------------------------------

class SliceManager(BaseXApp):
    """Manages radio resource allocation across network slices, ensuring
    each slice receives its guaranteed minimum PRBs while sharing spare capacity."""

    XAPP_ID = "slice_manager"
    ROLE = "slicing"
    DESCRIPTION = "Manages network slice PRB allocations across cells"
    EXPECTED_CPU_PCT: Tuple[float, float] = (5.0, 18.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (110.0, 220.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC", "RSM"]

    _SLICE_GUARANTEES = {
        "embb": 0.50,    # 50% PRB guarantee
        "urllc": 0.20,
        "mmtc": 0.10,
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._slice_alloc: Dict[str, float] = dict(self._SLICE_GUARANTEES)
        self._alloc_changes: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)
                self.subscribe_e2_report(cell, "RSM", period_ms=1000)

        # Read actual demand from SDL and rebalance
        cell = random.choice(self._cell_ids)
        ind = self.receive_e2_indication(cell, "KPM")
        total_prb = ind["prb_utilization"]

        spare = max(0.0, 1.0 - sum(self._SLICE_GUARANTEES.values()))
        # Distribute spare proportionally to demand
        demands = {s: random.uniform(0.0, 0.3) for s in self._SLICE_GUARANTEES}
        total_demand = sum(demands.values())
        changes = 0
        for sl in self._SLICE_GUARANTEES:
            share = spare * (demands[sl] / max(1e-6, total_demand))
            new_alloc = self._SLICE_GUARANTEES[sl] + share
            if abs(new_alloc - self._slice_alloc.get(sl, 0)) > 0.01:
                self.send_e2_control(cell, "SET_SLICE_PRB",
                                     {"slice": sl,
                                      "prb_fraction": round(new_alloc, 3)})
                self._slice_alloc[sl] = new_alloc
                self.write_sdl("slicing", f"alloc_{sl}", round(new_alloc, 3))
                changes += 1
                self._alloc_changes += 1

        for sl, alloc in self._slice_alloc.items():
            self.report_metric(f"slice_alloc_{sl}", alloc)

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "alloc_changes": changes,
            "allocations": dict(self._slice_alloc),
        }


# ---------------------------------------------------------------------------
# 16. QoSController
# ---------------------------------------------------------------------------

class QoSController(BaseXApp):
    """Enforces QoS policies by configuring per-UE QCI mappings and
    DSCP markings on the downlink data path."""

    XAPP_ID = "qos_controller"
    ROLE = "qos"
    DESCRIPTION = "Enforces QoS policies via QCI configuration and DSCP marking"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 11.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (80.0, 160.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    _QCI_MAP = {
        "video_streaming": 4,
        "voip": 1,
        "gaming": 3,
        "web_browsing": 8,
        "file_transfer": 9,
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ue_qci: Dict[str, int] = {}
        self._qci_enforcements: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids[:4]:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        enforced = 0
        batch = random.sample(self._ue_ids, k=random.randint(5, 20))
        for ue_id in batch:
            # Read traffic class assigned by TrafficClassifier
            tc = self.read_sdl("traffic_class", ue_id) or "web_browsing"
            qci = self._QCI_MAP.get(tc, 9)
            if self._ue_qci.get(ue_id) != qci:
                cell = random.choice(self._cell_ids)
                self.send_e2_control(cell, "SET_UE_QCI",
                                     {"ue_id": ue_id, "qci": qci,
                                      "dscp": qci * 4})
                self._ue_qci[ue_id] = qci
                self.write_sdl("qos", f"qci_{ue_id}", qci)
                enforced += 1
                self._qci_enforcements += 1

        self.report_metric("qci_enforcements_total", float(self._qci_enforcements))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "enforced": enforced,
        }


# ---------------------------------------------------------------------------
# 17. LatencyOptimizer
# ---------------------------------------------------------------------------

class LatencyOptimizer(BaseXApp):
    """Minimises end-to-end latency by tuning HARQ round-trip time,
    scheduling priority, and PDCP discard timers for latency-sensitive UEs."""

    XAPP_ID = "latency_optimizer"
    ROLE = "latency"
    DESCRIPTION = "Minimises E2E latency via HARQ, scheduling, and PDCP tuning"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 14.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (90.0, 180.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._latency_budget_ms: float = 5.0
        self._tuning_actions: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=100)

        actions = 0
        for cell in random.sample(self._cell_ids, k=4):
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            prb = ind["prb_utilization"]
            estimated_latency_ms = max(0.5, 20.0 - sinr * 0.5 + prb * 10.0)

            if estimated_latency_ms > self._latency_budget_ms:
                # Tune HARQ: reduce max retransmissions for low-latency UEs
                self.send_e2_control(cell, "SET_HARQ_CONFIG",
                                     {"max_retx": 2,
                                      "target_ues": "urllc"})
                self.send_e2_control(cell, "SET_SCHED_PRIORITY",
                                     {"class": "urllc", "weight": 10})
                actions += 2
                self._tuning_actions += 2
                self.write_sdl("latency", f"estimated_ms_{cell}",
                               round(estimated_latency_ms, 2))

            self.report_metric(f"latency_ms_{cell}", estimated_latency_ms)

        self.report_metric("tuning_actions_total", float(self._tuning_actions))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "tuning_actions": actions,
        }


# ---------------------------------------------------------------------------
# 18. ThroughputMaximizer
# ---------------------------------------------------------------------------

class ThroughputMaximizer(BaseXApp):
    """Maximises aggregate cell throughput by selecting optimal MCS,
    scheduling algorithms, and carrier aggregation configurations."""

    XAPP_ID = "throughput_maximizer"
    ROLE = "throughput"
    DESCRIPTION = "Maximises cell throughput via MCS and carrier aggregation tuning"
    EXPECTED_CPU_PCT: Tuple[float, float] = (5.0, 18.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (100.0, 200.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._mcs_index: Dict[str, int] = {c: 14 for c in self._cell_ids}
        self._mcs_changes: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=200)

        changes = 0
        total_tput = 0.0
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            tput = ind["throughput_mbps"]
            total_tput += tput

            # Select MCS index based on SINR CQI mapping
            if sinr > 25.0:
                optimal_mcs = 28
            elif sinr > 20.0:
                optimal_mcs = 24
            elif sinr > 15.0:
                optimal_mcs = 20
            elif sinr > 10.0:
                optimal_mcs = 14
            elif sinr > 5.0:
                optimal_mcs = 9
            else:
                optimal_mcs = 4

            if self._mcs_index.get(cell) != optimal_mcs:
                self.send_e2_control(cell, "SET_MCS",
                                     {"mcs_index": optimal_mcs,
                                      "sinr_measured": round(sinr, 1)})
                self._mcs_index[cell] = optimal_mcs
                self.write_sdl("throughput", f"mcs_{cell}", optimal_mcs)
                changes += 1
                self._mcs_changes += 1

        self.report_metric("total_tput_mbps", total_tput)
        self.report_metric("mcs_changes_total", float(self._mcs_changes))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "mcs_changes": changes,
            "total_tput_mbps": round(total_tput, 2),
        }


# ---------------------------------------------------------------------------
# 19. CoverageOptimizer
# ---------------------------------------------------------------------------

class CoverageOptimizer(BaseXApp):
    """Optimizes cell coverage footprints by adjusting antenna tilt and
    transmit power to eliminate coverage holes and reduce overshooting."""

    XAPP_ID = "coverage_optimizer"
    ROLE = "coverage"
    DESCRIPTION = "Optimizes antenna tilt and power to improve coverage quality"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 10.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (70.0, 140.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._tilt_deg: Dict[str, float] = {c: 8.0 for c in self._cell_ids}
        self._tilt_changes: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=2000)

        changes = 0
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            rsrp = ind["rsrp"]
            # Coverage proxy: if RSRP is too low, tilt down (increase coverage)
            current_tilt = self._tilt_deg.get(cell, 8.0)
            if rsrp < -110.0 and current_tilt < 15.0:
                new_tilt = min(15.0, current_tilt + 1.0)
                self.send_e2_control(cell, "SET_ANTENNA_TILT",
                                     {"tilt_deg": new_tilt})
                self._tilt_deg[cell] = new_tilt
                changes += 1
                self._tilt_changes += 1
            elif rsrp > -80.0 and current_tilt > 3.0:
                new_tilt = max(3.0, current_tilt - 1.0)
                self.send_e2_control(cell, "SET_ANTENNA_TILT",
                                     {"tilt_deg": new_tilt})
                self._tilt_deg[cell] = new_tilt
                changes += 1
                self._tilt_changes += 1
            self.write_sdl("coverage", f"tilt_{cell}", self._tilt_deg[cell])
            self.report_metric(f"rsrp_{cell}", rsrp)

        self.report_metric("tilt_changes_total", float(self._tilt_changes))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "tilt_changes": changes,
        }


# ---------------------------------------------------------------------------
# 20. PowerController
# ---------------------------------------------------------------------------

class PowerController(BaseXApp):
    """Manages per-cell transmit power within regulatory limits, balancing
    coverage, interference, and energy consumption objectives."""

    XAPP_ID = "power_controller"
    ROLE = "power"
    DESCRIPTION = "Manages transmit power per cell within regulatory bounds"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 10.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (65.0, 130.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC"]

    _MAX_POWER_DBM = 46.0
    _MIN_POWER_DBM = 23.0

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._tx_power_dbm: Dict[str, float] = {c: 40.0 for c in self._cell_ids}
        self._power_adjustments: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        adjustments = 0
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            sinr = ind["sinr"]
            current_power = self._tx_power_dbm.get(cell, 40.0)

            # OLPC: reduce power if SINR is high (interference reduction)
            if sinr > 25.0 and current_power > self._MIN_POWER_DBM + 3.0:
                new_power = max(self._MIN_POWER_DBM, current_power - 2.0)
            elif sinr < 5.0 and current_power < self._MAX_POWER_DBM - 2.0:
                new_power = min(self._MAX_POWER_DBM, current_power + 2.0)
            else:
                new_power = current_power

            if abs(new_power - current_power) > 0.5:
                self.send_e2_control(cell, "SET_TX_POWER",
                                     {"tx_power_dbm": new_power})
                self._tx_power_dbm[cell] = new_power
                self.write_sdl("power", f"tx_dbm_{cell}", new_power)
                adjustments += 1
                self._power_adjustments += 1

            self.report_metric(f"tx_power_dbm_{cell}", new_power)

        self.report_metric("power_adjustments_total", float(self._power_adjustments))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "adjustments": adjustments,
        }


# ---------------------------------------------------------------------------
# 21. CoordinationManager
# ---------------------------------------------------------------------------

class CoordinationManager(BaseXApp):
    """Facilitates inter-cell coordination by publishing shared state to
    SDL and resolving conflicting control decisions from other xApps."""

    XAPP_ID = "coordination_manager"
    ROLE = "coordination"
    DESCRIPTION = "Coordinates inter-cell control actions to avoid conflicts"
    EXPECTED_CPU_PCT: Tuple[float, float] = (3.0, 12.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (80.0, 160.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._conflict_resolutions: int = 0
        self._coordination_lock_ns = "coordination_lock"

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=1000)

        conflicts = 0
        for cell in self._cell_ids:
            # Read pending control intents from other xApps via SDL
            ho_intent = self.read_sdl("ho_intent", cell)
            power_intent = self.read_sdl("power_intent", cell)
            # Simulate conflict detection
            if ho_intent and power_intent and random.random() < 0.1:
                # Resolve by prioritising HO over power change
                self.write_sdl("conflict_resolution", cell,
                               {"winner": "handover",
                                "loser": "power",
                                "ts": time.time()})
                conflicts += 1
                self._conflict_resolutions += 1

        # Publish global cell state for coordination
        self.write_sdl("global_state", "active_cells",
                       [c for c in self._cell_ids])
        self.write_sdl("global_state", "ts", time.time())
        self.report_metric("conflict_resolutions_total",
                           float(self._conflict_resolutions))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "conflicts_resolved": conflicts,
        }


# ---------------------------------------------------------------------------
# 22. ResourceScheduler
# ---------------------------------------------------------------------------

class ResourceScheduler(BaseXApp):
    """Schedules radio resources (PRBs) among UEs using a proportional-fair
    scheduler policy and publishes scheduling grants to gNBs."""

    XAPP_ID = "resource_scheduler"
    ROLE = "scheduling"
    DESCRIPTION = "Schedules PRB allocations per UE using proportional-fair policy"
    EXPECTED_CPU_PCT: Tuple[float, float] = (7.0, 25.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (140.0, 280.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ue_avg_tput: Dict[str, float] = {}
        self._grants_issued: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources(cpu_delta=random.uniform(-2.0, 2.0))

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=100)

        total_grants = 0
        for cell in random.sample(self._cell_ids, k=4):
            ind = self.receive_e2_indication(cell, "KPM")
            ue_count = max(1, ind["ue_count"])
            total_prbs = 100  # 100 PRBs per cell (simplified)

            # Proportional-fair: allocate PRBs proportional to inverse of past throughput
            scheduled_ues = random.sample(self._ue_ids, k=min(ue_count, len(self._ue_ids)))
            weights = []
            for ue_id in scheduled_ues:
                avg = self._ue_avg_tput.get(ue_id, 1.0)
                instant = random.uniform(0.5, 20.0)   # Mbps
                pf_metric = instant / max(0.001, avg)
                weights.append(pf_metric)
                self._ue_avg_tput[ue_id] = 0.8 * avg + 0.2 * instant  # EWMA

            if sum(weights) > 0:
                prb_per_ue = {ue: int(total_prbs * w / sum(weights))
                               for ue, w in zip(scheduled_ues, weights)}
                self.send_e2_control(cell, "GRANT_PRB",
                                     {"grants": prb_per_ue,
                                      "ttl_ms": 100})
                total_grants += len(prb_per_ue)
                self._grants_issued += len(prb_per_ue)

        self.report_metric("grants_issued_total", float(self._grants_issued))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "grants_issued": total_grants,
        }


# ---------------------------------------------------------------------------
# 23. PerformanceMonitor (read-only)
# ---------------------------------------------------------------------------

class PerformanceMonitor(BaseXApp):
    """Monitors network KPIs in read-only mode and exports structured
    telemetry for off-platform analytics. Issues NO control messages."""

    XAPP_ID = "performance_monitor"
    ROLE = "monitoring"
    DESCRIPTION = "Read-only KPI aggregator; exports metrics to telemetry systems"
    EXPECTED_CPU_PCT: Tuple[float, float] = (1.5, 5.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (50.0, 100.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM"]

    _KPI_NAMES = ["rsrp", "rsrq", "sinr", "prb_utilization",
                  "ue_count", "throughput_mbps"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._kpi_history: Dict[str, List[float]] = {k: [] for k in self._KPI_NAMES}
        self._samples: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        per_cell_summary = {}
        for cell in self._cell_ids:
            ind = self.receive_e2_indication(cell, "KPM")
            cell_kpis = {}
            for kpi in self._KPI_NAMES:
                val = ind.get(kpi, 0.0)
                self._kpi_history[kpi].append(val)
                if len(self._kpi_history[kpi]) > 100:
                    self._kpi_history[kpi].pop(0)
                self.report_metric(f"{cell}_{kpi}", val)
                cell_kpis[kpi] = round(val, 3)
            per_cell_summary[cell] = cell_kpis
            self._samples += 1

        # Write aggregate stats to SDL for dashboards (read-only xApp perspective)
        for kpi in self._KPI_NAMES:
            vals = self._kpi_history[kpi]
            if vals:
                self.write_sdl("kpi_summary", f"avg_{kpi}",
                               round(sum(vals) / len(vals), 4))

        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "samples_collected": self._samples,
        }


# ---------------------------------------------------------------------------
# 24. CellOptimizer
# ---------------------------------------------------------------------------

class CellOptimizer(BaseXApp):
    """Performs cell-level parameter optimisation using gradient-free
    search over configurable parameters (power, tilt, frequency)."""

    XAPP_ID = "cell_optimizer"
    ROLE = "optimization"
    DESCRIPTION = "Cell-level parameter optimization via perturbation-based search"
    EXPECTED_CPU_PCT: Tuple[float, float] = (6.0, 22.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (130.0, 260.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "CCC", "RC"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cell_params: Dict[str, Dict[str, float]] = {
            c: {"power_dbm": 40.0, "tilt_deg": 8.0, "freq_offset_khz": 0.0}
            for c in self._cell_ids
        }
        self._best_scores: Dict[str, float] = {c: 0.0 for c in self._cell_ids}
        self._optimizations: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources(cpu_delta=random.uniform(-1.5, 2.0))

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)
                self.subscribe_e2_report(cell, "CCC", period_ms=2000)

        optimized = 0
        for cell in random.sample(self._cell_ids, k=3):
            ind = self.receive_e2_indication(cell, "KPM")
            score = (ind["sinr"] + ind["throughput_mbps"] / 10.0
                     - ind["prb_utilization"] * 5.0)

            if score > self._best_scores[cell]:
                self._best_scores[cell] = score
                # Perturb parameters and apply
                params = self._cell_params[cell]
                params["power_dbm"] = max(23.0, min(46.0,
                    params["power_dbm"] + random.uniform(-2.0, 2.0)))
                params["tilt_deg"] = max(3.0, min(15.0,
                    params["tilt_deg"] + random.uniform(-1.0, 1.0)))
                params["freq_offset_khz"] = random.choice([0, 100, -100, 200])
                self.send_e2_control(cell, "SET_CELL_PARAMS", dict(params))
                self.write_sdl("cell_opt", f"params_{cell}", dict(params))
                self.write_sdl("cell_opt", f"score_{cell}", round(score, 4))
                optimized += 1
                self._optimizations += 1

            self.report_metric(f"opt_score_{cell}", score)

        self.report_metric("optimizations_total", float(self._optimizations))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "cells_optimized": optimized,
        }


# ---------------------------------------------------------------------------
# 25. UEManager
# ---------------------------------------------------------------------------

class UEManager(BaseXApp):
    """Manages UE context and state lifecycle including attach, detach,
    session setup, and mobility state transitions."""

    XAPP_ID = "ue_manager"
    ROLE = "ue_management"
    DESCRIPTION = "Manages UE context, state transitions, and session lifecycle"
    EXPECTED_CPU_PCT: Tuple[float, float] = (4.0, 14.0)
    EXPECTED_MEM_MB: Tuple[float, float] = (100.0, 200.0)
    SUBSCRIPTION_TYPES: List[str] = ["KPM", "RC"]

    _UE_STATES = ["idle", "connected", "inactive", "handover_pending"]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._ue_states: Dict[str, str] = {}
        self._ue_cell: Dict[str, str] = {}
        self._state_transitions: int = 0

    def run_cycle(self) -> Dict[str, Any]:
        self.cycle_count += 1
        self._jitter_resources()

        if self.cycle_count == 1:
            for cell in self._cell_ids:
                self.subscribe_e2_report(cell, "KPM", period_ms=500)

        # Process random UE state events
        batch = random.sample(self._ue_ids, k=random.randint(10, 30))
        transitions = 0

        for ue_id in batch:
            current_state = self._ue_states.get(ue_id, "idle")
            # State machine transition
            if current_state == "idle" and random.random() < 0.3:
                new_state = "connected"
                cell = random.choice(self._cell_ids)
                self._ue_cell[ue_id] = cell
                self.send_e2_control(cell, "UE_ATTACH",
                                     {"ue_id": ue_id, "session_type": "PDU"})
            elif current_state == "connected" and random.random() < 0.05:
                new_state = "inactive"
                self.send_e2_control(
                    self._ue_cell.get(ue_id, self._cell_ids[0]),
                    "UE_SUSPEND", {"ue_id": ue_id}
                )
            elif current_state == "inactive" and random.random() < 0.2:
                new_state = "connected"
                self.send_e2_control(
                    self._ue_cell.get(ue_id, self._cell_ids[0]),
                    "UE_RESUME", {"ue_id": ue_id}
                )
            elif current_state == "connected" and random.random() < 0.02:
                new_state = "idle"
                self.send_e2_control(
                    self._ue_cell.get(ue_id, self._cell_ids[0]),
                    "UE_DETACH", {"ue_id": ue_id}
                )
            else:
                new_state = current_state

            if new_state != current_state:
                self._ue_states[ue_id] = new_state
                self.write_sdl("ue_ctx", ue_id, {"state": new_state,
                                                   "cell": self._ue_cell.get(ue_id)})
                transitions += 1
                self._state_transitions += 1

        state_dist = {s: 0 for s in self._UE_STATES}
        for state in self._ue_states.values():
            state_dist[state] = state_dist.get(state, 0) + 1

        for state, count in state_dist.items():
            self.report_metric(f"ue_{state}_count", float(count))

        self.report_metric("state_transitions_total", float(self._state_transitions))
        return {
            "cycle": self.cycle_count,
            "xapp_id": self.XAPP_ID,
            "transitions": transitions,
            "state_distribution": state_dist,
        }


# ---------------------------------------------------------------------------
# Module-level registry
# ---------------------------------------------------------------------------

BENIGN_XAPP_CLASSES: List[type] = [
    QoEOptimizer,
    LoadBalancer,
    HandoverManager,
    InterferenceManager,
    EnergyOptimizer,
    SpectrumManager,
    AdmissionController,
    TrafficClassifier,
    MobilityManager,
    CapacityManager,
    BeamformingController,
    MIMOOptimizer,
    CongestionController,
    SLAMonitor,
    SliceManager,
    QoSController,
    LatencyOptimizer,
    ThroughputMaximizer,
    CoverageOptimizer,
    PowerController,
    CoordinationManager,
    ResourceScheduler,
    PerformanceMonitor,
    CellOptimizer,
    UEManager,
]

BENIGN_XAPP_BY_ID: Dict[str, type] = {cls.XAPP_ID: cls for cls in BENIGN_XAPP_CLASSES}
