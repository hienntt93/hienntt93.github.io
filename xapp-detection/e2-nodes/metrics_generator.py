"""
Realistic metric generator for simulated E2 nodes.

Produces correlated, time-varying RAN metrics using sinusoidal daily load
patterns plus Gaussian noise. Cells within the same gNB share backhaul
state, so their metrics are partially correlated.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional
import numpy as np


# ---------------------------------------------------------------------------
# Dataclass: one snapshot of KPM metrics for a single cell
# ---------------------------------------------------------------------------

@dataclass
class CellMetrics:
    node_id: str
    cell_id: str
    timestamp: float

    # Radio measurements
    rsrp: float = -85.0            # dBm  [-120, -60]
    rsrq: float = -10.0            # dB   [-20, -3]
    sinr: float = 15.0             # dB   [-5, 30]

    # Load
    prb_utilization: float = 0.4   # [0, 1]
    throughput_mbps: float = 50.0  # [1, 200]
    ue_count: int = 20             # [5, 80]
    dl_volume_mb: float = 0.0
    ul_volume_mb: float = 0.0

    # Handover
    ho_attempts: int = 0
    ho_successes: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Internal per-node state for correlated backhaul simulation
# ---------------------------------------------------------------------------

@dataclass
class _NodeState:
    """Shared backhaul load that is visible to all cells of a gNB."""
    backhaul_congestion: float = 0.0   # 0 … 1
    phase_offset: float = 0.0          # per-node sinusoidal phase shift


# ---------------------------------------------------------------------------
# MetricsGenerator
# ---------------------------------------------------------------------------

class MetricsGenerator:
    """
    Generate realistic RAN metrics for O-RAN simulation.

    The daily traffic load follows a double-peak sinusoidal pattern
    (peaks at 12:00 and 18:00 UTC).  Per-cell Gaussian noise is added
    on top of the trend.  Cells that belong to the same gNB share a
    backhaul-congestion factor so their utilisation tracks together.
    """

    # Sinusoidal model constants
    _SECONDS_PER_DAY = 86_400.0
    _PEAK_1_S = 12 * 3600.0   # noon
    _PEAK_2_S = 18 * 3600.0   # 18:00

    def __init__(self, seed: Optional[int] = None) -> None:
        self._rng = np.random.default_rng(seed)
        self._node_states: Dict[str, _NodeState] = {}
        # Per-cell phase offsets so cells are not perfectly synchronised
        self._cell_phases: Dict[str, float] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_kpm(self, node_id: str, cell_id: str, timestamp: float) -> dict:
        """Return a KPM indication dict for the given cell at *timestamp*."""
        state = self._get_node_state(node_id)
        cell_phase = self._get_cell_phase(cell_id)

        load = self._daily_load(timestamp, extra_phase=cell_phase)
        backhaul_load = self._daily_load(timestamp, extra_phase=state.phase_offset)

        # Refresh backhaul congestion with a slow moving average
        state.backhaul_congestion = (
            0.9 * state.backhaul_congestion + 0.1 * backhaul_load
        )

        # --- PRB utilisation (0 … 1) ---
        prb_base = 0.15 + 0.7 * load
        prb_util = float(np.clip(
            prb_base + self._noise(0.05) + 0.15 * state.backhaul_congestion,
            0.02, 0.98,
        ))

        # --- UE count (5 … 80) ---
        ue_base = 5 + 70 * load
        ue_count = int(np.clip(
            ue_base + self._noise(4.0),
            5, 80,
        ))

        # --- Throughput (1 … 200 Mbps) ---
        tp_base = 5.0 + 185.0 * load * (1.0 - 0.4 * state.backhaul_congestion)
        throughput = float(np.clip(
            tp_base + self._noise(10.0),
            1.0, 200.0,
        ))

        # --- SINR (-5 … 30 dB) ---
        # Inversely correlated with load (more UEs → more interference)
        sinr_base = 25.0 - 22.0 * load
        sinr = float(np.clip(
            sinr_base + self._noise(2.5),
            -5.0, 30.0,
        ))

        # --- RSRP (-120 … -60 dBm) ---
        rsrp_base = -65.0 - 35.0 * load
        rsrp = float(np.clip(
            rsrp_base + self._noise(3.0),
            -120.0, -60.0,
        ))

        # --- RSRQ (-20 … -3 dB) ---
        rsrq_base = -5.0 - 11.0 * load
        rsrq = float(np.clip(
            rsrq_base + self._noise(1.0),
            -20.0, -3.0,
        ))

        # --- Volume (derived from throughput over a 100 ms window) ---
        window_s = 0.1
        dl_volume_mb = throughput * window_s / 8.0  # Mbps → MB
        ul_volume_mb = dl_volume_mb * (0.15 + 0.10 * float(self._rng.random()))

        # --- Handover events ---
        ho_lambda = max(0.0, ue_count * load * 0.02)
        ho_attempts = int(self._rng.poisson(ho_lambda))
        ho_successes = int(
            ho_attempts * np.clip(0.85 + self._noise(0.05), 0.0, 1.0)
        )

        metrics = CellMetrics(
            node_id=node_id,
            cell_id=cell_id,
            timestamp=timestamp,
            rsrp=round(rsrp, 2),
            rsrq=round(rsrq, 2),
            sinr=round(sinr, 2),
            prb_utilization=round(prb_util, 4),
            throughput_mbps=round(throughput, 2),
            ue_count=ue_count,
            dl_volume_mb=round(dl_volume_mb, 4),
            ul_volume_mb=round(ul_volume_mb, 4),
            ho_attempts=ho_attempts,
            ho_successes=ho_successes,
        )
        return metrics.to_dict()

    def generate_rc(self, node_id: str, cell_id: str, ue_id: str) -> dict:
        """
        Generate an RC (RAN Control) UE measurement report.

        Includes a handover-required flag and a target-cell recommendation
        when RSRP is poor.
        """
        ts = time.time()
        kpm = self.generate_kpm(node_id, cell_id, ts)

        rsrp = kpm["rsrp"]
        sinr = kpm["sinr"]

        # Simple HO decision: flag if RSRP below threshold or SINR poor
        ho_required = rsrp < -105.0 or sinr < 0.0

        # Suggest a neighbour cell as target (round-robin within the node)
        cell_index = int(cell_id.split("_")[-1]) if "_" in cell_id else 0
        num_cells = 3
        target_cell_index = (cell_index % num_cells) + 1
        target_cell = f"{node_id}_cell_{target_cell_index:03d}"

        return {
            "node_id": node_id,
            "cell_id": cell_id,
            "ue_id": ue_id,
            "timestamp": ts,
            "rsrp": rsrp,
            "rsrq": kpm["rsrq"],
            "sinr": sinr,
            "ho_required": ho_required,
            "target_cell": target_cell if ho_required else None,
            "ue_count": kpm["ue_count"],
            "prb_utilization": kpm["prb_utilization"],
        }

    def generate_ccc(self, node_id: str, slice_id: str) -> dict:
        """
        Generate a CCC (Capacity, Coverage & Control) slice report.

        Each slice is assigned a fraction of PRBs with guaranteed and
        maximum bitrate limits.
        """
        ts = time.time()
        state = self._get_node_state(node_id)
        load = self._daily_load(ts)

        # Slice fractions vary around a nominal value
        nominal_prb = {
            "slice_embb": 0.50,
            "slice_urllc": 0.20,
            "slice_mmtc": 0.10,
        }.get(slice_id, 0.30)

        prb_percentage = float(np.clip(
            nominal_prb + 0.15 * load + self._noise(0.03),
            0.05, 0.90,
        ))

        # Bitrates scale with PRB percentage
        guaranteed_bitrate = round(prb_percentage * 100.0, 1)   # Mbps
        max_bitrate = round(guaranteed_bitrate * (1.5 + 0.5 * float(self._rng.random())), 1)

        return {
            "node_id": node_id,
            "slice_id": slice_id,
            "timestamp": ts,
            "prb_percentage": round(prb_percentage, 4),
            "guaranteed_bitrate_mbps": guaranteed_bitrate,
            "max_bitrate_mbps": max_bitrate,
            "current_load": round(load, 4),
            "backhaul_congestion": round(state.backhaul_congestion, 4),
        }

    def generate_ni(self, node_id: str, cell_id: str) -> dict:
        """
        Generate a Network Interface (NI) interference report.

        Returns the aggregate interference level and the list of neighbour
        cells that are the dominant contributors.
        """
        ts = time.time()
        load = self._daily_load(ts)

        # Interference rises with overall network load
        interference_base = -110.0 + 25.0 * load   # dBm
        interference_level = float(np.clip(
            interference_base + self._noise(3.0),
            -120.0, -60.0,
        ))

        # Randomly select 1-3 neighbour cells as interferers
        num_neighbors = int(self._rng.integers(1, 4))
        neighbor_cells: List[str] = []
        for i in range(num_neighbors):
            # Pick a different node for variety
            neighbor_node_index = (int(node_id[-3:]) + i) % 5 + 1
            neighbor_node = f"gnb_{neighbor_node_index:03d}"
            neighbor_cell_index = int(self._rng.integers(1, 4))
            neighbor_cells.append(f"{neighbor_node}_cell_{neighbor_cell_index:03d}")

        return {
            "node_id": node_id,
            "cell_id": cell_id,
            "timestamp": ts,
            "interference_level_dbm": round(interference_level, 2),
            "interference_neighbor_cells": neighbor_cells,
            "num_interferers": num_neighbors,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _daily_load(self, timestamp: float, extra_phase: float = 0.0) -> float:
        """
        Return a load factor in [0, 1] based on a double-peak sinusoidal
        model.  Peaks occur near 12:00 and 18:00 UTC.
        """
        day_s = timestamp % self._SECONDS_PER_DAY

        # Two sine waves with different amplitudes
        peak1 = 0.5 * (1.0 + math.sin(
            2.0 * math.pi * (day_s - self._PEAK_1_S) / self._SECONDS_PER_DAY
            + extra_phase
        ))
        peak2 = 0.3 * (1.0 + math.sin(
            2.0 * math.pi * (day_s - self._PEAK_2_S) / self._SECONDS_PER_DAY
            + extra_phase
        ))
        # Blend: peak2 is secondary
        combined = (peak1 + peak2) / 1.6
        return float(np.clip(combined, 0.0, 1.0))

    def _noise(self, std: float) -> float:
        """Draw a single Gaussian sample with zero mean and given std."""
        return float(self._rng.normal(0.0, std))

    def _get_node_state(self, node_id: str) -> _NodeState:
        if node_id not in self._node_states:
            # Give each node a unique phase shift so they are not in lockstep
            seed_val = sum(ord(c) for c in node_id)
            self._node_states[node_id] = _NodeState(
                phase_offset=float((seed_val % 100) / 100.0 * 2.0 * math.pi)
            )
        return self._node_states[node_id]

    def _get_cell_phase(self, cell_id: str) -> float:
        if cell_id not in self._cell_phases:
            seed_val = sum(ord(c) for c in cell_id)
            self._cell_phases[cell_id] = float(
                (seed_val % 100) / 100.0 * 0.5 * math.pi   # small offset
            )
        return self._cell_phases[cell_id]
