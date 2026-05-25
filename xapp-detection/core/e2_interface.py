"""
E2 Interface Simulation for Near-RT RIC
Simulates the E2AP protocol layer between the Near-RT RIC and gNB (E2 nodes).

Implements:
- E2AP message types: SETUP, SUBSCRIPTION, INDICATION, CONTROL
- E2 node registry with simulated gNBs
- Realistic KPM/RC/CCC/NI message generation
- Subscription management (per xApp, per node, per service model)
- Control message routing to E2 nodes
- Rate limiting and burst simulation
- Full RAN metrics: RSRP, RSRQ, SINR, throughput, UE counts, PRB utilization
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# E2AP Message types and service models
# ---------------------------------------------------------------------------

class E2APMessageType(Enum):
    SETUP_REQUEST = "E2SetupRequest"
    SETUP_RESPONSE = "E2SetupResponse"
    SETUP_FAILURE = "E2SetupFailure"
    SUBSCRIPTION_REQUEST = "RICsubscriptionRequest"
    SUBSCRIPTION_RESPONSE = "RICsubscriptionResponse"
    SUBSCRIPTION_FAILURE = "RICsubscriptionFailure"
    SUBSCRIPTION_DELETE = "RICsubscriptionDeleteRequest"
    INDICATION = "RICindication"
    CONTROL_REQUEST = "RICcontrolRequest"
    CONTROL_ACKNOWLEDGE = "RICcontrolAcknowledge"
    CONTROL_FAILURE = "RICcontrolFailure"
    SERVICE_UPDATE = "RICserviceUpdate"
    NODE_CONFIG_UPDATE = "E2nodeConfigurationUpdate"
    RESET_REQUEST = "ResetRequest"
    RESET_RESPONSE = "ResetResponse"
    ERROR_INDICATION = "ErrorIndication"


class ServiceModel(Enum):
    KPM = "ORAN-E2SM-KPM"      # Key Performance Metrics
    RC = "ORAN-E2SM-RC"        # RAN Control
    CCC = "ORAN-E2SM-CCC"      # Cell Configuration and Control
    NI = "ORAN-E2SM-NI"        # Network Interface
    RSM = "ORAN-E2SM-RSM"      # Resource Status Monitoring


class IndicationType(Enum):
    REPORT = "report"
    INSERT = "insert"


class ControlOutcome(Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    PARTIAL = "partial"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class E2APMessage:
    msg_type: E2APMessageType
    transaction_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = field(default_factory=time.time)
    source_node: str = ""
    dest_node: str = ""
    payload: Dict[str, Any] = field(default_factory=dict)
    service_model: Optional[ServiceModel] = None
    ric_request_id: int = 0
    ran_function_id: int = 0

    def to_dict(self) -> Dict:
        return {
            "msg_type": self.msg_type.value,
            "transaction_id": self.transaction_id,
            "timestamp": self.timestamp,
            "source": self.source_node,
            "dest": self.dest_node,
            "service_model": self.service_model.value if self.service_model else None,
            "payload_keys": list(self.payload.keys()),
        }


@dataclass
class UEMetrics:
    ue_id: str
    rsrp_dbm: float           # Reference Signal Received Power [-140, -44] dBm
    rsrq_db: float            # Reference Signal Received Quality [-20, -3] dB
    sinr_db: float            # Signal-to-Interference-plus-Noise Ratio [-10, 30] dB
    cqi: int                  # Channel Quality Indicator [0, 15]
    dl_throughput_mbps: float
    ul_throughput_mbps: float
    dl_prb_usage: float       # [0.0, 1.0]
    ul_prb_usage: float
    rlc_dl_delay_ms: float
    rlc_ul_delay_ms: float
    harq_dl_error_rate: float # [0.0, 1.0]
    harq_ul_error_rate: float
    mcs_dl: int               # Modulation and Coding Scheme [0, 28]
    mcs_ul: int
    rank_indicator: int       # MIMO rank [1, 4]
    cell_id: str

    def to_dict(self) -> Dict:
        return self.__dict__.copy()


@dataclass
class CellMetrics:
    cell_id: str
    node_id: str
    pci: int                  # Physical Cell Identity [0, 1007]
    dl_arfcn: int             # Downlink ARFCN
    ul_arfcn: int
    dl_bandwidth_mhz: float
    ul_bandwidth_mhz: float
    active_ue_count: int
    connected_ue_count: int
    dl_prb_utilization: float # [0.0, 1.0]
    ul_prb_utilization: float
    avg_rsrp_dbm: float
    avg_rsrq_db: float
    avg_sinr_db: float
    dl_throughput_mbps: float
    ul_throughput_mbps: float
    cell_availability: float  # [0.0, 1.0]
    handover_attempts: int
    handover_success_rate: float
    rach_attempts: int
    rach_success_rate: float
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict:
        return self.__dict__.copy()


@dataclass
class E2NodeInfo:
    node_id: str
    global_e2_node_id: str
    node_type: str            # "gNB", "en-gNB", "ng-eNB"
    ran_functions: List[ServiceModel]
    num_cells: int
    location: Tuple[float, float]  # (lat, lon)
    connected_to_ric: bool = True
    setup_complete: bool = False
    registered_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    message_count: int = 0
    control_count: int = 0
    cells: List[str] = field(default_factory=list)  # cell_id list
    ue_pool_size: int = 100

    def to_dict(self) -> Dict:
        return {
            "node_id": self.node_id,
            "global_id": self.global_e2_node_id,
            "type": self.node_type,
            "ran_functions": [sm.value for sm in self.ran_functions],
            "num_cells": self.num_cells,
            "connected": self.connected_to_ric,
            "setup_complete": self.setup_complete,
            "message_count": self.message_count,
            "control_count": self.control_count,
            "cells": self.cells,
        }


@dataclass
class E2Subscription:
    sub_id: str
    xapp_id: str
    node_id: str
    service_model: ServiceModel
    ran_function_id: int
    report_period_ms: int
    granularity_period: int
    action_type: IndicationType
    event_trigger_definition: Dict[str, Any]
    ric_action_id: int
    created_at: float = field(default_factory=time.time)
    indication_count: int = 0
    last_indication_at: float = 0.0
    active: bool = True

    def to_dict(self) -> Dict:
        return {
            "sub_id": self.sub_id,
            "xapp_id": self.xapp_id,
            "node_id": self.node_id,
            "service_model": self.service_model.value,
            "report_period_ms": self.report_period_ms,
            "action_type": self.action_type.value,
            "indication_count": self.indication_count,
            "active": self.active,
            "age_s": round(time.time() - self.created_at, 1),
        }


@dataclass
class ControlRecord:
    control_id: str
    xapp_id: str
    node_id: str
    cell_id: Optional[str]
    action: str
    parameters: Dict[str, Any]
    outcome: ControlOutcome
    timestamp: float = field(default_factory=time.time)
    latency_ms: float = 0.0

    def to_dict(self) -> Dict:
        return {
            "control_id": self.control_id,
            "xapp_id": self.xapp_id,
            "node_id": self.node_id,
            "cell_id": self.cell_id,
            "action": self.action,
            "outcome": self.outcome.value,
            "latency_ms": round(self.latency_ms, 2),
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Token bucket rate limiter
# ---------------------------------------------------------------------------

class TokenBucket:
    def __init__(self, rate: float, burst: int):
        self.rate = rate
        self.burst = burst
        self._tokens: float = float(burst)
        self._last: float = time.time()

    def consume(self, n: int = 1) -> bool:
        now = time.time()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now
        if self._tokens >= n:
            self._tokens -= n
            return True
        return False

    def available(self) -> float:
        return self._tokens


# ---------------------------------------------------------------------------
# RAN metric generators
# ---------------------------------------------------------------------------

class RANMetricsGenerator:
    """
    Generates realistic RAN metrics for simulated gNB cells and UEs.
    Models temporal correlation, load patterns, and cell-to-cell variation.
    """

    # RAN frequency bands for ARFCN simulation
    _ARFCN_BANDS = [
        (174800, 175200, 100),   # n1  2100 MHz
        (361000, 362000, 100),   # n3  1800 MHz
        (620000, 621000, 100),   # n41 2500 MHz
        (2054166, 2054266, 100), # n78 3500 MHz
        (2229166, 2229266, 100), # n79 4500 MHz
    ]

    def __init__(self, seed: Optional[int] = None):
        self._rng = random.Random(seed)
        # Per-cell state for temporal correlation
        self._cell_state: Dict[str, Dict[str, float]] = {}

    def _init_cell_state(self, cell_id: str) -> Dict[str, float]:
        rng = self._rng
        state = {
            "load_factor": rng.uniform(0.1, 0.9),
            "load_trend": rng.uniform(-0.01, 0.01),
            "ue_base": float(rng.randint(5, 80)),
            "noise_phase": rng.uniform(0, 2 * math.pi),
            "dl_prb": rng.uniform(0.1, 0.8),
            "ul_prb": rng.uniform(0.05, 0.5),
            "rsrp_base": rng.uniform(-100, -70),
            "sinr_base": rng.uniform(5, 25),
        }
        self._cell_state[cell_id] = state
        return state

    def generate_cell_metrics(self, cell_id: str, node_id: str, pci: int) -> CellMetrics:
        rng = self._rng
        state = self._cell_state.get(cell_id) or self._init_cell_state(cell_id)

        # Evolve load over time with sinusoidal daily pattern
        t = time.time()
        hour_phase = (t % 86400) / 86400 * 2 * math.pi
        daily_load = 0.5 + 0.4 * math.sin(hour_phase - math.pi / 2)
        # Random walk on load factor
        state["load_factor"] = max(0.02, min(0.98, state["load_factor"] + state["load_trend"] + rng.gauss(0, 0.01)))
        state["load_trend"] = max(-0.02, min(0.02, state["load_trend"] + rng.gauss(0, 0.002)))

        load = (state["load_factor"] + daily_load) / 2.0
        dl_prb = min(0.99, load + rng.gauss(0, 0.05))
        ul_prb = min(0.99, load * 0.6 + rng.gauss(0, 0.04))
        active_ue = max(0, int(state["ue_base"] * load + rng.gauss(0, 3)))
        connected_ue = max(active_ue, int(active_ue * 1.2 + rng.gauss(0, 2)))

        dl_bandwidth = rng.choice([20.0, 40.0, 80.0, 100.0])
        ul_bandwidth = dl_bandwidth

        dl_arfcn_range = rng.choice(self._ARFCN_BANDS)
        dl_arfcn = rng.randint(dl_arfcn_range[0], dl_arfcn_range[1])
        ul_arfcn = dl_arfcn - dl_arfcn_range[2]

        # Spectral efficiency: realistic 3-8 bps/Hz
        se = rng.uniform(3.0, 8.0) * (0.5 + 0.5 * (1 - dl_prb))
        dl_tput = dl_bandwidth * 1e6 * se * dl_prb / 1e6  # Mbps
        ul_tput = ul_bandwidth * 1e6 * se * 0.5 * ul_prb / 1e6

        avg_rsrp = state["rsrp_base"] + rng.gauss(0, 3)
        avg_sinr = state["sinr_base"] * (1 - 0.3 * dl_prb) + rng.gauss(0, 2)
        avg_rsrq = max(-20, -5 - 2 * dl_prb + rng.gauss(0, 1))

        ho_attempts = max(0, int(active_ue * 0.05 * load + rng.expovariate(5)))
        ho_success_rate = max(0.7, 1.0 - 0.1 * dl_prb + rng.gauss(0, 0.02))
        rach_attempts = max(0, int(active_ue * 0.2 + rng.expovariate(2)))
        rach_success_rate = max(0.85, 1.0 - 0.05 * load + rng.gauss(0, 0.01))

        return CellMetrics(
            cell_id=cell_id,
            node_id=node_id,
            pci=pci,
            dl_arfcn=dl_arfcn,
            ul_arfcn=ul_arfcn,
            dl_bandwidth_mhz=dl_bandwidth,
            ul_bandwidth_mhz=ul_bandwidth,
            active_ue_count=active_ue,
            connected_ue_count=connected_ue,
            dl_prb_utilization=round(max(0.0, min(1.0, dl_prb)), 4),
            ul_prb_utilization=round(max(0.0, min(1.0, ul_prb)), 4),
            avg_rsrp_dbm=round(avg_rsrp, 2),
            avg_rsrq_db=round(avg_rsrq, 2),
            avg_sinr_db=round(avg_sinr, 2),
            dl_throughput_mbps=round(max(0.0, dl_tput), 2),
            ul_throughput_mbps=round(max(0.0, ul_tput), 2),
            cell_availability=round(rng.uniform(0.995, 1.0), 5),
            handover_attempts=ho_attempts,
            handover_success_rate=round(min(1.0, max(0.0, ho_success_rate)), 4),
            rach_attempts=rach_attempts,
            rach_success_rate=round(min(1.0, max(0.0, rach_success_rate)), 4),
        )

    def generate_ue_metrics(self, ue_id: str, cell_id: str, cell_metrics: CellMetrics) -> UEMetrics:
        rng = self._rng
        load = cell_metrics.dl_prb_utilization

        rsrp = cell_metrics.avg_rsrp_dbm + rng.gauss(0, 8)
        rsrp = max(-140, min(-44, rsrp))
        sinr = cell_metrics.avg_sinr_db + rng.gauss(0, 4)
        sinr = max(-10, min(30, sinr))
        rsrq = cell_metrics.avg_rsrq_db + rng.gauss(0, 2)
        rsrq = max(-20, min(-3, rsrq))
        cqi = max(0, min(15, int((sinr + 10) / 40 * 15 + rng.gauss(0, 1))))
        mcs_dl = max(0, min(28, int(cqi * 28 / 15 + rng.gauss(0, 0.5))))
        mcs_ul = max(0, min(28, int(cqi * 0.8 * 28 / 15 + rng.gauss(0, 0.5))))
        rank = 1 if sinr < 5 else (2 if sinr < 15 else (3 if sinr < 22 else 4))

        ue_share = 1.0 / max(1, cell_metrics.active_ue_count)
        dl_tput = cell_metrics.dl_throughput_mbps * ue_share * rng.uniform(0.5, 1.5)
        ul_tput = cell_metrics.ul_throughput_mbps * ue_share * rng.uniform(0.4, 1.3)
        dl_prb = max(0.0, min(1.0, cell_metrics.dl_prb_utilization * rng.uniform(0.5, 1.5) / max(1, cell_metrics.active_ue_count)))
        ul_prb = max(0.0, min(1.0, cell_metrics.ul_prb_utilization * rng.uniform(0.4, 1.3) / max(1, cell_metrics.active_ue_count)))

        harq_dl_err = max(0.0, min(0.3, (1 - cqi / 15) * 0.1 + rng.expovariate(20)))
        harq_ul_err = max(0.0, min(0.3, harq_dl_err * 0.8 + rng.gauss(0, 0.01)))
        rlc_dl_delay = max(0.5, 2.0 + load * 8 + rng.expovariate(0.5))
        rlc_ul_delay = max(0.5, 1.5 + load * 6 + rng.expovariate(0.6))

        return UEMetrics(
            ue_id=ue_id,
            rsrp_dbm=round(rsrp, 2),
            rsrq_db=round(rsrq, 2),
            sinr_db=round(sinr, 2),
            cqi=cqi,
            dl_throughput_mbps=round(max(0.0, dl_tput), 3),
            ul_throughput_mbps=round(max(0.0, ul_tput), 3),
            dl_prb_usage=round(dl_prb, 4),
            ul_prb_usage=round(ul_prb, 4),
            rlc_dl_delay_ms=round(rlc_dl_delay, 2),
            rlc_ul_delay_ms=round(rlc_ul_delay, 2),
            harq_dl_error_rate=round(harq_dl_err, 4),
            harq_ul_error_rate=round(harq_ul_err, 4),
            mcs_dl=mcs_dl,
            mcs_ul=mcs_ul,
            rank_indicator=rank,
            cell_id=cell_id,
        )


# ---------------------------------------------------------------------------
# Service model indication generators
# ---------------------------------------------------------------------------

class IndicationGenerator:
    """Generates realistic E2 indication payloads for each service model."""

    def __init__(self, metrics_gen: RANMetricsGenerator):
        self._gen = metrics_gen

    def generate_kpm_indication(
        self,
        node: E2NodeInfo,
        cell_ids: List[str],
        granularity_period: int = 1000,
        include_ue_level: bool = True,
    ) -> Dict[str, Any]:
        """KPM (Key Performance Metrics) indication - reports cell and UE KPIs."""
        cell_reports = []
        for cell_id in cell_ids:
            pci = int(cell_id.split("_")[-1], 16) % 1008 if "_" in cell_id else random.randint(0, 1007)
            cell_m = self._gen.generate_cell_metrics(cell_id, node.node_id, pci)
            ue_reports = []
            if include_ue_level and cell_m.active_ue_count > 0:
                n_ues = min(cell_m.active_ue_count, 10)  # cap for message size
                for i in range(n_ues):
                    ue_id = f"ue_{node.node_id}_{cell_id}_{i:03d}"
                    ue_m = self._gen.generate_ue_metrics(ue_id, cell_id, cell_m)
                    ue_reports.append(ue_m.to_dict())
            cell_reports.append({
                "cell_metrics": cell_m.to_dict(),
                "ue_metrics": ue_reports,
            })

        return {
            "service_model": ServiceModel.KPM.value,
            "node_id": node.node_id,
            "timestamp": time.time(),
            "granularity_period_ms": granularity_period,
            "pm_containers": cell_reports,
            "indication_header": {
                "collet_start_time": time.time() - granularity_period / 1000,
                "file_format_version": "1.0",
                "sender_name": node.node_id,
                "sender_type": node.node_type,
            },
        }

    def generate_rc_indication(self, node: E2NodeInfo, cell_ids: List[str]) -> Dict[str, Any]:
        """RC (RAN Control) insert indication - signals handover or policy insertion need."""
        rng = random.Random()
        cell_id = rng.choice(cell_ids) if cell_ids else f"{node.node_id}_cell_0"
        pci = rng.randint(0, 1007)
        cell_m = self._gen.generate_cell_metrics(cell_id, node.node_id, pci)
        ue_count = cell_m.active_ue_count
        triggered_ues = []
        for i in range(min(ue_count, 3)):
            ue_id = f"ue_{node.node_id}_{cell_id}_{i:03d}"
            ue_m = self._gen.generate_ue_metrics(ue_id, cell_id, cell_m)
            # Flag UEs that need intervention
            if ue_m.rsrp_dbm < -110 or ue_m.sinr_db < 0 or ue_m.harq_dl_error_rate > 0.15:
                triggered_ues.append({
                    "ue_id": ue_id,
                    "trigger_reason": "poor_radio_conditions",
                    "metrics": ue_m.to_dict(),
                    "candidate_targets": [f"{node.node_id}_cell_{j:03d}" for j in range(3) if j != i],
                })
        return {
            "service_model": ServiceModel.RC.value,
            "node_id": node.node_id,
            "cell_id": cell_id,
            "timestamp": time.time(),
            "insert_indication": {
                "trigger": "handover_required" if triggered_ues else "load_balance",
                "triggered_ues": triggered_ues,
                "cell_load": cell_m.dl_prb_utilization,
            },
        }

    def generate_ccc_indication(self, node: E2NodeInfo, cell_ids: List[str]) -> Dict[str, Any]:
        """CCC (Cell Configuration and Control) indication - current cell config report."""
        rng = random.Random()
        configs = []
        for cell_id in cell_ids[:3]:
            pci = rng.randint(0, 1007)
            cell_m = self._gen.generate_cell_metrics(cell_id, node.node_id, pci)
            configs.append({
                "cell_id": cell_id,
                "pci": pci,
                "tx_power_dbm": rng.uniform(20, 46),
                "antenna_tilt_deg": rng.uniform(-10, 10),
                "antenna_azimuth_deg": rng.uniform(0, 360),
                "dl_bandwidth_mhz": cell_m.dl_bandwidth_mhz,
                "ul_bandwidth_mhz": cell_m.ul_bandwidth_mhz,
                "dl_arfcn": cell_m.dl_arfcn,
                "ul_arfcn": cell_m.ul_arfcn,
                "scheduler_type": rng.choice(["proportional_fair", "round_robin", "max_rate"]),
                "max_ue_per_cell": rng.randint(64, 512),
                "prb_available_dl": 100,
                "prb_available_ul": 100,
                "current_load_dl": cell_m.dl_prb_utilization,
                "current_load_ul": cell_m.ul_prb_utilization,
            })
        return {
            "service_model": ServiceModel.CCC.value,
            "node_id": node.node_id,
            "timestamp": time.time(),
            "cell_configurations": configs,
            "configuration_version": rng.randint(1, 100),
        }

    def generate_ni_indication(self, node: E2NodeInfo) -> Dict[str, Any]:
        """NI (Network Interface) indication - Xn/X2 interface stats."""
        rng = random.Random()
        peers = [f"gnb_{rng.randint(100, 999):03d}" for _ in range(rng.randint(2, 6))]
        xn_stats = []
        for peer in peers:
            xn_stats.append({
                "peer_node_id": peer,
                "interface": "Xn",
                "xn_setup_status": "connected",
                "dl_xn_traffic_mbps": rng.uniform(0, 100),
                "ul_xn_traffic_mbps": rng.uniform(0, 50),
                "handover_out_count": rng.randint(0, 50),
                "handover_in_count": rng.randint(0, 50),
                "handover_success_rate": rng.uniform(0.9, 1.0),
                "path_switch_count": rng.randint(0, 10),
                "tnla_count": rng.randint(1, 4),
            })
        return {
            "service_model": ServiceModel.NI.value,
            "node_id": node.node_id,
            "timestamp": time.time(),
            "xn_interface_stats": xn_stats,
            "amf_connections": rng.randint(1, 3),
            "upf_connections": rng.randint(1, 4),
            "ng_setup_status": "connected",
            "n2_signaling_mbps": rng.uniform(0, 5),
            "n3_user_plane_mbps": rng.uniform(0, 500),
        }

    def generate_rsm_indication(self, node: E2NodeInfo, cell_ids: List[str]) -> Dict[str, Any]:
        """RSM (Resource Status Monitoring) indication - scheduler and resource info."""
        rng = random.Random()
        resource_reports = []
        for cell_id in cell_ids[:4]:
            pci = rng.randint(0, 1007)
            cell_m = self._gen.generate_cell_metrics(cell_id, node.node_id, pci)
            resource_reports.append({
                "cell_id": cell_id,
                "dl_total_prbs": 100,
                "ul_total_prbs": 100,
                "dl_used_prbs": int(cell_m.dl_prb_utilization * 100),
                "ul_used_prbs": int(cell_m.ul_prb_utilization * 100),
                "dl_crs_prbs": rng.randint(4, 8),
                "scheduling_algorithm": rng.choice(["PF", "RR", "MT"]),
                "active_bearers": rng.randint(10, 300),
                "qci_breakdown": {
                    "qci1_bearers": rng.randint(0, 20),   # VoIP
                    "qci5_bearers": rng.randint(0, 50),   # IMS signalling
                    "qci8_bearers": rng.randint(0, 200),  # Best effort
                    "qci9_bearers": rng.randint(0, 100),  # Best effort
                },
                "avg_buffer_occupancy_bytes": rng.randint(0, 65536),
            })
        return {
            "service_model": ServiceModel.RSM.value,
            "node_id": node.node_id,
            "timestamp": time.time(),
            "resource_status_reports": resource_reports,
        }


# ---------------------------------------------------------------------------
# E2 Interface
# ---------------------------------------------------------------------------

class E2Interface:
    """
    Simulates the E2 interface between Near-RT RIC and gNB nodes.

    Responsibilities:
    - Manage E2 node registry (simulated gNBs)
    - Process E2AP Setup requests from nodes
    - Accept and route subscription requests
    - Generate realistic indications for each service model
    - Route control messages to nodes
    - Simulate rate limiting and burst conditions
    - Maintain per-node and per-subscription statistics
    """

    DEFAULT_INDICATION_RATE_HZ = 1.0  # per subscription

    def __init__(
        self,
        max_nodes: int = 50,
        max_subscriptions_per_node: int = 100,
        indication_log_size: int = 2000,
        control_log_size: int = 1000,
    ):
        self._nodes: Dict[str, E2NodeInfo] = {}
        self._subscriptions: Dict[str, E2Subscription] = {}
        # node_id -> [sub_id]
        self._node_sub_index: Dict[str, List[str]] = defaultdict(list)
        # xapp_id -> [sub_id]
        self._xapp_sub_index: Dict[str, List[str]] = defaultdict(list)

        self._metrics_gen = RANMetricsGenerator()
        self._indication_gen = IndicationGenerator(self._metrics_gen)

        # Rate limiters per subscription
        self._sub_rate_limiters: Dict[str, TokenBucket] = {}
        # Rate limiters per node (total indication rate)
        self._node_rate_limiters: Dict[str, TokenBucket] = {}

        self._indication_log: deque = deque(maxlen=indication_log_size)
        self._control_log: deque = deque(maxlen=control_log_size)
        self._setup_log: List[Dict] = []

        # Indication callbacks: sub_id -> callback(xapp_id, sub_id, payload)
        self._indication_callbacks: Dict[str, Callable[[str, str, Dict], Awaitable[None]]] = {}

        self._max_nodes = max_nodes
        self._max_subs_per_node = max_subscriptions_per_node
        self._lock = asyncio.Lock()
        self._running = False
        self._indication_task: Optional[asyncio.Task] = None

        # Burst simulation state
        self._burst_active: Dict[str, bool] = {}  # node_id -> is_bursting

        logger.info("E2Interface initialized (max_nodes=%d, max_subs_per_node=%d)", max_nodes, max_subscriptions_per_node)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._indication_task = asyncio.create_task(self._indication_loop(), name="e2-indication-loop")
        logger.info("E2Interface started")

    async def stop(self) -> None:
        self._running = False
        if self._indication_task:
            self._indication_task.cancel()
            await asyncio.gather(self._indication_task, return_exceptions=True)
        logger.info("E2Interface stopped. nodes=%d subs=%d", len(self._nodes), len(self._subscriptions))

    # ------------------------------------------------------------------
    # Node management
    # ------------------------------------------------------------------

    def create_gnb(
        self,
        node_id: str,
        num_cells: int = 3,
        location: Tuple[float, float] = (0.0, 0.0),
        ran_functions: Optional[List[ServiceModel]] = None,
        ue_pool_size: int = 100,
    ) -> E2NodeInfo:
        if ran_functions is None:
            ran_functions = list(ServiceModel)
        cells = [f"{node_id}_cell_{i:02X}" for i in range(num_cells)]
        node = E2NodeInfo(
            node_id=node_id,
            global_e2_node_id=f"gnb-{uuid.uuid4().hex[:8]}",
            node_type="gNB",
            ran_functions=ran_functions,
            num_cells=num_cells,
            location=location,
            cells=cells,
            ue_pool_size=ue_pool_size,
        )
        return node

    async def process_e2_setup(self, node: E2NodeInfo) -> E2APMessage:
        if len(self._nodes) >= self._max_nodes:
            msg = E2APMessage(
                msg_type=E2APMessageType.SETUP_FAILURE,
                source_node="ric",
                dest_node=node.node_id,
                payload={"cause": "capacity_exceeded"},
            )
            self._setup_log.append({"node_id": node.node_id, "outcome": "failed", "ts": time.time()})
            return msg

        async with self._lock:
            self._nodes[node.node_id] = node
            node.setup_complete = True
            node.connected_to_ric = True
            self._node_rate_limiters[node.node_id] = TokenBucket(
                rate=50.0,   # max 50 indications/sec total per node
                burst=100,
            )
            self._burst_active[node.node_id] = False

        response = E2APMessage(
            msg_type=E2APMessageType.SETUP_RESPONSE,
            source_node="ric",
            dest_node=node.node_id,
            payload={
                "ric_id": "near-rt-ric-01",
                "accepted_ran_functions": [sm.value for sm in node.ran_functions],
                "e2_node_id": node.global_e2_node_id,
            },
        )
        self._setup_log.append({"node_id": node.node_id, "outcome": "success", "ts": time.time()})
        logger.info("E2 setup complete: node=%s cells=%d ran_functions=%d", node.node_id, node.num_cells, len(node.ran_functions))
        return response

    def get_node(self, node_id: str) -> Optional[E2NodeInfo]:
        return self._nodes.get(node_id)

    def list_nodes(self) -> List[Dict]:
        return [n.to_dict() for n in self._nodes.values()]

    # ------------------------------------------------------------------
    # Subscription management
    # ------------------------------------------------------------------

    async def add_subscription(
        self,
        xapp_id: str,
        node_id: str,
        service_model: ServiceModel,
        report_period_ms: int = 1000,
        granularity_period: int = 1000,
        action_type: IndicationType = IndicationType.REPORT,
        event_trigger: Optional[Dict[str, Any]] = None,
        callback: Optional[Callable[[str, str, Dict], Awaitable[None]]] = None,
    ) -> Tuple[Optional[str], str]:
        """
        Add an E2 subscription. Returns (sub_id, reason).
        sub_id is None if rejected.
        """
        node = self._nodes.get(node_id)
        if node is None:
            return None, f"node {node_id} not found"
        if service_model not in node.ran_functions:
            return None, f"service model {service_model.value} not supported by node {node_id}"

        async with self._lock:
            node_subs = self._node_sub_index[node_id]
            if len(node_subs) >= self._max_subs_per_node:
                return None, f"node {node_id} subscription limit reached"

            sub_id = f"e2sub-{node_id[:8]}-{uuid.uuid4().hex[:10]}"
            ran_function_id = {
                ServiceModel.KPM: 1, ServiceModel.RC: 2,
                ServiceModel.CCC: 3, ServiceModel.NI: 4, ServiceModel.RSM: 5,
            }.get(service_model, 0)

            sub = E2Subscription(
                sub_id=sub_id,
                xapp_id=xapp_id,
                node_id=node_id,
                service_model=service_model,
                ran_function_id=ran_function_id,
                report_period_ms=max(10, report_period_ms),
                granularity_period=granularity_period,
                action_type=action_type,
                event_trigger_definition=event_trigger or {},
                ric_action_id=int(uuid.uuid4().int % 65535),
            )
            self._subscriptions[sub_id] = sub
            self._node_sub_index[node_id].append(sub_id)
            self._xapp_sub_index[xapp_id].append(sub_id)

            # Rate limiter: indication rate = 1000 / period_ms messages/sec
            rate = min(100.0, 1000.0 / max(10, report_period_ms))
            self._sub_rate_limiters[sub_id] = TokenBucket(rate=rate, burst=max(5, int(rate * 2)))

            if callback is not None:
                self._indication_callbacks[sub_id] = callback

        logger.info("E2 subscription added: %s xApp=%s node=%s sm=%s period=%dms", sub_id, xapp_id, node_id, service_model.value, report_period_ms)
        return sub_id, "ok"

    async def remove_subscription(self, sub_id: str, xapp_id: str) -> Tuple[bool, str]:
        async with self._lock:
            sub = self._subscriptions.get(sub_id)
            if sub is None:
                return False, f"subscription {sub_id} not found"
            if sub.xapp_id != xapp_id:
                return False, "permission denied"
            sub.active = False
            del self._subscriptions[sub_id]
            node_subs = self._node_sub_index.get(sub.node_id, [])
            if sub_id in node_subs:
                node_subs.remove(sub_id)
            xapp_subs = self._xapp_sub_index.get(xapp_id, [])
            if sub_id in xapp_subs:
                xapp_subs.remove(sub_id)
            self._sub_rate_limiters.pop(sub_id, None)
            self._indication_callbacks.pop(sub_id, None)
        logger.info("E2 subscription removed: %s by xApp=%s", sub_id, xapp_id)
        return True, "removed"

    def get_subscriptions_for_xapp(self, xapp_id: str) -> List[E2Subscription]:
        return [self._subscriptions[sid] for sid in self._xapp_sub_index.get(xapp_id, []) if sid in self._subscriptions]

    def get_subscriptions_for_node(self, node_id: str) -> List[E2Subscription]:
        return [self._subscriptions[sid] for sid in self._node_sub_index.get(node_id, []) if sid in self._subscriptions]

    # ------------------------------------------------------------------
    # Control message routing
    # ------------------------------------------------------------------

    async def send_control(
        self,
        xapp_id: str,
        node_id: str,
        cell_id: Optional[str],
        action: str,
        parameters: Dict[str, Any],
    ) -> ControlRecord:
        t0 = time.perf_counter()
        node = self._nodes.get(node_id)
        outcome = ControlOutcome.FAILURE
        if node is None:
            logger.warning("Control to unknown node %s from xApp %s", node_id, xapp_id)
        elif not node.setup_complete:
            logger.warning("Control to uninitialized node %s", node_id)
        else:
            # Simulate control processing at node
            success_prob = 0.95
            if action in ("handover_ue", "cell_off"):
                success_prob = 0.85  # harder operations
            if random.random() < success_prob:
                outcome = ControlOutcome.SUCCESS
                node.control_count += 1
            else:
                outcome = ControlOutcome.PARTIAL

        latency_ms = (time.perf_counter() - t0) * 1000 + random.gauss(3, 1)

        record = ControlRecord(
            control_id=uuid.uuid4().hex[:12],
            xapp_id=xapp_id,
            node_id=node_id,
            cell_id=cell_id,
            action=action,
            parameters=parameters,
            outcome=outcome,
            latency_ms=max(0.5, latency_ms),
        )
        self._control_log.append(record)
        logger.debug("E2 control: xApp=%s node=%s action=%s outcome=%s latency=%.1fms", xapp_id, node_id, action, outcome.value, latency_ms)
        return record

    # ------------------------------------------------------------------
    # Indication generation loop
    # ------------------------------------------------------------------

    async def _indication_loop(self) -> None:
        """
        Periodically generates E2 indications for all active subscriptions
        at their configured reporting periods.
        """
        logger.debug("E2 indication loop started")
        tick = 0
        while self._running:
            try:
                tick += 1
                now = time.time()
                async with self._lock:
                    subs_snapshot = list(self._subscriptions.values())

                for sub in subs_snapshot:
                    if not sub.active:
                        continue
                    elapsed_since = now - sub.last_indication_at
                    if elapsed_since < sub.report_period_ms / 1000.0:
                        continue

                    # Node rate limiter
                    node_limiter = self._node_rate_limiters.get(sub.node_id)
                    if node_limiter and not node_limiter.consume():
                        continue

                    # Subscription-level rate limiter
                    sub_limiter = self._sub_rate_limiters.get(sub.sub_id)
                    if sub_limiter and not sub_limiter.consume():
                        continue

                    node = self._nodes.get(sub.node_id)
                    if node is None or not node.connected_to_ric:
                        continue

                    payload = self._generate_indication(sub, node)
                    sub.indication_count += 1
                    sub.last_indication_at = now
                    node.message_count += 1

                    self._indication_log.append({
                        "ts": now,
                        "sub_id": sub.sub_id,
                        "xapp_id": sub.xapp_id,
                        "node_id": sub.node_id,
                        "service_model": sub.service_model.value,
                        "payload_size_keys": len(payload),
                    })

                    cb = self._indication_callbacks.get(sub.sub_id)
                    if cb is not None:
                        try:
                            await cb(sub.xapp_id, sub.sub_id, payload)
                        except Exception as exc:
                            logger.error("Indication callback error sub=%s: %s", sub.sub_id, exc)

                # Burst simulation: occasionally spike one node
                if tick % 50 == 0:
                    await self._simulate_burst_event()

                await asyncio.sleep(0.05)  # 20 Hz loop tick
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Indication loop error: %s", exc, exc_info=True)

    def _generate_indication(self, sub: E2Subscription, node: E2NodeInfo) -> Dict[str, Any]:
        gen = self._indication_gen
        cells = node.cells or [f"{node.node_id}_cell_00"]
        if sub.service_model == ServiceModel.KPM:
            return gen.generate_kpm_indication(node, cells)
        elif sub.service_model == ServiceModel.RC:
            return gen.generate_rc_indication(node, cells)
        elif sub.service_model == ServiceModel.CCC:
            return gen.generate_ccc_indication(node, cells)
        elif sub.service_model == ServiceModel.NI:
            return gen.generate_ni_indication(node)
        elif sub.service_model == ServiceModel.RSM:
            return gen.generate_rsm_indication(node, cells)
        else:
            return {"service_model": sub.service_model.value, "node_id": node.node_id, "timestamp": time.time()}

    async def _simulate_burst_event(self) -> None:
        """Occasionally simulate a burst of messages from a node (e.g. cell outage recovery)."""
        if not self._nodes:
            return
        node_id = random.choice(list(self._nodes.keys()))
        if self._burst_active.get(node_id, False):
            self._burst_active[node_id] = False  # end burst
            if node_id in self._node_rate_limiters:
                self._node_rate_limiters[node_id].rate = 50.0
                self._node_rate_limiters[node_id].burst = 100
        elif random.random() < 0.05:  # 5% chance to start burst
            self._burst_active[node_id] = True
            if node_id in self._node_rate_limiters:
                self._node_rate_limiters[node_id].rate = 200.0  # burst rate
                self._node_rate_limiters[node_id].burst = 500
            logger.debug("Burst simulation started for node %s", node_id)

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def get_indication_log(self, last_n: int = 50) -> List[Dict]:
        return list(self._indication_log)[-last_n:]

    def get_control_log(self, last_n: int = 50) -> List[Dict]:
        return [r.to_dict() for r in list(self._control_log)[-last_n:]]

    def get_subscription_stats(self) -> List[Dict]:
        return [s.to_dict() for s in self._subscriptions.values()]

    def get_summary(self) -> Dict:
        by_sm: Dict[str, int] = defaultdict(int)
        for sub in self._subscriptions.values():
            by_sm[sub.service_model.value] += 1
        return {
            "e2_nodes": len(self._nodes),
            "active_subscriptions": len(self._subscriptions),
            "subscriptions_by_service_model": dict(by_sm),
            "indication_log_entries": len(self._indication_log),
            "control_log_entries": len(self._control_log),
            "bursting_nodes": [nid for nid, b in self._burst_active.items() if b],
        }
