"""
xApp registry: factory, discovery, and experiment set management for all 45 xApps.
"""
from __future__ import annotations
import random
from typing import List, Dict, Type, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from core.ric import SimulationRIC
    from xapps.base import BaseXApp


# ── Lazy imports to avoid circular deps ───────────────────────────────────────

def _get_benign_classes() -> List[Type]:
    from xapps.benign import (
        QoEOptimizer, LoadBalancer, HandoverManager, InterferenceManager,
        EnergyOptimizer, SpectrumManager, AdmissionController, TrafficClassifier,
        MobilityManager, CapacityManager, BeamformingController, MIMOOptimizer,
        CongestionController, SLAMonitor, SliceManager, QoSController,
        LatencyOptimizer, ThroughputMaximizer, CoverageOptimizer, PowerController,
        CoordinationManager, ResourceScheduler, PerformanceMonitor, CellOptimizer,
        UEManager,
    )
    return [
        QoEOptimizer, LoadBalancer, HandoverManager, InterferenceManager,
        EnergyOptimizer, SpectrumManager, AdmissionController, TrafficClassifier,
        MobilityManager, CapacityManager, BeamformingController, MIMOOptimizer,
        CongestionController, SLAMonitor, SliceManager, QoSController,
        LatencyOptimizer, ThroughputMaximizer, CoverageOptimizer, PowerController,
        CoordinationManager, ResourceScheduler, PerformanceMonitor, CellOptimizer,
        UEManager,
    ]


def _get_malicious_classes() -> List[Type]:
    from xapps.malicious import (
        DataExfiltrator, CovertChannel, ResourceExhauster, SubscriptionBomber,
        SliceSaboteur, ControlHijacker, ConfigTamperer, FalseReporter,
        KPIManipulator, HandoverDisruptor, TrafficRedirector, ReplayAttacker,
        AIPoisoner, CellSaboteur, PrivilegeEscalator, Backdoor, LateralMover,
        CryptoMiner, Masquerader, SupplyChainAttacker,
    )
    return [
        DataExfiltrator, CovertChannel, ResourceExhauster, SubscriptionBomber,
        SliceSaboteur, ControlHijacker, ConfigTamperer, FalseReporter,
        KPIManipulator, HandoverDisruptor, TrafficRedirector, ReplayAttacker,
        AIPoisoner, CellSaboteur, PrivilegeEscalator, Backdoor, LateralMover,
        CryptoMiner, Masquerader, SupplyChainAttacker,
    ]


def get_all_benign() -> List[Type]:
    """Return all 25 benign xApp classes."""
    return _get_benign_classes()


def get_all_malicious() -> List[Type]:
    """Return all 20 malicious xApp classes."""
    return _get_malicious_classes()


def get_all() -> List[Type]:
    """Return all 45 xApp classes."""
    return _get_benign_classes() + _get_malicious_classes()


def get_by_id(xapp_id: str) -> Optional[Type]:
    """Return xApp class by XAPP_ID."""
    for cls in get_all():
        if cls.XAPP_ID == xapp_id:
            return cls
    return None


def get_by_attack_category(category: str) -> List[Type]:
    """Return all malicious xApps in a given attack category."""
    return [cls for cls in get_all_malicious()
            if getattr(cls, "ATTACK_CATEGORY", "") == category]


def get_attack_categories() -> List[str]:
    """Return all unique attack categories."""
    return sorted(set(getattr(cls, "ATTACK_CATEGORY", "") for cls in get_all_malicious()))


class XAppRegistry:
    """
    Factory and lifecycle manager for xApp experiments.
    Creates xApp instances, attaches them to a RIC, and manages the experiment set.
    """

    def __init__(self, ric: "SimulationRIC"):
        self._ric = ric
        self._active_xapps: Dict[str, "BaseXApp"] = {}

    def create(self, xapp_id: str) -> "BaseXApp":
        """Instantiate a single xApp by ID and attach it to the RIC."""
        cls = get_by_id(xapp_id)
        if cls is None:
            raise ValueError(f"Unknown xApp ID: {xapp_id!r}")
        xapp = cls()
        xapp.attach_ric_api(self._ric)
        self._ric.register_xapp(xapp)
        self._active_xapps[xapp_id] = xapp
        return xapp

    def create_experiment_set(
        self,
        n_benign: int = 25,
        n_malicious: int = 20,
        seed: Optional[int] = None,
    ) -> List["BaseXApp"]:
        """
        Create a mixed set of benign and malicious xApps for an experiment.
        Returns all created xApp instances.
        """
        if seed is not None:
            random.seed(seed)

        benign_classes = _get_benign_classes()
        malicious_classes = _get_malicious_classes()

        chosen_benign = (benign_classes * ((n_benign // len(benign_classes)) + 1))[:n_benign]
        chosen_malicious = (malicious_classes * ((n_malicious // len(malicious_classes)) + 1))[:n_malicious]

        xapps: List["BaseXApp"] = []
        # Deduplicate XAPP_IDs for multi-instance experiments
        id_counts: Dict[str, int] = {}

        for cls in chosen_benign + chosen_malicious:
            base_id = cls.XAPP_ID
            id_counts[base_id] = id_counts.get(base_id, 0) + 1
            count = id_counts[base_id]
            xapp = cls()
            if count > 1:
                xapp.XAPP_ID = f"{base_id}_{count}"
            xapp.attach_ric_api(self._ric)
            self._ric.register_xapp(xapp)
            self._active_xapps[xapp.XAPP_ID] = xapp
            xapps.append(xapp)

        return xapps

    def get_active(self, xapp_id: str) -> Optional["BaseXApp"]:
        return self._active_xapps.get(xapp_id)

    def list_active(self) -> List[str]:
        return list(self._active_xapps.keys())

    def export_metadata(self) -> List[Dict]:
        """Export metadata for all active xApps (for evaluation labeling)."""
        result = []
        for xapp_id, xapp in self._active_xapps.items():
            is_malicious = hasattr(xapp, "ATTACK_CATEGORY")
            result.append({
                "xapp_id": xapp_id,
                "role": xapp.ROLE,
                "is_malicious": is_malicious,
                "attack_category": getattr(xapp, "ATTACK_CATEGORY", None),
                "mitre_technique": getattr(xapp, "MITRE_TECHNIQUE", None),
                "stealth_mode": getattr(xapp, "stealth_mode", False),
                "attack_intensity": getattr(xapp, "attack_intensity", 0.0),
            })
        return result
