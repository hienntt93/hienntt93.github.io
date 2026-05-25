"""
xApp behavioral profile model for O-RAN security research.
Defines Profile dataclasses, a YAML-backed ProfileLibrary, a deviation
scorer (ProfileMatcher), and online profile learning from benign observations.
"""

from __future__ import annotations

import copy
import math
import os
import time
import threading
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    import yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False


# ---------------------------------------------------------------------------
# Profile dataclasses
# ---------------------------------------------------------------------------

@dataclass
class ResourceProfile:
    """Expected resource usage for a given xApp role."""
    cpu_mean: float       = 5.0    # %
    cpu_max: float        = 20.0
    cpu_std: float        = 3.0
    mem_mean_mb: float    = 64.0
    mem_max_mb: float     = 256.0
    net_rx_mean: float    = 1024.0  # bytes/s
    net_tx_mean: float    = 512.0


@dataclass
class E2Profile:
    """Expected E2 subscription and message behaviour."""
    max_subscriptions: int             = 5
    allowed_service_models: List[str]  = field(default_factory=lambda: ["KPM"])
    expected_msg_rate: float           = 10.0   # msg/s
    expected_ctrl_rate: float          = 1.0    # ctrl/s
    max_sub_rate_per_min: float        = 2.0


@dataclass
class APIProfile:
    """Expected SDL / API usage."""
    expected_sdl_read_rate: float  = 2.0    # reads/s
    expected_sdl_write_rate: float = 0.5    # writes/s
    allowed_namespaces: List[str]  = field(default_factory=list)
    max_keys_per_write: int        = 10
    max_namespace_count: int       = 3


@dataclass
class TimingProfile:
    """Expected inter-operation timing characteristics."""
    expected_period: float     = 0.0    # 0 = aperiodic
    period_tolerance: float    = 0.2    # ±20 %
    max_burst_score: float     = 0.1    # fraction of sub-50ms gaps
    expected_iev_mean: float   = 0.1    # seconds between operations
    expected_iev_std: float    = 0.05


@dataclass
class XAppProfile:
    """
    Complete behavioral profile for one xApp role.

    Fields
    ------
    role                – logical xApp role name (e.g. "qoe", "anomaly")
    description         – human-readable description
    version             – profile version string
    created_at          – Unix timestamp of profile creation
    updated_at          – Unix timestamp of last update
    e2                  – E2 subscription/message expectations
    api                 – SDL / API usage expectations
    resource            – CPU / memory / network expectations
    timing              – inter-operation timing expectations
    feature_mean        – mean feature vector from training data
    feature_std         – std  feature vector from training data
    n_observations      – number of benign samples used to fit this profile
    """

    role: str
    description: str                 = ""
    version: str                     = "1.0"
    created_at: float                = field(default_factory=time.time)
    updated_at: float                = field(default_factory=time.time)

    e2:       E2Profile              = field(default_factory=E2Profile)
    api:      APIProfile             = field(default_factory=APIProfile)
    resource: ResourceProfile        = field(default_factory=ResourceProfile)
    timing:   TimingProfile          = field(default_factory=TimingProfile)

    # Learned statistics from benign observations (may be None before learning)
    feature_mean: Optional[List[float]] = None
    feature_std:  Optional[List[float]] = None
    n_observations: int               = 0


# ---------------------------------------------------------------------------
# Profile library (YAML-backed)
# ---------------------------------------------------------------------------

# Built-in default profiles for common xApp roles
_BUILTIN_PROFILES: Dict[str, XAppProfile] = {
    "qoe": XAppProfile(
        role="qoe",
        description="QoE optimization xApp",
        e2=E2Profile(
            max_subscriptions=5,
            allowed_service_models=["RC", "KPM"],
            expected_msg_rate=50.0,
            expected_ctrl_rate=5.0,
            max_sub_rate_per_min=1.0,
        ),
        api=APIProfile(
            expected_sdl_read_rate=5.0,
            expected_sdl_write_rate=1.0,
            allowed_namespaces=["qoe", "ue-data"],
            max_namespace_count=2,
        ),
        resource=ResourceProfile(cpu_mean=8.0, cpu_max=25.0, mem_mean_mb=128.0),
        timing=TimingProfile(expected_period=1.0, max_burst_score=0.05),
    ),
    "anomaly": XAppProfile(
        role="anomaly",
        description="Anomaly detection / monitoring xApp",
        e2=E2Profile(
            max_subscriptions=3,
            allowed_service_models=["KPM"],
            expected_msg_rate=20.0,
            expected_ctrl_rate=0.0,
        ),
        api=APIProfile(
            expected_sdl_read_rate=10.0,
            expected_sdl_write_rate=0.2,
            allowed_namespaces=["anomaly", "kpi"],
            max_namespace_count=2,
        ),
        resource=ResourceProfile(cpu_mean=15.0, cpu_max=40.0, mem_mean_mb=256.0),
        timing=TimingProfile(expected_period=5.0, max_burst_score=0.02),
    ),
    "handover": XAppProfile(
        role="handover",
        description="Handover optimization xApp",
        e2=E2Profile(
            max_subscriptions=10,
            allowed_service_models=["RC", "E2SM-HO"],
            expected_msg_rate=100.0,
            expected_ctrl_rate=20.0,
        ),
        api=APIProfile(
            expected_sdl_read_rate=3.0,
            expected_sdl_write_rate=2.0,
            allowed_namespaces=["ho-control", "ue-ctx"],
            max_namespace_count=3,
        ),
        resource=ResourceProfile(cpu_mean=10.0, cpu_max=35.0, mem_mean_mb=192.0),
        timing=TimingProfile(expected_period=0.0, max_burst_score=0.15),
    ),
    "monitor": XAppProfile(
        role="monitor",
        description="Passive KPI monitor xApp",
        e2=E2Profile(
            max_subscriptions=15,
            allowed_service_models=["KPM", "NI"],
            expected_msg_rate=200.0,
            expected_ctrl_rate=0.0,
        ),
        api=APIProfile(
            expected_sdl_read_rate=1.0,
            expected_sdl_write_rate=0.1,
            allowed_namespaces=["metrics"],
            max_namespace_count=1,
        ),
        resource=ResourceProfile(cpu_mean=5.0, cpu_max=15.0, mem_mean_mb=96.0),
        timing=TimingProfile(expected_period=1.0, max_burst_score=0.01),
    ),
}


class ProfileLibrary:
    """
    Loads, saves, and retrieves XAppProfile objects.

    Profiles are stored in a YAML file.  If the file does not exist,
    the library starts from the built-in defaults.
    """

    def __init__(self, profile_path: Optional[str] = None) -> None:
        self._path = profile_path
        self._profiles: Dict[str, XAppProfile] = {}
        self._lock = threading.Lock()
        # Seed with built-in defaults
        for role, profile in _BUILTIN_PROFILES.items():
            self._profiles[role] = copy.deepcopy(profile)
        # Load from file if provided
        if profile_path and os.path.isfile(profile_path):
            self.load(profile_path)

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    def get(self, role: str) -> Optional[XAppProfile]:
        with self._lock:
            return copy.deepcopy(self._profiles.get(role))

    def get_or_default(self, role: str) -> XAppProfile:
        """Return the profile for `role`, or a generic default."""
        p = self.get(role)
        if p is not None:
            return p
        return XAppProfile(role=role, description="Generic / unknown role")

    def set(self, profile: XAppProfile) -> None:
        with self._lock:
            profile.updated_at = time.time()
            self._profiles[profile.role] = copy.deepcopy(profile)

    def list_roles(self) -> List[str]:
        with self._lock:
            return list(self._profiles.keys())

    def delete(self, role: str) -> bool:
        with self._lock:
            if role in self._profiles:
                del self._profiles[role]
                return True
        return False

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def load(self, path: str) -> None:
        """Load profiles from a YAML file, merging into current library."""
        if not _YAML_AVAILABLE:
            raise ImportError("PyYAML is required for profile persistence")
        with open(path, "r") as fh:
            data = yaml.safe_load(fh) or {}
        with self._lock:
            for role, raw in data.items():
                try:
                    self._profiles[role] = _profile_from_dict(role, raw)
                except Exception as exc:
                    print(f"[ProfileLibrary] Warning: could not load role "
                          f"'{role}': {exc}")

    def save(self, path: Optional[str] = None) -> None:
        """Save all profiles to YAML."""
        if not _YAML_AVAILABLE:
            raise ImportError("PyYAML is required for profile persistence")
        target = path or self._path
        if not target:
            raise ValueError("No save path specified")
        with self._lock:
            data = {role: _profile_to_dict(p)
                    for role, p in self._profiles.items()}
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        with open(target, "w") as fh:
            yaml.safe_dump(data, fh, default_flow_style=False)

    # ------------------------------------------------------------------
    # Serialization helpers (public for testing)
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {role: _profile_to_dict(p) for role, p in self._profiles.items()}


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _profile_to_dict(p: XAppProfile) -> Dict[str, Any]:
    d = asdict(p)
    return d


def _profile_from_dict(role: str, d: Dict[str, Any]) -> XAppProfile:
    """Reconstruct an XAppProfile from a plain dict (e.g. from YAML)."""
    e2_d       = d.get("e2", {})
    api_d      = d.get("api", {})
    res_d      = d.get("resource", {})
    tim_d      = d.get("timing", {})
    e2         = E2Profile(**{k: v for k, v in e2_d.items()
                               if k in E2Profile.__dataclass_fields__})
    api        = APIProfile(**{k: v for k, v in api_d.items()
                                if k in APIProfile.__dataclass_fields__})
    resource   = ResourceProfile(**{k: v for k, v in res_d.items()
                                     if k in ResourceProfile.__dataclass_fields__})
    timing     = TimingProfile(**{k: v for k, v in tim_d.items()
                                   if k in TimingProfile.__dataclass_fields__})
    return XAppProfile(
        role=role,
        description=d.get("description", ""),
        version=d.get("version", "1.0"),
        created_at=d.get("created_at", time.time()),
        updated_at=d.get("updated_at", time.time()),
        e2=e2, api=api, resource=resource, timing=timing,
        feature_mean=d.get("feature_mean"),
        feature_std=d.get("feature_std"),
        n_observations=d.get("n_observations", 0),
    )


# ---------------------------------------------------------------------------
# Deviation scorer
# ---------------------------------------------------------------------------

@dataclass
class DeviationReport:
    """Result of comparing observed behaviour against a profile."""
    xapp_id: str
    role: str
    total_score: float              # 0 = perfect match, higher = more deviant
    component_scores: Dict[str, float] = field(default_factory=dict)
    violations: List[str]          = field(default_factory=list)
    timestamp: float               = field(default_factory=time.time)


class ProfileMatcher:
    """
    Computes a deviation score between observed feature vectors and a profile.

    Score components
    ----------------
    feature_distance  – L2 distance from learned feature mean (normalised by std)
    e2_deviation      – excess subscriptions, wrong service models, rate violations
    api_deviation     – namespace violations, rate violations
    resource_deviation – resource spike magnitude
    timing_deviation   – periodicity / burst mismatches
    """

    MAX_FEATURE_SCORE    = 10.0
    WEIGHT_FEATURE       = 0.35
    WEIGHT_E2            = 0.25
    WEIGHT_API           = 0.20
    WEIGHT_RESOURCE      = 0.10
    WEIGHT_TIMING        = 0.10

    def __init__(self, library: ProfileLibrary) -> None:
        self._lib = library

    def score(
        self,
        xapp_id: str,
        role: str,
        feature_vector: np.ndarray,
        observed: Dict[str, Any],
    ) -> DeviationReport:
        """
        Compute deviation score.

        Parameters
        ----------
        xapp_id        : identifier of the xApp being evaluated
        role           : xApp role
        feature_vector : 1-D numpy array of current features
        observed       : dict with keys such as:
                         'sub_count', 'service_models', 'sdl_read_rate',
                         'sdl_write_rate', 'namespaces', 'cpu_pct', 'mem_mb',
                         'burst_score', 'period_score', 'msg_rate', 'ctrl_rate'
        """
        profile = self._lib.get_or_default(role)
        scores: Dict[str, float] = {}
        violations: List[str] = []

        scores["feature_distance"] = self._feature_score(profile, feature_vector, violations)
        scores["e2_deviation"]     = self._e2_score(profile, observed, violations)
        scores["api_deviation"]    = self._api_score(profile, observed, violations)
        scores["resource_deviation"] = self._resource_score(profile, observed, violations)
        scores["timing_deviation"] = self._timing_score(profile, observed, violations)

        total = (
            self.WEIGHT_FEATURE   * scores["feature_distance"]
            + self.WEIGHT_E2      * scores["e2_deviation"]
            + self.WEIGHT_API     * scores["api_deviation"]
            + self.WEIGHT_RESOURCE * scores["resource_deviation"]
            + self.WEIGHT_TIMING  * scores["timing_deviation"]
        )

        return DeviationReport(
            xapp_id=xapp_id,
            role=role,
            total_score=float(total),
            component_scores=scores,
            violations=violations,
        )

    # ------------------------------------------------------------------
    # Component scorers
    # ------------------------------------------------------------------

    def _feature_score(
        self,
        profile: XAppProfile,
        fv: np.ndarray,
        violations: List[str],
    ) -> float:
        if profile.feature_mean is None or profile.feature_std is None:
            return 0.0      # no learned baseline yet
        mean = np.array(profile.feature_mean, dtype=float)
        std  = np.clip(np.array(profile.feature_std, dtype=float), 1e-6, None)
        if fv.shape != mean.shape:
            return 0.0
        z_scores = np.abs((fv - mean) / std)
        score    = float(np.mean(z_scores))
        if score > 3.0:
            violations.append(
                f"Feature vector deviates {score:.1f}σ from learned profile mean"
            )
        return min(score / self.MAX_FEATURE_SCORE, 1.0) * 10.0

    def _e2_score(
        self,
        profile: XAppProfile,
        obs: Dict[str, Any],
        violations: List[str],
    ) -> float:
        score = 0.0
        p = profile.e2

        # Subscription count excess
        sub_count = obs.get("sub_count", 0)
        if sub_count > p.max_subscriptions:
            excess = sub_count - p.max_subscriptions
            score += min(excess / max(p.max_subscriptions, 1), 1.0) * 5.0
            violations.append(
                f"E2 subscription count {sub_count} exceeds profile max {p.max_subscriptions}"
            )

        # Unexpected service models
        used_models = set(obs.get("service_models", []))
        allowed     = set(p.allowed_service_models)
        unexpected  = used_models - allowed
        if unexpected:
            score += min(len(unexpected) * 2.0, 5.0)
            violations.append(f"Unexpected service models in use: {unexpected}")

        # Message rate deviation
        msg_rate   = obs.get("msg_rate", 0.0)
        if p.expected_msg_rate > 0:
            ratio = msg_rate / p.expected_msg_rate
            if ratio > 3.0:
                score += min((ratio - 3.0), 5.0)
                violations.append(
                    f"E2 msg rate {msg_rate:.1f}/s is {ratio:.1f}× expected"
                )

        return min(score, 10.0)

    def _api_score(
        self,
        profile: XAppProfile,
        obs: Dict[str, Any],
        violations: List[str],
    ) -> float:
        score = 0.0
        p = profile.api

        ns_used    = set(obs.get("namespaces", []))
        ns_allowed = set(p.allowed_namespaces)
        ns_bad     = ns_used - ns_allowed if ns_allowed else set()
        if ns_bad:
            score += min(len(ns_bad) * 2.0, 4.0)
            violations.append(f"SDL namespace violations: {ns_bad}")

        rr = obs.get("sdl_read_rate", 0.0)
        if p.expected_sdl_read_rate > 0 and rr > p.expected_sdl_read_rate * 5:
            score += min(rr / p.expected_sdl_read_rate - 5.0, 3.0)
            violations.append(f"SDL read rate {rr:.1f}/s exceeds 5× expected")

        wr = obs.get("sdl_write_rate", 0.0)
        if p.expected_sdl_write_rate > 0 and wr > p.expected_sdl_write_rate * 5:
            score += min(wr / p.expected_sdl_write_rate - 5.0, 3.0)
            violations.append(f"SDL write rate {wr:.1f}/s exceeds 5× expected")

        return min(score, 10.0)

    def _resource_score(
        self,
        profile: XAppProfile,
        obs: Dict[str, Any],
        violations: List[str],
    ) -> float:
        score = 0.0
        p = profile.resource

        cpu = obs.get("cpu_pct", 0.0)
        if cpu > p.cpu_max:
            score += min((cpu - p.cpu_max) / max(p.cpu_max, 1.0) * 5.0, 5.0)
            violations.append(f"CPU {cpu:.1f}% exceeds profile max {p.cpu_max}%")

        mem = obs.get("mem_mb", 0.0)
        if mem > p.mem_max_mb:
            score += min((mem - p.mem_max_mb) / max(p.mem_max_mb, 1.0) * 5.0, 5.0)
            violations.append(f"Memory {mem:.0f} MB exceeds profile max {p.mem_max_mb:.0f} MB")

        return min(score, 10.0)

    def _timing_score(
        self,
        profile: XAppProfile,
        obs: Dict[str, Any],
        violations: List[str],
    ) -> float:
        score = 0.0
        p = profile.timing

        burst = obs.get("burst_score", 0.0)
        if burst > p.max_burst_score:
            score += min((burst - p.max_burst_score) / 0.1 * 3.0, 5.0)
            violations.append(
                f"Burst score {burst:.3f} exceeds profile max {p.max_burst_score}"
            )

        # Unexpectedly high periodicity (beacon-like)
        period_score = obs.get("period_score", 0.0)
        if p.expected_period == 0.0 and period_score > 0.8:
            score += 3.0
            violations.append(
                f"Unexpected high periodicity detected (score={period_score:.2f})"
            )

        return min(score, 10.0)


# ---------------------------------------------------------------------------
# Online profile learning
# ---------------------------------------------------------------------------

class ProfileLearner:
    """
    Incrementally updates a profile's learned feature statistics from
    confirmed-benign feature vectors using Welford's online algorithm.
    """

    def __init__(self, library: ProfileLibrary) -> None:
        self._lib  = library
        # Per-role Welford state: (count, mean, M2)
        self._state: Dict[str, Tuple[int, np.ndarray, np.ndarray]] = {}
        self._lock  = threading.Lock()

    def update(self, role: str, fv: np.ndarray) -> None:
        """
        Incorporate one confirmed-benign feature vector into the profile.
        Uses Welford's online algorithm for numerically stable mean/variance.
        """
        with self._lock:
            if role not in self._state:
                n   = 0
                mean = np.zeros_like(fv, dtype=float)
                M2   = np.zeros_like(fv, dtype=float)
            else:
                n, mean, M2 = self._state[role]

            n   += 1
            delta = fv.astype(float) - mean
            mean += delta / n
            M2   += delta * (fv.astype(float) - mean)
            self._state[role] = (n, mean, M2)

            # Update the profile every observation (cheap YAML write deferred)
            profile = self._lib.get_or_default(role)
            profile.feature_mean   = mean.tolist()
            profile.feature_std    = (np.sqrt(M2 / max(n - 1, 1))).tolist()
            profile.n_observations = n
            self._lib.set(profile)

    def batch_update(self, role: str, feature_matrix: np.ndarray) -> None:
        """Bulk-update from a 2-D array of benign feature vectors."""
        for fv in feature_matrix:
            self.update(role, fv)

    def observation_count(self, role: str) -> int:
        with self._lock:
            state = self._state.get(role)
            return state[0] if state else 0
