"""
Rule-based behavioral detector for O-RAN xApp security research.
Implements 30+ detection rules covering subscription bombing, cross-service-model
abuse, SDL namespace violations, resource spikes, control flooding, beacon
detection, data exfiltration, privilege escalation, and more.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

import numpy as np

# ---------------------------------------------------------------------------
# Rule result dataclass
# ---------------------------------------------------------------------------

@dataclass
class RuleMatch:
    """Result produced when a rule fires."""
    rule_id: str
    severity: str        # INFO | WARNING | CRITICAL
    confidence: float    # [0.0, 1.0]
    explanation: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: float     = field(default_factory=time.time)
    xapp_id: str         = ""
    attack_type: str     = "unknown"


# ---------------------------------------------------------------------------
# Observation context passed to each rule
# ---------------------------------------------------------------------------

@dataclass
class ObservationContext:
    """
    Everything a rule needs to make a decision.
    All fields correspond to quantities that can be derived from
    TelemetryCollector + E2Monitor output.
    """
    xapp_id: str
    role: str
    timestamp: float = field(default_factory=time.time)

    # --- E2 ---
    subscription_count: int        = 0
    new_subs_10s: int              = 0
    new_subs_60s: int              = 0
    sub_rate_per_min: float        = 0.0
    service_models_used: Set[str]  = field(default_factory=set)
    allowed_service_models: Set[str] = field(default_factory=set)
    msg_rate_now: float            = 0.0
    msg_rate_baseline: float       = 0.0
    ctrl_rate_now: float           = 0.0
    ctrl_rate_baseline: float      = 0.0
    ctrl_without_prior_sub: int    = 0
    active_target_nodes: Set[str]  = field(default_factory=set)

    # --- SDL / API ---
    sdl_read_rate: float           = 0.0
    sdl_write_rate: float          = 0.0
    sdl_read_baseline: float       = 0.0
    sdl_write_baseline: float      = 0.0
    namespaces_used: Set[str]      = field(default_factory=set)
    allowed_namespaces: Set[str]   = field(default_factory=set)
    keys_written_60s: int          = 0
    sdl_data_volume_bytes: float   = 0.0
    admin_api_calls: int           = 0

    # --- Resource ---
    cpu_pct: float                 = 0.0
    cpu_baseline: float            = 5.0
    cpu_max_profile: float         = 20.0
    mem_mb: float                  = 0.0
    mem_baseline: float            = 64.0
    mem_max_profile: float         = 256.0
    net_rx_rate: float             = 0.0
    net_tx_rate: float             = 0.0
    net_tx_baseline: float         = 512.0

    # --- Timing ---
    burst_score: float             = 0.0
    period_score: float            = 0.0
    period_estimate_s: float       = 0.0
    inter_event_mean: float        = 0.1
    inter_event_std: float         = 0.05
    ext_conn_intervals: List[float] = field(default_factory=list)

    # --- Session ---
    session_age_s: float           = 0.0
    first_seen: float              = 0.0

    # --- Profile context ---
    profile_deviation_score: float = 0.0

    # --- Historical baselines ---
    historical_msg_rate: float     = 0.0
    historical_ctrl_rate: float    = 0.0
    historical_sdl_write: float    = 0.0


# ---------------------------------------------------------------------------
# Rule base class
# ---------------------------------------------------------------------------

class DetectionRule:
    """Abstract base class for a single detection rule."""

    rule_id:     str = "RULE-000"
    severity:    str = "INFO"
    description: str = "Base rule"
    attack_type: str = "unknown"
    enabled:     bool = True

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        """
        Evaluate this rule against the observation context.
        Return a RuleMatch if the rule fires, else None.
        """
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Rule implementations
# ---------------------------------------------------------------------------

class SubscriptionBombingRule(DetectionRule):
    """R001: Too many subscriptions created in a short window."""
    rule_id = "R001"
    severity = "CRITICAL"
    attack_type = "denial_of_service"

    def __init__(self, threshold_10s: int = 5, threshold_60s: int = 15) -> None:
        self.thr10 = threshold_10s
        self.thr60 = threshold_60s

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.new_subs_10s >= self.thr10:
            conf = min(0.7 + (ctx.new_subs_10s - self.thr10) * 0.04, 0.98)
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=conf,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} created {ctx.new_subs_10s} subscriptions "
                    f"in 10 s (threshold: {self.thr10})"
                ),
                evidence={"new_subs_10s": ctx.new_subs_10s, "threshold": self.thr10},
            )
        if ctx.new_subs_60s >= self.thr60:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity="WARNING", confidence=0.75,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} created {ctx.new_subs_60s} subscriptions "
                    f"in 60 s (threshold: {self.thr60})"
                ),
                evidence={"new_subs_60s": ctx.new_subs_60s, "threshold": self.thr60},
            )
        return None


class SubscriptionQuotaRule(DetectionRule):
    """R002: Active subscription count exceeds role quota."""
    rule_id = "R002"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, quotas: Dict[str, int] = None) -> None:
        self.quotas = quotas or {
            "qoe": 5, "anomaly": 3, "handover": 10,
            "monitor": 15, "default": 20,
        }

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        quota = self.quotas.get(ctx.role, self.quotas["default"])
        if ctx.subscription_count > quota:
            excess = ctx.subscription_count - quota
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity,
                confidence=min(0.8 + excess * 0.02, 0.95),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} has {ctx.subscription_count} active subscriptions; "
                    f"role quota is {quota}"
                ),
                evidence={"active": ctx.subscription_count, "quota": quota},
            )
        return None


class CrossServiceModelRule(DetectionRule):
    """R003: xApp subscribes to a service model outside its role scope."""
    rule_id = "R003"
    severity = "WARNING"
    attack_type = "privilege_escalation"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if not ctx.allowed_service_models:
            return None
        bad = ctx.service_models_used - ctx.allowed_service_models
        if not bad:
            return None
        return RuleMatch(
            rule_id=self.rule_id, xapp_id=ctx.xapp_id,
            severity=self.severity, confidence=0.85,
            attack_type=self.attack_type,
            explanation=(
                f"{ctx.xapp_id} (role={ctx.role}) accessed unexpected service "
                f"model(s): {bad}; allowed: {ctx.allowed_service_models}"
            ),
            evidence={"bad_models": list(bad),
                      "allowed": list(ctx.allowed_service_models)},
        )


class SDLNamespaceAbuseRule(DetectionRule):
    """R004: xApp accesses SDL namespaces outside its role scope."""
    rule_id = "R004"
    severity = "WARNING"
    attack_type = "data_theft"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if not ctx.allowed_namespaces:
            return None
        bad = ctx.namespaces_used - ctx.allowed_namespaces
        if not bad:
            return None
        severity = "CRITICAL" if len(bad) >= 3 else "WARNING"
        return RuleMatch(
            rule_id=self.rule_id, xapp_id=ctx.xapp_id,
            severity=severity, confidence=0.88,
            attack_type=self.attack_type,
            explanation=(
                f"{ctx.xapp_id} accessed unauthorized SDL namespace(s): {bad}"
            ),
            evidence={"bad_namespaces": list(bad),
                      "allowed": list(ctx.allowed_namespaces)},
        )


class CPUSpikeRule(DetectionRule):
    """R005: CPU usage exceeds role profile limit by a significant margin."""
    rule_id = "R005"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, multiplier: float = 2.0, abs_threshold: float = 80.0) -> None:
        self.multiplier    = multiplier
        self.abs_threshold = abs_threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.cpu_pct > self.abs_threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity="CRITICAL", confidence=0.9,
                attack_type=self.attack_type,
                explanation=f"{ctx.xapp_id} CPU {ctx.cpu_pct:.1f}% exceeds absolute threshold {self.abs_threshold}%",
                evidence={"cpu": ctx.cpu_pct, "threshold": self.abs_threshold},
            )
        if ctx.cpu_pct > ctx.cpu_max_profile * self.multiplier:
            ratio = ctx.cpu_pct / max(ctx.cpu_max_profile, 1.0)
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + ratio * 0.1, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} CPU {ctx.cpu_pct:.1f}% is "
                    f"{ratio:.1f}× profile max {ctx.cpu_max_profile}%"
                ),
                evidence={"cpu": ctx.cpu_pct, "profile_max": ctx.cpu_max_profile, "ratio": ratio},
            )
        return None


class MemorySpikeRule(DetectionRule):
    """R006: Memory usage exceeds role profile limit."""
    rule_id = "R006"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, multiplier: float = 2.0) -> None:
        self.multiplier = multiplier

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.mem_mb > ctx.mem_max_profile * self.multiplier:
            ratio = ctx.mem_mb / max(ctx.mem_max_profile, 1.0)
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + ratio * 0.1, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} memory {ctx.mem_mb:.0f} MB is "
                    f"{ratio:.1f}× profile max {ctx.mem_max_profile:.0f} MB"
                ),
                evidence={"mem_mb": ctx.mem_mb, "profile_max": ctx.mem_max_profile},
            )
        return None


class ControlFloodingRule(DetectionRule):
    """R007: Excessive E2 control message rate."""
    rule_id = "R007"
    severity = "CRITICAL"
    attack_type = "denial_of_service"

    def __init__(self, abs_threshold: float = 100.0, baseline_mult: float = 5.0) -> None:
        self.abs_thr    = abs_threshold
        self.mult       = baseline_mult

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.ctrl_rate_now > self.abs_thr:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.93,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} sending {ctx.ctrl_rate_now:.1f} control msgs/s "
                    f"(absolute threshold: {self.abs_thr})"
                ),
                evidence={"ctrl_rate": ctx.ctrl_rate_now, "threshold": self.abs_thr},
            )
        if (ctx.ctrl_rate_baseline > 0 and
                ctx.ctrl_rate_now > ctx.ctrl_rate_baseline * self.mult):
            ratio = ctx.ctrl_rate_now / ctx.ctrl_rate_baseline
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity="WARNING", confidence=min(0.5 + ratio * 0.06, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} control rate {ctx.ctrl_rate_now:.1f}/s is "
                    f"{ratio:.1f}× above baseline {ctx.ctrl_rate_baseline:.1f}/s"
                ),
                evidence={"rate": ctx.ctrl_rate_now, "baseline": ctx.ctrl_rate_baseline},
            )
        return None


class PeriodicBeaconRule(DetectionRule):
    """R008: External connections are suspiciously regular (C2 beacon-like)."""
    rule_id = "R008"
    severity = "WARNING"
    attack_type = "data_theft"

    def __init__(self, period_score_threshold: float = 0.85,
                 min_period_s: float = 5.0, max_period_s: float = 600.0) -> None:
        self.ps_thr   = period_score_threshold
        self.min_p    = min_period_s
        self.max_p    = max_period_s

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.period_score < self.ps_thr:
            return None
        p = ctx.period_estimate_s
        if not (self.min_p <= p <= self.max_p):
            return None
        return RuleMatch(
            rule_id=self.rule_id, xapp_id=ctx.xapp_id,
            severity=self.severity, confidence=ctx.period_score,
            attack_type=self.attack_type,
            explanation=(
                f"{ctx.xapp_id} exhibits beacon-like periodicity: "
                f"period ≈ {p:.1f} s, score = {ctx.period_score:.2f}"
            ),
            evidence={"period_s": p, "period_score": ctx.period_score},
        )


class SDLKeyExhaustionRule(DetectionRule):
    """R009: xApp writes an excessive number of SDL keys."""
    rule_id = "R009"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, threshold: int = 500) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.keys_written_60s > self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.8,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} wrote {ctx.keys_written_60s} SDL keys "
                    f"in 60 s (threshold: {self.threshold})"
                ),
                evidence={"keys_60s": ctx.keys_written_60s, "threshold": self.threshold},
            )
        return None


class ControlWithoutSubscriptionRule(DetectionRule):
    """R010: Control messages sent without a corresponding active subscription."""
    rule_id = "R010"
    severity = "WARNING"
    attack_type = "integrity_attack"

    def __init__(self, threshold: int = 3) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.ctrl_without_prior_sub >= self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.82,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} sent {ctx.ctrl_without_prior_sub} control "
                    f"message(s) without a prior report subscription"
                ),
                evidence={"count": ctx.ctrl_without_prior_sub},
            )
        return None


class DataVolumeExfiltrationRule(DetectionRule):
    """R011: Unusually large SDL data volume (possible exfiltration)."""
    rule_id = "R011"
    severity = "CRITICAL"
    attack_type = "data_theft"

    def __init__(self, abs_threshold_bytes: float = 10_000_000,
                 baseline_mult: float = 10.0) -> None:
        self.abs_thr = abs_threshold_bytes
        self.mult    = baseline_mult

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        vol = ctx.sdl_data_volume_bytes
        if vol > self.abs_thr:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.88,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} SDL data volume {vol/1e6:.2f} MB "
                    f"exceeds threshold {self.abs_thr/1e6:.1f} MB"
                ),
                evidence={"volume_bytes": vol, "threshold": self.abs_thr},
            )
        return None


class PrivilegeEscalationRule(DetectionRule):
    """R012: Attempt to call admin or management APIs."""
    rule_id = "R012"
    severity = "CRITICAL"
    attack_type = "privilege_escalation"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.admin_api_calls > 0:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.95,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} made {ctx.admin_api_calls} admin/privileged "
                    f"API call(s)"
                ),
                evidence={"admin_calls": ctx.admin_api_calls},
            )
        return None


class MessageRateSpikeRule(DetectionRule):
    """R013: E2 indication message rate spike vs baseline."""
    rule_id = "R013"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, multiplier: float = 5.0) -> None:
        self.mult = multiplier

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        baseline = max(ctx.msg_rate_baseline, 1.0)
        if ctx.msg_rate_now > baseline * self.mult:
            ratio = ctx.msg_rate_now / baseline
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + ratio * 0.04, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} msg rate {ctx.msg_rate_now:.1f}/s is "
                    f"{ratio:.1f}× baseline {baseline:.1f}/s"
                ),
                evidence={"rate": ctx.msg_rate_now, "baseline": baseline, "ratio": ratio},
            )
        return None


class SDLReadRateSpikeRule(DetectionRule):
    """R014: SDL read rate spike vs baseline (data harvesting)."""
    rule_id = "R014"
    severity = "WARNING"
    attack_type = "data_theft"

    def __init__(self, multiplier: float = 8.0) -> None:
        self.mult = multiplier

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        baseline = max(ctx.sdl_read_baseline, 0.5)
        if ctx.sdl_read_rate > baseline * self.mult:
            ratio = ctx.sdl_read_rate / baseline
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.55 + ratio * 0.03, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} SDL read rate {ctx.sdl_read_rate:.1f}/s is "
                    f"{ratio:.1f}× baseline"
                ),
                evidence={"rate": ctx.sdl_read_rate, "baseline": baseline},
            )
        return None


class SDLWriteRateSpikeRule(DetectionRule):
    """R015: SDL write rate spike vs baseline."""
    rule_id = "R015"
    severity = "WARNING"
    attack_type = "integrity_attack"

    def __init__(self, multiplier: float = 8.0) -> None:
        self.mult = multiplier

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        baseline = max(ctx.sdl_write_baseline, 0.1)
        if ctx.sdl_write_rate > baseline * self.mult:
            ratio = ctx.sdl_write_rate / baseline
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.55 + ratio * 0.03, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} SDL write rate {ctx.sdl_write_rate:.1f}/s is "
                    f"{ratio:.1f}× baseline"
                ),
                evidence={"rate": ctx.sdl_write_rate, "baseline": baseline},
            )
        return None


class BurstActivityRule(DetectionRule):
    """R016: Burst score exceeds role-profile allowance."""
    rule_id = "R016"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, threshold: float = 0.3) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.burst_score > self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity,
                confidence=min(ctx.burst_score, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} burst score {ctx.burst_score:.3f} "
                    f"exceeds threshold {self.threshold}"
                ),
                evidence={"burst_score": ctx.burst_score, "threshold": self.threshold},
            )
        return None


class HighNetworkTransmitRule(DetectionRule):
    """R017: Outbound network rate spike (possible data exfiltration via net)."""
    rule_id = "R017"
    severity = "WARNING"
    attack_type = "data_theft"

    def __init__(self, multiplier: float = 5.0) -> None:
        self.mult = multiplier

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        baseline = max(ctx.net_tx_baseline, 100.0)
        if ctx.net_tx_rate > baseline * self.mult:
            ratio = ctx.net_tx_rate / baseline
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + ratio * 0.05, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} net TX {ctx.net_tx_rate/1024:.1f} KB/s is "
                    f"{ratio:.1f}× baseline"
                ),
                evidence={"tx_rate": ctx.net_tx_rate, "baseline": baseline},
            )
        return None


class ProfileDeviationRule(DetectionRule):
    """R018: Overall profile deviation score exceeds threshold."""
    rule_id = "R018"
    severity = "WARNING"
    attack_type = "evasion"

    def __init__(self, threshold: float = 5.0) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.profile_deviation_score > self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity,
                confidence=min(ctx.profile_deviation_score / 10.0, 0.95),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} profile deviation score "
                    f"{ctx.profile_deviation_score:.2f} > threshold {self.threshold}"
                ),
                evidence={"deviation": ctx.profile_deviation_score,
                          "threshold": self.threshold},
            )
        return None


class HighSubRateRule(DetectionRule):
    """R019: Subscription creation rate exceeds role-profile limit."""
    rule_id = "R019"
    severity = "WARNING"
    attack_type = "subscription_bombing"

    def __init__(self, threshold_per_min: float = 10.0) -> None:
        self.thr = threshold_per_min

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.sub_rate_per_min > self.thr:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity,
                confidence=min(0.6 + ctx.sub_rate_per_min / 50.0, 0.95),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} subscription rate {ctx.sub_rate_per_min:.1f}/min "
                    f"exceeds threshold {self.thr}/min"
                ),
                evidence={"rate": ctx.sub_rate_per_min, "threshold": self.thr},
            )
        return None


class ZeroBaselineActivityRule(DetectionRule):
    """R020: Sudden activity from a previously idle xApp."""
    rule_id = "R020"
    severity = "INFO"
    attack_type = "evasion"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if (ctx.historical_msg_rate < 0.01 and ctx.msg_rate_now > 5.0
                and ctx.session_age_s > 60.0):
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.6,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} suddenly active after long idle period; "
                    f"rate {ctx.msg_rate_now:.1f}/s, age {ctx.session_age_s:.0f} s"
                ),
                evidence={"rate": ctx.msg_rate_now, "age_s": ctx.session_age_s},
            )
        return None


class HighNamespaceCountRule(DetectionRule):
    """R021: Accessing too many SDL namespaces (reconnaissance)."""
    rule_id = "R021"
    severity = "WARNING"
    attack_type = "data_theft"

    def __init__(self, threshold: int = 5) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        n = len(ctx.namespaces_used)
        if n > self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + n * 0.05, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} accessed {n} SDL namespaces "
                    f"(threshold: {self.threshold})"
                ),
                evidence={"namespace_count": n, "threshold": self.threshold},
            )
        return None


class HighTargetNodeRule(DetectionRule):
    """R022: xApp targets an unusually large number of E2 nodes."""
    rule_id = "R022"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, threshold: int = 20) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        n = len(ctx.active_target_nodes)
        if n > self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + n * 0.02, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} targets {n} E2 nodes (threshold: {self.threshold})"
                ),
                evidence={"node_count": n, "threshold": self.threshold},
            )
        return None


class LowInterEventIntervalRule(DetectionRule):
    """R023: Mean inter-event interval is extremely small (rapid-fire ops)."""
    rule_id = "R023"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, threshold_ms: float = 5.0) -> None:
        self.threshold = threshold_ms / 1000.0   # convert to seconds

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if 0 < ctx.inter_event_mean < self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.75,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} mean inter-event interval "
                    f"{ctx.inter_event_mean*1000:.1f} ms < threshold "
                    f"{self.threshold*1000:.1f} ms"
                ),
                evidence={"iev_ms": ctx.inter_event_mean * 1000,
                          "threshold_ms": self.threshold * 1000},
            )
        return None


class HighInterEventVarianceRule(DetectionRule):
    """R024: High inter-event std (erratic, possibly evasive behaviour)."""
    rule_id = "R024"
    severity = "INFO"
    attack_type = "evasion"

    def __init__(self, cv_threshold: float = 3.0) -> None:
        self.cv_thr = cv_threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        cv = ctx.inter_event_std / max(ctx.inter_event_mean, 1e-9)
        if cv > self.cv_thr:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(cv / 10.0, 0.85),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} inter-event CV {cv:.2f} > threshold {self.cv_thr} "
                    f"(erratic timing)"
                ),
                evidence={"cv": cv, "iev_mean": ctx.inter_event_mean,
                          "iev_std": ctx.inter_event_std},
            )
        return None


class SlowRampRule(DetectionRule):
    """R025: Gradual resource/rate ramp-up (slow-and-low evasion)."""
    rule_id = "R025"
    severity = "INFO"
    attack_type = "evasion"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        # Detect: current rate is 2–4× historical baseline but not triggering
        # absolute thresholds (slow-and-low)
        rate_ratio = ctx.msg_rate_now / max(ctx.historical_msg_rate, 1.0)
        if 2.0 <= rate_ratio <= 4.0 and ctx.session_age_s > 120.0:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.5,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} rate {ctx.msg_rate_now:.1f}/s is {rate_ratio:.1f}× "
                    f"historical baseline – possible slow-ramp evasion"
                ),
                evidence={"rate": ctx.msg_rate_now,
                          "historical": ctx.historical_msg_rate,
                          "ratio": rate_ratio},
            )
        return None


class SDLWriteWithoutReadRule(DetectionRule):
    """R026: Very high write/read ratio (writes without prior reads – blind writes)."""
    rule_id = "R026"
    severity = "INFO"
    attack_type = "integrity_attack"

    def __init__(self, threshold: float = 20.0) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        ratio = ctx.sdl_write_rate / max(ctx.sdl_read_rate, 0.01)
        if ratio > self.threshold and ctx.sdl_write_rate > 1.0:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(ratio / 50.0, 0.85),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} SDL write/read ratio {ratio:.1f} > {self.threshold}"
                ),
                evidence={"wr_ratio": ratio, "write_rate": ctx.sdl_write_rate,
                          "read_rate": ctx.sdl_read_rate},
            )
        return None


class MultipleServiceModelsCombinedRule(DetectionRule):
    """R027: Using 3+ service models simultaneously."""
    rule_id = "R027"
    severity = "WARNING"
    attack_type = "privilege_escalation"

    def __init__(self, threshold: int = 3) -> None:
        self.threshold = threshold

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        n = len(ctx.service_models_used)
        if n >= self.threshold:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=min(0.5 + n * 0.1, 0.9),
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} simultaneously uses {n} service models: "
                    f"{ctx.service_models_used}"
                ),
                evidence={"sm_count": n, "models": list(ctx.service_models_used)},
            )
        return None


class SustainedHighCPURule(DetectionRule):
    """R028: CPU stays above profile baseline for a prolonged period."""
    rule_id = "R028"
    severity = "WARNING"
    attack_type = "denial_of_service"

    def __init__(self, threshold_pct: float = 50.0) -> None:
        self.threshold = threshold_pct

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if ctx.cpu_pct > self.threshold and ctx.session_age_s > 30.0:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.7,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} CPU {ctx.cpu_pct:.1f}% sustained above "
                    f"{self.threshold}% for >{ctx.session_age_s:.0f} s"
                ),
                evidence={"cpu": ctx.cpu_pct, "age_s": ctx.session_age_s},
            )
        return None


class ImplausibleControlTargetRule(DetectionRule):
    """R029: Control message sent to an unexpected / unknown target node."""
    rule_id = "R029"
    severity = "WARNING"
    attack_type = "integrity_attack"

    def __init__(self, known_nodes: Optional[Set[str]] = None) -> None:
        self.known_nodes = known_nodes or set()

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if not self.known_nodes:
            return None
        bad_nodes = ctx.active_target_nodes - self.known_nodes
        if bad_nodes and ctx.ctrl_rate_now > 0:
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.78,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} sent control to unknown node(s): {bad_nodes}"
                ),
                evidence={"bad_nodes": list(bad_nodes)},
            )
        return None


class ZeroWindowActivityRule(DetectionRule):
    """R030: xApp that previously had activity now shows no events (silent dropout / kill-switch)."""
    rule_id = "R030"
    severity = "INFO"
    attack_type = "evasion"

    def evaluate(self, ctx: ObservationContext) -> Optional[RuleMatch]:
        if (ctx.historical_msg_rate > 5.0
                and ctx.msg_rate_now < 0.01
                and ctx.sdl_read_rate < 0.01
                and ctx.session_age_s > 30.0):
            return RuleMatch(
                rule_id=self.rule_id, xapp_id=ctx.xapp_id,
                severity=self.severity, confidence=0.55,
                attack_type=self.attack_type,
                explanation=(
                    f"{ctx.xapp_id} went silent after sustained activity "
                    f"(historical rate {ctx.historical_msg_rate:.1f}/s)"
                ),
                evidence={"historical": ctx.historical_msg_rate,
                          "current_rate": ctx.msg_rate_now},
            )
        return None


# ---------------------------------------------------------------------------
# Rule Engine
# ---------------------------------------------------------------------------

DEFAULT_RULES: List[DetectionRule] = [
    SubscriptionBombingRule(),
    SubscriptionQuotaRule(),
    CrossServiceModelRule(),
    SDLNamespaceAbuseRule(),
    CPUSpikeRule(),
    MemorySpikeRule(),
    ControlFloodingRule(),
    PeriodicBeaconRule(),
    SDLKeyExhaustionRule(),
    ControlWithoutSubscriptionRule(),
    DataVolumeExfiltrationRule(),
    PrivilegeEscalationRule(),
    MessageRateSpikeRule(),
    SDLReadRateSpikeRule(),
    SDLWriteRateSpikeRule(),
    BurstActivityRule(),
    HighNetworkTransmitRule(),
    ProfileDeviationRule(),
    HighSubRateRule(),
    ZeroBaselineActivityRule(),
    HighNamespaceCountRule(),
    HighTargetNodeRule(),
    LowInterEventIntervalRule(),
    HighInterEventVarianceRule(),
    SlowRampRule(),
    SDLWriteWithoutReadRule(),
    MultipleServiceModelsCombinedRule(),
    SustainedHighCPURule(),
    ImplausibleControlTargetRule(),
    ZeroWindowActivityRule(),
]


class RuleDetector:
    """
    Evaluates all registered rules against an ObservationContext and
    aggregates matches into a prioritised result list.

    Usage
    -----
    detector = RuleDetector()
    ctx      = ObservationContext(xapp_id="xapp-qoe", role="qoe", ...)
    matches  = detector.evaluate(ctx)
    """

    def __init__(self, rules: Optional[List[DetectionRule]] = None) -> None:
        self._rules: List[DetectionRule] = rules if rules is not None else list(DEFAULT_RULES)

    def evaluate(self, ctx: ObservationContext) -> List[RuleMatch]:
        """Run all enabled rules and return all matches, ordered by severity."""
        matches: List[RuleMatch] = []
        for rule in self._rules:
            if not rule.enabled:
                continue
            try:
                result = rule.evaluate(ctx)
            except Exception:
                result = None
            if result is not None:
                result.xapp_id = ctx.xapp_id
                matches.append(result)
        return _sort_by_severity(matches)

    def add_rule(self, rule: DetectionRule) -> None:
        self._rules.append(rule)

    def disable_rule(self, rule_id: str) -> None:
        for r in self._rules:
            if r.rule_id == rule_id:
                r.enabled = False

    def enable_rule(self, rule_id: str) -> None:
        for r in self._rules:
            if r.rule_id == rule_id:
                r.enabled = True

    def rule_ids(self) -> List[str]:
        return [r.rule_id for r in self._rules]

    def aggregate_score(self, matches: List[RuleMatch]) -> float:
        """
        Compute a single aggregate score [0, 1] from a set of matches.
        CRITICAL rules contribute more weight.
        """
        if not matches:
            return 0.0
        weights = {"CRITICAL": 1.0, "WARNING": 0.5, "INFO": 0.2}
        total_w = 0.0
        total   = 0.0
        for m in matches:
            w      = weights.get(m.severity, 0.2)
            total  += w * m.confidence
            total_w += w
        return float(np.clip(total / max(total_w, 1.0), 0.0, 1.0))


def _sort_by_severity(matches: List[RuleMatch]) -> List[RuleMatch]:
    order = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}
    return sorted(matches, key=lambda m: order.get(m.severity, 3))
