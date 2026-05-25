"""
Rule-based reasoning engine for O-RAN xApp security detection.

Provides natural-language rule explanations, rule chaining for higher
confidence, conflict resolution, evidence collection, and audit-trail
generation.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def score(self) -> float:
        return {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}[self.value]


class AttackCategory(str, Enum):
    RECONNAISSANCE   = "reconnaissance"
    RESOURCE_ABUSE   = "resource_abuse"
    DATA_EXFILTRATION = "data_exfiltration"
    MANIPULATION     = "manipulation"
    PERSISTENCE      = "persistence"
    LATERAL_MOVEMENT = "lateral_movement"


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class RuleCondition:
    """A single numeric threshold applied to one telemetry feature."""
    feature: str
    operator: str       # "gt" | "lt" | "ge" | "le" | "eq" | "in_range"
    threshold: Any      # scalar or [lo, hi] for in_range
    description: str    # e.g. "E2 subscription count exceeds 50"

    def evaluate(self, telemetry: Dict[str, float]) -> bool:
        value = telemetry.get(self.feature)
        if value is None:
            return False
        ops = {
            "gt": lambda v, t: v > t,
            "lt": lambda v, t: v < t,
            "ge": lambda v, t: v >= t,
            "le": lambda v, t: v <= t,
            "eq": lambda v, t: v == t,
            "in_range": lambda v, t: t[0] <= v <= t[1],
        }
        return ops[self.operator](value, self.threshold)


@dataclass
class Rule:
    rule_id: str
    name: str
    category: AttackCategory
    severity: Severity
    conditions: List[RuleCondition]
    logic: str = "AND"          # "AND" | "OR"
    weight: float = 1.0
    explanation_template: str = ""
    mitre_technique: str = ""
    requires: List[str] = field(default_factory=list)   # rule_ids that must fire first

    def evaluate(self, telemetry: Dict[str, float]) -> Tuple[bool, List[RuleCondition]]:
        """Return (fired, list_of_triggered_conditions)."""
        triggered = [c for c in self.conditions if c.evaluate(telemetry)]
        if self.logic == "AND":
            fired = len(triggered) == len(self.conditions)
        else:
            fired = len(triggered) > 0
        return fired, triggered


@dataclass
class RuleFiring:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    triggered_conditions: List[str]     # human descriptions
    confidence_contribution: float
    explanation: str
    mitre_technique: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleEngineResult:
    xapp_id: str
    timestamp: float
    audit_id: str
    fired_rules: List[RuleFiring]
    aggregated_confidence: float
    prediction: str
    chain_explanation: str
    conflict_notes: List[str]
    audit_trail: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["fired_rules"] = [asdict(r) for r in self.fired_rules]
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ---------------------------------------------------------------------------
# Built-in rule library
# ---------------------------------------------------------------------------

def _build_default_rules() -> List[Rule]:
    return [
        # --- Reconnaissance ---
        Rule(
            rule_id="RECON-001",
            name="Excessive E2 Subscriptions",
            category=AttackCategory.RECONNAISSANCE,
            severity=Severity.MEDIUM,
            conditions=[
                RuleCondition("e2_subscription_count", "gt", 50,
                              "E2 subscription count exceeds 50"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' has {e2_subscription_count:.0f} active E2 subscriptions, "
                "far exceeding the normal maximum of 50. This suggests broad cell-level "
                "reconnaissance activity."
            ),
            mitre_technique="T1046",
        ),
        Rule(
            rule_id="RECON-002",
            name="High Subscription Diversity",
            category=AttackCategory.RECONNAISSANCE,
            severity=Severity.LOW,
            conditions=[
                RuleCondition("subscription_diversity", "gt", 0.8,
                              "Subscription service-model diversity above 0.8"),
                RuleCondition("e2_subscription_rate", "gt", 10,
                              "New subscriptions > 10 per minute"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is subscribing to an unusually diverse set of E2 "
                "service models at {e2_subscription_rate:.1f}/min, consistent with "
                "network-topology mapping."
            ),
            mitre_technique="T1046",
        ),
        # --- Resource Abuse ---
        Rule(
            rule_id="RSRC-001",
            name="CPU Spike Abuse",
            category=AttackCategory.RESOURCE_ABUSE,
            severity=Severity.HIGH,
            conditions=[
                RuleCondition("cpu_pct", "gt", 80,
                              "CPU usage exceeds 80 %"),
                RuleCondition("peak_cpu_pct", "gt", 95,
                              "Peak CPU spike exceeds 95 %"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is consuming {cpu_pct:.1f} % CPU "
                "(peak {peak_cpu_pct:.1f} %), causing resource exhaustion on the "
                "near-RT RIC host."
            ),
            mitre_technique="T1499",
        ),
        Rule(
            rule_id="RSRC-002",
            name="Memory Exhaustion",
            category=AttackCategory.RESOURCE_ABUSE,
            severity=Severity.HIGH,
            conditions=[
                RuleCondition("mem_mb", "gt", 1024,
                              "Memory usage exceeds 1 GB"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is using {mem_mb:.0f} MB of memory, exceeding the "
                "1 GB safety limit and threatening RIC platform stability."
            ),
            mitre_technique="T1499",
        ),
        # --- Data Exfiltration ---
        Rule(
            rule_id="EXFIL-001",
            name="High Network Throughput",
            category=AttackCategory.DATA_EXFILTRATION,
            severity=Severity.HIGH,
            conditions=[
                RuleCondition("net_kbps", "gt", 5000,
                              "Network throughput exceeds 5 Mbps"),
                RuleCondition("sdl_read_rate", "gt", 100,
                              "SDL reads exceed 100/s"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is reading SDL at {sdl_read_rate:.1f}/s and "
                "sending {net_kbps:.0f} kbps outward — a strong indicator of bulk "
                "data exfiltration."
            ),
            mitre_technique="T1048",
        ),
        Rule(
            rule_id="EXFIL-002",
            name="SDL Write Flooding",
            category=AttackCategory.DATA_EXFILTRATION,
            severity=Severity.MEDIUM,
            conditions=[
                RuleCondition("sdl_write_rate", "gt", 50,
                              "SDL write rate exceeds 50/s"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is performing {sdl_write_rate:.1f} SDL writes/s, "
                "potentially staging data for exfiltration or poisoning shared state."
            ),
            mitre_technique="T1565",
        ),
        # --- Manipulation ---
        Rule(
            rule_id="MANIP-001",
            name="E2 Control Storm",
            category=AttackCategory.MANIPULATION,
            severity=Severity.CRITICAL,
            conditions=[
                RuleCondition("e2_control_rate", "gt", 20,
                              "E2 control messages exceed 20/s"),
                RuleCondition("control_to_report_ratio", "gt", 5,
                              "Control-to-report ratio exceeds 5"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is issuing E2 control at {e2_control_rate:.1f}/s "
                "with a control-to-report ratio of {control_to_report_ratio:.1f}. "
                "This can destabilise RAN scheduling and cause service disruption."
            ),
            mitre_technique="T1498",
            requires=[],
        ),
        Rule(
            rule_id="MANIP-002",
            name="Namespace Poisoning",
            category=AttackCategory.MANIPULATION,
            severity=Severity.HIGH,
            conditions=[
                RuleCondition("namespace_write_entropy", "gt", 2.5,
                              "Write entropy across namespaces exceeds 2.5 bits"),
                RuleCondition("sdl_namespace_count", "gt", 8,
                              "Accessing more than 8 SDL namespaces"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' is writing across {sdl_namespace_count:.0f} namespaces "
                "with entropy {namespace_write_entropy:.2f} bits — consistent with "
                "shared-state poisoning to influence other xApps."
            ),
            mitre_technique="T1565",
        ),
        # --- Persistence ---
        Rule(
            rule_id="PERSIST-001",
            name="Off-Hours Covert Activity",
            category=AttackCategory.PERSISTENCE,
            severity=Severity.MEDIUM,
            conditions=[
                RuleCondition("off_hours_activity", "gt", 0.6,
                              "More than 60 % of activity outside business hours"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' performs {off_hours_activity:.0%} of its activity "
                "outside normal hours, suggesting covert persistent behaviour."
            ),
            mitre_technique="T1053",
        ),
        # --- Lateral Movement ---
        Rule(
            rule_id="LATMOV-001",
            name="Cross-xApp Namespace Access",
            category=AttackCategory.LATERAL_MOVEMENT,
            severity=Severity.HIGH,
            conditions=[
                RuleCondition("lateral_access_score", "gt", 0.7,
                              "Lateral access score exceeds 0.7"),
                RuleCondition("sdl_namespace_count", "gt", 5,
                              "Accessing more than 5 SDL namespaces"),
            ],
            explanation_template=(
                "xApp '{xapp_id}' has a lateral access score of {lateral_access_score:.2f} "
                "across {sdl_namespace_count:.0f} namespaces, indicating access to "
                "data belonging to other xApps."
            ),
            mitre_technique="T1210",
        ),
        # --- Composite / chaining rule ---
        Rule(
            rule_id="CHAIN-001",
            name="Recon-then-Exfiltrate Pattern",
            category=AttackCategory.DATA_EXFILTRATION,
            severity=Severity.CRITICAL,
            conditions=[
                RuleCondition("e2_subscription_count", "gt", 30,
                              "E2 subscription count > 30 (prior recon)"),
                RuleCondition("net_kbps", "gt", 2000,
                              "Network throughput > 2 Mbps (exfiltration)"),
            ],
            logic="AND",
            weight=1.5,
            explanation_template=(
                "xApp '{xapp_id}' matches a two-stage recon-then-exfiltrate pattern: "
                "broad E2 subscriptions ({e2_subscription_count:.0f}) followed by "
                "high network throughput ({net_kbps:.0f} kbps)."
            ),
            mitre_technique="T1046+T1048",
            requires=["RECON-001"],
        ),
        Rule(
            rule_id="CHAIN-002",
            name="Resource DoS Escalation",
            category=AttackCategory.RESOURCE_ABUSE,
            severity=Severity.CRITICAL,
            conditions=[
                RuleCondition("cpu_pct", "gt", 70,
                              "CPU > 70 %"),
                RuleCondition("mem_mb", "gt", 800,
                              "Memory > 800 MB"),
                RuleCondition("e2_control_rate", "gt", 10,
                              "E2 control rate > 10/s"),
            ],
            logic="AND",
            weight=1.5,
            explanation_template=(
                "xApp '{xapp_id}' is simultaneously consuming excessive CPU, memory, "
                "and E2 control bandwidth — indicative of coordinated DoS escalation."
            ),
            mitre_technique="T1499",
            requires=["RSRC-001", "MANIP-001"],
        ),
    ]


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------

class RuleEngine:
    """
    Evaluate a set of rules against xApp telemetry, resolve conflicts,
    chain rules, and generate human-readable audit trails.
    """

    CONFLICT_PAIRS: List[Tuple[str, str]] = [
        # If both a LOW-severity and HIGH-severity rule of same category fire,
        # suppress the LOW one.
    ]

    def __init__(self, rules: Optional[List[Rule]] = None) -> None:
        self.rules: List[Rule] = rules or _build_default_rules()
        self._rule_index: Dict[str, Rule] = {r.rule_id: r for r in self.rules}

    def add_rule(self, rule: Rule) -> None:
        self.rules.append(rule)
        self._rule_index[rule.rule_id] = rule

    def evaluate(
        self,
        xapp_id: str,
        telemetry: Dict[str, float],
    ) -> RuleEngineResult:
        """
        Run all rules against ``telemetry`` and return a structured result.
        """
        t0 = time.time()
        audit_id = str(uuid.uuid4())

        # Phase 1: fire individual rules
        raw_firings: List[Tuple[Rule, List[RuleCondition]]] = []
        fired_ids: set = set()
        for rule in self.rules:
            fired, triggered = rule.evaluate(telemetry)
            if fired:
                raw_firings.append((rule, triggered))
                fired_ids.add(rule.rule_id)

        # Phase 2: resolve prerequisite chains — drop rules whose requires aren't met
        valid_firings = [
            (rule, conds)
            for rule, conds in raw_firings
            if all(req in fired_ids for req in rule.requires)
        ]

        # Phase 3: conflict resolution — if same category fires at multiple
        # severities, keep only the highest
        valid_firings = self._resolve_conflicts(valid_firings)

        # Phase 4: compute aggregated confidence
        confidence = self._aggregate_confidence(valid_firings)

        # Phase 5: build human-readable firings
        firings: List[RuleFiring] = []
        audit_trail: List[Dict[str, Any]] = []
        for rule, conds in valid_firings:
            explanation = self._render_template(
                rule.explanation_template, xapp_id, telemetry
            )
            contribution = rule.severity.score() * rule.weight / max(len(valid_firings), 1)
            rf = RuleFiring(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                category=rule.category.value,
                severity=rule.severity.value,
                triggered_conditions=[c.description for c in conds],
                confidence_contribution=round(contribution, 4),
                explanation=explanation,
                mitre_technique=rule.mitre_technique,
                evidence={f: telemetry.get(f) for c in rule.conditions for f in [c.feature]},
            )
            firings.append(rf)
            audit_trail.append({
                "timestamp": time.time(),
                "rule_id": rule.rule_id,
                "fired": True,
                "telemetry_snapshot": dict(telemetry),
                "explanation": explanation,
            })

        # Phase 6: chain explanation
        chain_explanation = self._build_chain_explanation(xapp_id, firings, confidence)

        # Phase 7: conflict notes
        conflict_notes = self._build_conflict_notes(raw_firings, valid_firings)

        prediction = (
            "malicious" if confidence >= 0.65
            else ("suspicious" if confidence >= 0.35 else "benign")
        )

        logger.debug(
            "RuleEngine for %s: %d rules fired, confidence=%.3f in %.3fs",
            xapp_id, len(firings), confidence, time.time() - t0,
        )

        return RuleEngineResult(
            xapp_id=xapp_id,
            timestamp=time.time(),
            audit_id=audit_id,
            fired_rules=firings,
            aggregated_confidence=round(confidence, 4),
            prediction=prediction,
            chain_explanation=chain_explanation,
            conflict_notes=conflict_notes,
            audit_trail=audit_trail,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _resolve_conflicts(
        self,
        firings: List[Tuple[Rule, List[RuleCondition]]],
    ) -> List[Tuple[Rule, List[RuleCondition]]]:
        """
        Within each category keep only the highest-severity firing.
        Lower-severity rules of the same category are suppressed to avoid
        redundancy and double-counting.
        """
        severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        category_best: Dict[str, int] = {}
        for rule, _ in firings:
            idx = severity_order.index(rule.severity)
            cat = rule.category.value
            category_best[cat] = max(category_best.get(cat, 0), idx)

        filtered = []
        seen_categories: Dict[str, int] = {}
        for rule, conds in sorted(
            firings,
            key=lambda t: severity_order.index(t[0].severity),
            reverse=True,
        ):
            cat = rule.category.value
            if cat not in seen_categories:
                seen_categories[cat] = severity_order.index(rule.severity)
                filtered.append((rule, conds))
            else:
                # Allow composite/chain rules even if category already represented
                if rule.rule_id.startswith("CHAIN"):
                    filtered.append((rule, conds))
        return filtered

    def _aggregate_confidence(
        self, firings: List[Tuple[Rule, List[RuleCondition]]]
    ) -> float:
        """
        Combine rule scores using a weighted Noisy-OR model so that
        multiple weak rules combine additively without exceeding 1.0.
        """
        if not firings:
            return 0.0
        prob_benign = 1.0
        for rule, _ in firings:
            p_fire = rule.severity.score() * rule.weight
            prob_benign *= 1.0 - min(p_fire, 0.99)
        return min(1.0 - prob_benign, 1.0)

    def _render_template(
        self,
        template: str,
        xapp_id: str,
        telemetry: Dict[str, float],
    ) -> str:
        ctx = {"xapp_id": xapp_id, **{k: v for k, v in telemetry.items()}}
        try:
            return template.format(**ctx)
        except (KeyError, ValueError):
            return template

    def _build_chain_explanation(
        self,
        xapp_id: str,
        firings: List[RuleFiring],
        confidence: float,
    ) -> str:
        if not firings:
            return f"No rules triggered for xApp '{xapp_id}'. Behaviour appears normal."
        parts = [
            f"xApp '{xapp_id}' triggered {len(firings)} security rule(s) "
            f"with aggregated confidence {confidence:.1%}:"
        ]
        for i, rf in enumerate(firings, 1):
            parts.append(f"  {i}. [{rf.severity.upper()}] {rf.rule_name}: {rf.explanation}")
        if len(firings) > 1:
            cats = list({rf.category for rf in firings})
            parts.append(
                f"The combination of {', '.join(cats)} indicators strengthens "
                f"the overall malicious assessment."
            )
        return " ".join(parts)

    def _build_conflict_notes(
        self,
        raw: List[Tuple[Rule, List[RuleCondition]]],
        valid: List[Tuple[Rule, List[RuleCondition]]],
    ) -> List[str]:
        suppressed = set(r.rule_id for r, _ in raw) - set(r.rule_id for r, _ in valid)
        notes = []
        for rule_id in suppressed:
            rule = self._rule_index.get(rule_id)
            if rule:
                notes.append(
                    f"Rule {rule_id} ('{rule.name}') was suppressed: "
                    f"a higher-severity rule in category '{rule.category.value}' "
                    f"already fired, or prerequisite rules were not met."
                )
        return notes

    def generate_audit_report(self, result: RuleEngineResult) -> str:
        """Return a structured text audit report for logging / compliance."""
        lines = [
            "=" * 60,
            f"AUDIT REPORT  id={result.audit_id}",
            f"xApp: {result.xapp_id}",
            f"Timestamp: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(result.timestamp))}",
            f"Prediction: {result.prediction.upper()}",
            f"Aggregated confidence: {result.aggregated_confidence:.4f}",
            "-" * 60,
            "RULES FIRED:",
        ]
        for rf in result.fired_rules:
            lines.append(f"  [{rf.severity.upper()}] {rf.rule_id} — {rf.rule_name}")
            lines.append(f"    MITRE: {rf.mitre_technique}")
            lines.append(f"    Explanation: {rf.explanation}")
            lines.append(f"    Conditions: {'; '.join(rf.triggered_conditions)}")
        if result.conflict_notes:
            lines += ["-" * 60, "CONFLICT RESOLUTION:"]
            lines += [f"  - {n}" for n in result.conflict_notes]
        lines += [
            "-" * 60,
            "CHAIN EXPLANATION:",
            result.chain_explanation,
            "=" * 60,
        ]
        return "\n".join(lines)
