"""Evolution: structural change driven by learning, gated by metrics.
Mutation (shell shape) lives in shell.py; evolution never edits the kernel
constitution — it proposes, gates, and records.

Gates can fail (K-13/K-14): a replay whose change rate exceeds the gate,
too few replay samples, a failed replay, or — for a *relax* step —
decision accuracy that is unmeasured or below the floor all reject the
step.  Tightening is the safe direction and is not blocked by low or
missing accuracy data, but it is still blocked by a failing replay.
R6 round-2 H-04: a scoped tighten of a free operation flips every
recorded accept (rate 1.0 by construction), so it may pass the rate
gate only on labelled outcome evidence (>=10 labelled relevant
decisions, >=3 incorrect accepts; learning.ShadowReplay) -- never
on unlabelled volume, and never for relax or unscoped tightens.
"""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass, field
from .categories import require_finite, require_int
from .errors import LearningError, ValidationError
from .learning import (RULE_FIELD_TYPES, KernelLearning, LearningRecord,
                       check_rule_no_authority_widening)

@dataclass
class MetricTracker:
    samples: dict[str, list[float]] = field(default_factory=dict)
    def record(self, name: str, value: float) -> None:
        try:
            v = require_finite(value, f"metric {name}")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        lst = self.samples.setdefault(name, [])
        lst.append(v)
        if len(lst) > 10_000:  # M-06 bounded metric memory
            del lst[:len(lst) - 10_000]
    def mean(self, name: str) -> float | None:
        s = self.samples.get(name)
        return sum(s) / len(s) if s else None
    def count(self, name: str) -> int:
        return len(self.samples.get(name, []))
    def percentile(self, name: str, pct: float) -> float | None:
        try:
            pct = require_finite(pct, "pct")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        s = sorted(self.samples.get(name, []))
        if not s: return None
        k = max(0, min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1)))))
        return s[k]
    def summary(self) -> dict:
        return {n: {"n": len(v), "mean": sum(v)/len(v), "min": min(v), "max": max(v),
                    "p95": self.percentile(n, 95)} for n, v in self.samples.items()}

@dataclass
class GateCriteria:
    min_samples: int = 10
    min_accuracy: float = 0.9
    max_change_rate: float = 0.5
    def __post_init__(self):
        try:
            self.min_samples = require_int(self.min_samples, "min_samples")
            self.min_accuracy = require_finite(self.min_accuracy, "min_accuracy")
            self.max_change_rate = require_finite(
                self.max_change_rate, "max_change_rate")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if not 0.0 <= self.min_accuracy <= 1.0 \
                or not 0.0 <= self.max_change_rate <= 1.0:
            raise LearningError("gate thresholds must be within [0, 1]")
    def evaluate(self, record: LearningRecord, metrics: MetricTracker,
                 learning: KernelLearning | None = None) -> tuple[bool, list[str]]:
        reasons = []
        if record.replay is None:
            reasons.append("no shadow replay")
        else:
            if not record.replay.get("passed"):
                reasons.append("shadow replay did not pass")
            if record.replay["samples"] < self.min_samples:
                reasons.append(f"replay samples {record.replay['samples']} < {self.min_samples}")
            if record.replay["change_rate"] > self.max_change_rate \
                    and not (record.action == "tighten"
                             and record.operation is not None
                             and record.replay.get(
                                 "evidence_backed_tighten")):
                # R6 round-2 H-04: a scoped tighten backed by
                # labelled outcome evidence (>=10 labelled
                # relevant, >=3 incorrect accepts, computed in
                # ShadowReplay) is not blocked by the rate alone
                # -- flipping free accepts is its intended effect.
                # Everything else keeps the plain rate gate.
                reasons.append("change rate above gate")
        # ج-4: a typed DSL rule must pass the formal
        # no-authority-widening check at gate time too (it is also
        # checked at observe/approve/activate in learning.py).
        if record.proposed_rule is not None:
            ok, why, _ = check_rule_no_authority_widening(
                record.proposed_rule, record.level)
            if not ok:
                reasons.append(
                    "rule DSL verification failed: " + "; ".join(why))
        # Accuracy from later outcomes (K-13): prefer the learning
        # registry's measured value; fall back to a recorded metric.
        acc = learning.decision_accuracy() if learning is not None else None
        if acc is None:
            acc = metrics.mean("decision_accuracy")
        # Accuracy gates *relaxation* only: low/unmeasured accuracy is
        # precisely when tightening must remain possible.
        if record.action == "relax_derived_guard":
            if acc is None:
                reasons.append(
                    "decision accuracy unmeasured; relax gate fails closed")
            elif acc < self.min_accuracy:
                reasons.append(
                    f"decision accuracy {acc:.3f} < {self.min_accuracy}")
        return (not reasons), reasons

@dataclass
class EvolutionStep:
    step_id: str
    kind: str  # close_gap|strengthen|mature
    description: str
    record_id: str
    status: str = "proposed"  # proposed|gated|applied|rejected
    created_at: float = field(default_factory=time.time)
    gate_reasons: list[str] = field(default_factory=list)
    def __post_init__(self):
        try:
            self.created_at = require_finite(self.created_at, "created_at")
        except ValidationError as e:
            raise LearningError(str(e)) from e

class EvolutionEngine:
    def __init__(self, learning: KernelLearning, metrics: MetricTracker | None = None,
                 gates: GateCriteria | None = None):
        self.learning = learning
        self.metrics = metrics or MetricTracker()
        self.gates = gates or GateCriteria()
        self.steps: list[EvolutionStep] = []
    def propose_from_failures(self, min_failures: int = 3) -> EvolutionStep | None:
        """Close a gap: repeated incorrect decisions become a tightening proposal.
        Only decisions with a later outcome can be known incorrect (K-13).

        R6 M-08: min_failures must be >= 1 (0/negative manufactured
        proposals with no failures).  R6 M-06: the proposal is
        scoped to the operation with the most failures, never
        operation=None (which tightened every operation).  R6 L-01:
        an identical still-open proposal is not duplicated."""
        if isinstance(min_failures, bool) or \
                not isinstance(min_failures, int) or min_failures < 1:
            raise LearningError(
                "min_failures must be a positive integer (R6 M-08)")
        wrong = [o for o in self.learning.outcomes if not o["correct"]]
        if len(wrong) < min_failures:
            return None
        from collections import Counter
        failing_op = Counter(
            o.get("context") or "" for o in wrong).most_common(1)[0][0]
        if not failing_op:
            # L-08 R7: no operation identified -> no proposal at all;
            # operation=None would tighten every operation.
            return None
        for step in self.steps:
            rec = self.learning.records.get(step.record_id)
            if step.status == "proposed" and rec is not None and \
                    rec.status in ("candidate", "shadow_replayed") and \
                    rec.action == "tighten" and \
                    rec.operation == (failing_op or None):
                return None  # L-01: already proposed, still open
        # ج-4: the proposal carries a typed DSL rule (restrictive
        # effect only, formally verified non-widening) instead of
        # free text alone.
        r = self.learning.observe(
            "error", f"{len(wrong)} incorrect decisions observed",
            "tighten derived guard for the failing context", "L1",
            "tighten", operation=failing_op or None,
            proposed_rule=({
                "action_kind": "add_guard_check",
                "guard_id": f"grd.evolution.{failing_op}",
                "predicate_ast": {"all": [{
                    "field": "operation", "operator": "eq",
                    "value": failing_op}]},
                "effect": "REQUIRE_APPROVAL",
                "reason_code": "repeated_incorrect_decisions",
            } if failing_op in RULE_FIELD_TYPES["operation"][1]
                else None))
        step = EvolutionStep(uuid.uuid4().hex, "close_gap",
                             "tighten guard after repeated failures", r.record_id)
        self.steps.append(step)
        if len(self.steps) > 10_000:  # M-06 bounded step registry
            del self.steps[:len(self.steps) - 10_000]
        return step
    def apply(self, step: EvolutionStep, history: list[dict]) -> EvolutionStep:
        record = self.learning.records[step.record_id]
        self.learning.replay_engine.replay(
            record, history, max_change_rate=self.gates.max_change_rate)
        ok, reasons = self.gates.evaluate(record, self.metrics, self.learning)
        step.gate_reasons = reasons
        if not ok:
            step.status = "rejected"
            raise LearningError(f"evolution gate failed: {'; '.join(reasons)}")
        self.learning.activate(record.record_id)
        step.status = "applied"
        return step
