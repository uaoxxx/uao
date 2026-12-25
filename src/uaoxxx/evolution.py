"""Evolution: structural change driven by learning, gated by metrics.
Mutation (shell shape) lives in shell.py; evolution never edits the kernel
constitution — it proposes, gates, and records."""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass, field
from .errors import LearningError
from .learning import KernelLearning, LearningRecord

@dataclass
class MetricTracker:
    samples: dict[str, list[float]] = field(default_factory=dict)
    def record(self, name: str, value: float) -> None:
        self.samples.setdefault(name, []).append(float(value))
    def mean(self, name: str) -> float | None:
        s = self.samples.get(name)
        return sum(s) / len(s) if s else None
    def count(self, name: str) -> int:
        return len(self.samples.get(name, []))
    def percentile(self, name: str, pct: float) -> float | None:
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
    def evaluate(self, record: LearningRecord, metrics: MetricTracker) -> tuple[bool, list[str]]:
        reasons = []
        if record.replay is None:
            reasons.append("no shadow replay")
        else:
            if record.replay["samples"] < self.min_samples:
                reasons.append(f"replay samples {record.replay['samples']} < {self.min_samples}")
            if record.replay["change_rate"] > self.max_change_rate:
                reasons.append("change rate above gate")
        acc = metrics.mean("decision_accuracy")
        if acc is not None and acc < self.min_accuracy:
            reasons.append(f"decision accuracy {acc:.3f} < {self.min_accuracy}")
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

class EvolutionEngine:
    def __init__(self, learning: KernelLearning, metrics: MetricTracker | None = None,
                 gates: GateCriteria | None = None):
        self.learning = learning
        self.metrics = metrics or MetricTracker()
        self.gates = gates or GateCriteria()
        self.steps: list[EvolutionStep] = []
    def propose_from_failures(self, min_failures: int = 3) -> EvolutionStep | None:
        """Close a gap: repeated incorrect decisions become a tightening proposal."""
        wrong = [o for o in self.learning.outcomes if not o["correct"]]
        if len(wrong) < min_failures:
            return None
        r = self.learning.observe(
            "error", f"{len(wrong)} incorrect decisions observed",
            "tighten derived guard for the failing context", "L1", "tighten")
        step = EvolutionStep(uuid.uuid4().hex, "close_gap",
                             "tighten guard after repeated failures", r.record_id)
        self.steps.append(step)
        return step
    def apply(self, step: EvolutionStep, history: list[dict]) -> EvolutionStep:
        record = self.learning.records[step.record_id]
        self.learning.replay_engine.replay(record, history)
        ok, reasons = self.gates.evaluate(record, self.metrics)
        step.gate_reasons = reasons
        if not ok:
            step.status = "rejected"
            raise LearningError(f"evolution gate failed: {'; '.join(reasons)}")
        self.learning.activate(record.record_id)
        step.status = "applied"
        return step
