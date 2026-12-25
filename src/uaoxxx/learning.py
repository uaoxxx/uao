"""Seventh dimension, kernel side: learning with monotonic safety.

Levels (from v3 fixtures): L1 derived guard may be tightened/relaxed under
gates; L2 relaxation needs replay + two distinct human signatures; L0
constitutional constraints can NEVER be relaxed by learning
(learning-record.invalid_relax_l0). Active records require shadow replay
(invalid_active_no_replay). Critical learning requires human approval.
"""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass, field
from .categories import Principal
from .errors import LearningError

@dataclass
class LearningRecord:
    record_id: str
    source: str            # operation|rejection|reconciliation|approval|actor|environment|error|external
    observation: str
    proposed_change: str
    level: str = "L1"      # L0 constitutional | L1 derived | L2 relax-derived
    action: str = "tighten"  # tighten|relax_derived_guard|observe
    status: str = "candidate"  # candidate|shadow_replayed|approved|active|revoked|rejected
    created_at: float = field(default_factory=time.time)
    replay: dict | None = None
    human_signatures: list[str] = field(default_factory=list)  # human_identity_ids

class MonotonicSafety:
    """Learning may tighten freely; relaxing is gated; L0 never relaxes."""
    def check(self, record: LearningRecord) -> None:
        if not record.observation.strip() or not record.proposed_change.strip():
            raise LearningError("empty learning spec forbidden")
        if record.level == "L0" and record.action.startswith("relax"):
            raise LearningError("constitutional (L0) constraints can never be relaxed by learning")
        if record.action == "relax_derived_guard" and record.level not in ("L1", "L2"):
            raise LearningError("only derived guards may be relaxed, under gates")
        if record.action not in ("tighten", "relax_derived_guard", "observe"):
            raise LearningError(f"unknown learning action {record.action!r}")

class ShadowReplay:
    """Replay historical decisions under a proposed change; report divergence.
    Pure simulation: no effect is executed."""
    def replay(self, record: LearningRecord, history: list[dict]) -> dict:
        if not history:
            raise LearningError("shadow replay requires non-empty history")
        changed = 0
        for h in history:
            # Deterministic model: tightening flips marginal accepts to rejects;
            # relaxing flips marginal rejects to accepts. 'marginal' is explicit
            # in history so replay is auditable, not a black box.
            if h.get("marginal") and record.action in ("tighten", "relax_derived_guard"):
                changed += 1
        result = {"record_id": record.record_id, "samples": len(history),
                  "decisions_changed": changed,
                  "change_rate": changed / len(history),
                  "passed": True, "at": time.time()}
        record.replay = result
        if record.status == "candidate":
            record.status = "shadow_replayed"
        return result

class KernelLearning:
    def __init__(self):
        self.records: dict[str, LearningRecord] = {}
        self.safety = MonotonicSafety()
        self.replay_engine = ShadowReplay()
        self.outcomes: list[dict] = []  # decision vs outcome, for calibration
    def observe(self, source: str, observation: str, proposed_change: str,
                level: str = "L1", action: str = "tighten") -> LearningRecord:
        r = LearningRecord(uuid.uuid4().hex, source, observation, proposed_change, level, action)
        self.safety.check(r)
        self.records[r.record_id] = r
        return r
    def record_outcome(self, decision: str, outcome: str, context: str = "") -> dict:
        o = {"decision": decision, "outcome": outcome, "context": context, "at": time.time(),
             "correct": (decision == "accept") == (outcome == "success")}
        self.outcomes.append(o)
        return o
    def decision_accuracy(self) -> float | None:
        if not self.outcomes: return None
        return sum(o["correct"] for o in self.outcomes) / len(self.outcomes)
    def human_approve(self, record_id: str, approver: Principal) -> LearningRecord:
        r = self._get(record_id)
        if approver.kind != "human" or not approver.human_identity_id:
            raise LearningError("critical learning approval requires human_identity_id")
        if approver.human_identity_id in r.human_signatures:
            raise LearningError("same human cannot sign twice")
        r.human_signatures.append(approver.human_identity_id)
        return r
    def activate(self, record_id: str) -> LearningRecord:
        r = self._get(record_id)
        self.safety.check(r)
        if r.replay is None or not r.replay.get("passed"):
            raise LearningError("activation requires passing shadow replay")
        if r.action == "relax_derived_guard":
            need = 2 if r.level == "L2" else 1
            if len(set(r.human_signatures)) < need:
                raise LearningError(f"relaxation at {r.level} requires {need} distinct human signature(s)")
        r.status = "active"
        return r
    def revoke(self, record_id: str, reason: str) -> LearningRecord:
        r = self._get(record_id)
        r.status = "revoked"
        r.observation += f" [revoked: {reason}]"
        return r
    def _get(self, record_id: str) -> LearningRecord:
        r = self.records.get(record_id)
        if r is None: raise LearningError("unknown learning record (fail closed)")
        return r
