"""Seventh dimension, kernel side: learning with monotonic safety.

Levels (from v3 fixtures): L1 derived guard may be tightened/relaxed under
gates; L2 relaxation needs replay + two distinct human signatures; L0
constitutional constraints can NEVER be relaxed by learning
(learning-record.invalid_relax_l0). Active records require shadow replay
(invalid_active_no_replay). Critical learning requires human approval.

Hardening:
* Levels are exactly {L0, L1, L2} and actions exactly the known set
  (K-16); "L0x" and friends are refused everywhere, tighten included.
* Relax approvals are real Ed25519 signatures by key-holding humans
  over the record (K-15), verified at approve and activate time; a
  bare human_identity_id string signs nothing.  L2 needs two distinct
  humans, L1 one.
* ``decision_accuracy`` is measured only from decisions paired with a
  *later* externally supplied outcome (K-13).  The gateway records
  decisions, never their outcomes, so accuracy is None (unmeasured)
  until ground truth arrives — it can no longer be 1.0 by construction.
* Shadow replay can fail (K-14): divergence above the change-rate
  threshold (or too few samples) yields ``passed=False`` and blocks
  activation.  R6 round-2 H-04: a *scoped tighten* of a normally
  free operation flips every recorded accept (change rate 1.0 by
  construction, since free accepts carry no approval), so the
  rate alone made the official activation path unreachable in any
  realistic flow.  The gate therefore has an evidence-backed
  tighten path (see ShadowReplay): enough relevant decisions, at
  least 10 of them carrying a later outcome, at least 3 incorrect
  accepts among them -- thin or unlabelled evidence still fails,
  unscoped tightens get no exception, and relax is unchanged.
* Active tighten records carry structured scope (operation / min_risk /
  require_approval) and are applied by the gateway via policy (K-17).
  An unscoped active tighten forces approval for every operation.
"""
from __future__ import annotations
import threading, time, uuid
from dataclasses import dataclass, field
from .categories import (Principal, RISK_LEVELS, canonical_json,
                         require_finite)
from .crypto import openssh_ed25519_line, verify_ed25519, verify_sshsig
from .errors import LearningError, ValidationError

LEVELS = {"L0", "L1", "L2"}
ACTIONS = {"tighten", "relax_derived_guard", "observe"}
STATUSES = {"candidate", "shadow_replayed", "approved", "active",
            "revoked", "rejected"}

def learning_signing_message(record: "LearningRecord",
                             approver_principal_id: str) -> bytes:
    return canonical_json({
        "learning_record_id": record.record_id,
        "level": record.level, "action": record.action,
        "proposed_change": record.proposed_change,
        "operation": record.operation, "min_risk": record.min_risk,
        "approver_principal_id": approver_principal_id})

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
    # Structured scope for tighten records (K-17); None operation = all.
    operation: str | None = None
    min_risk: str | None = None
    require_approval: bool = True
    # Verified signature proofs: {human_identity_id, principal_id,
    # public_key_ed25519, signature_hex}
    human_signature_proofs: list[dict] = field(default_factory=list)
    def __post_init__(self):
        if self.level not in LEVELS:
            raise LearningError(f"unknown learning level {self.level!r} (only L0/L1/L2)")
        if self.action not in ACTIONS:
            raise LearningError(f"unknown learning action {self.action!r}")
        if self.status not in STATUSES:
            raise LearningError(f"unknown learning status {self.status!r}")
        if self.min_risk is not None and self.min_risk not in RISK_LEVELS:
            raise LearningError(f"bad min_risk {self.min_risk!r}")
        try:
            self.created_at = require_finite(self.created_at, "created_at")
        except ValidationError as e:
            raise LearningError(str(e)) from e

class MonotonicSafety:
    """Learning may tighten freely; relaxing is gated; L0 never relaxes."""
    def check(self, record: LearningRecord) -> None:
        if record.level not in LEVELS:
            raise LearningError(f"unknown learning level {record.level!r} (only L0/L1/L2)")
        if record.action not in ACTIONS:
            raise LearningError(f"unknown learning action {record.action!r}")
        if not isinstance(record.observation, str) or not record.observation.strip() \
                or not isinstance(record.proposed_change, str) \
                or not record.proposed_change.strip():
            raise LearningError("empty learning spec forbidden")
        if record.min_risk is not None and record.min_risk not in RISK_LEVELS:
            raise LearningError(f"bad min_risk {record.min_risk!r}")
        if record.level == "L0" and record.action.startswith("relax"):
            raise LearningError("constitutional (L0) constraints can never be relaxed by learning")
        if record.action == "relax_derived_guard" and record.level not in ("L1", "L2"):
            raise LearningError("only derived guards may be relaxed, under gates")

# R6 round-2 H-04 evidence thresholds for the scoped-tighten path.
TIGHTEN_EVIDENCE_MIN_LABELLED = 10
TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS = 3

class ShadowReplay:
    """Replay historical decisions under a proposed change; report divergence.
    Pure simulation: no effect is executed.  Divergence above
    ``max_change_rate`` fails the replay (K-14), with one honest
    exception (R6 round-2 H-04):

    A tighten scoped to one operation that normally needs no
    approval flips *every* recorded accept of that operation --
    change rate 1.0 whether 3 or 100 real executions are replayed
    (auditor-measured), because free accepts record
    ``approval_present=False``.  The rate gate as sole criterion
    therefore made tightening a free operation unactivatable in
    any realistic flow; the only passing test seeded artificial
    ``approval_present=True`` decisions the gateway never produces
    for a free operation.

    Tightening is the safe direction (it only adds an approval
    requirement; official activation additionally needs an
    attested-human signature, kernel.apply_evolution_signed).
    What the gate must still prevent is a large change on thin
    evidence.  So a *scoped* tighten whose rate exceeds the
    threshold passes only when the relevant history itself
    carries the justification: at least
    ``TIGHTEN_EVIDENCE_MIN_LABELLED`` relevant decisions with a
    later outcome and at least
    ``TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS`` incorrect accepts
    among them (the failures the tighten answers).  Unlabelled
    volume, unrelated operations, incorrect *rejects*, and
    unscoped tightens earn no exception; relax keeps the plain
    rate gate.  The measured rate is always reported unchanged.
    """
    def __init__(self, max_change_rate: float = 0.5, min_samples: int = 1):
        try:
            self.max_change_rate = require_finite(max_change_rate, "max_change_rate")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if not 0.0 <= self.max_change_rate <= 1.0:
            raise LearningError("max_change_rate must be within [0, 1]")
        if isinstance(min_samples, bool) or not isinstance(min_samples, int) \
                or min_samples < 1:
            raise LearningError("min_samples must be a positive integer")
        self.min_samples = min_samples
    def replay(self, record: LearningRecord, history: list[dict],
               max_change_rate: float | None = None) -> dict:
        if not history:
            raise LearningError("shadow replay requires non-empty history")
        threshold = self.max_change_rate if max_change_rate is None else max_change_rate
        try:
            threshold = require_finite(threshold, "max_change_rate")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if not 0.0 <= threshold <= 1.0:
            raise LearningError("max_change_rate must be within [0, 1]")
        changed = 0
        relevant = 0
        labelled_relevant = 0
        incorrect_accepts = 0
        for h in history:
            if not isinstance(h, dict):
                raise LearningError("shadow replay history entries must be dicts")
            # R6 M-07: re-evaluate each recorded decision under the
            # proposed change instead of counting a caller-supplied
            # 'marginal' flag (ignored now).  A tighten scoped to an
            # operation flips recorded accepts of that operation
            # that carried no approval (they would now require
            # one); a relax flips recorded rejects of that
            # operation that were refused for missing approval
            # (record_decision stores approval_required, re-audit
            # N-04 -- the relax branch was dead without it).
            # Unscoped records match every operation.  Entries
            # without a decision/context cannot flip.
            # Re-audit N-03: the denominator is the RELEVANT
            # decisions only (same operation, or all when
            # unscoped).  Dividing by every operation's decisions
            # let unrelated traffic dilute a 100% change on the
            # target operation to 0.2 and pass the gate; min_samples
            # likewise counts relevant decisions only.
            op = h.get("context") or h.get("operation")
            if record.operation is not None and op != record.operation:
                continue
            relevant += 1
            # R6 round-2 H-04: outcome evidence among the
            # relevant decisions (later outcomes only; the
            # decision row carries outcome/correct once labelled).
            if h.get("outcome") is not None:
                labelled_relevant += 1
                if h.get("decision") == "accept" and \
                        h.get("correct") is False:
                    incorrect_accepts += 1
            if record.action == "tighten" and \
                    h.get("decision") == "accept" and \
                    not h.get("approval_present"):
                changed += 1
            elif record.action == "relax_derived_guard" and \
                    h.get("decision") == "reject" and \
                    h.get("approval_required") and \
                    not h.get("approval_present"):
                changed += 1
        rate = changed / relevant if relevant else 0.0
        # R6 round-2 H-04: evidence-backed scoped tighten (see
        # class docstring).  Never for relax, never unscoped.
        evidence_backed = (
            record.action == "tighten"
            and record.operation is not None
            and labelled_relevant
                >= TIGHTEN_EVIDENCE_MIN_LABELLED
            and incorrect_accepts
                >= TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS)
        passed = relevant >= self.min_samples and relevant > 0 \
            and (rate <= threshold or evidence_backed)
        result = {"record_id": record.record_id, "samples": relevant,
                  "relevant_samples": relevant,
                  "total_history": len(history),
                  "operation": record.operation,
                  "decisions_changed": changed,
                  "change_rate": rate, "max_change_rate": threshold,
                  "labelled_relevant_samples": labelled_relevant,
                  "incorrect_accepts": incorrect_accepts,
                  "evidence_backed_tighten": evidence_backed,
                  "passed": passed, "at": time.time()}
        record.replay = result
        if passed and record.status == "candidate":
            record.status = "shadow_replayed"
        return result

# M-06 memory caps: decision/outcome/record registries are bounded.
# Oldest *completed* decisions (with a later outcome) are pruned
# first; a later outcome for a pruned decision fails closed as
# unknown.  Audit entries are exempt (hash-chain invariant, see
# audit.AuditChain) and are persisted durably in official mode.
# N-R6: hard caps so decision/outcome/record registries cannot grow
# without bound (audit chain retention is separate; see audit.py /
# docs/AUDIT_REMEDIATION.md archive policy -- never silent deletion).
MAX_DECISIONS = 1_000
MAX_OUTCOMES = 1_000
MAX_RECORDS = 1_000

class KernelLearning:
    def __init__(self):
        self.records: dict[str, LearningRecord] = {}
        self.safety = MonotonicSafety()
        self.replay_engine = ShadowReplay()
        self.decisions: dict[str, dict] = {}   # decision_id -> decision
        self.outcomes: list[dict] = []  # decisions paired with LATER outcomes
        self._lock = threading.RLock()
        # Kernel hook: persist after record/outcome mutations (C-02).
        self.on_change = None
        # N-R5 dirty tracking: kernel persists only changed rows.
        self._dirty_decision_ids: set[str] = set()
        self._dirty_record_ids: set[str] = set()
        self._pending_outcomes: list[dict] = []
        # Optional live reference to kernel.principals, wired by Kernel.
        self.principals: dict[str, Principal] | None = None
        self.attested_human_ids: dict[str, str] | None = None  # N-02
        # D4/I-19: no deletion without a recorded decision.  Every
        # capacity prune appends a decision record here and fires
        # on_deletion (kernel wires it to the audit chain); explicit
        # deletion requires a signed human decision (delete_record).
        self.deletion_decisions: list[dict] = []
        self.on_deletion = None

    def _record_deletion(self, kind: str, target_id, reason: str,
                         decision: str = "capacity_prune") -> dict:
        entry = {"kind": kind, "target_id": target_id,
                 "reason": reason, "decision": decision,
                 "at": time.time()}
        self.deletion_decisions.append(entry)
        if len(self.deletion_decisions) > 1000:
            # The audit chain (on_deletion) is the durable record;
            # this in-memory window is bounded and says so.
            del self.deletion_decisions[:-1000]
        if self.on_deletion is not None:
            self.on_deletion(entry)
        return entry

    def delete_record(self, record_id: str, *,
                      decision: dict | None = None) -> None:
        """Explicit deletion only under a recorded human decision.

        ``decision`` must name a distinct attested human approver
        and a reason; without it deletion is refused (D4/I-19).
        Active records are never deleted, decision or not -- revoke
        first.  The decision is logged before the row goes."""
        r = self._get(record_id)
        if r.status == "active":
            raise LearningError(
                "active learning record cannot be deleted; "
                "revoke it first (D4)")
        if not isinstance(decision, dict) or \
                not decision.get("reason") or \
                not decision.get("approver_human_id"):
            raise LearningError(
                "deletion without a recorded decision refused "
                "(D4/I-19): decision={reason, approver_human_id} "
                "required")
        if self.attested_human_ids is not None and \
                decision["approver_human_id"] not in \
                set(self.attested_human_ids.values()):
            raise LearningError(
                "deletion decision approver is not an attested "
                "human (D4)")
        with self._lock:
            self._record_deletion(
                "learning_record", record_id,
                str(decision["reason"]),
                decision=f"human:{decision['approver_human_id']}")
            del self.records[record_id]
            self._dirty_record_ids.discard(record_id)
        if self.on_change is not None:
            self.on_change()
    def observe(self, source: str, observation: str, proposed_change: str,
                level: str = "L1", action: str = "tighten", *,
                operation: str | None = None, min_risk: str | None = None,
                require_approval: bool = True) -> LearningRecord:
        r = LearningRecord(uuid.uuid4().hex, source, observation, proposed_change,
                           level, action, operation=operation, min_risk=min_risk,
                           require_approval=require_approval)
        self.safety.check(r)
        with self._lock:
            if len(self.records) >= MAX_RECORDS:
                # Prune oldest non-active record; never an active guard.
                for rid, old in list(self.records.items()):
                    if old.status != "active":
                        self._record_deletion(
                            "learning_record", rid,
                            f"record cap {MAX_RECORDS} reached; "
                            "oldest non-active pruned")
                        del self.records[rid]
                        break
                else:
                    raise LearningError(
                        "learning record registry at capacity with "
                        "only active records; fail closed (M-06)")
            self.records[r.record_id] = r
            self._dirty_record_ids.add(r.record_id)
        if self.on_change is not None:
            self.on_change()
        return r
    # --- decision accuracy from later outcomes only (K-13) ---
    def record_decision(self, decision: str, context: str = "",
                        decision_id: str | None = None,
                        principal_id: str | None = None,
                        approval_present: bool = False,
                        approval_required: bool = False) -> dict:
        if decision not in ("accept", "reject"):
            raise LearningError(f"unknown decision {decision!r}")
        did = decision_id or uuid.uuid4().hex
        with self._lock:
            if did in self.decisions:
                raise LearningError("decision_id already recorded")
            if len(self.decisions) >= MAX_DECISIONS:
                self._prune_decisions(
                    incoming_principal_id=principal_id)
            d = {"decision_id": did, "decision": decision,
                 "context": context, "at": time.time(),
                 "principal_id": principal_id,
                 "approval_present": bool(approval_present),
                 # Re-audit N-04: without this field the relax
                 # branch of ShadowReplay could never flip a
                 # recorded decision (it read a field nobody wrote).
                 "approval_required": bool(approval_required),
                 "outcome": None, "correct": None}
            self.decisions[did] = d
            self._dirty_decision_ids.add(did)
            return d

    def _prune_decisions(self, incoming_principal_id=None) -> None:
        """M-06/H-02 + stage 2 tie fairness: prune fairly.

        The victim principal holds the MOST decisions; on a tie the
        INCOMING principal is the victim (stage 2 reviewer break:
        the old code took the oldest row among all tied principals,
        so a flooding principal tied with a victim evicted the
        victim's oldest decision).  Within the victim principal the
        oldest completed decision goes first, else its oldest.
        Caller holds the lock."""
        while len(self.decisions) >= MAX_DECISIONS and self.decisions:
            counts: dict = {}
            for v in self.decisions.values():
                counts[v.get("principal_id")] = \
                    counts.get(v.get("principal_id"), 0) + 1
            biggest = max(counts.values())
            tied = [pid for pid, c in counts.items() if c == biggest]
            if incoming_principal_id in tied:
                victim_pid = incoming_principal_id
            else:
                # Oldest completed (else oldest) among the biggest.
                pool = [k for k, v in self.decisions.items()
                        if v.get("principal_id") in tied]
                completed = [k for k in pool
                             if self.decisions[k].get("outcome")
                             is not None]
                victim_pid = self.decisions[
                    (completed or pool)[0]].get("principal_id")
            own = [k for k, v in self.decisions.items()
                   if v.get("principal_id") == victim_pid]
            completed = [k for k in own
                         if self.decisions[k].get("outcome")
                         is not None]
            victim = (completed or own)[0]
            self._record_deletion(
                "decision", victim,
                f"decision cap {MAX_DECISIONS} reached; fair "
                f"prune victim principal {victim_pid!r}")
            del self.decisions[victim]

    def _prune_outcomes(self, incoming_principal_id=None) -> None:
        """Stage 2: the outcome cap is fair per principal too.

        The old global oldest-first trim let one principal's
        outcome flood evict every other principal's labelled
        outcomes (decision_accuracy history).  Victim = principal
        holding the most outcomes, incoming principal preferred on
        a tie; its oldest outcome goes.  Caller holds the lock."""
        while len(self.outcomes) > MAX_OUTCOMES and self.outcomes:
            counts: dict = {}
            for o in self.outcomes:
                counts[o.get("principal_id")] = \
                    counts.get(o.get("principal_id"), 0) + 1
            biggest = max(counts.values())
            tied = [pid for pid, c in counts.items() if c == biggest]
            victim_pid = incoming_principal_id \
                if incoming_principal_id in tied else next(
                    o.get("principal_id") for o in self.outcomes
                    if o.get("principal_id") in tied)
            for i, o in enumerate(self.outcomes):
                if o.get("principal_id") == victim_pid:
                    self._record_deletion(
                        "outcome", o.get("decision_id"),
                        f"outcome cap {MAX_OUTCOMES} reached; fair "
                        f"prune victim principal {victim_pid!r}")
                    del self.outcomes[i]
                    break
            else:
                break  # defensive: never spin on a missing victim
    def record_later_outcome(self, decision_id: str, outcome: str) -> dict:
        """Attach ground truth that arrived after the decision.

        ``outcome`` is "success"/"failure" for an accepted effect, or
        "should_accept"/"should_reject" as ground truth for either.
        """
        with self._lock:
            return self._record_later_outcome_locked(decision_id, outcome)

    def _record_later_outcome_locked(self, decision_id: str,
                                     outcome: str) -> dict:
        d = self.decisions.get(decision_id)
        if d is None:
            raise LearningError("later outcome for unknown decision (fail closed)")
        if d["outcome"] is not None:
            raise LearningError("decision already has a later outcome")
        should_accept = {"success": True, "should_accept": True,
                         "failure": False, "should_reject": False}.get(outcome)
        if should_accept is None:
            raise LearningError(f"unknown outcome {outcome!r}")
        correct = (d["decision"] == "accept") == should_accept
        d["outcome"], d["correct"] = outcome, correct
        o = {"decision_id": decision_id, "decision": d["decision"],
             "outcome": outcome, "context": d["context"], "at": time.time(),
             "principal_id": d.get("principal_id"),
             "correct": correct, "later": True}
        self.outcomes.append(o)
        self._dirty_decision_ids.add(decision_id)
        self._pending_outcomes.append(o)
        self._prune_outcomes(
            incoming_principal_id=d.get("principal_id"))
        if self.on_change is not None:
            # RLock in kernel persist makes this safe under our lock;
            # snapshot() re-enters via the same RLock.
            self.on_change()
        return o
    def record_outcome(self, decision: str, outcome: str, context: str = "") -> dict:
        """Legacy pairing API: caller supplies a decision *and* its later
        outcome together.  The gateway must not use this (K-13); it calls
        :meth:`record_decision` and waits for ground truth."""
        d = self.record_decision(decision, context)
        return self.record_later_outcome(d["decision_id"], outcome)
    def decision_accuracy(self) -> float | None:
        """None until at least one decision has a later outcome."""
        if not self.outcomes:
            return None
        return sum(o["correct"] for o in self.outcomes) / len(self.outcomes)
    # --- human approval with real signatures (K-15) ---
    def human_approve(self, record_id: str, approver: Principal,
                      signature_hex: str | None = None,
                      sshsig_armored: str | None = None) -> LearningRecord:
        r = self._get(record_id)
        self.safety.check(r)
        if approver.kind != "human" or not approver.human_identity_id:
            raise LearningError("critical learning approval requires human_identity_id")
        if self.principals is not None:
            registered = self.principals.get(approver.principal_id)
            if registered is None or registered != approver:
                raise LearningError("approver is not the registered principal")
        if self.attested_human_ids is not None and \
                self.attested_human_ids.get(approver.principal_id) != \
                approver.human_identity_id:
            raise LearningError(
                "learning approval requires an attested human identity (N-02)")
        if approver.human_identity_id in r.human_signatures:
            raise LearningError("same human cannot sign twice")
        # C-01: a learning approval attributed to a human requires
        # that human's valid signature (Ed25519 or SSHSIG) for every
        # action, not only relax_derived_guard.
        if True:
            if not approver.public_key_ed25519:
                raise LearningError(
                    "learning approval requires a key-holding human "
                    "approver (C-01: unsigned approval refused)")
            msg = learning_signing_message(r, approver.principal_id)
            if sshsig_armored is not None:
                # R6 L-12: SSHSIG is wired into the decision path:
                # a real ssh-keygen -Y signature over the same
                # learning message, namespace-bound.
                if not verify_sshsig(
                        openssh_ed25519_line(
                            approver.public_key_ed25519),
                        "uaoxxx-learning", msg, sshsig_armored,
                        identity=approver.principal_id):
                    raise LearningError(
                        "learning approval SSHSIG missing or invalid")
                r.human_signature_proofs.append({
                    "human_identity_id": approver.human_identity_id,
                    "principal_id": approver.principal_id,
                    "public_key_ed25519": approver.public_key_ed25519,
                    "sshsig_armored": sshsig_armored})
            else:
                if not signature_hex or not verify_ed25519(
                        approver.public_key_ed25519, msg, signature_hex):
                    raise LearningError("learning approval signature missing or invalid")
                r.human_signature_proofs.append({
                    "human_identity_id": approver.human_identity_id,
                    "principal_id": approver.principal_id,
                    "public_key_ed25519": approver.public_key_ed25519,
                    "signature_hex": signature_hex})
        r.human_signatures.append(approver.human_identity_id)
        self._dirty_record_ids.add(record_id)
        return r
    def _verified_relax_signers(self, r: LearningRecord) -> set[str]:
        signers: set[str] = set()
        for proof in r.human_signature_proofs:
            if not isinstance(proof, dict):
                continue
            hid = proof.get("human_identity_id")
            pub, sig = proof.get("public_key_ed25519"), proof.get("signature_hex")
            pid = proof.get("principal_id")
            if not hid or not pub or not pid or \
                    not (sig or proof.get("sshsig_armored")):
                continue
            if self.principals is not None:
                registered = self.principals.get(pid)
                if registered is None or registered.kind != "human" \
                        or registered.human_identity_id != hid \
                        or registered.public_key_ed25519 != pub:
                    continue
            if sig and verify_ed25519(
                    pub, learning_signing_message(r, pid), sig):
                signers.add(hid)
            elif proof.get("sshsig_armored") and verify_sshsig(
                    openssh_ed25519_line(pub), "uaoxxx-learning",
                    learning_signing_message(r, pid),
                    proof["sshsig_armored"], identity=pid):
                signers.add(hid)
        return signers
    def activate(self, record_id: str) -> LearningRecord:
        r = self._get(record_id)
        self.safety.check(r)
        if r.replay is None or not r.replay.get("passed"):
            raise LearningError("activation requires passing shadow replay")
        if r.action == "relax_derived_guard":
            need = 2 if r.level == "L2" else 1
            signers = self._verified_relax_signers(r)
            if len(signers) < need:
                raise LearningError(
                    f"relaxation at {r.level} requires {need} distinct "
                    "human Ed25519 signature(s)")
        r.status = "active"
        self._dirty_record_ids.add(record_id)
        if self.on_change is not None:
            self.on_change()
        return r
    def active_tightenings(self) -> list[dict]:
        """Structured tighten scope of active records, for policy (K-17)."""
        return [{"operation": r.operation, "min_risk": r.min_risk,
                 "require_approval": r.require_approval}
                for r in self.records.values()
                if r.status == "active" and r.action == "tighten"]
    def active_relaxations(self) -> list[dict]:
        """Structured scope of active relax records (M-08).

        A relax record has a real but strictly bounded effect: it can
        only cancel/cap a *derived* guard added by an active tighten
        record for the same operation (see policy.PolicyEngine).
        It can never lower the kernel operation floor, the approval
        thresholds, authority bounds or any L0 constraint.
        Activation already required shadow replay + distinct human
        Ed25519 signature(s) (L1: one, L2: two)."""
        return [{"operation": r.operation, "min_risk": r.min_risk,
                 "require_approval": r.require_approval,
                 "level": r.level}
                for r in self.records.values()
                if r.status == "active"
                and r.action == "relax_derived_guard"]

    def peek_dirty_rows(self):
        """(delta, token) of rows changed since last persist (N-R5).
        Token is passed to clear_dirty_rows after a successful save,
        so a failed save loses nothing."""
        with self._lock:
            delta = {
                "decisions": [dict(self.decisions[d]) for d in
                              self._dirty_decision_ids
                              if d in self.decisions],
                "records": [dict(vars(self.records[r])) for r in
                            self._dirty_record_ids
                            if r in self.records],
                "outcomes": [dict(o) for o in self._pending_outcomes],
            }
            token = (set(self._dirty_decision_ids),
                     set(self._dirty_record_ids),
                     list(self._pending_outcomes))
            return delta, token

    def clear_dirty_rows(self, token) -> None:
        dids, rids, outcomes = token
        with self._lock:
            self._dirty_decision_ids -= dids
            self._dirty_record_ids -= rids
            done = {id(o) for o in outcomes}
            self._pending_outcomes = [
                o for o in self._pending_outcomes
                if id(o) not in done]

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "records": [dict(vars(r))
                            for r in self.records.values()],
                "decisions": [dict(d)
                              for d in self.decisions.values()],
                "outcomes": [dict(o) for o in self.outcomes],
                "deletion_decisions": [dict(e) for e in
                                       self.deletion_decisions],
            }

    def restore(self, data: dict) -> None:
        with self._lock:
            self.records = {}
            for row in data.get("records", []):
                r = LearningRecord(**row)
                self.records[r.record_id] = r
            self.decisions = {d["decision_id"]: dict(d)
                              for d in data.get("decisions", [])}
            self.outcomes = [dict(o) for o in data.get("outcomes", [])]
            for o in self.outcomes:
                if o.get("principal_id") is None:
                    d = self.decisions.get(o.get("decision_id"))
                    if d is not None:
                        o["principal_id"] = d.get("principal_id")
            self.deletion_decisions = [
                dict(e) for e in data.get("deletion_decisions", [])]
            self._dirty_decision_ids = set()
            self._dirty_record_ids = set()
            self._pending_outcomes = []

    def revoke(self, record_id: str, reason: str) -> LearningRecord:
        r = self._get(record_id)
        r.status = "revoked"
        self._dirty_record_ids.add(record_id)
        r.observation += f" [revoked: {reason}]"
        return r
    def _get(self, record_id: str) -> LearningRecord:
        r = self.records.get(record_id)
        if r is None: raise LearningError("unknown learning record (fail closed)")
        return r
