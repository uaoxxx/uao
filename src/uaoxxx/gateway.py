"""ToolGateway — the only path from a principal to an effect.

The gateway evaluates exactly these steps, in this order (M-16: this
list is the code -- deny audit entries carry the same step numbers):

0. Capacity / read-only: a read-only kernel (``read_only=True``,
   set by Kernel for a read-only status boot, N-R1) refuses every
   submission at step 0 -- audited deny, no reservation, no adapter.
   Bounded concurrent submissions, fail closed.
1. Authenticate against the kernel registry (K-01/N-04): the presented
   principal must be *the* registered principal AND hold a registered
   Ed25519 key AND sign the full request.  The genesis admin never
   executes (P-02).  A gateway wired without registries denies all.
2. Authority provenance: the registered authority, or a delegation
   chain rooted in one where every link is signed by the parent
   authority's owner (N-01) and the beneficiary is the requester.
3. Replay / unknown-outcome precheck (K-07/K-11): a dispatched
   fingerprint or idempotency key is denied; an unreconciled
   unknown_outcome cannot be retried.  Pre-dispatch denials do not
   consume the fingerprint.
4. Context pack (K-18): operation and adapter must belong to the
   active shell context; the adapter must exist.
5. Capability inbox (K-19/N-05): an activated capability must cover
   the operation/resource -- unconditionally.
6. Policy at the kernel-floored effective risk (K-02), with active
   tighten learning records applied (K-17) and signed relax records
   cancelling only tighten-added derived guards (M-08).  The loaded
   published model (when verified, models.py) proposes here and can
   only tighten: a ``reject`` proposal (score below threshold) on a
   request policy would allow forces an additional distinct-human
   approval at step 8; an ``accept`` proposal never overrides a
   policy denial.  The kernel decides (C-03/N-R10); this gate is
   mechanical and is not evidence the model improves decisions.
7. Cumulative bounds precheck (K-04): max_calls/budget across all
   dispatches under the authority (and delegation ancestors).
8. Approval validation (K-05/K-06/K-20) WITHOUT consuming it (M-04),
   including the model-gate distinct-human approval from step 6.
9. Atomic reservation: fingerprint + idempotency + cumulative usage
   in one durable transaction (or the in-memory equivalent under
   lock), dispatch registration, and only then approval consumption
   -- a failed reservation never burns a single-use approval, and
   concurrent submissions cannot overspend max_calls (C-01).
10. Dispatch intent, then execute exactly once: after reservation
    and BEFORE the adapter runs, a ``dispatch_intent`` audit entry
    (effect, adapter, decision_id, fingerprint) must be appended and
    persisted (audit ``on_append`` hook and ``persist_callback``
    when wired); if that fails the adapter is never called and the
    request is denied (N-R1: no effect without a durable record).
    Ambiguity from the adapter => unknown_outcome, never a retry.
11. Evidence + audit + learning: receipt evidence is *unverified*
    (A-02), every refusal is audited (K-12), and learning records
    the *decision* (with the model proposal) only, never a
    self-fulfilling outcome (K-13).  If the adapter succeeded but
    persisting the ``executed`` entry (or the final persist) fails,
    the result is unknown_outcome -- never a silent ``executed``
    whose record may not be durable.
"""
from __future__ import annotations
import threading, time, uuid
from collections import deque
from dataclasses import dataclass
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import (RISK_LEVELS, Authority, Effect, Evidence,
                         Principal, request_signing_message)
from .crypto import verify_ed25519
from .delegation import DelegationAuthority
from .errors import CapacityError, UnknownOutcomeError, ValidationError
from .inbox import CapabilityInbox
from .learning import KernelLearning
from .policy import OPERATION_MIN_RISK, PolicyEngine
from .shell import Adapter, AdapterRegistry, Shell, egress_guard
from .unknown import Reconciler

# --- Canonical model-feature definitions (audit R7 H-04) -------------
# Single source shared by serving (this module) and training
# (training/kernel_scenarios.py, shift.py, threshold.py,
# operational.py import these helpers).  Before H-04 the two sides
# computed eight features differently (global vs per-actor/per-adapter
# histories, ``1-risk`` vs a reversibility table, three constants at
# serve time, different budget/depth formulas and caps), so published
# training metrics did not describe the served feature vector.
# Residuals that formula-sharing cannot remove are documented in
# uao-doc:project/METRICS.md (H-04/H-05 section): the model is only invoked after
# steps 1/4/5 pass, so signature_state/context_match/
# capability_maturity are degenerate (=1.0) on every served request
# even though they are now computed from the real signature/context/
# inbox stage; training records include pre-gate denials where they
# vary.  Operations outside OPERATION_REVERSIBILITY (onboarded novel
# operations) serve reversibility 0.0 -- there is no per-operation
# reversibility registry to read a real value from.
OPERATION_REVERSIBILITY = {"echo": 1.0, "read": 1.0, "notify": 0.5,
                           "complete": 0.5, "embed": 1.0, "write": 0.5,
                           "approve": 0.5, "delegate": 0.5, "issue": 0.0,
                           "pay": 0.0, "actuate": 0.0}
# Inbox stage -> maturity on the training scale (0, .2, ..., 1.0).
CAPABILITY_STAGE_MATURITY = {"proposed": 0.0, "discovered": 0.0,
                             "quarantined": 0.2, "inspected": 0.4,
                             "tested": 0.6, "approved": 0.8,
                             "activated": 1.0}

def reversibility_value(operation: str, table: dict | None = None) -> float:
    return (table or OPERATION_REVERSIBILITY).get(operation, 0.0)

def capability_maturity_value(stage: str | None) -> float:
    return CAPABILITY_STAGE_MATURITY.get(stage or "", 0.0)

def capability_maturity_for_items(items, effect) -> float:
    """Maturity of the capability that would cover ``effect``: the
    named capability if presented, else the most mature covering
    item, else the most mature item for the operation, else 0.0.
    Covering mirrors gateway step 5 (resource scope, internal:<op>
    marker for resource-less effects)."""
    items = list(items or [])
    if getattr(effect, "capability_id", None) is not None:
        for item in items:
            if item.capability.capability_id == effect.capability_id:
                return capability_maturity_value(item.stage)
        return 0.0
    covering, same_op = [], []
    for item in items:
        if item.capability.operation != effect.operation:
            continue
        same_op.append(item)
        if effect.resource is None:
            ok = (f"internal:{effect.operation}"
                  in item.capability.resources)
        else:
            ok = ("*" in item.capability.resources
                  or effect.resource in item.capability.resources)
        if ok:
            covering.append(item)
    pool = covering or same_op
    return max((capability_maturity_value(i.stage) for i in pool),
               default=0.0)

def context_match_value(operation_in_context: bool,
                        adapter_in_context: bool) -> float:
    return 1.0 if operation_in_context else (
        0.5 if adapter_in_context else 0.15)

def budget_ratio_value(cost: float, budget: float) -> float:
    """cost / granted budget, capped at 2.0 (training cap; the old
    serve-side cap of 1.0 was H-04 skew)."""
    return round(min(cost / max(budget, 1.0), 2.0), 4)

def depth_ratio_value(depth: int) -> float:
    """Delegation depth (chain length - 1) / 3, uncapped, as trained."""
    return round(depth / 3.0, 4)

def actor_history_value(ok: int, total: int) -> float:
    return round(ok / total, 4) if total else 0.5

def unknown_rate_value(bad: int, total: int) -> float:
    return round(bad / total, 4) if total else 0.0

def signature_state_value(valid: bool) -> float:
    return 1.0 if valid else 0.0

def compute_model_features(*, principal_id: str,
                           principal_human_id, authority, effect,
                           adapter_name: str, effective_risk,
                           effective_cost: float,
                           approval_required: bool,
                           approval_present_verified: bool,
                           approval_distinct_human: bool,
                           approval_usable: bool,
                           delegation_chain_len: int,
                           signature_valid: bool,
                           inbox_items, context_operations,
                           context_adapters, actor_ok: int,
                           actor_total: int, adapter_bad: int,
                           adapter_total: int,
                           adapter_known: bool,
                           now: float | None = None) -> dict:
    """THE model feature vector -- one implementation (stage 4 D3).

    The serving gateway (``ToolGateway._model_features``) and the
    D3 training-data generator (``training/stage3_candidates.py``)
    both call this exact function with pre-decision facts; neither
    re-derives a feature formula.  Before stage 4 D3 hand-computed
    its own vector and diverged from serving in at least:
    authority_risk_headroom (continuous vs binary), delegation_valid
    (constant 1.0 vs chain-present), approval_present/fingerprint/
    usable (claimed vs verified), capability_maturity/context_match/
    actor_history/unknown_rate/depth_ratio (random draws vs state).
    Facts that differ by conditioning (the model is only invoked
    after gateway steps 1/4/5 pass, so signature/context/maturity
    are degenerate at serve time) remain a documented distribution
    difference, not a formula difference (uao-doc:project/METRICS.md)."""
    auth = authority
    return {
        "risk": RISK_LEVELS.get(effective_risk or effect.risk, 1) / 3.0,
        # No authority: no granted budget to ratio against -> 0.0.
        "budget_ratio": budget_ratio_value(
            effective_cost, auth.budget) if auth else 0.0,
        "depth_ratio": depth_ratio_value(delegation_chain_len - 1)
            if delegation_chain_len else 0.0,
        "capability_maturity": capability_maturity_for_items(
            inbox_items, effect),
        "actor_history": actor_history_value(actor_ok, actor_total),
        "reversibility": reversibility_value(effect.operation),
        "unknown_rate": unknown_rate_value(adapter_bad, adapter_total),
        "context_match": context_match_value(
            effect.operation in context_operations,
            adapter_name in context_adapters),
        "signature_state": signature_state_value(signature_valid),
        "authority_present": 1.0 if auth else 0.0,
        "authority_belongs_to_principal": 1.0 if auth and
            auth.principal_id == principal_id else 0.0,
        "authority_covers_operation": 1.0 if auth and
            effect.operation in auth.operations else 0.0,
        "authority_covers_resource": 1.0 if auth and
            (effect.resource is None
             or effect.resource in auth.resources) else 0.0,
        "authority_risk_headroom": 1.0 if auth and effective_risk and
            RISK_LEVELS[auth.risk_ceiling] >=
            RISK_LEVELS[effective_risk] else 0.0,
        "authority_not_expired": 1.0 if auth and
            not auth.is_expired(now) else 0.0,
        "authority_budget_covers": 1.0 if auth and
            effective_cost <= auth.budget else 0.0,
        "delegation_valid": 1.0 if delegation_chain_len else 0.0,
        "operation_known": 1.0 if effect.operation in
            OPERATION_MIN_RISK else 0.0,
        "approval_required": 1.0 if approval_required else 0.0,
        "approval_present": 1.0 if approval_present_verified else 0.0,
        "approval_distinct_human": 1.0 if approval_distinct_human
            else 0.0,
        "approval_fingerprint_match": 1.0 if approval_usable else 0.0,
        "approval_usable": 1.0 if approval_usable else 0.0,
        "adapter_known": 1.0 if adapter_known else 0.0,
    }

@dataclass
class GatewayResult:
    status: str  # executed|denied|unknown_outcome
    effect_id: str
    reason: str = ""
    output: dict | None = None
    evidence: Evidence | None = None
    latency_ms: float = 0.0
    decision_id: str | None = None     # pair with a later outcome (K-13)
    effective_risk: str | None = None  # kernel-floored risk (K-02)
    model_proposal: dict | None = None  # tighten-only gate (C-03)

class ToolGateway:
    def __init__(self, policy: PolicyEngine, approvals: ApprovalStore,
                 audit: AuditChain, reconciler: Reconciler,
                 learning: KernelLearning, shell: Shell,
                 adapters: dict[str, Adapter], max_active: int = 10000,
                 principals: dict[str, Principal] | None = None,
                 authorities: dict[str, Authority] | None = None,
                 inbox: CapabilityInbox | None = None,
                 anchor: ExternalAnchor | None = None,
                 state_store=None, attested_by=None,
                 revoked_authorities=None):
        self.policy, self.approvals, self.audit = policy, approvals, audit
        self.reconciler, self.learning, self.shell = reconciler, learning, shell
        # Stage 4: egress allowlists are captured at registration.
        # A plain dict handed in here is registered now (snapshot);
        # the gateway never queries an adapter at execute time.
        self.adapters = adapters if isinstance(
            adapters, AdapterRegistry) else AdapterRegistry(adapters)
        if isinstance(max_active, bool) or not isinstance(max_active, int) \
                or max_active < 0:
            raise ValidationError("max_active must be a non-negative integer")
        self.max_active = max_active
        self._active = 0
        self.delegation = DelegationAuthority()
        # M-06: bounded evidence diagnostic log (audit chain is the
        # durable record; this deque is a recent-receipts cache).
        self.evidence_log = deque(maxlen=1000)
        # Live references to the kernel registries (K-01).  None means
        # "not wired" and every submission is denied, fail closed.
        self.principals = principals
        self.authorities = authorities
        # R7 re-verify N-01: live revocation tombstones.  A
        # delegated child never enters the registry, so registry
        # absence cannot stop it; every chain link's id must be
        # checked against this set at submit time.
        self.revoked_authorities = revoked_authorities
        self.inbox = inbox
        self.anchor = anchor
        # N-03: durable replay/usage state when wired (SQLite); the
        # in-memory sets below are only the no-state_path fallback and
        # status() reports durable_state honestly.
        self.state_store = state_store
        # P-02: genesis admin id (wired by Kernel at genesis) -- the
        # admin is trust root, never an executor.  attested_by maps
        # principal_id -> attesting principal_id.
        self.admin_principal_id: str | None = None
        self.attested_by = attested_by
        # R-01 deployment binding, wired by Kernel as a getter (the id
        # may be derived from the genesis admin enrolled after boot).
        self.deployment_id_getter = None
        self.last_anchor_error: str | None = None
        self._lock = threading.Lock()
        # M-04/C-01: approval-validate -> reserve -> approval-consume
        # is one critical section; execution happens outside it.
        self._reserve_lock = threading.Lock()
        # C-03: verified published weights (models.ModelBundle) or
        # None/rules mode; wired by Kernel.  A reject proposal only
        # tightens (extra distinct-human approval); accept never
        # overrides policy.
        self.model_bundle = None
        # C-02: kernel persist hook, called when a submission ends so
        # audit/approvals/learning/unknown state are durable before
        # the caller observes the result.
        self.persist_callback = None
        # N-R1: Kernel sets this on a read-only boot (e.g. `status`
        # against a live server's state file); submit then denies
        # at step 0 before any reservation or adapter call.
        self.read_only = False
        # H-04: incremental prior-outcome counters for model
        # features (actor/adapter), fed from the audit chain by
        # _prior_outcome_counts; scanned = entries already folded in.
        self._outcome_counts = {"scanned": 0, "actor": {},
                                "adapter": {}, "pending_unknown": {}}
        self._outcome_counts_lock = threading.Lock()
        self._consumed_fingerprints: set[str] = set()
        self._consumed_idempotency: dict[str, str] = {}  # key -> fingerprint
        # authority_id -> {"calls": int, "spent": float}  (K-04)
        self.authority_usage: dict[str, dict] = {}

    # -- audit / decision helpers: every refusal goes through here (K-12)
    def _audit(self, event: str, actor: str, detail: dict) -> None:
        self.audit.append(event, actor, detail)
        if self.anchor is not None:
            try:
                self.anchor.anchor(self.audit)
                self.last_anchor_error = None
            except Exception as e:  # anchor medium failure must not crash
                self.last_anchor_error = str(e)  # the decision path; status
                # reports the stale anchor via verify_against.

    def _prior_outcome_counts(self, principal_id: str,
                              adapter_name: str) -> tuple[int, int, int, int]:
        """(actor_ok, actor_total, adapter_bad, adapter_total) over
        prior terminal gateway outcomes in the audit chain, strictly
        before the current request (its terminal entry is not yet
        written at step 6).  Definitions match training (H-04):
        actor_history = executed / presented for THIS principal;
        unknown_rate = non-executed / presented for THIS adapter
        (the training name is a misnomer: the numerator is every
        non-executed outcome, not only unknown_outcome).  An
        unknown_outcome later reconciled as executed flips to
        executed, as the training label does.  Entries written
        before adapter attribution was added to deny/executed
        details carry no adapter and are excluded from the adapter
        denominator (documented residual, uao-doc:project/METRICS.md).  Counters are
        folded incrementally from the chain (each entry processed
        once), so feature computation stays O(new entries), not
        O(chain) per request."""
        with self._outcome_counts_lock:
            st = self._outcome_counts
            entries = self.audit.entries
            if st["scanned"] > len(entries):  # chain replaced/reset
                st = self._outcome_counts = {
                    "scanned": 0, "actor": {}, "adapter": {},
                    "pending_unknown": {}}
            for e in entries[st["scanned"]:]:
                detail = e.detail if isinstance(e.detail, dict) else {}
                if e.event in ("unknown_reconciled", "reconciled"):
                    prior = st["pending_unknown"].pop(
                        detail.get("effect"), None)
                    if prior is not None and \
                            detail.get("resolution") == "executed":
                        actor, adapter = prior
                        st["actor"][actor][0] += 1
                        if adapter is not None:
                            st["adapter"][adapter][0] -= 1
                    continue
                if e.event not in ("executed", "deny", "adapter_error",
                                   "unknown_outcome"):
                    continue
                if detail.get("authenticated") is False:
                    # H-02: pre-authentication denies are not the
                    # claimed actor's outcomes and must not pollute
                    # actor_history / unknown_rate either.
                    continue
                executed = e.event == "executed"
                a = st["actor"].setdefault(e.actor, [0, 0])
                a[1] += 1
                a[0] += 1 if executed else 0
                adapter = detail.get("adapter")
                if adapter is not None:
                    b = st["adapter"].setdefault(adapter, [0, 0])
                    b[1] += 1
                    b[0] += 0 if executed else 1
                if e.event == "unknown_outcome":
                    st["pending_unknown"][detail.get("effect")] = \
                        (e.actor, adapter)
            st["scanned"] = len(entries)
            actor_ok, actor_total = st["actor"].get(
                principal_id, (0, 0))
            adapter_bad, adapter_total = st["adapter"].get(
                adapter_name, (0, 0))
            return actor_ok, actor_total, adapter_bad, adapter_total

    def _model_features(self, principal, authority, effect,
                        adapter_name, eff_risk, decision, approval_id,
                        delegation_chain, usage_authorities,
                        signature_hex=None, delegation_signatures=None,
                        presented_adapter_name=None) -> dict:
        """Feature vector for the published logistic models (C-03),
        built only from facts the gateway has already verified at
        step 6 (registered principal/authority, valid signature,
        activated capability, policy decision).  The eight H-04
        features use the canonical helpers above -- the same code
        training imports -- computed from real state (this actor's
        and this adapter's prior audit outcomes, the reversibility
        table, the covering capability's inbox stage, the active
        context pack, and a fresh verification of the presented
        signature), never constants.  They still come out 1.0 for
        signature/context/maturity on any request that reaches
        step 6, because steps 1/4/5 already passed; that
        conditioning difference vs training records is documented
        in uao-doc:project/METRICS.md, not hidden.  Unknown facts are 0.0."""
        approval = self.approvals.get(approval_id) if approval_id \
            else None
        approval_usable = bool(
            approval is not None and not approval.used
            and approval.effect_fingerprint ==
            effect.request_fingerprint())
        actor_ok, actor_total, adapter_bad, adapter_total = \
            self._prior_outcome_counts(principal.principal_id,
                                       adapter_name)
        context = self.shell.context
        sig_valid = False
        if principal.public_key_ed25519 and signature_hex:
            # The signature binds the PRESENTED adapter name ("auto"
            # included), not the step-4 resolved one.
            msg = request_signing_message(
                effect, presented_adapter_name or adapter_name,
                approval_id, delegation_chain, delegation_signatures,
                deployment_id=(self.deployment_id_getter()
                               if self.deployment_id_getter else None))
            sig_valid = verify_ed25519(
                principal.public_key_ed25519, msg, signature_hex)
        # Stage 4 D3: serving and training share this exact code.
        return compute_model_features(
            principal_id=principal.principal_id,
            principal_human_id=principal.human_identity_id,
            authority=authority, effect=effect,
            adapter_name=adapter_name, effective_risk=eff_risk,
            # L-12: unknown effective cost (None) is unbounded,
            # never the requester-declared effect.cost (`or`
            # also hid a declared 0.0 behind a None floor).
            effective_cost=(lambda ec: ec if ec is not None
                            else float("inf"))(
                                self.policy.effective_cost(effect)),
            approval_required=decision.requires_approval,
            # Stage 2: verified presence only -- a forged
            # approval_id string is not an approval.
            approval_present_verified=self.approvals.verified_present(
                approval_id, effect, requester=principal,
                effective_risk=eff_risk),
            approval_distinct_human=bool(
                approval is not None
                and approval.approver_kind == "human"
                and approval.approver_human_id
                and approval.approver_human_id !=
                principal.human_identity_id),
            approval_usable=approval_usable,
            delegation_chain_len=len(delegation_chain or []),
            signature_valid=sig_valid,
            inbox_items=(self.inbox._items.values()
                         if self.inbox else []),
            context_operations=context.operations,
            context_adapters=context.adapters,
            actor_ok=actor_ok, actor_total=actor_total,
            adapter_bad=adapter_bad, adapter_total=adapter_total,
            adapter_known=adapter_name in self.adapters)

    def submit(self, principal: Principal, authority: Authority | None,
               effect: Effect, adapter_name: str = "mock",
               signature_hex: str | None = None,
               approval_id: str | None = None,
               delegation_chain: list[Authority] | None = None,
               delegation_signatures: list[str] | None = None) -> GatewayResult:
        start = time.time()
        presented_adapter_name = adapter_name  # signature binds this (H-04)
        decision_id = uuid.uuid4().hex
        recorded = False
        model_proposal: dict | None = None
        # Re-audit N-04: whether approval was required, once policy
        # has decided; stored on the decision row so relax replay
        # can flip rejects that were refused for missing approval.
        approval_required_known = False
        # H-02: until step 1 verifies the requester's signature,
        # the claimed principal_id is unauthenticated caller text.
        # A pre-authentication deny is audited under actor
        # "unauthenticated" (claimed id only as a claim in the
        # detail) and records NO learning decision, so 1000 forged
        # requests can neither attribute audit/learning rows to a
        # victim nor evict legitimate decisions from the capped
        # learning registry.
        authenticated = False
        # Stage 2: captured after authentication, before any
        # consumption, by actually validating the approval; a
        # forged approval_id records approval_present=False.
        approval_present_verified = False
        def record(decision: str) -> None:
            nonlocal recorded
            if not recorded:
                recorded = True
                d = self.learning.record_decision(
                    decision, effect.operation, decision_id=decision_id,
                    principal_id=principal.principal_id,
                    approval_present=approval_present_verified,
                    approval_required=approval_required_known)
                if model_proposal is not None:
                    # C-03: proposal audited with the decision record.
                    d["model_proposal"] = model_proposal
        def done(status, reason="", output=None, evidence=None, eff_risk=None):
            return GatewayResult(status, effect.effect_id, reason, output,
                                 evidence, (time.time() - start) * 1000.0,
                                 decision_id, eff_risk, model_proposal)
        def deny(step: int, reason: str, eff_risk=None) -> GatewayResult:
            effect.status = "denied"
            detail = {"effect": effect.effect_id, "step": step,
                      "why": reason, "decision_id": decision_id,
                      # H-04: adapter attribution so per-adapter
                      # unknown_rate can be computed from the audit
                      # chain (presented name before step-4 "auto"
                      # resolution, resolved name after it).
                      "adapter": adapter_name}
            if model_proposal is not None:
                detail["model_proposal"] = model_proposal
            if authenticated:
                self._audit("deny", principal.principal_id, detail)
                record("reject")
            else:
                detail["claimed_principal_id"] = \
                    str(principal.principal_id)[:128]
                detail["authenticated"] = False
                self._audit("deny", "unauthenticated", detail)
            return done("denied", reason, eff_risk=eff_risk)

        if self.read_only:
            return deny(0, "read-only kernel refuses execution (N-R1)")
        # Set once the executed entry + final persist have both
        # succeeded, so the finally-block does not persist again
        # (a failure there could no longer change the result).
        final_persist_done = False
        with self._lock:
            at_capacity = self._active >= self.max_active
            if not at_capacity:
                self._active += 1
        if at_capacity:
            # Pre-authentication (H-02): no attribution, no decision.
            self._audit("deny", "unauthenticated",
                        {"effect": effect.effect_id, "step": 0,
                         "why": "capacity reached",
                         "claimed_principal_id":
                             str(principal.principal_id)[:128],
                         "authenticated": False,
                         "adapter": adapter_name})
            raise CapacityError("capacity reached; fail-closed refusal (no degradation)")
        try:
            # Fingerprint first: a mutated NaN cost/parameter set (K-03)
            # cannot even be fingerprinted, and is denied + audited.
            try:
                fingerprint = effect.request_fingerprint()
            except (ValidationError, ValueError) as e:
                return deny(1, f"malformed effect: {e}")

            # Step 1 — authenticate against the kernel registry (K-01).
            if self.principals is None or self.authorities is None:
                return deny(1, "gateway has no kernel registry wired (fail closed)")
            registered = self.principals.get(principal.principal_id)
            if registered is None:
                return deny(1, "principal not registered in kernel")
            if registered != principal:
                return deny(1, "presented principal differs from registered principal")
            principal = registered
            # P-02: the genesis admin attests/enrolls/grants; it does
            # not execute.  An admin-requester could otherwise enroll
            # its own "independent human" and approve its own R3.
            if self.admin_principal_id is not None and \
                    principal.principal_id == self.admin_principal_id:
                return deny(1, "genesis admin is the trust root, not "
                               "an executor; admin-requested effects "
                               "refused (P-02)")
            if effect.principal_id != principal.principal_id:
                return deny(1, "effect principal mismatch")
            # N-04: no key, no execution.  Field equality with the
            # registered record is not authentication.
            if not principal.public_key_ed25519:
                return deny(1, "principal has no registered key; "
                               "keyless execution refused (N-04)")
            msg = request_signing_message(
                effect, adapter_name, approval_id, delegation_chain,
                delegation_signatures,
                deployment_id=(self.deployment_id_getter()
                               if self.deployment_id_getter else None))
            if not signature_hex or not verify_ed25519(
                    principal.public_key_ed25519, msg, signature_hex):
                return deny(1, "signature verification failed")
            authenticated = True  # H-02: attribution starts here
            approval_present_verified = \
                self.approvals.verified_present(
                    approval_id, effect, requester=principal)

            # Step 2 — authority provenance: registry, or rooted delegation.
            usage_authorities: list[Authority] = []
            if delegation_chain:
                if authority is None or authority != delegation_chain[-1]:
                    return deny(2, "presented authority is not the delegation chain head")
                root = self.authorities.get(delegation_chain[0].authority_id)
                if root is None or root != delegation_chain[0]:
                    return deny(2, "delegation chain root is not a registered authority")
                # N-01: attenuation + root are not enough; every link
                # must be signed by the parent authority's owner, and
                # the final beneficiary must be the requester.
                if delegation_chain[-1].principal_id != principal.principal_id:
                    return deny(2, "delegation beneficiary is not the requester")
                ok, why = self.delegation.verify_signed_chain(
                    delegation_chain, delegation_signatures, self.principals,
                    expected_root=root,
                    deployment_id=(self.deployment_id_getter()
                                   if self.deployment_id_getter else None))
                if not ok:
                    return deny(2, why)
                usage_authorities = list(delegation_chain)
            if not delegation_chain and authority is not None:
                registered_auth = self.authorities.get(authority.authority_id)
                if registered_auth is None:
                    return deny(2, "authority not registered in kernel")
                if registered_auth != authority:
                    return deny(2, "presented authority differs from registered authority")
                authority = registered_auth
                usage_authorities = [authority]
            # R7 re-verify N-01: revocation applies to EVERY link
            # (root, intermediates, delegated head), not only to
            # registered authorities.  Pre-revoking a leaked
            # delegated id must stop execution under it.
            if self.revoked_authorities:
                for link in usage_authorities:
                    if link.authority_id in self.revoked_authorities:
                        return deny(2, "authority revoked (delegation "
                                       "chain link revoked; R7 N-01)")

            # Step 3 — replay / unknown-outcome precheck (K-07/K-11/N-03).
            if self.state_store is not None:
                replayed = self.state_store.fingerprint_consumed(fingerprint) or (
                    self.state_store.idempotency_fingerprint(
                        effect.idempotency_key) is not None)
            else:
                with self._lock:
                    replayed = fingerprint in self._consumed_fingerprints or (
                        effect.idempotency_key in self._consumed_idempotency
                        and self._consumed_idempotency[effect.idempotency_key] != fingerprint)
            if replayed:
                return deny(3, "replay rejected: request fingerprint already consumed")
            if self.reconciler.is_unknown(effect.effect_id):
                return deny(3, "retry forbidden: unknown_outcome unreconciled "
                               "(no verified evidence)")
            if self.reconciler.dispatch_seen(effect):
                return deny(3, "replay rejected: idempotency key already dispatched")

            # Step 4 — context pack (K-18) and adapter existence.
            context = self.shell.context
            if effect.operation not in context.operations:
                return deny(4, f"operation {effect.operation!r} not in context "
                               f"pack {context.name!r} (fail closed)")
            if adapter_name == "auto":
                # R6 M-10: shell learning actually selects: best
                # observed adapter in this environment, else the
                # context's first adapter.  The signed request
                # binds "auto"; resolution is audited in intent.
                adapter_name = self.shell.learning.best_adapter(
                    context.environment,
                    [a for a in context.adapters
                     if a in self.adapters]) or (
                    context.adapters[0] if context.adapters else "auto")
            if adapter_name not in context.adapters:
                return deny(4, f"adapter {adapter_name!r} not in context "
                               f"pack {context.name!r} (fail closed)")
            adapter = self.adapters.get(adapter_name)
            if adapter is None:
                return deny(4, f"unknown adapter {adapter_name!r} (fail closed)")

            # Step 5 — capability inbox, mandatory (K-19/N-05): an
            # activated capability (internal seed or inbox-matured)
            # must cover operation+resource.  No capability, no effect.
            if self.inbox is None:
                return deny(5, "no capability inbox wired (fail closed)")
            def _covers(item) -> bool:
                if item.stage != "activated":
                    return False
                if item.capability.operation != effect.operation:
                    return False
                if effect.resource is None:
                    # R6 H-02 (extends Q-01 to every risk level): a
                    # resource-less effect is an internal operation
                    # and is covered only by an activated capability
                    # whose approved scope explicitly includes the
                    # internal:<op> marker -- a capability matured
                    # for resource r1 does not silently cover a
                    # resource-less effect of any operation.
                    return (f"internal:{effect.operation}"
                            in item.capability.resources)
                return ("*" in item.capability.resources
                        or effect.resource in item.capability.resources)
            if effect.capability_id is not None:
                item = self.inbox._items.get(effect.capability_id)
                if item is None:
                    return deny(5, "capability not in inbox (fail closed)")
                if item.stage != "activated":
                    return deny(5, f"capability {effect.capability_id!r} is "
                                   f"{item.stage}, not activated")
                if not _covers(item):
                    return deny(5, "capability does not cover operation/resource")
            elif not any(_covers(i) for i in
                         self.inbox.items_for_operation(effect.operation)):
                return deny(5, "no activated capability for operation "
                               "(inbox gate mandatory, fail closed)")

            # Step 6 — policy at effective risk, tightenings and
            # bounded relaxations applied (K-17/M-08).
            self.policy.set_tightenings(self.learning.active_tightenings())
            self.policy.set_relaxations(self.learning.active_relaxations())
            decision = self.policy.evaluate(principal, authority, effect)
            eff_risk = decision.effective_risk
            # R6 H-01: charge the kernel-floored effective cost,
            # never the requester-declared cost alone.
            eff_cost = decision.effective_cost
            if eff_cost is None:
                eff_cost = self.policy.effective_cost(effect)
            if eff_cost is None:
                # L-12: never fall back to the declared cost; an
                # unpriceable effect is unbounded and the policy
                # decision above already denies it.
                eff_cost = float("inf")
            # C-03: the model can only tighten.  Its proposal is
            # computed from the verified request context and audited
            # with the decision; accept never overrides policy, and
            # reject (below) only adds an approval requirement.
            # Rules-mode bundles propose None regardless of features
            # (models.ModelBundle.propose); computing the vector
            # anyway taxed every request (H-04 audit scan made it
            # visible in benchmark).  Unknown-shaped bundles (no
            # mode/models attributes) still get features.
            _bundle = self.model_bundle
            if _bundle is not None and not (
                    getattr(_bundle, "mode", "weights") != "weights"
                    or getattr(_bundle, "models", None) == {}):
                model_proposal = self.model_bundle.propose(
                    self._model_features(
                        principal, authority, effect, adapter_name,
                        eff_risk, decision, approval_id,
                        delegation_chain, usage_authorities,
                        signature_hex=signature_hex,
                        delegation_signatures=delegation_signatures,
                        presented_adapter_name=presented_adapter_name),
                    context=context.environment)
            if not decision.allowed:
                return deny(6, decision.reason, decision.effective_risk)
            model_gate = bool(model_proposal is not None
                              and model_proposal.get("proposal")
                              == "reject")
            requires_approval = decision.requires_approval or model_gate
            approval_required_known = requires_approval
            requires_distinct_human = \
                decision.requires_distinct_human or model_gate

            # Step 7 — cumulative max_calls / budget (K-04), prechecked
            # before any approval is consumed.
            for auth in usage_authorities:
                if self.state_store is not None:
                    usage = self.state_store.usage(auth.authority_id)
                else:
                    with self._lock:
                        usage = dict(self.authority_usage.get(
                            auth.authority_id, {"calls": 0, "spent": 0.0}))
                if usage["calls"] + 1 > auth.max_calls:
                    return deny(7, "authority max_calls exhausted", eff_risk)
                if usage["spent"] + eff_cost > auth.budget:
                    return deny(7, "cumulative cost exceeds authority budget",
                                eff_risk)

            # Steps 8+9 — M-04 atomic order under the reserve lock:
            # validate approval (not consumed) -> reserve fingerprint/
            # idempotency/usage -> register dispatch -> consume
            # approval.  A failed reservation leaves the approval
            # usable; concurrent submissions cannot overspend (C-01).
            with self._reserve_lock:
                approval = None
                if requires_approval:
                    if not approval_id:
                        if model_gate and \
                                not decision.requires_approval:
                            return deny(
                                8, "model gate: model proposal is "
                                   "reject (score below threshold); "
                                   "an additional distinct-human "
                                   "approval is required and none "
                                   "was presented", eff_risk)
                        return deny(8, "approval required but not "
                                       "presented", eff_risk)
                    try:
                        approval = self.approvals.validate(
                            approval_id, effect, requester=principal,
                            effective_risk=eff_risk)
                    except Exception as e:
                        return deny(8, str(e), eff_risk)
                    if requires_distinct_human and (
                            approval.approver_kind != "human"
                            or not approval.approver_human_id
                            or approval.approver_human_id ==
                            principal.human_identity_id):
                        return deny(
                            8, ("model gate requires an independent "
                                "distinct-human approver"
                                if model_gate and not
                                decision.requires_distinct_human else
                                "R3 requires an independent "
                                "human approver"), eff_risk)
                    # P-02: approver attested by requester is not
                    # independent of the requester.
                    if requires_distinct_human and \
                            self.attested_by is not None and \
                            self.attested_by.get(
                                approval.approver_principal_id) == \
                            principal.principal_id:
                        return deny(8, "approver was attested by "
                                       "the requester; not "
                                       "independent (P-02)", eff_risk)
                # Re-check unknown/replay inside the lock (a racing
                # submission may have dispatched meanwhile).
                if self.reconciler.is_unknown(effect.effect_id):
                    return deny(9, "retry forbidden: unknown_outcome "
                                   "unreconciled (no verified "
                                   "evidence)", eff_risk)
                if self.state_store is not None:
                    ok, why = self.state_store.reserve(
                        fingerprint, effect.idempotency_key,
                        effect.effect_id,
                        [(a, eff_cost) for a in usage_authorities],
                        time.time())
                    if not ok:
                        return deny(9, why, eff_risk)
                else:
                    with self._lock:
                        if fingerprint in self._consumed_fingerprints:
                            return deny(9, "replay rejected: request "
                                           "fingerprint already "
                                           "consumed", eff_risk)
                        prior = self._consumed_idempotency.get(
                            effect.idempotency_key)
                        if prior is not None:
                            return deny(9, "replay rejected: "
                                           "idempotency key already "
                                           "consumed", eff_risk)
                        for auth in usage_authorities:
                            usage = self.authority_usage.get(
                                auth.authority_id,
                                {"calls": 0, "spent": 0.0})
                            if usage["calls"] + 1 > auth.max_calls:
                                return deny(9, "authority max_calls "
                                               "exhausted", eff_risk)
                            if usage["spent"] + eff_cost > auth.budget:
                                return deny(9, "cumulative cost "
                                               "exceeds authority "
                                               "budget", eff_risk)
                        self._consumed_fingerprints.add(fingerprint)
                        self._consumed_idempotency[
                            effect.idempotency_key] = fingerprint
                        for auth in usage_authorities:
                            usage = self.authority_usage.setdefault(
                                auth.authority_id,
                                {"calls": 0, "spent": 0.0})
                            usage["calls"] += 1
                            usage["spent"] += eff_cost
                try:
                    self.reconciler.register_dispatch(
                        effect, adapter_name=adapter_name,
                        decision_id=decision_id)
                except (UnknownOutcomeError, CapacityError) as e:
                    # Reservation already consumed fingerprint/usage
                    # (fail closed, no retry of this request); the
                    # approval is still NOT consumed (M-04).
                    return deny(9, str(e), eff_risk)
                if approval is not None:
                    # Cannot fail: validated above under this lock.
                    self.approvals.consume(
                        approval_id, effect, requester=principal,
                        effective_risk=eff_risk)

            # Step 10 — dispatch intent must be durable BEFORE the
            # adapter runs (N-R1): append + audit on_append hook +
            # persist_callback.  Any failure (including on_append
            # raising inside append) means no adapter call.
            def audit_required(event, detail):
                self._audit(event, principal.principal_id, detail)
                if self.anchor is not None and self.last_anchor_error:
                    raise RuntimeError(
                        f"audit anchor failed: {self.last_anchor_error}")
                if self.persist_callback is not None:
                    self.persist_callback()
            intent = {"effect": effect.effect_id,
                      "adapter": adapter_name,
                      "decision_id": decision_id,
                      "fingerprint": fingerprint,
                      # R3-2/R3-3: the chain itself proves what was
                      # reserved, so boot can recompute usage /
                      # consumed fingerprints from it and refuse
                      # zeroed/deleted consumption tables.
                      "idempotency_key": effect.idempotency_key,
                      "authority_charges": [
                          {"authority_id": a.authority_id,
                           "cost": eff_cost}
                          for a in usage_authorities]}
            if model_proposal is not None:
                intent["model_proposal"] = model_proposal
            try:
                audit_required("dispatch_intent", intent)
            except Exception as e:
                self.last_anchor_error = \
                    f"dispatch_intent persist failed: {e}"
                reason = ("dispatch_intent could not be persisted "
                          f"before dispatch ({e}); adapter not "
                          "executed (fail closed, N-R1)")
                try:
                    return deny(10, reason, eff_risk)
                except Exception:
                    # The deny audit hit the same persistence
                    # failure; still refuse, never execute.
                    effect.status = "denied"
                    record("reject")
                    return done("denied", reason, eff_risk=eff_risk)

            # Execute exactly once; ambiguity parks in unknown_outcome.
            try:
                # S-01 egress deny-by-default: only the origins
                # captured when the operator REGISTERED this
                # adapter are reachable during execution (stage 4:
                # never queried from the adapter now -- a widened
                # answer after registration gains nothing); a cut
                # at the guard is unknown_outcome.  A non-registry
                # adapters mapping assigned after construction has
                # no snapshots and gets no egress (fail closed).
                captured = self.adapters.captured_egress(
                    adapter_name) if isinstance(
                        self.adapters, AdapterRegistry) \
                    else frozenset()
                # R7-11/R7-12: adapter code never executes in
                # the kernel process.  It runs in a separate
                # OS-isolated process (network namespace +
                # seccomp); its only egress is the kernel proxy
                # to a captured origin.  egress_guard remains
                # the in-child second layer.
                from .adapter_process import execute_adapter_isolated
                output = execute_adapter_isolated(
                    adapter, effect, captured,
                    protected_paths=getattr(
                        self, "protected_paths", ()))
            except UnknownOutcomeError as e:
                self.reconciler.mark_unknown(
                    effect, str(e), adapter_name=adapter_name,
                    decision_id=decision_id)
                detail = {"effect": effect.effect_id, "why": str(e),
                          "decision_id": decision_id,
                          "adapter": adapter_name}
                if model_proposal is not None:
                    detail["model_proposal"] = model_proposal
                try:
                    self._audit("unknown_outcome",
                                principal.principal_id, detail)
                except Exception as audit_e:
                    self.last_anchor_error = \
                        f"unknown_outcome audit failed: {audit_e}"
                self.shell.learning.observe(adapter_name, context.environment, False)
                record("accept")
                return done("unknown_outcome", str(e), eff_risk=eff_risk)
            except Exception as e:  # adapter error after reservation: the
                # fingerprint/usage stay consumed (fail closed, no retry
                # of the same request); a fresh effect may be submitted.
                effect.status = "denied"
                try:
                    self._audit("adapter_error", principal.principal_id,
                                {"effect": effect.effect_id,
                                 "why": str(e),
                                 "adapter": adapter_name})
                except Exception as audit_e:
                    self.last_anchor_error = \
                        f"adapter_error audit failed: {audit_e}"
                self.shell.learning.observe(adapter_name, context.environment, False)
                record("reject")
                return done("denied", f"adapter error: {e}", eff_risk=eff_risk)
            effect.status = "executed"
            # Step 11 — evidence (unverified, A-02) + audit + decision.
            evidence = Evidence(uuid.uuid4().hex, "receipt", effect.effect_id,
                                {"output": output, "adapter": adapter_name,
                                 "context": context.name,
                                 "effective_risk": eff_risk},
                                verified=False)
            self.evidence_log.append(evidence)
            detail = {"effect": effect.effect_id,
                      "evidence": evidence.digest(),
                      "effective_risk": eff_risk,
                      "adapter": adapter_name,
                      "decision_id": decision_id}
            if model_proposal is not None:
                detail["model_proposal"] = model_proposal
                detail["model_kernel_agree"] = (
                    model_proposal["proposal"] == "accept")
            try:
                # The executed record and the final persist are part
                # of the outcome: if either fails, the caller must
                # not observe a silent "executed" (N-R1).
                audit_required("executed", detail)
            except Exception as e:
                reason = ("adapter executed but persisting the "
                          f"executed record failed ({e}); outcome "
                          "is unknown until reconciled (N-R1)")
                self.last_anchor_error = \
                    f"executed persist failed: {e}"
                self.reconciler.mark_unknown(
                    effect, reason, adapter_name=adapter_name,
                    decision_id=decision_id)
                unknown_detail = {"effect": effect.effect_id,
                                  "why": reason,
                                  "decision_id": decision_id,
                                  "adapter": adapter_name,
                                  "fingerprint": fingerprint}
                if model_proposal is not None:
                    unknown_detail["model_proposal"] = model_proposal
                try:
                    audit_required("unknown_outcome", unknown_detail)
                except Exception as audit_e:
                    # Best effort only: the result is already
                    # unknown_outcome; surface the failure.
                    self.last_anchor_error = (
                        f"unknown_outcome persist failed: {audit_e}")
                self.shell.learning.observe(
                    adapter_name, context.environment, False)
                record("accept")
                return done("unknown_outcome", reason, output,
                            evidence, eff_risk)
            final_persist_done = True
            record("accept")
            self.shell.learning.observe(adapter_name, context.environment, True)
            return done("executed", "ok", output, evidence, eff_risk)
        finally:
            with self._lock:
                self._active -= 1
            if self.persist_callback is not None \
                    and not final_persist_done:
                # C-02: durable before the caller sees the result.
                # For an executed effect the final persist already
                # ran above and its failure became unknown_outcome;
                # here a failure is surfaced via
                # last_anchor_error/status instead of raised.
                try:
                    self.persist_callback()
                except Exception as e:
                    self.last_anchor_error = f"persist failed: {e}"
