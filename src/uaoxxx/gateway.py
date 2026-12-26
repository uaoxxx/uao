"""ToolGateway — the only path from a principal to an effect.

1. Authenticate against the kernel registry (K-01/N-04): the presented
   principal must be *the* registered principal (exact field equality)
   AND hold a registered Ed25519 key AND sign the full request
   (fingerprint + adapter + approval_id + delegation chain and its
   link signatures, N-10).  A keyless principal cannot execute at
   all -- field equality is not authentication.  Authority likewise
   comes from the kernel registry, never from the caller: a presented
   authority must equal the registered one, or be the last link of a
   delegation chain rooted in a registered authority where *every
   link is signed by the parent authority's owner* (N-01) and the
   final beneficiary is the requester.  A gateway wired without
   registries denies everything.
2. Replay / unknown-outcome precheck (K-07/K-11): a request fingerprint
   is consumed exactly once, at dispatch.  Re-submitting a dispatched
   fingerprint (or its idempotency key) is denied and audited; retrying
   an unreconciled unknown_outcome returns a denied GatewayResult,
   never an exception.  Pre-dispatch denials do not consume the
   fingerprint, so a request denied for missing approval may be
   resubmitted with one.
3. Context pack (K-18) and capability inbox (K-19/N-05): the operation
   and adapter must belong to the active shell context, and an
   activated capability (kernel-internal seed or inbox-matured) must
   cover the operation/resource -- unconditionally.
4. Policy at the kernel-floored effective risk (K-02), with active
   tighten learning records applied (K-17).
5. Cumulative bounds (K-04): max_calls and budget are enforced across
   all dispatches under an authority (and every delegation ancestor),
   not per request.
6. Approval (K-05/K-06/K-20): fingerprint-bound, single-use, signed by
   a key-holding approver at R2+, by an independent human at R3.
7. Execute exactly once via the shell adapter; ambiguity =>
   unknown_outcome, never an automatic retry.
8. Evidence + audit + learning: the receipt evidence is *unverified*
   (A-02 — the gateway cannot verify its own receipt; verification
   needs an external signature), every refusal is audited (K-12), the
   anchor snapshot is refreshed (K-22), and learning records the
   *decision* only, never a self-fulfilling outcome (K-13).
"""
from __future__ import annotations
import threading, time, uuid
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
from .shell import Adapter, Shell
from .unknown import Reconciler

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

class ToolGateway:
    def __init__(self, policy: PolicyEngine, approvals: ApprovalStore,
                 audit: AuditChain, reconciler: Reconciler,
                 learning: KernelLearning, shell: Shell,
                 adapters: dict[str, Adapter], max_active: int = 10000,
                 principals: dict[str, Principal] | None = None,
                 authorities: dict[str, Authority] | None = None,
                 inbox: CapabilityInbox | None = None,
                 anchor: ExternalAnchor | None = None,
                 state_store=None, attested_by=None):
        self.policy, self.approvals, self.audit = policy, approvals, audit
        self.reconciler, self.learning, self.shell = reconciler, learning, shell
        self.adapters = adapters
        if isinstance(max_active, bool) or not isinstance(max_active, int) \
                or max_active < 0:
            raise ValidationError("max_active must be a non-negative integer")
        self.max_active = max_active
        self._active = 0
        self.delegation = DelegationAuthority()
        self.evidence_log: list[Evidence] = []
        # Live references to the kernel registries (K-01).  None means
        # "not wired" and every submission is denied, fail closed.
        self.principals = principals
        self.authorities = authorities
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

    def submit(self, principal: Principal, authority: Authority | None,
               effect: Effect, adapter_name: str = "mock",
               signature_hex: str | None = None,
               approval_id: str | None = None,
               delegation_chain: list[Authority] | None = None,
               delegation_signatures: list[str] | None = None) -> GatewayResult:
        start = time.time()
        decision_id = uuid.uuid4().hex
        recorded = False
        def record(decision: str) -> None:
            nonlocal recorded
            if not recorded:
                recorded = True
                self.learning.record_decision(decision, effect.operation,
                                              decision_id=decision_id)
        def done(status, reason="", output=None, evidence=None, eff_risk=None):
            return GatewayResult(status, effect.effect_id, reason, output,
                                 evidence, (time.time() - start) * 1000.0,
                                 decision_id, eff_risk)
        def deny(step: int, reason: str, eff_risk=None) -> GatewayResult:
            effect.status = "denied"
            self._audit("deny", principal.principal_id,
                        {"effect": effect.effect_id, "step": step, "why": reason})
            record("reject")
            return done("denied", reason, eff_risk=eff_risk)

        with self._lock:
            at_capacity = self._active >= self.max_active
            if not at_capacity:
                self._active += 1
        if at_capacity:
            self._audit("deny", principal.principal_id,
                        {"effect": effect.effect_id, "step": 0,
                         "why": "capacity reached"})
            record("reject")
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
            elif authority is not None:
                registered_auth = self.authorities.get(authority.authority_id)
                if registered_auth is None:
                    return deny(2, "authority not registered in kernel")
                if registered_auth != authority:
                    return deny(2, "presented authority differs from registered authority")
                authority = registered_auth
                usage_authorities = [authority]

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
                    # Q-01 note: a resource-less effect is covered
                    # only by an activated capability for this exact
                    # operation, and for R2+ operations only when
                    # the approved scope explicitly includes the
                    # internal:<op> marker -- a capability matured
                    # for resource r1 does not silently cover a
                    # resource-less pay/transfer/delete.
                    floor = OPERATION_MIN_RISK.get(effect.operation)
                    if floor is not None and \
                            RISK_LEVELS[floor] >= RISK_LEVELS["R2"]:
                        return (f"internal:{effect.operation}"
                                in item.capability.resources)
                    return True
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

            # Step 6 — policy at effective risk, tightenings applied.
            self.policy.set_tightenings(self.learning.active_tightenings())
            decision = self.policy.evaluate(principal, authority, effect)
            if not decision.allowed:
                return deny(6, decision.reason, decision.effective_risk)
            eff_risk = decision.effective_risk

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
                if usage["spent"] + effect.cost > auth.budget:
                    return deny(7, "cumulative cost exceeds authority budget",
                                eff_risk)

            # Step 8 — approval (K-05/K-06/K-20 enforced in the store).
            if decision.requires_approval:
                if not approval_id:
                    return deny(8, "approval required but not presented", eff_risk)
                try:
                    approval = self.approvals.consume(
                        approval_id, effect, requester=principal,
                        effective_risk=eff_risk)
                except Exception as e:
                    return deny(8, str(e), eff_risk)
                if decision.requires_distinct_human and (
                        approval.approver_kind != "human"
                        or not approval.approver_human_id
                        or approval.approver_human_id == principal.human_identity_id):
                    return deny(8, "R3 requires an independent human approver",
                                eff_risk)
                # P-02: an approver attested by the requester (in any
                # capacity) is not independent of the requester.
                if decision.requires_distinct_human and \
                        self.attested_by is not None and \
                        self.attested_by.get(
                            approval.approver_principal_id) == \
                        principal.principal_id:
                    return deny(8, "R3 approver was attested by the "
                                   "requester; not independent (P-02)",
                                eff_risk)

            # Step 9 — reserve exactly once: fingerprint, idempotency,
            # cumulative usage, dispatch registration (K-04/K-07/N-03).
            # With a state store this is one SQLite transaction that
            # survives restart; without one it is process-local only.
            try:
                self.reconciler.register_dispatch(effect)
                self.reconciler.assert_retry_allowed(effect)
            except UnknownOutcomeError as e:
                return deny(9, str(e), eff_risk)
            if self.state_store is not None:
                ok, why = self.state_store.reserve(
                    fingerprint, effect.idempotency_key, effect.effect_id,
                    [(a, effect.cost) for a in usage_authorities],
                    time.time())
                if not ok:
                    return deny(9, why, eff_risk)
            else:
                with self._lock:
                    if fingerprint in self._consumed_fingerprints:
                        return deny(9, "replay rejected: request fingerprint "
                                       "already consumed", eff_risk)
                    for auth in usage_authorities:
                        usage = self.authority_usage.get(
                            auth.authority_id, {"calls": 0, "spent": 0.0})
                        if usage["calls"] + 1 > auth.max_calls:
                            return deny(9, "authority max_calls exhausted", eff_risk)
                        if usage["spent"] + effect.cost > auth.budget:
                            return deny(9, "cumulative cost exceeds authority budget",
                                        eff_risk)
                    self._consumed_fingerprints.add(fingerprint)
                    self._consumed_idempotency[effect.idempotency_key] = fingerprint
                    for auth in usage_authorities:
                        usage = self.authority_usage.setdefault(
                            auth.authority_id, {"calls": 0, "spent": 0.0})
                        usage["calls"] += 1
                        usage["spent"] += effect.cost

            # Step 10 — execute once; ambiguity parks in unknown_outcome.
            try:
                output = adapter.execute(effect)
            except UnknownOutcomeError as e:
                self.reconciler.mark_unknown(effect, str(e))
                self._audit("unknown_outcome", principal.principal_id,
                            {"effect": effect.effect_id, "why": str(e)})
                self.shell.learning.observe(adapter_name, context.environment, False)
                record("accept")
                return done("unknown_outcome", str(e), eff_risk=eff_risk)
            except Exception as e:  # adapter error after reservation: the
                # fingerprint/usage stay consumed (fail closed, no retry
                # of the same request); a fresh effect may be submitted.
                effect.status = "denied"
                self._audit("adapter_error", principal.principal_id,
                            {"effect": effect.effect_id, "why": str(e)})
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
            self._audit("executed", principal.principal_id,
                        {"effect": effect.effect_id,
                         "evidence": evidence.digest(),
                         "effective_risk": eff_risk})
            record("accept")
            self.shell.learning.observe(adapter_name, context.environment, True)
            return done("executed", "ok", output, evidence, eff_risk)
        finally:
            with self._lock:
                self._active -= 1
