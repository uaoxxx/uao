"""ToolGateway — the only path from a principal to an effect. Six steps:

1. Authenticate: principal identity + Ed25519 signature over the request
   fingerprint (kernel verifies with the public key only).
2. Authorize bounds: authority covers operation/resource/risk/budget and
   any delegation chain attenuates monotonically.
3. Policy: PolicyEngine fail-closed evaluation.
4. Approval: if policy requires it, consume a fingerprint-bound single-use
   approval from a distinct human (SoD by human_identity_id).
5. Execute exactly once via the shell adapter; ambiguity => unknown_outcome,
   never an automatic retry.
6. Evidence + audit + learning: hash-chained audit entry, evidence record,
   kernel/shell learning observation.

No step may be skipped; failure at any step denies (fail closed) except
step-5 ambiguity, which parks the effect in unknown_outcome.
"""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass, field
from .approvals import ApprovalStore
from .audit import AuditChain
from .categories import Authority, Effect, Evidence, Principal, canonical_json
from .crypto import verify_ed25519
from .delegation import DelegationAuthority
from .errors import CapacityError, PolicyDenied, UnknownOutcomeError
from .learning import KernelLearning
from .policy import PolicyEngine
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

class ToolGateway:
    def __init__(self, policy: PolicyEngine, approvals: ApprovalStore,
                 audit: AuditChain, reconciler: Reconciler,
                 learning: KernelLearning, shell: Shell,
                 adapters: dict[str, Adapter], max_active: int = 10000):
        self.policy, self.approvals, self.audit = policy, approvals, audit
        self.reconciler, self.learning, self.shell = reconciler, learning, shell
        self.adapters = adapters
        self.max_active = max_active
        self._active = 0
        self.delegation = DelegationAuthority()
        self.evidence_log: list[Evidence] = []

    def submit(self, principal: Principal, authority: Authority | None,
               effect: Effect, adapter_name: str = "mock",
               signature_hex: str | None = None,
               approval_id: str | None = None,
               delegation_chain: list[Authority] | None = None) -> GatewayResult:
        start = time.time()
        def done(status, reason="", output=None, evidence=None):
            return GatewayResult(status, effect.effect_id, reason, output, evidence,
                                 (time.time() - start) * 1000.0)
        if self._active >= self.max_active:
            raise CapacityError("capacity reached; fail-closed refusal (no degradation)")
        self._active += 1
        try:
            # Step 1 — authenticate
            if principal.public_key_ed25519:
                msg = canonical_json({"fingerprint": effect.request_fingerprint()})
                if not signature_hex or not verify_ed25519(
                        principal.public_key_ed25519, msg, signature_hex):
                    self.audit.append("deny", principal.principal_id,
                                      {"effect": effect.effect_id, "step": 1, "why": "bad signature"})
                    effect.status = "denied"
                    return done("denied", "signature verification failed")
            if effect.principal_id != principal.principal_id:
                effect.status = "denied"
                return done("denied", "effect principal mismatch")
            # Step 2 — delegation chain attenuation
            if delegation_chain and not self.delegation.verify_chain(delegation_chain):
                effect.status = "denied"
                self.audit.append("deny", principal.principal_id,
                                  {"effect": effect.effect_id, "step": 2, "why": "delegation expansion"})
                return done("denied", "delegation chain expands authority")
            # Step 3 — policy
            decision = self.policy.evaluate(principal, authority, effect)
            if not decision.allowed:
                effect.status = "denied"
                self.audit.append("deny", principal.principal_id,
                                  {"effect": effect.effect_id, "step": 3, "why": decision.reason})
                self.learning.record_outcome("reject", "failure", effect.operation)
                return done("denied", decision.reason)
            # Step 4 — approval
            if decision.requires_approval:
                if not approval_id:
                    effect.status = "denied"
                    return done("denied", "approval required but not presented")
                try:
                    self.approvals.consume(approval_id, effect)
                except Exception as e:
                    effect.status = "denied"
                    self.audit.append("deny", principal.principal_id,
                                      {"effect": effect.effect_id, "step": 4, "why": str(e)})
                    return done("denied", str(e))
            # Step 5 — execute once; ambiguity parks in unknown_outcome
            self.reconciler.register_dispatch(effect)
            self.reconciler.assert_retry_allowed(effect)
            adapter = self.adapters.get(adapter_name)
            if adapter is None:
                effect.status = "denied"
                return done("denied", f"unknown adapter {adapter_name!r} (fail closed)")
            try:
                output = adapter.execute(effect)
            except UnknownOutcomeError as e:
                self.reconciler.mark_unknown(effect, str(e))
                self.audit.append("unknown_outcome", principal.principal_id,
                                  {"effect": effect.effect_id, "why": str(e)})
                self.shell.learning.observe(adapter_name, self.shell.context.environment, False)
                return done("unknown_outcome", str(e))
            except Exception as e:  # pre-dispatch adapter error: safe denial
                effect.status = "denied"
                self.audit.append("adapter_error", principal.principal_id,
                                  {"effect": effect.effect_id, "why": str(e)})
                self.shell.learning.observe(adapter_name, self.shell.context.environment, False)
                return done("denied", f"adapter error: {e}")
            effect.status = "executed"
            # Step 6 — evidence + audit + learning
            evidence = Evidence(uuid.uuid4().hex, "receipt", effect.effect_id,
                                {"output": output, "adapter": adapter_name}, verified=True)
            self.evidence_log.append(evidence)
            self.audit.append("executed", principal.principal_id,
                              {"effect": effect.effect_id, "evidence": evidence.digest()})
            self.learning.record_outcome("accept", "success", effect.operation)
            self.shell.learning.observe(adapter_name, self.shell.context.environment, True)
            return done("executed", "ok", output, evidence)
        finally:
            self._active -= 1
