"""ApprovalStore: fingerprint-bound, single-use, signed, no self-approval.

Separation of duties is keyed on human_identity_id, not principal_id, so one
human operating two agent identities cannot approve their own request.
N-02: a human_identity_id is only as good as its attestation.  When the
kernel wires ``attested_human_ids`` (admin-signed enrollment), both the
requester/operator and the approver identities must be attested there;
a self-claimed "human" registered without admin enrollment cannot
approve anything, R3 least of all.  Who attests humans in a real
deployment (owner/admin key, IdP) is an owner decision -- see
docs/AUDIT_REMEDIATION.md section 9.

Hardening (K-05/K-06/K-20):
* Approving requires *both* human identities to be present: the
  requester's (the human themselves, or the responsible operator of a
  machine/agent requester) and the approver's, and they must differ.
  A missing identity is a refusal, never a skipped check.
* At effective risk R3 the approver must be a human principal
  (``kind == "human"``) distinct from the requester/operator.
* At effective risk R2+ the approver must hold a registered Ed25519 key
  and sign the approval message over the effect fingerprint; the
  signature is verified at approve time and again at consume time.
  An approver without a key cannot approve R2+ at all.
* Effective risk comes from the kernel operation floor (K-02), so
  declaring ``pay`` as R0 does not downgrade its approval requirements.
"""
from __future__ import annotations
import threading, time, uuid
from dataclasses import dataclass
from .categories import (Effect, Principal, RISK_LEVELS, canonical_json,
                         require_finite)
from .crypto import verify_ed25519
from .errors import ApprovalError, ValidationError
from .policy import effective_risk_for

def approval_signing_message(effect: Effect, requester_principal_id: str,
                             approver_principal_id: str,
                             deployment_id: str | None = None) -> bytes:
    # R-01: bound to one deployment; cross-deployment replay refused.
    return canonical_json({
        "deployment_id": deployment_id,
        "approval_for_fingerprint": effect.request_fingerprint(),
        "requester_principal_id": requester_principal_id,
        "approver_principal_id": approver_principal_id})

@dataclass
class Approval:
    approval_id: str
    effect_fingerprint: str
    requester_principal_id: str
    requester_human_id: str | None
    approver_principal_id: str
    approver_human_id: str | None
    created_at: float
    expires_at: float
    used: bool = False
    approver_kind: str = ""
    approver_public_key_ed25519: str | None = None
    signature_hex: str | None = None
    effective_risk: str = "R1"
    operation: str = ""

class ApprovalStore:
    def __init__(self, ttl_seconds: float = 900.0):
        try:
            self.ttl = require_finite(ttl_seconds, "ttl_seconds")
        except ValidationError as e:
            raise ApprovalError(str(e)) from e
        if self.ttl <= 0:
            raise ApprovalError("ttl_seconds must be > 0")
        self._by_id: dict[str, Approval] = {}
        # Optional live reference to kernel.principals, wired by Kernel.
        # When present, requester/approver must be the registered objects.
        self.principals: dict[str, Principal] | None = None
        # principal_id -> attested human_identity_id, wired by Kernel.
        self.attested_human_ids: dict[str, str] | None = None
        # R-01 deployment binding, wired by Kernel (getter because the
        # id may be derived from the genesis admin enrolled later).
        self.deployment_id: str | None = None
        self.deployment_id_getter = None
        # Live reference to kernel policy floors, wired by Kernel
        # (S-02 dry-run exposed this): runtime-onboarded operations
        # carry their floor in policy.operation_min_risk, not the
        # global table, and approvals must evaluate at that floor
        # instead of refusing the operation as unknown.
        self.operation_min_risk: dict[str, str] | None = None
        self._lock = threading.RLock()
        # Kernel hook: persist after a new approval is created so an
        # unused approval survives restart (C-02/C-05).
        self.on_change = None

    def _deployment_id(self) -> str | None:
        if self.deployment_id_getter is not None:
            return self.deployment_id_getter()
        return self.deployment_id

    def _check_attested(self, p: Principal, role: str) -> None:
        if self.attested_human_ids is None:
            return
        if self.attested_human_ids.get(p.principal_id) != p.human_identity_id \
                or not p.human_identity_id:
            raise ApprovalError(
                f"{role} human identity is not attested (N-02: "
                "self-claimed human_identity_id does not count)")

    def _check_registered(self, p: Principal, role: str) -> None:
        if self.principals is None:
            return
        registered = self.principals.get(p.principal_id)
        if registered is None or registered != p:
            raise ApprovalError(f"{role} is not the registered principal")

    def approve(self, effect: Effect, requester: Principal, approver: Principal,
                now: float | None = None, signature_hex: str | None = None,
                effective_risk: str | None = None) -> Approval:
        try:
            now = time.time() if now is None else require_finite(now, "now")
            fingerprint = effect.request_fingerprint()
        except ValidationError as e:
            raise ApprovalError(str(e)) from e
        self._check_registered(requester, "requester")
        self._check_registered(approver, "approver")
        self._check_attested(requester, "requester")
        self._check_attested(approver, "approver")
        if effect.principal_id != requester.principal_id:
            raise ApprovalError("effect principal does not match requester")
        # Effective risk: kernel floor, optionally raised (never lowered)
        # by a caller that knows about tightenings.
        eff = effective_risk_for(effect.operation, effect.risk,
                                 self.operation_min_risk)
        if eff is None:
            raise ApprovalError("unknown operation (fail closed)")
        if effective_risk is not None:
            if effective_risk not in RISK_LEVELS:
                raise ApprovalError("bad effective_risk")
            if RISK_LEVELS[effective_risk] > RISK_LEVELS[eff]:
                eff = effective_risk
        if approver.principal_id == requester.principal_id:
            raise ApprovalError("self-approval forbidden (same principal)")
        # K-06: both identities must exist and differ.  For a non-human
        # requester, human_identity_id is its responsible operator.
        if not requester.human_identity_id:
            raise ApprovalError(
                "approval requires requester human/operator identity (SoD)")
        if not approver.human_identity_id:
            raise ApprovalError(
                "approval requires approver human/operator identity (SoD)")
        if requester.human_identity_id == approver.human_identity_id:
            raise ApprovalError("self-approval forbidden (same human_identity_id)")
        # K-05: R3 needs an actually-human, independent approver.
        if RISK_LEVELS[eff] >= RISK_LEVELS["R3"] and approver.kind != "human":
            raise ApprovalError("R3 approval requires a distinct human approver")
        # K-20: R2+ needs a key-holding approver's real signature.
        if RISK_LEVELS[eff] >= RISK_LEVELS["R2"]:
            if not approver.public_key_ed25519:
                raise ApprovalError(
                    "approver without a registered key cannot approve R2+")
            msg = approval_signing_message(
                effect, requester.principal_id, approver.principal_id,
                deployment_id=self._deployment_id())
            if not signature_hex or not verify_ed25519(
                    approver.public_key_ed25519, msg, signature_hex):
                raise ApprovalError("approval signature missing or invalid")
        elif signature_hex is not None:
            # A presented signature must still be genuine.
            if not approver.public_key_ed25519 or not verify_ed25519(
                    approver.public_key_ed25519,
                    approval_signing_message(
                        effect, requester.principal_id,
                        approver.principal_id,
                        deployment_id=self._deployment_id()),
                    signature_hex):
                raise ApprovalError("approval signature invalid")
        a = Approval(uuid.uuid4().hex, fingerprint,
                     requester.principal_id, requester.human_identity_id,
                     approver.principal_id, approver.human_identity_id,
                     now, now + self.ttl, False,
                     approver.kind, approver.public_key_ed25519,
                     signature_hex, eff, effect.operation)
        with self._lock:
            self._by_id[a.approval_id] = a
        if self.on_change is not None:
            self.on_change()
        return a

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            return self._by_id.get(approval_id)

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(vars(a)) for a in self._by_id.values()]

    def restore(self, rows: list[dict]) -> None:
        with self._lock:
            self._by_id = {}
            for row in rows or []:
                a = Approval(**row)
                self._by_id[a.approval_id] = a

    def validate(self, approval_id: str, effect: Effect,
                 now: float | None = None,
                 requester: Principal | None = None,
                 effective_risk: str | None = None) -> Approval:
        """All consume checks WITHOUT marking used (M-04).

        The gateway validates first, reserves fingerprint/usage, and
        only then consumes -- a failed reservation must not burn a
        single-use approval."""
        try:
            now = time.time() if now is None else require_finite(now, "now")
            fingerprint = effect.request_fingerprint()
        except ValidationError as e:
            raise ApprovalError(str(e)) from e
        with self._lock:
            a = self._by_id.get(approval_id)
        if a is None:
            raise ApprovalError("unknown approval (fail closed)")
        if a.used:
            raise ApprovalError("approval already used (single-use)")
        if now >= a.expires_at:
            raise ApprovalError("approval expired")
        if a.effect_fingerprint != fingerprint:
            raise ApprovalError("approval fingerprint mismatch")
        if a.requester_principal_id != effect.principal_id:
            raise ApprovalError("approval requester mismatch")
        if requester is not None:
            self._check_registered(requester, "requester")
            if (requester.principal_id != a.requester_principal_id
                    or requester.human_identity_id != a.requester_human_id):
                raise ApprovalError("approval requester/operator mismatch")
        # The risk the approval was granted at must cover the risk now
        # being exercised (a tightening since approval cannot be bypassed
        # with a stale lower-risk approval).
        eff = effective_risk_for(effect.operation, effect.risk,
                                 self.operation_min_risk)
        if eff is None:
            raise ApprovalError("unknown operation (fail closed)")
        if effective_risk is not None and effective_risk in RISK_LEVELS \
                and RISK_LEVELS[effective_risk] > RISK_LEVELS[eff]:
            eff = effective_risk
        if RISK_LEVELS[a.effective_risk] < RISK_LEVELS[eff]:
            raise ApprovalError("approval granted below effective risk")
        if not a.requester_human_id or not a.approver_human_id \
                or a.requester_human_id == a.approver_human_id:
            raise ApprovalError("approval SoD identities missing or identical")
        if self.attested_human_ids is not None and (
                self.attested_human_ids.get(a.approver_principal_id)
                != a.approver_human_id
                or self.attested_human_ids.get(a.requester_principal_id)
                != a.requester_human_id):
            raise ApprovalError(
                "approval human identity is not attested (N-02)")
        if RISK_LEVELS[eff] >= RISK_LEVELS["R3"] and a.approver_kind != "human":
            raise ApprovalError("R3 approval requires a distinct human approver")
        if RISK_LEVELS[eff] >= RISK_LEVELS["R2"]:
            if not a.approver_public_key_ed25519 or not a.signature_hex:
                raise ApprovalError("unsigned approval cannot authorise R2+")
            msg = approval_signing_message(
                effect, a.requester_principal_id, a.approver_principal_id,
                deployment_id=self._deployment_id())
            if not verify_ed25519(a.approver_public_key_ed25519, msg,
                                  a.signature_hex):
                raise ApprovalError("approval signature does not verify")
            if self.principals is not None:
                registered = self.principals.get(a.approver_principal_id)
                if registered is None \
                        or registered.public_key_ed25519 != a.approver_public_key_ed25519 \
                        or registered.human_identity_id != a.approver_human_id \
                        or registered.kind != a.approver_kind:
                    raise ApprovalError("approver is not the registered principal")
        return a

    def consume(self, approval_id: str, effect: Effect,
                now: float | None = None,
                requester: Principal | None = None,
                effective_risk: str | None = None) -> Approval:
        """Single use; fingerprint, expiry, SoD and signature
        re-checked, then marked used atomically under the store
        lock (M-04/C-01)."""
        with self._lock:
            a = self.validate(approval_id, effect, now=now,
                              requester=requester,
                              effective_risk=effective_risk)
            a.used = True
            return a
