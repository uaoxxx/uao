"""ApprovalStore: fingerprint-bound, single-use, signed, no self-approval.

Separation of duties is keyed on human_identity_id, not principal_id, so one
human operating two agent identities cannot approve their own request.
N-02: a human_identity_id is only as good as its attestation.  When the
kernel wires ``attested_human_ids`` (admin-signed enrollment), both the
requester/operator and the approver identities must be attested there;
a self-claimed "human" registered without admin enrollment cannot
approve anything, R3 least of all.  Who attests humans in a real
deployment (owner/admin key, IdP) is an owner decision -- see
uao-doc:project/docs/AUDIT_REMEDIATION.md section 9.

Hardening (K-05/K-06/K-20):
* Approving requires *both* human identities to be present: the
  requester's (the human themselves, or the responsible operator of a
  machine/agent requester) and the approver's, and they must differ.
  A missing identity is a refusal, never a skipped check.
* At effective risk R2 and above the approver must be a human
  principal (``kind == "human"``) distinct from the
  requester/operator (stage 2: agent approval is refused at R2+,
  not merely documented).  Below R2 a non-human approver's
  approval is explicitly attributed to its attested operator
  identity (``attribution == "operator:<human_id>"`` on the record
  and in the audit chain), never presented as a human approval.
* At EVERY effective risk (C-01, directive stage 1) the approver must
  hold a registered Ed25519 key and sign the approval message over
  the effect fingerprint; the signature is verified at approve time
  and again at consume time.  No approval record attributed to a
  human is ever created without that human's valid signature, in
  any path (in-process, HTTP, IPC): a transport token alone, or
  naming an approver_id, approves nothing.  An approver without a
  key cannot approve at all.
* Effective risk comes from the kernel operation floor (K-02), so
  declaring ``pay`` as R0 does not downgrade its approval requirements.
"""
from __future__ import annotations
import threading, time, uuid
from dataclasses import dataclass
from .categories import (Effect, Principal, RISK_LEVELS, canonical_json, canonical_json_legacy,
                         require_finite)
from .crypto import verify_ed25519
from .errors import ApprovalError, ValidationError
from .policy import effective_risk_for

def approval_signing_message(effect: Effect, requester_principal_id: str,
                             approver_principal_id: str,
                             deployment_id: str | None = None,
                             legacy: bool = False) -> bytes:
    # R-01: bound to one deployment; cross-deployment replay refused.
    # legacy=True rebuilds the pre-ed.7 bytes from the typed effect
    # for VERIFYING persisted approvals only (ed.7 review).
    if legacy:
        return canonical_json_legacy({
            "deployment_id": deployment_id,
            "approval_for_fingerprint":
                effect.request_fingerprint_legacy(),
            "requester_principal_id": requester_principal_id,
            "approver_principal_id": approver_principal_id})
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
    # Stage 2 attribution: for a non-human approver these name the
    # attested operator the approval is attributed to; for a human
    # approver attribution is "human:<id>" and operator is None.
    approver_operator_human_id: str | None = None
    attribution: str = ""

class ApprovalStore:
    def __init__(self, ttl_seconds: float = 900.0,
                 max_approvals: int = 10000):
        try:
            self.ttl = require_finite(ttl_seconds, "ttl_seconds")
        except ValidationError as e:
            raise ApprovalError(str(e)) from e
        if self.ttl <= 0:
            raise ApprovalError("ttl_seconds must be > 0")
        # I-17 (audit ed.6 sec.11): bounded store.  Expired
        # records are pruned on each approve(); live records are
        # never evicted (a pruned/unknown approval is refused by
        # validate(), so pruning cannot resurrect one), and a
        # store full of live approvals refuses new ones instead
        # of growing without bound.
        if isinstance(max_approvals, bool) or \
                not isinstance(max_approvals, int) or max_approvals <= 0:
            raise ApprovalError("max_approvals must be a positive int")
        self.max_approvals = max_approvals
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
        # K-05/stage 2: R2+ needs an actually-human, independent
        # approver; an agent approver is refused there outright.
        if RISK_LEVELS[eff] >= RISK_LEVELS["R2"] and approver.kind != "human":
            raise ApprovalError(
                "R2+ approval requires a distinct human approver; "
                "agent approval refused at R2+ (stage 2)")
        # C-01: EVERY approval needs a key-holding approver's real
        # signature, at R0/R1 exactly as at R2/R3.  The old R2+-only
        # rule let a bearer-token holder mint an unsigned R1 approval
        # naming any attested human and execute past the cost /
        # model-gate / tighten approval gates, with the audit chain
        # attributing the approval to the human who never signed.
        if not approver.public_key_ed25519:
            raise ApprovalError(
                "approver without a registered key cannot approve "
                "(C-01: unsigned approval refused at every risk)")
        msg = approval_signing_message(
            effect, requester.principal_id, approver.principal_id,
            deployment_id=self._deployment_id())
        if not signature_hex or not verify_ed25519(
                approver.public_key_ed25519, msg, signature_hex):
            raise ApprovalError(
                "approval signature missing or invalid (C-01: no "
                "approval is attributed to a human without their "
                "valid signature, at any risk)")
        a = Approval(uuid.uuid4().hex, fingerprint,
                     requester.principal_id, requester.human_identity_id,
                     approver.principal_id, approver.human_identity_id,
                     now, now + self.ttl, False,
                     approver.kind, approver.public_key_ed25519,
                     signature_hex, eff, effect.operation,
                     None if approver.kind == "human"
                     else approver.human_identity_id,
                     f"human:{approver.human_identity_id}"
                     if approver.kind == "human"
                     else f"operator:{approver.human_identity_id}")
        with self._lock:
            # I-17: prune expired first (used or not -- validate()
            # refuses expired and unknown alike), then enforce
            # the cap without evicting any live approval.
            expired = [aid for aid, rec in self._by_id.items()
                       if now >= rec.expires_at]
            for aid in expired:
                del self._by_id[aid]
            if len(self._by_id) >= self.max_approvals:
                raise ApprovalError(
                    "approval store full of live approvals "
                    f"({self.max_approvals}); refusing new approval "
                    "rather than evicting or growing (I-17)")
            self._by_id[a.approval_id] = a
        if self.on_change is not None:
            self.on_change()
        return a

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            return self._by_id.get(approval_id)

    def snapshot(self) -> list[dict]:
        with self._lock:
            # I-17: persisted snapshot does not carry expired
            # records forward forever.
            now = time.time()
            for aid in [aid for aid, rec in self._by_id.items()
                        if now >= rec.expires_at]:
                del self._by_id[aid]
            return [dict(vars(a)) for a in self._by_id.values()]

    def restore(self, rows: list[dict]) -> None:
        with self._lock:
            self._by_id = {}
            for row in rows or []:
                row = dict(row)
                # Pre-stage-2 rows carry no attribution label; it is
                # derived from kind+human id (the signature and
                # attestation checks in validate() still govern).
                if not row.get("attribution") and \
                        row.get("approver_human_id"):
                    if row.get("approver_kind") == "human":
                        row["attribution"] = \
                            f"human:{row['approver_human_id']}"
                    else:
                        row["approver_operator_human_id"] = \
                            row["approver_human_id"]
                        row["attribution"] = \
                            f"operator:{row['approver_human_id']}"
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
        if a.effect_fingerprint != fingerprint and \
                a.effect_fingerprint != \
                effect.request_fingerprint_legacy():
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
        if RISK_LEVELS[eff] >= RISK_LEVELS["R2"] and a.approver_kind != "human":
            raise ApprovalError(
                "R2+ approval requires a distinct human approver; "
                "agent approval refused at R2+ (stage 2)")
        # Attribution must be explicit and exact: a restored agent
        # approval without operator attribution authorises nothing.
        if a.approver_kind == "human":
            if a.attribution != f"human:{a.approver_human_id}" or \
                    a.approver_operator_human_id is not None:
                raise ApprovalError(
                    "human approval attribution malformed (stage 2)")
        elif a.approver_operator_human_id != a.approver_human_id or \
                a.attribution != f"operator:{a.approver_human_id}":
            raise ApprovalError(
                "non-human approval without explicit operator "
                "attribution refused (stage 2)")
        # C-01: consume-time re-verification at EVERY risk, so a
        # restored/forged unsigned approval row authorises nothing.
        if not a.approver_public_key_ed25519 or not a.signature_hex:
            raise ApprovalError(
                "unsigned approval cannot authorise any risk (C-01)")
        msg = approval_signing_message(
            effect, a.requester_principal_id, a.approver_principal_id,
            deployment_id=self._deployment_id())
        legacy_msg = approval_signing_message(
            effect, a.requester_principal_id, a.approver_principal_id,
            deployment_id=self._deployment_id(), legacy=True)
        if not verify_ed25519(a.approver_public_key_ed25519, msg,
                              a.signature_hex) and not verify_ed25519(
                a.approver_public_key_ed25519, legacy_msg,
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

    def verified_present(self, approval_id: str | None,
                         effect: Effect,
                         requester: Principal | None = None,
                         effective_risk: str | None = None) -> bool:
        """True only if ``approval_id`` names a real, currently
        usable approval for this effect (stage 2 reviewer break).

        A forged/unknown/unsigned/expired/mismatched approval_id is
        NOT "approval present" for learning records or model
        features -- presence is verified, never inferred from the
        caller supplying a string."""
        if not approval_id:
            return False
        try:
            self.validate(approval_id, effect, requester=requester,
                          effective_risk=effective_risk)
        except Exception:
            return False
        return True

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
