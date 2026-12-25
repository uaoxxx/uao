"""Kernel assembly: wires the immutable core. The kernel holds public keys
only; it cannot sign as any human.

Trust root / enrollment (N-02): registration is NOT open.  The first
principal is an explicit *genesis admin* (``genesis_admin=`` at boot or
``register_principal(..., genesis=True)``) and must hold an Ed25519 key;
that admin is the documented trust root of this deployment.  Every
later enrollment, authority registration and grant requires the
admin's Ed25519 signature over the exact object being registered --
which is also the attestation of any ``human_identity_id`` it carries.
A self-claimed human with a self-held key therefore cannot approve
R3: approvals require attested identities (see approvals.py).  Who
holds the admin key / attests humans in a real deployment (owner key,
IdP, HSM) is an owner decision; the kernel only verifies signatures.

Durable gateway state (N-03): pass ``state_path=`` (or set
``UAOXXX_STATE_PATH``) to persist consumed fingerprints/idempotency
keys and cumulative authority usage in SQLite across restarts.
Without it that state is process-local and ``status()`` says so
(``durable_state: False``) instead of implying otherwise.

Capability inbox (N-05): built-in operations are seeded as internal
activated capabilities at boot; runtime-onboarded operations must
mature through the inbox before the gateway will execute them.
"""
from __future__ import annotations
import os, time, uuid
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import (Authority, Capability, Principal, canonical_json,
                         require_finite)
from .crypto import verify_ed25519
from .errors import ValidationError
from .gateway import ToolGateway
from .inbox import CapabilityInbox
from .kernel_lock import KERNEL_ABI, kernel_fingerprint
from .learning import KernelLearning
from .evolution import EvolutionEngine, MetricTracker
from .policy import OPERATION_MIN_RISK, PolicyEngine
from .shell import Shell, default_adapters
from .store import GatewayStateStore
from .unknown import Reconciler

DEFAULT_OPERATIONS = ("echo", "read", "list", "write", "update", "approve",
                      "pay", "transfer", "delete", "purge", "revoke",
                      "execute", "deploy", "notify", "actuate", "issue",
                      "complete", "embed", "delegate")

def _principal_dict(p: Principal) -> dict:
    return {"principal_id": p.principal_id, "kind": p.kind,
            "human_identity_id": p.human_identity_id,
            "public_key_ed25519": p.public_key_ed25519}

def enrollment_signing_message(principal: Principal,
                               authority: Authority | None = None) -> bytes:
    """Bytes the admin signs to enroll a principal (+optional authority).

    Signing this attests the principal's fields, including any
    human_identity_id, and the exact authority if one is carried."""
    return canonical_json({
        "enroll_principal": _principal_dict(principal),
        "authority_fingerprint": authority.authority_fingerprint()
        if authority is not None else None})

def authority_signing_message(authority: Authority) -> bytes:
    """Bytes the admin signs to register an authority (N-02)."""
    return canonical_json({
        "register_authority": authority.authority_fingerprint(),
        "principal_id": authority.principal_id})

def grant_signing_message(principal_id: str, operations, resources=(),
                          budget=1000.0, ttl=3600.0, max_depth=3,
                          max_calls=1000, risk_ceiling="R3") -> bytes:
    """Bytes the admin signs to grant an authority with these bounds.

    The authority_id/expiry are minted by the kernel after the
    signature checks out; every bound the admin approved is inside."""
    return canonical_json({
        "grant_authority": {
            "principal_id": principal_id,
            "operations": sorted(operations),
            "resources": sorted(resources),
            "budget": float(budget), "ttl": float(ttl),
            "max_depth": max_depth, "max_calls": max_calls,
            "risk_ceiling": risk_ceiling}})

class Kernel:
    abi = KERNEL_ABI
    def __init__(self, operations=DEFAULT_OPERATIONS,
                 anchor_path: str | None = None,
                 state_path: str | None = None,
                 genesis_admin: Principal | None = None):
        # Operations without a risk floor may be listed here, but policy
        # denies them as unknown until a floor is registered in
        # policy.operation_min_risk (fail closed, K-02).
        self.principals: dict[str, Principal] = {}
        self.authorities: dict[str, Authority] = {}
        self.admin_principal_id: str | None = None
        # principal_id -> attested human_identity_id (admin-enrolled).
        self.attested_human_ids: dict[str, str] = {}
        self.policy = PolicyEngine(known_operations=set(operations))
        self.approvals = ApprovalStore()
        self.audit = AuditChain()
        self.anchor = ExternalAnchor(path=anchor_path)
        self.reconciler = Reconciler()
        self.learning = KernelLearning()
        self.metrics = MetricTracker()
        self.evolution = EvolutionEngine(self.learning, self.metrics)
        self.inbox = CapabilityInbox()
        self.inbox.known_floors = self.policy.operation_min_risk
        # N-05: seed kernel-shipped capabilities for built-in operations.
        for op in operations:
            floor = OPERATION_MIN_RISK.get(op)
            if floor is not None:
                self.inbox.seed_internal(Capability(
                    f"internal:{op}", op, floor, ("*",),
                    "kernel-shipped internal capability"))
        self.shell = Shell()
        # H-03: http/webhook wired only when operator configures URLs
        # (env), otherwise absent and the gateway denies them fail-closed.
        self.adapters = default_adapters(
            http_base_url=os.environ.get("UAOXXX_HTTP_BASE_URL") or None,
            webhook_url=os.environ.get("UAOXXX_WEBHOOK_URL") or None,
            openai_base_url=os.environ.get("UAOXXX_OPENAI_BASE_URL") or None,
            openai_model=os.environ.get("UAOXXX_OPENAI_MODEL", "mock-model"),
            openai_api_key=os.environ.get("UAOXXX_OPENAI_API_KEY") or None)
        # Durable replay/usage state (N-03) when configured.
        state_path = state_path or os.environ.get("UAOXXX_STATE_PATH") or None
        self.state_store = GatewayStateStore(state_path) if state_path else None
        # Wire the live registries into every component that must
        # authenticate against them rather than trust the caller.
        self.approvals.principals = self.principals
        self.approvals.attested_human_ids = self.attested_human_ids
        self.learning.principals = self.principals
        self.learning.attested_human_ids = self.attested_human_ids
        self.inbox.attested_human_ids = self.attested_human_ids
        self.gateway = ToolGateway(self.policy, self.approvals, self.audit,
                                   self.reconciler, self.learning, self.shell,
                                   self.adapters,
                                   principals=self.principals,
                                   authorities=self.authorities,
                                   inbox=self.inbox,
                                   anchor=self.anchor,
                                   state_store=self.state_store)
        self.fingerprint = kernel_fingerprint()
        self.audit.append("kernel_boot", "kernel", {"abi": self.abi,
                                                    "fingerprint": self.fingerprint,
                                                    "durable_state": bool(self.state_store)})
        self.anchor.anchor(self.audit)
        if genesis_admin is not None:
            self.register_principal(genesis_admin, genesis=True)

    def close(self) -> None:
        """Close the durable gateway state store, if configured (N-03)."""
        if self.state_store is not None:
            self.state_store.close()
            self.state_store = None

    # -- enrollment (N-02) --------------------------------------------
    def _admin(self) -> Principal | None:
        if self.admin_principal_id is None:
            return None
        return self.principals.get(self.admin_principal_id)

    def _verify_admin_signature(self, message: bytes,
                                signature_hex: str | None, what: str) -> None:
        admin = self._admin()
        if admin is None or not admin.public_key_ed25519:
            raise ValidationError(
                f"no genesis admin enrolled; cannot {what} (fail closed)")
        if not signature_hex or not verify_ed25519(
                admin.public_key_ed25519, message, signature_hex):
            raise ValidationError(
                f"{what} requires a valid admin enrollment signature (N-02)")

    def register_principal(self, principal: Principal,
                           authority: Authority | None = None, *,
                           genesis: bool = False,
                           enrollment_signature_hex: str | None = None
                           ) -> Principal:
        existing = self.principals.get(principal.principal_id)
        if existing is not None and existing != principal:
            raise ValidationError(
                "principal_id already registered with different fields "
                "(refusing silent replacement)")
        if existing is not None and authority is None:
            return existing  # idempotent re-registration, no change
        if authority is not None and \
                authority.principal_id != principal.principal_id:
            raise ValidationError("authority does not belong to principal")
        if self.admin_principal_id is None:
            # Genesis: explicit, key-holding, documented trust root.
            if not genesis:
                raise ValidationError(
                    "first registration must be explicit genesis admin "
                    "(genesis=True); open registration is refused (N-02)")
            if not principal.public_key_ed25519:
                raise ValidationError(
                    "genesis admin must hold an Ed25519 key (N-02)")
            self.principals[principal.principal_id] = principal
            self.admin_principal_id = principal.principal_id
            if principal.human_identity_id:
                # Genesis self-attestation: the trust root itself.
                self.attested_human_ids[principal.principal_id] = \
                    principal.human_identity_id
            self.audit.append("genesis_enrollment", principal.principal_id,
                              {"principal": _principal_dict(principal)})
            if authority is not None:
                self._register_authority_unchecked(authority)
            return principal
        if genesis:
            raise ValidationError(
                "genesis admin already enrolled; genesis is one-time (N-02)")
        self._verify_admin_signature(
            enrollment_signing_message(principal, authority),
            enrollment_signature_hex, "enroll a principal")
        self.principals[principal.principal_id] = principal
        if principal.human_identity_id:
            # Admin-signed enrollment attests the human identity.
            self.attested_human_ids[principal.principal_id] = \
                principal.human_identity_id
        self.audit.append("enrollment", self.admin_principal_id,
                          {"principal": _principal_dict(principal)})
        if authority is not None:
            self._register_authority_unchecked(authority)
        return principal

    def _register_authority_unchecked(self, authority: Authority) -> Authority:
        if authority.principal_id not in self.principals:
            raise ValidationError(
                "cannot register authority for unregistered principal")
        existing = self.authorities.get(authority.authority_id)
        if existing is not None and existing != authority:
            raise ValidationError(
                "authority_id already registered with different fields "
                "(refusing silent replacement)")
        self.authorities[authority.authority_id] = authority
        return authority

    def register_authority(self, authority: Authority, *,
                           admin_signature_hex: str | None = None) -> Authority:
        """Register an authority; requires the admin's signature (N-02)."""
        existing = self.authorities.get(authority.authority_id)
        if existing is not None and existing == authority:
            return existing
        self._verify_admin_signature(authority_signing_message(authority),
                                     admin_signature_hex,
                                     "register an authority")
        return self._register_authority_unchecked(authority)

    def grant(self, principal_id: str, operations, resources=(), budget=1000.0,
              ttl=3600.0, max_depth=3, max_calls=1000, risk_ceiling="R3",
              *, admin_signature_hex: str | None = None) -> Authority:
        """Issue and register an authority; admin-signed bounds (N-02)."""
        if principal_id not in self.principals:
            raise ValidationError(
                "cannot grant authority to unregistered principal")
        ttl = require_finite(ttl, "ttl")
        budget = require_finite(budget, "budget", minimum=0.0)
        self._verify_admin_signature(
            grant_signing_message(principal_id, operations, resources,
                                  budget, ttl, max_depth, max_calls,
                                  risk_ceiling),
            admin_signature_hex, "grant an authority")
        authority = Authority(uuid.uuid4().hex, principal_id,
                              frozenset(operations), frozenset(resources),
                              time.time() + ttl, budget,
                              max_depth, max_calls, risk_ceiling)
        return self._register_authority_unchecked(authority)

    def authorities_for(self, principal_id: str) -> list[Authority]:
        """Registered authorities for a principal (read-only lookup)."""
        return [a for a in self.authorities.values()
                if a.principal_id == principal_id]
    def anchor_now(self) -> dict:
        return self.anchor.anchor(self.audit)
    def status(self) -> dict:
        ok, why = self.audit.verify()
        anchor_ok, anchor_why = self.anchor.verify_against(self.audit)
        return {"abi": self.abi, "kernel_fingerprint": self.fingerprint,
                "principals": len(self.principals),
                "authorities": len(self.authorities),
                "admin_principal_id": self.admin_principal_id,
                "durable_state": bool(self.state_store),
                "audit_entries": len(self.audit.entries),
                "audit_ok": ok, "audit_detail": why,
                "anchor_ok": anchor_ok, "anchor_detail": anchor_why,
                "context": self.shell.context.name,
                "environment": self.shell.context.environment,
                "learning_records": len(self.learning.records),
                "decision_accuracy": self.learning.decision_accuracy()}
