"""Kernel assembly: wires the immutable core. The kernel holds public keys
only; it cannot sign as any human.

The kernel owns the registries the gateway authenticates against
(K-01): ``principals`` and ``authorities``.  Registering a principal
may carry its authority in the same call; ``grant`` issues *and*
registers an authority for an already-registered principal.  A
principal/authority id can never be silently re-registered with
different fields — that is exactly the forgery the registry exists to
stop.  The external anchor is taken at boot and refreshed by the
gateway after every audit append (K-22); pass ``anchor_path`` to
persist it outside the process.
"""
from __future__ import annotations
import os, time, uuid
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import Authority, Principal, require_finite
from .errors import ValidationError
from .gateway import ToolGateway
from .inbox import CapabilityInbox
from .kernel_lock import KERNEL_ABI, kernel_fingerprint
from .learning import KernelLearning
from .evolution import EvolutionEngine, MetricTracker
from .policy import PolicyEngine
from .shell import Shell, default_adapters
from .unknown import Reconciler

DEFAULT_OPERATIONS = ("echo", "read", "list", "write", "update", "approve",
                      "pay", "transfer", "delete", "purge", "revoke",
                      "execute", "deploy", "notify", "actuate", "issue",
                      "complete", "embed", "delegate")

class Kernel:
    abi = KERNEL_ABI
    def __init__(self, operations=DEFAULT_OPERATIONS,
                 anchor_path: str | None = None):
        # Operations without a risk floor may be listed here, but policy
        # denies them as unknown until a floor is registered in
        # policy.operation_min_risk (fail closed, K-02).
        self.principals: dict[str, Principal] = {}
        self.authorities: dict[str, Authority] = {}
        self.policy = PolicyEngine(known_operations=set(operations))
        self.approvals = ApprovalStore()
        self.audit = AuditChain()
        self.anchor = ExternalAnchor(path=anchor_path)
        self.reconciler = Reconciler()
        self.learning = KernelLearning()
        self.metrics = MetricTracker()
        self.evolution = EvolutionEngine(self.learning, self.metrics)
        self.inbox = CapabilityInbox()
        self.shell = Shell()
        # H-03: http/webhook wired only when operator configures URLs
        # (env), otherwise absent and the gateway denies them fail-closed.
        self.adapters = default_adapters(
            http_base_url=os.environ.get("UAOXXX_HTTP_BASE_URL") or None,
            webhook_url=os.environ.get("UAOXXX_WEBHOOK_URL") or None,
            openai_base_url=os.environ.get("UAOXXX_OPENAI_BASE_URL") or None,
            openai_model=os.environ.get("UAOXXX_OPENAI_MODEL", "mock-model"),
            openai_api_key=os.environ.get("UAOXXX_OPENAI_API_KEY") or None)
        # Wire the live registries into every component that must
        # authenticate against them rather than trust the caller.
        self.approvals.principals = self.principals
        self.learning.principals = self.principals
        self.gateway = ToolGateway(self.policy, self.approvals, self.audit,
                                   self.reconciler, self.learning, self.shell,
                                   self.adapters,
                                   principals=self.principals,
                                   authorities=self.authorities,
                                   inbox=self.inbox,
                                   anchor=self.anchor)
        self.fingerprint = kernel_fingerprint()
        self.audit.append("kernel_boot", "kernel", {"abi": self.abi,
                                                    "fingerprint": self.fingerprint})
        self.anchor.anchor(self.audit)
    def register_principal(self, principal: Principal,
                           authority: Authority | None = None) -> Principal:
        existing = self.principals.get(principal.principal_id)
        if existing is not None and existing != principal:
            raise ValidationError(
                "principal_id already registered with different fields "
                "(refusing silent replacement)")
        self.principals[principal.principal_id] = principal
        if authority is not None:
            if authority.principal_id != principal.principal_id:
                raise ValidationError("authority does not belong to principal")
            self.register_authority(authority)
        return principal
    def register_authority(self, authority: Authority) -> Authority:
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
    def grant(self, principal_id: str, operations, resources=(), budget=1000.0,
              ttl=3600.0, max_depth=3, max_calls=1000, risk_ceiling="R3") -> Authority:
        """Issue and register an authority for a registered principal."""
        if principal_id not in self.principals:
            raise ValidationError(
                "cannot grant authority to unregistered principal")
        ttl = require_finite(ttl, "ttl")
        authority = Authority(uuid.uuid4().hex, principal_id,
                              frozenset(operations), frozenset(resources),
                              time.time() + ttl, budget,
                              max_depth, max_calls, risk_ceiling)
        return self.register_authority(authority)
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
                "audit_entries": len(self.audit.entries),
                "audit_ok": ok, "audit_detail": why,
                "anchor_ok": anchor_ok, "anchor_detail": anchor_why,
                "context": self.shell.context.name,
                "environment": self.shell.context.environment,
                "learning_records": len(self.learning.records),
                "decision_accuracy": self.learning.decision_accuracy()}
