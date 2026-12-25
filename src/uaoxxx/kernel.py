"""Kernel assembly: wires the immutable core. The kernel holds public keys
only; it cannot sign as any human."""
from __future__ import annotations
import time, uuid
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import Authority, Principal
from .gateway import ToolGateway
from .inbox import CapabilityInbox
from .kernel_lock import KERNEL_ABI, kernel_fingerprint
from .learning import KernelLearning
from .evolution import EvolutionEngine, MetricTracker
from .policy import PolicyEngine
from .shell import MockAdapter, McpAdapter, OpenAICompatibleAdapter, HumanAdapter, CompanyAdapter, Shell
from .unknown import Reconciler

class Kernel:
    abi = KERNEL_ABI
    def __init__(self, operations=("echo", "read", "write", "approve", "pay",
                                   "notify", "actuate", "issue", "complete",
                                   "embed", "delegate")):
        self.principals: dict[str, Principal] = {}
        self.policy = PolicyEngine(known_operations=set(operations))
        self.approvals = ApprovalStore()
        self.audit = AuditChain()
        self.anchor = ExternalAnchor()
        self.reconciler = Reconciler()
        self.learning = KernelLearning()
        self.metrics = MetricTracker()
        self.evolution = EvolutionEngine(self.learning, self.metrics)
        self.inbox = CapabilityInbox()
        self.shell = Shell()
        self.adapters = {"mock": MockAdapter(), "mcp": McpAdapter(),
                         "openai_compatible": OpenAICompatibleAdapter(),
                         "human": HumanAdapter(), "company": CompanyAdapter()}
        self.gateway = ToolGateway(self.policy, self.approvals, self.audit,
                                   self.reconciler, self.learning, self.shell,
                                   self.adapters)
        self.fingerprint = kernel_fingerprint()
        self.audit.append("kernel_boot", "kernel", {"abi": self.abi,
                                                    "fingerprint": self.fingerprint})
    def register_principal(self, p: Principal) -> Principal:
        self.principals[p.principal_id] = p
        return p
    def grant(self, principal_id: str, operations, resources=(), budget=1000.0,
              ttl=3600.0, max_depth=3, max_calls=1000, risk_ceiling="R3") -> Authority:
        return Authority(uuid.uuid4().hex, principal_id, frozenset(operations),
                         frozenset(resources), time.time() + ttl, budget,
                         max_depth, max_calls, risk_ceiling)
    def status(self) -> dict:
        ok, why = self.audit.verify()
        return {"abi": self.abi, "kernel_fingerprint": self.fingerprint,
                "principals": len(self.principals), "audit_entries": len(self.audit.entries),
                "audit_ok": ok, "audit_detail": why,
                "context": self.shell.context.name,
                "environment": self.shell.context.environment,
                "learning_records": len(self.learning.records),
                "decision_accuracy": self.learning.decision_accuracy()}
