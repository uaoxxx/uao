"""PolicyEngine: fail-closed. Unknown operation/risk/context => deny."""
from __future__ import annotations
from dataclasses import dataclass, field
from .categories import Authority, Effect, Principal, RISK_LEVELS

@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    requires_approval: bool = False
    requires_distinct_human: bool = False

@dataclass
class PolicyEngine:
    # operation -> minimum risk handling; empty registry denies everything
    known_operations: set[str] = field(default_factory=set)
    denied_operations: set[str] = field(default_factory=set)
    approval_risk_threshold: str = "R2"   # >= threshold needs approval
    distinct_human_threshold: str = "R3"  # >= threshold needs distinct human
    max_cost_without_approval: float = 100.0

    def evaluate(self, principal: Principal, authority: Authority | None,
                 effect: Effect, now: float | None = None) -> PolicyDecision:
        if effect.operation in self.denied_operations:
            return PolicyDecision(False, "operation explicitly denied")
        if effect.operation not in self.known_operations:
            return PolicyDecision(False, "unknown operation (fail closed)")
        if authority is None:
            return PolicyDecision(False, "no authority presented (fail closed)")
        if authority.principal_id != principal.principal_id:
            return PolicyDecision(False, "authority does not belong to principal")
        ok, why = authority.covers(effect.operation, effect.resource, effect.risk,
                                   effect.cost, now=now)
        if not ok:
            return PolicyDecision(False, why)
        needs = (RISK_LEVELS[effect.risk] >= RISK_LEVELS[self.approval_risk_threshold]
                 or effect.cost > self.max_cost_without_approval)
        distinct = RISK_LEVELS[effect.risk] >= RISK_LEVELS[self.distinct_human_threshold]
        return PolicyDecision(True, "policy satisfied", needs, distinct)
