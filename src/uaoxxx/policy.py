"""PolicyEngine: fail-closed. Unknown operation/risk/context => deny.

K-02: risk is not whatever the requester declares.  ``OPERATION_MIN_RISK``
is the kernel-owned floor per operation; the effective risk of an effect
is ``max(declared, floor)`` and every gate (authority ceiling, approval,
distinct human) is evaluated at the effective risk.  An operation with
no floor entry is unknown and denied, even if it was listed in
``known_operations`` — registering a new operation means giving it a
floor in ``operation_min_risk``.

K-17: active *tighten* learning records are synced into the engine by
the gateway (``set_tightenings``) and raise the floor / force approval
for the operations they name (all operations when unnamed).

M-08: active *relax_derived_guard* records (shadow-replayed and
signed by distinct attested human(s) at activation, learning.py) have
a real but strictly bounded effect via ``set_relaxations``: a relax
scoped to one operation cancels that operation's tighten-added
approval requirement (when the record's ``require_approval`` is
False) and caps its tighten-added risk floor at the record's
``min_risk``.  A relax can NEVER lower the kernel operation floor,
the R2/R3 approval thresholds, authority bounds, capability or
signature gates -- those are not derived guards.  Unscoped relax
records (operation=None) have no policy effect.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from .categories import Authority, Effect, Principal, RISK_LEVELS, require_finite
from .errors import ValidationError

OPERATION_MIN_RISK: dict[str, str] = {
    # R3 — irreversible / money-moving / destructive
    "pay": "R3", "transfer": "R3", "delete": "R3", "purge": "R3",
    "revoke": "R3",
    # R2 — execution, deployment, physical actuation, granting
    "execute": "R2", "deploy": "R2", "actuate": "R2", "issue": "R2",
    "approve": "R2", "delegate": "R2",
    # R1 — mutation / communication / generation
    "write": "R1", "update": "R1", "notify": "R1", "complete": "R1",
    "embed": "R1",
    # R0 — read-only
    "read": "R0", "list": "R0", "echo": "R0",
}

def effective_risk_for(operation: str, declared_risk: str,
                       floors: dict[str, str] | None = None) -> str | None:
    """Effective risk, or None if the operation has no floor (unknown)."""
    floor = (floors if floors is not None else OPERATION_MIN_RISK).get(operation)
    if floor is None or declared_risk not in RISK_LEVELS or floor not in RISK_LEVELS:
        return None
    return floor if RISK_LEVELS[floor] > RISK_LEVELS[declared_risk] else declared_risk

@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    requires_approval: bool = False
    requires_distinct_human: bool = False
    effective_risk: str | None = None

@dataclass
class PolicyEngine:
    # Operations this deployment recognises; empty registry denies everything.
    # Recognition alone is not enough: an operation also needs a risk floor.
    known_operations: set[str] = field(default_factory=set)
    denied_operations: set[str] = field(default_factory=set)
    approval_risk_threshold: str = "R2"   # >= threshold needs approval
    distinct_human_threshold: str = "R3"  # >= threshold needs distinct human
    max_cost_without_approval: float = 100.0
    operation_min_risk: dict[str, str] = field(
        default_factory=lambda: dict(OPERATION_MIN_RISK))
    # Active tighten records synced by the gateway: list of dicts with
    # optional "operation", "min_risk", "require_approval" (K-17).
    tightenings: list[dict] = field(default_factory=list)
    # Active relax records synced by the gateway (M-08, bounded above).
    relaxations: list[dict] = field(default_factory=list)

    def __post_init__(self):
        for name in ("approval_risk_threshold", "distinct_human_threshold"):
            if getattr(self, name) not in RISK_LEVELS:
                raise ValidationError(f"bad {name}")
        self.max_cost_without_approval = require_finite(
            self.max_cost_without_approval, "max_cost_without_approval", minimum=0.0)
        for op, floor in self.operation_min_risk.items():
            if floor not in RISK_LEVELS:
                raise ValidationError(f"bad risk floor for {op!r}")

    def set_tightenings(self, tightenings: list[dict]) -> None:
        cleaned = []
        for t in tightenings or []:
            if not isinstance(t, dict):
                continue
            min_risk = t.get("min_risk")
            if min_risk is not None and min_risk not in RISK_LEVELS:
                continue
            cleaned.append({"operation": t.get("operation"),
                            "min_risk": min_risk,
                            "require_approval": bool(t.get("require_approval", True))})
        self.tightenings = cleaned

    def set_relaxations(self, relaxations: list[dict]) -> None:
        cleaned = []
        for r in relaxations or []:
            if not isinstance(r, dict) or not r.get("operation"):
                continue  # unscoped relax: no policy effect (M-08)
            min_risk = r.get("min_risk")
            if min_risk is not None and min_risk not in RISK_LEVELS:
                continue
            cleaned.append({"operation": r["operation"],
                            "min_risk": min_risk,
                            "require_approval": bool(
                                r.get("require_approval", True))})
        self.relaxations = cleaned

    def _relax_for(self, operation: str) -> dict | None:
        for r in self.relaxations:
            if r["operation"] == operation:
                return r
        return None

    def effective_risk(self, effect: Effect) -> str | None:
        eff = effective_risk_for(effect.operation, effect.risk,
                                 self.operation_min_risk)
        if eff is None:
            return None
        base = eff
        for t in self.tightenings:
            if t["operation"] in (None, effect.operation) and t["min_risk"]:
                if RISK_LEVELS[t["min_risk"]] > RISK_LEVELS[eff]:
                    eff = t["min_risk"]
        relax = self._relax_for(effect.operation)
        if relax is not None and relax["min_risk"] is not None \
                and RISK_LEVELS[eff] > RISK_LEVELS[relax["min_risk"]]:
            # Cap the tighten-added floor, never below the kernel
            # base floor / declared risk (M-08 bound).
            eff = relax["min_risk"] \
                if RISK_LEVELS[relax["min_risk"]] >= RISK_LEVELS[base] \
                else base
        return eff

    def evaluate(self, principal: Principal, authority: Authority | None,
                 effect: Effect, now: float | None = None) -> PolicyDecision:
        if effect.operation in self.denied_operations:
            return PolicyDecision(False, "operation explicitly denied")
        if effect.operation not in self.known_operations:
            return PolicyDecision(False, "unknown operation (fail closed)")
        eff_risk = self.effective_risk(effect)
        if eff_risk is None:
            return PolicyDecision(
                False, "operation has no kernel risk floor (fail closed)")
        try:
            cost = require_finite(effect.cost, "cost", minimum=0.0)
        except ValidationError as e:
            return PolicyDecision(False, str(e), effective_risk=eff_risk)
        if authority is None:
            return PolicyDecision(False, "no authority presented (fail closed)",
                                  effective_risk=eff_risk)
        if authority.principal_id != principal.principal_id:
            return PolicyDecision(False, "authority does not belong to principal",
                                  effective_risk=eff_risk)
        ok, why = authority.covers(effect.operation, effect.resource, eff_risk,
                                   cost, now=now)
        if not ok:
            return PolicyDecision(False, why, effective_risk=eff_risk)
        tightened = any(t["operation"] in (None, effect.operation)
                        and t["require_approval"] for t in self.tightenings)
        relax = self._relax_for(effect.operation)
        if relax is not None and not relax["require_approval"]:
            # M-08: signed relax cancels the tighten-added approval
            # requirement only; threshold/cost rules below still apply.
            tightened = False
        needs = (tightened
                 or RISK_LEVELS[eff_risk] >= RISK_LEVELS[self.approval_risk_threshold]
                 or cost > self.max_cost_without_approval)
        distinct = RISK_LEVELS[eff_risk] >= RISK_LEVELS[self.distinct_human_threshold]
        return PolicyDecision(True, "policy satisfied", needs, distinct, eff_risk)
