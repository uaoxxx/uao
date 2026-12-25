"""DelegationAuthority: mathematical attenuation.

A child authority is valid iff every bound is <= the parent's bound:
operations subset, resources subset, expiry <=, budget <=, depth < parent
depth (strictly decreases), max_calls <=, risk ceiling <=. This is a
constraint on the object itself, not RBAC. Expansion in any dimension is
rejected, which tests prove dimension by dimension.
"""
from __future__ import annotations
import uuid
from .categories import Authority, RISK_LEVELS
from .errors import DelegationError

def attenuation_violations(parent: Authority, child: Authority) -> list[str]:
    v: list[str] = []
    if not child.operations.issubset(parent.operations):
        v.append("operations expand parent")
    if parent.resources and not child.resources.issubset(parent.resources):
        v.append("resources expand parent")
    if child.expires_at > parent.expires_at:
        v.append("expiry expands parent")
    if child.budget > parent.budget:
        v.append("budget expands parent")
    if child.max_depth >= parent.max_depth:
        v.append("depth does not strictly decrease")
    if child.max_calls > parent.max_calls:
        v.append("max_calls expands parent")
    if RISK_LEVELS[child.risk_ceiling] > RISK_LEVELS[parent.risk_ceiling]:
        v.append("risk ceiling expands parent")
    return v

class DelegationAuthority:
    def delegate(self, parent: Authority, child_principal_id: str, *,
                 operations=None, resources=None, expires_at=None, budget=None,
                 max_calls=None, risk_ceiling=None) -> Authority:
        if parent.max_depth <= 0:
            raise DelegationError("delegation depth exhausted (fail closed)")
        child = Authority(
            authority_id=uuid.uuid4().hex,
            principal_id=child_principal_id,
            operations=frozenset(operations) if operations is not None else parent.operations,
            resources=frozenset(resources) if resources is not None else parent.resources,
            expires_at=parent.expires_at if expires_at is None else expires_at,
            budget=parent.budget if budget is None else budget,
            max_depth=parent.max_depth - 1,
            max_calls=parent.max_calls if max_calls is None else max_calls,
            risk_ceiling=parent.risk_ceiling if risk_ceiling is None else risk_ceiling,
        )
        violations = attenuation_violations(parent, child)
        if violations:
            raise DelegationError("; ".join(violations))
        return child

    def verify_chain(self, chain: list[Authority]) -> bool:
        """Each link must attenuate its predecessor; empty/singleton ok."""
        return all(not attenuation_violations(chain[i-1], chain[i])
                   for i in range(1, len(chain)))
