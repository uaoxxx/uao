"""ApprovalStore: fingerprint-bound, single-use, no self-approval.

Separation of duties is keyed on human_identity_id, not principal_id, so one
human operating two agent identities cannot approve their own request
(Sybil resistance, per v3 capability-manifest fixture).
"""
from __future__ import annotations
import time, uuid
from dataclasses import dataclass
from .categories import Effect, Principal
from .errors import ApprovalError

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

class ApprovalStore:
    def __init__(self, ttl_seconds: float = 900.0):
        self.ttl = ttl_seconds
        self._by_id: dict[str, Approval] = {}

    def approve(self, effect: Effect, requester: Principal, approver: Principal,
                now: float | None = None) -> Approval:
        now = time.time() if now is None else now
        if approver.principal_id == requester.principal_id:
            raise ApprovalError("self-approval forbidden (same principal)")
        if (requester.human_identity_id and approver.human_identity_id
                and requester.human_identity_id == approver.human_identity_id):
            raise ApprovalError("self-approval forbidden (same human_identity_id)")
        if approver.kind == "human" and not approver.human_identity_id:
            raise ApprovalError("human approver requires human_identity_id")
        a = Approval(uuid.uuid4().hex, effect.request_fingerprint(),
                     requester.principal_id, requester.human_identity_id,
                     approver.principal_id, approver.human_identity_id,
                     now, now + self.ttl)
        self._by_id[a.approval_id] = a
        return a

    def consume(self, approval_id: str, effect: Effect,
                now: float | None = None) -> Approval:
        """Single use; fingerprint must match exactly; expiry enforced."""
        now = time.time() if now is None else now
        a = self._by_id.get(approval_id)
        if a is None:
            raise ApprovalError("unknown approval (fail closed)")
        if a.used:
            raise ApprovalError("approval already used (single-use)")
        if now >= a.expires_at:
            raise ApprovalError("approval expired")
        if a.effect_fingerprint != effect.request_fingerprint():
            raise ApprovalError("approval fingerprint mismatch")
        a.used = True
        return a
