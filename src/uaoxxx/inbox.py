"""Capability inbox: discovered -> quarantined -> inspected -> tested ->
approved (distinct human) -> activated. No stage may be skipped."""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from .categories import Capability, Principal
from .errors import InboxError

STAGES = ["discovered", "quarantined", "inspected", "tested", "approved", "activated"]

@dataclass
class InboxItem:
    capability: Capability
    discoverer: Principal
    stage: str = "discovered"
    history: list[dict] = field(default_factory=list)
    test_evidence: dict | None = None
    approver_human_id: str | None = None

class CapabilityInbox:
    def __init__(self):
        self._items: dict[str, InboxItem] = {}
    def discover(self, capability: Capability, discoverer: Principal) -> InboxItem:
        if capability.capability_id in self._items:
            raise InboxError("capability already in inbox")
        item = InboxItem(capability, discoverer)
        item.history.append({"stage": "discovered", "by": discoverer.principal_id, "at": time.time()})
        self._items[capability.capability_id] = item
        return item
    def get(self, capability_id: str) -> InboxItem:
        item = self._items.get(capability_id)
        if item is None: raise InboxError("unknown capability (fail closed)")
        return item
    def advance(self, capability_id: str, to_stage: str, actor: Principal,
                evidence: dict | None = None) -> InboxItem:
        item = self.get(capability_id)
        if to_stage not in STAGES:
            raise InboxError(f"unknown stage {to_stage!r}")
        expected = STAGES[STAGES.index(item.stage) + 1] if item.stage != STAGES[-1] else None
        if to_stage != expected:
            raise InboxError(f"stage skip forbidden: {item.stage} -> {to_stage} (expected {expected})")
        if to_stage == "tested":
            if not evidence or evidence.get("passed") is not True:
                raise InboxError("tested stage requires passing test evidence")
            item.test_evidence = evidence
        if to_stage == "approved":
            if actor.kind != "human" or not actor.human_identity_id:
                raise InboxError("approval requires a human with human_identity_id")
            if actor.human_identity_id == item.discoverer.human_identity_id:
                raise InboxError("approver must be a different human than discoverer")
            item.approver_human_id = actor.human_identity_id
        if to_stage == "activated" and item.approver_human_id is None:
            raise InboxError("activation requires prior distinct-human approval")
        item.stage = to_stage
        item.history.append({"stage": to_stage, "by": actor.principal_id, "at": time.time()})
        return item
    def is_active(self, capability_id: str) -> bool:
        item = self._items.get(capability_id)
        return bool(item and item.stage == "activated")
