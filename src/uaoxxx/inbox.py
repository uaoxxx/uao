"""Capability inbox: discovered -> quarantined -> inspected -> tested ->
approved (distinct human) -> activated. No stage may be skipped.

K-19/N-05/P-05: the gateway consults this inbox unconditionally.
Every effect needs an *activated* capability covering its operation
(and resource); an operation with no matured capability is denied,
even with an empty inbox.  Built-in operations are seeded at kernel
boot as *internal* capabilities (``seed_internal``), but seeding is
NOT activation for dangerous operations (P-05): an operation whose
kernel risk floor is R2/R3 (pay/transfer/delete/purge/execute/...)
is seeded only as ``proposed`` and must mature through every stage
below -- including approval by a distinct attested human -- before
the gateway will execute it.  That approval is cryptographic
(Q-01): ``Kernel.mature_capability`` requires the approver's
Ed25519 signature over the full maturation message; passing the
approver's public Principal object is not approval.  There is no
public unaudited activation path (Q-02): ``advance`` refuses and
only the kernel's audited maturation walks stages via ``_advance``.
The ``tested`` stage requires shaped test evidence from the caller
(Q-03); the kernel validates its shape/digest, not the honesty of
an external test run.  Only R0/R1 built-ins seed as
activated, and only with an explicitly restricted resource scope;
a ``"*"`` scope is refused at seed time (fail closed).  No fake
human approval is claimed for any seed: history records exactly
what happened.
"""
from __future__ import annotations
import math
import re
import threading
import time
from dataclasses import dataclass, field
from .categories import Capability, Principal, RISK_LEVELS
from .errors import InboxError
from .policy import OPERATION_MIN_RISK

STAGES = ["proposed", "discovered", "quarantined", "inspected",
          "tested", "approved", "activated"]
# Explicit next-stage map: a seeded high-risk capability starts at
# "proposed" and enters the same maturation pipeline as a runtime
# discovery (P-05); no stage may be skipped from either entry point.
NEXT_STAGE = {"proposed": "quarantined", "discovered": "quarantined",
              "quarantined": "inspected", "inspected": "tested",
              "tested": "approved", "approved": "activated",
              "activated": None}

@dataclass
class InboxItem:
    capability: Capability
    discoverer: Principal
    stage: str = "discovered"
    history: list[dict] = field(default_factory=list)
    test_evidence: dict | None = None
    approver_human_id: str | None = None
    internal: bool = False  # kernel-shipped capability (N-05 seed)

class CapabilityInbox:
    def __init__(self):
        self._items: dict[str, InboxItem] = {}
        self._lock = threading.RLock()
        # principal_id -> attested human_identity_id, wired by Kernel
        # (N-02).  When wired, the approved stage requires an attested
        # human, not merely a self-claimed human_identity_id.
        self.attested_human_ids: dict[str, str] | None = None
        # Live reference to kernel policy floors, wired by Kernel, so
        # runtime-onboarded operations (floor registered after boot)
        # can mature through the inbox too (N-05).
        self.known_floors: dict[str, str] | None = None

    def _floor(self, operation: str) -> str | None:
        if self.known_floors is not None and operation in self.known_floors:
            return self.known_floors[operation]
        return OPERATION_MIN_RISK.get(operation)
    def seed_internal(self, capability: Capability) -> InboxItem:
        """Seed a kernel-shipped capability (N-05/P-05).

        R2/R3-floor operations seed as ``proposed`` only: they must
        mature through the inbox (distinct attested human approval)
        before executing.  R0/R1 operations seed as activated, but
        only with a restricted resource scope -- ``"*"`` is refused.
        History records the seed explicitly; no human approval is
        fabricated for either case."""
        if capability.capability_id in self._items:
            return self._items[capability.capability_id]
        floor = self._floor(capability.operation)
        if floor is None:
            raise InboxError(
                f"internal capability operation {capability.operation!r} "
                "has no kernel risk floor (fail closed)")
        if RISK_LEVELS[capability.risk] < RISK_LEVELS[floor]:
            raise InboxError("internal capability risk below operation floor")
        if "*" in capability.resources:
            raise InboxError(
                "internal capability seed with '*' resource scope "
                "refused (P-05); declare a restricted scope")
        high = RISK_LEVELS[floor] >= RISK_LEVELS["R2"]
        stage = "proposed" if high else "activated"
        system = Principal("kernel-internal", "service")
        item = InboxItem(capability, system, stage=stage, internal=True)
        item.history.append({
            "stage": stage, "by": "kernel-internal", "at": time.time(),
            "note": ("internal seed (P-05): R2/R3 operation proposed "
                     "only; inbox maturation with distinct attested "
                     "human approval required before activation"
                     if high else
                     "internal seed: R0/R1 operation activated with "
                     "restricted resource scope, not a runtime "
                     "discovery")})
        self._items[capability.capability_id] = item
        return item
    def discover(self, capability: Capability, discoverer: Principal) -> InboxItem:
        if capability.capability_id in self._items:
            raise InboxError("capability already in inbox")
        floor = self._floor(capability.operation)
        if floor is None:
            raise InboxError(
                f"capability operation {capability.operation!r} has no "
                "kernel risk floor (fail closed)")
        if RISK_LEVELS[capability.risk] < RISK_LEVELS[floor]:
            raise InboxError(
                f"capability risk {capability.risk} below operation floor {floor}")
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
        """Refused (Q-02): no public unaudited stage advancement.

        Maturation goes through ``Kernel.mature_capability``, which
        requires the attested human approver's Ed25519 signature
        (Q-01) and writes the audit record.  Directly advancing --
        e.g. with the approver's public Principal object fetched
        from the registry -- activates nothing."""
        raise InboxError(
            "direct inbox.advance refused (Q-02): maturation requires "
            "Kernel.mature_capability with the attested human "
            "approver's signature and an audit record")

    def _advance(self, capability_id: str, to_stage: str, actor: Principal,
                 evidence: dict | None = None) -> InboxItem:
        """Internal stage walk; only Kernel.mature_capability calls
        this, after signature verification and with auditing.
        R-06 declared limit: the leading underscore is Python
        privacy-by-convention, not a security boundary -- in-process
        code can call this directly and activate without audit,
        exactly as it can write kernel._principals (Q-06).  The
        guarantee covers the public interface, not hostile code
        already running inside the process."""
        item = self.get(capability_id)
        if to_stage not in STAGES:
            raise InboxError(f"unknown stage {to_stage!r}")
        expected = NEXT_STAGE.get(item.stage)
        if to_stage != expected:
            raise InboxError(f"stage skip forbidden: {item.stage} -> {to_stage} (expected {expected})")
        if to_stage == "tested":
            validate_test_evidence(evidence)
            item.test_evidence = evidence
        if to_stage == "approved":
            if actor.kind != "human" or not actor.human_identity_id:
                raise InboxError("approval requires a human with human_identity_id")
            if self.attested_human_ids is not None and \
                    self.attested_human_ids.get(actor.principal_id) != \
                    actor.human_identity_id:
                raise InboxError(
                    "approval requires an attested human identity (N-02)")
            if item.discoverer.human_identity_id is not None and \
                    actor.human_identity_id == item.discoverer.human_identity_id:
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
    def items_for_operation(self, operation: str) -> list[InboxItem]:
        return [i for i in self._items.values()
                if i.capability.operation == operation]
    def has_registered_operation(self, operation: str) -> bool:
        return bool(self.items_for_operation(operation))
    def active_for_operation(self, operation: str) -> list[InboxItem]:
        return [i for i in self.items_for_operation(operation)
                if i.stage == "activated"]
    def __len__(self) -> int:
        return len(self._items)

    # -- persistence (C-02/C-05) -------------------------------------
    def snapshot(self) -> list[dict]:
        with self._lock:
            return [{
                "capability": {
                    "capability_id": i.capability.capability_id,
                    "operation": i.capability.operation,
                    "risk": i.capability.risk,
                    "resources": list(i.capability.resources),
                    "description": i.capability.description},
                "discoverer": {
                    "principal_id": i.discoverer.principal_id,
                    "kind": i.discoverer.kind,
                    "human_identity_id":
                        i.discoverer.human_identity_id,
                    "public_key_ed25519":
                        i.discoverer.public_key_ed25519},
                "stage": i.stage,
                "history": [dict(h) for h in i.history],
                "test_evidence": i.test_evidence,
                "approver_human_id": i.approver_human_id,
                "internal": i.internal,
            } for i in self._items.values()]

    def restore(self, rows: list[dict]) -> None:
        with self._lock:
            self._items = {}
            for row in rows or []:
                cap = Capability(
                    row["capability"]["capability_id"],
                    row["capability"]["operation"],
                    row["capability"].get("risk", "R1"),
                    tuple(row["capability"].get("resources", ())),
                    row["capability"].get("description", ""))
                disc = Principal(**row["discoverer"])
                if row["stage"] not in STAGES:
                    raise InboxError(
                        f"stored inbox stage {row['stage']!r} invalid "
                        "(fail closed)")
                item = InboxItem(
                    cap, disc, stage=row["stage"],
                    history=[dict(h) for h in row.get("history", [])],
                    test_evidence=row.get("test_evidence"),
                    approver_human_id=row.get("approver_human_id"),
                    internal=bool(row.get("internal")))
                self._items[cap.capability_id] = item


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")

def validate_test_evidence(evidence) -> dict:
    """Q-03: shaped caller evidence for the ``tested`` stage.

    Requires passed=True, a non-empty test_id, a sha256 hex digest
    of the test result/log, and a finite recorded_at timestamp.
    The kernel checks shape and digest format only (including
    refusing trivial repeated-character digests and evidence
    older than a year, S-04); it cannot prove an external test
    actually ran -- that honesty limit is explicit in
    STATUS/ARCHITECTURE.  No default evidence is ever invented."""
    if not isinstance(evidence, dict):
        raise InboxError(
            "tested stage requires caller test evidence (Q-03); "
            "no default passed:True is accepted")
    if evidence.get("passed") is not True:
        raise InboxError("test evidence must record passed=True (Q-03)")
    test_id = evidence.get("test_id")
    if not isinstance(test_id, str) or not test_id.strip():
        raise InboxError("test evidence requires a test_id (Q-03)")
    digest = evidence.get("result_sha256")
    if not isinstance(digest, str) or not _SHA256_HEX.match(digest):
        raise InboxError(
            "test evidence requires result_sha256 (64 hex) (Q-03)")
    if digest == "0" * 64:
        raise InboxError(
            "test evidence result_sha256 is the zero digest; no test "
            "result hashes to it (R-03)")
    if len(set(digest)) == 1:
        # S-04: "111...1", "aaa...a" etc. are as fabricated as the
        # zero digest; no real result hashes to a single repeated
        # hex character.  This refuses trivial digests only -- a
        # determined approver can still sign a plausible-looking
        # invented digest (declared honesty limit, S-04).
        raise InboxError(
            "test evidence result_sha256 is a trivial repeated-"
            "character digest; no test result hashes to it (S-04)")
    recorded_at = evidence.get("recorded_at")
    if not isinstance(recorded_at, (int, float)) or \
            isinstance(recorded_at, bool) or \
            not math.isfinite(recorded_at):
        raise InboxError(
            "test evidence requires finite recorded_at (Q-03)")
    if recorded_at <= 0:
        raise InboxError(
            "test evidence recorded_at must be a real timestamp, "
            "not 0/negative (R-03)")
    if recorded_at > time.time() + 3600:
        raise InboxError(
            "test evidence recorded_at is implausibly in the future "
            "(R-03)")
    if recorded_at < time.time() - 365 * 24 * 3600:
        # S-04: evidence older than a year (e.g. recorded_at=1.0,
        # 1970) is not evidence about the capability being matured
        # now.  Freshness of shape only: within the window the
        # kernel still cannot prove the external run happened.
        raise InboxError(
            "test evidence recorded_at is older than one year; "
            "stale evidence does not mature a capability (S-04)")
    return evidence
