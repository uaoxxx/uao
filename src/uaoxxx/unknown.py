"""unknown_outcome + Reconciler.

Any doubt after dispatch => unknown_outcome. Retry is forbidden until
*bound* verified evidence reconciles the effect. Retry count stays 0
while unknown, mirroring the v3 fixture invalid_retry_nonzero.

H-01 (comprehensive audit): "verified" is NOT merely a signature that
checks out against the public key embedded in the evidence itself --
anyone can mint such a keypair.  When the kernel wires its registries
(the official path), reconciliation evidence must be signed by a
*registered* principal's key AND that principal must be either

* bound to the adapter that dispatched the effect
  (``Kernel.bind_adapter_principal``, admin-signed, persisted) and
  distinct from the requester, or
* an attested human approver (admin-enrolled human identity),
  distinct from the requester.

A random/unregistered key, the requester's own key (R7 H-03: even
when the requester is also the bound adapter principal -- an agent
may not reconcile its own unknown outcomes), or a registered
non-human with no adapter binding are all refused.

R7 H-03/M-07: operational reconciliation is separated from
learning labels.  ``learning_label_eligible`` is set only when the
signer is a distinct attested human; a bound non-human adapter
principal reconciles the operational fact but produces no learning
label, and the kernel never labels ``not_executed`` (an adapter
failure is not evidence the decision was wrong).

N-R3 (re-audit 2026-12-26): the resolution is bound to the signed
evidence, not to the caller's argument.  ``evidence.payload`` is
covered by the evidence signature (via its digest), so
``payload["resolution"]`` is mandatory and must equal the
``resolution`` argument; a mismatch (or a missing field) is refused
before any state or learning change.  A bearer-token holder can no
longer record ``not_executed`` against evidence that says
``executed`` (or vice versa) and poison audit/learning data.
Dispatch
registration is single-use per idempotency key (K-07) and records the
adapter/requester/decision so reconciliation can be bound and a later
outcome can be paired with the gateway decision (M-07).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from .categories import Effect, Evidence, Principal, require_finite
from .errors import CapacityError, UnknownOutcomeError, ValidationError

MAX_SEEN_IDEMPOTENCY = 100_000


@dataclass
class UnknownOutcome:
    effect_id: str
    idempotency_key: str
    reason: str
    created_at: float = field(default_factory=time.time)
    retry_count: int = 0
    reconciled: bool = False
    resolution: str | None = None  # executed|not_executed
    adapter_name: str | None = None
    principal_id: str | None = None
    decision_id: str | None = None
    reconciled_by: str | None = None
    # R7 H-03: True only for a distinct attested-human reconciler;
    # bound adapter agents reconcile operationally, never label.
    learning_label_eligible: bool = False

    def __post_init__(self):
        try:
            self.created_at = require_finite(self.created_at, "created_at")
        except ValidationError as e:
            raise UnknownOutcomeError(str(e)) from e


class Reconciler:
    def __init__(self):
        self._unknown: dict[str, UnknownOutcome] = {}
        self._seen_idempotency: dict[str, str] = {}  # key -> effect_id
        self._dispatch: dict[str, dict] = {}         # effect_id -> meta
        self._lock = threading.RLock()
        # Wired by Kernel (H-01).  principals/attested are live
        # read-only registry views; adapter_bindings maps
        # adapter_name -> principal_id (admin-signed bindings).
        self.principals: dict[str, Principal] | None = None
        self.attested_human_ids: dict[str, str] | None = None
        self.adapter_bindings: dict[str, str] = {}

    # -- dispatch registration ------------------------------------------
    def dispatch_seen(self, effect: Effect) -> bool:
        with self._lock:
            return effect.idempotency_key in self._seen_idempotency

    def register_dispatch(self, effect: Effect,
                          adapter_name: str | None = None,
                          decision_id: str | None = None) -> None:
        with self._lock:
            prior = self._seen_idempotency.get(effect.idempotency_key)
            if prior is not None:
                raise UnknownOutcomeError(
                    "idempotency key already dispatched (replay "
                    "forbidden)" if prior == effect.effect_id else
                    "idempotency key reused for different effect")
            if len(self._seen_idempotency) >= MAX_SEEN_IDEMPOTENCY:
                # M-06: bounded memory, fail closed rather than
                # forgetting a dispatched key (durable store is the
                # cross-restart record in official mode).
                raise CapacityError(
                    "dispatch registry at capacity; fail-closed "
                    "refusal (no replay window opened)")
            self._seen_idempotency[effect.idempotency_key] = \
                effect.effect_id
            self._dispatch[effect.effect_id] = {
                "effect_id": effect.effect_id,
                "idempotency_key": effect.idempotency_key,
                "adapter_name": adapter_name,
                "principal_id": effect.principal_id,
                "operation": effect.operation,
                "decision_id": decision_id,
            }

    def dispatch_meta(self, effect_id: str) -> dict | None:
        with self._lock:
            meta = self._dispatch.get(effect_id)
            return dict(meta) if meta else None

    def mark_unknown(self, effect: Effect, reason: str,
                     adapter_name: str | None = None,
                     decision_id: str | None = None) -> UnknownOutcome:
        effect.status = "unknown_outcome"
        with self._lock:
            meta = self._dispatch.get(effect.effect_id, {})
            u = UnknownOutcome(
                effect.effect_id, effect.idempotency_key, reason,
                adapter_name=adapter_name or meta.get("adapter_name"),
                principal_id=effect.principal_id,
                decision_id=decision_id or meta.get("decision_id"))
            self._unknown[effect.effect_id] = u
            return u

    def is_unknown(self, effect_id: str) -> bool:
        with self._lock:
            u = self._unknown.get(effect_id)
            return bool(u and not u.reconciled)

    def unknown_count(self) -> int:
        with self._lock:
            return sum(1 for u in self._unknown.values()
                       if not u.reconciled)

    def get_unknown(self, effect_id: str) -> UnknownOutcome | None:
        with self._lock:
            return self._unknown.get(effect_id)

    def assert_retry_allowed(self, effect: Effect) -> None:
        if self.is_unknown(effect.effect_id):
            raise UnknownOutcomeError(
                "retry forbidden: unknown_outcome unreconciled "
                "(no verified evidence)")

    # -- reconciliation (H-01) -------------------------------------------
    def _evidence_signer(self, evidence: Evidence) -> Principal | None:
        """Registered principal whose key signed the evidence, if any."""
        v = evidence.verification or {}
        pub = v.get("public_key_ed25519")
        pid = v.get("principal_id")
        if self.principals is None or not isinstance(pub, str):
            return None
        if isinstance(pid, str):
            p = self.principals.get(pid)
            return p if p is not None \
                and p.public_key_ed25519 == pub else None
        for p in self.principals.values():
            if p.public_key_ed25519 == pub:
                return p
        return None

    def reconcile(self, effect: Effect, evidence: Evidence,
                  resolution: str) -> UnknownOutcome:
        with self._lock:
            u = self._unknown.get(effect.effect_id)
            if u is None:
                raise UnknownOutcomeError(
                    "effect is not in unknown_outcome")
            if u.reconciled:
                raise UnknownOutcomeError("effect already reconciled")
            if resolution not in ("executed", "not_executed"):
                raise UnknownOutcomeError(
                    "resolution must be executed|not_executed")
            # N-R3: bind the outcome to the signed evidence payload
            # BEFORE any state/learning mutation.  The payload is
            # inside the signed digest, so this field is what the
            # signer actually attested; the bare argument is not.
            payload_resolution = evidence.payload.get("resolution") \
                if isinstance(evidence.payload, dict) else None
            if payload_resolution != resolution:
                raise UnknownOutcomeError(
                    "reconciliation resolution is not bound to the "
                    "signed evidence: payload resolution "
                    f"{payload_resolution!r} != claimed resolution "
                    f"{resolution!r} (N-R3; payload['resolution'] "
                    "is mandatory and must match)")
            if evidence.subject_id != effect.effect_id:
                raise UnknownOutcomeError(
                    "evidence subject does not match effect")
            if evidence.kind not in ("receipt", "observation",
                                     "human_attestation", "signature"):
                raise UnknownOutcomeError(
                    f"evidence kind {evidence.kind!r} cannot reconcile")
            # Re-verify the signature here; never trust the flag alone.
            if not evidence.verified or not evidence._signature_valid():
                raise UnknownOutcomeError(
                    "reconciliation requires signature-verified evidence")
            # H-01: bind the signer to a registered identity that is
            # authorised to attest this dispatch.  No field of ``u``
            # is mutated until every refusal above/below has passed.
            reconciled_by = None
            label_eligible = False
            if self.principals is not None:
                signer = self._evidence_signer(evidence)
                if signer is None:
                    raise UnknownOutcomeError(
                        "reconciliation evidence signer is not a "
                        "registered principal (H-01: a self-minted "
                        "key attests nothing)")
                meta = self._dispatch.get(effect.effect_id, {})
                adapter_name = u.adapter_name or meta.get("adapter_name")
                requester_id = u.principal_id or effect.principal_id
                # R7 H-03: bound is not enough when the bound
                # principal IS the requester -- self-reconciliation
                # (the audit PoC: agent alice bound to "mock"
                # labelling her own failures) is refused outright.
                bound = adapter_name is not None and \
                    self.adapter_bindings.get(adapter_name) == \
                    signer.principal_id and \
                    signer.principal_id != requester_id
                attested_human = (
                    signer.kind == "human"
                    and signer.human_identity_id
                    and self.attested_human_ids is not None
                    and self.attested_human_ids.get(signer.principal_id)
                    == signer.human_identity_id
                    and signer.principal_id != requester_id)
                if not bound and not attested_human:
                    raise UnknownOutcomeError(
                        "reconciliation evidence must be signed by a "
                        "principal bound to the dispatching adapter "
                        "(distinct from the requester, R7 H-03) or "
                        "by a distinct attested human approver "
                        "(H-01)")
                reconciled_by = signer.principal_id
                # Only a distinct attested human may produce a
                # learning label (R7 H-03); a bound agent/service
                # attests the operational fact only.
                label_eligible = bool(attested_human)
            u.reconciled_by = reconciled_by
            u.learning_label_eligible = label_eligible
            u.reconciled = True
            u.resolution = resolution
            effect.status = "reconciled"
            return u

    # -- persistence (C-02/C-05) -----------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "unknown": [
                    {"effect_id": u.effect_id,
                     "idempotency_key": u.idempotency_key,
                     "reason": u.reason, "created_at": u.created_at,
                     "retry_count": u.retry_count,
                     "reconciled": u.reconciled,
                     "resolution": u.resolution,
                     "adapter_name": u.adapter_name,
                     "principal_id": u.principal_id,
                     "decision_id": u.decision_id,
                     "reconciled_by": u.reconciled_by,
                     "learning_label_eligible":
                         u.learning_label_eligible}
                    for u in self._unknown.values()],
                "seen_idempotency": dict(self._seen_idempotency),
                "dispatch": {k: dict(v)
                             for k, v in self._dispatch.items()},
                "adapter_bindings": dict(self.adapter_bindings),
            }

    def restore(self, data: dict) -> None:
        with self._lock:
            self._unknown = {}
            for row in data.get("unknown", []):
                u = UnknownOutcome(
                    row["effect_id"], row["idempotency_key"],
                    row["reason"], created_at=row["created_at"],
                    retry_count=row.get("retry_count", 0),
                    reconciled=bool(row.get("reconciled")),
                    resolution=row.get("resolution"),
                    adapter_name=row.get("adapter_name"),
                    principal_id=row.get("principal_id"),
                    decision_id=row.get("decision_id"),
                    reconciled_by=row.get("reconciled_by"),
                    learning_label_eligible=bool(
                        row.get("learning_label_eligible")))
                self._unknown[u.effect_id] = u
            self._seen_idempotency = dict(
                data.get("seen_idempotency", {}))
            self._dispatch = {k: dict(v) for k, v in
                              data.get("dispatch", {}).items()}
            self.adapter_bindings = dict(
                data.get("adapter_bindings", {}))
