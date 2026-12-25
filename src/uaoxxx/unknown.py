"""unknown_outcome + Reconciler.

Any doubt after dispatch => unknown_outcome. Retry is forbidden until a
*verified* evidence record reconciles the effect (signed receipt, observed
state, or distinct-human attestation). Retry count stays 0 while unknown,
mirroring the v3 fixture invalid_retry_nonzero.

"Verified" means a checked Ed25519 signature over the evidence digest
(A-02, see ``Evidence.with_verification``); a self-declared
``verified=True`` flag is downgraded at construction and re-checked here.
Dispatch registration is single-use per idempotency key (K-07): the same
key can never be dispatched twice, for the same or a different effect.
"""
from __future__ import annotations
import time
from dataclasses import dataclass, field
from .categories import Effect, Evidence, require_finite
from .errors import UnknownOutcomeError, ValidationError

@dataclass
class UnknownOutcome:
    effect_id: str
    idempotency_key: str
    reason: str
    created_at: float = field(default_factory=time.time)
    retry_count: int = 0
    reconciled: bool = False
    resolution: str | None = None  # executed|not_executed
    def __post_init__(self):
        try:
            self.created_at = require_finite(self.created_at, "created_at")
        except ValidationError as e:
            raise UnknownOutcomeError(str(e)) from e

class Reconciler:
    def __init__(self):
        self._unknown: dict[str, UnknownOutcome] = {}
        self._seen_idempotency: dict[str, str] = {}  # key -> effect_id

    def dispatch_seen(self, effect: Effect) -> bool:
        return effect.idempotency_key in self._seen_idempotency

    def register_dispatch(self, effect: Effect) -> None:
        prior = self._seen_idempotency.get(effect.idempotency_key)
        if prior is not None:
            raise UnknownOutcomeError(
                "idempotency key already dispatched (replay forbidden)"
                if prior == effect.effect_id else
                "idempotency key reused for different effect")
        self._seen_idempotency[effect.idempotency_key] = effect.effect_id

    def mark_unknown(self, effect: Effect, reason: str) -> UnknownOutcome:
        effect.status = "unknown_outcome"
        u = UnknownOutcome(effect.effect_id, effect.idempotency_key, reason)
        self._unknown[effect.effect_id] = u
        return u

    def is_unknown(self, effect_id: str) -> bool:
        u = self._unknown.get(effect_id)
        return bool(u and not u.reconciled)

    def assert_retry_allowed(self, effect: Effect) -> None:
        if self.is_unknown(effect.effect_id):
            raise UnknownOutcomeError(
                "retry forbidden: unknown_outcome unreconciled (no verified evidence)")

    def reconcile(self, effect: Effect, evidence: Evidence, resolution: str) -> UnknownOutcome:
        u = self._unknown.get(effect.effect_id)
        if u is None:
            raise UnknownOutcomeError("effect is not in unknown_outcome")
        if u.reconciled:
            raise UnknownOutcomeError("effect already reconciled")
        if resolution not in ("executed", "not_executed"):
            raise UnknownOutcomeError("resolution must be executed|not_executed")
        if evidence.subject_id != effect.effect_id:
            raise UnknownOutcomeError("evidence subject does not match effect")
        if evidence.kind not in ("receipt", "observation", "human_attestation", "signature"):
            raise UnknownOutcomeError(f"evidence kind {evidence.kind!r} cannot reconcile")
        # Re-verify the signature here; never trust the flag alone.
        if not evidence.verified or not evidence._signature_valid():
            raise UnknownOutcomeError(
                "reconciliation requires signature-verified evidence")
        u.reconciled = True
        u.resolution = resolution
        effect.status = "reconciled"
        return u
