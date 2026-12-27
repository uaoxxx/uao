"""The five categories: Principal, Capability, Authority, Effect, Evidence.

Design rule (no specific user): a Principal is any actor (human, machine,
institution, state) identified by contract, never by a privileged user type.
All constructors validate and fail closed on malformed input.  In
particular every numeric field must be finite (K-03/K-09): NaN compares
false against every bound, so a NaN cost/budget/expiry would silently
bypass budget, approval-threshold and expiry checks.

An empty ``Authority.resources`` means *no* named resources are granted
(K-08), never "all resources".  An effect with ``resource=None`` asks for
no named resource and is the only case an empty resource set covers.
"""
from __future__ import annotations
import hashlib, json, math, time, unicodedata, uuid
from dataclasses import dataclass, field, asdict, replace
from typing import Any
from .errors import ValidationError

RISK_LEVELS = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
ACTOR_KINDS = {"human", "machine", "institution", "state", "agent", "service"}
EFFECT_STATUSES = {"proposed", "approved", "executed", "denied",
                   "unknown_outcome", "reconciled"}

def _req_str(v: Any, name: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValidationError(f"{name} must be a non-empty string")
    return v

def normalize_identity_id(v: Any, name: str = "identity_id") -> str:
    """Canonical identity identifier (stage 4): NFKC, stripped,
    case-folded.  ``" Alice "``, ``"ALICE"`` and full-width
    ``"ＡＬＩＣＥ"`` are ONE identity everywhere -- principal ids,
    human_identity_ids (the SoD key), registrar ids -- so spelling
    variants cannot mint a second human/principal/registrar or
    split a nonce/SoD namespace.  Internal whitespace, control and
    format (zero-width/bidi) characters are refused outright."""
    if not isinstance(v, str):
        raise ValidationError(f"{name} must be a non-empty string")
    out = unicodedata.normalize("NFKC", v).strip().casefold()
    if not out:
        raise ValidationError(f"{name} must be a non-empty string")
    for ch in out:
        if ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf"):
            raise ValidationError(
                f"{name} contains whitespace/control/format "
                f"characters: {v!r}")
    return out

def require_finite(v: Any, name: str, *, minimum: float | None = None) -> float:
    """Return ``float(v)`` or raise ValidationError (rejects bool/NaN/Inf)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ValidationError(f"{name} must be a finite number")
    out = float(v)
    if not math.isfinite(out):
        raise ValidationError(f"{name} must be finite (NaN/Inf rejected)")
    if minimum is not None and out < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    return out

def require_int(v: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValidationError(f"{name} must be an integer")
    if v < minimum:
        raise ValidationError(f"{name} must be >= {minimum}")
    return v

def _check_finite_tree(obj: Any, name: str) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValidationError(f"{name} contains a non-finite number")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValidationError(f"{name} keys must be strings")
            _check_finite_tree(v, name)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_finite_tree(v, name)

def canonical_json(obj: Any) -> bytes:
    # allow_nan=False: a NaN/Inf anywhere is an error, never a fingerprint.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()

def fingerprint(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()

def _str_set(values: Any, name: str) -> frozenset[str]:
    if isinstance(values, (str, bytes)) or values is None:
        raise ValidationError(f"{name} must be an iterable of strings")
    out = frozenset(values)
    for v in out:
        _req_str(v, f"{name} entry")
    return out

@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str  # any actor kind; no privileged "user"
    human_identity_id: str | None = None  # required for humans; SoD key.
    # For a non-human principal this names its responsible human operator.
    public_key_ed25519: str | None = None  # hex, verify-only in kernel
    def __post_init__(self):
        object.__setattr__(self, "principal_id",
                           normalize_identity_id(
                               self.principal_id, "principal_id"))
        if self.kind not in ACTOR_KINDS:
            raise ValidationError(f"unknown actor kind {self.kind!r}")
        if self.human_identity_id is not None:
            object.__setattr__(self, "human_identity_id",
                               normalize_identity_id(
                                   self.human_identity_id,
                                   "human_identity_id"))
        if self.kind == "human" and not self.human_identity_id:
            raise ValidationError("human principal requires human_identity_id (SoD)")
        if self.public_key_ed25519 is not None:
            if not isinstance(self.public_key_ed25519, str):
                raise ValidationError("public_key_ed25519 must be hex")
            try:
                raw = bytes.fromhex(self.public_key_ed25519)
            except ValueError as e:
                raise ValidationError("public_key_ed25519 must be hex") from e
            if len(raw) != 32:
                raise ValidationError("Ed25519 public key must be 32 bytes")
            # One key, one spelling (stage 4): upper-case hex must
            # not dodge revoked-key / duplicate-key comparisons.
            object.__setattr__(self, "public_key_ed25519",
                               self.public_key_ed25519.lower())

@dataclass(frozen=True)
class Capability:
    capability_id: str
    operation: str
    risk: str = "R1"
    resources: tuple[str, ...] = ()
    description: str = ""
    def __post_init__(self):
        _req_str(self.capability_id, "capability_id"); _req_str(self.operation, "operation")
        if self.risk not in RISK_LEVELS:
            raise ValidationError(f"unknown risk {self.risk!r}")
        object.__setattr__(self, "resources",
                           tuple(sorted(_str_set(self.resources, "resources"))))

@dataclass(frozen=True)
class Authority:
    """A bounded grant. Delegation may only attenuate these bounds."""
    authority_id: str
    principal_id: str
    operations: frozenset[str]
    resources: frozenset[str]
    expires_at: float
    budget: float
    max_depth: int
    max_calls: int = 1000
    risk_ceiling: str = "R1"
    def __post_init__(self):
        _req_str(self.authority_id, "authority_id")
        object.__setattr__(self, "principal_id",
                           normalize_identity_id(
                               self.principal_id, "principal_id"))
        object.__setattr__(self, "operations", _str_set(self.operations, "operations"))
        object.__setattr__(self, "resources", _str_set(self.resources, "resources"))
        if not self.operations:
            raise ValidationError("authority must grant at least one operation")
        object.__setattr__(self, "expires_at",
                           require_finite(self.expires_at, "expires_at"))
        object.__setattr__(self, "budget",
                           require_finite(self.budget, "budget", minimum=0.0))
        object.__setattr__(self, "max_depth", require_int(self.max_depth, "max_depth"))
        object.__setattr__(self, "max_calls", require_int(self.max_calls, "max_calls"))
        # L-07 sanity ceilings on the object itself; grant() enforces
        # the stricter issuance bounds (depth<=16, 1<=calls<=1e6).
        if self.max_depth > 64:
            raise ValidationError("max_depth above sanity ceiling 64 (L-07)")
        if self.max_calls > 10_000_000:
            raise ValidationError(
                "max_calls above sanity ceiling 10000000 (L-07)")
        if self.risk_ceiling not in RISK_LEVELS:
            raise ValidationError("bad risk_ceiling")
    def is_expired(self, now: float | None = None) -> bool:
        t = time.time() if now is None else require_finite(now, "now")
        return t >= self.expires_at
    def covers(self, operation: str, resource: str | None, risk: str, cost: float = 0.0,
               now: float | None = None) -> tuple[bool, str]:
        if risk not in RISK_LEVELS:
            return False, "unknown risk (fail closed)"
        try:
            cost = require_finite(cost, "cost", minimum=0.0)
        except ValidationError as e:
            return False, str(e)
        if self.is_expired(now): return False, "authority expired"
        if operation not in self.operations: return False, "operation not granted"
        # K-08: empty resources grants NO named resource (not all).
        if resource is not None and resource not in self.resources:
            return False, "resource not granted"
        if RISK_LEVELS[risk] > RISK_LEVELS[self.risk_ceiling]: return False, "risk above ceiling"
        if cost > self.budget: return False, "cost exceeds budget"
        return True, "ok"
    def authority_fingerprint(self) -> str:
        return fingerprint({
            "authority_id": self.authority_id, "principal_id": self.principal_id,
            "operations": sorted(self.operations), "resources": sorted(self.resources),
            "expires_at": self.expires_at, "budget": self.budget,
            "max_depth": self.max_depth, "max_calls": self.max_calls,
            "risk_ceiling": self.risk_ceiling})

@dataclass
class Effect:
    effect_id: str
    operation: str
    principal_id: str
    resource: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    cost: float = 0.0
    risk: str = "R1"  # declared risk; policy raises it to the operation floor
    idempotency_key: str = field(default_factory=lambda: uuid.uuid4().hex)
    status: str = "proposed"  # proposed|approved|executed|denied|unknown_outcome|reconciled
    created_at: float = field(default_factory=time.time)
    capability_id: str | None = None  # inbox capability this effect claims (K-19)
    def __post_init__(self):
        _req_str(self.effect_id, "effect_id"); _req_str(self.operation, "operation")
        self.principal_id = normalize_identity_id(
            self.principal_id, "principal_id")
        _req_str(self.idempotency_key, "idempotency_key")
        if self.resource is not None:
            _req_str(self.resource, "resource")
        if self.capability_id is not None:
            _req_str(self.capability_id, "capability_id")
        if not isinstance(self.parameters, dict):
            raise ValidationError("parameters must be a dict")
        _check_finite_tree(self.parameters, "parameters")
        if self.risk not in RISK_LEVELS: raise ValidationError("bad risk")
        self.cost = require_finite(self.cost, "cost", minimum=0.0)
        self.created_at = require_finite(self.created_at, "created_at")
        if self.status not in EFFECT_STATUSES:
            raise ValidationError(f"unknown effect status {self.status!r}")
    def request_fingerprint(self) -> str:
        # Re-validate at fingerprint time: fields are mutable, and a caller
        # could have assigned NaN after construction.
        require_finite(self.cost, "cost", minimum=0.0)
        _check_finite_tree(self.parameters, "parameters")
        return fingerprint({"operation": self.operation, "principal_id": self.principal_id,
                            "resource": self.resource, "parameters": self.parameters,
                            "cost": self.cost, "risk": self.risk,
                            "capability_id": self.capability_id,
                            "idempotency_key": self.idempotency_key})

def request_signing_message(effect: "Effect", adapter_name: str = "mock",
                            approval_id: str | None = None,
                            delegation_chain=None,
                            delegation_signatures=None,
                            deployment_id: str | None = None) -> bytes:
    """Bytes the requester signs (N-10/R-01): deployment_id +
    fingerprint + adapter + approval_id + the full delegation chain
    and its link signatures.  Swapping deployment/adapter/approval/
    chain after signing invalidates it; a signature minted for one
    deployment is refused by another."""
    return canonical_json({
        "deployment_id": deployment_id,
        "fingerprint": effect.request_fingerprint(),
        "adapter": adapter_name,
        "approval_id": approval_id,
        "delegation_chain": [a.authority_fingerprint()
                             for a in (delegation_chain or [])],
        "delegation_signatures": list(delegation_signatures or []),
    })

@dataclass(frozen=True)
class Evidence:
    """Evidence is verified only by a checked Ed25519 signature (A-02).

    ``verified=True`` passed to the constructor is a self-declaration and
    is downgraded to False unless ``verification`` carries a signature by
    ``verification["public_key_ed25519"]`` over :meth:`signing_message`
    that actually verifies.  Use :meth:`with_verification` to attach one.
    """
    evidence_id: str
    kind: str  # receipt|signature|observation|human_attestation|test_result|anchor
    subject_id: str
    payload: dict[str, Any]
    created_at: float = field(default_factory=time.time)
    verified: bool = False
    verification: dict[str, Any] | None = None
    def __post_init__(self):
        _req_str(self.evidence_id, "evidence_id"); _req_str(self.kind, "kind")
        _req_str(self.subject_id, "subject_id")
        if not isinstance(self.payload, dict):
            raise ValidationError("payload must be a dict")
        _check_finite_tree(self.payload, "payload")
        object.__setattr__(self, "created_at",
                           require_finite(self.created_at, "created_at"))
        if self.verified and not self._signature_valid():
            # Self-declared verification is not verification.
            object.__setattr__(self, "verified", False)
    def digest(self) -> str:
        return fingerprint({"kind": self.kind, "subject_id": self.subject_id, "payload": self.payload})
    def signing_message(self) -> bytes:
        return canonical_json({"evidence_digest": self.digest(),
                               "subject_id": self.subject_id, "kind": self.kind})
    def _signature_valid(self) -> bool:
        v = self.verification
        if not isinstance(v, dict):
            return False
        pub, sig = v.get("public_key_ed25519"), v.get("signature_hex")
        if not isinstance(pub, str) or not isinstance(sig, str):
            return False
        from .crypto import verify_ed25519
        try:
            return verify_ed25519(pub, self.signing_message(), sig)
        except Exception:
            return False
    def with_verification(self, public_key_ed25519: str,
                          signature_hex: str) -> "Evidence":
        """Return a verified copy iff the signature checks out; else raise."""
        candidate = replace(self, verified=True, verification={
            "public_key_ed25519": public_key_ed25519,
            "signature_hex": signature_hex})
        if not candidate.verified:
            raise ValidationError("evidence signature does not verify")
        return candidate
    def to_dict(self) -> dict: return asdict(self)
