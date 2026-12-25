"""The five categories: Principal, Capability, Authority, Effect, Evidence.

Design rule (no specific user): a Principal is any actor (human, machine,
institution, state) identified by contract, never by a privileged user type.
All constructors validate and fail closed on malformed input.
"""
from __future__ import annotations
import hashlib, json, time, uuid
from dataclasses import dataclass, field, asdict
from typing import Any
from .errors import ValidationError

RISK_LEVELS = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
ACTOR_KINDS = {"human", "machine", "institution", "state", "agent", "service"}

def _req_str(v: Any, name: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise ValidationError(f"{name} must be a non-empty string")
    return v

def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def fingerprint(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()

@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str  # any actor kind; no privileged "user"
    human_identity_id: str | None = None  # required for humans; SoD key
    public_key_ed25519: str | None = None  # hex, verify-only in kernel
    def __post_init__(self):
        _req_str(self.principal_id, "principal_id")
        if self.kind not in ACTOR_KINDS:
            raise ValidationError(f"unknown actor kind {self.kind!r}")
        if self.kind == "human" and not self.human_identity_id:
            raise ValidationError("human principal requires human_identity_id (SoD)")
        if self.public_key_ed25519 is not None:
            try:
                raw = bytes.fromhex(self.public_key_ed25519)
            except ValueError as e:
                raise ValidationError("public_key_ed25519 must be hex") from e
            if len(raw) != 32:
                raise ValidationError("Ed25519 public key must be 32 bytes")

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
        object.__setattr__(self, "resources", tuple(self.resources))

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
        _req_str(self.authority_id, "authority_id"); _req_str(self.principal_id, "principal_id")
        object.__setattr__(self, "operations", frozenset(self.operations))
        object.__setattr__(self, "resources", frozenset(self.resources))
        if not self.operations:
            raise ValidationError("authority must grant at least one operation")
        if self.budget < 0 or self.max_depth < 0 or self.max_calls < 0:
            raise ValidationError("budget/depth/calls must be >= 0")
        if self.risk_ceiling not in RISK_LEVELS:
            raise ValidationError("bad risk_ceiling")
    def is_expired(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) >= self.expires_at
    def covers(self, operation: str, resource: str | None, risk: str, cost: float = 0.0,
               now: float | None = None) -> tuple[bool, str]:
        if self.is_expired(now): return False, "authority expired"
        if operation not in self.operations: return False, "operation not granted"
        if resource is not None and self.resources and resource not in self.resources:
            return False, "resource not granted"
        if RISK_LEVELS[risk] > RISK_LEVELS[self.risk_ceiling]: return False, "risk above ceiling"
        if cost > self.budget: return False, "cost exceeds budget"
        return True, "ok"

@dataclass
class Effect:
    effect_id: str
    operation: str
    principal_id: str
    resource: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    cost: float = 0.0
    risk: str = "R1"
    idempotency_key: str = field(default_factory=lambda: uuid.uuid4().hex)
    status: str = "proposed"  # proposed|approved|executed|denied|unknown_outcome|reconciled
    created_at: float = field(default_factory=time.time)
    def __post_init__(self):
        _req_str(self.effect_id, "effect_id"); _req_str(self.operation, "operation")
        _req_str(self.principal_id, "principal_id"); _req_str(self.idempotency_key, "idempotency_key")
        if self.risk not in RISK_LEVELS: raise ValidationError("bad risk")
        if self.cost < 0: raise ValidationError("cost must be >= 0")
    def request_fingerprint(self) -> str:
        return fingerprint({"operation": self.operation, "principal_id": self.principal_id,
                            "resource": self.resource, "parameters": self.parameters,
                            "cost": self.cost, "risk": self.risk,
                            "idempotency_key": self.idempotency_key})

@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    kind: str  # receipt|signature|observation|human_attestation|test_result|anchor
    subject_id: str
    payload: dict[str, Any]
    created_at: float = field(default_factory=time.time)
    verified: bool = False
    def digest(self) -> str:
        return fingerprint({"kind": self.kind, "subject_id": self.subject_id, "payload": self.payload})
    def to_dict(self) -> dict: return asdict(self)
