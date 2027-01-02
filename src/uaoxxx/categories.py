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
    try:
        out = float(v)
    except OverflowError:
        raise ValidationError(
            f"{name} must be finite (overflow rejected)") from None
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

def _check_finite_tree(obj: Any, name: str, _depth: int = 0) -> None:
    # Reviewer break (ed.7 review): unbounded recursion turned a
    # deeply nested structure into RecursionError, escaping the
    # ValidationError surface every caller fail-closes on.
    if _depth > 200:
        raise ValidationError(f"{name} nested too deeply")
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValidationError(f"{name} contains a non-finite number")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValidationError(f"{name} keys must be strings")
            _check_finite_tree(v, name, _depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_finite_tree(v, name, _depth + 1)

def _jcs_number(v: float) -> str:
    """ECMAScript Number::toString, as RFC 8785 section 3.2.2.3
    requires (audit ed.7 R-04: the contracts declare RFC8785-JCS,
    so canonical_json must actually be JCS, not json.dumps)."""
    if v == 0:
        return "0"  # also -0.0
    sign = "-" if v < 0 else ""
    r = repr(abs(v))  # shortest round-trip digits, as in JS engines
    if "e" in r or "E" in r:
        mant, exp = r.lower().split("e")
        exp10 = int(exp)
    else:
        mant, exp10 = r, 0
    if "." in mant:
        ip, fp = mant.split(".")
        digits = ip + fp
        exp10 -= len(fp)
    else:
        digits = mant
    digits = digits.lstrip("0")
    trimmed = digits.rstrip("0")
    exp10 += len(digits) - len(trimmed)
    digits = trimmed
    k = len(digits)
    n = k + exp10  # value == digits * 10^(n-k), ES spec variables
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        mant_out = digits if k == 1 else digits[0] + "." + digits[1:]
        e = n - 1
        out = mant_out + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


_JCS_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
                "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        esc = _JCS_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            # Lone surrogate: not valid I-JSON; escaping it is
            # non-idempotent across reparse (reviewer break).
            raise ValidationError(
                "canonical_json: lone surrogate in string")
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs(obj: Any, _depth: int = 0) -> str:
    if _depth > 200:
        raise ValidationError("canonical_json: nested too deeply")
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int):
        # JCS numbers are IEEE-754 doubles; ints beyond the exact
        # integer range serialize as the double they denote.
        if abs(obj) <= 9007199254740991:
            return str(obj)
        try:
            return _jcs_number(float(obj))
        except OverflowError:
            raise ValidationError(
                "canonical_json: integer beyond IEEE-754 range")
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValidationError(
                "canonical_json: non-finite number (NaN/Inf rejected)")
        return _jcs_number(obj)
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_jcs(v, _depth + 1) for v in obj) + "]"
    if isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise ValidationError(
                    "canonical_json: object keys must be strings")
        # RFC 8785 3.2.3: sort by UTF-16 code units, not code points.
        keys = sorted(obj, key=lambda s: s.encode(
            "utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            _jcs_string(key) + ":" + _jcs(obj[key], _depth + 1) for key in keys) + "}"
    raise ValidationError(
        f"canonical_json: unsupported type {type(obj).__name__}")


def canonical_json(obj: Any) -> bytes:
    """RFC 8785 (JCS) canonical JSON bytes (audit ed.7 R-04).

    Previously json.dumps(sort_keys=True), which differs from JCS
    for integral floats (1.0 vs 1) and non-BMP keys (code-point vs
    UTF-16 order) while the exported contracts declared
    RFC8785-JCS.  Signatures/hashes over payloads containing such
    values change with this fix; payloads without them are
    byte-identical.  Training-data digests use training.data's own
    canonical() and are unaffected."""
    return _jcs(obj).encode("utf-8")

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
    def _fingerprint_obj(self) -> dict:
        return {
            "authority_id": self.authority_id,
            "principal_id": self.principal_id,
            "operations": sorted(self.operations),
            "resources": sorted(self.resources),
            "expires_at": self.expires_at, "budget": self.budget,
            "max_depth": self.max_depth, "max_calls": self.max_calls,
            "risk_ceiling": self.risk_ceiling}

    def authority_fingerprint(self) -> str:
        return fingerprint(self._fingerprint_obj())

    def authority_fingerprint_legacy(self) -> str:
        """Pre-ed.7 fingerprint, for VERIFYING persisted signatures
        only (ed.7 review: rebuilding it from the JCS message lost
        the integral-float .0, so legacy signatures never matched)."""
        return hashlib.sha256(canonical_json_legacy(
            self._fingerprint_obj())).hexdigest()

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
        return fingerprint(self._fingerprint_obj())

    def _fingerprint_obj(self) -> dict:
        require_finite(self.cost, "cost", minimum=0.0)
        _check_finite_tree(self.parameters, "parameters")
        return {"operation": self.operation,
                "principal_id": self.principal_id,
                "resource": self.resource,
                "parameters": self.parameters,
                "cost": self.cost, "risk": self.risk,
                "capability_id": self.capability_id,
                "idempotency_key": self.idempotency_key}

    def request_fingerprint_legacy(self) -> str:
        """Pre-ed.7 request fingerprint, verify-only (see
        Authority.authority_fingerprint_legacy)."""
        return hashlib.sha256(canonical_json_legacy(
            self._fingerprint_obj())).hexdigest()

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


def canonical_json_legacy(obj: Any, *, ensure_ascii: bool = False) -> bytes:
    """Pre-ed.7 canonical form (json.dumps sort_keys), for VERIFYING
    artifacts signed/hashed before the JCS fix only: audit-chain
    entries, anchor/HWM HMACs, grant provenance, and weights
    manifests (training signer uses ensure_ascii=True).  Never sign
    new material with this."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=ensure_ascii,
                      allow_nan=False).encode()
