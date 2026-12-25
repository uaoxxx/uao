"""Actor-side signing + registered-authority lookup helpers.

Deliberately outside the kernel: private keys never enter kernel modules.
Used by CLI/IPC/API clients and tests.

Assumed kernel interface (audit fix, parallel kernel track):
  * ``Kernel.register_principal(principal, authority)`` registers the
    principal *and* its authority; ``authority`` may be optional.
  * The kernel keeps a registry of granted authorities, exposed as
    ``kernel.authorities`` (dict authority_id -> Authority, dict
    principal_id -> Authority/[Authority], or a list/set of Authority)
    and/or a lookup method ``authorities_for`` / ``authority_for`` /
    ``get_authority`` / ``get_authorities``.
Transports (IPC/API) must only ever use an authority found in that
registry for the authenticated principal; they never mint one (I-01).
The helpers below read whichever of those shapes exists and fail closed
(empty result) when none does -- they never fall back to granting.
"""
from __future__ import annotations
import inspect
from .categories import Authority, Principal
from .errors import CryptoError

class ActorKey:
    def __init__(self, private_bytes: bytes | None = None):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError as e:
            raise CryptoError("cryptography unavailable") from e
        self._serialization = serialization
        self._key = (Ed25519PrivateKey.from_private_bytes(private_bytes)
                     if private_bytes else Ed25519PrivateKey.generate())
    @property
    def public_key_hex(self) -> str:
        return self._key.public_key().public_bytes(
            self._serialization.Encoding.Raw,
            self._serialization.PublicFormat.Raw).hex()
    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()

def _as_authorities(value) -> list[Authority]:
    if value is None:
        return []
    if isinstance(value, Authority):
        return [value]
    if isinstance(value, dict):
        out: list[Authority] = []
        for v in value.values():
            out.extend(_as_authorities(v))
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        out = []
        for v in value:
            out.extend(_as_authorities(v))
        return out
    return []

def registered_authorities(kernel, principal_id: str) -> list[Authority]:
    """Authorities the *kernel* has registered for ``principal_id``.

    Read-only: never creates, grants, or widens an authority. Returns []
    when the kernel exposes no registry (fail closed for callers).
    """
    found: list[Authority] = []
    for name in ("authorities_for", "get_authorities", "authority_for", "get_authority"):
        fn = getattr(kernel, name, None)
        if callable(fn):
            try:
                found.extend(_as_authorities(fn(principal_id)))
            except TypeError:
                pass  # wrong arity: not the lookup we assumed; keep looking
    for attr in ("authorities", "principal_authorities", "authority_registry"):
        found.extend(_as_authorities(getattr(kernel, attr, None)))
    seen: set[str] = set()
    out: list[Authority] = []
    for a in found:
        if a.principal_id != principal_id or a.authority_id in seen:
            continue
        seen.add(a.authority_id)
        out.append(a)
    return out

def select_registered_authority(kernel, principal_id: str, operation: str,
                                resource: str | None, risk: str,
                                cost: float) -> Authority | None:
    """Pick a registered authority covering the request, else any registered
    one (so the gateway/policy can deny + audit), else None."""
    candidates = registered_authorities(kernel, principal_id)
    for a in candidates:
        try:
            ok, _ = a.covers(operation, resource, risk, cost)
        except Exception:
            ok = False
        if ok:
            return a
    return candidates[0] if candidates else None

def register_principal_with_authority(kernel, principal: Principal,
                                      authority: Authority | None = None) -> Principal:
    """Register via the expected ``register_principal(principal, authority)``
    interface, tolerating the legacy one-argument form. When the kernel
    does not itself record the authority in a registry, record the exact
    authority object handed in (never a newly minted/widened one)."""
    fn = kernel.register_principal
    try:
        params = [p for p in inspect.signature(fn).parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                                p.VAR_POSITIONAL)]
        takes_authority = any(p.kind == p.VAR_POSITIONAL for p in params) or len(params) >= 2
    except (TypeError, ValueError):
        takes_authority = False
    result = fn(principal, authority) if takes_authority else fn(principal)
    registered = result if isinstance(result, Principal) else principal
    if authority is not None and not registered_authorities(kernel, principal.principal_id):
        registry = getattr(kernel, "authorities", None)
        if isinstance(registry, dict):
            registry[authority.authority_id] = authority
        elif isinstance(registry, list):
            registry.append(authority)
        elif registry is None:
            kernel.authorities = {authority.authority_id: authority}
    return registered
