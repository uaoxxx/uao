"""Actor-side signing + registered-authority lookup helpers.

Deliberately outside the kernel: private keys never enter kernel modules.
Used by CLI/IPC/API clients and tests.

Enrollment/grant/delegation/request signing helpers (N-01/N-02/N-10)
live here because they need private keys: the admin key signs
enrollments and grants, a parent authority owner signs delegation
links, and a requester signs the full request.  The kernel only
verifies.  Transports (IPC/API) must only ever use an authority found
in the kernel registry for the authenticated principal; they never
mint one (I-01), and these helpers never mutate a registry directly.
"""
from __future__ import annotations
import hashlib, json, time, uuid
from .categories import Authority, Effect, Principal, request_signing_message
from .delegation import delegation_signing_message
from .errors import CryptoError
from .kernel import (authority_signing_message, enrollment_signing_message,
                     grant_signing_message, maturation_signing_message)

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

def sign_enrollment(admin_key: ActorKey, principal: Principal,
                    authority: Authority | None = None,
                    deployment_id: str | None = None) -> str:
    return admin_key.sign(enrollment_signing_message(
        principal, authority, deployment_id=deployment_id))

def sign_authority(admin_key: ActorKey, authority: Authority,
                   deployment_id: str | None = None) -> str:
    return admin_key.sign(authority_signing_message(
        authority, deployment_id=deployment_id))

def sign_grant(admin_key: ActorKey, principal_id: str, operations,
               resources=(), budget=1000.0, expires_at=None, max_depth=3,
               max_calls=1000, risk_ceiling="R3", *,
               authority_id: str, nonce: str,
               deployment_id: str | None = None) -> str:
    """Admin signature over one exact grant (P-01/R-01): deployment,
    authority_id, single-use nonce and absolute expires_at inside."""
    return admin_key.sign(grant_signing_message(
        principal_id, operations, resources, budget, expires_at,
        max_depth, max_calls, risk_ceiling,
        authority_id=authority_id, nonce=nonce,
        deployment_id=deployment_id))

def enroll_principal(kernel, admin_key: ActorKey, principal: Principal,
                     authority: Authority | None = None) -> Principal:
    """Admin-signed enrollment (N-02); attests human_identity_id."""
    return kernel.register_principal(
        principal, authority,
        enrollment_signature_hex=sign_enrollment(
            admin_key, principal, authority,
            deployment_id=kernel.deployment_id))

def grant_authority(kernel, admin_key: ActorKey, principal_id: str,
                    operations, resources=(), budget=1000.0, ttl=3600.0,
                    max_depth=3, max_calls=1000,
                    risk_ceiling="R3") -> Authority:
    """Admin-signed grant (N-02/P-01).

    Mints a fresh authority_id and single-use nonce and an absolute
    expires_at (now + ttl), signs exactly those, and presents them;
    the kernel consumes the nonce once, so this signature can never
    be replayed to mint another authority."""
    authority_id = uuid.uuid4().hex
    nonce = uuid.uuid4().hex
    expires_at = time.time() + ttl
    return kernel.grant(
        principal_id, operations, resources=resources, budget=budget,
        max_depth=max_depth, max_calls=max_calls,
        risk_ceiling=risk_ceiling, authority_id=authority_id,
        nonce=nonce, expires_at=expires_at,
        admin_signature_hex=sign_grant(
            admin_key, principal_id, operations, resources, budget,
            expires_at, max_depth, max_calls, risk_ceiling,
            authority_id=authority_id, nonce=nonce,
            deployment_id=kernel.deployment_id))

def sign_delegation_link(parent_owner_key: ActorKey, parent: Authority,
                         child: Authority,
                         deployment_id: str | None = None) -> str:
    """Parent owner signs one delegation link (N-01/R-01)."""
    return parent_owner_key.sign(delegation_signing_message(
        parent, child, deployment_id=deployment_id))

def sign_request(key: ActorKey, effect: Effect, adapter_name: str = "mock",
                 approval_id: str | None = None, delegation_chain=None,
                 delegation_signatures=None,
                 deployment_id: str | None = None) -> str:
    """Requester signature over the full request (N-10/R-01).
    ``deployment_id`` must be the target kernel's (status() /
    kernel.deployment_id); another deployment refuses it."""
    return key.sign(request_signing_message(
        effect, adapter_name, approval_id, delegation_chain,
        delegation_signatures, deployment_id=deployment_id))

def register_principal_with_authority(kernel, principal: Principal,
                                      authority: Authority | None = None,
                                      *, genesis: bool = False,
                                      admin_key: ActorKey | None = None
                                      ) -> Principal:
    """Register a principal (genesis, or admin-signed enrollment).

    No registry mutation fallback: if the kernel refuses, so do we."""
    if genesis:
        return kernel.register_principal(principal, authority, genesis=True)
    if admin_key is None:
        raise CryptoError(
            "enrollment requires the admin key (N-02); "
            "pass admin_key= or genesis=True for the first principal")
    return enroll_principal(kernel, admin_key, principal, authority)


def make_test_evidence(test_id: str, result: bytes | str) -> dict:
    """Shaped caller test evidence for inbox maturation (Q-03).

    The digest binds the exact result/log bytes the caller claims
    the test produced; the kernel validates shape/digest only and
    cannot prove the external run happened."""
    raw = result.encode() if isinstance(result, str) else result
    return {"passed": True, "test_id": test_id,
            "result_sha256": hashlib.sha256(raw).hexdigest(),
            "recorded_at": time.time()}

def run_capability_check(kernel, capability_id: str,
                         resources=None) -> dict:
    """Actually run the pre-maturation check and return its evidence
    (R-02): verifies the capability exists in the inbox, its
    operation has a kernel risk floor, the capability risk covers
    that floor, and the scope being approved is explicit and not
    "*".  The digest binds the check outcomes as run, not merely
    the identifiers.  Raises ValueError if a check fails -- failed
    checks produce no evidence."""
    from .policy import OPERATION_MIN_RISK, RISK_LEVELS
    item = kernel.inbox.get(capability_id)
    cap = item.capability
    scope = (sorted(set(resources)) if resources is not None
             else sorted(cap.resources))
    floor = kernel.policy.operation_min_risk.get(cap.operation) or \
        OPERATION_MIN_RISK.get(cap.operation)
    checks = {
        "capability_present": True,
        "operation": cap.operation,
        "risk_floor_known": floor is not None,
        "capability_risk_covers_floor": bool(
            floor and RISK_LEVELS[cap.risk] >= RISK_LEVELS[floor]),
        "scope_explicit_not_wildcard": "*" not in scope,
        "stage_before": item.stage,
    }
    failed = [k for k, v in checks.items()
              if k.endswith(("_known", "_floor", "_wildcard")) and not v]
    if failed:
        raise ValueError(
            f"capability check failed for {capability_id}: {failed}")
    result = json.dumps(checks, sort_keys=True).encode()
    return make_test_evidence(
        f"capability-check:{capability_id}", result)

def sign_maturation(approver_key: ActorKey, capability_id: str,
                    operation: str, resources, stages, *,
                    approver_id: str, nonce: str,
                    expires_at: float,
                    deployment_id: str | None = None,
                    test_evidence: dict | None = None) -> str:
    """Attested human approver signs one exact maturation
    (Q-01/R-01/R-03): deployment and test evidence inside."""
    return approver_key.sign(maturation_signing_message(
        capability_id, operation, resources, stages,
        approver_id=approver_id, nonce=nonce, expires_at=expires_at,
        deployment_id=deployment_id, test_evidence=test_evidence))

def mature_capability(kernel, approver_key: ActorKey, approver: Principal,
                      capability_id: str, resources=None,
                      test_evidence: dict | None = None):
    """Signed capability maturation (Q-01/Q-03/R-02).

    Computes the stages to traverse and final scope from the kernel
    inbox, mints a single-use nonce + absolute expiry, signs with
    the approver's real key (deployment + evidence inside the
    signature), and presents it.  ``test_evidence`` is REQUIRED
    whenever the ``tested`` stage will be traversed: this helper
    invents none (R-02).  Pass evidence from a check/test actually
    run -- e.g. ``run_capability_check(kernel, capability_id,
    resources)`` or ``make_test_evidence(name, real_result_bytes)``.
    Re-scoping an already-activated capability traverses no tested
    stage and needs no evidence."""
    from .inbox import NEXT_STAGE
    item = kernel.inbox.get(capability_id)
    final_resources = (sorted(set(resources)) if resources is not None
                       else sorted(item.capability.resources))
    stages, stage = [], item.stage
    while NEXT_STAGE.get(stage) is not None:
        stage = NEXT_STAGE[stage]
        stages.append(stage)
    if "tested" in stages and test_evidence is None:
        raise ValueError(
            "mature_capability requires explicit test_evidence from "
            "a check actually run (R-02); this helper invents none. "
            "Pass run_capability_check(...) or make_test_evidence("
            "name, real_result_bytes)")
    nonce, expires_at = uuid.uuid4().hex, time.time() + 3600
    return kernel.mature_capability(
        capability_id, approver, resources=resources,
        test_evidence=test_evidence,
        approver_signature_hex=sign_maturation(
            approver_key, capability_id, item.capability.operation,
            final_resources, stages, approver_id=approver.principal_id,
            nonce=nonce, expires_at=expires_at,
            deployment_id=kernel.deployment_id,
            test_evidence=test_evidence if "tested" in stages else None),
        nonce=nonce, expires_at=expires_at)
