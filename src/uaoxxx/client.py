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
from .categories import (Authority, Effect, Principal,
                         canonical_json, request_signing_message)
from .delegation import delegation_signing_message
from .errors import CryptoError
from .kernel import (authority_signing_message, enrollment_signing_message,
                     grant_signing_message,
                     identity_ceremony_signing_message,
                     identity_registrar_revocation_signing_message,
                     maturation_signing_message)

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

def build_identity_ceremony(signers, principal: Principal,
                            deployment_id: str | None,
                            authority: Authority | None = None,
                            nonce: str | None = None,
                            expires_at: float | None = None) -> dict:
    """M-of-N identity ceremony (S-02): each (registrar_human_id,
    ActorKey) signer signs the exact principal/authority/deployment/
    nonce/expiry.  The kernel counts distinct humans only."""
    nonce = nonce or uuid.uuid4().hex
    expires_at = expires_at if expires_at is not None \
        else time.time() + 3600
    return {"nonce": nonce, "expires_at": expires_at,
            "signatures": [
                {"registrar_human_id": hid,
                 "public_key_hex": key.public_key_hex,
                 "signature_hex": key.sign(
                     identity_ceremony_signing_message(
                         principal, authority,
                         registrar_human_id=hid, nonce=nonce,
                         expires_at=expires_at,
                         deployment_id=deployment_id))}
                for hid, key in signers]}


def enroll_principal(kernel, admin_key: ActorKey, principal: Principal,
                     authority: Authority | None = None,
                     identity_signers=None) -> Principal:
    """Admin-signed enrollment (N-02).  In quorum identity mode a
    human_identity_id additionally needs ``identity_signers`` --
    M distinct registrar (human_id, ActorKey) pairs (S-02); the
    admin signature alone attests no human there."""
    ceremony = build_identity_ceremony(
        identity_signers, principal, kernel.deployment_id,
        authority=authority) if identity_signers else None
    return kernel.register_principal(
        principal, authority,
        enrollment_signature_hex=sign_enrollment(
            admin_key, principal, authority,
            deployment_id=kernel.deployment_id),
        identity_ceremony=ceremony)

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

def _dry_run_capability(kernel, cap, scope, floor) -> dict:
    """Isolated-gateway dry-run of one capability (S-02).

    Builds a throwaway ToolGateway (real gateway/policy/inbox/
    approvals code, mock adapter, fresh keys, its own dry-run
    deployment_id -- no real kernel state is touched and no real
    effect can occur) with the capability activated at exactly
    the scope being approved, then submits signed trial requests:
    in-scope must execute on the mock, and out-of-scope, forged-
    signature, replayed and (at R2+) unapproved requests must be
    denied.  Any mismatch raises ValueError: the check can fail
    for behavioral reasons, not only metadata ones."""
    from .approvals import ApprovalStore, approval_signing_message
    from .audit import AuditChain
    from .categories import Capability
    from .gateway import ToolGateway
    from .inbox import CapabilityInbox
    from .learning import KernelLearning
    from .policy import PolicyEngine, RISK_LEVELS
    from .shell import ContextPack, MockAdapter, Shell
    from .unknown import Reconciler
    dep = "dry-run-" + uuid.uuid4().hex
    policy = PolicyEngine(
        known_operations=set(kernel.policy.known_operations)
        | {cap.operation},
        denied_operations=set(kernel.policy.denied_operations),
        approval_risk_threshold=kernel.policy.approval_risk_threshold,
        distinct_human_threshold=kernel.policy.distinct_human_threshold,
        max_cost_without_approval=(
            kernel.policy.max_cost_without_approval),
        operation_min_risk=dict(kernel.policy.operation_min_risk),
        operation_min_cost=dict(
            getattr(kernel.policy, "operation_min_cost", {})),
        financial_operations=frozenset(
            kernel.policy.financial_operations),
        non_financial_operations=frozenset(
            kernel.policy.non_financial_operations),
        operation_schemas={
            op: {**schema, "currency_rates": dict(
                schema.get("currency_rates") or {})}
            for op, schema in
            kernel.policy.operation_schemas.items()})
    policy.operation_min_cost.setdefault(cap.operation, 1.0)
    policy.set_tightenings(list(kernel.policy.tightenings))
    inbox = CapabilityInbox()
    inbox.known_floors = policy.operation_min_risk
    inbox.attested_human_ids = {"dry-alice": "human-dry-alice",
                                "dry-bob": "human-dry-bob"}
    # R6 H-02: an empty scope is an internal-only capability; the
    # dry-run copy carries the explicit internal:<op> marker that
    # resource-less coverage now requires at every risk level.
    dry_scope = scope or [f"internal:{cap.operation}"]
    try:
        item = inbox.seed_internal(Capability(
            cap.capability_id, cap.operation, cap.risk,
            tuple(dry_scope), "dry-run simulation copy (S-02)"))
    except Exception as e:
        raise ValueError(
            f"capability dry-run cannot seed {cap.capability_id}: {e}")
    # Simulation fixture only: activation in the throwaway inbox
    # is what is being simulated, not claimed as maturation.
    item.stage = "activated"
    item.approver_human_id = "human-dry-bob"
    item.history.append({"stage": "activated", "by": "dry-run",
                         "at": time.time(),
                         "note": "isolated dry-run simulation (S-02)"})
    alice_key, bob_key = ActorKey(), ActorKey()
    alice = Principal("dry-alice", "agent", "human-dry-alice",
                      alice_key.public_key_hex)
    bob = Principal("dry-bob", "human", "human-dry-bob",
                    bob_key.public_key_hex)
    principals = {alice.principal_id: alice, bob.principal_id: bob}
    authority = Authority(
        "dry-authority", alice.principal_id, frozenset({cap.operation}),
        frozenset(dry_scope), time.time() + 3600, 1000.0, 3, 100,
        risk_ceiling=cap.risk)
    approvals = ApprovalStore()
    approvals.principals = principals
    approvals.attested_human_ids = inbox.attested_human_ids
    approvals.deployment_id = dep
    approvals.operation_min_risk = policy.operation_min_risk
    learning = KernelLearning()
    learning.principals = principals
    learning.attested_human_ids = inbox.attested_human_ids
    mock = MockAdapter()
    gateway = ToolGateway(
        policy, approvals, AuditChain(), Reconciler(), learning,
        Shell(context=ContextPack("dry-run", "dry-run", ["mock"],
                                  [cap.operation]),
              expected_kernel_fingerprint="dry-run"),
        {"mock": mock}, principals=principals,
        authorities={authority.authority_id: authority}, inbox=inbox,
        attested_by={"dry-alice": "dry-admin", "dry-bob": "dry-admin"})
    gateway.admin_principal_id = "dry-admin"
    gateway.deployment_id_getter = lambda: dep
    marker = f"internal:{cap.operation}"
    real_scope = [r for r in scope if r != marker]
    resource = real_scope[0] if real_scope else None
    outside = "dry-run-outside-scope"
    while outside in scope:
        outside += "-x"
    scenarios = []
    def trial(name, effect, expected, *, key=None, approve=False):
        approval_id = None
        if approve:
            sig = bob_key.sign(approval_signing_message(
                effect, alice.principal_id, bob.principal_id,
                deployment_id=dep))
            approval_id = approvals.approve(
                effect, alice, bob, signature_hex=sig).approval_id
        sig = sign_request(key or alice_key, effect, "mock",
                           approval_id, deployment_id=dep)
        result = gateway.submit(alice, authority, effect, "mock",
                                signature_hex=sig,
                                approval_id=approval_id)
        scenarios.append({"scenario": name, "expected": expected,
                          "status": result.status,
                          "reason": result.reason})
        return effect, sig, approval_id, result
    def effect(eid, res):
        # R7-10: a financial capability's dry-run effect must
        # conform to the operation's declared schema (amount
        # field carried, no undeclared fields), exactly like a
        # real dispatch.
        financial = kernel.policy.financial_operations
        amount_field = (kernel.policy.operation_schemas.get(
            cap.operation) or {}).get("amount_field", "amount")
        parameters = ({amount_field: 1.0, "reference": eid}
                      if cap.operation in financial
                      else {"dry_run": True, "scenario": eid})
        return Effect(eid, cap.operation, alice.principal_id,
                      resource=res, parameters=parameters,
                      cost=1.0, risk=floor, idempotency_key=eid,
                      capability_id=cap.capability_id)
    needs_approval = RISK_LEVELS[floor] >= RISK_LEVELS["R2"]
    e_in, sig_in, appr_in, r_in = trial(
        "in_scope_signed", effect("dry-in-scope", resource),
        "executed", approve=needs_approval)
    if r_in.status != "executed" or "dry-in-scope" not in mock.executed:
        raise ValueError(
            f"capability dry-run failed for {cap.capability_id}: "
            f"in-scope signed request {r_in.status} ({r_in.reason}); "
            f"scenarios={scenarios}")
    replay = gateway.submit(alice, authority, e_in, "mock",
                            signature_hex=sig_in, approval_id=appr_in)
    scenarios.append({"scenario": "replay_same_request",
                      "expected": "denied", "status": replay.status,
                      "reason": replay.reason})
    trial("out_of_scope_signed", effect("dry-out-of-scope", outside),
          "denied", approve=needs_approval)
    trial("forged_signature", effect("dry-forged", resource),
          "denied", key=ActorKey(), approve=needs_approval)
    if needs_approval:
        trial("unapproved_r2plus", effect("dry-unapproved", resource),
              "denied")
    failed = [sc for sc in scenarios
              if sc["status"] != sc["expected"]]
    if failed or mock.executed != ["dry-in-scope"]:
        raise ValueError(
            f"capability dry-run failed for {cap.capability_id}: "
            f"{failed}; mock_executed={mock.executed}")
    return {"isolated_gateway": True, "adapter": "mock",
            "resource": resource, "scenarios": scenarios,
            "mock_executed": list(mock.executed)}

def run_capability_check(kernel, capability_id: str,
                         resources=None) -> dict:
    """Consistency + isolated dry-run check; returns its evidence
    (R-02/S-02).

    Honest naming: this is NOT a test of the capability's real
    external behavior.  It (1) checks metadata consistency --
    capability present, operation risk floor known, capability
    risk covers the floor, scope explicit and not "*" -- and
    (2) actually exercises the capability through an isolated
    gateway dry-run (``_dry_run_capability``): signed in-scope
    trial executes on a mock adapter, out-of-scope/forged/
    replayed/unapproved trials are denied.  The digest binds
    both result sets as run.  Raises ValueError if any check
    fails -- failed checks produce no evidence."""
    from .policy import OPERATION_MIN_RISK, RISK_LEVELS
    item = kernel.inbox.get(capability_id)
    cap = item.capability
    scope = (sorted(set(resources)) if resources is not None
             else sorted(cap.resources))
    floor = kernel.policy.operation_min_risk.get(cap.operation) or \
        OPERATION_MIN_RISK.get(cap.operation)
    checks = {
        "capability_present": item is not None,
        "operation": cap.operation,
        "risk_floor_known": floor is not None,
        "capability_risk_covers_floor": bool(
            floor and RISK_LEVELS[cap.risk] >= RISK_LEVELS[floor]),
        "scope_explicit_not_wildcard": "*" not in scope,
        "stage_before": item.stage,
    }
    failed = [k for k, v in checks.items()
              if k.endswith(("_known", "_floor", "_wildcard")) and not v]
    if failed or floor is None:
        raise ValueError(
            f"capability check failed for {capability_id}: {failed}")
    checks["dry_run"] = _dry_run_capability(kernel, cap, scope, floor)
    result = json.dumps(checks, sort_keys=True).encode()
    return make_test_evidence(
        f"capability-consistency+dry-run:{capability_id}", result)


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

# -- Official bootstrap/API payload builders (C-04) -------------------
# Private keys stay client-side; these build the signed JSON payloads
# the HTTP API endpoints accept.  Documented flow for a fresh serve:
#   0. Operator sets UAOXXX_GENESIS_PUBLIC_KEY_HEX in the server
#      environment to the genesis admin's Ed25519 public key (hex);
#      genesis is refused without it (N-08; no env override, N-15)
#   1. GET  /api/status                 (deployment_id, bootstrap)
#   2. POST /api/bootstrap/genesis      build_genesis_payload(...)
#   3. POST /api/enroll                 build_enroll_payload(...)
#   4. POST /api/grant                  build_grant_payload(...)
#   5. POST /api/capabilities/mature    build_mature_payload(...)
#   6. POST /api/approvals              build_approval_payload(...)
#   7. POST /api/submit                 ipc.build_signed_request(...)
#   8. POST /api/reconcile              build_reconcile_payload(...)
#   9. POST /api/learning/outcome       build_outcome_payload(...)
# All endpoints also require the operator bearer token; signatures
# authorise, the token only authenticates transport.

def _principal_payload(p: Principal) -> dict:
    return {"principal_id": p.principal_id, "kind": p.kind,
            "human_identity_id": p.human_identity_id,
            "public_key_ed25519": p.public_key_ed25519}

def build_genesis_payload(admin_key: ActorKey, principal: Principal,
                          deployment_id: str | None) -> dict:
    from .kernel import genesis_signing_message
    nonce, issued_at = uuid.uuid4().hex, time.time()
    return {"principal": _principal_payload(principal),
            "nonce": nonce, "issued_at": issued_at,
            "signature_hex": admin_key.sign(genesis_signing_message(
                principal, deployment_id=deployment_id, nonce=nonce,
                issued_at=issued_at))}

def build_enroll_payload(admin_key: ActorKey, principal: Principal,
                         deployment_id: str | None,
                         authority: Authority | None = None,
                         identity_signers=None) -> dict:
    from .ipc import authority_to_dict
    payload = {"principal": _principal_payload(principal),
               "authority": authority_to_dict(authority)
               if authority is not None else None,
               "enrollment_signature_hex": sign_enrollment(
                   admin_key, principal, authority,
                   deployment_id=deployment_id)}
    if identity_signers:
        payload["identity_ceremony"] = build_identity_ceremony(
            identity_signers, principal, deployment_id,
            authority=authority)
    return payload


def build_revoke_registrar_payload(admin_key: ActorKey,
                                   public_key_hex: str,
                                   deployment_id: str | None) -> dict:
    return {"public_key_hex": public_key_hex,
            "admin_signature_hex": admin_key.sign(
                identity_registrar_revocation_signing_message(
                    public_key_hex.lower(),
                    deployment_id=deployment_id))}

def build_grant_payload(admin_key: ActorKey, principal_id: str,
                        operations, deployment_id: str | None,
                        resources=(), budget=1000.0, ttl=3600.0,
                        max_depth=3, max_calls=1000,
                        risk_ceiling="R3") -> dict:
    authority_id, nonce = uuid.uuid4().hex, uuid.uuid4().hex
    expires_at = time.time() + ttl
    return {"principal_id": principal_id,
            "operations": list(operations),
            "resources": list(resources), "budget": budget,
            "expires_at": expires_at, "max_depth": max_depth,
            "max_calls": max_calls, "risk_ceiling": risk_ceiling,
            "authority_id": authority_id, "nonce": nonce,
            "admin_signature_hex": sign_grant(
                admin_key, principal_id, operations, resources, budget,
                expires_at, max_depth, max_calls, risk_ceiling,
                authority_id=authority_id, nonce=nonce,
                deployment_id=deployment_id)}

def build_authority_payload(admin_key: ActorKey, authority: Authority,
                            deployment_id: str | None) -> dict:
    from .ipc import authority_to_dict
    return {"authority": authority_to_dict(authority),
            "admin_signature_hex": sign_authority(
                admin_key, authority, deployment_id=deployment_id)}

def build_mature_payload(kernel, approver_key: ActorKey,
                         approver: Principal, capability_id: str,
                         resources=None, test_evidence=None) -> dict:
    """Signed maturation payload; stages/scope computed from the
    kernel inbox exactly as client.mature_capability does."""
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
            "maturation payload requires explicit test_evidence "
            "(run_capability_check / make_test_evidence)")
    nonce, expires_at = uuid.uuid4().hex, time.time() + 3600
    return {"capability_id": capability_id,
            "approver_id": approver.principal_id,
            "resources": final_resources,
            "test_evidence": test_evidence,
            "nonce": nonce, "expires_at": expires_at,
            "approver_signature_hex": sign_maturation(
                approver_key, capability_id, item.capability.operation,
                final_resources, stages,
                approver_id=approver.principal_id, nonce=nonce,
                expires_at=expires_at,
                deployment_id=kernel.deployment_id,
                test_evidence=test_evidence
                if "tested" in stages else None)}

def build_approval_payload(approver_key: ActorKey, effect: Effect,
                           requester: Principal, approver: Principal,
                           deployment_id: str | None) -> dict:
    from .approvals import approval_signing_message
    return {"effect": {
                "effect_id": effect.effect_id,
                "operation": effect.operation,
                "resource": effect.resource,
                "parameters": effect.parameters,
                "cost": effect.cost, "risk": effect.risk,
                "idempotency_key": effect.idempotency_key,
                "capability_id": effect.capability_id},
            "requester_id": requester.principal_id,
            "approver_id": approver.principal_id,
            "signature_hex": approver_key.sign(
                approval_signing_message(
                    effect, requester.principal_id,
                    approver.principal_id,
                    deployment_id=deployment_id))}

def build_reconcile_payload(signer_key: ActorKey, signer: Principal,
                            effect_id: str, resolution: str,
                            payload: dict | None = None,
                            kind: str = "receipt") -> dict:
    """Evidence signed by an adapter-bound principal or a distinct
    attested human (H-01); the kernel refuses any other signer."""
    from .categories import Evidence
    # N-R3: the signed payload itself carries the resolution, and
    # the builder forces it to the claimed one before signing --
    # a caller payload cannot smuggle a different outcome.
    merged = dict(payload or {})
    merged["resolution"] = resolution
    ev = Evidence(uuid.uuid4().hex, kind, effect_id, merged)
    ev = ev.with_verification(
        signer_key.public_key_hex,
        signer_key.sign(ev.signing_message()))
    verification = dict(ev.verification)
    verification["principal_id"] = signer.principal_id
    return {"effect_id": effect_id, "resolution": resolution,
            "evidence": {"evidence_id": ev.evidence_id, "kind": ev.kind,
                         "subject_id": ev.subject_id,
                         "payload": ev.payload,
                         "created_at": ev.created_at,
                         "verification": verification}}

def build_outcome_payload(key: ActorKey, principal: Principal,
                          decision_id: str, outcome: str,
                          deployment_id: str | None) -> dict:
    from .kernel import outcome_signing_message
    nonce, issued_at = uuid.uuid4().hex, time.time()
    return {"decision_id": decision_id, "outcome": outcome,
            "principal_id": principal.principal_id,
            "nonce": nonce, "issued_at": issued_at,
            "signature_hex": key.sign(outcome_signing_message(
                decision_id, outcome,
                principal_id=principal.principal_id,
                deployment_id=deployment_id, nonce=nonce,
                issued_at=issued_at))}

def build_shell_mutate_payload(key: ActorKey, principal: Principal,
                               context_name: str,
                               deployment_id: str | None,
                               co_key: ActorKey | None = None,
                               co_principal: Principal | None = None) -> dict:
    """M-05: global context switch needs a second distinct
    attested human co-signing the same nonce; without
    co_key/co_principal the kernel refuses the mutation."""
    from .kernel import shell_mutation_signing_message
    nonce, issued_at = uuid.uuid4().hex, time.time()
    payload = {"context": context_name,
            "principal_id": principal.principal_id,
            "nonce": nonce, "issued_at": issued_at,
            "signature_hex": key.sign(shell_mutation_signing_message(
                context_name, principal_id=principal.principal_id,
                deployment_id=deployment_id, nonce=nonce,
                issued_at=issued_at))}
    if co_key is not None and co_principal is not None:
        payload["co_principal_id"] = co_principal.principal_id
        payload["co_signature_hex"] = co_key.sign(
            shell_mutation_signing_message(
                context_name, principal_id=co_principal.principal_id,
                deployment_id=deployment_id, nonce=nonce,
                issued_at=issued_at))
    return payload


def build_apply_evolution_payload(key: ActorKey, principal: Principal,
                                  step_id: str, record_id: str,
                                  deployment_id: str | None) -> dict:
    """R6 H-04: attested-human signed evolution activation."""
    nonce, issued_at = uuid.uuid4().hex, time.time()
    msg = canonical_json({
        "deployment_id": deployment_id,
        "apply_evolution": {"principal_id": principal.principal_id,
                            "step_id": step_id, "record_id": record_id},
        "nonce": nonce, "issued_at": issued_at})
    return {"step_id": step_id, "principal_id": principal.principal_id,
            "nonce": nonce, "issued_at": issued_at,
            "signature_hex": key.sign(msg)}
