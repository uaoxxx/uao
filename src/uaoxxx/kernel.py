"""Kernel assembly: wires the immutable core. The kernel holds public keys
only; it cannot sign as any human.

Trust root / enrollment (N-02): registration is NOT open.  The first
principal is an explicit *genesis admin* (``genesis_admin=`` at boot or
``register_principal(..., genesis=True)``) and must hold an Ed25519 key;
that admin is the documented trust root of this deployment.  Every
later enrollment, authority registration and grant requires the
admin's Ed25519 signature over the exact object being registered --
which is also the attestation of any ``human_identity_id`` it carries.
A self-claimed human with a self-held key therefore cannot approve
R3: approvals require attested identities (see approvals.py).  Who
holds the admin key / attests humans in a real deployment (owner key,
IdP, HSM) is an owner decision; the kernel only verifies signatures.

Role separation (P-02): the genesis admin is the trust root and
NOT an executor -- the gateway refuses every effect requested by
the admin principal, at any risk.  The admin therefore cannot
enroll a sock-puppet "independent human" and approve its own R3
request: it has no requests.  Symmetrically, an R3 approver whose
human identity was attested by the requester is refused.  In a
deployment the admin key, requester keys and approver humans must
be held by different parties; who attests humans (owner/IdP/HSM)
remains an owner decision.

Grants (P-01/P-03): an admin grant signature covers a unique
``authority_id``, a single-use ``nonce`` and an absolute
``expires_at``.  The kernel consumes the nonce exactly once
(durably, when a state store is configured) and refuses replay of
the same signature -- no fresh authority, no fresh expiry.  Every
grant, authority registration, enrollment and attestation is
recorded in the audit chain.

Durable gateway state (N-03/P-04): pass ``state_path=`` (or set
``UAOXXX_STATE_PATH``) to persist consumed fingerprints/idempotency
keys, cumulative authority usage and consumed grant nonces in
SQLite across restarts.  The official CLI/API run paths default to
``default_state_path()``; ephemeral in-memory state there requires
an explicit ``--ephemeral`` opt-in with a warning.  A programmatic
``Kernel()`` without ``state_path`` remains in-memory and
``status()`` says so (``durable_state: False``).

Capability inbox (N-05/P-05/Q-01..Q-03): built-in R2/R3 operations
seed only as ``proposed`` and must mature through the inbox before
executing; only R0/R1 built-ins seed activated, with restricted
resource scope.  Maturation approval is cryptographic: the distinct
attested human approver (never the genesis admin) signs the full
maturation message (capability, operation, exact resources, stages,
single-use nonce, expiry) with their registered Ed25519 key, and
the ``tested`` stage requires shaped caller test evidence.  Passing
the approver's public Principal object approves nothing, there is
no public unaudited ``inbox.advance`` path, and every maturation
and refusal is audited with the signature digest.

Deployment binding (R-01/S-01): every signature the kernel
verifies -- enrollment/attestation, authority registration,
grants, delegation links, approvals, execution requests,
capability maturation -- covers this deployment's
``deployment_id``, announced in ``status()`` with its source.
Official run paths (CLI serve/demo/status, API via CLI serve,
docker-compose) either configure it explicitly
(``--deployment-id`` / ``UAOXXX_DEPLOYMENT_ID``) or generate a
random one once and persist it in the durable state store, so
two deployments sharing one genesis admin key still refuse each
other's signatures.  Only a programmatic ``Kernel()`` with no
explicit id and no state store falls back to deriving the id
from the genesis admin's public key -- and that fallback is a
declared limit, announced as ``deployment_id_source:
derived_admin_key_fallback`` with a warning in ``status()``:
two such kernels sharing the admin key share the id and DO
accept each other's signatures.  The unqualified claim "a
signature for one deployment is refused in another" is true
only for explicit or persisted ids (or different admin keys).
Signature expiry is capped (R-05): grant and maturation approvals
expire at most ``MAX_SIGNATURE_TTL_SECONDS`` (7 days) out.

Declared limits (Q-05/Q-06): the trust model has one root -- a
genesis admin who enrolls a requester and a sock-puppet human can
still complete an R3 flow; approver independence is only as real
as the separation of key holders, an owner decision.  Read-only
registry views and private-by-convention internals stop accidents,
not in-process code: Python internals are not a security boundary.

Registries (P-06): ``principals``/``authorities`` are read-only
views (MappingProxyType) over private registries; direct writes
from in-process code raise instead of silently enrolling anyone.
"""
from __future__ import annotations
import hashlib, os, time, uuid
from types import MappingProxyType
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import (Authority, Capability, Principal, canonical_json,
                         require_finite)
from .crypto import verify_ed25519
from .errors import ValidationError
from .gateway import ToolGateway
from .inbox import CapabilityInbox
from .kernel_lock import KERNEL_ABI, kernel_fingerprint
from .learning import KernelLearning
from .evolution import EvolutionEngine, MetricTracker
from .policy import OPERATION_MIN_RISK, PolicyEngine
from .shell import Shell, default_adapters
from .store import GatewayStateStore
from .unknown import Reconciler

DEFAULT_OPERATIONS = ("echo", "read", "list", "write", "update", "approve",
                      "pay", "transfer", "delete", "purge", "revoke",
                      "execute", "deploy", "notify", "actuate", "issue",
                      "complete", "embed", "delegate")

def _principal_dict(p: Principal) -> dict:
    return {"principal_id": p.principal_id, "kind": p.kind,
            "human_identity_id": p.human_identity_id,
            "public_key_ed25519": p.public_key_ed25519}

MAX_SIGNATURE_TTL_SECONDS = 7 * 24 * 3600  # R-05 expiry cap

def derive_deployment_id(admin_public_key_hex: str) -> str:
    """Fallback deployment id derived from the genesis admin key.

    S-01: programmatic use only (no explicit id, no state store).
    Two deployments sharing the admin key derive the SAME id and
    accept each other's signatures; official run paths persist a
    random id in the state store instead (see module docstring)."""
    return "dep-" + hashlib.sha256(
        ("uaoxxx-deployment:" + admin_public_key_hex).encode()
    ).hexdigest()[:32]

def enrollment_signing_message(principal: Principal,
                               authority: Authority | None = None,
                               deployment_id: str | None = None) -> bytes:
    """Bytes the admin signs to enroll a principal (+optional authority).

    Signing this attests the principal's fields, including any
    human_identity_id, and the exact authority if one is carried.
    R-01: bound to ``deployment_id``."""
    return canonical_json({
        "deployment_id": deployment_id,
        "enroll_principal": _principal_dict(principal),
        "authority_fingerprint": authority.authority_fingerprint()
        if authority is not None else None})

def authority_signing_message(authority: Authority,
                              deployment_id: str | None = None) -> bytes:
    """Bytes the admin signs to register an authority (N-02/R-01)."""
    return canonical_json({
        "deployment_id": deployment_id,
        "register_authority": authority.authority_fingerprint(),
        "principal_id": authority.principal_id})

def grant_signing_message(principal_id: str, operations, resources=(),
                          budget=1000.0, expires_at=None, max_depth=3,
                          max_calls=1000, risk_ceiling="R3", *,
                          authority_id: str, nonce: str,
                          deployment_id: str | None = None) -> bytes:
    """Bytes the admin signs to grant one specific authority (P-01).

    The signature covers the exact ``authority_id`` being issued, a
    single-use ``nonce`` the kernel consumes once, and the absolute
    ``expires_at`` -- so a captured grant signature cannot be
    replayed to mint fresh authorities with fresh expiry, which is
    what the old ttl-based message allowed."""
    if not authority_id or not nonce:
        raise ValidationError(
            "grant requires authority_id and nonce (P-01)")
    if expires_at is None:
        raise ValidationError(
            "grant requires absolute expires_at (P-01)")
    return canonical_json({
        "deployment_id": deployment_id,
        "grant_authority": {
            "authority_id": authority_id, "nonce": nonce,
            "principal_id": principal_id,
            "operations": sorted(operations),
            "resources": sorted(resources),
            "budget": float(budget),
            "expires_at": float(expires_at),
            "max_depth": max_depth, "max_calls": max_calls,
            "risk_ceiling": risk_ceiling}})

def default_state_path() -> str:
    """Official-run-path durable state location (P-04).

    ``UAOXXX_STATE_PATH`` wins; otherwise
    ``$XDG_STATE_HOME/uaoxxx/gateway-state.sqlite3`` or
    ``~/.local/state/uaoxxx/gateway-state.sqlite3``."""
    env = os.environ.get("UAOXXX_STATE_PATH")
    if env:
        return env
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "uaoxxx", "gateway-state.sqlite3")

def maturation_signing_message(capability_id: str, operation: str,
                               resources, stages, *,
                               approver_id: str, nonce: str,
                               expires_at: float,
                               deployment_id: str | None = None,
                               test_evidence: dict | None = None) -> bytes:
    """Bytes the attested human approver signs to mature a capability
    (Q-01/R-01/R-03): deployment, exact capability/operation/resource
    scope, the stages being traversed, the test evidence being
    attested, a single-use nonce and an absolute expiry.  A captured
    signature cannot be replayed, re-scoped, moved to another
    deployment, or re-pointed at different evidence."""
    if not nonce:
        raise ValidationError("maturation requires a nonce (Q-01)")
    if expires_at is None:
        raise ValidationError(
            "maturation requires absolute expires_at (Q-01)")
    return canonical_json({
        "deployment_id": deployment_id,
        "mature_capability": {
            "capability_id": capability_id, "operation": operation,
            "resources": sorted(resources), "stages": list(stages),
            "approver_id": approver_id, "nonce": nonce,
            "expires_at": expires_at,
            "test_evidence": test_evidence}})

def official_kernel(state_path: str | None = None,
                    deployment_id: str | None = None,
                    ephemeral: bool = False, **kwargs) -> "Kernel":
    """Kernel for official run paths (CLI serve/demo/status, API
    embedders, docker-compose entrypoint) -- S-01/P-04.

    Durable by default: ``state_path`` defaults to
    ``default_state_path()`` and the deployment_id is explicit
    (arg/env) or generated once and persisted in that state
    store, never derived from the admin key.  ``ephemeral=True``
    is the explicit opt-in to in-memory state; with no explicit
    deployment_id a random per-process id is generated (never
    the admin-key derivation), so two ephemeral environments
    sharing an admin key still refuse each other's signatures --
    at the declared cost that signatures do not survive restart.
    """
    if ephemeral:
        dep = deployment_id or os.environ.get("UAOXXX_DEPLOYMENT_ID") \
            or ("dep-ephemeral-" + uuid.uuid4().hex)
        return Kernel(deployment_id=dep, **kwargs)
    return Kernel(state_path=state_path or default_state_path(),
                  deployment_id=deployment_id, **kwargs)

class Kernel:
    abi = KERNEL_ABI
    def __init__(self, operations=DEFAULT_OPERATIONS,
                 anchor_path: str | None = None,
                 state_path: str | None = None,
                 genesis_admin: Principal | None = None,
                 deployment_id: str | None = None):
        # R-01/S-01: explicit deployment id wins (arg, then env).
        # With a state store it is persisted (or a random one is
        # generated and persisted) below; only without either does
        # the derived-from-admin-key fallback apply.
        self._deployment_id = deployment_id or \
            os.environ.get("UAOXXX_DEPLOYMENT_ID") or None
        self._deployment_id_source = ("explicit"
                                      if self._deployment_id else None)
        # Operations without a risk floor may be listed here, but policy
        # denies them as unknown until a floor is registered in
        # policy.operation_min_risk (fail closed, K-02).
        # P-06: private registries; public access is read-only views.
        self._principals: dict[str, Principal] = {}
        self._authorities: dict[str, Authority] = {}
        self.admin_principal_id: str | None = None
        # principal_id -> attested human_identity_id (admin-enrolled),
        # and who attested it (P-02: approver attested by the
        # requester is not independent).
        self._attested_human_ids: dict[str, str] = {}
        self._attested_by: dict[str, str] = {}
        # Consumed grant nonces (P-01); durable copy lives in the
        # state store when configured.
        self._consumed_grant_nonces: set[str] = set()
        self._consumed_maturation_nonces: set[str] = set()
        self.policy = PolicyEngine(known_operations=set(operations))
        self.approvals = ApprovalStore()
        self.audit = AuditChain()
        self.anchor = ExternalAnchor(path=anchor_path)
        self.reconciler = Reconciler()
        self.learning = KernelLearning()
        self.metrics = MetricTracker()
        self.evolution = EvolutionEngine(self.learning, self.metrics)
        self.inbox = CapabilityInbox()
        self.inbox.known_floors = self.policy.operation_min_risk
        # N-05/P-05: seed kernel-shipped capabilities.  R2/R3 seed
        # as proposed only (maturation required); R0/R1 seed
        # activated with a restricted scope, never "*".
        for op in operations:
            floor = OPERATION_MIN_RISK.get(op)
            if floor is not None:
                self.inbox.seed_internal(Capability(
                    f"internal:{op}", op, floor, (f"internal:{op}",),
                    "kernel-shipped internal capability"))
        self.shell = Shell()
        # H-03: http/webhook wired only when operator configures URLs
        # (env), otherwise absent and the gateway denies them fail-closed.
        self.adapters = default_adapters(
            http_base_url=os.environ.get("UAOXXX_HTTP_BASE_URL") or None,
            webhook_url=os.environ.get("UAOXXX_WEBHOOK_URL") or None,
            openai_base_url=os.environ.get("UAOXXX_OPENAI_BASE_URL") or None,
            openai_model=os.environ.get("UAOXXX_OPENAI_MODEL", "mock-model"),
            openai_api_key=os.environ.get("UAOXXX_OPENAI_API_KEY") or None)
        # Durable replay/usage state (N-03) when configured.
        state_path = state_path or os.environ.get("UAOXXX_STATE_PATH") or None
        self.state_store = GatewayStateStore(state_path) if state_path else None
        if self.state_store is not None:
            # S-01: official/durable deployments get a random id
            # generated once and persisted in the state store, so
            # sharing a genesis admin key across environments does
            # not make their signatures interchangeable.  An
            # explicit id is persisted on first use and a later
            # conflicting explicit id is refused by the store.
            self._deployment_id = self.state_store.deployment_id(
                self._deployment_id)
            if self._deployment_id_source is None:
                self._deployment_id_source = "persisted_state_store"
        # Wire the live registries into every component that must
        # authenticate against them rather than trust the caller.
        self.approvals.deployment_id_getter = lambda: self.deployment_id
        self.approvals.operation_min_risk = self.policy.operation_min_risk
        self.approvals.principals = self.principals
        self.approvals.attested_human_ids = self.attested_human_ids
        self.learning.principals = self.principals
        self.learning.attested_human_ids = self.attested_human_ids
        self.inbox.attested_human_ids = self.attested_human_ids
        self.gateway = ToolGateway(self.policy, self.approvals, self.audit,
                                   self.reconciler, self.learning, self.shell,
                                   self.adapters,
                                   principals=self.principals,
                                   authorities=self.authorities,
                                   inbox=self.inbox,
                                   anchor=self.anchor,
                                   state_store=self.state_store,
                                   attested_by=self.attested_by)
        self.gateway.deployment_id_getter = lambda: self.deployment_id
        self.fingerprint = kernel_fingerprint()
        self.audit.append("kernel_boot", "kernel",
                          {"abi": self.abi,
                           "fingerprint": self.fingerprint,
                           "deployment_id": self.deployment_id,
                           "deployment_id_source":
                               self.deployment_id_source,
                           "durable_state": bool(self.state_store)})
        self.anchor.anchor(self.audit)
        if genesis_admin is not None:
            self.register_principal(genesis_admin, genesis=True)

    def close(self) -> None:
        """Close the durable gateway state store, if configured (N-03)."""
        if self.state_store is not None:
            self.state_store.close()
            self.state_store = None

    @property
    def deployment_id(self) -> str | None:
        """This deployment's signature-binding id (R-01/S-01):
        explicit configuration, else the random id persisted in
        the state store, else -- programmatic fallback only --
        derived from the genesis admin's key (see
        ``deployment_id_source``; that fallback is shared by every
        deployment using the same admin key).  None only before
        genesis with no explicit/persisted id."""
        if self._deployment_id:
            return self._deployment_id
        admin = self._admin()
        if admin is not None and admin.public_key_ed25519:
            return derive_deployment_id(admin.public_key_ed25519)
        return None

    @property
    def deployment_id_source(self) -> str | None:
        """Where ``deployment_id`` came from (S-01):
        ``explicit`` | ``persisted_state_store`` |
        ``derived_admin_key_fallback`` (shared across deployments
        with the same admin key -- declared limit) | None before
        genesis with no id at all."""
        if self._deployment_id_source:
            return self._deployment_id_source
        if self.deployment_id is not None:
            return "derived_admin_key_fallback"
        return None

    # -- read-only registry views (P-06) -------------------------------
    @property
    def principals(self):
        """Read-only live view; direct writes raise TypeError."""
        return MappingProxyType(self._principals)

    @property
    def authorities(self):
        """Read-only live view; direct writes raise TypeError."""
        return MappingProxyType(self._authorities)

    @property
    def attested_human_ids(self):
        return MappingProxyType(self._attested_human_ids)

    @property
    def attested_by(self):
        """principal_id -> attesting principal_id (read-only, P-02)."""
        return MappingProxyType(self._attested_by)

    # -- enrollment (N-02) --------------------------------------------
    def _admin(self) -> Principal | None:
        if self.admin_principal_id is None:
            return None
        return self._principals.get(self.admin_principal_id)

    def _verify_admin_signature(self, message: bytes,
                                signature_hex: str | None, what: str) -> None:
        admin = self._admin()
        if admin is None or not admin.public_key_ed25519:
            raise ValidationError(
                f"no genesis admin enrolled; cannot {what} (fail closed)")
        if not signature_hex or not verify_ed25519(
                admin.public_key_ed25519, message, signature_hex):
            raise ValidationError(
                f"{what} requires a valid admin enrollment signature (N-02)")

    def register_principal(self, principal: Principal,
                           authority: Authority | None = None, *,
                           genesis: bool = False,
                           enrollment_signature_hex: str | None = None
                           ) -> Principal:
        existing = self._principals.get(principal.principal_id)
        if existing is not None and existing != principal:
            raise ValidationError(
                "principal_id already registered with different fields "
                "(refusing silent replacement)")
        if existing is not None and authority is None:
            return existing  # idempotent re-registration, no change
        if authority is not None and \
                authority.principal_id != principal.principal_id:
            raise ValidationError("authority does not belong to principal")
        if self.admin_principal_id is None:
            # Genesis: explicit, key-holding, documented trust root.
            if not genesis:
                raise ValidationError(
                    "first registration must be explicit genesis admin "
                    "(genesis=True); open registration is refused (N-02)")
            if not principal.public_key_ed25519:
                raise ValidationError(
                    "genesis admin must hold an Ed25519 key (N-02)")
            self._principals[principal.principal_id] = principal
            self.admin_principal_id = principal.principal_id
            # P-02: gateway refuses admin-requested effects.
            self.gateway.admin_principal_id = principal.principal_id
            if principal.human_identity_id:
                # Genesis self-attestation: the trust root itself.
                self._attested_human_ids[principal.principal_id] = \
                    principal.human_identity_id
                self._attested_by[principal.principal_id] = \
                    principal.principal_id  # genesis self-attestation
            self.audit.append("genesis_enrollment", principal.principal_id,
                              {"principal": _principal_dict(principal)})
            if authority is not None:
                self._register_authority_unchecked(authority)
            return principal
        if genesis:
            raise ValidationError(
                "genesis admin already enrolled; genesis is one-time (N-02)")
        self._verify_admin_signature(
            enrollment_signing_message(principal, authority,
                                       deployment_id=self.deployment_id),
            enrollment_signature_hex, "enroll a principal")
        self._principals[principal.principal_id] = principal
        if principal.human_identity_id:
            # Admin-signed enrollment attests the human identity.
            self._attested_human_ids[principal.principal_id] = \
                principal.human_identity_id
            self._attested_by[principal.principal_id] = \
                self.admin_principal_id
        self.audit.append("enrollment", self.admin_principal_id,
                          {"principal": _principal_dict(principal),
                           "attested_by": self.admin_principal_id
                           if principal.human_identity_id else None})
        if authority is not None:
            self._register_authority_unchecked(authority)
        return principal

    def _register_authority_unchecked(self, authority: Authority,
                                      source: str = "register",
                                      nonce: str | None = None,
                                      signature_hex: str | None = None
                                      ) -> Authority:
        if authority.principal_id not in self._principals:
            raise ValidationError(
                "cannot register authority for unregistered principal")
        existing = self._authorities.get(authority.authority_id)
        if existing is not None and existing != authority:
            raise ValidationError(
                "authority_id already registered with different fields "
                "(refusing silent replacement)")
        if existing is not None:
            return existing
        self._authorities[authority.authority_id] = authority
        # P-03: every authority entering the registry is audited,
        # with the grant nonce and a fingerprint (never the raw
        # signature) when it came from a signed grant.
        detail = {"authority_id": authority.authority_id,
                  "principal_id": authority.principal_id,
                  "operations": sorted(authority.operations),
                  "resources": sorted(authority.resources),
                  "expires_at": authority.expires_at,
                  "budget": authority.budget,
                  "max_calls": authority.max_calls,
                  "risk_ceiling": authority.risk_ceiling,
                  "source": source}
        if nonce is not None:
            detail["grant_nonce"] = nonce
        if signature_hex:
            detail["signature_sha256"] = hashlib.sha256(
                bytes.fromhex(signature_hex)).hexdigest() \
                if all(c in "0123456789abcdefABCDEF"
                       for c in signature_hex) and len(signature_hex) % 2 == 0 \
                else hashlib.sha256(signature_hex.encode()).hexdigest()
        event = "authority_grant" if source == "grant" \
            else "authority_registered"
        self.audit.append(event, self.admin_principal_id or "kernel",
                          detail)
        return authority

    def register_authority(self, authority: Authority, *,
                           admin_signature_hex: str | None = None) -> Authority:
        """Register an authority; requires the admin's signature (N-02)."""
        existing = self._authorities.get(authority.authority_id)
        if existing is not None and existing == authority:
            return existing
        self._verify_admin_signature(
            authority_signing_message(authority,
                                      deployment_id=self.deployment_id),
                                     admin_signature_hex,
                                     "register an authority")
        return self._register_authority_unchecked(
            authority, source="register_authority",
            signature_hex=admin_signature_hex)

    def grant(self, principal_id: str, operations, resources=(),
              budget=1000.0, ttl=None, max_depth=3, max_calls=1000,
              risk_ceiling="R3", *, authority_id: str | None = None,
              nonce: str | None = None, expires_at: float | None = None,
              admin_signature_hex: str | None = None) -> Authority:
        """Issue and register one authority (N-02/P-01/P-03).

        The admin signature must cover this exact ``authority_id``,
        a single-use ``nonce`` and the absolute ``expires_at``.
        Replaying the same signature is refused and audited: the
        nonce is consumed exactly once (durably when a state store
        is configured), and no fresh authority/expiry is minted.
        ``ttl`` is accepted only as a convenience to *derive*
        expires_at before signing -- see client.grant_authority,
        which generates authority_id/nonce/expires_at and signs
        them; a bare ttl grant without them is refused."""
        if principal_id not in self._principals:
            raise ValidationError(
                "cannot grant authority to unregistered principal")
        budget = require_finite(budget, "budget", minimum=0.0)
        if not authority_id or not nonce or expires_at is None:
            raise ValidationError(
                "grant requires authority_id, nonce and absolute "
                "expires_at inside the admin signature (P-01); "
                "use client.grant_authority to mint and sign them")
        expires_at = require_finite(expires_at, "expires_at")
        if expires_at > time.time() + MAX_SIGNATURE_TTL_SECONDS:
            raise ValidationError(
                "grant expires_at beyond the 7-day signature expiry "
                "cap (R-05); re-grant instead of signing far-future "
                "authority")
        self._verify_admin_signature(
            grant_signing_message(principal_id, operations, resources,
                                  budget, expires_at, max_depth,
                                  max_calls, risk_ceiling,
                                  authority_id=authority_id, nonce=nonce,
                                  deployment_id=self.deployment_id),
            admin_signature_hex, "grant an authority")
        sig_hash = hashlib.sha256(
            bytes.fromhex(admin_signature_hex)).hexdigest()
        # Consume the nonce exactly once, before registering (P-01).
        if nonce in self._consumed_grant_nonces or (
                self.state_store is not None and not
                self.state_store.consume_grant_nonce(
                    nonce, authority_id, sig_hash, time.time())):
            self.audit.append(
                "authority_grant_refused", self.admin_principal_id,
                {"authority_id": authority_id, "grant_nonce": nonce,
                 "principal_id": principal_id,
                 "signature_sha256": sig_hash,
                 "why": "grant nonce already consumed; signature "
                        "replay refused (P-01)"})
            raise ValidationError(
                "grant nonce already consumed; grant signature "
                "replay refused (P-01)")
        self._consumed_grant_nonces.add(nonce)
        if authority_id in self._authorities:
            self.audit.append(
                "authority_grant_refused", self.admin_principal_id,
                {"authority_id": authority_id, "grant_nonce": nonce,
                 "principal_id": principal_id,
                 "signature_sha256": sig_hash,
                 "why": "authority_id already registered (P-01)"})
            raise ValidationError(
                "authority_id already registered; grant refused (P-01)")
        authority = Authority(authority_id, principal_id,
                              frozenset(operations), frozenset(resources),
                              expires_at, budget,
                              max_depth, max_calls, risk_ceiling)
        return self._register_authority_unchecked(
            authority, source="grant", nonce=nonce,
            signature_hex=admin_signature_hex)

    def mature_capability(self, capability_id: str, approver: Principal,
                          resources=None,
                          test_evidence: dict | None = None,
                          approver_signature_hex: str | None = None,
                          nonce: str | None = None,
                          expires_at: float | None = None):
        """Mature a proposed/discovered capability to activated.

        Q-01: the approver must be a registered, attested human,
        distinct from the discoverer, never the genesis admin, AND
        must sign the full maturation message (capability, operation,
        exact resources, stages traversed, single-use nonce, absolute
        expiry) with their registered Ed25519 key.  Passing the
        approver's public Principal object -- fetchable by anyone
        from the registry -- approves nothing and is refused +
        audited.  Q-03: traversing ``tested`` requires shaped caller
        test evidence; no default passed:True exists.  ``resources``
        sets the exact scope being approved; never "*".  Re-scoping
        an already-activated capability (stages=[]) is signed and
        audited the same way."""
        from .inbox import NEXT_STAGE, validate_test_evidence
        from .errors import InboxError
        item = self.inbox.get(capability_id)
        def refuse(why):
            self.audit.append(
                "capability_maturation_refused", approver.principal_id,
                {"capability_id": capability_id,
                 "operation": item.capability.operation,
                 "approver_id": approver.principal_id, "why": why})
            raise ValidationError(why)
        registered = self._principals.get(approver.principal_id)
        if registered is None or registered != approver:
            refuse("capability approver is not the registered principal")
        if approver.principal_id == self.admin_principal_id:
            refuse("genesis admin cannot approve capability maturation "
                   "(P-02/Q-04 role separation)")
        if approver.kind != "human" or not approver.human_identity_id or \
                self._attested_human_ids.get(approver.principal_id) != \
                approver.human_identity_id:
            refuse("capability maturation requires an attested human "
                   "approver (P-05/Q-04)")
        if resources is not None and "*" in resources:
            refuse("capability activation scope '*' refused (P-05); "
                   "declare the exact resources")
        final_resources = (sorted(set(resources)) if resources is not None
                           else sorted(item.capability.resources))
        stages = []
        stage = item.stage
        while NEXT_STAGE.get(stage) is not None:
            stage = NEXT_STAGE[stage]
            stages.append(stage)
        if not approver.public_key_ed25519:
            refuse("capability approver has no registered key; signed "
                   "maturation approval impossible (Q-01)")
        if not approver_signature_hex or not nonce or expires_at is None:
            refuse("capability maturation requires the approver's "
                   "Ed25519 signature, nonce and expires_at (Q-01); "
                   "the public Principal object is not approval")
        if expires_at <= time.time():
            refuse("maturation approval expired (Q-01)")
        if expires_at > time.time() + MAX_SIGNATURE_TTL_SECONDS:
            refuse("maturation approval expires beyond the 7-day "
                   "signature expiry cap (R-05)")
        if "tested" in stages:
            try:
                validate_test_evidence(test_evidence)
            except InboxError as e:
                refuse(str(e))
        message = maturation_signing_message(
            capability_id, item.capability.operation, final_resources,
            stages, approver_id=approver.principal_id, nonce=nonce,
            expires_at=expires_at, deployment_id=self.deployment_id,
            test_evidence=test_evidence if "tested" in stages else None)
        if not verify_ed25519(approver.public_key_ed25519, message,
                              approver_signature_hex):
            refuse("maturation signature invalid for approver (Q-01)")
        sig_hash = hashlib.sha256(
            bytes.fromhex(approver_signature_hex)).hexdigest()
        if nonce in self._consumed_maturation_nonces or (
                self.state_store is not None and not
                self.state_store.consume_maturation_nonce(
                    nonce, capability_id, sig_hash, time.time())):
            refuse("maturation nonce already consumed; signature "
                   "replay refused (Q-01)")
        self._consumed_maturation_nonces.add(nonce)
        if resources is not None:
            object.__setattr__(item.capability, "resources",
                               tuple(final_resources))
            item.history.append({
                "stage": item.stage, "by": approver.principal_id,
                "at": time.time(),
                "note": f"activation resource scope set to "
                        f"{final_resources} (signed, Q-01)"})
        while NEXT_STAGE.get(item.stage) is not None:
            nxt = NEXT_STAGE[item.stage]
            self.inbox._advance(capability_id, nxt, approver,
                                test_evidence if nxt == "tested" else None)
        self.audit.append("capability_matured", approver.principal_id,
                          {"capability_id": capability_id,
                           "operation": item.capability.operation,
                           "resources": list(item.capability.resources),
                           "stages": stages,
                           "approver_human_id": approver.human_identity_id,
                           "maturation_nonce": nonce,
                           "signature_sha256": sig_hash,
                           "test_evidence": test_evidence
                           if "tested" in stages else None})
        return item

    def authorities_for(self, principal_id: str) -> list[Authority]:
        """Registered authorities for a principal (read-only lookup)."""
        return [a for a in self._authorities.values()
                if a.principal_id == principal_id]
    def anchor_now(self) -> dict:
        return self.anchor.anchor(self.audit)
    def status(self) -> dict:
        ok, why = self.audit.verify()
        anchor_ok, anchor_why = self.anchor.verify_against(self.audit)
        return {"abi": self.abi, "kernel_fingerprint": self.fingerprint,
                "principals": len(self._principals),
                "authorities": len(self._authorities),
                "admin_principal_id": self.admin_principal_id,
                "deployment_id": self.deployment_id,
                "deployment_id_source": self.deployment_id_source,
                "deployment_id_warning": (
                    "deployment_id derived from the genesis admin "
                    "key (S-01 fallback): another deployment with "
                    "the same admin key and no explicit/persisted "
                    "id shares this id and accepts its signatures; "
                    "configure --deployment-id/"
                    "UAOXXX_DEPLOYMENT_ID or a durable state_path"
                    if self.deployment_id_source ==
                    "derived_admin_key_fallback" else None),
                "durable_state": bool(self.state_store),
                "audit_entries": len(self.audit.entries),
                "audit_ok": ok, "audit_detail": why,
                "anchor_ok": anchor_ok, "anchor_detail": anchor_why,
                "context": self.shell.context.name,
                "environment": self.shell.context.environment,
                "learning_records": len(self.learning.records),
                "decision_accuracy": self.learning.decision_accuracy()}
