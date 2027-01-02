"""Kernel assembly: wires the immutable core. The kernel holds public keys
only; it cannot sign as any human.

Trust root / enrollment (N-02): registration is NOT open.  The first
principal is an explicit *genesis admin* (``genesis_admin=`` at boot or
``register_principal(..., genesis=True)``) and must hold an Ed25519 key;
that admin is the documented trust root of this deployment.  Every
later enrollment, authority registration and grant requires the
admin's Ed25519 signature over the exact object being registered --
which is admission to the registry, NOT human attestation on the
official path.  Identity registry (stage 2 S-02): in quorum mode
(the official default) a ``human_identity_id`` -- a human principal,
or an agent's operator attribution -- is attested only by an
M-of-N identity ceremony: at least M (M>=3, N>=5 -- the v3
production minimum is a 3-of-5 quorum, audit edition 5 N-03;
anything below, 1-of-1 included, is refused at boot) distinct registrar humans, configured by the
operator (``UAOXXX_IDENTITY_REGISTRARS_JSON`` +
``UAOXXX_IDENTITY_THRESHOLD``), sign the exact principal/authority/
deployment/nonce/expiry; same-human double signatures, insufficient
signatures, self-attestation and revoked registrar keys are
refused, and the proof is persisted and re-verified at boot.  The
genesis admin alone can therefore mint no human (Sybil sock-puppets
cannot approve or mature the inbox).  Without configured registrars
the official kernel is ``quorum_unconfigured`` and human attestation
is refused fail-closed.  A programmatic ``Kernel()`` and an explicit
``--identity-dev-mode`` are declared development mode (single-admin
attestation, announced in status) -- never the official default.
Who the registrars are (owner/IdP/HSM ceremony) remains an owner
decision; the kernel only verifies signatures.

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

Durable security state (comprehensive audit C-02/C-05/H-12): with a
``state_path`` the FULL security state -- principals, authorities,
attestations, approvals, capability inbox, reconciler/unknown
outcomes, adapter bindings, learning records/decisions and the
hash-chained audit log -- is persisted in the state store on every
audited mutation, with an HMAC-authenticated anchor file beside
the state file (``<state>.anchor.json``) binding chain head +
snapshot digest, keyed by a secret held OUTSIDE the state directory
(R3-1; ``UAOXXX_ANCHOR_KEY_FILE`` or ``~/.config/uaoxxx/anchor.key``,
generated 600 only for a fresh deployment -- a missing key or a
re-written anchor on an existing deployment refuses boot).
Consumption tables (usage/fingerprints/nonces) are recomputed from
the audit chain at boot, so zeroing/deleting them refuses boot too
(R3-2/R3-3).  Restart restores state; a new genesis admin with a
different key on a persisted deployment is refused.  Rollback to
an older consistent copy of the whole state directory (DB +
anchor) is refused by a keyed high-water mark kept OUTSIDE the
state directory, beside the anchor key (R4-1): every durable save
advances it (deployment_id, chain length, head hash, monotonic
counter, HMAC), and boot refuses a chain shorter than / diverging
from it, or a missing mark on an existing deployment.  Honest
limits: a disk writer who also holds the anchor key defeats this,
and deleting state + high-water mark + key together is simply a
new deployment / owner decision -- KMS / transparency log / WORM
is an owner decision.  A programmatic
``Kernel()`` without ``state_path`` remains in-memory, as declared
by ``status()["durable_state"] == False``.

Published weights (C-03): ``official_kernel`` loads verified
orchestrator/domestic weights from the local model directory
(``artifacts/hf/model`` by default) -- signed manifest, hashes and
pinned key when present (models.py).  Models propose/rank only and
the proposal is audited with each decision; the kernel decides.
Absent/corrupt weights are a declared rules mode in ``status()``,
never silent.  Learning/evolution/mutation are wired into official
paths: later outcomes and evolution proposals via signed API/CLI
payloads, shell mutation via signed attested-human requests (M-07).

Kernel lock (H-02): ``official_kernel`` (hence CLI serve/demo/
status) verifies ``kernel.lock`` at boot and refuses on mismatch,
then verifies the owner's Ed25519 signature over the lock
(``kernel.lock.sig``, trusted key pinned in code in
``kernel_lock.py``; explicit argument for tests, else the code
constant -- ``UAOXXX_PINNED_KERNEL_KEY_HEX`` may only confirm it,
a differing value refuses, F-06; never a key file beside the lock)
and refuses on a missing/invalid signature: regenerating the lock
after tampering no longer boots, and neither does tampered
__pycache__ bytecode over an untouched source (F-02).
The explicit, documented bypass for tests/development only is
``skip_kernel_lock=True`` / CLI ``--skip-kernel-lock``, announced
in ``status()``; ``UAOXXX_SKIP_KERNEL_LOCK=1`` in the environment
refuses official startup (F-07)
(``kernel_lock_skipped`` + warning; the trusted-key source is
announced as ``kernel_lock_key_source``: arg/env/code).
"""
from __future__ import annotations
import ast, hashlib, hmac, json, os, secrets, stat, sys, sysconfig
import threading, time, uuid
from types import MappingProxyType
from .approvals import ApprovalStore
from .audit import AuditChain, ExternalAnchor
from .categories import (Authority, Capability, Principal, canonical_json,
                         canonical_json_legacy,
                         normalize_identity_id, require_finite)
from .crypto import verify_ed25519
from .errors import (AuditError, CapacityError,
                     MutationError, ValidationError)
from .gateway import ToolGateway
from .inbox import CapabilityInbox
from .kernel_lock import (KERNEL_ABI, KERNEL_FILES, kernel_fingerprint,
                          PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX,
                          verify_lock, verify_lock_signature)
from .models import default_model_dir, load_model_bundle
from .learning import KernelLearning
from .evolution import EvolutionEngine, MetricTracker
from .policy import OPERATION_MIN_RISK, PolicyEngine
from .shell import Shell, default_adapters
from .store import (GatewayStateStore,
                    NONCE_FRESHNESS_SECONDS,
                    NONCE_RETENTION_MARGIN_SECONDS,
                    NONCE_RETENTION_SECONDS)
from .unknown import Reconciler

DEFAULT_OPERATIONS = ("echo", "read", "list", "write", "update", "approve",
                      "pay", "transfer", "delete", "purge", "revoke",
                      "execute", "deploy", "notify", "actuate", "issue",
                      "complete", "embed", "delegate")

def _verify_either_canonical(pub, msg: bytes, sig,
                             legacy_msg: bytes | None = None) -> bool:
    """Verify a persisted signature over a canonical signing
    message, accepting the pre-ed.7 legacy canonical bytes for
    state written before the JCS fix (R-04 migration).  New
    signatures are always over JCS bytes.

    Ed.7 review break: deriving the legacy bytes from the JCS
    message is lossy -- json.loads turns integral floats (1000.0)
    into ints and the authority fingerprint inside is already the
    JCS one -- so the common legacy signature never verified.
    Callers that have the typed objects MUST pass legacy_msg built
    by the same builder with legacy=True; the derived form remains
    only for messages with no floats/fingerprints (revocation)."""
    if verify_ed25519(pub, msg, sig):
        return True
    if legacy_msg is None:
        try:
            legacy_msg = canonical_json_legacy(json.loads(msg))
        except Exception:
            return False
    return legacy_msg != msg and verify_ed25519(pub, legacy_msg, sig)


def _principal_dict(p: Principal) -> dict:
    return {"principal_id": p.principal_id, "kind": p.kind,
            "human_identity_id": p.human_identity_id,
            "public_key_ed25519": p.public_key_ed25519}

MAX_SIGNATURE_TTL_SECONDS = 7 * 24 * 3600  # R-05 expiry cap
# L-06/L-07 grant bounds: a grant is a bounded, expiring authority,
# never an unbounded or already-dead one.
MAX_GRANT_DEPTH = 16
MAX_GRANT_CALLS = 1_000_000
MAX_GRANT_BUDGET = 1e12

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
                               deployment_id: str | None = None,
                               legacy: bool = False) -> bytes:
    """Bytes the admin signs to enroll a principal (+optional authority).

    Signing this attests the principal's fields, including any
    human_identity_id, and the exact authority if one is carried.
    R-01: bound to ``deployment_id``."""
    canon = canonical_json_legacy if legacy else canonical_json
    fp = None
    if authority is not None:
        fp = (authority.authority_fingerprint_legacy() if legacy
              else authority.authority_fingerprint())
    return canon({
        "deployment_id": deployment_id,
        "enroll_principal": _principal_dict(principal),
        "authority_fingerprint": fp})

def identity_ceremony_signing_message(
        principal: Principal, authority: Authority | None = None, *,
        registrar_human_id: str, nonce: str, expires_at: float,
        deployment_id: str | None = None,
        legacy: bool = False) -> bytes:
    """One registrar's signature in an M-of-N identity ceremony.

    Binds the exact principal (including human_identity_id and key),
    any carried authority, this deployment, the ceremony nonce and
    expiry, and the registrar's own human identity -- a signature
    cannot be replayed for another principal/deployment or counted
    for a different registrar (stage 2 S-02)."""
    canon = canonical_json_legacy if legacy else canonical_json
    fp = None
    if authority is not None:
        fp = (authority.authority_fingerprint_legacy() if legacy
              else authority.authority_fingerprint())
    return canon({
        "deployment_id": deployment_id,
        "identity_attestation": {
            "principal": _principal_dict(principal),
            "authority_fingerprint": fp,
            "registrar_human_id": normalize_identity_id(
                registrar_human_id, "registrar_human_id"),
            "nonce": nonce, "expires_at": float(expires_at)}})


def identity_registrar_revocation_signing_message(
        public_key_hex: str, *,
        deployment_id: str | None = None) -> bytes:
    """Admin signature revoking one identity-registrar key."""
    return canonical_json({
        "deployment_id": deployment_id,
        "revoke_identity_registrar_key": public_key_hex})


def _resolve_identity_config(registrars, threshold, revoked_keys,
                             mode):
    """Validate M-of-N identity config; returns
    (mode, {human_id: key_hex}, threshold, {revoked key_hex}).

    N-03 (audit edition 5): a registrar configuration IS a quorum
    claim, so the v3 production floor applies whenever registrars
    are configured, on every path: M>=3 and N>=5 (3-of-5 minimum;
    1-of-1, 2-of-2, 2-of-3 and 3-of-4 are refused at boot, also
    when identity_mode="development" is passed alongside -- a
    below-floor quorum cannot be laundered as development).
    Development mode is the no-registrars single-admin mode only:
    explicit, declared in status, never the official default.
    Human ids and keys must be distinct."""
    revoked = {str(k).lower() for k in (revoked_keys or ())}
    if mode not in (None, "development", "quorum",
                    "production"):
        # Reviewer break (ed.5 recheck): an unknown mode was
        # silently ignored when valid registrars were present.
        raise ValidationError(f"unknown identity_mode {mode!r} (S-02)")
    if registrars:
        if not isinstance(registrars, (list, tuple)):
            raise ValidationError(
                "identity registrars must be a list of "
                "{human_id, public_key_hex} (S-02)")
        table: dict[str, str] = {}
        keys: set[str] = set()
        for row in registrars:
            if not isinstance(row, dict):
                raise ValidationError(
                    "identity registrar row must be an object (S-02)")
            hid = row.get("human_id")
            if isinstance(hid, str):
                # Stage 4: "Registrar-1" and " registrar-1 " are
                # one registrar; duplicates after normalization
                # are refused below, never counted twice.
                hid = normalize_identity_id(hid, "registrar human_id")
            key = row.get("public_key_hex")
            if not isinstance(hid, str) or not hid or \
                    not isinstance(key, str) or len(key) != 64:
                raise ValidationError(
                    "identity registrar needs human_id and a 64-hex "
                    "Ed25519 public_key_hex (S-02)")
            try:
                bytes.fromhex(key)
            except ValueError:
                raise ValidationError(
                    "identity registrar public_key_hex is not hex "
                    "(S-02)")
            key = key.lower()
            if hid in table:
                raise ValidationError(
                    f"duplicate identity registrar human {hid!r}; "
                    "one human is one registrar (S-02)")
            if key in keys:
                raise ValidationError(
                    "duplicate identity registrar key; one key is "
                    "one registrar (S-02)")
            table[hid] = key
            keys.add(key)
        if isinstance(threshold, bool) or \
                not isinstance(threshold, int):
            raise ValidationError(
                "identity threshold M must be an integer (S-02)")
        if len(table) < 5 or threshold < 3:
            raise ValidationError(
                "identity quorum must meet the v3 production "
                "floor M>=3 and N>=5 (3-of-5 minimum, N-03); "
                f"{threshold}-of-{len(table)} identity "
                "attestation is refused on the official path "
                "and cannot be opened as development mode "
                "(S-02)")
        if threshold > len(table):
            raise ValidationError(
                "identity threshold M exceeds registrar count N "
                "(S-02)")
        return "quorum", table, threshold, revoked
    if mode == "development":
        return "development", {}, None, revoked
    if mode == "production":
        # b-5: production refuses to boot without five
        # distinct registrar humans and a threshold of three.
        # The 5/3 floor is enforced above whenever registrars
        # are configured; here none are, so boot refuses --
        # production is locked by code until the owner names
        # the five key holders, not by documentation.
        raise ValidationError(
            "production identity mode refuses to boot: five "
            "distinct registrar humans with threshold 3 "
            "(3-of-5) are not configured (b-5); configure "
            "UAOXXX_IDENTITY_REGISTRARS_JSON + "
            "UAOXXX_IDENTITY_THRESHOLD, or use explicit "
            "development mode (1-of-1, labelled)")
    if mode == "quorum":
        return "quorum_unconfigured", {}, None, revoked
    if mode is None:
        # Programmatic Kernel(): declared development mode.
        return "development", {}, None, revoked
    raise ValidationError(f"unknown identity_mode {mode!r} (S-02)")


def authority_signing_message(authority: Authority,
                              deployment_id: str | None = None,
                              legacy: bool = False) -> bytes:
    """Bytes the admin signs to register an authority (N-02/R-01)."""
    canon = canonical_json_legacy if legacy else canonical_json
    fp = (authority.authority_fingerprint_legacy() if legacy
          else authority.authority_fingerprint())
    return canon({
        "deployment_id": deployment_id,
        "register_authority": fp,
        "principal_id": authority.principal_id})

def revocation_signing_message(kind: str, target_id: str,
                               deployment_id: str | None = None
                               ) -> bytes:
    """Bytes the admin signs to revoke (R7 M-02).

    ``kind`` is ``"authority"`` or ``"principal"``; revoking a
    principal revokes its registered key with it (the key is bound
    to the principal_id, and that id can never be re-enrolled --
    key rotation means a new principal_id, a declared limit).
    Revocation is a monotonic tombstone: replaying the same admin
    signature re-revokes the same target and can never resurrect
    or widen anything, so no nonce is needed."""
    if kind not in ("authority", "principal"):
        raise ValidationError(
            f"revocation kind must be authority|principal, got {kind!r}")
    if kind == "principal":
        target_id = normalize_identity_id(target_id, "principal_id")
    return canonical_json({
        "deployment_id": deployment_id,
        "revoke": {"kind": kind, "target_id": target_id}})

def authority_revocation_signing_message(
        authority_id: str, deployment_id: str | None = None) -> bytes:
    return revocation_signing_message(
        "authority", authority_id, deployment_id=deployment_id)

def principal_revocation_signing_message(
        principal_id: str, deployment_id: str | None = None) -> bytes:
    return revocation_signing_message(
        "principal", principal_id, deployment_id=deployment_id)

def grant_signing_message(principal_id: str, operations, resources=(),
                          budget=1000.0, expires_at=None, max_depth=3,
                          max_calls=1000, risk_ceiling="R3", *,
                          authority_id: str, nonce: str,
                          deployment_id: str | None = None,
                          legacy: bool = False) -> bytes:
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
    canon = canonical_json_legacy if legacy else canonical_json
    return canon({
        "deployment_id": deployment_id,
        "grant_authority": {
            "authority_id": authority_id, "nonce": nonce,
            "principal_id": normalize_identity_id(
                principal_id, "principal_id"),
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

def default_anchor_key_path() -> str:
    """Anchor HMAC key location (R3-1): a config directory SEPARATE
    from the state directory, so write access to the state dir alone
    cannot forge the anchor.  ``UAOXXX_ANCHOR_KEY_FILE`` wins;
    otherwise ``$XDG_CONFIG_HOME/uaoxxx/anchor.key`` or
    ``~/.config/uaoxxx/anchor.key``."""
    env = os.environ.get("UAOXXX_ANCHOR_KEY_FILE")
    if env:
        return env
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    return os.path.join(base, "uaoxxx", "anchor.key")


def _load_anchor_key(path: str) -> bytes:
    """Load an anchor key file; refuse loose permissions/short keys."""
    try:
        st = os.stat(path)
    except OSError as e:
        raise AuditError(
            f"anchor key file {path!r} unreadable ({e}); boot "
            "refused (R3-1) -- restore the key from backup or set "
            "UAOXXX_ANCHOR_KEY_FILE to its location") from e
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise AuditError(
            f"anchor key file {path!r} is group/other-accessible "
            f"(mode {stat.S_IMODE(st.st_mode):o}); chmod 600 it -- "
            "boot refused (R3-1)")
    with open(path, "rb") as f:
        raw = f.read().strip()
    try:
        key = bytes.fromhex(raw.decode())
    except (ValueError, UnicodeDecodeError):
        key = raw
    if len(key) < 32:
        raise AuditError(
            f"anchor key in {path!r} is shorter than 32 bytes; "
            "boot refused (R3-1)")
    return key


def _generate_anchor_key(path: str) -> bytes:
    """Generate a fresh anchor key: dir 700, file 600, O_EXCL."""
    parent = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(parent, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        key = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (key.hex() + "\n").encode())
        finally:
            os.close(fd)
    except FileExistsError:
        return _load_anchor_key(path)  # racing first boot won
    except OSError as e:
        raise AuditError(
            f"cannot create anchor key file {path!r} ({e}); set "
            "UAOXXX_ANCHOR_KEY_FILE to a writable path OUTSIDE the "
            "state directory -- boot refused (R3-1)") from e
    return key


def _resolve_anchor_key(state_path: str | None, anchor_path: str | None,
                        explicit_file: str | None,
                        explicit_key: bytes | None,
                        read_only: bool):
    """(key, source, key_file) for the durable anchor (R3-1).

    Rules: explicit key bytes win (tests/embedders); else the key
    file (explicit arg, env, or the default config path).  The key
    file must NOT live in the state/anchor directory.  A fresh
    deployment (no state file, no anchor yet) generates the key
    (writer only); an EXISTING deployment with a missing key file
    refuses boot -- generating a new key there would silently
    re-anchor possibly-tampered state.  Read-only never generates.
    """
    if explicit_key is not None:
        if len(explicit_key) < 32:
            raise AuditError("explicit anchor key shorter than 32 "
                             "bytes; boot refused (R3-1)")
        return explicit_key, "explicit", None
    if state_path is None and anchor_path is None:
        # Ephemeral/in-memory: per-process key, declared in status.
        return secrets.token_bytes(32), "ephemeral", None
    key_file = explicit_file or default_anchor_key_path()
    source = ("explicit_file" if explicit_file else
              "env" if os.environ.get("UAOXXX_ANCHOR_KEY_FILE")
              else "default_config")
    # R4-2: containment by REAL path, not literal parent name --
    # a key in a subdirectory of the state dir, or reached through
    # a symlink alias of it, is still inside it.
    key_real = os.path.realpath(key_file)
    for protected in (state_path, anchor_path):
        if not protected:
            continue
        protected_dir = os.path.realpath(
            os.path.dirname(os.path.abspath(protected)))
        if key_real == protected_dir or os.path.commonpath(
                [key_real, protected_dir]) == protected_dir:
            raise AuditError(
                f"anchor key file {key_file!r} resolves inside "
                "the state directory; the key must live OUTSIDE "
                "it (realpath containment, R4-2) or a state-dir "
                "writer can read it and forge the anchor -- set "
                "UAOXXX_ANCHOR_KEY_FILE to a separate config path")
    if os.path.exists(key_file):
        return _load_anchor_key(key_file), source, key_file
    existing = (state_path and os.path.exists(state_path)) or \
        (anchor_path and os.path.exists(anchor_path))
    if existing or read_only:
        raise AuditError(
            f"anchor key file {key_file!r} missing for an existing "
            "persisted deployment; boot refused (R3-1) -- restore "
            "the key from backup or set UAOXXX_ANCHOR_KEY_FILE; "
            "refusing to generate a new key and silently "
            "re-anchor possibly-tampered state")
    return _generate_anchor_key(key_file), source, key_file


def _hwm_dir(key_file: str | None) -> str:
    """Directory holding high-water marks (R4-1): beside the anchor
    key, i.e. in the config directory OUTSIDE the state directory.
    Explicit key bytes have no file; their marks live in the default
    config directory so embedders get the same rollback refusal."""
    if key_file:
        return os.path.dirname(os.path.abspath(key_file))
    return os.path.dirname(os.path.abspath(default_anchor_key_path()))


def _state_fingerprint(state_path: str | None) -> str:
    """Fingerprint of the REAL state path (R5-2): the mark is keyed
    by deployment_id AND this, so two deployments that reuse an
    explicit id at different state paths (or a fresh reinstall at a
    new path) do not collide, while rollback/deletion at the SAME
    path still refuses."""
    real = os.path.realpath(os.path.abspath(state_path)) \
        if state_path else ""
    return hashlib.sha256(real.encode()).hexdigest()[:24]


def _hwm_path(key_file: str | None, deployment_id: str,
              state_path: str | None = None) -> str:
    digest = hashlib.sha256(
        f"{deployment_id}\0{_state_fingerprint(state_path)}"
        .encode()).hexdigest()[:24]
    return os.path.join(_hwm_dir(key_file),
                        f"anchor-hwm-{digest}.json")


def _legacy_hwm_path(key_file: str | None,
                     deployment_id: str) -> str:
    """Pre-R5-2 mark location (deployment_id alone).  Adopted once
    at boot after HMAC + chain verification, then superseded by
    the path-keyed mark on the next durable save."""
    digest = hashlib.sha256(deployment_id.encode()).hexdigest()[:24]
    return os.path.join(_hwm_dir(key_file),
                        f"anchor-hwm-{digest}.json")


def _load_hwm(path: str, key: bytes, deployment_id: str,
              state_fingerprint: str | None = None) -> dict:
    """Load + HMAC-verify a high-water mark; fail closed."""
    try:
        with open(path, encoding="utf-8") as f:
            snap = json.load(f)
    except (OSError, ValueError) as e:
        raise AuditError(
            f"anchor high-water mark {path!r} unreadable ({e}); "
            "boot refused (R4-1)") from e
    if not isinstance(snap, dict) \
            or snap.get("deployment_id") != deployment_id \
            or not isinstance(snap.get("length"), int) \
            or isinstance(snap.get("length"), bool) \
            or snap["length"] < 0 \
            or not isinstance(snap.get("head_hash"), str) \
            or not isinstance(snap.get("counter"), int) \
            or isinstance(snap.get("counter"), bool) \
            or snap["counter"] < 1 \
            or (state_fingerprint is not None
                and "state_fingerprint" in snap
                and snap["state_fingerprint"] != state_fingerprint):
        raise AuditError(
            "anchor high-water mark malformed or for another "
            "deployment/state path; boot refused (R4-1/R5-2, "
            "fail closed)")
    mac = snap.get("hmac_sha256")
    body = {k: v for k, v in snap.items() if k != "hmac_sha256"}
    expected = hmac.new(key, canonical_json(body),
                        hashlib.sha256).hexdigest()
    legacy = hmac.new(key, canonical_json_legacy(body),
                      hashlib.sha256).hexdigest()
    if not isinstance(mac, str) or not (
            hmac.compare_digest(mac, expected)
            or hmac.compare_digest(mac, legacy)):
        raise AuditError(
            "anchor high-water mark HMAC verification failed; it "
            "was re-written without the anchor key (R4-1, "
            "fail closed)")
    return snap


def _write_hwm(path: str, key: bytes, deployment_id: str,
               length: int, head_hash: str,
               state_fingerprint: str | None = None,
               prior_counter: int = 0) -> dict:
    """Advance the high-water mark monotonically (R4-1).

    Refuses to move it backwards or sideways: a shorter chain, or
    the same length with a different head, than the mark already
    records is a rollback/replacement, never a save."""
    counter = prior_counter + 1
    if os.path.exists(path):
        prior = _load_hwm(path, key, deployment_id,
                          state_fingerprint)
        if length < prior["length"] or (
                length == prior["length"]
                and head_hash != prior["head_hash"]):
            raise AuditError(
                f"refusing to move anchor high-water mark "
                f"backwards (mark length {prior['length']}, save "
                f"length {length}; rollback/replacement, R4-1)")
        counter = prior["counter"] + 1
    body = {"deployment_id": deployment_id, "length": length,
            "head_hash": head_hash, "counter": counter,
            "state_fingerprint": state_fingerprint,
            "updated_at": time.time(), "hwm_auth": "hmac-sha256"}
    snap = dict(body)
    snap["hmac_sha256"] = hmac.new(
        key, canonical_json(body), hashlib.sha256).hexdigest()
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    tmp = f"{path}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(snap, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return snap


def _chain_of(entries):
    chain = AuditChain()
    chain.entries = list(entries)
    return chain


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

def genesis_signing_message(principal: Principal, *,
                            deployment_id: str | None,
                            nonce: str, issued_at: float) -> bytes:
    """Proof-of-possession the genesis admin signs for the official
    bootstrap endpoint (C-04): deployment + exact principal + nonce
    + issue time.  Genesis is one-time; a second genesis (any key)
    on a bootstrapped deployment is refused."""
    return canonical_json({
        "deployment_id": deployment_id,
        "genesis_principal": _principal_dict(principal),
        "nonce": nonce, "issued_at": issued_at})

def adapter_binding_signing_message(adapter_name: str,
                                    principal_id: str, *,
                                    deployment_id: str | None) -> bytes:
    """Admin signature binding an adapter to the registered principal
    whose key may attest its unknown outcomes (H-01)."""
    return canonical_json({
        "deployment_id": deployment_id,
        "bind_adapter_principal": {"adapter": adapter_name,
                                   "principal_id": principal_id}})

def outcome_signing_message(decision_id: str, outcome: str, *,
                            principal_id: str,
                            deployment_id: str | None,
                            nonce: str, issued_at: float) -> bytes:
    """Registered principal signs a later outcome for a gateway
    decision (M-07/K-13): ground truth arrives signed, single-use."""
    return canonical_json({
        "deployment_id": deployment_id,
        "record_later_outcome": {"decision_id": decision_id,
                                 "outcome": outcome,
                                 "principal_id": principal_id},
        "nonce": nonce, "issued_at": issued_at})

def discover_signing_message(capability, *, discoverer_id: str,
                             deployment_id: str | None) -> bytes:
    """Discoverer signs a capability discovery (official inbox path)."""
    return canonical_json({
        "deployment_id": deployment_id,
        "discover_capability": {
            "capability_id": capability.capability_id,
            "operation": capability.operation,
            "risk": capability.risk,
            "resources": list(capability.resources),
            "description": capability.description,
            "discoverer_id": discoverer_id}})

def shell_mutation_signing_message(context_name: str, *,
                                   principal_id: str,
                                   deployment_id: str | None,
                                   nonce: str,
                                   issued_at: float) -> bytes:
    """Attested human signs a shell context mutation (M-07): the
    shell reshapes, the kernel fingerprint must not change."""
    return canonical_json({
        "deployment_id": deployment_id,
        "shell_mutate": {"context": context_name,
                         "principal_id": principal_id},
        "nonce": nonce, "issued_at": issued_at})

def _resolve_kernel_lock(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    env = os.environ.get("UAOXXX_KERNEL_LOCK")
    if env:
        return env
    for cand in (os.path.join(os.getcwd(), "kernel.lock"),
                 os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "..", "..", "kernel.lock")):
        if os.path.isfile(cand):
            return os.path.normpath(cand)
    return None

def _fingerprint_dir(base: str, files: list) -> str:
    """kernel_fingerprint recomputed inline (not via kernel_lock):
    a shadow package that patches verify_lock must still face a
    content check in this module (re-audit 9497901 R-03)."""
    h = hashlib.sha256()
    h.update(KERNEL_ABI.encode())
    for name in files:
        with open(os.path.join(base, name), "rb") as f:
            data = f.read()
        h.update(name.encode())
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()

def _check_loaded_package_content(lock_path: str) -> None:
    """Content guard replacing the location guard (R-01..R-03).

    The loaded package may legitimately live in site-packages
    (Docker: /app/src beside the lock, package pip-installed) or
    in src/uaoxxx, and the lock may be relocated without src/
    beside it.  Location proves nothing; content does: the
    loaded package's locked files must hash to the lock
    fingerprint, and a src/uaoxxx tree beside the lock, when
    present, must hash to it too.  Foreign startup hooks are
    refused: a sitecustomize/usercustomize loaded from outside
    the interpreter's own sysconfig directories (e.g. a
    PYTHONPATH directory) can mutate policy tables in memory
    without touching tree, lock or bytecode (R-02) -- that needs
    no tree replacement, only environment control.  As a second
    line, the in-memory OPERATION_MIN_RISK must equal the literal
    in the locked policy.py source, and an already-loaded
    standard-library module shadowed from outside the
    interpreter's own directories (e.g. a uuid.py on PYTHONPATH
    wrapping policy functions, Q-01) refuses.  That is a
    general check on loaded stdlib names, not closure of the
    class: controlling the process environment ALONE still
    suffices to bypass this lock -- a PYTHONPATH directory is
    in-process code execution before and after this check
    (a not-yet-imported stdlib or dependency module shadowed
    the same way, a stdlib shadow that removes its own
    directory from sys.path after loading (S-01), .pth hooks,
    replacing this module itself, or replacing the
    cryptography library that verifies the lock signature).
    The lock is NOT protection against whoever controls the
    process environment; closing that needs an external
    verifier / signed image / an environment that forbids
    PYTHONPATH, an owner decision (OWNER_QUESTIONS item 21).
    """
    try:
        with open(lock_path) as f:
            lock = json.load(f)
    except (OSError, ValueError) as e:
        raise MutationError(
            f"kernel.lock unreadable at {lock_path}: {e}; "
            "official startup refused (H-02)") from e
    if lock.get("files") != KERNEL_FILES or \
            lock.get("kernel_abi") != KERNEL_ABI:
        raise MutationError(
            "kernel.lock file list/ABI does not cover this kernel; "
            "official startup refused (R-03)")
    want = lock.get("kernel_fingerprint")
    loaded = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
    try:
        got = _fingerprint_dir(loaded, KERNEL_FILES)
    except OSError as e:
        raise MutationError(
            f"loaded uaoxxx package at {loaded} is missing locked "
            f"files ({e}); official startup refused (R-01/R-03)")
    if got != want:
        raise MutationError(
            "loaded uaoxxx package content does not match "
            "kernel.lock fingerprint (shadowed or modified "
            "package); official startup refused (R-03)")
    beside = os.path.join(os.path.dirname(os.path.abspath(lock_path)),
                          "src", "uaoxxx")
    if os.path.isdir(beside) and \
            os.path.realpath(beside) != loaded:
        try:
            beside_fp = _fingerprint_dir(beside, KERNEL_FILES)
        except OSError:
            beside_fp = None
        if beside_fp != want:
            raise MutationError(
                "src/uaoxxx beside kernel.lock does not match the "
                "lock fingerprint; official startup refused "
                "(R-01: installed package and locked tree differ)")
    for name, mod in list(sys.modules.items()):
        if name == "uaoxxx" or name.startswith("uaoxxx."):
            f = getattr(mod, "__file__", None)
            if f and os.path.realpath(os.path.dirname(
                    os.path.abspath(f))) != loaded and \
                    not os.path.realpath(os.path.abspath(f)).startswith(
                        loaded + os.sep):
                raise MutationError(
                    f"loaded module {name} comes from outside the "
                    f"verified package ({f}); official startup "
                    "refused (R-02)")
    trusted_dirs = tuple(
        os.path.realpath(sysconfig.get_path(k))
        for k in ("stdlib", "platlib", "purelib")
        if sysconfig.get_path(k))
    # Q-01: general stdlib-shadow check.  A PYTHONPATH directory
    # precedes stdlib in sys.path, so one uuid.py there loads
    # instead of the real uuid and can wrap policy functions
    # without touching tree/lock/bytecode or any package module.
    # Refuse any already-loaded top-level stdlib module whose
    # file lives outside the interpreter's own directories.
    # Loaded modules only: a shadow of a module first imported
    # after boot is not seen here (declared limit above).
    for name, mod in list(sys.modules.items()):
        top = name.split(".")[0]
        if top not in sys.stdlib_module_names or "." in name:
            continue
        # __file__ alone can be overwritten by the shadow
        # itself (globals().update(real.__dict__)); the spec
        # origin still names where it was loaded from.
        origins = {getattr(mod, "__file__", None),
                   getattr(getattr(mod, "__spec__", None),
                           "origin", None)}
        origins = {f for f in origins
                   if f and os.sep in f}  # skip built-in/frozen
        if not origins:
            continue
        forms = tuple(form for f in origins
                      for form in (os.path.abspath(f),
                                   os.path.realpath(
                                       os.path.abspath(f))))
        if not all(any(form.startswith(tuple(d + os.sep
                                             for d in trusted_dirs))
                       for form in (os.path.abspath(f),
                                    os.path.realpath(
                                        os.path.abspath(f))))
                   for f in origins):
            f = sorted(origins)[0]
            raise MutationError(
                f"standard-library module {name} was loaded "
                f"from {f!r}, outside the interpreter's own "
                "directories (shadowed, e.g. via PYTHONPATH); "
                "official startup refused (Q-01). Remove it "
                "from PYTHONPATH, or use a signed image/"
                "external verifier (owner decision).")
    # A shadow can overwrite its own __file__/__spec__ from the
    # real module's __dict__, hiding its origin above, so also
    # scan sys.path itself: any stdlib-named module/package
    # sitting on a sys.path entry outside the interpreter's own
    # directories shadows stdlib for later imports too, and its
    # mere presence refuses official boot (Q-01).  The file on
    # the path is NOT sufficient evidence, though (S-01): a
    # shadow that loads the real module into sys.modules and
    # then removes its own directory from sys.path passes both
    # this scan and the origin check above, and stdlib
    # shadowing therefore remains possible inside the declared
    # limit.  Non-stdlib dependency shadows likewise remain --
    # including cryptography itself, the very library that
    # verifies the lock signature, which environment control
    # can replace wholesale.  None of this closes the class.
    for entry in sys.path:
        base = os.path.realpath(entry or os.getcwd())
        if any(base == d or base.startswith(d + os.sep)
               for d in trusted_dirs):
            continue
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for fn in names:
            stem = fn[:-3] if fn.endswith(".py") else fn
            if stem in sys.stdlib_module_names and (
                    fn.endswith(".py") or os.path.isfile(
                        os.path.join(base, fn, "__init__.py"))):
                raise MutationError(
                    f"standard-library module {stem} is shadowed "
                    f"by {os.path.join(base, fn)!r} on sys.path, "
                    "outside the interpreter's own directories; "
                    "official startup refused (Q-01). Remove it "
                    "from PYTHONPATH, or use a signed image/"
                    "external verifier (owner decision).")
    for hook in ("sitecustomize", "usercustomize"):
        mod = sys.modules.get(hook)
        if mod is None:
            continue
        f = getattr(mod, "__file__", None)
        # Compare unresolved too: distro sitecustomize may be a
        # symlink from stdlib into /etc (legitimate), while a
        # PYTHONPATH hook's own path is outside either way.
        forms = (os.path.abspath(f), os.path.realpath(
            os.path.abspath(f))) if f else ()
        if not f or not any(
                form.startswith(tuple(d + os.sep
                                      for d in trusted_dirs))
                for form in forms):
            raise MutationError(
                f"{hook} was loaded from {f!r}, outside the "
                "interpreter's own directories; a PYTHONPATH "
                "startup hook can mutate policy in memory without "
                "touching tree/lock/bytecode -- official startup "
                "refused (R-02). Remove it from PYTHONPATH, or "
                "use a signed image/external verifier (owner "
                "decision).")
    # In-memory policy table vs locked source literal (R-02).
    try:
        tree = ast.parse(open(os.path.join(loaded, "policy.py"),
                              "rb").read())
        literal = None
        for node in tree.body:
            targets = getattr(node, "targets", None) or \
                ([node.target] if hasattr(node, "target") else [])
            if any(isinstance(t, ast.Name) and
                   t.id == "OPERATION_MIN_RISK" for t in targets):
                literal = ast.literal_eval(node.value)
        if literal is None or dict(OPERATION_MIN_RISK) != literal:
            raise MutationError(
                "in-memory OPERATION_MIN_RISK differs from the "
                "locked policy.py source (runtime mutation, e.g. "
                "sitecustomize); official startup refused (R-02)")
    except MutationError:
        raise
    except Exception as e:
        raise MutationError(
            f"cannot verify in-memory policy table against locked "
            f"source: {e}; official startup refused (R-02)") from e


def official_kernel(state_path: str | None = None,
                    deployment_id: str | None = None,
                    ephemeral: bool = False,
                    read_only: bool = False,
                    model_dir: str | None = None,
                    pinned_model_key_hex: str | None = None,
                    kernel_lock_path: str | None = None,
                    kernel_lock_sig_path: str | None = None,
                    pinned_kernel_lock_key_hex: str | None = None,
                    skip_kernel_lock: bool = False,
                    anchor_key_file: str | None = None,
                    identity_registrars=None,
                    identity_threshold=None,
                    identity_revoked_keys=None,
                    identity_mode: str | None = None,
                    **kwargs) -> "Kernel":
    """Kernel for official run paths (CLI serve/demo/status, API
    embedders, docker-compose entrypoint) -- S-01/P-04/C-02/C-03/H-02.

    Durable by default: ``state_path`` defaults to
    ``default_state_path()``, the full security state + audit chain
    persist there (anchor beside it), and the deployment_id is
    explicit (arg/env) or generated once and persisted, never
    derived from the admin key.  ``ephemeral=True`` is the explicit
    opt-in to in-memory state with a random per-process id.

    ``kernel.lock`` is verified at boot (H-02) and a mismatch or a
    missing lock refuses startup; the owner's signature over the
    lock (``kernel.lock.sig`` beside it, or
    ``kernel_lock_sig_path``) is verified immediately after, against
    the trusted key from ``pinned_kernel_lock_key_hex`` (argument,
    tests with a temporary key), else the code-pinned constant
    (``UAOXXX_PINNED_KERNEL_KEY_HEX`` may only confirm that constant;
    a differing value refuses, F-06) — a missing/invalid signature
    refuses startup just the same.
    ``skip_kernel_lock=True`` (CLI ``--skip-kernel-lock``) is the
    explicit tests/development bypass of both checks and is
    announced in status; ``UAOXXX_SKIP_KERNEL_LOCK=1`` in the
    environment REFUSES official startup instead (F-07: the process
    environment must not silently drop the lock).  Published
    weights load from
    ``model_dir`` (default: ``UAOXXX_MODEL_DIR`` or the repo
    ``artifacts/hf/model``); pass ``model_dir=""`` to disable and
    run in declared rules mode.
    """
    if os.environ.get("UAOXXX_SKIP_KERNEL_LOCK") == "1" and \
            not skip_kernel_lock:
        raise MutationError(
            "UAOXXX_SKIP_KERNEL_LOCK=1 is set in the environment; "
            "official startup refused (F-07) -- the environment "
            "must not drop kernel.lock verification. Unset it, or "
            "for tests/development pass the explicit "
            "--skip-kernel-lock flag / skip_kernel_lock=True.")
    skip = skip_kernel_lock
    lock_verified: bool | None = None
    signature_verified: bool | None = None
    key_source: str | None = None
    if skip:
        lock_verified = False
        signature_verified = False
    else:
        lock_path = _resolve_kernel_lock(kernel_lock_path)
        if lock_path is None:
            raise MutationError(
                "kernel.lock not found (looked in cwd and repo root; "
                "set --kernel-lock/UAOXXX_KERNEL_LOCK); official "
                "startup refused (H-02). Tests/development may pass "
                "skip_kernel_lock=True / --skip-kernel-lock.")
        # R-01..R-03 (re-audit 9497901): content guard, not
        # location -- Docker's pip-installed package beside
        # /app/src boots, a modified/shadowed package refuses
        # wherever the lock sits, foreign sitecustomize refuses.
        _check_loaded_package_content(lock_path)
        try:
            ok = verify_lock(lock_path)
        except Exception as e:
            raise MutationError(
                f"kernel.lock verification failed at {lock_path}: "
                f"{e}; official startup refused (H-02)") from e
        if not ok:
            raise MutationError(
                f"kernel.lock fingerprint mismatch at {lock_path}: "
                "kernel files differ from the locked fingerprint; "
                "official startup refused (H-02). Regenerate with "
                "`uaoxxx kernel-lock kernel.lock` only as a "
                "deliberate kernel change, then have the owner "
                "re-sign it (`uaoxxx sign-lock kernel.lock --key "
                "<pem>`).")
        # A matching fingerprint is not enough: whoever tampered
        # with a kernel file can regenerate the lock.  The owner's
        # signature over the lock is what they cannot forge.
        try:
            key_source = verify_lock_signature(
                lock_path, sig_path=kernel_lock_sig_path,
                pinned_hex=pinned_kernel_lock_key_hex)
        except Exception as e:
            raise MutationError(
                f"kernel.lock signature verification failed at "
                f"{lock_path}: {e}; official startup refused "
                "(H-02). Tests/development may pass "
                "skip_kernel_lock=True / --skip-kernel-lock.") from e
        lock_verified = True
        signature_verified = True
    if model_dir is None:
        model_dir = default_model_dir()
    elif model_dir == "":
        model_dir = None
    # S-02: official identity mode is quorum by default.  Registrar
    # config comes from arguments or operator environment; explicit
    # identity_mode="development" is the declared dev opt-in only.
    if identity_registrars is None and os.environ.get(
            "UAOXXX_IDENTITY_REGISTRARS_JSON"):
        try:
            identity_registrars = json.loads(os.environ[
                "UAOXXX_IDENTITY_REGISTRARS_JSON"])
        except ValueError as e:
            raise MutationError(
                "UAOXXX_IDENTITY_REGISTRARS_JSON is not valid JSON; "
                f"official startup refused (S-02): {e}") from e
    if identity_threshold is None and os.environ.get(
            "UAOXXX_IDENTITY_THRESHOLD"):
        try:
            identity_threshold = int(os.environ[
                "UAOXXX_IDENTITY_THRESHOLD"])
        except ValueError as e:
            raise MutationError(
                "UAOXXX_IDENTITY_THRESHOLD is not an integer; "
                "official startup refused (S-02)") from e
    if identity_revoked_keys is None and os.environ.get(
            "UAOXXX_IDENTITY_REVOKED_KEYS"):
        identity_revoked_keys = [
            k.strip() for k in os.environ[
                "UAOXXX_IDENTITY_REVOKED_KEYS"].split(",")
            if k.strip()]
    common = dict(model_dir=model_dir,
                  identity_registrars=identity_registrars,
                  identity_threshold=identity_threshold,
                  identity_revoked_keys=identity_revoked_keys,
                  identity_mode=identity_mode or "quorum",
                  pinned_model_key_hex=pinned_model_key_hex,
                  kernel_lock_verified=lock_verified,
                  kernel_lock_signature_verified=signature_verified,
                  kernel_lock_key_source=key_source,
                  kernel_lock_skipped=bool(skip),
                  anchor_key_file=anchor_key_file)
    if ephemeral:
        dep = deployment_id or os.environ.get("UAOXXX_DEPLOYMENT_ID") \
            or ("dep-ephemeral-" + uuid.uuid4().hex)
        return Kernel(deployment_id=dep, **common, **kwargs)
    return Kernel(state_path=state_path or default_state_path(),
                  deployment_id=deployment_id, read_only=read_only,
                  **common, **kwargs)

class Kernel:
    abi = KERNEL_ABI
    def __init__(self, operations=DEFAULT_OPERATIONS,
                 anchor_path: str | None = None,
                 state_path: str | None = None,
                 genesis_admin: Principal | None = None,
                 deployment_id: str | None = None,
                 model_dir: str | None = None,
                 pinned_model_key_hex: str | None = None,
                 kernel_lock_verified: bool | None = None,
                 kernel_lock_signature_verified: bool | None = None,
                 kernel_lock_key_source: str | None = None,
                 kernel_lock_skipped: bool = False,
                 read_only: bool = False,
                 anchor_key_file: str | None = None,
                 anchor_key: bytes | None = None,
                 identity_registrars=None,
                 identity_threshold: int | None = None,
                 identity_revoked_keys=None,
                 identity_mode: str | None = None):
        # R-01/S-01: explicit deployment id wins (arg, then env).
        # With a state store it is persisted (or a random one is
        # generated and persisted) below; only without either does
        # the derived-from-admin-key fallback apply.
        self._deployment_id = deployment_id or \
            os.environ.get("UAOXXX_DEPLOYMENT_ID") or None
        self._deployment_id_source = ("explicit"
                                      if self._deployment_id else None)
        self.kernel_lock_verified = kernel_lock_verified
        self.kernel_lock_signature_verified = \
            kernel_lock_signature_verified
        self.kernel_lock_key_source = kernel_lock_key_source
        self.kernel_lock_skipped = kernel_lock_skipped
        self._registry_lock = threading.RLock()
        self._persist_cond = threading.Condition(threading.RLock())
        self._tx_local = threading.local()
        self._persisting = False
        self._persist_dirty = False
        self._last_state_digest: str | None = None
        self._anchor_warning: str | None = None
        self._anchor_key: bytes | None = None
        self._hwm_path: str | None = None
        self._hwm_snapshot: dict | None = None
        self._hwm_legacy_path: str | None = None
        self._legacy_state = False
        self._consumed_outcome_nonces: dict[str, float] = {}  # nonce->consumed_at
        # R7-15: nonce->retain_until (validity of the guarded
        # message); eviction is per nonce past its own instant.
        self._consumed_outcome_nonce_retain_until: \
            dict[str, float] = {}
        # N-R1: read-only kernels (uaoxxx status) never write state,
        # chain or anchor and refuse every mutation/execution.
        self.read_only = read_only
        self._state_file_missing = False
        # N-R2 provenance: signatures that authorised each registry
        # entry, persisted in the snapshot and re-verified at load.
        self._enrollment_signatures: dict[str, str | None] = {}
        self._authority_provenance: dict[str, dict] = {}
        # N-R5 incremental learning persistence trackers.
        self._persisted_decision_hashes: dict[str, str] = {}
        self._persisted_record_hashes: dict[str, str] = {}
        self._persisted_outcome_keys: set[tuple] = set()
        # P-06: private registries; public access is read-only views.
        self._principals: dict[str, Principal] = {}
        self._authorities: dict[str, Authority] = {}
        self.admin_principal_id: str | None = None
        self._attested_human_ids: dict[str, str] = {}
        self._attested_by: dict[str, str] = {}
        # S-02 identity registry (M-of-N ceremony).  Resolved
        # before any state restore so boot provenance can verify
        # persisted ceremony proofs against this configuration.
        (self.identity_mode, self._identity_registrars,
         self.identity_threshold,
         self._identity_revoked_keys) = _resolve_identity_config(
            identity_registrars, identity_threshold,
            identity_revoked_keys, identity_mode)
        self._identity_ceremonies: dict[str, dict] = {}
        # principal_id -> admin-signed registrar-key tombstones
        self._identity_revoked_tombstones: dict[str, str] = {}
        self._consumed_grant_nonces: set[str] = set()
        self._consumed_maturation_nonces: set[str] = set()
        # R7 M-02 revocation tombstones: target_id -> admin
        # signature hex that revoked it.  Persisted in the
        # security snapshot and re-verified at load (N-R2 style),
        # so a revoked authority/principal stays revoked across
        # restarts and can never be re-registered under the
        # same id.
        self._revoked_authorities: dict[str, str] = {}
        self._revoked_principals: dict[str, str] = {}
        # R7 re-verify N-05: public-key tombstones.  Revoking a
        # principal also blacklists its key itself, so the same
        # key cannot re-enroll under a new principal_id.
        # key_hex -> (principal_id, admin signature hex)
        self._revoked_keys: dict[str, tuple[str, str]] = {}
        # N-09 (partial): kernel-owned revocation epoch.  Starts
        # at 1 (the delegation-token schema floor) and increments
        # exactly once per NEW tombstone event; idempotent
        # re-revocation adds 0.  Persisted in the snapshot with a
        # computed revoked-set digest and recorded in each
        # revocation audit event.  Declared residual: no kernel
        # operational signing key exists (INV-06 TPM/HSM No-Go),
        # so this is not yet v3's Signed Revocation Epoch /
        # Merkle CRL statement -- the epoch is anchored by the
        # snapshot anchor/HWM and the audit chain, not signed.
        self._revocation_epoch: int = 1
        self.policy = PolicyEngine(known_operations=set(operations))
        self.approvals = ApprovalStore()
        self.audit = AuditChain()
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
        # (env), otherwise absent and the gateway denies them
        # fail-closed.
        self.adapters = default_adapters(
            http_base_url=os.environ.get("UAOXXX_HTTP_BASE_URL") or None,
            webhook_url=os.environ.get("UAOXXX_WEBHOOK_URL") or None,
            openai_base_url=os.environ.get("UAOXXX_OPENAI_BASE_URL")
            or None,
            openai_model=os.environ.get("UAOXXX_OPENAI_MODEL",
                                        "mock-model"),
            openai_api_key=os.environ.get("OPENAI_API_KEY") or None)
        # Durable state (N-03/C-02/C-05) when configured.  The anchor
        # lives beside the state file by default (H-12) but is
        # HMAC-authenticated with a key held OUTSIDE the state
        # directory (R3-1), resolved BEFORE the store creates the
        # state file so "existing deployment, missing key" refuses
        # instead of generating a key and re-anchoring.
        state_path = state_path or \
            os.environ.get("UAOXXX_STATE_PATH") or None
        self.state_path = state_path
        if anchor_path is None and state_path:
            anchor_path = state_path + ".anchor.json"
        self._state_file_missing = bool(
            read_only and state_path
            and not os.path.isfile(state_path))
        if self._state_file_missing:
            # Diagnostic on a never-booted deployment: report fresh
            # state, create nothing, need no anchor key (N-R1).
            self._anchor_key_source = "none_fresh_readonly"
            self._anchor_key_file = None
            anchor_key_resolved = None
        else:
            anchor_key_resolved, self._anchor_key_source, \
                self._anchor_key_file = _resolve_anchor_key(
                    state_path, anchor_path, anchor_key_file,
                    anchor_key, read_only)
        self._anchor_key = anchor_key_resolved
        migrate_unsigned = \
            os.environ.get("UAOXXX_ANCHOR_MIGRATE_UNSIGNED") == "1" \
            and not read_only
        if migrate_unsigned:
            self._anchor_warning = (
                "UAOXXX_ANCHOR_MIGRATE_UNSIGNED=1: accepting a "
                "pre-R3 unsigned anchor ONCE and re-anchoring it "
                "HMAC-signed; owner must have verified the chain "
                "manually first (R3-1 migration)")
        self.anchor = ExternalAnchor(
            path=anchor_path, key=anchor_key_resolved,
            key_source=self._anchor_key_source,
            allow_unsigned_legacy=migrate_unsigned)
        if self._state_file_missing:
            self.state_store = None
        else:
            self.state_store = GatewayStateStore(
                state_path, read_only=read_only) if state_path else None
        self.anchor.extra_provider = lambda: {
            "state_sha256": self._last_state_digest,
            "deployment_id": self._deployment_id}
        try:
            restored = False
            if self.state_store is not None:
                self._deployment_id = self.state_store.deployment_id(
                    self._deployment_id)
                if self._deployment_id_source is None:
                    self._deployment_id_source = "persisted_state_store"
                snapshot, chain, digest, learning_state = \
                    self.state_store.load_security_state()
                if snapshot is not None:
                    self._verify_anchor_at_boot(chain, digest)
                    self._verify_hwm_at_boot(chain,
                                             existing_snapshot=True)
                    # R3-2/R3-3: usage/fingerprints/nonces tables
                    # must hold at least what the chain proves.
                    self.state_store.verify_consumption_against_chain(
                        chain)
                    self._restore_snapshot(snapshot, chain, learning_state)
                    self.audit.entries = list(chain.entries)
                    self._last_state_digest = digest
                    restored = True
                else:
                    # R4-1: a fresh-looking state file whose
                    # deployment already has a high-water mark is a
                    # deleted/rolled-back state, not a new deployment.
                    self._verify_hwm_at_boot(chain,
                                             existing_snapshot=False)
                    if self.state_store.has_prior_activity():
                        # C-05 legacy file: consumption exists but no
                        # security snapshot (pre-remediation format).
                        # A fresh genesis here would silently take
                        # over a served deployment, so genesis is
                        # refused and status declares the legacy state.
                        self._legacy_state = True
                        self._anchor_warning = (
                            "legacy state file has gateway consumption "
                            "but no security snapshot; genesis refused "
                            "(C-05) -- start a fresh state file or "
                            "restore from a post-remediation snapshot")
        except BaseException:
            # Failed boot must not leak the single-writer flock.
            if self.state_store is not None:
                self.state_store.close()
                self.state_store = None
            raise
        # Wire the live registries into every component that must
        # authenticate against them rather than trust the caller.
        self.approvals.deployment_id_getter = lambda: self.deployment_id
        self.approvals.operation_min_risk = self.policy.operation_min_risk
        self.approvals.principals = self.principals
        self.approvals.attested_human_ids = self.attested_human_ids
        # D4/I-19: every learning deletion lands in the audit chain
        # as a recorded decision; no silent prune.
        self.learning.on_deletion = lambda entry: self.audit.append(
            "deletion_decision", "kernel", dict(entry))
        self.learning.principals = self.principals
        self.learning.attested_human_ids = self.attested_human_ids
        self.inbox.attested_human_ids = self.attested_human_ids
        self.reconciler.principals = self.principals
        self.reconciler.attested_human_ids = self.attested_human_ids
        self.gateway = ToolGateway(
            self.policy, self.approvals, self.audit,
            self.reconciler, self.learning, self.shell,
            self.adapters,
            principals=self.principals,
            authorities=self.authorities,
            inbox=self.inbox,
            # Durable mode anchors via the persist hook (snapshot
            # digest bound); standalone anchoring would race it.
            anchor=None if self.state_store is not None else self.anchor,
            state_store=self.state_store,
            attested_by=self.attested_by,
            revoked_authorities=self._revoked_authorities)
        self.gateway.deployment_id_getter = lambda: self.deployment_id
        self.gateway.admin_principal_id = self.admin_principal_id
        self.gateway.read_only = read_only
        # Z-06: paths the adapter child must never write or
        # read (state DB, its anchor, the anchor key file).
        self.gateway.protected_paths = tuple(
            p for p in (state_path,
                        (state_path + ".anchor.json")
                        if state_path else None,
                        getattr(self, "_anchor_key_file", None))
            if p)
        # C-03: verified published weights, or declared rules mode.
        if model_dir is None:
            model_dir = os.environ.get("UAOXXX_MODEL_DIR") or None
        self.model_bundle = load_model_bundle(
            model_dir, pinned_public_key_hex=pinned_model_key_hex)
        self.gateway.model_bundle = self.model_bundle
        self.fingerprint = kernel_fingerprint()
        if self.state_store is not None and not read_only:
            # C-02: every audited mutation persists snapshot+chain+
            # anchor before the operation returns (coalesced under
            # concurrency, see _persist).
            # Audit appends mark dirty only; explicit persist points
            # (registry wrappers, gateway intent/finally, signed
            # official operations) write before returning, so one
            # submit is intent-persist + final-persist, not a full
            # snapshot per audit entry (N-R5).
            self.audit.on_append = lambda _e: self._mark_persist_dirty()
            self.approvals.on_change = self._persist
            self.learning.on_change = self._persist
            self.gateway.persist_callback = self._persist
        if not read_only:
            self.audit.append("kernel_boot", "kernel",
                              {"abi": self.abi,
                               "fingerprint": self.fingerprint,
                               "deployment_id": self.deployment_id,
                               "deployment_id_source":
                                   self.deployment_id_source,
                               "read_only": self.read_only,
                "state_file_missing": self._state_file_missing,
                "durable_state": bool(self.state_store),
                               "restored_security_state": restored,
                               "principals_restored":
                                   len(self._principals) if restored else 0,
                               "model_mode": self.model_bundle.mode,
                               "kernel_lock_verified":
                                   self.kernel_lock_verified,
                               "kernel_lock_signature_verified":
                                   self.kernel_lock_signature_verified,
                               "kernel_lock_key_source":
                                   self.kernel_lock_key_source,
                               "kernel_lock_skipped":
                                   self.kernel_lock_skipped})
        if self.state_store is None and not read_only:
            self.anchor.anchor(self.audit)
        elif self.state_store is not None and not read_only:
            self._persist()  # boot entry + snapshot + anchor durable
        if genesis_admin is not None:
            self.register_principal(genesis_admin, genesis=True)

    # -- durable security state (C-02/C-05/H-12) ----------------------
    def _verify_anchor_at_boot(self, chain, digest) -> None:
        """Anchor must exist and be a prefix of the stored chain.

        N-R2: a MISSING or empty anchor on an existing persisted
        deployment refuses boot -- it is not a warning.  Deleting
        the anchor was exactly how tail truncation and snapshot
        tampering were laundered in the reaudit.  Recovery is an
        owner decision (restore the anchor from backup, or start a
        fresh state file); the kernel never silently re-anchors."""
        if not self.anchor.path or not os.path.exists(self.anchor.path):
            raise AuditError(
                "anchor file missing for an existing persisted "
                "deployment; boot refused (N-R2) -- restore "
                f"{self.anchor.path!r} from backup or start a fresh "
                "state file; refusing to silently re-anchor")
        snap = self.anchor.load()  # raises AuditError if malformed
        if snap is None:
            raise AuditError(
                "anchor file empty for an existing persisted "
                "deployment; boot refused (N-R2)")
        if snap.get("deployment_id") not in (None, self._deployment_id):
            raise AuditError(
                "anchor deployment_id does not match state store "
                "(fail closed)")
        if len(chain.entries) < snap["length"]:
            raise AuditError(
                f"audit chain length {len(chain.entries)} shorter "
                f"than anchor length {snap['length']} (tail "
                "truncation/rollback; boot refused, C-02)")
        if snap["length"] > 0 and \
                chain.entries[snap["length"] - 1].entry_hash != \
                snap["head_hash"]:
            raise AuditError(
                "anchored audit head mismatch (replacement/rollback; "
                "boot refused, C-02)")
        if len(chain.entries) == snap["length"] and \
                snap.get("state_sha256") not in (None, digest):
            raise AuditError(
                "security snapshot digest does not match anchor "
                "(tamper; boot refused, C-02/C-05)")

    def _verify_hwm_at_boot(self, chain, *,
                            existing_snapshot: bool) -> None:
        """High-water mark must not be ahead of the stored chain.

        R4-1: restoring an older consistent copy of the whole state
        directory (DB + anchor) used to boot cleanly and re-execute
        signed requests past a signed cap, because nothing outside
        that directory remembered how far the chain had advanced.
        The mark lives beside the anchor key (config directory,
        outside the state directory), is HMAC-keyed by the anchor
        key, and advances on every durable save.  A chain shorter
        than the mark, or diverging at the mark's head, is a
        rollback/replacement and refuses boot; a missing mark on
        an existing deployment refuses too (deleting it must not
        launder a rollback).  Pre-R4 deployments migrate explicitly
        once (UAOXXX_HWM_MIGRATE=1, writer only, announced), after
        the owner verifies the chain manually.  Deleting state +
        mark + key together is a new deployment / owner decision;
        a writer holding the key defeats this (KMS/WORM, owner)."""
        if self.state_store is None or not self._anchor_key \
                or not self._deployment_id:
            return
        fp = _state_fingerprint(self.state_path)
        path = _hwm_path(self._anchor_key_file, self._deployment_id,
                         self.state_path)
        self._hwm_path = path
        legacy = _legacy_hwm_path(self._anchor_key_file,
                                  self._deployment_id)
        if not os.path.exists(path) and legacy != path \
                and os.path.exists(legacy):
            # Pre-R5-2 mark (deployment_id alone): verify it
            # against this chain exactly like a current mark, then
            # adopt it; the next durable save writes the
            # path-keyed mark and removes the legacy file.  A
            # rolled-back chain still refuses here.
            snap = _load_hwm(legacy, self._anchor_key,
                             self._deployment_id)
            self._check_chain_against_hwm(chain, snap, path,
                                          existing_snapshot)
            self._hwm_snapshot = snap
            self._hwm_legacy_path = legacy
            note = ("adopted pre-R5-2 high-water mark "
                    "(deployment_id-keyed); superseded by the "
                    "path-keyed mark on next durable save")
            self._anchor_warning = (
                f"{self._anchor_warning}; {note}"
                if self._anchor_warning else note)
            return
        if not os.path.exists(path):
            migrate = not self.read_only and (
                os.environ.get("UAOXXX_HWM_MIGRATE") == "1"
                or os.environ.get(
                    "UAOXXX_ANCHOR_MIGRATE_UNSIGNED") == "1")
            if existing_snapshot and not migrate:
                raise AuditError(
                    "anchor high-water mark missing for an existing "
                    "persisted deployment; boot refused (R4-1) -- "
                    f"restore {path!r} from backup, or migrate "
                    "explicitly once after manual chain "
                    "verification (UAOXXX_HWM_MIGRATE=1); refusing "
                    "to silently re-mark possibly rolled-back state")
            if existing_snapshot and migrate:
                note = ("UAOXXX_HWM_MIGRATE: initialising anchor "
                        "high-water mark for a pre-R4 deployment "
                        "ONCE; owner must have verified the chain "
                        "manually first (R4-1 migration)")
                self._anchor_warning = (
                    f"{self._anchor_warning}; {note}"
                    if self._anchor_warning else note)
            return
        snap = _load_hwm(path, self._anchor_key,
                         self._deployment_id, fp)
        self._check_chain_against_hwm(chain, snap, path,
                                      existing_snapshot)
        self._hwm_snapshot = snap

    def _check_chain_against_hwm(self, chain, snap, path,
                                 existing_snapshot: bool) -> None:
        """Refuse a chain behind/diverging from the mark (R4-1),
        distinguishing the cases in the message (R5-2): an empty
        chain at a marked path is state deletion or an intentional
        reinstall at the SAME path (owner procedure: explicitly
        delete the mark file named in the message, a recorded
        owner decision -- never done silently by the kernel); a
        shorter/diverging non-empty chain is rollback/replacement.
        A fresh deployment at a DIFFERENT state path has a
        different mark and never reaches this refusal."""
        if len(chain.entries) < snap["length"]:
            if not chain.entries and not existing_snapshot:
                raise AuditError(
                    "state is empty/new at this state path but an "
                    "anchor high-water mark exists for this "
                    f"deployment at this path (mark length "
                    f"{snap['length']}): the previous state was "
                    "deleted, or this is an intentional reinstall "
                    "at the same path; boot refused (R4-1/R5-2) "
                    "-- for an intentional reinstall the owner "
                    "must explicitly delete the mark file "
                    f"{path!r} (recorded owner decision; see "
                    "uao-doc:project/docs/AUDIT_REMEDIATION.md R5-2), otherwise "
                    "restore the state from backup")
            raise AuditError(
                f"audit chain length {len(chain.entries)} shorter "
                f"than anchor high-water mark length "
                f"{snap['length']} (state rollback to an older "
                "copy, or state deletion at this path; boot "
                "refused, R4-1) -- an intentional reinstall at "
                "the same path requires the owner to explicitly "
                f"delete the mark file {path!r} (R5-2 procedure)")
        if snap["length"] > 0 and \
                chain.entries[snap["length"] - 1].entry_hash != \
                snap["head_hash"]:
            raise AuditError(
                "audit chain diverges from anchor high-water mark "
                "head (rollback/replacement at this state path; "
                "boot refused, R4-1) -- an intentional reinstall "
                "at the same path requires the owner to "
                f"explicitly delete the mark file {path!r} "
                "(R5-2 procedure)")

    def _snapshot(self) -> dict:
        """Small core security snapshot (N-R5).

        Learning decisions/outcomes/records are NOT in here any more:
        they persist incrementally by id (store learning tables).
        The reconciler section keeps only unreconciled unknowns,
        their dispatch meta and adapter bindings -- seen-idempotency
        history is already durable in the fingerprint table.  Every
        principal/authority carries the signature that authorised
        it (N-R2 provenance), re-verified at load."""
        with self._registry_lock:
            rec_unknown = [{
                "effect_id": u.effect_id,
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
                for u in self.reconciler._unknown.values()]
            unknown_ids = {u["effect_id"] for u in rec_unknown
                           if not u["reconciled"]}
            rec = {"unknown": rec_unknown,
                   "dispatch": self.reconciler._dispatch,
                   "adapter_bindings":
                       self.reconciler.adapter_bindings}
            now = time.time()
            approvals = [a for a in self.approvals.snapshot()
                         if not a.get("used")
                         and float(a.get("expires_at", 0)) > now]
            return {
                "version": 2,
                "deployment_id": self._deployment_id,
                "admin_principal_id": self.admin_principal_id,
                "principals": [
                    {**_principal_dict(p),
                     "enrollment_signature_hex":
                         self._enrollment_signatures.get(p.principal_id)}
                    for p in self._principals.values()],
                "authorities": [{
                    "authority_id": a.authority_id,
                    "principal_id": a.principal_id,
                    "operations": sorted(a.operations),
                    "resources": sorted(a.resources),
                    "expires_at": a.expires_at, "budget": a.budget,
                    "max_depth": a.max_depth,
                    "max_calls": a.max_calls,
                    "risk_ceiling": a.risk_ceiling,
                    "provenance": dict(
                        self._authority_provenance.get(
                            a.authority_id, {}))}
                    for a in self._authorities.values()],
                "attested_human_ids": dict(self._attested_human_ids),
                "attested_by": dict(self._attested_by),
                # S-02: ceremony proofs + registrar-key tombstones,
                # re-verified at boot against configured registrars.
                "identity": {
                    "ceremonies": {
                        pid: dict(proof) for pid, proof in
                        self._identity_ceremonies.items()},
                    "revoked_registrar_keys": [
                        {"public_key_hex": key,
                         "signature_hex": sig}
                        for key, sig in sorted(
                            self._identity_revoked_tombstones
                            .items())]},
                # R7 M-02: revocation tombstones with the admin
                # signature that created each, re-verified at
                # load; revoked entries are absent from the
                # principals/authorities lists above.
                "revocations": (
                    [{"kind": "authority", "target_id": tid,
                      "signature_hex": sig}
                     for tid, sig in
                     sorted(self._revoked_authorities.items())]
                    + [{"kind": "principal", "target_id": tid,
                        "signature_hex": sig}
                       for tid, sig in
                       sorted(self._revoked_principals.items())]
                    + [{"kind": "key", "target_id": key,
                        "principal_id": pid,
                        "signature_hex": sig}
                       for key, (pid, sig) in
                       sorted(self._revoked_keys.items())]),
                "revocation_epoch": self._revocation_epoch,
                "revocation_epoch_digest":
                    self.revocation_epoch_digest(),
                "approvals": approvals,
                "inbox": self.inbox.snapshot(),
                "reconciler": {
                    "unknown": rec["unknown"],
                    "seen_idempotency": {},
                    "dispatch": {k: v for k, v in
                                 rec["dispatch"].items()
                                 if k in unknown_ids},
                    "adapter_bindings": rec["adapter_bindings"]},
                "evolution_steps": [dict(vars(s)) for s in
                                    self.evolution.steps][-100:],
                "metrics": {k: list(v)[-200:] for k, v in
                            self.metrics.samples.items()},
                "policy": {
                    "known_operations":
                        sorted(self.policy.known_operations),
                    "denied_operations":
                        sorted(self.policy.denied_operations),
                    "operation_min_risk":
                        dict(self.policy.operation_min_risk),
                    "operation_min_cost":
                        dict(self.policy.operation_min_cost),
                    # R7-10: classification + schemas persist, so
                    # an onboarded operation does not lose its
                    # financial schema (or gain one) at restart.
                    "financial_operations": sorted(
                        self.policy.financial_operations),
                    "non_financial_operations": sorted(
                        self.policy.non_financial_operations),
                    "operation_schemas": {
                        op: {"amount_field":
                             schema.get("amount_field"),
                             "allowed_fields": sorted(
                                 schema.get("allowed_fields")
                                 or []),
                             "currency_field": schema.get(
                                 "currency_field", "currency"),
                             "currency_rates": dict(
                                 schema.get("currency_rates")
                                 or {})}
                        for op, schema in
                        self.policy.operation_schemas.items()}},
                "shell_context": {
                    "name": self.shell.context.name,
                    "environment": self.shell.context.environment,
                    "adapters": list(self.shell.context.adapters),
                    "operations": list(self.shell.context.operations),
                    "config": dict(self.shell.context.config)},
                "shell_learning": {k: dict(v) for k, v in
                                   self.shell.learning.stats.items()},
                # H-01/R7-15: with a durable store the consumed-
                # nonce TABLE is the record; the snapshot carries
                # nonce->consumed_at/retain_until only for
                # ephemeral rollback, so per-nonce retention
                # survives a restart too.
                "consumed_outcome_nonces":
                    ({} if self.state_store is not None
                     else dict(self._consumed_outcome_nonces)),
                "consumed_outcome_nonce_retain_until":
                    ({} if self.state_store is not None
                     else dict(
                         self
                         ._consumed_outcome_nonce_retain_until)),
            }

    def _verify_snapshot_provenance(self, snap, chain) -> None:
        """N-R2: re-verify every grant/enrollment signature against
        the genesis admin key at load.  Raising max_calls (or any
        authority/principal field) in the snapshot and recomputing
        its plain sha256 therefore fails boot even with the anchor
        deleted -- and a missing anchor already refused earlier.
        The admin itself is bound to the genesis_enrollment audit
        entry, so swapping the admin key in the snapshot fails."""
        admin_id = snap.get("admin_principal_id")
        principals = {}
        for row in snap.get("principals", []):
            principals[row["principal_id"]] = Principal(
                row["principal_id"], row["kind"],
                row.get("human_identity_id"),
                row.get("public_key_ed25519"))
        if admin_id is None:
            if principals:
                raise AuditError(
                    "snapshot has principals but no genesis admin "
                    "(fail closed, N-R2)")
            return
        admin = principals.get(admin_id)
        if admin is None or not admin.public_key_ed25519:
            raise AuditError(
                "snapshot admin missing/keyless (fail closed, N-R2)")
        genesis = [e for e in chain.entries
                   if e.event == "genesis_enrollment"]
        if not genesis:
            raise AuditError(
                "snapshot admin has no genesis_enrollment audit "
                "entry (fail closed, N-R2)")
        recorded = genesis[0].detail.get("principal", {})
        if recorded.get("principal_id") != admin_id or \
                recorded.get("public_key_ed25519") != \
                admin.public_key_ed25519:
            raise AuditError(
                "snapshot admin does not match the genesis audit "
                "entry (admin substitution refused, N-R2)")
        authorities = {}
        for row in snap.get("authorities", []):
            authorities[row["authority_id"]] = Authority(
                row["authority_id"], row["principal_id"],
                frozenset(row["operations"]),
                frozenset(row["resources"]), row["expires_at"],
                row["budget"], row["max_depth"], row["max_calls"],
                row["risk_ceiling"])
        # Enrollment-carried authorities, by principal.
        carried = {}
        for row in snap.get("authorities", []):
            prov = row.get("provenance") or {}
            if prov.get("source") == "enrollment":
                carried[row["principal_id"]] = \
                    authorities[row["authority_id"]]
        for row in snap.get("principals", []):
            pid = row["principal_id"]
            if pid == admin_id:
                continue
            sig = row.get("enrollment_signature_hex")
            msg = enrollment_signing_message(
                principals[pid], carried.get(pid),
                deployment_id=self._deployment_id)
            legacy_msg = enrollment_signing_message(
                principals[pid], carried.get(pid),
                deployment_id=self._deployment_id, legacy=True)
            if not sig or not _verify_either_canonical(
                    admin.public_key_ed25519, msg, sig,
                    legacy_msg=legacy_msg):
                raise AuditError(
                    f"enrollment signature for principal {pid!r} "
                    "does not verify against the genesis admin at "
                    "load (snapshot tamper; boot refused, N-R2)")
        for row in snap.get("authorities", []):
            auth = authorities[row["authority_id"]]
            if auth.principal_id not in principals:
                raise AuditError(
                    "snapshot authority for unregistered principal "
                    "(fail closed, N-R2)")
            prov = row.get("provenance") or {}
            source, sig = prov.get("source"), prov.get("signature_hex")
            if source == "grant":
                nonce = prov.get("nonce")
                msg = grant_signing_message(
                    auth.principal_id, sorted(auth.operations),
                    sorted(auth.resources), auth.budget,
                    auth.expires_at, auth.max_depth, auth.max_calls,
                    auth.risk_ceiling, authority_id=auth.authority_id,
                    nonce=nonce, deployment_id=self._deployment_id)
                legacy_msg = grant_signing_message(
                    auth.principal_id, sorted(auth.operations),
                    sorted(auth.resources), auth.budget,
                    auth.expires_at, auth.max_depth, auth.max_calls,
                    auth.risk_ceiling, authority_id=auth.authority_id,
                    nonce=nonce, deployment_id=self._deployment_id,
                    legacy=True)
                if not nonce or not sig or not _verify_either_canonical(
                        admin.public_key_ed25519, msg, sig,
                        legacy_msg=legacy_msg):
                    raise AuditError(
                        f"grant signature for authority "
                        f"{auth.authority_id!r} does not verify at "
                        "load (snapshot tamper, e.g. raised "
                        "max_calls; boot refused, N-R2)")
                if self.state_store is not None and not \
                        self.state_store.grant_nonce_consumed(nonce):
                    raise AuditError(
                        "grant nonce not in consumed-nonce table "
                        "(snapshot tamper; boot refused, N-R2)")
            elif source == "register_authority":
                msg = authority_signing_message(
                    auth, deployment_id=self._deployment_id)
                legacy_msg = authority_signing_message(
                    auth, deployment_id=self._deployment_id,
                    legacy=True)
                if not sig or not _verify_either_canonical(
                        admin.public_key_ed25519, msg, sig,
                        legacy_msg=legacy_msg):
                    raise AuditError(
                        f"authority registration signature for "
                        f"{auth.authority_id!r} does not verify at "
                        "load (boot refused, N-R2)")
            elif source == "enrollment":
                # Verified with the principal enrollment above; the
                # carried signature must be that same signature.
                prow = next(r for r in snap["principals"]
                            if r["principal_id"] == auth.principal_id)
                if sig != prow.get("enrollment_signature_hex"):
                    raise AuditError(
                        "enrollment-carried authority signature "
                        "mismatch (boot refused, N-R2)")
            elif source == "genesis":
                if auth.principal_id != admin_id:
                    raise AuditError(
                        "genesis authority for non-admin principal "
                        "(boot refused, N-R2)")
            else:
                raise AuditError(
                    f"authority {auth.authority_id!r} has no signed "
                    "provenance in snapshot (boot refused, N-R2)")
        # R7 M-02: every revocation tombstone must carry a valid
        # genesis-admin signature over kind+target+deployment;
        # deleting or forging one in the snapshot fails boot
        # rather than resurrecting the revoked entry.  (Deleting
        # the whole revocations list is bound by the anchor
        # digest like every other snapshot field.)
        for row in snap.get("revocations", []):
            kind, target = row.get("kind"), row.get("target_id")
            sig = row.get("signature_hex")
            if kind not in ("authority", "principal", "key") \
                    or not isinstance(target, str) or not target:
                raise AuditError(
                    "snapshot revocation row malformed (fail "
                    "closed, R7 M-02)")
            if kind == "principal" and target == admin_id:
                raise AuditError(
                    "snapshot revokes the genesis admin (fail "
                    "closed, R7 M-02)")
            # Key tombstones are bound by the principal-revocation
            # signature that created them (kind=principal,
            # target=principal_id); the key itself is the row's
            # target_id and must be a 64-hex Ed25519 key.
            if kind == "key":
                pid = row.get("principal_id")
                if not isinstance(pid, str) or not pid or \
                        len(target) != 64:
                    raise AuditError(
                        "snapshot key revocation row malformed "
                        "(fail closed, R7 N-05)")
                try:
                    bytes.fromhex(target)
                except ValueError:
                    raise AuditError(
                        "snapshot key revocation row malformed "
                        "(fail closed, R7 N-05)")
                msg = revocation_signing_message(
                    "principal", pid,
                    deployment_id=self._deployment_id)
            else:
                msg = revocation_signing_message(
                    kind, target, deployment_id=self._deployment_id)
            if not sig or not _verify_either_canonical(
                    admin.public_key_ed25519, msg, sig):
                raise AuditError(
                    f"revocation signature for {kind} {target!r} "
                    "does not verify at load (boot refused, "
                    "R7 M-02)")
        identity_snap = snap.get("identity") or {}
        ceremonies = identity_snap.get("ceremonies") or {}
        for row in identity_snap.get("revoked_registrar_keys") or []:
            key, sig = row.get("public_key_hex"), row.get(
                "signature_hex")
            if not isinstance(key, str) or not sig or not \
                    verify_ed25519(
                        admin.public_key_ed25519,
                        identity_registrar_revocation_signing_message(
                            key, deployment_id=self._deployment_id),
                        sig):
                raise AuditError(
                    "identity registrar revocation tombstone does "
                    "not verify at load (boot refused, S-02)")
        for pid, hid in snap.get("attested_human_ids", {}).items():
            p = principals.get(pid)
            if p is None or p.human_identity_id != hid:
                raise AuditError(
                    "attested human identity does not match the "
                    "enrolled principal (boot refused, N-R2)")
            by = snap.get("attested_by", {}).get(pid)
            if isinstance(by, str) and by.startswith("quorum:"):
                # S-02: re-verify the persisted ceremony proof
                # against the CURRENT registrar configuration.
                # Without registrars the attestation is
                # unverifiable and boot refuses -- never a silent
                # downgrade to admin attestation.
                if self.identity_mode != "quorum":
                    raise AuditError(
                        "snapshot carries quorum-attested humans "
                        "but identity registrars are not configured "
                        f"(mode={self.identity_mode}); boot refused "
                        "rather than downgrading attestation (S-02)")
                carried_auth = carried.get(pid)
                try:
                    self._verify_identity_ceremony(
                        p, carried_auth, ceremonies.get(pid),
                        check_revoked=False)
                except Exception as e:
                    raise AuditError(
                        f"identity ceremony proof for {pid!r} "
                        f"does not verify at load ({e}); boot "
                        "refused (S-02)") from e
            elif by in (admin_id, pid if pid == admin_id else None):
                if self.identity_mode != "development":
                    raise AuditError(
                        "snapshot carries single-admin (1-of-1) "
                        "human attestation but this kernel is in "
                        f"{self.identity_mode} identity mode; boot "
                        "refused (S-02: no official 1-of-1; use "
                        "explicit development mode only for a "
                        "development deployment)")
            else:
                raise AuditError(
                    "human attestation provenance unknown "
                    "(boot refused, N-R2/S-02)")

    def _restore_snapshot(self, snap: dict, chain=None,
                          learning_state: dict | None = None) -> None:
        version = snap.get("version")
        if version not in (1, 2):
            raise AuditError(
                f"security snapshot version {version!r} "
                "unsupported (fail closed)")
        if snap.get("deployment_id") not in (None, self._deployment_id):
            raise AuditError(
                "security snapshot deployment_id mismatch (fail "
                "closed)")
        if version == 2:
            # N-R2: signatures, not the plain snapshot sha256, are
            # the authority for registry contents.
            self._verify_snapshot_provenance(snap, chain)
        # version 1 (pre-reaudit snapshot, no provenance): accepted
        # only because a present anchor already bound its digest at
        # boot (missing anchor refused above); the next persist
        # rewrites it as version 2.  Declared migration limit.
        self._principals.clear()
        self._enrollment_signatures.clear()
        for row in snap.get("principals", []):
            row = dict(row)
            self._enrollment_signatures[row["principal_id"]] = \
                row.pop("enrollment_signature_hex", None)
            p = Principal(**row)
            self._principals[p.principal_id] = p
        self._authorities.clear()
        self._authority_provenance.clear()
        for row in snap.get("authorities", []):
            a = Authority(row["authority_id"], row["principal_id"],
                          frozenset(row["operations"]),
                          frozenset(row["resources"]),
                          row["expires_at"], row["budget"],
                          row["max_depth"], row["max_calls"],
                          row["risk_ceiling"])
            self._authorities[a.authority_id] = a
            self._authority_provenance[a.authority_id] = dict(
                row.get("provenance") or {})
        self.admin_principal_id = snap.get("admin_principal_id")
        if self.admin_principal_id is not None and \
                self.admin_principal_id not in self._principals:
            raise AuditError(
                "snapshot admin not in principals (fail closed)")
        self._attested_human_ids.clear()
        self._attested_human_ids.update(
            snap.get("attested_human_ids", {}))
        self._attested_by.clear()
        self._attested_by.update(snap.get("attested_by", {}))
        identity_snap = snap.get("identity") or {}
        self._identity_ceremonies = {
            pid: dict(proof) for pid, proof in
            (identity_snap.get("ceremonies") or {}).items()}
        self._identity_revoked_tombstones = {
            row["public_key_hex"]: row.get("signature_hex")
            for row in identity_snap.get(
                "revoked_registrar_keys") or []
            if isinstance(row, dict)
            and isinstance(row.get("public_key_hex"), str)}
        for key in self._identity_revoked_tombstones:
            self._identity_revoked_keys.add(key.lower())
        # R7 M-02: restore tombstones and enforce them even if a
        # (tampered/legacy) snapshot also lists the revoked entry.
        self._revoked_authorities.clear()
        self._revoked_principals.clear()
        self._revoked_keys.clear()
        for row in snap.get("revocations", []):
            if row.get("kind") == "authority":
                self._revoked_authorities[row["target_id"]] = \
                    row.get("signature_hex")
            elif row.get("kind") == "principal":
                self._revoked_principals[row["target_id"]] = \
                    row.get("signature_hex")
            elif row.get("kind") == "key":
                self._revoked_keys[row["target_id"]] = (
                    row.get("principal_id"),
                    row.get("signature_hex"))
        for aid in self._revoked_authorities:
            self._authorities.pop(aid, None)
            self._authority_provenance.pop(aid, None)
        for key in self._revoked_keys:
            for pid in [p for p, pr in self._principals.items()
                        if pr.public_key_ed25519 == key]:
                self._principals.pop(pid, None)
                self._enrollment_signatures.pop(pid, None)
        for pid in self._revoked_principals:
            self._principals.pop(pid, None)
            self._enrollment_signatures.pop(pid, None)
            self._attested_human_ids.pop(pid, None)
            self._attested_by.pop(pid, None)
            self._identity_ceremonies.pop(pid, None)
            for aid in [a for a, auth in self._authorities.items()
                        if auth.principal_id == pid]:
                self._authorities.pop(aid, None)
                self._authority_provenance.pop(aid, None)
        # N-09: revocation epoch restore.  A snapshot carrying an
        # epoch must carry the computed digest for exactly the
        # restored revoked set; either tampered refuses boot.
        # Legacy snapshots without an epoch derive it from the
        # tombstone count (authority+principal+registrar; key rows
        # ride their principal event) -- a declared migration,
        # consistent from then on.
        _epoch = snap.get("revocation_epoch")
        if _epoch is None:
            self._revocation_epoch = 1 + (
                len(self._revoked_authorities)
                + len(self._revoked_principals)
                + len(self._identity_revoked_tombstones))
        else:
            if isinstance(_epoch, bool) or \
                    not isinstance(_epoch, int) or _epoch < 1:
                raise AuditError(
                    "snapshot revocation_epoch malformed "
                    "(fail closed, N-09)")
            self._revocation_epoch = _epoch
            if snap.get("revocation_epoch_digest") != \
                    self.revocation_epoch_digest():
                raise AuditError(
                    "snapshot revocation epoch/digest mismatch "
                    "(tampered epoch or revoked set; boot "
                    "refused, N-09)")
        self.approvals.restore(snap.get("approvals", []))
        self.inbox.restore(snap.get("inbox", []))
        self.reconciler.restore(snap.get("reconciler", {}))
        learning = learning_state if learning_state is not None \
            else snap.get("learning", {})
        self.learning.restore(learning or {})
        self._seed_learning_persist_trackers()
        from .evolution import EvolutionStep
        self.evolution.steps = [EvolutionStep(**row) for row in
                                snap.get("evolution_steps", [])]
        self.metrics.samples = {k: list(v) for k, v in
                                snap.get("metrics", {}).items()}
        policy = snap.get("policy", {})
        if policy:
            self.policy.known_operations = set(
                policy.get("known_operations",
                           self.policy.known_operations))
            self.policy.denied_operations = set(
                policy.get("denied_operations", []))
            floors = policy.get("operation_min_risk", {})
            from .categories import RISK_LEVELS
            if all(v in RISK_LEVELS for v in floors.values()):
                self.policy.operation_min_risk = dict(floors)
                self.inbox.known_floors = \
                    self.policy.operation_min_risk
            costs = policy.get("operation_min_cost", {})
            if costs and all(isinstance(v, (int, float)) and
                             not isinstance(v, bool) and v >= 0
                             for v in costs.values()):
                self.policy.operation_min_cost = {
                    k: float(v) for k, v in costs.items()}
            # R7-10 classification/schemas (absent in legacy
            # snapshots: built-in defaults stand, fail closed
            # for anything onboarded since).
            for key in ("financial_operations",
                        "non_financial_operations"):
                ops = policy.get(key)
                if isinstance(ops, list) and all(
                        isinstance(o, str) and o for o in ops):
                    setattr(self.policy, key, frozenset(ops))
            schemas = policy.get("operation_schemas")
            if isinstance(schemas, dict):
                restored = {}
                for op, schema in schemas.items():
                    if not isinstance(schema, dict):
                        continue
                    rates = schema.get("currency_rates") or {}
                    restored[op] = {
                        "amount_field":
                            schema.get("amount_field"),
                        "allowed_fields": frozenset(
                            schema.get("allowed_fields") or []),
                        "currency_field": schema.get(
                            "currency_field", "currency"),
                        "currency_rates": {
                            str(c): float(r) for c, r in
                            rates.items()
                            if isinstance(r, (int, float))
                            and not isinstance(r, bool) and r > 0}}
                if restored:
                    self.policy.operation_schemas = restored
        ctx = snap.get("shell_context")
        if ctx:
            from .shell import ContextPack
            self.shell.context = ContextPack(
                ctx["name"], ctx["environment"],
                list(ctx["adapters"]), list(ctx["operations"]),
                dict(ctx.get("config", {})))
        self.shell.learning.stats = {
            k: dict(v) for k, v in
            snap.get("shell_learning", {}).items()}
        _snap_nonces = snap.get("consumed_outcome_nonces", {})
        if isinstance(_snap_nonces, dict):
            self._consumed_outcome_nonces = {
                str(n): float(at) for n, at in _snap_nonces.items()
                if isinstance(at, (int, float))
                and not isinstance(at, bool)}
        else:  # legacy list: age unknown, retain from boot
            self._consumed_outcome_nonces = {
                n: time.time() for n in _snap_nonces}
        _snap_retain = snap.get(
            "consumed_outcome_nonce_retain_until", {})
        self._consumed_outcome_nonce_retain_until = {
            str(n): float(until) for n, until in
            (_snap_retain.items()
             if isinstance(_snap_retain, dict) else [])
            if isinstance(until, (int, float))
            and not isinstance(until, bool)}
        if self.state_store is not None:
            # H-01: union with the durable table (the snapshot is
            # empty in durable mode; pre-H-01 snapshots may carry
            # a truncated list, the table + chain check govern).
            for n, at in \
                    self.state_store.consumed_outcome_nonces().items():
                self._consumed_outcome_nonces.setdefault(n, at)
            for n, until in self.state_store \
                    .consumed_outcome_nonce_retain_until().items():
                self._consumed_outcome_nonce_retain_until \
                    .setdefault(n, until)
        # R7-15 legacy re-seed: a persisted ceremony proof whose
        # nonce row was evicted under the old fixed window (or
        # whose retain_until was never recorded) is retained
        # until its ceremony expiry again, from the proof --
        # in memory AND written back to the store.  Memory-only
        # re-seed left the store row evictable at boot on the
        # freshness default, and the next boot then broke on
        # the chain check while the ceremony was still valid
        # (reviewer break, round 2).
        for principal_id, proof in \
                self._identity_ceremonies.items():
            if not isinstance(proof, dict):
                continue
            nonce, expires = proof.get("nonce"), \
                proof.get("expires_at")
            if isinstance(nonce, str) and nonce and \
                    isinstance(expires, (int, float)) and \
                    not isinstance(expires, bool):
                key = f"identity:{nonce}"
                consumed_at = \
                    self._consumed_outcome_nonces.setdefault(
                        key, time.time())
                until = float(expires) + \
                    NONCE_RETENTION_MARGIN_SECONDS
                if until > self._consumed_outcome_nonce_retain_until \
                        .get(key, 0.0):
                    self._consumed_outcome_nonce_retain_until[
                        key] = until
                if self.state_store is not None and \
                        not self.read_only:
                    self.state_store \
                        .record_outcome_nonce_retention(
                            key,
                            f"identity:{principal_id}",
                            hashlib.sha256(
                                canonical_json(proof)).hexdigest(),
                            consumed_at, until)
        self._prune_outcome_nonces()

    def _seed_learning_persist_trackers(self) -> None:
        self._persisted_decision_hashes = {
            did: hashlib.sha256(canonical_json(d)).hexdigest()
            for did, d in self.learning.decisions.items()}
        self._persisted_record_hashes = {
            rid: hashlib.sha256(
                canonical_json(dict(vars(r)))).hexdigest()
            for rid, r in self.learning.records.items()}
        self._persisted_outcome_keys = {
            (o.get("decision_id"), o.get("at"))
            for o in self.learning.outcomes}

    def _learning_delta(self):
        """(delta, commit_fn): only rows changed since last persist,
        via learning dirty tracking -- O(changed), not O(history)
        (N-R5; hashing every decision per request was the growth)."""
        delta, token = self.learning.peek_dirty_rows()
        return delta, lambda: self.learning.clear_dirty_rows(token)

    def _mark_persist_dirty(self) -> None:
        with self._persist_cond:
            self._persist_dirty = True

    def _persist(self) -> None:
        """Persist core snapshot+new chain entries+learning delta.

        Concurrent callers coalesce: one thread writes while others
        mark dirty and return; the writer loops until clean (C-01).
        Incremental (N-R5): audit rows append-only, learning rows
        upserted by id only when changed, core snapshot is small --
        per-request cost is ~constant in total history."""
        if self.read_only:
            raise AuditError(
                "read-only kernel cannot persist state (N-R1)")
        if self.state_store is None:
            return
        if getattr(self._tx_local, "defer", False):
            # Inside _transact: the transaction's final persist is
            # the atomic one; on_change hooks must not persist (or
            # fail) mid-mutation (R3-4).
            self._mark_persist_dirty()
            return
        with self._persist_cond:
            if self._persisting:
                self._persist_dirty = True
                return
            self._persisting = True
        try:
            while True:
                with self._persist_cond:
                    self._persist_dirty = False
                chain_copy = AuditChain()
                chain_copy.entries = list(self.audit.entries)
                delta, commit_delta = self._learning_delta()
                digest = self.state_store.save_security_state(
                    self._snapshot(), chain_copy,
                    learning_delta=delta)
                commit_delta()
                self._last_state_digest = digest
                self.anchor.anchor(chain_copy)
                # R4-1: advance the external high-water mark with
                # every durable save, after DB + anchor, so a later
                # restore of this state directory alone is behind
                # the mark and refuses boot.  A crash before this
                # write leaves the mark behind the chain (prefix
                # check at boot passes, then boot save advances it).
                if self._anchor_key and self._deployment_id:
                    if self._hwm_path is None:
                        self._hwm_path = _hwm_path(
                            self._anchor_key_file,
                            self._deployment_id, self.state_path)
                    self._hwm_snapshot = _write_hwm(
                        self._hwm_path, self._anchor_key,
                        self._deployment_id, len(chain_copy.entries),
                        chain_copy.head_hash,
                        _state_fingerprint(self.state_path),
                        prior_counter=(self._hwm_snapshot or {})
                        .get("counter", 0)
                        if self._hwm_legacy_path else 0)
                    if self._hwm_legacy_path and \
                            self._hwm_legacy_path != self._hwm_path:
                        try:
                            os.unlink(self._hwm_legacy_path)
                        except OSError:
                            pass
                        self._hwm_legacy_path = None
                with self._persist_cond:
                    if not self._persist_dirty:
                        break
        finally:
            with self._persist_cond:
                self._persisting = False
                self._persist_cond.notify_all()

    def _prune_outcome_nonces(self, now: float | None = None) -> int:
        """R7-15: evict consumed nonces past their own
        retain_until, in memory and in the store.

        Retention follows the guarded message's validity, per
        nonce: freshness-window signatures default to
        consumed_at+660s (last replayable instant is
        issued_at+300 <= consumed_at+600); an identity ceremony
        nonce is retained until its ceremony expires_at (up to
        7 days) plus margin, so it can never be re-consumed
        inside its validity.  Eviction is by expiry only, never
        by count: flooding fresh nonces cannot evict a
        still-replayable one (the H-01 failure this replaces).
        Returns the number evicted from memory."""
        instant = time.time() if now is None else now
        stale = [
            n for n, at in self._consumed_outcome_nonces.items()
            if self._consumed_outcome_nonce_retain_until.get(
                n, at + NONCE_RETENTION_SECONDS) < instant]
        for n in stale:
            del self._consumed_outcome_nonces[n]
            self._consumed_outcome_nonce_retain_until.pop(n, None)
            subject_of = getattr(
                self, "_outcome_nonce_subject_of", {})
            owner = subject_of.pop(n, None)
            counts = getattr(self, "_outcome_nonce_subjects", {})
            if owner is not None and counts.get(owner, 0) > 0:
                counts[owner] -= 1
        if self.state_store is not None and not self.read_only:
            try:
                self.state_store.evict_outcome_nonces(instant)
            except Exception:
                pass  # eviction is hygiene; refusal paths govern
        return len(stale)

    def _nonce_consumed(self, nonce: str) -> bool:
        if nonce in self._consumed_outcome_nonces:
            return True
        return (self.state_store is not None
                and self.state_store.outcome_nonce_consumed(nonce))

    def _consume_nonce(self, nonce: str, subject: str = "",
                       signature_hex: str | None = None,
                       retain_until: float | None = None) -> None:
        """H-01/R7-15: consume exactly once; retain for the
        guarded message's whole validity.

        The old 10,000-entry cap evicted the oldest nonce, so any
        registered key-holder flooding 10,001 signed proposals made
        a human's consumed nonce reusable inside its freshness
        window.  Eviction is now purely by per-nonce expiry
        (see _prune_outcome_nonces): default consumed_at+660s
        for freshness-window signatures; callers guarding a
        longer-lived message (identity ceremony, up to 7 days)
        pass retain_until = its expiry + margin.  Replay is
        refused after any number of intervening requests and
        after restart, for the message's whole validity.
        Raises ValidationError on replay (atomic store refusal)."""
        # Prune every 64 consumes (eviction is hygiene; the
        # caps bound memory regardless, and an aged nonce is
        # evicted within 64 further consumes).
        self._nonce_consume_count = getattr(
            self, "_nonce_consume_count", 0) + 1
        if self._nonce_consume_count % 64 == 0:
            self._prune_outcome_nonces()
        if nonce in self._consumed_outcome_nonces:
            raise ValidationError(
                "nonce already consumed (replay refused, H-01)")
        # Z-22: bounded memory, never by evicting an in-window
        # nonce.  At capacity a NEW nonce is refused fail-closed
        # (the durable store enforces the same caps); a replay
        # above stays refused after any flood (H-01).
        from .store import (MAX_OUTCOME_NONCES,
                            MAX_OUTCOME_NONCES_PER_SUBJECT)
        if len(self._consumed_outcome_nonces) >= \
                MAX_OUTCOME_NONCES:
            raise CapacityError(
                "outcome nonce capacity reached; refusing new "
                "nonce fail-closed, in-window nonces are never "
                "evicted (Z-22/H-01)")
        subject_key = subject or "outcome"
        if getattr(self, "_outcome_nonce_subject_of", None) is None:
            self._outcome_nonce_subject_of = {}
        if getattr(self, "_outcome_nonce_subjects", None) is None:
            self._outcome_nonce_subjects = {}
        if self._outcome_nonce_subjects.get(subject_key, 0) >= \
                MAX_OUTCOME_NONCES_PER_SUBJECT:
            raise CapacityError(
                "outcome nonce capacity for this subject "
                "reached; refusing new nonce fail-closed, "
                "in-window nonces are never evicted (Z-22/H-01)")
        sig_hash = (hashlib.sha256(bytes.fromhex(signature_hex))
                    .hexdigest()
                    if signature_hex and all(
                        c in "0123456789abcdefABCDEF"
                        for c in signature_hex)
                    and len(signature_hex) % 2 == 0 else "")
        now = time.time()
        if retain_until is None:
            retain_until = now + NONCE_RETENTION_SECONDS
        if self.state_store is not None and not \
                self.state_store.consume_outcome_nonce(
                    nonce, subject or "outcome", sig_hash, now,
                    retain_until=retain_until):
            self._consumed_outcome_nonces[nonce] = now
            self._consumed_outcome_nonce_retain_until[nonce] = \
                retain_until
            raise ValidationError(
                "nonce already consumed (replay refused, H-01)")
        self._consumed_outcome_nonces[nonce] = now
        self._consumed_outcome_nonce_retain_until[nonce] = \
            retain_until
        self._outcome_nonce_subjects[subject_key] = \
            self._outcome_nonce_subjects.get(subject_key, 0) + 1
        self._outcome_nonce_subject_of[nonce] = subject_key

    def persist_now(self) -> None:
        """Durable write of current state+chain (R6 M-03): audit
        appends outside the gateway must not wait for a later
        persist that SIGTERM can pre-empt."""
        if self.state_store is not None and not self.read_only:
            self._persist()

    def close(self) -> None:
        """Final persist (writer only), then close the state store
        and release the single-writer flock (N-R1)."""
        if self.state_store is not None:
            try:
                if not self.read_only:
                    self._persist()
            finally:
                self.audit.on_append = None
                self.approvals.on_change = None
                self.learning.on_change = None
                self.gateway.persist_callback = None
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

    def _verify_identity_ceremony(self, principal, authority,
                                  ceremony, *,
                                  check_revoked: bool = True) -> dict:
        """Verify an M-of-N identity ceremony (S-02); return the
        normalized proof to persist.  Raises ValidationError on
        insufficient signatures, same-human double signing,
        self-attestation, unknown/revoked registrar keys, bad
        signatures, or a stale/over-long ceremony window."""
        if self.identity_mode == "quorum_unconfigured":
            raise ValidationError(
                "human identity attestation refused: identity "
                "registrars are not configured (quorum_unconfigured; "
                "no 1-of-1 fallback, S-02). Configure "
                "UAOXXX_IDENTITY_REGISTRARS_JSON + "
                "UAOXXX_IDENTITY_THRESHOLD (M>=3, N>=5, the v3 "
                "3-of-5 production floor, N-03)")
        if self.identity_mode != "quorum":
            raise ValidationError(
                "identity ceremony presented outside quorum mode "
                "(S-02)")
        if not isinstance(ceremony, dict):
            raise ValidationError(
                "human identity attestation requires an M-of-N "
                f"identity ceremony ({self.identity_threshold}-of-"
                f"{len(self._identity_registrars)} registrar "
                "signatures); admin signature alone attests no "
                "human (S-02)")
        nonce = ceremony.get("nonce")
        expires_at = ceremony.get("expires_at")
        signatures = ceremony.get("signatures")
        if not isinstance(nonce, str) or not nonce:
            raise ValidationError(
                "identity ceremony requires a nonce (S-02)")
        try:
            expires_at = require_finite(expires_at, "expires_at")
        except Exception as e:
            raise ValidationError(
                f"identity ceremony expires_at invalid (S-02): {e}")
        if check_revoked:
            # Freshness binds new ceremonies; persisted proofs are
            # re-verified at boot without the freshness window
            # (their nonce was consumed at enrollment).
            if expires_at <= time.time():
                raise ValidationError(
                    "identity ceremony expired (S-02)")
            if expires_at > time.time() + MAX_SIGNATURE_TTL_SECONDS:
                raise ValidationError(
                    "identity ceremony expires beyond the 7-day "
                    "cap (S-02/R-05)")
        if not isinstance(signatures, list) or not signatures:
            raise ValidationError(
                "identity ceremony requires registrar signatures "
                "(S-02)")
        seen_humans: set[str] = set()
        seen_keys: set[str] = set()
        proof_sigs = []
        for entry in signatures:
            if not isinstance(entry, dict):
                raise ValidationError(
                    "identity ceremony signature row malformed "
                    "(S-02)")
            hid = entry.get("registrar_human_id")
            key = entry.get("public_key_hex")
            sig = entry.get("signature_hex")
            if not isinstance(hid, str) or not hid or \
                    not isinstance(key, str) or not sig:
                raise ValidationError(
                    "identity ceremony signature needs "
                    "registrar_human_id, public_key_hex and "
                    "signature_hex (S-02)")
            hid = normalize_identity_id(hid, "registrar_human_id")
            key = key.lower()
            if hid in seen_humans or key in seen_keys:
                raise ValidationError(
                    "same human/key signed the identity ceremony "
                    "twice; one human counts once (S-02)")
            seen_humans.add(hid); seen_keys.add(key)
            if hid == principal.human_identity_id:
                raise ValidationError(
                    "identity ceremony self-attestation refused: "
                    "a registrar cannot attest their own human "
                    "identity (S-02)")
            # Stage 4 separation: a registrar is neither the
            # genesis admin (same key) nor the principal being
            # attested (same key under another human id).
            admin = self._admin()
            if admin is not None and \
                    key == admin.public_key_ed25519:
                raise ValidationError(
                    "identity registrar key is the genesis admin "
                    "key; admin and registrars must be separate "
                    "key holders (S-02 stage 4)")
            if principal.public_key_ed25519 and \
                    key == principal.public_key_ed25519:
                raise ValidationError(
                    "identity ceremony self-attestation refused: "
                    "registrar key is the attested principal's "
                    "own key (S-02 stage 4)")
            if self._identity_registrars.get(hid) != key:
                raise ValidationError(
                    f"identity registrar {hid!r} with that key is "
                    "not in the configured registry (S-02)")
            if check_revoked and (
                    key in self._identity_revoked_keys or
                    key in self._revoked_keys):
                raise ValidationError(
                    "identity registrar key is revoked; its "
                    "signature attests nothing (S-02)")
            msg = identity_ceremony_signing_message(
                principal, authority, registrar_human_id=hid,
                nonce=nonce, expires_at=expires_at,
                deployment_id=self.deployment_id)
            legacy_msg = identity_ceremony_signing_message(
                principal, authority, registrar_human_id=hid,
                nonce=nonce, expires_at=expires_at,
                deployment_id=self.deployment_id, legacy=True)
            if not _verify_either_canonical(
                    key, msg, sig, legacy_msg=legacy_msg):
                raise ValidationError(
                    f"identity ceremony signature by {hid!r} "
                    "does not verify (S-02)")
            proof_sigs.append({"registrar_human_id": hid,
                               "public_key_hex": key,
                               "signature_hex": sig})
        if len(seen_humans) < self.identity_threshold:
            raise ValidationError(
                f"identity ceremony insufficient: "
                f"{len(seen_humans)} distinct registrar human(s), "
                f"threshold is {self.identity_threshold}-of-"
                f"{len(self._identity_registrars)} (S-02)")
        return {"nonce": nonce, "expires_at": expires_at,
                "signatures": proof_sigs,
                "threshold": self.identity_threshold,
                "registrars": len(self._identity_registrars)}

    def _revoke_identity_registrar_impl(
            self, public_key_hex: str, *,
            admin_signature_hex: str | None = None) -> dict:
        """Admin-signed revocation of a registrar key (S-02).
        Future ceremonies presenting it are refused; already
        attested humans are not retroactively un-attested (their
        proofs re-verify at boot, revocation applies forward)."""
        if not isinstance(public_key_hex, str) or \
                len(public_key_hex) != 64:
            raise ValidationError(
                "registrar public_key_hex must be 64 hex (S-02)")
        key = public_key_hex.lower()
        self._verify_admin_signature(
            identity_registrar_revocation_signing_message(
                key, deployment_id=self.deployment_id),
            admin_signature_hex, "revoke an identity registrar key")
        _already = key in self._identity_revoked_tombstones
        self._identity_revoked_keys.add(key)
        self._identity_revoked_tombstones[key] = admin_signature_hex
        epoch = self._mint_revocation_epoch(not _already)
        self.audit.append(
            "identity_registrar_key_revoked",
            self.admin_principal_id,
            {"public_key_hex": key, "revocation_epoch": epoch,
             "already_revoked": _already,
             "signature_sha256": hashlib.sha256(
                 bytes.fromhex(admin_signature_hex)).hexdigest()})
        return {"revoked": True, "public_key_hex": key,
                "revocation_epoch": epoch}

    def _validate_authority_caps(self, authority: Authority) -> None:
        """R7 M-01: the grant caps bind EVERY registration path.

        ``grant`` already enforced them; ``register_authority``
        (and an authority carried by enrollment/genesis) did not,
        so a 10-year / 1e15-budget / 10M-call / depth-64 authority
        registered and executed.  Same bounds, same messages,
        checked before any registry mutation or signature/nonce
        consumption: budget <= 1e12, max_depth in [0,16],
        max_calls in [1,1e6], expires_at in (now, now+7 days]."""
        budget = require_finite(authority.budget, "budget",
                                minimum=0.0)
        if budget > MAX_GRANT_BUDGET:
            raise ValidationError(
                f"authority budget above cap {MAX_GRANT_BUDGET:g} "
                "(L-07/R7 M-01)")
        if isinstance(authority.max_depth, bool) \
                or not isinstance(authority.max_depth, int) \
                or not 0 <= authority.max_depth <= MAX_GRANT_DEPTH:
            raise ValidationError(
                f"authority max_depth must be an integer in "
                f"[0, {MAX_GRANT_DEPTH}] (L-07/R7 M-01)")
        if isinstance(authority.max_calls, bool) \
                or not isinstance(authority.max_calls, int) \
                or not 1 <= authority.max_calls <= MAX_GRANT_CALLS:
            raise ValidationError(
                f"authority max_calls must be an integer in "
                f"[1, {MAX_GRANT_CALLS}] (L-07/R7 M-01)")
        expires_at = require_finite(authority.expires_at,
                                    "expires_at")
        if expires_at <= time.time():
            raise ValidationError(
                "authority expires_at is in the past; refusing to "
                "register an already-expired authority "
                "(L-06/R7 M-01)")
        if expires_at > time.time() + MAX_SIGNATURE_TTL_SECONDS:
            raise ValidationError(
                "authority expires_at beyond the 7-day signature "
                "expiry cap (R-05/R7 M-01); re-grant instead of "
                "registering far-future authority")

    def _register_principal_impl(self, principal: Principal,
                           authority: Authority | None = None, *,
                           genesis: bool = False,
                           enrollment_signature_hex: str | None = None,
                           identity_ceremony: dict | None = None
                           ) -> Principal:
        if principal.principal_id in self._revoked_principals:
            raise ValidationError(
                "principal is revoked; re-enrollment under the "
                "same principal_id (including with a new key) is "
                "refused (R7 M-02)")
        if principal.public_key_ed25519 and \
                principal.public_key_ed25519 in self._revoked_keys:
            raise ValidationError(
                "public key is revoked; re-enrollment of the "
                "same key under any principal_id is refused "
                "(R7 re-verify N-05)")
        if authority is not None:
            # R7 M-01: caps before any mutation, so a refused
            # carried authority leaves no half-enrolled principal.
            self._validate_authority_caps(authority)
            if authority.authority_id in self._revoked_authorities:
                raise ValidationError(
                    "authority is revoked; re-registration refused "
                    "(R7 M-02)")
        if principal.public_key_ed25519:
            for other in self._principals.values():
                if other.principal_id != principal.principal_id and \
                        other.public_key_ed25519 == \
                        principal.public_key_ed25519:
                    raise ValidationError(
                        "public key already registered to principal "
                        f"{other.principal_id!r}; one key cannot "
                        "enroll as a second principal (separation, "
                        "stage 4)")
        existing = self._principals.get(principal.principal_id)
        if genesis and self.admin_principal_id is not None:
            # C-05: genesis is one-time per deployment, including
            # across restarts (admin restored from durable state).
            # Re-presenting the SAME admin id+key is idempotent;
            # a different key (or id) is a takeover attempt, refused.
            admin = self._admin()
            if admin is not None \
                    and principal.principal_id == admin.principal_id \
                    and principal.public_key_ed25519 == \
                    admin.public_key_ed25519 and authority is None:
                return admin
            raise ValidationError(
                "genesis admin already enrolled for this deployment; "
                "a new genesis admin (different key/id) is refused "
                "(C-05/N-02)")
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
            if self._legacy_state:
                raise ValidationError(
                    "legacy state file already served a deployment "
                    "but has no security snapshot; genesis refused "
                    "(C-05) -- use a fresh state file")
            # Genesis: explicit, key-holding, documented trust root.
            if not genesis:
                raise ValidationError(
                    "first registration must be explicit genesis admin "
                    "(genesis=True); open registration is refused (N-02)")
            if not principal.public_key_ed25519:
                raise ValidationError(
                    "genesis admin must hold an Ed25519 key (N-02)")
            if self.identity_mode != "development" and \
                    principal.public_key_ed25519 in \
                    set(self._identity_registrars.values()):
                raise ValidationError(
                    "genesis admin key is also a configured "
                    "identity registrar key; admin and registrars "
                    "must be separate key holders (S-02 stage 4)")
            if self.identity_mode != "development" and (
                    principal.human_identity_id or
                    principal.kind == "human"):
                raise ValidationError(
                    "genesis admin is the service trust root, not "
                    "a human: in quorum identity mode it carries "
                    "no human_identity_id and attests no human "
                    "(S-02); enroll humans by M-of-N ceremony")
            self._principals[principal.principal_id] = principal
            self._enrollment_signatures[principal.principal_id] = None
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
                self._register_authority_unchecked(
                    authority, source="genesis")
            return principal
        if genesis:  # unreachable (handled above), kept fail-closed
            raise ValidationError(
                "genesis admin already enrolled; genesis is one-time (N-02)")
        if self.identity_mode != "development" and \
                principal.kind in ("agent", "machine", "service") and \
                not principal.human_identity_id:
            # Stage 4: in quorum mode an agent/machine/service
            # with no accountable human operator is refused, not
            # documented-and-allowed.  Without an attested
            # operator there is no SoD identity to separate from
            # an approver and nobody accountable for its effects;
            # admin signature alone cannot create one.  (Genesis
            # admin service above is the trust root, exempt;
            # development mode is declared single-admin.)
            raise ValidationError(
                f"{principal.kind} principal without a human "
                "operator (human_identity_id) refused in quorum "
                "identity mode: enroll with an operator attested "
                "by M-of-N ceremony (S-02 stage 4)")
        self._verify_admin_signature(
            enrollment_signing_message(principal, authority,
                                       deployment_id=self.deployment_id),
            enrollment_signature_hex, "enroll a principal")
        proof = None
        attested_by = None
        if principal.human_identity_id:
            if principal.kind == "human":
                for other in self._principals.values():
                    if other.kind == "human" and \
                            other.human_identity_id == \
                            principal.human_identity_id and \
                            other.principal_id != \
                            principal.principal_id:
                        raise ValidationError(
                            "human identity already registered "
                            "under another principal_id; one human, "
                            "one human principal (S-02)")
            if self.identity_mode == "development":
                # Declared development mode only: single-admin
                # attestation, announced in status (S-02).
                attested_by = self.admin_principal_id
            else:
                proof = self._verify_identity_ceremony(
                    principal, authority, identity_ceremony)
                # Ceremony nonce single-use, pinned in the chain
                # via outcome_nonce (deletion refuses boot).
                # R7-15: retained until the ceremony expiry
                # (up to 7 days) + margin, not the 660s
                # freshness default -- re-presenting the same
                # ceremony after 660s is still a replay.
                self._consume_nonce(
                    f"identity:{proof['nonce']}",
                    subject=f"identity:{principal.principal_id}",
                    retain_until=float(proof["expires_at"])
                    + NONCE_RETENTION_MARGIN_SECONDS)
                attested_by = (
                    f"quorum:{self.identity_threshold}-of-"
                    f"{len(self._identity_registrars)}")
        elif identity_ceremony is not None:
            raise ValidationError(
                "identity ceremony for a principal with no "
                "human_identity_id refused (S-02)")
        self._principals[principal.principal_id] = principal
        self._enrollment_signatures[principal.principal_id] = \
            enrollment_signature_hex
        if principal.human_identity_id:
            self._attested_human_ids[principal.principal_id] = \
                principal.human_identity_id
            self._attested_by[principal.principal_id] = attested_by
            if proof is not None:
                self._identity_ceremonies[
                    principal.principal_id] = proof
        detail = {"principal": _principal_dict(principal),
                  "attested_by": attested_by}
        if proof is not None:
            detail["outcome_nonce"] = f"identity:{proof['nonce']}"
            detail["outcome_nonce_retain_until"] = \
                float(proof["expires_at"]) + \
                NONCE_RETENTION_MARGIN_SECONDS
            detail["identity_ceremony"] = {
                "threshold": proof["threshold"],
                "registrars": proof["registrars"],
                "signers": [x["registrar_human_id"]
                            for x in proof["signatures"]]}
        self.audit.append("enrollment", self.admin_principal_id,
                          detail)
        if authority is not None:
            self._register_authority_unchecked(
                authority, source="enrollment",
                signature_hex=enrollment_signature_hex)
        return principal

    def _register_authority_unchecked(self, authority: Authority,
                                      source: str = "register",
                                      nonce: str | None = None,
                                      signature_hex: str | None = None
                                      ) -> Authority:
        # Defense in depth (R7 M-01/M-02): every path that puts
        # an authority in the registry passes the caps and the
        # revocation tombstones, whatever the caller checked.
        self._validate_authority_caps(authority)
        if authority.authority_id in self._revoked_authorities:
            raise ValidationError(
                "authority is revoked; re-registration refused "
                "(R7 M-02)")
        if authority.principal_id in self._revoked_principals:
            raise ValidationError(
                "principal is revoked; authority registration "
                "refused (R7 M-02)")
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
        self._authority_provenance[authority.authority_id] = {
            "source": source, "nonce": nonce,
            "signature_hex": signature_hex}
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

    def _register_authority_impl(self, authority: Authority, *,
                           admin_signature_hex: str | None = None) -> Authority:
        """Register an authority; requires the admin's signature
        (N-02) and passes the same caps as ``grant`` (R7 M-01:
        this path previously bypassed every grant bound)."""
        self._validate_authority_caps(authority)
        if authority.authority_id in self._revoked_authorities:
            raise ValidationError(
                "authority is revoked; re-registration refused "
                "(R7 M-02)")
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

    def _grant_impl(self, principal_id: str, operations, resources=(),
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
        principal_id = normalize_identity_id(
            principal_id, "principal_id")
        if principal_id not in self._principals:
            raise ValidationError(
                "cannot grant authority to unregistered principal")
        if authority_id is not None and \
                authority_id in self._revoked_authorities:
            # Before any nonce is consumed (R7 M-02).
            raise ValidationError(
                "authority_id is revoked; grant refused (R7 M-02)")
        budget = require_finite(budget, "budget", minimum=0.0)
        if budget > MAX_GRANT_BUDGET:
            raise ValidationError(
                f"grant budget above cap {MAX_GRANT_BUDGET:g} (L-07)")
        # L-07: sane delegation/call bounds, checked before any
        # signature or nonce is consumed.
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) \
                or not 0 <= max_depth <= MAX_GRANT_DEPTH:
            raise ValidationError(
                f"grant max_depth must be an integer in "
                f"[0, {MAX_GRANT_DEPTH}] (L-07)")
        if isinstance(max_calls, bool) or not isinstance(max_calls, int) \
                or not 1 <= max_calls <= MAX_GRANT_CALLS:
            raise ValidationError(
                f"grant max_calls must be an integer in "
                f"[1, {MAX_GRANT_CALLS}] (L-07)")
        if not authority_id or not nonce or expires_at is None:
            raise ValidationError(
                "grant requires authority_id, nonce and absolute "
                "expires_at inside the admin signature (P-01); "
                "use client.grant_authority to mint and sign them")
        expires_at = require_finite(expires_at, "expires_at")
        if expires_at <= time.time():
            # L-06: a dead-on-arrival authority is not a grant.
            raise ValidationError(
                "grant expires_at is in the past; refusing to mint "
                "an already-expired authority (L-06)")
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
        if authority_id in self._authorities:
            self.audit.append(
                "authority_grant_refused", self.admin_principal_id,
                {"authority_id": authority_id, "grant_nonce": nonce,
                 "principal_id": principal_id,
                 "signature_sha256": sig_hash,
                 "why": "authority_id already registered (P-01)"})
            raise ValidationError(
                "authority_id already registered; grant refused (P-01)")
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
        authority = Authority(authority_id, principal_id,
                              frozenset(operations), frozenset(resources),
                              expires_at, budget,
                              max_depth, max_calls, risk_ceiling)
        return self._register_authority_unchecked(
            authority, source="grant", nonce=nonce,
            signature_hex=admin_signature_hex)

    @property
    def revocation_epoch(self) -> int:
        return self._revocation_epoch

    def revocation_epoch_digest(self) -> str:
        """Computed digest of epoch + revoked set (never stored
        as a claim: restore recomputes and refuses mismatch)."""
        rows = ([["authority", t] for t in
                 sorted(self._revoked_authorities)]
                + [["principal", t] for t in
                   sorted(self._revoked_principals)]
                + [["key", t] for t in sorted(self._revoked_keys)]
                + [["registrar_key", t] for t in
                   sorted(self._identity_revoked_tombstones)])
        return hashlib.sha256(canonical_json({
            "deployment_id": self._deployment_id,
            "revocation_epoch": self._revocation_epoch,
            "revoked": rows})).hexdigest()

    def _mint_revocation_epoch(self, is_new: bool) -> int:
        if is_new:
            self._revocation_epoch += 1
        return self._revocation_epoch

    def _revoke_impl(self, kind: str, target_id: str, *,
                     admin_signature_hex: str | None = None) -> dict:
        """Admin-signed revocation (R7 M-02).

        Removes the authority (or the principal, its key, its
        authorities, attestation and adapter bindings) from the
        live registries -- the gateway then refuses it as
        unregistered -- and records a signed tombstone persisted
        in the security snapshot, so the same id can never be
        re-registered/re-enrolled, including after restart.
        Revoking a not-yet-registered id is allowed (pre-revoking
        a leaked grant) and idempotent.  The genesis admin
        principal itself cannot be revoked: it is the trust root
        that signs revocations; replacing it is an owner-level
        redeployment, not a runtime operation."""
        if not isinstance(target_id, str) or not target_id:
            raise ValidationError("revocation target_id required")
        if kind == "principal":
            target_id = normalize_identity_id(
                target_id, "principal_id")
        if kind == "principal" and \
                target_id == self.admin_principal_id:
            raise ValidationError(
                "genesis admin principal cannot be revoked "
                "(trust root; R7 M-02)")
        self._verify_admin_signature(
            revocation_signing_message(
                kind, target_id, deployment_id=self.deployment_id),
            admin_signature_hex, f"revoke a {kind}")
        existed = False
        _already = (target_id in self._revoked_authorities
                    if kind == "authority"
                    else target_id in self._revoked_principals)
        if kind == "authority":
            existed = self._authorities.pop(target_id, None) \
                is not None
            self._authority_provenance.pop(target_id, None)
            self._revoked_authorities[target_id] = \
                admin_signature_hex
        else:
            _revoked_principal = self._principals.pop(target_id, None)
            existed = _revoked_principal is not None
            if _revoked_principal is not None and \
                    _revoked_principal.public_key_ed25519:
                self._revoked_keys[
                    _revoked_principal.public_key_ed25519] = (
                        target_id, admin_signature_hex)
            self._enrollment_signatures.pop(target_id, None)
            self._attested_human_ids.pop(target_id, None)
            self._attested_by.pop(target_id, None)
            for aid in [a for a, auth in self._authorities.items()
                        if auth.principal_id == target_id]:
                self._authorities.pop(aid, None)
                self._authority_provenance.pop(aid, None)
            for adapter in [name for name, pid in
                            self.reconciler.adapter_bindings.items()
                            if pid == target_id]:
                del self.reconciler.adapter_bindings[adapter]
            self._revoked_principals[target_id] = \
                admin_signature_hex
        epoch = self._mint_revocation_epoch(not _already)
        self.audit.append(
            f"{kind}_revoked", self.admin_principal_id,
            {"kind": kind, "target_id": target_id,
             "existed": existed, "revocation_epoch": epoch,
             "already_revoked": _already,
             "signature_sha256": hashlib.sha256(
                 bytes.fromhex(admin_signature_hex)).hexdigest()})
        return {"revoked": True, "kind": kind,
                "target_id": target_id, "existed": existed,
                "revocation_epoch": epoch}

    def _mature_capability_impl(self, capability_id: str, approver: Principal,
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
        # H-02: until the approver signature verifies, refusals are
        # audited as unauthenticated with the approver only claimed.
        _sig_verified = [False]
        def refuse(why):
            if _sig_verified[0]:
                self.audit.append(
                    "capability_maturation_refused",
                    approver.principal_id,
                    {"capability_id": capability_id,
                     "operation": item.capability.operation,
                     "approver_id": approver.principal_id,
                     "why": why})
            else:
                self.audit.append(
                    "capability_maturation_refused",
                    "unauthenticated",
                    {"capability_id": capability_id,
                     "operation": item.capability.operation,
                     "claimed_approver_id":
                         str(approver.principal_id)[:128],
                     "authenticated": False, "why": why})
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
        _sig_verified[0] = True
        sig_hash = hashlib.sha256(
            bytes.fromhex(approver_signature_hex)).hexdigest()
        # M-05 atomicity: pre-validate EVERYTHING that _advance can
        # refuse (stage walk, distinct-human vs discoverer, evidence)
        # before mutating the capability, and snapshot the item so
        # any late failure rolls back to the exact prior state --
        # no partial maturation, no re-scoped-but-unactivated item.
        if "approved" in stages and \
                item.discoverer.human_identity_id is not None and \
                approver.human_identity_id == \
                item.discoverer.human_identity_id:
            refuse("approver must be a different human than discoverer")
        if nonce in self._consumed_maturation_nonces or (
                self.state_store is not None and
                self.state_store.maturation_nonce_consumed(nonce)):
            refuse("maturation nonce already consumed; signature "
                   "replay refused (Q-01)")
        saved = (item.capability, item.stage, list(item.history),
                 item.test_evidence, item.approver_human_id)
        def rollback():
            (item.capability, item.stage, item.history,
             item.test_evidence, item.approver_human_id) = \
                (saved[0], saved[1], list(saved[2]), saved[3], saved[4])
        try:
            if resources is not None:
                # Replace the frozen Capability object rather than
                # mutating it in place before the walk succeeds.
                from .categories import Capability as _Cap
                item.capability = _Cap(
                    item.capability.capability_id,
                    item.capability.operation, item.capability.risk,
                    tuple(final_resources),
                    item.capability.description)
                item.history.append({
                    "stage": item.stage, "by": approver.principal_id,
                    "at": time.time(),
                    "note": f"activation resource scope set to "
                            f"{final_resources} (signed, Q-01)"})
            while NEXT_STAGE.get(item.stage) is not None:
                nxt = NEXT_STAGE[item.stage]
                self.inbox._advance(
                    capability_id, nxt, approver,
                    test_evidence if nxt == "tested" else None)
        except Exception as e:
            rollback()
            refuse(f"capability maturation failed and was rolled "
                   f"back (M-05): {e}")
        # Consume the nonce only after the walk succeeded; a durable
        # replay race rolls the item back too.
        if self.state_store is not None and not \
                self.state_store.consume_maturation_nonce(
                    nonce, capability_id, sig_hash, time.time()):
            rollback()
            refuse("maturation nonce already consumed; signature "
                   "replay refused (Q-01)")
        self._consumed_maturation_nonces.add(nonce)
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

    def _require_writer(self, what: str) -> None:
        if self.read_only:
            raise ValidationError(
                f"read-only kernel refuses {what} (N-R1: status "
                "diagnostics never mutate state)")

    def _transact(self, fn):
        """Mutation + persist, atomic in memory (R3-4).

        If the mutation succeeds in memory but persisting it is
        refused (e.g. the stored chain moved under a second writer,
        or the anchor no longer verifies), in-memory state rolls
        back to the exact pre-mutation snapshot -- a 403 must not
        leave principals/authorities changed in memory while disk
        says otherwise.  A mutation that itself raises keeps the
        prior behaviour (its audited refusal stays in the chain).
        Single-use nonces consumed in the store before a persist
        failure stay consumed: fail-safe, never a replay window."""
        with self._registry_lock:
            if self.state_store is None:
                # Stage 4: no durable store means _persist cannot
                # refuse, so the rollback snapshot (O(registry) per
                # mutation, O(n^2) over a grant stream) is pure
                # waste.  Mutation-raises behaviour is unchanged.
                self._tx_local.defer = True
                try:
                    return fn()
                finally:
                    self._tx_local.defer = False
            saved_snapshot = self._snapshot()
            saved_entries = list(self.audit.entries)
            saved_learning = self.learning.snapshot()
            saved_digest = self._last_state_digest
            saved_admin = self.admin_principal_id
            self._tx_local.defer = True
            try:
                result = fn()
            finally:
                self._tx_local.defer = False
            try:
                self._persist()
            except BaseException:
                self.audit.entries = saved_entries
                self._restore_snapshot(
                    saved_snapshot,
                    _chain_of(saved_entries),
                    saved_learning)
                self.admin_principal_id = saved_admin
                self.gateway.admin_principal_id = saved_admin
                self._last_state_digest = saved_digest
                raise
            return result

    # Registry mutations serialised so durable snapshots are
    # consistent under concurrent gateway/API threads (C-01/C-02),
    # and rolled back in memory when persistence refuses (R3-4).
    def register_principal(self, *args, **kwargs):
        self._require_writer("principal registration")
        return self._transact(
            lambda: self._register_principal_impl(*args, **kwargs))

    def register_authority(self, *args, **kwargs):
        self._require_writer("authority registration")
        return self._transact(
            lambda: self._register_authority_impl(*args, **kwargs))

    def grant(self, *args, **kwargs):
        self._require_writer("authority grant")
        return self._transact(
            lambda: self._grant_impl(*args, **kwargs))

    def revoke_authority(self, authority_id: str, *,
                         admin_signature_hex: str | None = None):
        """Admin-signed, durable authority revocation (R7 M-02)."""
        self._require_writer("authority revocation")
        return self._transact(lambda: self._revoke_impl(
            "authority", authority_id,
            admin_signature_hex=admin_signature_hex))

    def revoke_principal(self, principal_id: str, *,
                         admin_signature_hex: str | None = None):
        """Admin-signed, durable principal/key revocation (M-02)."""
        self._require_writer("principal revocation")
        return self._transact(lambda: self._revoke_impl(
            "principal", principal_id,
            admin_signature_hex=admin_signature_hex))

    def revoke_identity_registrar(self, public_key_hex: str, *,
                                  admin_signature_hex=None):
        self._require_writer("identity registrar revocation")
        return self._transact(lambda:
            self._revoke_identity_registrar_impl(
                public_key_hex,
                admin_signature_hex=admin_signature_hex))

    def mature_capability(self, *args, **kwargs):
        self._require_writer("capability maturation")
        return self._transact(
            lambda: self._mature_capability_impl(*args, **kwargs))

    # Official-path operations go through _transact too (R3-4):
    # memory rolls back when persistence refuses.
    def approve_effect(self, *args, **kwargs):
        return self._transact(
            lambda: self._approve_effect_impl(*args, **kwargs))

    def discover_capability(self, *args, **kwargs):
        return self._transact(
            lambda: self._discover_capability_impl(*args, **kwargs))

    def bind_adapter_principal(self, *args, **kwargs):
        return self._transact(
            lambda: self._bind_adapter_principal_impl(*args, **kwargs))

    def reconcile_unknown(self, *args, **kwargs):
        return self._transact(
            lambda: self._reconcile_unknown_impl(*args, **kwargs))

    def record_later_outcome_signed(self, *args, **kwargs):
        return self._transact(
            lambda: self._record_later_outcome_signed_impl(
                *args, **kwargs))

    def propose_evolution_signed(self, *args, **kwargs):
        return self._transact(
            lambda: self._propose_evolution_signed_impl(
                *args, **kwargs))

    def apply_evolution_signed(self, *args, **kwargs):
        return self._transact(
            lambda: self._apply_evolution_signed_impl(*args, **kwargs))

    def mutate_shell_signed(self, *args, **kwargs):
        return self._transact(
            lambda: self._mutate_shell_signed_impl(*args, **kwargs))

    # -- official-path operations (C-04/M-07/H-01) ---------------------
    def _approve_effect_impl(self, effect, requester: Principal,
                       approver: Principal,
                       signature_hex: str | None = None):
        """Create a fingerprint-bound approval (official path):
        audited and persisted, so it survives restart (C-02)."""
        self._require_writer("approval creation")
        try:
            approval = self.approvals.approve(
                effect, requester, approver,
                signature_hex=signature_hex)
        except Exception as e:
            # C-01/H-02: a refused (e.g. unsigned) approval is
            # audited WITHOUT attributing it to the claimed
            # approver, who may never have signed anything.
            self.audit.append(
                "approval_refused", "unauthenticated",
                {"effect": effect.effect_id,
                 "claimed_approver_id":
                     str(approver.principal_id)[:128],
                 "claimed_requester_id":
                     str(requester.principal_id)[:128],
                 "authenticated": False, "why": str(e)[:256]})
            raise
        self.audit.append(
            "approval_created", approver.principal_id,
            {"approval_id": approval.approval_id,
             "effect": effect.effect_id,
             "requester": requester.principal_id,
             "approver_kind": approval.approver_kind,
             "approver_operator_human_id":
                 approval.approver_operator_human_id,
             "attribution": approval.attribution,
             "effective_risk": approval.effective_risk})
        return approval

    def _discover_capability_impl(self, capability, discoverer: Principal,
                            signature_hex: str | None = None):
        """Signed capability discovery into the inbox (official path)."""
        self._require_writer("capability discovery")
        registered = self._principals.get(discoverer.principal_id)
        if registered is None or registered != discoverer:
            raise ValidationError(
                "capability discoverer is not the registered principal")
        if not discoverer.public_key_ed25519 or not signature_hex or \
                not verify_ed25519(
                    discoverer.public_key_ed25519,
                    discover_signing_message(
                        capability, discoverer_id=discoverer.principal_id,
                        deployment_id=self.deployment_id),
                    signature_hex):
            raise ValidationError(
                "capability discovery requires the discoverer's "
                "Ed25519 signature (official path, C-04)")
        item = self.inbox.discover(capability, discoverer)
        self.audit.append(
            "capability_discovered", discoverer.principal_id,
            {"capability_id": capability.capability_id,
             "operation": capability.operation,
             "resources": list(capability.resources)})
        return item

    def _bind_adapter_principal_impl(self, adapter_name: str,
                               principal_id: str, *,
                               admin_signature_hex: str | None = None):
        """Admin-signed binding of an adapter to the registered
        principal whose key may attest its unknown outcomes (H-01)."""
        self._require_writer("adapter binding")
        principal_id = normalize_identity_id(
            principal_id, "principal_id")
        if principal_id not in self._principals:
            raise ValidationError(
                "adapter binding principal is not registered")
        if not self._principals[principal_id].public_key_ed25519:
            raise ValidationError(
                "adapter binding principal has no registered key")
        self._verify_admin_signature(
            adapter_binding_signing_message(
                adapter_name, principal_id,
                deployment_id=self.deployment_id),
            admin_signature_hex, "bind an adapter principal")
        self.reconciler.adapter_bindings[adapter_name] = principal_id
        self.audit.append(
            "adapter_principal_bound", self.admin_principal_id,
            {"adapter": adapter_name, "principal_id": principal_id})
        return {"adapter": adapter_name, "principal_id": principal_id}

    def _reconcile_unknown_impl(self, effect_or_id, evidence,
                          resolution: str) -> dict:
        """Official reconciliation (H-01): bound evidence only --
        adapter-bound registered key (distinct from the
        requester, R7 H-03) or distinct attested human.  Audited
        and persisted.  A learning label is produced ONLY for an
        ``executed`` resolution attested by a distinct attested
        human (R7 H-03: bound agents/services reconcile the
        operational fact, they do not label); ``not_executed``
        never labels (R7 M-07: an adapter failure is neutral
        evidence about the decision, not proof it was wrong)."""
        self._require_writer("reconciliation")
        from .categories import Effect as _Effect
        if isinstance(effect_or_id, _Effect):
            effect = effect_or_id
        else:
            meta = self.reconciler.dispatch_meta(effect_or_id) or {}
            unknown = self.reconciler.get_unknown(effect_or_id)
            if unknown is None:
                raise ValidationError(
                    "effect is not in unknown_outcome (fail closed)")
            effect = _Effect(
                effect_or_id, meta.get("operation", "echo"),
                meta.get("principal_id") or unknown.principal_id
                or "unknown", None, {}, 0.0, "R1",
                idempotency_key=unknown.idempotency_key,
                status="unknown_outcome")
        unknown = self.reconciler.reconcile(effect, evidence, resolution)
        self.audit.append(
            "unknown_reconciled", unknown.reconciled_by or "kernel",
            {"effect": effect.effect_id, "resolution": resolution,
             "evidence": evidence.evidence_id,
             "reconciled_by": unknown.reconciled_by})
        outcome = None
        if resolution != "executed":
            label_reason = ("not_executed is neutral (adapter "
                            "failure, R7 M-07); no learning label")
        elif not unknown.learning_label_eligible:
            label_reason = ("reconciler is not a distinct attested "
                            "human (R7 H-03); operational "
                            "reconciliation only, no learning label")
        elif not unknown.decision_id:
            label_reason = "no gateway decision to label"
        else:
            label_reason = None
            try:
                outcome = self.learning.record_later_outcome(
                    unknown.decision_id, "success")
                self._maybe_propose_evolution()
            except Exception:
                outcome = None  # already paired; reconciliation stands
                label_reason = "decision already labelled"
        return {"effect_id": effect.effect_id,
                "status": "reconciled", "resolution": resolution,
                "reconciled_by": unknown.reconciled_by,
                "later_outcome": outcome,
                "learning_label": outcome,
                "learning_label_reason": label_reason}

    def _maybe_propose_evolution(self, min_failures: int = 3):
        """M-07: repeated incorrect decisions become an audited
        evolution (tightening) proposal automatically on the
        official outcome path.  Proposal only -- activation still
        needs shadow replay + gates (evolution.apply)."""
        step = self.evolution.propose_from_failures(
            min_failures=min_failures)
        if step is not None:
            self.audit.append(
                "evolution_proposal", "kernel",
                {"step_id": step.step_id, "kind": step.kind,
                 "record_id": step.record_id,
                 "description": step.description})
        return step

    def _record_later_outcome_signed_impl(self, decision_id: str,
                                    outcome: str, principal: Principal,
                                    signature_hex: str | None,
                                    nonce: str, issued_at: float) -> dict:
        """Signed later-outcome recording (M-07 official path)."""
        self._require_writer("later outcome recording")
        registered = self._principals.get(principal.principal_id)
        if registered is None or registered != principal or \
                not principal.public_key_ed25519:
            raise ValidationError(
                "outcome recorder is not a registered key-holding "
                "principal")
        if not nonce or abs(time.time() - float(issued_at)) > NONCE_FRESHNESS_SECONDS:
            raise ValidationError(
                "outcome recording requires a fresh nonce/issued_at")
        if self._nonce_consumed(nonce):
            raise ValidationError(
                "outcome nonce already consumed (replay refused)")
        if not signature_hex or not verify_ed25519(
                principal.public_key_ed25519,
                outcome_signing_message(
                    decision_id, outcome,
                    principal_id=principal.principal_id,
                    deployment_id=self.deployment_id,
                    nonce=nonce, issued_at=issued_at),
                signature_hex):
            raise ValidationError("outcome signature invalid")
        # R6 M-05 / re-audit N-09: ground truth must come from an
        # attested human distinct from the requester.  Any other
        # registered principal (e.g. another agent) labelling
        # outcomes could manufacture evolution proposals; a legacy
        # decision row without principal_id cannot prove
        # distinctness and is refused too (fail closed).
        if principal.kind != "human" or \
                not principal.human_identity_id or \
                self._attested_human_ids.get(principal.principal_id) \
                != principal.human_identity_id:
            raise ValidationError(
                "later-outcome ground truth requires an attested "
                "human labeller; agents/services may not label "
                "decision outcomes (R6 M-05/N-09)")
        decision_row = self.learning.decisions.get(decision_id)
        if decision_row is None:
            raise ValidationError(
                "later outcome for unknown decision (fail closed)")
        if not decision_row.get("principal_id"):
            raise ValidationError(
                "decision row carries no requester principal_id; "
                "labeller distinctness cannot be proven, labelling "
                "refused (R6 M-05/N-09)")
        if decision_row.get("principal_id") == principal.principal_id:
            raise ValidationError(
                "requester may not label its own decision outcome; "
                "ground truth must come from another principal "
                "(R6 M-05)")
        self._consume_nonce(nonce, subject=principal.principal_id,
                            signature_hex=signature_hex)
        result = self.learning.record_later_outcome(decision_id, outcome)
        self.audit.append(
            "later_outcome_recorded", principal.principal_id,
            {"decision_id": decision_id, "outcome": outcome,
             "correct": result["correct"], "outcome_nonce": nonce})
        step = self._maybe_propose_evolution()
        return {"outcome": result,
                "evolution_proposal": (
                    {"step_id": step.step_id, "record_id": step.record_id,
                     "kind": step.kind} if step else None),
                "decision_accuracy": self.learning.decision_accuracy()}

    def _propose_evolution_signed_impl(self, principal: Principal,
                                 signature_hex: str | None,
                                 nonce: str, issued_at: float,
                                 min_failures: int = 3) -> dict:
        """Signed trigger for evolution proposals from failures."""
        self._require_writer("evolution proposal")
        registered = self._principals.get(principal.principal_id)
        if registered is None or registered != principal or \
                not principal.public_key_ed25519:
            raise ValidationError(
                "evolution proposer is not a registered key-holding "
                "principal")
        if not nonce or abs(time.time() - float(issued_at)) > NONCE_FRESHNESS_SECONDS:
            raise ValidationError(
                "evolution proposal requires a fresh nonce/issued_at")
        if self._nonce_consumed(nonce):
            raise ValidationError("nonce already consumed (replay refused)")
        msg = canonical_json({
            "deployment_id": self.deployment_id,
            "propose_evolution": {"principal_id": principal.principal_id,
                                  "min_failures": min_failures},
            "nonce": nonce, "issued_at": issued_at})
        if not signature_hex or not verify_ed25519(
                principal.public_key_ed25519, msg, signature_hex):
            raise ValidationError("evolution proposal signature invalid")
        self._consume_nonce(nonce, subject=principal.principal_id,
                            signature_hex=signature_hex)
        # H-01: chain-provable consumption even when no step results.
        self.audit.append(
            "evolution_propose_requested", principal.principal_id,
            {"min_failures": min_failures, "outcome_nonce": nonce})
        step = self._maybe_propose_evolution(min_failures=min_failures)
        return {"evolution_proposal": (
            {"step_id": step.step_id, "record_id": step.record_id,
             "kind": step.kind, "status": step.status}
            if step else None),
            "incorrect_decisions": sum(
                1 for o in self.learning.outcomes if not o["correct"])}

    def _apply_evolution_signed_impl(self, step_id: str,
                                     actor: Principal,
                                     signature_hex: str | None,
                                     nonce: str,
                                     issued_at: float) -> dict:
        """R6 H-04: official activation path.  An attested human
        signs the step; shadow replay runs over the kernel's own
        recorded decisions (never caller-supplied history), gates
        evaluate, and only then does the record activate and
        change later policy decisions."""
        self._require_writer("evolution activation")
        registered = self._principals.get(actor.principal_id)
        if registered is None or registered != actor:
            raise ValidationError("evolution activator is not registered")
        if actor.kind != "human" or not actor.human_identity_id or \
                self._attested_human_ids.get(actor.principal_id) != \
                actor.human_identity_id:
            raise ValidationError(
                "evolution activation requires an attested human "
                "(R6 H-04)")
        step = next((st for st in self.evolution.steps
                     if st.step_id == step_id), None)
        if step is None:
            raise ValidationError("unknown evolution step (fail closed)")
        if step.status != "proposed":
            raise ValidationError(
                f"evolution step is {step.status}, not proposed")
        if not nonce or abs(time.time() - float(issued_at)) > NONCE_FRESHNESS_SECONDS:
            raise ValidationError(
                "evolution activation requires a fresh nonce/issued_at")
        if self._nonce_consumed(nonce):
            raise ValidationError("nonce already consumed (replay refused)")
        msg = canonical_json({
            "deployment_id": self.deployment_id,
            "apply_evolution": {"principal_id": actor.principal_id,
                                "step_id": step_id,
                                "record_id": step.record_id},
            "nonce": nonce, "issued_at": issued_at})
        if not actor.public_key_ed25519 or not signature_hex or \
                not verify_ed25519(actor.public_key_ed25519, msg,
                                   signature_hex):
            raise ValidationError("evolution activation signature invalid")
        self._consume_nonce(nonce, subject=actor.principal_id,
                            signature_hex=signature_hex)
        history = [dict(d) for d in self.learning.decisions.values()]
        self.evolution.apply(step, history)
        record = self.learning.records[step.record_id]
        self.audit.append(
            "evolution_applied", actor.principal_id,
            {"step_id": step.step_id, "record_id": step.record_id,
             "operation": record.operation,
             "replay": record.replay, "outcome_nonce": nonce})
        return {"step_id": step.step_id, "record_id": step.record_id,
                "status": step.status, "operation": record.operation,
                "replay": record.replay}

    def _mutate_shell_signed_impl(self, context_name: str, actor: Principal,
                            signature_hex: str | None, nonce: str,
                            issued_at: float,
                            co_actor: Principal | None = None,
                            co_signature_hex: str | None = None) -> dict:
        """Signed shell mutation (M-07; M-05 audit ed.6 sec.11):
        the context is GLOBAL to the deployment, so one attested
        human is not enough -- a second, distinct attested human
        must co-sign the same mutation message (same nonce).
        Kernel fingerprint is re-proven by Shell."""
        from .shell import DEFAULT_CONTEXTS
        registered = self._principals.get(actor.principal_id)
        if registered is None or registered != actor:
            raise ValidationError("shell mutator is not registered")
        if actor.kind != "human" or not actor.human_identity_id or \
                self._attested_human_ids.get(actor.principal_id) != \
                actor.human_identity_id:
            raise ValidationError(
                "shell mutation requires an attested human (M-07)")
        target = next((c for c in DEFAULT_CONTEXTS
                       if c.name == context_name), None)
        if target is None:
            raise ValidationError(
                f"unknown shell context {context_name!r} (fail closed)")
        if not nonce or abs(time.time() - float(issued_at)) > NONCE_FRESHNESS_SECONDS:
            raise ValidationError(
                "shell mutation requires a fresh nonce/issued_at")
        if self._nonce_consumed(nonce):
            raise ValidationError("nonce already consumed (replay refused)")
        if not actor.public_key_ed25519 or not signature_hex or \
                not verify_ed25519(
                    actor.public_key_ed25519,
                    shell_mutation_signing_message(
                        context_name, principal_id=actor.principal_id,
                        deployment_id=self.deployment_id, nonce=nonce,
                        issued_at=issued_at),
                    signature_hex):
            raise ValidationError("shell mutation signature invalid")
        # M-05: second distinct attested human co-signature.
        # Checked BEFORE the nonce is consumed, so a refused
        # single-human attempt does not burn the nonce.
        if co_actor is None or not co_signature_hex:
            raise ValidationError(
                "shell mutation changes the global context and "
                "requires a second distinct attested human "
                "co-signature (M-05); one human cannot switch "
                "the deployment context alone")
        co_registered = self._principals.get(co_actor.principal_id)
        if co_registered is None or co_registered != co_actor:
            raise ValidationError("shell mutation co-signer is not registered")
        if co_actor.kind != "human" or not co_actor.human_identity_id or \
                self._attested_human_ids.get(co_actor.principal_id) != \
                co_actor.human_identity_id:
            raise ValidationError(
                "shell mutation co-signer must be an attested human (M-05)")
        if co_actor.human_identity_id == actor.human_identity_id:
            raise ValidationError(
                "shell mutation co-signer must be a different human "
                "than the mutator (M-05)")
        if not co_actor.public_key_ed25519 or not verify_ed25519(
                co_actor.public_key_ed25519,
                shell_mutation_signing_message(
                    context_name, principal_id=co_actor.principal_id,
                    deployment_id=self.deployment_id, nonce=nonce,
                    issued_at=issued_at),
                co_signature_hex):
            raise ValidationError(
                "shell mutation co-signature invalid (M-05)")
        self._consume_nonce(nonce, subject=actor.principal_id,
                            signature_hex=signature_hex)
        # M-05: the target environment is NOT declared known by
        # construction (the old known_environments={target...}
        # made Shell's new-environment branch unreachable).  It
        # becomes known only through the second human's verified
        # co-signature above; Shell re-proves the fingerprint.
        current_env = self.shell.context.environment
        known = {current_env}
        if target.environment != current_env:
            known.add(target.environment)
        mutation = self.shell.mutate(
            target, actor=actor, known_environments=known)
        self.audit.append(
            "shell_mutated", actor.principal_id,
            {"co_signer_principal_id": co_actor.principal_id,
             "from_context": mutation.from_context,
             "to_context": mutation.to_context,
             "kernel_fingerprint": mutation.kernel_fingerprint_after,
             "outcome_nonce": nonce})
        return {"from_context": mutation.from_context,
                "to_context": mutation.to_context,
                "environment": target.environment,
                "kernel_fingerprint":
                    mutation.kernel_fingerprint_after,
                "status": mutation.status}

    def authorities_for(self, principal_id: str) -> list[Authority]:
        """Registered authorities for a principal (read-only lookup)."""
        return [a for a in self._authorities.values()
                if a.principal_id == principal_id]
    def anchor_now(self) -> dict:
        self._require_writer("anchoring")
        return self.anchor.anchor(self.audit)
    def status(self) -> dict:
        chain_ok, chain_why = self.audit.verify()
        anchor_ok, anchor_why = self.anchor.verify_against(self.audit)
        # C-02 honest status: audit_ok means chain AND anchor verify
        # (a truncated-but-consistent chain is not "ok").
        audit_ok = chain_ok and anchor_ok
        status = {"abi": self.abi, "kernel_fingerprint": self.fingerprint,
                "kernel_process_pid": os.getpid(),
                "kernel_lock_verified": self.kernel_lock_verified,
                "kernel_lock_signature_verified":
                    self.kernel_lock_signature_verified,
                "kernel_lock_key_source": self.kernel_lock_key_source,
                # L-12 R7: expose the pinned key so a substituted
                # trust root (H-01) is visible from status.
                "kernel_lock_pinned_public_key_hex":
                    PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX,
                "kernel_lock_skipped": self.kernel_lock_skipped,
                "principals": len(self._principals),
                "authorities": len(self._authorities),
                "admin_principal_id": self.admin_principal_id,
                "bootstrap_complete": self.admin_principal_id is not None,
                "identity_mode": self.identity_mode,
                "identity_threshold": self.identity_threshold,
                "identity_registrars":
                    len(self._identity_registrars),
                "identity_warning": (
                    "development identity mode: a single admin "
                    "attests human identities (1-of-1); declared "
                    "development only, never the official default "
                    "(S-02)"
                    if self.identity_mode == "development" else
                    "identity registrars not configured: human "
                    "attestation is refused fail-closed until "
                    "UAOXXX_IDENTITY_REGISTRARS_JSON + "
                    "UAOXXX_IDENTITY_THRESHOLD (M>=3, N>=5) are "
                    "set (S-02)"
                    if self.identity_mode == "quorum_unconfigured"
                    else None),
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
                "read_only": self.read_only,
                "state_file_missing": self._state_file_missing,
                "durable_state": bool(self.state_store),
                "durable_security_state": bool(self.state_store),
                "state_path": self.state_path,
                "anchor_path": self.anchor.path,
                "anchor_auth": ("hmac-sha256" if self.anchor.key
                                else "none"),
                "anchor_key_source": self._anchor_key_source,
                "anchor_key_file": self._anchor_key_file,
                "anchor_warning": self._anchor_warning,
                "anchor_hwm_path": self._hwm_path,
                "anchor_hwm_length": (self._hwm_snapshot or {})
                .get("length"),
                "anchor_hwm_counter": (self._hwm_snapshot or {})
                .get("counter"),
                "legacy_state": self._legacy_state,
                "audit_entries": len(self.audit.entries),
                "audit_ok": audit_ok,
                "audit_detail": chain_why if chain_ok else chain_why,
                "chain_ok": chain_ok,
                "anchor_ok": anchor_ok, "anchor_detail": anchor_why,
                "revocation_epoch": self._revocation_epoch,
                "revocation_epoch_digest":
                    self.revocation_epoch_digest(),
                "approvals": len(self.approvals.snapshot()),
                "inbox_items": len(self.inbox),
                "unknown_outcomes": self.reconciler.unknown_count(),
                "adapter_bindings":
                    dict(self.reconciler.adapter_bindings),
                "context": self.shell.context.name,
                "environment": self.shell.context.environment,
                "learning_records": len(self.learning.records),
                "learning_decisions": len(self.learning.decisions),
                "evolution_proposals": len(self.evolution.steps),
                "decision_accuracy": self.learning.decision_accuracy()}
        status.update(self.model_bundle.status())
        if self.kernel_lock_verified is False:
            status["kernel_lock_warning"] = (
                "kernel.lock fingerprint AND owner-signature "
                "verification were explicitly skipped "
                "(tests/development bypass, H-02)")
        return status
