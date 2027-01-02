"""v3 contract exporters (directive stage 3 S-03, hardened stage 4).

The six v3 schemas are pinned byte-identical under ``contracts/v3/``
(see ``contracts/v3/PINNED.json``).  This module exports runtime
objects to the four M1 contracts:

* ``actor-identity``       -- from a ``Principal``
* ``capability-manifest``  -- from an inbox ``InboxItem``
* ``delegation-token``     -- from a signed ``Authority`` chain
* ``unknown-outcome-receipt`` -- from a reconciled ``UnknownOutcome``

Stage-4 hardening (independent-reviewer break: the stage-3
exporter converted any caller-supplied signature hex to base64url
without verifying it, and accepted semantic forgeries):

* **Signatures are verified, and verifiable.**  Every signature in
  an exported contract is an Ed25519 signature over
  ``contract_signing_message(name, body)`` -- the canonical JSON of
  ``{"contract": name, "body": <contract object with its signature
  field(s) set to None>}`` (delegation: one signature per link
  over that link's body).  The exporter refuses a signature that
  does not verify against the named signer's public key; anyone
  can re-verify with :func:`verify_contract_signature`.  Callers
  sign the body returned by the ``*_contract_body`` builders.
* **Semantic forgery is refused by the exporter itself**, before
  any schema check: expiry at/before issuance (actor, every
  delegation link), delegation expansion in ANY dimension
  (capabilities, resources, effect classes, environments, risk,
  calls, budget, depth, expiry), capability approver ==
  submitter (SoD), APPROVED/ACTIVE without approver id+key+
  signature, timeout disorder, ``deny_all`` egress carrying
  destinations (or ``allowlist_only`` carrying none), receipt
  resolved before it entered unknown, outcome contradicting the
  recorded resolution, duplicate actor/link UUIDs, revocation
  epoch < 1.
* **Registered-object export.**  Passing ``kernel=`` binds the
  export to objects actually registered in that kernel: the
  principal must be the registered one (attested human id
  matching, status ACTIVE, registry issuer = genesis admin key),
  the inbox item must be the kernel's item at that stage, the
  delegation root must be a registered authority and every chain
  principal registered, the unknown must be the reconciler's
  reconciled record.  ``scripts/verify_roadmap.py`` exports this
  way from a real (development-mode) kernel.

Explicit claim downgrade (what this does NOT prove): without
``kernel=`` an export is only schema-shaped with verified
signatures -- it proves nothing about registration.  Even with
``kernel=``, fields the runtime does not carry (IAL, hardware
attestation, isolation level, egress destinations, timeouts,
evidence protocol, contract UUIDs) are caller assertions covered
by the signer's signature, not verified facts; a development-mode
kernel's attestation is single-admin, not an M-of-N ceremony.
M1 remains No-Go (uao-map:project/docs/GATES.md); ``learning-record`` and
``shell-mutation`` remain explicitly outside M1 with no exporter
and no conformance claim (uao-map:project/docs/V3_CONFLICTS.md).

Known lossy mappings, declared in ``uao-map:project/docs/V3_CONFLICTS.md``:
actor kinds machine/agent/service -> workload, institution/state
-> organization_quorum; inbox stage proposed -> DISCOVERED,
activated -> ACTIVE; delegation ``allowed_capabilities`` carries
operation names (the runtime has no ``cap.*`` registry) and
resource bounds have no caveat representation (caveats exported
empty rather than falsely widened/narrowed -- resource attenuation
is still checked exporter-side).
"""
from __future__ import annotations

import base64
import copy
import math
import re
from datetime import datetime, timezone

from .categories import Authority, Principal, RISK_LEVELS, canonical_json
from .crypto import verify_ed25519
from .delegation import attenuation_violations
from .errors import ValidationError

SCHEMA_VERSION = "3.0"
M1_CONTRACTS = ("actor-identity", "capability-manifest",
                "delegation-token", "unknown-outcome-receipt")
OUTSIDE_M1_CONTRACTS = ("learning-record", "shell-mutation")

_HID = re.compile(r"^hid:[a-z0-9-]{8,64}$")
_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CAP_ID = re.compile(r"^cap\.[a-z0-9_-]+(\.[a-z0-9_-]+)+$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

_KIND_MAP = {"human": "human", "machine": "workload",
             "agent": "workload", "service": "workload",
             "institution": "organization_quorum",
             "state": "organization_quorum"}
_STAGE_MAP = {"proposed": "DISCOVERED", "discovered": "DISCOVERED",
              "quarantined": "QUARANTINED", "inspected": "INSPECTED",
              "tested": "TESTED", "approved": "APPROVED",
              "activated": "ACTIVE"}
_EFFECT_CLASSES = ("read_only", "write_idempotent",
                   "write_non_idempotent",
                   "external_or_irreversible")


def _b64url(hex_value: str, nbytes: int, name: str) -> str:
    if not isinstance(hex_value, str):
        raise ValidationError(f"{name} must be hex")
    try:
        raw = bytes.fromhex(hex_value)
    except ValueError as e:
        raise ValidationError(f"{name} must be hex") from e
    if len(raw) != nbytes:
        raise ValidationError(f"{name} must be {nbytes} bytes")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _pubkey(hex_value, name="public_key_ed25519") -> str:
    return "ed25519:" + _b64url(hex_value, 32, name)


def _signature(hex_value, name="signature") -> str:
    return "ed25519sig:" + _b64url(hex_value, 64, name)


def _hid(value, name: str) -> str:
    if not isinstance(value, str) or not _HID.match(value):
        raise ValidationError(
            f"{name} must be a v3 hid: identity (hid:[a-z0-9-]{{8,64}}); "
            "runtime human_identity_id values in other formats are "
            "refused, not rewritten")
    return value


def _uuid(value, name: str) -> str:
    if not isinstance(value, str) or not _UUID.match(value):
        raise ValidationError(f"{name} must be a UUID")
    return value


def _epoch(value, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(float(value)):
        raise ValidationError(f"{name} must be finite epoch seconds")
    return float(value)


def _iso(epoch: float, name: str) -> str:
    return datetime.fromtimestamp(
        _epoch(epoch, name), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")


def contract_signing_message(contract_name: str, body: dict) -> bytes:
    """Bytes a contract signer signs: canonical JSON of the contract
    name + body with signature field(s) set to None (stage 4)."""
    return canonical_json({"contract": contract_name, "body": body})


def _verify_signature(contract_name, body, signer_pubkey_hex,
                      signature_hex, what):
    if not signer_pubkey_hex:
        raise ValidationError(
            f"{what}: signer public key required; an unverifiable "
            "signature is refused, not exported (S-03 stage 4)")
    if not signature_hex or not verify_ed25519(
            signer_pubkey_hex,
            contract_signing_message(contract_name, body),
            signature_hex):
        raise ValidationError(
            f"{what}: signature does not verify over the contract "
            "body with the signer's key (S-03 stage 4)")


def verify_contract_signature(contract_name: str, exported: dict,
                              signer_pubkey_hex: str,
                              signature_field: str) -> bool:
    """External re-verification of an exported contract signature.

    ``signature_field`` is a dotted path (e.g.
    ``registry_issuer_signature``, ``evidence.signature_ed25519``);
    for delegation links verify each link body separately with
    contract name ``delegation-token:link``."""
    body = copy.deepcopy(exported)
    node = body
    parts = signature_field.split(".")
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    encoded = node.get(parts[-1]) if isinstance(node, dict) else None
    if not isinstance(encoded, str) or \
            not encoded.startswith("ed25519sig:"):
        return False
    raw = encoded[len("ed25519sig:"):]
    try:
        sig = base64.urlsafe_b64decode(
            raw + "=" * (-len(raw) % 4)).hex()
    except Exception:
        return False
    node[parts[-1]] = None
    return verify_ed25519(
        signer_pubkey_hex,
        contract_signing_message(contract_name, body), sig)


# --- actor-identity ---------------------------------------------------

def actor_identity_contract_body(principal: Principal, *,
                                 actor_uuid: str,
                                 identity_assurance_level: str,
                                 hardware_key_attested: bool,
                                 status: str, issued_at: float,
                                 expires_at: float,
                                 kernel=None,
                                 registry_issuer_public_key_hex=None
                                 ) -> dict:
    if identity_assurance_level not in ("IAL1", "IAL2", "IAL3"):
        raise ValidationError("identity_assurance_level must be IAL1/2/3")
    if status not in ("ACTIVE", "SUSPENDED", "REVOKED"):
        raise ValidationError("status must be ACTIVE/SUSPENDED/REVOKED")
    if not isinstance(hardware_key_attested, bool):
        raise ValidationError("hardware_key_attested must be bool")
    if not principal.public_key_ed25519:
        raise ValidationError(
            "principal has no Ed25519 public key; contract refused")
    if _epoch(expires_at, "expires_at") <= _epoch(issued_at,
                                                  "issued_at"):
        raise ValidationError(
            "actor-identity expires_at at/before issued_at refused "
            "(semantic forgery, S-03 stage 4)")
    if kernel is not None:
        registered = kernel.principals.get(principal.principal_id)
        if registered != principal:
            raise ValidationError(
                "principal is not the kernel-registered object; "
                "registered export refused (S-03 stage 4)")
        if status != "ACTIVE":
            raise ValidationError(
                "registered principal exports ACTIVE only; "
                "SUSPENDED/REVOKED have no runtime state to "
                "export from (S-03 stage 4)")
        if principal.human_identity_id and \
                kernel.attested_human_ids.get(
                    principal.principal_id) != \
                principal.human_identity_id:
            raise ValidationError(
                "human_identity_id is not attested in this kernel; "
                "registered export refused (S-03 stage 4)")
        admin = kernel.principals.get(kernel.admin_principal_id)
        if admin is None or not registry_issuer_public_key_hex or \
                registry_issuer_public_key_hex.lower() != \
                (admin.public_key_ed25519 or ""):
            raise ValidationError(
                "registry issuer must be the kernel genesis admin "
                "key for a registered export (S-03 stage 4)")
    body = {
        "schema_version": SCHEMA_VERSION,
        "actor_id": _uuid(actor_uuid, "actor_uuid"),
        "actor_kind": _KIND_MAP[principal.kind],
        "public_key_ed25519": _pubkey(principal.public_key_ed25519),
        "identity_assurance_level": identity_assurance_level,
        "status": status,
        "issued_at": _iso(issued_at, "issued_at"),
        "expires_at": _iso(expires_at, "expires_at"),
        "canonicalization": "RFC8785-JCS",
        "registry_issuer_signature": None,
    }
    if principal.kind == "human":
        body["human_identity_id"] = _hid(
            principal.human_identity_id, "human_identity_id")
        body["hardware_key_attested"] = hardware_key_attested
    elif principal.human_identity_id:
        body["human_identity_id"] = _hid(
            principal.human_identity_id, "human_identity_id")
    return body


def export_actor_identity(principal: Principal, *, actor_uuid: str,
                          identity_assurance_level: str,
                          hardware_key_attested: bool,
                          status: str, issued_at: float,
                          expires_at: float,
                          registry_issuer_signature_hex: str,
                          registry_issuer_public_key_hex: str,
                          kernel=None) -> dict:
    """M1 actor-identity contract; issuer signature verified over
    the contract body.  Sign ``actor_identity_contract_body(...)``
    via ``contract_signing_message("actor-identity", body)``."""
    body = actor_identity_contract_body(
        principal, actor_uuid=actor_uuid,
        identity_assurance_level=identity_assurance_level,
        hardware_key_attested=hardware_key_attested, status=status,
        issued_at=issued_at, expires_at=expires_at, kernel=kernel,
        registry_issuer_public_key_hex=registry_issuer_public_key_hex)
    _verify_signature("actor-identity", body,
                      registry_issuer_public_key_hex,
                      registry_issuer_signature_hex,
                      "registry issuer")
    body["registry_issuer_signature"] = _signature(
        registry_issuer_signature_hex, "registry_issuer_signature")
    return body


# --- capability-manifest ----------------------------------------------

def capability_manifest_contract_body(
        item, *, version: str, source_digest_sha256: str,
        effect_class: str, required_isolation_level: str,
        egress_mode: str, allowed_destinations: list,
        timeout_bounds_ms: dict, supports_idempotency_key: bool,
        reconciliation_mode: str, submitter_human_id: str,
        approver_human_id: str | None = None,
        status_probe_endpoint_id: str | None = None,
        kernel=None) -> dict:
    cap = item.capability
    if item.stage not in _STAGE_MAP:
        raise ValidationError(f"unknown inbox stage {item.stage!r}")
    if not isinstance(cap.capability_id, str) or \
            not _CAP_ID.match(cap.capability_id):
        raise ValidationError(
            f"capability_id {cap.capability_id!r} is not a v3 "
            "cap.* id; refused, not rewritten (S-03 stage 4)")
    if not isinstance(version, str) or not _VERSION.match(version):
        raise ValidationError("version must be MAJOR.MINOR.PATCH")
    if not isinstance(source_digest_sha256, str) or \
            not _SHA256.match(source_digest_sha256):
        raise ValidationError("source_digest_sha256 must be 64 hex")
    if effect_class not in _EFFECT_CLASSES:
        raise ValidationError(f"bad effect_class {effect_class!r}")
    if required_isolation_level not in ("L1", "L2", "L3", "L4"):
        raise ValidationError("required_isolation_level must be L1-L4")
    if cap.risk not in RISK_LEVELS:
        raise ValidationError("bad capability risk tier")
    # Risk/isolation semantic floor (fixture
    # invalid_risk_isolation): R2+ needs at least L2, R3 at least L3.
    if RISK_LEVELS[cap.risk] >= 3 and \
            required_isolation_level in ("L1", "L2"):
        raise ValidationError(
            "R3 capability with isolation below L3 refused "
            "(semantic forgery, S-03 stage 4)")
    if RISK_LEVELS[cap.risk] == 2 and required_isolation_level == "L1":
        raise ValidationError(
            "R2 capability with L1 isolation refused "
            "(semantic forgery, S-03 stage 4)")
    if egress_mode not in ("deny_all", "allowlist_only"):
        raise ValidationError("egress_mode must be deny_all|allowlist_only")
    destinations = list(allowed_destinations or [])
    if egress_mode == "deny_all" and destinations:
        raise ValidationError(
            "deny_all egress carrying allowed_destinations refused "
            "(semantic forgery, S-03 stage 4)")
    if egress_mode == "allowlist_only" and not destinations:
        raise ValidationError(
            "allowlist_only egress with no destinations refused "
            "(semantic forgery, S-03 stage 4)")
    if not all(isinstance(d, str) and d for d in destinations):
        raise ValidationError("allowed_destinations must be strings")
    tb = dict(timeout_bounds_ms or {})
    if set(tb) != {"min_ms", "default_ms", "max_ms"} or not all(
            isinstance(v, int) and not isinstance(v, bool)
            for v in tb.values()):
        raise ValidationError(
            "timeout_bounds_ms needs integer min/default/max")
    if not 10 <= tb["min_ms"] <= tb["default_ms"] <= tb["max_ms"] \
            <= 3_600_000:
        raise ValidationError(
            "timeout_bounds_ms must satisfy 10 <= min <= default "
            "<= max <= 3600000 (semantic forgery, S-03 stage 4)")
    if reconciliation_mode not in (
            "signed_provider_receipt", "independent_status_probe",
            "human_reconciliation_required"):
        raise ValidationError(
            f"bad reconciliation_mode {reconciliation_mode!r}")
    submitter = _hid(submitter_human_id, "submitter_human_id")
    approver = (_hid(approver_human_id, "approver_human_id")
                if approver_human_id else None)
    if approver is not None and approver == submitter:
        raise ValidationError(
            "capability approver == submitter refused (SoD, "
            "S-03 stage 4)")
    stage = _STAGE_MAP[item.stage]
    if stage in ("APPROVED", "ACTIVE") and approver is None:
        raise ValidationError(
            "APPROVED/ACTIVE manifest requires an approver; "
            "none is fabricated")
    if kernel is not None:
        try:
            registered = kernel.inbox.get(cap.capability_id)
        except Exception as e:
            raise ValidationError(
                "capability is not in the kernel inbox; "
                "registered export refused (S-03 stage 4)") from e
        if registered.capability != cap or \
                registered.stage != item.stage:
            raise ValidationError(
                "inbox item differs from the kernel-registered "
                "item/stage; registered export refused "
                "(S-03 stage 4)")
        discoverer_hid = getattr(
            registered.discoverer, "human_identity_id", None)
        if discoverer_hid and _HID.match(discoverer_hid) and \
                discoverer_hid != submitter:
            raise ValidationError(
                "submitter_human_id differs from the registered "
                "discoverer's human identity (S-03 stage 4)")
        if registered.approver_human_id and approver and \
                registered.approver_human_id != approver:
            raise ValidationError(
                "approver_human_id differs from the registered "
                "maturation approver (S-03 stage 4)")
    evidence = {"supports_idempotency_key": bool(supports_idempotency_key),
                "reconciliation_mode": reconciliation_mode}
    if status_probe_endpoint_id is not None:
        evidence["status_probe_endpoint_id"] = status_probe_endpoint_id
    return {
        "schema_version": SCHEMA_VERSION,
        "capability_id": cap.capability_id,
        "version": version,
        "source_digest_sha256": "sha256:" + source_digest_sha256,
        "inbox_state": stage,
        "effect_class": effect_class,
        "risk_tier": cap.risk,
        "required_isolation_level": required_isolation_level,
        "egress_policy": {
            "mode": egress_mode,
            "allowed_destinations": destinations,
            "via_kernel_egress_enforcer": True},
        "timeout_bounds_ms": tb,
        "evidence_protocol": evidence,
        "submitter_human_id": submitter,
        "approver_human_id": approver,
        "approver_signature_ed25519": None,
    }


def export_capability_manifest(item, *, version: str,
                               source_digest_sha256: str,
                               effect_class: str,
                               required_isolation_level: str,
                               egress_mode: str,
                               allowed_destinations: list,
                               timeout_bounds_ms: dict,
                               supports_idempotency_key: bool,
                               reconciliation_mode: str,
                               submitter_human_id: str,
                               approver_human_id: str | None = None,
                               approver_signature_hex: str | None = None,
                               approver_public_key_hex: str | None = None,
                               status_probe_endpoint_id: str | None = None,
                               kernel=None) -> dict:
    """M1 capability-manifest contract; approver signature (required
    for APPROVED/ACTIVE, and whenever an approver is named) verified
    over the contract body."""
    body = capability_manifest_contract_body(
        item, version=version,
        source_digest_sha256=source_digest_sha256,
        effect_class=effect_class,
        required_isolation_level=required_isolation_level,
        egress_mode=egress_mode,
        allowed_destinations=allowed_destinations,
        timeout_bounds_ms=timeout_bounds_ms,
        supports_idempotency_key=supports_idempotency_key,
        reconciliation_mode=reconciliation_mode,
        submitter_human_id=submitter_human_id,
        approver_human_id=approver_human_id,
        status_probe_endpoint_id=status_probe_endpoint_id,
        kernel=kernel)
    if body["inbox_state"] in ("APPROVED", "ACTIVE") or \
            approver_human_id or approver_signature_hex:
        _verify_signature("capability-manifest", body,
                          approver_public_key_hex,
                          approver_signature_hex, "capability approver")
        body["approver_signature_ed25519"] = _signature(
            approver_signature_hex, "approver_signature")
    return body


# --- delegation-token ---------------------------------------------------

def delegation_token_contract_body(
        chain: list[Authority], *, principals: dict[str, Principal],
        actor_uuids: dict[str, str], link_issued_at: list[float],
        effect_classes: list[list[str]],
        allowed_environments: list[list[str]],
        token_uuid: str, revocation_root_uuid: str,
        revocation_epoch: int, root_issuer_human_id: str,
        kernel=None) -> dict:
    if not chain:
        raise ValidationError("empty delegation chain")
    if len(chain) > 16:
        raise ValidationError("delegation chain longer than 16 links")
    if len(link_issued_at) != len(chain) or \
            len(effect_classes) != len(chain) or \
            len(allowed_environments) != len(chain):
        raise ValidationError("per-link contract fields must match chain")
    if isinstance(revocation_epoch, bool) or \
            not isinstance(revocation_epoch, int) or \
            revocation_epoch < 1:
        raise ValidationError("revocation_epoch must be an integer >= 1")
    root_hid = _hid(root_issuer_human_id, "root_issuer_human_id")
    if kernel is not None:
        # N-09: against a kernel, the epoch is kernel-owned; a
        # caller-passed stale/forged epoch is refused, not merely
        # checked >= 1.
        if revocation_epoch != kernel.revocation_epoch:
            raise ValidationError(
                f"revocation_epoch {revocation_epoch} does not "
                f"match kernel revocation epoch "
                f"{kernel.revocation_epoch}; stale export refused "
                "(N-09)")
        registered_root = kernel.authorities.get(chain[0].authority_id)
        if registered_root != chain[0]:
            raise ValidationError(
                "delegation root is not a kernel-registered "
                "authority; registered export refused (S-03 stage 4)")
        for auth in chain:
            if kernel.principals.get(auth.principal_id) != \
                    principals.get(auth.principal_id):
                raise ValidationError(
                    f"chain principal {auth.principal_id!r} is not "
                    "the kernel-registered object (S-03 stage 4)")
    # Attenuation in every runtime dimension (operations, resources,
    # expiry, budget, depth, calls, risk) via the delegation code.
    for i in range(1, len(chain)):
        violations = attenuation_violations(chain[i - 1], chain[i])
        if violations:
            raise ValidationError(
                f"delegation link {i} expands authority: "
                + "; ".join(violations)
                + " (semantic forgery, S-03 stage 4)")
        if not set(effect_classes[i]) <= set(effect_classes[i - 1]):
            raise ValidationError(
                f"delegation link {i} expands effect classes "
                "(semantic forgery, S-03 stage 4)")
        if not set(allowed_environments[i]) <= \
                set(allowed_environments[i - 1]):
            raise ValidationError(
                f"delegation link {i} expands environments "
                "(semantic forgery, S-03 stage 4)")
        if _epoch(link_issued_at[i], "issued_at") < \
                _epoch(link_issued_at[i - 1], "issued_at"):
            raise ValidationError(
                f"delegation link {i} issued before its parent "
                "(semantic forgery, S-03 stage 4)")
    links = []
    seen_uuids = set()
    for i, auth in enumerate(chain):
        subject = principals.get(auth.principal_id)
        if subject is None or not subject.public_key_ed25519:
            raise ValidationError(
                f"chain[{i}] principal has no registered key")
        if i == 0:
            issuer_id, issuer_key = auth.principal_id, \
                subject.public_key_ed25519
            if subject.human_identity_id and \
                    _HID.match(subject.human_identity_id) and \
                    subject.human_identity_id != root_hid:
                raise ValidationError(
                    "root_issuer_human_id differs from the root "
                    "principal's human identity (S-03 stage 4)")
        else:
            issuer_id = chain[i - 1].principal_id
            issuer = principals.get(issuer_id)
            if issuer is None or not issuer.public_key_ed25519:
                raise ValidationError(
                    f"chain[{i-1}] principal has no registered key")
            issuer_key = issuer.public_key_ed25519
        if _epoch(auth.expires_at, "expires_at") <= \
                _epoch(link_issued_at[i], "issued_at"):
            raise ValidationError(
                f"delegation link {i} expires at/before issuance "
                "(semantic forgery, S-03 stage 4)")
        classes = list(effect_classes[i])
        if not classes or not set(classes) <= set(_EFFECT_CLASSES):
            raise ValidationError(
                f"link {i} effect_classes must be non-empty v3 classes")
        envs = list(allowed_environments[i])
        if not envs or not all(isinstance(e, str) and e for e in envs):
            raise ValidationError(
                f"link {i} allowed_environments must be non-empty")
        link_uuid = _uuid(actor_uuids.get(f"link:{i}"), f"link:{i}")
        issuer_uuid = _uuid(actor_uuids.get(issuer_id), issuer_id)
        subject_uuid = _uuid(actor_uuids.get(auth.principal_id),
                             auth.principal_id)
        for u in (link_uuid,):
            if u in seen_uuids:
                raise ValidationError(
                    "duplicate link UUID in delegation token "
                    "(semantic forgery, S-03 stage 4)")
            seen_uuids.add(u)
        links.append({
            "link_index": i,
            "link_id": link_uuid,
            "issuer_actor_id": issuer_uuid,
            "issuer_pubkey_ed25519": _pubkey(issuer_key),
            "subject_actor_id": subject_uuid,
            "subject_pubkey_ed25519": _pubkey(
                subject.public_key_ed25519),
            "allowed_capabilities": sorted(auth.operations),
            "allowed_effect_classes": classes,
            "max_risk_tier": auth.risk_ceiling,
            "max_calls": auth.max_calls,
            "max_budget_units": auth.budget,
            "allowed_environments": envs,
            "caveats": [],
            "issued_at": _iso(link_issued_at[i], "issued_at"),
            "expires_at": _iso(auth.expires_at, "expires_at"),
            "signature_ed25519": None,
        })
    token = _uuid(token_uuid, "token_uuid")
    revocation_root = _uuid(revocation_root_uuid,
                            "revocation_root_uuid")
    if token == revocation_root or token in seen_uuids or \
            revocation_root in seen_uuids:
        raise ValidationError(
            "token/revocation/link UUIDs must be distinct "
            "(semantic forgery, S-03 stage 4)")
    return {
        "schema_version": SCHEMA_VERSION,
        "token_id": token,
        "canonicalization": "RFC8785-JCS",
        "revocation_root_id": revocation_root,
        "revocation_epoch": revocation_epoch,
        "root_issuer_human_id": root_hid,
        "delegation_chain": links,
    }


def export_delegation_token(chain: list[Authority], *,
                            principals: dict[str, Principal],
                            actor_uuids: dict[str, str],
                            link_signatures_hex: list[str],
                            link_issued_at: list[float],
                            effect_classes: list[list[str]],
                            allowed_environments: list[list[str]],
                            token_uuid: str, revocation_root_uuid: str,
                            revocation_epoch: int,
                            root_issuer_human_id: str,
                            kernel=None) -> dict:
    """M1 delegation-token contract.  ``link_signatures_hex[i]`` is
    signed by link i's issuer over
    ``contract_signing_message("delegation-token:link", link_body)``
    and verified here; attenuation is refused exporter-side."""
    if len(link_signatures_hex or []) != len(chain or []):
        raise ValidationError(
            "one explicit signature per contract link required")
    body = delegation_token_contract_body(
        chain, principals=principals, actor_uuids=actor_uuids,
        link_issued_at=link_issued_at, effect_classes=effect_classes,
        allowed_environments=allowed_environments,
        token_uuid=token_uuid,
        revocation_root_uuid=revocation_root_uuid,
        revocation_epoch=revocation_epoch,
        root_issuer_human_id=root_issuer_human_id, kernel=kernel)
    for i, link in enumerate(body["delegation_chain"]):
        issuer_id = chain[i].principal_id if i == 0 \
            else chain[i - 1].principal_id
        _verify_signature(
            "delegation-token:link", link,
            principals[issuer_id].public_key_ed25519,
            link_signatures_hex[i], f"delegation link {i} issuer")
        link["signature_ed25519"] = _signature(
            link_signatures_hex[i], f"link signature {i}")
    return body


# --- unknown-outcome-receipt --------------------------------------------

_OUTCOME_MAP = {"executed": "CONFIRMED_EXECUTED",
                "not_executed": "CONFIRMED_NOT_EXECUTED"}


def unknown_outcome_receipt_contract_body(
        unknown, *, reconciliation_uuid: str, operation_uuid: str,
        capability_id: str, resolved_at: float, resolved_outcome: str,
        human_identity_id: str, public_key_ed25519_hex: str,
        justification: str, hash_chain_entry_sha256: str,
        kernel=None) -> dict:
    if not unknown.reconciled:
        raise ValidationError(
            "unreconciled unknown_outcome has no receipt contract")
    if unknown.retry_count != 0:
        raise ValidationError(
            "retry_count != 0 cannot be exported as auto_retries 0")
    if resolved_outcome not in ("CONFIRMED_EXECUTED",
                                "CONFIRMED_NOT_EXECUTED",
                                "COMPENSATED"):
        raise ValidationError("bad resolved_outcome")
    if unknown.resolution in _OUTCOME_MAP and \
            _OUTCOME_MAP[unknown.resolution] != resolved_outcome:
        raise ValidationError(
            "resolved_outcome contradicts the recorded resolution "
            f"{unknown.resolution!r} (semantic forgery, "
            "S-03 stage 4)")
    if _epoch(resolved_at, "resolved_at") < \
            _epoch(unknown.created_at, "created_at"):
        raise ValidationError(
            "receipt resolved before it entered unknown_outcome "
            "(semantic forgery, S-03 stage 4)")
    if not isinstance(capability_id, str) or \
            not re.match(r"^cap\.[a-z0-9_.-]+$", capability_id):
        raise ValidationError("capability_id must be a v3 cap.* id")
    if not isinstance(justification, str) or \
            len(justification.strip()) < 8:
        raise ValidationError("justification too short")
    if not isinstance(hash_chain_entry_sha256, str) or \
            not _SHA256.match(hash_chain_entry_sha256):
        raise ValidationError("hash_chain_entry_sha256 must be 64 hex")
    if kernel is not None:
        registered = kernel.reconciler.get_unknown(unknown.effect_id)
        if registered is None or not registered.reconciled or \
                registered.resolution != unknown.resolution or \
                registered.created_at != unknown.created_at:
            raise ValidationError(
                "unknown outcome is not the kernel reconciler's "
                "reconciled record; registered export refused "
                "(S-03 stage 4)")
        signer = None
        for p in kernel.principals.values():
            if p.public_key_ed25519 == \
                    (public_key_ed25519_hex or "").lower():
                signer = p
                break
        if signer is None or signer.kind != "human" or \
                signer.human_identity_id != human_identity_id or \
                kernel.attested_human_ids.get(signer.principal_id) != \
                human_identity_id:
            raise ValidationError(
                "receipt signer is not a kernel-registered "
                "attested human with that identity/key "
                "(S-03 stage 4)")
        if unknown.principal_id and \
                signer.principal_id == unknown.principal_id:
            raise ValidationError(
                "receipt signer is the requester; SoD refused "
                "(S-03 stage 4)")
    return {
        "schema_version": SCHEMA_VERSION,
        "reconciliation_id": _uuid(reconciliation_uuid,
                                   "reconciliation_uuid"),
        "operation_id": _uuid(operation_uuid, "operation_uuid"),
        "capability_id": capability_id,
        "entered_unknown_at": _iso(unknown.created_at,
                                   "entered_unknown_at"),
        "resolved_at": _iso(resolved_at, "resolved_at"),
        "reconciliation_method": "human_signed_reconciliation",
        "resolved_outcome": resolved_outcome,
        "auto_retries_attempted": 0,
        "evidence": {
            "evidence_kind": "human_signed_reconciliation",
            "human_identity_id": _hid(human_identity_id,
                                      "human_identity_id"),
            "public_key_ed25519": _pubkey(public_key_ed25519_hex),
            "signature_ed25519": None,
            "justification": justification},
        "hash_chain_entry_sha256": "sha256:" + hash_chain_entry_sha256,
    }


def export_unknown_outcome_receipt(unknown, *, reconciliation_uuid: str,
                                   operation_uuid: str,
                                   capability_id: str,
                                   resolved_at: float,
                                   resolved_outcome: str,
                                   human_identity_id: str,
                                   public_key_ed25519_hex: str,
                                   signature_hex: str,
                                   justification: str,
                                   hash_chain_entry_sha256: str,
                                   kernel=None) -> dict:
    """M1 unknown-outcome-receipt; human signature verified over
    the contract body."""
    body = unknown_outcome_receipt_contract_body(
        unknown, reconciliation_uuid=reconciliation_uuid,
        operation_uuid=operation_uuid, capability_id=capability_id,
        resolved_at=resolved_at, resolved_outcome=resolved_outcome,
        human_identity_id=human_identity_id,
        public_key_ed25519_hex=public_key_ed25519_hex,
        justification=justification,
        hash_chain_entry_sha256=hash_chain_entry_sha256, kernel=kernel)
    _verify_signature("unknown-outcome-receipt", body,
                      public_key_ed25519_hex, signature_hex,
                      "reconciliation signer")
    body["evidence"]["signature_ed25519"] = _signature(signature_hex)
    return body
