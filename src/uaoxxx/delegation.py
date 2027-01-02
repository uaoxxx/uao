"""DelegationAuthority: mathematical attenuation.

A child authority is valid iff every bound is <= the parent's bound:
operations subset, resources subset, expiry <=, budget <=, depth < parent
depth (strictly decreases), max_calls <=, risk ceiling <=. This is a
constraint on the object itself, not RBAC. Expansion in any dimension is
rejected, which tests prove dimension by dimension.

K-08: resources attenuate as plain subsets — an empty parent resource
set grants nothing, so only an empty child is valid under it, and that
child covers no named resource.

K-10: ``verify_chain`` is rooted.  Internal attenuation alone proves
nothing about a forged root, so verification requires the caller to
state the expected root authority (``expected_root``: an Authority, an
authority_id, or an authority fingerprint) or an ``anchor`` snapshot
``{"root_fingerprint": ..., "length": ..., "head_fingerprint": ...}``
as produced by :meth:`DelegationAuthority.anchor_for`.  Without one it
returns False — a deliberate compatibility break: the old unrooted
``verify_chain(chain) -> True`` for a self-minted chain was the bug.
Use :meth:`DelegationAuthority.attenuation_ok` if you only want the
internal, unrooted check, and label it as such.
"""
from __future__ import annotations
import uuid
from .categories import (Authority, Principal, RISK_LEVELS,
                         canonical_json, canonical_json_legacy)
from .crypto import verify_ed25519
from .errors import DelegationError, ValidationError

def delegation_signing_message(parent: Authority, child: Authority,
                               deployment_id: str | None = None,
                               legacy: bool = False) -> bytes:
    """Bytes the parent authority owner signs to create one link (N-01).

    Covers the whole child link: delegate (child principal), operations,
    resources, risk ceiling, budget, expiry, depth and max_calls, plus
    both authority ids and the parent fingerprint.  A link minted by
    anyone else -- in particular by the beneficiary themselves -- has
    no valid signature and is refused by the gateway.

    L-13 (audit ed.6 sec.11): the link carries an explicit unique
    nonce -- the child authority id, minted per link
    (DelegationAuthority.delegate uses uuid4) -- inside the signed
    bytes, so a signature for one link/nonce verifies for no
    other.  The grant itself is standing by design (bounded by
    budget/max_calls/expiry/revocation, usage counted per
    authority id); a single-use nonce would contradict
    max_calls>1.  That residual is declared, not hidden, in
    uao-doc:project/docs/AUDIT_REMEDIATION.md sec.11."""
    canon = canonical_json_legacy if legacy else canonical_json
    parent_fp = (parent.authority_fingerprint_legacy() if legacy
                 else parent.authority_fingerprint())
    return canon({
        "deployment_id": deployment_id,
        "delegation_link": {
            "nonce": child.authority_id,
            "parent_authority_id": parent.authority_id,
            "parent_principal_id": parent.principal_id,
            "parent_fingerprint": parent_fp,
            "child_authority_id": child.authority_id,
            "delegate_principal_id": child.principal_id,
            "operations": sorted(child.operations),
            "resources": sorted(child.resources),
            "risk_ceiling": child.risk_ceiling,
            "budget": child.budget,
            "expires_at": child.expires_at,
            "max_depth": child.max_depth,
            "max_calls": child.max_calls,
        }})

def attenuation_violations(parent: Authority, child: Authority) -> list[str]:
    v: list[str] = []
    if not child.operations.issubset(parent.operations):
        v.append("operations expand parent")
    if not child.resources.issubset(parent.resources):
        v.append("resources expand parent")
    if child.expires_at > parent.expires_at:
        v.append("expiry expands parent")
    if child.budget > parent.budget:
        v.append("budget expands parent")
    if child.max_depth >= parent.max_depth:
        v.append("depth does not strictly decrease")
    if child.max_calls > parent.max_calls:
        v.append("max_calls expands parent")
    if RISK_LEVELS[child.risk_ceiling] > RISK_LEVELS[parent.risk_ceiling]:
        v.append("risk ceiling expands parent")
    return v

class DelegationAuthority:
    def delegate(self, parent: Authority, child_principal_id: str, *,
                 operations=None, resources=None, expires_at=None, budget=None,
                 max_calls=None, risk_ceiling=None) -> Authority:
        if parent.max_depth <= 0:
            raise DelegationError("delegation depth exhausted (fail closed)")
        try:
            child = Authority(
                authority_id=uuid.uuid4().hex,
                principal_id=child_principal_id,
                operations=frozenset(operations) if operations is not None else parent.operations,
                resources=frozenset(resources) if resources is not None else parent.resources,
                expires_at=parent.expires_at if expires_at is None else expires_at,
                budget=parent.budget if budget is None else budget,
                max_depth=parent.max_depth - 1,
                max_calls=parent.max_calls if max_calls is None else max_calls,
                risk_ceiling=parent.risk_ceiling if risk_ceiling is None else risk_ceiling,
            )
        except ValidationError as e:
            # NaN/Inf bounds etc. are delegation refusals, fail closed.
            raise DelegationError(str(e)) from e
        violations = attenuation_violations(parent, child)
        if violations:
            raise DelegationError("; ".join(violations))
        return child

    @staticmethod
    def attenuation_ok(chain: list[Authority]) -> bool:
        """Internal attenuation only — NOT rooted, proves no provenance."""
        if not chain:
            return False
        return all(not attenuation_violations(chain[i-1], chain[i])
                   for i in range(1, len(chain)))

    @staticmethod
    def anchor_for(chain: list[Authority]) -> dict:
        """Snapshot to store outside the chain and verify against later."""
        if not chain:
            raise DelegationError("cannot anchor an empty chain")
        return {"root_fingerprint": chain[0].authority_fingerprint(),
                "root_authority_id": chain[0].authority_id,
                "length": len(chain),
                "head_fingerprint": chain[-1].authority_fingerprint()}

    def verify_chain(self, chain: list[Authority],
                     expected_root: Authority | str | None = None,
                     anchor: dict | None = None) -> bool:
        """Rooted verification: attenuation + expected root/anchor match.

        Returns False when neither ``expected_root`` nor ``anchor`` is
        given: an unrooted chain is never claimed verified (K-10).
        """
        if not chain or (expected_root is None and anchor is None):
            return False
        if not self.attenuation_ok(chain):
            return False
        root = chain[0]
        if expected_root is not None:
            if isinstance(expected_root, Authority):
                if root != expected_root:
                    return False
            elif isinstance(expected_root, str):
                if expected_root not in (root.authority_id,
                                         root.authority_fingerprint()):
                    return False
            else:
                return False
        if anchor is not None:
            if not isinstance(anchor, dict):
                return False
            if anchor.get("root_fingerprint") != root.authority_fingerprint():
                return False
            if "length" in anchor and anchor["length"] != len(chain):
                return False
            if "head_fingerprint" in anchor and \
                    anchor["head_fingerprint"] != chain[-1].authority_fingerprint():
                return False
        return True

    def verify_signed_chain(self, chain: list[Authority],
                            signatures: list[str] | None,
                            principals: dict[str, Principal],
                            expected_root: Authority | None = None,
                            deployment_id: str | None = None) -> tuple[bool, str]:
        """Rooted attenuation + every link signed by its parent owner.

        ``signatures[i]`` must be an Ed25519 signature by the registered
        key of ``chain[i].principal_id`` over
        ``delegation_signing_message(chain[i], chain[i+1])``.  A parent
        without a registered key cannot delegate (fail closed)."""
        if not chain:
            return False, "empty delegation chain"
        if expected_root is not None and chain[0] != expected_root:
            return False, "delegation chain root is not a registered authority"
        if not self.attenuation_ok(chain):
            return False, "delegation chain expands authority"
        if len(chain) == 1:
            return True, "ok"
        if not signatures or len(signatures) != len(chain) - 1:
            return False, ("delegation links must each carry the parent "
                           "owner's signature (N-01)")
        for i in range(len(chain) - 1):
            parent, child = chain[i], chain[i + 1]
            signer = principals.get(parent.principal_id)
            if signer is None or not signer.public_key_ed25519:
                return False, ("delegation parent has no registered key; "
                               "cannot verify link signature (fail closed)")
            # Ed.7 review: a pre-ed.7 link signature verifies over
            # the typed legacy rebuild; new links sign JCS only.
            if not verify_ed25519(
                    signer.public_key_ed25519,
                    delegation_signing_message(
                        parent, child, deployment_id=deployment_id),
                    signatures[i]) and not verify_ed25519(
                    signer.public_key_ed25519,
                    delegation_signing_message(
                        parent, child, deployment_id=deployment_id,
                        legacy=True),
                    signatures[i]):
                return False, ("delegation link signature invalid: parent "
                               "owner did not sign this delegation (N-01)")
        return True, "ok"
