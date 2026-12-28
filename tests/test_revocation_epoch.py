"""N-09 (partial): kernel-owned revocation epoch.

Before this, revocation_epoch in the delegation-token contract was
a caller-passed integer checked only >= 1 (contracts.py), compared
against no kernel state.  Now the kernel owns the counter: it
starts at 1, increments exactly once per NEW tombstone event
(idempotent re-revocation adds 0), persists in the snapshot with a
computed revoked-set digest, is recorded in the audit event, and a
tampered snapshot epoch/digest refuses boot.  Exporting a
delegation token against a kernel refuses a stale epoch.

Declared residual: the epoch statement is not yet signed by a
kernel operational key (none exists; INV-06 TPM/HSM is No-Go), so
this is not yet v3's Signed Revocation Epoch / Merkle CRL.
"""
import os
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.categories import Authority, Principal
from uaoxxx.client import ActorKey, enroll_principal, grant_authority
from uaoxxx.contracts import delegation_token_contract_body
from uaoxxx.errors import AuditError, ValidationError
from uaoxxx.kernel import Kernel, revocation_signing_message


def make_kernel():
    k = Kernel()
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    alice_key = ActorKey()
    enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    auth = grant_authority(k, admin_key, "alice", ["echo"],
                           resources=["r1"], budget=100.0,
                           max_calls=10, risk_ceiling="R1")
    return k, admin_key, auth


def revoke_sig(k, admin_key, kind, target):
    return admin_key.sign(revocation_signing_message(
        kind, target, deployment_id=k.deployment_id))


class TestRevocationEpoch(unittest.TestCase):
    def test_epoch_increments_once_per_new_tombstone(self):
        k, admin_key, auth = make_kernel()
        self.assertEqual(k.revocation_epoch, 1)
        self.assertEqual(k.status()["revocation_epoch"], 1)
        out = k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        self.assertEqual(out["revocation_epoch"], 2)
        self.assertEqual(k.revocation_epoch, 2)
        # Idempotent re-revocation: +0.
        out = k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        self.assertEqual(out["revocation_epoch"], 2)
        # A different tombstone: +1.
        out = k.revoke_principal(
            "alice",
            admin_signature_hex=revoke_sig(
                k, admin_key, "principal", "alice"))
        self.assertEqual(out["revocation_epoch"], 3)
        # Audit events carry the epoch they minted.
        epochs = [e.detail.get("revocation_epoch")
                  for e in k.audit.entries
                  if e.event.endswith("_revoked")]
        self.assertEqual(epochs, [2, 2, 3])

    def test_snapshot_epoch_and_digest_roundtrip_and_tamper(self):
        k, admin_key, auth = make_kernel()
        k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        snap = k._snapshot()
        self.assertEqual(snap["revocation_epoch"], 2)
        self.assertEqual(
            snap["revocation_epoch_digest"],
            k.revocation_epoch_digest())
        # Tampered epoch refuses restore.
        bad = dict(snap)
        bad["revocation_epoch"] = 99
        k2, _ak, _auth = make_kernel()
        with self.assertRaises(AuditError):
            k2._restore_snapshot(bad, k.audit)
        # Tampered digest refuses restore.
        bad2 = dict(snap)
        bad2["revocation_epoch_digest"] = "0" * 64
        k3, _ak, _auth = make_kernel()
        with self.assertRaises(AuditError):
            k3._restore_snapshot(bad2, k.audit)

    def test_export_refuses_stale_epoch_against_kernel(self):
        k, admin_key, auth = make_kernel()
        k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        # Re-grant a fresh authority to export.
        auth2 = grant_authority(k, admin_key, "alice", ["echo"],
                                resources=["r1"], budget=100.0,
                                max_calls=10, risk_ceiling="R1")
        principals = dict(k.principals)
        actor_uuids = {pid: str(uuid.uuid4()) for pid in principals}
        actor_uuids["link:0"] = str(uuid.uuid4())
        kwargs = dict(
            principals=principals, actor_uuids=actor_uuids,
            link_issued_at=[time.time()],
            effect_classes=[["read_only"]],
            allowed_environments=[["env-dev"]],
            token_uuid=str(uuid.uuid4()),
            revocation_root_uuid=str(uuid.uuid4()),
            root_issuer_human_id="hid:human-alice", kernel=k)
        body = delegation_token_contract_body(
            [auth2], revocation_epoch=k.revocation_epoch, **kwargs)
        self.assertEqual(body["revocation_epoch"], 2)
        with self.assertRaises(ValidationError):
            delegation_token_contract_body(
                [auth2], revocation_epoch=1, **kwargs)


if __name__ == "__main__":
    unittest.main()
