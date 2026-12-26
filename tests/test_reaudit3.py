"""Reaudit round 3 (R3-1..R3-4) adversarial tests.

Literal r7 attacks: forge the anchor after erasing the audit tail
(e), zero authority_usage (f), delete consumed fingerprints and
replay an executed request (g).  Plus R3-4: deleting the old
writer.lock sidecar must not admit a second writer (flock is on
the DB file itself), and a refused persist rolls memory back.
"""
import json
import os
import sqlite3
import stat
import tempfile
import unittest
import uuid
from unittest import mock

from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           sign_request)
from uaoxxx.errors import AuditError, StateLockedError
from uaoxxx.kernel import Kernel


def build_executed(d, max_calls=3):
    """Durable deployment, alice executed max_calls echoes."""
    state = os.path.join(d, "s.db")
    k = Kernel(state_path=state)
    ak = ActorKey()
    k.register_principal(
        Principal("root", "service", None, ak.public_key_hex),
        genesis=True)
    lk = ActorKey()
    alice = enroll_principal(
        k, ak, Principal("alice", "agent", "h-alice",
                         lk.public_key_hex))
    auth = grant_authority(k, ak, "alice", ["echo"],
                           max_calls=max_calls, risk_ceiling="R1")
    requests = []
    for _ in range(max_calls):
        e = Effect(uuid.uuid4().hex, "echo", "alice", None,
                   {"msg": "hi"}, 0.0, "R1")
        sig = sign_request(lk, e, "mock",
                           deployment_id=k.deployment_id)
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sig)
        assert r.status == "executed", r.reason
        requests.append((e, sig))
    # Cap is exhausted.
    e = Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0.0, "R1")
    r = k.gateway.submit(
        alice, auth, e, "mock",
        signature_hex=sign_request(lk, e, "mock",
                                   deployment_id=k.deployment_id))
    assert r.status == "denied", r
    k.close()
    return state, ak, lk, alice, auth, requests


def sql(state, *statements):
    conn = sqlite3.connect(state)
    try:
        for stmt, params in statements:
            conn.execute(stmt, params)
        conn.commit()
    finally:
        conn.close()


class TestR31KeyedAnchor(unittest.TestCase):
    def test_r7e_forged_anchor_after_tail_erasure_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_executed(d)
            # Erase last 4 audit entries, rewrite meta + anchor.
            conn = sqlite3.connect(state)
            rows = conn.execute(
                "SELECT idx, entry FROM audit_entries "
                "ORDER BY idx").fetchall()
            keep = rows[:-4]
            head = json.loads(keep[-1][1])["entry_hash"]
            conn.execute("DELETE FROM audit_entries WHERE idx >= ?",
                         (keep[-1][0] + 1,))
            conn.execute(
                "UPDATE audit_meta SET value = ? WHERE key='chain'",
                (json.dumps({"length": len(keep),
                             "head_hash": head}),))
            conn.commit()
            conn.close()
            anchor_path = state + ".anchor.json"
            with open(anchor_path) as f:
                anchor = json.load(f)
            self.assertIn("hmac_sha256", anchor)  # signed at rest
            anchor["length"] = len(keep)
            anchor["head_hash"] = head
            with open(anchor_path, "w") as f:
                json.dump(anchor, f)
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_unsigned_anchor_refused_and_migration_is_explicit(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_executed(d)
            anchor_path = state + ".anchor.json"
            with open(anchor_path) as f:
                anchor = json.load(f)
            del anchor["hmac_sha256"]
            anchor.pop("anchor_auth", None)
            with open(anchor_path, "w") as f:
                json.dump(anchor, f)
            with self.assertRaises(AuditError):
                Kernel(state_path=state)
            # Explicit owner migration re-anchors signed, announced.
            with mock.patch.dict(
                    os.environ,
                    {"UAOXXX_ANCHOR_MIGRATE_UNSIGNED": "1"}):
                k = Kernel(state_path=state)
                try:
                    self.assertIn("MIGRATE_UNSIGNED",
                                  k.status()["anchor_warning"])
                    self.assertTrue(k.status()["anchor_ok"])
                finally:
                    k.close()
            with open(anchor_path) as f:
                self.assertIn("hmac_sha256", json.load(f))
            Kernel(state_path=state).close()  # signed now, no env

    def test_anchor_key_outside_state_dir_600_and_missing_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_executed(d)
            k = Kernel(state_path=state)
            try:
                st = k.status()
                self.assertEqual(st["anchor_auth"], "hmac-sha256")
                key_file = st["anchor_key_file"]
                self.assertTrue(key_file)
                self.assertNotEqual(
                    os.path.dirname(os.path.abspath(key_file)),
                    os.path.dirname(os.path.abspath(state)))
                self.assertEqual(
                    stat.S_IMODE(os.stat(key_file).st_mode), 0o600)
            finally:
                k.close()
            # Key inside the state directory is refused outright.
            with self.assertRaises(AuditError):
                Kernel(state_path=state,
                       anchor_key_file=os.path.join(d, "anchor.key"))
            # Missing key on an existing deployment refuses boot
            # (no silent regeneration + re-anchor).
            with tempfile.TemporaryDirectory() as d2:
                with self.assertRaises(AuditError):
                    Kernel(state_path=state,
                           anchor_key_file=os.path.join(
                               d2, "missing.key"))


class TestR32R33ConsumptionBoundToChain(unittest.TestCase):
    def test_r7f_zeroed_usage_refused_at_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_executed(d)
            sql(state, ("UPDATE authority_usage SET calls=0, "
                        "spent=0", ()))
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_r7g_deleted_fingerprints_replay_refused_at_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, _ak, lk, alice, auth, requests = \
                build_executed(d)
            sql(state,
                ("DELETE FROM consumed_fingerprints", ()),
                ("DELETE FROM consumed_idempotency", ()),
                ("UPDATE authority_usage SET calls=0, spent=0", ()))
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_deleted_grant_nonce_refused_at_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_executed(d)
            sql(state, ("DELETE FROM consumed_grant_nonces", ()))
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_intact_state_reboots_and_cap_still_exhausted(self):
        # Positive control: no tamper -> boot ok, cap still binding,
        # replay of an executed request still denied.
        with tempfile.TemporaryDirectory() as d:
            state, _ak, lk, alice, auth, requests = \
                build_executed(d)
            k = Kernel(state_path=state)
            try:
                e, sig = requests[0]
                r = k.gateway.submit(alice, auth, e, "mock",
                                     signature_hex=sig)
                self.assertEqual(r.status, "denied", r)
                e2 = Effect(uuid.uuid4().hex, "echo", "alice", None,
                            {}, 0.0, "R1")
                r2 = k.gateway.submit(
                    alice, auth, e2, "mock",
                    signature_hex=sign_request(
                        lk, e2, "mock",
                        deployment_id=k.deployment_id))
                self.assertEqual(r2.status, "denied", r2)
            finally:
                k.close()


class TestR34WriterLockAndRollback(unittest.TestCase):
    def test_deleting_writer_lock_sidecar_admits_no_second_writer(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.db")
            k = Kernel(state_path=state)
            try:
                sidecar = state + ".writer.lock"
                if os.path.exists(sidecar):
                    os.unlink(sidecar)
                with self.assertRaises(StateLockedError):
                    Kernel(state_path=state)
                # Symlink alias locks the same inode too.
                alias = os.path.join(d, "alias.db")
                os.symlink(state, alias)
                with self.assertRaises(StateLockedError):
                    Kernel(state_path=alias)
                # First writer unharmed.
                ak = ActorKey()
                k.register_principal(
                    Principal("root", "service", None,
                              ak.public_key_hex), genesis=True)
                self.assertEqual(k.status()["principals"], 1)
            finally:
                k.close()
            Kernel(state_path=state).close()  # released on close

    def test_refused_persist_rolls_back_memory(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.db")
            k = Kernel(state_path=state)
            try:
                ak = ActorKey()
                k.register_principal(
                    Principal("root", "service", None,
                              ak.public_key_hex), genesis=True)
                before_principals = k.status()["principals"]
                before_entries = len(k.audit.entries)
                lk = ActorKey()
                with mock.patch.object(
                        k.state_store, "save_security_state",
                        side_effect=AuditError(
                            "save would truncate the stored audit "
                            "chain (refused)")):
                    with self.assertRaises(AuditError):
                        enroll_principal(
                            k, ak,
                            Principal("agent2", "agent", "h-2",
                                      lk.public_key_hex))
                # Memory did NOT change despite the refused save.
                self.assertEqual(k.status()["principals"],
                                 before_principals)
                self.assertNotIn("agent2", k.principals)
                self.assertEqual(len(k.audit.entries), before_entries)
                # And the kernel still works afterwards.
                enroll_principal(
                    k, ak, Principal("agent2", "agent", "h-2",
                                     lk.public_key_hex))
                self.assertEqual(k.status()["principals"],
                                 before_principals + 1)
            finally:
                k.close()
            k2 = Kernel(state_path=state)
            try:
                self.assertIn("agent2", k2.principals)
            finally:
                k2.close()


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
