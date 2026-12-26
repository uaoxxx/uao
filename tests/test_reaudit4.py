"""Reaudit round 4 (R4-1/R4-2) adversarial tests.

R4-1 literal r10(a): copy DB + anchor after one execution, execute
two more up to the signed cap, restore the old copy -- boot must
refuse (keyed high-water mark outside the state directory), so the
later signed requests can never re-execute past max_calls.
R4-2 literal r10(b/b'): anchor key in a subdirectory of the state
dir, or reached through a symlink alias of it, refuses boot.
"""
import json
import os
import shutil
import tempfile
import unittest
import uuid
from unittest import mock

from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           sign_request)
from uaoxxx.errors import AuditError
from uaoxxx.kernel import Kernel


def config_env(d):
    return mock.patch.dict(
        os.environ, {"XDG_CONFIG_HOME": os.path.join(d, "config")})


def build(d, max_calls=3, deployment_id=None):
    """Fresh durable deployment; returns open kernel + actors."""
    state = os.path.join(d, "state", "s.db")
    os.makedirs(os.path.dirname(state), exist_ok=True)
    k = Kernel(state_path=state, deployment_id=deployment_id)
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
    return state, k, ak, lk, alice, auth


def execute(k, lk, alice, auth):
    e = Effect(uuid.uuid4().hex, "echo", "alice", None,
               {"msg": "hi"}, 0.0, "R1")
    sig = sign_request(lk, e, "mock", deployment_id=k.deployment_id)
    r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
    return e, sig, r


class TestR41RollbackRefused(unittest.TestCase):
    def test_r10a_restore_old_state_copy_refused_no_reexecution(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(d)
            _e1, _s1, r1 = execute(k, lk, alice, auth)
            self.assertEqual(r1.status, "executed", r1.reason)
            hwm_path = k.status()["anchor_hwm_path"]
            self.assertTrue(hwm_path and os.path.isfile(hwm_path))
            # Mark lives beside the anchor key, outside state dir.
            self.assertEqual(
                os.path.dirname(os.path.abspath(hwm_path)),
                os.path.dirname(os.path.abspath(
                    k.status()["anchor_key_file"])))
            self.assertNotEqual(
                os.path.dirname(os.path.abspath(hwm_path)),
                os.path.dirname(os.path.abspath(state)))
            counter_after_1 = k.status()["anchor_hwm_counter"]
            k.close()
            # Snapshot the whole state directory copy (DB + anchor),
            # exactly the r10(a) rollback material.
            backup = os.path.join(d, "backup")
            os.makedirs(backup)
            for name in os.listdir(os.path.dirname(state)):
                shutil.copy2(os.path.join(os.path.dirname(state),
                                          name),
                             os.path.join(backup, name))
            # Two more executions reach the signed cap; 4th denied.
            k = Kernel(state_path=state)
            later = []
            for _ in range(2):
                e, sig, r = execute(k, lk, alice, auth)
                self.assertEqual(r.status, "executed", r.reason)
                later.append((e, sig))
            _e, _s, r4 = execute(k, lk, alice, auth)
            self.assertEqual(r4.status, "denied", r4)
            self.assertGreater(k.status()["anchor_hwm_counter"],
                               counter_after_1)
            k.close()
            # Restore the old copy over the state directory.
            for name in os.listdir(backup):
                shutil.copy2(os.path.join(backup, name),
                             os.path.join(os.path.dirname(state),
                                          name))
            # Boot refuses: no re-execution of the later requests,
            # no executions past the signed max_calls=3.
            with self.assertRaises(AuditError) as ctx:
                Kernel(state_path=state)
            self.assertIn("high-water mark", str(ctx.exception))

    def test_missing_hwm_refused_and_migration_is_explicit(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(d)
            execute(k, lk, alice, auth)
            hwm_path = k.status()["anchor_hwm_path"]
            k.close()
            os.unlink(hwm_path)
            with self.assertRaises(AuditError):
                Kernel(state_path=state)
            # Explicit owner migration re-marks once, announced.
            with mock.patch.dict(os.environ,
                                 {"UAOXXX_HWM_MIGRATE": "1"}):
                k = Kernel(state_path=state)
                try:
                    self.assertIn("HWM_MIGRATE",
                                  k.status()["anchor_warning"])
                    self.assertTrue(os.path.isfile(hwm_path))
                finally:
                    k.close()
            Kernel(state_path=state).close()  # marked now, no env

    def test_forged_hwm_refused(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(d)
            execute(k, lk, alice, auth)
            hwm_path = k.status()["anchor_hwm_path"]
            k.close()
            with open(hwm_path) as f:
                snap = json.load(f)
            snap["length"] = 1  # rewind the mark without the key
            with open(hwm_path, "w") as f:
                json.dump(snap, f)
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_deleted_state_same_deployment_refused(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(
                d, deployment_id="dep-r4-deleted")
            execute(k, lk, alice, auth)
            k.close()
            os.unlink(state)
            os.unlink(state + ".anchor.json")
            # Same deployment identity, state gone: the mark is
            # ahead of the empty chain, so this is not a fresh
            # deployment (deleting state + mark + key together is
            # the documented owner/new-deployment boundary).
            with self.assertRaises(AuditError):
                Kernel(state_path=state,
                       deployment_id="dep-r4-deleted")

    def test_intact_reboot_advances_counter_monotonically(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(d)
            execute(k, lk, alice, auth)
            c1 = k.status()["anchor_hwm_counter"]
            len1 = k.status()["anchor_hwm_length"]
            k.close()
            k = Kernel(state_path=state)
            try:
                self.assertGreater(k.status()["anchor_hwm_counter"],
                                   c1)
                self.assertGreaterEqual(
                    k.status()["anchor_hwm_length"], len1)
                self.assertTrue(k.status()["anchor_ok"])
            finally:
                k.close()


class TestR42AnchorKeyLocation(unittest.TestCase):
    def test_key_in_state_subdirectory_refused(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state = os.path.join(d, "state", "s.db")
            os.makedirs(os.path.dirname(state))
            with self.assertRaises(AuditError):
                Kernel(state_path=state,
                       anchor_key_file=os.path.join(
                           d, "state", "keys", "anchor.key"))

    def test_key_through_symlink_alias_of_state_dir_refused(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state_dir = os.path.join(d, "state")
            os.makedirs(state_dir)
            alias = os.path.join(d, "state_alias")
            os.symlink(state_dir, alias)
            with self.assertRaises(AuditError):
                Kernel(state_path=os.path.join(state_dir, "s.db"),
                       anchor_key_file=os.path.join(
                           alias, "anchor.key"))

    def test_key_symlink_to_file_inside_state_dir_refused(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state_dir = os.path.join(d, "state")
            os.makedirs(state_dir)
            inside = os.path.join(state_dir, "real.key")
            with open(inside, "wb") as f:
                f.write(b"ab" * 32)
            os.chmod(inside, 0o600)
            link = os.path.join(d, "link.key")
            os.symlink(inside, link)
            with self.assertRaises(AuditError):
                Kernel(state_path=os.path.join(state_dir, "s.db"),
                       anchor_key_file=link)

    def test_key_in_sibling_config_dir_accepted(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            state, k, _ak, lk, alice, auth = build(d)
            try:
                _e, _s, r = execute(k, lk, alice, auth)
                self.assertEqual(r.status, "executed", r.reason)
            finally:
                k.close()


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
