"""Reaudit round 5 (R5-1/R5-2) adversarial tests.

R5-1: the suite must not write anchor keys / high-water marks into
the real HOME; the module fixture (tests/_isolation.py) redirects
XDG_CONFIG_HOME/XDG_STATE_HOME into a per-module tmp dir, so the
suite passes twice in one HOME (CI: release-check, then coverage).
R5-2 literal r12: the high-water mark is keyed by deployment_id +
real state-path fingerprint, so a fresh deployment reusing an
explicit id at a DIFFERENT state path boots, while deletion /
rollback at the SAME path still refuses with a message that
distinguishes intentional reinstall (owner deletes the mark file
explicitly) from rollback.
"""
import hashlib
import os
import tempfile
import unittest
import uuid
from unittest import mock

from uaoxxx.categories import Principal
from uaoxxx.client import ActorKey
from uaoxxx.errors import AuditError
from uaoxxx.kernel import Kernel, official_kernel


def config_env(d):
    return mock.patch.dict(
        os.environ, {"XDG_CONFIG_HOME": os.path.join(d, "config")})


def genesis(k):
    ak = ActorKey()
    k.register_principal(
        Principal("root", "service", None, ak.public_key_hex),
        genesis=True)
    return ak


class TestR51Isolation(unittest.TestCase):
    def test_anchor_key_and_hwm_live_under_isolated_config(self):
        # No local config override: the module fixture must have
        # redirected XDG_CONFIG_HOME into a tmp dir (R5-1), so a
        # durable kernel's anchor key + mark land there, never in
        # the real ~/.config/uaoxxx.
        xdg = os.environ.get("XDG_CONFIG_HOME", "")
        self.assertTrue(xdg.startswith(tempfile.gettempdir()), xdg)
        self.assertNotIn("UAOXXX_ANCHOR_KEY_FILE", os.environ)
        with tempfile.TemporaryDirectory() as d:
            k = official_kernel(
                state_path=os.path.join(d, "s.db"),
                skip_kernel_lock=True,
                deployment_id=f"iso-{uuid.uuid4().hex[:8]}")
            try:
                genesis(k)
                st = k.status()
                self.assertTrue(
                    st["anchor_key_file"].startswith(xdg),
                    st["anchor_key_file"])
                self.assertTrue(
                    st["anchor_hwm_path"].startswith(xdg),
                    st["anchor_hwm_path"])
                self.assertTrue(os.path.isfile(st["anchor_hwm_path"]))
            finally:
                k.close()


class TestR52HwmKeyedByStatePath(unittest.TestCase):
    def test_r12_same_explicit_id_two_state_paths_both_boot(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            dep = f"prod-{uuid.uuid4().hex[:8]}"
            marks = []
            for name in ("s1", "s2"):
                state = os.path.join(d, name, "s.db")
                os.makedirs(os.path.dirname(state))
                k = official_kernel(state_path=state,
                                    skip_kernel_lock=True,
                                    deployment_id=dep)
                try:
                    genesis(k)
                    marks.append(k.status()["anchor_hwm_path"])
                finally:
                    k.close()
            # Same explicit id, different paths: distinct marks,
            # neither refused as a rollback (r12).
            self.assertNotEqual(marks[0], marks[1])
            for mark in marks:
                self.assertTrue(os.path.isfile(mark))

    def test_reinstall_same_path_refused_until_owner_deletes_mark(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            dep = f"prod-{uuid.uuid4().hex[:8]}"
            state = os.path.join(d, "state", "s.db")
            os.makedirs(os.path.dirname(state))
            k = official_kernel(state_path=state, deployment_id=dep,
                            skip_kernel_lock=True)
            genesis(k)
            mark = k.status()["anchor_hwm_path"]
            k.close()
            # State deleted, mark remains: refusal must name the
            # intentional-reinstall procedure, not claim rollback.
            os.unlink(state)
            os.unlink(state + ".anchor.json")
            with self.assertRaises(AuditError) as ctx:
                official_kernel(state_path=state, deployment_id=dep,
                            skip_kernel_lock=True)
            msg = str(ctx.exception)
            self.assertIn("intentional reinstall", msg)
            self.assertIn(mark, msg)
            # Documented owner procedure: explicitly delete the
            # mark file (recorded owner decision), then reinstall
            # at the same path boots as a fresh deployment.
            os.unlink(mark)
            k = official_kernel(state_path=state, deployment_id=dep,
                            skip_kernel_lock=True)
            try:
                genesis(k)
                self.assertEqual(k.deployment_id, dep)
            finally:
                k.close()

    def test_legacy_deployment_only_mark_adopted_then_superseded(self):
        with tempfile.TemporaryDirectory() as d, config_env(d):
            dep = f"prod-{uuid.uuid4().hex[:8]}"
            state = os.path.join(d, "state", "s.db")
            os.makedirs(os.path.dirname(state))
            k = official_kernel(state_path=state, deployment_id=dep,
                            skip_kernel_lock=True)
            genesis(k)
            mark = k.status()["anchor_hwm_path"]
            k.close()
            # Simulate a pre-R5-2 deployment: only the legacy
            # deployment_id-keyed mark exists.
            legacy = os.path.join(
                os.path.dirname(mark),
                "anchor-hwm-%s.json" % hashlib.sha256(
                    dep.encode()).hexdigest()[:24])
            self.assertNotEqual(legacy, mark)
            os.replace(mark, legacy)
            k = official_kernel(state_path=state, deployment_id=dep,
                            skip_kernel_lock=True)
            try:
                self.assertIn("pre-R5-2",
                              k.status()["anchor_warning"])
                # Boot save supersedes: path-keyed mark written,
                # legacy removed, counter stays monotonic.
                self.assertTrue(os.path.isfile(mark))
                self.assertFalse(os.path.exists(legacy))
            finally:
                k.close()
            Kernel(state_path=state).close()  # intact reboot


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()

