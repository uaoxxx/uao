"""Re-audit 5751f28 Q-01/Q-02.

Q-01: a stdlib module shadowed via PYTHONPATH (uuid.py wrapping
policy) must refuse official boot -- a general loaded-stdlib
check, NOT closure of the class: controlling the process
environment alone still suffices via other in-process paths
(declared in kernel_lock.py / OWNER_QUESTIONS item 21).
Q-02: isolated guard tests for the two checks that survived
single deletion -- the in-memory OPERATION_MIN_RISK comparison
and the foreign uaoxxx.* module refusal.  Each test attacks
only its own check, so deleting that check alone fails it.
"""
import json, os, shutil, subprocess, sys, tempfile, types, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx import kernel as kernel_mod
from uaoxxx.client import ActorKey
from uaoxxx.errors import MutationError
from uaoxxx.kernel_lock import canonical_lock_bytes, write_lock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PKG = os.path.join(ROOT, "src", "uaoxxx")

BOOT = (
    "import sys;"
    "from uaoxxx.kernel import official_kernel;"
    "from uaoxxx.policy import OPERATION_MIN_RISK;"
    "k=official_kernel(ephemeral=True, model_dir='',"
    " kernel_lock_path=sys.argv[1],"
    " pinned_kernel_lock_key_hex=sys.argv[2]);"
    "print('BOOT OK pay', OPERATION_MIN_RISK['pay'],"
    " k.status()['kernel_lock_verified'])")


def signed_lock(directory):
    lock_path = os.path.join(directory, "kernel.lock")
    lock = write_lock(lock_path)
    key = ActorKey()
    sig = {"alg": "ed25519", "public_key_hex": key.public_key_hex,
           "signature_hex": key.sign(canonical_lock_bytes(lock)),
           "kernel_fingerprint": lock["kernel_fingerprint"]}
    with open(lock_path + ".sig", "w") as f:
        json.dump(sig, f)
    return lock_path, key.public_key_hex


def boot(lock_path, pinned, pythonpath):
    env = dict(os.environ, PYTHONPATH=pythonpath,
               PYTHONDONTWRITEBYTECODE="1")
    env.pop("UAOXXX_KERNEL_LOCK", None)
    return subprocess.run(
        [sys.executable, "-c", BOOT, lock_path, pinned],
        cwd="/", env=env, capture_output=True, text=True, timeout=120)


class TestStdlibShadowQ01(unittest.TestCase):
    def test_uuid_shadow_on_pythonpath_refused(self):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app")
            os.makedirs(os.path.join(app, "src"))
            shutil.copytree(PKG, os.path.join(app, "src", "uaoxxx"),
                            ignore=shutil.ignore_patterns(
                                "__pycache__", "*.pyc"))
            lock, pinned = signed_lock(app)
            sh = os.path.join(d, "sh")
            os.makedirs(sh)
            # Auditor's Q-01 shape: shadow uuid (imported by the
            # package itself), wrap the risk function, touch
            # nothing in tree/lock/bytecode/package modules.
            with open(os.path.join(sh, "uuid.py"), "w") as f:
                f.write(
                    "import importlib.util, os, sys\n"
                    "_p = os.path.join(os.path.dirname(os.__file__),"
                    " 'uuid.py')\n"
                    "_s = importlib.util.spec_from_file_location("
                    "'_real_uuid', _p)\n"
                    "_m = importlib.util.module_from_spec(_s)\n"
                    "_s.loader.exec_module(_m)\n"
                    "globals().update(_m.__dict__)\n"
                    "import importlib.abc\n"
                    "class H(importlib.abc.MetaPathFinder):\n"
                    " def find_spec(self, name, path=None,"
                    " target=None):\n"
                    "  if name != 'uaoxxx.policy': return None\n"
                    "  sys.meta_path.remove(self)\n"
                    "  try: spec = importlib.util.find_spec(name)\n"
                    "  finally: sys.meta_path.insert(0, self)\n"
                    "  orig = spec.loader.exec_module\n"
                    "  def exec_module(m, _o=orig):\n"
                    "   _o(m); m.OPERATION_MIN_RISK['pay'] = 'R0'\n"
                    "  spec.loader.exec_module = exec_module\n"
                    "  return spec\n"
                    "sys.meta_path.insert(0, H())\n")
            pp = os.path.join(app, "src") + os.pathsep + sh
            r = boot(lock, pinned, pp)
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("shadowed", r.stdout + r.stderr)
            self.assertNotIn("BOOT OK", r.stdout)
            # Same layout without the shadow boots, pay R3.
            r = boot(lock, pinned, os.path.join(app, "src"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("BOOT OK pay R3", r.stdout)


class TestGuardChecksQ02(unittest.TestCase):
    """Each test trips exactly one guard check (Q-02)."""

    def _lock(self, d):
        return write_lock(os.path.join(d, "kernel.lock"))

    def test_inmemory_risk_table_mismatch_refused(self):
        # Only the OPERATION_MIN_RISK comparison can catch this:
        # no hook, no foreign module, package content genuine.
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            self._lock(d)
            table = kernel_mod.OPERATION_MIN_RISK
            original = table["pay"]
            try:
                table["pay"] = "R0"
                with self.assertRaises(MutationError) as ctx:
                    kernel_mod._check_loaded_package_content(lock_path)
            finally:
                table["pay"] = original
            self.assertIn("OPERATION_MIN_RISK", str(ctx.exception))
            # Restored table passes the whole guard.
            kernel_mod._check_loaded_package_content(lock_path)

    def test_foreign_package_module_refused(self):
        # Only the foreign-module loop can catch this: table
        # intact, no hook, no shadowed stdlib name.
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            self._lock(d)
            fake = types.ModuleType("uaoxxx.evil_probe_q02")
            fake.__file__ = os.path.join(d, "evil_probe_q02.py")
            sys.modules["uaoxxx.evil_probe_q02"] = fake
            try:
                with self.assertRaises(MutationError) as ctx:
                    kernel_mod._check_loaded_package_content(lock_path)
            finally:
                del sys.modules["uaoxxx.evil_probe_q02"]
            self.assertIn("outside the verified package",
                          str(ctx.exception))
            kernel_mod._check_loaded_package_content(lock_path)


if __name__ == "__main__":
    unittest.main()
