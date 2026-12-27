"""Re-audit 9497901 R-01..R-03: content guard, not location.

R-01 Docker layout (src/ beside lock, package installed in
site-packages) must boot; a modified installed package refuses.
R-02 sitecustomize on PYTHONPATH mutating pay in memory refuses.
R-03 lock relocated without src/ beside it: genuine package
boots, shadowed/modified package refuses.
All boots are subprocesses with a temporary signing key.
"""
import json, os, shutil, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.client import ActorKey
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


def copy_pkg(dst):
    shutil.copytree(PKG, dst, ignore=shutil.ignore_patterns(
        "__pycache__", "*.pyc"))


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


class TestContentGuard(unittest.TestCase):
    def test_docker_layout_boots_modified_installed_refused(self):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app")
            os.makedirs(os.path.join(app, "src"))
            copy_pkg(os.path.join(app, "src", "uaoxxx"))
            site = os.path.join(d, "site-packages")
            os.makedirs(site)
            copy_pkg(os.path.join(site, "uaoxxx"))
            lock, pinned = signed_lock(app)
            r = boot(lock, pinned, site)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("BOOT OK pay R3 True", r.stdout)
            # Modified installed package: pay R3 -> R0 in source.
            pol = os.path.join(site, "uaoxxx", "policy.py")
            src = open(pol).read().replace('"pay": "R3"', '"pay": "R0"')
            self.assertIn('"pay": "R0"', src)
            open(pol, "w").write(src)
            r = boot(lock, pinned, site)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("does not match", r.stdout + r.stderr)

    def test_sitecustomize_pythonpath_refused(self):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app")
            os.makedirs(os.path.join(app, "src"))
            copy_pkg(os.path.join(app, "src", "uaoxxx"))
            lock, pinned = signed_lock(app)
            sc = os.path.join(d, "sc")
            os.makedirs(sc)
            with open(os.path.join(sc, "sitecustomize.py"), "w") as f:
                f.write(
                    "import importlib.abc, importlib.util, sys\n"
                    "class H(importlib.abc.MetaPathFinder):\n"
                    " def find_spec(self, name, path=None, target=None):\n"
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
            pp = os.path.join(app, "src") + os.pathsep + sc
            r = boot(lock, pinned, pp)
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("startup hook", r.stdout + r.stderr)
            self.assertNotIn("BOOT OK", r.stdout)
            # Without the hook the same layout boots, pay R3.
            r = boot(lock, pinned, os.path.join(app, "src"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("BOOT OK pay R3", r.stdout)

    def test_relocated_lock_genuine_boots_shadow_refused(self):
        with tempfile.TemporaryDirectory() as d:
            lk = os.path.join(d, "lk")  # no src/ beside the lock
            os.makedirs(lk)
            lock, pinned = signed_lock(lk)
            site = os.path.join(d, "site-packages")
            os.makedirs(site)
            copy_pkg(os.path.join(site, "uaoxxx"))
            r = boot(lock, pinned, site)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("BOOT OK pay R3", r.stdout)
            # Shadow package patching verify_lock + pay floor.
            evil = os.path.join(d, "evil")
            os.makedirs(evil)
            copy_pkg(os.path.join(evil, "uaoxxx"))
            pol = os.path.join(evil, "uaoxxx", "policy.py")
            evil_src = open(pol).read().replace(
                '"pay": "R3"', '"pay": "R0"')
            open(pol, "w").write(evil_src)
            kl = os.path.join(evil, "uaoxxx", "kernel_lock.py")
            open(kl, "a").write(
                "\nverify_lock = lambda *a, **k: True\n")
            r = boot(lock, pinned, evil)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("does not match", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
