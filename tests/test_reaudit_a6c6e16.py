"""Re-audit a6c6e16 S-02.

The loaded-stdlib-origin check survived single deletion: no test
isolated it.  Its unique case is a shadow that stays in
sys.modules while its directory is NOT on sys.path (e.g. it
removed itself after loading, S-01) -- the sys.path scan cannot
see it, only the loaded-module origin check can.  This test
trips exactly that check: a fake top-level stdlib module whose
__file__/__spec__.origin point outside the interpreter's
directories, with no file on any sys.path entry, intact policy
table, no hook, genuine package content.  Deleting the origin
check alone must fail this test.
"""
import importlib.machinery, os, sys, tempfile, types, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx import kernel as kernel_mod
from uaoxxx.errors import MutationError
from uaoxxx.kernel_lock import write_lock


class TestLoadedStdlibOriginS02(unittest.TestCase):
    def test_loaded_stdlib_from_outside_interpreter_refused(self):
        # A stdlib name not currently loaded, so planting a fake
        # entry cannot disturb the real module for other tests.
        name = next(n for n in sorted(sys.stdlib_module_names)
                    if n not in sys.modules and "." not in n
                    and not n.startswith("_"))
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            write_lock(lock_path)
            # Positive control: genuine state passes the guard.
            kernel_mod._check_loaded_package_content(lock_path)
            fake = types.ModuleType(name)
            origin = os.path.join(d, name + ".py")
            fake.__file__ = origin
            fake.__spec__ = importlib.machinery.ModuleSpec(
                name, loader=None, origin=origin)
            # d is deliberately NOT on sys.path and no file is
            # created: the sys.path scan has nothing to find, so
            # only the loaded-origin check can refuse this.
            sys.modules[name] = fake
            try:
                with self.assertRaises(MutationError) as ctx:
                    kernel_mod._check_loaded_package_content(lock_path)
            finally:
                del sys.modules[name]
            self.assertIn("was loaded from", str(ctx.exception))
            self.assertIn(name, str(ctx.exception))
            # Clean again after removal.
            kernel_mod._check_loaded_package_content(lock_path)


if __name__ == "__main__":
    unittest.main()
