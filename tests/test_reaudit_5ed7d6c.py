"""Re-audit 5ed7d6c regressions (N-01..N-06).

N-01 PYTHONPYCACHEPREFIX bytecode injection, N-02 signature
freshness (300s) guard tests for propose/apply evolution and
shell mutation, N-03 PYTHONPATH package-location guard.
"""
import importlib.util, marshal, os, struct, subprocess, sys, tempfile
import time, unittest, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from test_audit_kernel import make_kernel, effect, sign
from uaoxxx.client import build_outcome_payload
from uaoxxx.categories import canonical_json
from uaoxxx.errors import MutationError, ValidationError
from uaoxxx.kernel import official_kernel, shell_mutation_signing_message
from uaoxxx.kernel_lock import write_lock

ROOT = os.path.join(os.path.dirname(__file__), "..")
SRC = os.path.join(ROOT, "src")


def submit(k, alice, auth, key, e):
    return k.gateway.submit(
        alice, auth, e, "mock",
        signature_hex=sign(key, e, "mock", deployment_id=k.deployment_id))



def _write_pyc(path, code, source_path):
    # Valid timestamp header matching the untouched source, as
    # the auditor crafted -- a zeroed header would make the
    # interpreter recompile over the injection before the check.
    st = os.stat(source_path)
    header = (importlib.util.MAGIC_NUMBER + struct.pack("<I", 0)
              + struct.pack("<I", int(st.st_mtime) & 0xFFFFFFFF)
              + struct.pack("<I", st.st_size & 0xFFFFFFFF))
    with open(path, "wb") as f:
        f.write(header)
        f.write(marshal.dumps(code))

class TestPycachePrefix(unittest.TestCase):
    def _run_verify(self, prefix, lock):
        env = dict(os.environ, PYTHONPATH="src",
                   PYTHONPYCACHEPREFIX=prefix)
        return subprocess.run(
            [sys.executable, "-c",
             "from uaoxxx.kernel_lock import verify_lock;"
             f"print(verify_lock({lock!r}))"],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=60)

    def test_tampered_prefix_bytecode_refused_legit_passes(self):
        with tempfile.TemporaryDirectory() as d:
            lock = os.path.join(d, "kernel.lock")
            write_lock(lock)
            prefix = os.path.join(d, "pfx")
            policy_src = os.path.abspath(os.path.join(SRC, "uaoxxx", "policy.py"))
            # Mirror path the interpreter resolves under the prefix.
            env = dict(os.environ, PYTHONPYCACHEPREFIX=prefix)
            out = subprocess.run(
                [sys.executable, "-c",
                 "import importlib.util;"
                 f"print(importlib.util.cache_from_source({policy_src!r}))"],
                env=env, capture_output=True, text=True, timeout=60)
            cached = out.stdout.strip()
            self.assertTrue(cached.startswith(prefix), cached)
            os.makedirs(os.path.dirname(cached), exist_ok=True)
            source = open(policy_src, "rb").read()
            # Legitimate bytecode in the prefix mirror passes.
            code = compile(source, os.path.abspath(policy_src),
                           "exec", dont_inherit=True)
            _write_pyc(cached, code, policy_src)
            r = self._run_verify(prefix, lock)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("True", r.stdout)
            # Auditor's injection: pay R3 -> R0, source untouched.
            tampered = source.replace(b'"pay": "R3"', b'"pay": "R0"')
            if tampered == source:
                tampered = source.replace(b"'pay': 'R3'",
                                          b"'pay': 'R0'")
            self.assertNotEqual(tampered, source)
            code = compile(tampered, os.path.abspath(policy_src),
                           "exec", dont_inherit=True)
            _write_pyc(cached, code, policy_src)
            r = self._run_verify(prefix, lock)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("does not match its locked source",
                          r.stdout + r.stderr)


class TestPackageLocation(unittest.TestCase):
    def test_package_outside_locked_tree_refused(self):
        # Superseded by content guard (re-audit 9497901 R-01):
        # an empty src/uaoxxx beside the lock no longer matches
        # the lock fingerprint, so boot refuses on content --
        # while a genuine installed package boots (see
        # test_reaudit_9497901 Docker-layout test).
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "src", "uaoxxx"))
            lock = os.path.join(d, "kernel.lock")
            write_lock(lock)
            with self.assertRaises(MutationError) as cm:
                official_kernel(ephemeral=True, model_dir="",
                                kernel_lock_path=lock)
            self.assertIn("does not match", str(cm.exception))


class TestFreshnessGuards(unittest.TestCase):
    """Each stale-but-validly-signed payload must be refused by
    the 300s freshness check alone (mutation guard, N-02)."""

    def _stale(self):
        return uuid.uuid4().hex, time.time() - 10000

    def test_propose_evolution_stale_refused(self):
        k, _ak, bk, _ck, _alice, bob, _c, _auth = make_kernel()
        nonce, issued = self._stale()
        msg = canonical_json({
            "deployment_id": k.deployment_id,
            "propose_evolution": {"principal_id": bob.principal_id,
                                  "min_failures": 3},
            "nonce": nonce, "issued_at": issued})
        with self.assertRaises(ValidationError) as cm:
            k.propose_evolution_signed(bob, bk.sign(msg), nonce, issued)
        self.assertIn("fresh", str(cm.exception))

    def test_apply_evolution_stale_refused(self):
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        ids = []
        for _ in range(12):
            r = submit(k, alice, auth, ak, effect())
            self.assertEqual(r.status, "executed", r.reason)
            ids.append(r.decision_id)
        for did, outcome in ([(x, "success") for x in ids[:9]]
                             + [(x, "failure") for x in ids[9:]]):
            p = build_outcome_payload(bk, bob, did, outcome,
                                      k.deployment_id)
            k.record_later_outcome_signed(
                did, outcome, bob, p["signature_hex"], p["nonce"],
                p["issued_at"])
        step = [s for s in k.evolution.steps
                if s.status == "proposed"][-1]
        nonce, issued = self._stale()
        msg = canonical_json({
            "deployment_id": k.deployment_id,
            "apply_evolution": {"principal_id": bob.principal_id,
                                "step_id": step.step_id,
                                "record_id": step.record_id},
            "nonce": nonce, "issued_at": issued})
        with self.assertRaises(ValidationError) as cm:
            k.apply_evolution_signed(step.step_id, bob,
                                     bk.sign(msg), nonce, issued)
        self.assertIn("fresh", str(cm.exception))
        self.assertEqual(step.status, "proposed")

    def test_mutate_shell_stale_refused(self):
        k, _ak, bk, _ck, _alice, bob, _c, _auth = make_kernel()
        nonce, issued = self._stale()
        msg = shell_mutation_signing_message(
            "company", principal_id=bob.principal_id,
            deployment_id=k.deployment_id, nonce=nonce,
            issued_at=issued)
        with self.assertRaises(ValidationError) as cm:
            k.mutate_shell_signed("company", bob, bk.sign(msg),
                                  nonce, issued)
        self.assertIn("fresh", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
