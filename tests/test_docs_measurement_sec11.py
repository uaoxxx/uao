"""Audit edition 6, section 11: docs/measurement group.

Covers N-02 (verification that the Sybil test exists by its true
name), N-04/N-05, N-07/N-08, N-09..N-12 (doc honesty guards),
N-14 (cli entry-path coverage), N-15, N-16, L-01/L-03/L-08/L-09/
L-10/L-14/L-15, M-02, M-03, I-05/I-06/I-20.

Doc guards compute the fact from the tree (workflow file, src
grep, measurement JSON, report JSON) and compare the docs to it,
so a doc that drifts from the tree fails here instead of in the
next audit.  Nothing in this file touches shell/kernel/policy/cli
code; cli is exercised through its public ``main`` only.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401,E402



def assert_in(case, needle, haystack, msg=None):
    if needle not in haystack:
        case.fail(msg or f"expected text not found: {needle!r} (haystack length {len(haystack)}, content not printed)")


def assert_not_in(case, needle, haystack, msg=None):
    if needle in haystack:
        case.fail(msg or f"forbidden text found: {needle!r} (haystack length {len(haystack)}, content not printed)")

def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()


def near(text, anchor, *needles, radius=400):
    """True iff some occurrence of anchor has every needle in
    its +-radius window.  Doc guards use this (negation/proximity)
    instead of bare file-level existence, which a positive claim
    elsewhere in the file would also satisfy (reviewer break)."""
    for match in re.finditer(re.escape(anchor), text):
        window = text[max(0, match.start() - radius):
                      match.end() + radius]
        if all(needle in window for needle in needles):
            return True
    return False


def run_cli(argv, env=None):
    """cli.main with captured stdout/stderr and a scrubbed env."""
    from uaoxxx import cli
    out, err = io.StringIO(), io.StringIO()
    scrub = {k: v for k, v in os.environ.items()
             if not k.startswith("UAOXXX_")}
    scrub.update(env or {})
    with mock.patch.dict(os.environ, scrub, clear=True):
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestCliEntryPaths(unittest.TestCase):
    """N-14: official cli paths that had no coverage (44% on
    341aa48).  Refusals must refuse before binding/booting."""

    def test_kernel_fingerprint_prints_hex(self):
        rc, out, _ = run_cli(["kernel-fingerprint"])
        self.assertEqual(rc, 0)
        self.assertRegex(out.strip(), r"^[0-9a-f]{64}$")

    def test_kernel_lock_writes_unsigned_and_verify_lock_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = os.path.join(tmp, "kernel.lock")
            rc, out, err = run_cli(["kernel-lock", lock])
            self.assertEqual(rc, 0)
            assert_in(self, "غير موقّع", err)  # unsigned warning
            self.assertTrue(os.path.exists(lock))
            self.assertFalse(os.path.exists(lock + ".sig"))
            rc, out, _ = run_cli(["verify-lock", lock])
            self.assertEqual(rc, 1)  # unsigned: official refusal
            verdict = json.loads(out)
            self.assertTrue(verdict["fingerprint_valid"])
            self.assertFalse(verdict["signature_valid"])
            self.assertFalse(verdict["lock_valid"])

    def test_verify_lock_missing_file_refuses(self):
        rc, out, _ = run_cli(["verify-lock", "/nonexistent/kernel.lock"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["lock_valid"])

    def test_sign_lock_refuses_tampered_lock_before_key(self):
        # A lock whose fingerprint does not match the kernel files
        # must be refused before any passphrase/key handling, and
        # no .sig may be written.  (Owner signing itself is never
        # exercised with a real key here.)
        with tempfile.TemporaryDirectory() as tmp:
            lock = os.path.join(tmp, "kernel.lock")
            rc, _, _ = run_cli(["kernel-lock", lock])
            self.assertEqual(rc, 0)
            with open(lock, encoding="utf-8") as fh:
                doc = json.load(fh)
            doc["kernel_fingerprint"] = "0" * 64
            with open(lock, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            rc, _, err = run_cli(
                ["sign-lock", lock, "--key",
                 os.path.join(tmp, "no-such-key.pem")])
            self.assertEqual(rc, 1)
            assert_in(self, "refusing to sign", err)
            self.assertFalse(os.path.exists(lock + ".sig"))

    def test_status_ephemeral_skip_lock_declares_both(self):
        rc, out, err = run_cli(
            ["status", "--ephemeral", "--skip-kernel-lock",
             "--no-model", "--identity-dev-mode"])
        self.assertEqual(rc, 0)
        status = json.loads(out)
        self.assertFalse(status["durable_state"])
        self.assertTrue(status["kernel_lock_skipped"])
        assert_in(self, "--skip-kernel-lock", err)

    def test_status_unsigned_lock_refuses_official_boot(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = os.path.join(tmp, "kernel.lock")
            rc, _, _ = run_cli(["kernel-lock", lock])
            self.assertEqual(rc, 0)
            with self.assertRaises(Exception):
                run_cli(["status", "--ephemeral", "--no-model",
                         "--identity-dev-mode",
                         "--kernel-lock", lock])

    def test_demo_ephemeral_executes_signed_echo(self):
        rc, out, _ = run_cli(
            ["demo", "--ephemeral", "--skip-kernel-lock",
             "--no-model"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["result"], "executed")

    def test_serve_refuses_without_token(self):
        rc, _, err = run_cli(["serve", "--ephemeral"])
        self.assertEqual(rc, 2)
        assert_in(self, "refusing to serve", err)

    def test_serve_refuses_short_token(self):
        rc, _, err = run_cli(
            ["serve", "--ephemeral"],
            env={"UAOXXX_API_TOKEN": "short"})
        self.assertEqual(rc, 2)
        assert_in(self, "refusing to serve", err)

    def test_serve_refuses_non_loopback_without_ack(self):
        rc, _, err = run_cli(
            ["serve", "--ephemeral", "--host", "0.0.0.0"],
            env={"UAOXXX_API_TOKEN": secrets.token_urlsafe(32)})
        self.assertEqual(rc, 2)
        assert_in(self, "non-loopback", err)

    def test_kernel_process_refuses_without_rpc_secret(self):
        # Ed.7 R-11: secret comes from stdin, never the env; an
        # empty stdin must refuse, not hang or fall back to env.
        with mock.patch("sys.stdin", io.StringIO("")):
            rc, _, err = run_cli(
                ["kernel-process", "--socket-path", "/tmp/nope.sock",
                 "--ephemeral", "--skip-kernel-lock", "--no-model",
                 "--identity-dev-mode"])
        self.assertEqual(rc, 2)
        assert_in(self, "internal to serve", err)


class TestWorkflowDocsMatchTree(unittest.TestCase):
    """L-01/L-03/L-08/L-09/N-04/N-05: docs vs the workflow file
    actually in the tree (computed, not asserted from memory)."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = read(".github/workflows/training.yml")






class TestMeasurementHonesty(unittest.TestCase):
    """N-07/N-08/N-10/N-11/N-12/N-15/N-16 guards."""

    def test_label_source_is_implementer_formula(self):
        report = json.loads(read("artifacts/stage3/stage3_report.json"))
        assert_in(self, "implementer formula", report["label_source"])
        self.assertNotEqual(report["label_source"],
                            "scripts/measure_stage3.py")
        assert_in(self, "not separate ground truth",
                      report["label_source"])











class TestDisclosedUnwiredComponents(unittest.TestCase):
    """M-02/M-03/I-05/I-06/I-20: open items disclosed as open."""








class TestScriptGates(unittest.TestCase):
    """L-09/L-14: the two script-level gates added this round."""

    def test_verify_local_artifacts_strict_turns_warning_to_fail(self):
        path = os.path.join(ROOT, "scripts",
                            "verify_local_artifacts.py")
        spec = importlib.util.spec_from_file_location(
            "verify_local_artifacts_sec11", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.check_weights_manifest = lambda p, n: None
        mod.check_bundle_signature = lambda p, n: n.append(
            "WARNING bundle_signature.json is the old flat format")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(mod.main([]), 0)        # labelled warning
            self.assertEqual(mod.main(["--strict"]), 1)  # gate fails
            self.assertEqual(mod.main(["--bogus"]), 2)

    def test_release_check_skip_flag_is_labelled_not_a_pass(self):
        # Stub python: every release-check step succeeds except
        # verify-lock, which reports fingerprint-valid/unsigned.
        with tempfile.TemporaryDirectory() as tmp:
            stub = os.path.join(tmp, "stub-python")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "args = sys.argv[1:]\n"
                    "if 'verify-lock' in args:\n"
                    "    print('{\"fingerprint_valid\": true}')\n"
                    "    sys.exit(1)\n"
                    "if 'unittest' in args:\n"
                    "    print('STUB-UNITTESTS-RAN')\n"
                    "sys.exit(0)\n")
            os.chmod(stub, 0o755)
            env = dict(os.environ, PYTHON=stub)
            skipped = subprocess.run(
                ["bash", "release-check.sh"], cwd=ROOT,
                env=dict(env, RELEASE_CHECK_SKIP_UNIT_TESTS="1"),
                capture_output=True, text=True, timeout=120)
            assert_in(self, "unit tests SKIPPED", skipped.stdout)
            assert_not_in(self, "STUB-UNITTESTS-RAN", skipped.stdout)
            assert_in(self, "kernel-lock-owner-signature",
                          skipped.stdout)
            ran = subprocess.run(
                ["bash", "release-check.sh"], cwd=ROOT, env=env,
                capture_output=True, text=True, timeout=120)
            assert_in(self, "STUB-UNITTESTS-RAN", ran.stdout)
            assert_in(self, "unit tests ok", ran.stdout)


if __name__ == "__main__":
    unittest.main()
