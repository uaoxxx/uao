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
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401,E402


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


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
            self.assertIn("غير موقّع", err)  # unsigned warning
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
            self.assertIn("refusing to sign", err)
            self.assertFalse(os.path.exists(lock + ".sig"))

    def test_status_ephemeral_skip_lock_declares_both(self):
        rc, out, err = run_cli(
            ["status", "--ephemeral", "--skip-kernel-lock",
             "--no-model", "--identity-dev-mode"])
        self.assertEqual(rc, 0)
        status = json.loads(out)
        self.assertFalse(status["durable_state"])
        self.assertTrue(status["kernel_lock_skipped"])
        self.assertIn("--skip-kernel-lock", err)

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
        self.assertIn("refusing to serve", err)

    def test_serve_refuses_short_token(self):
        rc, _, err = run_cli(
            ["serve", "--ephemeral"],
            env={"UAOXXX_API_TOKEN": "short"})
        self.assertEqual(rc, 2)
        self.assertIn("refusing to serve", err)

    def test_serve_refuses_non_loopback_without_ack(self):
        rc, _, err = run_cli(
            ["serve", "--ephemeral", "--host", "0.0.0.0"],
            env={"UAOXXX_API_TOKEN": secrets.token_urlsafe(32)})
        self.assertEqual(rc, 2)
        self.assertIn("non-loopback", err)

    def test_kernel_process_refuses_without_rpc_secret(self):
        # Ed.7 R-11: secret comes from stdin, never the env; an
        # empty stdin must refuse, not hang or fall back to env.
        with mock.patch("sys.stdin", io.StringIO("")):
            rc, _, err = run_cli(
                ["kernel-process", "--socket-path", "/tmp/nope.sock",
                 "--ephemeral", "--skip-kernel-lock", "--no-model",
                 "--identity-dev-mode"])
        self.assertEqual(rc, 2)
        self.assertIn("internal to serve", err)


class TestWorkflowDocsMatchTree(unittest.TestCase):
    """L-01/L-03/L-08/L-09/N-04/N-05: docs vs the workflow file
    actually in the tree (computed, not asserted from memory)."""

    @classmethod
    def setUpClass(cls):
        cls.workflow = read(".github/workflows/training.yml")

    def test_workflow_name_and_no_pip_upgrade_locally(self):
        self.assertIn("\nname: ci\n", "\n" + self.workflow)
        self.assertNotIn("pip install --upgrade pip", self.workflow)
        # CHANGELOG must scope that claim to the local file (L-01).
        changelog = read("CHANGELOG.md")
        # L-01 negation/proximity: the correction itself must
        # scope the rename to the local file and negate the
        # published claim, not merely mention the tag somewhere.
        self.assertTrue(
            near(changelog, "L-01/N-04", "الملف المحلي فقط",
                 "ما زال", "training-loop", "لم يحدث"),
            "L-01 correction lost its local-only negation")

    def test_workflow_does_not_read_hf_token_secret(self):
        self.assertNotIn("secrets.HF_TOKEN", self.workflow)
        progress = read("PROGRESS.md")
        self.assertIn("تصحيح L-03", progress)

    def test_pubkey_injection_documented_as_open(self):
        # L-08 is still present in the local workflow (pushing
        # .github needs owner permission); the docs must say so
        # with the exact replacement, not claim it fixed.
        injected = "${{ vars.KERNEL_LOCK_PUBKEY }}" in self.workflow
        steps = read("docs/OWNER_GITHUB_STEPS.md")
        self.assertIn("L-08", steps)
        self.assertIn("UAOXXX_PINNED_KERNEL_KEY_HEX", steps)
        if injected:
            self.assertIn("مفتوحة على المنشور", steps)

    def test_verify_roadmap_steps_and_179_scope(self):
        self.assertIn("scripts/verify_roadmap.py", self.workflow)
        self.assertIn("scripts/verify_roadmap_v3.py", self.workflow)
        for rel in ("docs/ROADMAP.md", "docs/GATES.md", "STATUS.md",
                    "PROGRESS.md", "DELIVERY.md"):
            text = read(rel)
            for match in re.finditer(r"179", text):
                window = text[max(0, match.start() - 200):
                              match.end() + 200]
                self.assertTrue(
                    "حزم" in window or "package" in window,
                    f"{rel}: 179 claim without package scope: "
                    f"{window!r}")
        gates = read("docs/GATES.md")
        self.assertIn("غير مستوفى (N-05)", gates)


class TestMeasurementHonesty(unittest.TestCase):
    """N-07/N-08/N-10/N-11/N-12/N-15/N-16 guards."""

    def test_label_source_is_implementer_formula(self):
        report = json.loads(read("artifacts/stage3/stage3_report.json"))
        self.assertIn("implementer formula", report["label_source"])
        self.assertNotEqual(report["label_source"],
                            "scripts/measure_stage3.py")
        self.assertIn("not separate ground truth",
                      report["label_source"])

    def test_no_independent_truth_claim_in_gates(self):
        gates = read("docs/GATES.md")
        # N-07: EVERY "independent truth" mention must be negated
        # in its immediate prefix; a single negated mention does
        # not cover a positive claim elsewhere in the file.
        mentions = list(re.finditer("حقيقة مستقلة", gates))
        self.assertTrue(mentions)
        for match in mentions:
            prefix = gates[max(0, match.start() - 30):match.start()]
            self.assertTrue(
                "ليست" in prefix or "لا " in prefix,
                f"unnegated truth claim: ...{prefix!r}")
        self.assertTrue(
            near(gates, "N-07", "ليست «حقيقة مستقلة»"),
            "N-07 tag detached from its negation")
        self.assertTrue(
            near(gates, "N-08", "تسمية ذاتية"),
            "N-08 tag detached from self-label disclosure")

    def test_serve_numbers_carry_skip_lock_qualifier(self):
        # N-16: wherever GATES quotes the serve p95/throughput,
        # the --skip-kernel-lock qualifier must be present, and
        # the measurement file must agree it was skipped.
        meas = json.loads(
            read("docs/measurements/stage4-measurements.json"))
        self.assertTrue(
            meas["serve_ipc"]["serve_status"]["kernel_lock_skipped"])
        # Per-occurrence proximity (reviewer break): a qualifier
        # somewhere in the file does not cover a bare quote in
        # another column/section (ADR-001 x2, STATUS, METRICS:113
        # and the GATES M1 missing-items column were bare).
        for rel in ("docs/GATES.md", "docs/TEST_PROGRAM.md",
                    "METRICS.md", "docs/GAPS.md",
                    "docs/adr/ADR-001.md", "STATUS.md"):
            text = read(rel)
            for match in re.finditer(
                    r"9\.645|133\.7|232\.5|46\.686", text):
                window = text[max(0, match.start() - 300):
                              match.end() + 300]
                self.assertIn(
                    "skip-kernel-lock", window,
                    f"{rel}:{text[:match.start()].count(chr(10)) + 1} "
                    f"quotes {match.group()} without the N-16 "
                    "qualifier nearby")

    def test_stale_throughput_numbers_not_current(self):
        gaps = read("docs/GAPS.md")
        self.assertNotIn("~127/ث", gaps)
        self.assertIn("133.7/ث", gaps)
        adr = read("docs/adr/ADR-001.md")
        # N-12 negation/proximity: v3 option named as v3's, and
        # Python negated next to its own mention.
        self.assertTrue(near(adr, "Rust أو Go", "خيار v3"),
                        "N-12 v3 option detached")
        self.assertTrue(
            near(adr, "Python الحالي", "ليس خيارًا مستوفيًا",
                 radius=120),
            "N-12 Python negation detached")

    def test_roadmap_phase3_not_claimed_implemented(self):
        roadmap = read("docs/ROADMAP.md")
        row = [ln for ln in roadmap.splitlines()
               if ln.startswith("| 3 |")]
        self.assertEqual(len(row), 1)
        self.assertIn("غير منفّذة بمعنى v3", row[0])
        self.assertNotIn("**منفّذة محليًا**", row[0])

    def test_m1_missing_items_listed(self):
        # N-09 negation/proximity: each item must sit next to an
        # explicit not-implemented negation, not just be named.
        for rel in ("docs/GATES.md", "docs/GAPS.md"):
            text = read(rel)
            for item in ("Monotonic Ingress", "Signed Revocation Epoch",
                         "Crypto-Shredding"):
                self.assertTrue(
                    near(text, item, "غير منفّذ", radius=180) or
                    near(text, item, "غير منفذ", radius=180),
                    f"{rel}: {item} named without not-implemented "
                    "negation nearby (N-09)")
        # The three items share one list, so proximity alone lets
        # one item borrow a neighbour's negation (mutation
        # survived): GAPS negates each item individually (>=3
        # negations in its N-09 bullet), GATES negates the list
        # once before naming it.
        gaps = read("docs/GAPS.md")
        bullet = " ".join(gaps.split("(N-09)", 1)[1].split("\n- **", 1)[0].split())
        self.assertGreaterEqual(bullet.count("غير منف"), 3,
                                "GAPS N-09 bullet lost a negation")
        gates = read("docs/GATES.md")
        self.assertTrue(
            near(gates, "Monotonic Ingress",
                 "غير منفّذة صراحة (N-09)", radius=120),
            "GATES N-09 list negation detached")

    def test_sybil_test_exists_by_true_name(self):
        # N-02: the v3-definition test, not the old 100/100 claim.
        stage2 = read("tests/test_directive_stage2.py")
        self.assertIn(
            "def test_sybil_same_human_second_key_refused_"
            "approval_and_inbox", stage2)
        gates = read("docs/GATES.md")
        self.assertIn("لم يقس تعريف v3", gates)


    def test_coverage_gate_absent_and_negated(self):
        # N-14, updated audit __25 M-05: the LOCAL workflow now
        # gates coverage at a floor (--fail-under=70, below the
        # measured ~80% total; a regression gate, not a quality
        # claim, weak units stay weak).  The published workflow
        # still has no gate until the owner pushes .github, and
        # the docs must say exactly that next to the N-14 tag.
        self.assertNotIn("--fail-under", read("release-check.sh"))
        self.assertTrue(
            near(read("docs/GATES.md"), "N-14", "محليًا",
                 "fail-under=70", "المنشور"),
            "GATES N-14 detached from local-gate disclosure")
        self.assertTrue(
            near(read("docs/TEST_PROGRAM.md"), "N-14",
                 "fail-under=70"),
            "TEST_PROGRAM N-14 detached from local-gate disclosure")
        # Audit __26 sec.9: everything above runs on every tree,
        # published included.  Only the delta-marker assertion
        # below is subject to the declared pre-paste skip: the
        # workflow delta is local-only until the owner pastes
        # .github/workflows/training.yml, and the published tree
        # (c4e8b86) has none of the three markers.  Skip ONLY in
        # that all-absent state; if ANY marker is present
        # (partial paste, or one removed after the paste) the
        # assertion runs at full strength and fails.  Declared
        # limit: removing all three after the paste is
        # indistinguishable from pre-paste by content alone and
        # would skip -- visibly, never as a pass.
        wf = read(".github/workflows/training.yml")
        markers = ("audit-r7-remediation",
                   'RELEASE_CHECK_SKIP_UNIT_TESTS: "1"',
                   "--fail-under=70")
        if not any(m in wf for m in markers):
            self.skipTest(
                "workflow delta not yet pasted by owner: none of "
                f"{markers} in .github/workflows/training.yml "
                "(published pre-paste state); assertion runs at "
                "full strength once any marker is present")
        self.assertIn("--fail-under=70", wf)

    def test_n13_row_and_98_historical(self):
        # Reviewer break: sec.11 docs table skipped N-13, and
        # STATUS 98 passed needed its historical label adjacent.
        remediation = read("docs/AUDIT_REMEDIATION.md")
        sec11 = remediation.split(
            "الإصدار 6 القسم 11 — مجموعة الوثائق", 1)[1].split(
            "الإصدار 6 القسم 11 — مجموعة الأمن", 1)[0]
        self.assertIn("| N-13 |", sec11)
        self.assertTrue(
            near(read("STATUS.md"), "98 passed", "تاريخية",
                 radius=120),
            "98 passed without adjacent historical label")


class TestDisclosedUnwiredComponents(unittest.TestCase):
    """M-02/M-03/I-05/I-06/I-20: open items disclosed as open."""

    def test_domain_pack_has_no_consumer_and_is_disclosed(self):
        consumers = []
        src_dir = os.path.join(ROOT, "src", "uaoxxx")
        for name in sorted(os.listdir(src_dir)):
            if name.endswith(".py") and name != "shell.py":
                if "DomainPack" in read(os.path.join("src/uaoxxx", name)):
                    consumers.append(name)
        gaps = read("docs/GAPS.md")
        if not consumers:
            self.assertIn("DomainPack", gaps)
            self.assertIn("M-02", gaps)

    def test_mcp_adapter_is_mock_and_disclosed(self):
        shell = read("src/uaoxxx/shell.py")
        self.assertIn("class McpAdapter(MockAdapter)", shell)
        # I-05 negation/proximity: tag next to mock/no-protocol.
        for rel in ("docs/GAPS.md", "docs/DESIGN_SHELL.md"):
            self.assertTrue(
                near(read(rel), "I-05", "mock", "لا بروتوكول",
                     radius=250) or
                near(read(rel), "I-05", "mock", "لا يطبّق بروتوكول",
                     radius=250),
                f"{rel}: I-05 detached from mock disclosure")

    def test_contexts_below_target_disclosed(self):
        from uaoxxx.shell import DEFAULT_CONTEXTS
        self.assertLess(len(DEFAULT_CONTEXTS), 10)
        # I-06 tag next to the unmet-target disclosure wherever
        # the 6<10 fact is stated (reviewer break: GAPS/ROADMAP
        # stated it untagged).
        for rel in ("docs/DESIGN_SHELL.md", "docs/GAPS.md",
                    "docs/ROADMAP.md"):
            self.assertTrue(
                near(read(rel), "I-06", "غير محقق", radius=250),
                f"{rel}: I-06 detached from unmet-target note")

    def test_anchor_proof_declares_unverifiable(self):
        proof = json.loads(read(
            "artifacts/hf/model/manifests/anchor_proof.json"))
        self.assertFalse(proof["externally_verifiable"])
        self.assertIn("M-03", read("docs/GAPS.md"))

    def test_gitattributes_present_with_remote_caveat(self):
        for rel in ("artifacts/hf/model/.gitattributes",
                    "artifacts/hf/dataset/.gitattributes"):
            text = read(rel)
            self.assertIn("eol=lf", text)
            self.assertIn("NOT byte-identical", text)

    def test_infra_readmes_declare_untested(self):
        for rel in ("infra/ha/README.md", "infra/idp/README.md",
                    "infra/kms/README.md"):
            text = read(rel)
            self.assertIn("untested", text, rel)
            self.assertIn("nothing here is provisioned", text, rel)
            self.assertGreater(len(text.splitlines()), 10, rel)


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
            self.assertIn("unit tests SKIPPED", skipped.stdout)
            self.assertNotIn("STUB-UNITTESTS-RAN", skipped.stdout)
            self.assertIn("kernel-lock-owner-signature",
                          skipped.stdout)
            ran = subprocess.run(
                ["bash", "release-check.sh"], cwd=ROOT, env=env,
                capture_output=True, text=True, timeout=120)
            self.assertIn("STUB-UNITTESTS-RAN", ran.stdout)
            self.assertIn("unit tests ok", ran.stdout)


if __name__ == "__main__":
    unittest.main()
