"""Edition-11 audit guards (W-*): each test fails on the pre-fix tree."""
import ast
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text
sys.path.insert(0, str(ROOT / "src"))

from uaoxxx.cli import token_strength_ok  # noqa: E402


def _load_measure_stage4():
    spec = importlib.util.spec_from_file_location(
        "measure_stage4", ROOT / "scripts" / "measure_stage4.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestW05Stage4Token(unittest.TestCase):
    def test_generated_token_passes_strength_check(self):
        mod = _load_measure_stage4()
        tokens = {mod.make_api_token() for _ in range(20)}
        self.assertEqual(len(tokens), 20, "tokens must be random, not fixed")
        for tok in tokens:
            self.assertTrue(token_strength_ok(tok), tok)

    def test_no_hardcoded_token_literal_in_script(self):
        src = (ROOT / "scripts" / "measure_stage4.py").read_text()
        assert_not_in(self, "stage4-measure-token", src)
        assert_in(self, "secrets.token_urlsafe", src)


class TestW06GatesTail(unittest.TestCase):
    def test_gates_shows_max_beside_p95_from_measurement_file(self):
        meas = json.loads(docpath("docs/measurements/stage4-measurements.json").read_text())
        gates = (docpath("docs/GATES.md")).read_text()
        for section in ("sequential", "concurrent"):
            lat = meas["serve_ipc"][section]["latency_ms"]
            self.assertTrue(f"max {lat['max']}ms" in gates, section)
            self.assertTrue(f"{lat['p95']}ms" in gates, section)
        # Published throughput is one machine's measurement, not a floor.
        assert_in(self, "ليست حدًا أدنى", gates)
        assert_in(self, "عتاد آخر", gates)


class TestW01WorkflowPushed(unittest.TestCase):
    def test_owner_steps_say_workflow_pushed_as_ci(self):
        doc = (docpath("docs/OWNER_GITHUB_STEPS.md")).read_text()
        assert_not_in(self, "معلّق الآن: دفع `.github/workflows/training.yml`", doc)
        assert_in(self, "411b8c9", doc)
        assert_in(self, "مدفوع باسم `ci`", doc)
        # Only the local delta still needs owner workflow permission.
        assert_in(self, "صلاحية `workflows` عند المالك", doc)


class TestW04PublishedHead(unittest.TestCase):
    def test_status_delivery_name_main_99dc340_not_ec23b66(self):
        # Literal paths (audit __31 DP-03): this file is a
        # reader of these docs and the repo-split inventory
        # must say so.
        # README.md rewritten by S-FINAL 4.6 carries no SHA; the
        # pinned-head claim is guarded in the owned docs only.
        for name in ("STATUS.md", "DELIVERY.md",
                     "docs/OWNER_GITHUB_STEPS.md"):
            doc = doc_text(name)
            assert_in(self, "99dc340", doc, name)
            assert_not_in(self, "الرأس المنشور `ec23b66`", doc, name)
            assert_not_in(self, "الرأس المنشور\n> `ec23b66`", doc, name)
        # Reviewer residual (W-01/W-04): negate the stale
        # present-tense claims themselves, not only assert the new
        # head is mentioned somewhere.  Historical snapshots must
        # be past-tense/dated, so these exact present forms are
        # forbidden in the three status documents.
        stale = (
            "المنشور " + "أحمر",
            "المنشور `341aa48` " + "أحمر",
            "ما زال " + "أحمر",
            "سيبقى حتى خطوتي " + "المالك",
            "أحمر حتى خطوتي " + "المالك",
            "CI المنشور " + "أحمر",
            "بقي " + "أحمر",
            "القفل **موقّع من " + "المالك**",
            "`kernel.lock` موقّع من " + "المالك",
            "**موقّع من المالك** في `kernel.lock.sig` " + "منذ",
        )
        sig_present = (ROOT / "kernel.lock.sig").exists()
        for name in ("STATUS.md", "DELIVERY.md",
                     "SECURITY.md"):
            doc = doc_text(name)
            flat = re.sub(r"\s+", " ", doc)
            for phrase in stale:
                assert_not_in(self, phrase, flat,
                                 f"{name}: stale claim {phrase!r}")
            if not sig_present:
                # Fact computed from the tree: this branch has no
                # signature file, so each document must say the
                # branch lock is without a valid signature rather
                # than implying the owner signature covers it.
                assert_in(self, "بلا توقيع صالح", flat, name)


class TestW02LockCoverageLimit(unittest.TestCase):
    def test_security_declares_lock_excludes_deps_and_training(self):
        lock = json.loads((ROOT / "kernel.lock").read_text())
        for name in ("requirements.txt", "pyproject.toml"):
            assert_not_in(self, name, lock["files"])
        self.assertFalse(any(f.startswith("training")
                             for f in lock["files"]))
        sec = (docpath("SECURITY.md")).read_text()
        for phrase in ("W-02", "requirements.txt", "pyproject.toml",
                       "training/", "verify-lock"):
            assert_in(self, phrase, sec, phrase)
        assert_in(self, "لا تغطي", sec)


class TestM03AnchorProofField(unittest.TestCase):
    def test_generator_names_self_attestation_not_verified(self):
        src = (ROOT / "training" / "pipeline.py").read_text()
        assert_in(self, '"self_verified": ok', src)
        assert_not_in(self, '"verified": ok', src)
        assert_in(self, '"verified_scope": '
                      '"self_attestation_local_anchor_only"', src)
        # Reviewer residual: check the emitted VALUES, not mere text
        # presence -- flipping externally_verifiable to True, or
        # re-adding the contradictory external-verification field,
        # must fail this guard on its own.
        tree = ast.parse(src)
        proof_dicts = [
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "anchor_proof"
                    for t in node.targets)
            and isinstance(node.value, ast.Dict)]
        self.assertEqual(len(proof_dicts), 1,
                         "exactly one anchor_proof generator dict")
        fields = {}
        for key, value in zip(proof_dicts[0].keys,
                              proof_dicts[0].values):
            self.assertIsInstance(key, ast.Constant)
            fields[key.value] = value
        assert_in(self, "externally_verifiable", fields)
        ext = fields["externally_verifiable"]
        self.assertIsInstance(ext, ast.Constant)
        self.assertIs(ext.value, False,
                      "externally_verifiable must emit False")
        scope = fields["verified_scope"]
        self.assertIsInstance(scope, ast.Constant)
        self.assertEqual(scope.value,
                         "self_attestation_local_anchor_only")
        assert_not_in(self, "external_" + "verification", fields)
        assert_not_in(self, "verified", fields)
        # No present-tense external-verification claim survives in
        # the generator, its verifier docstring, or the T-06 test.
        assert_not_in(self, "External anchor " + "verification", src)
        assert_not_in(self, "anyone can verify", src)
        assert_not_in(self, "verify length/head/integrity "
                         + "externally", src)
        t06 = (ROOT / "tests" / "test_audit_training.py").read_text()
        assert_not_in(self, "test_anchor_proof_externally_"
                         + "verifiable", t06)
        assert_not_in(self, "externally verifiable " + "anchor", t06)


class TestL09CiSuiteOnce(unittest.TestCase):
    """Already treated locally before ed.11; regression guard only.
    Published workflow lacks this until owner pushes the delta."""

    @staticmethod
    def _coverage_runs_full_suite(wf):
        """True only if a Coverage step exists whose single coverage
        command runs full unittest discovery over tests/ -- no
        pattern, no named module/file, no shrunk source."""
        lines = wf.splitlines()
        starts = [i for i, ln in enumerate(lines)
                  if re.match(r"\s*- name: Coverage\b", ln)]
        if len(starts) != 1:
            return False
        step = []
        for ln in lines[starts[0] + 1:]:
            if re.match(r"\s*- name:", ln):
                break
            step.append(ln)
        # Join backslash continuations into logical command lines.
        logical, buf = [], ""
        for ln in step:
            buf = (buf + " " + ln.strip()) if buf else ln.strip()
            if buf.endswith("\\"):
                buf = buf[:-1].rstrip()
                continue
            logical.append(buf)
            buf = ""
        if buf:
            logical.append(buf)
        cmds = [ln for ln in logical if "coverage run" in ln]
        if len(cmds) != 1:
            return False
        cmd = re.sub(r"\s+", " ", cmds[0]).strip()
        return bool(re.fullmatch(
            r"PYTHONPATH=src:\. python -m coverage run "
            r"--source=src/uaoxxx,training "
            r"-m unittest discover -s tests", cmd))

    def test_local_workflow_skips_release_check_suite_once(self):
        wf = (ROOT / ".github" / "workflows" /
              "training.yml").read_text()
        rc = (ROOT / "release-check.sh").read_text()
        assert_in(self, "unit tests SKIPPED", rc)
        assert_in(self, "not a pass", rc)
        # Reviewer residual: the coverage step must exist and run
        # the FULL suite by discovery; shrinking it to one file
        # survived the old guard.  The suite runs exactly once in
        # the workflow (release-check's run is the labelled skip).
        self.assertTrue(self._coverage_runs_full_suite(wf),
                        "coverage step must discover all of tests/")
        self.assertEqual(wf.count("unittest"), 1)
        self.assertEqual(wf.count("coverage run"), 1)
        # Mutants the guard must reject (reviewer's shrink first).
        mutants = {
            "one module": wf.replace(
                "-m unittest discover -s tests",
                "-m unittest tests.test_audit_ed11"),
            "one file pattern": wf.replace(
                "-m unittest discover -s tests",
                "-m unittest discover -s tests "
                "-p test_audit_ed11.py"),
            "pattern flag": wf.replace(
                "-m unittest discover -s tests",
                "-m unittest discover -s tests --pattern 'test_*.py'"),
            "shrunk source": wf.replace(
                "--source=src/uaoxxx,training",
                "--source=src/uaoxxx"),
            "coverage step removed": "\n".join(
                ln for ln in wf.splitlines()
                if "Coverage" not in ln and "coverage" not in ln),
        }
        for name, mutant in mutants.items():
            self.assertNotEqual(mutant, wf, name)
            self.assertFalse(self._coverage_runs_full_suite(mutant),
                             f"guard must reject mutant: {name}")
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
        markers = ("audit-r7-remediation",
                   'RELEASE_CHECK_SKIP_UNIT_TESTS: "1"',
                   "--fail-under=70")
        if not any(m in wf for m in markers):
            self.skipTest(
                "workflow delta not yet pasted by owner: none of "
                f"{markers} in .github/workflows/training.yml "
                "(published pre-paste state); assertion runs at "
                "full strength once any marker is present")
        assert_in(self, 'RELEASE_CHECK_SKIP_UNIT_TESTS: "1"', wf)


if __name__ == "__main__":
    unittest.main()
