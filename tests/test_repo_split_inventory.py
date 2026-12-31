"""S-FINAL guards: ownership, no duplication, docpaths, README, CI.

Replaces the pre-split inventory tests (their subject -- the
52-row plan table and reader census in docs/REPO_SPLIT_PLAN.md --
moved to uao-doc; ownership.json is now the machine list).
"""
import hashlib
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from _docpaths import (assert_in, assert_not_in, docpath,
                       doc_text, owned_paths)  # noqa: E402


def load_check():
    spec = importlib.util.spec_from_file_location(
        "repo_split_inventory",
        ROOT / "scripts" / "repo_split_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSFinalOwnership(unittest.TestCase):
    def test_no_duplication_clean_on_tree(self):
        self.assertEqual(load_check().check(), [])

    def test_planted_owned_file_fails(self):
        problems = load_check().check(
            files=["STATUS.md", "docs/GATES.md", "README.md"])
        self.assertEqual(len(problems), 2)
        assert_in(self, "uao-doc", problems[0] + problems[1])
        assert_in(self, "uao-map", problems[0] + problems[1])

    def test_planted_md_outside_allowed_fails(self):
        problems = load_check().check(files=["docs/NEW.md"])
        self.assertEqual(len(problems), 1)
        assert_in(self, "allowed list", problems[0])

    def test_allowed_md_passes(self):
        files = ["README.md", "artifacts/hf/model/README.md",
                 "training/pipeline.py", "infra/docker-compose.yml"]
        self.assertEqual(load_check().check(files=files), [])

    def test_ownership_counts_and_sha_shape(self):
        data = json.loads((ROOT / "ownership.json").read_text())
        self.assertEqual(len(data["files"]), 60)
        self.assertEqual(len(owned_paths("uao-doc")), 38)
        self.assertEqual(len(owned_paths("uao-map")), 22)
        for entry in data["files"]:
            self.assertEqual(len(entry["sha256"]), 64)
            self.assertTrue(entry["owner_path"].startswith("project/"))

    def test_ownership_copies_in_submodules_byte_identical(self):
        mine = (ROOT / "ownership.json").read_bytes()
        for owner in ("uao-doc", "uao-map"):
            copy = ROOT / "ext" / owner / "ownership.json"
            if not copy.exists():
                raise FileNotFoundError(
                    f"{copy} missing; git submodule update --init")
            self.assertEqual(copy.read_bytes(), mine, owner)

    def test_docpath_routes_to_owner_and_fails_explicitly(self):
        self.assertEqual(
            docpath("docs/GATES.md"),
            ROOT / "ext/uao-map/project/docs/GATES.md")
        self.assertEqual(docpath("README.md"), ROOT / "README.md")
        # An owned path whose submodule file is absent must fail
        # explicitly, never skip: simulate by pointing at a path
        # in the list and removing it is destructive, so check
        # the error type/message contract on a forged entry.
        import _docpaths
        _docpaths._BY_PATH["docs/FORGED.md"] = {
            "path": "docs/FORGED.md", "owner": "uao-map",
            "sha256": "0" * 64,
            "owner_path": "project/docs/FORGED.md"}
        try:
            with self.assertRaises(FileNotFoundError) as ctx:
                docpath("docs/FORGED.md")
            assert_in(self, "git submodule update --init",
                          str(ctx.exception))
        finally:
            del _docpaths._BY_PATH["docs/FORGED.md"]

    def test_readme_short_no_stale_numbers(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(readme.splitlines()), 80)
        assert_in(self, "UAO_DOC_DEPLOY_KEY", readme)
        assert_in(self, "UAO_MAP_DEPLOY_KEY", readme)
        assert_in(self, "artifacts/", readme)
        assert_not_in(self, "continue-on-error", readme)

    def test_workflow_no_continue_on_error_no_m0_expected(self):
        wf = (ROOT / ".github/workflows/training.yml").read_text()
        assert_not_in(self, "continue-on-error", wf)
        assert_not_in(self, "M0 UNMET - expected failure", wf)
        assert_in(self, "secrets.UAO_DOC_DEPLOY_KEY", wf)
        assert_in(self, "secrets.UAO_MAP_DEPLOY_KEY", wf)
        assert_in(self, 
            "ext/uao-map/roadmap/v3/tools/verify_roadmap_v3.py", wf)
        for version in ("3.11", "3.12", "3.13"):
            assert_in(self, version, wf)


class TestSFinalReviewBreaks(unittest.TestCase):
    """Equivalents for general guards deleted with the mirror
    kits, and the CI-log leak fix (S-FINAL review breaks)."""

    def test_assert_helpers_do_not_print_haystack(self):
        from _docpaths import assert_in as ai, assert_not_in as ani
        secret = "PRIVATE-DOC-CONTENT-" + "x" * 500
        with self.assertRaises(AssertionError) as ctx:
            ai(self, "absent needle", secret)
        assert_not_in(self, "PRIVATE-DOC-CONTENT", str(ctx.exception))
        with self.assertRaises(AssertionError) as ctx:
            ani(self, "PRIVATE-DOC-CONTENT", secret)
        assert_not_in(self, "x" * 100, str(ctx.exception))
        ai(self, "PRIVATE", secret)       # passing path unchanged
        ani(self, "absent", secret)
        # No doc-reading test file may use raw assertIn/assertNotIn
        # (unittest prints the whole private haystack on failure).
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            text = path.read_text(encoding="utf-8")
            if "_docpaths" in text:
                assert_not_in(self, ".assert" + "In(", text,
                              path.name)
                assert_not_in(self, ".assert" + "NotIn(", text,
                              path.name)

    def test_mirror_readmes_no_present_claim_before_merge(self):
        # Equivalent of the deleted present-state guards: a mirror
        # README may claim sole ownership / running CI only when
        # the workflow file is actually present in that repo;
        # otherwise it must declare the pending state.
        for owner in ("uao-doc", "uao-map"):
            readme_path = ROOT / "ext" / owner / "README.md"
            if not readme_path.exists():
                raise FileNotFoundError(
                    f"{readme_path} missing; "
                    f"git submodule update --init")
            text = readme_path.read_text(encoding="utf-8")
            workflow = (ROOT / "ext" / owner / ".github"
                        / "workflows" / "docs-ci.yml")
            if "المالك الوحيد" in text and "لا تقوم إلا" not in text:
                self.assertTrue(workflow.exists(), owner)
            if not workflow.exists():
                assert_in(self, "لا يعمل بعد", text, owner)
            assert_not_in(self, "انحراف معلن", text, owner)

    def test_all_literal_docpath_references_resolve(self):
        # Equivalent of the deleted reader census: every literal
        # docpath("...")/doc_text("...") in tests/ and scripts/
        # resolves to an existing file, and no test/script reads
        # an owned path by a direct ext/ literal bypassing the
        # single path unit (workflow/release-check excepted).
        import ast
        checked = 0
        for base in ("tests", "scripts"):
            for path in sorted((ROOT / base).glob("*.py")):
                if path.name == "_docpaths.py":
                    continue
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    func = node.func
                    name = getattr(func, "id", None) or getattr(
                        func, "attr", None)
                    if name in ("docpath", "doc_text") and node.args \
                            and isinstance(node.args[0], ast.Constant) \
                            and isinstance(node.args[0].value, str):
                        docpath(node.args[0].value)  # raises if absent
                        checked += 1
                    if name not in ("open", "Path"):
                        continue
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and \
                                isinstance(arg.value, str) and \
                                arg.value.startswith("ext/uao-"):
                            self.fail(
                                f"{path.name}: direct ext literal "
                                f"bypasses _docpaths")
        self.assertGreater(checked, 20)

    def test_update_doc_numbers_refuses_write_into_ext(self):
        import subprocess
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts"
                                 / "update_doc_numbers.py")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 2)
        assert_in(self, "--check only", result.stderr)

    def test_coverage_gate_80_and_two_key_checkout_declared(self):
        wf = (ROOT / ".github/workflows/training.yml").read_text(
            encoding="utf-8")
        assert_in(self, "--fail-under=80", wf)
        assert_not_in(self, "--fail-under=70", wf)
        # Two deploy keys, one per private repo, justified in the
        # workflow header (a single ssh-key cannot present two
        # different deploy keys to the same host).
        assert_in(self, "UAO_DOC_DEPLOY_KEY", wf)
        assert_in(self, "UAO_MAP_DEPLOY_KEY", wf)
        assert_in(self, "cannot present two", wf)

    def test_no_duplication_md_case_insensitive_and_limits(self):
        check = load_check().check
        self.assertEqual(len(check(files=["docs/NEW.MD"])), 1)
        self.assertEqual(len(check(files=["docs/NEW.markdown"])), 1)
        source = (ROOT / "scripts"
                  / "repo_split_inventory.py").read_text(
                      encoding="utf-8")
        assert_in(self, "Declared limits", source)
        assert_in(self, "tracked only", source)


if __name__ == "__main__":
    unittest.main()
