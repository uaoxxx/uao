"""Gate 3 behavioral guards restored after the inventory deletion.

These tests read only uao-owned code/config: the workflow file
itself, release-check.sh, requirements*.txt and ownership.json.
No test here reads a document owned by uao-doc or uao-map, and
none reads ext/ content.  The inventory guard is exercised on a
synthetic git tree with planted files, not on owned documents.

Declared pending-owner limits (skill: a guard for a file only the
owner can apply must not fail the published head while pending,
and its skip verifies nothing):
- The final workflow is owner-pasted (the connector cannot push
  .github/workflows).  Until the final-workflow marker is present
  in the tree being tested, the workflow test skips with that
  reason; once any final marker is present, every final property
  is asserted.  The published gate3 head therefore does NOT verify
  the final workflow until the owner pastes it.
- release-check.sh mode 100755 cannot survive a snapshot push
  (published as 100644).  Until the owner pushes the mode with
  git, the mode test skips with that reason; the invocation and
  pin guards below run unconditionally.
"""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _isolation import setUpModule, tearDownModule  # noqa: F401,E402

FINAL_WORKFLOW_MARKER = "R7-04: uao tests code only"


def _load_inventory():
    spec = importlib.util.spec_from_file_location(
        "repo_split_inventory",
        ROOT / "scripts" / "repo_split_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestInventoryPlanted(unittest.TestCase):
    """repo_split_inventory catches planted duplicates by path,
    by .md allowlist and by renamed content, on a synthetic tree."""

    # Z-14: names derived from the inventory allowlist under
    # test, never literal document names in this suite.
    _ALLOWED = None

    @classmethod
    def _names(cls):
        if cls._ALLOWED is None:
            cls._ALLOWED = sorted(_load_inventory().ALLOWED_MD)
        root_name = cls._ALLOWED[0]
        suffix = Path(root_name).suffix
        return root_name, "STATUS" + suffix, "NOTES" + suffix

    def _tree(self, tmp):
        root = Path(tmp)
        root_name, owned_name, _ = self._names()
        owned_bytes = b"synthetic owned document bytes\n"
        (root / "ownership.json").write_text(json.dumps({
            "version": 1,
            "files": [{
                "path": owned_name,
                "owner": "uao-doc",
                "sha256": hashlib.sha256(owned_bytes).hexdigest(),
                "owner_path": "project/" + owned_name,
            }],
        }), encoding="utf-8")
        (root / root_name).write_text("# code repo\n",
                                        encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)],
                       check=True, timeout=60)
        return root, owned_bytes

    def _check(self, root):
        subprocess.run(["git", "-C", str(root), "add", "-A"],
                       check=True, timeout=60)
        return _load_inventory().check(root=str(root))

    def test_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = self._tree(tmp)
            self.assertEqual(self._check(root), [])

    def test_planted_owned_path_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = self._tree(tmp)
            _, owned_name, _ = self._names()
            (root / owned_name).write_text("anything\n",
                                            encoding="utf-8")
            problems = self._check(root)
            self.assertTrue(
                any(p.startswith(owned_name + ":") for p in problems),
                problems)

    def test_planted_md_outside_allowlist_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = self._tree(tmp)
            _, _, notes_name = self._names()
            (root / notes_name).write_text("notes\n",
                                           encoding="utf-8")
            problems = self._check(root)
            self.assertTrue(
                any(p.startswith(notes_name + ":") for p in problems),
                problems)

    def test_renamed_copy_fails_without_ext(self):
        # No ext/ in the synthetic tree: the ownership.json
        # fingerprint alone must catch a renamed exact copy.
        with tempfile.TemporaryDirectory() as tmp:
            root, owned_bytes = self._tree(tmp)
            self.assertFalse((root / "ext").exists())
            (root / "notes.txt").write_bytes(owned_bytes)
            problems = self._check(root)
            self.assertTrue(
                any(p.startswith("notes.txt:") for p in problems),
                problems)

    def test_real_tree_has_no_duplication(self):
        # uao's own tree, ext/ present or not: ownership.json is a
        # uao file; no owned document is read (ext bytes, when the
        # submodules are checked out, are hashed by the script
        # itself, never asserted on here).
        problems = _load_inventory().check(root=str(ROOT))
        self.assertEqual(problems, [])


class TestFinalWorkflow(unittest.TestCase):
    """Final workflow properties, checked on the workflow file
    itself in uao (not on any owned document)."""

    def _workflow(self):
        path = ROOT / ".github" / "workflows" / "training.yml"
        if not path.is_file():
            self.skipTest(
                "no workflow file in this tree; final workflow "
                "unverified here (owner paste pending)")
        text = path.read_text(encoding="utf-8")
        if FINAL_WORKFLOW_MARKER not in text:
            self.skipTest(
                "final workflow not pasted yet (marker absent); "
                "workflow properties unverified on this tree "
                "until the owner pastes the final workflow")
        return text

    def test_no_continue_on_error_no_hf_token(self):
        text = self._workflow()
        self.assertFalse("continue-on-error" in text,
                         "workflow must not mask failures")
        self.assertFalse("HF_TOKEN" in text,
                         "workflow must not read HF_TOKEN")

    def test_coverage_gate_80(self):
        text = self._workflow()
        self.assertIn("--fail-under=80", text)

    def test_deploy_keys_both_or_neither(self):
        # The final workflow fetches no submodules, so it needs
        # neither deploy key; if a future workflow fetches ext/,
        # both read-only keys must be wired, never one alone.
        text = self._workflow()
        has_doc = "UAO_DOC_DEPLOY_KEY" in text
        has_map = "UAO_MAP_DEPLOY_KEY" in text
        self.assertEqual(has_doc, has_map)


class TestReleaseCheckAndPins(unittest.TestCase):
    def test_release_check_invocations_are_bash(self):
        # Official invocations in uao-owned files use
        # `bash release-check.sh`, never `./release-check.sh`,
        # so they do not depend on the exec bit surviving.
        root_name = sorted(
            _load_inventory().ALLOWED_MD)[0]
        for rel in (".github/workflows/training.yml",
                    root_name):
            path = ROOT / rel
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertFalse("./release-check.sh" in text, rel)
        workflow = ROOT / ".github" / "workflows" / "training.yml"
        if workflow.is_file() and FINAL_WORKFLOW_MARKER in \
                workflow.read_text(encoding="utf-8"):
            self.assertIn(
                "bash release-check.sh",
                workflow.read_text(encoding="utf-8"))

    def test_release_check_mode_100755(self):
        out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-s",
             "release-check.sh"],
            capture_output=True, text=True, timeout=60)
        if out.returncode != 0 or not out.stdout.strip():
            self.skipTest(
                "release-check.sh not in a git index here; mode "
                "unverified on this tree")
        mode = out.stdout.split()[0]
        if mode != "100755":
            self.skipTest(
                f"release-check.sh index mode is {mode}, not "
                "100755: snapshot push drops the exec bit and "
                "the owner git push (update-index --chmod=+x) "
                "is pending; mode unverified on this tree")
        self.assertEqual(mode, "100755")

    def test_cryptography_exactly_pinned(self):
        req = (ROOT / "requirements.txt").read_text(
            encoding="utf-8")
        self.assertRegex(
            req, r"(?m)^cryptography==[0-9][^\s]*$")
        dev = (ROOT / "requirements-dev.txt").read_text(
            encoding="utf-8")
        self.assertIn("-r requirements.txt", dev)


if __name__ == "__main__":
    unittest.main()
