"""R-10 (review break): repo-split inventory readers by full path.

Must FAIL on dd03d4b: readers() grepped the basename only, so every
same-named file (root/infra/training README) inherited one reader
list including model/dataset writers and 00_-prefixed names, and the
inventory in the plan was stale at head (4 sha256 mismatches).
Candidate path literals are built dynamically so this file does not
itself become a reader of the files it checks.
"""
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "repo_split_inventory.py")
MD = ".md"
README = "README" + MD


def load_inventory():
    spec = importlib.util.spec_from_file_location(
        "repo_split_inventory", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RepoSplitInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv = load_inventory()

    def test_root_readme_readers_exclude_same_basename(self):
        self.assertEqual(
            self.inv.readers(README),
            "scripts/repo_split_inventory.py,"
            "tests/test_audit_comprehensive_runtime.py,"
            "tests/test_audit_ed8.py,"
            "tests/test_audit_section9.py,"
            "tests/test_directive_stage3.py,"
            "tests/test_reaudit_r6.py")

    def test_nested_readme_readers_by_full_path(self):
        self.assertEqual(self.inv.readers("infra/" + README),
                         "tests/test_reaudit_r6.py")
        self.assertEqual(
            self.inv.readers("infra/ha/" + README),
            "tests/test_docs_measurement_sec11.py")
        self.assertEqual(self.inv.readers("training/" + README), "-")

    def test_prefixed_name_is_not_a_reader(self):
        self.assertEqual(
            self.inv.readers("CHANGELOG" + MD),
            "tests/test_directive_stage1.py,"
            "tests/test_docs_measurement_sec11.py")

    def _require_git_checkout(self):
        # Announced skip, justified: in a git archive copy there
        # is no index, so tracked-only is undefined and the script
        # refuses by design; these tests need a real checkout.
        if not shutil.which("git") or not os.path.exists(
                os.path.join(ROOT, ".git")):
            self.skipTest(
                "no git checkout (archive copy): tracked-only "
                "inventory undefined, script fails closed")

    def test_candidates_tracked_only(self):
        # An untracked local draft is not in the shipped tree and
        # must not enter the inventory (it reddened --verify
        # locally while the published tree had no such file);
        # a tracked doc must still be a candidate. The probe name
        # is unique and created exclusively, so it can never
        # overwrite or delete a pre-existing file.
        self._require_git_checkout()
        name = "untracked_probe_" + uuid.uuid4().hex + MD
        probe = os.path.join(ROOT, "docs", name)
        with open(probe, "x", encoding="utf-8") as fh:
            fh.write("probe\n")
        try:
            cands = self.inv.candidates()
        finally:
            os.unlink(probe)
        self.assertNotIn("docs/" + name, cands)
        self.assertIn("docs/" + "GATES" + MD, cands)

    def _make_tree(self, files, git_init=False, bogus_git=False):
        # Minimal copy: the script under test plus a plan whose rows
        # match `files` (rel -> text) exactly, readers "-".
        tmp = tempfile.mkdtemp(prefix="repo-split-")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, "scripts"))
        shutil.copy(SCRIPT, os.path.join(
            tmp, "scripts", "repo_split_inventory.py"))
        rows = []
        for rel, text in sorted(files.items()):
            path = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            digest = hashlib.sha256(text.encode()).hexdigest()
            rows.append(f"| `{rel}` | {digest} | uao-doc | - |")
        plan = os.path.join(tmp, "docs", "REPO_SPLIT_PLAN" + MD)
        os.makedirs(os.path.dirname(plan), exist_ok=True)
        with open(plan, "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
        if bogus_git:
            os.makedirs(os.path.join(tmp, ".git"))
        if git_init:
            for args in (["init", "-q"], ["add", "-A"]):
                subprocess.run(["git", "-C", tmp] + args, check=True,
                               capture_output=True)
        return tmp

    def _run_script(self, tmp, *args):
        return subprocess.run(
            [sys.executable,
             os.path.join(tmp, "scripts", "repo_split_inventory.py"),
             *args], cwd=tmp, capture_output=True, text=True)

    def test_verify_reddens_when_inventoried_file_deleted(self):
        # Reverse comparison: a plan row whose file vanished from
        # the tree must redden --verify, not silently drop out of
        # the candidate walk. A duplicate stale row must too.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        rel = "docs/" + "ALPHA" + MD
        tmp = self._make_tree({rel: "alpha\n"}, git_init=True)
        ok = self._run_script(tmp, "--verify")
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        os.unlink(os.path.join(tmp, rel))
        gone = self._run_script(tmp, "--verify")
        self.assertNotEqual(gone.returncode, 0, gone.stdout)
        self.assertIn(rel, gone.stdout)
        with open(os.path.join(tmp, rel), "w", encoding="utf-8") as fh:
            fh.write("alpha\n")
        plan = os.path.join(tmp, "docs", "REPO_SPLIT_PLAN" + MD)
        with open(plan, "a", encoding="utf-8") as fh:
            fh.write(f"| `{rel}` | {'0' * 64} | uao-doc | - |\n")
        dup = self._run_script(tmp, "--verify")
        self.assertNotEqual(dup.returncode, 0, dup.stdout)

    def test_candidates_include_non_ascii_tracked_name(self):
        # git ls-files C-quotes non-ASCII names by default; the
        # quoted spelling never matches the walk, so a tracked
        # Arabic-named doc silently left the inventory.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        rel = "docs/" + "وثيقة" + MD
        tmp = self._make_tree({rel: "نص\n"}, git_init=True)
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        self.assertIn(rel, result.stdout)
        verify = self._run_script(tmp, "--verify")
        self.assertEqual(verify.returncode, 0,
                         verify.stdout + verify.stderr)

    def test_no_git_or_broken_git_rejected_not_silent_fallback(self):
        # Tracked-only is undefined without a working git index
        # (git archive copy, broken .git): refuse loudly instead
        # of silently inventorying every file on disk.
        rel = "docs/" + "ALPHA" + MD
        for kwargs in ({}, {"bogus_git": True}):
            tmp = self._make_tree({rel: "alpha\n"}, **kwargs)
            result = self._run_script(tmp, "--verify")
            self.assertNotEqual(result.returncode, 0,
                                (kwargs, result.stdout))
            self.assertIn("git", (result.stdout + result.stderr).lower())

    def test_nested_archive_inside_parent_repo_rejected(self):
        # An archive copy nested inside a parent repo: git -C
        # <nested> ls-files answers from the PARENT index, so an
        # untracked nested tree inventories nothing and generation
        # exited rc=0 with empty output, silently. The script root
        # must be the git toplevel itself, in both modes, whether
        # or not the parent happens to track the nested files.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        rel = "docs/" + "ALPHA" + MD
        nested_src = self._make_tree({rel: "alpha\n"})
        parent = tempfile.mkdtemp(prefix="repo-split-parent-")
        self.addCleanup(shutil.rmtree, parent, True)
        subprocess.run(["git", "-C", parent, "init", "-q"],
                       check=True, capture_output=True)
        with open(os.path.join(parent, README), "w",
                  encoding="utf-8") as fh:
            fh.write("parent\n")
        subprocess.run(["git", "-C", parent, "add", "-A"],
                       check=True, capture_output=True)
        nested = os.path.join(parent, "archive-copy")
        shutil.move(nested_src, nested)
        for phase in ("untracked-in-parent", "tracked-in-parent"):
            if phase == "tracked-in-parent":
                subprocess.run(["git", "-C", parent, "add", "-A"],
                               check=True, capture_output=True)
            for args in ((), ("--verify",)):
                result = self._run_script(nested, *args)
                self.assertNotEqual(
                    result.returncode, 0,
                    (phase, args, result.stdout, result.stderr))
                self.assertIn("toplevel",
                              (result.stdout + result.stderr).lower())

    def test_untracked_probe_preserves_existing_file(self):
        # The tracked-only probe must never overwrite or delete a
        # pre-existing file at its old fixed path.
        sentinel = os.path.join(
            ROOT, "docs", "untracked" + "_probe" + MD)
        created = not os.path.exists(sentinel)
        if created:
            with open(sentinel, "x", encoding="utf-8") as fh:
                fh.write("sentinel-content\n")
        with open(sentinel, encoding="utf-8") as fh:
            before = fh.read()
        try:
            self.test_candidates_tracked_only()
            with open(sentinel, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), before)
        finally:
            if created and os.path.exists(sentinel):
                with open(sentinel, encoding="utf-8") as fh:
                    if fh.read() == before:
                        os.unlink(sentinel)

    def test_inventory_matches_tree(self):
        self._require_git_checkout()
        result = subprocess.run(
            [sys.executable, SCRIPT, "--verify"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 mismatches", result.stdout)


if __name__ == "__main__":
    unittest.main()
