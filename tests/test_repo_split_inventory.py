"""R-10 (review break): repo-split inventory readers by full path.

Must FAIL on dd03d4b: readers() grepped the basename only, so every
same-named file (root/infra/training README) inherited one reader
list including model/dataset writers and 00_-prefixed names, and the
inventory in the plan was stale at head (4 sha256 mismatches).
Candidate path literals are built dynamically; since audit
__31 DP-03 the inventory folds that construction, so this file
now honestly appears as a mentioner of the files it checks
(mention, not necessarily read -- the census in the plan is
the deletion authority).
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
            "tests/test_audit25.py,"
            "tests/test_audit_comprehensive_runtime.py,"
            "tests/test_audit_ed11.py,"
            "tests/test_audit_ed8.py,"
            "tests/test_audit_section9.py,"
            "tests/test_check_docs.py,"
            "tests/test_directive_stage3.py,"
            "tests/test_reaudit_r6.py,"
            "tests/test_repo_split_inventory.py")

    def test_nested_readme_readers_by_full_path(self):
        self.assertEqual(self.inv.readers("infra/" + README),
                         "tests/test_reaudit_r6.py,"
                         "tests/test_repo_split_inventory.py")
        self.assertEqual(
            self.inv.readers("infra/ha/" + README),
            "tests/test_docs_measurement_sec11.py,"
            "tests/test_repo_split_inventory.py")
        self.assertEqual(self.inv.readers("training/" + README),
                         "tests/test_repo_split_inventory.py")

    def test_prefixed_name_is_not_a_reader(self):
        self.assertEqual(
            self.inv.readers("CHANGELOG" + MD),
            "tests/test_directive_stage1.py,"
            "tests/test_docs_measurement_sec11.py,"
            "tests/test_repo_split_inventory.py")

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

    def test_dynamic_path_construction_still_counts_as_reader(self):
        # Audit __31 DP-03: tests built path literals dynamically
        # (a stem plus a suffix variable, a numbered f-string
        # ADR path) so they did
        # not appear as readers in the inventory that a deletion
        # decision rests on.  The inventory must see through
        # trivial concatenation and f-string templates.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        alpha = "docs/" + "ALPHA" + MD
        beta = "docs/" + "BETA-1" + MD
        tmp = self._make_tree({alpha: "alpha\n", beta: "beta\n"},
                              git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        with open(os.path.join(tmp, "tests", "test_dyn.py"),
                  "w", encoding="utf-8") as fh:
            fh.write(
                'MD = ".md"\n'
                'A = open("docs/" + "ALPHA" + MD).read()\n'
                'B = [open(f"docs/BETA-{i}" + MD).read() '
                'for i in range(1, 2)]\n')
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) == 4:
                rows[parts[0].strip("`")] = parts[3]
        self.assertIn("tests/test_dyn.py", rows.get(alpha, ""),
                      rows)
        self.assertIn("tests/test_dyn.py", rows.get(beta, ""),
                      rows)

    def test_implicit_concatenation_counts_and_whole_stem_fstring_does_not(self):
        # Reviewer break on DP-03: implicit concatenation
        # ("docs/" "GAMMA.md", which CPython's AST folds to one
        # literal) evaded the regex folder, so its file did not
        # count as a reader.  Conversely an f-string whose
        # placeholder is the whole stem (f"docs/{name}.md")
        # must not make its file a reader of every docs/*.md
        # (false positive); a stemmed template (BETA-{i})
        # still counts (previous test).  Third round: with
        # name bound to a literal in the same file the
        # placeholder resolves to exactly that doc -- reader
        # of EPSILON (the file it actually opens), still not
        # of GAMMA/DELTA.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        gamma = "docs/" + "GAMMA" + MD
        delta = "docs/" + "DELTA" + MD
        epsilon = "docs/" + "EPSILON" + MD
        tmp = self._make_tree(
            {gamma: "g\n", delta: "d\n", epsilon: "e\n"},
            git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        with open(os.path.join(tmp, "tests", "test_implicit.py"),
                  "w", encoding="utf-8") as fh:
            fh.write(
                'C = open("docs/" ' + '"GAMMA' + MD + '").read()\n'
                'D = open(("docs/"\n'
                '          "DELTA' + MD + '")).read()\n')
        with open(os.path.join(tmp, "tests", "test_whole_stem.py"),
                  "w", encoding="utf-8") as fh:
            fh.write(
                'name = "EPSILON"\n'
                'E = open(f"docs/' + "{" + "name}" + MD
                + '").read()\n')
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) == 4:
                rows[parts[0].strip("`")] = parts[3]
        self.assertIn("tests/test_implicit.py", rows.get(gamma, ""),
                      rows)
        self.assertIn("tests/test_implicit.py", rows.get(delta, ""),
                      rows)
        self.assertIn("tests/test_whole_stem.py",
                      rows.get(epsilon, ""), rows)
        self.assertNotIn("tests/test_whole_stem.py",
                         rows.get(gamma, ""), rows)
        self.assertNotIn("tests/test_whole_stem.py",
                         rows.get(delta, ""), rows)

    def test_implicit_concatenation_ast_shapes_count(self):
        # Second reviewer round: implicit concatenation shapes
        # the regex folder missed -- a comment or blank line
        # between the literals inside parentheses, a backslash
        # continuation, a plain literal followed by a
        # placeholder-free f-string, a hex-escaped slash, and
        # literal assignments the regex could not read
        # (annotated MD: str = ".md", parenthesised MD=(".md")).
        # Each shape names its own doc from its own file, so a
        # missed shape is isolated.  AST folding (CPython folds
        # implicit concatenation itself) must count them all.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        shapes = {
            "shape1": 'A = open(("docs/"  # the directory\n'
                      '          "SHAPE1' + MD + '")).read()\n',
            "shape2": 'B = open(("docs/"\n'
                      '\n'
                      '          "SHAPE2' + MD + '")).read()\n',
            "shape3": 'C = open("docs/" \\\n'
                      '         "SHAPE3' + MD + '").read()\n',
            "shape4": 'D = open("docs/" f"SHAPE4' + MD
                      + '").read()\n',
            "shape5": 'E = open("docs\\x2fSHAPE5' + MD
                      + '").read()\n',
            "shape6": 'MD: str = ".md"\n'
                      'F = open("docs/SHAPE6" + MD).read()\n',
            "shape7": 'MD = (".md")\n'
                      'G = open("docs/SHAPE7" + MD).read()\n',
            "shape8": 'H = [open("docs/SHAPE8-" f"{i}' + MD
                      + '").read() for i in range(1, 2)]\n',
        }
        docs = {}
        for name in shapes:
            stem = name.upper() + ("-1" if name == "shape8" else "")
            docs["docs/" + stem + MD] = "x\n"
        tmp = self._make_tree(docs, git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        for name, body in shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) == 4:
                rows[parts[0].strip("`")] = parts[3]
        for name in shapes:
            stem = name.upper() + ("-1" if name == "shape8" else "")
            rel = "docs/" + stem + MD
            self.assertIn("tests/test_" + name + ".py",
                          rows.get(rel, ""), (name, rows))

    def test_bytes_augassign_and_reassignment_shapes_count(self):
        # Third reviewer round on SP-05: bytes paths
        # (implicit b"docs/" b"X.md" and b"docs/" + b"X.md"),
        # augassign-built suffixes (MD = ".m"; MD += "d"),
        # and sequential reassignment after the use
        # (MD = ".md"; use; MD = ".txt") all evaded the AST
        # folder, which kept one last-wins str value per name.
        # The folder now collects every value ever assigned to
        # a name (plain assignments to a fixpoint, augassign
        # applied once in source order) and folds bytes like
        # str: a conservative overcount -- a name reused with
        # different values can make a file a reader of a doc
        # only one of its uses names -- never a missed reader.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        shapes = {
            "byte1": 'A = open(b"docs/" b"BYTE1' + MD
                     + '", "rb").read()\n',
            "byte2": 'B = open(b"docs/" + b"BYTE2' + MD
                     + '", "rb").read()\n',
            "byte3": 'P = b"docs/BYTE3' + MD + '"\n'
                     'C = open(P, "rb").read()\n',
            "byte4": 'P = b"docs/BYTE4"\n'
                     'P += b"' + MD + '"\n'
                     'D = open(P, "rb").read()\n',
            "aug1": 'MD = ".m"\nMD += "d"\n'
                    'E = open("docs/AUG1" + MD).read()\n',
            "aug2": 'P = "docs/AUG2"\nP += "' + MD + '"\n'
                    'F = open(P).read()\n',
            "aug3": 'MD = ".m"\nS = "d"\nMD += S\n'
                    'G = open("docs/AUG3" + MD).read()\n',
            "seq1": 'MD = "' + MD + '"\n'
                    'H = open("docs/SEQ1" + MD).read()\n'
                    'MD = ".txt"\n'
                    'I = open("docs/SEQ2" + MD).read()\n',
            "seq3": 'MD = ".txt"\nMD = "' + MD + '"\n'
                    'J = open("docs/SEQ3" + MD).read()\n',
        }
        docs = {"docs/" + name.upper() + MD: "x\n"
                for name in shapes}
        docs["docs/SEQ2" + MD] = "x\n"
        tmp = self._make_tree(docs, git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        for name, body in shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) == 4:
                rows[parts[0].strip("`")] = parts[3]
        for name in shapes:
            rel = "docs/" + name.upper() + MD
            self.assertIn("tests/test_" + name + ".py",
                          rows.get(rel, ""), (name, rows))

    def test_inventory_matches_tree(self):
        self._require_git_checkout()
        result = subprocess.run(
            [sys.executable, SCRIPT, "--verify"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 mismatches", result.stdout)


if __name__ == "__main__":
    unittest.main()
