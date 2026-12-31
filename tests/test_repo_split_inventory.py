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
            "scripts/post_owner_step.py,"
            "scripts/repo_split_inventory.py,"
            "tests/test_audit25.py,"
            "tests/test_audit_comprehensive_runtime.py,"
            "tests/test_audit_ed11.py,"
            "tests/test_audit_ed8.py,"
            "tests/test_audit_section9.py,"
            "tests/test_check_docs.py,"
            "tests/test_directive12.py,"
            "tests/test_directive13.py,"
            "tests/test_directive14.py,"
            "tests/test_directive15.py,"
            "tests/test_directive16.py,"
            "tests/test_directive17.py,"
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
                         "tests/test_directive12.py,"
                         "tests/test_repo_split_inventory.py")

    def test_prefixed_name_is_not_a_reader(self):
        self.assertEqual(
            self.inv.readers("CHANGELOG" + MD),
            "tests/test_directive14.py,"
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

    def _rows(self, tmp):
        result = self._run_script(tmp)
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)
        rows = {}
        for line in result.stdout.splitlines():
            parts = [p.strip() for p in line.strip("|").split("|")]
            if len(parts) == 4:
                rows[parts[0].strip("`")] = parts[3]
        return rows

    def test_path_division_and_composite_components_count(self):
        # Audit __32 P11-01: _ast_values folded Add/JoinedStr
        # only, so ROOT / "docs" / (N + ".md") and the literal
        # variant evaded the census while Path(ROOT, "docs",
        # N + ".md") was caught -- the dominant spelling in
        # this repo is Path division.  Adjacent spellings of
        # the same capability are pinned too: join/Path with
        # composite components, an intermediate variable for
        # the partial path, joinpath, str.join, % and .format
        # with known values, conditional/walrus/augassign
        # partial paths, import aliases, with_suffix/with_name.
        # Negative controls: an unknown directory must not
        # make its file a reader of the docs/ file or the
        # root file it merely names a component of.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        shapes = {
            "div1": 'N = "DIV1"\n'
                    'A = open(ROOT / "docs" / (N + ".md"))\n',
            "div2": 'A = open(ROOT / "docs" / ("DIV2" + ".md"))\n',
            "div3": 'from pathlib import Path\n'
                    'A = open(Path("docs") / ("DIV3" + ".md"))\n',
            "join1": 'import os\nN = "JOIN1"\n'
                     'A = open(os.path.join(ROOT, "docs", N + ".md"))\n',
            "join2": 'import os\n'
                     'A = open(os.path.join("docs", "JOIN2" + ".md"))\n',
            "path1": 'from pathlib import Path\nN = "PATH1"\n'
                     'A = open(Path(ROOT, "docs", N + ".md"))\n',
            "path2": 'from pathlib import Path\nN = "PATH2"\n'
                     'A = open(Path("docs", N + ".md"))\n',
            "mid1": 'N = "MID1"\np = ROOT / "docs"\n'
                    'A = open(p / (N + ".md"))\n',
            "mid2": 'import os\nN = "MID2"\n'
                    'p = os.path.join(ROOT, "docs")\n'
                    'A = open(os.path.join(p, N + ".md"))\n',
            "mid3": 'from pathlib import Path\nN = "MID3"\n'
                    'p = Path(ROOT, "docs")\n'
                    'A = open(p / (N + ".md"))\n',
            "jpath1": 'N = "JPATH1"\n'
                      'A = open(ROOT.joinpath("docs", N + ".md"))\n',
            "jpath2": 'N = "JPATH2"\n'
                      'A = open((ROOT / "docs").joinpath(N + ".md"))\n',
            "strjoin": 'N = "STRJOIN"\n'
                       'A = open("/".join(["docs", N + ".md"]))\n',
            "percent": 'N = "PERCENT"\n'
                       'A = open("docs/%s.md" % N)\n',
            "format1": 'N = "FORMAT1"\n'
                       'A = open("docs/{}.md".format(N))\n',
            "ifexp": 'N = "IFEXP"\n'
                     'p = ROOT / "docs" if FLAG else ROOT / "docs"\n'
                     'A = open(p / (N + ".md"))\n',
            "walrus": 'N = "WALRUS"\n'
                      'A = open((p := ROOT / "docs") / (N + ".md"))\n',
            "augdiv": 'N = "AUGDIV"\np = ROOT\np /= "docs"\n'
                      'A = open(p / (N + ".md"))\n',
            "alias1": 'from os.path import join as j\nN = "ALIAS1"\n'
                      'A = open(j(ROOT, "docs", N + ".md"))\n',
            "alias2": 'from pathlib import Path as P\nN = "ALIAS2"\n'
                      'A = open(P(ROOT, "docs", N + ".md"))\n',
            "alias3": 'from pathlib import Path\nP = Path\n'
                      'N = "ALIAS3"\n'
                      'A = open(P(ROOT, "docs", N + ".md"))\n',
            "alias4": 'import os\nj = os.path.join\nN = "ALIAS4"\n'
                      'A = open(j(ROOT, "docs", N + ".md"))\n',
            "suffix1": 'from pathlib import Path\n'
                       'A = open(Path(ROOT, "docs", "SUFFIX1")'
                       '.with_suffix(".md"))\n',
            "wname1": 'from pathlib import Path\nN = "WNAME1"\n'
                      'A = open(Path(ROOT, "docs", "x.txt")'
                      '.with_name(N + ".md"))\n',
            "tpl1": 'A = [open(ROOT / "docs" / f"TPL1-{i}.md") '
                    'for i in range(1, 2)]\n',
            "tpl2": 'import os\n'
                    'A = [open(os.path.join(ROOT, "docs", '
                    'f"TPL2-{i}.md")) for i in range(1, 2)]\n',
        }
        negatives = {
            "neg1": ('docs/NEG1' + MD,
                     'A = open(MODEL / "docs" / "NEG1' + MD + '")\n'),
            "neg2": ('docs/NEG2' + MD,
                     'import os\nA = open(os.path.join('
                     'MODEL, "docs", "NEG2' + MD + '"))\n'),
            "neg3": ('docs/NEG3' + MD,
                     'from pathlib import Path\n'
                     'A = open(Path(MODEL, "docs", "NEG3'
                     + MD + '"))\n'),
            "neg4": ('docs/NEG4' + MD,
                     'p = ROOT / "other"\n'
                     'A = open(p / "NEG4' + MD + '")\n'),
            "neg5": ('ROOTDOC' + MD,
                     'A = open(MODEL / "ROOTDOC' + MD + '")\n'),
            "neg6": ('ROOTDOC' + MD,
                     'from pathlib import Path\n'
                     'A = open(Path(MODEL, "ROOTDOC' + MD + '"))\n'),
            "neg7": ('ROOTDOC' + MD,
                     'import os\nA = open(os.path.join('
                     'MODEL, "ROOTDOC' + MD + '"))\n'),
            "neg8": ('ROOTDOC' + MD,
                     'p = ROOT / "docs"\n'
                     'A = open(p / "ROOTDOC' + MD + '")\n'),
        }
        docs = {}
        for name in shapes:
            stem = name.upper() + ("-1" if name.startswith("tpl")
                                   else "")
            docs["docs/" + stem + MD] = "x\n"
        for rel, _ in negatives.values():
            docs[rel] = "x\n"
        tmp = self._make_tree(docs, git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        for name, body in shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        for name, (_, body) in negatives.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        rows = self._rows(tmp)
        for name in shapes:
            stem = name.upper() + ("-1" if name.startswith("tpl")
                                   else "")
            rel = "docs/" + stem + MD
            self.assertIn("tests/test_" + name + ".py",
                          rows.get(rel, ""), (name, rows))
        for name, (rel, _) in negatives.items():
            self.assertNotIn("tests/test_" + name + ".py",
                             rows.get(rel, ""), (name, rows))

    def test_fstring_constant_placeholder_counts(self):
        # Audit __32 P11-02: the _ast_values docstring promises
        # an f-string whose placeholders all resolve to known
        # values folds; a constant placeholder is a known
        # value.  Pinned in every spelling: single/double
        # quotes inside, a bound name, !s conversion, :s
        # format spec, a nested f-string, and as a Path
        # division component.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        shapes = {
            "fs1": "A = open(f\"docs/{'FS1'}.md\")\n",
            "fs2": 'A = open(f\'docs/{"FS2"}.md\')\n',
            "fs3": 'X = "FS3"\nA = open(f"docs/{X}.md")\n',
            "fs4": "A = open(f\"docs/{'FS4'!s}.md\")\n",
            "fs5": "A = open(f\"docs/{'FS5':s}.md\")\n",
            "fs6": "A = open(f\"docs/{f'FS6'}.md\")\n",
            "fs7": "A = open(ROOT / \"docs\" / f\"{'FS7'}.md\")\n",
            "fs8": "A = open(f\"{'docs'}/{'FS8'}.md\")\n",
        }
        docs = {"docs/" + name.upper() + MD: "x\n"
                for name in shapes}
        tmp = self._make_tree(docs, git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        for name, body in shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        rows = self._rows(tmp)
        for name in shapes:
            rel = "docs/" + name.upper() + MD
            self.assertIn("tests/test_" + name + ".py",
                          rows.get(rel, ""), (name, rows))

    def test_reviewer_break_round_shapes(self):
        # Independent reviewer breaks on the P11-01/P11-02
        # remediation: (1) unbound Path.joinpath(ROOT, ...) and
        # ROOT/"docs"/".."/file were hidden by the blanking
        # (counted before, not after); (3) "%s/docs/X" % MODEL
        # and "{}/docs/X".format(MODEL) became false positives
        # via the leading-placeholder strip; (4) attribute
        # constructors pathlib.Path/PurePath/PurePosixPath with
        # composite components evaded; (5) literal bindings via
        # a default argument, a for/comprehension over a literal
        # list, with_suffix/with_name templates, and a nested
        # constant f-string format spec evaded; (6) a shadowed
        # ROOT/Path/join (parameter, ROOT = MODEL, local def)
        # created false positives.  Each shape names its own
        # synthetic doc from its own file; failures are
        # collected so one run shows every missed/false shape.
        if not shutil.which("git"):
            self.skipTest("git binary absent: cannot build fixture")
        shapes = {
            "uj1": 'from pathlib import Path\nN = "UJ1"\n'
                   'A = open(Path.joinpath(ROOT, "docs", N + ".md"))\n',
            "uj2": 'import pathlib\n'
                   'A = open(pathlib.Path.joinpath(ROOT, "docs", '
                   '"UJ2' + MD + '"))\n',
            "uj3": 'from pathlib import PurePath\nN = "UJ3"\n'
                   'A = open(PurePath.joinpath(ROOT, "docs", '
                   'N + ".md"))\n',
            "dd1": 'A = open(ROOT / "docs" / ".." / "DD1' + MD + '")\n',
            "dd2": 'A = open(ROOT / "docs" / "sub" / ".." / ".." / '
                   '"DD2' + MD + '")\n',
            "dd3": 'A = open(ROOT / "docs" / ".." / "docs" / "DD3'
                   + MD + '")\n',
            "dd4": 'A = open(ROOT / "." / "docs" / "." / "DD4'
                   + MD + '")\n',
            "pospct": 'A = open("%s/docs/POSPCT-%s' + MD
                      + '" % (ROOT, i))\n',
            "posfmt": 'A = open("{}/docs/POSFMT-{}' + MD
                      + '".format(ROOT, i))\n',
            "pospct2": 'A = open("%s/docs/POSPCT2-%s' + MD
                       + '" % ("", i))\n',
            "posfmt2": 'A = open("{}/docs/POSFMT2-{}' + MD
                       + '".format(".", i))\n',
            "posfs": 'A = open(f"{ROOT}/docs/POSFS-{i}' + MD + '")\n',
            "attr1": 'import pathlib\nN = "ATTR1"\n'
                     'A = open(pathlib.Path(ROOT, "docs", N + ".md"))\n',
            "attr2": 'import pathlib\nN = "ATTR2"\n'
                     'A = open(pathlib.Path(ROOT, "docs", f"{N}.md"))\n',
            "attr3": 'from pathlib import PurePath\nN = "ATTR3"\n'
                     'A = open(PurePath(ROOT, "docs", N + ".md"))\n',
            "attr4": 'from pathlib import PurePosixPath as PPP\n'
                     'N = "ATTR4"\n'
                     'A = open(PPP(ROOT, "docs", N + ".md"))\n',
            "attr5": 'import pathlib\n'
                     'A = [open(pathlib.PurePosixPath(ROOT, "docs", '
                     'f"ATTR5-{i}.md")) for i in range(1, 2)]\n',
            "attr6": 'import pathlib\nP = pathlib.Path\nN = "ATTR6"\n'
                     'A = open(P(ROOT, "docs", N + ".md"))\n',
            "def1": 'def f(d="docs"):\n'
                    '    return open(ROOT / d / "DEF1' + MD + '")\n',
            "def2": 'def f(d="docs"):\n'
                    '    return open(f"{d}/DEF2' + MD + '")\n',
            "for1": 'for d in ["docs"]:\n'
                    '    A = open(ROOT / d / "FOR1' + MD + '")\n',
            "comp1": 'A = [open(ROOT / d / "COMP1' + MD + '") '
                     'for d in ["docs"]]\n',
            "suftpl": 'A = [open((ROOT / "docs" / f"SUFTPL-{i}.txt")'
                      '.with_suffix(".md")) for i in range(1, 2)]\n',
            "wntpl": 'A = [open((ROOT / "docs" / "x.txt")'
                     '.with_name(f"WNTPL-{i}.md")) '
                     'for i in range(1, 2)]\n',
            "nest1": "A = open(f\"docs/{'NEST1':>{5}}.md\")\n",
            "nest2": 'A = open(ROOT / "docs" / f"{\'NEST2\':>{5}}.md")\n',
            "sh5": 'ROOT = Path(__file__).resolve().parent\n'
                   'A = open(ROOT / "docs" / "SH5' + MD + '")\n',
            # Second reviewer round, break 1: the ORDINARY
            # (non-template) leading-placeholder forms were
            # missed -- the folded value /docs/X.md (or
            # ./docs/X.md) is blocked by the pattern
            # lookbehind and the abstract template has no {}
            # left to add.  Only template forms with a second
            # placeholder and f-strings counted.  Their
            # absence from this shapes test is why it passed.
            "ord1": 'A = open("%s/docs/ORD1' + MD + '" % ROOT)\n',
            "ord2": 'A = open("%s/docs/ORD2' + MD + '" % "")\n',
            "ord3": 'A = open("%s/docs/ORD3' + MD + '" % ".")\n',
            "ord4": 'A = open("%(m)s/docs/ORD4' + MD
                    + '" % {"m": ROOT})\n',
            "ord5": 'A = open("{}/docs/ORD5' + MD
                    + '".format(ROOT))\n',
            "ord6": 'A = open("{}/docs/ORD6' + MD
                    + '".format(""))\n',
            "ord7": 'A = open("{}/docs/ORD7' + MD
                    + '".format("."))\n',
            "ord8": 'N = "ORD8"\n'
                    'A = open("%s/docs/%s' + MD + '" % (ROOT, N))\n',
            "ord9": 'N = "ORD9"\n'
                    'A = open("{}/docs/{}' + MD
                    + '".format(ROOT, N))\n',
            "ord10": 'A = open("{m}/docs/ORD10' + MD
                     + '".format(m=ROOT))\n',
            "ord11": 'A = open("{0}/docs/ORD11' + MD
                     + '".format(ROOT))\n',
            "ord12": 'A = open(f"{ROOT}/docs/ORD12' + MD + '")\n',
            # Second reviewer round, break 3: BoolOp did not
            # fold (IfExp did), a lambda default did not bind
            # (a def default did), and a nested f-string
            # format spec naming a bound int variable evaded
            # (a constant spec counted).
            "bool1": 'A = open((root or ROOT) / "docs" / "BOOL1'
                     + MD + '")\n',
            "bool2": 'A = open((ROOT or root) / "docs" / "BOOL2'
                     + MD + '")\n',
            "bool3": 'A = open(ROOT / (d or "docs") / "BOOL3'
                     + MD + '")\n',
            "bool4": 'A = open(ROOT / ("docs" or d) / "BOOL4'
                     + MD + '")\n',
            "bool5": 'N = "BOOL5"\n'
                     'A = open((root or ROOT) / "docs" / (N + ".md"))\n',
            "bool6": 'p = (root or ROOT) / "docs"\n'
                     'A = open(p / "BOOL6' + MD + '")\n',
            "booltpl": 'A = [open(ROOT / "docs" / '
                       '(f"BOOLTPL-{i}' + MD + '" or "x")) '
                       'for i in range(1, 2)]\n',
            "lam1": 'A = (lambda d="docs": open(ROOT / d / "LAM1'
                    + MD + '"))()\n',
            "lam2": 'A = (lambda d="docs": open(f"{d}/LAM2'
                    + MD + '"))()\n',
            "nestw1": "W = 3\nA = open(f\"docs/{'NESTW1':>{W}}"
                      ".md\")\n",
            "nw2": "W = 3\nA = open(f\"docs/{'NW2':>{W}}"
                      ".md\")\n",
            "nestw3": "def f(W=3):\n"
                      "    return open(f\"docs/{'NESTW3':>{W}}"
                      ".md\")\n",
            # Second reviewer round, break 4: attribute
            # constructors are restricted to known module
            # bases (pathlib for Path family, os.path /
            # posixpath / ntpath for join) and their import
            # or assignment aliases.  os.sep.join over a
            # list with a bound-name composite component
            # counts by regex folding (disclosure corrected
            # to say so; it was claimed to evade).
            "mod1": 'import pathlib as pl\nN = "MOD1"\n'
                    'A = open(pl.Path(ROOT, "docs", N + ".md"))\n',
            "mod2": 'import os.path as osp\nN = "MOD2"\n'
                    'A = open(osp.join(ROOT, "docs", N + ".md"))\n',
            "mod3": 'import posixpath\nN = "MOD3"\n'
                    'A = open(posixpath.join(ROOT, "docs", '
                    'N + ".md"))\n',
            "mod4": 'import ntpath as nt\nN = "MOD4"\n'
                    'A = open(nt.join(ROOT, "docs", N + ".md"))\n',
            "mod5": 'from os import path as osp\nN = "MOD5"\n'
                    'A = open(osp.join(ROOT, "docs", N + ".md"))\n',
            "mod6": 'import pathlib\nN = "MOD6"\n'
                    'A = open(pathlib.PurePath(ROOT, "docs", '
                    'N + ".md"))\n',
            "mod7": 'import pathlib\npl = pathlib\nN = "MOD7"\n'
                    'A = open(pl.Path(ROOT, "docs", N + ".md"))\n',
            "mod8": 'import os\nosp = os.path\nN = "MOD8"\n'
                    'A = open(osp.join(ROOT, "docs", N + ".md"))\n',
            "mod9": 'import os\nN = "MOD9"\n'
                    'A = open(os.sep.join(["docs", N + ".md"]))\n',
            "mod10": 'import os as o\nN = "MOD10"\n'
                     'A = open(o.path.join(ROOT, "docs", '
                     'N + ".md"))\n',
            "mod11": 'import os\n'
                     'A = open(os.sep.join(["docs", "MOD11'
                     + MD + '"]))\n',
            # Third reviewer round, break 1: no ./ or //
            # normalization -- the literal "./docs/X.md"
            # itself, "docs//X.md", a "./" leader in every
            # spelling, and a double slash after a known
            # leader all evaded.  ./ at the start of a
            # root-relative path is the root; // after a
            # known leader is a redundant separator.
            "dot1": 'A = open("./docs/DOT1' + MD + '")\n',
            "dot2": 'A = open("docs//DOT2' + MD + '")\n',
            "dot3": 'A = open("%s/docs/DOT3' + MD + '" % "./")\n',
            "dot4": 'A = open("{}/docs/DOT4' + MD
                    + '".format("./"))\n',
            "dot5": 'A = open("{m}/docs/DOT5' + MD
                    + '".format_map({"m": "./"}))\n',
            "dot6": 'd = "./"\nA = open(f"{d}/docs/DOT6'
                    + MD + '")\n',
            "dot7": "A = open(f\"{'./'}/docs/DOT7" + MD + '")\n',
            "dot8": 'A = open("./%s/docs/DOT8' + MD + '" % "")\n',
            "dot9": 'A = open("%s//docs/DOT9' + MD + '" % ROOT)\n',
            "dot10": 'A = open("{}//docs/DOT10' + MD
                     + '".format(ROOT))\n',
            "dot11": 'A = open("{m}//docs/DOT11' + MD
                     + '".format_map({"m": ROOT}))\n',
            "dot12": 'A = open(f"{ROOT}//docs/DOT12' + MD + '")\n',
            "dot13": 'N = "DOT13"\n'
                     'A = open("%s//docs/%s' + MD
                     + '" % (ROOT, N))\n',
            "dot14tpl": 'A = open("%s//docs/DOT14TPL-%s' + MD
                        + '" % (ROOT, i))\n',
            "dot15tpl": 'A = open("%s/docs/DOT15TPL-%s' + MD
                        + '" % ("./", i))\n',
            "dot16tpl": 'd = "./"\n'
                        'A = open(f"{d}/docs/DOT16TPL-{i}'
                        + MD + '")\n',
            "dot17tpl": 'A = open(f"./docs/DOT17TPL-{i}'
                        + MD + '")\n',
            "dot18tpl": 'A = open(f"docs//DOT18TPL-{i}'
                        + MD + '")\n',
            "dot19": 'A = open("./" + "docs/DOT19' + MD + '")\n',
            "dot20": 'A = open("docs/" + "/DOT20' + MD + '")\n',
            "dot21": 'p = "./docs"\nA = open(p + "/DOT21'
                     + MD + '")\n',
            "dotroot": 'A = open("./DOTROOT' + MD + '")\n',
            # Third reviewer round, break 2: the format_map
            # TEMPLATE form evaded (ordinary format_map
            # counted), and modules was not passed in the
            # % and format_map paths, so an aliased
            # constructor inside them evaded.
            "fm1tpl": 'A = open("{m}/docs/FM1TPL-{i}' + MD
                      + '".format_map({"m": ROOT}))\n',
            "fm2": 'import pathlib as pl\n'
                   'A = open("%s/docs/FM2' + MD
                   + '" % pl.Path(ROOT))\n',
            "fm3": 'import pathlib as pl\n'
                   'A = open("{m}/docs/FM3' + MD
                   + '".format_map({"m": pl.Path(ROOT)}))\n',
            "fm4tpl": 'import pathlib as pl\n'
                      'A = open("{m}/docs/FM4TPL-{i}' + MD
                      + '".format_map({"m": pl.Path(ROOT)}))\n',
            "fm5": 'import os.path as osp\n'
                   'A = open("%s/docs/FM5' + MD
                   + '" % osp.join(ROOT))\n',
            "fm6tpl": 'A = open("{m}/docs/FM6TPL-{i}' + MD
                      + '".format_map({"m": "./"}))\n',
            "fm7": 'N = "FM7"\n'
                   'A = open("{m}/docs/{n}' + MD
                   + '".format_map({"m": ROOT, "n": N}))\n',
            # Third reviewer round, break 3: reassigning a
            # module alias from MODEL to a known module
            # killed the constructor for good (the
            # shadowing sweep nulled the alias because one
            # assignment was not a known module).  Collect-
            # all, like every other name in this tool: any
            # known-module binding makes the alias known;
            # a later MODEL assignment is then a disclosed
            # overcount (re5), never a missed reader.
            "re1": 'pl = MODEL\npl = pathlib\nN = "RE1"\n'
                   'A = open(pl.Path(ROOT, "docs", N + ".md"))\n',
            "re2": 'osp = MODEL\nosp = os.path\nN = "RE2"\n'
                   'A = open(osp.join(ROOT, "docs", N + ".md"))\n',
            "re3": 'pl = MODEL\nimport pathlib as pl\n'
                   'N = "RE3"\n'
                   'A = open(pl.Path(ROOT, "docs", N + ".md"))\n',
            "re4": 'osp = MODEL\nimport os.path as osp\n'
                   'N = "RE4"\n'
                   'A = open(osp.join(ROOT, "docs", N + ".md"))\n',
            "re5": 'import pathlib as pl\npl = MODEL\n'
                   'N = "RE5"\n'
                   'A = open(pl.Path(ROOT, "docs", N + ".md"))\n',
            "re6": 'o = MODEL\no = os\nN = "RE6"\n'
                   'A = open(o.path.join(ROOT, "docs", '
                   'N + ".md"))\n',
            # Third reviewer round, break 4: a nested
            # f-string format spec whose width default is
            # a bound int VARIABLE (W0 = 3; def f(W=W0),
            # lambda twin) evaded -- int bindings only
            # read literal defaults.
            "wv1": "W0 = 3\ndef f(W=W0):\n"
                   "    return open(f\"docs/{'WV1':>{W}}"
                   ".md\")\n",
            "wv2": "W0 = 3\n"
                   "A = (lambda W=W0: open("
                   "f\"docs/{'WV2':>{W}}.md\"))()\n",
            "wv3": "W0 = 3\nW = W0\n"
                   "A = open(f\"docs/{'WV3':>{W}}.md\")\n",
            "wv4": "W0 = 2\ndef f(W=W0 + 1):\n"
                   "    return open(f\"docs/{'WV4':>{W}}"
                   ".md\")\n",
            # Fourth reviewer round, break 1: an UNALIASED
            # known-module import recorded no known
            # binding, so a MODEL reassignment on either
            # side of it nulled the module and the reader
            # was missed (aliased imports counted); a bare
            # imported constructor likewise had no known
            # binding and Path = MODEL deleted it.
            # Collect-all: any known binding keeps the
            # name known; a later MODEL binding is the
            # disclosed overcount, never a missed reader.
            "ua1": 'pathlib = MODEL\nimport pathlib\n'
                   'N = "UA1"\n'
                   'A = open(pathlib.Path(ROOT, "docs", '
                   'N + ".md"))\n',
            "ua2": 'os = MODEL\nimport os\nN = "UA2"\n'
                   'A = open(os.path.join(ROOT, "docs", '
                   'N + ".md"))\n',
            "ua3": 'os = MODEL\nimport os.path\nN = "UA3"\n'
                   'A = open(os.path.join(ROOT, "docs", '
                   'N + ".md"))\n',
            "ua4": 'posixpath = MODEL\nimport posixpath\n'
                   'N = "UA4"\n'
                   'A = open(posixpath.join(ROOT, "docs", '
                   'N + ".md"))\n',
            "ua5": 'ntpath = MODEL\nimport ntpath\n'
                   'N = "UA5"\n'
                   'A = open(ntpath.join(ROOT, "docs", '
                   'N + ".md"))\n',
            "ua6": 'pathlib = MODEL\nimport pathlib\n'
                   'N = "UA6"\n'
                   'A = open(pathlib.Path.joinpath(ROOT, '
                   '"docs", N + ".md"))\n',
            "ua7": 'import pathlib\nN = "UA7"\n'
                   'A = open(pathlib.Path(ROOT, "docs", '
                   'N + ".md"))\npathlib = MODEL\n',
            "ua8": 'import os\nN = "UA8"\n'
                   'A = open(os.path.join(ROOT, "docs", '
                   'N + ".md"))\nos = MODEL\n',
            "ua9": 'from pathlib import Path\nN = "UA9"\n'
                   'A = open(Path(ROOT, "docs", N + ".md"))\n'
                   'Path = MODEL\n',
            "ua10": 'from os.path import join\nN = "UA10"\n'
                    'A = open(join(ROOT, "docs", N + ".md"))\n'
                    'join = MODEL\n',
            "ua11": 'from pathlib import PurePath\n'
                    'N = "UA11"\n'
                    'A = open(PurePath(ROOT, "docs", '
                    'N + ".md"))\nPurePath = MODEL\n',
            "ua12": 'Path = MODEL\nfrom pathlib import Path\n'
                    'N = "UA12"\n'
                    'A = open(Path(ROOT, "docs", N + ".md"))\n',
            "ua13": 'join = MODEL\nfrom os.path import join\n'
                    'N = "UA13"\n'
                    'A = open(join(ROOT, "docs", N + ".md"))\n',
            "ua14": 'import posixpath\nN = "UA14"\n'
                    'A = open(posixpath.join(ROOT, "docs", '
                    'N + ".md"))\nposixpath = MODEL\n',
            "ua15": 'from pathlib import Path\nN = "UA15"\n'
                    'A = open(Path(ROOT, "docs", N + ".md"))\n'
                    'def Path(*a):\n    return a[0]\n',
            "ua16": 'import pathlib\nN = "UA16"\n'
                    'A = open(pathlib.Path(ROOT, "docs", '
                    'N + ".md"))\n'
                    'def pathlib():\n    return MODEL\n',
            "ua17": 'import pathlib\nP = pathlib.Path\n'
                    'N = "UA17"\n'
                    'A = open(P(ROOT, "docs", N + ".md"))\n'
                    'P = MODEL\n',
            "ua18": 'import pathlib\nPath = pathlib.Path\n'
                    'N = "UA18"\n'
                    'A = open(Path(ROOT, "docs", N + ".md"))\n'
                    'Path = MODEL\n',
            # Final reviewer round, escape 1: a star
            # import from a known module recorded no
            # known binding, so a MODEL reassignment (or
            # a def) of the bare constructor on either
            # side of it nulled the name and the reader
            # was missed, while the same use with no
            # reassignment and the named-import twin
            # counted.  The star import binds the
            # module's bare constructors (pathlib: the
            # Path family; os.path/posixpath/ntpath:
            # join) as known bindings, collect-all.
            "st1": 'from pathlib import *\nN = "ST1"\n'
                   'A = open(Path(ROOT, "docs", N + ".md"))\n'
                   'Path = MODEL\n',
            "st2": 'from pathlib import *\nN = "ST2"\n'
                   'A = open(Path(ROOT, "docs", N + ".md"))\n'
                   'def Path(*a):\n    return a[0]\n',
            "st3": 'from pathlib import *\nN = "ST3"\n'
                   'A = open(PurePath(ROOT, "docs", '
                   'N + ".md"))\nPurePath = MODEL\n',
            "st4": 'from os.path import *\nN = "ST4"\n'
                   'A = open(join(ROOT, "docs", N + ".md"))\n'
                   'join = MODEL\n',
            "st5": 'Path = MODEL\nfrom pathlib import *\n'
                   'N = "ST5"\n'
                   'A = open(Path(ROOT, "docs", N + ".md"))\n',
            "st6": 'from posixpath import *\nN = "ST6"\n'
                   'A = open(join(ROOT, "docs", N + ".md"))\n'
                   'join = MODEL\n',
            "st7": 'from ntpath import *\nN = "ST7"\n'
                   'A = open(join(ROOT, "docs", N + ".md"))\n'
                   'join = MODEL\n',
            "st8": 'from pathlib import *\nN = "ST8"\n'
                   'A = open(PosixPath(ROOT, "docs", '
                   'N + ".md"))\nPosixPath = MODEL\n',
            "st9": 'from pathlib import *\nN = "ST9"\n'
                   'A = open(PurePosixPath(ROOT, "docs", '
                   'N + ".md"))\nPurePosixPath = MODEL\n',
            "st10": 'from pathlib import *\nN = "ST10"\n'
                    'A = open(WindowsPath(ROOT, "docs", '
                    'N + ".md"))\nWindowsPath = MODEL\n',
            "st11": 'from pathlib import *\nN = "ST11"\n'
                    'A = open(PureWindowsPath(ROOT, "docs", '
                    'N + ".md"))\nPureWindowsPath = MODEL\n',
            "st12": 'join = MODEL\nfrom os.path import *\n'
                    'N = "ST12"\n'
                    'A = open(join(ROOT, "docs", N + ".md"))\n',
            "st13": 'from os.path import *\nN = "ST13"\n'
                    'A = open(join(ROOT, "docs", N + ".md"))\n'
                    'def join(*a):\n    return a[0]\n',
            # Fourth reviewer round, secondary: an
            # f-string template with a literal .. segment
            # evaded while its concat/%/.format twins
            # counted (their format string is a constant
            # whose normalized variant folds; the
            # f-string template was never normalized),
            # and shell docs/./X / a/../docs/X evaded
            # (no AST folder, the mention pattern alone).
            "ddtpl1": 'A = open(f"a/../docs/DDTPL1-{i}'
                      + MD + '")\n',
            "ddtpl2": 'A = open(f"docs/../docs/DDTPL2-{i}'
                      + MD + '")\n',
            "ddtpl3": 'A = open(f"docs/./DDTPL3-{i}'
                      + MD + '")\n',
            "ddn1": 'N = "DDN1"\n'
                    'A = open(f"a/../docs/{N}.md")\n',
            "ddtpl4": 'A = open(f"a/b/../../docs/DDTPL4-{i}'
                      + MD + '")\n',
        }
        # Break 1, non-Python: the mention pattern itself
        # must accept ./ and // (shell has no AST folder).
        shell_shapes = {
            "shdot1": "cat ./docs/SHDOT1" + MD + "\n",
            "shdot2": "cat docs//SHDOT2" + MD + "\n",
            "shdd1": "cat docs/./SHDD1" + MD + "\n",
            "shdd2": "cat a/../docs/SHDD2" + MD + "\n",
            "shdd3": "cat a/b/../../docs/SHDD3" + MD + "\n",
            "shdd4": "cat docs/../SHDD4" + MD + "\n",
        }
        shell_negatives = {
            "negsh1": ("docs/NEGSH1" + MD,
                       "cat /docs/NEGSH1" + MD + "\n"),
            "negsh2": ("docs/NEGSH2" + MD,
                       "cat ../docs/NEGSH2" + MD + "\n"),
            "negsh3": ("docs/NEGSH3" + MD,
                       "cat other/docs/NEGSH3" + MD + "\n"),
            "negsh4": ("docs/NEGSH4" + MD,
                       "cat $MODEL/../docs/NEGSH4" + MD + "\n"),
            "negsh5": ("docs/NEGSH5" + MD,
                       "cat a/../../docs/NEGSH5" + MD + "\n"),
            "negsh6": ("docs/NEGSH6" + MD,
                       "cat other/./docs/NEGSH6" + MD + "\n"),
            "negsh7": ("docs/NEGSH7" + MD,
                       "cat ${MODEL}/../docs/NEGSH7" + MD
                       + "\n"),
        }
        negatives = {
            "negj1": ('docs/NEGJ1' + MD,
                      'A = open(MODEL.joinpath("docs", "NEGJ1'
                      + MD + '"))\n'),
            "negj2": ('docs/NEGJ2' + MD,
                      'from pathlib import Path\n'
                      'A = open(Path.joinpath(MODEL, "docs", "NEGJ2'
                      + MD + '"))\n'),
            "negdd1": ('NEGDD1' + MD,
                       'A = open(ROOT / ".." / "NEGDD1' + MD + '")\n'),
            "negdd2": ('NEGDD2' + MD,
                       'p = MODEL / "docs"\n'
                       'A = open(p / ".." / "NEGDD2' + MD + '")\n'),
            "negdd3": ('docs/NEGDD3' + MD,
                       'A = open(ROOT / "docs" / sub / ".." / "NEGDD3'
                       + MD + '")\n'),
            "negpct": ('docs/NEGPCT' + MD,
                       'A = open("%s/docs/NEGPCT' + MD + '" % MODEL)\n'),
            "negfmt": ('docs/NEGFMT' + MD,
                       'A = open("{}/docs/NEGFMT' + MD
                       + '".format(MODEL))\n'),
            "negfs": ('docs/NEGFS' + MD,
                      'A = open(f"{MODEL}/docs/NEGFS' + MD + '")\n'),
            "negpct2": ('docs/NEGPCT2' + MD,
                        'A = open("%s/docs/NEGPCT2' + MD
                        + '" % (MODEL,))\n'),
            "negfmt2": ('docs/NEGFMT2' + MD,
                        'A = open("{0}/docs/NEGFMT2' + MD
                        + '".format(MODEL))\n'),
            "negfmt3": ('docs/NEGFMT3' + MD,
                        'A = open("{d}/docs/NEGFMT3' + MD
                        + '".format(d=MODEL))\n'),
            "negpct3": ('docs/NEGPCT3-1' + MD,
                        'A = open("%s/docs/NEGPCT3-%s' + MD
                        + '" % (MODEL, i))\n'),
            "negfmt4": ('docs/NEGFMT4-1' + MD,
                        'A = open("{}/docs/NEGFMT4-{}' + MD
                        + '".format(MODEL, i))\n'),
            "negfs2": ('docs/NEGFS2-1' + MD,
                       'A = open(f"{MODEL}/docs/NEGFS2-{i}' + MD
                       + '")\n'),
            "negattr1": ('docs/NEGATTR1' + MD,
                         'import pathlib\n'
                         'A = open(pathlib.Path(MODEL, "docs", '
                         '"NEGATTR1' + MD + '"))\n'),
            "negattr2": ('docs/NEGATTR2' + MD,
                         'from pathlib import PurePath\n'
                         'A = open(PurePath(MODEL, "docs", '
                         '"NEGATTR2' + MD + '"))\n'),
            "negdef": ('docs/NEGDEF' + MD,
                       'def f(d="other"):\n'
                       '    return open(ROOT / d / "NEGDEF'
                       + MD + '")\n'),
            "negfor": ('docs/NEGFOR' + MD,
                       'for d in ["other"]:\n'
                       '    A = open(ROOT / d / "NEGFOR' + MD + '")\n'),
            "negwn": ('docs/NEGWN-1' + MD,
                      'A = [open((MODEL / "docs" / "x.txt")'
                      '.with_name(f"NEGWN-{i}.md")) '
                      'for i in range(1, 2)]\n'),
            "negsuf": ('docs/NEGSUF-1' + MD,
                       'A = [open((MODEL / "docs" / f"NEGSUF-{i}.txt")'
                       '.with_suffix(".md")) for i in range(1, 2)]\n'),
            "sh1": ('docs/SH1' + MD,
                    'def f(ROOT):\n'
                    '    return open(ROOT / "docs" / "SH1'
                    + MD + '")\n'),
            "sh2": ('docs/SH2' + MD,
                    'ROOT = MODEL\n'
                    'A = open(ROOT / "docs" / "SH2' + MD + '")\n'),
            "sh3": ('docs/SH3' + MD,
                    'def Path(*a):\n    return a[0]\n'
                    'A = open(Path(ROOT, "docs", "SH3' + MD + '"))\n'),
            "sh4": ('docs/SH4' + MD,
                    'def join(*a):\n    return a[0]\n'
                    'A = open(join(ROOT, "docs", "SH4' + MD + '"))\n'),
            # Break 1 negatives: MODEL in every ordinary
            # spelling, and two leaders ROOT/MODEL in either
            # order, must stay uncounted.
            "negord1": ('docs/NEGORD1' + MD,
                        'A = open("{m}/docs/NEGORD1' + MD
                        + '".format(m=MODEL))\n'),
            "negord2": ('docs/NEGORD2' + MD,
                        'A = open("%(m)s/docs/NEGORD2' + MD
                        + '" % {"m": MODEL})\n'),
            "negord3": ('docs/NEGORD3' + MD,
                        'A = open("%s/%s/docs/NEGORD3' + MD
                        + '" % (ROOT, MODEL))\n'),
            "negord4": ('docs/NEGORD4' + MD,
                        'A = open("%s/%s/docs/NEGORD4' + MD
                        + '" % (MODEL, ROOT))\n'),
            "negord5": ('docs/NEGORD5' + MD,
                        'A = open("{}/{}/docs/NEGORD5' + MD
                        + '".format(ROOT, MODEL))\n'),
            "negord6": ('docs/NEGORD6' + MD,
                        'A = open("{}/{}/docs/NEGORD6' + MD
                        + '".format(MODEL, ROOT))\n'),
            "negord7": ('docs/NEGORD7' + MD,
                        'N = "NEGORD7"\n'
                        'A = open("%s/docs/%s' + MD
                        + '" % (MODEL, N))\n'),
            "negord8": ('docs/NEGORD8' + MD,
                        'N = "NEGORD8"\n'
                        'A = open("{}/docs/{}' + MD
                        + '".format(MODEL, N))\n'),
            # Break 3 negatives.
            "negbool1": ('docs/NEGBOOL1' + MD,
                         'A = open((MODEL or OTHER) / "docs" / '
                         '"NEGBOOL1' + MD + '")\n'),
            "negbool2": ('docs/NEGBOOL2' + MD,
                         'A = open(ROOT / (d or "other") / '
                         '"NEGBOOL2' + MD + '")\n'),
            "negbool3": ('docs/NEGBOOL3' + MD,
                         'A = open((ROOT or MODEL) / "docs" / '
                         '"NEGBOOL3' + MD + '")\n'),
            "neglam1": ('docs/NEGLAM1' + MD,
                        'A = (lambda d="other": open(ROOT / d / '
                        '"NEGLAM1' + MD + '"))()\n'),
            "negnestw": ('docs/NEGNESTW' + MD,
                         "W = 12\nA = open(f\"docs/"
                         "{'NEGNESTW':>{W}}.md\")\n"),
            # Break 4 negatives: any other attribute base
            # was treated as a constructor (undisclosed
            # overcount).
            "negmod1": ('docs/NEGMOD1' + MD,
                        'N = "NEGMOD1"\n'
                        'A = open(MODEL.Path(ROOT, "docs", '
                        'N + ".md"))\n'),
            "negmod2": ('docs/NEGMOD2' + MD,
                        'A = open(foo.PurePath(ROOT, "docs", '
                        '"NEGMOD2' + MD + '"))\n'),
            "negmod3": ('docs/NEGMOD3' + MD,
                        'N = "NEGMOD3"\n'
                        'A = open(MODEL.join(ROOT, "docs", '
                        'N + ".md"))\n'),
            "negmod4": ('docs/NEGMOD4' + MD,
                        'A = open(MODEL.join("docs", "NEGMOD4'
                        + MD + '"))\n'),
            "negmod5": ('docs/NEGMOD5' + MD,
                        'A = open(MODEL.Path(ROOT, "docs", '
                        '"NEGMOD5' + MD + '"))\n'),
            "negmod6": ('docs/NEGMOD6' + MD,
                        'A = open(foo.join("docs", "NEGMOD6'
                        + MD + '"))\n'),
            "negmod7": ('docs/NEGMOD7' + MD,
                        'import pathlib\n'
                        'A = open(pathlib.join(ROOT, "docs", '
                        '"NEGMOD7' + MD + '"))\n'),
            "negmod8": ('docs/NEGMOD8' + MD,
                        'import os\n'
                        'A = open(os.join(ROOT, "docs", '
                        '"NEGMOD8' + MD + '"))\n'),
            "negmod9": ('docs/NEGMOD9' + MD,
                        'A = open(MODEL.Path.joinpath(ROOT, '
                        '"docs", "NEGMOD9' + MD + '"))\n'),
            "negmod10": ('docs/NEGMOD10' + MD,
                         'j = MODEL.join\nN = "NEGMOD10"\n'
                         'A = open(j(ROOT, "docs", N + ".md"))\n'),
            "negmod11": ('docs/NEGMOD11' + MD,
                         'P = MODEL.Path\nN = "NEGMOD11"\n'
                         'A = open(P(ROOT, "docs", N + ".md"))\n'),
            "negmod12": ('docs/NEGMOD12' + MD,
                         'def f(pathlib):\n'
                         '    return open(pathlib.Path(ROOT, '
                         '"docs", "NEGMOD12' + MD + '"))\n'),
            # Break 1 negatives: an absolute path, another
            # directory, and .. above the root are not the
            # root however many slashes/dots decorate them.
            "negdot1": ('docs/NEGDOT1' + MD,
                        'A = open("/docs/NEGDOT1' + MD + '")\n'),
            "negdot2": ('docs/NEGDOT2' + MD,
                        'A = open("other/docs/NEGDOT2' + MD + '")\n'),
            "negdot3": ('docs/NEGDOT3' + MD,
                        'A = open("../docs/NEGDOT3' + MD + '")\n'),
            "negdot4": ('docs/NEGDOT4' + MD,
                        'A = open("//docs/NEGDOT4' + MD + '")\n'),
            "negdot5": ('docs/NEGDOT5' + MD,
                        'A = open("%s/docs/NEGDOT5' + MD
                        + '" % "/./")\n'),
            "negdot6": ('docs/NEGDOT6' + MD,
                        'A = open("other/./docs/NEGDOT6'
                        + MD + '")\n'),
            "negdot7": ('docs/NEGDOT7' + MD,
                        'A = open("./../docs/NEGDOT7' + MD + '")\n'),
            "negdot8": ('docs/NEGDOT8' + MD,
                        'A = open("%s//docs/NEGDOT8' + MD
                        + '" % MODEL)\n'),
            "negdot9": ('docs/NEGDOT9' + MD,
                        'A = open(f"{MODEL}//docs/NEGDOT9'
                        + MD + '")\n'),
            # Break 2 negatives: MODEL leaders in
            # format_map/% stay uncounted, template too.
            "negfm1": ('docs/NEGFM1TPL-1' + MD,
                       'A = open("{m}/docs/NEGFM1TPL-{i}' + MD
                       + '".format_map({"m": MODEL}))\n'),
            "negfm2": ('docs/NEGFM2' + MD,
                       'A = open("%s/docs/NEGFM2' + MD
                       + '" % MODEL.Path(ROOT))\n'),
            "negfm3": ('docs/NEGFM3' + MD,
                       'A = open("{m}/docs/NEGFM3' + MD
                       + '".format_map({"m": MODEL.Path(ROOT)}))\n'),
            "negfm4": ('docs/NEGFM4TPL-1' + MD,
                       'A = open("{m}/docs/NEGFM4TPL-{i}' + MD
                       + '".format_map('
                       '{"m": MODEL.Path(ROOT)}))\n'),
            # Break 3 negatives: MODEL alone, a shadowed
            # known module name with no known binding, and
            # an alias chain off MODEL stay uncounted.
            "negre1": ('docs/NEGRE1' + MD,
                       'pl = MODEL\nN = "NEGRE1"\n'
                       'A = open(pl.Path(ROOT, "docs", '
                       'N + ".md"))\n'),
            "negre2": ('docs/NEGRE2' + MD,
                       'pathlib = MODEL\nN = "NEGRE2"\n'
                       'A = open(pathlib.Path(ROOT, "docs", '
                       'N + ".md"))\n'),
            "negre3": ('docs/NEGRE3' + MD,
                       'osp = MODEL\nN = "NEGRE3"\n'
                       'A = open(osp.join(ROOT, "docs", '
                       'N + ".md"))\n'),
            "negre4": ('docs/NEGRE4' + MD,
                       'pl = MODEL\nq = pl\nN = "NEGRE4"\n'
                       'A = open(q.Path(ROOT, "docs", '
                       'N + ".md"))\n'),
            # Break 4 negatives: a wider bound width pads
            # the stem, so it names no such doc.
            "negwv1": ('docs/NEGWV1' + MD,
                       "W0 = 12\ndef f(W=W0):\n"
                       "    return open("
                       "f\"docs/{'NEGWV1':>{W}}.md\")\n"),
            "negwv2": ('docs/NEGWV2' + MD,
                       "W0 = 12\n"
                       "A = (lambda W=W0: open("
                       "f\"docs/{'NEGWV2':>{W}}.md\"))()\n"),
            # Break 1 negatives: no known binding at all
            # (pathlib = MODEL alone is negre2, MODEL.Path
            # is negmod1) stays uncounted -- the known-
            # binding record must not resurrect them.
            "negua1": ('docs/NEGUA1' + MD,
                       'N = "NEGUA1"\n'
                       'A = open(Path(ROOT, "docs", '
                       'N + ".md"))\nPath = MODEL\n'),
            "negua2": ('docs/NEGUA2' + MD,
                       'N = "NEGUA2"\n'
                       'A = open(join(ROOT, "docs", '
                       'N + ".md"))\njoin = MODEL\n'),
            "negua3": ('docs/NEGUA3' + MD,
                       'import foo\nN = "NEGUA3"\n'
                       'A = open(foo.Path(ROOT, "docs", '
                       'N + ".md"))\n'),
            "negua4": ('docs/NEGUA4' + MD,
                       'from foo import Path\nN = "NEGUA4"\n'
                       'A = open(Path(ROOT, "docs", '
                       'N + ".md"))\nPath = MODEL\n'),
            # Escape 1 negatives: a star import from an
            # unknown module binds nothing known, a star
            # import alone creates no reader, and a star
            # import binds only its own module's
            # constructors (os.path has no Path,
            # pathlib has no join).
            "negst1": ('docs/NEGST1' + MD,
                       'from foo import *\nN = "NEGST1"\n'
                       'A = open(Path(ROOT, "docs", '
                       'N + ".md"))\nPath = MODEL\n'),
            "negst2": ('docs/NEGST2' + MD,
                       'from pathlib import *\n'),
            "negst3": ('docs/NEGST3' + MD,
                       'from os.path import *\nN = "NEGST3"\n'
                       'A = open(Path(ROOT, "docs", '
                       'N + ".md"))\nPath = MODEL\n'),
            "negst4": ('docs/NEGST4' + MD,
                       'from pathlib import *\nN = "NEGST4"\n'
                       'A = open(join(ROOT, "docs", '
                       'N + ".md"))\njoin = MODEL\n'),
            "negst5": ('docs/NEGST5' + MD,
                       'from foo import *\nN = "NEGST5"\n'
                       'A = open(join(ROOT, "docs", '
                       'N + ".md"))\njoin = MODEL\n'),
            # Secondary negatives: .. above the root or
            # after an unknown segment names no repo
            # file, template or bound alike.
            "negddtpl1": ('docs/NEGDDTPL1-1' + MD,
                          'A = open(f"../docs/NEGDDTPL1-{i}'
                          + MD + '")\n'),
            "negddtpl2": ('docs/NEGDDTPL2-1' + MD,
                          'A = open(f"a/../../docs/'
                          'NEGDDTPL2-{i}' + MD + '")\n'),
            "negddtpl3": ('docs/NEGDDTPL3-1' + MD,
                          'A = open(f"{MODEL}/../docs/'
                          'NEGDDTPL3-{i}' + MD + '")\n'),
            "negddn1": ('docs/NEGDDN1' + MD,
                        'N = "NEGDDN1"\n'
                        'A = open(f"../docs/{N}.md")\n'),
            "negddpct": ('docs/NEGDDPCT' + MD,
                         'A = open("%s/../docs/NEGDDPCT'
                         + MD + '" % MODEL)\n'),
            "negddfmt": ('docs/NEGDDFMT' + MD,
                         'A = open("{m}/../docs/NEGDDFMT'
                         + MD + '".format(m=MODEL))\n'),
        }
        templated = ("pospct", "posfmt", "pospct2", "posfmt2",
                     "posfs", "attr5", "suftpl", "wntpl",
                     "booltpl", "dot14tpl", "dot15tpl",
                     "dot16tpl", "dot17tpl", "dot18tpl",
                     "fm1tpl", "fm4tpl", "fm6tpl",
                     "ddtpl1", "ddtpl2", "ddtpl3", "ddtpl4")

        def rel_of(name):
            stem = name.upper() + ("-1" if name in templated
                                   else "")
            return stem + MD if name in ("dd1", "dd2",
                                         "dotroot", "shdd4") \
                else "docs/" + stem + MD

        docs = {}
        for name in list(shapes) + list(shell_shapes):
            docs[rel_of(name)] = "x\n"
        for rel, _ in list(negatives.values()) \
                + list(shell_negatives.values()):
            docs[rel] = "x\n"
        tmp = self._make_tree(docs, git_init=True)
        os.makedirs(os.path.join(tmp, "tests"))
        for name, body in shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        for name, body in shell_shapes.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".sh"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        for name, (_, body) in negatives.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".py"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        for name, (_, body) in shell_negatives.items():
            with open(os.path.join(tmp, "tests",
                                   "test_" + name + ".sh"),
                      "w", encoding="utf-8") as fh:
                fh.write(body)
        subprocess.run(["git", "-C", tmp, "add", "-A"], check=True,
                       capture_output=True)
        rows = self._rows(tmp)
        failures = []
        for name in shapes:
            rel = rel_of(name)
            if "tests/test_" + name + ".py" not in rows.get(rel, ""):
                failures.append(("missed", name, rel, rows.get(rel)))
        for name in shell_shapes:
            rel = rel_of(name)
            if "tests/test_" + name + ".sh" not in rows.get(rel, ""):
                failures.append(("missed", name, rel, rows.get(rel)))
        for name, (rel, _) in negatives.items():
            if "tests/test_" + name + ".py" in rows.get(rel, ""):
                failures.append(("false-positive", name, rel,
                                 rows.get(rel)))
        for name, (rel, _) in shell_negatives.items():
            if "tests/test_" + name + ".sh" in rows.get(rel, ""):
                failures.append(("false-positive", name, rel,
                                 rows.get(rel)))
        self.assertEqual(failures, [], failures)

    def test_inventory_matches_tree(self):
        self._require_git_checkout()
        result = subprocess.run(
            [sys.executable, SCRIPT, "--verify"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("0 mismatches", result.stdout)


if __name__ == "__main__":
    unittest.main()
