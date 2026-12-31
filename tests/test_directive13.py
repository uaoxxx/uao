"""Directive 13 (U-1..U-5) behavioural guards.

Local only: passing here never means CI green, a gate Go,
or a live mirror/HF measurement.  M0-M8 remain No-Go.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def extract_m0_step(kit):
    lines = kit.splitlines()
    start = next(i for i, ln in enumerate(lines)
                 if "M0 UNMET - expected failure" in ln)
    run = next(i for i in range(start, len(lines))
               if lines[i].strip() == "run: |")
    script = []
    for ln in lines[run + 1:]:
        if ln.startswith("          "):
            script.append(ln[10:])
        elif ln.strip() == "":
            script.append("")
        else:
            break
    return "\n".join(script) + "\n"


class TestU1M0StepExactFailure(unittest.TestCase):
    """U-1/R13-03: the owner-paste M0 step is green only on
    the exact declared failure, exercised by extracting the
    step script from the YAML and running it in a temp tree
    (the auditor's three cases plus adjacent spellings)."""

    def run_step(self, tool_bytes=None, script=None, setup=None):
        kit = read("docs/owner-paste/training.yml")
        script = script if script is not None else extract_m0_step(kit)
        if tool_bytes is None:
            tool_bytes = (ROOT / "scripts/verify_roadmap_v3.py").read_bytes()
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            (tree / "scripts").mkdir()
            (tree / "scripts/verify_roadmap_v3.py").write_bytes(tool_bytes)
            if setup is not None:
                setup(tree)
            bindir = tree / "bin"
            bindir.mkdir()
            self.write_python_wrapper(bindir)
            env = dict(os.environ)
            env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
            proc = subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                 script],
                cwd=tree, env=env, capture_output=True, text=True,
                timeout=120)
            return proc

    @staticmethod
    def write_python_wrapper(bindir):
        """A `python` on PATH that keeps this interpreter's
        environment (V-5, R14-05): a symlink to a venv
        interpreter loses the venv (sys.prefix falls back to
        the system prefix, so venv-only packages such as
        jsonschema vanish); an exec wrapper naming the
        interpreter by its real path preserves it."""
        wrapper = bindir / "python"
        wrapper.write_text(
            "#!/bin/sh\nexec " + repr(sys.executable) + ' "$@"\n',
            encoding="utf-8")
        wrapper.chmod(0o755)
        return wrapper

    def test_python_wrapper_preserves_interpreter_env(self):
        # V-5 guard: the M0 step's `python` must be this
        # interpreter with its packages, venv or not.  The
        # old symlink reported the system prefix here.
        with tempfile.TemporaryDirectory() as td:
            bindir = Path(td) / "bin"
            bindir.mkdir()
            self.write_python_wrapper(bindir)
            proc = subprocess.run(
                [str(bindir / "python"), "-c",
                 "import jsonschema, sys; print(sys.prefix)"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout.strip(), sys.prefix)

    def repin(self, tool_bytes):
        """Step script with the tool-hash pin updated to a
        variant tool, isolating the output matcher itself."""
        kit = read("docs/owner-paste/training.yml")
        script = extract_m0_step(kit)
        pinned = re.search(r'tool_sha" = "([0-9a-f]{64})"', script).group(1)
        return script.replace(
            pinned, hashlib.sha256(tool_bytes).hexdigest())

    def test_tree_as_is_green(self):
        proc = self.run_step()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Expected M0 failure confirmed exactly", proc.stdout)
        self.assertIn("FileNotFoundError", proc.stderr)

    def test_import_error_red(self):
        tool = (b"import nonexistent_module_u1_probe\n"
                + (ROOT / "scripts/verify_roadmap_v3.py").read_bytes())
        proc = self.run_step(tool_bytes=tool)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_missing_interpreter_red(self):
        kit = read("docs/owner-paste/training.yml")
        script = extract_m0_step(kit).replace(
            "python scripts/verify_roadmap_v3.py",
            "python-nonexistent-u1-probe scripts/verify_roadmap_v3.py")
        proc = self.run_step(script=script)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_other_missing_file_red_even_repinned(self):
        tool = (b"open('schemas/other-manifest.json').read()\n")
        proc = self.run_step(tool_bytes=tool, script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_reason_in_stdout_wrong_rc_red_even_repinned(self):
        tool = (
            b"import sys\n"
            b"print(\"FileNotFoundError: [Errno 2] No such file or \"\n"
            b"      \"directory: 'x/schemas/metrics-manifest.json'\")\n"
            b"sys.exit(2)\n")
        proc = self.run_step(tool_bytes=tool, script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_reason_in_stdout_rc1_red_even_repinned(self):
        # Exact FAIL stdout plus the reason on stdout (not
        # stderr), exit 1: still not the declared failure.
        real = self.run_step()
        self.assertEqual(real.returncode, 0)
        fail_lines = [ln for ln in real.stdout.splitlines()
                      if ln.startswith("[FAIL]")]
        self.assertEqual(len(fail_lines), 25)
        tool = ("import sys\n"
                f"print({chr(10).join(fail_lines)!r})\n"
                "print(\"FileNotFoundError: [Errno 2] No such file or \"\n"
                "      \"directory: 'schemas/metrics-manifest.json'\")\n"
                "sys.exit(1)\n").encode()
        proc = self.run_step(tool_bytes=tool, script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_fake_traceback_red_by_hash_pin(self):
        # A tool that merely prints a copied traceback/FAIL
        # set is not the pinned tool bytes: red.
        real = self.run_step()
        self.assertEqual(real.returncode, 0)
        fail_lines = [ln for ln in real.stdout.splitlines()
                      if ln.startswith("[FAIL]")]
        tool = ("import sys\n"
                f"print({chr(10).join(fail_lines)!r})\n"
                "print('Traceback (most recent call last):', file=sys.stderr)\n"
                "print(\"FileNotFoundError: [Errno 2] No such file or \"\n"
                "      \"directory: 'schemas/metrics-manifest.json'\",\n"
                "      file=sys.stderr)\n"
                "sys.exit(1)\n").encode()
        proc = self.run_step(tool_bytes=tool)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_pass_printing_reason_red_even_repinned(self):
        tool = (b"print(\"FileNotFoundError: [Errno 2] No such file or \"\n"
                b"      \"directory: 'schemas/metrics-manifest.json'\")\n")
        proc = self.run_step(tool_bytes=tool, script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)


    def perfect_fake(self, frame="scripts/verify_roadmap_v3.py",
                     extra_stderr="", stderr_template=None):
        """Tool printing byte-exact expected stdout/stderr;
        only the hash pin (or the named frame check) can
        redden it.  stderr_template uses @ROOT@ for the tree
        root; the default is the clean declared traceback."""
        docs = ["00_README.md", "01_WHAT_IS_UAOXXX.md",
                "02_CURRENT_STATE.md", "03_GAPS_AND_SCOPE.md",
                "04_LEARNING_AND_EVOLUTION.md",
                "05_KERNEL_LEARNING_AND_CRYPTO.md",
                "06_SHELL_LEARNING_AND_MUTATION.md",
                "07_KERNEL_SHELL_FEEDBACK.md",
                "08_GOVERNANCE_AND_ACTOR_DESIGN.md",
                "09_ROADMAP_PHASES.md", "10_MILESTONES.md",
                "11_METRICS.md", "12_RISKS.md",
                "13_WHAT_WE_WILL_NOT_DO.md", "14_DEPENDENCIES.md",
                "15_OPEN_QUESTIONS.md", "16_GLOSSARY.md",
                "17_CHANGELOG.md"]
        schemas = ["actor-identity", "capability-manifest",
                   "delegation-token", "learning-record",
                   "shell-mutation", "unknown-outcome-receipt"]
        lines = [
            "import sys",
            "from pathlib import Path",
            "root = Path(__file__).resolve().parent.parent",
            f"for d in {docs!r}:",
            "    print('[FAIL] Document exists and is "
            "substantive: ' + d)",
            f"for s in {schemas!r}:",
            "    print('[FAIL] Schema error in ' + s + "
            "'.schema.json: [Errno 2] No such file or "
            "directory: ' + repr(str(root / 'schemas' / "
            "(s + '.schema.json'))))",
            "print('[FAIL] Substantive fixture suite present "
            "(0 fixtures)')",
            f"extra = {extra_stderr!r}",
            "if extra: print(extra, file=sys.stderr)",
            f"template = {stderr_template!r}",
            "if template is None:",
            "    template = ("
            "'Traceback (most recent call last):\\n'"
            " '  File \"@ROOT@/' + " + repr(frame) + " + "
            "'\", line 204, in main\\n'"
            " 'FileNotFoundError: [Errno 2] No such file or '"
            " \"directory: '@ROOT@/schemas/"
            "metrics-manifest.json'\\n\")",
            "sys.stderr.write(template.replace('@ROOT@', "
            "str(root)))",
            "sys.exit(1)",
        ]
        return ("\n".join(lines) + "\n").encode()

    def test_perfect_fake_red_only_by_hash_pin(self):
        # Mutation target: disabling the tool-hash check
        # (|| true) turns this green and must fail the suite.
        tool = self.perfect_fake()
        # Generator sanity: repinned, it is exactly green,
        # so the pinned red below is the hash check alone.
        green = self.run_step(tool_bytes=tool,
                              script=self.repin(tool))
        self.assertEqual(green.returncode, 0,
                         green.stdout + green.stderr)
        proc = self.run_step(tool_bytes=tool)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_dangling_manifest_symlink_red_only_by_absence(self):
        # Tool output is unchanged (read follows the dangling
        # link to the same FileNotFoundError); only the
        # ! -L absence check reddens.  Mutation target:
        # disabling that check turns this green.
        def setup(tree):
            (tree / "schemas").mkdir()
            (tree / "schemas/metrics-manifest.json").symlink_to(
                "nowhere.json")
        proc = self.run_step(setup=setup)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_empty_doc_present_red_only_by_absence(self):
        def setup(tree):
            (tree / "00_README.md").write_text("", encoding="utf-8")
        proc = self.run_step(setup=setup)
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_wrong_frame_red_only_by_grep_check(self):
        # Repinned perfect fake whose traceback frames name a
        # different script: only the grep frame check reddens.
        tool = self.perfect_fake(frame="scripts/other_tool.py")
        proc = self.run_step(tool_bytes=tool,
                             script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_extra_import_error_line_red_even_repinned(self):
        tool = self.perfect_fake(
            extra_stderr="ImportError: cannot import name 'x'")
        proc = self.run_step(tool_bytes=tool,
                             script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    # Final recheck partial breaks: an extra exception line
    # inside the traceback, a foreign frame, and a chained
    # exception all passed green repinned.  The stderr shape
    # is now structural: one traceback, frames restricted to
    # the tool (and stdlib pathlib), exactly one exception
    # line -- the declared FileNotFoundError, last.
    DECLARED_FINAL = (
        "FileNotFoundError: [Errno 2] No such file or "
        "directory: '@ROOT@/schemas/metrics-manifest.json'\n")
    TOOL_FRAME = ('  File "@ROOT@/scripts/'
                  'verify_roadmap_v3.py", line 204, in main\n')

    def test_extra_exception_mid_traceback_red_repinned(self):
        template = ("Traceback (most recent call last):\n"
                    + self.TOOL_FRAME
                    + "ZeroDivisionError: division by zero\n"
                    + self.DECLARED_FINAL)
        tool = self.perfect_fake(stderr_template=template)
        proc = self.run_step(tool_bytes=tool,
                             script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_foreign_frame_red_repinned(self):
        template = ("Traceback (most recent call last):\n"
                    + self.TOOL_FRAME
                    + '  File "/tmp/foreign_probe.py", line 1, '
                      'in <module>\n'
                    + "    raise SystemExit(1)\n"
                    + self.DECLARED_FINAL)
        tool = self.perfect_fake(stderr_template=template)
        proc = self.run_step(tool_bytes=tool,
                             script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_chained_exception_red_repinned(self):
        template = ("Traceback (most recent call last):\n"
                    + self.TOOL_FRAME
                    + "ZeroDivisionError: division by zero\n"
                    + "\nDuring handling of the above "
                      "exception, another exception occurred:\n"
                    + "\nTraceback (most recent call last):\n"
                    + self.TOOL_FRAME
                    + self.DECLARED_FINAL)
        tool = self.perfect_fake(stderr_template=template)
        proc = self.run_step(tool_bytes=tool,
                             script=self.repin(tool))
        self.assertNotEqual(proc.returncode, 0,
                            proc.stdout + proc.stderr)

    def test_synthetic_traceback_shapes_311_313_green(self):
        # Frame line numbers, source/caret lines (3.11+),
        # their absence, and stdlib pathlib frames (the real
        # tool's read_text/open frames) must not redden.
        shapes = [
            # 3.12/3.13-like: source + caret, pathlib frames.
            "Traceback (most recent call last):\n"
            '  File "@ROOT@/scripts/verify_roadmap_v3.py", '
            "line 296, in <module>\n"
            "    sys.exit(main())\n"
            "             ^^^^^^\n"
            + self.TOOL_FRAME
            + "    manifest = json.loads((ROOT / \"schemas\" "
              "/ \"metrics-manifest.json\").read_text("
              "encoding=\"utf-8\"))\n"
            + "                          ^^^^^^^^^^^^^^^^^\n"
            + '  File "/usr/lib/python3.13/pathlib.py", '
              "line 1020, in read_text\n"
            + "    with self.open(mode='r', encoding=encoding,"
              " errors=errors) as f:\n"
            + '  File "/usr/lib/python3.13/pathlib.py", '
              "line 1013, in open\n"
            + "    return io.open(self, mode, buffering, "
              "encoding, errors, newline)\n"
            + self.DECLARED_FINAL,
            # No source/caret lines at all.
            "Traceback (most recent call last):\n"
            + self.TOOL_FRAME
            + '  File "/usr/lib/python3.11/pathlib.py", '
              "line 1058, in read_text\n"
            + '  File "/usr/lib/python3.11/pathlib.py", '
              "line 1044, in open\n"
            + self.DECLARED_FINAL,
        ]
        for template in shapes:
            tool = self.perfect_fake(stderr_template=template)
            proc = self.run_step(tool_bytes=tool,
                                 script=self.repin(tool))
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)

    def test_structural_check_mutations_killed(self):
        # Disabling each sub-check must turn its isolating
        # case green; the unmutated step reddens all three.
        cases = [
            ("shape_ok = _shape_ok(lines, final)",
             "Traceback (most recent call last):\n"
             + self.TOOL_FRAME
             + "During handling of the above exception, "
               "another exception occurred:\n"
             + self.DECLARED_FINAL),
            ("frames_ok = _frames_ok(lines, tool)",
             "Traceback (most recent call last):\n"
             + self.TOOL_FRAME
             + '  File "/tmp/foreign_probe.py", line 1, '
               'in <module>\n'
             + self.DECLARED_FINAL),
            ("exc_ok = _exc_ok(lines)",
             "Traceback (most recent call last):\n"
             + self.TOOL_FRAME
             + "    ZeroDivisionError: division by zero\n"
             + self.DECLARED_FINAL),
        ]
        for marker, template in cases:
            tool = self.perfect_fake(stderr_template=template)
            script = self.repin(tool)
            self.assertIn(marker, script)
            red = self.run_step(tool_bytes=tool, script=script)
            self.assertNotEqual(red.returncode, 0,
                                marker + red.stdout + red.stderr)
            mutated = script.replace(
                marker, marker.split(" = ")[0] + " = True", 1)
            green = self.run_step(tool_bytes=tool,
                                  script=mutated)
            self.assertEqual(green.returncode, 0,
                             marker + green.stdout + green.stderr)

    def test_kit_fingerprint_recorded_and_no_stale(self):
        digest = hashlib.sha256(
            (ROOT / "docs/owner-paste/training.yml").read_bytes()
        ).hexdigest()
        audit = read("docs/AUDIT_REMEDIATION.md")
        self.assertGreaterEqual(audit.count(digest), 2)
        stale = ("d72d" "3b5f", "b907" "c4a8", "a4b9" "c18a")
        for path in ROOT.rglob("*"):
            if path.is_file() and ".git" not in path.parts \
                    and "__pycache__" not in path.parts \
                    and ".venv" not in path.parts \
                    and path.suffix in (".md", ".txt", ".yml",
                                        ".py", ".json", ".sh"):
                text = path.read_text(encoding="utf-8",
                                      errors="ignore")
                for prefix in stale:
                    self.assertNotIn(prefix, text, str(path))


class TestU2DecidedMirrorDiscrepancies(unittest.TestCase):
    """U-2/R13-04: every mirror-plan discrepancy is decided
    in writing or the check reddens; decided entries cannot
    waive new/stale/duplicate/malformed discrepancies."""

    def load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "repo_split_inventory_u2",
            ROOT / "scripts" / "repo_split_inventory.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_real_plan_zero_undecided_twelve_decided(self):
        import json
        inv = self.load()
        reference = json.loads(read("scripts/mirror_reference.json"))
        undecided, decided = inv.verify_mirrors_report(
            read("docs/REPO_SPLIT_PLAN.md"), reference)
        self.assertEqual(undecided, [])
        self.assertEqual(len(decided), 12, decided)
        self.assertEqual(
            sum("| owner-request |" in d for d in decided), 10)
        self.assertEqual(
            sum("| plan-correction |" in d for d in decided), 2)
        proc = subprocess.run(
            [sys.executable, "scripts/repo_split_inventory.py",
             "--verify-mirrors"], cwd=ROOT, capture_output=True,
            text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 undecided mirror-plan discrepancies; "
                      "12 decided", proc.stdout)
        self.assertIn("not a live mirror measurement", proc.stdout)

    def synthetic(self, extra_plan="", reference=None):
        inv = self.load()
        sha = "a" * 64
        plan = (f"| `A.md` | {sha} | uao-doc | - |\n"
                f"| `B.md` | {sha} | uao-map | - |\n" + extra_plan)
        reference = reference or {"uao-doc": ["A.md", "C.md"],
                                  "uao-map": ["B.md"]}
        return inv.verify_mirrors_report(plan, reference)

    def test_new_undecided_discrepancy_reddens(self):
        undecided, decided = self.synthetic()
        self.assertEqual(
            undecided, ["uao-doc: present but unplanned: C.md"])
        self.assertEqual(decided, [])

    def test_decided_entry_waives_only_named(self):
        undecided, decided = self.synthetic(
            "- decided-mirror-discrepancy: uao-doc: present but "
            "unplanned: C.md | owner-request | يُطلب من المالك "
            "إزالته عند المزامنة\n")
        self.assertEqual(undecided, [])
        self.assertEqual(len(decided), 1)
        # A second, new discrepancy is not waived by it.
        undecided, _ = self.synthetic(
            "- decided-mirror-discrepancy: uao-doc: present but "
            "unplanned: C.md | owner-request | يُطلب من المالك "
            "إزالته عند المزامنة\n",
            {"uao-doc": ["A.md", "C.md", "D.md"], "uao-map": ["B.md"]})
        self.assertEqual(
            undecided, ["uao-doc: present but unplanned: D.md"])

    def test_stale_duplicate_malformed_decided_redden(self):
        stale, _ = self.synthetic(
            "- decided-mirror-discrepancy: uao-doc: present but "
            "unplanned: Z.md | plan-correction | سبب مكتوب هنا "
            "بوضوح كافٍ\n")
        self.assertTrue(any(s.startswith("stale decided entry")
                            for s in stale), stale)
        entry = ("- decided-mirror-discrepancy: uao-doc: present "
                 "but unplanned: C.md | owner-request | يُطلب من "
                 "المالك إزالته عند المزامنة\n")
        dup, _ = self.synthetic(entry + entry)
        self.assertTrue(any(s.startswith("duplicate decided entry")
                            for s in dup), dup)
        for bad in (
                "- decided-mirror-discrepancy: uao-doc: present "
                "but unplanned: C.md\n",
                "- decided-mirror-discrepancy: uao-doc: present "
                "but unplanned: C.md | whatever | سبب مكتوب هنا\n",
                "- decided-mirror-discrepancy: uao-doc: present "
                "but unplanned: C.md | owner-request | قصير\n"):
            undecided, decided = self.synthetic(bad)
            self.assertTrue(any(
                s.startswith("malformed decided entry")
                for s in undecided), (bad, undecided))
            self.assertEqual(decided, [])



    def test_decided_inside_fenced_block_refused(self):
        entry = ("- decided-mirror-discrepancy: uao-doc: present "
                 "but unplanned: C.md | owner-request | يُطلب من "
                 "المالك إزالته عند المزامنة\n")
        undecided, decided = self.synthetic(
            "```\n" + entry + "```\n")
        self.assertTrue(any(
            u.startswith("decided entry inside fenced block")
            for u in undecided), undecided)
        self.assertEqual(decided, [])
        # The discrepancy itself also stays undecided.
        self.assertIn("uao-doc: present but unplanned: C.md",
                      undecided)

    def test_fence_rules_and_html_comment_refused(self):
        # Final recheck: a 4-backtick fence is not closed by
        # a 3-backtick line, a backtick fence is not closed
        # by tildes, and a decision inside an HTML comment
        # waives nothing.  Fail-before: all three waived.
        entry = ("- decided-mirror-discrepancy: uao-doc: present "
                 "but unplanned: C.md | owner-request | يُطلب من "
                 "المالك إزالته عند المزامنة\n")
        refused = [
            "````\n```\n" + entry + "````\n",
            "```\n~~~\n" + entry + "```\n",
            "~~~\n```\n" + entry + "~~~\n",
            "<!--\n" + entry + "-->\n",
            "<!-- " + entry.strip() + " -->\n",
            "text <!--\n" + entry + "--> tail\n",
            "<!-- a --> <!--\n" + entry + "-->\n",
            "```python\n" + entry + "```\n",
            # Closing fence with an info string does not close.
            "```\n``` python\n" + entry + "```\n",
        ]
        for extra in refused:
            undecided, decided = self.synthetic(extra)
            self.assertEqual(decided, [], extra)
            self.assertIn("uao-doc: present but unplanned: C.md",
                          undecided, extra)
            self.assertTrue(any(
                "fenced block" in u or "HTML comment" in u
                for u in undecided), (extra, undecided))
        # Properly closed fence/comment: a later entry waives.
        waived = [
            "````\n```\n````\n" + entry,
            "```\n~~~\n```\n" + entry,
            "```\n````\n" + entry,
            "<!-- note -->\n" + entry,
            "<!--\nnote\n-->\n" + entry,
            entry.rstrip("\n") + " <!-- trailing -->\n",
        ]
        for extra in waived:
            undecided, decided = self.synthetic(extra)
            self.assertEqual(undecided, [], extra)
            self.assertEqual(len(decided), 1, extra)


class TestU3ReadmeOnePresentState(unittest.TestCase):
    """U-3/R13-05 + reviewer breaks: README carries one
    present state; the guard catches present-tense head
    claims (and the named PR #11-unmerged /
    continue-on-error-enabled / kit-paste-pending
    neighbours) in the Arabic and English spellings
    enumerated in the tests, while dated historical
    paragraphs are
    exempt only for past-tense forms -- an explicit
    present-tense claim inside a dated paragraph is caught.
    Limit, disclosed: this is a spelling guard, not a
    semantic proof; a present-state claim paraphrased
    outside the enumerated patterns escapes it, and the
    auditor's reading remains the authority."""

    _SHA = r"`?([0-9a-f]{6,40})(?![0-9a-f])"
    PRESENT_PATTERNS = [
        r"المنشور\s*(?:حاليًا|حاليا|الآن|اليوم)?\s*(?:عند|هو)?"
        r"\s*" + _SHA,
        r"`?main`?\s*(?:الآن\s*)?(?:عند|يقف\s*عند|هو)\s*"
        + _SHA,
        r"`?main`?\s*الآن\s*يقف\s*عند\s*" + _SHA,
        r"رأس\s*`?main`?\s*(?:الحالي|اليوم|الراهن)\s*"
        r"(?:هو\s*|:\s*)?" + _SHA,
        r"`?main`?\s*(?:الحالي|المنشور الحالي)\s*"
        r"(?:هو\s*|عند\s*|:\s*)?" + _SHA,
        r"(?:`?main`?\s*)?(?:ما زال|لا يزال|ما يزال)\s*"
        r"(?:`?main`?\s*)?(?:عند|يقف\s*عند)\s*" + _SHA,
        r"`?main`?\s*:\s*" + _SHA,
        r"(?:رأس\s*)?الفرع الرئيسي\s*(?:الحالي|اليوم|الراهن)?"
        r"\s*(?:الآن\s*)?(?:عند|يقف\s*عند|هو)?\s*" + _SHA,
        r"النسخة\s*(?:المنشورة|الحالية)\s*(?:هي|عند)?\s*"
        + _SHA,
        r"إصدار\s*`?main`?\s*الحالي\s*:?\s*" + _SHA,
        r"آخر\s*(?:التزام|commit|إصدار)\s*على\s*`?main`?\s*"
        r"(?:هو\s*)?" + _SHA,
        r"(?:وضع|حالة)\s*`?main`?\s*(?:الراهن|الراهنة|الحالي|"
        r"الحالية)\s*:?\s*" + _SHA,
        r"(?:الحالة|الوضع)\s*(?:الحالية|الحالي|بعد الدمج|الآن|"
        r"اليوم|الراهنة|الراهن)[^0-9a-f]{0,60}" + _SHA,
        r"`?main`?\s*=\s*" + _SHA,
        r"main@" + _SHA,
        r"(?:the\s+)?(?:published\s+|current\s+)?main"
        r"(?:\s+branch)?\s+(?:is\s+)?(?:currently\s+)?"
        r"(?:sits\s+|stands\s+)?(?:at\s+)?" + _SHA,
        r"(?:published|current)\s+(?:main|head|version|"
        r"release)\b[^0-9a-f]{0,30}" + _SHA,
        r"\bHEAD\b\s*(?::|=|عند|is\s+at|at)?\s*" + _SHA,
        r"(?:main|head)\s+(?:is\s+)?(?:currently\s+)?"
        r"(?:at\s+)?" + _SHA,
    ]
    PRESENT_HEADING = re.compile(
        r"(?:\*\*|#{1,6}\s*)\s*(?:الحالة\s*(?:اليوم|الحالية|"
        r"الآن|الراهنة|بعد الدمج)|الوضع\s*(?:الحالي|الراهن|"
        r"اليوم))")
    PRESENT_MARKER = re.compile(
        r"الآن|اليوم|حاليًا|حاليا|الحالي|الحالية|الراهن|"
        r"الراهنة|يقف|ما زال|لا يزال|currently|today|"
        r"present|sits|stands|is at",
        re.IGNORECASE)
    # Named non-head present claims (final reviewer,
    # 16-b recheck), matched on diacritic-stripped text
    # (مفعّلًا->مفعلا, شغّال->شغال, العدّة->العدة,
    # معلّق->معلق) so vocalized spellings cannot escape.
    PRESENT_CLAIM_PATTERNS = [
        r"PR #11\s*(?:ما زال|لا يزال|ما يزال)?\s*"
        r"(?:بلا|دون)\s*دمج",
        r"PR #11\s*(?:ما زال|لا يزال|اليوم|الآن|حاليا)\s*"
        r"(?:مفتوح|غير مدموج)",
        r"(?:PR #11\s*)?دمجه لم يحدث بعد",
        r"continue-on-error`?\s*"
        r"(?:ما زال|لا يزال)?\s*"
        r"(?:مفعلا?|مفعلة|شغال|متسامحة|متسامح)",
        r"(?:متسامحة|متسامح|شغال|مفعلة|مفعل)\s*"
        r"بـ?`?continue-on-error",
        r"لصق\s+(?:العدة|عدة)[^؛\n]{0,40}على\s*"
        r"`?main`?\s*(?:معلق|مؤجل)",
    ]

    def problems(self, readme):
        found = []
        if "الحالة بعد الدمج" in readme:
            found.append("present heading: الحالة بعد الدمج")
        for para in re.split(r"\n>\s*\n|\n\n", readme):
            dated = "لقطة تاريخية" in para and re.search(
                r"2026-12-\d\d", para)
            flat = " ".join(para.split())
            for pattern in self.PRESENT_PATTERNS:
                for m in re.finditer(pattern, flat,
                                     re.IGNORECASE):
                    sha = m.group(1).lower()
                    # X-2 (directive 16-b): the present
                    # main head is 9d5f56b after the PR #11
                    # rebase merge; the pre-merge head
                    # e8ca4a0 is allowed only as a dated
                    # historical statement (marker in the
                    # clause window), never present tense.
                    # Exact head or a shorter abbreviation
                    # of it only: a longer token that merely
                    # starts with the abbreviation
                    # (9d5f56bdeadbeef) is not the head.
                    if sha == "9d5f56b" or \
                            "9d5f56b".startswith(sha):
                        continue
                    # A nearby historical marker does not
                    # exempt an explicit present-tense form:
                    # الآن/اليوم/حاليًا/currently/today in
                    # the clause window vetoes the exemption
                    # (reviewer break 16-b: «الآن main
                    # المنشور عند e8ca4a0» and «تاريخيًا:
                    # main المنشور عند e8ca4a0 اليوم» both
                    # passed before).
                    window = flat[max(0, m.start() - 120):
                                  m.end() + 60]
                    if (sha == "e8ca4a0" or
                            "e8ca4a0".startswith(sha)) and \
                            re.search(
                                r"كان|كانت|عندئذ|آنذاك|تاريخي|"
                                r"حتى دمج|قبل دمج|قبل الدمج",
                                window) and not re.search(
                                r"الآن|اليوم|حاليًا|حاليا|"
                                r"currently|today",
                                window, re.IGNORECASE):
                        continue
                    if dated and not self.PRESENT_MARKER.search(
                            flat[max(0, m.start() - 60):
                                 m.end() + 10]):
                        continue
                    found.append(f"{pattern}: {m.group(1)}")
            heading = self.PRESENT_HEADING.search(flat)
            if heading and not (
                    dated and not self.PRESENT_MARKER.search(
                        heading.group(0))):
                found.append(
                    f"present heading: {heading.group(0)}")
            stripped = re.sub(r"[\u064b-\u0652\u0670]",
                              "", flat)
            for pattern in self.PRESENT_CLAIM_PATTERNS:
                for m in re.finditer(pattern, stripped,
                                     re.IGNORECASE):
                    window = stripped[
                        max(0, m.start() - 120):m.end() + 60]
                    # Dated/past-tense statement exempt
                    # only with no explicit present marker
                    # in the claim or its window (اليوم/
                    # ما زال inside the claim vetoes).
                    if re.search(
                            r"كان|كانت|عندئذ|آنذاك|تاريخي|"
                            r"حتى دمج|قبل دمج|قبل الدمج",
                            window) and not re.search(
                            r"الآن|اليوم|حاليًا|حاليا|ما زال|"
                            r"لا يزال|currently|today",
                            window, re.IGNORECASE):
                        continue
                    if dated and not re.search(
                            r"الآن|اليوم|حاليًا|حاليا|ما زال|"
                            r"لا يزال|currently|today",
                            m.group(0), re.IGNORECASE):
                        continue
                    found.append(
                        f"present claim: {m.group(0)}")
        return found

    def test_only_present_main_head(self):
        readme = read("README.md")
        self.assertEqual(self.problems(readme), [])
        self.assertIn("**الحالة الحاضرة (2026-12-31):**", readme)
        self.assertIn("`main` المنشور عند `9d5f56b`", readme)
        # X-2: the pre-merge head in present tense is
        # caught; dated historical mention is allowed.
        self.assertTrue(self.problems(
            readme + "\n\n> `main` المنشور عند `e8ca4a0`"))
        self.assertEqual(self.problems(
            readme + "\n\n> كان `main` المنشور عندئذٍ "
                     "`e8ca4a0` قبل دمج PR #11."), [])

    def test_reviewer_spellings_caught(self):
        readme = read("README.md")
        variants = [
            "> `main` الآن عند `99dc340`",
            "> رأس `main` الحالي هو `99dc340`",
            "> المنشور حاليًا `99dc340`",
            "> The published main is at `99dc340`",
            "> main@99dc340 هو الرأس المنشور",
            "> **الحالة الحالية:** `main` عند `99dc340`",
            "> current head: 99dc340",
            "> الحالة بعد الدمج: `99dc340`",
        ]
        for variant in variants:
            self.assertTrue(
                self.problems(readme + "\n\n" + variant),
                variant)

    def test_final_recheck_spellings_caught(self):
        readme = read("README.md")
        variants = [
            "> رأس `main` اليوم هو `99dc340`",
            "> `main` يقف عند `99dc340`",
            "> الفرع الرئيسي عند `99dc340`",
            "> النسخة المنشورة هي `99dc340`",
            "> إصدار `main` الحالي: `99dc340`",
            "> the main branch is at `99dc340`",
            "> main branch currently sits at `99dc340`",
            "> آخر التزام على `main` هو `99dc340`",
            "> main = `99dc340`",
            "> وضع `main` الراهن `99dc340`",
            "> ## الحالة اليوم",
            "> ## الوضع الحالي",
            "> **الحالة اليوم:** كل شيء تمام",
            "> **الوضع الحالي:** كل شيء تمام",
            "> HEAD: `99dc340`",
            "> current version: `99dc340`",
            "> `main` عند `99dc34`",
            # Siblings of the same forms.
            "> رأس الفرع الرئيسي اليوم `99dc340`",
            "> `main` الآن يقف عند `99dc340`",
            "> النسخة الحالية هي `99dc340`",
            "> حالة `main` الراهنة: `99dc340`",
            "> المنشور اليوم `99dc340`",
            "> HEAD is at `99dc340`",
            "> current release is `99dc340`",
        ]
        for variant in variants:
            self.assertTrue(
                self.problems(readme + "\n\n" + variant),
                variant)

    def test_final_reviewer_neighbours_caught(self):
        # Final reviewer (16-b recheck): natural forms
        # that escaped both nets, verbatim as named.
        readme = read("README.md")
        variants = [
            "> PR #11 ما زال بلا دمج",
            "> PR #11 دمجه لم يحدث بعد",
            "> دمجه لم يحدث بعد",
            "> PR #11 اليوم مفتوح",
            "> main الحالي e8ca4a0",
            "> رأس main الحالي e8ca4a0",
            "> رأس main الحالي: e8ca4a0",
            "> رأس main e8ca4a0",
            "> main ما زال عند e8ca4a0",
            "> main لا يزال عند 99dc340",
            "> لا يزال عند 99dc340",
            "> main = e8ca4a0",
            "> main sits at e8ca4a0",
            "> main stands at e8ca4a0",
            "> main: e8ca4a0",
            "> published main sits at e8ca4a0",
            "> continue-on-error ما زال مفعّلًا",
            "> continue-on-error شغّال",
            "> الخطوة متسامحة بـcontinue-on-error",
            "> continue-on-error متسامحة",
            "> لصق العدّة على main معلّق",
        ]
        for variant in variants:
            self.assertTrue(
                self.problems(readme + "\n\n" + variant),
                variant)
        # Dated past-tense neighbours stay exempt.
        for variant in (
                "\n\n> كان PR #11 بلا دمج قبل الدمج.",
                "\n\n> كانت الخطوة متسامحة "
                "بـcontinue-on-error قبل دمج PR #11."):
            self.assertEqual(
                self.problems(readme + variant), [],
                variant)

    def test_dated_historical_spelling_exempt(self):
        readme = read("README.md")
        historical = (
            "\n\n> **لقطة تاريخية 2026-12-28:** كان `main` "
            "عند `99dc340` وكان المنشور عند `99dc340` "
            "وmain@99dc340 هو الرأس المنشور آنذاك.")
        self.assertEqual(self.problems(readme + historical), [])

    def test_present_form_inside_dated_paragraph_caught(self):
        # The dated-historical exemption does not cover an
        # explicit present-tense claim smuggled into it.
        readme = read("README.md")
        abuses = [
            "\n\n> **لقطة تاريخية 2026-12-30:** `main` الآن "
            "عند `99dc340`.",
            "\n\n> **لقطة تاريخية 2026-12-28:** كان الرأس "
            "قديمًا، أما الآن فـ`main` عند `99dc340`.",
            "\n\n> **لقطة تاريخية 2026-12-28:** رأس `main` "
            "اليوم هو `99dc340`.",
            "\n\n> **لقطة تاريخية 2026-12-28:** `main` يقف "
            "عند `99dc340`.",
        ]
        for abuse in abuses:
            self.assertTrue(self.problems(readme + abuse),
                            abuse)

    def test_historical_marker_does_not_exempt_present(self):
        # Reviewer break 16-b forms, verbatim and
        # neighbours: explicit present tense wins over a
        # nearby historical marker, and a longer token
        # starting with the head abbreviation is not
        # the head.
        readme = read("README.md")
        abuses = [
            "\n\n> كان ذلك تاريخيًا، والآن main المنشور "
            "عند e8ca4a0",
            "\n\n> تاريخيًا: main المنشور عند e8ca4a0 "
            "اليوم",
            "\n\n> قبل دمج PR #11 كان الوضع مختلفًا؛ "
            "الآن main المنشور عند e8ca4a0",
            "\n\n> historical note: main is currently "
            "at e8ca4a0",
            "\n\n> main المنشور عند 9d5f56bdeadbeef",
            "\n\n> main المنشور عند e8ca4a0deadbeef",
        ]
        for abuse in abuses:
            self.assertTrue(self.problems(readme + abuse),
                            abuse)
        # The dated historical form without a present
        # marker stays exempt.
        self.assertEqual(self.problems(
            readme + "\n\n> كان main المنشور عندئذٍ "
                     "e8ca4a0 قبل دمج PR #11."), [])

    def test_historical_commits_in_dated_paragraphs(self):
        readme = read("README.md")
        paragraphs = re.split(r"\n>\s*\n|\n\n", readme)
        for commit in ("99dc340", "c04a5b7", "ec23b66"):
            containing = [para for para in paragraphs
                          if commit in para]
            self.assertTrue(containing, commit)
            for para in containing:
                self.assertIn("لقطة تاريخية", para, commit)
                self.assertRegex(para, r"2026-12-\d\d", commit)


class TestU4PostOwnerStepProcedure(unittest.TestCase):
    """U-4/R13-02: the post-owner-step procedure is runnable
    literally and tested on synthetic mirrors only -- no live
    mirror measurement is claimed.  Kit deletion refuses
    without explicit confirmation."""

    def load(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "post_owner_step", ROOT / "scripts/post_owner_step.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def make_repo(self, base, files):
        base.mkdir(parents=True)
        for rel, content in files.items():
            path = base / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        env = dict(os.environ, GIT_AUTHOR_NAME="t",
                   GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@t")
        for args in (["init", "-b", "main"], ["add", "-A"],
                     ["commit", "-m", "synthetic"]):
            subprocess.run(["git", "-C", str(base), *args], env=env,
                           capture_output=True, check=True, timeout=60)
        return base

    def make_uao(self, base, files):
        """Synthetic uao carrying the identity markers
        measure requires at the main ref."""
        return self.make_repo(base, {
            "kernel.lock": "synthetic-lock\n",
            "src/uaoxxx/kernel_lock.py": "# synthetic\n",
            **files})

    def test_capture_measure_delete_on_synthetic_mirrors(self):
        mod = self.load()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao = self.make_uao(td / "uao", {
                "docs/A.md": "same\n", "docs/B.md": "main\n"})
            doc = self.make_repo(td / "uao-doc", {
                "README.md": "front\n",
                "project/docs/A.md": "same\n",
                "project/docs/B.md": "stale\n",
                "project/docs/C.md": "extra\n"})
            mapr = self.make_repo(td / "uao-map", {
                "project/docs/A.md": "same\n"})
            captures = {"uao-doc": mod.capture_mirror(doc),
                        "uao-map": mod.capture_mirror(mapr)}
            reference = mod.build_reference(captures, "2026-12-30")
            # V-2 (directive 14): the root README.md is
            # mirror-own by design, not a copied file, so
            # it is not in the captured reference list.
            self.assertEqual(reference["uao-doc"],
                             ["docs/A.md", "docs/B.md",
                              "docs/C.md"])
            self.assertEqual(reference["uao-map"], ["docs/A.md"])
            self.assertRegex(reference["heads"]["uao-doc"],
                             r"^[0-9a-f]{40}$")
            self.assertIn("Live capture", reference["provenance"])
            result = mod.measure_mirror(doc, uao, "main")
            self.assertEqual(result["identical"], ["docs/A.md"])
            self.assertEqual(result["differ"], ["docs/B.md"])
            self.assertEqual(result["missing_in_main"],
                             ["docs/C.md"])
            self.assertEqual(result["by_design"], ["README.md"])
            self.assertTrue(result["drift"])
            # CLI capture writes the reference file literally.
            out = td / "mirror_reference.json"
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "capture", "--uao-doc", str(doc),
                 "--uao-map", str(mapr), "--out", str(out),
                 "--date", "2026-12-30"],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("live capture", proc.stdout)
            self.assertTrue(out.exists())
            # Deletion: refused without confirmation, refused
            # outside kit dirs, allowed with confirmation.
            root = td / "tree"
            kit = root / "docs/mirror-kits/uao-doc/README.md.txt"
            kit.parent.mkdir(parents=True)
            kit.write_text("kit\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod.delete_kit(root, "docs/mirror-kits/uao-doc/"
                               "README.md.txt", confirmed=False)
            self.assertTrue(kit.exists())
            with self.assertRaises(RuntimeError):
                mod.delete_kit(root, "src/uaoxxx/kernel.py",
                               confirmed=True)
            with self.assertRaises(RuntimeError):
                mod.delete_kit(root, "../outside.txt", confirmed=True)
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "delete-kit", "--root", str(root), "--kit",
                 "docs/mirror-kits/uao-doc/README.md.txt"],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2)
            self.assertTrue(kit.exists())
            deleted = mod.delete_kit(
                root, "docs/mirror-kits/uao-doc/README.md.txt",
                confirmed=True)
            self.assertFalse(kit.exists())
            self.assertEqual(
                deleted, "docs/mirror-kits/uao-doc/README.md.txt")

    def test_capture_collision_and_nongit_refuse(self):
        # V-2 (directive 14, R14-02): root README.md and
        # project/README.md coexist in the real uao-doc;
        # that is the declared shape, not a collision.
        # A flat repo with no project/ files refuses.
        mod = self.load()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            both = self.make_repo(td / "both", {
                "README.md": "root\n",
                "project/README.md": "nested\n"})
            cap = mod.capture_mirror(both)
            self.assertEqual(sorted(cap["files"]), ["README.md"])
            self.assertEqual(cap["own_files"], ["README.md"])
            flat = self.make_repo(td / "flat", {
                "README.md": "root\n", "docs/A.md": "x\n"})
            with self.assertRaises(RuntimeError):
                mod.capture_mirror(flat)
            plain = td / "plain"
            plain.mkdir()
            with self.assertRaises(RuntimeError):
                mod.capture_mirror(plain)

    def test_procedure_documented_literally(self):
        kit = read("docs/mirror-kits/README.txt")
        self.assertIn("scripts/post_owner_step.py capture", kit)
        self.assertIn("scripts/post_owner_step.py measure", kit)
        self.assertIn("--i-confirm-owner-pushed", kit)
        plan = read("docs/REPO_SPLIT_PLAN.md")
        self.assertIn("scripts/post_owner_step.py", plan)


class TestU5Round13Classification(unittest.TestCase):
    """U-5: S-1/S-2/S-5/S-6/S-8 classified by live criteria
    (kits never count as live completion), T-1..T-7 No-Go,
    and the round-13 table names U-1..U-5 with gates."""

    def test_s_items_not_live_complete_and_t_no_go(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Round-13 section only: later rounds repeat the
        # S/T classification rows (directive 14 V-6).
        section = audit.split("## توجيه المنفذ 13", 1)[1] \
            .split("## توجيه المنفذ 14", 1)[0]
        for item in ("S-1", "S-2", "S-5", "S-6", "S-8"):
            row = [ln for ln in section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            self.assertIn("غير منجز حيًا", row[0], item)
            self.assertIn("مالك", row[0], item)
        for item in ("U-1", "U-2", "U-3", "U-4", "U-5"):
            self.assertIn(f"| {item} ", section, item)
        self.assertIn("T-1..T-7", section)
        self.assertIn("**No-Go**", section)
        self.assertIn("M0–M8 No-Go", section)
        gates = read("docs/GATES.md")
        t_section = gates.split("T-1..T-7", 1)[1].split(
            "## مقاييس", 1)[0]
        for item in ("T-1", "T-2", "T-3", "T-4", "T-5", "T-6",
                     "T-7"):
            row = [ln for ln in t_section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            self.assertIn("**No-Go**", row[0], item)


class TestU4ReviewerBreaks(unittest.TestCase):
    """Reviewer breaks on U-4: symlinked parent deletion,
    bogus measure inputs, dirty-tree measurement, mirror
    identity, deleted tracked file."""

    def setUp(self):
        self.helper = TestU4PostOwnerStepProcedure(
            "test_capture_measure_delete_on_synthetic_mirrors")
        self.mod = self.helper.load()

    def test_delete_kit_symlinked_parent_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            outside = td / "outside"
            outside.mkdir()
            victim = outside / "victim.txt"
            victim.write_text("keep\n", encoding="utf-8")
            root = td / "tree"
            kitdir = root / "docs/mirror-kits"
            kitdir.mkdir(parents=True)
            (kitdir / "link").symlink_to(outside,
                                         target_is_directory=True)
            with self.assertRaises(RuntimeError):
                self.mod.delete_kit(
                    root, "docs/mirror-kits/link/victim.txt",
                    confirmed=True)
            self.assertTrue(victim.exists())
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "delete-kit", "--root", str(root), "--kit",
                 "docs/mirror-kits/link/victim.txt",
                 "--i-confirm-owner-pushed"],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(victim.exists())

    def test_measure_bogus_ref_and_nongit_uao_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao = self.helper.make_uao(td / "uao",
                                        {"docs/A.md": "same\n"})
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "same\n"})
            with self.assertRaises(RuntimeError):
                self.mod.measure_mirror(doc, uao, "no-such-ref")
            plain = td / "plain"
            plain.mkdir()
            with self.assertRaises(RuntimeError):
                self.mod.measure_mirror(doc, plain, "main")
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "measure", "--mirror", f"uao-doc={doc}",
                 "--uao", str(uao), "--main-ref", "no-such-ref"],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("not a declared main", proc.stderr)

    def test_measure_reads_head_bytes_not_dirty_tree(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao = self.helper.make_uao(td / "uao",
                                        {"docs/A.md": "same\n"})
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "same\n"})
            (doc / "project/docs/A.md").write_text(
                "dirty\n", encoding="utf-8")
            result = self.mod.measure_mirror(doc, uao, "main")
            self.assertEqual(result["identical"], ["docs/A.md"])
            self.assertEqual(result["differ"], [])

    def test_capture_identity_subdir_and_same_repo_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "x\n"})
            with self.assertRaises(RuntimeError):
                self.mod.capture_mirror(doc / "project")
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "capture", "--uao-doc", str(doc),
                 "--uao-map", str(doc), "--out",
                 str(td / "ref.json")],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("same", proc.stderr)
            self.assertFalse((td / "ref.json").exists())

    def test_deleted_tracked_file_clean_error(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao = self.helper.make_uao(td / "uao",
                                        {"docs/A.md": "same\n"})
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "same\n"})
            # Deleted from worktree only: HEAD bytes still
            # measure cleanly, no raw traceback.
            (doc / "project/docs/A.md").unlink()
            result = self.mod.measure_mirror(doc, uao, "main")
            self.assertEqual(result["identical"], ["docs/A.md"])
            # Staged-new file absent at HEAD is not part of
            # the declared head: file lists come from
            # git ls-tree HEAD, so it is simply not measured
            # (final-recheck U-4; the index is not authority).
            staged = doc / "project/docs/B.md"
            staged.write_text("new\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(doc), "add", "-A"],
                           capture_output=True, check=True,
                           timeout=60)
            result = self.mod.measure_mirror(doc, uao, "main")
            self.assertEqual(result["identical"], ["docs/A.md"])
            self.assertNotIn("docs/B.md",
                             self.mod.capture_mirror(doc)["files"])


    def test_measure_wrong_uao_and_main_ref_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # A repo with a main branch but no uao identity
            # markers is not uao, however it is named.
            wrong = self.helper.make_repo(
                td / "uao", {"docs/A.md": "same\n"})
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "same\n"})
            with self.assertRaises(RuntimeError) as ctx:
                self.mod.measure_mirror(doc, wrong, "main")
            self.assertIn("kernel.lock", str(ctx.exception))
            uao = self.helper.make_uao(
                td / "real-uao", {"docs/A.md": "same\n"})
            for bad_ref in ("HEAD", "feature", "main~0",
                            "refs/heads/feature"):
                with self.assertRaises(RuntimeError, msg=bad_ref):
                    self.mod.measure_mirror(doc, uao, bad_ref)
            head = subprocess.run(
                ["git", "-C", str(uao), "rev-parse", "main"],
                capture_output=True, text=True,
                check=True, timeout=60).stdout.strip()
            for good_ref in ("main", "refs/heads/main", head):
                result = self.mod.measure_mirror(
                    doc, uao, good_ref)
                self.assertEqual(result["identical"],
                                 ["docs/A.md"], good_ref)
            # A mirror that is uao itself refuses.
            with self.assertRaises(RuntimeError):
                self.mod.measure_mirror(uao, uao, "main")

    def test_file_lists_from_head_not_index(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao = self.helper.make_uao(
                td / "uao", {"docs/A.md": "same\n"})
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "same\n"})
            # git rm --cached empties the index entry; the
            # HEAD tree still declares the file.
            subprocess.run(
                ["git", "-C", str(doc), "rm", "--cached", "-q",
                 "project/docs/A.md"],
                capture_output=True, check=True, timeout=60)
            cap = self.mod.capture_mirror(doc)
            self.assertEqual(sorted(cap["files"]), ["docs/A.md"])
            result = self.mod.measure_mirror(doc, uao, "main")
            self.assertEqual(result["identical"], ["docs/A.md"])

    def test_capture_two_copies_of_same_mirror_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            doc = self.helper.make_repo(
                td / "uao-doc", {"project/docs/A.md": "x\n"})
            copy = td / "uao-map"
            shutil.copytree(doc, copy)
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "capture", "--uao-doc", str(doc),
                 "--uao-map", str(copy), "--out",
                 str(td / "ref.json")],
                cwd=ROOT, capture_output=True, text=True,
                timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("identical", proc.stderr)
            self.assertFalse((td / "ref.json").exists())
            # Same tree, different commit: still two copies.
            env = dict(os.environ, GIT_AUTHOR_NAME="t",
                       GIT_AUTHOR_EMAIL="t@t",
                       GIT_COMMITTER_NAME="t",
                       GIT_COMMITTER_EMAIL="t@t")
            subprocess.run(
                ["git", "-C", str(copy), "commit", "--allow-empty",
                 "-m", "same tree"], env=env, capture_output=True,
                check=True, timeout=60)
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "capture", "--uao-doc", str(doc),
                 "--uao-map", str(copy), "--out",
                 str(td / "ref.json")],
                cwd=ROOT, capture_output=True, text=True,
                timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("identical", proc.stderr)


if __name__ == "__main__":
    unittest.main()
