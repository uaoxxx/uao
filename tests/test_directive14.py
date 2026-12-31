"""Directive 14 (V-1..V-6) behavioural guards.

Local only: passing here never means CI green, a gate Go,
or a live mirror/HF measurement.  The synthetic mirrors
below match the declared real shape (scripts/
mirror_reference.json lists, SP-02 differ names from audit
edition 14 section 4.3) but are synthetic; the auditor
measures the live mirrors.  M0-M8 remain No-Go.
"""
import hashlib
import re
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# SP-02 (audit edition 14, section 4.3): copied files that
# differ between each mirror and uao main e8ca4a0.
DOC_DIFFER = [
    "CHANGELOG.md", "DELIVERY.md", "METRICS.md", "PROGRESS.md",
    "README.md", "SECURITY.md", "STATUS.md",
    "docs/AUDIT_REMEDIATION.md", "docs/OWNER_GITHUB_STEPS.md",
    "docs/REVIEW_LOG.md", "docs/TEST_PROGRAM.md",
    "docs/cards/model-dataset-card-addendum.md",
]
MAP_DIFFER = [
    "OWNER_QUESTIONS.md", "docs/GAPS.md", "docs/GATES.md",
    "docs/ROADMAP.md", "docs/V3_CONFLICTS.md",
    "docs/adr/ADR-001.md",
]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def load_post_owner_step():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "post_owner_step", ROOT / "scripts/post_owner_step.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_repo(base, files):
    base.mkdir(parents=True)
    for rel, content in files.items():
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    env = dict(os.environ, GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t")
    for args in (["init", "-b", "main"], ["add", "-A"],
                 ["commit", "-qm", "synthetic"]):
        subprocess.run(["git", "-C", str(base), *args], env=env,
                       capture_output=True, check=True, timeout=60)
    return base


def build_real_shape(base, doc_differ=DOC_DIFFER,
                     map_differ=MAP_DIFFER, extra_doc=None,
                     omit_doc=(), extra_map=None, omit_map=(),
                     omit_doc_own=(), omit_map_own=()):
    """Synthetic uao main + mirrors in the declared real
    shape: uao-doc root README.md plus project/README.md
    among its 38 copied files, uao-map 21 copied files plus
    root README.md and 73 roadmap/ files by design, and a
    root LICENSE in each mirror identical to the synthetic
    main's LICENSE (W-3/R15-03: own by name, compared).  The
    synthetic main stands in for e8ca4a0's shape only; no
    live state is measured."""
    reference = json.loads(read("scripts/mirror_reference.json"))
    union = sorted(set(reference["uao-doc"])
                   | set(reference["uao-map"]))
    uao = make_repo(base / "uao", {
        "LICENSE": "proprietary synthetic license\n",
        "kernel.lock": "synthetic-lock\n",
        "src/uaoxxx/kernel_lock.py": "# synthetic\n",
        **{rel: f"main shape: {rel}\n" for rel in union}})
    doc_files = {
        "LICENSE": "proprietary synthetic license\n",
        "README.md": "mirror-own front page uao-doc\n",
        **{f"project/{rel}": (
            f"stale shape: {rel}\n" if rel in doc_differ
            else f"main shape: {rel}\n")
           for rel in reference["uao-doc"]
           if rel not in omit_doc}}
    if extra_doc:
        doc_files.update(extra_doc)
    for rel in omit_doc_own:
        doc_files.pop(rel, None)
    doc = make_repo(base / "uao-doc", doc_files)
    map_files = {
        "LICENSE": "proprietary synthetic license\n",
        "README.md": "mirror-own front page uao-map\n",
        **{f"project/{rel}": (
            f"stale shape: {rel}\n" if rel in map_differ
            else f"main shape: {rel}\n")
           for rel in reference["uao-map"]},
        **{f"roadmap/v3/synthetic-{i:02d}.md":
           f"roadmap by design {i}\n" for i in range(73)
           if f"roadmap/v3/synthetic-{i:02d}.md"
           not in omit_map}}
    if extra_map:
        map_files.update(extra_map)
    for rel in omit_map_own:
        map_files.pop(rel, None)
    mapr = make_repo(base / "uao-map", map_files)
    return uao, doc, mapr, reference


class TestV2V3MirrorRealShape(unittest.TestCase):
    """V-2/V-3 (R14-02/R14-03): capture/measure work on
    mirrors in the real shape, root README is by design,
    roadmap/ is separated, drift exits nonzero."""

    def test_capture_38_21_matching_reference(self):
        mod = load_post_owner_step()
        with tempfile.TemporaryDirectory() as td:
            _uao, doc, mapr, reference = build_real_shape(Path(td))
            captures = {"uao-doc": mod.capture_mirror(doc),
                        "uao-map": mod.capture_mirror(mapr)}
            built = mod.build_reference(captures, "2026-12-31")
            self.assertEqual(len(built["uao-doc"]), 38)
            self.assertEqual(len(built["uao-map"]), 21)
            self.assertEqual(built["uao-doc"], reference["uao-doc"])
            self.assertEqual(built["uao-map"], reference["uao-map"])
            self.assertEqual(captures["uao-doc"]["own_files"],
                             ["LICENSE", "README.md"])
            self.assertEqual(len(captures["uao-map"]["own_files"]),
                             75)  # LICENSE + README + 73 roadmap/

    def test_measure_differ_12_6_by_name_and_drift_exit(self):
        mod = load_post_owner_step()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, mapr, _ref = build_real_shape(td)
            doc_result = mod.measure_mirror(doc, uao, "main")
            self.assertEqual(doc_result["differ"],
                             sorted(DOC_DIFFER))
            self.assertEqual(len(doc_result["identical"]), 26)
            self.assertEqual(doc_result["missing_in_main"], [])
            self.assertEqual(doc_result["by_design"],
                             ["LICENSE", "README.md"])
            self.assertEqual(doc_result["own_differ"], [])
            self.assertTrue(doc_result["drift"])
            map_result = mod.measure_mirror(mapr, uao, "main")
            # 6, not 7: the mirror-own root README.md is not
            # a differ against uao's README.md.
            self.assertEqual(map_result["differ"],
                             sorted(MAP_DIFFER))
            self.assertEqual(len(map_result["identical"]), 15)
            self.assertEqual(map_result["missing_in_main"], [])
            self.assertEqual(len(map_result["by_design"]), 75)
            self.assertIn("README.md", map_result["by_design"])
            self.assertIn("LICENSE", map_result["by_design"])
            self.assertEqual(map_result["own_differ"], [])
            self.assertTrue(all(
                rel in ("LICENSE", "README.md")
                or rel.startswith("roadmap/")
                for rel in map_result["by_design"]))
            # CLI: undeclared drift exits nonzero, sections
            # separated in the output.
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "measure", f"--mirror", f"uao-doc={doc}",
                 "--mirror", f"uao-map={mapr}",
                 "--uao", str(uao), "--main-ref", "main"],
                cwd=ROOT, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("differ=12", proc.stdout)
            self.assertIn("differ=6", proc.stdout)
            self.assertIn("mirror-own by design (declared): "
                          "roadmap/", proc.stdout)
            self.assertNotIn("by design, not in uao",
                             proc.stdout)
            self.assertIn("undeclared drift", proc.stderr)

    def test_measure_identical_copies_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[])
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "measure", "--mirror", f"uao-doc={doc}",
                 "--mirror", f"uao-map={mapr}",
                 "--uao", str(uao), "--main-ref", "main"],
                cwd=ROOT, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("differ=0", proc.stdout)

    def test_extra_copied_file_missing_in_main_is_drift(self):
        # A copied project/ file with no uao counterpart is
        # drift (nonzero), unlike mirror-own files.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={"project/docs/EXTRA.md": "extra\n"})
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "measure", "--mirror", f"uao-doc={doc}",
                 "--uao", str(uao), "--main-ref", "main"],
                cwd=ROOT, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("copied file missing in main (drift): "
                          "docs/EXTRA.md", proc.stdout)

    def _measure_cli(self, uao, *mirrors, reference=None):
        args = [sys.executable, "scripts/post_owner_step.py",
                "measure"]
        for name, path in mirrors:
            args += ["--mirror", f"{name}={path}"]
        args += ["--uao", str(uao), "--main-ref", "main"]
        if reference is not None:
            args += ["--reference", str(reference)]
        return subprocess.run(args, cwd=ROOT, capture_output=True,
                              text=True, timeout=120)

    def test_measure_missing_expected_copied_is_drift(self):
        # Reviewer break (round 14 recheck, V-3): deleting a
        # copied file from the mirror was invisible -- a
        # mirror identical except project/STATUS.md absent
        # (present in main) measured differ=[] drift=False
        # exit 0.  Measure must compare against the declared
        # expected set (mirror_reference.json) and raise the
        # deletion as named drift, exit 1.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                omit_doc=("STATUS.md",))
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("differ=0", proc.stdout)
            self.assertIn("missing_expected=1", proc.stdout)
            self.assertIn("expected copied file missing from "
                          "mirror (drift): STATUS.md",
                          proc.stdout)

    def test_measure_missing_project_readme_is_drift(self):
        # Same break, sharpest form: project/README.md absent
        # while the mirror-own root README.md remains -- the
        # root file must not mask the deleted copy.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                omit_doc=("README.md",))
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("expected copied file missing from "
                          "mirror (drift): README.md",
                          proc.stdout)
            self.assertIn("mirror-own by design (declared): "
                          "README.md", proc.stdout)

    def test_unexpected_own_files_are_named_drift(self):
        # Reviewer break (V-3): by-design was positional --
        # any file outside project/ counted as mirror-own,
        # so a stale root STATUS.md / docs/GATES.md printed
        # as by design though both exist in uao.  Own files
        # are checked by name against the declared reference
        # (root README.md, roadmap/, .github/); anything else
        # outside project/ is named drift, exit 1.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={"STATUS.md": "stale root copy\n",
                           "docs/GATES.md": "stale root copy\n"})
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("unexpected_own=2", proc.stdout)
            self.assertIn("unexpected file outside project/ "
                          "(drift): STATUS.md", proc.stdout)
            self.assertIn("unexpected file outside project/ "
                          "(drift): docs/GATES.md", proc.stdout)
            self.assertNotIn("by design (declared): STATUS.md",
                             proc.stdout)
            self.assertNotIn("by design, not in uao",
                             proc.stdout)

    def test_declared_own_counts_and_github_allowed(self):
        # Declared reference, not a blind hard number: the
        # reference declares expected own counts (uao-doc 2
        # = LICENSE + root README, uao-map 75 = LICENSE +
        # root README + 73 roadmap/, W-3/R15-03) and allows
        # a future mirror .github/ without drift; a changed
        # roadmap count is drift until a legitimate sync
        # re-captures the reference.
        reference = json.loads(read("scripts/mirror_reference.json"))
        self.assertEqual(
            reference["own"]["uao-doc"]["expected_count"], 2)
        self.assertEqual(
            reference["own"]["uao-map"]["expected_count"], 75)
        self.assertIn(".github/",
                      reference["own"]["uao-doc"]["prefixes"])
        self.assertIn("roadmap/",
                      reference["own"]["uao-map"]["prefixes"])
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={".github/workflows/ci.yml":
                           "name: ci\n"})
            proc = self._measure_cli(
                uao, ("uao-doc", doc), ("uao-map", mapr))
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("by_design=3", proc.stdout)
            self.assertIn("by_design=75", proc.stdout)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, _doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_map={"roadmap/v3/one-more.md": "new\n"})
            proc = self._measure_cli(uao, ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("own_count", proc.stdout)

    def test_github_disguised_own_is_unexpected(self):
        # Final-recheck break (V-3): .github/ was a blanket
        # own exemption (excluded from the count), so stale
        # .github/STATUS.md + .github/docs/GATES.md measured
        # by_design exit 0.  Only legitimate CI shapes are
        # accepted under .github/ now.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={".github/STATUS.md": "stale\n",
                           ".github/docs/GATES.md": "stale\n"})
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("unexpected_own=2", proc.stdout)
            self.assertIn("(drift): .github/STATUS.md",
                          proc.stdout)
            self.assertIn("(drift): .github/docs/GATES.md",
                          proc.stdout)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={".github/workflows/ci.yaml":
                           "name: ci\n",
                           ".github/dependabot.yml":
                           "version: 2\n"})
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)

    def test_map_count_preserving_swap_is_drift(self):
        # Final-recheck break (V-3): deleting
        # roadmap/v3/synthetic-00.md and adding a stale
        # roadmap/STATUS.md kept by_design=75 exit 0.  The
        # reconstructed reference declares roadmap/** by
        # pattern (names incomplete), but a roadmap/ file
        # shadowing a uao name is unexpected_own.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, _doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                omit_map=("roadmap/v3/synthetic-00.md",),
                extra_map={"roadmap/STATUS.md": "stale\n"})
            proc = self._measure_cli(uao, ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("unexpected_own=1", proc.stdout)
            self.assertIn("(drift): roadmap/STATUS.md",
                          proc.stdout)

    def test_captured_own_names_catch_any_swap(self):
        # Where the reference declares the complete own name
        # list (capture regenerates it), names decide: a
        # count-preserving swap to an innocuous new name is
        # named drift both ways.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _uao, doc, mapr, _ref = build_real_shape(
                td / "good", doc_differ=[], map_differ=[])
            captured = td / "captured.json"
            proc = subprocess.run(
                [sys.executable, "scripts/post_owner_step.py",
                 "capture", "--uao-doc", str(doc),
                 "--uao-map", str(mapr),
                 "--out", str(captured)],
                cwd=ROOT, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            reference = json.loads(captured.read_text())
            self.assertTrue(
                reference["own"]["uao-map"]["names_complete"])
            self.assertEqual(
                len(reference["own"]["uao-map"]["names"]), 75)
            self.assertIn(
                "roadmap/v3/synthetic-00.md",
                reference["own"]["uao-map"]["names"])
            uao, _doc, swapped, _ref = build_real_shape(
                td / "swapped", doc_differ=[], map_differ=[],
                omit_map=("roadmap/v3/synthetic-00.md",),
                extra_map={"roadmap/v3/renamed.md": "new\n"})
            proc = self._measure_cli(
                uao, ("uao-map", swapped), reference=captured)
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("by_design=74", proc.stdout)
            self.assertIn("unexpected_own=1", proc.stdout)
            self.assertIn("(drift): roadmap/v3/renamed.md",
                          proc.stdout)
            self.assertIn(
                "declared mirror-own file missing (drift): "
                "roadmap/v3/synthetic-00.md", proc.stdout)

    def test_unexpected_copied_identical_is_drift(self):
        # Final-recheck break (V-3): an extra copied file
        # matching main (project/docs/GATES.md in uao-doc)
        # measured identical=39 exit 0.  Matching main does
        # not make it declared.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={"project/docs/GATES.md":
                           "main shape: docs/GATES.md\n"})
            proc = self._measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("identical=39", proc.stdout)
            self.assertIn("unexpected_copied=1", proc.stdout)
            self.assertIn("unexpected copied file not in "
                          "declared reference (drift): "
                          "docs/GATES.md", proc.stdout)

    def test_capture_not_blind_declaration_diff(self):
        # Final-recheck break (V-3): capture silently
        # rewrote the declaration, hiding drift.  Now it
        # diffs against the previous reference, warns, and
        # refuses a changed declaration without
        # --i-confirm-resync; unchanged declaration and
        # first capture need no flag.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _uao, doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[],
                extra_doc={"project/docs/EXTRA.md": "extra\n"})
            out = td / "ref.json"
            original = read("scripts/mirror_reference.json")
            out.write_text(original, encoding="utf-8")

            def capture(*extra):
                return subprocess.run(
                    [sys.executable,
                     "scripts/post_owner_step.py", "capture",
                     "--uao-doc", str(doc),
                     "--uao-map", str(mapr),
                     "--out", str(out), *extra],
                    cwd=ROOT, capture_output=True, text=True,
                    timeout=120)

            proc = capture()
            self.assertNotEqual(proc.returncode, 0,
                                proc.stdout + proc.stderr)
            self.assertIn("capture diff: uao-doc: copied "
                          "added: docs/EXTRA.md", proc.stdout)
            self.assertIn("warning: capture changes the "
                          "declared reference", proc.stderr)
            self.assertIn("--i-confirm-resync", proc.stderr)
            self.assertEqual(out.read_text(encoding="utf-8"),
                             original)
            proc = capture("--i-confirm-resync")
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("docs/EXTRA.md",
                          out.read_text(encoding="utf-8"))
            # Re-capture with the declaration now unchanged:
            # no flag needed (legitimate resync not broken).
            proc = capture()
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("declaration unchanged", proc.stdout)


# V-4 recheck: the immediately previous kit fingerprint.
# It remains in the tree ONLY here, assembled from two
# fragments, solely so the live-workflow guard can
# recognize the exact declared pending-paste state (the
# owner paste at a45f2f5) and skip only for that state.
# As contiguous text it is absent from README, the audit
# record, and the kit -- that, precisely, is the claim;
# "absent from the tree" without that scope would be
# false, and the docs say so.
PENDING_PASTE_SHA = (
    "8d27cd58d95e4aee1cd4a238d0ddb25a5765f927486f981"
    "1390fa90df8d88e21")
# The kit fingerprint superseded by the V-4 recheck header
# rewrite; likewise absent as contiguous text from docs.
SUPERSEDED_KIT_SHA = (
    "f309345f67e29d9f4ee525f066980780762b3eb9950814d62c6"
    "a158e052082d8")


def previous_paste_bytes(kit_text):
    """Exact bytes of the previous owner paste (the kit at
    f955861, pasted at a45f2f5), reconstructed from the
    current kit: the two kits differ only in the header
    intro and the delete-after-paste lines (verified
    byte-for-byte against
    f955861:docs/owner-paste/training.yml locally; the
    reconstruction keeps this test runnable in a shallow
    checkout without that object).  If the kit header
    changes again the replacements below stop matching
    and this raises instead of silently reconstructing
    the wrong bytes."""
    new_intro = (
        "# OWNER-PASTE KIT / LIVE WORKFLOW (audit __32 M-02,\n"
        "# directive 14 V-4).  This text is prepared at\n"
        "# docs/owner-paste/training.yml for the owner to copy over\n"
        "# .github/workflows/training.yml in uaoxxx/uao (needs the\n"
        "# owner's workflows permission; the implementer does not\n"
        "# push workflow files).  Where this text sits decides what\n"
        "# it is: at docs/owner-paste/ it is the prepared kit copy;\n"
        "# at .github/workflows/training.yml it IS the live\n"
        "# workflow on whichever branch carries it there, and the\n"
        "# M0 step below is that branch's live step.  A branch\n"
        "# whose workflow file lacks this header runs whatever its\n"
        "# own workflow says -- read that branch's file for its\n"
        "# state, not this text; this header makes no claim about\n"
        "# any other branch or about merge timing.  Differences\n"
        "# from the\n"
        "# pre-paste workflow at preparation time, exactly:\n")
    old_intro = (
        "# OWNER-PASTE KIT (audit __32 M-02) -- NOT the live workflow.\n"
        "# Owner step: copy this file over .github/workflows/training.yml\n"
        "# in uaoxxx/uao (needs the owner's workflows permission; the\n"
        "# implementer does not push workflow files).  Differences\n"
        "# from the live workflow at preparation time, exactly:\n")
    new_delete = (
        "# delete the kit copy at docs/owner-paste/training.yml\n"
        "# from uao in the next docs PR (never the live\n"
        "# .github/workflows/ copy); the kit sha256 at preparation\n"
        "# is recorded in docs/AUDIT_REMEDIATION.md (P11 appendix,\n"
        "# M-02 row) so the owner can verify the pasted bytes are\n"
        "# the prepared bytes.\n")
    old_delete = (
        "# delete this kit file from uao in the next docs PR; its\n"
        "# sha256 at preparation is recorded in\n"
        "# docs/AUDIT_REMEDIATION.md (P11 appendix, M-02 row) so the\n"
        "# owner can verify the pasted bytes are the prepared bytes.\n")
    if kit_text.count(new_intro) != 1 or \
            kit_text.count(new_delete) != 1:
        raise AssertionError(
            "kit header changed; previous-paste reconstruction "
            "must be re-derived and re-verified against the "
            "pasted bytes before the pending-paste skip can "
            "be trusted")
    return kit_text.replace(new_intro, old_intro) \
        .replace(new_delete, old_delete).encode("utf-8")


def live_workflow_state(live, kit,
                        pending_sha=PENDING_PASTE_SHA):
    """'ok' if live bytes equal the kit, 'pending' only if
    live is exactly the declared previous paste awaiting
    the owner's new paste, else 'fail'.  Any other live
    workflow without the kit marker -- continue-on-error
    actually present, a NOT-the-live header, anything --
    fails; it never skips (V-4 recheck)."""
    if live == kit:
        return "ok"
    if hashlib.sha256(live).hexdigest() == pending_sha:
        return "pending"
    return "fail"


# Spelling net, not semantic proof: these patterns catch
# the liveness negations measured escaping (final recheck)
# and their near neighbours; a differently worded negation
# can still escape, and no pattern here proves the header
# true -- that is read, not regexed.
_KIT_NEGATION = re.compile(
    r"(?i)(not\s+(the\s+)?live(\s+workflow)?\b"
    r"|not[-\s]yet[-\s](live|active)\b"
    r"|yet\s+to\s+go\s+live\b"
    r"|\binactive\b[^\n]{0,40}\buntil\b"
    r"|\buntil\s+(pasted|the\s+owner\s+pastes)\b"
    r"|paste[-\s]only\b|only\s+for\s+pasting\b"
    r"|kit\s+only\b|only\s+a\s+kit\b"
    r"|not\s+for\s+(ci|github)\b"
    r"|ليست?\s+سير\s+العمل\s+الحي|عدّة\s+فقط"
    r"|عدّة\s+للصق\s+فقط|للصق\s+فقط)")


def kit_violations(kit):
    """Negations of liveness in any reasonable adjacent
    spelling, plus the time-bound header claim that goes
    false after merge/paste (V-4 recheck)."""
    out = []
    if _KIT_NEGATION.search(kit):
        out.append("kit negates liveness: "
                   + _KIT_NEGATION.search(kit).group(0))
    for phrase in ("until this branch merges",
                   "On main, until", "pre-paste workflow "
                   "still runs"):
        if phrase in kit:
            out.append(f"time-bound header claim: {phrase}")
    return out


_README_CONTRADICTIONS = [
    # English present-tense branch claims.
    re.compile(r"(?i)(live branch|branch workflow|PR #11)"
               r"[^.\n]{0,60}\b(uses|has|runs with|with)\b"
               r"[^.\n]{0,30}continue-on-error"),
    re.compile(r"(?i)continue-on-error[^.\n]{0,40}"
               r"\b(now|currently)\b"),
    re.compile(r"(?i)\b(now|currently)\b[^.\n]{0,40}"
               r"continue-on-error"),
    # Arabic: branch + فيه/يستخدم + continue-on-error, or
    # continue-on-error + الآن/حاليًا, in one clause.
    re.compile(r"(فرع PR #11|على الفرع)[^؛\n]{0,80}"
               r"(يستخدم|فيه|بـ)\s*`?continue-on-error"),
    re.compile(r"continue-on-error`?[^؛\n]{0,30}"
               r"(الآن|حاليًا|حالياً)"),
    # Final-recheck escapes: enabled/active on the branch,
    # tolerating failures via it, Arabic enabled-on-branch.
    re.compile(r"(?i)continue-on-error[^.\n]{0,30}"
               r"\b(is\s+)?(still\s+)?(enabled|active)\b"),
    re.compile(r"(?i)\b(tolerates|allows|permits)\b"
               r"[^.\n]{0,50}continue-on-error"),
    re.compile(r"continue-on-error`?\s+مفعّ?ل"),
    re.compile(r"مفعّ?ل[^؛\n]{0,40}continue-on-error"),
]


def readme_violations(readme):
    """Contradictory present claims about the PR #11
    branch workflow and stale kit fingerprints in README
    (V-4 recheck: presence-only guard let both through).
    The main-scoped continue-on-error statement and the
    negated branch statement in the current README are
    not violations; synthetic variants in the tests pin
    both directions.  Spelling net, not semantic proof:
    a differently worded contradictory claim can escape;
    the guard catches the measured forms and neighbours,
    it does not prove README true."""
    out = []
    if PENDING_PASTE_SHA in readme or \
            PENDING_PASTE_SHA[:8] in readme:
        out.append("previous kit fingerprint in README")
    if SUPERSEDED_KIT_SHA in readme or \
            SUPERSEDED_KIT_SHA[:8] in readme:
        out.append("superseded kit fingerprint in README")
    for pattern in _README_CONTRADICTIONS:
        match = pattern.search(readme)
        if match:
            # A clause explicitly scoped to main is the
            # true statement, not the contradiction.
            start = max(readme.rfind("\n", 0, match.start()),
                        readme.rfind("؛", 0, match.start()))
            clause = readme[start:match.end()]
            if "`main`" in clause and "PR #11" not in clause \
                    and "branch" not in clause.lower() \
                    and "الفرع" not in clause:
                continue
            out.append("contradictory present claim: "
                       + match.group(0))
    return out


class TestV4DocsMatchLiveWorkflow(unittest.TestCase):
    """V-4 (R14-04) + recheck: no present-tense pre-paste
    description in README or the workflow kit; main vs
    branch stated explicitly; neutral, time-neutral kit
    header true in both places; guards reject contradictory
    present claims, adjacent liveness negations, stale
    fingerprints, and any live workflow that is neither
    the kit nor the exact declared pending paste."""

    def test_kit_header_neutral_and_sha_recorded(self):
        kit = read("docs/owner-paste/training.yml")
        self.assertEqual(kit_violations(kit), [])
        self.assertIn("at .github/workflows/training.yml it IS",
                      kit)
        self.assertIn("no claim about", kit)
        sha = hashlib.sha256(
            (ROOT / "docs/owner-paste/training.yml")
            .read_bytes()).hexdigest()
        audit = read("docs/AUDIT_REMEDIATION.md")
        self.assertIn(sha, audit)
        # Precisely scoped absence: the previous and the
        # superseded fingerprints are absent as contiguous
        # text from the audit record, README, and the kit;
        # the previous one remains only assembled from two
        # fragments in this test file (see PENDING_PASTE_SHA
        # above), which the audit record states.
        for stale in (PENDING_PASTE_SHA, SUPERSEDED_KIT_SHA):
            self.assertNotIn(stale, audit)
            self.assertNotIn(stale, read("README.md"))
            self.assertNotIn(stale, kit)

    def test_kit_negation_spellings_rejected(self):
        kit = read("docs/owner-paste/training.yml")
        for header in ("# NOT LIVE WORKFLOW - kit only\n",
                       "# NOT the live workflow\n",
                       "# This is not live; kit only.\n",
                       "# Only a kit, not for CI.\n",
                       # Final-recheck escapes, verbatim:
                       "# This file is not yet live.\n",
                       "# Inactive until pasted by owner.\n",
                       "# NOT-YET-LIVE WORKFLOW\n",
                       "# عدّة للصق فقط\n"):
            self.assertTrue(kit_violations(header + kit),
                            header)

    def test_readme_distinguishes_main_from_branch(self):
        # X-2 (directive 16-b): PR #11 merged, so README
        # states main at 9d5f56b with no continue-on-error
        # now, and the e8ca4a0 continue-on-error state as
        # dated history until the merge.
        readme = read("README.md")
        self.assertIn("`main` المنشور عند `9d5f56b`", readme)
        self.assertIn("في سير عمل `main` الحالي بلا\n"
                      "> `continue-on-error`", readme)
        self.assertIn("تاريخيًا قبل الدمج: على `main` المنشور\n"
                      "> عندئذٍ `e8ca4a0` كانت الخطوة تظهر ناجحة\n"
                      "> بـ`continue-on-error` حتى دمج PR #11",
                      readme)
        self.assertEqual(readme_violations(readme), [])

    def test_readme_contradictions_rejected(self):
        readme = read("README.md")
        variants = [
            readme + "\nLive branch workflow uses "
                     "continue-on-error now.\n",
            readme + "\nThe PR #11 branch workflow has "
                     "continue-on-error.\n",
            readme + "\nعلى فرع PR #11 فيه "
                     "`continue-on-error` الآن.\n",
            readme + "\n" + PENDING_PASTE_SHA + "\n",
            readme + "\n" + SUPERSEDED_KIT_SHA + "\n",
            # Final-recheck escapes, verbatim:
            readme + "\nOn the PR #11 branch, "
                     "continue-on-error is enabled.\n",
            readme + "\nThe branch workflow still "
                     "tolerates failures via "
                     "continue-on-error.\n",
            readme + "\ncontinue-on-error مفعّل على "
                     "فرع PR #11.\n",
            readme + "\n" + SUPERSEDED_KIT_SHA[:8] + "\n",
        ]
        for variant in variants:
            self.assertTrue(readme_violations(variant),
                            variant[-80:])

    def test_live_workflow_equals_kit_once_pasted(self):
        # Skip only for the exact declared pending paste
        # (previous kit fingerprint); any other live bytes
        # that are not the kit fail, marker or no marker.
        live = (ROOT / ".github/workflows/training.yml") \
            .read_bytes()
        kit = (ROOT / "docs/owner-paste/training.yml") \
            .read_bytes()
        state = live_workflow_state(live, kit)
        if state == "pending":
            self.skipTest(
                "declared pending paste: live workflow is "
                "exactly the previous kit awaiting the "
                "owner's paste of the current kit over "
                ".github/workflows/training.yml")
        self.assertEqual(state, "ok",
                         "live workflow is neither the kit "
                         "nor the declared pending paste")

    def test_pending_fingerprint_length_and_value(self):
        # Final-recheck break (V-1/V-4): the assembled
        # pending-paste fingerprint was 63 chars (one '1'
        # dropped), so the declared skip never matched the
        # real paste and the publish tree was red.  Length
        # and value are pinned against the known previous-
        # paste bytes so a one-char fragment error fails
        # here, not on the published tree.
        for sha in (PENDING_PASTE_SHA, SUPERSEDED_KIT_SHA):
            self.assertEqual(len(sha), 64, sha)
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
        kit_text = read("docs/owner-paste/training.yml")
        previous = previous_paste_bytes(kit_text)
        self.assertEqual(
            hashlib.sha256(previous).hexdigest(),
            PENDING_PASTE_SHA)
        # Where the historical object is available (full
        # clone, not shallow CI), the reconstruction must
        # equal it byte-for-byte.
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "show",
             "f955861:docs/owner-paste/training.yml"],
            capture_output=True, timeout=60)
        if proc.returncode == 0:
            self.assertEqual(proc.stdout, previous)

    def test_simulated_publish_tree_declared_skip(self):
        # Simulated publish tree: live workflow = previous
        # paste bytes (a45f2f5), kit = current kit.  The
        # live==kit guard must skip with the declared
        # pending-paste reason, not fail -- the exact state
        # that was red when the fingerprint lost a char.
        kit = (ROOT / "docs/owner-paste/training.yml") \
            .read_bytes()
        previous = previous_paste_bytes(kit.decode("utf-8"))
        self.assertEqual(live_workflow_state(previous, kit),
                         "pending")
        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            (tree / "tests").mkdir()
            (tree / "docs/owner-paste").mkdir(parents=True)
            (tree / ".github/workflows").mkdir(parents=True)
            (tree / "tests/test_directive14.py").write_bytes(
                (ROOT / "tests/test_directive14.py").read_bytes())
            (tree / "docs/owner-paste/training.yml") \
                .write_bytes(kit)
            (tree / ".github/workflows/training.yml") \
                .write_bytes(previous)
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", "-v",
                 "tests.test_directive14."
                 "TestV4DocsMatchLiveWorkflow."
                 "test_live_workflow_equals_kit_once_pasted"],
                cwd=tree, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("skipped=1", proc.stderr)
            self.assertIn("declared pending paste",
                          proc.stderr)

    def test_live_state_classification(self):
        kit = b"kit bytes\n"
        old = b"previous paste bytes\n"
        pending = hashlib.sha256(old).hexdigest()
        self.assertEqual(live_workflow_state(kit, kit), "ok")
        self.assertEqual(
            live_workflow_state(old, kit, pending), "pending")
        for live in (b"name: ci\njobs:\n  x:\n"
                     b"    continue-on-error: true\n",
                     b"# NOT the live workflow\nname: ci\n",
                     b"name: ci\n"):
            self.assertEqual(
                live_workflow_state(live, kit, pending),
                "fail", live)

def _normalize_ar(text):
    # Strip Arabic diacritics (tanwin included, so
    # منجزٌ -> منجز) and unify alef/ya forms for matching.
    text = re.sub(r"[\u064b-\u0652\u0670]", "", text)
    return (text.replace("حيًا", "حيا").replace("حياً", "حيا")
            .replace("أ", "ا").replace("إ", "ا")
            .replace("آ", "ا"))


_CLAIM_PATTERNS = [
    ("treated", re.compile(r"(?i)\btreated\b")),
    # Lowercase go too; No-Go is the required negation.
    ("Go/go", re.compile(r"(?i)(?<!No-)\bgo\b")),
    ("منجز/اكتمل حيًا", re.compile(
        r"(منجز|منجزة|مكتمل|مكتملة|اكتمل|اكتملت|انجز|انجزت)"
        r"\s+حيا")),
]
# Negation immediately before the claim, allowing the
# compound treated/Go (negation before treated covers Go)
# and فلا بند <newline> treated.
_NEGATION_BEFORE = re.compile(
    r"(?i)(غير|فلا|ولا|لا|ليس|ليست|لم|بلا|دون|"
    r"\bno\b|\bnot\b|\bnever\b)"
    r"(\s*(بند|item))?\W{0,12}"
    r"((treated|go)\W{0,3})?$")


def classification_violations(section):
    """Affirmative completion claims anywhere in the
    round-14 section -- S/T rows, V rows, and non-row
    lines alike (final-recheck escapes: lowercase go,
    منجزٌ حيًا with tanwin, اكتمل حيًا, and claims outside
    S/T rows all passed the row-only guard).  No-Go,
    غير منجز حيًا, and other immediately negated mentions
    are the required negations, not violations; quoted
    mentions («...», "...", `...`) describe a claim, they
    do not make one, and are stripped before matching.
    Spelling net, not semantic proof: a differently
    worded completion claim can still escape."""
    # Strip quoted mentions, preserving offsets roughly.
    text = re.sub(r"«[^»]*»|\"[^\"\n]*\"|`[^`\n]*`",
                  lambda m: " " * len(m.group(0)), section)
    text = _normalize_ar(text)
    out = []
    for label, pattern in _CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            before = text[max(0, match.start() - 40):
                          match.start()]
            if _NEGATION_BEFORE.search(before):
                continue
            line = text[:match.start()].count("\n") + 1
            out.append(f"{label} claim line {line}: "
                       + match.group(0))
    # closed/complete stay row-scoped (S/T/V rows): the
    # words occur legitimately in prose about CI runs.
    for line in section.splitlines():
        if not re.match(r"\| (S-\d+|T-\d+|T-1\.\.T-7"
                        r"|V-\d+) ", line):
            continue
        if re.search(r"\b(closed|complete)\b", line, re.I):
            out.append("closed/complete in row: " + line[:40])
    return out


class TestV6Round14Classification(unittest.TestCase):
    """V-6: S-1/S-2/S-5/S-8 owner gates by live criteria,
    T-1..T-7 No-Go, round-14 table names V-1..V-6."""

    def test_s_items_not_live_complete_and_t_no_go(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Round 15 section follows; scope to round 14 only.
        section = audit.split("## توجيه المنفذ 14", 1)[1] \
            .split("\n## ", 1)[0]
        for item in ("V-1", "V-2", "V-3", "V-4", "V-5", "V-6"):
            self.assertIn(f"| {item} ", section, item)
        for item in ("S-1", "S-2", "S-5", "S-8"):
            row = [ln for ln in section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            self.assertIn("غير منجز حيًا", row[0], item)
            self.assertIn("مالك", row[0], item)
        self.assertIn("T-1..T-7", section)
        self.assertIn("**No-Go**", section)
        self.assertIn("M0–M8", section)
        self.assertEqual(classification_violations(section), [])
        # V-1 ordering: the paste makes a new head needing
        # its own completed green CI before any merge.
        self.assertIn("يصنع رأسًا جديدًا", section)
        self.assertIn("CI مكتملًا أخضر خاصًا به", section)
        gates = read("docs/GATES.md")
        t_section = gates.split("T-1..T-7", 1)[1].split(
            "## مقاييس", 1)[0]
        for item in ("T-1", "T-2", "T-3", "T-4", "T-5", "T-6",
                     "T-7"):
            row = [ln for ln in t_section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            self.assertIn("**No-Go**", row[0], item)
        self.assertEqual(classification_violations(t_section),
                         [])

    def test_treated_go_inserted_in_s_row_rejected(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Round 15 section follows; scope to round 14 only.
        section = audit.split("## توجيه المنفذ 14", 1)[1] \
            .split("\n## ", 1)[0]
        for claim in ("treated", "Go", "منجز حيًا",
                      # Final-recheck escapes, verbatim:
                      "go", "منجزٌ حيًا", "اكتمل حيًا"):
            variant = section.replace(
                "| S-1 ", f"| S-1 {claim} ", 1)
            # Required phrases remain; presence alone passed
            # this before the recheck guard.
            self.assertIn("غير منجز حيًا", variant)
            self.assertTrue(
                classification_violations(variant), claim)
        # Claims outside S/T rows: a non-row line and a
        # V row in the round-14 section.
        for variant in (
                section + "\nS-1 treated\n",
                section + "\nالبند منجزٌ حيًا الآن.\n",
                section.replace("| V-1 ", "| V-1 treated ",
                                1),
                section.replace("| V-4 ", "| V-4 go ", 1),
                section.replace("| V-2 ", "| V-2 اكتمل حيًا ",
                                1)):
            self.assertTrue(
                classification_violations(variant),
                variant[-60:])
        # No false positives: required negations and a
        # quoted descriptive mention are not claims.
        for ok in ("غير منجز حيًا", "No-Go",
                   "لا treated/Go لأي بند",
                   "إدخال «treated» في صف كان يمر"):
            self.assertEqual(
                classification_violations(ok), [], ok)


if __name__ == "__main__":
    unittest.main()
