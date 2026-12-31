"""Directive 15 (W-3/W-4/W-5) behavioural guards.

Local only: passing here never means CI green on this
head, a gate Go, or a live mirror/HF measurement.  The
synthetic mirrors match the declared real shape
(scripts/mirror_reference.json lists, SP-02 differ names,
root README.md + root LICENSE in each mirror) but are
synthetic; the auditor measures the live mirrors.
M0-M8 remain No-Go.
"""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

try:
    from test_directive14 import (_normalize_ar,
                                  build_real_shape,
                                  classification_violations)
except ImportError:  # package-style invocation
    from tests.test_directive14 import (
        _normalize_ar, build_real_shape,
        classification_violations)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def measure_cli(uao, *mirrors, reference=None):
    args = [sys.executable, "scripts/post_owner_step.py",
            "measure"]
    for name, path in mirrors:
        args += ["--mirror", f"{name}={path}"]
    args += ["--uao", str(uao), "--main-ref", "main"]
    if reference is not None:
        args += ["--reference", str(reference)]
    return subprocess.run(args, cwd=ROOT, capture_output=True,
                          text=True, timeout=120)


class TestW3LicenseDeclaredCompared(unittest.TestCase):
    """W-3 (R15-03): root LICENSE in both mirrors since
    their import commits was counted unexpected drift, so
    even a fully correct sync exited rc=1.  Decision:
    LICENSE is declared mirror-own by name (outside
    project/) AND content-compared against uao main's
    LICENSE (the own spec's "compared" list), because it
    is the same proprietary all-rights-reserved license --
    declaring it own must not silently swallow a
    different license.  A deliberately divergent mirror
    license must change the declaration itself, which
    capture diffs and refuses without --i-confirm-resync.
    """

    def test_license_declared_compared_in_reference(self):
        reference = json.loads(
            read("scripts/mirror_reference.json"))
        for name, count in (("uao-doc", 2), ("uao-map", 75)):
            own = reference["own"][name]
            self.assertIn("LICENSE", own["exact"], name)
            self.assertIn("LICENSE", own["names"], name)
            self.assertEqual(own["compared"], ["LICENSE"], name)
            self.assertEqual(own["expected_count"], count, name)
        self.assertIn("own_differ", reference["own_provenance"])

    def test_current_shape_differ_12_6_no_license_unexpected(self):
        # Auditor's W-3 check on synthetic mirrors in the
        # current real shape (uao-doc: root README +
        # project/README among 38 copied + root LICENSE;
        # uao-map: 21 copied + root README + roadmap/ +
        # root LICENSE): the LICENSE unexpected line is
        # gone and rc=1 remains only because differ=12/6.
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(Path(td))
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("differ=12", proc.stdout)
            self.assertIn("differ=6", proc.stdout)
            self.assertEqual(
                proc.stdout.count("unexpected_own=0"), 2,
                proc.stdout)
            self.assertEqual(
                proc.stdout.count("own_differ=0"), 2,
                proc.stdout)
            self.assertNotIn(
                "unexpected file outside project/ "
                "(drift): LICENSE", proc.stdout)
            self.assertEqual(
                proc.stdout.count(
                    "mirror-own by design (declared): "
                    "LICENSE"), 2, proc.stdout)

    def test_fully_synced_mirrors_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[])
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout.count(" differ=0"), 2)

    def test_undeclared_own_file_is_drift(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, _mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                extra_doc={"NOTES.md": "undeclared own\n"})
            proc = measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("unexpected_own=1", proc.stdout)
            self.assertIn("unexpected file outside project/ "
                          "(drift): NOTES.md", proc.stdout)

    def test_license_content_differs_is_own_differ(self):
        # The compared half of the decision: a mirror
        # LICENSE with different bytes is named drift in
        # each mirror, not swallowed by the own
        # declaration, even when every copied file syncs.
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                extra_doc={"LICENSE": "a different license\n"},
                extra_map={"LICENSE": "also different\n"})
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertEqual(
                proc.stdout.count("own_differ=1"), 2,
                proc.stdout)
            self.assertEqual(
                proc.stdout.count(
                    "declared mirror-own file differs from "
                    "main (drift): LICENSE"), 2, proc.stdout)
            self.assertNotIn("unexpected_own=1", proc.stdout)

    def test_missing_license_is_drift(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                omit_doc_own=("LICENSE",),
                omit_map_own=("LICENSE",))
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("declared mirror-own file missing "
                          "(drift): LICENSE", proc.stdout)
            self.assertIn("own_count drift", proc.stdout)

    def test_removing_license_declaration_reddens(self):
        # Mutation: strip LICENSE from the declaration
        # (exact/names/compared/count) and the fully synced
        # mirror must redden with LICENSE unexpected --
        # the declaration is load-bearing, not decoration.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, _mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[])
            reference = json.loads(
                read("scripts/mirror_reference.json"))
            own = reference["own"]["uao-doc"]
            own["exact"].remove("LICENSE")
            own["names"].remove("LICENSE")
            own["compared"] = []
            own["expected_count"] -= 1
            mutated = td / "mutated.json"
            mutated.write_text(json.dumps(reference),
                               encoding="utf-8")
            proc = measure_cli(uao, ("uao-doc", doc),
                               reference=mutated)
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("unexpected file outside project/ "
                          "(drift): LICENSE", proc.stdout)

    def test_capture_regenerates_compared_declaration(self):
        # A live capture at owner sync must regenerate the
        # same declaration (compared=[LICENSE], counts
        # 2/75), and measuring against the captured
        # reference exits 0 on synced mirrors.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            uao, doc, mapr, _ref = build_real_shape(
                td, doc_differ=[], map_differ=[])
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
            for name, count in (("uao-doc", 2),
                                ("uao-map", 75)):
                own = reference["own"][name]
                self.assertEqual(own["compared"], ["LICENSE"],
                                 name)
                self.assertEqual(own["expected_count"], count,
                                 name)
                self.assertIn("LICENSE", own["names"], name)
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr),
                               reference=captured)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)


class TestW3MeasureSummaryLine(unittest.TestCase):
    """Reviewer break (round 15 recheck): the final drift
    summary line said "declared mirror-own files are not
    drift" unconditionally, even when own_differ /
    missing_own / unexpected files were the drift named
    directly above it.  The summary must not negate drift
    that exists: the blanket sentence is allowed only
    when no own/unexpected drift is present, and the
    clean case gets its own accurate line."""

    BLANKET = "declared mirror-own files are not drift"

    def _summary(self, proc):
        lines = (proc.stdout + proc.stderr).splitlines()
        hits = [ln for ln in lines
                if "no drift:" in ln
                or "undeclared drift:" in ln]
        self.assertEqual(len(hits), 1, proc.stdout + proc.stderr)
        return hits[0]

    def test_clean_summary_line(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[])
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn(
                "no drift: every expected copied file is "
                "present and identical and declared "
                "mirror-own files match their declaration "
                "(not drift)", self._summary(proc))

    def test_differ_only_summary_keeps_blanket(self):
        # differ=12/6 copied drift, own set clean: the
        # blanket sentence is true here and only here.
        with tempfile.TemporaryDirectory() as td:
            uao, doc, mapr, _ref = build_real_shape(Path(td))
            proc = measure_cli(uao, ("uao-doc", doc),
                               ("uao-map", mapr))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            summary = self._summary(proc)
            self.assertIn(self.BLANKET, summary)
            self.assertNotIn("ARE drift", summary)

    def test_own_differ_summary_does_not_negate_drift(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, _mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                extra_doc={"LICENSE": "a different license\n"})
            proc = measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            self.assertIn("own_differ=1", proc.stdout)
            summary = self._summary(proc)
            self.assertNotIn(self.BLANKET, summary)
            self.assertIn("own_differ", summary)
            self.assertIn("ARE drift", summary)

    def test_missing_own_summary_does_not_negate_drift(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, _mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                omit_doc_own=("LICENSE",))
            proc = measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            summary = self._summary(proc)
            self.assertNotIn(self.BLANKET, summary)
            self.assertIn("missing_own", summary)
            self.assertIn("ARE drift", summary)

    def test_unexpected_summary_does_not_negate_drift(self):
        with tempfile.TemporaryDirectory() as td:
            uao, doc, _mapr, _ref = build_real_shape(
                Path(td), doc_differ=[], map_differ=[],
                extra_doc={"NOTES.md": "undeclared own\n"})
            proc = measure_cli(uao, ("uao-doc", doc))
            self.assertEqual(proc.returncode, 1,
                             proc.stdout + proc.stderr)
            summary = self._summary(proc)
            self.assertNotIn(self.BLANKET, summary)
            self.assertIn("unexpected_own", summary)
            self.assertIn("ARE drift", summary)

    def test_capture_limits_disclosed_at_full_size(self):
        # Declared limits, behaviour unchanged (reviewer
        # partials): a first capture has no previous
        # reference to diff against, and the declaration
        # diff trusts the previous reference file as-is --
        # pre-editing it (e.g. deleting "compared") to
        # match a drifted declaration defeats the refusal.
        # Both must be disclosed in the tool docstring.
        script = read("scripts/post_owner_step.py")
        self.assertIn("first capture", script)
        self.assertIn("no previous reference to diff "
                      "against", script)
        self.assertIn("trusts the previous reference file "
                      "as-is", script)
        self.assertIn('deleting "compared"', script)


# Spelling net, not semantic proof: these patterns catch
# the awaiting-paste claim measured in README at 4f0eeaa
# (R15-04) and its near neighbours; a differently worded
# awaiting claim can still escape, and no pattern here
# proves README true -- that is read, not regexed.
# Round 15 reviewer break: 14/20 adjacent waiting forms
# escaped the first net (ينتظر لصق المالك, في انتظار لصق
# المالك, لم يتم لصق العدّة بعد, العدّة غير ملصوقة بعد,
# بانتظارِ لصقٍ جديد with tashkeel, awaiting owner's
# paste, waiting for the owner to paste, not pasted yet,
# among them).  The net below catches those forms and
# their natural neighbours; matching runs on Arabic-
# normalized text (tashkeel/tatweel stripped, alef forms
# unified, so بانتظارِ لصقٍ matches بانتظار لصق and
# أن يلصق matches ان يلصق).  Every waiting pattern
# requires a paste word, so unrelated waiting -- README's
# بانتظار إعادة فحص مستقلة (SSHSIG) -- does not fire.
# The declared limit stands: a spelling net, not a
# semantic proof.
_AWAITING_PASTE = re.compile(
    r"((بانتظار|انتظار|ينتظر|تنتظر|منتظر|منتظرة)\s+"
    r"(لصق|لصقها|ان\s+يلصق|ان\s+تلصق)"
    r"|لم\s+يتم\s+(بعد\s+)?لصق"
    r"|لم\s+يحدث\s+لصق"
    r"|لم\s+(تلصق|يلصقها|تلصقها)"
    r"|(غير|ليست|ليس)\s+ملصوق"
    r"|(?i:awaiting\s+(the\s+|a\s+|an\s+)?"
    r"(owner['’]?s\s+|owner\s+)?paste"
    r"|awaits\s+(the\s+)?(owner['’]?s\s+|owner\s+)?paste"
    r"|waiting\s+for\s+(the\s+)?"
    r"(owner\s+to\s+paste|a\s+paste|paste)"
    r"|waiting\s+to\s+be\s+pasted"
    r"|waiting\s+on\s+(the\s+)?(owner['’]?s\s+)?paste"
    r"|paste\s+(still\s+)?outstanding"
    r"|pending\s+(the\s+)?(owner['’]?s\s+|owner\s+)?paste"
    r"|paste\s+pending"
    r"|(has\s+|have\s+|had\s+)?not\s+(yet\s+)?"
    r"(been\s+)?pasted"
    r"|yet\s+to\s+be\s+pasted"
    r"|still\s+to\s+be\s+pasted))")


def readme_paste_violations(readme, live_sha, kit_sha):
    """W-4 (R15-04): when the live workflow fingerprint
    equals the kit fingerprint, the kit is pasted on that
    head, so README must not claim a kit is awaiting
    paste.  When the fingerprints differ the claim may
    be true and this guard does not fire.  Spelling net,
    not semantic proof (see _AWAITING_PASTE)."""
    if live_sha != kit_sha:
        return []
    # Arabic normalization (tashkeel stripped by
    # _normalize_ar, tatweel here) so vocalized forms
    # like بانتظارِ لصقٍ جديد match the unvocalized net.
    normalized = _normalize_ar(readme).replace("ـ", "")
    match = _AWAITING_PASTE.search(normalized)
    if match:
        return ["awaiting-paste claim while live==kit: "
                + match.group(0)]
    return []


class TestW4ReadmeMatchesPastedHead(unittest.TestCase):
    """W-4 (R15-04): README described the kit as awaiting
    a new owner paste on the very head carrying the paste
    (4f0eeaa).  README now states the pasted head, the
    kit fingerprint, the completed green CI run on that
    head, the main-vs-branch continue-on-error split, and
    that the M0/Ran log lines were not read with our
    tools; a fingerprint-conditional guard rejects the
    awaiting claim returning while live==kit."""

    def _shas(self):
        live = hashlib.sha256(
            (ROOT / ".github/workflows/training.yml")
            .read_bytes()).hexdigest()
        kit = hashlib.sha256(
            (ROOT / "docs/owner-paste/training.yml")
            .read_bytes()).hexdigest()
        return live, kit

    def test_readme_states_pasted_head_and_ci(self):
        readme = read("README.md")
        live, kit = self._shas()
        self.assertEqual(live, kit)
        self.assertEqual(
            readme_paste_violations(readme, live, kit), [])
        self.assertIn("**الحالة الحاضرة (2026-12-31):**",
                      readme)
        # X-2 (directive 16-b): PR #11 rebase-merged;
        # main at 9d5f56b, push CI green by the auditor's
        # reading, log not read with our tools.
        self.assertIn("`main` المنشور عند `9d5f56b`", readme)
        self.assertIn("52876670307", readme)
        self.assertIn("مكتمل أخضر بقراءة المدقق", readme)
        self.assertIn("لم يُقرأ السجل", readme)
        self.assertIn("بأدواتنا", readme)
        self.assertIn("`25a8347`", readme)
        self.assertIn("branch commit pre-rebase", readme)
        self.assertIn("`4f0eeaa`", readme)
        self.assertIn("`ebcf2c8`", readme)
        self.assertIn(kit, readme)
        self.assertIn("52860422899", readme)
        # main now has no continue-on-error; the e8ca4a0
        # state is dated history until the merge.  The
        # fingerprint-conditional awaiting-paste guard
        # above is unchanged: live==kit on main too, so
        # an awaiting-paste claim is still rejected.
        self.assertIn("في سير عمل `main` الحالي بلا", readme)
        self.assertIn("تاريخيًا قبل الدمج", readme)
        self.assertIn("بـ`continue-on-error` حتى دمج PR #11",
                      readme)
        self.assertIn("M0 غير مستوفى", readme)
        self.assertIn("No-Go", readme)

    def test_awaiting_claim_rejected_when_live_equals_kit(self):
        readme = read("README.md")
        live, kit = self._shas()
        self.assertEqual(live, kit)
        for claim in (
                # The R15-04 sentence itself, verbatim form:
                "عدّة محدثة بترويسة محايدة (V-4) بانتظار لصق "
                "مالك جديد",
                "العدّة بانتظار أن يلصق المالك",
                "العدّة لم تُلصق بعد",
                "kit awaiting owner paste",
                "pending paste: owner to apply",
                "the kit is not yet pasted",
                # Reviewer break (round 15 recheck): 14/20
                # adjacent waiting forms escaped while
                # live==kit.  Each named form is pinned:
                "ينتظر لصق المالك",
                "في انتظار لصق المالك",
                "لم يتم لصق العدّة بعد",
                "العدّة غير ملصوقة بعد",
                "بانتظارِ لصقٍ جديد",
                "awaiting owner's paste",
                "waiting for the owner to paste",
                "not pasted yet",
                # Natural neighbours of the same claim:
                "العدّة تنتظر لصق المالك",
                "في انتظار أن يلصق المالك العدّة",
                "لم يتم لصقها بعد",
                "العدّة ليست ملصوقة بعد",
                "بانتظار لصقها من المالك",
                "awaiting the owner's paste",
                "awaiting a paste from the owner",
                "waiting for a paste",
                "waiting to be pasted",
                "the kit has not been pasted yet",
                "yet to be pasted",
                "لم يحدث لصق العدّة بعد",
                "waiting on the owner's paste",
                "paste still outstanding"):
            variant = readme + "\n" + claim + "\n"
            self.assertTrue(
                readme_paste_violations(variant, live, kit),
                claim)

    def test_no_false_positive_on_unrelated_waiting(self):
        # The widened net must not redden waiting claims
        # that are not about a paste: README's SSHSIG line
        # "بانتظار إعادة فحص مستقلة" stays clean, as do
        # its English neighbours.
        readme = read("README.md")
        live, kit = self._shas()
        self.assertEqual(live, kit)
        self.assertIn("بانتظار إعادة فحص مستقلة", readme)
        self.assertEqual(
            readme_paste_violations(readme, live, kit), [])
        for innocent in (
                "بانتظار إعادة فحص مستقلة",
                "في انتظار مراجعة مستقلة",
                "ينتظر فحصًا مستقلًا",
                "awaiting independent recheck",
                "waiting for the owner to review",
                "not yet reviewed"):
            self.assertEqual(
                readme_paste_violations(innocent, live, kit),
                [], innocent)

    def test_awaiting_claim_allowed_when_fingerprints_differ(self):
        # Conditional, not a blanket ban: before a paste
        # (live != kit) the awaiting claim can be true.
        for claim in ("عدّة بانتظار لصق مالك جديد",
                      "ينتظر لصق المالك",
                      "awaiting owner's paste",
                      "not pasted yet"):
            self.assertEqual(
                readme_paste_violations(
                    claim, "0" * 64, "1" * 64), [], claim)


class TestW5Round15Classification(unittest.TestCase):
    """W-5: S-1/S-2/S-5/S-8 remain owner gates measured
    live, T-1..T-7 No-Go; the round-15 record names
    W-1..W-5 and makes no affirmative completion claim
    for the new local head (no CI on it yet)."""

    def test_round15_table_and_classification(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Scope to the round-15 section only; later
        # rounds (16-b) carry their own S/T rows.
        section = audit.split("## توجيه المنفذ 15", 1)[1]
        section = section.split("## توجيه المنفذ 16", 1)[0]
        for item in ("W-1", "W-2", "W-3", "W-4", "W-5"):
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
        self.assertIn("52860422899", section)
        self.assertEqual(classification_violations(section),
                         [])


if __name__ == "__main__":
    unittest.main()
