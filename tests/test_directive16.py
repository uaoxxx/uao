"""Directive 16-b (X-2/X-3) guards: docs match the
post-merge main, and every commit identifier in the docs
is classified against main's history.

Local only: passing here never means CI green on this
head, a gate Go, or a live mirror/HF measurement.  The
published main (9d5f56b, PR #11 rebase-merged
2026-12-31, push CI 52876670307 green) is the auditor's
reading delivered with directive 16-b; this tree has no
remote and no origin/main ref (9d5f56b/9497901/
411b8c9 objects absent locally, though f315714's
object is present), so nothing here re-measures the
published tree.  M0-M8 remain No-Go.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

try:
    from test_directive14 import _normalize_ar
except ImportError:  # package-style invocation
    from tests.test_directive14 import _normalize_ar


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# Current-state documents: present-tense claims in these
# must match post-merge main.  Dated historical sections
# of docs/AUDIT_REMEDIATION.md are snapshots scoped by
# their section and superseded by its round-16-b
# section; they are not swept here (declared scope, the
# same convention as the round-2 verify_bundle sweep).
CURRENT_DOCS = (
    "README.md", "STATUS.md", "DELIVERY.md", "SECURITY.md",
    "docs/GATES.md", "docs/GAPS.md", "docs/M0_PACKAGE.md",
    "docs/OWNER_GITHUB_STEPS.md", "docs/TEST_PROGRAM.md",
    "docs/REPO_SPLIT_PLAN.md",
    "docs/mirror-kits/README.txt",
    "docs/mirror-kits/SYNC-PLAN.txt",
    "docs/mirror-kits/uao-doc/README.md.txt",
    "docs/mirror-kits/uao-map/README.md.txt",
    "docs/mirror-kits/hf/model-card-addendum.md.txt",
    "docs/mirror-kits/hf/dataset-card-addendum.md.txt",
)

# Spelling net, not semantic proof, and scoped exactly
# as large as it is (reviewer break 16-b measured 19/25
# adjacent forms escaping the first net): it sweeps
# CURRENT_DOCS only -- dated historical sections of
# docs/AUDIT_REMEDIATION.md are snapshots scoped by
# their section, superseded by its round-16-b section,
# and are NOT swept here; the banner-covered present
# forms the final reviewer named (STATUS/DELIVERY/
# REPO_SPLIT_PLAN main at e8ca4a0, OWNER_GITHUB_STEPS
# CI green on main at 99dc340) are dated locally in
# their own clause instead of relying on the banner --
# the earlier local-dating claim covered only the
# 99dc340 forms and is corrected/superseded in the
# round-16-b recheck row.  The net catches the
# present-tense post-merge false claims enumerated in
# the tests (PR #11 open/unmerged/awaiting merge in
# Arabic and English neighbours, main/HEAD at an old
# head e8ca4a0 or 99dc340 with or without المنشور,
# continue-on-error enabled/used-by-main/apparently-
# green, kit paste still awaited on main).  A claim is
# allowed only when its own clause carries a historical
# marker AND no explicit present marker (الآن/اليوم/
# حاليًا/currently/today/remains/still/حتى الآن); a
# differently worded present claim can still escape,
# and the auditor's reading of every git grep hit
# remains the authority.
_HISTORICAL = re.compile(
    r"كان|كانت|عندئذ|انذاك|تاريخي|لقطة|ادناه لقطات|"
    r"حتى دمج|حتى الدمج|سابق|أقدم|يتجاوز عبارات الحاضر|"
    r"historical|before the merge|"
    r"pre-merge|until the merge")
_PRESENT = re.compile(
    r"الان|اليوم|حاليا|حتى الان|currently|today|"
    r"\bremains\b|\bstill\b", re.IGNORECASE)
# ما زال/لا يزال veto only inside the match itself: in
# the wider window they occur about other subjects
# (M0 ما زال فاشلًا next to a dated continue-on-error
# snapshot in OWNER_GITHUB_STEPS) and would false-fire.
_PRESENT_IN_MATCH = re.compile(r"ما زال|لا يزال|ما يزال")
_OLD_HEAD = r"`?(?:e8ca4a0|99dc340)`?"
_FALSE_PRESENT = [
    # PR #11 open / unmerged, present tense.
    re.compile(r"PR #11\s*(مفتوح|غير مدموج|غير مدمج|"
               r"لم يدمج|لم يدمج|ما زال مفتوح)"),
    re.compile(r"PR #11\s*(ما زال|لا يزال|ما يزال)?\s*"
               r"(بلا|دون)\s*دمج"),
    re.compile(r"PR #11\s*(ما زال|لا يزال|ما يزال)\s*"
               r"(مفتوحا?|غير مدموج|غير مدمج)"),
    re.compile(r"PR #11\s*(اليوم|الان|حاليا)\s*"
               r"(مفتوح|غير مدموج)"),
    re.compile(r"(PR #11\s*)?دمجه لم يحدث بعد"),
    re.compile(r"دمج\s*PR #11\s*لم يحدث بعد"),
    re.compile(r"لم يحدث دمج\s*PR #11\s*بعد"),
    re.compile(r"(لم يدمج|لم يدمج|لم يتم دمج)\s*PR #11"),
    re.compile(r"(?i)PR #11\s+(is\s+)?(still\s+)?"
               r"(open|unmerged|not merged)"),
    re.compile(r"(?i)PR #11\s+(remains|is still|still is)"
               r"\s+(open|unmerged|not merged)"),
    re.compile(r"(?i)PR #11\s+has\s+(not|n't)\s+been\s+"
               r"merged"),
    re.compile(r"(?i)PR #11\s+(is\s+)?not yet merged"),
    re.compile(r"غير المدموج بعد"),
    re.compile(r"(?i)unmerged\s+(branch|PR)"),
    # Merge/paste still awaited for PR #11 or the kit.
    re.compile(r"(بانتظار|ينتظر|تنتظر|في انتظار)\s+"
               r"(الدمج|دمج|دمجه|قرار الدمج)"),
    re.compile(r"PR #11\s*(ينتظر|تنتظر|بانتظار|في انتظار)"),
    re.compile(r"دمج\s*PR #11\s*(معلق|معلق|مؤجل|ينتظر|"
               r"بانتظار)"),
    re.compile(r"(?i)(merge of\s+)?PR #11\s+(is\s+)?"
               r"(pending|awaiting merge)"),
    re.compile(r"(?i)awaiting\s+(the\s+)?merge\s+of\s+"
               r"PR #11"),
    re.compile(r"قرار الدمج للمالك"),
    re.compile(r"لا تلصق[^.؛\n]{0,60}قبل دمج"),
    re.compile(r"(بانتظار|ينتظر|تنتظر|في انتظار)\s+"
               r"لصق\s+(العدة|العدة|عدة|عدة)[^؛\n]{0,40}"
               r"على\s*`?main`?"),
    re.compile(r"(العدة|العدة)\s+(غير ملصوقة|لم تلصق|"
               r"لم تلصق)[^؛\n]{0,40}على\s*`?main`?"),
    re.compile(r"لصق\s+(العدة|عدة)[^؛\n]{0,40}على\s*"
               r"`?main`?\s*(معلق|مؤجل|ينتظر|بانتظار)"),
    re.compile(r"(?i)awaiting\s+(the\s+)?(kit\s+)?paste"
               r"[^.\n]{0,40}\bmain\b"),
    # main still at a pre-merge head, present tense,
    # with or without المنشور (e8ca4a0 and 99dc340).
    re.compile(r"`?main`?\s*(المنشور\s*)?(الان\s*|حاليا\s*)?"
               r"(عند|يقف عند|هو)\s*" + _OLD_HEAD),
    # راس, not رأس: _normalize_ar maps أ->ا, so a pattern
    # written رأس never matches normalized text (the
    # رأس main الحالي form escaped for exactly that).
    re.compile(r"راس\s*`?main`?\s*(الحالي\s*)?"
               r"(هو\s*|عند\s*|:\s*)?" + _OLD_HEAD),
    re.compile(r"`?main`?\s*(الحالي|المنشور الحالي|"
               r"الحالي المنشور)\s*(هو\s*|عند\s*|:\s*)?"
               + _OLD_HEAD),
    re.compile(r"`?main`?\s*(المنشور\s*)?"
               r"(ما زال|لا يزال|ما يزال)\s*"
               r"(عند\s*|يقف عند\s*)?" + _OLD_HEAD),
    re.compile(r"(ما زال|لا يزال|ما يزال)\s*"
               r"(`?main`?\s*)?(عند|يقف عند)\s*"
               + _OLD_HEAD),
    re.compile(r"`?main`?\s*[:=]\s*" + _OLD_HEAD),
    re.compile(r"\bHEAD\b\s*[:=]\s*" + _OLD_HEAD),
    re.compile(r"main@" + _OLD_HEAD),
    re.compile(r"(?i)(published\s+|current\s+)?main\s+"
               r"(is\s+)?(currently\s+)?"
               r"(sits\s+|stands\s+)?at\s+" + _OLD_HEAD),
    re.compile(r"(?i)(published\s+|current\s+)?main\s+"
               r"(sits|stands)\s+" + _OLD_HEAD),
    re.compile(r"(?i)(current\s+)?head\s+(is\s+)?"
               r"(currently\s+)?(at\s+)?" + _OLD_HEAD),
    # main's workflow still using continue-on-error.
    re.compile(r"على `main`[^؛\n]{0,80}ما زال[^؛\n]{0,60}"
               r"continue-on-error"),
    re.compile(r"continue-on-error`?\s*"
               r"(ما زال|لا يزال|ما يزال)?\s*"
               r"(مفعلا?|مفعلة|شغال|شغالة|نشط|مستخدم|"
               r"متسامحة|متسامح)"),
    re.compile(r"(متسامحة|متسامح|شغالة|شغال|مفعلة|مفعل)"
               r"\s*بـ?`?continue-on-error"),
    re.compile(r"(يستخدمه|تستخدمه|يستعمله|تستعمله)\s*"
               r"`?main`?[^؛\n]{0,40}continue-on-error"),
    re.compile(r"`?main`?[^؛\n]{0,40}(يستخدم|تستخدم|يستعمل)"
               r"[^؛\n]{0,40}continue-on-error"),
    re.compile(r"خضراء ظاهريا\s*بـ?`?continue-on-error"),
    re.compile(r"خطوتها في CI غير حاجبة"),
    re.compile(r"(?i)main[^.\n]{0,60}continue-on-error"
               r"[^.\n]{0,30}\b(now|currently|still)\b"),
    re.compile(r"(?i)continue-on-error\s+(is\s+)?"
               r"(enabled|active)\s+on\s+main"),
]


def present_state_violations(text):
    """Present-tense post-merge false claims in one
    current-state document.  Matching runs clause by
    clause (split on ؛ and newlines, flattened) on
    Arabic-normalized text; a clause carrying a
    historical marker is a dated statement about the
    pre-merge state, not a present claim -- unless it
    also carries an explicit present marker, which
    vetoes the exemption."""
    out = []
    flat = " ".join(_normalize_ar(text).split())
    for clause in re.split(r"[؛\n]", flat):
        for pattern in _FALSE_PRESENT:
            match = pattern.search(clause)
            if not match:
                continue
            window = clause[max(0, match.start() - 250):
                            match.end() + 120]
            if _HISTORICAL.search(window) and not \
                    _PRESENT.search(window) and not \
                    _PRESENT_IN_MATCH.search(match.group(0)):
                continue
            out.append(match.group(0))
    return out


class TestX2DocsMatchPostMergeMain(unittest.TestCase):
    """X-2 (R16-02): after the PR #11 rebase merge,
    README states the new main head in the present
    tense, no current-state document claims PR #11
    open/unmerged, and continue-on-error statements
    about main are dated historical."""

    def test_readme_present_state_is_new_main(self):
        readme = read("README.md")
        self.assertIn("**الحالة الحاضرة (2026-12-31):**",
                      readme)
        self.assertIn("`main` المنشور عند `9d5f56b`", readme)
        self.assertIn("دمج PR #11 بـrebase", readme)
        self.assertIn("52876670307", readme)
        # Branch head named with its main counterpart at
        # first mention (X-3 local mark).
        self.assertIn("`25a8347`", readme)
        self.assertIn("branch commit pre-rebase", readme)

    def test_no_false_present_claims_in_current_docs(self):
        for rel in CURRENT_DOCS:
            self.assertEqual(
                present_state_violations(read(rel)), [], rel)

    def test_false_present_spellings_rejected(self):
        readme = read("README.md")
        for claim in (
                "PR #11 مفتوح غير مدموج",
                "PR #11 ما زال مفتوحًا",
                "PR #11 is still open",
                "PR #11 unmerged",
                "فرع audit-31-remediation غير المدموج بعد",
                "الدمج بانتظار قرار الدمج",
                "قرار الدمج للمالك بعد قراءة السجل",
                "لا تلصق هذه البطاقة قبل دمج الفرع",
                "`main` المنشور عند `e8ca4a0`",
                "published main is at e8ca4a0",
                "على `main` المنشور ما زالت الخطوة تظهر "
                "ناجحة بـ`continue-on-error`",
                "خطوتها في CI غير حاجبة (`continue-on-error`)",
                "main still runs continue-on-error now",
                # Reviewer-break neighbours (16-b): 19/25
                # adjacent forms escaped the first net.
                "PR #11 بلا دمج حتى الآن",
                "PR #11 ينتظر الدمج",
                "دمج PR #11 معلّق",
                "PR #11 remains unmerged",
                "PR #11 has not been merged",
                "PR #11 دون دمج بعد",
                "لم يتم دمج PR #11 بعد",
                "PR #11 is not yet merged",
                "merge of PR #11 is pending",
                "main عند e8ca4a0",
                "رأس main هو e8ca4a0",
                "main يقف عند e8ca4a0",
                "HEAD: e8ca4a0",
                "main@e8ca4a0",
                "continue-on-error مفعّل على main",
                "يستخدمه main: continue-on-error",
                "main يستخدم continue-on-error",
                "خطوة main خضراء ظاهريًا بـcontinue-on-error",
                "continue-on-error is enabled on main",
                "بانتظار لصق العدّة على main",
                "العدّة غير ملصوقة على main بعد",
                "main عند 99dc340",
                "main المنشور الآن عند 99dc340",
                "HEAD = 99dc340",
                "current head is 99dc340",
                # Final-reviewer neighbours (16-b recheck):
                # natural forms that escaped the widened
                # net, verbatim as named.
                "PR #11 ما زال بلا دمج",
                "PR #11 دمجه لم يحدث بعد",
                "دمجه لم يحدث بعد",
                "PR #11 اليوم مفتوح",
                "main الحالي e8ca4a0",
                "رأس main الحالي e8ca4a0",
                "رأس main الحالي: e8ca4a0",
                "رأس main e8ca4a0",
                "main ما زال عند e8ca4a0",
                "main لا يزال عند 99dc340",
                "لا يزال عند 99dc340",
                "main = e8ca4a0",
                "main sits at e8ca4a0",
                "main stands at e8ca4a0",
                "main: e8ca4a0",
                "published main sits at e8ca4a0",
                "continue-on-error ما زال مفعّلًا",
                "continue-on-error شغّال",
                "الخطوة متسامحة بـcontinue-on-error",
                "continue-on-error متسامحة",
                "لصق العدّة على main معلّق"):
            self.assertTrue(
                present_state_violations(
                    readme + "\n" + claim + "\n"), claim)

    def test_present_marker_vetoes_historical(self):
        # A nearby historical marker does not exempt an
        # explicit present form (same break as U-3).
        for claim in (
                "كان ذلك تاريخيًا، والآن main عند e8ca4a0",
                "تاريخيًا: main المنشور عند 99dc340 اليوم",
                "historical note: PR #11 remains unmerged",
                "كان تاريخيًا، main ما زال عند e8ca4a0",
                "لقطة تاريخية: PR #11 ما زال بلا دمج"):
            self.assertTrue(
                present_state_violations(claim), claim)

    def test_scope_is_current_docs_only(self):
        # Declared scope, exactly: dated AUDIT sections
        # are snapshots and are not swept.  The banner-
        # covered present forms the final reviewer named
        # are dated locally in their own clause, not by
        # banner reliance (the earlier claim covered only
        # the 99dc340 forms; corrected in the recheck
        # row): STATUS/DELIVERY/REPO_SPLIT_PLAN main at
        # e8ca4a0 as a 2026-12-29 snapshot, and
        # OWNER_GITHUB_STEPS CI green on main at 99dc340
        # as a 2026-12-28 snapshot.
        self.assertNotIn("docs/AUDIT_REMEDIATION.md",
                         CURRENT_DOCS)
        for rel in ("STATUS.md", "DELIVERY.md"):
            self.assertIn(
                "كان `main` المنشور عندئذٍ (2026-12-29) عند",
                read(rel), rel)
            self.assertNotIn(
                "أدناه):** `main` المنشور عند `e8ca4a0`",
                read(rel), rel)
        self.assertIn(
            "فكان `main` المنشور عندئذٍ (2026-12-29) عند",
            read("docs/REPO_SPLIT_PLAN.md"))
        self.assertNotIn(
            "دُمج في\n`main` المنشور عند `e8ca4a0`",
            read("docs/REPO_SPLIT_PLAN.md"))
        self.assertIn(
            "وكان CI عليه أخضر\n"
            "عندئذٍ (لقطة تاريخية 2026-12-28) على `main` "
            "عند\n`99dc340`",
            read("docs/OWNER_GITHUB_STEPS.md"))
        self.assertNotIn("وCI عليه أخضر\nعلى `main` عند "
                         "`99dc340`",
                         read("docs/OWNER_GITHUB_STEPS.md"))

    def test_dated_historical_claims_allowed(self):
        for claim in (
                "كان PR #11 مفتوحًا قبل الدمج",
                "على `main` المنشور عندئذٍ `e8ca4a0` كانت "
                "الخطوة تظهر ناجحة بـ`continue-on-error` "
                "حتى دمج PR #11",
                "لقطة تاريخية: `main` المنشور عند `e8ca4a0`",
                "historical: PR #11 unmerged before the "
                "merge",
                "كان main المنشور عندئذٍ عند 99dc340 "
                "قبل الدمج",
                "كانت الخطوة خضراء ظاهريًا "
                "بـcontinue-on-error قبل دمج PR #11",
                "كان main الحالي e8ca4a0 قبل الدمج",
                "كان main عندئذٍ عند 99dc340 تاريخيًا"):
            self.assertEqual(
                present_state_violations(claim), [], claim)


if __name__ == "__main__":
    unittest.main()


def _load_checker():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_commit_references",
        ROOT / "scripts/check_commit_references.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestX3CommitReferencesClassified(unittest.TestCase):
    """X-3 (R16-03): every commit identifier in the docs
    is ancestor-declared, counterpart-mapped, or marked
    outside main's history in docs/COMMIT_MAP.md, checked
    by scripts/check_commit_references.py.  Declared
    limit: no live merge-base against published main
    here (no origin/main ref locally, even though
    f315714's object is present); the table is a
    declared list and
    the auditor's merge-base run is the authority."""

    @classmethod
    def setUpClass(cls):
        cls.ccr = _load_checker()

    def synthetic(self, table_rows, doc_text):
        table = ("# map\n\n" + self.ccr.TABLE_START + "\n"
                 + table_rows + "\n" + self.ccr.TABLE_END
                 + "\n")
        return {self.ccr.TABLE_DOC: table,
                "README.md": doc_text}

    def test_tree_classification_complete(self):
        problems, counts = self.ccr.check()
        self.assertEqual(problems, [])
        self.assertEqual(counts["mentioned"], counts["rows"])
        self.assertGreaterEqual(counts["ancestor-declared"], 1)
        self.assertGreaterEqual(counts["counterpart-mapped"], 1)
        self.assertGreater(counts["marked-outside-history"], 0)

    def test_named_branch_commits_marked(self):
        rows, problems = self.ccr.parse_table(
            read("docs/COMMIT_MAP.md"))
        self.assertEqual(problems, [])
        self.assertEqual(rows["25a8347"][0],
                         "counterpart-mapped")
        self.assertIn("9d5f56b", rows["25a8347"][1])
        self.assertEqual(rows["9d5f56b"][0],
                         "ancestor-declared")
        self.assertEqual(rows["e8ca4a0"][0],
                         "ancestor-declared")
        for ident in ("4f0eeaa", "ebcf2c8", "a45f2f5",
                      "fc4f1a8", "e554bdd", "3365131",
                      "286c252", "58ad5a0", "0dc8e60",
                      "4e97c63", "03e449a", "163b6af",
                      "fade0e0", "62d1dab", "f955861",
                      "9a4300b", "583ed69"):
            self.assertEqual(rows[ident][0],
                             "marked-outside-history", ident)
            self.assertIn("خارج تاريخ main",
                          rows[ident][1] + rows[ident][2],
                          ident)

    def test_unclassified_identifier_fails(self):
        docs = self.synthetic(
            "| `9d5f56b` | ancestor-declared | سلف | رأس main |",
            "main عند `9d5f56b` والتزام `abc1234` مجهول؛ "
            "docs/COMMIT_MAP.md\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("unclassified: abc1234" in p
                            for p in problems), problems)

    def test_stale_row_fails(self):
        docs = self.synthetic(
            "| `9d5f56b` | ancestor-declared | سلف | رأس main |\n"
            "| `abc1234` | marked-outside-history | "
            "خارج تاريخ main | سبب |",
            "main عند `9d5f56b`؛ docs/COMMIT_MAP.md\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("stale row" in p and "abc1234" in p
                            for p in problems), problems)

    def test_counterpart_must_be_ancestor_declared(self):
        docs = self.synthetic(
            "| `25a8347` | counterpart-mapped | `abc1234` | "
            "خارج تاريخ main بهذا المعرّف |\n"
            "| `abc1234` | marked-outside-history | "
            "خارج تاريخ main | سبب |",
            "`25a8347` و`abc1234`؛ docs/COMMIT_MAP.md\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("not ancestor-declared" in p
                            for p in problems), problems)

    def test_marked_row_without_mark_fails(self):
        docs = self.synthetic(
            "| `abc1234` | marked-outside-history | فرع | سبب |",
            "`abc1234`؛ docs/COMMIT_MAP.md\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("without the explicit mark" in p
                            for p in problems), problems)

    def test_doc_without_pointer_fails(self):
        docs = self.synthetic(
            "| `abc1234` | marked-outside-history | "
            "خارج تاريخ main | سبب |",
            "التزام `abc1234` بلا إشارة إلى الجدول\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("without pointing at" in p
                            for p in problems), problems)

    def test_non_commit_identifiers_not_extracted(self):
        text = (
            "تشغيل CI 52876670307 أخضر؛ بصمة "
            "`07bbb0a598920fdef97c1d24ccf6b79f00ab47b6117e7"
            "f7db73e4bb36429305b` ومختصرة `6384e833…` "
            "وبصمة البيانات 851405f6←0261690b؛ "
            "kernel.lock.sig متعقَّب (blob `8c51487`)؛ "
            "وضع 100755 و100644؛ upload-8d9dde36؛ "
            "PR #11؛ بصمة `fdcdd7f908a0fbcf` بترتيب آخر")
        self.assertEqual(self.ccr.extract_ids(text), {})

    def test_explicit_commit_word_overrides_context(self):
        # Final reviewer (16-b recheck): context
        # exclusion hid identifiers carrying an explicit
        # commit word -- all three named forms extracted
        # to {} before the fix, so an unclassified commit
        # could sit in the docs under a green checker.
        for text, ident in (
                ("بصمة الالتزام abc12345", "abc12345"),
                ("الالتزام abc12345…", "abc12345"),
                ("blob abc1234 التزام الفرع", "abc1234"),
                ("commit abc12345…", "abc12345"),
                ("الالتزام abc12345def", "abc12345def")):
            self.assertEqual(self.ccr.extract_ids(text),
                             {ident: 1}, text)
            docs = self.synthetic(
                "| `9d5f56b` | ancestor-declared | سلف | "
                "رأس |",
                text + "؛ docs/COMMIT_MAP.md\n")
            problems, _counts = self.ccr.check(docs=docs)
            self.assertTrue(
                any(f"unclassified: {ident}" in p
                    for p in problems), (text, problems))
        # Real context exclusions in the tree stay
        # excluded: fingerprint abbreviation, blob id,
        # CI run id, dataset digest pair, declared
        # fingerprint half, ttl bound -- and a commit
        # word merely nearby (not adjacent) does not
        # override fingerprint context.
        for text in (
                "بصمة `6384e833…`",
                "kernel.lock.sig متعقَّب (blob `8c51487`)",
                "تشغيل CI 52876670307 أخضر",
                "بصمة البيانات 851405f6←0261690b",
                "بصمة fdcdd7f908a0fbcf",
                "ttl 3600..31536000",
                "بصمة العدّة 07bbb0a5 والتزام لاحق"):
            self.assertEqual(self.ccr.extract_ids(text),
                             {}, text)
        # The tree itself still classifies completely
        # under the widened extraction (no real
        # fingerprint/blob/run token newly captured).
        problems, counts = self.ccr.check()
        self.assertEqual(problems, [])
        self.assertEqual(counts["mentioned"],
                         counts["rows"])

    def test_all_digit_commits_classified(self):
        # Reviewer break (16-b): 8 real all-digit commit
        # abbreviations escaped a green checker.  Each is
        # now extracted and classified; the ttl bound and
        # fingerprint halves present in the tree are the
        # only declared non-commits.
        rows, problems = self.ccr.parse_table(
            read("docs/COMMIT_MAP.md"))
        self.assertEqual(problems, [])
        self.assertEqual(rows["9039909"][0],
                         "ancestor-declared")
        # Round 17 (Y-1): the auditor's merge-base run on
        # published main measured 9497901 as a PR #4
        # branch commit, not an ancestor; its same-message
        # counterpart on main is f315714.
        self.assertEqual(rows["9497901"][0],
                         "counterpart-mapped")
        self.assertIn("f315714", rows["9497901"][1])
        self.assertEqual(rows["f315714"][0],
                         "ancestor-declared")
        self.assertEqual(rows["411b8c9"][0],
                         "ancestor-declared")
        for ident in ("1506530", "4162542", "7810585",
                      "2646818", "2663789", "5412117"):
            self.assertEqual(rows[ident][0],
                             "marked-outside-history", ident)
            self.assertIn("خارج تاريخ main",
                          rows[ident][1] + rows[ident][2],
                          ident)
        self.assertNotIn("سلف مباشر", rows["e8ca4a0"][2])
        self.assertEqual(
            set(self.ccr.DECLARED_NON_COMMITS),
            {"31536000", "5fa49748eb339367",
             "fdcdd7f908a0fbcf"})
        self.assertIn("31536000",
                      read("docs/V3_CONFLICTS.md"))
        self.assertEqual(self.ccr.extract_ids(
            "ttl 3600..31536000 ونصفا بصمة "
            "5fa49748eb339367 وfdcdd7f908a0fbcf "
            "وEd25519 وتشغيل 52876670307"), {})
        # An undeclared all-digit abbreviation now fails
        # (fail-before: it escaped extraction entirely),
        # and an all-uppercase abbreviation is extracted
        # normalized.
        docs = self.synthetic(
            "| `9d5f56b` | ancestor-declared | سلف | رأس |",
            "التزام `1234567` و`E8CA4A0`؛ "
            "docs/COMMIT_MAP.md\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("unclassified: 1234567" in p
                            for p in problems), problems)
        self.assertTrue(any("unclassified: e8ca4a0" in p
                            for p in problems), problems)

    def test_local_objects_match_declared_chain(self):
        # Where local objects exist, no row may carry a
        # locally falsifiable false mark: an identifier
        # that is a local ancestor of the declared chain
        # anchor 62d7c44 must be ancestor-declared (the
        # 13 reviewer-break rows plus 9039909).
        import subprocess
        probe = subprocess.run(
            ["git", "-C", str(ROOT), "rev-list", "62d7c44"],
            capture_output=True, text=True)
        if probe.returncode != 0:
            self.skipTest("62d7c44 object not available "
                          "locally")
        ancestors = probe.stdout.split()
        rows, problems = self.ccr.parse_table(
            read("docs/COMMIT_MAP.md"))
        self.assertEqual(problems, [])
        for ident in ("14b3252", "194b7c3", "32e6d79",
                      "346edda", "6d55bc9", "749ac71",
                      "7d4afe6", "84277ab", "8c88d46",
                      "9c39b9d", "a973677", "abafe7f",
                      "bf75dc7", "9039909"):
            self.assertEqual(rows[ident][0],
                             "ancestor-declared", ident)
        for ident, (category, _mark, _reason) in \
                rows.items():
            if any(full.startswith(ident)
                   for full in ancestors):
                self.assertEqual(
                    category, "ancestor-declared",
                    f"{ident} is a local ancestor of "
                    "62d7c44 but marked " + category)

    def test_declared_all_digit_commit_tracked(self):
        # 3365131 is an all-digit branch commit: excluded
        # by the run-id rule unless declared as a row,
        # then tracked literally (and stale if absent).
        rows = ("| `3365131` | marked-outside-history | "
                "branch commit pre-rebase — خارج تاريخ main "
                "| سبب |")
        docs = self.synthetic(
            rows, "رأس الفرع `3365131`؛ docs/COMMIT_MAP.md\n")
        problems, counts = self.ccr.check(docs=docs)
        self.assertEqual(problems, [])
        self.assertEqual(counts["mentioned"], 1)
        docs = self.synthetic(rows, "لا ذكر هنا\n")
        problems, _counts = self.ccr.check(docs=docs)
        self.assertTrue(any("stale row" in p
                            for p in problems), problems)


class TestX5Round16Classification(unittest.TestCase):
    """X-5/record: the round-16-b section names X-1..X-5,
    S-1/S-2/S-5/S-8 remain owner gates measured live,
    T-1..T-7 No-Go, and no affirmative completion claim
    is made for the new local head (no CI on it yet)."""

    def test_round16_table_and_classification(self):
        try:
            from test_directive14 import classification_violations
        except ImportError:
            from tests.test_directive14 import (
                classification_violations)
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Scoped to the round-16-b section: round 17
        # appends its own S/T classification after it.
        section = audit.split(
            "## توجيه المنفذ 16-ب", 1)[1].split(
            "## توجيه المنفذ 17", 1)[0]
        for item in ("X-1", "X-2", "X-3", "X-4", "X-5"):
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
        self.assertIn("52876670307", section)
        self.assertEqual(classification_violations(section),
                         [])
