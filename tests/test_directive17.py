"""Directive 17 (Y-1..Y-3) guards.

Y-1: the two COMMIT_MAP rows the auditor measured wrong
on published main (9497901, 411b8c9) plus the newly
mentioned counterpart f315714 stay at the auditor's
measured classification; reverting any of them fails.
The source of the correction is the auditor's declared
merge-base measurement on published main, not a local
live check -- no origin/main ref and no 9d5f56b /
9497901 / 411b8c9 object exists locally, so no live
merge-base against published main is possible here,
even though f315714's object is present locally
(ancestor of remotes/published/audit-r7-remediation,
not of HEAD).

Local only: passing here never means CI green on this
head, a gate Go, or a live mirror/HF measurement.
M0-M8 remain No-Go.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text


def read(rel):
    return doc_text(rel)


def _load_checker():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_commit_references",
        ROOT / "scripts/check_commit_references.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestY1AuditorMeasuredRows(unittest.TestCase):
    """Y-1 (R17-01/R17-02): 9497901 counterpart-mapped
    to f315714, 411b8c9 and f315714 ancestor-declared,
    pinned in the checker to the auditor's measurement
    on published main."""

    @classmethod
    def setUpClass(cls):
        cls.ccr = _load_checker()

    def synthetic(self, rows):
        table = ("# map\n\n" + self.ccr.TABLE_START + "\n"
                 + rows + "\n" + self.ccr.TABLE_END + "\n")
        doc = ("`9497901` و`411b8c9` و`f315714`؛ "
               "docs/COMMIT_MAP.md\n")
        return {self.ccr.TABLE_DOC: table,
                "README.md": doc}

    GOOD_ROWS = (
        "| `9497901` | counterpart-mapped | `f315714` | "
        "خارج تاريخ main بهذا المعرّف وليس سلفًا لـmain؛ "
        "مقابله على main بالرسالة نفسها |\n"
        "| `411b8c9` | ancestor-declared | سلف main معلن "
        "| سلف main بقياس المدقق |\n"
        "| `f315714` | ancestor-declared | سلف main معلن "
        "| سلف main بقياس المدقق؛ مقابله على main "
        "بالرسالة نفسها |")

    def test_tree_rows_and_counts(self):
        problems, counts = self.ccr.check()
        self.assertTrue(problems == [], f"{len(problems)} problems (content not printed)")
        self.assertEqual(counts, {
            "ancestor-declared": 22,
            "counterpart-mapped": 2,
            "marked-outside-history": 139,
            "mentioned": 163,
            "rows": 163})
        rows, parse_problems = self.ccr.parse_table(
            read("docs/COMMIT_MAP.md"))
        self.assertTrue(parse_problems == [], f"{len(parse_problems)} problems (content not printed)")
        self.assertTrue(rows["9497901"][0] == "counterpart-mapped", "9497901")
        self.assertTrue(
            rows["9497901"][1].strip("` ") == "f315714",
            "9497901 counterpart")
        assert_in(self, "خارج تاريخ main",
                      rows["9497901"][2])
        self.assertTrue(rows["411b8c9"][0] == "ancestor-declared", "411b8c9")
        self.assertTrue(rows["f315714"][0] == "ancestor-declared", "f315714")
        self.assertEqual(
            self.ccr.AUDITOR_CORRECTIONS,
            {"9497901": ("counterpart-mapped", "f315714",
                         ("خارج تاريخ main بهذا المعرّف",
                          "ليس سلفًا لـmain",
                          "مقابله على main بالرسالة نفسها"),
                         ("سلف مباشر", "سلف main معلن",
                          "لكنه سلف", "هو سلف main",
                          "سلف main فعلًا", "سلف main حقًا",
                          "ينتمي إلى تاريخ main",
                          "داخل تاريخ main",
                          "سلف main بقياس المدقق",
                          "ليس خارج تاريخ main",
                          "is an ancestor of main")),
             "411b8c9": ("ancestor-declared", None,
                         ("سلف main بقياس المدقق",),
                         ("ليس سلفًا", "غير سلف",
                          "ليس سلف main",
                          "خارج تاريخ main فعلًا",
                          "خارج تاريخ main حقًا",
                          "لا ينتمي إلى تاريخ main",
                          "ليس في تاريخ main",
                          "not an ancestor")),
             "f315714": ("ancestor-declared", None,
                         ("سلف main بقياس المدقق",
                          "مقابله على main بالرسالة نفسها"),
                         ("ليس سلفًا", "غير سلف",
                          "ليس سلف main",
                          "خارج تاريخ main بهذا المعرّف",
                          "خارج تاريخ main فعلًا",
                          "خارج تاريخ main حقًا",
                          "لا ينتمي إلى تاريخ main",
                          "ليس في تاريخ main",
                          "not an ancestor"))})

    def test_reverting_auditor_rows_fails(self):
        # Fail-before shape: before Y-1 the checker was
        # green with 9497901 ancestor-declared and
        # 411b8c9 marked-outside-history.  Each revert
        # below must now fail by name.
        problems, _counts = self.ccr.check(
            docs=self.synthetic(self.GOOD_ROWS))
        self.assertTrue(problems == [], f"{len(problems)} problems (content not printed)")
        reverts = (
            ("9497901 ancestor again",
             self.GOOD_ROWS.replace(
                 "| `9497901` | counterpart-mapped | "
                 "`f315714` |",
                 "| `9497901` | ancestor-declared | "
                 "سلف main معلن |"),
             "9497901: auditor-measured correction"),
            ("9497901 wrong counterpart",
             self.GOOD_ROWS.replace(
                 "| `9497901` | counterpart-mapped | "
                 "`f315714` |",
                 "| `9497901` | counterpart-mapped | "
                 "`411b8c9` |"),
             "9497901: auditor-measured correction"),
            ("9497901 marked without counterpart",
             self.GOOD_ROWS.replace(
                 "| `9497901` | counterpart-mapped | "
                 "`f315714` |",
                 "| `9497901` | marked-outside-history | "
                 "خارج تاريخ main |"),
             "9497901: auditor-measured correction"),
            ("411b8c9 marked again",
             self.GOOD_ROWS.replace(
                 "| `411b8c9` | ancestor-declared |",
                 "| `411b8c9` | marked-outside-history |"),
             "411b8c9: auditor-measured correction"),
            ("f315714 marked",
             self.GOOD_ROWS.replace(
                 "| `f315714` | ancestor-declared |",
                 "| `f315714` | marked-outside-history |"),
             "f315714: auditor-measured correction"),
            # Independent reviewer break: category kept,
            # decisive reason rewritten to the opposite
            # claim -- both passed before the reason pin.
            ("411b8c9 reason negated, category kept",
             self.GOOD_ROWS.replace(
                 "| سلف main بقياس المدقق |\n"
                 "| `f315714`",
                 "| خارج تاريخ main وليس سلفًا |\n"
                 "| `f315714`"),
             "411b8c9: auditor-measured correction"),
            ("9497901 reason direct ancestor, mark kept",
             self.GOOD_ROWS.replace(
                 "خارج تاريخ main بهذا المعرّف وليس "
                 "سلفًا لـmain؛ مقابله على main "
                 "بالرسالة نفسها",
                 "سلف مباشر خارج تاريخ main بهذا "
                 "المعرّف"),
             "9497901: auditor-measured correction"),
            ("f315714 reason negated, category kept",
             self.GOOD_ROWS.replace(
                 "| سلف main بقياس المدقق؛ مقابله على "
                 "main بالرسالة نفسها |",
                 "| ليس سلفًا |"),
             "f315714: auditor-measured correction"),
            ("f315714 row dropped",
             "\n".join(
                 line for line in
                 self.GOOD_ROWS.splitlines()
                 if "`f315714` | ancestor" not in line),
             "f315714: auditor-measured correction"),
            # Final recheck: required phrases kept, a
            # contradicting sentence appended, or a
            # required phrase negated by a prefixed
            # negation word -- all passed before.
            ("411b8c9 contradicting sentence appended",
             self.GOOD_ROWS.replace(
                 "| سلف main بقياس المدقق |\n"
                 "| `f315714`",
                 "| سلف main بقياس المدقق؛ لكنه في "
                 "الحقيقة خارج تاريخ main فعلًا ولا "
                 "ينتمي إلى تاريخ main |\n"
                 "| `f315714`"),
             "411b8c9: auditor-measured correction"),
            ("411b8c9 required phrase negated",
             self.GOOD_ROWS.replace(
                 "| سلف main بقياس المدقق |\n"
                 "| `f315714`",
                 "| ليس سلف main بقياس المدقق |\n"
                 "| `f315714`"),
             "411b8c9: auditor-measured correction"),
            ("9497901 contradicting sentence appended",
             self.GOOD_ROWS.replace(
                 "مقابله على main بالرسالة نفسها |",
                 "مقابله على main بالرسالة نفسها؛ لكنه "
                 "سلف main فعلًا وينتمي إلى تاريخ "
                 "main |", 1),
             "9497901: auditor-measured correction"),
            ("9497901 required phrase negated",
             self.GOOD_ROWS.replace(
                 "خارج تاريخ main بهذا المعرّف",
                 "ليس خارج تاريخ main بهذا المعرّف"),
             "9497901: auditor-measured correction"),
            ("f315714 contradicting sentence appended",
             self.GOOD_ROWS.replace(
                 "main بالرسالة نفسها |",
                 "main بالرسالة نفسها؛ لكنه خارج تاريخ "
                 "main فعلًا |"),
             "f315714: auditor-measured correction"),
            # These two rely on the negation-prefix
            # mechanism alone (no forbidden phrase
            # covers them).
            ("9497901 required phrase negated with لا",
             self.GOOD_ROWS.replace(
                 "خارج تاريخ main بهذا المعرّف",
                 "لا خارج تاريخ main بهذا المعرّف"),
             "9497901: auditor-measured correction"),
            ("f315714 counterpart phrase negated",
             self.GOOD_ROWS.replace(
                 "مقابله على main بالرسالة نفسها |",
                 "ليس مقابله على main بالرسالة نفسها |"),
             "f315714: auditor-measured correction"),
            ("f315714 required phrase negated",
             self.GOOD_ROWS.replace(
                 "| سلف main بقياس المدقق؛ مقابله",
                 "| ليس سلف main بقياس المدقق؛ مقابله"),
             "f315714: auditor-measured correction"),
        )
        for name, rows, needle in reverts:
            problems, _counts = self.ccr.check(
                docs=self.synthetic(rows))
            self.assertTrue(
                any(needle in p for p in problems),
                (name, problems))


    def test_local_object_absence_claims_precise(self):
        # Final recheck: f315714's object IS present
        # locally; the false blanket absence claim must
        # not return in the map, checker, or this test,
        # and the precise statement must stand in the
        # f315714 row.
        commit_map = read("docs/COMMIT_MAP.md")
        checker = read("scripts/check_commit_references.py")
        for text in (commit_map, checker):
            assert_not_in(self, "no published main objects",
                             text)
            assert_not_in(self, "لا كائنات منشورة", text)
        rows, _problems = self.ccr.parse_table(commit_map)
        assert_in(self, "كائنه موجود محليًا",
                      rows["f315714"][2])
        assert_in(self, "origin/main", rows["f315714"][2])

ANNOUNCEMENT_FILES = (
    "README.md",
    "docs/AUDIT_REMEDIATION.md",
    "docs/COMMIT_MAP.md",
)
# Y-2 option 2, stated identically in all three places
# (in AUDIT_REMEDIATION the one copy is the ready-to-paste
# PR #12 description block).  Phrases, whitespace-folded,
# so line wrapping cannot hide a deletion and deleting
# the announcement from any one place fails by name.
ANNOUNCEMENT_PHRASES = (
    "إعلان Y-2 (الخيار 2، جولة 17)",
    "CI الأخضر لا يتحقق من صحة صفوف جدول تصنيف "
    "الالتزامات",
    "يتخطى نفسه في نسخة CI السطحية",
    "skipped=2",
    "فلا يقيس CI أي صف مقابل تاريخ",
    "التحقق من صحة الصفوف هو قياس المدقق وحده",
    "git merge-base --is-ancestor",
    "نجاح الاختبارات في CI لا يُقرأ تحققًا من التصنيف",
)


# Explicit negation forms, named (independent reviewer
# break: a contradicting sentence after the announcement,
# or inside the PR block, passed the phrase net).  This
# is a phrase net, not semantic proof: a negation in
# other wording still escapes, and the docs say so; the
# announcement as it stands is visible and unnegated.
ANNOUNCEMENT_NEGATIONS = (
    ("green CI verifies the rows (Arabic)",
     re.compile(r"CI الأخضر يتحقق من صحة صفوف")),
    ("CI verifies the rows (Arabic)",
     re.compile(r"CI يتحقق من صحة الصفوف")),
    ("CI verifies rows, verb first (Arabic)",
     re.compile(r"يتحقق CI من صحة صفوف")),
    ("CI measures every/any row (Arabic)",
     re.compile(r"(?<!لا )يقيس CI (?:كل|أي) صف")),
    ("CI measures rows, subject first (Arabic)",
     re.compile(r"CI يقيس (?:كل|أي) صف")),
    ("CI success read as classification check",
     re.compile(r"في CI يُقرأ تحققًا من التصنيف")),
    ("not the auditor's measurement alone",
     re.compile(r"ليس قياس المدقق وحده")),
    ("comparison test does not skip itself",
     re.compile(r"لا يتخطى نفسه في نسخة CI")),
    ("green CI verifies rows (English)",
     re.compile(r"(?i)green CI (?:does )?verif\w* "
                r"(?:the )?(?:COMMIT_MAP )?rows")),
    ("CI verifies rows (English)",
     re.compile(r"(?i)\bCI (?:does )?verifies "
                r"(?:the )?(?:COMMIT_MAP )?rows")),
)

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
# Named non-comment hidings (final recheck: each passed
# before): a folded <details> without open, an element
# with a hidden attribute or display:none /
# visibility:hidden style, and a link reference
# definition line (its title is not rendered text).
_DETAILS_FOLDED = re.compile(
    r"<details\b(?![^>]*\bopen\b)[^>]*>.*?</details\s*>",
    re.DOTALL | re.IGNORECASE)
_HIDDEN_ELEMENT = re.compile(
    r"<(\w+)\b[^>]*(?:\shidden(?=[\s=>])"
    r"|style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden))"
    r"[^>]*>.*?</\1\s*>",
    re.DOTALL | re.IGNORECASE)
_LINK_REF_DEF = re.compile(
    r"^[ ]{0,3}\[[^\]]+\]:[^\n]*$", re.MULTILINE)


def _visible(text):
    """Text with named hidings removed: an announcement
    inside an HTML comment, a folded details element, a
    hidden / display:none element, or a link reference
    definition title is not an announcement.  Declared
    limit: phrases present outside these named hidings
    are not a guarantee of semantic visibility, and a
    contradiction in other wording still escapes."""
    text = _HTML_COMMENT.sub(" ", text)
    text = _LINK_REF_DEF.sub(" ", text)
    for _ in range(3):
        stripped = _HIDDEN_ELEMENT.sub(
            " ", _DETAILS_FOLDED.sub(" ", text))
        if stripped == text:
            break
        text = stripped
    return text


def pr_block_problems(fenced):
    """Problems with the ready-to-paste PR description
    block itself: announcement phrases present outside
    named hidings, no named negation, update marker."""
    problems = []
    flat = " ".join(_visible(fenced).split())
    for phrase in ANNOUNCEMENT_PHRASES:
        if " ".join(phrase.split()) not in flat:
            problems.append(f"PR block: missing {phrase!r}")
    for label, pattern in ANNOUNCEMENT_NEGATIONS:
        if pattern.search(flat):
            problems.append(
                f"PR block: negation present: {label}")
    if "يُحدَّث عند الدفع بموافقة المالك" not in fenced:
        problems.append("PR block: update marker missing")
    return problems


def announcement_problems(texts):
    problems = []
    for rel in ANNOUNCEMENT_FILES:
        flat = " ".join(
            _visible(texts.get(rel, "")).split())
        for phrase in ANNOUNCEMENT_PHRASES:
            if " ".join(phrase.split()) not in flat:
                problems.append(f"{rel}: missing {phrase!r}")
        for label, pattern in ANNOUNCEMENT_NEGATIONS:
            if pattern.search(flat):
                problems.append(
                    f"{rel}: negation present: {label}")
    return problems


class TestY2CiAnnouncement(unittest.TestCase):
    """Y-2 (R17-03), option 2 chosen explicitly: green
    CI does not verify COMMIT_MAP rows because the
    git-history comparison test skips itself in CI's
    shallow checkout (skipped=2, auditor-measured);
    row verification is the auditor's merge-base
    measurement on published main alone.  The
    announcement stands in README, AUDIT_REMEDIATION
    (as the ready PR #12 description text) and
    COMMIT_MAP; deleting it from any one fails."""

    def test_deleting_announcement_anywhere_fails(self):
        full = " ".join(ANNOUNCEMENT_PHRASES)
        texts = {rel: full for rel in ANNOUNCEMENT_FILES}
        self.assertEqual(announcement_problems(texts), [])
        for rel in ANNOUNCEMENT_FILES:
            broken = dict(texts)
            broken[rel] = "نص بلا إعلان"
            problems = announcement_problems(broken)
            self.assertTrue(
                problems and all(
                    p.startswith(rel + ":")
                    for p in problems),
                (rel, problems))

    def test_comment_hidden_announcement_fails(self):
        # Reviewer break: the whole announcement inside
        # an HTML comment passed the phrase net.
        full = " ".join(ANNOUNCEMENT_PHRASES)
        texts = {rel: full for rel in ANNOUNCEMENT_FILES}
        for rel in ANNOUNCEMENT_FILES:
            broken = dict(texts)
            broken[rel] = "<!-- " + full + " -->"
            problems = announcement_problems(broken)
            self.assertTrue(
                problems and all(
                    p.startswith(rel + ":")
                    for p in problems),
                (rel, problems))

    def test_negation_after_announcement_fails(self):
        # Reviewer break: a contradicting sentence after
        # the announcement (or inside the PR block, which
        # is the AUDIT copy) passed.  Named explicit
        # forms now fail in any of the three places; a
        # negation in other wording still escapes -- the
        # net's declared limit, stated in the docs.
        full = " ".join(ANNOUNCEMENT_PHRASES)
        negations = (
            "لكن CI الأخضر يتحقق من صحة صفوف الجدول فعلًا",
            "وCI يتحقق من صحة الصفوف",
            "بل يقيس CI كل صف مقابل التاريخ",
            "ونجاح الاختبارات في CI يُقرأ تحققًا من "
            "التصنيف",
            "والتحقق ليس قياس المدقق وحده",
            "واختبار المقارنة لا يتخطى نفسه في نسخة CI "
            "السطحية",
            "but green CI verifies the rows",
        )
        for negation in negations:
            for rel in ANNOUNCEMENT_FILES:
                texts = {name: full
                         for name in ANNOUNCEMENT_FILES}
                texts[rel] = full + " " + negation
                problems = announcement_problems(texts)
                self.assertTrue(
                    any("negation present" in p
                        and p.startswith(rel + ":")
                        for p in problems),
                    (negation, rel, problems))

    # Named hiding shapes; each escaped before the
    # final-recheck widening of _visible.
    HIDING_SHAPES = (
        ("div hidden", "<div hidden>{}</div>"),
        ("display none",
         '<div style="display:none">{}</div>'),
        ("visibility hidden",
         '<span style="visibility:hidden">{}</span>'),
        ("link reference title",
         '[x]: https://example.com "{}"'),
        ("details folded",
         "<details><summary>عنوان</summary>{}</details>"),
    )

    def test_non_comment_hidden_announcement_fails(self):
        full = " ".join(ANNOUNCEMENT_PHRASES)
        for name, shape in self.HIDING_SHAPES:
            for rel in ANNOUNCEMENT_FILES:
                texts = {other: full
                         for other in ANNOUNCEMENT_FILES}
                texts[rel] = shape.format(full)
                problems = announcement_problems(texts)
                self.assertTrue(
                    problems and all(
                        p.startswith(rel + ":")
                        for p in problems),
                    (name, rel, problems))

    def test_pr_description_block_ready(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        marker = "نص جاهز لوصف PR #12"
        assert_in(self, marker, audit)
        block = audit.split(marker, 1)[1]
        assert_in(self, "```", block)
        fenced = block.split("```", 2)[1]
        self.assertTrue(pr_block_problems(fenced) == [], "PR block problems present (content not printed)")

    def test_hidden_announcement_in_pr_block_fails(self):
        full = ("يُحدَّث عند الدفع بموافقة المالك "
                + " ".join(ANNOUNCEMENT_PHRASES))
        self.assertTrue(pr_block_problems(full) == [], "PR block problems present (content not printed)")
        for name, shape in self.HIDING_SHAPES:
            problems = pr_block_problems(shape.format(full))
            self.assertTrue(problems, (name, problems))


class TestY3Round17Classification(unittest.TestCase):
    """Y-3: the round-17 section names Y-1..Y-5, S
    items stay owner gates measured live, T-1..T-7
    No-Go, and no affirmative completion claim is made
    for the new local head (no CI on it yet)."""

    def test_round17_table_and_classification(self):
        try:
            from test_directive14 import (
                classification_violations)
        except ImportError:
            from tests.test_directive14 import (
                classification_violations)
        audit = read("docs/AUDIT_REMEDIATION.md")
        section = audit.split("## توجيه المنفذ 17", 1)[1]
        for item in ("Y-1", "Y-2", "Y-3", "Y-4", "Y-5"):
            assert_in(self, f"| {item} ", section, item)
        for item in ("S-1", "S-2", "S-5", "S-8"):
            row = [ln for ln in section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            assert_in(self, "غير منجز حيًا", row[0], item)
            assert_in(self, "مالك", row[0], item)
        assert_in(self, "T-1..T-7", section)
        assert_in(self, "**No-Go**", section)
        assert_in(self, "M0–M8", section)
        assert_in(self, "52893819211", section)
        self.assertTrue(classification_violations(section) == [], "classification violations present (content not printed)")


if __name__ == "__main__":
    unittest.main()
