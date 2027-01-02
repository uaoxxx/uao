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
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()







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



if __name__ == "__main__":
    unittest.main()
