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
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))

try:
    from test_directive14 import _normalize_ar
except ImportError:  # package-style invocation
    from tests.test_directive14 import _normalize_ar


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()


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
        for idx, pattern in enumerate(_FALSE_PRESENT):
            match = pattern.search(clause)
            if not match:
                continue
            window = clause[max(0, match.start() - 250):
                            match.end() + 120]
            if _HISTORICAL.search(window) and not \
                    _PRESENT.search(window) and not \
                    _PRESENT_IN_MATCH.search(match.group(0)):
                continue
            # Pattern index + length only: match text is
            # private doc content (S-FINAL 4.5-b).
            out.append(f"false-present pattern {idx} "
                       f"(match length {len(match.group(0))}, "
                       f"content not printed)")
    return out


class TestX2DocsMatchPostMergeMain(unittest.TestCase):
    """X-2 (R16-02): after the PR #11 rebase merge,
    README states the new main head in the present
    tense, no current-state document claims PR #11
    open/unmerged, and continue-on-error statements
    about main are dated historical."""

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






class TestX5Round16Classification(unittest.TestCase):
    """X-5/record: the round-16-b section names X-1..X-5,
    S-1/S-2/S-5/S-8 remain owner gates measured live,
    T-1..T-7 No-Go, and no affirmative completion claim
    is made for the new local head (no CI on it yet)."""

