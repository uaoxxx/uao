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
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text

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
    return doc_text(rel)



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
            # Label + line only: the matched text is private
            # doc content and must not reach a public CI log
            # through assertEqual's diff (S-FINAL 4.5-b).
            out.append(f"{label} claim line {line} "
                       f"(match length {len(match.group(0))}, "
                       f"content not printed)")
    # closed/complete stay row-scoped (S/T/V rows): the
    # words occur legitimately in prose about CI runs.
    for line in section.splitlines():
        if not re.match(r"\| (S-\d+|T-\d+|T-1\.\.T-7"
                        r"|V-\d+) ", line):
            continue
        if re.search(r"\b(closed|complete)\b", line, re.I):
            row_id = line.split("|")[1].strip()
            out.append(f"closed/complete in row {row_id} "
                       f"(line length {len(line)}, "
                       f"content not printed)")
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
        self.assertTrue(classification_violations(section) == [], "classification violations present (content not printed)")
        # V-1 ordering: the paste makes a new head needing
        # its own completed green CI before any merge.
        assert_in(self, "يصنع رأسًا جديدًا", section)
        assert_in(self, "CI مكتملًا أخضر خاصًا به", section)
        gates = read("docs/GATES.md")
        t_section = gates.split("T-1..T-7", 1)[1].split(
            "## مقاييس", 1)[0]
        for item in ("T-1", "T-2", "T-3", "T-4", "T-5", "T-6",
                     "T-7"):
            row = [ln for ln in t_section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            assert_in(self, "**No-Go**", row[0], item)
        self.assertTrue(classification_violations(t_section) == [], "classification violations present (content not printed)")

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
            assert_in(self, "غير منجز حيًا", variant)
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
                f"variant length {len(variant)}, "
                f"content not printed")
        # No false positives: required negations and a
        # quoted descriptive mention are not claims.
        for ok in ("غير منجز حيًا", "No-Go",
                   "لا treated/Go لأي بند",
                   "إدخال «treated» في صف كان يمر"):
            self.assertEqual(
                classification_violations(ok), [], ok)


if __name__ == "__main__":
    unittest.main()
