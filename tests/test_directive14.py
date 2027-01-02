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
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()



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
# The kit fingerprint superseded by the V-4 recheck header
# rewrite; likewise absent as contiguous text from docs.






# Spelling net, not semantic proof: these patterns catch
# the liveness negations measured escaping (final recheck)
# and their near neighbours; a differently worded negation
# can still escape, and no pattern here proves the header
# true -- that is read, not regexed.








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






if __name__ == "__main__":
    unittest.main()
