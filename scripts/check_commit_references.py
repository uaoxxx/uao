#!/usr/bin/env python3
"""X-3 (directive 16-b): every commit identifier in the
docs is classified against published main's history.

Declared limit, at full size: this tree has no remote
and no origin/main ref (the published main head
9d5f56b and the objects 9497901/411b8c9 are absent
locally), so there is no live
`git merge-base --is-ancestor <sha> origin/main` check
against published main possible here and none is
claimed.  That is not a claim that no published
objects exist locally: f315714's object IS present
locally (ancestor of the local
remotes/published/audit-r7-remediation ref, not of
HEAD); its presence still gives no merge-base target
for published main, so its row's source remains the
auditor's measurement on the published tree.  The classification is a
declared list -- the table in docs/COMMIT_MAP.md --
maintained by hand with its evidence stated per row;
the auditor's merge-base run on the published tree is
the authority that can falsify a row.  This checker
only proves the declared list is complete and
consistent against what the docs actually mention:
every extracted identifier has exactly one row, no row
is stale, counterpart-mapped rows point at an
ancestor-declared counterpart, marked-outside-history
rows carry the explicit mark, and every document that
mentions a non-ancestor identifier points at the table.

Extraction conventions (declared, widened after the
round-16-b reviewer break measured 8 real all-digit
commit abbreviations escaping a green checker):
tracked *.md/*.txt files; hex tokens of 7-8 or 40
chars bounded by non-word characters, INCLUDING
all-digit 7-8 char tokens (a real commit abbreviation
can be all digits: 1506530/4162542/7810585/2646818/
2663789/5412117/9039909/9497901/3365131) and
all-uppercase hex 7-8/40 (normalized to lowercase),
plus 9-39 char tokens only with a commit word nearby.
Excluded as non-commits, each declared by name in
DECLARED_NON_COMMITS below with its reason (the
all-digit ttl bound 31536000 in docs/V3_CONFLICTS.md
and the 16-hex fingerprint halves 5fa49748eb339367/
fdcdd7f908a0fbcf actually present in the tree):
11-digit CI run ids and other 9-39 digit strings,
64-hex sha256 and abbreviated fingerprints in
fingerprint context (بصمة/sha256/ellipsis-adjacent),
blob ids (blob context), upload ids (upload-
prefix), mixed-case words (Ed25519) -- UNLESS an
explicit commit word is immediately adjacent to the
token (الالتزام/commit right before it, or التزام
right after it): context exclusion must not hide an
identifier the text itself calls a commit
(بصمة الالتزام abc12345, الالتزام abc12345…,
blob abc1234 التزام الفرع all escaped before the
16-b final recheck).  The declared-by-name
non-commits and mixed-case words stay excluded even
then.  Completeness
claim, exactly as large as this extraction: every
identifier extracted under these conventions from the
tracked docs has exactly one classification row, and
every all-digit 7-8 token in the tree is either such
a row or a DECLARED_NON_COMMITS entry.  A commit
cited outside these conventions (6 chars, mixed
case, 9-39 chars with no commit word nearby and not
declared) escapes extraction; that is a stated
limit, not a proof of absence.

Round 17 (Y-1, R17-01/R17-02): the auditor measured
every row with merge-base on published main (160 of
162 correct) and found two wrong rows: 9497901 is a
PR #4 branch commit, not an ancestor of main (its
same-message counterpart on main is f315714), and
411b8c9 is an ancestor of main.  AUDITOR_CORRECTIONS
below pins those three rows to the auditor's measured
values so reverting to the wrong classification fails
locally.  Pinning measured values is not a live
merge-base check and does not make this checker one:
the auditor's run on the published tree remains the
authority for every row, pinned or not.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "tests"))
from _docpaths import docpath, doc_text
TABLE_DOC = "docs/COMMIT_MAP.md"
TABLE_START = "<!-- commit-references:start -->"
TABLE_END = "<!-- commit-references:end -->"
CATEGORIES = ("ancestor-declared", "counterpart-mapped",
              "marked-outside-history")
OUTSIDE_MARK = "خارج تاريخ main"

_TOKEN = re.compile(r"(?<![0-9A-Za-z_])[0-9A-Fa-f]{7,40}"
                    r"(?![0-9A-Za-z_])")
# Non-commit tokens actually present in the tree that
# the widened extraction would otherwise capture,
# declared by name with the reason each is not a
# commit.  Adding a token here to hide a real commit
# would be visible in review; the tests pin the
# current entries against their documents.
DECLARED_NON_COMMITS = {
    "31536000": "ttl_seconds upper bound (3600..31536000) "
                "in docs/V3_CONFLICTS.md, not a commit",
    "5fa49748eb339367": "16-hex fingerprint half in "
                        "docs/ADVERSARIAL_AUDIT_2026-12-25.md",
    "fdcdd7f908a0fbcf": "16-hex fingerprint half in "
                        "docs/ADVERSARIAL_AUDIT_2026-12-25.md",
}
# Rows pinned to the auditor's merge-base measurement
# on published main (round 17, R17-01/R17-02; source is
# that declared measurement, not a local live check --
# no origin/main ref or 9d5f56b/9497901/411b8c9 object
# exists locally, so no live merge-base against
# published main is possible here, even though
# f315714's object is present locally as an ancestor
# of remotes/published/audit-r7-remediation, not of
# HEAD).  ident ->
# (category, counterpart-or-None, required reason
# phrases, forbidden reason phrases).  The reason
# phrases are the decisive ones only (independent
# reviewer break: keeping the category while rewriting
# 411b8c9's reason to say it is outside main's history
# and not an ancestor, or 9497901's to call it a direct
# ancestor, passed before this pin); the rest of the
# reason stays free prose.  Final-recheck widening:
# appending a contradicting sentence while keeping the
# required phrases, or negating a required phrase by
# prefixing it with a negation word, also escaped;
# named contradicting forms are now forbidden and a
# negation word immediately before a required phrase
# fails.  Declared limit at full size: this is still
# a phrase net -- a contradicting sentence in other
# wording escapes it, and the auditor's reading of
# the reason is the judge.  Changing a row away from
# these values fails check(); a future auditor
# measurement superseding them must update this pin and
# the table together, in the open.
AUDITOR_CORRECTIONS = {
    "9497901": ("counterpart-mapped", "f315714",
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
                 "not an ancestor")),
}
# A negation word immediately before a required phrase
# ("ليس سلف main بقياس المدقق") keeps the phrase as a
# substring while reversing it; that form fails too.
_NEGATION_BEFORE = r"(?:ليس|ليست|لا|ما|غير)\s+"
_FINGERPRINT_WORDS = ("بصمة", "بصمته", "sha256", "digest",
                      "مفتاح")
_COMMIT_WORDS = ("commit", "التزام", "رأس", "main", "فرع",
                 "branch")
# Explicit commit word immediately adjacent to the
# token: الالتزام/commit (optionally backticked) right
# before, or التزام/commit right after.  Narrow on
# purpose -- a commit word merely nearby in the clause
# does not override fingerprint/blob context, so real
# fingerprint abbreviations near the word التزام in
# prose stay excluded.
_EXPLICIT_BEFORE = re.compile(
    r"(?:الالتزام|التزام|commit)\s*`?\s*$",
    re.IGNORECASE)
_EXPLICIT_AFTER = re.compile(
    r"^\s*`?\s*(?:الالتزام|التزام|commit)"
    r"(?![\u0627-\u064aA-Za-z])", re.IGNORECASE)


def _is_commit_candidate(token, before, after):
    """before/after: surrounding text windows."""
    if token.lower() in DECLARED_NON_COMMITS:
        return False
    if any(c.islower() for c in token) and \
            any(c.isupper() for c in token):
        return False  # mixed-case word, e.g. Ed25519
    if _EXPLICIT_BEFORE.search(before) or \
            _EXPLICIT_AFTER.search(after):
        # The text calls this token a commit outright;
        # fingerprint/blob/run-id context around it
        # must not hide it from classification.
        return True
    if token.isdigit() and len(token) not in (7, 8):
        return False  # CI run id / count / file mode
    if before.rstrip().endswith(("blob", "upload-")) or \
            "blob `" in before[-12:] or \
            before.rstrip().endswith("upload-"):
        return False
    window = before[-60:] + " " + after[:30]
    fingerprint = (
        after.startswith(("…", "...")) or
        any(word in before[-40:] for word in
            _FINGERPRINT_WORDS))
    if len(token) in (7, 8):
        # 8-char tokens in these docs are fingerprint
        # abbreviations; 7-char ones are commits unless
        # blob/upload context (handled above).
        if len(token) == 8 and fingerprint:
            return False
        return True
    if len(token) == 40:
        return not fingerprint
    # 9-39 chars: only with a commit word nearby, and
    # never in fingerprint context (dataset digests).
    if fingerprint or "sha256" in window:
        return False
    return any(word in window for word in _COMMIT_WORDS)


def extract_ids(text):
    """Commit identifier candidates in one document."""
    found = {}
    for match in _TOKEN.finditer(text):
        token = match.group(0)
        before = text[max(0, match.start() - 80):match.start()]
        after = text[match.end():match.end() + 40]
        if _is_commit_candidate(token, before, after):
            token = token.lower()
            found.setdefault(token, 0)
            found[token] += 1
    return found


def strip_table(text):
    """Remove the classification table itself so its rows
    do not self-satisfy the extraction."""
    if TABLE_START in text and TABLE_END in text:
        head, rest = text.split(TABLE_START, 1)
        _table, tail = rest.split(TABLE_END, 1)
        return head + tail
    return text


def parse_table(text):
    """Rows of the classification table:
    | `id` | category | counterpart-or-mark | reason |"""
    rows = {}
    problems = []
    if TABLE_START not in text or TABLE_END not in text:
        return rows, ["classification table markers missing "
                      f"in {TABLE_DOC}"]
    table = text.split(TABLE_START, 1)[1].split(TABLE_END, 1)[0]
    for line in table.splitlines():
        match = re.match(
            r"\|\s*`([0-9a-f]{7,40})`\s*\|\s*([a-z-]+)\s*\|"
            r"\s*([^|]*)\|\s*([^|]*)\|", line)
        if not match:
            continue
        ident, category, mark, reason = (
            match.group(1), match.group(2),
            match.group(3).strip(), match.group(4).strip())
        if ident in rows:
            problems.append(f"duplicate row: {ident}")
        if category not in CATEGORIES:
            problems.append(
                f"{ident}: unknown category {category!r}")
        rows[ident] = (category, mark, reason)
    return rows, problems


def tracked_docs(root=ROOT):
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "*.md", "*.txt"],
        capture_output=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(
            "git ls-files failed; tracked-only scan needs "
            "a git checkout")
    return sorted(
        name for name in
        out.stdout.decode("utf-8", "replace").split("\0")
        if name)


def check(root=ROOT, docs=None, read=None):
    """Return (problems, counts).  docs/read injectable
    for synthetic tests: docs is {relpath: text}."""
    if docs is None:
        docs = {}
        for rel in tracked_docs(root):
            if rel.startswith("ext/"):
                continue
            with open(os.path.join(root, rel),
                      encoding="utf-8") as fh:
                docs[rel] = fh.read()
        # Owned documents live in the pinned submodules
        # (S-FINAL); scan them under their old uao paths.
        import json as _json
        with open(os.path.join(root, "ownership.json"),
                  encoding="utf-8") as fh:
            owned = _json.load(fh)["files"]
        for entry in owned:
            rel = entry["path"]
            if rel.endswith((".md", ".txt")):
                docs[rel] = doc_text(rel)
    if TABLE_DOC not in docs:
        return [f"{TABLE_DOC} missing from scanned docs"], {}
    rows, problems = parse_table(docs[TABLE_DOC])
    mentioned = {}
    per_doc = {}
    for rel, text in sorted(docs.items()):
        ids = extract_ids(strip_table(text)
                          if rel == TABLE_DOC else text)
        per_doc[rel] = ids
        for ident in ids:
            mentioned.setdefault(ident, []).append(rel)
    # Declared all-digit rows are tracked literally:
    # extraction excludes all-digit tokens as run ids,
    # but a table row declares this one a commit.
    for ident in rows:
        if ident.isdigit() and ident not in mentioned:
            for rel, text in sorted(docs.items()):
                body = strip_table(text) \
                    if rel == TABLE_DOC else text
                if re.search(r"(?<![0-9A-Za-z_])" + ident +
                             r"(?![0-9A-Za-z_])", body):
                    mentioned[ident] = [rel]
                    per_doc[rel][ident] = 1
                    break
    for ident in sorted(mentioned):
        if ident not in rows:
            problems.append(
                f"unclassified: {ident} in "
                f"{', '.join(mentioned[ident][:3])}")
    for ident, (category, mark, reason) in sorted(rows.items()):
        if ident not in mentioned:
            problems.append(f"stale row (not mentioned): {ident}")
        if not reason:
            problems.append(f"{ident}: empty reason")
        if category == "counterpart-mapped":
            counterpart = mark.strip("` ")
            if counterpart not in rows:
                problems.append(
                    f"{ident}: counterpart {counterpart!r} "
                    "has no row")
            elif rows[counterpart][0] != "ancestor-declared":
                problems.append(
                    f"{ident}: counterpart {counterpart} is "
                    f"{rows[counterpart][0]}, not "
                    "ancestor-declared")
        if category == "marked-outside-history" and \
                OUTSIDE_MARK not in mark and \
                OUTSIDE_MARK not in reason:
            problems.append(
                f"{ident}: marked-outside-history row "
                f"without the explicit mark {OUTSIDE_MARK!r}")
    for ident, (category, counterpart, required,
                forbidden) in sorted(
            AUDITOR_CORRECTIONS.items()):
        if ident not in rows:
            # A synthetic table that never mentions the
            # pinned identifier makes no claim about it;
            # a mentioned identifier without its pinned
            # row is a dropped correction and fails.
            if ident in mentioned:
                problems.append(
                    f"{ident}: auditor-measured correction "
                    "(round 17) row missing")
            continue
        actual_category, actual_mark, reason = rows[ident]
        if actual_category != category:
            problems.append(
                f"{ident}: auditor-measured correction "
                f"(round 17) requires {category}, row "
                f"says {actual_category}")
        elif counterpart is not None and \
                actual_mark.strip("` ") != counterpart:
            problems.append(
                f"{ident}: auditor-measured correction "
                f"(round 17) requires counterpart "
                f"{counterpart}, row says "
                f"{actual_mark.strip('` ')!r}")
        for phrase in required:
            if phrase not in reason:
                problems.append(
                    f"{ident}: auditor-measured correction "
                    f"(round 17) reason must state "
                    f"{phrase!r}")
            elif re.search(_NEGATION_BEFORE
                           + re.escape(phrase), reason):
                problems.append(
                    f"{ident}: auditor-measured correction "
                    f"(round 17) reason negates "
                    f"{phrase!r}")
        for phrase in forbidden:
            if phrase in reason:
                problems.append(
                    f"{ident}: auditor-measured correction "
                    f"(round 17) reason must not state "
                    f"{phrase!r}")
    for rel, ids in sorted(per_doc.items()):
        non_ancestor = [
            ident for ident in ids
            if ident in rows
            and rows[ident][0] != "ancestor-declared"]
        if non_ancestor and TABLE_DOC not in docs[rel]:
            problems.append(
                f"{rel}: mentions non-ancestor identifiers "
                f"({', '.join(sorted(non_ancestor)[:3])}) "
                f"without pointing at {TABLE_DOC}")
    counts = {category: 0 for category in CATEGORIES}
    for category, _mark, _reason in rows.values():
        if category in counts:
            counts[category] += 1
    counts["mentioned"] = len(mentioned)
    counts["rows"] = len(rows)
    return problems, counts


# Problem kinds are static phrases from this file; the
# problem strings themselves name commit identifiers, doc
# paths and reason phrases from private owned documents, so
# main() prints only kind + count, never a problem string
# (S-FINAL 4.5-b: public CI log, private docs).
_PROBLEM_KINDS = (
    "unclassified", "stale row", "duplicate row",
    "unknown category", "empty reason", "counterpart",
    "marked-outside-history row",
    "auditor-measured correction", "without pointing at",
    "classification table markers missing",
    "missing from scanned docs")


def main(argv):
    try:
        problems, counts = check()
    except (RuntimeError, OSError) as exc:
        # The exception message can quote a private doc
        # path/content; print its type only.
        print(f"error: {type(exc).__name__} "
              f"(message not printed: may quote private "
              f"doc content)", file=sys.stderr)
        return 2
    print("commit references: "
          + ", ".join(
              f"{key}={int(counts.get(key, 0))}"
              for key in ("ancestor-declared",
                          "counterpart-mapped",
                          "marked-outside-history",
                          "mentioned", "rows"))
          + " (declared classification, not a live "
            "merge-base check)")
    kinds = {}
    for problem in problems:
        kind = next((k for k in _PROBLEM_KINDS
                     if k in problem), "other")
        kinds[kind] = kinds.get(kind, 0) + 1
    for kind in sorted(kinds):
        print(f"problem kind={kind} count={kinds[kind]} "
              f"(problem text not printed: private doc "
              f"identifiers/paths)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
