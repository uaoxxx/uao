#!/usr/bin/env python3
"""Docs consistency check for uao-doc / uao-map (audit __31 SP-06).

Lifecycle (audit __32 P11-04): this kit is transitional.
It lives in uao only until the owner pastes it into the two
private repos and CI is active there; immediately after
that it is deleted from uao (all three kit files plus
tests/test_check_docs.py are on the closed deletion list
in docs/REPO_SPLIT_PLAN.md).  It is not operational uao
code and must not grow roots here.

Paste-ready: the owner copies this file to tools/check_docs.py in
each private repo, with the matching workflow from
docs/repo-split-ci/<repo>/.github/workflows/.  It is deliberately
self-contained (stdlib only) because those repos have no uao code:
the full doc-number guards stay in uao and read the docs through
pinned submodules per the owner directive; this check is the
local floor, not a replacement.

Fails (rc=1, each problem named) when:
- a tracked .md file is empty;
- a relative markdown link target does not exist -- inline
  ([x](missing.md), titled [x](missing.md "t"), angle-bracket
  including spaces in the destination [x](<no such.md>),
  link text with one level of nested brackets [a [b] c](x)),
  reference-style ([x][1] resolved through its [1]:
  definition, collapsed [x][]), and shortcut reference
  ([missing] with a [missing]: definition); a full/collapsed
  reference with no definition is also a problem, so deleting
  the definition does not evade the check, while an undefined
  [bracket] is literal text (CommonMark) and passes.  A
  duplicated definition resolves to the FIRST definition
  (CommonMark), in both directions.  Absolute targets and
  targets escaping the tree root (../ past the root) are
  rejected even when the outside file exists; a ../ that
  stays inside the root is fine.  A file: URL names a local
  path, not a web resource, so file:///etc/hostname (any
  case, localhost or foreign authority) and a Windows drive
  path are absolute targets, not scheme-skipped externals;
  file:relative.md resolves like a relative link.  Other
  schemes (https:, mailto:) are external and skipped;
- a sha256 table row in README.md does not match the file it
  names (project/<path> or <path>), or names a file that is
  absent -- a stale mirror table must redden, which is the
  SP-02 failure shape.  Declared row format: | path | digest |
  where the path cell may be backticked or a bare path token,
  and the digest cell is exactly 64 hex digits (either case,
  optionally space-grouped and/or backticked); a cell that is
  not 64 hex digits after removing spaces is not a sha row
  and is ignored.  An uppercase-but-correct digest passes
  (compared lowercased).  Absolute/escaping row paths are
  rejected like link targets.
"""
import hashlib
import os
import re
import sys
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Link text may carry one level of nested brackets.
_TEXT = r"(?:[^\[\]\\]|\\.|\[[^\[\]]*\])*"
# A destination is angle-bracketed (spaces allowed, no
# unescaped <, > or newline -- CommonMark) or bare (no
# whitespace).  [x](<no such.md>) must be read as the target
# "no such.md", not skipped for containing a space.
_DEST = r"(?:<([^<>\n]+)>|([^)\s]+))"
LINK = re.compile(
    r"!?\[" + _TEXT + r"\]\(\s*" + _DEST
    + r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)")
REF_DEF = re.compile(
    r"^ {0,3}\[([^\]]+)\]:\s*" + _DEST
    + r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*$",
    re.MULTILINE)
REF_USE = re.compile(
    r"!?\[(" + _TEXT + r"+)\]\[([^\]]*)\]")
SHORTCUT = re.compile(r"!?\[([^\[\]]+)\](?![\[(])")
SHA_ROW = re.compile(
    r"\|\s*(?:`([^`]+)`|([^\s|`]+))\s*\|"
    r"\s*`?([0-9a-fA-F][0-9a-fA-F ]*[0-9a-fA-F])`?\s*\|")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _label(text):
    return " ".join(text.split()).casefold()


def check(root):
    root = os.path.abspath(root)
    problems = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in sorted(files):
            if not name.endswith(".md"):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            if not text.strip():
                problems.append(f"{rel}: empty document")
            targets = [m.group(1) or m.group(2)
                       for m in LINK.finditer(text)]
            # First definition wins (CommonMark): a later
            # duplicate must neither rescue a broken first
            # definition nor break a good one.
            definitions = {}
            for label, angle, bare in REF_DEF.findall(text):
                definitions.setdefault(_label(label),
                                       angle or bare)
            for text_label, ref_label in REF_USE.findall(text):
                label = _label(ref_label or text_label)
                if label in definitions:
                    targets.append(definitions[label])
                else:
                    problems.append(
                        f"{rel}: undefined link reference "
                        f"[{ref_label or text_label}]")
            # Shortcut references [label] resolve through a
            # definition when one exists; undefined brackets
            # are literal text.  Blank out inline/reference
            # link spans and definition lines first so their
            # brackets are not re-read as shortcuts.
            masked = list(text)
            for pattern in (LINK, REF_USE, REF_DEF):
                for m in pattern.finditer(text):
                    for i in range(m.start(), m.end()):
                        if masked[i] != "\n":
                            masked[i] = " "
            for label in SHORTCUT.findall("".join(masked)):
                if label.startswith("^"):
                    continue  # footnote marker, not a link
                target = definitions.get(_label(label))
                if target is not None:
                    targets.append(target)
            for target in targets:
                # file: names a local path, not a web
                # resource: file:///etc/hostname must not
                # bypass the absolute-target rejection via
                # the scheme skip below.  A foreign authority
                # is a network file path; localhost/empty
                # authority unwraps to the absolute path;
                # file:relative.md resolves relatively.
                file_match = re.match(r"(?i)file:(.*)$", target,
                                      re.DOTALL)
                if file_match:
                    rest = file_match.group(1)
                    if rest.startswith("//"):
                        authority, sep, path = \
                            rest[2:].partition("/")
                        if authority.lower() not in (
                                "", "localhost"):
                            problems.append(
                                f"{rel}: absolute link "
                                f"target {target}")
                            continue
                        rest = "/" + path if sep else "/"
                    target = rest
                if re.match(r"^[A-Za-z]:[\\/]", target):
                    # Windows drive path: a one-letter
                    # "scheme" is a local absolute path.
                    problems.append(
                        f"{rel}: absolute link target {target}")
                    continue
                if SCHEME.match(target) or target.startswith("#"):
                    continue
                target = unquote(target.split("#", 1)[0])
                if not target:
                    continue
                if os.path.isabs(target):
                    problems.append(
                        f"{rel}: absolute link target {target}")
                    continue
                resolved = os.path.normpath(
                    os.path.join(base, target))
                if os.path.commonpath([resolved, root]) != root:
                    problems.append(
                        f"{rel}: link target escapes tree "
                        f"{target}")
                elif not os.path.exists(resolved):
                    problems.append(
                        f"{rel}: broken relative link {target}")
    readme = os.path.join(root, "README.md")
    if os.path.exists(readme):
        with open(readme, encoding="utf-8", errors="replace") as f:
            for ticked, bare, digest in SHA_ROW.findall(f.read()):
                rel = (ticked or bare).strip()
                digest = digest.replace(" ", "")
                if len(digest) != 64:
                    continue  # not a sha row (declared format)
                if os.path.isabs(rel) or os.path.commonpath(
                        [os.path.normpath(os.path.join(root, rel)),
                         root]) != root:
                    problems.append(
                        f"README.md: sha row path escapes tree "
                        f"{rel}")
                    continue
                candidates = [os.path.join(root, "project", rel),
                              os.path.join(root, rel)]
                found = next((c for c in candidates
                              if os.path.isfile(c)), None)
                if found is None:
                    problems.append(
                        f"README.md: sha row names absent {rel}")
                    continue
                with open(found, "rb") as fh:
                    actual = hashlib.sha256(fh.read()).hexdigest()
                if actual != digest.lower():
                    problems.append(
                        f"README.md: sha row stale for {rel}")
    return problems


def main(argv):
    root = argv[1] if len(argv) > 1 else ROOT
    problems = check(root)
    for problem in problems:
        print(f"FAIL: {problem}")
    print(f"{len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
