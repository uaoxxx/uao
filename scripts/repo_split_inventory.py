#!/usr/bin/env python3
"""Repo-split inventory (directive sec.2): sha256 + readers +
destination for every doc candidate. --verify recomputes sha256
and readers and compares both ways with docs/REPO_SPLIT_PLAN.md:
every candidate needs exactly one matching row, and every row
needs a candidate still in the tree, so deleting an inventoried
file reddens --verify instead of dropping out of the walk.
Tracked files only, via git ls-files -z (non-ASCII names are
C-quoted without -z and would never match the walk). Without a
working git index (git archive copy, broken .git) tracked-only
is undefined, so the script refuses rather than silently
inventorying whatever is on disk. The script root must also be
the git toplevel itself: an archive copy nested inside a parent
repo would otherwise be inventoried from the parent index --
an untracked nested tree generated empty output at rc=0. Both
modes refuse loudly instead. Read-only: deletes nothing,
touches no src/.

Readers are matched by FULL relative path (R-10 review break: the
old basename grep gave every same-named file one reader list, so
same-named files in different directories all inherited each
other's readers). A mention counts when the path components
appear joined by a slash, by quoted join()/Path components, or
by Path division, with a name boundary before the first
component (so a prefixed or nested same-basename name never
counts for a root file). A root file mentioned as
join(<dir>, "NAME") counts only for a root-named dir (ROOT/root):
joining it onto any other directory names a different file.
This is still a grep-shaped sample, not a semantic completeness
claim. Trivial dynamic construction does not evade it (audit
__31 DP-03: tests wrote "STATUS" + md precisely so they would
not appear as readers): string-literal concatenation (explicit + and implicit
adjacency, "docs/" "GATES.md", which CPython's AST folds to
one literal), simple name assignments of literals
(MD = ".md"), and f-string path templates (an ADR path built
from a numbered f-string) are folded/matched before the
mention search. Python files are additionally folded through
the AST (second reviewer round: a comment or blank line
between implicitly concatenated literals, a backslash
continuation, a plain literal followed by a placeholder-free
f-string, a hex-escaped slash "docs\x2fGATES.md", and
annotated/parenthesised literal assignments MD: str = ".md" /
MD = (".md") all evaded the regex folder; CPython's parser
folds implicit concatenation itself, so every string value
the AST yields is searched too). Third reviewer round: bytes
paths (b"docs/" b"X.md", b"docs/" + b"X.md"), augassign-built
values (MD = ".m"; MD += "d"), and sequential reassignment
after the use (MD = ".md"; use; MD = ".txt", which last-wins
tracking folded with the wrong value) evaded it too. A name
now maps to every value ever assigned to it in the file
(plain assignments to a fixpoint, each augassign applied
once in source order), bytes fold like str, and every value
a name can hold is searched. That is a conservative
overcount, documented: a name reused with different values
can make its file a reader of a doc only one of its uses
names, and an augassign applied to a pre-augassign value
invents a combination -- a mention, never a missed reader.
Values per name/expression are capped at 64; beyond the cap
a value may be missed. Non-Python files keep the
regex folder only. An f-string placeholder must share its path
component with a literal stem (BETA-{i}.md counts;
f"docs/{name}.md", whose placeholder is the whole stem, counts
for no doc as a template -- otherwise every such template
would be a reader of every doc -- but when name is bound to
literals in the same file it resolves to exactly those docs).
Computed paths beyond that (format calls, variables from
data, an unbound placeholder carrying the whole stem) can
still evade it; the reader
census in the plan is the deletion authority, not this column
alone."""
import ast, hashlib, json, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Destination per owner directive 2026-12-29 sec.3.3: GAPS goes to
# uao-map (30 files to uao-doc, 21 to uao-map, README stays).
MAP = ("docs/GATES.md", "docs/GAPS.md", "docs/V3_CONFLICTS.md",
       "docs/ROADMAP.md", "docs/M0_OWNER_SIGNOFF.md",
       "docs/M0_PACKAGE.md", "OWNER_QUESTIONS.md", "MILESTONES.md")
SCAN_DIRS = ("tests", "scripts", "training", ".github", "src")
SCAN_EXTS = (".py", ".yml", ".sh")
_SEP = r'(?:/|["\']\s*,\s*["\']|["\']\s*/\s*["\'])'
_JOIN_DIR = re.compile(
    r'join\(\s*([A-Za-z_][\w.]*)\s*,\s*["\']$')
_PATH_DIR = re.compile(r'[\w)\]]\s*/\s*["\']$')

def dest(rel):
    if rel == "README.md": return "uao (short, rewritten)"
    if rel in MAP or rel.startswith(("docs/adr/", "docs/golden/")):
        return "uao-map"
    return "uao-doc"
def _require_own_toplevel():
    # git -C <nested> ls-files answers from the enclosing repo's
    # index, so a copy nested inside a parent repo is not its own
    # checkout even though git commands succeed there.
    try:
        top = subprocess.run(
            ["git", "-C", ROOT, "rev-parse", "--show-toplevel"],
            capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"git rev-parse failed ({exc}); tracked-only inventory "
            "needs a git checkout") from exc
    if top.returncode != 0:
        raise RuntimeError(
            "git rev-parse --show-toplevel failed "
            "(" + " ".join(top.stderr.decode(
                "utf-8", "replace").split()) + "); "
            "tracked-only inventory needs a git checkout")
    toplevel = os.fsdecode(top.stdout).strip("\n")
    if os.path.realpath(toplevel) != os.path.realpath(ROOT):
        raise RuntimeError(
            f"git toplevel {toplevel!r} is not the script root "
            f"{ROOT!r}; refusing to inventory a copy nested "
            "inside another repository")
def candidates():
    _require_own_toplevel()
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in
                   (".git", ".venv", "artifacts", "__pycache__")]
        for f in files:
            if f.endswith((".md", ".json")) and (
                    f.endswith(".md") or "docs/" in
                    os.path.relpath(os.path.join(base, f), ROOT)):
                out.append(os.path.relpath(os.path.join(base, f), ROOT))
    # The inventory covers tracked files only (directive sec.2
    # counts git ls-files): an untracked local draft is not part of
    # the shipped tree and must not redden --verify. -z keeps
    # non-ASCII names unquoted. No silent fallback: if git cannot
    # list the index, tracked-only is undefined and we refuse.
    try:
        tracked = subprocess.run(
            ["git", "-C", ROOT, "ls-files", "-z"],
            capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"git ls-files failed ({exc}); tracked-only inventory "
            "needs a git checkout") from exc
    if tracked.returncode != 0:
        raise RuntimeError(
            "git ls-files failed "
            "(" + " ".join(tracked.stderr.decode(
                "utf-8", "replace").split()) + "); "
            "tracked-only inventory needs a git checkout")
    keep = {os.fsdecode(name)
            for name in tracked.stdout.split(b"\0") if name}
    return sorted(rel for rel in out if rel in keep)
def _pattern(rel):
    parts = [re.escape(p) for p in rel.split("/")]
    # End boundary allows a sentence period after the path, but
    # not a longer name (NAME.md.bak / NAME.jsonl).
    return re.compile(r"(?<![\w/.-])" + _SEP.join(parts) +
                      r"(?![\w-])(?!\.[\w])")
_LIT = r"""(["'])((?:(?!\1)[^\\])*)\1"""
_LIT_LIT = re.compile(_LIT + r"\s*\+\s*" + _LIT.replace(
    r"\1", r"\3").replace("(?P", "(?P"))
_ASSIGN = re.compile(r"(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*"
                     r"(.+?)[ \t]*$")
_LIT_IMPLICIT = re.compile(
    _LIT + r"[ \t]*(?:\n[ \t]*)?" +
    _LIT.replace(r"\1", r"\3"))
_FSTRING = re.compile(
    r"""(?:(?P<pq>["'])(?P<prefix>(?:(?!\1)[^\\])*)\1[ \t]+)?"""
    r"""f(?P<q>["'])(?P<template>(?:(?!\3)[^\\])*)\3"""
    r"""(?:(?P<op>\s*\+\s*|[ \t]+)(?:(?P<sq>["'])"""
    r"""(?P<suffix>(?:(?!\6)[^\\])*)\6"""
    r"""|(?P<name>[A-Za-z_]\w*)))?""")
def _fold(text):
    # Resolve simple literal assignments (MD = ".md",
    # README = "README" + MD) then fold literal/name
    # concatenation until stable, so "docs/" + "GATES" + MD
    # mentions docs/GATES.md (DP-03).
    names = {}
    for _ in range(10):
        changed = False
        for name, rhs in _ASSIGN.findall(text):
            value = _fold_expr(rhs.strip(), names)
            if value is not None and names.get(name) != value:
                names[name] = value
                changed = True
        if not changed:
            break
    for _ in range(20):
        new = _LIT_LIT.sub(
            lambda m: '"' + m.group(2) + m.group(4) + '"'
            if '"' not in m.group(2) + m.group(4)
            else m.group(0), text)
        # Implicit concatenation: adjacent literals are one
        # literal in Python ("docs/" "GATES.md", also across a
        # parenthesised newline).  Folding consecutive bare
        # string statements too is a conservative overcount
        # (a mention, never a missed reader).
        new = _LIT_IMPLICIT.sub(
            lambda m: '"' + m.group(2) + m.group(4) + '"'
            if '"' not in m.group(2) + m.group(4)
            else m.group(0), new)
        for name, value in names.items():
            if '"' in value:
                continue
            new = re.sub(
                _LIT + r"\s*\+\s*" + re.escape(name) + r"\b",
                lambda m, v=value: '"' + m.group(2) + v + '"'
                if '"' not in m.group(2) else m.group(0), new)
            new = re.sub(
                r"\b" + re.escape(name) + r"\s*\+\s*" + _LIT,
                lambda m, v=value: '"' + v + m.group(2) + '"'
                if '"' not in m.group(2) else m.group(0), new)
        if new == text:
            break
        text = new
    return text, names
def _fold_expr(expr, names):
    parts = [p.strip() for p in expr.split("+")]
    out = []
    for part in parts:
        m = re.fullmatch(_LIT, part)
        if m:
            out.append(m.group(2))
        elif part in names:
            out.append(names[part])
        else:
            return None
    return "".join(out)
def _fstring_patterns(text, names):
    # Compiled once per file (cached by _folded_file): rescanning
    # the f-string regex for every candidate made --verify ~4x
    # slower (17s vs 4s local) for the same answer.
    patterns = []
    for m in _FSTRING.finditer(text):
        template = (m.group("prefix") or "") + m.group("template")
        if "{" not in template:
            continue
        # A bare name after whitespace is not concatenation
        # (f"..." if cond): only + name is a suffix; an unknown
        # + name means the full path is unknown, so skip.
        name = m.group("name") if "+" in (m.group("op") or "") \
            else None
        suffix = m.group("suffix") or names.get(name or "", "")
        if name and name not in names:
            continue
        template += suffix
        pattern = _template_pattern(template)
        if pattern is not None:
            patterns.append(pattern)
    return patterns
def _template_pattern(template):
    # A template with no literal path separator
    # (f"{path!r}", f"{name}.md") names no specific file;
    # counting it would make every such file a reader of
    # every root doc.
    if "/" not in re.sub(r"\{[^}]*\}", "", template):
        return None
    # A leading {ROOT}/-style placeholder names the tree
    # root; match the remainder against the relative path.
    template = re.sub(r"^\{[^}]*\}/", "", template)
    # Every placeholder must share its component with a
    # literal stem: f"docs/{name}.md" (placeholder = whole
    # stem, extension aside) or f"docs/{d}/GATES.md" names
    # no specific file and would otherwise match every
    # doc under docs/.  BETA-{i}.md / ADR-{n:03d}.md carry
    # their stem and still count.
    for comp in template.split("/"):
        if "{" not in comp:
            continue
        literal = re.sub(r"\{[^}]*\}", "", comp)
        if "." in literal:
            literal = literal.rsplit(".", 1)[0]
        if not re.search(r"[A-Za-z0-9]", literal):
            return None
    pattern = re.escape(template)
    pattern = re.sub(r"\\\{[^}]*\\\}", r"[^/\"']+", pattern)
    return re.compile(pattern)

# Cap on distinct literal values tracked per name/expression.
# Beyond it the census may miss a value; disclosed in the
# module docstring.  Path fragments in real files are far
# below this.
_MAX_AST_VALUES = 64


def _cap(values):
    if len(values) > _MAX_AST_VALUES:
        return set(sorted(values)[:_MAX_AST_VALUES])
    return values


def _ast_values(node, names):
    """Statically known string values of an AST node, as a set:
    a str/bytes constant (implicit concatenation and escapes
    already folded/decoded by the parser; bytes decoded with
    os.fsdecode so b"docs/X.md" names the same file), every
    value ever assigned to a name, a + chain of those, or an
    f-string whose placeholders all resolve to known values.
    Empty when nothing is statically known."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return {node.value}
        if isinstance(node.value, bytes):
            return {os.fsdecode(node.value)}
        return set()
    if isinstance(node, ast.Name):
        return set(names.get(node.id, ()))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _ast_values(node.left, names)
        right = _ast_values(node.right, names)
        return _cap({l + r for l in left for r in right})
    if isinstance(node, ast.JoinedStr):
        values = {""}
        for part in node.values:
            if isinstance(part, ast.Constant) \
                    and isinstance(part.value, str):
                options = {part.value}
            elif isinstance(part, ast.FormattedValue) \
                    and part.conversion == -1 \
                    and part.format_spec is None:
                options = _ast_values(part.value, names)
            else:
                return set()
            if not options:
                return set()
            values = _cap({v + o for v in values
                           for o in options})
        return values
    return set()


def _ast_templates(node, names):
    """Path templates of an f-string / + chain, {} for each
    unknown part, over every known value of the known parts.
    Empty when no part is unknown (plain literals are
    _ast_values' job)."""
    if isinstance(node, ast.JoinedStr):
        parts = []
        unknown = False
        for part in node.values:
            if isinstance(part, ast.Constant):
                parts.append(str(part.value))
            else:
                parts.append("{}")
                unknown = True
        return {"".join(parts)} if unknown else set()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        def options(child, is_left):
            opts = _ast_values(child, names) \
                | _ast_templates(child, names)
            if not opts and ((is_left
                              and isinstance(child, ast.Name))
                             or (not is_left and not isinstance(
                                 child,
                                 (ast.Constant, ast.JoinedStr)))):
                opts = {"{}"}
            return opts
        left = options(node.left, True)
        right = options(node.right, False)
        return _cap({l + r for l in left for r in right
                     if "{}" in l + r})
    return set()


def _ast_fold(raw, names):
    """Fold a Python file through its AST: every string/bytes
    value the parser yields (implicit concatenation across
    comments/blank lines/backslashes, hex escapes, plain
    literal + placeholder-free f-string, b"docs/" b"X.md" and
    b"docs/" + b"X.md"), literal assignments the regex cannot
    read (annotated, parenthesised, multi-target, tuple
    unpacking), augassign-built values (MD = ".m"; MD += "d"),
    and f-string templates.

    A name maps to EVERY value ever assigned to it in the
    file (plain assignments iterated to a fixpoint so forward
    references resolve; each augassign applied once, in source
    order, against the values known so far; plain assignments
    then re-propagated).  Sequential last-wins tracking was
    the evasion: MD = ".md"; use; MD = ".txt" folded the use
    with ".txt", and a branch/function assignment textually
    after its use never folded at all.  Collect-all is the
    conservative census semantics: it can overcount (a name
    reused with different values makes its file a reader of a
    doc only one use names; an augassign applied to a value
    from before an earlier augassign invents a combination),
    but it does not miss a reader for reassignment order.
    Values per name/expression are capped (_MAX_AST_VALUES);
    beyond the cap a value may be missed -- disclosed limit.

    Returns (extra_text, template_patterns, names) to merge
    with the regex folding; a syntax error falls back to regex
    only.  A bare filename joined onto an unknown directory
    (join(MODEL, "README.md")) is not a root mention and is
    suppressed, matching _mention_counts."""
    try:
        tree = ast.parse(raw)
    except SyntaxError:
        return "", [], names
    names = {k: {v} for k, v in names.items()}
    assigns, augassigns = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigns.append((node.lineno, node.col_offset,
                                    target.id, node.value))
                elif isinstance(target, (ast.Tuple, ast.List)) \
                        and isinstance(node.value,
                                       (ast.Tuple, ast.List)) \
                        and len(target.elts) == len(node.value.elts):
                    for elt, value in zip(target.elts,
                                          node.value.elts):
                        if isinstance(elt, ast.Name):
                            assigns.append(
                                (node.lineno, node.col_offset,
                                 elt.id, value))
        elif isinstance(node, ast.AnnAssign) \
                and isinstance(node.target, ast.Name) \
                and node.value is not None:
            assigns.append((node.lineno, node.col_offset,
                            node.target.id, node.value))
        elif isinstance(node, ast.AugAssign) \
                and isinstance(node.target, ast.Name) \
                and isinstance(node.op, ast.Add):
            augassigns.append((node.lineno, node.col_offset,
                               node.target.id, node.value))
    assigns.sort()
    augassigns.sort()

    def propagate_plain():
        for _ in range(10):
            changed = False
            for _, _, name, value in assigns:
                known = names.setdefault(name, set())
                new = _ast_values(value, names) - known
                if new and len(known) < _MAX_AST_VALUES:
                    known |= _cap(known | new)
                    changed = True
            if not changed:
                break

    propagate_plain()
    for _, _, name, value in augassigns:
        rhs = _ast_values(value, names)
        base = names.setdefault(name, set())
        if rhs and base:
            names[name] = _cap(base | {b + r for b in base
                                       for r in rhs})
    # Augassign-built values propagate through plain
    # assignments (A = MD after MD += "d"); augassigns are
    # not re-applied, so MD += "d" cannot grow ".mdd".
    propagate_plain()

    suppressed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args:
            func = node.func
            fname = func.attr if isinstance(func, ast.Attribute) \
                else getattr(func, "id", "")
            if fname == "join":
                first = node.args[0]
                rootish = (isinstance(first, ast.Name)
                           and first.id in ("ROOT", "root")) or \
                    isinstance(first, ast.Constant)
                if not rootish:
                    for arg in node.args[1:]:
                        for sub in ast.walk(arg):
                            suppressed.add(id(sub))
        if isinstance(node, ast.BinOp) \
                and isinstance(node.op, ast.Div):
            left = node.left
            rootish = (isinstance(left, ast.Name)
                       and left.id in ("ROOT", "root")) or \
                isinstance(left, ast.Constant)
            if not rootish:
                for sub in ast.walk(node.right):
                    suppressed.add(id(sub))
    literals, templates = set(), set()
    # Every value a name can hold is a possible mention, even
    # when no single node spells it (P = "docs/AUG2";
    # P += ".md"; open(P)).
    for values in names.values():
        literals |= values
    for node in ast.walk(tree):
        if id(node) in suppressed:
            continue
        if isinstance(node, (ast.Constant, ast.BinOp,
                             ast.JoinedStr)):
            literals |= _ast_values(node, names)
            templates |= _ast_templates(node, names)
    extra = "\n".join(json.dumps(v, ensure_ascii=False)
                       for v in sorted(literals) if v)
    patterns = [p for p in (_template_pattern(t)
                            for t in sorted(templates))
                if p is not None]
    single = {k: sorted(v)[0] for k, v in names.items() if v}
    return extra, patterns, single
def _fstring_matches(rel, patterns):
    return any(p.fullmatch(rel) for p in patterns)
def _mention_counts(rel, text, match):
    if "/" in rel:
        return True
    prefix = text[:match.start()]
    joined = _JOIN_DIR.search(prefix)
    if joined:
        return joined.group(1).rsplit(".", 1)[-1] in ("ROOT", "root")
    return not _PATH_DIR.search(prefix)
_FOLD_CACHE = {}
def _folded_file(path):
    st = os.stat(path)
    key = (path, st.st_size, st.st_mtime_ns)
    if key not in _FOLD_CACHE:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        text, names = _fold(raw)
        patterns = _fstring_patterns(raw, names)
        if path.endswith(".py"):
            extra, ast_patterns, names = _ast_fold(raw, names)
            if extra:
                text = text + "\n" + extra
            # AST names (annotated/parenthesised assignments)
            # can complete a regex f-string suffix too.
            patterns = patterns + ast_patterns \
                + _fstring_patterns(raw, names)
        _FOLD_CACHE[key] = (text, patterns)
    return _FOLD_CACHE[key]
def readers(rel):
    pattern = _pattern(rel)
    found = []
    for scan in SCAN_DIRS:
        for base, dirs, files in os.walk(os.path.join(ROOT, scan)):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in sorted(files):
                if not f.endswith(SCAN_EXTS):
                    continue
                path = os.path.join(base, f)
                text, fpatterns = _folded_file(path)
                if any(_mention_counts(rel, text, m)
                       for m in pattern.finditer(text)) \
                        or _fstring_matches(rel, fpatterns):
                    found.append(os.path.relpath(path, ROOT))
    return ",".join(sorted(found)) or "-"
def sha(rel):
    with open(os.path.join(ROOT, rel), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()
_ROW = re.compile(
    r"^\| `([^`]+)` \| ([0-9a-f]{64}) \| ([^|]+) \| ([^|]+) \|",
    re.MULTILINE)
def verify(plan):
    rows = {}
    for m in _ROW.finditer(plan):
        rows.setdefault(m.group(1), []).append(m.groups()[1:])
    expected = {rel for rel in candidates()
                if rel != "docs/REPO_SPLIT_PLAN.md"}
    bad = set()
    # Reverse: a row with no candidate (deleted/renamed file, or
    # a duplicate row) is a mismatch, not silently ignored.
    for rel, entries in rows.items():
        if rel not in expected or len(entries) != 1:
            bad.add(rel)
    for rel in expected:
        entries = rows.get(rel)
        if (not entries or len(entries) != 1
                or entries[0][0] != sha(rel)
                or entries[0][1].strip() != dest(rel)
                or entries[0][2].strip() != readers(rel)):
            bad.add(rel)
    return sorted(bad)
def main(argv):
    try:
        if "--verify" in argv:
            with open(os.path.join(ROOT, "docs/REPO_SPLIT_PLAN.md"),
                      encoding="utf-8") as fh:
                bad = verify(fh.read())
            print(f"{len(bad)} mismatches"
                  + (f": {bad}" if bad else ""))
            return 1 if bad else 0
        for rel in candidates():
            if rel == "docs/REPO_SPLIT_PLAN.md": continue
            print(f"| `{rel}` | {sha(rel)} | {dest(rel)} | "
                  f"{readers(rel)} |")
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
