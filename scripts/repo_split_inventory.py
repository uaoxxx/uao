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
Audit __32 P11-01/P11-02: Path division evaded it --
ROOT / "docs" / (N + ".md") and the literal variant counted
for nothing while Path(ROOT, "docs", N + ".md") counted,
and division is the dominant spelling in this repo.  A /
chain, Path()/join() with composite components, an
intermediate variable for the partial path (p = ROOT /
"docs"; p / (N + ".md"), also via join/Path assignment,
conditional, walrus, p /= "docs"), joinpath (bound and
unbound Path.joinpath(ROOT, ...)), with_suffix/with_name
(including template base/argument), str.join over a
literal list, %s and .format/.format_map with known
values (template form included, and an aliased
constructor inside %/.format_map -- third reviewer
break 2: the format_map template evaded and modules
was not passed in those two paths), attribute
constructors of a known module base only (pathlib.Path/
PurePath/PurePosixPath, os.path/posixpath/ntpath.join,
and their import/assignment aliases; MODEL.Path,
foo.PurePath and MODEL.join are not constructors --
second reviewer break: any attribute base counted, an
undisclosed overcount) and
import/assignment aliases of Path/join, literal bindings
via a default argument (def or lambda) or a
for/comprehension over a literal list, BoolOp possible
values ((root or ROOT) / "docs" / "X.md", ROOT / (d or
"docs") / ... -- or/and fold to the known values the
expression can take, so an unknown operand that may be
falsy keeps the known alternative: a conservative
overcount when it is in fact always truthy, never a
missed reader; known truthiness prunes, so (ROOT or
MODEL) is MODEL alone), a nested f-string format spec
naming a bound int (W = 3; f"docs/{'X':>{W}}.md", a
constant spec already folded; W0 = 3 with a def/lambda
default W=W0 too -- third reviewer break 4), and known
./.. segments
now fold through the AST; a rootish name folds to the tree root even when
ROOT is assigned from __file__, unless it is shadowed in
the file (a parameter with no module binding and no None
default, or a module-level ROOT = MODEL; a local def
Path/join likewise stops being a constructor).  A leading
template placeholder is stripped only when its argument
is rootish or known empty/dot, so "%s/docs/X.md" % MODEL,
"{}/docs/X.md".format(MODEL) and f"{MODEL}/docs/X.md" do
not count; the ordinary (non-template) forms with a
rootish/empty/dot leader ("%s/docs/X.md" % ROOT, % "",
% ".", %(m)s with {"m": ROOT}, the .format twins, and a
second known stem "%s/docs/%s.md" % (ROOT, N)) count --
second reviewer break: they folded to /docs/X.md, which
the mention pattern's lookbehind rejects, and the
abstract template has no {} left to add, so only
template forms with a second placeholder counted.
Third reviewer break 1: ./ and // now normalize --
the literal "./docs/X.md" and "docs//X.md", a "./"
leader in every spelling ("%s/docs/X.md" % "./", the
.format/.format_map twins, a bound d = "./", an
f-string constant leader, "./%s/docs/X.md" % ""), and
a double slash after a known leader ("%s//docs/X.md"
% ROOT and its twins, second known stem and template
forms included) all count, in folded values, in
templates, and in the mention pattern itself (cat
./docs/X.md in a shell file).  ./ at the start of a
root-relative path is the tree root and // after a
known leader is a redundant separator; a literal
"/docs/X.md" with no leader, "other/docs/X.md" and
"../docs/X.md" still name a different file and stay
uncounted, as does a double slash after MODEL.
Fourth reviewer secondary: a literal .. segment in
an f-string template (f"a/../docs/X-{i}.md", whose
concat/%/.format twins already counted) and in a
bound f-string value now normalize like the constant
spelling, and the searched mention text itself
normalizes lexically, so shell docs/./X.md,
a/../docs/X.md, a/b/../../docs/X.md and docs/../X.md
count; a .. above the root, after an unknown
segment, or behind a shell variable ($MODEL/../docs/
X.md) still names no repo file and stays uncounted.
An
unknown directory folds to nothing and its component
literals are blanked from the raw text the regex folder
searches, so join(MODEL, "docs", "X.md") / Path(MODEL,
"README.md") no longer count as readers of docs/X.md /
the root README (they did, by quoted-component match).
Constant-placeholder f-strings fold in every spelling
(f"docs/{\'X\'}.md", !s conversion, :s spec, a nested
constant format spec f"docs/{\'X\':>{5}}.md", nested
f-string, division component); the plain form already
folded before P11-02 on Python 3.12 (measured), the !s/:s
and division-component forms did not.  On this tree the
P11 change adds exactly three reader mentions: two true
readers, scripts/measure_stage3.py and
scripts/measure_stage4.py, which write
docs/golden/gs-v1.0-draft.manifest.json through an
intermediate golden_dir variable, plus this script
itself, whose docstring names that path literally and so
counts as a mentioner of it (110 -> 113 mentions, 41 of
52 rows with readers before and after; re-measured on
the shipped tree after each reviewer-break round --
113 mentions, 41 of 52 rows, after the second round
and after the third round too -- no current reader
uses a ./docs/ or docs// spelling, checked by grep
and by the recount -- unchanged, measured not
assumed).  What still
evades it, at full size: a path component from data, the
environment, config, a function return, an attribute or
subscript (self.docs / "X.md", PARTS[0] / "X.md"), starred
unpacking (Path(*parts)), os.sep.join over a variable
list or with an unbound component (a list of literal or
bound-name composite components counts by
quoted-component regex folding -- os.sep.join(["docs",
N + ".md"]) with N bound counts, and any X.join over
such a list counts the same way; a bytes join over a
literal list folds like str), a
format_map mapping that is not a dict literal, %-conversions
other than %s/%(name)s, an unbound placeholder carrying the
whole stem, a .. above the root or after an unknown
segment, shadowing subtler than the clear cases above
(ROOT bound from an attribute/call/subscript, a parameter
shadowing a module global, a nested def Path/join -- these
keep the rootish/constructor heuristic and can overcount,
never undercount).  Safe overcounts, disclosed: BoolOp
templates union every operand's template without the
truthiness pruning the value folder applies; a module
alias reassigned locally (pl = pathlib; pl = MODEL)
stays a known module by collect-all, as does a
constructor alias likewise reassigned, and likewise
an unaliased known-module import with a MODEL
reassignment on either side of it (pathlib = MODEL;
import pathlib, or import then pathlib = MODEL --
fourth reviewer break 1: only aliased imports
recorded a known binding, so the unaliased form was
nulled by the shadowing sweep and missed, os/os.path/
posixpath/ntpath and joinpath twins included) and a
bare imported constructor likewise reassigned or
redefined (from pathlib import Path; Path = MODEL),
and a star import from a known module likewise
(from pathlib import * binds the bare Path family,
from os.path/posixpath/ntpath import * binds bare
join -- final reviewer escape 1: the star form
recorded no known binding, so a MODEL reassignment
or a def of the bare name on either side of it
nulled the constructor and missed the reader, while
the named twin counted; only the module's own
constructors bind, so a pathlib star binds no join,
an os.path star binds no Path, and from foo import *
binds nothing known);
pathlib = MODEL with no import and MODEL.Path stay
uncounted; and a known
module base counts by NAME with no import statement
(pathlib.Path(...) with no import pathlib in the file
is a constructor -- the restriction is on the base
name, import or not).  What still evades: a literal
binding through a non-literal
iterable or a with/as target, and any construction in a
non-Python file beyond the regex folder.  The reader
census in the plan is the deletion authority, not this
column alone."""
import ast, hashlib, json, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Destination per owner directive 2026-12-29 sec.3.3: GAPS goes to
# uao-map (30 files to uao-doc, 21 to uao-map, README stays).
MAP = ("docs/GATES.md", "docs/GAPS.md", "docs/V3_CONFLICTS.md",
       "docs/ROADMAP.md", "docs/M0_OWNER_SIGNOFF.md",
       "docs/M0_PACKAGE.md", "OWNER_QUESTIONS.md", "MILESTONES.md")
SCAN_DIRS = ("tests", "scripts", "training", ".github", "src")
SCAN_EXTS = (".py", ".yml", ".sh")
_SEP = r'(?:/+|["\']\s*,\s*["\']|["\']\s*/+\s*["\'])'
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
def _collapse(value):
    """./ and // normalization (third reviewer break 1):
    a leading ./ (././, .//) on a root-relative path is
    the tree root, /./ inside is a redundant segment, and
    duplicate slashes are one separator.  Nothing else is
    removed: a leading / stays absolute (//docs/X.md
    collapses to /docs/X.md, still not a repo path),
    ../ and other/ stay, so those spellings keep naming
    a different file and stay uncounted."""
    value = re.sub(r"^(?:\./+)+", "", value)
    value = re.sub(r"/(?:\./)+", "/", value)
    return re.sub(r"/{2,}", "/", value)


def _variants(values):
    return values | {_collapse(v) for v in values}


def _strip_sep(value):
    """Separator(s) a proven rootish/empty/dot leader
    leaves behind: /docs/X.md, //docs/X.md, ./docs/X.md
    and .//docs/X.md all reduce to docs/X.md, while
    /../docs/X.md reduces only to ../docs/X.md (the ..
    is not a separator and stays uncounted)."""
    return re.sub(r"^(?:/+|\./+)+", "", value)


def _pattern(rel):
    parts = [re.escape(p) for p in rel.split("/")]
    # End boundary allows a sentence period after the path, but
    # not a longer name (NAME.md.bak / NAME.jsonl).  An
    # optional leading ./ (third reviewer break 1: cat
    # ./docs/X.md in a shell file evaded) is the root;
    # the lookbehind still rejects /docs/X.md,
    # other/docs/X.md and ../docs/X.md (the second dot of
    # .. is preceded by a dot, and ./ followed by ../
    # does not put the first component after the ./).
    return re.compile(r"(?<![\w/.-])(?:\./+)?" +
                      _SEP.join(parts) +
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
def _normalize_mentions(text):
    """Lexical ./.. normalization of the searched text
    (fourth reviewer secondary: shell docs/./X.md and
    a/../docs/X.md evaded -- no AST folder, the mention
    pattern alone, while the Python constant spellings
    counted).  /./ is a redundant segment and a known
    segment followed by /../ cancels, iteratively, so
    a/b/../../docs/X.md is docs/X.md and docs/../X.md
    is the root X.md.  A .. above the root stays
    (../docs/X.md), a segment behind a $ or { is a
    variable, not a known directory ($MODEL/../docs/
    X.md and ${MODEL}/../docs/X.md stay), and an
    absolute /a/../docs/X.md collapses only to
    /docs/X.md, which the pattern lookbehind still
    rejects.  Applied to the folded/blanked text the
    mention pattern searches, never to the raw file:
    blanked unknown-directory components are spaces
    by then and cannot be resurrected."""
    text = re.sub(r"/(?:\./)+", "/", text)
    for _ in range(20):
        new = re.sub(
            r"(?<![\w$.{%)}\]-])(?!\.\.?/)[\w.+-]+/\.\./",
            "", text)
        if new == text:
            break
        text = new
    return text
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
    return _normalize_mentions(text), names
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
def _fstring_patterns(text, names, rootish=None):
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
        pattern = _template_pattern(template, rootish)
        if pattern is not None:
            patterns.append(pattern)
    return patterns
def _template_pattern(template, rootish=None):
    # A template with no literal path separator
    # (f"{path!r}", f"{name}.md") names no specific file;
    # counting it would make every such file a reader of
    # every root doc.
    if "/" not in re.sub(r"\{[^}]*\}", "", template):
        return None
    # A leading {ROOT}/ placeholder names the tree root;
    # match the remainder against the relative path.  Only
    # a rootish name is stripped (reviewer break: stripping
    # any leading placeholder made f"{MODEL}/docs/X.md",
    # "%s/docs/X.md" % MODEL and "{}/docs/X.md".format(MODEL)
    # readers of docs/X.md); an unknown leading placeholder
    # keeps its component and the stem rule below rejects
    # it.  AST templates strip their own leading placeholder
    # only when _leading_ok proves it rootish/empty/dot.
    lead = re.match(r"\{([A-Za-z_]\w*)\}/", template)
    if lead and lead.group(1) in (
            _ROOTISH if rootish is None else rootish):
        template = template[lead.end():]
    template = _collapse(template)
    # A literal .. segment normalizes like every other
    # spelling (fourth reviewer secondary:
    # f"a/../docs/X-{i}.md" evaded while its concat/%/
    # .format twins counted, because their format
    # string is a constant whose normalized variant
    # folds and the f-string template never did).
    # _normalize_path keeps a .. above the root or
    # after an unknown ({}) segment, so those templates
    # still name no repo file.
    template = _normalize_path(template)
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


_ROOTISH = ("ROOT", "root")
_PATH_CTORS = frozenset({"Path", "PurePath", "PosixPath",
                         "PurePosixPath", "WindowsPath",
                         "PureWindowsPath"})
_CTORS = _PATH_CTORS | {"join"}


def _is_rootish(node, rootish=None):
    return isinstance(node, ast.Name) and node.id in (
        _ROOTISH if rootish is None else rootish)


def _normalize_path(out):
    """Collapse /./ and known /../ segments.  A .. that would
    climb above the tree root stays (../X.md names no repo
    file), and a .. after an unknown segment is never
    guessed away: docs/{}/../X.md may be docs/a/X.md, and
    a placeholder segment in any spelling ({}, {MODEL},
    %s, %(m)s, $MODEL) is unknown, not a directory that
    .. cancels (fourth reviewer secondary:
    f"{MODEL}/../docs/X-{i}.md" normalized to the docs
    template because {MODEL} does not contain the
    literal {})."""
    absolute = out.startswith("/")
    segs = []
    for seg in out.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segs and segs[-1] != ".." and not any(
                    ch in segs[-1] for ch in "{}%$*"):
                segs.pop()
            elif not absolute:
                segs.append("..")
            continue
        segs.append(seg)
    return ("/" if absolute else "") + "/".join(segs)


def _concat(left, right):
    # ROOT + "/docs/X.md": the rootish name folds to "", and
    # the leading slash is the separator, not an absolute
    # path.  A literal "" + "/docs/X.md" folding the same
    # way is a conservative overcount (a mention).
    if left == "" and right.startswith("/"):
        return right[1:]
    if left.endswith("/") and right.startswith("/"):
        return left + right[1:]
    return left + right


def _path_join(part_values):
    """Cross-product path join of component value sets, with
    Path/os.path.join semantics: an absolute component
    discards everything before it (so ROOT / "/docs/X.md"
    is absolute and names no repo file), duplicate slashes,
    /./ and known /../ collapse (ROOT / "docs" / ".." /
    "X.md" is X.md; reviewer break: without .. folding the
    blanking hid that reader).  A .. above the root or
    after an unknown segment is kept, never guessed.
    Empty when any component is unknown: an unknown
    directory names no specific file."""
    combos = {""}
    for values in part_values:
        if not values:
            return set()
        joined = set()
        for base in combos:
            for part in values:
                if part.startswith("/") and base:
                    out = part
                elif base in ("", "."):
                    out = part
                elif part in ("", "."):
                    out = base
                else:
                    out = base.rstrip("/") + "/" + part
                joined.add(_normalize_path(out))
        combos = _cap(joined)
    return combos


def _leading_ok(node, names, ctors, rootish, modules=None):
    """A leading template placeholder may be stripped only
    when its argument is rootish or known empty/dot:
    "%s/docs/X.md" % MODEL and "{}/docs/X.md".format(MODEL)
    name a file under MODEL, not docs/X.md (reviewer
    break: the unconditional strip made them readers)."""
    if node is None:
        return False
    values = _ast_values(node, names, ctors, rootish, modules)
    # "" / "." / "./" (and .//, ././) are the root; "/./"
    # is absolute and is not (third reviewer break 1).
    return bool(values) and all(
        v == "" or re.fullmatch(r"\.(?:/+|\./+)*", v)
        for v in values)


def _strip_leading(values):
    """Drop the separator a stripped leading placeholder
    leaves behind: ROOT folds to "", so "%s/docs/X.md" %
    ROOT folds to "/docs/X.md" and the mention pattern's
    lookbehind (no / or . before the first component)
    rejects it; "." leaves "./docs/X.md".  Second reviewer
    break: the ordinary (non-template) %/.format forms
    were missed for exactly this, while template forms
    with a second placeholder counted because
    _ast_templates strips the separator explicitly."""
    return {_strip_sep(v) for v in values}


def _percent_leading_arg(fmt, node):
    """Argument node of a leading %s/%(name)s conversion,
    or None when the format does not start with one."""
    lead = re.match(r"%(?:\((\w+)\))?s", fmt)
    if not lead:
        return None
    if isinstance(node, ast.Tuple):
        return node.elts[0] if node.elts else None
    if isinstance(node, ast.Dict):
        return next(
            (v for k, v in zip(node.keys, node.values)
             if isinstance(k, ast.Constant)
             and k.value == lead.group(1)), None)
    return node


def _format_leading_arg(fmt, args, kwargs):
    """Argument node of a leading {} / {0} / {name} field,
    or None when the format does not start with one."""
    lead = re.match(r"\{([A-Za-z_]\w*|\d*)[^}]*\}", fmt)
    if not lead:
        return None
    field = lead.group(1)
    if field == "":
        return args[0] if args else None
    if field.isdigit():
        return args[int(field)] if int(field) < len(args) else None
    return kwargs.get(field)


_JOIN_MODULES = frozenset({"os.path", "posixpath", "ntpath"})
_KNOWN_MODULES = _JOIN_MODULES | {"pathlib", "os"}


def _dotted(node):
    """Dotted name of a Name/Attribute chain, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return base + "." + node.attr if base else None
    return None


def _canonical_module(dotted, modules):
    """Resolve a dotted base through import/assignment
    aliases (pl -> pathlib, osp -> os.path, o.path ->
    os.path); a shadowed module name maps to None and
    resolves to None.  No alias entry means the name
    itself: the restriction is on the base NAME being a
    known module, import statement or not."""
    if dotted is None:
        return None
    modules = modules or {}
    if dotted in modules:
        return modules[dotted]
    first, _, rest = dotted.partition(".")
    if first in modules:
        base = modules[first]
        return None if base is None else \
            base + ("." + rest if rest else "")
    return dotted


def _is_ctor_ref(node, ctors, modules):
    """A reference to a Path/join constructor: a bare
    known/aliased name, pathlib.<Path family>, or
    os.path/posixpath/ntpath.join (aliases resolved).
    MODEL.Path / foo.PurePath / MODEL.join are not
    constructors (second reviewer break: any attribute
    base was treated as one, an undisclosed overcount)."""
    if isinstance(node, ast.Name):
        return node.id in ctors
    if isinstance(node, ast.Attribute):
        base = _canonical_module(_dotted(node.value), modules)
        if node.attr in _PATH_CTORS:
            return base == "pathlib"
        if node.attr == "join":
            return base in _JOIN_MODULES
    return False


def _is_ctor_call(node, names, ctors, rootish, modules=None):
    """Path()/join() constructor call, bare, aliased, or as
    an attribute of a known module base (pathlib.Path,
    os.path.join -- reviewer breaks: attribute
    constructors with composite components evaded, then
    any attribute base counted).  A str.join base
    ("/".join, sep.join) is not a module base and stays
    str.join."""
    return _is_ctor_ref(node.func, ctors, modules)


def _unbound_joinpath(func, ctors, modules):
    """Path.joinpath(ROOT, ...) -- the first argument is the
    path itself.  Only when the base names a path class
    (Path/PurePath/... bare, aliased, or attribute);
    MODEL.joinpath(...) is a bound call on an unknown
    directory and stays uncounted."""
    if not isinstance(func, ast.Attribute) \
            or func.attr != "joinpath":
        return False
    base = func.value
    if isinstance(base, ast.Name):
        return base.id in _PATH_CTORS or (
            base.id in ctors and base.id != "join")
    return isinstance(base, ast.Attribute) \
        and base.attr in _PATH_CTORS \
        and _canonical_module(_dotted(base.value),
                              modules) == "pathlib"


def _percent_values(fmt, node, names, ctors, rootish,
                    modules=None):
    """Known values of fmt % args for %s / %(name)s / %% only;
    any other conversion is not folded (disclosed limit)."""
    tokens = re.findall(r"%(\((\w+)\))?([%s])|%", fmt)
    if fmt.count("%") != len(tokens):
        return set()
    positional, named = [], {}
    if isinstance(node, ast.Tuple):
        positional = [_ast_values(e, names, ctors, rootish, modules)
                      for e in node.elts]
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) \
                    and isinstance(key.value, str):
                named[key.value] = _ast_values(value, names, ctors, rootish, modules)
    else:
        positional = [_ast_values(node, names, ctors, rootish, modules)]
    values = {fmt}
    index = 0
    # Substitute one conversion at a time, left to right;
    # %% is parked on a sentinel no path component carries.
    sentinel = "\x00"
    values = {v.replace("%%", sentinel) for v in values}
    for _, name, conv in tokens:
        if conv == "%":
            continue
        options = named.get(name, set()) if name else (
            positional[index] if index < len(positional)
            else set())
        if not name:
            index += 1
        if not options:
            return set()
        pattern = re.compile(
            r"%\(" + re.escape(name) + r"\)s" if name
            else r"%s")
        values = _cap({pattern.sub(
            lambda _m, o=option: o, v, count=1)
            for v in values for option in options})
    return {v.replace(sentinel, "%") for v in values}


def _format_values(fmt, args, kwargs, names, ctors, rootish,
                   modules=None):
    """Known values of fmt.format(*args, **kwargs) when every
    field resolves; {} placeholder templates are
    _ast_templates' job.  Nested fields in a format spec are
    not folded."""
    import string as _string
    try:
        parsed = list(_string.Formatter().parse(fmt))
    except ValueError:
        return set()
    values = {""}
    auto = 0
    for literal, field, spec, conversion in parsed:
        values = {v + literal for v in values}
        if field is None:
            continue
        if "{" in spec or "}" in spec:
            return set()
        if field == "":
            node = args[auto] if auto < len(args) else None
            auto += 1
        elif field.isdigit():
            node = args[int(field)] \
                if int(field) < len(args) else None
        else:
            node = kwargs.get(field)
        if node is None:
            return set()
        options = _ast_values(node, names, ctors, rootish, modules)
        if not options:
            return set()
        if conversion == "r":
            options = {repr(o) for o in options}
        elif conversion not in (None, "s"):
            return set()
        try:
            options = {format(o, spec) for o in options}
        except (ValueError, TypeError):
            return set()
        if any(len(o) > 200 for o in options):
            return set()
        values = _cap({v + o for v in values for o in options})
    return values


def _call_values(node, names, ctors, rootish, modules=None):
    func = node.func
    fname = func.attr if isinstance(func, ast.Attribute) \
        else getattr(func, "id", "")
    if any(isinstance(a, ast.Starred) for a in node.args):
        return set()
    if _is_ctor_call(node, names, ctors, rootish, modules):
        # Path(...) / join(...) / os.path.join(...) /
        # pathlib.Path(...): component join.  A known-valued
        # join base is str.join, below.
        if node.keywords or not node.args:
            return set()
        return _path_join([_ast_values(a, names, ctors, rootish, modules)
                           for a in node.args])
    if not isinstance(func, ast.Attribute):
        return set()
    base = func.value
    if fname == "join" and len(node.args) == 1 \
            and isinstance(node.args[0], (ast.List, ast.Tuple)):
        seps = _ast_values(base, names, ctors, rootish, modules)
        parts = [_ast_values(e, names, ctors, rootish, modules)
                 for e in node.args[0].elts]
        if not seps or any(not p for p in parts):
            return set()
        combos = {""}
        for part in parts:
            combos = _cap({c + s + p if c else p
                           for c in combos for s in seps
                           for p in part})
        return combos
    if fname == "joinpath" and node.args and not node.keywords:
        # Bound: base is the directory.  Unbound
        # Path.joinpath(ROOT, ...): the first argument is.
        parts = node.args if _unbound_joinpath(func, ctors, modules) \
            else [base] + list(node.args)
        return _path_join([_ast_values(a, names, ctors, rootish, modules)
                           for a in parts])
    if fname in ("with_suffix", "with_name") \
            and len(node.args) == 1 and not node.keywords:
        base_values = _ast_values(base, names, ctors, rootish, modules)
        arg_values = _ast_values(node.args[0], names, ctors, rootish, modules)
        out = set()
        for b in base_values:
            head, _, tail = b.rpartition("/")
            for a in arg_values:
                if fname == "with_name":
                    if "/" in a or not a:
                        continue
                    tail_new = a
                else:
                    if a and not a.startswith("."):
                        continue
                    stem = tail.rsplit(".", 1)[0] \
                        if "." in tail[1:] else tail
                    tail_new = stem + a
                out.add(head + "/" + tail_new if head
                        else tail_new)
        return _cap(out)
    if fname == "format":
        kwargs = {kw.arg: kw.value for kw in node.keywords
                  if kw.arg}
        if len(kwargs) != len(node.keywords):
            return set()
        out = set()
        for fmt in _ast_values(base, names, ctors, rootish, modules):
            values = _format_values(fmt, node.args, kwargs,
                                    names, ctors, rootish, modules)
            if _leading_ok(_format_leading_arg(
                    fmt, node.args, kwargs),
                    names, ctors, rootish, modules):
                values = _strip_leading(values)
            out |= values
        return _cap(out)
    if fname == "format_map" and len(node.args) == 1 \
            and isinstance(node.args[0], ast.Dict):
        kwargs = {}
        for key, value in zip(node.args[0].keys,
                              node.args[0].values):
            if isinstance(key, ast.Constant) \
                    and isinstance(key.value, str):
                kwargs[key.value] = value
        out = set()
        for fmt in _ast_values(base, names, ctors, rootish, modules):
            values = _format_values(fmt, [], kwargs, names,
                                    ctors, rootish, modules)
            if _leading_ok(_format_leading_arg(fmt, [], kwargs),
                           names, ctors, rootish, modules):
                values = _strip_leading(values)
            out |= values
        return _cap(out)
    return set()


def _spec_values(node, names, ctors, rootish, modules=None):
    """Known values of an f-string format spec, including a
    nested constant placeholder: f"docs/{'X':>{5}}.md"
    (reviewer break: the nested spec evaded, breaking the
    P11-02 constant-placeholder promise).  A spec placeholder
    may be a constant number/string or a known name."""
    if isinstance(node, ast.Constant) \
            and isinstance(node.value, (str, int, float)):
        return {str(node.value)}
    if isinstance(node, ast.Name):
        # A bound int width (W = 3; f"docs/{'X':>{W}}.md")
        # is tracked under a NUL-prefixed key in names
        # (second reviewer break: only a constant spec
        # folded); a bound str spec keeps working too.
        return set(names.get(node.id, ())) | set(
            names.get("\x00int:" + node.id, ()))
    if isinstance(node, ast.JoinedStr):
        values = {""}
        for part in node.values:
            if isinstance(part, ast.Constant) \
                    and isinstance(part.value, str):
                options = {part.value}
            elif isinstance(part, ast.FormattedValue):
                options = _formatted_values(part, names, ctors,
                                            rootish, modules)
            else:
                return set()
            if not options:
                return set()
            values = _cap({v + o for v in values
                           for o in options})
        return values
    return set()


def _formatted_values(part, names, ctors, rootish,
                      modules=None):
    """Known values of one f-string placeholder: a known
    name/constant (numbers included), !s conversion, and a
    static or nested-constant format spec applied."""
    if part.conversion not in (-1, 115):
        return set()
    options = _ast_values(part.value, names, ctors, rootish, modules)
    if not options and isinstance(part.value, ast.Name):
        # f"{W:03d}" with W bound to an int: format the
        # int itself, not its decimal string.
        options = {int(v) for v in
                   names.get("\x00int:" + part.value.id, ())}
    if not options and isinstance(part.value, ast.Constant) \
            and isinstance(part.value.value, (int, float)) \
            and not isinstance(part.value.value, bool):
        options = {str(part.value.value)}
    if part.format_spec is not None:
        specs = _spec_values(part.format_spec, names, ctors,
                             rootish, modules)
        try:
            options = {format(o, spec)
                       for o in options for spec in specs}
        except (ValueError, TypeError):
            return set()
        if any(len(o) > 200 for o in options):
            return set()
    return {o if isinstance(o, str) else str(o)
            for o in options}


def _ast_values(node, names, ctors=_CTORS, rootish=None,
                modules=None):
    """Statically known string values of an AST node, as a set:
    a str/bytes constant (implicit concatenation and escapes
    already folded/decoded by the parser; bytes decoded with
    os.fsdecode so b"docs/X.md" names the same file), every
    value ever assigned to a name (a rootish name ROOT/root
    with no assignment folds to "", the tree root), a + or /
    chain of those (audit __32 P11-01: Path division is the
    dominant spelling in this repo and evaded the census),
    Path()/join() component joins (attribute constructors
    pathlib.Path/PurePath included), unbound
    Path.joinpath(ROOT, ...), bound joinpath/with_suffix/
    with_name, str.join over a literal list, % and .format
    with known values, a conditional/walrus of those, or an
    f-string whose placeholders all resolve to known values
    -- a constant placeholder included (P11-02), with !s
    conversion and a static or nested-constant format spec
    applied.  Empty when nothing is statically known; an
    unknown path component (unknown directory) folds to
    nothing, never to a guess."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            value = node.value
        elif isinstance(node.value, bytes):
            value = os.fsdecode(node.value)
        else:
            return set()
        # A literal "docs/../X.md" names X.md; keep both
        # spellings (a mention either way).  ./ and //
        # spellings likewise keep their collapsed form
        # (third reviewer break 1: "./docs/X.md" itself
        # and "docs//X.md" evaded).
        if "/../" in value or value.endswith("/..") \
                or "/./" in value:
            return _variants({value, _normalize_path(value)})
        return _variants({value})
    if isinstance(node, ast.Name):
        known = names.get(node.id)
        if known:
            return set(known)
        # ROOT = Path(__file__).resolve().parents[1] assigns
        # no statically known value; the rootish name still
        # folds to the tree root, or ROOT / "docs" / ... in
        # the very scripts that define ROOT that way would
        # stop counting (measured: measure_stage3/4 lost
        # their measurement-file reader rows).  A shadowed
        # ROOT/root (parameter, ROOT = MODEL) is removed
        # from rootish by _ast_fold and folds to nothing.
        return {""} if node.id in (
            _ROOTISH if rootish is None else rootish) else set()
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Add):
        left = _ast_values(node.left, names, ctors, rootish, modules)
        right = _ast_values(node.right, names, ctors, rootish, modules)
        joined = {_concat(l, r) for l in left for r in right}
        joined |= {_normalize_path(v) for v in joined
                   if "/../" in v or "/./" in v}
        return _cap(joined)
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Div):
        return _path_join(
            [_ast_values(node.left, names, ctors, rootish, modules),
             _ast_values(node.right, names, ctors, rootish, modules)])
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Mod):
        out = set()
        for fmt in _ast_values(node.left, names, ctors, rootish, modules):
            values = _percent_values(fmt, node.right, names,
                                     ctors, rootish, modules)
            if _leading_ok(_percent_leading_arg(fmt, node.right),
                           names, ctors, rootish, modules):
                values = _strip_leading(values)
            out |= values
        return _cap(out)
    if isinstance(node, ast.IfExp):
        return _cap(_ast_values(node.body, names, ctors, rootish, modules)
                    | _ast_values(node.orelse, names, ctors,
                                  rootish, modules))
    if isinstance(node, ast.BoolOp):
        # (root or ROOT) / "docs" / "X.md", ROOT / (d or
        # "docs") / ... (second reviewer break: IfExp
        # folded, BoolOp did not).  Possible-values
        # semantics, like IfExp/collect-all: `a or b` can
        # be a (when truthy) or b (when a is falsy or
        # unknown); `a and b` can be a (when falsy) or b.
        # Known truthiness prunes: ROOT folds to "" (falsy)
        # so (ROOT or MODEL) is MODEL alone and counts for
        # nothing, while (d or "docs") counts docs because
        # d may be falsy -- a conservative overcount when
        # d is in fact always a truthy other directory,
        # disclosed in the module docstring.
        values = _ast_values(node.values[0], names, ctors,
                             rootish, modules)
        for operand in node.values[1:]:
            right = _ast_values(operand, names, ctors, rootish, modules)
            if isinstance(node.op, ast.Or):
                out = {v for v in values if v}
                if not values or any(not v for v in values):
                    out |= right
            else:
                out = {v for v in values if not v}
                if not values or any(values):
                    out |= right
            values = _cap(out)
        return values
    if isinstance(node, ast.NamedExpr):
        return _ast_values(node.value, names, ctors, rootish, modules)
    if isinstance(node, ast.Call):
        return _call_values(node, names, ctors, rootish, modules)
    if isinstance(node, ast.JoinedStr):
        values = {""}
        leading = bool(node.values) and isinstance(
            node.values[0], ast.FormattedValue) \
            and _leading_ok(node.values[0].value, names, ctors,
                            rootish, modules)
        for part in node.values:
            if isinstance(part, ast.Constant) \
                    and isinstance(part.value, str):
                options = {part.value}
            elif isinstance(part, ast.FormattedValue):
                options = _formatted_values(part, names, ctors,
                                            rootish, modules)
            else:
                return set()
            if not options:
                return set()
            values = _cap({v + o for v in values
                           for o in options})
        if leading:
            # f"{ROOT}/docs/X.md" / f"{d}/docs/X.md" with d
            # known empty/dot names docs/X.md.
            values = {_strip_sep(v) for v in values}
        return values
    return set()

def _component_templates(node, names, ctors, first=False,
                         rootish=None, modules=None):
    """Value/template options for one path component; an
    unknown non-first component is a {} placeholder (the
    stem rule in _template_pattern decides if it counts),
    an unknown first component (directory) is nothing."""
    opts = _ast_values(node, names, ctors, rootish, modules) \
        | _ast_templates(node, names, ctors, rootish, modules)
    if not opts and not first:
        opts = {"{}"}
    return opts


def _ast_templates(node, names, ctors=_CTORS, rootish=None,
                   modules=None):
    """Path templates of an f-string / + chain / path join,
    {} for each unknown part, over every known value of the
    known parts.  Empty when no part is unknown (plain
    literals are _ast_values' job) or the unknown part is
    the directory itself (MODEL / "docs" / f"X-{i}.md",
    "%s/docs/X-{}.md" % (MODEL, i) and the .format twin
    name no repo file; a leading placeholder is stripped
    only when _leading_ok proves it rootish/empty/dot)."""
    if isinstance(node, ast.JoinedStr):
        parts = []
        unknown = False
        strip_sep = False
        for index, part in enumerate(node.values):
            if isinstance(part, ast.Constant):
                text = str(part.value)
                if strip_sep:
                    text = _strip_sep(text)
                    strip_sep = False
                parts.append(text)
            elif index == 0 and _leading_ok(
                    part.value, names, ctors, rootish, modules):
                parts.append("")
                strip_sep = True
            else:
                known = _formatted_values(part, names, ctors,
                                          rootish, modules)
                if len(known) == 1:
                    parts.append(next(iter(known)))
                else:
                    parts.append("{}")
                    unknown = True
        return {"".join(parts)} if unknown else set()
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Add):
        def options(child, is_left):
            opts = _ast_values(child, names, ctors, rootish, modules) \
                | _ast_templates(child, names, ctors, rootish, modules)
            if not opts and ((is_left
                              and isinstance(child, ast.Name))
                             or (not is_left and not isinstance(
                                 child,
                                 (ast.Constant, ast.JoinedStr)))):
                opts = {"{}"}
            return opts
        left = options(node.left, True)
        right = options(node.right, False)
        joined = {l + r for l in left for r in right
                  if "{}" in l + r}
        if _leading_ok(node.left, names, ctors, rootish, modules):
            joined = {_strip_sep(t) for t in joined}
        return _cap(joined)
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Div):
        left = _component_templates(node.left, names, ctors,
                                    rootish=rootish, modules=modules, first=True)
        right = _component_templates(node.right, names, ctors,
                                     rootish=rootish, modules=modules)
        if not left or not right:
            return set()
        return {t for t in _path_join([left, right])
                if "{}" in t}
    if isinstance(node, ast.BinOp) \
            and isinstance(node.op, ast.Mod):
        out = set()
        for fmt in _ast_values(node.left, names, ctors, rootish, modules):
            if "%" not in fmt:
                continue
            template = re.sub(r"%(\(\w+\))?s", "{}", fmt) \
                .replace("%%", "%")
            if re.match(r"%(?:\((\w+)\))?s", fmt):
                # Leading conversion is the directory: strip
                # it only when proven rootish/empty/dot,
                # else the template names no repo file.
                arg = _percent_leading_arg(fmt, node.right)
                if not _leading_ok(arg, names, ctors, rootish, modules):
                    continue
                template = _strip_sep(template[2:])
            if "{}" in template:
                out.add(template)
        return out
    if isinstance(node, ast.BoolOp):
        out = set()
        for operand in node.values:
            out |= _ast_templates(operand, names, ctors, rootish, modules)
        return _cap(out)
    if isinstance(node, ast.IfExp):
        return _cap(_ast_templates(node.body, names, ctors,
                                   rootish, modules)
                    | _ast_templates(node.orelse, names, ctors,
                                     rootish, modules))
    if isinstance(node, ast.Call):
        func = node.func
        fname = func.attr if isinstance(func, ast.Attribute) \
            else getattr(func, "id", "")
        if any(isinstance(a, ast.Starred) for a in node.args):
            return set()
        if _is_ctor_call(node, names, ctors, rootish, modules):
            if node.keywords or not node.args:
                return set()
            parts = [_component_templates(
                         a, names, ctors, rootish=rootish, modules=modules,
                         first=(i == 0))
                     for i, a in enumerate(node.args)]
            if any(not p for p in parts):
                return set()
            return {t for t in _path_join(parts) if "{}" in t}
        if fname == "joinpath" and isinstance(func, ast.Attribute) \
                and node.args and not node.keywords:
            nodes = node.args if _unbound_joinpath(func, ctors, modules) \
                else [func.value] + list(node.args)
            parts = [_component_templates(
                         a, names, ctors, rootish=rootish, modules=modules,
                         first=(i == 0))
                     for i, a in enumerate(nodes)]
            if any(not p for p in parts):
                return set()
            return {t for t in _path_join(parts) if "{}" in t}
        if fname in ("with_suffix", "with_name") \
                and isinstance(func, ast.Attribute) \
                and len(node.args) == 1 and not node.keywords:
            # (ROOT/"docs"/f"X-{i}.txt").with_suffix(".md") and
            # (ROOT/"docs"/"x.txt").with_name(f"X-{i}.md")
            # (reviewer break: template bases/arguments
            # evaded).  An unknown base directory yields no
            # base options and no template.
            base_opts = _ast_values(func.value, names, ctors,
                                    rootish, modules) \
                | _ast_templates(func.value, names, ctors, rootish, modules)
            arg_opts = _component_templates(
                node.args[0], names, ctors, rootish=rootish, modules=modules)
            out = set()
            for b in base_opts:
                head, _, tail = b.rpartition("/")
                for a in arg_opts:
                    if fname == "with_name":
                        if "/" in a or not a:
                            continue
                        tail_new = a
                    else:
                        if a and not a.startswith("."):
                            continue
                        stem = tail.rsplit(".", 1)[0] \
                            if "." in tail[1:] else tail
                        tail_new = stem + a
                    out.add(head + "/" + tail_new if head
                            else tail_new)
            return {t for t in out if "{}" in t}
        if fname in ("format", "format_map") \
                and isinstance(func, ast.Attribute):
            # format_map template (third reviewer break 2:
            # "{m}/docs/X-{i}.md".format_map({"m": ROOT})
            # evaded; only the ordinary form counted).  A
            # non-dict-literal mapping stays a disclosed
            # limit, as in _call_values.
            if fname == "format":
                kwargs = {kw.arg: kw.value
                          for kw in node.keywords if kw.arg}
                args = node.args
            elif len(node.args) == 1 and isinstance(
                    node.args[0], ast.Dict):
                kwargs = {}
                for key, value in zip(node.args[0].keys,
                                      node.args[0].values):
                    if isinstance(key, ast.Constant) \
                            and isinstance(key.value, str):
                        kwargs[key.value] = value
                args = []
            else:
                return set()
            out = set()
            for fmt in _ast_values(func.value, names, ctors,
                                   rootish, modules):
                template = re.sub(r"\{[^{}]*\}", "{}", fmt)
                if re.match(r"\{([A-Za-z_]\w*|\d*)[^}]*\}",
                            fmt):
                    arg = _format_leading_arg(fmt, args, kwargs)
                    if not _leading_ok(arg, names, ctors, rootish, modules):
                        continue
                    template = _strip_sep(template[2:])
                if "{}" in template:
                    out.add(template)
            return out
        if fname == "join" and isinstance(func, ast.Attribute) \
                and len(node.args) == 1 \
                and isinstance(node.args[0], (ast.List, ast.Tuple)):
            seps = _ast_values(func.value, names, ctors, rootish, modules)
            if seps != {"/"}:
                return set()
            parts = [_component_templates(
                         e, names, ctors, rootish=rootish, modules=modules,
                         first=(i == 0))
                     for i, e in enumerate(node.args[0].elts)]
            if any(not p for p in parts):
                return set()
            return {t for t in _path_join(parts) if "{}" in t}
    return set()

def _ast_fold(raw, names):
    """Fold a Python file through its AST: every string/bytes
    value the parser yields (implicit concatenation across
    comments/blank lines/backslashes, hex escapes, plain
    literal + placeholder-free f-string, b"docs/" b"X.md" and
    b"docs/" + b"X.md"), literal assignments the regex cannot
    read (annotated, parenthesised, multi-target, tuple
    unpacking), augassign-built values (MD = ".m"; MD += "d";
    p = ROOT; p /= "docs"), path-division/join/Path component
    joins (audit __32 P11-01), constant-placeholder f-strings
    (P11-02), and f-string templates.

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

    Returns (extra_text, template_patterns, names,
    blanked_raw, rootish) to merge with the regex folding;
    a syntax
    error falls back to regex only.  A bare filename joined
    onto an unknown directory (join(MODEL, "README.md"),
    Path(MODEL, "docs", "X.md"), MODEL / "docs" / "X.md")
    is not a root/docs mention: its component literals are
    suppressed from extra_text AND blanked out of blanked_raw
    (the raw text the regex folder searches), because the
    quoted-component pattern would otherwise match them in
    the raw text regardless of the AST.  The folded value,
    when the directory is known, re-adds the true path."""
    try:
        tree = ast.parse(raw)
    except SyntaxError:
        return "", [], names, raw, _ROOTISH
    names = {k: {v} for k, v in names.items()}
    ctors = set(_CTORS)
    modules = {}
    # Names with at least one binding to a known module
    # (import or assignment).  Collect-all, like every
    # other name here (third reviewer break 3):
    # pl = MODEL; pl = pathlib (or an import after the
    # MODEL assignment) must not kill pl.Path for good,
    # and pl = pathlib; pl = MODEL then overcounts --
    # disclosed, never a missed reader.  A known module
    # NAME shadowed with no known binding at all
    # (pathlib = MODEL alone) is still nulled below.
    module_known = set()
    # Names with at least one binding to a known
    # constructor (import-from or assignment alias),
    # collect-all like module_known (fourth reviewer
    # break 1: from pathlib import Path; use;
    # Path = MODEL was deleted by the shadowing sweep
    # because only the aliased form survived -- by raw
    # text, not by record -- while the bare form was
    # blanked; Path = MODEL with no known binding at
    # all is still nulled below).
    ctor_known = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            # import pathlib as pl / import os.path as osp /
            # import os as o: alias -> canonical module.
            for alias in node.names:
                if alias.asname:
                    modules[alias.asname] = alias.name
                    if alias.name in _KNOWN_MODULES:
                        module_known.add(alias.asname)
                else:
                    # Unaliased import (fourth reviewer
                    # break 1): import pathlib / import
                    # os.path binds the first component,
                    # and that binding is a known-module
                    # binding like the aliased form --
                    # recording only asname let a MODEL
                    # reassignment on either side of the
                    # import null the module and miss the
                    # reader.  pathlib = MODEL with no
                    # import records nothing and stays
                    # nulled.
                    binding = alias.name.split(".")[0]
                    if alias.name in _KNOWN_MODULES \
                            or binding in _KNOWN_MODULES:
                        module_known.add(binding)
                        modules.setdefault(binding, binding)
        elif isinstance(node, ast.ImportFrom):
            if node.module in ("os.path", "pathlib",
                               "posixpath", "ntpath"):
                for alias in node.names:
                    if alias.name == "*":
                        # Star import (final reviewer
                        # escape 1): from pathlib import *
                        # binds the bare Path family, from
                        # os.path/posixpath/ntpath import *
                        # binds bare join -- a known
                        # binding like the named form, so
                        # a MODEL reassignment or a def of
                        # the name on either side of the
                        # import does not null it in the
                        # shadowing sweep.  Only the
                        # module's own constructors: a
                        # pathlib star binds no join and
                        # an os.path star binds no Path,
                        # and from foo import * binds
                        # nothing known.
                        star = _PATH_CTORS \
                            if node.module == "pathlib" \
                            else {"join"}
                        ctors |= star
                        ctor_known |= star
                    elif alias.name in _PATH_CTORS | {"join"}:
                        ctors.add(alias.asname or alias.name)
                        ctor_known.add(
                            alias.asname or alias.name)
            if node.module == "os":
                for alias in node.names:
                    if alias.name == "path":
                        modules[alias.asname or "path"] = \
                            "os.path"
                        module_known.add(
                            alias.asname or "path")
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
                and isinstance(node.op, (ast.Add, ast.Div)):
            augassigns.append((node.lineno, node.col_offset,
                               node.target.id, node.value,
                               type(node.op)))
        elif isinstance(node, ast.NamedExpr) \
                and isinstance(node.target, ast.Name):
            assigns.append((node.lineno, node.col_offset,
                            node.target.id, node.value))
        elif isinstance(node, (ast.FunctionDef,
                               ast.AsyncFunctionDef,
                               ast.Lambda)):
            # def f(d="docs") / lambda d="docs": the default
            # binds d (reviewer breaks: adjacent literal
            # bindings evaded; lambda was the second round).
            positional = list(node.args.posonlyargs) \
                + list(node.args.args)
            defaults = [None] * (len(positional)
                                 - len(node.args.defaults)) \
                + list(node.args.defaults)
            for arg, default in zip(positional, defaults):
                if default is not None:
                    assigns.append((node.lineno, node.col_offset,
                                    arg.arg, default))
            for arg, default in zip(node.args.kwonlyargs,
                                    node.args.kw_defaults):
                if default is not None:
                    assigns.append((node.lineno, node.col_offset,
                                    arg.arg, default))
        elif isinstance(node, (ast.For, ast.AsyncFor)) \
                and isinstance(node.target, ast.Name) \
                and isinstance(node.iter,
                               (ast.List, ast.Tuple, ast.Set)):
            # for d in ["docs"]: each element binds d.
            for elt in node.iter.elts:
                assigns.append((node.lineno, node.col_offset,
                                node.target.id, elt))
        elif isinstance(node, (ast.ListComp, ast.SetComp,
                               ast.GeneratorExp, ast.DictComp)):
            for gen in node.generators:
                if isinstance(gen.target, ast.Name) \
                        and isinstance(gen.iter,
                                       (ast.List, ast.Tuple,
                                        ast.Set)):
                    for elt in gen.iter.elts:
                        assigns.append(
                            (node.lineno, node.col_offset,
                             gen.target.id, elt))
    # Key-only sort: default/for bindings share one
    # (lineno, col, name) and their value nodes do not order.
    assigns.sort(key=lambda item: item[:3])
    augassigns.sort(key=lambda item: item[:3])
    # Int bindings for nested f-string format specs
    # (W = 3, a default W=3, for W in [3]): stored under a
    # NUL-prefixed key so string-value propagation and the
    # regex folder never see them as path strings.  A
    # default naming a bound int variable (W0 = 3;
    # def f(W=W0), lambda twin) resolves through the
    # name, collect-all (third reviewer break 4).
    def int_values(node):
        if isinstance(node, ast.Constant) \
                and isinstance(node.value, int) \
                and not isinstance(node.value, bool):
            return {node.value}
        if isinstance(node, ast.Name):
            return {int(v) for v in
                    names.get("\x00int:" + node.id, ())}
        if isinstance(node, ast.UnaryOp) \
                and isinstance(node.op, (ast.USub, ast.UAdd)):
            inner = int_values(node.operand)
            return {-v if isinstance(node.op, ast.USub)
                    else v for v in inner}
        if isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Add, ast.Sub, ast.Mult)):
            left = int_values(node.left)
            right = int_values(node.right)
            return {{"Add": a + b, "Sub": a - b,
                     "Mult": a * b}[type(node.op).__name__]
                    for a in left for b in right}
        return set()

    for _ in range(10):
        grew = False
        for _, _, name, value in assigns:
            known = names.setdefault("\x00int:" + name, set())
            new = {str(n) for n in int_values(value)} - known
            if new and len(known) < _MAX_AST_VALUES:
                known |= _cap(known | new)
                grew = True
        if not grew:
            break
    # Constructor/module aliases by assignment: P = Path,
    # j = os.path.join, pl = pathlib, osp = os.path.  A
    # MODEL.Path / MODEL.join assignment aliases nothing
    # (second reviewer break).
    for _ in range(10):
        grew = False
        for _, _, name, value in assigns:
            canonical = _canonical_module(
                _dotted(value), modules)
            if canonical in _KNOWN_MODULES:
                if name not in module_known:
                    module_known.add(name)
                    grew = True
                if name not in modules:
                    modules[name] = canonical
                    grew = True
            if _is_ctor_ref(value, ctors, modules):
                if name not in ctor_known:
                    ctor_known.add(name)
                    grew = True
                if name not in ctors:
                    ctors.add(name)
                    grew = True
        if not grew:
            break
    # Names aliased from a non-constructor attribute
    # (j = MODEL.join, P = MODEL.Path): calls through them
    # are not constructors either, and their component
    # literals are blanked like the direct attribute form
    # or the quoted-component pattern counts them in the
    # raw text (j(ROOT, "docs", N + ".md") after regex
    # name folding).
    bad_ctors = set()
    for _ in range(10):
        grew = False
        for _, _, name, value in assigns:
            if name in ctors or name in bad_ctors:
                continue
            if isinstance(value, ast.Attribute) \
                    and value.attr in _PATH_CTORS | {"join"} \
                    and not _is_ctor_ref(value, ctors, modules) \
                    or isinstance(value, ast.Name) \
                    and value.id in bad_ctors:
                bad_ctors.add(name)
                grew = True
        if not grew:
            break
    # Shadowing (reviewer break): a rootish/ctor name bound
    # to something else in this file is not the tree root /
    # pathlib constructor.  Only clear cases are removed --
    # a parameter with no module-level binding and no None
    # default (def f(ROOT); def f(root=None) keeps rootish:
    # None-or-root is this repo's repo-root convention), a
    # module-level ROOT = MODEL, a module-level def/class
    # Path/join, a module-level Path = <not a constructor>.
    # Anything subtler (ROOT from an attribute/call/subscript,
    # a parameter shadowing a module global, a nested def)
    # keeps the heuristic and can overcount: disclosed.
    module_bindings = set()
    module_assigns = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            module_bindings.add(stmt.name)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                module_bindings.add(
                    alias.asname or alias.name.split(".")[0])
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                module_bindings.add(alias.asname or alias.name)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    module_bindings.add(target.id)
                    module_assigns.setdefault(
                        target.id, []).append(stmt.value)
        elif isinstance(stmt, ast.AnnAssign) \
                and isinstance(stmt.target, ast.Name):
            module_bindings.add(stmt.target.id)
            if stmt.value is not None:
                module_assigns.setdefault(
                    stmt.target.id, []).append(stmt.value)
    rootish = set(_ROOTISH)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.Lambda)):
            positional = list(node.args.posonlyargs) \
                + list(node.args.args)
            defaults = [None] * (len(positional)
                                 - len(node.args.defaults)) \
                + list(node.args.defaults)
            params = list(zip(positional, defaults)) + list(
                zip(node.args.kwonlyargs, node.args.kw_defaults))
            for arg, default in params:
                if arg.arg in module_bindings:
                    continue
                if isinstance(default, ast.Constant) \
                        and default.value is None:
                    continue
                rootish.discard(arg.arg)
                if arg.arg not in ctor_known:
                    ctors.discard(arg.arg)
                if (arg.arg in modules
                        or arg.arg in _KNOWN_MODULES) \
                        and arg.arg not in module_known:
                    # def f(pathlib): the parameter is not
                    # the module (clear shadowing only; a
                    # parameter over a module import keeps
                    # the heuristic, disclosed).
                    modules[arg.arg] = None
    for name in list(rootish):
        values = module_assigns.get(name, [])
        bare = [v for v in values if isinstance(v, ast.Name)
                and v.id not in _ROOTISH and v.id != "__file__"]
        rooted = [v for v in values
                  if any(isinstance(n, ast.Name)
                         and n.id == "__file__"
                         for n in ast.walk(v))
                  or isinstance(v, ast.Constant)]
        if bare and not rooted:
            rootish.discard(name)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            # A def/class is another binding, not an
            # eraser: with a known module/constructor
            # binding anywhere, collect-all keeps the
            # name known (fourth reviewer break 1);
            # with none, the clear shadowing stands.
            if stmt.name not in ctor_known:
                ctors.discard(stmt.name)
            if (stmt.name in modules
                    or stmt.name in _KNOWN_MODULES) \
                    and stmt.name not in module_known:
                modules[stmt.name] = None
    for name, values in module_assigns.items():
        if name in ctors and name not in ctor_known and any(
                not _is_ctor_ref(v, ctors, modules)
                for v in values):
            ctors.discard(name)
        if (name in modules or name in _KNOWN_MODULES) \
                and name not in module_known and any(
                _canonical_module(_dotted(v), modules)
                not in _KNOWN_MODULES for v in values):
            # pathlib = MODEL with no known binding
            # anywhere: the name is not the module.  With
            # a known binding (third reviewer break 3)
            # collect-all keeps the alias known.
            modules[name] = None
    rootish = frozenset(rootish)
    ctors = frozenset(ctors)

    def propagate_plain():
        for _ in range(10):
            changed = False
            for _, _, name, value in assigns:
                known = names.setdefault(name, set())
                new = _variants(_ast_values(
                    value, names, ctors, rootish, modules)) - known
                if new and len(known) < _MAX_AST_VALUES:
                    known |= _cap(known | new)
                    changed = True
            if not changed:
                break

    propagate_plain()
    for _, _, name, value, op in augassigns:
        rhs = _ast_values(value, names, ctors, rootish, modules)
        base = names.setdefault(name, set())
        if rhs and base:
            if op is ast.Add:
                names[name] = _cap(base | {_concat(b, r)
                                           for b in base
                                           for r in rhs})
            else:
                names[name] = _cap(
                    base | _path_join([base, rhs]))
    # Augassign-built values propagate through plain
    # assignments (A = MD after MD += "d"); augassigns are
    # not re-applied, so MD += "d" cannot grow ".mdd".
    propagate_plain()

    suppressed = set()
    blank_spans = []

    def suppress_component(node):
        for sub in ast.walk(node):
            suppressed.add(id(sub))
        if isinstance(node, (ast.Constant, ast.BinOp,
                             ast.JoinedStr, ast.Name)) \
                and node.end_lineno is not None:
            blank_spans.append((node.lineno, node.col_offset,
                                node.end_lineno,
                                node.end_col_offset))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args:
            func = node.func
            fname = func.attr if isinstance(func, ast.Attribute) \
                else getattr(func, "id", "")
            if _is_ctor_call(node, names, ctors, rootish, modules):
                if not _is_rootish(node.args[0], rootish):
                    for arg in node.args:
                        suppress_component(arg)
            elif isinstance(func, ast.Name) \
                    and (fname in bad_ctors
                         or fname in _PATH_CTORS | {"join"}
                         and fname not in ctors):
                # Shadowed local Path/join: its arguments are
                # not path components of a repo file.
                for arg in node.args:
                    suppress_component(arg)
            elif fname == "joinpath" \
                    and isinstance(func, ast.Attribute):
                # Unbound Path.joinpath(MODEL, ...): the
                # first argument is the unknown directory.
                directory = node.args[0] \
                    if _unbound_joinpath(func, ctors, modules) \
                    else func.value
                if not _is_rootish(directory, rootish):
                    for arg in node.args:
                        suppress_component(arg)
            elif fname in ("with_suffix", "with_name") \
                    and isinstance(func, ast.Attribute) \
                    and not _is_rootish(func.value, rootish):
                for arg in node.args:
                    suppress_component(arg)
            elif isinstance(func, ast.Attribute) \
                    and fname in _PATH_CTORS:
                # MODEL.Path(ROOT, "docs", "X.md"): not a
                # constructor; blank its components or the
                # quoted-component pattern counts them in
                # the raw text anyway.
                for arg in node.args:
                    suppress_component(arg)
            elif isinstance(func, ast.Attribute) \
                    and fname == "join" and not (
                        len(node.args) == 1 and isinstance(
                            node.args[0],
                            (ast.List, ast.Tuple))):
                # MODEL.join("docs", "X.md"): same blanking.
                # A single list argument is NOT blanked:
                # X.join(["docs", N + ".md"]) counts by
                # quoted-component regex folding whatever X
                # is (os.sep.join included) -- disclosed.
                for arg in node.args:
                    suppress_component(arg)
        if isinstance(node, ast.BinOp) \
                and isinstance(node.op, ast.Div) \
                and not _is_rootish(node.left, rootish):
            suppress_component(node.right)
    blanked = raw
    if blank_spans:
        lines = raw.splitlines(True)
        starts = []
        offset = 0
        for line in lines:
            starts.append(offset)
            offset += len(line)

        def char_offset(lineno, col_bytes):
            line = lines[lineno - 1]
            col = len(line.encode("utf-8")[:col_bytes]
                      .decode("utf-8", "ignore"))
            return starts[lineno - 1] + col

        chars = list(raw)
        for lineno, col, end_lineno, end_col in blank_spans:
            begin = char_offset(lineno, col)
            end = char_offset(end_lineno, end_col)
            for i in range(begin, min(end, len(chars))):
                if chars[i] != "\n":
                    chars[i] = " "
        blanked = "".join(chars)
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
                             ast.JoinedStr, ast.Call)):
            literals |= _ast_values(node, names, ctors, rootish, modules)
            templates |= _ast_templates(node, names, ctors, rootish, modules)
    # Collapsed ./ // variants of every folded literal
    # (third reviewer break 1): "./%s/docs/X.md" % ""
    # folds to .//docs/X.md, which only the collapsed
    # form lets the mention pattern see.  Normalized
    # ./.. variants likewise (fourth reviewer
    # secondary): f"a/../docs/{N}.md" with N bound
    # folds to a/../docs/X.md, whose docs component
    # the pattern lookbehind rejects; the constant
    # spelling already carried its normalized variant.
    literals |= {_normalize_path(v) for v in literals
                 if "/../" in v or "/./" in v}
    literals = _variants(literals)
    extra = "\n".join(json.dumps(v, ensure_ascii=False)
                       for v in sorted(literals) if v)
    patterns = [p for p in (_template_pattern(t, rootish)
                            for t in sorted(templates))
                if p is not None]
    single = {k: sorted(v)[0] for k, v in names.items() if v}
    return extra, patterns, single, blanked, rootish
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
            extra, ast_patterns, names, blanked, rootish = \
                _ast_fold(raw, names)
            # Search the blanked raw (unknown-directory path
            # components removed, P11-01) through the regex
            # folder, not the original: the quoted-component
            # pattern would match those components in the raw
            # text whatever the AST concluded.
            text, _ = _fold(blanked)
            if extra:
                text = text + "\n" + extra
            # AST names (annotated/parenthesised assignments)
            # can complete a regex f-string suffix too.
            patterns = _fstring_patterns(blanked, names, rootish) \
                + ast_patterns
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
_DECIDED = re.compile(
    r"^- decided-mirror-discrepancy: (.+?) \| "
    r"(owner-request|plan-correction) \| (\S.*)$", re.MULTILINE)
def verify_mirrors_report(plan, reference):
    """Plan rows vs the DECLARED mirror file lists (S-3,
    SP-07/SP-08; U-2 directive 13 decided discrepancies).

    ``reference`` maps "uao-doc"/"uao-map" to the project-relative
    paths declared present in that mirror (scripts/
    mirror_reference.json, provenance and date inside it).  This
    compares the plan against that declaration only -- it is NOT a
    live measurement of the mirrors, and must never be reported as
    one.  Returns (undecided, decided): undecided problem strings
    (a plan row whose file is absent from its destination mirror,
    a declared mirror file with no plan row for that mirror, and
    stale/duplicate/malformed decided entries), and decided
    entries the plan records verbatim as
    "- decided-mirror-discrepancy: <problem> | <owner-request|
    plan-correction> | <reason>".  A decided entry waives exactly
    the one named discrepancy, only while that discrepancy still
    exists; a new discrepancy is undecided and reddens the check,
    and a decided entry left behind after its discrepancy is
    resolved is itself a problem, so waivers cannot accumulate
    silently.  owner-request entries are requests to the owner
    (add/remove in the mirror), never implementer decisions
    executed on the mirror.  Limit, disclosed at full size:
    the tool matches the decision TEXT (exact problem string,
    category, non-trivial reason), never its meaning -- a
    well-formed entry with a wrong or empty-headed reason
    still waives its named discrepancy; judging reasons is
    the auditor's/owner's reading, not this check.  Decided
    entries inside fenced code blocks or HTML comments are
    refused, so an example or quoted entry cannot waive
    anything.  Fence tracking follows Markdown: a fence is
    3+ backticks or tildes (backtick-fence info strings hold
    no backtick), and only a line of the same character, at
    least as long, with no info string closes it -- a
    3-backtick line inside a 4-backtick fence and a tilde
    line inside a backtick fence are content, not closers.
    Inline code spans and indented code blocks are not
    tracked: an entry there does not match the line-anchored
    entry form and is malformed, never a waiver."""
    rows = {}
    for m in _ROW.finditer(plan):
        rows.setdefault(m.group(1), []).append(m.group(3).strip())
    discrepancies = []
    for mirror in ("uao-doc", "uao-map"):
        declared = set(reference.get(mirror) or [])
        planned = {rel for rel, dests in rows.items()
                   if dests == [mirror]}
        for rel in sorted(planned - declared):
            discrepancies.append(f"{mirror}: planned but absent: {rel}")
        for rel in sorted(declared - planned):
            discrepancies.append(
                f"{mirror}: present but unplanned: {rel}")
    decided = []
    undecided = []
    seen = set()
    fence = None  # (char, length) of the open fence
    in_comment = False
    fence_open = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
    for line in plan.splitlines():
        marker_at = line.find("decided-mirror-discrepancy:")
        if fence is not None:
            char, length = fence
            close = re.match(
                r"^ {0,3}(" + re.escape(char) + r"{"
                + str(length) + r",})[ \t]*$", line)
            if close:
                fence = None
                continue
            if marker_at >= 0:
                undecided.append(
                    "decided entry inside fenced block: "
                    f"{line.strip()}")
            continue
        if in_comment:
            if marker_at >= 0:
                undecided.append(
                    "decided entry inside HTML comment: "
                    f"{line.strip()}")
                if "-->" in line:
                    in_comment = False
                continue
            if "-->" in line:
                in_comment = False
            continue
        opening = fence_open.match(line)
        if opening and not (opening.group(1)[0] == "`"
                            and "`" in opening.group(2)):
            fence = (opening.group(1)[0], len(opening.group(1)))
            if marker_at >= 0:
                undecided.append(
                    "decided entry inside fenced block: "
                    f"{line.strip()}")
            continue
        # HTML comments outside a fence: a marker inside a
        # comment span (or after an unclosed <!--) is refused;
        # an unclosed comment carries to the following lines.
        pos = 0
        marker_in_comment = False
        while True:
            comment_at = line.find("<!--", pos)
            if comment_at < 0:
                break
            comment_end = line.find("-->", comment_at + 4)
            if marker_at > comment_at and (
                    comment_end < 0 or marker_at < comment_end):
                marker_in_comment = True
            if comment_end < 0:
                in_comment = True
                break
            pos = comment_end + 3
        if marker_in_comment:
            undecided.append(
                "decided entry inside HTML comment: "
                f"{line.strip()}")
            continue
        if marker_at < 0:
            continue
        m = _DECIDED.match(line)
        if not m or len(m.group(3).strip()) < 10:
            undecided.append(f"malformed decided entry: {line.strip()}")
            continue
        problem, category, reason = m.groups()
        if problem in seen:
            undecided.append(f"duplicate decided entry: {problem}")
            continue
        seen.add(problem)
        if problem not in discrepancies:
            undecided.append(f"stale decided entry: {problem}")
            continue
        decided.append(f"{problem} | {category} | {reason.strip()}")
    for problem in discrepancies:
        if problem not in seen:
            undecided.append(problem)
    return sorted(undecided), sorted(decided)
def verify_mirrors(plan, reference):
    """Undecided mirror-plan discrepancies only (U-2); see
    verify_mirrors_report for the decided list."""
    return verify_mirrors_report(plan, reference)[0]
def main(argv):
    try:
        if "--verify-mirrors" in argv:
            with open(os.path.join(ROOT, "docs/REPO_SPLIT_PLAN.md"),
                      encoding="utf-8") as fh:
                plan = fh.read()
            with open(os.path.join(
                    ROOT, "scripts", "mirror_reference.json"),
                    encoding="utf-8") as fh:
                reference = json.load(fh)
            undecided, decided = verify_mirrors_report(
                plan, reference)
            print(f"{len(undecided)} undecided mirror-plan "
                  f"discrepancies; {len(decided)} decided "
                  f"(declared reference, not a live mirror "
                  f"measurement)")
            for problem in undecided:
                print(problem)
            for entry in decided:
                print(f"decided: {entry}")
            return 1 if undecided else 0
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
