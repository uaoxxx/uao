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
claim."""
import hashlib, os, re, subprocess, sys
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
def _mention_counts(rel, text, match):
    if "/" in rel:
        return True
    prefix = text[:match.start()]
    joined = _JOIN_DIR.search(prefix)
    if joined:
        return joined.group(1).rsplit(".", 1)[-1] in ("ROOT", "root")
    return not _PATH_DIR.search(prefix)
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
                with open(path, encoding="utf-8",
                          errors="replace") as fh:
                    text = fh.read()
                if any(_mention_counts(rel, text, m)
                       for m in pattern.finditer(text)):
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
