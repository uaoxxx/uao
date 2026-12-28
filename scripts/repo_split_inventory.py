#!/usr/bin/env python3
"""Repo-split inventory (directive sec.2): sha256 + readers +
destination for every doc candidate. --verify recomputes sha256
and readers and compares both with docs/REPO_SPLIT_PLAN.md,
printing mismatches. Read-only: deletes nothing, touches no src/.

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
import hashlib, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP = ("docs/GATES.md", "docs/V3_CONFLICTS.md", "docs/ROADMAP.md",
       "docs/M0_OWNER_SIGNOFF.md", "docs/M0_PACKAGE.md",
       "OWNER_QUESTIONS.md", "MILESTONES.md")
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
def candidates():
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in
                   (".git", ".venv", "artifacts", "__pycache__")]
        for f in files:
            if f.endswith((".md", ".json")) and (
                    f.endswith(".md") or "docs/" in
                    os.path.relpath(os.path.join(base, f), ROOT)):
                out.append(os.path.relpath(os.path.join(base, f), ROOT))
    return sorted(out)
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
def main(argv):
    if "--verify" in argv:
        with open(os.path.join(ROOT, "docs/REPO_SPLIT_PLAN.md"),
                  encoding="utf-8") as fh:
            plan = fh.read()
        bad = []
        for rel in candidates():
            if rel == "docs/REPO_SPLIT_PLAN.md": continue
            m = re.search(r"\| `" + re.escape(rel) +
                          r"` \| ([0-9a-f]{64}) \| ([^|]+) \| ([^|]+) \|",
                          plan)
            if (not m or m.group(1) != sha(rel)
                    or m.group(2).strip() != dest(rel)
                    or m.group(3).strip() != readers(rel)):
                bad.append(rel)
        print(f"{len(bad)} mismatches" + (f": {bad}" if bad else ""))
        return 1 if bad else 0
    for rel in candidates():
        if rel == "docs/REPO_SPLIT_PLAN.md": continue
        print(f"| `{rel}` | {sha(rel)} | {dest(rel)} | {readers(rel)} |")
    return 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
