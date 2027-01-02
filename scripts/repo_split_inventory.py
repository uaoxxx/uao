#!/usr/bin/env python3
"""No-duplication check (S-FINAL): uao holds operational code only.

Fails (rc=1, each problem named) when a tracked file in uao is:
- listed in ownership.json as owned by uao-doc or uao-map
  (its single home is ext/<owner>/<owner_path>), or
- a .md file outside the allowed list for uao:
  README.md, LICENSE (not .md, listed for completeness in the
  directive), the three artifacts/ READMEs (section 1 exception),
  training/*.py (code, not .md), infra/ files not in the
  inventory.  Any other .md must be named in the PR description
  and added here explicitly -- there are none today.

Tracked files only (git ls-files, staged included): a committed
duplicate is what CI must catch.  Only the two submodule
gitlinks ext/uao-doc and ext/uao-map are excluded, and only
when git records them at mode 160000 (round 9: excluding all
of ext/ hid a tracked ext/STATUS.md planted beside the
gitlinks); any other tracked entry under ext/, a gitlink
path tracked as a regular file/symlink, or a tracked symlink
anywhere resolving into ext/ is a named problem.  Submodule
content itself is owned by the other repos and checked there.

A renamed copy is caught by content, not only by path
(round 10): every tracked regular file no larger than
the largest owned document is hashed, and a sha256
matching an ownership.json digest (split-source bytes)
or the current ext/<owner>/<owner_path> bytes (named
intentional edits included) is a named duplicate
however it is renamed, .md or not.

Declared limits: (1) tracked only -- an untracked local .md is
invisible to this check and to CI (it cannot be committed
without becoming tracked, at which point it reddens); the one
known local untracked file, docs/REPO_SPLIT_EXECUTION_PLAN.md,
is excluded from the S-FINAL push explicitly and named in the
PR.  (2) content matching is exact-byte sha256 against
ownership.json and, when the submodules are present,
the current owner bytes; an edited or excerpted copy
whose bytes differ is not named by the fingerprint
(the .md allowlist still names a renamed .md), and
when ext/ is absent only the split-source digests are
compared.  (3) .md matching is
case-insensitive and includes .markdown.
"""
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_MD = {
    "README.md",
    "SECURITY.md",
    # Round-19 merge (Z-04): Rust kernel code docs, uao-owned,
    # named explicitly here per the allowlist rule above.
    "rust/README.md",
    "rust/PARITY.md",
    "rust/MUTATIONS.md",
    "rust/ci/README.md",
    "artifacts/hf/dataset/README.md",
    "artifacts/hf/model/README.md",
    "artifacts/stage3/stage3_dataset_parts/README.md",
}


GITLINKS = {"ext/uao-doc", "ext/uao-map"}


def tracked_files(root=ROOT):
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-s", "-z"],
        capture_output=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError("git ls-files failed; tracked-only "
                           "check needs a git checkout")
    names = []
    for entry in out.stdout.decode(
            "utf-8", "replace").split("\0"):
        if not entry:
            continue
        meta, _, name = entry.partition("\t")
        mode = meta.split(" ", 1)[0]
        # Exclude exactly the two submodule gitlinks at
        # mode 160000 (round 9); a tracked ext/STATUS.md,
        # or ext/uao-doc tracked as a regular file, stays
        # in the list and check() names it.
        if name in GITLINKS and mode == "160000":
            continue
        names.append(name)
    return sorted(names)


def check(root=ROOT, files=None):
    with open(os.path.join(root, "ownership.json"),
              encoding="utf-8") as fh:
        entries = json.load(fh)["files"]
    owned = {e["path"]: e["owner"] for e in entries
             if e["owner"] in ("uao-doc", "uao-map")}
    if files is None:
        files = tracked_files(root)
    # Content fingerprints (round 10): ownership
    # split-source digests, plus the current owner
    # bytes under ext/ when present (intentional
    # edits change those bytes; a renamed copy of
    # either version is a duplicate).  The size cap
    # is the largest owned document: a renamed copy
    # is exactly that size, so larger tracked files
    # (model weights) are never hashed.
    fingerprints = {}
    max_owned_size = 0
    for entry in entries:
        if entry["owner"] == "uao":
            continue
        fingerprints.setdefault(entry["sha256"],
                                entry["path"])
        owner_file = os.path.join(
            root, "ext", entry["owner"],
            entry["owner_path"])
        if os.path.isfile(owner_file) and \
                not os.path.islink(owner_file):
            max_owned_size = max(
                max_owned_size,
                os.path.getsize(owner_file))
            with open(owner_file, "rb") as fh:
                digest = hashlib.sha256(
                    fh.read()).hexdigest()
            fingerprints.setdefault(digest,
                                    entry["path"])
    if not max_owned_size:
        max_owned_size = 10 * 1024 * 1024
    problems = []
    # Z-10 coverage: ownership.json must be a complete,
    # unambiguous census -- no duplicate paths, known owners,
    # well-formed digests, and every uao-owned entry present
    # with matching bytes; mirror-owned entries absent here.
    seen_paths = set()
    for entry in entries:
        path = entry.get("path")
        if path in seen_paths:
            problems.append(f"ownership.json: duplicate {path}")
        seen_paths.add(path)
        if entry.get("owner") not in ("uao", "uao-doc", "uao-map"):
            problems.append(
                f"ownership.json: unknown owner for {path}")
        digest = entry.get("sha256") or ""
        if len(digest) != 64 or any(
                c not in "0123456789abcdef" for c in digest):
            problems.append(
                f"ownership.json: malformed sha256 for {path}")
        if entry.get("owner") == "uao":
            own = os.path.join(root, entry.get("owner_path") or "")
            if not os.path.isfile(own):
                problems.append(
                    f"{path}: uao-owned file missing")
            else:
                with open(own, "rb") as fh:
                    if hashlib.sha256(fh.read()).hexdigest() \
                            != digest:
                        problems.append(
                            f"{path}: uao-owned bytes differ "
                            "from ownership.json sha256")
    ext_root = os.path.realpath(os.path.join(root, "ext"))
    for rel in files:
        # A tracked symlink into ext/ is a duplicate home
        # for owned content however it is named (round 9);
        # realpath resolves broken links lexically too.
        path = os.path.join(root, rel)
        if os.path.islink(path):
            resolved = os.path.realpath(path)
            if resolved == ext_root or resolved.startswith(
                    ext_root + os.sep):
                problems.append(
                    f"{rel}: tracked symlink into ext/ "
                    f"(target not printed)")
                continue
        if rel in GITLINKS:
            # tracked_files() excludes these only at mode
            # 160000, so reaching check() means the entry
            # is a regular file/symlink wearing a gitlink
            # path (or a synthetic list naming it plainly).
            problems.append(
                f"{rel}: tracked entry is not a mode-160000 "
                f"submodule gitlink")
        elif rel.startswith("ext/"):
            problems.append(
                f"{rel}: tracked file under ext/ is not one "
                f"of the two submodule gitlinks")
        elif rel in owned:
            problems.append(
                f"{rel}: owned by {owned[rel]} "
                f"(ext/{owned[rel]}/), duplicate in uao")
        elif rel.lower().endswith((".md", ".markdown")) \
                and rel not in ALLOWED_MD:
            problems.append(
                f"{rel}: .md outside the allowed list for uao")
        elif os.path.isfile(path) and \
                not os.path.islink(path) and \
                os.path.getsize(path) <= max_owned_size:
            # Renamed non-.md copy (round 10): exact
            # bytes matching an owned document are a
            # duplicate under any name.
            with open(path, "rb") as fh:
                digest = hashlib.sha256(
                    fh.read()).hexdigest()
            if digest in fingerprints:
                problems.append(
                    f"{rel}: content sha256 matches "
                    f"owned {fingerprints[digest]} "
                    f"(renamed duplicate in uao)")
    return problems


def main(argv):
    problems = check()
    for problem in problems:
        print(f"FAIL: {problem}")
    print(f"{len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
