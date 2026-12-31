#!/usr/bin/env python3
"""Post-owner-step procedure (U-4, directive 13, R13-02).

Run literally, immediately after the owner pushes a kit
(mirror README/sync, HF card, or the owner-paste workflow):

  # 1. Replace the reconstructed mirror reference with a
  #    live git ls-tree HEAD capture from local mirror clones,
  #    recording each mirror head:
  python scripts/post_owner_step.py capture \\
      --uao-doc /path/to/uao-doc --uao-map /path/to/uao-map
  # Capture diffs the new declaration against the previous
  # reference file and prints it with a warning; if the
  # declaration changed it refuses to overwrite without
  # --i-confirm-resync (the operator's explicit ack that
  # this is a legitimate resync, not drift being hidden).
  # An unchanged declaration needs no flag.  Declared
  # limits of that guard, at full size (round 15 reviewer
  # partials, behaviour unchanged): a first capture to a
  # new --out file has
  # no previous reference to diff against, so whatever
  # the mirrors contain becomes the
  # declaration with no diff, no warning, and no flag --
  # the operator must review a first capture's output by
  # hand before committing it.  And the declaration diff
  # trusts the previous reference file as-is:
  # pre-editing that file to match a drifted declaration
  # (for example deleting "compared" from a mirror's own
  # spec, or adding the drifted names) makes capture see
  # an unchanged declaration and overwrite without the
  # flag.  The guard catches drift against the reference
  # on disk, not tampering with the reference itself;
  # reference changes belong in reviewed commits.

  # 2. Measure each mirror against uao main by sha256 and
  #    record the command + output in the next PR:
  python scripts/post_owner_step.py measure \\
      --mirror uao-doc=/path/to/uao-doc \\
      --mirror uao-map=/path/to/uao-map \\
      --uao /path/to/uao --main-ref main

  # 3. Delete the pushed kit from uao -- refuses without
  #    the explicit confirmation flag, and refuses any path
  #    outside the transitional kit directories:
  python scripts/post_owner_step.py delete-kit \\
      --kit docs/mirror-kits/uao-doc/README.md.txt \\
      --i-confirm-owner-pushed

Mirror layout (audit __35/__36, directive 14 V-2/V-3,
directive 15 W-3): copied-from-uao files live under
project/ in the mirrors; capture strips that prefix so
lists stay project-relative like
scripts/mirror_reference.json (uao-doc 38, uao-map 21).
Mirror-own files outside project/ are declared by name
in that reference (its "own" section: exact names such
as the root README.md front page -- which coexists with
the copied project/README.md in uao-doc, no collision --
and the root LICENSE present in both mirrors since their
import commits (R15-03), plus allowed prefixes roadmap/
in uao-map and a future mirror CI under .github/, and an
expected own count, 2 for uao-doc and 75 for uao-map,
counted excluding .github/ so adding mirror CI is not
drift).  LICENSE is declared own by name but its content
IS compared against uao main's LICENSE (the "compared"
list in the own spec): it is the same proprietary
all-rights-reserved license, so a mirror LICENSE whose
bytes differ from main's is named drift (own_differ),
never silently swallowed by the own declaration; a
deliberately divergent mirror license would have to
change the declaration itself, which capture prints as a
diff and refuses without --i-confirm-resync.
Measure compares the copied project/ files against uao
main AND against the declared expected set: an expected
copied file deleted from the mirror is named drift, not
invisible; an outside-project/ file that is not declared
own by name (a stale root STATUS.md, say) is named drift,
never reported as by design; a declared own file missing
or an own count differing from the declared count is
drift until a legitimate sync re-captures the reference
(capture regenerates the own declaration from the live
clone, so the count is declared data, not a blind hard
number in this tool).  Adjacent forms (V-3 final
recheck): .github/ accepts only legitimate CI shapes
(workflows/*.yml|yaml and the declared companions in
_GITHUB_LEGIT), so a stale copy disguised under .github/
is unexpected_own; where the reference declares a
complete own name list (capture regenerates it) names
decide, so a count-preserving roadmap/ swap is named
drift, and where the list is still incomplete a
roadmap/ file shadowing a uao name (roadmap/STATUS.md)
is unexpected_own rather than by design; an extra copied
project/ file absent from the declared reference is
unexpected_copied drift even when identical to main.
Declared mirror-own files are
reported in their own section, never as differ or
missing, and never described as absent from uao (the root
README.md name exists in uao too; it is a different file).
Measure exits nonzero on any of that drift, zero only
when every expected copied file is present and identical
and the own set matches its declaration.  A mirror with
no project/ files at all is not the declared shape and
refuses, rather than measuring as zero drift.

This script measures only the local clones it is pointed
at; pointing it at synthetic fixtures proves the procedure,
never a live mirror state.  It pushes nothing, uploads
nothing, and deletes nothing without the confirmation flag.

Identity limits, disclosed at full size: capture requires
each path to be a repository toplevel and refuses the same
toplevel twice and two mirrors with identical head or tree
(two copies of one mirror), but it cannot detect the two
mirror paths being swapped (uao-doc passed as --uao-map and
vice versa) when their trees differ: no live marker
distinguishes them that this tool may assume, so the
operator must check the printed heads against the mirrors
before committing the captured reference.  Measure reads
HEAD bytes (git show) and file lists from git ls-tree HEAD,
never the index or dirty working-tree bytes, so the
measured tree is exactly the declared mirror head; it
refuses a mirror that is uao itself, an --uao tree without
the uao identity markers (kernel.lock and
src/uaoxxx/kernel_lock.py at the main ref), and any
--main-ref other than main, refs/heads/main,
refs/remotes/<remote>/main, or a full 40-hex commit (HEAD
and other branches are not a declared main).
"""
import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KIT_PREFIXES = ("docs/mirror-kits/", "docs/owner-paste/")
KIT_EXACT = ("docs/mirror-kits",)


def _git(path, *args):
    proc = subprocess.run(["git", "-C", str(path), *args],
                          capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git -C {path} {' '.join(args)} failed: "
            + proc.stderr.decode("utf-8", "replace").strip())
    return proc.stdout


UAO_MARKERS = ("kernel.lock", "src/uaoxxx/kernel_lock.py")


def _tree_files(path, ref):
    raw = _git(path, "ls-tree", "-r", "-z", "--name-only", ref) \
        .decode("utf-8", "surrogateescape")
    return [rel for rel in raw.split("\0") if rel]


def capture_mirror(path, prefix="project"):
    """Live ls-tree HEAD of one local mirror clone, stripped.

    The file list is the HEAD tree, never the index: a
    staged-new file is not in the declared head and a
    git rm --cached file still is.

    The path must be the repository toplevel itself: a
    subdirectory of some other repo is not a mirror clone."""
    toplevel = _git(path, "rev-parse", "--show-toplevel") \
        .decode().strip()
    if os.path.realpath(toplevel) != os.path.realpath(str(path)):
        raise RuntimeError(
            f"{path} is not a repository toplevel "
            f"(toplevel is {toplevel}); point capture at the "
            "mirror clone root")
    head = _git(path, "rev-parse", "HEAD").decode().strip()
    tree = _git(path, "rev-parse", "HEAD^{tree}").decode().strip()
    files = {}
    own_files = []
    for rel in _tree_files(path, "HEAD"):
        if prefix and rel.startswith(prefix + "/"):
            stripped = rel[len(prefix) + 1:]
            if stripped in files:
                raise RuntimeError(
                    f"prefix-strip collision in {path}: "
                    f"{files[stripped]} and {rel} both map "
                    f"to {stripped}")
            files[stripped] = rel
        elif prefix:
            # Mirror-own, by design (root README.md/LICENSE,
            # roadmap/, .github/): not a copied project/
            # file; LICENSE content is still compared
            # against uao main in measure (W-3).
            own_files.append(rel)
        else:
            files[rel] = rel
    if prefix and not files:
        raise RuntimeError(
            f"{path} has no {prefix}/ files at HEAD {head}; "
            "that is not the declared mirror shape (copied "
            f"files under {prefix}/, mirror-own files "
            "outside it), refusing to capture or measure "
            "it as zero drift")
    return {"head": head, "tree": tree, "files": files,
            "own_files": sorted(own_files),
            "toplevel": os.path.realpath(toplevel)}


OWN_PREFIXES = ("roadmap/", ".github/")


def own_declaration(own_files):
    """Declared mirror-own spec from a captured own list:
    exact names for files outside the allowed prefixes,
    the prefixes actually present (plus .github/, declared
    in advance for future mirror CI), the expected own
    count excluding .github/ (so adding CI later is not
    drift, while a roadmap/ addition or deletion changes
    the count and is drift until re-capture), and the full
    own name list excluding .github/ with names_complete,
    so a count-preserving swap (one roadmap/ file deleted,
    another added) is named drift by name, not invisible
    behind an unchanged count (V-3 final recheck)."""
    prefixes = [pfx for pfx in OWN_PREFIXES
                if pfx == ".github/" or any(
                    rel.startswith(pfx) for rel in own_files)]
    exact = sorted(rel for rel in own_files
                   if not any(rel.startswith(pfx)
                              for pfx in OWN_PREFIXES))
    names = sorted(rel for rel in own_files
                   if not rel.startswith(".github/"))
    # W-3 (R15-03): a root LICENSE is declared own by name
    # (outside project/ since the mirrors' import) but
    # content-compared against uao main's LICENSE -- the
    # same proprietary license, so differing bytes are
    # drift, not a silently swallowed own file.  Capture
    # regenerates this from presence: deleting the mirror
    # LICENSE drops it from exact/names/compared, which
    # the capture declaration diff prints and refuses
    # without --i-confirm-resync.
    compared = ["LICENSE"] if "LICENSE" in own_files else []
    return {"exact": exact, "prefixes": prefixes,
            "names": names, "names_complete": True,
            "patterns": [], "compared": compared,
            "expected_count": len(names)}


# Legitimate mirror CI shapes under .github/ (V-3 final
# recheck): .github/ is not a blanket own exemption -- a
# stale copy disguised as .github/STATUS.md or
# .github/docs/GATES.md is unexpected_own drift.  Only
# declared CI shapes are accepted there.
_GITHUB_LEGIT = re.compile(
    r"^\.github/(workflows/[^/]+\.(yml|yaml)"
    r"|actions/[^/]+/action\.(yml|yaml)"
    r"|dependabot\.(yml|yaml)|CODEOWNERS|FUNDING\.yml"
    r"|ISSUE_TEMPLATE/.+"
    r"|PULL_REQUEST_TEMPLATE(\.md)?"
    r"|pull_request_template(\.md)?)$")


def _github_legit(rel):
    return bool(_GITHUB_LEGIT.match(rel))


def build_reference(captures, source_date):
    return {
        "provenance": (
            "Live capture by scripts/post_owner_step.py capture "
            f"on {source_date}: git ls-tree HEAD from local mirror "
            "clones, copied project/ files only (mirror-own "
            "root README.md/LICENSE/roadmap/ declared "
            "separately in the own section), mirror heads "
            "recorded below. "
            "Replaces the reconstructed "
            "reference; re-capture after every owner sync."),
        "source_date": source_date,
        "heads": {name: cap["head"] for name, cap in captures.items()},
        **{name: sorted(cap["files"])
           for name, cap in captures.items()},
        "own": {name: own_declaration(cap["own_files"])
                for name, cap in captures.items()},
    }


def reference_declaration_diff(old, new):
    """Diff of the declared reference (copied lists + own
    declaration per mirror) between the previous reference
    file and a fresh capture; heads/provenance/date are
    metadata, reported but not declaration changes.

    Capture must not be blind (V-3 final recheck): silently
    rewriting the declaration hides exactly the drift
    measure exists to name, so the CLI prints this diff
    with an explicit warning and refuses to overwrite a
    changed declaration unless the operator acknowledges
    the resync with --i-confirm-resync.  A capture whose
    declaration is unchanged (the legitimate re-sync case)
    needs no flag; a first capture to a new file has no
    previous declaration to diff against."""
    lines = []
    changed = False
    mirrors = sorted(
        {k for k in list(old) + list(new)
         if k not in ("provenance", "source_date", "heads",
                      "own", "own_provenance")})
    for name in mirrors:
        old_copied = set(old.get(name, []))
        new_copied = set(new.get(name, []))
        for rel in sorted(new_copied - old_copied):
            lines.append(f"{name}: copied added: {rel}")
            changed = True
        for rel in sorted(old_copied - new_copied):
            lines.append(f"{name}: copied removed: {rel}")
            changed = True
        old_own = old.get("own", {}).get(name, {})
        new_own = new.get("own", {}).get(name, {})
        for field in ("exact", "names", "patterns",
                      "prefixes", "compared"):
            old_set = set(old_own.get(field, []))
            new_set = set(new_own.get(field, []))
            for rel in sorted(new_set - old_set):
                lines.append(
                    f"{name}: own {field} added: {rel}")
                changed = True
            for rel in sorted(old_set - new_set):
                lines.append(
                    f"{name}: own {field} removed: {rel}")
                changed = True
        for field in ("expected_count", "names_complete"):
            if old_own.get(field) != new_own.get(field):
                lines.append(
                    f"{name}: own {field} changed: "
                    f"{old_own.get(field)!r} -> "
                    f"{new_own.get(field)!r}")
                changed = True
        old_head = old.get("heads", {}).get(name)
        new_head = new.get("heads", {}).get(name)
        if old_head != new_head:
            lines.append(
                f"{name}: head changed (metadata): "
                f"{old_head} -> {new_head}")
    return lines, changed


_MAIN_REF = re.compile(
    r"^(main|refs/heads/main|refs/remotes/[^/]+/main|"
    r"[0-9a-f]{40})$")


def _validate_uao(uao_path, main_ref):
    """The --uao tree must actually be uao: a declared main
    ref (not HEAD or another branch) whose tree carries the
    uao identity markers.  Returns (toplevel, resolved)."""
    if not _MAIN_REF.match(main_ref or ""):
        raise RuntimeError(
            f"--main-ref {main_ref!r} is not a declared main: "
            "use main, refs/heads/main, "
            "refs/remotes/<remote>/main, or a full 40-hex "
            "commit; HEAD and other branches refuse")
    try:
        toplevel = _git(uao_path, "rev-parse",
                        "--show-toplevel").decode().strip()
        resolved = _git(uao_path, "rev-parse", "--verify",
                        f"{main_ref}^{{commit}}") \
            .decode().strip()
        files = set(_tree_files(uao_path, resolved))
    except (RuntimeError, OSError) as exc:
        raise RuntimeError(
            f"cannot measure against {main_ref!r} in {uao_path}: "
            "not a git repository or the ref does not exist "
            f"({exc})") from exc
    missing = [m for m in UAO_MARKERS if m not in files]
    if missing:
        raise RuntimeError(
            f"{uao_path} at {main_ref} does not look like uao: "
            f"identity marker(s) {missing} absent from its "
            "tree (expected kernel.lock and "
            "src/uaoxxx/kernel_lock.py); refusing to measure "
            "against the wrong repository")
    return os.path.realpath(toplevel), resolved


# Default own spec for direct callers that pass no declared
# reference: the declared shape by name (root README.md/
# LICENSE, roadmap/, .github/), but nothing required and
# no count --
# required names and counts come only from the reference
# the CLI loads, never from a hard number here.
GENERIC_OWN = {"exact": ["LICENSE", "README.md"],
               "prefixes": ["roadmap/", ".github/"],
               "compared": ["LICENSE"]}


def _own_expected(rel, spec, shadow_names=()):
    """Declared-own check by name (V-3 + final recheck).

    .github/ accepts only legitimate CI shapes, never a
    blanket prefix exemption.  When the reference declares
    a complete own name list (capture regenerates it),
    names decide and patterns/prefixes do not widen it, so
    a count-preserving swap is drift.  When the declared
    list is incomplete (the reconstructed reference knows
    the roadmap/ count but not its 73 names), declared
    patterns apply -- except a roadmap/ file whose inner
    path shadows a uao main/copied name (roadmap/STATUS.md
    for STATUS.md): that is a stale copy in disguise, not
    mirror-own, unless a complete name list declares it."""
    if rel.startswith(".github/"):
        return _github_legit(rel)
    if spec.get("names_complete"):
        return rel in spec.get("names", [])
    if rel.startswith("roadmap/") and \
            rel[len("roadmap/"):] in shadow_names:
        return False
    return rel in spec.get("exact", []) or \
        rel in spec.get("names", []) or \
        any(rel.startswith(pfx)
            for pfx in spec.get("prefixes", [])
            if pfx != ".github/") or \
        any(fnmatch.fnmatch(rel, pat)
            for pat in spec.get("patterns", []))


def measure_mirror(mirror_path, uao_path, main_ref, prefix="project",
                   expected_copied=None, expected_own=None):
    """sha256 of each mirror HEAD file vs the same path on
    uao main.  Mirror bytes come from git show HEAD:<path>,
    never the working tree, so a dirty clone measures exactly
    its declared head.  A non-git or non-uao --uao path, an
    undeclared main_ref, or a mirror that is uao itself
    refuses before any measurement."""
    uao_toplevel, resolved = _validate_uao(uao_path, main_ref)
    cap = capture_mirror(mirror_path, prefix)
    if cap["toplevel"] == uao_toplevel:
        raise RuntimeError(
            f"mirror {mirror_path} is uao itself "
            f"({uao_toplevel}); refusing to measure uao "
            "against its own main")
    identical, differ, missing_in_main = [], [], []
    for stripped, actual in sorted(cap["files"].items()):
        try:
            mirror_bytes = _git(mirror_path, "show", f"HEAD:{actual}")
        except (RuntimeError, OSError) as exc:
            raise RuntimeError(
                f"mirror file {actual} is not readable "
                f"at mirror HEAD {cap['head']}: {exc}") from exc
        mirror_sha = hashlib.sha256(mirror_bytes).hexdigest()
        proc = subprocess.run(
            ["git", "-C", str(uao_path), "show",
             f"{main_ref}:{stripped}"],
            capture_output=True, timeout=60)
        if proc.returncode != 0:
            missing_in_main.append(stripped)
        elif hashlib.sha256(proc.stdout).hexdigest() == mirror_sha:
            identical.append(stripped)
        else:
            differ.append(stripped)
    # Expected-set check (V-3 recheck): a copied file
    # deleted from the mirror must not be invisible, and
    # own files are matched by declared name, not by
    # position outside project/.
    missing_expected = []
    unexpected_copied = []
    if expected_copied is not None:
        missing_expected = sorted(
            set(expected_copied) - set(cap["files"]))
        # An extra copied file is drift even when its bytes
        # match main (V-3 final recheck: project/docs/
        # GATES.md in uao-doc measured identical=39 exit 0);
        # matching main does not make it declared.
        unexpected_copied = sorted(
            set(cap["files"]) - set(expected_copied))
    spec = expected_own if expected_own is not None \
        else GENERIC_OWN
    shadow_names = set(expected_copied or ()) | \
        set(_tree_files(uao_path, resolved))
    by_design = [rel for rel in cap["own_files"]
                 if _own_expected(rel, spec, shadow_names)]
    unexpected_own = [rel for rel in cap["own_files"]
                      if not _own_expected(rel, spec,
                                           shadow_names)]
    missing_own = []
    own_count = None
    if expected_own is not None:
        declared_names = spec.get("names", []) \
            if spec.get("names_complete") \
            else spec.get("exact", [])
        missing_own = sorted(
            set(declared_names) - set(cap["own_files"]))
        if "expected_count" in spec:
            actual = sum(1 for rel in by_design
                         if not rel.startswith(".github/"))
            own_count = {"expected": spec["expected_count"],
                         "actual": actual}
    count_drift = bool(own_count and own_count["expected"]
                       != own_count["actual"])
    # W-3 (R15-03): declared-own files on the "compared"
    # list (the root LICENSE) are content-compared
    # against the same path on uao main.  Declaring the
    # name own must not swallow a different license: a
    # byte difference, or no such file on main, is named
    # drift.  A compared file absent from the mirror is
    # already missing_own/count drift above.
    own_differ = []
    for rel in spec.get("compared", []):
        if rel not in cap["own_files"]:
            continue
        mirror_bytes = _git(mirror_path, "show", f"HEAD:{rel}")
        proc = subprocess.run(
            ["git", "-C", str(uao_path), "show",
             f"{main_ref}:{rel}"],
            capture_output=True, timeout=60)
        if proc.returncode != 0 or \
                hashlib.sha256(proc.stdout).digest() != \
                hashlib.sha256(mirror_bytes).digest():
            own_differ.append(rel)
    return {"head": cap["head"], "main_head": resolved,
            "identical": identical, "differ": differ,
            "missing_in_main": missing_in_main,
            "missing_expected": missing_expected,
            "unexpected_copied": unexpected_copied,
            "by_design": by_design,
            "unexpected_own": unexpected_own,
            "missing_own": missing_own,
            "own_differ": sorted(own_differ),
            "own_count": own_count,
            "drift": bool(differ or missing_in_main
                          or missing_expected
                          or unexpected_copied
                          or unexpected_own
                          or missing_own or own_differ
                          or count_drift)}


def delete_kit(root, kit_rel, confirmed):
    """Delete one pushed transitional kit; refuse by default.

    Every path component from the root to the target is
    checked: any symlink in the chain refuses, and the fully
    resolved target must still lie under the resolved root at
    a transitional-kit path -- a symlinked parent directory
    inside the kit pointing outside the root deletes nothing."""
    rel = kit_rel.replace(os.sep, "/").strip("/")
    if not confirmed:
        raise RuntimeError(
            "refusing to delete without --i-confirm-owner-pushed: "
            "confirm the owner actually pushed this kit first")
    if rel.startswith("/") or ".." in rel.split("/") or not (
            rel in KIT_EXACT
            or any(rel.startswith(p) for p in KIT_PREFIXES)):
        raise RuntimeError(
            f"refusing to delete {kit_rel!r}: only transitional "
            f"kits under {KIT_PREFIXES} may be deleted by this tool")
    root_real = os.path.realpath(str(root))
    current = str(root)
    for part in rel.split("/"):
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise RuntimeError(
                f"refusing to delete {kit_rel!r}: symlink in "
                f"path chain at {current}")
    target = os.path.join(str(root), rel)
    if not os.path.lexists(target):
        raise RuntimeError(
            f"refusing to delete {kit_rel!r}: missing")
    resolved = os.path.realpath(target)
    resolved_rel = os.path.relpath(resolved, root_real) \
        .replace(os.sep, "/")
    if resolved_rel.startswith("../") or not (
            resolved_rel in KIT_EXACT
            or any(resolved_rel.startswith(p)
                   for p in KIT_PREFIXES)):
        raise RuntimeError(
            f"refusing to delete {kit_rel!r}: resolved target "
            f"{resolved} is outside the transitional kit dirs "
            f"under {root_real}")
    if os.path.isdir(target):
        shutil.rmtree(target)
    else:
        os.remove(target)
    return rel


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--uao-doc", required=True)
    cap.add_argument("--uao-map", required=True)
    cap.add_argument("--prefix", default="project")
    cap.add_argument("--out", default=os.path.join(
        ROOT, "scripts", "mirror_reference.json"))
    cap.add_argument("--date", default=datetime.date.today().isoformat())
    cap.add_argument(
        "--i-confirm-resync", action="store_true",
        help="acknowledge that capture changes the declared "
             "reference (diff printed); without it capture "
             "refuses to overwrite a changed declaration")
    mea = sub.add_parser("measure")
    mea.add_argument("--mirror", action="append", required=True,
                     help="NAME=PATH, repeatable")
    mea.add_argument("--uao", required=True)
    mea.add_argument(
        "--main-ref", default="main",
        help="declared main only: main, refs/heads/main, "
             "refs/remotes/<remote>/main, or full 40-hex "
             "commit (HEAD/other branches refuse)")
    mea.add_argument("--prefix", default="project")
    mea.add_argument(
        "--reference", default=os.path.join(
            ROOT, "scripts", "mirror_reference.json"),
        help="declared expected set: copied lists and the "
             "own declaration per mirror name; a mirror "
             "name absent from it refuses")
    dele = sub.add_parser("delete-kit")
    dele.add_argument("--kit", required=True)
    dele.add_argument("--root", default=ROOT)
    dele.add_argument("--i-confirm-owner-pushed",
                      action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "capture":
            captures = {
                "uao-doc": capture_mirror(args.uao_doc, args.prefix),
                "uao-map": capture_mirror(args.uao_map, args.prefix),
            }
            if captures["uao-doc"]["toplevel"] == \
                    captures["uao-map"]["toplevel"]:
                raise RuntimeError(
                    "uao-doc and uao-map resolve to the same "
                    f"repository toplevel "
                    f"({captures['uao-doc']['toplevel']}); refusing "
                    "to capture one mirror as both")
            if captures["uao-doc"]["head"] == \
                    captures["uao-map"]["head"] or \
                    captures["uao-doc"]["tree"] == \
                    captures["uao-map"]["tree"]:
                raise RuntimeError(
                    "uao-doc and uao-map have identical head "
                    f"({captures['uao-doc']['head']}) or tree "
                    f"({captures['uao-doc']['tree']}); refusing "
                    "to capture two copies of the same mirror "
                    "as both")
            reference = build_reference(captures, args.date)
            if os.path.exists(args.out):
                try:
                    with open(args.out, encoding="utf-8") as fh:
                        previous = json.load(fh)
                    if not isinstance(previous, dict):
                        raise ValueError("not a JSON object")
                except (OSError, ValueError) as exc:
                    print(f"warning: previous reference "
                          f"{args.out} is unreadable ({exc}); "
                          "capture would overwrite it blind",
                          file=sys.stderr)
                    if not args.i_confirm_resync:
                        print("refusing to overwrite without "
                              "--i-confirm-resync",
                              file=sys.stderr)
                        return 2
                else:
                    diff_lines, declaration_changed = \
                        reference_declaration_diff(
                            previous, reference)
                    for line in diff_lines:
                        print(f"capture diff: {line}")
                    if declaration_changed:
                        print("warning: capture changes the "
                              "declared reference above; "
                              "overwriting it redefines what "
                              "measure calls drift -- confirm "
                              "this is a legitimate resync, "
                              "not drift being hidden",
                              file=sys.stderr)
                        if not args.i_confirm_resync:
                            print("refusing to overwrite the "
                                  "changed declaration without "
                                  "--i-confirm-resync; "
                                  f"{args.out} unchanged",
                                  file=sys.stderr)
                            return 2
                        print("resync confirmed by "
                              "--i-confirm-resync")
                    else:
                        print("capture diff: declaration "
                              "unchanged")
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(reference, fh, ensure_ascii=False, indent=1)
                fh.write("\n")
            for name, capture in captures.items():
                print(f"{name}: head {capture['head']} "
                      f"{len(capture['files'])} copied files, "
                      f"{len(capture['own_files'])} mirror-own "
                      f"by design (live capture)")
            print(f"wrote {args.out}")
        elif args.command == "measure":
            with open(args.reference, encoding="utf-8") as fh:
                reference = json.load(fh)
            drift = False
            own_drift = []
            for spec in args.mirror:
                name, _, path = spec.partition("=")
                if name not in reference or \
                        name not in reference.get("own", {}):
                    raise RuntimeError(
                        f"mirror {name!r} has no declared "
                        f"expected set in {args.reference}; "
                        "refusing to measure without one "
                        "(a deletion would be invisible)")
                result = measure_mirror(
                    path, args.uao, args.main_ref, args.prefix,
                    expected_copied=reference[name],
                    expected_own=reference["own"][name])
                drift = drift or result["drift"]
                # Own/unexpected drift categories present,
                # for the summary line: it must not negate
                # drift named above it (round 15 reviewer
                # break: the blanket "declared mirror-own
                # files are not drift" printed even when
                # own_differ/missing_own was the drift).
                for category in ("own_differ", "missing_own",
                                 "unexpected_own",
                                 "unexpected_copied"):
                    if result[category] and \
                            category not in own_drift:
                        own_drift.append(category)
                if result["own_count"] and \
                        result["own_count"]["expected"] != \
                        result["own_count"]["actual"] and \
                        "own_count" not in own_drift:
                    own_drift.append("own_count")
                print(f"{name}: head {result['head']} "
                      f"identical={len(result['identical'])} "
                      f"differ={len(result['differ'])} "
                      f"missing_in_main="
                      f"{len(result['missing_in_main'])} "
                      f"missing_expected="
                      f"{len(result['missing_expected'])} "
                      f"unexpected_copied="
                      f"{len(result['unexpected_copied'])} "
                      f"unexpected_own="
                      f"{len(result['unexpected_own'])} "
                      f"own_differ="
                      f"{len(result['own_differ'])} "
                      f"by_design={len(result['by_design'])} "
                      f"(vs {args.main_ref} "
                      f"{result['main_head']} sha256)")
                for rel in result["differ"]:
                    print(f"{name}: differ: {rel}")
                for rel in result["missing_in_main"]:
                    print(f"{name}: copied file missing in "
                          f"main (drift): {rel}")
                for rel in result["missing_expected"]:
                    print(f"{name}: expected copied file "
                          f"missing from mirror (drift): {rel}")
                for rel in result["unexpected_copied"]:
                    print(f"{name}: unexpected copied file "
                          f"not in declared reference "
                          f"(drift): {rel}")
                for rel in result["unexpected_own"]:
                    print(f"{name}: unexpected file outside "
                          f"{args.prefix}/ (drift): {rel}")
                for rel in result["missing_own"]:
                    print(f"{name}: declared mirror-own file "
                          f"missing (drift): {rel}")
                for rel in result["own_differ"]:
                    print(f"{name}: declared mirror-own file "
                          f"differs from main (drift): {rel}")
                if result["own_count"] and \
                        result["own_count"]["expected"] != \
                        result["own_count"]["actual"]:
                    print(f"{name}: own_count drift: declared "
                          f"{result['own_count']['expected']} "
                          f"mirror-own files (excluding "
                          f".github/), found "
                          f"{result['own_count']['actual']}; "
                          "re-capture the reference after a "
                          "legitimate sync")
                for rel in result["by_design"]:
                    print(f"{name}: mirror-own by design "
                          f"(declared): {rel}")
            if drift:
                if own_drift:
                    print("undeclared drift: copied files "
                          "differ from or are absent in "
                          "main, expected copied/own files "
                          "are missing, or undeclared files "
                          "sit outside project/ (above); "
                          + ", ".join(own_drift)
                          + " named above ARE drift -- a "
                          "declared mirror-own file that "
                          "differs or is missing, and any "
                          "unexpected file, is drift; only "
                          "declared mirror-own files "
                          "matching their declaration are "
                          "not drift",
                          file=sys.stderr)
                else:
                    print("undeclared drift: copied files "
                          "differ from or are absent in "
                          "main, expected copied/own files "
                          "are missing, or undeclared files "
                          "sit outside project/ (above); "
                          "declared mirror-own files are "
                          "not drift",
                          file=sys.stderr)
                return 1
            print("no drift: every expected copied file is "
                  "present and identical and declared "
                  "mirror-own files match their "
                  "declaration (not drift)")
        elif args.command == "delete-kit":
            deleted = delete_kit(
                args.root, args.kit, args.i_confirm_owner_pushed)
            print(f"deleted pushed kit: {deleted}")
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
