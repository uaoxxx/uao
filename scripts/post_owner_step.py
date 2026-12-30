#!/usr/bin/env python3
"""Post-owner-step procedure (U-4, directive 13, R13-02).

Run literally, immediately after the owner pushes a kit
(mirror README/sync, HF card, or the owner-paste workflow):

  # 1. Replace the reconstructed mirror reference with a
  #    live git ls-tree HEAD capture from local mirror clones,
  #    recording each mirror head:
  python scripts/post_owner_step.py capture \\
      --uao-doc /path/to/uao-doc --uao-map /path/to/uao-map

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

Mirror files live under project/ in the mirrors (audit
__35/__36); capture strips that prefix so lists stay
project-relative like scripts/mirror_reference.json, and a
root README.md stays README.md.  A strip collision (both
README.md and project/README.md) refuses loudly.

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
    for rel in _tree_files(path, "HEAD"):
        stripped = rel[len(prefix) + 1:] \
            if prefix and rel.startswith(prefix + "/") else rel
        if stripped in files:
            raise RuntimeError(
                f"prefix-strip collision in {path}: {files[stripped]}"
                f" and {rel} both map to {stripped}")
        files[stripped] = rel
    return {"head": head, "tree": tree, "files": files,
            "toplevel": os.path.realpath(toplevel)}


def build_reference(captures, source_date):
    return {
        "provenance": (
            "Live capture by scripts/post_owner_step.py capture "
            f"on {source_date}: git ls-tree HEAD from local mirror "
            "clones, project/ prefix stripped, mirror heads "
            "recorded below. Replaces the reconstructed "
            "reference; re-capture after every owner sync."),
        "source_date": source_date,
        "heads": {name: cap["head"] for name, cap in captures.items()},
        **{name: sorted(cap["files"])
           for name, cap in captures.items()},
    }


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


def measure_mirror(mirror_path, uao_path, main_ref, prefix="project"):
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
    return {"head": cap["head"], "main_head": resolved,
            "identical": identical, "differ": differ,
            "missing_in_main": missing_in_main}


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
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(reference, fh, ensure_ascii=False, indent=1)
                fh.write("\n")
            for name, capture in captures.items():
                print(f"{name}: head {capture['head']} "
                      f"{len(capture['files'])} files (live capture)")
            print(f"wrote {args.out}")
        elif args.command == "measure":
            for spec in args.mirror:
                name, _, path = spec.partition("=")
                result = measure_mirror(
                    path, args.uao, args.main_ref, args.prefix)
                print(f"{name}: head {result['head']} "
                      f"identical={len(result['identical'])} "
                      f"differ={len(result['differ'])} "
                      f"missing_in_main="
                      f"{len(result['missing_in_main'])} "
                      f"(vs {args.main_ref} "
                      f"{result['main_head']} sha256)")
                for rel in result["differ"]:
                    print(f"{name}: differ: {rel}")
                for rel in result["missing_in_main"]:
                    print(f"{name}: missing in main: {rel}")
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
