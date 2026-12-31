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
duplicate is what CI must catch.  ext/ submodules are excluded;
their content is owned by the other repos and checked there.

Declared limits: (1) tracked only -- an untracked local .md is
invisible to this check and to CI (it cannot be committed
without becoming tracked, at which point it reddens); the one
known local untracked file, docs/REPO_SPLIT_EXECUTION_PLAN.md,
is excluded from the S-FINAL push explicitly and named in the
PR.  (2) exact paths only -- the same content under a different
path is caught only if it is a .md/.markdown outside the allowed
list; a renamed non-md duplicate is a declared residual, judged
by the auditor on the published tree.  (3) .md matching is
case-insensitive and includes .markdown.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOWED_MD = {
    "README.md",
    "artifacts/hf/dataset/README.md",
    "artifacts/hf/model/README.md",
    "artifacts/stage3/stage3_dataset_parts/README.md",
}


def tracked_files(root=ROOT):
    out = subprocess.run(
        ["git", "-C", root, "ls-files", "-z"],
        capture_output=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError("git ls-files failed; tracked-only "
                           "check needs a git checkout")
    return sorted(name for name in
                  out.stdout.decode("utf-8", "replace").split("\0")
                  if name and not name.startswith("ext/"))


def check(root=ROOT, files=None):
    with open(os.path.join(root, "ownership.json"),
              encoding="utf-8") as fh:
        owned = {e["path"]: e["owner"]
                 for e in json.load(fh)["files"]}
    if files is None:
        files = tracked_files(root)
    problems = []
    for rel in files:
        if rel in owned:
            problems.append(
                f"{rel}: owned by {owned[rel]} "
                f"(ext/{owned[rel]}/), duplicate in uao")
        elif rel.lower().endswith((".md", ".markdown")) \
                and rel not in ALLOWED_MD:
            problems.append(
                f"{rel}: .md outside the allowed list for uao")
    return problems


def main(argv):
    problems = check()
    for problem in problems:
        print(f"FAIL: {problem}")
    print(f"{len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
