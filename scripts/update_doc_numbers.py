#!/usr/bin/env python3
"""Regenerate the measured numbers quoted in the docs (audit L-01/L-02/L-03).

Docs carry tagged values like:

    <!-- docnum:tests -->240<!-- /docnum -->

This script recomputes each key from the tree itself and rewrites the
tagged values in place, so STATUS/DELIVERY/METRICS cannot silently drift
apart again.  Historical snapshots in cycle appendices are deliberately
NOT tagged; they are labelled as snapshots in the docs.

Keys:
  tests         unittest discovery count (imports the test suite)
  src_modules   number of .py files in src/uaoxxx/
  src_lines     total lines in src/uaoxxx/*.py
  contexts      len(DEFAULT_CONTEXTS) parsed from src/uaoxxx/shell.py
  statements    coverage statement total (src/uaoxxx + training)
  coverage_pct  coverage percent, rounded to a whole number

statements/coverage_pct need a coverage run, which executes the whole
suite (~1 min), so they are only computed with --run-coverage (or read
from an existing coverage JSON report with --coverage-json).  Without
either, those markers are left untouched and reported as skipped --
never silently filled with a stale or invented value.

Usage:
  python scripts/update_doc_numbers.py --check         # exit 1 if stale

S-FINAL 4.4-d: the tagged docs live in uao-doc (ext/uao-doc).
This script is --check ONLY against the pinned copy; write mode
is refused, because writing into ext/ from a uao change would
edit another repo's files inside this repo's PR.  To change a
number: PR in uao-doc updating the marker, merge, then raise
the submodule pin in a uao PR.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "tests"))
from _docpaths import docpath, doc_text
DOC_FILES = [
    "STATUS.md",
    "DELIVERY.md",
    "METRICS.md",
    os.path.join("docs", "AUDIT_REMEDIATION.md"),
]
MARKER = re.compile(r"(<!-- docnum:([a-z_]+) -->)(.*?)(<!-- /docnum -->)")
COVERAGE_KEYS = ("statements", "coverage_pct")


def count_tests() -> int:
    for path in (os.path.join(ROOT, "src"), ROOT):
        if path not in sys.path:
            sys.path.insert(0, path)
    suite = unittest.TestLoader().discover(os.path.join(ROOT, "tests"))
    return suite.countTestCases()


def src_stats() -> tuple[int, int]:
    src_dir = os.path.join(ROOT, "src", "uaoxxx")
    modules = sorted(f for f in os.listdir(src_dir) if f.endswith(".py"))
    lines = 0
    for name in modules:
        with open(os.path.join(src_dir, name), encoding="utf-8") as fh:
            lines += sum(1 for _ in fh)
    return len(modules), lines


def count_contexts() -> int:
    path = os.path.join(ROOT, "src", "uaoxxx", "shell.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "DEFAULT_CONTEXTS"
            for t in node.targets
        ):
            return len(node.value.elts)
    raise SystemExit("DEFAULT_CONTEXTS not found in src/uaoxxx/shell.py")


def coverage_numbers(json_path: str | None) -> dict[str, str]:
    if json_path is None:
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src") + os.pathsep + ROOT)
        subprocess.run(
            [sys.executable, "-m", "coverage", "run",
             "--source=src/uaoxxx,training",
             "-m", "unittest", "discover", "-s", "tests"],
            cwd=ROOT, env=env, check=True)
        json_path = os.path.join(ROOT, ".coverage-docnums.json")
        subprocess.run(
            [sys.executable, "-m", "coverage", "json", "-o", json_path],
            cwd=ROOT, env=env, check=True)
    with open(json_path, encoding="utf-8") as fh:
        totals = json.load(fh)["totals"]
    return {
        "statements": str(totals["num_statements"]),
        "coverage_pct": str(round(totals["percent_covered"])),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="report stale markers and exit 1; write nothing")
    ap.add_argument("--run-coverage", action="store_true",
                    help="run the suite under coverage to refresh "
                         "statements/coverage_pct markers")
    ap.add_argument("--coverage-json", default=None,
                    help="read statements/coverage_pct from this "
                         "`coverage json` report instead of running it")
    args = ap.parse_args()
    if not args.check:
        print("refused: update_doc_numbers is --check only "
              "since S-FINAL; the tagged docs are owned by "
              "uao-doc (ext/uao-doc) and are never written "
              "from uao. Update the marker in a uao-doc PR, "
              "merge it, then raise the pin here.",
              file=sys.stderr)
        return 2

    modules, lines = src_stats()
    values = {
        "tests": str(count_tests()),
        "src_modules": str(modules),
        "src_lines": str(lines),
        "contexts": str(count_contexts()),
    }
    if args.run_coverage or args.coverage_json:
        values.update(coverage_numbers(args.coverage_json))

    stale, skipped, updated = [], [], []
    for rel in DOC_FILES:
        path = docpath(rel)  # pinned ext/uao-doc copy (S-FINAL 4.4-d)
        text = open(path, encoding="utf-8").read()

        def repl(match: re.Match) -> str:
            key, current = match.group(2), match.group(3)
            if key not in values:
                skipped.append(f"{rel}: {key} (not computed this run)")
                return match.group(0)
            if current != values[key]:
                stale.append(f"{rel}: {key} {current!r} -> {values[key]!r}")
                updated.append(f"{rel}: {key}={values[key]}")
            return f"{match.group(1)}{values[key]}{match.group(4)}"

        new_text = MARKER.sub(repl, text)
        if not args.check and new_text != text:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(new_text)

    print(json.dumps({"values": values, "stale": stale,
                      "skipped": skipped}, ensure_ascii=False, indent=2))
    if args.check and stale:
        print("STALE doc numbers; update the marker in a "
              "uao-doc PR, merge, then raise the ext/uao-doc pin",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
