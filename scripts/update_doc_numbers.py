"""Check the measured numbers quoted in the docs (L-01/L-02/L-03).

Docs carry tagged values like:

    <!-- docnum:tests -->240<!-- /docnum -->

This script recomputes each key from the tree itself and
--check compares it against the tagged value in the pinned
uao-doc copy.  It never rewrites anything: since S-FINAL
the tagged docs are owned by uao-doc (ext/uao-doc), write
mode is refused (rc=2), and changing a number means a PR
in uao-doc updating the marker, then raising the submodule
pin here.  Historical snapshots in cycle appendices are
deliberately NOT tagged; they are labelled as snapshots.

Keys:
  tests         unittest discovery count (imports the suite)
  src_modules   number of .py files in src/uaoxxx/
  src_lines     total lines in src/uaoxxx/*.py
  contexts      len(DEFAULT_CONTEXTS) parsed from shell.py
  statements    coverage statement total (src/uaoxxx+training)
  coverage_pct  coverage percent, rounded to a whole number

statements/coverage_pct are computed only with
--run-coverage (runs the whole suite under coverage) or
read from an existing coverage JSON report with
--coverage-json.  CI passes --coverage-json from its own
coverage step, so in CI every marker is checked and none
is skipped.  A local --check without either reports those
two markers as skipped in its JSON output -- declared,
never silently filled with a stale or invented value.
Stale markers are reported by file and key only; marker
values from the private doc are not printed, and neither
is an unknown marker key's name (it is doc content too).
An unknown marker key, a malformed marker (numeric or
otherwise non-[a-z_] key, a value that is not a short
single-line number, a duplicate marker, or an opening
marker with no closing marker), or a required marker
missing from its file, fails the check (rc=1): deleting,
renaming or deforming a marker must not make a stale
number pass by absence.  Only the two coverage keys may
be skipped, and only when neither --run-coverage nor
--coverage-json computed them.

Usage:
  python scripts/update_doc_numbers.py --check
  python scripts/update_doc_numbers.py --check \
      --coverage-json .coverage-docnums.json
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
# Broad shape, to catch deformed markers the strict
# pattern would silently skip: numeric keys, multiline
# or oversized values, unclosed openings.
MARKER_BROAD = re.compile(
    r"<!--\s*docnum:([^\s>]*)\s*-->(.*?)<!--\s*/docnum\s*-->",
    re.DOTALL)
MARKER_OPEN = re.compile(r"<!--\s*docnum:")
MARKER_VALUE = re.compile(r"^[0-9]{1,12}$")
COVERAGE_KEYS = ("statements", "coverage_pct")
KNOWN_KEYS = ("tests", "src_modules", "src_lines",
              "contexts", "statements", "coverage_pct")
# Markers each tagged file must carry; a missing one is a
# failure, not a skip (S-FINAL round 4).
REQUIRED_MARKERS = {
    "STATUS.md": ("tests", "src_modules", "src_lines",
                  "statements", "coverage_pct"),
    "DELIVERY.md": ("tests", "src_modules", "src_lines",
                    "contexts", "statements",
                    "coverage_pct"),
    "METRICS.md": ("tests", "contexts", "statements",
                   "coverage_pct"),
    os.path.join("docs", "AUDIT_REMEDIATION.md"):
        ("tests", "src_modules", "src_lines",
         "statements", "coverage_pct"),
}


def check_markers(texts, values):
    """(stale, skipped, errors) for {rel: text} vs values.

    Errors (unknown key, missing required marker) and
    stale markers fail; only uncomputed coverage keys
    skip.  Reports name file and key only, never the
    marker value from the private doc.
    """
    stale, skipped, errors = [], [], []
    for rel, text in texts.items():
        seen = set()
        broad = list(MARKER_BROAD.finditer(text))
        if len(MARKER_OPEN.findall(text)) != len(broad):
            errors.append(
                f"{rel}: malformed docnum marker "
                f"(unclosed opening; content not printed)")
        for match in broad:
            key, current = match.group(1), match.group(2)
            if key not in KNOWN_KEYS:
                # The key name is private doc content:
                # never printed (round 5).
                errors.append(
                    f"{rel}: unknown docnum key "
                    f"(name not printed)")
                continue
            if key in seen:
                errors.append(
                    f"{rel}: duplicate docnum marker {key}")
                continue
            seen.add(key)
            if not MARKER_VALUE.match(current):
                errors.append(
                    f"{rel}: malformed docnum value for "
                    f"{key} (not a short single-line "
                    f"number; value not printed)")
            elif key not in values:
                if key in COVERAGE_KEYS:
                    skipped.append(
                        f"{rel}: {key} (not computed "
                        f"this run)")
                else:
                    errors.append(
                        f"{rel}: {key} not computed")
            elif current != values[key]:
                stale.append(f"{rel}: {key} stale "
                             f"(values not printed)")
        for key in REQUIRED_MARKERS.get(rel, ()):
            if key not in seen:
                errors.append(f"{rel}: required docnum "
                              f"marker {key} missing")
    return stale, skipped, errors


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

    texts = {}
    for rel in DOC_FILES:
        path = docpath(rel)  # pinned ext/uao-doc copy (S-FINAL 4.4-d)
        texts[rel] = open(path, encoding="utf-8").read()
    stale, skipped, errors = check_markers(texts, values)

    print(json.dumps({"values": values, "stale": stale,
                      "skipped": skipped, "errors": errors},
                     ensure_ascii=False, indent=2))
    if stale or errors:
        print("STALE/INVALID doc numbers; update the marker "
              "in a uao-doc PR, merge, then raise the "
              "ext/uao-doc pin", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
