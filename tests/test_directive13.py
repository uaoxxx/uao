"""Directive 13 (U-1..U-5) behavioural guards.

Local only: passing here never means CI green, a gate Go,
or a live mirror/HF measurement.  M0-M8 remain No-Go.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text


def read(rel):
    return doc_text(rel)


def extract_m0_step(kit):
    lines = kit.splitlines()
    start = next(i for i, ln in enumerate(lines)
                 if "M0 UNMET - expected failure" in ln)
    run = next(i for i in range(start, len(lines))
               if lines[i].strip() == "run: |")
    script = []
    for ln in lines[run + 1:]:
        if ln.startswith("          "):
            script.append(ln[10:])
        elif ln.strip() == "":
            script.append("")
        else:
            break
    return "\n".join(script) + "\n"






class TestU5Round13Classification(unittest.TestCase):
    """U-5: S-1/S-2/S-5/S-6/S-8 classified by live criteria
    (kits never count as live completion), T-1..T-7 No-Go,
    and the round-13 table names U-1..U-5 with gates."""

    def test_s_items_not_live_complete_and_t_no_go(self):
        audit = read("docs/AUDIT_REMEDIATION.md")
        # Round-13 section only: later rounds repeat the
        # S/T classification rows (directive 14 V-6).
        section = audit.split("## توجيه المنفذ 13", 1)[1] \
            .split("## توجيه المنفذ 14", 1)[0]
        for item in ("S-1", "S-2", "S-5", "S-6", "S-8"):
            row = [ln for ln in section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            assert_in(self, "غير منجز حيًا", row[0], item)
            assert_in(self, "مالك", row[0], item)
        for item in ("U-1", "U-2", "U-3", "U-4", "U-5"):
            assert_in(self, f"| {item} ", section, item)
        assert_in(self, "T-1..T-7", section)
        assert_in(self, "**No-Go**", section)
        assert_in(self, "M0–M8 No-Go", section)
        gates = read("docs/GATES.md")
        t_section = gates.split("T-1..T-7", 1)[1].split(
            "## مقاييس", 1)[0]
        for item in ("T-1", "T-2", "T-3", "T-4", "T-5", "T-6",
                     "T-7"):
            row = [ln for ln in t_section.splitlines()
                   if ln.startswith(f"| {item} ")]
            self.assertEqual(len(row), 1, item)
            assert_in(self, "**No-Go**", row[0], item)



if __name__ == "__main__":
    unittest.main()
