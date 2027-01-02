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


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()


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




if __name__ == "__main__":
    unittest.main()
