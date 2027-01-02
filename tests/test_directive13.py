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












if __name__ == "__main__":
    unittest.main()
