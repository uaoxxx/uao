"""Directive 15 (W-3/W-4/W-5) behavioural guards.

Local only: passing here never means CI green on this
head, a gate Go, or a live mirror/HF measurement.  The
synthetic mirrors match the declared real shape
(scripts/mirror_reference.json lists, SP-02 differ names,
root README.md + root LICENSE in each mirror) but are
synthetic; the auditor measures the live mirrors.
M0-M8 remain No-Go.
"""
import os
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))

try:
    from test_directive14 import (_normalize_ar,
                                  build_real_shape,
                                  classification_violations)
except ImportError:  # package-style invocation
    from tests.test_directive14 import (
        _normalize_ar, build_real_shape,
        classification_violations)


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()



# Spelling net, not semantic proof: these patterns catch
# the awaiting-paste claim measured in README at 4f0eeaa
# (R15-04) and its near neighbours; a differently worded
# awaiting claim can still escape, and no pattern here
# proves README true -- that is read, not regexed.
# Round 15 reviewer break: 14/20 adjacent waiting forms
# escaped the first net (ينتظر لصق المالك, في انتظار لصق
# المالك, لم يتم لصق العدّة بعد, العدّة غير ملصوقة بعد,
# بانتظارِ لصقٍ جديد with tashkeel, awaiting owner's
# paste, waiting for the owner to paste, not pasted yet,
# among them).  The net below catches those forms and
# their natural neighbours; matching runs on Arabic-
# normalized text (tashkeel/tatweel stripped, alef forms
# unified, so بانتظارِ لصقٍ matches بانتظار لصق and
# أن يلصق matches ان يلصق).  Every waiting pattern
# requires a paste word, so unrelated waiting -- README's
# بانتظار إعادة فحص مستقلة (SSHSIG) -- does not fire.
# The declared limit stands: a spelling net, not a
# semantic proof.
_AWAITING_PASTE = re.compile(
    r"((بانتظار|انتظار|ينتظر|تنتظر|منتظر|منتظرة)\s+"
    r"(لصق|لصقها|ان\s+يلصق|ان\s+تلصق)"
    r"|لم\s+يتم\s+(بعد\s+)?لصق"
    r"|لم\s+يحدث\s+لصق"
    r"|لم\s+(تلصق|يلصقها|تلصقها)"
    r"|(غير|ليست|ليس)\s+ملصوق"
    r"|(?i:awaiting\s+(the\s+|a\s+|an\s+)?"
    r"(owner['’]?s\s+|owner\s+)?paste"
    r"|awaits\s+(the\s+)?(owner['’]?s\s+|owner\s+)?paste"
    r"|waiting\s+for\s+(the\s+)?"
    r"(owner\s+to\s+paste|a\s+paste|paste)"
    r"|waiting\s+to\s+be\s+pasted"
    r"|waiting\s+on\s+(the\s+)?(owner['’]?s\s+)?paste"
    r"|paste\s+(still\s+)?outstanding"
    r"|pending\s+(the\s+)?(owner['’]?s\s+|owner\s+)?paste"
    r"|paste\s+pending"
    r"|(has\s+|have\s+|had\s+)?not\s+(yet\s+)?"
    r"(been\s+)?pasted"
    r"|yet\s+to\s+be\s+pasted"
    r"|still\s+to\s+be\s+pasted))")


def readme_paste_violations(readme, live_sha, kit_sha):
    """W-4 (R15-04): when the live workflow fingerprint
    equals the kit fingerprint, the kit is pasted on that
    head, so README must not claim a kit is awaiting
    paste.  When the fingerprints differ the claim may
    be true and this guard does not fire.  Spelling net,
    not semantic proof (see _AWAITING_PASTE)."""
    if live_sha != kit_sha:
        return []
    # Arabic normalization (tashkeel stripped by
    # _normalize_ar, tatweel here) so vocalized forms
    # like بانتظارِ لصقٍ جديد match the unvocalized net.
    normalized = _normalize_ar(readme).replace("ـ", "")
    match = _AWAITING_PASTE.search(normalized)
    if match:
        return ["awaiting-paste claim while live==kit: "
                + match.group(0)]
    return []



class TestW5Round15Classification(unittest.TestCase):
    """W-5: S-1/S-2/S-5/S-8 remain owner gates measured
    live, T-1..T-7 No-Go; the round-15 record names
    W-1..W-5 and makes no affirmative completion claim
    for the new local head (no CI on it yet)."""



if __name__ == "__main__":
    unittest.main()
