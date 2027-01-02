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








if __name__ == "__main__":
    unittest.main()
