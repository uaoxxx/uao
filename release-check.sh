#!/usr/bin/env bash
# Release check: doc numbers + tests + kernel lock VERIFY
# (fingerprint AND owner signature; never rewrites or signs the
# lock -- relocking is the explicit separate command:
# python -m uaoxxx.cli kernel-lock kernel.lock, then the OWNER
# signs: python -m uaoxxx.cli sign-lock kernel.lock --key <pem>)
# + CLI demo + benchmark smoke.
#
# Re-audit N-13: this script used to stop at the first failure
# (set -e), so on a branch awaiting owner re-signing the demo and
# benchmark steps never ran and were silently untested.  Now every
# step runs, failures are collected and named (FAILURES), and the
# exit code is non-zero if any step failed.  Until the owner signs
# kernel.lock.sig, verify-lock is EXPECTED to fail on the owner
# signature alone; that failure is reported distinctly from a
# fingerprint/code failure, and the demo then runs with
# --skip-kernel-lock (labelled as such) so its result is measured.
# Passing this is necessary, NOT sufficient, for v1.0.0 (external
# audit pending).
set -uo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-.venv/bin/python}"
[ -x "$PY" ] || PY=python3
export PYTHONPATH=src
FAILURES=()

echo "== doc numbers match the tree (R4-3) =="
if "$PY" scripts/update_doc_numbers.py --check >/dev/null; then
  echo "doc numbers ok"
else
  echo "doc numbers STALE"
  FAILURES+=("doc-numbers")
fi

echo "== no duplication (S-FINAL ownership) =="
if "$PY" scripts/repo_split_inventory.py >/dev/null; then
  echo "no duplication ok"
else
  echo "DUPLICATED owned files in uao"
  FAILURES+=("no-duplication")
fi

echo "== roadmap v3 verifier via ext/uao-map =="
# stderr is discarded, never printed: a traceback would quote
# private roadmap source lines, and this script's output is
# pasted into public CI logs (S-FINAL 4.5-b).  Only the exit
# status is reported.
if "$PY" ext/uao-map/roadmap/v3/tools/verify_roadmap_v3.py >/dev/null 2>/dev/null; then
  echo "verify_roadmap_v3 ok (exit 0)"
else
  echo "verify_roadmap_v3 FAILED (submodules initialised? stderr withheld)"
  FAILURES+=("verify-roadmap-v3")
fi

echo "== unit tests =="
# L-09 (audit ed.6 sec.11): CI ran the suite twice (here, then
# again under coverage). RELEASE_CHECK_SKIP_UNIT_TESTS=1 is an
# explicit, labelled skip for a caller that runs the full suite
# itself in the same job (the coverage step); it is never a pass
# claim for the tests, and the default still runs them.
if [ "${RELEASE_CHECK_SKIP_UNIT_TESTS:-}" = "1" ]; then
  echo "unit tests SKIPPED by RELEASE_CHECK_SKIP_UNIT_TESTS=1 (caller must run the full suite itself; not a pass)"
elif "$PY" -m unittest discover -s tests; then
  echo "unit tests ok"
else
  echo "unit tests FAILED"
  FAILURES+=("unit-tests")
fi

echo "== kernel lock =="
LOCK_OUT="$("$PY" -m uaoxxx.cli verify-lock kernel.lock 2>&1)"
LOCK_RC=$?
echo "$LOCK_OUT"
LOCK_OK=0
if [ "$LOCK_RC" -eq 0 ]; then
  echo "kernel lock ok (fingerprint + owner signature)"
  LOCK_OK=1
elif echo "$LOCK_OUT" | grep -q '"fingerprint_valid": true'; then
  echo "kernel lock fingerprint VALID; failure is the owner signature only"
  echo "(expected until the owner re-signs kernel.lock.sig; not a code failure)"
  FAILURES+=("kernel-lock-owner-signature")
else
  echo "kernel lock FAILED (fingerprint or structure -- a code failure)"
  FAILURES+=("kernel-lock-fingerprint")
fi

echo "== CLI demo =="
if [ "$LOCK_OK" -eq 1 ]; then
  DEMO_ARGS=(demo --ephemeral)
else
  DEMO_ARGS=(demo --ephemeral --skip-kernel-lock)
  echo "(lock unsigned: demo runs with --skip-kernel-lock, labelled)"
fi
if "$PY" -m uaoxxx.cli "${DEMO_ARGS[@]}" >/dev/null; then
  echo "demo ok"
else
  echo "demo FAILED"
  FAILURES+=("demo")
fi

echo "== benchmark smoke (n=200) =="
if "$PY" scripts/benchmark.py 200 >/dev/null; then
  echo "benchmark ok"
else
  echo "benchmark FAILED"
  FAILURES+=("benchmark")
fi

if [ "${#FAILURES[@]}" -eq 0 ]; then
  echo "RELEASE CHECK PASSED (pre-release; v1.0.0 requires independent audit + 30 days stability)"
  exit 0
fi
echo "RELEASE CHECK FAILED: ${FAILURES[*]}"
if [ "${FAILURES[*]}" = "kernel-lock-owner-signature" ]; then
  echo "Only the owner signature is missing: fingerprint valid, all other"
  echo "steps measured above. Owner step: sign kernel.lock.sig, then re-run."
fi
exit 1
