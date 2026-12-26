#!/usr/bin/env bash
# Release check: tests + kernel lock VERIFY (never rewrites the lock; relocking is the explicit separate command: python -m uaoxxx.cli kernel-lock kernel.lock) + CLI demo + benchmark smoke.
# Passing this is necessary, NOT sufficient, for v1.0.0 (external audit pending).
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-.venv/bin/python}"
[ -x "$PY" ] || PY=python3
export PYTHONPATH=src
echo "== doc numbers match the tree (R4-3) =="
"$PY" scripts/update_doc_numbers.py --check >/dev/null
echo "doc numbers ok"
echo "== unit tests =="
"$PY" -m unittest discover -s tests
echo "== kernel lock =="
"$PY" -m uaoxxx.cli verify-lock kernel.lock
echo "== CLI demo =="
"$PY" -m uaoxxx.cli demo --ephemeral >/dev/null
echo "demo ok"
echo "== benchmark smoke (n=200) =="
"$PY" scripts/benchmark.py 200 >/dev/null
echo "benchmark ok"
echo "RELEASE CHECK PASSED (pre-release; v1.0.0 requires external audit + owner license decision)"
