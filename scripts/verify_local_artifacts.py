#!/usr/bin/env python3
"""Verify the LOCAL training artifacts in artifacts/hf/ -- read-only.

What this proves (audit H-13: CI previously verified none of it):
  * weights_manifest.json carries a valid Ed25519 signature over its
    canonical body, and every weights.json present locally is covered
    by it with a matching SHA-256.
  * bundle_signature.json carries a valid signature over its digest;
    if it is in the current bundle format (candidate/cycle/files) the
    file hashes are recomputed too.

What this does NOT prove, stated plainly:
  * `latest/` weights are not present locally, so their bytes cannot
    be checked here -- only that the manifest lists hashes for them.
  * Signatures must be made BY the code-pinned training key
    (training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX, the same key
    the runtime pins; F-05/F-30): a fully forged bundle re-signed
    with an attacker key fails here, not just in unit tests.  The
    bundle's own pinned_public_key.json is never a trust root.
  * Nothing here contacts Hugging Face, uses a secret, or uploads.
    Published-state checks (H-03/H-05/H-06/H-08) need the parent/owner
    with HF access.
  * The historical bundle_signature.json is the old flat format
    (digest + signature, no file list): its signature verifies, but
    it cannot attest which files it covered (H-08).  That is reported
    as a warning, not hidden and not treated as a pass for the files.
    L-14 (audit ed.6 sec.11): `--strict` turns that warning into a
    failure, so a gate that requires file-level attestation can say
    so; the default stays a labelled warning because closing it
    needs an owner-authorized re-sign in the current format, which
    this script must never do itself.

Exit code 1 on any mismatch in what can actually be checked locally
(or, with --strict, on the old-flat-format warning too).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))

from training.data import canonical          # noqa: E402
from training.signing import (PINNED_TRAINING_PUBLIC_KEY_HEX,  # noqa: E402
                              verify_signature)

MODEL_ROOT = os.path.join(ROOT, "artifacts", "hf", "model")
MANIFESTS = os.path.join(MODEL_ROOT, "manifests")


def sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def check_weights_manifest(problems: list[str], notes: list[str]) -> None:
    path = os.path.join(MANIFESTS, "weights_manifest.json")
    if not os.path.exists(path):
        problems.append("weights_manifest.json missing")
        return
    manifest = json.load(open(path, encoding="utf-8"))
    body = {k: v for k, v in manifest.items() if k != "signature"}
    if not verify_signature(manifest.get("signature", {}), canonical(body),
                            pinned_public_key_hex=
                            PINNED_TRAINING_PUBLIC_KEY_HEX):
        problems.append("weights_manifest.json signature INVALID")
    entries = {e["path"]: e for e in manifest.get("weights", [])}
    local = []
    for dirpath, _dirs, files in os.walk(MODEL_ROOT):
        for name in files:
            if name == "weights.json":
                local.append(os.path.relpath(
                    os.path.join(dirpath, name), MODEL_ROOT))
    for rel in sorted(local):
        if rel not in entries:
            problems.append(f"local weights not covered by manifest: {rel}")
        elif entries[rel]["sha256"] != sha256_file(
                os.path.join(MODEL_ROOT, rel)):
            problems.append(f"sha256 mismatch vs manifest: {rel}")
    not_local = sorted(p for p in entries
                       if not os.path.exists(os.path.join(MODEL_ROOT, p)))
    notes.append(
        f"weights_manifest: {len(local)} local weights files hash-checked; "
        f"{len(not_local)} manifest entries have no local copy and were "
        f"NOT byte-checked: {not_local}")


def check_bundle_signature(problems: list[str], notes: list[str]) -> None:
    path = os.path.join(MANIFESTS, "bundle_signature.json")
    if not os.path.exists(path):
        notes.append("bundle_signature.json absent; nothing to verify")
        return
    bundle = json.load(open(path, encoding="utf-8"))
    digest = bundle.get("bundle_sha256", "")
    if not verify_signature(bundle.get("signature", {}), digest.encode(),
                            pinned_public_key_hex=
                            PINNED_TRAINING_PUBLIC_KEY_HEX):
        problems.append("bundle_signature.json signature INVALID")
        return
    if "files" in bundle and "candidate" in bundle:
        for rel, expected in sorted(bundle["files"].items()):
            fpath = os.path.join(MODEL_ROOT, rel)
            if not os.path.exists(fpath):
                problems.append(f"bundle file missing locally: {rel}")
            elif sha256_file(fpath) != expected:
                problems.append(f"bundle sha256 mismatch: {rel}")
        notes.append("bundle_signature: current format, file hashes checked")
    else:
        notes.append(
            "WARNING bundle_signature.json is the old flat format "
            "(no candidate/files): signature over the digest verifies, "
            "but which files it covered cannot be checked (H-08)")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    strict = False
    for arg in argv:
        if arg == "--strict":
            strict = True
        else:
            print(f"FAIL: unknown argument {arg!r} "
                  "(only --strict is supported)", file=sys.stderr)
            return 2
    problems: list[str] = []
    notes: list[str] = []
    check_weights_manifest(problems, notes)
    check_bundle_signature(problems, notes)
    for note in notes:
        print(note)
    if strict:
        for note in notes:
            if note.startswith("WARNING"):
                problems.append(
                    f"--strict: {note} -- file-level attestation "
                    "required; closing needs an owner-authorized "
                    "re-sign in the current bundle format (L-14)")
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print("local artifact verification passed "
          "(local files only; see docstring for what this does not prove)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
