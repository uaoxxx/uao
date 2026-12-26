"""Re-sign the published flat bundle after an in-place correction
(audit R6 M-17: evaluated decision_thresholds written into the
candidate weights files, model card corrected).

Only two manifests are re-signed, in this order:
1. manifests/weights_manifest.json -- entry hashes/bytes recomputed
   over the weights files now present; other fields preserved,
   generated_at/note updated.
2. manifests/published_bundle_signature.json -- files map recomputed
   over the whole artifacts/hf tree (itself excluded), bundle digest
   and signature recomputed; other fields preserved.

Historical signed records (promotion.json, remeasure report, legacy
bundle_signature.json, promotions/*) are NOT touched: they attest to
their own content, which did not change.

Fail-closed: refuses to sign with any key whose public half is not
the code-pinned PINNED_TRAINING_PUBLIC_KEY_HEX (R6 H-05), so this
tool cannot produce a bundle the verifier would reject -- or worse,
one signed by a substituted key. Local only: no upload.
"""
from __future__ import annotations
import hashlib
import json
import os
import time

from .data import canonical
from .signing import PINNED_TRAINING_PUBLIC_KEY_HEX, public_key_hex, sign

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _write_json(path: str, obj) -> None:
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")


def _load_json(path: str):
    with open(path) as f:
        return json.load(f)


def resign_published(hf_root: str | None = None, note: str = "",
                     signing_key_path: str | None = None) -> dict:
    """Re-sign weights_manifest + published_bundle_signature in place.
    Returns the changed manifest paths and the new bundle digest."""
    if public_key_hex(signing_key_path) != PINNED_TRAINING_PUBLIC_KEY_HEX:
        raise RuntimeError(
            "refusing to re-sign: signing key is not the code-pinned "
            "training key (R6 H-05)")
    hf = hf_root or os.path.join(ROOT, "artifacts", "hf")
    model_dir = os.path.join(hf, "model")
    manifests = os.path.join(model_dir, "manifests")
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    wm_path = os.path.join(manifests, "weights_manifest.json")
    wm = _load_json(wm_path)
    entries = []
    for role in ("domestic_model", "orchestrator"):
        for dirpath, _dirs, files in os.walk(os.path.join(model_dir,
                                                          role)):
            for name in sorted(files):
                if name != "weights.json":
                    continue
                path = os.path.join(dirpath, name)
                entries.append({
                    "path": os.path.relpath(path, model_dir),
                    "sha256": _sha256_file(path),
                    "bytes": os.path.getsize(path),
                    "source": "local artifacts/hf/model tree; upload "
                              "to HF is a separate owner/parent step"})
    entries.sort(key=lambda e: e["path"])
    wm_body = {k: v for k, v in wm.items() if k != "signature"}
    wm_body.update({"generated_at": now, "weights": entries,
                    "note": note or wm_body.get("note", "")})
    _write_json(wm_path, {**wm_body, "signature": sign(
        canonical(wm_body), key_path=signing_key_path)})

    pub_path = os.path.join(manifests, "published_bundle_signature.json")
    pub = _load_json(pub_path)
    files = {}
    for base, _dirs, names in os.walk(hf):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, hf)
            if rel == os.path.join("model", "manifests",
                                   "published_bundle_signature.json"):
                continue
            files[rel] = _sha256_file(path)
    digest = hashlib.sha256(canonical(
        {"candidate": pub.get("candidate"), "files": files})).hexdigest()
    pub_body = {k: v for k, v in pub.items() if k != "signature"}
    pub_body.update({"generated_at": now, "files": files,
                     "bundle_sha256": digest,
                     "note": note or pub_body.get("note", "")})
    _write_json(pub_path, {**pub_body, "signature": sign(
        digest.encode(), key_path=signing_key_path)})

    return {"weights_manifest": wm_path,
            "published_bundle_signature": pub_path,
            "weights_entries": len(entries),
            "bundle_files_covered": len(files),
            "bundle_sha256": digest, "generated_at": now}
