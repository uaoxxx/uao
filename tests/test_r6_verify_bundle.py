"""Adversarial tests for audit R6 H-05: verify_bundle must bind to
the CODE-pinned key (training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX,
= the runtime pin in src/uaoxxx/models.py), never to a
pinned_public_key.json inside the bundle under verification.

Reproduces the auditor's R-05 attack: copy the published tree,
modify a weight, generate an attacker key, replace the bundle pin,
recompute every hash and re-sign every signed manifest with the
attacker key. Before the fix this passed with
pinned_key_checked=True; it must now fail. The genuine tree passes.

Run:
    PYTHONPATH=src:. .venv/bin/python -m unittest \
        tests.test_r6_verify_bundle
"""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import tempfile
import unittest

from training.data import canonical
from training.pipeline import verify_bundle
from training.signing import (PINNED_TRAINING_PUBLIC_KEY_HEX,
                              generate_key, public_key_hex, sign)

ROOT = os.path.join(os.path.dirname(__file__), "..")
HF = os.path.join(ROOT, "artifacts", "hf")


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _load(path):
    with open(path) as f:
        return json.load(f)


def _write(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")


def _forge(hf_root: str, attacker_key: str) -> None:
    """R-05: substitute a weight + the pin, rehash, re-sign all."""
    model = os.path.join(hf_root, "model")
    manifests = os.path.join(model, "manifests")
    # 1) modify a weight
    wpath = os.path.join(model, "orchestrator", "candidates",
                         "candidate-0004", "weights.json")
    weights = _load(wpath)
    weights["bias"] = weights["bias"] + 5.0
    _write(wpath, weights)
    # 2) replace the bundle pin with the attacker's key
    pin = _load(os.path.join(manifests, "pinned_public_key.json"))
    pin["public_key_hex"] = public_key_hex(attacker_key)
    _write(os.path.join(manifests, "pinned_public_key.json"), pin)
    # 3) refresh weights_manifest hashes
    wm_path = os.path.join(manifests, "weights_manifest.json")
    wm = _load(wm_path)
    for entry in wm["weights"]:
        p = os.path.join(model, entry["path"])
        entry["sha256"] = _sha(p)
        entry["bytes"] = os.path.getsize(p)
    _write(wm_path, wm)
    # 4) re-sign every signed dict except the published bundle
    #    signature (its files map must cover the re-signed files).
    for base, _dirs, names in os.walk(hf_root):
        for name in sorted(names):
            if not name.endswith(".json"):
                continue
            path = os.path.join(base, name)
            if name == "published_bundle_signature.json":
                continue
            obj = _load(path)
            if not (isinstance(obj, dict)
                    and isinstance(obj.get("signature"), dict)
                    and "signature_hex" in obj["signature"]):
                continue
            if name == "bundle_signature.json":  # legacy flat
                obj["signature"] = sign(
                    str(obj["bundle_sha256"]).encode(),
                    key_path=attacker_key)
            else:
                body = {k: v for k, v in obj.items() if k != "signature"}
                obj["signature"] = sign(canonical(body),
                                        key_path=attacker_key)
            _write(path, obj)
    # 5) published bundle signature: new files map + digest + sign
    pub_path = os.path.join(manifests, "published_bundle_signature.json")
    pub = _load(pub_path)
    files = {}
    for base, _dirs, names in os.walk(hf_root):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, hf_root)
            if rel == os.path.join("model", "manifests",
                                   "published_bundle_signature.json"):
                continue
            files[rel] = _sha(path)
    pub["files"] = files
    pub["bundle_sha256"] = hashlib.sha256(canonical(
        {"candidate": pub.get("candidate"), "files": files})).hexdigest()
    pub["signature"] = sign(pub["bundle_sha256"].encode(),
                            key_path=attacker_key)
    _write(pub_path, pub)


class TestVerifyBundlePinnedKey(unittest.TestCase):
    def test_code_pin_matches_bundle_pin_and_runtime_pin(self):
        pin = _load(os.path.join(HF, "model", "manifests",
                                 "pinned_public_key.json"))
        self.assertEqual(pin["public_key_hex"],
                         PINNED_TRAINING_PUBLIC_KEY_HEX)
        # Runtime pin (read as text; src/ is not imported here).
        with open(os.path.join(ROOT, "src", "uaoxxx", "models.py")) as f:
            self.assertIn(PINNED_TRAINING_PUBLIC_KEY_HEX, f.read())

    def test_genuine_bundle_passes(self):
        result = verify_bundle(os.path.join(HF, "model"))
        self.assertTrue(result["passed"], result["file_mismatches"])
        self.assertTrue(result["pinned_key_checked"])
        self.assertEqual(result["pinned_key_source"], "code_constant")
        self.assertTrue(
            result["checks"]["pinned_public_key"]["matches_code_pin"])

    def test_forged_bundle_with_attacker_pin_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            forged = os.path.join(tmp, "hf")
            shutil.copytree(HF, forged)
            attacker_key = os.path.join(tmp, "forgekey.pem")
            generate_key(attacker_key)
            _forge(forged, attacker_key)
            result = verify_bundle(os.path.join(forged, "model"))
            self.assertFalse(result["passed"])
            problems = " | ".join(m.get("problem", "")
                                  for m in result["file_mismatches"])
            self.assertIn("bundle pin differs from the code-pinned key",
                          problems)
            self.assertIn("not by pinned key", problems)
            self.assertFalse(
                result["checks"]["weights_manifest"]["signature_valid"])
            self.assertFalse(result["checks"]
                             ["published_bundle_signature"]
                             ["signature_valid"])

    def test_pin_file_removed_still_bound_to_code_key(self):
        # Removing the pin must not unbind verification: signatures
        # are still checked against the code constant (the missing
        # pin itself is reported, per H-07 presence requirement).
        with tempfile.TemporaryDirectory() as tmp:
            tree = os.path.join(tmp, "hf")
            shutil.copytree(HF, tree)
            os.remove(os.path.join(tree, "model", "manifests",
                                   "pinned_public_key.json"))
            result = verify_bundle(os.path.join(tree, "model"))
            self.assertTrue(result["pinned_key_checked"])
            self.assertTrue(
                result["checks"]["weights_manifest"]["signature_valid"])
            self.assertFalse(result["passed"])  # missing pin reported


# R5-1/R7-16: isolate config/state and declare dev mode for
# throwaway fixture keys.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
