"""Audit v3 (HF history): M-12/L-16/L-17/L-18/I-21/M-03.

The historical 3320-record digest DOES reproduce from the
published files with the original sort-by-id algorithm. These
tests recompute it (and prove the computation can fail on tampered
input), so neither direction of the claim is hard-coded.
"""
import json
import os
import shutil
import tempfile
import unittest

from training.data import historical_dataset_digest_reproduction
from training.pipeline import verify_bundle

ROOT = os.path.join(os.path.dirname(__file__), "..")
HF = os.path.join(ROOT, "artifacts", "hf")
MODEL = os.path.join(HF, "model")
DATASET = os.path.join(HF, "dataset")


class TestHistoricalDigestReproduction(unittest.TestCase):
    def test_reproduces_from_published_files_measured(self):
        repro = historical_dataset_digest_reproduction(DATASET)
        self.assertTrue(repro["computed"], repro)
        self.assertEqual(repro["records"], 3320)
        self.assertEqual(
            repro["sha256"],
            "fdcdd7f908a0fbcf4decfe77466ceac530c05dfc30f1ef6a8be5f41a355ca44d")
        self.assertTrue(repro["reproducible_from_published_files"])

    def test_tampered_copy_fails_computation_can_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ds = os.path.join(tmp, "dataset")
            shutil.copytree(DATASET, ds)
            path = os.path.join(ds, "replay.jsonl")
            lines = open(path).read().splitlines()
            rec = json.loads(lines[0])
            rec["tampered"] = True
            lines[0] = json.dumps(rec, sort_keys=True)
            open(path, "w").write("\n".join(lines) + "\n")
            repro = historical_dataset_digest_reproduction(ds)
            self.assertTrue(repro["computed"])
            self.assertFalse(
                repro["reproducible_from_published_files"], repro)

    def test_missing_file_is_computed_false_not_asserted(self):
        with tempfile.TemporaryDirectory() as tmp:
            repro = historical_dataset_digest_reproduction(tmp)
            self.assertFalse(repro["computed"])
            self.assertFalse(repro["reproducible_from_published_files"])

    def test_verify_bundle_reports_computed_true(self):
        result = verify_bundle(MODEL)
        hist = result["checks"]["historical_dataset_digest"]
        self.assertTrue(hist["reproducible_from_published_files"], hist)
        self.assertTrue(hist["reproduction"]["computed"])
        self.assertTrue(result["passed"], result["file_mismatches"])

    def test_no_false_irreproducibility_claim_in_artifacts(self):
        # The corrected claim may be quoted as wrong; it must not
        # be asserted. Signed manifests carry the measured value.
        import glob as _glob
        cards = sorted(_glob.glob(os.path.join(HF, "*", "README*")))
        self.assertEqual(len(cards), 2, cards)
        for card in cards:
            text = open(card).read()
            self.assertNotIn(
                "attested to a set that cannot be reproduced", text)
            self.assertIn("DOES", text)
            self.assertIn("reproduce", text)
        for rel in ("dataset/dataset_digest.json",
                    "model/manifests/audit_remediation_report.json"):
            obj = json.load(open(os.path.join(HF, rel)))
            self.assertNotIn("cannot be reproduced",
                             json.dumps(obj).replace(
                                 "earlier declaration that it could "
                                 "not was wrong", ""))

    def test_anchor_proof_discloses_unverifiable(self):
        proof = json.load(open(os.path.join(
            MODEL, "manifests", "anchor_proof.json")))
        self.assertIs(proof["externally_verifiable"], False)
        self.assertIn("not published", proof["note"])
        self.assertIn("fresh length-4 chain", proof["note"])


if __name__ == "__main__":
    unittest.main()
