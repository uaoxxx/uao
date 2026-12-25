import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from training.data import collect_seed, freeze_dataset, canonical, split
from training.models import make_orchestrator, make_domestic, LogisticModel
from training.pipeline import run_cycle, promote_to_latest, PromotionRefused
from training import upload_hf
from uaoxxx.crypto import verify_ed25519

class TestTrainingLoop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.result = run_cycle(out_root=cls.tmp.name)

    def test_collect_freeze_digest_stable(self):
        a, b = freeze_dataset(collect_seed()), freeze_dataset(collect_seed())
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertTrue(a["seed_only"])

    def test_both_trained_same_snapshot(self):
        tr = self.result["training_report"]
        self.assertEqual(tr["dataset_sha256"], self.result["frozen"]["sha256"])
        self.assertFalse(tr["kernel_trained"])
        self.assertEqual(tr["records"]["train"] + tr["records"]["held_out"],
                         tr["records"]["total"])

    def test_manifests_signed_and_verify(self):
        path = os.path.join(self.tmp.name, "model", "manifests", "dataset_digest.json")
        manifest = json.load(open(path))
        sig = manifest.pop("signature")
        self.assertTrue(verify_ed25519(sig["public_key_hex"], canonical(manifest),
                                       sig["signature_hex"]))

    def test_candidates_only_no_latest(self):
        for dirpath, dirnames, _ in os.walk(self.tmp.name):
            self.assertNotIn("latest", dirnames)
        weights = os.path.join(self.tmp.name, "model", "orchestrator",
                               "candidates", "candidate-0001", "weights.json")
        model = LogisticModel.from_dict(json.load(open(weights)))
        self.assertEqual(model.name, "orchestrator_ranker")

    def test_evaluation_gate_and_monotonic(self):
        ev = self.result["evaluation"]
        self.assertTrue(ev["gate"]["passed"])
        self.assertEqual(ev["replay"]["orchestrator"]["accuracy"], 1.0)
        self.assertTrue(ev["monotonic_safety"]["domestic_model"]["passed"])
        self.assertGreater(ev["held_out"]["orchestrator"]["n"], 50)

    def test_anchor_proof_verified(self):
        self.assertTrue(self.result["anchor_proof"]["verified"])

    def test_promotion_refused_without_svvvuy(self):
        with self.assertRaises(PromotionRefused):
            promote_to_latest(None)
        with self.assertRaises(PromotionRefused):
            promote_to_latest({"reviewer": "kai", "decision": "approved",
                               "candidate": "candidate-0001"})

    def test_upload_refused_without_token(self):
        old = os.environ.pop("HF_TOKEN", None)
        try:
            self.assertEqual(upload_hf.main(["--execute"]), 2)
            self.assertEqual(upload_hf.main([]), 0)  # dry-run ok
        finally:
            if old:
                os.environ["HF_TOKEN"] = old

    def test_models_propose_only(self):
        train, _ = split(collect_seed(50))
        for make in (make_orchestrator, make_domestic):
            m = make(); m.train(train, epochs=5)
            self.assertEqual(m.to_dict()["role"], "propose_only_kernel_decides")

if __name__ == "__main__":
    unittest.main()

class TestTrainingCycle2(unittest.TestCase):
    """Cycle 2: kernel-generated outcomes, candidate-0002, comparison."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        run_cycle(out_root=cls.tmp.name, cycle=1)
        cls.result = run_cycle(out_root=cls.tmp.name, cycle=2)

    def test_kernel_generated_not_production(self):
        tr = self.result["training_report"]
        self.assertEqual(tr["candidate"], "candidate-0002")
        self.assertTrue(tr["kernel_generated"])
        self.assertFalse(tr["seed_only"])
        self.assertFalse(tr["production_data"])
        self.assertGreaterEqual(tr["records"]["total"], 600)
        summary = tr["scenario_summary"]
        self.assertTrue(summary["audit_verified"])
        self.assertGreater(summary["outcome_counts"].get("executed", 0), 0)
        self.assertGreater(summary["outcome_counts"].get("denied", 0), 0)
        self.assertGreater(summary["outcome_counts"].get("unknown_outcome", 0), 0)

    def test_candidate2_artifacts_and_comparison(self):
        for role in ("orchestrator", "domestic_model"):
            path = os.path.join(self.tmp.name, "model", role, "candidates",
                                "candidate-0002", "weights.json")
            self.assertTrue(os.path.exists(path))
        for dirpath, dirnames, _ in os.walk(self.tmp.name):
            self.assertNotIn("latest", dirnames)
        comp = self.result["comparison"]
        self.assertIsNotNone(comp)
        self.assertEqual(comp["previous_candidate"], "candidate-0001")
        self.assertIn("recommendation", comp)
        self.assertTrue(self.result["evaluation"]["gate"]["passed"])
        self.assertEqual(self.result["evaluation"]["replay"]["orchestrator"]["accuracy"], 1.0)

    def test_promotion_gate_owner_waiver_still_not_executed_here(self):
        with self.assertRaises(PromotionRefused):
            promote_to_latest({"owner_waiver": True, "decision": "approved",
                               "candidate": "candidate-0002"},
                              candidate="candidate-0002")
        with self.assertRaises(PromotionRefused):
            promote_to_latest({"reviewer": "kai", "decision": "approved",
                               "candidate": "candidate-0002"},
                              candidate="candidate-0002")

class TestTrainingCycle4Shift(unittest.TestCase):
    """Cycle 4: structural distribution-shift test of candidate-0003."""
    @classmethod
    def setUpClass(cls):
        from training.shift import collect_shift_outcomes, NEW_OPERATIONS
        cls.records, cls.summary = collect_shift_outcomes(n=200, seed=777)
        cls.new_ops = NEW_OPERATIONS

    def test_shift_axes_structurally_novel(self):
        ops = {r["operation"] for r in self.records}
        self.assertTrue(ops <= set(self.new_ops + ["purge"]))
        self.assertTrue({r["adapter"] for r in self.records} <=
                        {"http", "webhook", "grpc_bridge", "satellite_link",
                         "legacy_soap"})
        self.assertTrue({r["context"] for r in self.records} <=
                        {"maritime", "energy", "education", "logistics"})
        self.assertTrue(self.summary["audit_verified"])
        self.assertEqual(self.records[0]["source"],
                         "kernel_generated_shift_outcome")

    def test_balanced_accuracy_prevalence_robust(self):
        from training.evaluate import balanced_accuracy
        m = make_orchestrator(v3=True)
        out = balanced_accuracy(m, self.records)
        self.assertEqual(out["n_accept"] + out["n_reject"], len(self.records))
        self.assertIsNotNone(out["balanced_accuracy"])

    def test_shift_report_artifact_and_no_promotion(self):
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts", "hf",
                            "model", "manifests", "shift_report.json")
        if not os.path.exists(path):
            self.skipTest("cycle-4 artifacts not generated in this checkout")
        with open(path) as f:
            report = json.load(f)
        self.assertIn(report["verdict"], ("holds", "degraded", "collapse"))
        self.assertIn("candidate_0003_latest_as_is", report)
        self.assertFalse(report["candidate_0004"]["recommend_promotion"])
