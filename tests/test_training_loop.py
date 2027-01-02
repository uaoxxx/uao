import io, json, os, sys, tempfile, unittest
from contextlib import redirect_stderr, redirect_stdout
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from training.data import collect_seed, freeze_dataset, canonical, split
from training.models import make_orchestrator, make_domestic, LogisticModel
from training.pipeline import run_cycle, promote_to_latest, PromotionRefused
from training import upload_hf
from uaoxxx.crypto import verify_ed25519

# N-06: tests must pass with a completely clean HOME and must never read
# or write ~/workspace/uaoxxx-signing. Generate a throwaway signing key
# and hashing salt in tmp (explicit generation, T-13/T-14) and point the
# injectable env paths at them for this test process.
_FIXTURE_TMP = tempfile.TemporaryDirectory(prefix="uaoxxx-test-signing-")
from training.signing import generate_key as _generate_key
_FIXTURE_KEY = os.path.join(_FIXTURE_TMP.name, "training_key.pem")
_generate_key(_FIXTURE_KEY, allow_unencrypted=True)  # R7-16 dev fixture
os.environ["UAOXXX_TRAINING_KEY_PATH"] = _FIXTURE_KEY
_FIXTURE_SALT = os.path.join(_FIXTURE_TMP.name, "operational_salt")
_fd = os.open(_FIXTURE_SALT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(_fd, "wb") as _f:
    _f.write(b"uaoxxx-test-salt-not-a-secret")
os.environ["UAOXXX_OPERATIONAL_SALT_PATH"] = _FIXTURE_SALT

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
        # M-03 rename: self-attestation, not external verification.
        proof = self.result["anchor_proof"]
        self.assertTrue(proof["self_verified"])
        self.assertNotIn("verified", proof)
        self.assertFalse(proof["externally_verifiable"])

    def test_promotion_refused_without_svvvuy(self):
        with self.assertRaises(PromotionRefused):
            promote_to_latest(None)
        with self.assertRaises(PromotionRefused):
            promote_to_latest({"reviewer": "kai", "decision": "approved",
                               "candidate": "candidate-0001"})

    def test_upload_refused_without_token(self):
        # L-10: capture the CLI output instead of printing the
        # dry-run plan into the suite log; assert on it instead.
        old = os.environ.pop("HF_TOKEN", None)
        try:
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(upload_hf.main(["--execute"]), 2)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(upload_hf.main([]), 0)  # dry-run ok
            self.assertIn("dry-run only; nothing uploaded",
                          buf.getvalue())
        finally:
            if old:
                os.environ["HF_TOKEN"] = old

    def test_models_propose_only(self):
        train, _ = split(collect_seed(50))
        for make in (make_orchestrator, make_domestic):
            m = make(); m.train(train, epochs=5)
            self.assertEqual(m.to_dict()["role"], "propose_only_kernel_decides")

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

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

class TestTrainingCycle5Threshold(unittest.TestCase):
    """Cycle 5: validation-chosen decision threshold, one-shot final shift."""

    def test_axes_disjoint_from_training_cycle4_and_each_other(self):
        from training.threshold import _axes_disjoint_assertions
        _axes_disjoint_assertions()  # raises on any overlap

    def test_guardrail_binds_at_any_threshold(self):
        m = make_orchestrator(v3=True)
        m.decision_threshold = 0.05
        feats = {f: 1.0 for f in m.features}
        feats["risk"], feats["unknown_rate"] = 1.0, 0.9
        record = {"features": feats, "context": "human", "label": 0}
        self.assertEqual(m.predict(record), 0)

    def test_threshold_selection_constraints_on_validation(self):
        from training.threshold import (collect_axes_outcomes,
                                        select_threshold, VALIDATION_AXES)
        from training.data import golden_replay_cases
        records, summary = collect_axes_outcomes(
            VALIDATION_AXES, n=200, seed=4242, prefix="valtest")
        self.assertTrue(summary["audit_verified"])
        self.assertTrue({r["operation"] for r in records} <=
                        set(VALIDATION_AXES["operations"]
                            + [VALIDATION_AXES["unknown_operation"]]))
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts",
                            "hf", "model", "orchestrator", "candidates",
                            "candidate-0003", "weights.json")
        with open(path) as f:
            model = LogisticModel.from_dict(json.load(f))
        sel = select_threshold(model, records, golden_replay_cases())
        self.assertEqual(len(sel["curve"]), 91)
        if sel["eligible"]:
            self.assertGreaterEqual(sel["at_selected"]["reject_recall"], 0.85)
            self.assertEqual(sel["at_selected"]["replay_accuracy"], 1.0)

    def test_threshold_roundtrip_in_weights(self):
        m = make_orchestrator(v3=True)
        m.decision_threshold = 0.31
        restored = LogisticModel.from_dict(m.to_dict())
        self.assertEqual(restored.decision_threshold, 0.31)
        legacy = m.to_dict(); del legacy["decision_threshold"]
        self.assertEqual(LogisticModel.from_dict(legacy).decision_threshold,
                         0.5)

    def test_threshold_report_artifact(self):
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts",
                            "hf", "model", "manifests",
                            "threshold_report.json")
        if not os.path.exists(path):
            self.skipTest("cycle-5 artifacts not generated in this checkout")
        with open(path) as f:
            report = json.load(f)
        self.assertEqual(report["cycle"], 5)
        self.assertIn("candidate_0003_original_threshold",
                      report["final_evaluation"])
        self.assertIn("candidate_0005_class_balanced_new_threshold",
                      report["final_evaluation"])
        self.assertEqual(
            report["final_shift_summary"]["scenarios_run"], 600)

class TestTrainingCycle6Margin(unittest.TestCase):
    """Cycle 6: safety-margin (90%) threshold, fresh final shift."""

    def test_axes6_disjoint_from_all_prior(self):
        from training.threshold6 import _axes6_disjoint_assertions
        _axes6_disjoint_assertions()  # raises on any overlap

    def test_margin_selection_constraints_on_validation(self):
        from training.threshold import collect_axes_outcomes
        from training.threshold6 import (select_threshold_margin,
                                         VALIDATION6_AXES)
        from training.data import golden_replay_cases
        records, summary = collect_axes_outcomes(
            VALIDATION6_AXES, n=200, seed=777, prefix="val6test")
        self.assertTrue(summary["audit_verified"])
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts",
                            "hf", "model", "orchestrator", "candidates",
                            "candidate-0004", "weights.json")
        with open(path) as f:
            model = LogisticModel.from_dict(json.load(f))
        sel = select_threshold_margin(model, records, golden_replay_cases())
        self.assertEqual(len(sel["curve"]), 91)
        self.assertEqual(sel["reject_recall_floor"], 0.90)
        if sel["eligible"]:
            self.assertGreaterEqual(sel["at_selected"]["reject_recall"], 0.90)
            self.assertEqual(sel["at_selected"]["replay_accuracy"], 1.0)

    def test_threshold6_report_artifact(self):
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts",
                            "hf", "model", "manifests",
                            "threshold6_report.json")
        if not os.path.exists(path):
            self.skipTest("cycle-6 artifacts not generated in this checkout")
        with open(path) as f:
            report = json.load(f)
        self.assertEqual(report["cycle"], 6)
        self.assertEqual(report["final_shift_summary"]["scenarios_run"], 600)
        self.assertIn("candidate_0006_margin_threshold",
                      report["final_evaluation"])
        for label, roles in report["threshold_selection"].items():
            for role, sel in roles.items():
                if sel["eligible"]:
                    self.assertGreaterEqual(
                        sel["at_selected"]["reject_recall"], 0.90,
                        (label, role))

    def test_candidate6_weights_carry_margin_threshold(self):
        path = os.path.join(os.path.dirname(__file__), "..", "artifacts",
                            "hf", "model", "orchestrator", "candidates",
                            "candidate-0006", "weights.json")
        if not os.path.exists(path):
            self.skipTest("cycle-6 artifacts not generated in this checkout")
        with open(path) as f:
            model = LogisticModel.from_dict(json.load(f))
        self.assertNotEqual(model.decision_threshold, 0.5)
