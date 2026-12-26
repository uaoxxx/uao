import inspect, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from training.data import (FEATURES, FEATURES_V3, DECISIVE_FEATURES,
                           FEATURE_PROVENANCE, golden_replay_cases)
from training.kernel_scenarios import (collect_kernel_outcomes,
                                       extract_decisive_features)
from training.models import make_orchestrator, make_domestic
from training.pipeline import PROMOTION_THRESHOLD, _promotion_verdict

FORBIDDEN = ("label", "outcome", "status", "reason", "executed", "denied",
             "reconciliation", "audit")

class TestDecisiveFeaturesNoLeakage(unittest.TestCase):
    def test_every_feature_documented_pre_decision(self):
        self.assertEqual(set(FEATURE_PROVENANCE), set(FEATURES_V3))
        for name, meta in FEATURE_PROVENANCE.items():
            self.assertEqual(meta["timing"], "pre_decision", name)
            self.assertTrue(meta["source"], name)

    def test_no_outcome_derived_feature_names(self):
        for name in FEATURES_V3:
            for bad in FORBIDDEN:
                self.assertNotIn(bad, name)

    def test_extractor_takes_no_outcome_arguments(self):
        params = set(inspect.signature(extract_decisive_features).parameters)
        self.assertFalse(params & {"label", "outcome", "status", "reason",
                                   "result", "audit_events"})

    def test_records_carry_all_v3_features_and_they_vary(self):
        records, summary = collect_kernel_outcomes(n=150, seed=7, cycle=3)
        self.assertTrue(summary["audit_verified"])
        for r in records:
            self.assertTrue(set(FEATURES_V3) <= set(r["features"]))
        for feat in ("signature_state", "approval_usable",
                     "authority_covers_operation", "delegation_valid"):
            self.assertGreater(len({r["features"][feat] for r in records}), 1, feat)

    def test_replay_cases_have_decisive_features(self):
        for r in golden_replay_cases():
            self.assertTrue(set(FEATURES_V3) <= set(r["features"]))

    def test_v3_models_use_expanded_features_legacy_unchanged(self):
        self.assertEqual(make_orchestrator().features, FEATURES)
        self.assertEqual(make_orchestrator(v3=True).features, FEATURES_V3)
        self.assertTrue(set(DECISIVE_FEATURES) &
                        set(make_domestic(v3=True).features))

class TestPromotionThreshold(unittest.TestCase):
    def _eval(self, mono=True, replay=1.0):
        return {"monotonic_safety": {"orchestrator": {"passed": mono},
                                     "domestic_model": {"passed": mono}},
                "replay": {"orchestrator": {"accuracy": replay},
                           "domestic_model": {"accuracy": replay}}}

    def test_threshold_declared_before_results(self):
        self.assertEqual(PROMOTION_THRESHOLD["min_delta_points"], 3.0)
        self.assertIn("before", PROMOTION_THRESHOLD["declared"])

    def test_verdict_requires_delta_and_safety(self):
        comp = {"held_out_accuracy_delta": {"orchestrator": 0.05,
                                            "domestic_model": 0.04}}
        self.assertTrue(_promotion_verdict(comp, self._eval())
                        ["recommend_promotion"])
        small = {"held_out_accuracy_delta": {"orchestrator": 0.01,
                                             "domestic_model": 0.01}}
        self.assertFalse(_promotion_verdict(small, self._eval())
                         ["recommend_promotion"])
        regress = {"held_out_accuracy_delta": {"orchestrator": 0.09,
                                               "domestic_model": -0.01}}
        self.assertFalse(_promotion_verdict(regress, self._eval())
                         ["recommend_promotion"])
        self.assertFalse(_promotion_verdict(comp, self._eval(mono=False))
                         ["recommend_promotion"])
        self.assertFalse(_promotion_verdict(comp, self._eval(replay=0.95))
                         ["recommend_promotion"])

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
