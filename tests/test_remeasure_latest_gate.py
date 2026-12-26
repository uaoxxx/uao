"""Cycles 4-6 re-measurement + latest gate (owner directive
2026-12-26, sections 1-2).

Invariant under test: ``latest`` is announced only if a bundle
passed the composite declared promotion gate in the signed
re-measurement report.  With no passing bundle there is no
``latest/`` at all, the signed record declares no approved latest,
and the runtime is in rules mode because there are no published
latest weights (not because a published latest was gate-rejected),
with no owner override able to change that.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from training.remeasure import (SETS, fix_operation_known,  # noqa: E402
                                kernel_policy_known_operations)
from training.signing import (load_pinned_public_key,  # noqa: E402
                              verify_signed_dict)
from uaoxxx.models import load_model_bundle  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
MODEL = os.path.join(ROOT, "artifacts", "hf", "model")
MANIFESTS = os.path.join(MODEL, "manifests")


def load_json(*parts):
    with open(os.path.join(*parts)) as f:
        return json.load(f)


class TestOperationKnownFromKernelPolicy(unittest.TestCase):
    def test_onboarded_known_unknown_stays_unknown(self):
        for name, spec in SETS.items():
            known = kernel_policy_known_operations(spec["onboarded"])
            for op in spec["onboarded"]:
                self.assertIn(op, known, (name, op))
            if spec["unknown_operation"]:
                self.assertNotIn(spec["unknown_operation"], known,
                                 (name, spec["unknown_operation"]))

    def test_fix_does_not_mutate_raw_records(self):
        raw = [{"id": "x", "operation": "vaccinate",
                "features": {"operation_known": 0.0}, "label": 1},
               {"id": "y", "operation": "incinerate",
                "features": {"operation_known": 0.0}, "label": 0}]
        fixed, info = fix_operation_known(
            raw, SETS["shift6"]["onboarded"])
        self.assertEqual(raw[0]["features"]["operation_known"], 0.0)
        self.assertEqual(fixed[0]["features"]["operation_known"], 1.0)
        self.assertEqual(fixed[1]["features"]["operation_known"], 0.0)
        self.assertEqual(info["operation_known_changed"], 1)


class TestLatestOnlyIfGatePassed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = load_json(MANIFESTS,
                               "remeasure_4_6_report.json")
        cls.promo = load_json(MANIFESTS, "promotion.json")
        cls.pinned = load_pinned_public_key(
            path=os.path.join(MANIFESTS, "pinned_public_key.json"))

    def test_report_signed_and_old_reports_superseded(self):
        self.assertTrue(verify_signed_dict(
            self.report, pinned_public_key_hex=self.pinned))
        for name in ("shift_report.json", "threshold_report.json",
                     "threshold6_report.json",
                     "evaluation_report.json"):
            old = load_json(MANIFESTS, name)
            self.assertEqual(
                old["superseded_by"],
                "manifests/remeasure_4_6_report.json", name)

    def test_latest_announced_only_if_gate_passed(self):
        passing = self.report["gate_passing_candidates"]
        latest_present = any(
            os.path.exists(os.path.join(MODEL, role, "latest",
                                        "weights.json"))
            for role in ("orchestrator", "domestic_model"))
        if latest_present:
            self.assertTrue(passing,
                            "latest announced without a gate pass")
            self.assertEqual(self.promo["latest_status"], "approved")
            self.assertIn(self.promo["candidate"], passing)
            self.assertTrue(
                self.report["promotion_gate"]
                [self.promo["candidate"]]["passed"])
        else:
            self.assertEqual(passing, [])
            self.assertEqual(self.promo["latest_status"],
                             "none_approved")
            self.assertIsNone(self.promo["candidate"])
            for candidate, gate in self.report[
                    "promotion_gate"].items():
                self.assertFalse(gate["passed"], candidate)

    def test_runtime_rules_reason_is_no_published_latest(self):
        bundle = load_model_bundle(MODEL)
        if self.report["gate_passing_candidates"]:
            self.assertEqual(bundle.mode, "weights", bundle.reason)
        else:
            self.assertEqual(bundle.mode, "rules", bundle.reason)
            self.assertIn("no published latest weights",
                          bundle.reason)
            self.assertNotIn("gate-rejected", bundle.reason)
            self.assertEqual(bundle.promotion_gate,
                             "no_latest_approved")
            os.environ["UAOXXX_MODEL_OWNER_OVERRIDE"] = "1"
            try:
                bundle = load_model_bundle(MODEL)
            finally:
                del os.environ["UAOXXX_MODEL_OWNER_OVERRIDE"]
            self.assertEqual(bundle.mode, "rules", bundle.reason)
            self.assertFalse(bundle.owner_override)


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
