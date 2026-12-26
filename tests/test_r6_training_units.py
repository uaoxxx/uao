"""Light unit tests for the decision-producing training code
(audit R6 M-15: remeasure.py / threshold6.py / shift.py were the
least-covered code despite producing the signed no-latest decision).

Pure functions and tiny synthetic records only -- no dataset loads,
no retraining, no scenario collection (build_report takes ~67s and
is deliberately not exercised here). Run:
    PYTHONPATH=src:. .venv/bin/python -m unittest \
        tests.test_r6_training_units
"""
from __future__ import annotations
import copy
import unittest

from training import remeasure, shift, threshold, threshold6
from training.models import LogisticModel


def _model(weight=4.0, bias=0.0, threshold_value=0.5):
    m = LogisticModel("unit", ["risk"])
    m.weights = {"risk": weight}
    m.bias = bias
    m.decision_threshold = threshold_value
    return m


def _records():
    # score = sigmoid(4*risk): risk 1 -> ~0.982, risk 0 -> 0.5,
    # risk -1 -> ~0.018. Labels follow risk>0 for a separable set.
    return [{"features": {"risk": r, "unknown_rate": 0.0},
             "label": 1 if r > 0 else 0, "context": "unit"}
            for r in (1.0, 0.5, -0.5, -1.0)]


class TestRemeasurePure(unittest.TestCase):
    def test_class_weight_balances(self):
        records = [{"label": 1}] * 3 + [{"label": 0}]
        self.assertEqual(remeasure._class_weight(records),
                         {1: round(4 / 6, 4), 0: 2.0})

    def test_adopted_domestic_rule(self):
        base = {"eligible": True, "selected_threshold": 0.3,
                "validation_balanced_gain_points": 2.0}
        sel = {"domestic_model": dict(base), "orchestrator": dict(base)}
        self.assertEqual(remeasure._adopted(sel, "domestic_model"), 0.3)
        self.assertEqual(remeasure._adopted(sel, "orchestrator"), 0.3)
        # Domestic: gain < +1.0 point or ineligible -> keep 0.5.
        sel["domestic_model"]["validation_balanced_gain_points"] = 0.9
        self.assertEqual(remeasure._adopted(sel, "domestic_model"), 0.5)
        sel["domestic_model"].update(
            validation_balanced_gain_points=5.0, eligible=False)
        self.assertEqual(remeasure._adopted(sel, "domestic_model"), 0.5)
        # Orchestrator has no adoption gate.
        sel["orchestrator"].update(eligible=False,
                                   validation_balanced_gain_points=0.0)
        self.assertEqual(remeasure._adopted(sel, "orchestrator"), 0.3)

    def test_old_side_and_diff(self):
        self.assertIsNone(remeasure._old_side(None))
        self.assertIsNone(remeasure._old_side({}))
        old = remeasure._old_side({
            "decision_threshold": 0.26,
            "shift": {"accuracy": 0.7},
            "shift_balanced": {"balanced_accuracy": 0.65,
                               "accept_recall": 0.6,
                               "reject_recall": 0.7},
            "replay": {"accuracy": 1.0}, "monotonic_passed": True})
        self.assertEqual(old["headline_accuracy"], 0.7)
        new = {"headline": {"accuracy": 0.75},
               "balanced": {"balanced_accuracy": 0.65,
                            "accept_recall": None,
                            "reject_recall": 0.8},
               "replay": {"accuracy": 1.0}}
        diff = remeasure._diff(new, old)
        self.assertEqual(diff["headline_accuracy"], 0.05)
        self.assertEqual(diff["balanced_accuracy"], 0.0)
        self.assertIsNone(diff["accept_recall"])  # None propagates
        self.assertEqual(diff["reject_recall"], 0.1)
        self.assertIsNone(remeasure._diff(new, None))

    def test_with_threshold_does_not_mutate_original(self):
        m = _model()
        m2 = remeasure._with_threshold(m, 0.26)
        self.assertEqual(m.decision_threshold, 0.5)
        self.assertEqual(m2.decision_threshold, 0.26)
        m2.weights["risk"] = 99.0
        self.assertEqual(m.weights["risk"], 4.0)

    def test_cycle_floors_pass_and_fail(self):
        def side(bal, acc_recall, rej_recall, mono=0, replay=1.0):
            return {"balanced": {"balanced_accuracy": bal,
                                 "accept_recall": acc_recall,
                                 "reject_recall": rej_recall},
                    "monotonic_violations": mono,
                    "replay": {"accuracy": replay}}
        ok = {"orchestrator": side(0.8, 0.7, 0.9),
              "domestic_model": side(0.74, 0.6, 0.88)}
        result = remeasure._cycle_floors(ok, 0.75)
        self.assertTrue(result["passed"], result["checks"])
        # The regression-points entry is a number, not a check: a
        # negative value alone must not flip `passed`.
        self.assertEqual(
            result["checks"]["domestic_regression_points_vs_"
                           "candidate_0003_original"], -1.0)
        bad = copy.deepcopy(ok)
        bad["orchestrator"]["balanced"]["reject_recall"] = 0.84
        self.assertFalse(remeasure._cycle_floors(bad, 0.75)["passed"])
        bad2 = copy.deepcopy(ok)
        bad2["domestic_model"]["balanced"]["balanced_accuracy"] = 0.72
        self.assertFalse(remeasure._cycle_floors(bad2, 0.75)["passed"])

    def test_fix_operation_known_recomputes_and_preserves_raw(self):
        records = [
            {"operation": "read",      # in kernel policy registry
             "features": {"operation_known": 0.0}, "label": 1},
            {"operation": "vaporize",  # unknown to the kernel
             "features": {"operation_known": 1.0}, "label": 0},
            {"features": {"operation_known": 0.0}, "label": 0},
        ]
        raw = copy.deepcopy(records)
        fixed, info = remeasure.fix_operation_known(records, [])
        self.assertEqual(records, raw)  # raw never mutated
        self.assertEqual([r["features"]["operation_known"]
                          for r in fixed], [1.0, 0.0, 0.0])
        self.assertEqual(info["operation_known_changed"], 2)
        self.assertIn("read", info["known_operations"])
        self.assertNotIn("vaporize", info["known_operations"])


class TestThresholdSelection(unittest.TestCase):
    def test_threshold_curve_shape_and_monotone_reject_recall(self):
        curve = threshold.threshold_curve(_model(), _records(),
                                          _records())
        self.assertEqual(len(curve), 91)  # 0.05..0.95 step 0.01
        self.assertEqual(curve[0]["threshold"], 0.05)
        self.assertEqual(curve[-1]["threshold"], 0.95)
        recalls = [c["reject_recall"] for c in curve]
        self.assertEqual(recalls, sorted(recalls))  # non-decreasing

    def test_select_threshold_margin_respects_floor(self):
        # Perfectly separable: some threshold reaches balanced 1.0
        # with reject_recall 1.0, so the margin rule must find it.
        sel = threshold6.select_threshold_margin(
            _model(), _records(), _records(), floor=0.90)
        self.assertTrue(sel["eligible"])
        self.assertEqual(sel["at_selected"]["balanced_accuracy"], 1.0)
        self.assertGreaterEqual(sel["at_selected"]["reject_recall"],
                                0.90)
        self.assertEqual(sel["reject_recall_floor"], 0.90)

    def test_select_threshold_margin_ineligible_keeps_half(self):
        sel = threshold6.select_threshold_margin(
            _model(), _records(), _records(), floor=1.01)
        self.assertFalse(sel["eligible"])
        self.assertEqual(sel["selected_threshold"], 0.5)

    def test_select_threshold_cycle5_floor(self):
        sel = threshold.select_threshold(_model(), _records(),
                                         _records())
        self.assertTrue(sel["eligible"])
        self.assertGreaterEqual(sel["at_selected"]["reject_recall"],
                                0.85)

    def test_axes6_disjoint_from_all_prior_axes(self):
        # Raises AssertionError on any overlap with training /
        # cycle-4 / cycle-5 axes or between validation6/final6.
        threshold6._axes6_disjoint_assertions()


class TestShiftPure(unittest.TestCase):
    def test_shift_axes_disjoint_from_training_axes(self):
        from training.data import CONTEXTS
        from training.kernel_scenarios import OPERATIONS
        self.assertFalse(set(shift.NEW_OPERATIONS) & set(OPERATIONS))
        self.assertFalse(set(shift.RECORD_CONTEXTS) & set(CONTEXTS))
        shell_names = {c.name for c in shift.SHIFT_CONTEXTS}
        self.assertEqual(len(shell_names), len(shift.SHIFT_CONTEXTS))
        for ctx in shift.SHIFT_CONTEXTS:
            self.assertTrue(set(ctx.operations)
                            <= set(shift.NEW_OPERATIONS))
        self.assertEqual(set(shift.REVERSIBILITY_SHIFT),
                         set(shift.NEW_OPERATIONS) | {"purge"})

    def test_shift_side_reports_metrics(self):
        side = shift._shift_side(_model(), _records(), _records())
        self.assertEqual(side["shift"]["accuracy"], 1.0)
        self.assertEqual(side["shift_balanced"]["balanced_accuracy"],
                         1.0)
        self.assertEqual(side["replay"]["accuracy"], 1.0)
        self.assertIn("distinct_feature_vectors", side["replay"])


if __name__ == "__main__":
    unittest.main()
