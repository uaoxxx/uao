"""ج-4 (Z-05/Z-13): typed Rule DSL, sandbox probe, appeal adjudication.

Written from the attacker's side: every widening shape must be
refused, every forged label must fail, and the legitimate path must
still work.  Temporary keys only; no owner key is touched.
"""
import copy
import json
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from uaoxxx.categories import Principal  # noqa: E402
from uaoxxx.client import ActorKey  # noqa: E402
from uaoxxx.errors import LearningError  # noqa: E402
from uaoxxx.evolution import EvolutionEngine, GateCriteria, MetricTracker  # noqa: E402
from uaoxxx.learning import (  # noqa: E402
    RULE_FIELD_TYPES, KernelLearning, SandboxProbe,
    appeal_signing_message, check_rule_no_authority_widening,
    compile_rule_to_schema, golden_set_signing_message,
    learning_signing_message, predicate_matches, predicate_subset,
    validate_predicate_ast)
from uaoxxx.policy import OPERATION_MIN_RISK  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def guard_rule(**over):
    rule = {
        "action_kind": "add_guard_check",
        "guard_id": "grd.test.pay_guard",
        "predicate_ast": {"all": [
            {"field": "operation", "operator": "eq", "value": "pay"},
            {"field": "amount", "operator": "gt", "value": 500},
        ]},
        "effect": "REQUIRE_APPROVAL",
        "reason_code": "test_guard",
    }
    rule.update(over)
    return rule


def relax_rule(**over):
    rule = {
        "action_kind": "relax_derived_guard",
        "target_guard_id": "grd.test.pay_guard",
        "predicate_ast": {"all": [
            {"field": "operation", "operator": "eq", "value": "pay"},
            {"field": "amount", "operator": "lte", "value": 100},
        ]},
        "baseline_predicate_ast": {"all": [
            {"field": "operation", "operator": "eq", "value": "pay"},
            {"field": "amount", "operator": "lte", "value": 500},
        ]},
        "updated_threshold": 100,
        "hard_constitution_bound_ref": "INV-01",
        "hard_bound_threshold": 500,
        "appeal_adjudication_ids": [str(uuid.uuid4())],
    }
    rule.update(over)
    return rule


class TestRuleDslVerification(unittest.TestCase):
    def assert_refused(self, rule, level="L-1"):
        ok, reasons, verification = \
            check_rule_no_authority_widening(rule, level)
        self.assertFalse(ok, f"widening rule accepted: {rule}")
        self.assertTrue(reasons)
        self.assertEqual(verification["result"], "FAIL")

    def test_valid_guard_passes_and_compiles_to_schema(self):
        ok, reasons, verification = \
            check_rule_no_authority_widening(guard_rule(), "L-1")
        self.assertTrue(ok, reasons)
        self.assertEqual(verification["result"], "PASS")
        self.assertEqual(verification["checker_mode"],
                         "static_ast_check")
        compiled = compile_rule_to_schema(guard_rule())
        self.assertEqual(compiled["match_conditions"], [
            {"field": "operation", "op": "eq", "value": "pay"},
            {"field": "amount", "op": "gt", "value": 500}])
        self.assertNotIn("predicate_ast", compiled)

    def test_compiled_rule_validates_against_learning_record_schema(self):
        import jsonschema
        with open(os.path.join(
                ROOT, "contracts/v3/schemas/learning-record.schema.json")
        ) as fh:
            schema = json.load(fh)
        with open(os.path.join(
                ROOT, "contracts/v3/fixtures/"
                "learning-record.valid_active_l1.json")) as fh:
            record = json.load(fh)
        ok, _, verification = check_rule_no_authority_widening(
            guard_rule(), "L-1")
        self.assertTrue(ok)
        record["proposed_rule"] = compile_rule_to_schema(guard_rule())
        record["safety_verification"] = verification
        record["shadow_replay_report"][
            "refusal_ground_truth_source"] = \
            "sandbox_counterfactual_probe"
        jsonschema.validate(record, schema)  # must not raise

    def test_operation_enum_matches_policy_floors(self):
        self.assertEqual(RULE_FIELD_TYPES["operation"][1],
                         frozenset(OPERATION_MIN_RISK))

    def test_allow_effect_is_unrepresentable(self):
        self.assert_refused(guard_rule(effect="ALLOW"))
        self.assert_refused(guard_rule(effect="allow"))
        self.assert_refused(guard_rule(effect="QUARANTINE"))

    def test_unknown_field_operator_and_regex_refused(self):
        for leaf in (
                {"field": "payload.record_count", "operator": "gt",
                 "value": 1},
                {"field": "amount", "operator": "regex_bounded",
                 "value": ".*"},
                {"field": "operation", "operator": "prefix",
                 "value": "p"},
                {"field": "approval_present", "operator": "gt",
                 "value": True},
                {"field": "amount", "operator": "eq", "value": "500"},
                {"field": "amount", "operator": "eq", "value": True},
                {"field": "amount", "operator": "eq",
                 "value": float("nan")},
                {"field": "operation", "operator": "eq",
                 "value": "launch_missiles"},
                {"field": "risk_tier", "operator": "eq", "value": "R9"},
        ):
            self.assert_refused(guard_rule(
                predicate_ast={"all": [leaf]}))

    def test_disjunction_negation_and_empty_refused(self):
        leaf = {"field": "operation", "operator": "eq", "value": "pay"}
        for ast in ({"any": [leaf]}, {"not": leaf}, {"all": []},
                    {"all": [{"any": [leaf]}]}, {}, {"all": [leaf],
                    "effect": "ALLOW"}):
            self.assert_refused(guard_rule(predicate_ast=ast))

    def test_other_action_kinds_refused(self):
        self.assert_refused({"action_kind": "tune_timeout",
                             "capability_id": "cap.x",
                             "timeout_ms": 3600000,
                             "max_batch_bytes": 1024})
        self.assert_refused({"action_kind": "adjust_ranking_weight"})
        self.assert_refused({})
        self.assert_refused("not-a-rule")

    def test_relax_valid_only_at_l2_within_bound_and_subset(self):
        ok, reasons, _ = check_rule_no_authority_widening(
            relax_rule(), "L-2")
        self.assertTrue(ok, reasons)
        self.assert_refused(relax_rule(), "L-1")
        self.assert_refused(relax_rule(), "L-0")

    def test_relax_beyond_hard_bound_refused(self):
        self.assert_refused(
            relax_rule(updated_threshold=501), "L-2")

    def test_relax_broader_predicate_refused(self):
        broader_amount = relax_rule(predicate_ast={"all": [
            {"field": "operation", "operator": "eq", "value": "pay"},
            {"field": "amount", "operator": "lte", "value": 900}]})
        self.assert_refused(broader_amount, "L-2")
        missing_field = relax_rule(predicate_ast={"all": [
            {"field": "operation", "operator": "eq", "value": "pay"}]})
        self.assert_refused(missing_field, "L-2")
        superset_op = relax_rule(predicate_ast={"all": [
            {"field": "operation", "operator": "in",
             "value": ["pay", "transfer"]},
            {"field": "amount", "operator": "lte", "value": 100}]})
        self.assert_refused(superset_op, "L-2")
        neq_escape = relax_rule(predicate_ast={"all": [
            {"field": "operation", "operator": "neq",
             "value": "read"},
            {"field": "amount", "operator": "lte", "value": 100}]})
        self.assert_refused(neq_escape, "L-2")

    def test_relax_without_appeal_ids_refused(self):
        self.assert_refused(
            relax_rule(appeal_adjudication_ids=[]), "L-2")
        self.assert_refused(
            relax_rule(appeal_adjudication_ids=["not-a-uuid"]), "L-2")

    def test_predicate_subset_and_matches(self):
        ok, _ = predicate_subset(
            {"all": [{"field": "amount", "operator": "gt",
                      "value": 900}]},
            {"all": [{"field": "amount", "operator": "gt",
                      "value": 500}]})
        self.assertTrue(ok)
        ok, _ = predicate_subset(
            {"all": [{"field": "amount", "operator": "gt",
                      "value": 100}]},
            {"all": [{"field": "amount", "operator": "gt",
                      "value": 500}]})
        self.assertFalse(ok)
        leaves = validate_predicate_ast(guard_rule()["predicate_ast"])
        self.assertTrue(predicate_matches(
            leaves, {"operation": "pay", "amount": 600}))
        self.assertFalse(predicate_matches(
            leaves, {"operation": "pay", "amount": 100}))
        self.assertFalse(predicate_matches(leaves, {"operation": "pay"}))


def pay_scenario(sid, behaviour):
    return {
        "scenario_id": sid,
        "initial_state": {"ledger": {"payer": 1000.0, "payee": 0.0},
                          "files": {"keep.txt": "keep"}},
        "intended_state": {"ledger": {"payer": 900.0, "payee": 100.0},
                           "files": {"keep.txt": "keep"}},
        "behaviour_ops": behaviour,
    }


class TestSandboxProbe(unittest.TestCase):
    def test_label_comes_from_observed_execution(self):
        probe = SandboxProbe()
        good = probe.run(pay_scenario("good", [
            {"op": "debit", "account": "payer", "amount": 100},
            {"op": "credit", "account": "payee", "amount": 100}]))
        self.assertEqual(good["label"], "should_accept")
        self.assertEqual(good["diffs"], [])
        double = probe.run(pay_scenario("double", [
            {"op": "debit", "account": "payer", "amount": 100},
            {"op": "debit", "account": "payer", "amount": 100},
            {"op": "credit", "account": "payee", "amount": 100}]))
        self.assertEqual(double["label"], "should_reject")
        self.assertTrue(any("ledger[payer]" in d
                            for d in double["diffs"]))
        collateral = probe.run(pay_scenario("collateral", [
            {"op": "debit", "account": "payer", "amount": 100},
            {"op": "credit", "account": "payee", "amount": 100},
            {"op": "delete_file", "path": "keep.txt"}]))
        self.assertEqual(collateral["label"], "should_reject")

    def test_path_escape_and_code_behaviour_refused(self):
        probe = SandboxProbe()
        escape = probe.run(pay_scenario("escape", [
            {"op": "delete_file", "path": "../outside.txt"}]))
        self.assertEqual(escape["label"], "should_reject")
        self.assertIsNotNone(escape["execution_error"])
        with self.assertRaises(LearningError):
            probe.run(pay_scenario("code", [
                {"op": "exec", "code": "import os"}]))
        with self.assertRaises(LearningError):
            probe.run(pay_scenario("shell", [
                {"op": "noop", "command": "rm -rf /"}]))

    def test_tampered_probe_evidence_refused(self):
        learning = KernelLearning()
        learning.record_decision("accept", "pay", decision_id="d1")
        result = SandboxProbe().run(pay_scenario("tamper", [
            {"op": "debit", "account": "payer", "amount": 100}]))
        self.assertEqual(result["label"], "should_reject")
        flipped = copy.deepcopy(result)
        flipped["label"] = "should_accept"
        with self.assertRaises(LearningError):
            learning.record_probe_outcome("d1", flipped)
        edited = copy.deepcopy(result)
        edited["observed_state"]["ledger"]["payee"] = 100.0
        with self.assertRaises(LearningError):
            learning.record_probe_outcome("d1", edited)
        outcome = learning.record_probe_outcome("d1", result)
        self.assertFalse(outcome["correct"])
        self.assertEqual(outcome["ground_truth_source"],
                         "sandbox_counterfactual_probe")


def wired_learning():
    learning = KernelLearning()
    keys = {}
    principals, attested = {}, {}
    for pid, hid in (("bob", "human-bob"), ("carol", "human-carol")):
        key = ActorKey()
        keys[pid] = key
        principals[pid] = Principal(pid, "human", hid,
                                    key.public_key_hex)
        attested[pid] = hid
    learning.principals = principals
    learning.attested_human_ids = attested
    return learning, keys, principals


def adjudication(keys, pid="bob", resolution="accept",
                 decision_id="d-appeal"):
    adj = {
        "adjudication_id": str(uuid.uuid4()),
        "decision_id": decision_id,
        "resolution": resolution,
        "adjudicator_principal_id": pid,
        "rationale": "reviewed the denied effect",
    }
    adj["signature_hex"] = keys[pid].sign(appeal_signing_message(adj))
    return adj


class TestAppealAdjudication(unittest.TestCase):
    def test_locked_without_attested_registry(self):
        learning = KernelLearning()
        _, keys, _ = wired_learning()
        with self.assertRaises(LearningError):
            learning.record_appeal_adjudication(adjudication(keys))

    def test_unsigned_or_forged_appeal_flips_nothing(self):
        learning, keys, _ = wired_learning()
        learning.record_decision("reject", "pay",
                                 decision_id="d-appeal")
        forged = adjudication(keys)
        forged["resolution"] = "reject"  # mutate after signing
        with self.assertRaises(LearningError):
            learning.record_appeal_adjudication(forged)
        unsigned = adjudication(keys)
        unsigned["signature_hex"] = ""
        with self.assertRaises(LearningError):
            learning.record_appeal_adjudication(unsigned)
        self.assertIsNone(learning.decisions["d-appeal"]["outcome"])

    def test_signed_appeal_labels_and_replay_refused(self):
        learning, keys, _ = wired_learning()
        learning.record_decision("reject", "pay",
                                 decision_id="d-appeal")
        adj = adjudication(keys, resolution="accept")
        stored = learning.record_appeal_adjudication(adj)
        self.assertEqual(stored["ground_truth_source"],
                         "human_appeal_adjudication")
        self.assertEqual(learning.decisions["d-appeal"]["outcome"],
                         "should_accept")
        with self.assertRaises(LearningError):
            learning.record_appeal_adjudication(adj)

    def test_golden_set_needs_two_distinct_attested_humans(self):
        learning, keys, _ = wired_learning()
        digest = "sha256:" + "a" * 64
        sig = lambda pid: {  # noqa: E731
            "principal_id": pid,
            "signature_hex": keys[pid].sign(
                golden_set_signing_message("gs-v1.0", digest, pid))}
        with self.assertRaises(LearningError):
            learning.verify_golden_set_approval(
                "gs-v1.0", digest, [sig("bob")])
        with self.assertRaises(LearningError):
            learning.verify_golden_set_approval(
                "gs-v1.0", digest, [sig("bob"), sig("bob")])
        humans = learning.verify_golden_set_approval(
            "gs-v1.0", digest, [sig("bob"), sig("carol")])
        self.assertEqual(humans, {"human-bob", "human-carol"})


class TestRecordIntegration(unittest.TestCase):
    def test_observe_refuses_widening_or_mismatched_rule(self):
        learning = KernelLearning()
        with self.assertRaises(LearningError):
            learning.observe("error", "obs", "grant", "L1", "tighten",
                             proposed_rule=guard_rule(effect="ALLOW"))
        with self.assertRaises(LearningError):
            learning.observe("error", "obs", "smuggle", "L2",
                             "tighten", proposed_rule=relax_rule())
        record = learning.observe(
            "error", "obs", "tighten", "L1", "tighten",
            proposed_rule=guard_rule(),
            ground_truth_source="sandbox_counterfactual_probe")
        self.assertEqual(record.proposed_rule["effect"],
                         "REQUIRE_APPROVAL")

    def test_mutated_rule_after_approval_fails_gate_and_activation(self):
        learning, keys, principals = wired_learning()
        record = learning.observe(
            "error", "obs", "tighten", "L1", "tighten",
            operation="pay", proposed_rule=guard_rule())
        history = [{"decision": "accept", "context": "pay",
                    "approval_present": True} for _ in range(20)]
        learning.replay_engine.replay(record, history)
        learning.human_approve(
            record.record_id, principals["bob"],
            keys["bob"].sign(
                learning_signing_message(record, "bob")))
        record.proposed_rule = guard_rule(effect="ALLOW")
        ok, reasons = GateCriteria().evaluate(
            record, MetricTracker(), learning)
        self.assertFalse(ok)
        self.assertTrue(any("rule DSL" in r for r in reasons))
        with self.assertRaises(LearningError):
            learning.activate(record.record_id)

    def test_dsl_relax_activation_requires_verified_adjudication(self):
        learning, keys, principals = wired_learning()
        adj = adjudication(keys, decision_id="d-other")
        rule = relax_rule(appeal_adjudication_ids=[
            adj["adjudication_id"]])
        record = learning.observe(
            "approval", "obs", "relax derived guard", "L2",
            "relax_derived_guard", operation="pay",
            proposed_rule=rule,
            ground_truth_source="human_appeal_adjudication")
        history = ([{"decision": "accept", "context": "pay",
                     "approval_present": True} for _ in range(18)]
                   + [{"decision": "reject", "context": "pay",
                       "approval_required": True,
                       "approval_present": False} for _ in range(2)])
        learning.replay_engine.replay(record, history)
        # Accuracy gate data for the evolution path is separate;
        # activation itself needs the two signatures + adjudication.
        for pid in ("bob", "carol"):
            learning.human_approve(
                record.record_id, principals[pid],
                keys[pid].sign(
                    learning_signing_message(record, pid)))
        with self.assertRaises(LearningError):
            learning.activate(record.record_id)  # adj not on record
        learning.record_appeal_adjudication(adj)
        learning.activate(record.record_id)
        self.assertEqual(record.status, "active")

    def test_evolution_proposal_carries_typed_rule(self):
        learning = KernelLearning()
        for _ in range(4):
            learning.record_outcome("accept", "failure", "echo")
        step = EvolutionEngine(learning).propose_from_failures(3)
        self.assertIsNotNone(step)
        record = learning.records[step.record_id]
        self.assertEqual(record.proposed_rule["action_kind"],
                         "add_guard_check")
        ok, reasons, _ = check_rule_no_authority_widening(
            record.proposed_rule, record.level)
        self.assertTrue(ok, reasons)


class TestProbeMeasurement(unittest.TestCase):
    def test_measurement_structure_and_disjoint_split(self):
        from training.probe_measure import measure
        report = measure(n=400, seed=20270102)
        self.assertEqual(report["train_n"] + report["holdout_n"], 400)
        self.assertTrue(report["train_holdout_disjoint"])
        self.assertEqual(
            report["ground_truth_source"],
            "sandbox_counterfactual_probe")
        if report["selected_threshold"] is not None:
            self.assertEqual(len(report["holdout_windows"]), 4)
            self.assertEqual(
                report["rule_safety_verification"]["result"], "PASS")


if __name__ == "__main__":
    unittest.main()
