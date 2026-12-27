"""Audit R7 H-04/H-05/M-05: train/serve feature unification.

Adversarial intent: every assertion is an independently computed
expected value, so reverting to the old serve-side computation
(global actor_history/unknown_rate, reversibility=1-risk, constant
1.0 maturity/context/signature, budget cap 1.0, depth/max_depth)
fails these tests.  Training-side values come from the actual
generators (collect_kernel_outcomes) and extract_decisive_features,
not from re-deriving them with the helpers under test alone.
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.categories import Effect, Principal
from uaoxxx.client import ActorKey, enroll_principal, grant_authority, \
    sign_request
from uaoxxx.gateway import OPERATION_REVERSIBILITY
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack

ROOT = os.path.join(os.path.dirname(__file__), "..")


def make_kernel():
    k = Kernel()
    k.shell.context = ContextPack("lab", "lab", ["mock", "mcp"],
                                  ["echo", "read", "write"])
    k.gateway.adapters = k.adapters
    admin_key = ActorKey()
    k.register_principal(Principal("root-admin", "service", None,
                                   admin_key.public_key_hex),
                         genesis=True)
    keys, people = {}, {}
    for pid in ("alice", "bob"):
        keys[pid] = ActorKey()
        people[pid] = enroll_principal(k, admin_key, Principal(
            pid, "agent", f"human-{pid}", keys[pid].public_key_hex))
    auth = {pid: grant_authority(
        k, admin_key, pid, ["echo", "read", "write", "pay", "notify"],
        budget=100.0, max_calls=100, risk_ceiling="R3")
        for pid in people}
    return k, admin_key, keys, people, auth


def submit_echo(k, keys, people, auth, pid, bad_sig=False, cost=0):
    e = Effect(uuid.uuid4().hex, "echo", pid, None, {}, cost, "R1")
    sig = sign_request(keys[pid], e, "mock",
                       deployment_id=k.deployment_id)
    return k.gateway.submit(people[pid], auth[pid], e, "mock",
                            signature_hex="00" * 64 if bad_sig else sig)


class FeatureParityTests(unittest.TestCase):
    def setUp(self):
        (self.k, self.admin_key, self.keys,
         self.people, self.auth) = make_kernel()

    def features(self, pid="alice", operation="echo", adapter="mock",
                 cost=0.0, risk="R1", signature="valid", chain=None,
                 resource=None):
        k = self.k
        e = Effect(uuid.uuid4().hex, operation, pid, resource, {},
                   cost, risk)
        decision = k.policy.evaluate(self.people[pid], self.auth[pid], e)
        sig = sign_request(self.keys[pid], e, adapter,
                           delegation_chain=chain,
                           deployment_id=k.deployment_id)
        if signature == "bad":
            sig = "00" * 64
        elif signature == "none":
            sig = None
        return k.gateway._model_features(
            self.people[pid], self.auth[pid], e, adapter,
            decision.effective_risk, decision, None, chain,
            [self.auth[pid]], signature_hex=sig,
            presented_adapter_name=adapter), e, sig

    def test_actor_history_is_per_actor_not_global(self):
        # alice: 1 executed + 1 denied = 0.5.  bob: 3 executed.
        # The old global computation would give alice 4/5 = 0.8.
        self.assertEqual(submit_echo(
            self.k, self.keys, self.people, self.auth,
            "alice").status, "executed")
        self.assertEqual(submit_echo(
            self.k, self.keys, self.people, self.auth,
            "alice", cost=1000).status, "denied")
        for _ in range(3):
            self.assertEqual(submit_echo(
                self.k, self.keys, self.people, self.auth,
                "bob").status, "executed")
        f, _, _ = self.features("alice")
        self.assertEqual(f["actor_history"], 0.5)
        f, _, _ = self.features("bob")
        self.assertEqual(f["actor_history"], 1.0)

    def test_unknown_rate_is_per_adapter_not_global(self):
        # mock: 5 presented (alice x2, bob x3), 1 non-executed = 0.2.
        # mcp: never presented = 0.0 (old global rate would be > 0).
        submit_echo(self.k, self.keys, self.people, self.auth, "alice")
        submit_echo(self.k, self.keys, self.people, self.auth,
                    "alice", cost=1000)
        for _ in range(3):
            submit_echo(self.k, self.keys, self.people, self.auth, "bob")
        f, _, _ = self.features("alice", adapter="mock")
        self.assertEqual(f["unknown_rate"], 0.2)
        f, _, _ = self.features("alice", adapter="mcp")
        self.assertEqual(f["unknown_rate"], 0.0)

    def test_reversibility_is_table_not_one_minus_risk(self):
        # pay at R3: table 0.0 (1-risk would also be 0 -- use R1
        # declared risk so the formulas disagree: 1-1/3 != 0).
        f, _, _ = self.features(operation="pay", risk="R1")
        self.assertEqual(f["reversibility"], 0.0)
        f, _, _ = self.features(operation="notify", risk="R3")
        self.assertEqual(f["reversibility"], 0.5)
        f, _, _ = self.features(operation="read", risk="R3")
        self.assertEqual(f["reversibility"], 1.0)
        f, _, _ = self.features(operation="destroy", risk="R0")
        self.assertEqual(f["reversibility"], 0.0)

    def test_capability_maturity_reads_inbox_stage(self):
        item = self.k.inbox._items["internal:echo"]
        self.assertEqual(item.stage, "activated")
        f, _, _ = self.features()
        self.assertEqual(f["capability_maturity"], 1.0)
        item.stage = "approved"
        f, _, _ = self.features()
        self.assertEqual(f["capability_maturity"], 0.8)
        item.stage = "proposed"
        f, _, _ = self.features()
        self.assertEqual(f["capability_maturity"], 0.0)

    def test_context_match_reads_context_pack(self):
        f, _, _ = self.features(operation="echo", adapter="mock")
        self.assertEqual(f["context_match"], 1.0)
        f, _, _ = self.features(operation="pay", adapter="mock")
        self.assertEqual(f["context_match"], 0.5)
        f, _, _ = self.features(operation="pay", adapter="company")
        self.assertEqual(f["context_match"], 0.15)

    def test_signature_state_verifies_presented_signature(self):
        from training.kernel_scenarios import extract_decisive_features
        for mode, expected in (("valid", 1.0), ("bad", 0.0),
                               ("none", 0.0)):
            f, e, sig = self.features(signature=mode)
            self.assertEqual(f["signature_state"], expected, mode)
            # Same input through the training extractor must agree.
            t = extract_decisive_features(
                self.k, self.people["alice"], self.auth["alice"], e,
                "mock", sig, None, None)
            self.assertEqual(t["signature_state"], expected, mode)

    def test_budget_ratio_cap_two_and_effective_cost(self):
        # Declared 250 against budget 100: 2.5 capped at 2.0
        # (old serve cap was 1.0).
        f, _, _ = self.features(cost=250.0)
        self.assertEqual(f["budget_ratio"], 2.0)
        f, _, _ = self.features(cost=50.0)
        self.assertEqual(f["budget_ratio"], 0.5)
        # Declared 0 still charges the echo floor 1.0: 1/100.
        f, _, _ = self.features(cost=0.0)
        self.assertEqual(f["budget_ratio"], 0.01)

    def test_depth_ratio_is_depth_over_three(self):
        root = self.auth["alice"]
        f, _, _ = self.features(chain=[root, root])
        self.assertEqual(f["depth_ratio"], round(1 / 3.0, 4))
        f, _, _ = self.features(chain=[root] * 4)
        self.assertEqual(f["depth_ratio"], 1.0)
        f, _, _ = self.features(chain=None)
        self.assertEqual(f["depth_ratio"], 0.0)


class TrainingGeneratorParityTests(unittest.TestCase):
    def test_kernel_scenarios_records_use_canonical_features(self):
        from training.kernel_scenarios import collect_kernel_outcomes
        records, _ = collect_kernel_outcomes(n=40, seed=99, cycle=3)
        self.assertEqual(len(records), 40)
        for r in records:
            f = r["features"]
            # Reversibility from the shared table, not 1-risk.
            self.assertEqual(
                f["reversibility"],
                OPERATION_REVERSIBILITY.get(r["operation"], 0.0),
                r["operation"])
            # Maturity from the real inbox: built-ins are matured
            # to activated in scenario setup; the unknown operation
            # has no capability at all.  A random scenario axis
            # (the old computation) would produce .2/.4/.6/.8 here.
            if r["operation"] == "destroy":
                self.assertEqual(f["capability_maturity"], 0.0)
            else:
                self.assertEqual(f["capability_maturity"], 1.0,
                                 r["operation"])
            self.assertLessEqual(f["budget_ratio"], 2.0)
            self.assertIn(f["depth_ratio"], (0.0, round(1 / 3.0, 4)))
            self.assertIn(f["context_match"], (1.0, 0.5, 0.15))
            self.assertIn(f["signature_state"], (0.0, 1.0))


class BenchmarkBudgetTests(unittest.TestCase):
    def test_benchmark_runs_past_old_budget_exhaustion(self):
        # M-05: n=1001 failed before the fix (default budget 1000,
        # effective-cost floor 1.0 per echo).
        spec = importlib.util.spec_from_file_location(
            "benchmark", os.path.join(ROOT, "scripts", "benchmark.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            mod.main(1001)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["sample_n"], 1001)
        self.assertTrue(out["audit_ok"])
        # Stage 3 D4: the 1001st decision prunes one at the cap and
        # that deletion is itself an audited decision (+1 entry).
        self.assertEqual(out["audit_entries"], 2007)


if __name__ == "__main__":
    unittest.main()
