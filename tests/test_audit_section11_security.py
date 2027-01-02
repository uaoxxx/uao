"""Audit edition 6, section 11 -- security group.

N-01/N-03 were fixed after 341aa48 (415439e/c36dd22) and are
covered by test_audit_n01_egress.py / test_directive_stage2.py;
this file covers M-04, M-05, M-07, M-08, L-06, L-12, L-13, I-17.
N-06 (adapters inside the kernel process) is disclosed open in
docs/AUDIT_REMEDIATION.md, not claimed fixed here.

Every test must FAIL on 5bbb21f (pre-fix) and pass after.
"""
import json
import os
import secrets
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from test_kernel import make_kernel
from uaoxxx.approvals import ApprovalStore, approval_signing_message
from uaoxxx.categories import Authority, Effect, Principal
from uaoxxx.cli import _non_loopback_warning, token_strength_ok
from uaoxxx.client import (ActorKey, build_shell_mutate_payload,
                           enroll_principal)
from uaoxxx.delegation import DelegationAuthority, delegation_signing_message
from uaoxxx.errors import ApprovalError, ValidationError
from uaoxxx.policy import (PolicyEngine, parameter_amount_cost,
                           parameter_target_violations)
from uaoxxx.shell import AdapterRejectedError, OpenAIChatCompletionsAdapter


class TestM04WeakToken(unittest.TestCase):
    def test_m04_periodic_token_refused_random_accepted(self):
        # The audit's example: 32 chars, 8 distinct, passes old check.
        self.assertFalse(token_strength_ok("abcdefgh" * 4))
        self.assertFalse(token_strength_ok("abcd1234" * 8))
        self.assertFalse(token_strength_ok("a" * 64))
        # Non-periodic, 13 distinct, but low Shannon entropy:
        # only the entropy floor refuses this (mutation target).
        self.assertFalse(token_strength_ok("a" * 20 + "bcdefghijklm"))
        self.assertFalse(token_strength_ok("short"))
        # Reviewer break: periodicity of ANY unit length, not
        # only <=16 -- non-sequential 17/20/32-char units repeated
        # (entropy/distinct pass; only the period check refuses).
        self.assertFalse(token_strength_ok("aB3!xY9qW7zK2mN8p" * 4))
        self.assertFalse(token_strength_ok(
            "aB3!xY9qW7zK2mN8pR4t" * 3 + "aB3!"))
        self.assertFalse(token_strength_ok(
            "aB3!xY9qW7zK2mN8pR4tV6sD1fG5hJ0L" * 2))
        # Alphabetical/numeric sequences: high entropy, many
        # distinct, non-periodic -- only the sequence check
        # refuses (ascending, descending, wrapping, digits).
        self.assertFalse(token_strength_ok(
            "abcdefghijklmnopqrstuvwxyzABCDEF"))
        self.assertFalse(token_strength_ok(
            "zyxwvutsrqponmlkjihgfedcba654321"))
        self.assertFalse(token_strength_ok(
            "xyzabcdefghijklmnopqrstuvwxyza"))
        self.assertFalse(token_strength_ok(
            "qwertyuiop12345678asdfghjklzxcvb"))
        self.assertFalse(token_strength_ok(
            "98765432qwertyuiopasdfghjklzxcvb"))
        # Operator-generated tokens of the documented form pass.
        self.assertTrue(token_strength_ok(secrets.token_urlsafe(32)))
        self.assertTrue(token_strength_ok(secrets.token_hex(32)))


class TestM05ShellMutationSecondHuman(unittest.TestCase):
    def _kernel_with_carol(self):
        k, _key, _alice, bob, _auth = make_kernel()
        carol_key = ActorKey()
        carol = enroll_principal(k, k._admin_key, Principal(
            "carol", "human", "human-carol", carol_key.public_key_hex))
        return k, bob, carol, carol_key

    def test_m05_single_human_cannot_switch_global_context(self):
        k, bob, _carol, _ck = self._kernel_with_carol()
        before = k.shell.context.name
        p = build_shell_mutate_payload(k._bob_key, bob, "lab",
                                       k.deployment_id)
        with self.assertRaises(ValidationError):
            k.mutate_shell_signed(p["context"], bob, p["signature_hex"],
                                  p["nonce"], p["issued_at"])
        self.assertEqual(k.shell.context.name, before)

    def test_m05_same_human_cosigner_refused_distinct_succeeds(self):
        k, bob, carol, carol_key = self._kernel_with_carol()
        # Bob co-signing his own mutation is not a second human.
        p = build_shell_mutate_payload(
            k._bob_key, bob, "lab", k.deployment_id,
            co_key=k._bob_key, co_principal=bob)
        with self.assertRaises(ValidationError):
            k.mutate_shell_signed(
                p["context"], bob, p["signature_hex"], p["nonce"],
                p["issued_at"], co_actor=bob,
                co_signature_hex=p["co_signature_hex"])
        # Distinct attested human co-signature: succeeds, and the
        # environment actually changes (new-env path is reachable
        # only through the second human, M-05).
        p2 = build_shell_mutate_payload(
            k._bob_key, bob, "lab", k.deployment_id,
            co_key=carol_key, co_principal=carol)
        out = k.mutate_shell_signed(
            p2["context"], bob, p2["signature_hex"], p2["nonce"],
            p2["issued_at"], co_actor=carol,
            co_signature_hex=p2["co_signature_hex"])
        self.assertEqual(out["to_context"], "lab")
        self.assertEqual(k.shell.context.environment, "lab")


class TestM07ModelCost(unittest.TestCase):
    def test_m07_requester_model_and_max_tokens_bounded(self):
        adapter = OpenAIChatCompletionsAdapter(model="operator-model")
        base = dict(operation="complete", principal_id="alice",
                    resource="r1", risk="R1")
        # Requester-chosen different model: refused pre-dispatch.
        e = Effect(uuid.uuid4().hex, parameters={"model": "expensive-x"},
                   cost=0.0, **base)
        with self.assertRaises(AdapterRejectedError):
            adapter.execute(e)
        # Unbounded max_tokens: refused pre-dispatch.
        e = Effect(uuid.uuid4().hex,
                   parameters={"max_tokens": 10 ** 9}, cost=0.0, **base)
        with self.assertRaises(AdapterRejectedError):
            adapter.execute(e)
        # Malformed max_tokens: refused, not ignored.
        e = Effect(uuid.uuid4().hex, parameters={"max_tokens": "lots"},
                   cost=0.0, **base)
        with self.assertRaises(AdapterRejectedError):
            adapter.execute(e)
        # Operator model + bounded tokens: mock path still works.
        e = Effect(uuid.uuid4().hex,
                   parameters={"model": "operator-model",
                               "max_tokens": 16}, cost=0.0, **base)
        self.assertTrue(adapter.execute(e)["mock"])

    def test_m07_max_tokens_priced_in_effective_cost(self):
        policy = PolicyEngine(known_operations={"complete"})
        small = Effect(uuid.uuid4().hex, "complete", "alice", "r1",
                       {"max_tokens": 10}, 0.0, "R1")
        big = Effect(uuid.uuid4().hex, "complete", "alice", "r1",
                     {"max_tokens": 100000}, 0.0, "R1")
        self.assertGreater(policy.effective_cost(big),
                           policy.effective_cost(small))
        self.assertGreater(policy.effective_cost(big), 100.0)
        malformed = Effect(uuid.uuid4().hex, "complete", "alice", "r1",
                           {"max_tokens": "lots"}, 0.0, "R1")
        self.assertIsNone(policy.effective_cost(malformed))


class TestM08ParameterKeyLists(unittest.TestCase):
    def test_m08_amount_key_variants_priced(self):
        for params in ({"amount_sar": 5000}, {"sar_amount": 5000},
                       {"paymentAmount": 5000},
                       {"nested": {"total_price": 5000}},
                       {"fee": 5000}):
            self.assertEqual(parameter_amount_cost(params), 5000.0,
                             params)
        # Token counts are not money.
        self.assertEqual(
            parameter_amount_cost({"total_tokens": 5000}), 0.0)
        self.assertEqual(
            parameter_amount_cost({"max_tokens": 5000}), 0.0)
        self.assertEqual(
            parameter_amount_cost({"token_total": 5000}), 0.0)
        # Reviewer break: the token exemption must not swallow a
        # financial word -- token_amount/token_price are money.
        for params in ({"token_amount": 5000},
                       {"tokens_price": 5000},
                       {"tokenAmount": 5000},
                       # Synonyms added with the break fix.
                       {"gross": 5000}, {"gross_amount": 5000},
                       {"credit": 5000}, {"debit_amount": 5000},
                       {"principal": 5000}, {"usd": 5000},
                       {"total_usd": 5000}):
            self.assertEqual(parameter_amount_cost(params), 5000.0,
                             params)
        self.assertEqual(parameter_amount_cost({"note": "hi"}), 0.0)

    def test_m08_target_key_variants_checked(self):
        for params in ({"iban": "SA0000"}, {"command": "rm -rf /"},
                       {"wallet_address": "bc1qxyz"},
                       {"destination_account": "999"},
                       # Synonyms added with the break fix.
                       {"payee": "evil"}, {"beneficiary_id": "evil"},
                       {"receiver": "evil"},
                       {"receiverAccount": "evil"}):
            self.assertTrue(
                parameter_target_violations(params, "r1"), params)
        # A target naming the declared resource still passes.
        self.assertEqual(
            parameter_target_violations({"target": "r1"}, "r1"), [])


class TestR710FinancialSchema(unittest.TestCase):
    """R7-10: budget enforced on the schema-declared amount field.

    Behavioural, through the gateway with a signed approval and a
    1000 budget: every spelling of an over-budget amount is
    denied, including beside a small declared amount.  Mutation:
    disabling financial_schema_violation in PolicyEngine.evaluate
    makes the non-English/respelled cases execute again.
    """

    def _submit_pay(self, params, currency_rates=None):
        from test_kernel import approve_signed, signed
        k, key, alice, bob, auth = make_kernel()
        if currency_rates is not None:
            k.policy.operation_schemas["pay"][
                "currency_rates"] = currency_rates
        e = Effect(uuid.uuid4().hex, "pay", "alice", "r1", params,
                   5.0, "R3")
        ap = approve_signed(k, e, alice, bob)
        return k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=signed(key, e, approval_id=ap.approval_id,
                                 deployment_id=k.deployment_id),
            approval_id=ap.approval_id)

    def test_r7_10_over_budget_any_key_name_denied(self):
        for params in ({"amount": 999999}, {"مبلغ": 999999},
                       {"montant": 999999}, {"qty": 999999},
                       {"am0unt": 999999},
                       {"amount": 1, "مبلغ": 999999},
                       {"amount": 1, "qty": 999999},
                       {"amount": "999999"}, {}):
            r = self._submit_pay(params)
            self.assertEqual(r.status, "denied", (params, r.reason))

    def test_r7_10_declared_amount_within_budget_executes(self):
        # Currency priced by the operator schema (SAR = 1 budget
        # unit here): 50 priced units inside the 1000 budget.
        r = self._submit_pay({"amount": 50, "currency": "SAR",
                              "reference": "invoice-1"},
                             currency_rates={"SAR": 1.0})
        self.assertEqual(r.status, "executed", r.reason)

    def test_r7_10_unpriced_currency_refused(self):
        # No schema rate: the amount cannot be charged against
        # the budget, however small it looks.  Mutation: pricing
        # every currency 1:1 executes this.
        r = self._submit_pay({"amount": 50, "currency": "KWD"})
        self.assertEqual(r.status, "denied", r.reason)
        self.assertIn("not priced", r.reason)

    def test_r7_10_priced_currency_over_budget_denied(self):
        # 50 units at an operator rate of 100 budget units each
        # is 5000 against a 1000 budget.
        r = self._submit_pay({"amount": 50, "currency": "KWD"},
                             currency_rates={"KWD": 100.0})
        self.assertEqual(r.status, "denied", r.reason)

    def test_r7_10_bool_currency_refused(self):
        # Reviewer break (round 2): currency=True slipped past
        # the priced-currency check through the bool-field
        # allowance and executed unpriced.  The currency field
        # is a priced string only.  Mutation: letting a bool
        # currency field continue executes this.
        r = self._submit_pay({"amount": 50, "currency": True},
                             currency_rates={"SAR": 1.0})
        self.assertEqual(r.status, "denied", r.reason)
        self.assertIn("currency", r.reason)

    def test_r7_10_priced_amount_overflow_refused(self):
        # Reviewer break (round 2): 50 at rate 1e308 overflows
        # to inf; the uncomputable declared amount was priced
        # as zero and executed.  Mutation: `declared_amount(...)
        # or 0.0` in effective_cost executes this.
        r = self._submit_pay({"amount": 50, "currency": "KWD"},
                             currency_rates={"KWD": 1e308})
        self.assertEqual(r.status, "denied", r.reason)

    def test_r7_10_unclassified_new_operation_refused(self):
        # A new operation outside the built-in financial set,
        # with floor+cost onboarded but no classification, is
        # refused -- never priced as non-financial by default.
        # Mutation: dropping the classification check allows it.
        policy = PolicyEngine(
            known_operations={"wire"},
            operation_min_risk={"wire": "R3"},
            operation_min_cost={"wire": 10.0})
        alice = Principal("alice", "agent", "human-alice")
        auth = Authority("a1", "alice", frozenset({"wire"}),
                         frozenset({"r1"}), time.time() + 3600,
                         1000.0, 3, 100, risk_ceiling="R3")
        e = Effect(uuid.uuid4().hex, "wire", "alice", "r1",
                   {"amount": 999999}, 1.0, "R3")
        decision = policy.evaluate(alice, auth, e)
        self.assertFalse(decision.allowed)
        self.assertIn("unclassified", decision.reason)
        # Declared non-financial by the operator: policy passes
        # (that declaration is the named operator residual).
        policy.non_financial_operations = frozenset({"wire"})
        small = Effect(uuid.uuid4().hex, "wire", "alice", "r1",
                       {}, 1.0, "R3")
        self.assertTrue(policy.evaluate(alice, auth, small).allowed)

    def test_r7_10_overlong_string_field_refused(self):
        r = self._submit_pay({"amount": 1,
                              "description": "x" * 300})
        self.assertEqual(r.status, "denied", r.reason)

    def test_r7_10_financial_op_without_schema_amount_refused(self):
        policy = PolicyEngine(
            known_operations={"pay", "wire"},
            financial_operations=frozenset({"pay", "wire"}),
            operation_min_risk={"pay": "R3", "wire": "R3"},
            operation_min_cost={"pay": 10.0, "wire": 10.0})
        alice = Principal("alice", "agent", "human-alice")
        auth = Authority("a1", "alice", frozenset({"wire"}),
                         frozenset({"r1"}), time.time() + 3600,
                         1000.0, 3, 100, risk_ceiling="R3")
        e = Effect(uuid.uuid4().hex, "wire", "alice", "r1",
                   {"amount": 1}, 1.0, "R3")
        decision = policy.evaluate(alice, auth, e)
        self.assertFalse(decision.allowed)
        self.assertIn("no declared amount field", decision.reason)


class TestL06LoopbackWarning(unittest.TestCase):
    def test_l06_warning_uses_loopback_predicate(self):
        # 127.0.0.2 is loopback (api._is_loopback_host) but was not
        # in cli.py's literal tuple, so it warned spuriously; a LAN
        # address must warn.
        self.assertFalse(_non_loopback_warning("127.0.0.2"))
        self.assertFalse(_non_loopback_warning("::1"))
        self.assertFalse(_non_loopback_warning("localhost"))
        self.assertTrue(_non_loopback_warning("192.168.1.10"))
        self.assertTrue(_non_loopback_warning("0.0.0.0"))


class TestL12EffectiveCostOr(unittest.TestCase):
    def test_l12_unknown_op_declared_zero_does_not_hide_cost(self):
        k, _key, alice, _bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "no_such_operation",
                   alice.principal_id, "r1", {}, 0.0, "R0")
        self.assertIsNone(k.gateway.policy.effective_cost(e))
        decision = k.gateway.policy.evaluate(alice, auth, e)
        feats = k.gateway._model_features(
            alice, auth, e, "mock", decision.effective_risk, decision,
            None, None, [auth])
        # Unknown effective cost is unbounded for feature purposes,
        # never the requester-declared 0.0 (`or effect.cost`, L-12).
        self.assertEqual(feats["authority_budget_covers"], 0.0)
        self.assertEqual(feats["budget_ratio"], 2.0)


class TestL13DelegationNonce(unittest.TestCase):
    def test_l13_link_message_binds_unique_nonce(self):
        parent = Authority("root-1", "alice", frozenset({"echo"}),
                           frozenset({"r1"}), time.time() + 3600,
                           100.0, 2, 10, "R1")
        child = Authority(uuid.uuid4().hex, "bob", frozenset({"echo"}),
                          frozenset({"r1"}), time.time() + 3600,
                          50.0, 1, 5, "R1")
        msg = json.loads(delegation_signing_message(parent, child))
        # The signed link carries an explicit unique nonce (the
        # child authority id, minted per link); a signature for one
        # nonce does not verify for another child/nonce.
        self.assertEqual(
            msg["delegation_link"]["nonce"], child.authority_id)
        key = ActorKey()
        alice = Principal("alice", "agent", "human-alice",
                          key.public_key_hex)
        sig = key.sign(delegation_signing_message(parent, child))
        other = Authority(uuid.uuid4().hex, "bob", frozenset({"echo"}),
                          frozenset({"r1"}), child.expires_at,
                          50.0, 1, 5, "R1")
        ok, _why = DelegationAuthority().verify_signed_chain(
            [parent, other], [sig], {"alice": alice},
            expected_root=parent)
        self.assertFalse(ok)


class TestI17ApprovalsGrowth(unittest.TestCase):
    def test_i17_store_bounded_and_expired_pruned(self):
        k, _key, alice, bob, _auth = make_kernel()
        store = ApprovalStore(ttl_seconds=10.0, max_approvals=3)
        now = time.time()

        def approve(at):
            e = Effect(uuid.uuid4().hex, "pay", alice.principal_id,
                       "r1", {}, 0.0, "R3")
            sig = k._bob_key.sign(approval_signing_message(
                e, alice.principal_id, bob.principal_id))
            return store.approve(e, alice, bob, now=at,
                                 signature_hex=sig)

        for _ in range(3):
            approve(now)
        # Full of live approvals: refuse new, evict none (I-17).
        with self.assertRaises(ApprovalError):
            approve(now)
        self.assertEqual(len(store.snapshot()), 3)
        # After expiry the next approve prunes the dead records
        # instead of growing without bound.
        approve(now + 11)
        self.assertEqual(len(store.snapshot()), 1)


if __name__ == "__main__":
    unittest.main()
