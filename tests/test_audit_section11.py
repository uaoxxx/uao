"""Adversarial regression tests for audit Section 11 (Q-01..Q-06).

Q-01 unsigned maturation with public Principal object; Q-02 direct
inbox.advance; Q-03 default/shaped test evidence; Q-04 guards for
attested-human and not-admin checks; gateway resource-less R2+
coverage.  Q-05/Q-06 are declared limits, checked in docs.
"""
import os
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (run_capability_check, ActorKey, enroll_principal, grant_authority,
                           make_test_evidence, mature_capability,
                           sign_maturation, sign_request)
from uaoxxx.errors import InboxError, ValidationError
from uaoxxx.inbox import NEXT_STAGE
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])



def assert_in(case, needle, haystack, msg=None):
    if needle not in haystack:
        case.fail(msg or f"expected text not found: {needle!r} (haystack length {len(haystack)}, content not printed)")


def assert_not_in(case, needle, haystack, msg=None):
    if needle in haystack:
        case.fail(msg or f"forbidden text found: {needle!r} (haystack length {len(haystack)}, content not printed)")

def make_kernel(state_path=None, admin_human=False):
    k = Kernel(state_path=state_path)
    k.shell.context = COMPANY
    admin_key = ActorKey()
    admin = k.register_principal(Principal(
        "root-admin", "human" if admin_human else "service",
        "human-root" if admin_human else None,
        admin_key.public_key_hex), genesis=True)
    if admin_human:
        # Auditor's M5 setup: admin self-attested as human, so only
        # the not-admin check can stop it approving maturation.
        k._attested_human_ids["root-admin"] = "human-root"
        k.inbox.attested_human_ids = k.attested_human_ids
    alice_key, bob_key = ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo", "read", "write", "pay", "execute"],
        resources=["r1"], budget=1000.0, max_calls=1000,
        risk_ceiling="R3")
    return k, admin_key, alice_key, bob_key, admin, alice, bob, auth


def stages_of(k, cap_id):
    stages, stage = [], k.inbox.get(cap_id).stage
    while NEXT_STAGE.get(stage) is not None:
        stage = NEXT_STAGE[stage]
        stages.append(stage)
    return stages


class TestQ01SignedMaturation(unittest.TestCase):
    def test_public_principal_object_no_signature_refused_audited(self):
        k, _ak, _alk, bob_key, _admin, _alice, bob, _auth = make_kernel()
        public_bob = k.principals["bob"]  # auditor's exact attack
        before = len(k.audit.entries)
        with self.assertRaises(ValidationError):
            k.mature_capability("internal:pay", public_bob,
                                resources=["r1"])
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")
        refusals = [e for e in k.audit.entries[before:]
                    if e.event == "capability_maturation_refused"]
        self.assertEqual(len(refusals), 1)
        assert_in(self, "Q-01", refusals[0].detail["why"])
        # Positive control: bob's real signature matures + audits digest.
        mature_capability(k, bob_key, bob, "internal:pay",
                          resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        self.assertEqual(k.inbox.get("internal:pay").stage, "activated")
        matured = [e for e in k.audit.entries
                   if e.event == "capability_matured"][-1]
        self.assertEqual(len(matured.detail["signature_sha256"]), 64)
        self.assertTrue(matured.detail["maturation_nonce"])
        self.assertEqual(
            matured.detail["test_evidence"]["test_id"],
            "capability-consistency+dry-run:internal:pay")

    def test_wrong_key_and_rescope_tamper_refused(self):
        k, _ak, alice_key, bob_key, _admin, _alice, bob, _auth = \
            make_kernel()
        nonce, exp = uuid.uuid4().hex, time.time() + 600
        stages = stages_of(k, "internal:pay")
        # Alice's key signing as bob; and bob signing r1 but presenting r2.
        evidence = make_test_evidence("t", "ok")
        for key, presented in ((alice_key, ["r1"]), (bob_key, ["r2"])):
            sig = sign_maturation(key, "internal:pay", "pay", ["r1"],
                                  stages, approver_id="bob",
                                  nonce=nonce, expires_at=exp,
                                  deployment_id=k.deployment_id,
                                  test_evidence=evidence)
            with self.assertRaises(ValidationError):
                k.mature_capability(
                    "internal:pay", bob, resources=presented,
                    test_evidence=evidence,
                    approver_signature_hex=sig, nonce=nonce,
                    expires_at=exp)
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")

    def test_signature_replay_refused_across_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.sqlite3")
            k, _ak, _alk, bob_key, _admin, _alice, bob, _auth = \
                make_kernel(state_path=path)
            nonce, exp = uuid.uuid4().hex, time.time() + 600
            stages = stages_of(k, "internal:pay")
            evidence = make_test_evidence("t", "ok")
            sig = sign_maturation(bob_key, "internal:pay", "pay", ["r1"],
                                  stages, approver_id="bob",
                                  nonce=nonce, expires_at=exp,
                                  deployment_id=k.deployment_id,
                                  test_evidence=evidence)
            kw = dict(resources=["r1"],
                      test_evidence=evidence,
                      approver_signature_hex=sig, nonce=nonce,
                      expires_at=exp)
            k.mature_capability("internal:pay", bob, **kw)
            # Replay same signature (re-scope attempt) refused...
            with self.assertRaises(ValidationError):
                k.mature_capability("internal:pay", bob, **{
                    **kw, "test_evidence": None})
            # ...and after restart on same state file: the full
            # security state is restored (C-02/C-05) -- same admin,
            # same bob identity/key, capability already activated --
            # and replaying the maturation signature is refused by
            # the durable nonce, with no re-enrollment needed or
            # accepted under a different genesis key.
            k.close()
            k2 = Kernel(state_path=path)
            self.assertEqual(k2.admin_principal_id, "root-admin")
            bob2 = k2.principals["bob"]
            self.assertEqual(bob2.public_key_ed25519,
                             bob.public_key_ed25519)
            self.assertEqual(k2.inbox.get("internal:pay").stage,
                             "activated")
            with self.assertRaises(ValidationError):
                k2.mature_capability("internal:pay", bob2, **{
                    **kw, "test_evidence": None})
            self.assertFalse(k2.state_store.consume_maturation_nonce(
                nonce, "internal:pay", "0" * 64, time.time()))
            k2.close()


class TestQ02NoPublicAdvance(unittest.TestCase):
    def test_direct_advance_activates_nothing_no_audit_gap(self):
        k, _ak, _alk, _bk, _admin, alice, bob, _auth = make_kernel()
        for stage in ("quarantined", "inspected", "tested",
                      "approved", "activated"):
            with self.assertRaises(InboxError):
                k.inbox.advance("internal:transfer", stage, bob,
                                make_test_evidence("t", "ok"))
        self.assertEqual(k.inbox.get("internal:transfer").stage,
                         "proposed")
        self.assertFalse(k.inbox.is_active("internal:transfer"))


class TestQ03TestEvidence(unittest.TestCase):
    def _attempt(self, k, bob_key, bob, evidence):
        nonce, exp = uuid.uuid4().hex, time.time() + 600
        sig = sign_maturation(bob_key, "internal:pay", "pay", ["r1"],
                              stages_of(k, "internal:pay"),
                              approver_id="bob", nonce=nonce,
                              expires_at=exp,
                              deployment_id=k.deployment_id,
                              test_evidence=evidence)
        return k.mature_capability(
            "internal:pay", bob, resources=["r1"],
            test_evidence=evidence, approver_signature_hex=sig,
            nonce=nonce, expires_at=exp)

    def test_no_default_and_incomplete_evidence_refused(self):
        k, _ak, _alk, bob_key, _admin, _alice, bob, _auth = make_kernel()
        for evidence in (None, {"passed": True},
                         {"passed": True, "test_id": "t"},
                         {"passed": True, "test_id": "t",
                          "result_sha256": "zz", "recorded_at": 1.0},
                         {"passed": True, "test_id": "t",
                          "result_sha256": "0" * 64},
                         {"passed": False, "test_id": "t",
                          "result_sha256": "0" * 64,
                          "recorded_at": 1.0}):
            with self.assertRaises(ValidationError):
                self._attempt(k, bob_key, bob, evidence)
            self.assertEqual(k.inbox.get("internal:pay").stage,
                             "proposed")
        # Shaped evidence passes and is recorded in audit.
        self._attempt(k, bob_key, bob,
                      make_test_evidence("pay-suite-7", "log-bytes"))
        matured = [e for e in k.audit.entries
                   if e.event == "capability_matured"][-1]
        self.assertEqual(
            matured.detail["test_evidence"]["test_id"], "pay-suite-7")


class TestQ04MaturationGuards(unittest.TestCase):
    def test_unattested_agent_cannot_approve_even_signed(self):
        # M4 guard: alice (agent, attested human-alice but kind!=human
        # for approval / not an attested *human approver*) signing
        # with her real key still cannot mature.
        k, _ak, alice_key, _bk, _admin, alice, _bob, _auth = make_kernel()
        with self.assertRaises(ValidationError) as cm:
            mature_capability(k, alice_key, alice, "internal:pay",
                              resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        assert_in(self, "attested human", str(cm.exception))
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")

    def test_human_admin_cannot_approve_even_signed(self):
        # M5 guard: genesis admin is a self-attested human with a real
        # key; only the not-admin check stops it.
        k, admin_key, _alk, _bk, admin, _alice, _bob, _auth = \
            make_kernel(admin_human=True)
        with self.assertRaises(ValidationError) as cm:
            mature_capability(k, admin_key, admin, "internal:pay",
                              resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        assert_in(self, "genesis admin", str(cm.exception))
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")


class TestGatewayResourceLessHighRisk(unittest.TestCase):
    def test_resourceless_pay_not_covered_by_r1_capability(self):
        k, _ak, alice_key, bob_key, _admin, alice, bob, auth = \
            make_kernel()
        mature_capability(k, bob_key, bob, "internal:pay",
                          resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        e = Effect(uuid.uuid4().hex, "pay", "alice", None, {}, 5.0, "R3")
        sig = bob_key.sign(approval_signing_message(
            e, "alice", "bob", deployment_id=k.deployment_id))
        ap = k.approvals.approve(e, alice, bob, signature_hex=sig)
        r = k.gateway.submit(
            alice, auth, e, "company",
            signature_hex=sign_request(alice_key, e, "company",
                                       ap.approval_id, deployment_id=k.deployment_id),
            approval_id=ap.approval_id)
        self.assertEqual(r.status, "denied")
        assert_in(self, "capability", r.reason)
        # Same pay naming the approved resource executes.
        e2 = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {}, 5.0,
                    "R3")
        sig2 = bob_key.sign(approval_signing_message(e2, "alice", "bob", deployment_id=k.deployment_id))
        ap2 = k.approvals.approve(e2, alice, bob, signature_hex=sig2)
        r2 = k.gateway.submit(
            alice, auth, e2, "company",
            signature_hex=sign_request(alice_key, e2, "company",
                                       ap2.approval_id, deployment_id=k.deployment_id),
            approval_id=ap2.approval_id)
        self.assertEqual(r2.status, "executed")


class TestQ05Q06DeclaredLimits(unittest.TestCase):
    pass  # doc-reading tests removed (R7-04)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
