"""Adversarial regression tests for audit Section 12 (R-01..R-06).

R-01 signatures bound to deployment_id (maturation, grant,
enrollment, delegation, approval, execution request);
R-02 client helper invents no test evidence;
R-03 evidence inside the maturation signature + sane evidence;
R-04 in-memory maturation nonce + expired maturation guards;
R-05 7-day signature expiry cap; R-06 declared in docs.
"""
import os
import sys
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           make_test_evidence, mature_capability,
                           run_capability_check, sign_delegation_link,
                           sign_enrollment, sign_grant, sign_maturation,
                           sign_request)
from uaoxxx.errors import ValidationError
from uaoxxx.inbox import NEXT_STAGE
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack

COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])


def make_kernel(deployment_id=None, admin_key=None, bob_key=None):
    k = Kernel(deployment_id=deployment_id)
    k.shell.context = COMPANY
    admin_key = admin_key or ActorKey()
    admin = k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    alice_key = ActorKey()
    bob_key = bob_key or ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo", "pay"], resources=["r1", "r2"],
        budget=1000.0, max_calls=1000, risk_ceiling="R3")
    return k, admin_key, alice_key, bob_key, admin, alice, bob, auth


def stages_of(k, cap_id):
    stages, stage = [], k.inbox.get(cap_id).stage
    while NEXT_STAGE.get(stage) is not None:
        stage = NEXT_STAGE[stage]
        stages.append(stage)
    return stages


def maturation_sig(k, bob_key, resources, nonce, exp, evidence):
    return sign_maturation(
        bob_key, "internal:pay", "pay", resources,
        stages_of(k, "internal:pay"), approver_id="bob", nonce=nonce,
        expires_at=exp, deployment_id=k.deployment_id,
        test_evidence=evidence)


class TestR01DeploymentBinding(unittest.TestCase):
    def test_same_bob_signature_refused_in_other_deployment(self):
        # Auditor Q01_cross_deployment_same_sig: one bob signature
        # activated internal:pay in two kernels with different
        # admins.  Now the second kernel refuses it.
        bob_key = ActorKey()
        k1, _a1, _al1, _b1, _ad1, _alice1, bob1, _au1 = make_kernel(
            bob_key=bob_key)
        k2, _a2, _al2, _b2, _ad2, _alice2, bob2, _au2 = make_kernel(
            bob_key=bob_key)
        self.assertNotEqual(k1.deployment_id, k2.deployment_id)
        self.assertEqual(k1.status()["deployment_id"], k1.deployment_id)
        nonce, exp = uuid.uuid4().hex, time.time() + 600
        evidence = run_capability_check(k1, "internal:pay", ["r1"])
        sig = maturation_sig(k1, bob_key, ["r1"], nonce, exp, evidence)
        kw = dict(resources=["r1"], test_evidence=evidence,
                  approver_signature_hex=sig, nonce=nonce, expires_at=exp)
        with self.assertRaises(ValidationError):
            k2.mature_capability("internal:pay", bob2, **kw)
        self.assertEqual(k2.inbox.get("internal:pay").stage, "proposed")
        k1.mature_capability("internal:pay", bob1, **kw)
        self.assertEqual(k1.inbox.get("internal:pay").stage, "activated")

    def test_all_signature_kinds_bound_to_deployment(self):
        # Same admin/bob/alice keys, explicit different deployments:
        # only the deployment_id differs, isolating the binding.
        admin_key, bob_key = ActorKey(), ActorKey()
        k1, _a, alice_key, _b, _ad, alice, bob, auth = make_kernel(
            deployment_id="dep-A", admin_key=admin_key, bob_key=bob_key)
        k2 = Kernel(deployment_id="dep-B")
        k2.shell.context = COMPANY
        k2.register_principal(Principal(
            "root-admin", "service", None, admin_key.public_key_hex),
            genesis=True)
        # Enrollment signed for dep-A refused in dep-B.
        carol = Principal("carol", "human", "human-carol",
                          ActorKey().public_key_hex)
        sig_a = sign_enrollment(admin_key, carol, deployment_id="dep-A")
        with self.assertRaises(ValidationError):
            k2.register_principal(carol, enrollment_signature_hex=sig_a)
        # Grant signed for dep-A refused in dep-B (alice enrolled in
        # dep-B properly first).
        alice2 = enroll_principal(k2, admin_key, Principal(
            "alice", "agent", "human-alice", alice_key.public_key_hex))
        bob2 = enroll_principal(k2, admin_key, Principal(
            "bob", "human", "human-bob", bob_key.public_key_hex))
        authority_id, nonce = uuid.uuid4().hex, uuid.uuid4().hex
        exp = time.time() + 3600
        grant_sig = sign_grant(
            admin_key, "alice", ["echo"], ["r1"], 100.0, exp, 3, 10,
            "R3", authority_id=authority_id, nonce=nonce,
            deployment_id="dep-A")
        with self.assertRaises(ValidationError):
            k2.grant("alice", ["echo"], resources=["r1"], budget=100.0,
                     max_depth=3, max_calls=10, risk_ceiling="R3",
                     authority_id=authority_id, nonce=nonce,
                     expires_at=exp, admin_signature_hex=grant_sig)
        auth2 = grant_authority(k2, admin_key, "alice", ["echo", "pay"],
                                resources=["r1", "r2"], risk_ceiling="R3")
        mature_capability(k2, bob_key, bob2, "internal:echo",
                          resources=["r1"],
                          test_evidence=run_capability_check(
                              k2, "internal:echo", ["r1"]))
        # Execution request signed for dep-A denied in dep-B.
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0.0, "R1")
        r = k2.gateway.submit(
            alice2, auth2, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       deployment_id="dep-A"))
        self.assertEqual(r.status, "denied")
        r = k2.gateway.submit(
            alice2, auth2, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       deployment_id="dep-B"))
        self.assertEqual(r.status, "executed")
        # Approval signed for dep-A refused in dep-B.
        pay = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {}, 5.0, "R3")
        bad_sig = bob_key.sign(approval_signing_message(
            pay, "alice", "bob", deployment_id="dep-A"))
        with self.assertRaises(Exception):
            k2.approvals.approve(pay, alice2, bob2, signature_hex=bad_sig)
        # Delegation link signed for dep-A denied in dep-B.
        child = k2.gateway.delegation.delegate(
            auth2, "alice", budget=auth2.budget * 0.8)
        link_a = sign_delegation_link(alice_key, auth2, child,
                                      deployment_id="dep-A")
        e2 = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0.0, "R1")
        r = k2.gateway.submit(
            alice2, child, e2, "mock",
            signature_hex=sign_request(
                alice_key, e2, "mock", None, [auth2, child], [link_a],
                deployment_id="dep-B"),
            delegation_chain=[auth2, child],
            delegation_signatures=[link_a])
        self.assertEqual(r.status, "denied")
        self.assertIn("delegation", r.reason)


class TestR02NoInventedEvidence(unittest.TestCase):
    def test_client_helper_requires_explicit_evidence(self):
        k, _a, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        with self.assertRaises(ValueError):
            mature_capability(k, bob_key, bob, "internal:pay",
                              resources=["r1"])
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")
        # Evidence from a check actually run works.
        mature_capability(
            k, bob_key, bob, "internal:pay", resources=["r1"],
            test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        self.assertEqual(k.inbox.get("internal:pay").stage, "activated")


class TestR03EvidenceSignedAndSane(unittest.TestCase):
    def test_evidence_substitution_after_signing_refused(self):
        k, _a, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        nonce, exp = uuid.uuid4().hex, time.time() + 600
        signed_ev = make_test_evidence("real-suite", "result-bytes")
        sig = maturation_sig(k, bob_key, ["r1"], nonce, exp, signed_ev)
        swapped = make_test_evidence("never-ran", "other-bytes")
        with self.assertRaises(ValidationError):
            k.mature_capability(
                "internal:pay", bob, resources=["r1"],
                test_evidence=swapped, approver_signature_hex=sig,
                nonce=nonce, expires_at=exp)
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")

    def test_zero_digest_and_absurd_recorded_at_refused(self):
        # Auditor's exact fake evidence, now signed correctly: the
        # shape checks themselves refuse it.
        k, _a, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        for evidence in (
                {"passed": True, "test_id": "never-ran",
                 "result_sha256": "0" * 64, "recorded_at": 0.0},
                {"passed": True, "test_id": "t",
                 "result_sha256": "a" * 64, "recorded_at": 0.0},
                {"passed": True, "test_id": "t",
                 "result_sha256": "a" * 64,
                 "recorded_at": time.time() + 10 * 365 * 86400}):
            nonce, exp = uuid.uuid4().hex, time.time() + 600
            sig = maturation_sig(k, bob_key, ["r1"], nonce, exp, evidence)
            with self.assertRaises(ValidationError):
                k.mature_capability(
                    "internal:pay", bob, resources=["r1"],
                    test_evidence=evidence, approver_signature_hex=sig,
                    nonce=nonce, expires_at=exp)
            self.assertEqual(k.inbox.get("internal:pay").stage,
                             "proposed")


class TestR04NonceAndExpiryGuards(unittest.TestCase):
    def test_in_memory_nonce_replay_after_narrowing_refused(self):
        # N2 mutant guard: no state store.  Widening signature A and
        # narrowing signature B share a nonce; B consumes it, then
        # replaying A must refuse on the in-memory nonce set alone.
        k, _a, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        self.assertIsNone(k.state_store)
        # Activate first; widening/narrowing are then signed
        # re-scopes (stages=[]) sharing one nonce.
        mature_capability(
            k, bob_key, bob, "internal:pay", resources=["r1"],
            test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        nonce, exp = uuid.uuid4().hex, time.time() + 600
        sig_wide = maturation_sig(k, bob_key, ["r1", "r2"], nonce, exp,
                                  None)
        sig_narrow = maturation_sig(k, bob_key, ["r1"], nonce, exp,
                                    None)
        k.mature_capability("internal:pay", bob, resources=["r1"],
                            approver_signature_hex=sig_narrow,
                            nonce=nonce, expires_at=exp)
        with self.assertRaises(ValidationError) as cm:
            k.mature_capability("internal:pay", bob,
                                resources=["r1", "r2"],
                                approver_signature_hex=sig_wide,
                                nonce=nonce, expires_at=exp)
        self.assertIn("nonce", str(cm.exception))
        self.assertEqual(
            sorted(k.inbox.get("internal:pay").capability.resources),
            ["r1"])

    def test_expired_maturation_signature_refused(self):
        # N4 mutant guard.
        k, _a, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        nonce, exp = uuid.uuid4().hex, time.time() - 10
        evidence = run_capability_check(k, "internal:pay", ["r1"])
        sig = maturation_sig(k, bob_key, ["r1"], nonce, exp, evidence)
        with self.assertRaises(ValidationError) as cm:
            k.mature_capability("internal:pay", bob, resources=["r1"],
                                test_evidence=evidence,
                                approver_signature_hex=sig, nonce=nonce,
                                expires_at=exp)
        self.assertIn("expired", str(cm.exception))
        self.assertEqual(k.inbox.get("internal:pay").stage, "proposed")


class TestR05ExpiryCap(unittest.TestCase):
    def test_far_future_maturation_and_grant_refused(self):
        k, admin_key, _al, bob_key, _ad, _alice, bob, _au = make_kernel()
        nonce = uuid.uuid4().hex
        exp = time.time() + 8 * 86400  # beyond 7-day cap (auditor: 1e15)
        evidence = run_capability_check(k, "internal:pay", ["r1"])
        sig = maturation_sig(k, bob_key, ["r1"], nonce, exp, evidence)
        with self.assertRaises(ValidationError) as cm:
            k.mature_capability("internal:pay", bob, resources=["r1"],
                                test_evidence=evidence,
                                approver_signature_hex=sig, nonce=nonce,
                                expires_at=exp)
        self.assertIn("7-day", str(cm.exception))
        authority_id, gnonce = uuid.uuid4().hex, uuid.uuid4().hex
        gsig = sign_grant(admin_key, "alice", ["echo"], ["r1"], 100.0,
                          exp, 3, 10, "R3", authority_id=authority_id,
                          nonce=gnonce, deployment_id=k.deployment_id)
        with self.assertRaises(ValidationError) as cm:
            k.grant("alice", ["echo"], resources=["r1"], budget=100.0,
                    max_depth=3, max_calls=10, risk_ceiling="R3",
                    authority_id=authority_id, nonce=gnonce,
                    expires_at=exp, admin_signature_hex=gsig)
        self.assertIn("7-day", str(cm.exception))
        # Within the cap still works.
        ok_exp = time.time() + 7 * 86400 - 3600
        authority_id, gnonce = uuid.uuid4().hex, uuid.uuid4().hex
        gsig = sign_grant(admin_key, "alice", ["echo"], ["r1"], 100.0,
                          ok_exp, 3, 10, "R3", authority_id=authority_id,
                          nonce=gnonce, deployment_id=k.deployment_id)
        auth = k.grant("alice", ["echo"], resources=["r1"], budget=100.0,
                       max_depth=3, max_calls=10, risk_ceiling="R3",
                       authority_id=authority_id, nonce=gnonce,
                       expires_at=ok_exp, admin_signature_hex=gsig)
        self.assertEqual(auth.expires_at, ok_exp)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
