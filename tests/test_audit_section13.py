"""Adversarial regression tests for audit Section 13 (S-01..S-04).

S-01 official deployments (persisted deployment_id) sharing one
genesis admin key refuse each other's signatures; derived fallback
is announced.  S-02 run_capability_check is consistency + isolated
gateway dry-run and can fail behaviorally.  S-03 zero digest with
valid time refused in isolation.  S-04 trivial repeated digests
and >1-year-old evidence refused.
"""
import os
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.categories import Principal
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           mature_capability, run_capability_check,
                           sign_maturation)
from uaoxxx.errors import InboxError, ValidationError
from uaoxxx.inbox import NEXT_STAGE, validate_test_evidence
from uaoxxx.kernel import Kernel, official_kernel
from uaoxxx.shell import ContextPack

COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])
# Stage 2 S-02: official kernels attest humans only by M-of-N
# identity ceremony (3-of-5 registrars here, N-03 floor).
REGISTRARS = [(f"registrar-{i}", ActorKey()) for i in range(5)]
REGISTRAR_CONFIG = [{"human_id": h, "public_key_hex": k.public_key_hex}
                    for h, k in REGISTRARS]


def enroll_bob(k, admin_key, bob_key):
    k.shell.context = COMPANY
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    alice_key = ActorKey()
    enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex),
        identity_signers=REGISTRARS[:3])
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex),
        identity_signers=REGISTRARS[:3])
    grant_authority(k, admin_key, "alice", ["echo", "pay"],
                    resources=["r1"], risk_ceiling="R3")
    return bob


def stages_of(k, cap_id):
    stages, stage = [], k.inbox.get(cap_id).stage
    while NEXT_STAGE.get(stage) is not None:
        stage = NEXT_STAGE[stage]
        stages.append(stage)
    return stages


class TestS01PersistedDeploymentId(unittest.TestCase):
    def test_official_envs_same_admin_key_refuse_each_others_sig(self):
        # Auditor R01_same_admin_key_two_envs_default_id: one bob
        # maturation signature activated internal:pay in BOTH
        # kernels.  Official (durable) kernels now persist random
        # deployment_ids, so the second refuses it.
        admin_key, bob_key = ActorKey(), ActorKey()
        with tempfile.TemporaryDirectory() as d:
            k1 = official_kernel(state_path=os.path.join(d, "a.db"),
                                 skip_kernel_lock=True,
                                 identity_registrars=REGISTRAR_CONFIG,
                                 identity_threshold=3)
            k2 = official_kernel(state_path=os.path.join(d, "b.db"),
                                 skip_kernel_lock=True,
                                 identity_registrars=REGISTRAR_CONFIG,
                                 identity_threshold=3)
            self.assertNotEqual(k1.deployment_id, k2.deployment_id)
            self.assertEqual(k1.deployment_id_source,
                             "persisted_state_store")
            bob1 = enroll_bob(k1, admin_key, bob_key)
            bob2 = enroll_bob(k2, admin_key, bob_key)
            nonce, exp = uuid.uuid4().hex, time.time() + 600
            evidence = run_capability_check(k1, "internal:pay", ["r1"])
            sig = sign_maturation(
                bob_key, "internal:pay", "pay", ["r1"],
                stages_of(k1, "internal:pay"), approver_id="bob",
                nonce=nonce, expires_at=exp,
                deployment_id=k1.deployment_id, test_evidence=evidence)
            kw = dict(resources=["r1"], test_evidence=evidence,
                      approver_signature_hex=sig, nonce=nonce,
                      expires_at=exp)
            with self.assertRaises(ValidationError):
                k2.mature_capability("internal:pay", bob2, **kw)
            self.assertEqual(k2.inbox.get("internal:pay").stage,
                             "proposed")
            k1.mature_capability("internal:pay", bob1, **kw)
            self.assertEqual(k1.inbox.get("internal:pay").stage,
                             "activated")
            # Persisted: reopening the same state store keeps the id.
            dep1 = k1.deployment_id
            k1.close(); k2.close()
            k1b = official_kernel(state_path=os.path.join(d, "a.db"),
                                  skip_kernel_lock=True,
                                  identity_registrars=REGISTRAR_CONFIG,
                                  identity_threshold=3)
            self.assertEqual(k1b.deployment_id, dep1)
            k1b.close()

    def test_explicit_id_persisted_and_conflict_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.db")
            k = official_kernel(state_path=path, skip_kernel_lock=True,
                                deployment_id=f"prod-{uuid.uuid4().hex[:8]}")
            self.assertTrue(k.deployment_id.startswith("prod-"))
            self.assertEqual(k.deployment_id_source, "explicit")
            dep = k.deployment_id
            k.close()
            k = official_kernel(state_path=path, skip_kernel_lock=True)
            self.assertEqual(k.deployment_id, dep)
            k.close()
            with self.assertRaises(ValueError):
                official_kernel(state_path=path,
                                skip_kernel_lock=True,
                                deployment_id="prod-2")

    def test_ephemeral_official_ids_are_random_not_derived(self):
        a, b = official_kernel(ephemeral=True,
                               skip_kernel_lock=True), official_kernel(
            ephemeral=True, skip_kernel_lock=True)
        self.assertNotEqual(a.deployment_id, b.deployment_id)
        self.assertTrue(a.deployment_id.startswith("dep-ephemeral-"))

    def test_derived_fallback_announced_in_status(self):
        admin_key = ActorKey()
        k = Kernel()
        k.register_principal(Principal(
            "root-admin", "service", None, admin_key.public_key_hex),
            genesis=True)
        st = k.status()
        self.assertEqual(st["deployment_id_source"],
                         "derived_admin_key_fallback")
        self.assertIn("same admin key", st["deployment_id_warning"])
        # The declared limit itself: a second programmatic kernel
        # with the same admin key derives the same id.
        k2 = Kernel()
        k2.register_principal(Principal(
            "root-admin", "service", None, admin_key.public_key_hex),
            genesis=True)
        self.assertEqual(k.deployment_id, k2.deployment_id)


class TestS02DryRunCapabilityCheck(unittest.TestCase):
    def test_dry_run_evidence_and_behavioral_failure(self):
        k = Kernel()
        ev = run_capability_check(k, "internal:pay", ["r1"])
        self.assertTrue(ev["test_id"].startswith(
            "capability-consistency+dry-run:"))
        validate_test_evidence(ev)
        # Behavioral failure: metadata is consistent, but the
        # isolated gateway denies the in-scope trial because the
        # operation is policy-denied -- no evidence is produced.
        k.policy.denied_operations.add("pay")
        with self.assertRaises(ValueError) as cm:
            run_capability_check(k, "internal:pay", ["r1"])
        self.assertIn("dry-run failed", str(cm.exception))

    def test_dry_run_does_not_touch_real_kernel(self):
        k = Kernel()
        before = (k.inbox.get("internal:pay").stage,
                  len(k.audit.entries))
        run_capability_check(k, "internal:pay", ["r1"])
        self.assertEqual(
            (k.inbox.get("internal:pay").stage, len(k.audit.entries)),
            before)


class TestS03S04EvidenceShape(unittest.TestCase):
    def evidence(self, digest, recorded_at):
        return {"passed": True, "test_id": "never-ran",
                "result_sha256": digest, "recorded_at": recorded_at}

    def test_zero_digest_with_valid_time_refused_isolated(self):
        # S-03: valid recorded_at, so only the zero-digest check
        # can refuse (the old combined test masked it).
        with self.assertRaises(InboxError) as cm:
            validate_test_evidence(
                self.evidence("0" * 64, time.time()))
        self.assertIn("zero digest", str(cm.exception))

    def test_trivial_repeated_digest_refused(self):
        for ch in "19af":
            with self.assertRaises(InboxError):
                validate_test_evidence(
                    self.evidence(ch * 64, time.time()))

    def test_stale_evidence_refused(self):
        # Auditor S-04 literal: "1"*64 with recorded_at=1.0, and
        # a plausible digest older than a year.
        with self.assertRaises(InboxError):
            validate_test_evidence(self.evidence("1" * 64, 1.0))
        with self.assertRaises(InboxError) as cm:
            validate_test_evidence(self.evidence(
                "ab" * 32, time.time() - 366 * 24 * 3600))
        self.assertIn("older than one year", str(cm.exception))
        # Within the window, shaped evidence still passes shape
        # validation (honesty limit unchanged).
        validate_test_evidence(self.evidence(
            "ab" * 32, time.time() - 30 * 24 * 3600))


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
