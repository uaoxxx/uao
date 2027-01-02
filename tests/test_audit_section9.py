"""Adversarial regression tests for audit Section 9 (N-01..N-10).

Each test reproduces the auditor's attack shape and asserts it is now
denied (and audited where the gateway is involved), plus a positive
control that the legitimate path still executes. N-11 is owner/GitHub
side and has no local test. N-06 (clean HOME) is covered by the tmp
fixtures in test_training_loop/test_operational plus the documented
clean-HOME run; N-08/N-09 are documentation/artifact checks below.
"""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import Authority, Capability, Effect, Principal
from uaoxxx.client import (run_capability_check, ActorKey, enroll_principal, grant_authority,
                           sign_delegation_link, sign_request,
                           mature_capability)
from uaoxxx.errors import ApprovalError, ValidationError
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack

ROOT = os.path.join(os.path.dirname(__file__), "..")
COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])


def make_kernel(state_path=None, context=COMPANY):
    """P-02: root-admin = genesis trust root (never executes);
    alice = enrolled requester; bob = attested human approver;
    mallory = enrolled agent with no pay authority of her own."""
    k = Kernel(state_path=state_path)
    k.shell.context = context
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    k._admin_key = admin_key
    alice_key, bob_key, mallory_key = ActorKey(), ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    mallory = enroll_principal(k, admin_key, Principal(
        "mallory", "agent", "human-mallory", mallory_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo", "read", "write", "pay", "execute"],
        resources=["r1"], budget=1000.0, max_calls=1000, risk_ceiling="R3")
    for op in ("pay", "execute"):  # P-05 maturation by attested bob
        mature_capability(k, bob_key, bob, f"internal:{op}", resources=["r1"], test_evidence=run_capability_check(k, f"internal:{op}", ["r1"]))
    return k, alice_key, bob_key, mallory_key, alice, bob, mallory, auth


def effect(op="echo", principal="alice", resource=None, cost=0.0, risk="R1",
           **kw):
    # R7-10 fixture conformance: financial effects carry the
    # schema-declared amount field.
    params = {"amount": float(cost)} if op in ("pay", "transfer") else {}
    return Effect(uuid.uuid4().hex, op, principal, resource, params, cost, risk,
                  **kw)


def approve(k, e, requester, approver, approver_key):
    sig = approver_key.sign(approval_signing_message(
        e, requester.principal_id, approver.principal_id, deployment_id=k.deployment_id))
    return k.approvals.approve(e, requester, approver, signature_hex=sig)


class TestN01SignedDelegation(unittest.TestCase):
    def test_self_delegation_from_anothers_authority_denied_and_audited(self):
        # The auditor's attack: mallory mints a child of alice's R3 pay
        # authority for herself, gets bob's approval, executes pay.
        k, _ak, bob_key, mallory_key, alice, bob, mallory, auth = make_kernel()
        child = k.gateway.delegation.delegate(
            auth, "mallory", operations=["pay"], resources=["r1"],
            budget=100.0, risk_ceiling="R3")
        e = effect("pay", principal="mallory", resource="r1", cost=5,
                   risk="R3")
        approval = approve(k, e, mallory, bob, bob_key)
        before = len(k.audit.entries)
        for sigs in (None, [], ["00" * 64],
                     # signed by mallory herself, not by alice (owner)
                     [sign_delegation_link(mallory_key, auth, child, deployment_id=k.deployment_id)]):
            e2 = effect("pay", principal="mallory", resource="r1", cost=5,
                        risk="R3")
            ap = approve(k, e2, mallory, bob, bob_key)
            r = k.gateway.submit(
                mallory, child, e2, "company",
                signature_hex=sign_request(mallory_key, e2, "company",
                                           ap.approval_id,
                                           [auth, child], sigs, deployment_id=k.deployment_id),
                approval_id=ap.approval_id,
                delegation_chain=[auth, child],
                delegation_signatures=sigs)
            self.assertEqual(r.status, "denied", sigs)
            self.assertIn("delegation", r.reason)
        self.assertGreater(len(k.audit.entries), before)

    def test_owner_signed_delegation_executes_and_tamper_denied(self):
        k, alice_key, bob_key, mallory_key, alice, bob, mallory, auth = \
            make_kernel()
        child = k.gateway.delegation.delegate(
            auth, "mallory", operations=["pay"], resources=["r1"],
            budget=100.0, risk_ceiling="R3")
        link_sig = sign_delegation_link(alice_key, auth, child, deployment_id=k.deployment_id)
        e = effect("pay", principal="mallory", resource="r1", cost=5,
                   risk="R3")
        ap = approve(k, e, mallory, bob, bob_key)
        r = k.gateway.submit(
            mallory, child, e, "company",
            signature_hex=sign_request(mallory_key, e, "company",
                                       ap.approval_id, [auth, child],
                                       [link_sig], deployment_id=k.deployment_id),
            approval_id=ap.approval_id, delegation_chain=[auth, child],
            delegation_signatures=[link_sig])
        self.assertEqual(r.status, "executed")
        # Tamper with the signed link (raise budget) -> signature invalid.
        forged = Authority(child.authority_id, "mallory", child.operations,
                           child.resources, child.expires_at, 99999.0,
                           child.max_depth, child.max_calls, "R3")
        e2 = effect("pay", principal="mallory", resource="r1", cost=5,
                    risk="R3")
        ap2 = approve(k, e2, mallory, bob, bob_key)
        r = k.gateway.submit(
            mallory, forged, e2, "company",
            signature_hex=sign_request(mallory_key, e2, "company",
                                       ap2.approval_id, [auth, forged],
                                       [link_sig], deployment_id=k.deployment_id),
            approval_id=ap2.approval_id, delegation_chain=[auth, forged],
            delegation_signatures=[link_sig])
        self.assertEqual(r.status, "denied")

    def test_beneficiary_must_be_requester(self):
        # alice signs a delegation to mallory; bob cannot spend it.
        k, alice_key, bob_key, _mk, alice, bob, mallory, auth = make_kernel()
        child = k.gateway.delegation.delegate(auth, "mallory",
                                              operations=["echo"],
                                              budget=10.0)
        link_sig = sign_delegation_link(alice_key, auth, child, deployment_id=k.deployment_id)
        e = effect(principal="bob")
        r = k.gateway.submit(
            bob, child, e, "mock",
            signature_hex=sign_request(bob_key, e, "mock", None,
                                       [auth, child], [link_sig], deployment_id=k.deployment_id),
            delegation_chain=[auth, child],
            delegation_signatures=[link_sig])
        self.assertEqual(r.status, "denied")


class TestN02Enrollment(unittest.TestCase):
    def test_open_registration_denied_after_genesis(self):
        k, alice_key, *_ = make_kernel()
        sock_key = ActorKey()
        with self.assertRaises(ValidationError):
            k.register_principal(Principal(
                "sock", "human", "human-sock", sock_key.public_key_hex))
        with self.assertRaises(ValidationError):  # second genesis
            k.register_principal(Principal(
                "sock", "human", "human-sock", sock_key.public_key_hex),
                genesis=True)
        with self.assertRaises(ValidationError):  # forged admin signature
            k.register_principal(
                Principal("sock", "human", "human-sock",
                          sock_key.public_key_hex),
                enrollment_signature_hex="00" * 64)
        self.assertNotIn("sock", k.principals)

    def test_genesis_requires_key_and_is_one_time(self):
        k = Kernel()
        with self.assertRaises(ValidationError):
            k.register_principal(Principal("root", "human", "human-root"),
                                 genesis=True)  # keyless genesis refused
        key = ActorKey()
        k.register_principal(
            Principal("root", "human", "human-root", key.public_key_hex),
            genesis=True)
        self.assertEqual(k.status()["admin_principal_id"], "root")

    def test_sockpuppet_cannot_approve_r3(self):
        # Even if a fake human object is presented, unattested identity
        # cannot approve; only admin-enrolled attested humans can.
        k, _ak, bob_key, _mk, alice, bob, mallory, auth = make_kernel()
        sock_key = ActorKey()
        sock = Principal("sock", "human", "human-sock",
                         sock_key.public_key_hex)
        e = effect("pay", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            approve(k, e, alice, sock, sock_key)
        # Positive control: attested bob approves and it executes.
        ap = approve(k, e, alice, bob, bob_key)
        r = k.gateway.submit(
            alice, auth, e, "company",
            signature_hex=sign_request(_ak, e, "company", ap.approval_id, deployment_id=k.deployment_id),
            approval_id=ap.approval_id)
        self.assertEqual(r.status, "executed")

    def test_unsigned_grant_and_authority_registration_denied(self):
        k, alice_key, _bk, mallory_key, alice, bob, mallory, auth = \
            make_kernel()
        with self.assertRaises(ValidationError):
            k.grant("mallory", ["pay"], risk_ceiling="R3")
        with self.assertRaises(ValidationError):
            k.register_authority(Authority(
                "self-granted", "mallory", frozenset({"pay"}),
                frozenset({"r1"}), time.time() + 3600, 1000.0, 3, 100,
                "R3"))


class TestN03DurableState(unittest.TestCase):
    def test_replay_budget_and_max_calls_survive_restart(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "gateway-state.db")
            k, alice_key, _bk, _mk, alice, bob, mallory, auth = \
                make_kernel(state_path=state)
            self.assertTrue(k.status()["durable_state"])
            auth = grant_authority(k, k._admin_key, "alice", ["echo"],
                                   budget=100.0, max_calls=1000,
                                   risk_ceiling="R3")
            e = effect(cost=60.0)
            sig = sign_request(alice_key, e, "mock", deployment_id=k.deployment_id)
            r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
            self.assertEqual(r.status, "executed")
            k.close()

            # Fresh Kernel (new process equivalent) on the same state DB.
            # Principals/authorities are re-enrolled identically (same
            # keys/ids); consumption must come from the durable store.
            k2 = Kernel(state_path=state)
            k2.shell.context = COMPANY
            k2.register_principal(Principal(
                "root-admin", "service", None,
                k._admin_key.public_key_hex), genesis=True)
            alice2 = enroll_principal(k2, k._admin_key, Principal(
                "alice", "agent", "human-alice",
                alice_key.public_key_hex))
            auth2 = Authority(auth.authority_id, "alice", auth.operations,
                              auth.resources, auth.expires_at, auth.budget,
                              auth.max_depth, auth.max_calls, "R3")
            from uaoxxx.client import sign_authority, mature_capability
            k2.register_authority(
                auth2, admin_signature_hex=sign_authority(k._admin_key, auth2, deployment_id=k.deployment_id))
            # Replay of the exact same signed request: denied.
            r = k2.gateway.submit(alice2, auth2, e, "mock",
                                  signature_hex=sig)
            self.assertEqual(r.status, "denied")
            self.assertIn("replay", r.reason)
            # Cumulative budget: 60 already spent of 100; 50 more denied.
            e2 = effect(cost=50.0)
            r = k2.gateway.submit(
                alice2, auth2, e2, "mock",
                signature_hex=sign_request(alice_key, e2, "mock", deployment_id=k.deployment_id))
            self.assertEqual(r.status, "denied")
            self.assertIn("budget", r.reason)
            # Within remaining budget still executes.
            e3 = effect(cost=40.0)
            r = k2.gateway.submit(
                alice2, auth2, e3, "mock",
                signature_hex=sign_request(alice_key, e3, "mock", deployment_id=k.deployment_id))
            self.assertEqual(r.status, "executed")
            k2.close()

    def test_max_calls_survives_restart(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.db")
            k = Kernel(state_path=state)
            key, admin_key = ActorKey(), ActorKey()
            k.register_principal(Principal(
                "root-admin", "service", None, admin_key.public_key_hex),
                genesis=True)
            alice = enroll_principal(k, admin_key, Principal(
                "alice", "agent", "human-alice", key.public_key_hex))
            auth = grant_authority(k, admin_key, "alice", ["echo"],
                                   max_calls=1, risk_ceiling="R3")
            e = effect()
            self.assertEqual(k.gateway.submit(
                alice, auth, e, "mock",
                signature_hex=sign_request(key, e, "mock", deployment_id=k.deployment_id)).status,
                "executed")
            k.close()
            k2 = Kernel(state_path=state)
            k2.register_principal(Principal(
                "root-admin", "service", None, admin_key.public_key_hex),
                genesis=True)
            alice2 = enroll_principal(k2, admin_key, Principal(
                "alice", "agent", "human-alice", key.public_key_hex))
            from uaoxxx.client import sign_authority
            auth2 = Authority(auth.authority_id, "alice", auth.operations,
                              auth.resources, auth.expires_at, auth.budget,
                              auth.max_depth, auth.max_calls, "R3")
            k2.register_authority(
                auth2, admin_signature_hex=sign_authority(admin_key, auth2, deployment_id=k.deployment_id))
            e2 = effect()
            r = k2.gateway.submit(
                alice2, auth2, e2, "mock",
                signature_hex=sign_request(key, e2, "mock", deployment_id=k.deployment_id))
            self.assertEqual(r.status, "denied")
            self.assertIn("max_calls", r.reason)
            k2.close()


class TestN04Keyless(unittest.TestCase):
    def test_keyless_principal_cannot_execute_anything(self):
        k, alice_key, _bk, _mk, alice, bob, mallory, auth = make_kernel()
        keyless = enroll_principal(
            k, k._admin_key, Principal("keyless", "machine", "human-keyless"))
        kauth = grant_authority(k, k._admin_key, "keyless", ["echo", "read"],
                                risk_ceiling="R3")
        for op, risk in (("read", "R0"), ("echo", "R1")):
            e = effect(op, principal="keyless", risk=risk)
            before = len(k.audit.entries)
            r = k.gateway.submit(keyless, kauth, e, "mock")
            self.assertEqual(r.status, "denied", op)
            self.assertIn("keyless", r.reason)
            self.assertGreater(len(k.audit.entries), before)


class TestN05InboxMandatory(unittest.TestCase):
    def test_operation_without_matured_capability_denied(self):
        k, alice_key, bob_key, _mk, alice, bob, mallory, auth = make_kernel()
        # Onboard a brand-new operation (policy floor + context + grant)
        # but NO inbox capability: must deny (previously executed).
        k.policy.known_operations.add("archive")
        k.policy.operation_min_risk["archive"] = "R1"
        k.policy.operation_min_cost["archive"] = 1.0  # R6 H-01
        # R7-10: onboarding declares the classification too.
        k.policy.non_financial_operations = \
            k.policy.non_financial_operations | {"archive"}
        k.shell.context = ContextPack(
            "company", "company", ["mock"], ["echo", "archive"])
        aauth = grant_authority(k, k._admin_key, "alice", ["archive"],
                                risk_ceiling="R3")
        e = effect("archive")
        r = k.gateway.submit(alice, aauth, e, "mock",
                             signature_hex=sign_request(alice_key, e, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("capability", r.reason)
        # Mature it through the inbox (distinct attested human approves).
        k.inbox.discover(Capability("cap-archive", "archive", "R1"), alice)
        mature_capability(k, bob_key, bob, "cap-archive", resources=["internal:archive"], test_evidence=run_capability_check(k, "cap-archive", ["internal:archive"]))
        e2 = effect("archive")
        r = k.gateway.submit(alice, aauth, e2, "mock",
                             signature_hex=sign_request(alice_key, e2, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed")

    def test_cleared_inbox_denies_builtin_operation(self):
        k, alice_key, _bk, _mk, alice, bob, mallory, auth = make_kernel()
        k.inbox._items.clear()  # no capabilities at all
        e = effect("write")
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign_request(alice_key, e, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("capability", r.reason)


class TestN07GuardedChecks(unittest.TestCase):
    """Mutation guards: removing any of these three checks must turn a
    denied request into an executed one; these tests pin them."""

    def test_authority_must_equal_chain_head(self):
        k, alice_key, _bk, mallory_key, alice, bob, mallory, auth = \
            make_kernel()
        child = k.gateway.delegation.delegate(auth, "mallory",
                                              operations=["echo"],
                                              budget=10.0)
        link_sig = sign_delegation_link(alice_key, auth, child, deployment_id=k.deployment_id)
        # Present the ROOT authority with a chain whose head is the child.
        e = effect(principal="mallory")
        r = k.gateway.submit(
            mallory, auth, e, "mock",
            signature_hex=sign_request(mallory_key, e, "mock", None,
                                       [auth, child], [link_sig], deployment_id=k.deployment_id),
            delegation_chain=[auth, child],
            delegation_signatures=[link_sig])
        self.assertEqual(r.status, "denied")
        self.assertIn("chain head", r.reason)

    def test_operation_must_be_in_context_pack(self):
        k, alice_key, _bk, _mk, alice, bob, mallory, auth = make_kernel()
        k.shell.context = ContextPack("lab", "lab", ["mock"],
                                      ["echo", "read"])  # no write
        e = effect("write")
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign_request(alice_key, e, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("context", r.reason)

    def test_authority_must_belong_to_principal(self):
        k, alice_key, _bk, mallory_key, alice, bob, mallory, auth = \
            make_kernel()
        # mallory presents alice's registered authority directly.
        e = effect(principal="mallory")
        r = k.gateway.submit(
            mallory, auth, e, "mock",
            signature_hex=sign_request(mallory_key, e, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("does not belong", r.reason)


class TestN10RequestSignatureScope(unittest.TestCase):
    def test_adapter_swap_invalidates_signature(self):
        k, alice_key, _bk, _mk, alice, bob, mallory, auth = make_kernel()
        e = effect()
        sig_for_mock = sign_request(alice_key, e, "mock", deployment_id=k.deployment_id)
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sig_for_mock)
        self.assertEqual(r.status, "denied")
        self.assertIn("signature", r.reason)

    def test_approval_swap_invalidates_signature(self):
        k, alice_key, bob_key, _mk, alice, bob, mallory, auth = make_kernel()
        e = effect("pay", resource="r1", cost=5, risk="R3")
        ap = approve(k, e, alice, bob, bob_key)
        sig_without_approval = sign_request(alice_key, e, "company", deployment_id=k.deployment_id)
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sig_without_approval,
                             approval_id=ap.approval_id)
        self.assertEqual(r.status, "denied")
        self.assertIn("signature", r.reason)
        self.assertFalse(ap.used)

    def test_delegation_chain_swap_invalidates_signature(self):
        k, alice_key, _bk, mallory_key, alice, bob, mallory, auth = \
            make_kernel()
        child = k.gateway.delegation.delegate(auth, "mallory",
                                              operations=["echo"],
                                              budget=10.0)
        link_sig = sign_delegation_link(alice_key, auth, child, deployment_id=k.deployment_id)
        e = effect(principal="mallory")
        sig_without_chain = sign_request(mallory_key, e, "mock", deployment_id=k.deployment_id)
        r = k.gateway.submit(
            mallory, child, e, "mock", signature_hex=sig_without_chain,
            delegation_chain=[auth, child],
            delegation_signatures=[link_sig])
        self.assertEqual(r.status, "denied")
        self.assertIn("signature", r.reason)


class TestN08N09Artifacts(unittest.TestCase):
    def test_readme_uses_bash_release_check(self):
        with open(os.path.join(ROOT, "README.md")) as f:
            readme = f.read()
        self.assertIn("bash release-check.sh", readme)
        self.assertFalse(any(line.strip().startswith("./release-check.sh")
                             for line in readme.splitlines()))

    def test_weights_manifest_covers_published_weights(self):
        path = os.path.join(ROOT, "artifacts", "hf", "model", "manifests",
                            "weights_manifest.json")
        self.assertTrue(os.path.exists(path),
                        "signed weights_manifest.json must exist (N-09)")
        with open(path) as f:
            manifest = json.load(f)
        entries = {e["path"]: e for e in manifest["weights"]}
        # Every local candidate weights file is covered with a true hash.
        model_root = os.path.join(ROOT, "artifacts", "hf", "model")
        for dirpath, _dirs, files in os.walk(model_root):
            for name in files:
                if name == "weights.json":
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, model_root)
                    self.assertIn(rel, entries)
                    with open(full, "rb") as fh:
                        digest = hashlib.sha256(fh.read()).hexdigest()
                    self.assertEqual(entries[rel]["sha256"], digest)
        # Owner directive 2026-12-26 section 2, case B: no approved
        # latest exists, so the manifest covers candidates only.
        self.assertEqual(manifest["latest_status"], "none_approved")
        self.assertFalse(any("/latest/" in p for p in entries))
        # Signature verifies with the embedded public key only.
        from training.signing import verify_signature
        self.assertTrue(verify_signature(manifest["signature"],
                                         _manifest_message(manifest)))


def _manifest_message(manifest):
    from training.data import canonical
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return canonical(body)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
