import os, sys, time, unittest, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.categories import Authority, Capability, Effect, Evidence, Principal, canonical_json
from uaoxxx.client import (run_capability_check, ActorKey, enroll_principal, grant_authority,
                           sign_request,
                           mature_capability, make_test_evidence)
from uaoxxx.crypto import verify_ed25519, verify_sshsig
from uaoxxx.delegation import DelegationAuthority, attenuation_violations
from uaoxxx.errors import *
from uaoxxx.approvals import approval_signing_message
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack, MockAdapter

def make_kernel():
    k = Kernel()
    # P-02: root-admin trust root separate from alice the requester.
    admin_key = ActorKey()
    k.register_principal(Principal("root-admin", "service", None,
                                   admin_key.public_key_hex), genesis=True)
    k._admin_key = admin_key
    key = ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", key.public_key_hex))
    bob_key = ActorKey()
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    k._bob_key = bob_key
    k.shell.context = ContextPack("company", "company", ["mock", "company"], ["echo", "read", "pay"])
    auth = grant_authority(k, admin_key, "alice", ["echo", "pay", "read"], resources=["r1"], risk_ceiling="R3")
    mature_capability(k, bob_key, bob, "internal:pay", resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))  # P-05/Q-01
    # P-05: echo seeds activated only for internal:echo; bob re-scopes
    # it to r1 explicitly (recorded), as a deployment would.
    mature_capability(k, bob_key, bob, "internal:echo", resources=["r1"], test_evidence=run_capability_check(k, "internal:echo", ["r1"]))
    return k, key, alice, bob, auth

def approve_signed(k, e, alice, bob):
    sig = k._bob_key.sign(approval_signing_message(e, alice.principal_id, bob.principal_id, deployment_id=k.deployment_id))
    return k.approvals.approve(e, alice, bob, signature_hex=sig)

def signed(key, effect, adapter="mock", approval_id=None,
           deployment_id=None):
    return sign_request(key, effect, adapter, approval_id,
                        deployment_id=deployment_id)

class TestCategories(unittest.TestCase):
    def test_human_requires_identity(self):
        with self.assertRaises(ValidationError): Principal("x", "human")
    def test_unknown_actor_kind_rejected(self):
        with self.assertRaises(ValidationError): Principal("x", "superuser")
    def test_bad_pubkey_rejected(self):
        with self.assertRaises(ValidationError): Principal("x", "agent", None, "zz")
    def test_no_privileged_user_kind(self):
        # R6 L-10: assert, don't just construct -- every kind is a
        # plain Principal with no privilege field, and privileged
        # kind names are refused.
        for kind in ("human", "machine", "institution", "state", "agent", "service"):
            p = Principal("p", kind, "h1" if kind == "human" else None)
            self.assertEqual(p.kind, kind)
            self.assertFalse(hasattr(p, "is_admin"))
            self.assertFalse(hasattr(p, "privileges"))
        for kind in ("admin", "root", "superuser", "owner"):
            with self.assertRaises(ValidationError):
                Principal("p", kind)

class TestCrypto(unittest.TestCase):
    def test_ed25519_real_verify(self):
        key = ActorKey()
        sig = key.sign(b"hello")
        self.assertTrue(verify_ed25519(key.public_key_hex, b"hello", sig))
        self.assertFalse(verify_ed25519(key.public_key_hex, b"hellx", sig))
        self.assertFalse(verify_ed25519(key.public_key_hex, b"hello", "00" * 64))
        self.assertFalse(verify_ed25519(key.public_key_hex, b"hello", "nothex"))
    def test_sshsig_real_ssh_keygen(self):
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-f", f"{d}/id", "-N", ""],
                           check=True, capture_output=True)
            msg = b"uaoxxx sshsig test"
            with open(f"{d}/msg", "wb") as f: f.write(msg)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", f"{d}/id",
                            "-n", "uaoxxx", f"{d}/msg"], check=True, capture_output=True)
            pub = open(f"{d}/id.pub").read()
            sig = open(f"{d}/msg.sig").read()
            self.assertTrue(verify_sshsig(pub, "uaoxxx", msg, sig))
            self.assertFalse(verify_sshsig(pub, "uaoxxx", b"tampered", sig))
            self.assertFalse(verify_sshsig(pub, "other-ns", msg, sig))

class TestDelegation(unittest.TestCase):
    def setUp(self):
        self.parent = Authority("a", "alice", frozenset({"echo", "pay"}),
                                frozenset({"r1", "r2"}), time.time() + 3600,
                                100.0, 3, 100, "R2")
        self.d = DelegationAuthority()
    def test_attenuated_child_ok_and_depth_decreases(self):
        child = self.d.delegate(self.parent, "child", operations=["echo"], budget=10)
        self.assertEqual(child.max_depth, 2)
        self.assertTrue(self.d.verify_chain([self.parent, child], expected_root=self.parent))
    def test_every_expansion_dimension_rejected(self):
        cases = [
            dict(operations=["echo", "pay", "admin"]),
            dict(resources=["r1", "r3"]),
            dict(expires_at=self.parent.expires_at + 10),
            dict(budget=101.0),
            dict(max_calls=101),
            dict(risk_ceiling="R3"),
        ]
        for kw in cases:
            with self.assertRaises(DelegationError, msg=str(kw)):
                self.d.delegate(self.parent, "child", **kw)
    def test_depth_exhaustion_fail_closed(self):
        leaf = Authority("l", "x", frozenset({"echo"}), frozenset(),
                         time.time() + 60, 1.0, 0, 1, "R1")
        with self.assertRaises(DelegationError): self.d.delegate(leaf, "y")
    def test_chain_expansion_detected(self):
        bad = Authority("b", "c", frozenset({"echo", "pay", "x"}), frozenset(),
                        time.time() + 60, 1.0, 2, 1, "R1")
        self.assertFalse(self.d.verify_chain([self.parent, bad], expected_root=self.parent))
        self.assertTrue(attenuation_violations(self.parent, bad))

class TestGateway(unittest.TestCase):
    def test_happy_path_signed(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0, "R1")
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed")
        self.assertTrue(k.audit.verify()[0])
    def test_bad_signature_denied(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0, "R1")
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex="00" * 64)
        self.assertEqual(r.status, "denied")
    def test_unknown_operation_fail_closed(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "launch_missiles", "alice", "r1", {}, 0, "R1")
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
    def test_no_authority_fail_closed(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0, "R1")
        r = k.gateway.submit(alice, None, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
    def test_expired_authority_denied(self):
        k, key, alice, bob, auth = make_kernel()
        old = Authority("o", "alice", frozenset({"echo"}), frozenset(),
                        time.time() - 1, 10, 1, 10, "R3")
        e = Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0, "R1")
        r = k.gateway.submit(alice, old, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
    def test_high_risk_requires_distinct_human_approval_single_use(self):
        k, key, alice, bob, auth = make_kernel()
        # R7-10 fixture conformance: declared amount field.
        e = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {"amount": 5}, 5, "R3")
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")  # no approval presented
        approval = approve_signed(k, e, alice, bob)
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=signed(key, e, "mock",
                                                  approval.approval_id, deployment_id=k.deployment_id),
                             approval_id=approval.approval_id)
        self.assertEqual(r.status, "executed")
        # single-use: replaying same approval on a fresh identical effect fails fingerprint/use
        with self.assertRaises(ApprovalError):
            k.approvals.consume(approval.approval_id, e)
    def test_self_approval_same_human_two_identities_forbidden(self):
        k, key, alice, bob, auth = make_kernel()
        alice2 = Principal("alice-alt", "agent", "human-alice")
        e = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {}, 5, "R3")
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, alice2)
    def test_approval_fingerprint_binding(self):
        k, key, alice, bob, auth = make_kernel()
        e1 = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {"amt": 5}, 5, "R3")
        e2 = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {"amt": 5000}, 5, "R3")
        a = approve_signed(k, e1, alice, bob)
        with self.assertRaises(ApprovalError): k.approvals.consume(a.approval_id, e2)
    def test_unknown_outcome_no_retry_until_verified_evidence(self):
        k, key, alice, bob, auth = make_kernel()
        k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
        k.gateway.adapters = k.adapters
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0, "R1")
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "unknown_outcome")
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.assert_retry_allowed(e)
        unverified = Evidence("ev1", "receipt", e.effect_id, {}, verified=False)
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(e, unverified, "executed")
        # H-01: the requester's own key cannot attest its unknown
        # outcome; a distinct attested human (bob) can.
        ev = Evidence("ev2", "receipt", e.effect_id, {"tx": "1", "resolution": "executed"})
        self_signed = ev.with_verification(
            key.public_key_hex, key.sign(ev.signing_message()))
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(e, self_signed, "executed")
        verified = ev.with_verification(
            k._bob_key.public_key_hex,
            k._bob_key.sign(ev.signing_message()))
        k.reconciler.reconcile(e, verified, "executed")
        self.assertEqual(e.status, "reconciled")
        k.reconciler.assert_retry_allowed(e)  # no raise after reconciliation
    def test_capacity_fail_closed(self):
        k, key, alice, bob, auth = make_kernel()
        k.gateway.max_active = 0
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {}, 0, "R1")
        with self.assertRaises(CapacityError):
            k.gateway.submit(alice, auth, e, "mock", signature_hex=signed(key, e, deployment_id=k.deployment_id))

class TestAudit(unittest.TestCase):
    def test_chain_and_anchor_detect_tampering(self):
        k, *_ = make_kernel()
        for i in range(5): k.audit.append("ev", "alice", {"i": i})
        self.assertTrue(k.audit.verify()[0])
        k.anchor.anchor(k.audit)
        self.assertTrue(k.anchor.verify_against(k.audit)[0])
        # replacement
        k.audit.entries[2].detail = {"i": 999}
        self.assertFalse(k.audit.verify()[0])
    def test_anchor_detects_truncation_and_rollback(self):
        k, *_ = make_kernel()
        for i in range(5): k.audit.append("ev", "alice", {"i": i})
        k.anchor.anchor(k.audit)
        k.audit.entries = k.audit.entries[:3]  # rollback: bare chain still valid
        self.assertTrue(k.audit.verify()[0])
        self.assertFalse(k.anchor.verify_against(k.audit)[0])
    def test_deletion_detected(self):
        k, *_ = make_kernel()
        for i in range(5): k.audit.append("ev", "alice", {"i": i})
        del k.audit.entries[2]
        self.assertFalse(k.audit.verify()[0])

class TestInbox(unittest.TestCase):
    def test_no_stage_skip_and_distinct_human(self):
        k, key, alice, bob, auth = make_kernel()
        cap = Capability("cap1", "echo", "R1")
        k.inbox.discover(cap, alice)
        with self.assertRaises(InboxError):
            k.inbox._advance("cap1", "tested", alice, make_test_evidence("cap1-test", "ok"))
        k.inbox._advance("cap1", "quarantined", alice)
        k.inbox._advance("cap1", "inspected", alice)
        with self.assertRaises(InboxError):
            k.inbox._advance("cap1", "tested", alice, {"passed": False, "test_id": "t", "result_sha256": "0"*64, "recorded_at": 1.0})
        k.inbox._advance("cap1", "tested", alice, make_test_evidence("cap1-test", "ok"))
        alice_human = Principal("alice-h", "human", "human-alice")
        with self.assertRaises(InboxError):
            k.inbox._advance("cap1", "approved", alice_human)
        k.inbox._advance("cap1", "approved", bob)
        k.inbox._advance("cap1", "activated", bob)
        self.assertTrue(k.inbox.is_active("cap1"))

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
