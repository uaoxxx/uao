"""Adversarial regression tests for the kernel audit findings (K/A/X).

Each test names the finding it pins down.  Several are mutation killers
(X-01): removing the named check must make the test fail.
"""
import json, math, os, sqlite3, sys, tempfile, time, unittest, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.approvals import ApprovalStore, approval_signing_message
from uaoxxx.audit import AuditChain, ExternalAnchor
from uaoxxx.categories import (Authority, Capability, Effect, Evidence,
                               Principal, canonical_json)
from uaoxxx.client import (run_capability_check, ActorKey, enroll_principal, grant_authority,
                           sign_delegation_link, sign_request,
                           mature_capability)
from uaoxxx.crypto import verify_sshsig
from uaoxxx.delegation import DelegationAuthority, attenuation_violations
from uaoxxx.errors import *
from uaoxxx.kernel import Kernel
from uaoxxx.kernel_lock import KERNEL_FILES
from uaoxxx.learning import learning_signing_message
from uaoxxx.policy import PolicyEngine
from uaoxxx.shell import DEFAULT_CONTEXTS, MockAdapter
from uaoxxx.store import AuditStore

COMPANY = DEFAULT_CONTEXTS[1]  # adapters company/http/webhook; ops echo/approve/pay
HISTORY = [{"decision": "accept", "context": "echo",
            "approval_present": i % 4 != 0} for i in range(40)]

def make_kernel(context=None, budget=1000.0, max_calls=1000):
    k = Kernel()
    if context is not None:
        k.shell.context = context
    # P-02 role separation: root-admin is the genesis trust root and
    # never executes; alice is an enrolled requester, bob/carol are
    # attested human approvers.  Admin key kept on k for enroll/grant
    # call sites in tests.
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    k._admin_key = admin_key
    alice_key, bob_key, carol_key = ActorKey(), ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    carol = enroll_principal(k, admin_key, Principal(
        "carol", "human", "human-carol", carol_key.public_key_hex))
    auth = grant_authority(k, admin_key, "alice",
                           ["echo", "read", "write", "pay", "execute"],
                           resources=["r1"], budget=budget,
                           max_calls=max_calls, risk_ceiling="R3")
    # P-05: R2/R3 built-ins seed proposed; bob (attested human,
    # distinct from discoverer/admin) matures pay/execute for r1.
    for op in ("pay", "execute"):
        mature_capability(k, bob_key, bob, f"internal:{op}", resources=["r1"], test_evidence=run_capability_check(k, f"internal:{op}", ["r1"]))
    return k, alice_key, bob_key, carol_key, alice, bob, carol, auth

def effect(op="echo", principal="alice", resource=None, cost=0.0, risk="R1",
           **kw):
    # R7-10 fixture conformance: financial effects carry the
    # schema-declared amount field.
    params = {"amount": float(cost)} if op in ("pay", "transfer") else {}
    return Effect(uuid.uuid4().hex, op, principal, resource, params, cost, risk, **kw)

def sign(key, e, adapter="mock", approval_id=None, chain=None, sigs=None,
         deployment_id=None):
    return sign_request(key, e, adapter, approval_id, chain, sigs,
                        deployment_id=deployment_id)

def approve_signed(k, e, requester, approver, approver_key):
    sig = approver_key.sign(approval_signing_message(
        e, requester.principal_id, approver.principal_id, deployment_id=k.deployment_id))
    return k.approvals.approve(e, requester, approver, signature_hex=sig)

class TestAuthenticationRegistry(unittest.TestCase):
    """K-01: authentication against kernel.principals/authorities."""

    def test_unregistered_principal_forged_authority_denied_and_audited(self):
        k, *_rest, auth = make_kernel()
        mallory = Principal("mallory", "agent", "human-mallory")
        forged = Authority("forged", "mallory", frozenset({"pay"}),
                           frozenset({"r1"}), time.time() + 3600, 1e9, 3,
                           1000, "R3")
        before = len(k.audit.entries)
        e = effect("pay", "mallory", "r1", 5, "R0")
        r = k.gateway.submit(mallory, forged, e, "mock")
        self.assertEqual(r.status, "denied")
        self.assertGreater(len(k.audit.entries), before)

    def test_forged_lookalike_principal_denied(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        # Same id/operator, attacker's key: differs from the registry.
        evil_key = ActorKey()
        forged = Principal("alice", "agent", "human-alice",
                           evil_key.public_key_hex)
        e = effect()
        r = k.gateway.submit(forged, auth, e, "mock",
                             signature_hex=sign(evil_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("registered", r.reason)

    def test_unregistered_or_tampered_authority_denied(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        unregistered = Authority("nope", "alice", frozenset({"echo"}),
                                 frozenset(), time.time() + 3600, 100, 3,
                                 100, "R3")
        r = k.gateway.submit(alice, unregistered, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        # Same authority_id, inflated budget: not the registered grant.
        tampered = Authority(auth.authority_id, "alice", auth.operations,
                             auth.resources, auth.expires_at, 1e12,
                             auth.max_depth, auth.max_calls, "R3")
        e2 = effect()
        r = k.gateway.submit(alice, tampered, e2, "mock",
                             signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")

    def test_signature_mandatory_when_registered_key_exists(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        self.assertEqual(k.gateway.submit(alice, auth, e, "mock").status,
                         "denied")
        e2 = effect()
        self.assertEqual(k.gateway.submit(
            alice, auth, e2, "mock", signature_hex="00" * 64).status, "denied")
        e3 = effect()
        self.assertEqual(k.gateway.submit(
            alice, auth, e3, "mock",
            signature_hex=sign(alice_key, e3, deployment_id=k.deployment_id)).status, "executed")

    def test_register_principal_with_authority_and_no_replacement(self):
        k = Kernel()
        key = ActorKey()
        p = Principal("dave", "agent", "human-dave", key.public_key_hex)
        auth = Authority("auth-dave", "dave", frozenset({"echo"}),
                         frozenset(), time.time() + 3600, 10, 1, 10, "R1")
        # P-02: dave is enrolled by a separate genesis admin; the
        # admin itself could not execute this effect.
        admin_key = ActorKey()
        k.register_principal(Principal(
            "root-admin", "service", None, admin_key.public_key_hex),
            genesis=True)
        enroll_principal(k, admin_key, p, auth)
        self.assertIn("auth-dave", k.authorities)
        e = effect(principal="dave")
        r = k.gateway.submit(p, auth, e, "mock", signature_hex=sign(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed")
        with self.assertRaises(ValidationError):
            k.register_principal(Principal("dave", "human", "human-other"))
        with self.assertRaises(ValidationError):
            grant_authority(k, admin_key, "ghost", ["echo"])

    def test_delegation_chain_rooted_in_registry(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        child_key = ActorKey()
        child_p = enroll_principal(k, k._admin_key, Principal(
            "alice-child", "agent", "human-alice", child_key.public_key_hex))
        child = k.gateway.delegation.delegate(auth, "alice-child",
                                              operations=["echo"], budget=10)
        link_sig = sign_delegation_link(alice_key, auth, child, deployment_id=k.deployment_id)
        e = effect(principal="alice-child")
        r = k.gateway.submit(child_p, child, e, "mock",
                             signature_hex=sign(child_key, e, chain=[auth, child],
                                                sigs=[link_sig], deployment_id=k.deployment_id),
                             delegation_chain=[auth, child],
                             delegation_signatures=[link_sig])
        self.assertEqual(r.status, "executed")
        # Forged root: same shape, never registered.
        forged_root = Authority("forged-root", "alice", auth.operations,
                                auth.resources, auth.expires_at, auth.budget,
                                auth.max_depth, auth.max_calls, "R3")
        e2 = effect(principal="alice-child")
        r = k.gateway.submit(child_p, child, e2, "mock",
                             signature_hex=sign(child_key, e2,
                                                chain=[forged_root, child],
                                                sigs=[link_sig], deployment_id=k.deployment_id),
                             delegation_chain=[forged_root, child],
                             delegation_signatures=[link_sig])
        self.assertEqual(r.status, "denied")

class TestRiskFloor(unittest.TestCase):
    """K-02 + X-01 (unknown operation fail-closed, R3 flag)."""

    def test_pay_declared_r0_is_raised_to_r3_and_needs_approval(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, auth = make_kernel(COMPANY)
        e = effect("pay", resource="r1", cost=5, risk="R0")
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sign(alice_key, e, "company", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertEqual(r.effective_risk, "R3")
        approval = approve_signed(k, e, alice, bob, bob_key)
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sign(alice_key, e, "company",
                                                approval.approval_id, deployment_id=k.deployment_id),
                             approval_id=approval.approval_id)
        self.assertEqual(r.status, "executed")
        self.assertEqual(r.effective_risk, "R3")

    def test_policy_r3_distinct_human_flag(self):  # mutation: flag disabled
        k, _ak, _bk, _ck, alice, _b, _c, auth = make_kernel()
        decision = k.policy.evaluate(alice, auth,
                                     effect("pay", resource="r1", risk="R0"))
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.requires_approval)
        self.assertTrue(decision.requires_distinct_human)
        self.assertEqual(decision.effective_risk, "R3")

    def test_unknown_operation_fail_closed(self):  # mutation: fail-closed removed
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect("launch_missiles")
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertGreater(len(k.audit.entries), before)
        # Known-listed but no risk floor: still unknown to policy.
        policy = PolicyEngine(known_operations={"echo", "archive"})
        decision = policy.evaluate(alice, auth, effect("archive"))
        self.assertFalse(decision.allowed)

    def test_risk_ceiling_uses_effective_risk(self):
        k, alice_key, _bk, _ck, alice, _b, _c, _auth = make_kernel(COMPANY)
        low = grant_authority(k, k._admin_key, "alice", ["pay"],
                              resources=["r1"], risk_ceiling="R1")
        e = effect("pay", resource="r1", cost=5, risk="R0")
        r = k.gateway.submit(alice, low, e, "company",
                             signature_hex=sign(alice_key, e, "company", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("ceiling", r.reason)

class TestApprovalsSoD(unittest.TestCase):
    """K-05/K-06/K-20 + X-01 (approval expiry, principal mismatch)."""

    def test_r3_machine_approver_rejected(self):
        k, alice_key, _bk, _ck, alice, _b, _c, _auth = make_kernel()
        machine_key = ActorKey()
        machine = enroll_principal(k, k._admin_key, Principal(
            "approver-bot", "machine", "human-bot", machine_key.public_key_hex))
        e = effect("pay", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            approve_signed(k, e, alice, machine, machine_key)

    def test_missing_identities_rejected(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, _auth = make_kernel()
        # Machine requester with no responsible operator (K-06).
        bot = enroll_principal(k, k._admin_key, Principal("bot", "machine"))
        e = effect("pay", principal="bot", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            approve_signed(k, e, bot, bob, bob_key)
        # Approver with no human identity at all.
        anon_key = ActorKey()
        anon = enroll_principal(k, k._admin_key, Principal(
            "anon", "machine", None, anon_key.public_key_hex))
        e2 = effect("pay", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            approve_signed(k, e2, alice, anon, anon_key)

    def test_operator_cannot_approve_own_machine(self):
        k, alice_key, bob_key, _ck, _alice, bob, _c, _auth = make_kernel()
        bot = enroll_principal(k, k._admin_key,
                               Principal("bob-bot", "agent", "human-bob"))
        e = effect("pay", principal="bob-bot", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            approve_signed(k, e, bot, bob, bob_key)

    def test_approver_without_key_cannot_approve_r2_plus(self):
        k, alice_key, _bk, _ck, alice, _b, _c, _auth = make_kernel()
        keyless = enroll_principal(k, k._admin_key,
                                   Principal("erin", "human", "human-erin"))
        e = effect("execute", risk="R0")  # floor R2
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, keyless)

    def test_unsigned_or_forged_approval_rejected(self):
        k, _ak, bob_key, _ck, alice, bob, _c, _auth = make_kernel()
        e = effect("pay", resource="r1", cost=5, risk="R3")
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, bob)  # no signature
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, bob, signature_hex="00" * 64)
        approval = approve_signed(k, e, alice, bob, bob_key)
        approval.signature_hex = "00" * 64  # tamper after issuance
        with self.assertRaises(ApprovalError):
            k.approvals.consume(approval.approval_id, e)

    def test_approval_expiry_enforced(self):  # mutation: expiry check removed
        k, _ak, bob_key, _ck, alice, bob, _c, _auth = make_kernel()
        e = effect("pay", resource="r1", cost=5, risk="R3")
        approval = approve_signed(k, e, alice, bob, bob_key)
        approval.expires_at = time.time() - 1
        with self.assertRaises(ApprovalError):
            k.approvals.consume(approval.approval_id, e)

    def test_approval_single_use_and_fingerprint_bound(self):
        k, _ak, bob_key, _ck, alice, bob, _c, _auth = make_kernel()
        e = effect("pay", resource="r1", cost=5, risk="R3")
        other = effect("pay", resource="r1", cost=500, risk="R3")
        approval = approve_signed(k, e, alice, bob, bob_key)
        with self.assertRaises(ApprovalError):
            k.approvals.consume(approval.approval_id, other)
        k.approvals.consume(approval.approval_id, e)
        with self.assertRaises(ApprovalError):
            k.approvals.consume(approval.approval_id, e)

    def test_effect_principal_mismatch_denied_audited(self):  # X-01
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect(principal="bob")
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertGreater(len(k.audit.entries), before)

class TestReplayAndBounds(unittest.TestCase):
    """K-07/K-04 + X-01 (budget)."""

    def test_replay_executed_once_then_denied_audited(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        sig = sign(alice_key, e, deployment_id=k.deployment_id)
        self.assertEqual(k.gateway.submit(alice, auth, e, "mock",
                                          signature_hex=sig).status, "executed")
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
        self.assertEqual(r.status, "denied")
        self.assertIn("replay", r.reason)
        self.assertGreater(len(k.audit.entries), before)
        self.assertEqual(k.adapters["mock"].executed.count(e.effect_id), 1)

    def test_idempotency_key_reuse_for_other_effect_denied(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        k.gateway.submit(alice, auth, e, "mock", signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        e2 = effect(idempotency_key=e.idempotency_key)
        r = k.gateway.submit(alice, auth, e2, "mock",
                             signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")

    def test_max_calls_cumulative(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel(max_calls=2)
        for _ in range(2):
            e = effect()
            self.assertEqual(k.gateway.submit(
                alice, auth, e, "mock",
                signature_hex=sign(alice_key, e, deployment_id=k.deployment_id)).status, "executed")
        e = effect()
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("max_calls", r.reason)

    def test_cumulative_budget(self):  # mutation: budget check removed
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel(budget=10.0)
        e = effect(cost=6.0)
        self.assertEqual(k.gateway.submit(alice, auth, e, "mock",
                                          signature_hex=sign(alice_key, e, deployment_id=k.deployment_id)).status,
                         "executed")
        e2 = effect(cost=6.0)  # each fits alone; together they exceed
        r = k.gateway.submit(alice, auth, e2, "mock",
                             signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("budget", r.reason)
        e3 = effect(cost=11.0)  # single request over budget
        r = k.gateway.submit(alice, auth, e3, "mock",
                             signature_hex=sign(alice_key, e3, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")

class TestFiniteNumbers(unittest.TestCase):
    """K-03/K-09: NaN/Inf rejected everywhere numeric."""

    def test_constructors_reject_nan_inf(self):
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValidationError):
                effect(cost=bad)
            with self.assertRaises(ValidationError):
                Authority("a", "alice", frozenset({"echo"}), frozenset(),
                          time.time() + 60, bad, 1, 1, "R1")
            with self.assertRaises(ValidationError):
                Authority("a", "alice", frozenset({"echo"}), frozenset(),
                          bad, 10, 1, 1, "R1")
            with self.assertRaises(ApprovalError):
                ApprovalStore(ttl_seconds=bad)
            with self.assertRaises(ValidationError):
                PolicyEngine(max_cost_without_approval=bad)
        with self.assertRaises(ValidationError):
            Effect("e", "echo", "alice", None, {"x": math.nan}, 0, "R1")

    def test_delegation_nan_bounds_rejected(self):
        parent = Authority("p", "alice", frozenset({"echo"}), frozenset({"r1"}),
                           time.time() + 3600, 100, 3, 100, "R2")
        d = DelegationAuthority()
        with self.assertRaises(DelegationError):
            d.delegate(parent, "child", budget=math.nan)
        with self.assertRaises(DelegationError):
            d.delegate(parent, "child", expires_at=math.inf)

    def test_mutated_nan_cost_denied_and_audited(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel(budget=1.0)
        e = effect(cost=0.0)
        sig = sign(alice_key, e, deployment_id=k.deployment_id)
        e.cost = math.nan  # mutate after construction/signing
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
        self.assertEqual(r.status, "denied")
        self.assertGreater(len(k.audit.entries), before)

class TestDelegationResourcesAndRoot(unittest.TestCase):
    """K-08/K-10 + X-01 (strict depth)."""

    def test_empty_resources_grants_nothing(self):
        auth = Authority("a", "alice", frozenset({"echo"}), frozenset(),
                         time.time() + 60, 10, 1, 10, "R1")
        self.assertFalse(auth.covers("echo", "doc-999", "R1")[0])
        self.assertTrue(auth.covers("echo", None, "R1")[0])
        d = DelegationAuthority()
        with self.assertRaises(DelegationError):
            d.delegate(auth, "child", resources=["doc-999"])
        child = d.delegate(auth, "child")
        self.assertFalse(child.covers("echo", "doc-999", "R1")[0])

    def test_verify_chain_requires_expected_root(self):
        parent = Authority("p", "alice", frozenset({"echo"}), frozenset({"r1"}),
                           time.time() + 3600, 100, 3, 100, "R2")
        d = DelegationAuthority()
        child = d.delegate(parent, "child", operations=["echo"])
        self.assertFalse(d.verify_chain([parent, child]))       # unrooted
        self.assertFalse(d.verify_chain([child]))               # forged root
        self.assertTrue(d.verify_chain([parent, child], expected_root=parent))
        self.assertTrue(d.verify_chain([parent, child],
                                       expected_root=parent.authority_id))
        self.assertFalse(d.verify_chain([parent, child],
                                        expected_root="someone-else"))
        anchor = d.anchor_for([parent, child])
        self.assertTrue(d.verify_chain([parent, child], anchor=anchor))
        anchor["length"] = 99
        self.assertFalse(d.verify_chain([parent, child], anchor=anchor))
        self.assertTrue(d.attenuation_ok([parent, child]))  # internal only

    def test_depth_must_strictly_decrease(self):  # mutation: >= becomes >
        parent = Authority("p", "alice", frozenset({"echo"}), frozenset(),
                           time.time() + 3600, 100, 3, 100, "R2")
        same_depth = Authority("c", "child", frozenset({"echo"}), frozenset(),
                               parent.expires_at, 50, 3, 50, "R1")
        self.assertTrue(attenuation_violations(parent, same_depth))
        d = DelegationAuthority()
        self.assertFalse(d.verify_chain([parent, same_depth],
                                        expected_root=parent))
        leaf = Authority("l", "x", frozenset({"echo"}), frozenset(),
                         time.time() + 60, 1, 0, 1, "R1")
        with self.assertRaises(DelegationError):
            d.delegate(leaf, "y")

class TestContextInboxAudit(unittest.TestCase):
    """K-18/K-19/K-12/K-22."""

    def test_context_pack_enforced(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, auth = make_kernel()
        # Default context is lab: pay/company are outside it.
        e = effect("pay", resource="r1", cost=5, risk="R3")
        approval = approve_signed(k, e, alice, bob, bob_key)
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sign(alice_key, e, "company",
                                                approval.approval_id, deployment_id=k.deployment_id),
                             approval_id=approval.approval_id)
        self.assertEqual(r.status, "denied")
        self.assertIn("context", r.reason)
        self.assertGreater(len(k.audit.entries), before)
        self.assertFalse(approval.used)  # denial did not burn the approval
        k.shell.context = COMPANY
        r = k.gateway.submit(alice, auth, e, "company",
                             signature_hex=sign(alice_key, e, "company",
                                                approval.approval_id, deployment_id=k.deployment_id),
                             approval_id=approval.approval_id)
        self.assertEqual(r.status, "executed")

    def test_inbox_gate(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, auth = make_kernel()
        k.inbox.discover(Capability("cap-echo", "echo", "R1"), alice)
        # Naming the immature capability is denied (the internal echo
        # capability would cover an unnamed effect, N-05).
        e = effect(capability_id="cap-echo")
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        self.assertIn("capability", r.reason)
        # Q-01/Q-02: signed, audited maturation by attested bob.
        # R6 H-02: resource-less coverage needs the explicit
        # internal:<op> marker in the signed maturation scope.
        mature_capability(k, bob_key, bob, "cap-echo", resources=["internal:echo"], test_evidence=run_capability_check(k, "cap-echo", ["internal:echo"]))
        e2 = effect(capability_id="cap-echo")
        r = k.gateway.submit(alice, auth, e2, "mock",
                             signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed")
        # Naming a non-existent capability fails closed too.
        e3 = effect(capability_id="no-such-cap")
        r = k.gateway.submit(alice, auth, e3, "mock",
                             signature_hex=sign(alice_key, e3, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")

    def test_every_refusal_audited(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel(COMPANY)
        scenarios = []
        e = effect("pay", resource="r1", cost=5, risk="R3")  # no approval
        scenarios.append(lambda: k.gateway.submit(
            alice, auth, e, "company",
            signature_hex=sign(alice_key, e, "company", deployment_id=k.deployment_id)))
        e2 = effect()  # adapter outside context
        scenarios.append(lambda: k.gateway.submit(
            alice, auth, e2, "mock", signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id)))
        del k.gateway.adapters["company"]  # in context, but unknown adapter
        e3 = effect()
        scenarios.append(lambda: k.gateway.submit(
            alice, auth, e3, "company",
            signature_hex=sign(alice_key, e3, "company", deployment_id=k.deployment_id)))
        for run in scenarios:
            before = len(k.audit.entries)
            self.assertEqual(run().status, "denied")
            self.assertGreater(len(k.audit.entries), before)

    def test_anchor_used_and_detects_truncation(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "anchor.json")
            k = Kernel(anchor_path=path)
            self.assertTrue(os.path.exists(path))
            self.assertTrue(k.status()["anchor_ok"])
            key = ActorKey()
            alice = k.register_principal(Principal(
                "alice", "agent", "human-alice", key.public_key_hex),
                genesis=True)
            auth = grant_authority(k, key, "alice", ["echo"],
                                   risk_ceiling="R3")
            e = effect()
            k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(key, e, deployment_id=k.deployment_id))
            # R3-1: the anchor is HMAC-authenticated with a key
            # outside the state dir; a bare keyless reader cannot
            # verify (or forge) it, the kernel's keyed anchor can.
            self.assertFalse(ExternalAnchor(path=path).verify_against(k.audit)[0])
            self.assertTrue(k.anchor.verify_against(k.audit)[0])
            k.audit.entries = k.audit.entries[:-1]  # tail truncation
            self.assertTrue(k.audit.verify()[0])     # bare chain: consistent
            self.assertFalse(k.status()["anchor_ok"])  # anchored: caught

class TestUnknownOutcome(unittest.TestCase):
    """K-11 + X-01 (settlement subject) + A-02 (evidence)."""

    def test_retry_returns_denied_result_not_exception(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
        k.gateway.adapters = k.adapters
        e = effect()
        sig = sign(alice_key, e, deployment_id=k.deployment_id)
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
        self.assertEqual(r.status, "unknown_outcome")
        before = len(k.audit.entries)
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
        self.assertEqual(r.status, "denied")  # GatewayResult, no exception
        self.assertGreater(len(k.audit.entries), before)

    def test_reconcile_requires_signed_evidence_for_subject(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, auth = make_kernel()
        k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
        k.gateway.adapters = k.adapters
        e = effect()
        k.gateway.submit(alice, auth, e, "mock", signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        # Self-declared verified=True is downgraded (A-02).
        claimed = Evidence("ev1", "receipt", e.effect_id, {}, verified=True)
        self.assertFalse(claimed.verified)
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(e, claimed, "executed")
        # Signed, but for a different subject (mutation: subject check).
        wrong = Evidence("ev2", "receipt", "other-effect", {})
        wrong = wrong.with_verification(
            bob_key.public_key_hex, bob_key.sign(wrong.signing_message()))
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(e, wrong, "executed")
        # Signed for this effect: reconciles.
        good = Evidence("ev3", "receipt", e.effect_id, {"tx": "1", "resolution": "executed"})
        good = good.with_verification(
            bob_key.public_key_hex, bob_key.sign(good.signing_message()))
        self.assertTrue(good.verified)
        k.reconciler.reconcile(e, good, "executed")
        self.assertEqual(e.status, "reconciled")

    def test_gateway_receipt_evidence_not_self_verified(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        r = k.gateway.submit(alice, auth, e, "mock",
                             signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed")
        self.assertFalse(r.evidence.verified)

class TestStoreAndAuditChain(unittest.TestCase):
    """K-21 + X-01 (audit index)."""

    def _chain(self, n=5):
        chain = AuditChain()
        for i in range(n):
            chain.append("ev", "alice", {"i": i})
        return chain

    def test_store_roundtrip_and_tail_truncation_detected(self):
        with tempfile.TemporaryDirectory() as d:
            store = AuditStore(os.path.join(d, "audit.db"))
            chain = self._chain()
            self.assertEqual(store.save(chain), 5)
            self.assertEqual(store.load().head_hash, chain.head_hash)
            store.conn.execute("DELETE FROM audit WHERE idx >= 3")
            store.conn.commit()
            with self.assertRaises(AuditError):
                store.load()
            store.close()

    def test_store_tamper_detected_on_load(self):
        with tempfile.TemporaryDirectory() as d:
            store = AuditStore(os.path.join(d, "audit.db"))
            store.save(self._chain())
            store.conn.execute(
                "UPDATE audit SET entry = replace(entry, '\"i\": 2', '\"i\": 99') "
                "WHERE idx = 2")
            store.conn.commit()
            with self.assertRaises(AuditError):
                store.load()
            store.close()

    def test_save_never_silently_truncates_or_replaces(self):
        with tempfile.TemporaryDirectory() as d:
            store = AuditStore(os.path.join(d, "audit.db"))
            chain = self._chain()
            store.save(chain)
            with self.assertRaises(AuditError):
                store.save(self._chain(3))       # shorter
            other = AuditChain()
            other.append("different", "mallory", {})
            with self.assertRaises(AuditError):
                store.save(other)                # replaced prefix
            self.assertEqual(store.load().head_hash, chain.head_hash)
            chain.append("ev", "alice", {"i": 5})  # append-only extension ok
            self.assertEqual(store.save(chain), 6)
            store.close()

    def test_legacy_store_without_meta_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.db")
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE audit (idx INTEGER PRIMARY KEY, "
                         "entry TEXT NOT NULL)")
            chain = self._chain(2)
            from dataclasses import asdict
            conn.executemany("INSERT INTO audit VALUES (?, ?)",
                             [(e.index, json.dumps(asdict(e)))
                              for e in chain.entries])
            conn.commit(); conn.close()
            store = AuditStore(path)
            with self.assertRaises(AuditError):
                store.load()
            store.close()

    def test_audit_index_gap_detected(self):  # mutation: index check removed
        chain = self._chain()
        del chain.entries[2]
        self.assertFalse(chain.verify()[0])
        chain = self._chain()
        chain.entries[1].index = 7
        chain.entries[1].entry_hash = chain.entries[1].compute_hash()
        self.assertFalse(chain.verify()[0])
        # Rooted verification catches truncation the bare chain cannot.
        chain = self._chain()
        head, length = chain.head_hash, len(chain.entries)
        chain.entries = chain.entries[:3]
        self.assertTrue(chain.verify()[0])
        self.assertFalse(chain.verify(expected_head=head,
                                      expected_length=length)[0])
        with self.assertRaises(AuditError):
            AuditChain.from_jsonl(chain.to_jsonl(), expected_head=head,
                                  expected_length=length)

class TestLearningHardening(unittest.TestCase):
    """K-13/K-14/K-15/K-16/K-17 + X-01 (L0 guard)."""

    def test_decision_accuracy_only_from_later_outcomes(self):
        k, alice_key, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = effect()
        r1 = k.gateway.submit(alice, auth, e, "mock",
                              signature_hex=sign(alice_key, e, deployment_id=k.deployment_id))
        e2 = effect("pay", resource="r1", cost=5, risk="R3")  # context deny
        r2 = k.gateway.submit(alice, auth, e2, "mock",
                              signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual((r1.status, r2.status), ("executed", "denied"))
        self.assertIsNone(k.learning.decision_accuracy())  # unmeasured
        self.assertIsNone(k.status()["decision_accuracy"])
        k.learning.record_later_outcome(r1.decision_id, "success")
        k.learning.record_later_outcome(r2.decision_id, "should_accept")
        self.assertAlmostEqual(k.learning.decision_accuracy(), 0.5)

    def test_shadow_replay_fails_above_threshold(self):
        k = Kernel()
        r = k.learning.observe("operation", "obs", "tighten guard",
                               "L1", "tighten")
        result = k.learning.replay_engine.replay(
            r, [{"decision": "accept", "context": "echo"}] * 20)
        self.assertEqual(result["change_rate"], 1.0)
        self.assertFalse(result["passed"])
        with self.assertRaises(LearningError):
            k.learning.activate(r.record_id)
        r2 = k.learning.observe("operation", "obs", "tighten guard",
                                "L1", "tighten")
        self.assertTrue(k.learning.replay_engine.replay(r2, HISTORY)["passed"])
        k.learning.activate(r2.record_id)

    def test_levels_strict_and_l0_never_relaxes(self):
        k = Kernel()
        with self.assertRaises(LearningError):
            k.learning.observe("error", "obs", "tighten", "L0x", "tighten")
        with self.assertRaises(LearningError):  # mutation: L0 guard removed
            k.learning.observe("error", "obs", "relax constitution",
                               "L0", "relax_derived_guard")
        r = k.learning.observe("error", "obs", "tighten", "L0", "tighten")
        k.learning.replay_engine.replay(r, HISTORY)
        r.action = "relax_derived_guard"  # tamper after creation
        with self.assertRaises(LearningError):
            k.learning.activate(r.record_id)

    def test_l2_relax_needs_two_real_human_signatures(self):
        k, _ak, bob_key, carol_key, _alice, bob, carol, _auth = make_kernel()
        r = k.learning.observe("approval", "obs", "relax derived guard",
                               "L2", "relax_derived_guard")
        k.learning.replay_engine.replay(r, HISTORY)
        with self.assertRaises(LearningError):  # bare identity, no signature
            k.learning.human_approve(r.record_id, bob)
        with self.assertRaises(LearningError):  # forged signature
            k.learning.human_approve(r.record_id, bob, signature_hex="00" * 64)
        k.learning.human_approve(
            r.record_id, bob,
            signature_hex=bob_key.sign(learning_signing_message(r, "bob")))
        with self.assertRaises(LearningError):  # one human is not enough
            k.learning.activate(r.record_id)
        with self.assertRaises(LearningError):  # same human twice
            k.learning.human_approve(
                r.record_id, bob,
                signature_hex=bob_key.sign(learning_signing_message(r, "bob")))
        k.learning.human_approve(
            r.record_id, carol,
            signature_hex=carol_key.sign(learning_signing_message(r, "carol")))
        k.learning.activate(r.record_id)
        self.assertEqual(r.status, "active")

    def test_active_tighten_affects_gateway_policy(self):
        k, alice_key, bob_key, _ck, alice, bob, _c, auth = make_kernel()
        e = effect(risk="R0")
        self.assertEqual(k.gateway.submit(
            alice, auth, e, "mock", signature_hex=sign(alice_key, e, deployment_id=k.deployment_id)).status,
            "executed")
        r = k.learning.observe("operation", "echo abused", "require approval",
                               "L1", "tighten", operation="echo")
        k.learning.replay_engine.replay(r, HISTORY)
        k.learning.activate(r.record_id)
        e2 = effect(risk="R0")
        denied = k.gateway.submit(alice, auth, e2, "mock",
                                  signature_hex=sign(alice_key, e2, deployment_id=k.deployment_id))
        self.assertEqual(denied.status, "denied")
        self.assertIn("approval", denied.reason)
        # C-01: approval requires bob's signature at every risk;
        # the legitimate flow signs (fixture adaptation, the
        # executed assertion below is unchanged).
        approval = k.approvals.approve(
            e2, alice, bob,
            signature_hex=bob_key.sign(approval_signing_message(
                e2, alice.principal_id, bob.principal_id,
                deployment_id=k.deployment_id)))
        r2 = k.gateway.submit(alice, auth, e2, "mock",
                              signature_hex=sign(alice_key, e2, "mock",
                                                 approval.approval_id, deployment_id=k.deployment_id),
                              approval_id=approval.approval_id)
        self.assertEqual(r2.status, "executed")

class TestLockAndSshsig(unittest.TestCase):
    """A-01/A-06."""

    def test_kernel_files_cover_all_governing_modules(self):
        src = os.path.join(os.path.dirname(__file__), "..", "src", "uaoxxx")
        on_disk = sorted(f for f in os.listdir(src) if f.endswith(".py"))
        self.assertEqual(sorted(n for n in KERNEL_FILES if n.endswith(".py")), on_disk)
        self.assertIn("web/index.html", KERNEL_FILES)  # F-35

    def test_sshsig_namespace_injection_rejected(self):
        pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        for ns in ('x" namespaces="evil', "a,b", "a b", "a\nb", 'a"b', ""):
            self.assertFalse(verify_sshsig(pub, ns, b"msg", "sig"), ns)
        self.assertFalse(verify_sshsig(pub, "uaoxxx", b"msg", "sig",
                                       identity="a b\nmallory"))

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
