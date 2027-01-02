"""Adversarial regression tests for audit Section 10 (P-01..P-07).

Each test reproduces the auditor's attack shape and asserts it is now
denied/refused (and audited where applicable), plus a positive
control that the legitimate path still works.  P-07 is a
documentation/provenance limit, checked against STATUS.md.
"""
import contextlib
import io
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
                           sign_grant, sign_request,
                           mature_capability)
from uaoxxx.errors import InboxError, ValidationError
from uaoxxx.kernel import Kernel, default_state_path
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

def make_kernel(state_path=None, mature=True):
    """P-02 separation: root-admin trust root (never executes),
    alice enrolled requester, bob attested human approver."""
    k = Kernel(state_path=state_path)
    k.shell.context = COMPANY
    admin_key = ActorKey()
    admin = k.register_principal(Principal(
        "root-admin", "service", "human-root",
        admin_key.public_key_hex),
        genesis=True)
    k._admin_key = admin_key
    alice_key, bob_key = ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo", "read", "write", "pay", "execute"],
        resources=["r1"], budget=1000.0, max_calls=1000, risk_ceiling="R3")
    if mature:
        for op in ("pay", "execute"):
            mature_capability(k, bob_key, bob, f"internal:{op}", resources=["r1"], test_evidence=run_capability_check(k, f"internal:{op}", ["r1"]))
    return k, admin_key, alice_key, bob_key, admin, alice, bob, auth


def effect(op="echo", principal="alice", resource=None, cost=0.0,
           risk="R1", **kw):
    # R7-10 fixture conformance: financial effects carry the
    # schema-declared amount field.
    params = {"amount": float(cost)} if op in ("pay", "transfer") else {}
    return Effect(uuid.uuid4().hex, op, principal, resource, params, cost,
                  risk, **kw)


def approve(k, e, requester, approver, approver_key):
    sig = approver_key.sign(approval_signing_message(
        e, requester.principal_id, approver.principal_id, deployment_id=k.deployment_id))
    return k.approvals.approve(e, requester, approver, signature_hex=sig)


class TestP01GrantSignatureReplay(unittest.TestCase):
    def _signed_grant(self, k, admin_key, max_calls=1):
        authority_id, nonce = uuid.uuid4().hex, uuid.uuid4().hex
        expires_at = time.time() + 3600
        sig = sign_grant(admin_key, "alice", ["echo"], [], 1000.0,
                         expires_at, 3, max_calls, "R3",
                         authority_id=authority_id, nonce=nonce, deployment_id=k.deployment_id)
        kw = dict(resources=[], budget=1000.0, max_depth=3,
                  max_calls=max_calls, risk_ceiling="R3",
                  authority_id=authority_id, nonce=nonce,
                  expires_at=expires_at, admin_signature_hex=sig)
        return kw

    def test_replayed_grant_signature_mints_nothing(self):
        # Auditor G1: max_calls=1 authority executes once, is then
        # denied; replaying the grant signature 3x minted 3 fresh
        # authorities that all executed.  Now every replay is refused.
        k, admin_key, alice_key, _bk, _admin, alice, _bob, _auth = \
            make_kernel()
        kw = self._signed_grant(k, admin_key, max_calls=1)
        auth = k.grant("alice", ["echo"], **kw)
        e = effect()
        self.assertEqual(k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock", deployment_id=k.deployment_id)).status,
            "executed")
        e2 = effect()
        self.assertEqual(k.gateway.submit(
            alice, auth, e2, "mock",
            signature_hex=sign_request(alice_key, e2, "mock", deployment_id=k.deployment_id)).status,
            "denied")  # max_calls exhausted
        before = len(k.authorities)
        for _ in range(3):
            with self.assertRaises(ValidationError):
                k.grant("alice", ["echo"], **kw)
        self.assertEqual(len(k.authorities), before)
        self.assertEqual(k.authorities[auth.authority_id].expires_at,
                         auth.expires_at)
        refused = [en for en in k.audit.entries
                   if en.event == "authority_grant_refused"]
        self.assertEqual(len(refused), 3)
        self.assertTrue(all(en.detail["grant_nonce"] == kw["nonce"]
                            for en in refused))

    def test_grant_nonce_consumed_durably_across_restart(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.db")
            k, admin_key, alice_key, _bk, _a, alice, _bob, _auth = \
                make_kernel(state_path=state)
            kw = self._signed_grant(k, admin_key)
            k.grant("alice", ["echo"], **kw)
            k.close()
            # Fresh kernel on the same state file, same admin/alice
            # keys re-enrolled: the captured signature still refuses.
            k2 = Kernel(state_path=state)
            k2.shell.context = COMPANY
            k2.register_principal(Principal(
                "root-admin", "service", None,
                admin_key.public_key_hex), genesis=True)
            enroll_principal(k2, admin_key, Principal(
                "alice", "agent", "human-alice",
                alice_key.public_key_hex))
            with self.assertRaises(ValidationError):
                k2.grant("alice", ["echo"], **kw)
            k2.close()

    def test_grant_without_nonce_or_absolute_expiry_refused(self):
        k, admin_key, *_rest = make_kernel()
        with self.assertRaises(ValidationError):
            k.grant("alice", ["echo"], ttl=3600,
                    admin_signature_hex="00" * 64)


class TestP02AdminRequesterSeparation(unittest.TestCase):
    def test_admin_cannot_execute_and_cannot_use_own_sock_approver(self):
        # Auditor A1: alice the admin enrolled "sock" and approved
        # her own R3 pay.  Now the admin executes nothing at all.
        k, admin_key, _ak, _bk, admin, alice, bob, auth = make_kernel()
        admin_auth = grant_authority(k, admin_key, "root-admin",
                                     ["echo", "pay"], resources=["r1"],
                                     risk_ceiling="R3")
        sock_key = ActorKey()
        sock = enroll_principal(k, admin_key, Principal(
            "sock", "human", "human-sock", sock_key.public_key_hex))
        for op, risk in (("echo", "R1"), ("pay", "R3")):
            e = effect(op, principal="root-admin", resource="r1",
                       cost=5, risk=risk)
            approval_id = None
            if op == "pay":
                approval_id = approve(k, e, admin, sock,
                                      sock_key).approval_id
            before = len(k.audit.entries)
            r = k.gateway.submit(
                admin, admin_auth, e, "mock",
                signature_hex=sign_request(admin_key, e, "mock",
                                           approval_id, deployment_id=k.deployment_id),
                approval_id=approval_id)
            self.assertEqual(r.status, "denied", op)
            assert_in(self, "P-02", r.reason)
            self.assertGreater(len(k.audit.entries), before)
        # Positive control: enrolled alice + attested bob still pays.
        e = effect("pay", resource="r1", cost=5, risk="R3")
        ap = approve(k, e, alice, bob, _bk)
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(_ak, e, "mock", ap.approval_id, deployment_id=k.deployment_id),
            approval_id=ap.approval_id)
        self.assertEqual(r.status, "executed")

    def test_requester_cannot_attest_own_approver(self):
        k, admin_key, alice_key, bob_key, _admin, alice, bob, auth = \
            make_kernel()
        # Alice (non-admin) cannot enroll/attest anyone.
        sock_key = ActorKey()
        with self.assertRaises(ValidationError):
            enroll_principal(k, alice_key, Principal(
                "sock", "human", "human-sock", sock_key.public_key_hex))
        # Gateway check itself: if bob's attestation were recorded as
        # coming from alice, his R3 approval is not independent.
        k._attested_by["bob"] = "alice"
        e = effect("pay", resource="r1", cost=5, risk="R3")
        ap = approve(k, e, alice, bob, bob_key)
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       ap.approval_id, deployment_id=k.deployment_id),
            approval_id=ap.approval_id)
        self.assertEqual(r.status, "denied")
        assert_in(self, "P-02", r.reason)


class TestP03GrantAuditTrail(unittest.TestCase):
    def test_grants_registrations_enrollments_audited(self):
        k, admin_key, *_rest = make_kernel()
        events = [en.event for en in k.audit.entries]
        assert_in(self, "genesis_enrollment", events)
        assert_in(self, "enrollment", events)
        grants = [en for en in k.audit.entries
                  if en.event == "authority_grant"]
        self.assertTrue(grants)
        detail = grants[0].detail
        assert_in(self, "grant_nonce", detail)
        assert_in(self, "signature_sha256", detail)
        assert_not_in(self, "signature_hex", detail)
        # register_authority path is audited too.
        auth2 = Authority(uuid.uuid4().hex, "alice", frozenset({"read"}),
                          frozenset(), time.time() + 3600, 10.0, 1, 10,
                          "R1")
        from uaoxxx.client import sign_authority, mature_capability
        k.register_authority(
            auth2, admin_signature_hex=sign_authority(admin_key, auth2, deployment_id=k.deployment_id))
        assert_in(self, "authority_registered",
                      [en.event for en in k.audit.entries])
        self.assertTrue(k.audit.verify()[0])


class TestP04DurableByDefault(unittest.TestCase):
    def test_cli_demo_durable_state_path_and_ephemeral_warning(self):
        from uaoxxx.cli import main
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "sub", "state.db")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["demo", "--state-path", state,
                           "--skip-kernel-lock"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(state))
            assert_in(self, '"durable_state": true', out.getvalue())
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(err):
                rc = main(["demo", "--ephemeral",
                           "--skip-kernel-lock"])
            self.assertEqual(rc, 0)
            assert_in(self, "--ephemeral", err.getvalue())

    def test_default_state_path_env_and_compose_volume(self):
        old = os.environ.get("UAOXXX_STATE_PATH")
        os.environ["UAOXXX_STATE_PATH"] = "/tmp/example-state.db"
        try:
            self.assertEqual(default_state_path(),
                             "/tmp/example-state.db")
        finally:
            if old is None:
                del os.environ["UAOXXX_STATE_PATH"]
            else:
                os.environ["UAOXXX_STATE_PATH"] = old
        with open(os.path.join(ROOT, "infra", "docker-compose.yml")) as f:
            compose = f.read()
        assert_in(self, "UAOXXX_STATE_PATH", compose)
        assert_in(self, "kernelstate:/var/lib/uaoxxx", compose)


class TestP05InboxSeeding(unittest.TestCase):
    def test_high_risk_builtins_proposed_low_risk_restricted(self):
        k = Kernel()
        for op in ("pay", "transfer", "delete", "purge", "revoke",
                   "execute", "deploy", "actuate", "issue", "approve",
                   "delegate"):
            item = k.inbox._items[f"internal:{op}"]
            self.assertEqual(item.stage, "proposed", op)
            assert_not_in(self, "*", item.capability.resources)
        for op in ("echo", "read", "list", "write", "update",
                   "notify", "complete", "embed"):
            item = k.inbox._items[f"internal:{op}"]
            self.assertEqual(item.stage, "activated", op)
            self.assertEqual(item.capability.resources,
                             (f"internal:{op}",))
        with self.assertRaises(InboxError):
            k.inbox.seed_internal(Capability(
                "cap-star", "echo", "R0", ("*",)))

    def test_pay_denied_until_matured_by_attested_human(self):
        k, admin_key, alice_key, bob_key, admin, alice, bob, auth = \
            make_kernel(mature=False)
        e = effect("pay", resource="r1", cost=5, risk="R3")
        ap = approve(k, e, alice, bob, bob_key)
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       ap.approval_id, deployment_id=k.deployment_id),
            approval_id=ap.approval_id)
        self.assertEqual(r.status, "denied")
        assert_in(self, "no activated capability", r.reason)
        # Admin cannot mature; unattested human cannot mature.
        with self.assertRaises(ValidationError):
            k.mature_capability("internal:pay", admin, resources=["r1"])
        with self.assertRaises(ValidationError):
            k.mature_capability(
                "internal:pay",
                Principal("ghost", "human", "human-ghost",
                          ActorKey().public_key_hex),
                resources=["r1"])
        with self.assertRaises(ValidationError):
            k.mature_capability("internal:pay", bob, resources=["*"])
        # Attested bob matures with exact scope; pay now executes.
        mature_capability(k, bob_key, bob, "internal:pay", resources=["r1"], test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
        e2 = effect("pay", resource="r1", cost=5, risk="R3")
        ap2 = approve(k, e2, alice, bob, bob_key)
        r = k.gateway.submit(
            alice, auth, e2, "mock",
            signature_hex=sign_request(alice_key, e2, "mock",
                                       ap2.approval_id, deployment_id=k.deployment_id),
            approval_id=ap2.approval_id)
        self.assertEqual(r.status, "executed")
        assert_in(self, "capability_matured",
                      [en.event for en in k.audit.entries])


class TestP06RegistryReadOnly(unittest.TestCase):
    def test_direct_registry_writes_raise_and_do_not_enroll(self):
        k, _admin_key, _ak, _bk, _admin, _alice, _bob, _auth = \
            make_kernel()
        evil_key = ActorKey()
        evil = Principal("evil", "agent", "human-evil",
                         evil_key.public_key_hex)
        with self.assertRaises(TypeError):
            k.principals["evil"] = evil
        with self.assertRaises(TypeError):
            k.authorities["ea"] = Authority(
                "ea", "evil", frozenset({"echo"}), frozenset(),
                time.time() + 3600, 1000.0, 3, 1000, "R3")
        assert_not_in(self, "evil", k.principals)
        assert_not_in(self, "ea", k.authorities)
        e = effect(principal="evil")
        r = k.gateway.submit(
            evil, None, e, "mock",
            signature_hex=sign_request(evil_key, e, "mock", deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")




# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
