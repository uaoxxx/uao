"""R7 adversarial-audit remediation: H-02, H-03, M-01, M-02,
M-06, M-07, M-09.

Each test replays the auditor's attack from the attacker's side:
1030-style idle-connection flood from one source, token guessing,
an agent reconciling/labelling its own unknown outcomes, adapter
``not_executed`` counted as a wrong decision, evidence subject/kind
binding (M-09 mutation survivors), grant-cap bypass through
``register_authority``, and missing revocation.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from uaoxxx.api import make_server, token_hash
from uaoxxx.categories import Authority, Effect, Evidence, Principal
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           sign_authority, sign_enrollment,
                           sign_request)
from uaoxxx.errors import UnknownOutcomeError, ValidationError
from uaoxxx.kernel import (Kernel, adapter_binding_signing_message,
                           authority_signing_message,
                           revocation_signing_message)
from uaoxxx.shell import ContextPack, MockAdapter

COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])
TOKEN = "Abcdefghijklmnopqrstuvwxyz0123456789"


def make_kernel(state_path=None):
    k = Kernel(state_path=state_path)
    k.shell.context = COMPANY
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", "human-root",
        admin_key.public_key_hex), genesis=True)
    alice_key, bob_key, svc_key = ActorKey(), ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", None, alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    svc = enroll_principal(k, admin_key, Principal(
        "mock-attester", "service", None, svc_key.public_key_hex))
    auth = grant_authority(k, admin_key, "alice", ["echo"],
                           resources=["r1"], budget=1000.0,
                           max_calls=1000, risk_ceiling="R3")
    return k, admin_key, alice_key, bob_key, svc_key, alice, bob, svc, auth


def submit(k, alice, auth, key, effect=None):
    e = effect or Effect(uuid.uuid4().hex, "echo", "alice", None,
                         {}, 0.0, "R1")
    return e, k.gateway.submit(
        alice, auth, e, "mock",
        signature_hex=sign_request(key, e, "mock",
                                   deployment_id=k.deployment_id))


def make_unknown(k, alice, auth, alice_key):
    k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
    k.gateway.adapters = k.adapters
    e, r = submit(k, alice, auth, alice_key)
    assert r.status == "unknown_outcome", r
    return e, r


def evidence(key, principal_id, subject_id, resolution="executed",
             kind="receipt"):
    ev = Evidence(uuid.uuid4().hex, kind, subject_id,
                  {"resolution": resolution})
    ev = ev.with_verification(key.public_key_hex,
                              key.sign(ev.signing_message()))
    ev.verification["principal_id"] = principal_id
    return ev


def bind(k, admin_key, principal_id):
    return k.bind_adapter_principal(
        "mock", principal_id,
        admin_signature_hex=admin_key.sign(
            adapter_binding_signing_message(
                "mock", principal_id,
                deployment_id=k.deployment_id)))


class LiveServer:
    def __init__(self, kernel):
        self.srv = make_server(kernel, token_hash(TOKEN),
                               host="127.0.0.1", port=0)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=lambda: self.srv.serve_forever(poll_interval=0.02),
            daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=5)
        return False

    def get(self, token=TOKEN, timeout=5):
        headers = {"Authorization": "Bearer " + token} if token else {}
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/status",
            headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code


class TestH02PendingPerSource(unittest.TestCase):
    def test_idle_flood_one_source_legit_same_source_succeeds(self):
        k, *_ = make_kernel()
        with LiveServer(k) as live:
            self.assertEqual(live.get(), 200)
            socks = []
            try:
                for _ in range(300):  # auditor used 1030 vs cap 1024
                    socks.append(socket.create_connection(
                        ("127.0.0.1", live.port), timeout=10))
                time.sleep(0.5)
                pending = live.srv.pending_header_count()
                per_source = live.srv.pending_header_count_for(
                    "127.0.0.1")
                start = time.time()
                code = live.get(timeout=5)
                elapsed = time.time() - start
                print(f"\nH-02 measured: idle=300 pending={pending} "
                      f"per_source={per_source} legit={code} "
                      f"elapsed={elapsed:.3f}s")
                self.assertLessEqual(
                    per_source, live.srv.max_pending_per_source)
                self.assertLessEqual(pending, 64)
                self.assertEqual(code, 200)
                self.assertLess(elapsed, 5.0)
            finally:
                for s in socks:
                    s.close()

    def test_per_source_cap_configurable_and_evicts_oldest(self):
        k, *_ = make_kernel()
        with LiveServer(k) as live:
            live.srv.max_pending_per_source = 8
            socks = []
            try:
                for _ in range(50):
                    s = socket.create_connection(
                        ("127.0.0.1", live.port), timeout=10)
                    s.sendall(b"GET /api/status HTTP/1.1\r\n"
                              b"Host: x\r\n")  # incomplete headers
                    socks.append(s)
                time.sleep(0.5)
                self.assertLessEqual(
                    live.srv.pending_header_count_for("127.0.0.1"), 8)
                # Same source, complete headers: evicts an idle
                # socket instead of being refused.
                self.assertEqual(live.get(timeout=5), 200)
            finally:
                for s in socks:
                    s.close()


class TestM06TokenGuessingDelay(unittest.TestCase):
    def test_wrong_tokens_slowed_correct_token_never_delayed(self):
        k, *_ = make_kernel()
        with LiveServer(k) as live:
            start = time.time()
            codes = [live.get(token=f"wrong-{i}") for i in range(12)]
            elapsed = time.time() - start
            print(f"\nM-06 measured: 12 wrong tokens in "
                  f"{elapsed:.3f}s codes={set(codes)}")
            self.assertEqual(codes, [401] * 12)
            # Delays: 5+10+20+40+80+160+200+200+200 ms = 0.915s.
            self.assertGreater(elapsed, 0.6)
            start = time.time()
            self.assertEqual(live.get(), 200)
            self.assertLess(time.time() - start, 0.5)
            # Missing header is not guessing: no delay, still 401.
            start = time.time()
            self.assertEqual(live.get(token=None), 401)
            self.assertLess(time.time() - start, 0.5)


class TestH03SelfReconcileAndLabelling(unittest.TestCase):
    def test_bound_agent_requester_cannot_reconcile_own(self):
        (k, admin_key, alice_key, bob_key, _svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        bind(k, admin_key, "alice")  # auditor PoC: agent == bound
        effects = [make_unknown(k, alice, auth, alice_key)[0]
                   for _ in range(3)]
        for e in effects:
            with self.assertRaises(UnknownOutcomeError):
                k.reconcile_unknown(
                    e.effect_id,
                    evidence(alice_key, "alice", e.effect_id,
                             resolution="not_executed"),
                    "not_executed")
            self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        self.assertEqual(k.learning.outcomes, [])
        self.assertEqual(k.evolution.steps, [])
        # A distinct attested human can still reconcile it.
        out = k.reconcile_unknown(
            effects[0].effect_id,
            evidence(bob_key, "bob", effects[0].effect_id,
                     resolution="not_executed"),
            "not_executed")
        self.assertEqual(out["reconciled_by"], "bob")
        self.assertIsNone(out["later_outcome"])  # M-07 neutral

    def test_bound_service_reconciles_but_never_labels(self):
        (k, admin_key, alice_key, _bob_key, svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        bind(k, admin_key, "mock-attester")
        for resolution in ("executed", "not_executed"):
            e, _r = make_unknown(k, alice, auth, alice_key)
            out = k.reconcile_unknown(
                e.effect_id,
                evidence(svc_key, "mock-attester", e.effect_id,
                         resolution=resolution),
                resolution)
            self.assertEqual(out["status"], "reconciled")
            self.assertIsNone(out["later_outcome"])
            self.assertIn("no learning label",
                          out["learning_label_reason"])
        self.assertEqual(k.learning.outcomes, [])
        self.assertIsNone(k.learning.decision_accuracy())
        self.assertEqual(k.evolution.steps, [])

    def test_distinct_human_executed_labels_success(self):
        (k, _admin, alice_key, bob_key, _svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        e, _r = make_unknown(k, alice, auth, alice_key)
        out = k.reconcile_unknown(
            e.effect_id,
            evidence(bob_key, "bob", e.effect_id), "executed")
        self.assertIsNotNone(out["later_outcome"])
        self.assertEqual(out["later_outcome"]["outcome"], "success")
        self.assertTrue(out["later_outcome"]["correct"])


class TestM07NotExecutedNeutral(unittest.TestCase):
    def test_human_not_executed_x3_no_wrong_decision_no_evolution(self):
        (k, _admin, alice_key, bob_key, _svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        for _ in range(3):
            e, _r = make_unknown(k, alice, auth, alice_key)
            out = k.reconcile_unknown(
                e.effect_id,
                evidence(bob_key, "bob", e.effect_id,
                         resolution="not_executed"),
                "not_executed")
            self.assertIsNone(out["later_outcome"])
        self.assertEqual(k.learning.outcomes, [])
        self.assertIsNone(k.learning.decision_accuracy())
        self.assertEqual(k.evolution.steps, [])


class TestM09EvidenceBindingIsolated(unittest.TestCase):
    def test_subject_mismatch_refused_then_correct_ok(self):
        (k, _admin, alice_key, bob_key, _svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        e, _r = make_unknown(k, alice, auth, alice_key)
        # Otherwise-valid: attested human, valid signature over
        # this very evidence, matching resolution -- only the
        # subject points at a different effect.
        bad = evidence(bob_key, "bob", uuid.uuid4().hex)
        with self.assertRaises(UnknownOutcomeError) as ctx:
            k.reconcile_unknown(e.effect_id, bad, "executed")
        self.assertIn("subject does not match", str(ctx.exception))
        self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        self.assertEqual(k.learning.outcomes, [])
        out = k.reconcile_unknown(
            e.effect_id, evidence(bob_key, "bob", e.effect_id),
            "executed")
        self.assertEqual(out["status"], "reconciled")

    def test_wrong_kind_refused_then_correct_ok(self):
        (k, _admin, alice_key, bob_key, _svc_key, alice, _bob,
         _svc, auth) = make_kernel()
        e, _r = make_unknown(k, alice, auth, alice_key)
        # Otherwise-valid, but kind cannot reconcile.
        bad = evidence(bob_key, "bob", e.effect_id,
                       kind="test_result")
        with self.assertRaises(UnknownOutcomeError) as ctx:
            k.reconcile_unknown(e.effect_id, bad, "executed")
        self.assertIn("cannot reconcile", str(ctx.exception))
        self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        self.assertEqual(k.learning.outcomes, [])
        out = k.reconcile_unknown(
            e.effect_id, evidence(bob_key, "bob", e.effect_id),
            "executed")
        self.assertEqual(out["status"], "reconciled")


class TestM01RegisterAuthorityCaps(unittest.TestCase):
    def _authority(self, **over):
        fields = dict(
            authority_id=uuid.uuid4().hex, principal_id="alice",
            operations=frozenset(["echo"]), resources=frozenset(),
            expires_at=time.time() + 3600, budget=1000.0,
            max_depth=3, max_calls=1000, risk_ceiling="R3")
        fields.update(over)
        return Authority(**fields)

    def test_each_cap_bypass_refused_admin_signed(self):
        k, admin_key, *_rest = make_kernel()
        cases = {
            "10-year expiry": dict(
                expires_at=time.time() + 10 * 365 * 86400),
            "past expiry": dict(expires_at=time.time() - 60),
            "budget 1e15": dict(budget=1e15),
            "calls 10M": dict(max_calls=10_000_000),
            "depth 64": dict(max_depth=64),
        }
        for name, over in cases.items():
            auth = self._authority(**over)
            with self.assertRaises(ValidationError, msg=name):
                k.register_authority(
                    auth, admin_signature_hex=sign_authority(
                        admin_key, auth,
                        deployment_id=k.deployment_id))
            self.assertNotIn(auth.authority_id, k.authorities, name)

    def test_at_caps_registers_and_executes(self):
        (k, admin_key, alice_key, _bk, _sk, alice, _bob, _svc,
         _auth) = make_kernel()
        auth = self._authority(
            expires_at=time.time() + 6.9 * 86400, budget=1e12,
            max_depth=16, max_calls=1_000_000)
        k.register_authority(
            auth, admin_signature_hex=sign_authority(
                admin_key, auth, deployment_id=k.deployment_id))
        self.assertIn(auth.authority_id, k.authorities)
        _e, r = submit(k, alice, auth, alice_key)
        self.assertEqual(r.status, "executed")

    def test_enrollment_carried_over_cap_refused_no_half_enroll(self):
        k, admin_key, *_rest = make_kernel()
        key = ActorKey()
        p = Principal("dave", "agent", None, key.public_key_hex)
        auth = Authority(uuid.uuid4().hex, "dave",
                         frozenset(["echo"]), frozenset(),
                         time.time() + 3600, 1e15, 3, 1000, "R3")
        with self.assertRaises(ValidationError):
            enroll_principal(k, admin_key, p, auth)
        self.assertNotIn("dave", k.principals)
        self.assertNotIn(auth.authority_id, k.authorities)

    def test_unchecked_path_also_capped(self):
        k, _admin, *_rest = make_kernel()
        with self.assertRaises(ValidationError):
            k._register_authority_unchecked(
                self._authority(budget=1e15),
                source="register_authority")


class TestM02Revocation(unittest.TestCase):
    def _revoke_sig(self, k, admin_key, kind, target):
        return admin_key.sign(revocation_signing_message(
            kind, target, deployment_id=k.deployment_id))

    def test_revoke_authority_blocks_use_and_reregistration(self):
        (k, admin_key, alice_key, _bk, _sk, alice, _bob, _svc,
         auth) = make_kernel()
        _e, r = submit(k, alice, auth, alice_key)
        self.assertEqual(r.status, "executed")
        # Unsigned and non-admin-signed revocations refused.
        with self.assertRaises(ValidationError):
            k.revoke_authority(auth.authority_id)
        with self.assertRaises(ValidationError):
            k.revoke_authority(
                auth.authority_id,
                admin_signature_hex=self._revoke_sig(
                    k, alice_key, "authority", auth.authority_id))
        self.assertIn(auth.authority_id, k.authorities)
        out = k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=self._revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        self.assertTrue(out["revoked"] and out["existed"])
        self.assertNotIn(auth.authority_id, k.authorities)
        _e, r = submit(k, alice, auth, alice_key)
        self.assertEqual(r.status, "denied")
        self.assertIn("not registered", r.reason)
        with self.assertRaises(ValidationError):
            k.register_authority(
                auth, admin_signature_hex=sign_authority(
                    admin_key, auth, deployment_id=k.deployment_id))
        # Idempotent: revoking again is a no-op success.
        out = k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=self._revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        self.assertTrue(out["revoked"])
        self.assertFalse(out["existed"])

    def test_revoke_principal_blocks_key_use_and_reenrollment(self):
        (k, admin_key, alice_key, _bk, _sk, alice, _bob, _svc,
         auth) = make_kernel()
        bind(k, admin_key, "alice")
        out = k.revoke_principal(
            "alice",
            admin_signature_hex=self._revoke_sig(
                k, admin_key, "principal", "alice"))
        self.assertTrue(out["existed"])
        self.assertNotIn("alice", k.principals)
        self.assertEqual(k.authorities_for("alice"), [])
        self.assertNotIn("mock", k.reconciler.adapter_bindings)
        _e, r = submit(k, alice, auth, alice_key)
        self.assertEqual(r.status, "denied")
        # Same id with a NEW key (key rotation under same id) and
        # same id with the old key are both refused.
        for key in (ActorKey(), alice_key):
            with self.assertRaises(ValidationError):
                enroll_principal(k, admin_key, Principal(
                    "alice", "agent", None, key.public_key_hex))
        with self.assertRaises(ValidationError):
            bind(k, admin_key, "alice")
        with self.assertRaises(ValidationError):
            grant_authority(k, admin_key, "alice", ["echo"])

    def test_admin_cannot_be_revoked_and_prerevoke_works(self):
        k, admin_key, *_rest = make_kernel()
        with self.assertRaises(ValidationError):
            k.revoke_principal(
                "root-admin",
                admin_signature_hex=self._revoke_sig(
                    k, admin_key, "principal", "root-admin"))
        self.assertIn("root-admin", k.principals)
        # Pre-revoking a leaked, not-yet-registered authority id.
        future = Authority("leaked-auth", "alice",
                           frozenset(["echo"]), frozenset(),
                           time.time() + 3600, 10.0, 1, 10, "R3")
        out = k.revoke_authority(
            "leaked-auth",
            admin_signature_hex=self._revoke_sig(
                k, admin_key, "authority", "leaked-auth"))
        self.assertFalse(out["existed"])
        with self.assertRaises(ValidationError):
            k.register_authority(
                future, admin_signature_hex=sign_authority(
                    admin_key, future,
                    deployment_id=k.deployment_id))

    def test_revocation_survives_restart_and_sig_verified(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.db")
            (k, admin_key, alice_key, _bk, _sk, alice, _bob, _svc,
             auth) = make_kernel(state_path=state)
            k.revoke_authority(
                auth.authority_id,
                admin_signature_hex=self._revoke_sig(
                    k, admin_key, "authority", auth.authority_id))
            k.revoke_principal(
                "alice",
                admin_signature_hex=self._revoke_sig(
                    k, admin_key, "principal", "alice"))
            # Snapshot provenance: a forged revocation signature
            # in the snapshot is refused at verification.
            snap = json.loads(json.dumps(k._snapshot()))
            self.assertEqual(len(snap["revocations"]), 3)  # authority+principal+key (N-05)
            snap["revocations"][0]["signature_hex"] = "00" * 64
            with self.assertRaises(Exception):
                k._verify_snapshot_provenance(snap, k.audit)
            k.close()

            k2 = Kernel(state_path=state)
            k2.shell.context = COMPANY
            try:
                self.assertNotIn("alice", k2.principals)
                self.assertNotIn(auth.authority_id, k2.authorities)
                with self.assertRaises(ValidationError):
                    enroll_principal(k2, admin_key, Principal(
                        "alice", "agent", None,
                        ActorKey().public_key_hex))
                _e, r = submit(k2, alice, auth, alice_key)
                self.assertEqual(r.status, "denied")
            finally:
                k2.close()


# R5-1: isolate config/state from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
