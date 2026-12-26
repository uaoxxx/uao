"""Re-audit 2026-12-26 misc items: N-R3, N-R7.

N-R3: reconciliation resolution must be bound to the signed
evidence payload (payload["resolution"] mandatory and equal to the
claimed resolution), refused before any state/learning change, and
a refused reconcile over the API is audited, not a silent 403.

N-R7: ThreadingHTTPServer listen backlog (request_queue_size=128,
daemon_threads=True); 30 concurrent live clients, no resets.
"""
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.api import make_server, token_hash
from uaoxxx.categories import Effect, Evidence, Principal
from uaoxxx.client import (ActorKey, build_reconcile_payload,
                           enroll_principal, grant_authority,
                           sign_request)
from uaoxxx.errors import UnknownOutcomeError
from uaoxxx.kernel import Kernel
from uaoxxx.shell import ContextPack, MockAdapter

COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])


def make_kernel_with_unknown():
    """Kernel + one unknown_outcome effect with a learning decision."""
    k = Kernel()
    k.shell.context = COMPANY
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", "human-root",
        admin_key.public_key_hex), genesis=True)
    alice_key, bob_key = ActorKey(), ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    auth = grant_authority(
        k, admin_key, "alice", ["echo"], resources=["r1"],
        budget=1000.0, max_calls=1000, risk_ceiling="R3")
    k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
    k.gateway.adapters = k.adapters
    effect = Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0.0,
                    "R1")
    result = k.gateway.submit(
        alice, auth, effect, "mock",
        signature_hex=sign_request(alice_key, effect, "mock",
                                   deployment_id=k.deployment_id))
    assert result.status == "unknown_outcome", result
    return k, alice_key, bob_key, alice, bob, effect, result


def signed_evidence(key, effect_id, payload, principal_id="bob"):
    ev = Evidence(uuid.uuid4().hex, "receipt", effect_id, payload)
    ev = ev.with_verification(key.public_key_hex,
                              key.sign(ev.signing_message()))
    ev.verification["principal_id"] = principal_id
    return ev


class TestNR3ResolutionBoundToEvidence(unittest.TestCase):
    def test_mismatch_refused_no_state_or_learning_change_then_match_ok(
            self):
        k, _ak, bob_key, _alice, _bob, effect, result = \
            make_kernel_with_unknown()
        decision_id = result.decision_id
        self.assertIsNotNone(decision_id)
        outcomes_before = len(k.learning.outcomes)
        audit_before = len(k.audit.entries)

        # Evidence signed by attested human bob says "executed";
        # the caller claims "not_executed" (the N-R3 PoC).
        evidence = signed_evidence(bob_key, effect.effect_id,
                                   {"resolution": "executed"})
        with self.assertRaises(UnknownOutcomeError) as ctx:
            k.reconcile_unknown(effect.effect_id, evidence,
                                "not_executed")
        self.assertIn("N-R3", str(ctx.exception))

        # Nothing moved: still unknown, unreconciled, no learning
        # outcome paired, no unknown_reconciled audit entry.
        self.assertTrue(k.reconciler.is_unknown(effect.effect_id))
        unknown = k.reconciler.get_unknown(effect.effect_id)
        self.assertFalse(unknown.reconciled)
        self.assertIsNone(unknown.resolution)
        self.assertIsNone(unknown.reconciled_by)
        self.assertEqual(len(k.learning.outcomes), outcomes_before)
        decision = k.learning.decisions.get(decision_id)
        if decision is not None:
            self.assertIsNone(decision["outcome"])
            self.assertIsNone(decision["correct"])
        self.assertFalse(any(
            e.event == "unknown_reconciled"
            for e in k.audit.entries[audit_before:]))

        # The matching claim against the same signed evidence works
        # and pairs the true later outcome.
        out = k.reconcile_unknown(effect.effect_id, evidence,
                                  "executed")
        self.assertEqual(out["resolution"], "executed")
        self.assertFalse(k.reconciler.is_unknown(effect.effect_id))
        self.assertEqual(len(k.learning.outcomes),
                         outcomes_before + 1)
        self.assertEqual(k.learning.outcomes[-1]["outcome"],
                         "success")

    def test_missing_payload_resolution_refused(self):
        k, _ak, bob_key, _alice, _bob, effect, _result = \
            make_kernel_with_unknown()
        # Signed, bound signer, but payload carries no resolution:
        # mandatory field, refused for either claim.
        evidence = signed_evidence(bob_key, effect.effect_id,
                                   {"tx": "1"})
        for claimed in ("executed", "not_executed"):
            with self.assertRaises(UnknownOutcomeError):
                k.reconciler.reconcile(effect, evidence, claimed)
        self.assertTrue(k.reconciler.is_unknown(effect.effect_id))


def http(port, path, method="GET", token="tok", body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


class LiveServer:
    def __enter__(self):
        self.kernel, _ak, self.bob_key, _alice, self.bob, \
            self.effect, _result = make_kernel_with_unknown()
        self.srv = make_server(self.kernel, token_hash("tok"),
                               host="127.0.0.1", port=0)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=lambda: self.srv.serve_forever(poll_interval=0.02),
            daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=5)
        return False


class TestNR3ApiReconcileRefusalAudited(unittest.TestCase):
    def test_tampered_resolution_403_and_audited_then_match_200(self):
        with LiveServer() as live:
            k = live.kernel
            payload = build_reconcile_payload(
                live.bob_key, live.bob, live.effect.effect_id,
                "executed")
            # Bearer-token holder flips only the unsigned claim.
            tampered = dict(payload, resolution="not_executed")
            code, body = http(live.port, "/api/reconcile", "POST",
                              body=tampered)
            self.assertEqual(code, 403, body)
            self.assertIn("N-R3", body["reason"])
            self.assertTrue(
                k.reconciler.is_unknown(live.effect.effect_id))
            refusals = [e for e in k.audit.entries
                        if e.event == "reconcile_refused"]
            self.assertEqual(len(refusals), 1)
            self.assertEqual(
                refusals[0].detail["claimed_resolution"],
                "not_executed")
            self.assertEqual(
                refusals[0].detail["evidence_resolution"],
                "executed")
            # Untouched payload reconciles.
            code, body = http(live.port, "/api/reconcile", "POST",
                              body=payload)
            self.assertEqual(code, 200, body)
            self.assertEqual(body["resolution"], "executed")
            self.assertFalse(
                k.reconciler.is_unknown(live.effect.effect_id))


class TestNR7ConcurrentClients(unittest.TestCase):
    def test_backlog_and_daemon_threads_configured(self):
        with LiveServer() as live:
            # Backlog raised to 512 with the N-01 header gate
            # (400 slow connections must be accept-able into the
            # gate without resetting legitimate clients).
            self.assertGreaterEqual(live.srv.request_queue_size, 128)
            self.assertTrue(live.srv.daemon_threads)

    def test_30_concurrent_clients_no_connection_reset(self):
        with LiveServer() as live:
            n = 30
            barrier = threading.Barrier(n)
            results, errors = [], []
            lock = threading.Lock()

            def client():
                try:
                    barrier.wait(timeout=10)
                    code, _body = http(live.port, "/api/status")
                    with lock:
                        results.append(code)
                except Exception as e:  # ConnectionResetError etc.
                    with lock:
                        errors.append(f"{type(e).__name__}: {e}")

            threads = [threading.Thread(target=client)
                       for _ in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)
            self.assertFalse(any(t.is_alive() for t in threads),
                             "client threads hung")
            self.assertEqual(errors, [])
            self.assertEqual(sorted(results), [200] * n)


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
