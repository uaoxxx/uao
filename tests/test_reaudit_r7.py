"""R7 independent re-verification remediation (N-01..N-06).

Attacker-side regressions: revoked delegated child still executed,
revoked key re-enrolled under a new id, parallel token guessing
bypassing the sequential delay, and the uncorrected
immutable/mutating claims.
"""
import os
import sys
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from test_audit_r7_security import LiveServer, make_kernel, submit
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, enroll_principal,
                           sign_delegation_link, sign_request)
from uaoxxx.errors import ValidationError
from uaoxxx.kernel import revocation_signing_message


def revoke_sig(k, admin_key, kind, target):
    return admin_key.sign(revocation_signing_message(
        kind, target, deployment_id=k.deployment_id))


class TestN01RevokedDelegatedChild(unittest.TestCase):
    def _chain(self, k, admin_key, alice_key, auth):
        bob_key = ActorKey()
        bob = enroll_principal(k, admin_key, Principal(
            "delegatee", "agent", None, bob_key.public_key_hex))
        child = k.gateway.delegation.delegate(
            auth, "delegatee", operations=["echo"], budget=10)
        link = sign_delegation_link(
            alice_key, auth, child, deployment_id=k.deployment_id)
        return bob, bob_key, child, link

    def _submit_child(self, k, bob, bob_key, auth, child, link):
        e = Effect(uuid.uuid4().hex, "echo", "delegatee", None,
                   {}, 0.0, "R1")
        return k.gateway.submit(
            bob, child, e, "mock",
            signature_hex=sign_request(
                bob_key, e, "mock", delegation_chain=[auth, child],
                delegation_signatures=[link], deployment_id=k.deployment_id),
            delegation_chain=[auth, child],
            delegation_signatures=[link])

    def test_revoked_delegated_child_denied(self):
        (k, admin_key, alice_key, _bk, _sk, _alice, _bob, _svc,
         auth) = make_kernel()
        bob, bob_key, child, link = self._chain(
            k, admin_key, alice_key, auth)
        r = self._submit_child(k, bob, bob_key, auth, child, link)
        self.assertEqual(r.status, "executed", r)
        out = k.revoke_authority(
            child.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", child.authority_id))
        self.assertTrue(out["revoked"])
        self.assertFalse(out["existed"])  # never registered
        r = self._submit_child(k, bob, bob_key, auth, child, link)
        self.assertEqual(r.status, "denied", r)
        self.assertIn("revoked", r.reason)

    def test_revoked_root_denies_chain(self):
        (k, admin_key, alice_key, _bk, _sk, _alice, _bob, _svc,
         auth) = make_kernel()
        bob, bob_key, child, link = self._chain(
            k, admin_key, alice_key, auth)
        k.revoke_authority(
            auth.authority_id,
            admin_signature_hex=revoke_sig(
                k, admin_key, "authority", auth.authority_id))
        r = self._submit_child(k, bob, bob_key, auth, child, link)
        self.assertEqual(r.status, "denied", r)


class TestN05RevokedKey(unittest.TestCase):
    def test_same_key_new_id_refused(self):
        (k, admin_key, alice_key, _bk, _sk, _alice, _bob, _svc,
         _auth) = make_kernel()
        k.revoke_principal(
            "alice",
            admin_signature_hex=revoke_sig(
                k, admin_key, "principal", "alice"))
        with self.assertRaises(ValidationError):
            enroll_principal(k, admin_key, Principal(
                "alice2", "agent", None, alice_key.public_key_hex))
        self.assertNotIn("alice2", k.principals)
        # A fresh key under a new id still enrolls.
        enroll_principal(k, admin_key, Principal(
            "alice2", "agent", None, ActorKey().public_key_hex))
        self.assertIn("alice2", k.principals)


class TestN04ParallelGuessing(unittest.TestCase):
    def test_parallel_excess_429_without_evaluation(self):
        # Second re-verification: the previous fix compared the
        # token before the 429, so every request was evaluated
        # (auditor: 300 guesses incl. the correct token answered
        # in 0.20s, ~1460/s).  Now the slot is reserved BEFORE
        # comparison and excess is refused unevaluated.
        k, *_ = make_kernel()
        with LiveServer(k) as live:
            start = time.time()
            with ThreadPoolExecutor(max_workers=50) as pool:
                codes = list(pool.map(
                    lambda i: live.get(token=f"wrong-{i}"),
                    range(100)))
            elapsed = time.time() - start
            evaluated = live.srv.auth_evaluated_count()
            print(f"\nN-04 measured: 100 parallel wrong in "
                  f"{elapsed:.3f}s 401={codes.count(401)} "
                  f"429={codes.count(429)} evaluated={evaluated}")
            # Only slot holders were compared; every 429 was
            # refused before evaluation.
            self.assertEqual(evaluated, codes.count(401))
            self.assertLessEqual(evaluated, 25)
            self.assertGreaterEqual(codes.count(429), 50)
            # The correct token is not permanently locked out:
            # it may share a 429 under flood, but succeeds on
            # retry once a slot frees.
            start = time.time()
            code = live.get()
            while code == 429 and time.time() - start < 3.0:
                time.sleep(0.1)
                code = live.get()
            self.assertEqual(code, 200)
            self.assertLess(time.time() - start, 3.0)


class TestN03ImmutableClaims(unittest.TestCase):
    def test_no_immutable_mutating_claim(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for rel in ("src/uaoxxx/web/index.html",
                    "src/uaoxxx/kernel_lock.py"):
            with open(os.path.join(root, rel),
                      encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn("immutable kernel", text, rel)
            self.assertNotIn("mutating shell", text, rel)
            self.assertNotIn("نواة ثابتة", text, rel)


if __name__ == "__main__":
    unittest.main()
