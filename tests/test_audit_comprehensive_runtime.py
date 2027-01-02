"""Comprehensive-audit runtime remediation tests.

Covers C-01..C-05, H-01, H-02, H-12, M-04..M-08, M-13, M-15, M-16,
L-06..L-08, L-15, L-16 from UAOXXX_ADVERSARIAL_AUDIT__7.md with
adversarial/integration tests, including a live HTTP bootstrap that
reaches an executed effect through the official interface only.
"""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.api import make_server, token_hash
from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import (Capability, Effect, Evidence, Principal,
                               canonical_json)
from uaoxxx.client import (ActorKey, build_approval_payload,
                           build_enroll_payload, build_genesis_payload,
                           build_grant_payload, build_mature_payload,
                           build_outcome_payload,
                           build_reconcile_payload,
                           build_shell_mutate_payload, enroll_principal,
                           grant_authority, make_test_evidence,
                           mature_capability, run_capability_check,
                           sign_delegation_link, sign_grant, sign_request)
from uaoxxx.delegation import DelegationAuthority
from uaoxxx.errors import (AuditError, MutationError,
                           UnknownOutcomeError, ValidationError)
from uaoxxx.ipc import SignedSubmitter, build_signed_request
from uaoxxx.kernel import Kernel, adapter_binding_signing_message, \
    official_kernel
from uaoxxx.kernel_lock import canonical_lock_bytes, write_lock
from uaoxxx.learning import learning_signing_message
from uaoxxx.models import load_model_bundle
from uaoxxx.shell import ContextPack, MockAdapter
from uaoxxx.store import GatewayStateStore

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text
COMPANY = ContextPack("company", "company", ["company", "mock"],
                      ["echo", "read", "write", "pay", "execute"])


def sign_lock_with_temp_key(lock_path, lock):
    """Sign a tmp lock with a temporary key created in the test
    (never the owner's); returns the pinned_hex to pass explicitly."""
    key = ActorKey()
    sig = {"alg": "ed25519", "public_key_hex": key.public_key_hex,
           "signature_hex": key.sign(canonical_lock_bytes(lock)),
           "kernel_fingerprint": lock["kernel_fingerprint"]}
    with open(lock_path + ".sig", "w") as f:
        json.dump(sig, f, indent=2, sort_keys=True)
    return key.public_key_hex


def make_kernel(state_path=None, model_dir=None, mature_pay=False,
                pinned_model_key_hex=None):
    k = Kernel(state_path=state_path, model_dir=model_dir,
               pinned_model_key_hex=pinned_model_key_hex)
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
        k, admin_key, "alice", ["echo", "pay"], resources=["r1"],
        budget=1000.0, max_calls=1000, risk_ceiling="R3")
    if mature_pay:
        mature_capability(
            k, bob_key, bob, "internal:pay", resources=["r1"],
            test_evidence=run_capability_check(k, "internal:pay", ["r1"]))
    return k, admin_key, alice_key, bob_key, alice, bob, auth


def echo_effect(**kw):
    return Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0.0,
                  "R1", **kw)


def submit_echo(k, alice, auth, alice_key, effect=None):
    e = effect or echo_effect()
    return k.gateway.submit(
        alice, auth, e, "mock",
        signature_hex=sign_request(alice_key, e, "mock",
                                   deployment_id=k.deployment_id))


class TestC01Concurrency(unittest.TestCase):
    def test_durable_16_threads_600_requests_max_calls_300(self):
        with tempfile.TemporaryDirectory() as d:
            k, _ak, alice_key, _bk, alice, _bob, _auth = make_kernel(
                state_path=os.path.join(d, "state.db"))
            auth = grant_authority(k, _ak, "alice", ["echo"],
                                   max_calls=300, risk_ceiling="R3")
            reqs = []
            for i in range(600):
                e = Effect(uuid.uuid4().hex, "echo", "alice", None,
                           {"i": i}, 0.0, "R1")
                reqs.append((e, sign_request(
                    alice_key, e, "mock", deployment_id=k.deployment_id)))
            results, errors = [], []
            lock = threading.Lock()

            def work(chunk):
                for e, sig in chunk:
                    try:
                        r = k.gateway.submit(alice, auth, e, "mock",
                                             signature_hex=sig)
                        with lock:
                            results.append((r.status, r.reason))
                    except Exception as ex:  # must be zero
                        with lock:
                            errors.append(repr(ex))

            threads = [threading.Thread(
                target=work, args=(reqs[i::16],)) for i in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            counts = Counter(s for s, _ in results)
            self.assertEqual(errors, [])
            self.assertEqual(counts["executed"], 300)
            self.assertEqual(counts["denied"], 300)
            # Zero false replay: every denial is the max_calls bound.
            self.assertTrue(all("max_calls" in reason
                                for s, reason in results
                                if s == "denied"), results[:5])
            self.assertEqual(
                k.state_store.usage(auth.authority_id)["calls"], 300)
            self.assertTrue(k.audit.verify()[0])
            self.assertTrue(k.status()["anchor_ok"])
            k.close()

    def test_store_reserve_race_and_restart_max_calls(self):
        # L-15: additional store-level max_calls evidence.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.db")
            store = GatewayStateStore(path)

            class A:
                authority_id = "a1"
                max_calls = 50
                budget = 1000.0
            outcomes = []

            def reserve(i):
                outcomes.append(store.reserve(
                    f"fp-{i}", f"idem-{i}", f"e-{i}",
                    [(A(), 1.0)], time.time())[0])

            threads = [threading.Thread(target=reserve, args=(i,))
                       for i in range(200)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(outcomes.count(True), 50)
            self.assertEqual(store.usage("a1")["calls"], 50)
            store.close()
            store2 = GatewayStateStore(path)
            self.assertEqual(store2.usage("a1")["calls"], 50)
            ok, why = store2.reserve("fp-new", "idem-new", "e-new",
                                     [(A(), 1.0)], time.time())
            self.assertFalse(ok)
            assert_in(self, "max_calls", why)
            store2.close()


class TestC02C05DurableSecurityState(unittest.TestCase):
    def _bootstrapped(self, d):
        state = os.path.join(d, "state.db")
        k, admin_key, alice_key, bob_key, alice, bob, auth = \
            make_kernel(state_path=state, mature_pay=True)
        # Unused approval created before restart must survive.
        e = Effect(uuid.uuid4().hex, "pay", "alice", "r1",
                   {"amt": 5}, 5.0, "R3")
        sig = bob_key.sign(approval_signing_message(
            e, "alice", "bob", deployment_id=k.deployment_id))
        approval = k.approve_effect(e, alice, bob, signature_hex=sig)
        r = submit_echo(k, alice, auth, alice_key)
        self.assertEqual(r.status, "executed")
        return state, k, admin_key, alice_key, bob_key, e, approval

    def test_restart_restores_full_security_state_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            state, k, admin_key, alice_key, _bk, e, approval = \
                self._bootstrapped(d)
            before_entries = len(k.audit.entries)
            dep = k.deployment_id
            self.assertTrue(os.path.exists(state + ".anchor.json"))
            k.close()

            k2 = Kernel(state_path=state)
            st = k2.status()
            self.assertEqual(st["principals"], 3)
            self.assertGreaterEqual(st["authorities"], 1)
            self.assertEqual(st["admin_principal_id"], "root-admin")
            self.assertEqual(k2.deployment_id, dep)
            # Audit preserved (+1 boot entry), honestly verified.
            self.assertEqual(st["audit_entries"], before_entries + 1)
            self.assertTrue(st["audit_ok"])
            self.assertTrue(st["anchor_ok"])
            self.assertEqual(k2.attested_human_ids["bob"], "human-bob")
            self.assertEqual(k2.inbox.get("internal:pay").stage,
                             "activated")
            # The pre-restart approval still authorises its effect.
            alice2 = k2.principals["alice"]
            auth2 = k2.authorities_for("alice")[0]
            r = k2.gateway.submit(
                alice2, auth2, e, "mock",
                signature_hex=sign_request(
                    alice_key, e, "mock", approval.approval_id,
                    deployment_id=k2.deployment_id),
                approval_id=approval.approval_id)
            self.assertEqual(r.status, "executed", r.reason)
            k2.close()

    def test_new_genesis_different_key_refused_same_key_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            state, k, admin_key, *_ = self._bootstrapped(d)
            k.close()
            k2 = Kernel(state_path=state)
            with self.assertRaises(ValidationError):
                k2.register_principal(Principal(
                    "evil-root", "service", None,
                    ActorKey().public_key_hex), genesis=True)
            with self.assertRaises(ValidationError):
                k2.register_principal(Principal(
                    "root-admin", "service", None,
                    ActorKey().public_key_hex), genesis=True)
            same = k2.register_principal(Principal(
                "root-admin", "service", None,
                admin_key.public_key_hex), genesis=True)
            self.assertEqual(same.principal_id, "root-admin")
            k2.close()

    def test_tampered_snapshot_refused_at_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, k, *_ = self._bootstrapped(d)
            k.close()
            conn = sqlite3.connect(state)
            payload = conn.execute(
                "SELECT payload FROM security_state").fetchone()[0]
            conn.execute(
                "UPDATE security_state SET payload = ?",
                (payload.replace("alice", "mallory", 1),))
            conn.commit()
            conn.close()
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_audit_tail_truncation_refused_at_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, k, *_ = self._bootstrapped(d)
            k.close()
            conn = sqlite3.connect(state)
            conn.execute(
                "DELETE FROM audit_entries WHERE idx = "
                "(SELECT MAX(idx) FROM audit_entries)")
            conn.commit()
            conn.close()
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_anchor_tamper_and_missing_anchor_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state, k, *_ = self._bootstrapped(d)
            k.close()
            anchor_path = state + ".anchor.json"
            snap = json.load(open(anchor_path))
            snap["head_hash"] = "f" * 64
            json.dump(snap, open(anchor_path, "w"))
            with self.assertRaises(AuditError):
                Kernel(state_path=state)
        with tempfile.TemporaryDirectory() as d:
            state, k, *_ = self._bootstrapped(d)
            k.close()
            os.unlink(state + ".anchor.json")
            # N-R2: missing anchor on an existing deployment
            # refuses boot; it is not a warning any more.
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_legacy_state_genesis_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "legacy.db")
            store = GatewayStateStore(state)
            store.deployment_id()
            store.consume_grant_nonce("n1", "a1", "0" * 64, time.time())
            store.close()
            k = Kernel(state_path=state)
            self.assertTrue(k.status()["legacy_state"])
            with self.assertRaises(ValidationError):
                k.register_principal(Principal(
                    "root-admin", "service", None,
                    ActorKey().public_key_hex), genesis=True)
            k.close()

    def test_memory_kernel_declared_not_durable(self):
        k = Kernel()
        st = k.status()
        self.assertFalse(st["durable_state"])
        self.assertFalse(st["durable_security_state"])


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


class TestC04LiveHttpBootstrap(unittest.TestCase):
    def test_fresh_serve_to_executed_effect_via_interface_only(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            pinned = sign_lock_with_temp_key(
                lock_path, write_lock(lock_path))
            state = os.path.join(d, "state.db")
            # Stage 2 S-02: M-of-N identity registrars (3-of-5, N-03 floor).
            registrars = [(f"registrar-{i}", ActorKey())
                          for i in range(5)]
            registrar_config = [
                {"human_id": h, "public_key_hex": k.public_key_hex}
                for h, k in registrars]
            kernel = official_kernel(
                state_path=state, kernel_lock_path=lock_path,
                pinned_kernel_lock_key_hex=pinned,
                identity_registrars=registrar_config,
                identity_threshold=3)
            srv = make_server(kernel, token_hash("tok"),
                              host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(
                target=lambda: srv.serve_forever(poll_interval=0.02),
                daemon=True)
            t.start()
            try:
                code, st = http(port, "/api/status")
                self.assertEqual(code, 200)
                self.assertFalse(st["bootstrap_complete"])
                self.assertEqual(st["principals"], 0)
                dep = st["deployment_id"]

                admin_key, alice_key, bob_key = \
                    ActorKey(), ActorKey(), ActorKey()
                os.environ["UAOXXX_GENESIS_PUBLIC_KEY_HEX"] = \
                    admin_key.public_key_hex
                self.addCleanup(os.environ.pop,
                                "UAOXXX_GENESIS_PUBLIC_KEY_HEX", None)
                admin = Principal("root-admin", "service", None,
                                  admin_key.public_key_hex)
                alice = Principal("alice", "agent", "human-alice",
                                  alice_key.public_key_hex)
                bob = Principal("bob", "human", "human-bob",
                                bob_key.public_key_hex)
                carol_key = ActorKey()
                carol = Principal("carol", "human", "human-carol",
                                  carol_key.public_key_hex)
                # Unsigned/open genesis refused.
                payload = build_genesis_payload(admin_key, admin, dep)
                bad = dict(payload, signature_hex="00" * 64)
                code, _ = http(port, "/api/bootstrap/genesis", "POST",
                               body=bad)
                self.assertEqual(code, 403)
                code, body = http(port, "/api/bootstrap/genesis",
                                  "POST", body=payload)
                self.assertEqual(code, 201, body)
                # Genesis is one-time.
                code, _ = http(port, "/api/bootstrap/genesis", "POST",
                               body=build_genesis_payload(
                                   ActorKey(),
                                   Principal("evil", "service", None,
                                             ActorKey().public_key_hex),
                                   dep))
                self.assertEqual(code, 409)
                # Admin alone attests no human (S-02): refused.
                code, body = http(
                    port, "/api/enroll", "POST",
                    body=build_enroll_payload(admin_key, bob, dep))
                self.assertEqual(code, 403, body)
                for p in (alice, bob, carol):
                    code, body = http(
                        port, "/api/enroll", "POST",
                        body=build_enroll_payload(
                            admin_key, p, dep,
                            identity_signers=registrars[:3]))
                    self.assertEqual(code, 201, body)
                # Unsigned enrollment refused (no open registration).
                code, _ = http(port, "/api/enroll", "POST", body={
                    "principal": {"principal_id": "mallory",
                                  "kind": "agent",
                                  "human_identity_id": "human-m",
                                  "public_key_ed25519":
                                      ActorKey().public_key_hex},
                    "enrollment_signature_hex": "00" * 64})
                self.assertEqual(code, 403)
                code, body = http(
                    port, "/api/grant", "POST",
                    body=build_grant_payload(
                        admin_key, "alice", ["echo", "pay"], dep,
                        resources=["r1"], risk_ceiling="R3"))
                self.assertEqual(code, 201, body)
                code, body = http(
                    port, "/api/capabilities/mature", "POST",
                    body=build_mature_payload(
                        kernel, bob_key, bob, "internal:pay",
                        resources=["r1"],
                        test_evidence=make_test_evidence(
                            "http-bootstrap-check", b"pay dry-run ok")))
                self.assertEqual(code, 200, body)
                self.assertEqual(body["stage"], "activated")
                code, body = http(
                    port, "/api/shell/mutate", "POST",
                    body=build_shell_mutate_payload(
                        bob_key, bob, "company", dep,
                        co_key=carol_key, co_principal=carol))
                self.assertEqual(code, 200, body)
                effect = Effect(uuid.uuid4().hex, "pay", "alice", "r1",
                                {"amt": 5}, 5.0, "R3")
                code, body = http(
                    port, "/api/approvals", "POST",
                    body=build_approval_payload(
                        bob_key, effect, alice, bob, dep))
                self.assertEqual(code, 201, body)
                approval_id = body["approval_id"]
                req = build_signed_request(
                    alice_key, "alice", effect, adapter="company",
                    approval_id=approval_id, deployment_id=dep)
                code, body = http(port, "/api/submit", "POST", body=req)
                self.assertEqual(code, 200, body)
                self.assertEqual(body["status"], "executed")
                decision_id = body["decision_id"]
                # Later outcome via signed API (M-07).
                code, body = http(
                    port, "/api/learning/outcome", "POST",
                    body=build_outcome_payload(
                        bob_key, bob, decision_id, "success", dep))
                self.assertEqual(code, 200, body)
                self.assertEqual(body["decision_accuracy"], 1.0)
                code, body = http(port, "/api/audit/verify")
                self.assertTrue(body["ok"], body)
                self.assertTrue(body["anchor_ok"], body)
            finally:
                srv.shutdown()
                srv.server_close()
                kernel.close()
            # Restart: no re-bootstrap needed, state restored.
            kernel2 = official_kernel(
                state_path=state, kernel_lock_path=lock_path,
                pinned_kernel_lock_key_hex=pinned,
                identity_registrars=registrar_config,
                identity_threshold=3)
            self.assertEqual(kernel2.status()["principals"], 4)  # +carol co-signer (M-05)
            self.assertTrue(kernel2.status()["bootstrap_complete"])
            kernel2.close()


def write_model_dir(d, signer_key, bias=-20.0, pinned_key=None,
                    corrupt=False):
    """Published-weights layout: latest/ + signed manifest + pin."""
    model_dir = os.path.join(d, "model")
    entries = []
    for role in ("orchestrator", "domestic_model"):
        weights = {
            "bias": bias, "context_adapter": {},
            "features": ["risk", "signature_state",
                         "authority_covers_operation"],
            "guardrail": "risk>=1 and unknown_rate>=0.5 caps "
                         "score at 0.49",
            "kind": "logistic_regression", "name": role,
            "role": "propose_only_kernel_decides",
            "decision_threshold": 0.5,
            "weights": {"risk": -1.0, "signature_state": 1.0,
                        "authority_covers_operation": 1.0}}
        raw = json.dumps(weights, sort_keys=True).encode()
        rel = f"{role}/latest/weights.json"
        path = os.path.join(model_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(raw + b" " if corrupt else raw)
        entries.append({"path": rel,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "bytes": len(raw)})
    manifest = {"manifest": "weights_manifest", "weights": entries}
    manifest["signature"] = {
        "algorithm": "Ed25519",
        "public_key_hex": signer_key.public_key_hex,
        "signature_hex": signer_key.sign(canonical_json(manifest))}
    os.makedirs(os.path.join(model_dir, "manifests"), exist_ok=True)
    with open(os.path.join(model_dir, "manifests",
                           "weights_manifest.json"), "w") as f:
        json.dump(manifest, f)
    if pinned_key is not None:
        with open(os.path.join(model_dir, "pinned_public_key.json"),
                  "w") as f:
            json.dump({"public_key_hex": pinned_key.public_key_hex}, f)
    return model_dir


class TestC03PublishedWeights(unittest.TestCase):
    def test_verified_weights_propose_kernel_decides(self):
        with tempfile.TemporaryDirectory() as d:
            signer = ActorKey()
            # Bias -20: model proposes reject; N-R10 tighten-only
            # gate forces a distinct-human approval (below).
            model_dir = write_model_dir(d, signer, pinned_key=signer)
            k, _ak, alice_key, bob_key, alice, bob, auth = make_kernel(
                model_dir=model_dir,
                pinned_model_key_hex=signer.public_key_hex)
            st = k.status()
            self.assertEqual(st["model_mode"], "weights", st)
            assert_in(self, "pinned key matched", st["model_reason"])
            r = submit_echo(k, alice, auth, alice_key)
            self.assertEqual(r.status, "denied", r.reason)
            assert_in(self, "model", r.reason.lower())
            self.assertIsNotNone(r.model_proposal)
            self.assertEqual(r.model_proposal["proposal"], "reject")
            decision = k.learning.decisions[r.decision_id]
            self.assertEqual(decision["model_proposal"]["proposal"],
                             "reject")
            # With a distinct attested-human approval it executes.
            e = echo_effect()
            sig = bob_key.sign(approval_signing_message(
                e, "alice", "bob", deployment_id=k.deployment_id))
            approval = k.approve_effect(e, alice, bob,
                                        signature_hex=sig)
            r2 = k.gateway.submit(
                alice, auth, e, "mock",
                signature_hex=sign_request(
                    alice_key, e, "mock",
                    approval_id=approval.approval_id,
                    deployment_id=k.deployment_id),
                approval_id=approval.approval_id)
            self.assertEqual(r2.status, "executed", r2.reason)

    def test_corrupt_or_unpinned_or_absent_weights_declared_rules(self):
        signer = ActorKey()
        with tempfile.TemporaryDirectory() as d:
            corrupt = write_model_dir(d, signer, corrupt=True)
            bundle = load_model_bundle(
                corrupt,
                pinned_public_key_hex=signer.public_key_hex)
            self.assertEqual(bundle.mode, "rules")
            assert_in(self, "hash mismatch", bundle.reason)
        with tempfile.TemporaryDirectory() as d:
            wrong_pin = write_model_dir(d, signer,
                                        pinned_key=ActorKey())
            bundle = load_model_bundle(wrong_pin)
            self.assertEqual(bundle.mode, "rules")
            assert_in(self, "pinned", bundle.reason)
        with tempfile.TemporaryDirectory() as d:
            bundle = load_model_bundle(os.path.join(d, "nope"))
            self.assertEqual(bundle.mode, "rules")
            assert_in(self, "not found", bundle.reason)
        bundle = load_model_bundle(None)
        self.assertEqual(bundle.mode, "rules")
        assert_in(self, "policy rules", bundle.reason)
        # Repo artifacts: whatever is published there, status must
        # declare the mode honestly (weights only if latest exists
        # and verifies).
        repo_bundle = load_model_bundle(
            os.path.join(ROOT, "artifacts", "hf", "model"))
        assert_in(self, repo_bundle.mode, ("weights", "rules"))
        self.assertTrue(repo_bundle.reason)

    def test_outcome_failures_create_audited_evolution_proposal(self):
        k, _ak, alice_key, bob_key, alice, bob, auth = make_kernel()
        for _ in range(3):
            r = submit_echo(k, alice, auth, alice_key)
            self.assertEqual(r.status, "executed")
            payload = build_outcome_payload(
                bob_key, bob, r.decision_id, "failure",
                k.deployment_id)
            result = k.record_later_outcome_signed(
                payload["decision_id"], payload["outcome"], bob,
                payload["signature_hex"], payload["nonce"],
                payload["issued_at"])
        self.assertIsNotNone(result["evolution_proposal"])
        self.assertTrue(any(e.event == "evolution_proposal"
                            for e in k.audit.entries))
        self.assertEqual(k.learning.decision_accuracy(), 0.0)


class TestH01ReconcileBinding(unittest.TestCase):
    def _unknown(self, k, alice, auth, alice_key):
        k.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
        k.gateway.adapters = k.adapters
        e = echo_effect()
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       deployment_id=k.deployment_id))
        self.assertEqual(r.status, "unknown_outcome")
        return e

    def _evidence(self, key, effect_id, principal_id=None,
                  resolution="executed"):
        ev = Evidence(uuid.uuid4().hex, "receipt", effect_id,
                      {"resolution": resolution})
        ev = ev.with_verification(key.public_key_hex,
                                  key.sign(ev.signing_message()))
        if principal_id:
            ev.verification["principal_id"] = principal_id
        return ev

    def test_random_and_requester_keys_refused_attested_human_ok(self):
        k, _ak, alice_key, bob_key, alice, bob, auth = make_kernel()
        e = self._unknown(k, alice, auth, alice_key)
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(
                e, self._evidence(ActorKey(), e.effect_id), "executed")
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(
                e, self._evidence(alice_key, e.effect_id), "executed")
        self.assertTrue(k.reconciler.is_unknown(e.effect_id))
        result = k.reconcile_unknown(
            e.effect_id,
            self._evidence(bob_key, e.effect_id, "bob",
                           resolution="not_executed"),
            "not_executed")
        self.assertEqual(result["reconciled_by"], "bob")
        self.assertFalse(k.reconciler.is_unknown(e.effect_id))

    def test_adapter_bound_principal_ok_unbound_registered_refused(self):
        k, admin_key, alice_key, bob_key, alice, bob, auth = \
            make_kernel()
        svc_key = ActorKey()
        svc = enroll_principal(k, admin_key, Principal(
            "mock-attester", "service", None, svc_key.public_key_hex))
        e = self._unknown(k, alice, auth, alice_key)
        # Registered but neither bound nor attested human: refused.
        with self.assertRaises(UnknownOutcomeError):
            k.reconciler.reconcile(
                e, self._evidence(svc_key, e.effect_id,
                                  "mock-attester"), "executed")
        k.bind_adapter_principal(
            "mock", "mock-attester",
            admin_signature_hex=admin_key.sign(
                adapter_binding_signing_message(
                    "mock", "mock-attester",
                    deployment_id=k.deployment_id)))
        result = k.reconcile_unknown(
            e.effect_id,
            self._evidence(svc_key, e.effect_id, "mock-attester"),
            "executed")
        self.assertEqual(result["reconciled_by"], "mock-attester")


class TestH02KernelLockBoot(unittest.TestCase):
    def test_tampered_or_missing_lock_refused_bypass_declared(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path = os.path.join(d, "kernel.lock")
            lock = write_lock(lock_path)
            lock["kernel_fingerprint"] = "0" * 64
            json.dump(lock, open(lock_path, "w"))
            with self.assertRaises(MutationError):
                official_kernel(state_path=os.path.join(d, "s.db"),
                                kernel_lock_path=lock_path)
            with self.assertRaises(MutationError):
                official_kernel(state_path=os.path.join(d, "s.db"),
                                kernel_lock_path=os.path.join(
                                    d, "missing.lock"))
            k = official_kernel(state_path=os.path.join(d, "s.db"),
                                kernel_lock_path=lock_path,
                                skip_kernel_lock=True)
            self.assertFalse(k.status()["kernel_lock_verified"])
            self.assertFalse(
                k.status()["kernel_lock_signature_verified"])
            self.assertTrue(k.status()["kernel_lock_skipped"])
            assert_in(self, "kernel_lock_warning", k.status())
            k.close()
            # A fingerprint-correct but UNSIGNED lock now refuses
            # official boot too (owner signature required).
            good = os.path.join(d, "good.lock")
            good_lock = write_lock(good)
            with self.assertRaises(MutationError):
                official_kernel(state_path=os.path.join(d, "s2.db"),
                                kernel_lock_path=good)
            pinned = sign_lock_with_temp_key(good, good_lock)
            k = official_kernel(
                state_path=os.path.join(d, "s2.db"),
                kernel_lock_path=good,
                pinned_kernel_lock_key_hex=pinned)
            self.assertTrue(k.status()["kernel_lock_verified"])
            self.assertTrue(
                k.status()["kernel_lock_signature_verified"])
            self.assertEqual(k.status()["kernel_lock_key_source"],
                             "arg")
            self.assertFalse(k.status()["kernel_lock_skipped"])
            k.close()


class TestMediumLowItems(unittest.TestCase):
    def test_m04_failed_reservation_does_not_burn_approval(self):
        with tempfile.TemporaryDirectory() as d:
            k, _ak, alice_key, bob_key, alice, bob, auth = make_kernel(
                state_path=os.path.join(d, "s.db"), mature_pay=True)
            e = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {},
                       5.0, "R3")
            sig = bob_key.sign(approval_signing_message(
                e, "alice", "bob", deployment_id=k.deployment_id))
            approval = k.approve_effect(e, alice, bob,
                                        signature_hex=sig)
            real_reserve = k.state_store.reserve
            k.state_store.reserve = lambda *a, **kw: (
                False, "authority max_calls exhausted")
            r = k.gateway.submit(
                alice, auth, e, "mock",
                signature_hex=sign_request(
                    alice_key, e, "mock", approval.approval_id,
                    deployment_id=k.deployment_id),
                approval_id=approval.approval_id)
            self.assertEqual(r.status, "denied")
            self.assertFalse(
                k.approvals.get(approval.approval_id).used)
            k.state_store.reserve = real_reserve
            r = k.gateway.submit(
                alice, auth, e, "mock",
                signature_hex=sign_request(
                    alice_key, e, "mock", approval.approval_id,
                    deployment_id=k.deployment_id),
                approval_id=approval.approval_id)
            self.assertEqual(r.status, "executed", r.reason)
            self.assertTrue(k.approvals.get(approval.approval_id).used)
            k.close()

    def test_m05_maturation_failure_leaves_no_partial_state(self):
        k, _ak, _alk, bob_key, alice, bob, _auth = make_kernel()
        item = k.inbox.get("internal:pay")
        before = (item.stage, item.capability.resources,
                  len(item.history))
        real_advance = k.inbox._advance
        calls = {"n": 0}

        def boom(cap_id, stage, actor, evidence=None):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("injected mid-walk failure")
            return real_advance(cap_id, stage, actor, evidence)

        k.inbox._advance = boom
        with self.assertRaises(ValidationError):
            mature_capability(
                k, bob_key, bob, "internal:pay", resources=["r9"],
                test_evidence=make_test_evidence("t", b"ok"))
        k.inbox._advance = real_advance
        item = k.inbox.get("internal:pay")
        self.assertEqual(
            (item.stage, item.capability.resources,
             len(item.history)), before)

    def test_m06_memory_caps(self):
        import uaoxxx.learning as learning_mod
        k, _ak, alice_key, _bk, alice, _bob, auth = make_kernel()
        self.assertEqual(k.gateway.evidence_log.maxlen, 1000)
        old = learning_mod.MAX_DECISIONS
        learning_mod.MAX_DECISIONS = 50
        try:
            for _ in range(80):
                k.learning.record_decision("accept", "echo")
            self.assertLessEqual(len(k.learning.decisions), 50)
        finally:
            learning_mod.MAX_DECISIONS = old

    def test_m08_signed_relax_cancels_only_derived_guard(self):
        k, _ak, alice_key, bob_key, alice, bob, auth = make_kernel(
            mature_pay=True)
        tighten = k.learning.observe(
            "error", "echo abuse", "require approval for echo",
            "L1", "tighten", operation="echo", require_approval=True)
        # Re-audit N-03: replay samples must be RELEVANT (echo);
        # the old single "read" sample passed by dilution.
        k.learning.replay_engine.replay(tighten, [
            {"decision": "accept", "context": "echo",
             "approval_present": True}] * 3)
        k.learning.activate(tighten.record_id)
        r = submit_echo(k, alice, auth, alice_key)
        self.assertEqual(r.status, "denied")
        assert_in(self, "approval required", r.reason)
        relax = k.learning.observe(
            "approval", "echo guard too strict", "relax echo guard",
            "L1", "relax_derived_guard", operation="echo",
            require_approval=False)
        k.learning.replay_engine.replay(relax, [
            {"decision": "reject", "context": "echo",
             "approval_required": True, "approval_present": False},
            {"decision": "accept", "context": "echo",
             "approval_present": True},
            {"decision": "accept", "context": "echo",
             "approval_present": True}])
        k.learning.human_approve(
            relax.record_id, bob,
            signature_hex=bob_key.sign(
                learning_signing_message(relax, "bob")))
        k.learning.activate(relax.record_id)
        r = submit_echo(k, alice, auth, alice_key)
        self.assertEqual(r.status, "executed", r.reason)
        # Bound: relax never loosens the kernel R3 approval rule.
        e = Effect(uuid.uuid4().hex, "pay", "alice", "r1", {}, 5.0,
                   "R3")
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=sign_request(alice_key, e, "mock",
                                       deployment_id=k.deployment_id))
        self.assertEqual(r.status, "denied")
        assert_in(self, "approval required", r.reason)

    def test_m13_delegation_over_transport(self):
        k, admin_key, alice_key, _bk, alice, _bob, auth = make_kernel()
        carol_key = ActorKey()
        carol = enroll_principal(k, admin_key, Principal(
            "carol", "agent", "human-carol",
            carol_key.public_key_hex))
        child = DelegationAuthority().delegate(
            auth, "carol", operations=["echo"], resources=[],
            max_calls=10, risk_ceiling="R1")
        link_sig = sign_delegation_link(
            alice_key, auth, child, deployment_id=k.deployment_id)
        e = Effect(uuid.uuid4().hex, "echo", "carol", None, {}, 0.0,
                   "R1")
        req = build_signed_request(
            carol_key, "carol", e, adapter="mock",
            deployment_id=k.deployment_id,
            delegation_chain=[auth, child],
            delegation_signatures=[link_sig])
        result = SignedSubmitter(k).handle_request(req)
        self.assertEqual(result["status"], "executed", result)
        # Forged link signature: denied over the same transport.
        e2 = Effect(uuid.uuid4().hex, "echo", "carol", None, {}, 0.0,
                    "R1")
        forged = build_signed_request(
            carol_key, "carol", e2, adapter="mock",
            deployment_id=k.deployment_id,
            delegation_chain=[auth, child],
            delegation_signatures=[ActorKey().sign(b"forged")])
        result = SignedSubmitter(k).handle_request(forged)
        self.assertEqual(result["status"], "denied", result)

    def test_m15_release_check_official_invocations(self):
        # R4-3, explicit change of guard (not a silent weakening):
        # the previous form required git index mode 100755, which
        # the snapshot push used to publish this repo cannot
        # preserve (published main carries 100644), so it failed on
        # the published tree forever regardless of the code.  What
        # actually protects operators is that every OFFICIAL
        # invocation goes through `bash release-check.sh`, which
        # needs no exec bit, and that the file is executable in a
        # normal local checkout (git index 100755).  In a published
        # snapshot (index 100644, or no .git at all) the bash-form
        # requirement is the guard; locally the exec bit is checked
        # too.  The updated workflow is NOT required here: a tree
        # published without it must still pass its own tests, and
        # CI content is verified by CI running, not by this test
        # demanding files the push cannot deliver.
        import re
        script = os.path.join(ROOT, "release-check.sh")
        self.assertTrue(os.path.isfile(script))
        out = subprocess.run(
            ["git", "ls-files", "-s", "release-check.sh"],
            cwd=ROOT, capture_output=True, text=True)
        mode = out.stdout.split()[0] \
            if out.returncode == 0 and out.stdout.strip() else None
        if mode == "100755":
            self.assertTrue(
                os.access(script, os.X_OK),
                "release-check.sh is 100755 in the git index but "
                "not executable in this checkout")
        official = [os.path.join(ROOT, "README.md"),
                    str(docpath("docs/OWNER_GITHUB_STEPS.md"))]
        workflows = os.path.join(ROOT, ".github", "workflows")
        if os.path.isdir(workflows):
            official += [os.path.join(workflows, name)
                         for name in sorted(os.listdir(workflows))
                         if name.endswith((".yml", ".yaml"))]
        direct = re.compile(r"(?<![\w/.-])\./release-check\.sh")
        readme = ""
        for path in official:
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if path.endswith("README.md"):
                readme = text
            # assertTrue, not assertIsNone: text may be a
            # private owned doc and assertIsNone would
            # print the match (doc content) on failure.
            self.assertTrue(
                direct.search(text) is None,
                f"{os.path.relpath(path, ROOT)} invokes "
                "./release-check.sh directly; official invocations "
                "must use `bash release-check.sh` so the published "
                "100644 snapshot works (R4-3)")
        assert_in(self, "bash release-check.sh", readme,
                      "README must document bash release-check.sh")
        with open(os.path.join(ROOT, "requirements.txt"),
                  encoding="utf-8") as req_f:
            req = req_f.read()
        self.assertRegex(req, r"(?m)^cryptography==\d",
                         "cryptography must be pinned (L-10)")

    def test_m16_gateway_docstring_matches_steps(self):
        import uaoxxx.gateway as gw
        for marker in ("0. Capacity", "1. Authenticate",
                       "5. Capability inbox", "8. Approval validation",
                       "9. Atomic reservation", "11. Evidence"):
            assert_in(self, marker, gw.__doc__)

    def test_l06_l07_grant_bounds(self):
        k, admin_key, _alk, _bk, alice, _bob, _auth = make_kernel()
        base = dict(resources=[], budget=100.0, max_depth=3,
                    max_calls=10, risk_ceiling="R3",
                    authority_id=uuid.uuid4().hex,
                    nonce=uuid.uuid4().hex,
                    expires_at=time.time() + 3600,
                    admin_signature_hex="00" * 64)
        with self.assertRaises(ValidationError):  # past expiry
            k.grant("alice", ["echo"],
                    **{**base, "expires_at": time.time() - 3600})
        with self.assertRaises(ValidationError):  # absurd depth
            k.grant("alice", ["echo"], **{**base, "max_depth": 1000000})
        with self.assertRaises(ValidationError):  # zero calls
            k.grant("alice", ["echo"], **{**base, "max_calls": 0})
        with self.assertRaises(ValidationError):  # absurd calls
            k.grant("alice", ["echo"],
                    **{**base, "max_calls": 1000001})
        # Positive control: sane signed grant still works.
        auth = grant_authority(k, admin_key, "alice", ["echo"],
                               max_depth=16, max_calls=1000000)
        self.assertEqual(auth.max_calls, 1000000)

    def test_l08_mock_adapter_unknown_fail_mode_refused(self):
        with self.assertRaises(ValueError):
            MockAdapter(fail_mode="totally-bogus")
        MockAdapter(fail_mode="ambiguous")  # known modes still work

    def test_l16_single_web_source(self):
        # Strict guard (reaudit R3-5): ONE web source.  The earlier
        # weakening (accept two byte-identical copies) is reverted:
        # locally web/index.html is deleted and this passes; on
        # published main the duplicate still exists, so this FAILS
        # there until the owner deletes web/index.html on GitHub
        # (snapshot push cannot delete; docs/OWNER_GITHUB_STEPS.md).
        # CI red until that owner step is the honest signal.
        packaged = os.path.join(ROOT, "src", "uaoxxx", "web",
                                "index.html")
        self.assertTrue(os.path.exists(packaged))
        duplicate = os.path.join(ROOT, "web", "index.html")
        self.assertFalse(
            os.path.exists(duplicate),
            "web/index.html duplicate exists (L-16/R3-5): single "
            "source is src/uaoxxx/web/index.html; deleting the "
            "duplicate on GitHub is an owner step "
            "(docs/OWNER_GITHUB_STEPS.md)")
        from uaoxxx.api import _resolve_web_index
        self.assertEqual(_resolve_web_index("/nonexistent-anywhere"),
                         open(packaged, "rb").read())

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
