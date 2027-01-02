"""Directive stage 1 (section 1): C-01, H-01, H-02, L-19, L-20,
L-02/revocation docs, L-07 api text.

Every test here must FAIL on fc9a807 (pre-fix) and pass after.
Attacker-shaped: unsigned approval naming bob in-process, over
HTTP and via a restored unsigned approval consumed over IPC;
nonce eviction flood + restart replay; unauthenticated audit
spoof + learning-decision eviction; hard-coded signature_valid.
"""
import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from test_kernel import make_kernel, signed
from uaoxxx.api import make_server, token_hash
from uaoxxx.approvals import approval_signing_message
from uaoxxx.categories import Effect, Principal, canonical_json
from uaoxxx.client import (ActorKey, build_shell_mutate_payload,
                           enroll_principal, grant_authority,
                           mature_capability, run_capability_check)
from uaoxxx.errors import ApprovalError, LearningError, ValidationError
from uaoxxx.ipc import SignedSubmitter, build_signed_request
from uaoxxx.kernel import Kernel
from uaoxxx.shell import DEFAULT_CONTEXTS, ContextPack

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text


def write_kernel():
    """Kernel where alice may write r1 (R1) and bob is attested human."""
    k, key, alice, bob, _auth = make_kernel()
    k.shell.context = ContextPack(
        "lab", "lab", ["mock", "mcp"], ["echo", "read", "write"])
    auth = grant_authority(k, k._admin_key, "alice", ["write"],
                           resources=["r1"], risk_ceiling="R1",
                           budget=10000.0)
    mature_capability(
        k, k._bob_key, bob, "internal:write", resources=["r1"],
        test_evidence=run_capability_check(k, "internal:write", ["r1"]))
    return k, key, alice, bob, auth


def expensive_write(alice):
    return Effect(uuid.uuid4().hex, "write", alice.principal_id, "r1",
                  {"amount": 5000}, 0.0, "R1")


class TestC01UnsignedApproval(unittest.TestCase):
    def test_c01_in_process_unsigned_r1_approval_refused(self):
        k, key, alice, bob, auth = write_kernel()
        e = expensive_write(alice)
        denied = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(denied.status, "denied")  # approval required
        e2 = expensive_write(alice)
        with self.assertRaises(Exception):
            k.approve_effect(e2, alice, bob, signature_hex=None)
        # No approval record, no audit attribution to bob.
        self.assertEqual(k.approvals.snapshot(), [])
        self.assertFalse([x for x in k.audit.entries
                          if x.event == "approval_created"])
        # Signed by bob: works (the guard is signature, not approval).
        sig = k._bob_key.sign(approval_signing_message(
            e2, alice.principal_id, bob.principal_id,
            deployment_id=k.deployment_id))
        a = k.approve_effect(e2, alice, bob, signature_hex=sig)
        r = k.gateway.submit(
            alice, auth, e2, "mock",
            signature_hex=signed(key, e2, approval_id=a.approval_id,
                                 deployment_id=k.deployment_id),
            approval_id=a.approval_id)
        self.assertEqual(r.status, "executed", r.reason)

    def test_c01_unsigned_r0_and_keyless_and_forged_refused(self):
        k, key, alice, bob, auth = write_kernel()
        e = Effect(uuid.uuid4().hex, "read", alice.principal_id, "r1",
                   {}, 0.0, "R0")
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, bob)  # R0 still needs signature
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, bob, signature_hex="00" * 64)
        # Signature over a different effect does not transfer.
        other = expensive_write(alice)
        sig_other = k._bob_key.sign(approval_signing_message(
            other, alice.principal_id, bob.principal_id,
            deployment_id=k.deployment_id))
        with self.assertRaises(ApprovalError):
            k.approvals.approve(e, alice, bob, signature_hex=sig_other)

    def test_c01_restored_unsigned_approval_never_consumed_ipc(self):
        # A forged/restored unsigned approval row (snapshot injection)
        # must not authorise execution over the IPC submit path.
        k, key, alice, bob, auth = write_kernel()
        e = expensive_write(alice)
        forged_id = uuid.uuid4().hex
        k.approvals.restore([{
            "approval_id": forged_id,
            "effect_fingerprint": e.request_fingerprint(),
            "requester_principal_id": "alice",
            "requester_human_id": "human-alice",
            "approver_principal_id": "bob",
            "approver_human_id": "human-bob",
            "created_at": time.time(), "expires_at": time.time() + 900,
            "used": False, "approver_kind": "human",
            "approver_public_key_ed25519": bob.public_key_ed25519,
            "signature_hex": None, "effective_risk": "R1",
            "operation": "write"}])
        req = build_signed_request(key, "alice", e, adapter="mock",
                                   approval_id=forged_id,
                                   deployment_id=k.deployment_id)
        result = SignedSubmitter(k).handle_request(req)
        self.assertEqual(result["status"], "denied", result)

    def test_c01_http_token_alone_cannot_approve(self):
        k, key, alice, bob, auth = write_kernel()
        token = "stage1-token-0123456789abcdef0123456789"
        srv = make_server(k, token_hash(token), host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            e = expensive_write(alice)
            body = {"effect": {
                        "effect_id": e.effect_id, "operation": "write",
                        "resource": "r1", "parameters": {"amount": 5000},
                        "cost": 0.0, "risk": "R1",
                        "idempotency_key": e.idempotency_key},
                    "requester_id": "alice", "approver_id": "bob"}
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("POST", "/api/approvals", json.dumps(body),
                         {"Authorization": f"Bearer {token}",
                          "Content-Type": "application/json"})
            resp = conn.getresponse()
            payload = json.loads(resp.read())
            conn.close()
            self.assertNotEqual(resp.status, 201, payload)
            self.assertEqual(k.approvals.snapshot(), [])
            self.assertFalse([x for x in k.audit.entries
                              if x.event == "approval_created"
                              and x.actor == "bob"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_c01_learning_human_approve_unsigned_refused(self):
        k, _key, _alice, bob, _auth = make_kernel()
        r = k.learning.observe("operation", "obs", "tighten guard",
                               "L1", "tighten", operation="echo")
        with self.assertRaises(LearningError):
            k.learning.human_approve(r.record_id, bob)
        self.assertEqual(r.human_signatures, [])


class TestH01NonceReplay(unittest.TestCase):
    def test_h01_replay_after_10001_flood_refused(self):
        k, key, alice, bob, _auth = make_kernel()
        carol_key = ActorKey()
        carol = enroll_principal(k, k._admin_key, Principal(
            "carol", "human", "human-carol", carol_key.public_key_hex))
        p = build_shell_mutate_payload(k._bob_key, bob, "company",
                                       k.deployment_id,
                                       co_key=carol_key,
                                       co_principal=carol)
        k.mutate_shell_signed(p["context"], bob, p["signature_hex"],
                              p["nonce"], p["issued_at"],
                              co_actor=carol,
                              co_signature_hex=p["co_signature_hex"])
        with self.assertRaises(ValidationError):
            k.mutate_shell_signed(p["context"], bob, p["signature_hex"],
                                  p["nonce"], p["issued_at"],
                                  co_actor=carol,
                                  co_signature_hex=p["co_signature_hex"])
        for _i in range(10001):
            n, ia = uuid.uuid4().hex, time.time()
            msg = canonical_json({
                "deployment_id": k.deployment_id,
                "propose_evolution": {"principal_id": "alice",
                                      "min_failures": 3},
                "nonce": n, "issued_at": ia})
            k.propose_evolution_signed(alice, key.sign(msg), n, ia)
        k.shell.context = next(c for c in DEFAULT_CONTEXTS
                               if c.name == "lab")
        with self.assertRaises(ValidationError):
            k.mutate_shell_signed(p["context"], bob, p["signature_hex"],
                                  p["nonce"], p["issued_at"],
                                  co_actor=carol,
                                  co_signature_hex=p["co_signature_hex"])

    def test_h01_replay_after_restart_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state.sqlite3")
            k = Kernel(state_path=state)
            admin_key = ActorKey()
            k.register_principal(
                Principal("root-admin", "service", None,
                          admin_key.public_key_hex), genesis=True)
            bob_key = ActorKey()
            bob = enroll_principal(k, admin_key, Principal(
                "bob", "human", "human-bob", bob_key.public_key_hex))
            carol_key = ActorKey()
            carol = enroll_principal(k, admin_key, Principal(
                "carol", "human", "human-carol",
                carol_key.public_key_hex))
            p = build_shell_mutate_payload(bob_key, bob, "company",
                                           k.deployment_id,
                                           co_key=carol_key,
                                           co_principal=carol)
            k.mutate_shell_signed(p["context"], bob, p["signature_hex"],
                                  p["nonce"], p["issued_at"],
                                  co_actor=carol,
                                  co_signature_hex=p["co_signature_hex"])
            k.close()
            k2 = Kernel(state_path=state)
            try:
                bob2 = k2.principals["bob"]
                with self.assertRaises(ValidationError):
                    k2.mutate_shell_signed(
                        p["context"], bob2, p["signature_hex"],
                        p["nonce"], p["issued_at"],
                        co_actor=k2.principals["carol"],
                        co_signature_hex=p["co_signature_hex"])
            finally:
                k2.close()


class TestH02AuditSpoofEviction(unittest.TestCase):
    def test_h02_preauth_spoof_no_attribution_no_eviction(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", alice.principal_id, "r1",
                   {}, 0.0, "R0")
        r = k.gateway.submit(
            alice, auth, e, "mock",
            signature_hex=signed(key, e, deployment_id=k.deployment_id))
        self.assertEqual(r.status, "executed", r.reason)
        legit_id = r.decision_id
        n0 = len(k.audit.entries)
        atk = ActorKey()
        fake = Principal("alice", "agent", "human-alice",
                         atk.public_key_hex)
        for _i in range(1000):
            fe = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                        {}, 0.0, "R0")
            k.gateway.submit(fake, None, fe, "mock", atk.sign(b"x"))
        new = k.audit.entries[n0:]
        self.assertTrue(new)  # refusals still audited
        self.assertFalse([x for x in new if x.actor == "alice"])
        assert_in(self, legit_id, k.learning.decisions)
        self.assertFalse([d for d in k.learning.decisions.values()
                          if d.get("principal_id") == "alice"
                          and d["decision_id"] != legit_id])

    def test_h02_authenticated_flood_evicts_own_decisions_first(self):
        # Fair pruning: mallory's 1000 authenticated rejects evict
        # mallory's oldest rows, not alice's legitimate decision.
        from uaoxxx.learning import KernelLearning
        learning = KernelLearning()
        legit = learning.record_decision(
            "accept", "echo", principal_id="alice")
        for _i in range(1000):
            learning.record_decision(
                "reject", "echo", principal_id="mallory")
        assert_in(self, legit["decision_id"], learning.decisions)

    def test_h02_ipc_preauth_deny_not_attributed_to_claimed(self):
        k, key, alice, bob, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", alice.principal_id, "r1",
                   {}, 0.0, "R0")
        req = build_signed_request(ActorKey(), "alice", e,
                                   deployment_id=k.deployment_id)
        n0 = len(k.audit.entries)
        result = SignedSubmitter(k).handle_request(req)
        self.assertEqual(result["status"], "denied")
        new = k.audit.entries[n0:]
        self.assertTrue(new)
        self.assertFalse([x for x in new if x.actor == "alice"])


class TestL19L20HistoricalDeclaration(unittest.TestCase):
    def test_l19_signature_valid_computed_with_evidence(self):
        from training.remediate_audit import historical_signature_evidence
        # No signature in the published pointer: computed False,
        # never a hard-coded True, with recomputable evidence fields.
        ev = historical_signature_evidence(
            {"records": 3320, "sha256": "fdcdd7f9"})
        self.assertIs(ev["signature_valid"], False)
        self.assertIs(ev["signature_present"], False)
        assert_in(self, "signed_message_canonical_json", ev)
        assert_in(self, "signature", ev)
        # A real signed object: computed True and independently
        # recomputable from the evidence alone.
        from training.data import canonical
        from training.signing import (generate_key, public_key_hex,
                                      sign, verify_signature)
        with tempfile.TemporaryDirectory() as d:
            kp = os.path.join(d, "k.pem")
            generate_key(kp)
            body = {"records": 3320, "sha256": "fdcdd7f9"}
            obj = {**body, "signature": sign(canonical(body),
                                             key_path=kp)}
            ev2 = historical_signature_evidence(
                obj, pinned_public_key_hex=public_key_hex(kp))
            self.assertIs(ev2["signature_valid"], True)
            self.assertTrue(verify_signature(
                ev2["signature"],
                ev2["signed_message_canonical_json"].encode(),
                pinned_public_key_hex=public_key_hex(kp)))
            tampered = {**obj, "records": 1}
            ev3 = historical_signature_evidence(
                tampered, pinned_public_key_hex=public_key_hex(kp))
            self.assertIs(ev3["signature_valid"], False)

    def test_l19_l20_published_artifact_corrected(self):
        path = os.path.join(ROOT, "artifacts", "hf", "dataset",
                            "dataset_digest.json")
        with open(path) as f:
            digest = json.load(f)
        prev = digest["historical_declaration"][
            "previous_signed_digest"]
        # The original signature is not in any published file, so a
        # computed value cannot be True here.
        self.assertIs(prev["signature_valid"], False)
        self.assertIs(prev["signature_present"], False)
        assert_not_in(self, "formerly dataset/dataset_digest.json",
                         prev["location"])
        # Outer signature still verifies against the pinned key.
        from training.signing import verify_signed_dict
        self.assertTrue(verify_signed_dict(digest))
        # No hard-coded True in the generator.
        with open(os.path.join(ROOT, "training",
                               "remediate_audit.py")) as f:
            src = f.read()
        assert_not_in(self, '"signature_valid": True', src)
        assert_not_in(self, "formerly dataset/dataset_digest.json", src)


class TestDocsStage1(unittest.TestCase):
    def _read(self, rel):
        return doc_text(rel)

    def test_l02_main_protection_docs_match_measured(self):
        for rel in ("SECURITY.md", "CHANGELOG.md", "OWNER_QUESTIONS.md"):
            text = self._read(rel)
            assert_not_in(self, "لا فحوص حالة إلزامية", text, rel)
            assert_not_in(self, "بلا فحوص إلزامية بعد", text, rel)
            assert_not_in(self, "غير إلزامية** (H-06", text, rel)
        sec = self._read("SECURITY.md")
        assert_in(self, "enforce_admins", sec)
        assert_in(self, "3.11", sec)

    def test_revocation_docs_match_implementation(self):
        sec = self._read("SECURITY.md")
        assert_not_in(self, "لا إلغاء مفاتيح", sec)
        assert_in(self, "revoke", sec)
        gaps = self._read(os.path.join("docs", "GAPS.md"))
        assert_not_in(self, "لا جلسات/إلغاء مفاتيح بعد", gaps)

    def test_l07_api_text_matches_signed_approval(self):
        api = self._read(os.path.join("src", "uaoxxx", "api.py"))
        head = api[:2000]
        assert_in(self, "approve nothing", head)
        # The claim is now backed by an all-risk signature rule;
        # the docstring must say approvals are signed at every risk.
        assert_in(self, "every risk", head)


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
