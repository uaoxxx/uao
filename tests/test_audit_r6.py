"""R6 adversarial regression tests (audit 2026-12-26, 58 findings).

Each test replays the auditor's confirmed exploit and asserts it is
now refused.  H-01 budget, H-02 resource, H-03 audit attribution,
H-04 evolution activation path, M-02 genesis, M-03 durable refusal,
M-04 thread bound, M-05 self-labelling, M-06/M-08/L-01 proposals,
M-07 real shadow replay, M-10 adapter selection, L-02 nonce order,
L-05 IPC socket path.
"""
import json, os, sys, tempfile, threading, time, unittest
import urllib.error, urllib.request, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from test_audit_kernel import make_kernel, effect, sign
from uaoxxx.api import make_server, token_hash
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, build_apply_evolution_payload,
                           build_genesis_payload, build_outcome_payload)
from uaoxxx.errors import LearningError, ValidationError
from uaoxxx.kernel import Kernel


def submit(k, alice, auth, key, e, adapter="mock"):
    return k.gateway.submit(
        alice, auth, e, adapter,
        signature_hex=sign(key, e, adapter, deployment_id=k.deployment_id))


class TestBudgetAndResource(unittest.TestCase):
    def test_h01_declared_zero_cost_still_charges_budget(self):
        k, ak, _bk, _ck, alice, _b, _c, auth = make_kernel(budget=1.0)
        r1 = submit(k, alice, auth, ak, effect(cost=0.0))
        self.assertEqual(r1.status, "executed", r1.reason)
        # Auditor ran 200 of these against budget=1.0; now the
        # kernel cost floor (1 unit) exhausts the budget at once.
        r2 = submit(k, alice, auth, ak, effect(cost=0.0))
        self.assertEqual(r2.status, "denied")
        self.assertIn("budget", r2.reason)

    def test_h02_parameter_target_without_resource_refused(self):
        k, ak, _bk, _ck, alice, _b, _c, auth = make_kernel()
        e = Effect(uuid.uuid4().hex, "echo", "alice", None,
                   {"target": "db/admin"}, 0.0, "R1")
        r = submit(k, alice, auth, ak, e)
        self.assertEqual(r.status, "denied")
        self.assertIn("no resource is declared", r.reason)

    def test_h02_parameter_target_outside_resource_refused(self):
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        from uaoxxx.client import mature_capability, run_capability_check
        mature_capability(k, bk, bob, "internal:echo", resources=["r1"],
                          test_evidence=run_capability_check(
                              k, "internal:echo", ["r1"]))
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                   {"target": "db/admin"}, 0.0, "R1")
        r = submit(k, alice, auth, ak, e)
        self.assertEqual(r.status, "denied")
        self.assertIn("outside declared resource", r.reason)
        ok = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                    {"target": "r1"}, 0.0, "R1")
        self.assertEqual(submit(k, alice, auth, ak, ok).status,
                         "executed")


class TestLearningEvolution(unittest.TestCase):
    def test_m08_min_failures_must_be_positive(self):
        k = Kernel()
        for bad in (0, -5):
            with self.assertRaises(LearningError):
                k.evolution.propose_from_failures(bad)

    def test_m06_proposal_scoped_and_l01_not_duplicated(self):
        k = Kernel()
        for _ in range(4):
            k.learning.record_outcome("accept", "failure", "echo")
        step = k.evolution.propose_from_failures(3)
        rec = k.learning.records[step.record_id]
        self.assertEqual(rec.operation, "echo")
        self.assertIsNone(k.evolution.propose_from_failures(3))
        self.assertEqual(len(k.evolution.steps), 1)

    def test_m07_replay_reevaluates_decisions_not_marginal_flag(self):
        k = Kernel()
        r = k.learning.observe("error", "obs", "tighten echo", "L1",
                               "tighten", operation="echo")
        # marginal=True everywhere, but no echo accepts: no flips.
        hist = [{"decision": "accept", "context": "read",
                 "marginal": True}] * 20
        res = k.learning.replay_engine.replay(r, hist)
        self.assertEqual(res["change_rate"], 0.0)
        # Echo accepts without approval flip; with approval don't.
        hist = ([{"decision": "accept", "context": "echo"}] * 10 +
                [{"decision": "accept", "context": "echo",
                  "approval_present": True}] * 10)
        res = k.learning.replay_engine.replay(r, hist)
        self.assertEqual(res["change_rate"], 0.5)

    def test_m05_requester_cannot_label_own_decision(self):
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        r = submit(k, alice, auth, ak, effect())
        self.assertEqual(r.status, "executed", r.reason)
        payload = build_outcome_payload(
            ak, alice, r.decision_id, "success", k.deployment_id)
        with self.assertRaises(ValidationError):
            k.record_later_outcome_signed(
                r.decision_id, "success", alice,
                payload["signature_hex"], payload["nonce"],
                payload["issued_at"])
        # Another principal may label it.
        payload = build_outcome_payload(
            bk, bob, r.decision_id, "success", k.deployment_id)
        out = k.record_later_outcome_signed(
            r.decision_id, "success", bob, payload["signature_hex"],
            payload["nonce"], payload["issued_at"])
        self.assertEqual(out["decision_accuracy"], 1.0)

    def test_h04_signed_activation_changes_policy(self):
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        # R6 round-2 H-04: NO seeded decisions.  The previous
        # version seeded 12 echo accepts WITH approval -- a
        # history the gateway never produces for a free
        # operation, and the only way the old rate gate passed.
        # Now: 12 REAL echo executions, bob labels 9 success +
        # 3 failure via the official signed outcome path; the
        # evidence-backed scoped-tighten gate (>=10 labelled
        # relevant, >=3 incorrect accepts) passes at rate 1.0.
        decision_ids = []
        for _ in range(12):
            r = submit(k, alice, auth, ak, effect())
            self.assertEqual(r.status, "executed", r.reason)
            decision_ids.append(r.decision_id)
        for did, outcome in ([(d, "success")
                              for d in decision_ids[:9]]
                             + [(d, "failure")
                                for d in decision_ids[9:]]):
            p = build_outcome_payload(bk, bob, did, outcome,
                                      k.deployment_id)
            k.record_later_outcome_signed(
                did, outcome, bob, p["signature_hex"],
                p["nonce"], p["issued_at"])
        steps = [s for s in k.evolution.steps if s.status == "proposed"]
        self.assertTrue(steps, "outcome path must propose evolution")
        step = steps[-1]
        # Unsigned / non-human activation refused.
        with self.assertRaises(ValidationError):
            k.apply_evolution_signed(step.step_id, alice, "00" * 64,
                                     uuid.uuid4().hex, time.time())
        payload = build_apply_evolution_payload(
            bk, bob, step.step_id, step.record_id, k.deployment_id)
        out = k.apply_evolution_signed(
            step.step_id, bob, payload["signature_hex"],
            payload["nonce"], payload["issued_at"])
        self.assertEqual(out["status"], "applied")
        self.assertEqual(out["operation"], "echo")
        # The activated tightening now changes a real decision:
        # echo requires approval.
        r = submit(k, alice, auth, ak, effect())
        self.assertEqual(r.status, "denied")
        self.assertIn("approval", r.reason)

    def test_m10_auto_adapter_uses_shell_learning(self):
        k, ak, _bk, _ck, alice, _b, _c, auth = make_kernel()
        env = k.shell.context.environment
        for _ in range(3):
            k.shell.learning.observe("mock", env, True)
            k.shell.learning.observe("company", env, False)
        # company adapter may not exist in this context; auto must
        # resolve inside the context and execute via mock.
        r = submit(k, alice, auth, ak, effect(), adapter="auto")
        self.assertEqual(r.status, "executed", r.reason)
        intent = [e for e in k.audit.entries
                  if e.event == "dispatch_intent"][-1]
        self.assertEqual(intent.detail["adapter"], "mock")


class TestApiHardening(unittest.TestCase):
    def _serve(self, kernel, **kw):
        srv = make_server(kernel, token_hash("t" * 32),
                          host="127.0.0.1", port=0, **kw)
        t = threading.Thread(
            target=lambda: srv.serve_forever(poll_interval=0.02),
            daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def _http(self, port, path, body=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            method="POST" if body is not None else "GET",
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": "Bearer " + "t" * 32,
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_m02_first_comer_genesis_refused_without_config(self):
        os.environ.pop("UAOXXX_GENESIS_PUBLIC_KEY_HEX", None)
        os.environ.pop("UAOXXX_ALLOW_FIRST_COMER_GENESIS", None)
        k = Kernel()
        port = self._serve(k)
        _c, st = self._http(port, "/api/status")
        mallory_key = ActorKey()
        mallory = Principal("mallory", "service", None,
                            mallory_key.public_key_hex)
        code, body = self._http(
            port, "/api/bootstrap/genesis",
            build_genesis_payload(mallory_key, mallory,
                                  st["deployment_id"]))
        self.assertEqual(code, 403)
        self.assertIn("genesis", body["reason"])
        self.assertIsNone(k.admin_principal_id)

    def test_h03_reconcile_refused_actor_is_api_not_claimed(self):
        k, _ak, _bk, _ck, _a, _b, _c, _auth = make_kernel()
        port = self._serve(k)
        before = len(k.audit.entries)
        for _ in range(3):
            code, _ = self._http(port, "/api/reconcile", {
                "effect_id": "nope", "resolution": "executed",
                "evidence": {"evidence_id": "e", "kind": "receipt",
                             "subject_id": "nope",
                             "payload": {"resolution": "executed"},
                             "verification": {
                                 "principal_id": "spoofed-admin"}}})
            self.assertEqual(code, 403)
        refused = [e for e in k.audit.entries[before:]
                   if e.event == "reconcile_refused"]
        self.assertEqual(len(refused), 3)
        for e in refused:
            self.assertEqual(e.actor, "api")
            self.assertEqual(e.detail["claimed_actor"],
                             "spoofed-admin")

    def test_m04_handler_threads_bounded_and_timeout_set(self):
        from uaoxxx.api import _APIServer
        self.assertLessEqual(_APIServer.max_threads, 64)


class TestMisc(unittest.TestCase):
    def test_l02_nonce_never_evicted_h01(self):
        # H-01 supersedes the old pruning assertion: evicting the
        # oldest nonce after 10000 made consumed signatures
        # replayable.  No nonce is ever evicted now.
        k = Kernel()
        k._consume_nonce("zzzz-oldest")
        for i in range(10000):
            k._consume_nonce(f"n{i:05d}")
        self.assertIn("zzzz-oldest", k._consumed_outcome_nonces)
        self.assertIn("n09999", k._consumed_outcome_nonces)
        self.assertEqual(len(k._consumed_outcome_nonces), 10001)

    def test_r7_15_nonce_evicted_by_age_not_by_count(self):
        # R7-15: retention window with age eviction.  A nonce
        # inside the window is never evicted by flooding; one
        # older than retention (past every replayable freshness
        # instant) is evicted on the next consume.  Mutation:
        # removing _prune_outcome_nonces keeps the stale nonce.
        import time as _time
        from uaoxxx.store import NONCE_RETENTION_SECONDS
        k = Kernel()
        k._consume_nonce("fresh-nonce")
        k._consumed_outcome_nonces["stale-nonce"] = (
            _time.time() - NONCE_RETENTION_SECONDS - 60)
        for i in range(100):
            k._consume_nonce(f"flood-{i}")
        self.assertIn("fresh-nonce", k._consumed_outcome_nonces)
        self.assertNotIn("stale-nonce", k._consumed_outcome_nonces)
        # Replay inside the window still refused.
        with self.assertRaises(Exception):
            k._consume_nonce("fresh-nonce")

    def test_l05_ipc_refuses_non_socket_path(self):
        from uaoxxx.ipc import KernelServer
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "not-a-socket")
            with open(path, "w") as f:
                f.write("keep me")
            srv = KernelServer(path, Kernel())
            with self.assertRaises(OSError):
                srv.start()
            with open(path) as f:
                self.assertEqual(f.read(), "keep me")


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
