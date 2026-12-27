import json, os, sys, tempfile, threading, time, unittest, urllib.request, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.categories import Effect, Principal, canonical_json
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,
                           sign_request)
from uaoxxx.errors import *
from uaoxxx.kernel import Kernel
from uaoxxx.kernel_lock import kernel_fingerprint, write_lock, verify_lock
from uaoxxx.learning import learning_signing_message
from uaoxxx.shell import ContextPack, DEFAULT_CONTEXTS, Shell, mutation_signing_payload

HISTORY = [{"decision": "accept", "context": "echo",
            "approval_present": i % 4 != 0} for i in range(40)]

class TestLearningEvolutionMutationCycle(unittest.TestCase):
    def test_full_learning_cycle_tighten(self):
        k = Kernel()
        for _ in range(5): k.learning.record_outcome("accept", "failure", "echo")
        step = k.evolution.propose_from_failures(min_failures=3)
        self.assertIsNotNone(step)
        k.evolution.apply(step, HISTORY)
        self.assertEqual(step.status, "applied")
        self.assertEqual(k.learning.records[step.record_id].status, "active")
    def test_l0_relax_forbidden(self):
        k = Kernel()
        with self.assertRaises(LearningError):
            k.learning.observe("error", "obs", "relax constitution", "L0", "relax_derived_guard")
    def test_active_requires_replay(self):
        k = Kernel()
        r = k.learning.observe("operation", "obs", "tighten guard", "L1", "tighten")
        with self.assertRaises(LearningError): k.learning.activate(r.record_id)
    def test_relax_l2_requires_two_distinct_humans(self):
        k = Kernel()
        r = k.learning.observe("approval", "obs", "relax derived guard", "L2",
                               "relax_derived_guard")
        k.learning.replay_engine.replay(r, HISTORY)
        bk, ck = ActorKey(), ActorKey()
        bob = k.register_principal(Principal("bob", "human", "human-bob", bk.public_key_hex), genesis=True)
        carol = enroll_principal(k, bk, Principal("carol", "human", "human-carol", ck.public_key_hex))
        k.learning.human_approve(r.record_id, bob, bk.sign(learning_signing_message(r, "bob")))
        with self.assertRaises(LearningError): k.learning.activate(r.record_id)
        with self.assertRaises(LearningError):
            k.learning.human_approve(r.record_id, bob, bk.sign(learning_signing_message(r, "bob")))
        k.learning.human_approve(r.record_id, carol, ck.sign(learning_signing_message(r, "carol")))
        k.learning.activate(r.record_id)
        self.assertEqual(r.status, "active")
    def test_empty_spec_forbidden(self):
        k = Kernel()
        with self.assertRaises(LearningError):
            k.learning.observe("error", "", "", "L1", "tighten")
    def test_evolution_gate_rejects_small_sample(self):
        k = Kernel()
        # R7 L-08: proposal must be operation-scoped; name the op.
        for _ in range(4): k.learning.record_outcome("accept", "failure", "echo")
        step = k.evolution.propose_from_failures(3)
        with self.assertRaises(LearningError):
            k.evolution.apply(step, HISTORY[:3])
        self.assertEqual(step.status, "rejected")
    def test_mutation_preserves_kernel_and_new_env_needs_human(self):
        k = Kernel()
        before = kernel_fingerprint()
        m = k.shell.mutate(DEFAULT_CONTEXTS[1])  # company, known env
        self.assertEqual(m.kernel_fingerprint_before, m.kernel_fingerprint_after)
        self.assertEqual(kernel_fingerprint(), before)
        self.assertLess(m.switch_seconds, 5.0)
        alien = ContextPack("orbital", "orbital_station", ["mock"], ["echo"])
        with self.assertRaises(MutationError): k.shell.mutate(alien)
        bk = ActorKey()
        bob = Principal("bob", "human", "human-bob", bk.public_key_hex)
        payload = mutation_signing_payload(k.shell.context.name, alien, kernel_fingerprint())
        m2 = k.shell.mutate(alien, actor=bob,
                            human_signature=bk.sign(canonical_json(payload)))
        self.assertEqual(m2.status, "active")
        self.assertEqual(kernel_fingerprint(), before)
    def test_shell_learning_rates(self):
        s = Shell()
        for ok in (True, True, False): s.learning.observe("mock", "lab", ok)
        self.assertAlmostEqual(s.learning.success_rate("mock", "lab"), 2/3)
        self.assertEqual(s.learning.best_adapter("lab", ["mock"]), "mock")
    def test_kernel_lock_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "kernel.lock")
            write_lock(p)
            self.assertTrue(verify_lock(p))

class TestInterfaces(unittest.TestCase):
    def test_ipc_signed_roundtrip_and_tamper_denied(self):
        from uaoxxx.ipc import KernelServer, KernelClient
        k = Kernel()
        admin_key, key = ActorKey(), ActorKey()
        k.register_principal(Principal("root-admin", "service", None, admin_key.public_key_hex), genesis=True)
        enroll_principal(k, admin_key, Principal("alice", "agent", "human-alice", key.public_key_hex))
        grant_authority(k, admin_key, "alice", ["echo"], resources=[], risk_ceiling="R1")
        with tempfile.TemporaryDirectory() as d:
            sock = os.path.join(d, "kernel.sock")
            server = KernelServer(sock, k)
            server.start()
            try:
                client = KernelClient(sock, "alice", key, server.service_public_key_hex,
                                 deployment_id=k.deployment_id)
                resp = client.submit_effect("echo", {"msg": "hi"})
                self.assertEqual(resp["payload"]["status"], "executed")
                self.assertTrue(resp["service_signature_valid"])
                # wrong key => denied
                bad = KernelClient(sock, "alice", ActorKey(), server.service_public_key_hex,
                                 deployment_id=k.deployment_id)
                resp2 = bad.submit_effect("echo", {})
                self.assertEqual(resp2["payload"]["status"], "denied")
            finally:
                server.stop()
    def test_api_auth_and_ui(self):
        from uaoxxx.api import make_server, token_hash
        srv = make_server(Kernel(), token_hash("s3cret"))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as r:
                html = r.read().decode()
            self.assertIn("uaoxxx", html)
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status")
                self.fail("unauthenticated status must fail closed")
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 401)
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/status",
                                         headers={"Authorization": "Bearer s3cret"})
            with urllib.request.urlopen(req) as r:
                status = json.loads(r.read())
            self.assertTrue(status["audit_ok"])
        finally:
            srv.shutdown()
    def test_worker_executes(self):
        from uaoxxx.worker import Worker
        k = Kernel()
        admin_key, key = ActorKey(), ActorKey()
        k.register_principal(Principal("root-admin", "service", None, admin_key.public_key_hex), genesis=True)
        alice = enroll_principal(k, admin_key, Principal("alice", "agent", "h-a", key.public_key_hex))
        auth = grant_authority(k, admin_key, "alice", ["echo"], risk_ceiling="R3")
        e = Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0, "R1")
        sig = sign_request(key, e, "mock", deployment_id=k.deployment_id)
        w = Worker(k.gateway); w.start()
        w.submit(alice, auth, e, "mock", signature_hex=sig)
        w.stop()
        self.assertEqual(w.results[0].status, "executed")
    def test_adapters_shapes(self):
        k = Kernel()
        e = Effect(uuid.uuid4().hex, "complete", "alice", None, {}, 0, "R1")
        out = k.adapters["openai_compatible"].execute(e)
        self.assertTrue(out["mock"])  # honestly labelled mock
        out = k.adapters["mcp"].execute(e)
        self.assertEqual(out["jsonrpc"], "2.0")
    def test_no_specific_user_multiple_contexts(self):
        # Same contract, different actor kinds and environments.
        for kind, hid in (("human", "h1"), ("machine", None),
                          ("institution", None), ("state", None)):
            k = Kernel()
            admin_key, key = ActorKey(), ActorKey()
            k.register_principal(Principal("root-admin", "service", None, admin_key.public_key_hex), genesis=True)
            p = enroll_principal(k, admin_key, Principal(f"actor-{kind}", kind, hid, key.public_key_hex))
            auth = grant_authority(k, admin_key, p.principal_id, ["echo"], risk_ceiling="R3")
            e = Effect(uuid.uuid4().hex, "echo", p.principal_id, None, {}, 0, "R1")
            sig = sign_request(key, e, "mock", deployment_id=k.deployment_id)
            r = k.gateway.submit(p, auth, e, "mock", signature_hex=sig)
            self.assertEqual(r.status, "executed", kind)

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
