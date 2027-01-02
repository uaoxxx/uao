"""Adversarial audit 2026-12-26 (F-01..F-45 on main@346edda):
guard tests for the fixes applied on audit-r6-remediation.

Each security/logic fix gets a test that fails if the check is
removed (mutation-killing for F-11/F-12/F-19/F-20/F-21 in
particular -- those five mutations survived the whole suite in
the audit).  Manual mutation results are recorded in
docs/AUDIT_REMEDIATION.md.
"""
import http.client
import json
import os
import py_compile
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from uaoxxx.api import make_server, token_hash
from uaoxxx.categories import Principal
from uaoxxx.client import ActorKey, build_genesis_payload
from uaoxxx.crypto import verify_ed25519
from uaoxxx.errors import MutationError, ValidationError
from uaoxxx.ipc import MAX_NONCES_PER_PRINCIPAL, SignedSubmitter
from uaoxxx.kernel import Kernel, official_kernel
from uaoxxx.kernel_lock import (KERNEL_FILES,
                                PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX,
                                check_bytecode_integrity,
                                resolve_pinned_kernel_lock_key,
                                verify_lock, write_lock)

ROOT = os.path.join(os.path.dirname(__file__), "..")
TOKEN = "test-token-0123456789-abcdefghij-klmnop"


def tmp_src(d):
    src = os.path.join(d, "src")
    for name in KERNEL_FILES:
        path = os.path.join(src, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(f"# {name}\n")
    return src


class TestF02Bytecode(unittest.TestCase):
    def test_tampered_pyc_pay_floor_refused_source_untouched(self):
        # Reproduce the audit exploit shape: policy.py source says
        # pay=R3 (locked), __pycache__ bytecode says pay=R0.
        with tempfile.TemporaryDirectory() as d:
            src = tmp_src(d)
            policy = os.path.join(src, "policy.py")
            with open(policy, "w") as f:
                f.write('FLOOR = {"pay": "R3"}\n')
            lock_path = os.path.join(d, "kernel.lock")
            write_lock(lock_path, src_dir=src)
            self.assertTrue(verify_lock(lock_path, src_dir=src))
            # Tamper only the bytecode, restore source byte-identical.
            with open(policy, "w") as f:
                f.write('FLOOR = {"pay": "R0"}\n')
            cache = os.path.join(src, "__pycache__")
            os.makedirs(cache)
            pyc = os.path.join(
                cache, f"policy.cpython-{sys.version_info.major}"
                       f"{sys.version_info.minor}.pyc")
            py_compile.compile(policy, cfile=pyc)
            with open(policy, "w") as f:
                f.write('FLOOR = {"pay": "R3"}\n')
            with self.assertRaises(MutationError) as ctx:
                verify_lock(lock_path, src_dir=src)
            self.assertIn("bytecode", str(ctx.exception))
            self.assertIn("F-02", str(ctx.exception))

    def test_legit_pyc_matching_source_passes(self):
        with tempfile.TemporaryDirectory() as d:
            src = tmp_src(d)
            policy = os.path.join(src, "policy.py")
            cache = os.path.join(src, "__pycache__")
            os.makedirs(cache)
            pyc = os.path.join(
                cache, f"policy.cpython-{sys.version_info.major}"
                       f"{sys.version_info.minor}.pyc")
            py_compile.compile(policy, cfile=pyc)
            check_bytecode_integrity(src)  # must not raise

    def test_unknown_module_pyc_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = tmp_src(d)
            cache = os.path.join(src, "__pycache__")
            os.makedirs(cache)
            evil = os.path.join(d, "evil.py")
            with open(evil, "w") as f:
                f.write("X = 1\n")
            py_compile.compile(
                evil, cfile=os.path.join(cache, "evil.cpython-312.pyc"))
            with self.assertRaises(MutationError):
                check_bytecode_integrity(src)


class TestF12LockFingerprint(unittest.TestCase):
    def test_tampered_kernel_file_fails_verify_lock(self):
        with tempfile.TemporaryDirectory() as d:
            src = tmp_src(d)
            lock_path = os.path.join(d, "kernel.lock")
            write_lock(lock_path, src_dir=src)
            self.assertTrue(verify_lock(lock_path, src_dir=src))
            with open(os.path.join(src, "gateway.py"), "a") as f:
                f.write("# tampered\n")
            self.assertFalse(verify_lock(lock_path, src_dir=src))

    def test_tampered_web_index_fails_verify_lock(self):
        # F-35: web/index.html is inside the fingerprint.
        with tempfile.TemporaryDirectory() as d:
            src = tmp_src(d)
            lock_path = os.path.join(d, "kernel.lock")
            write_lock(lock_path, src_dir=src)
            with open(os.path.join(src, "web", "index.html"), "a") as f:
                f.write("<script>evil</script>")
            self.assertFalse(verify_lock(lock_path, src_dir=src))


class TestF06F07F25EnvTrustRoots(unittest.TestCase):
    def test_env_kernel_key_differing_refused_equal_accepted(self):
        attacker = ActorKey().public_key_hex
        with mock.patch.dict(os.environ, {
                "UAOXXX_PINNED_KERNEL_KEY_HEX": attacker}):
            with self.assertRaises(MutationError) as ctx:
                resolve_pinned_kernel_lock_key()
            self.assertIn("F-06", str(ctx.exception))
        with mock.patch.dict(os.environ, {
                "UAOXXX_PINNED_KERNEL_KEY_HEX":
                    PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX}):
            value, source = resolve_pinned_kernel_lock_key()
            self.assertEqual(value, PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX)
            self.assertEqual(source, "env")

    def test_skip_kernel_lock_env_refuses_official_boot(self):
        with mock.patch.dict(os.environ,
                             {"UAOXXX_SKIP_KERNEL_LOCK": "1"}):
            with self.assertRaises(MutationError) as ctx:
                official_kernel(ephemeral=True, model_dir="")
            self.assertIn("F-07", str(ctx.exception))
            # The explicit flag remains the documented bypass.
            k = official_kernel(ephemeral=True, model_dir="",
                                skip_kernel_lock=True)
            self.assertTrue(k.kernel_lock_skipped)
            k.close()


class TestF08F09ServeGuards(unittest.TestCase):
    def test_short_or_repeated_token_refused(self):
        from uaoxxx.cli import main
        for bad in ("a", "short-token-123", "a" * 40,
                    "abababababababababababababababab"):
            with mock.patch.dict(os.environ,
                                 {"UAOXXX_API_TOKEN": bad}):
                with mock.patch("sys.stderr"):
                    self.assertEqual(main(["serve"]), 2, bad)

    def test_non_loopback_bind_refused_without_ack(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("UAOXXX_ALLOW_NON_LOOPBACK_HTTP", None)
            with self.assertRaises(ValueError) as ctx:
                make_server(Kernel(), token_hash(TOKEN),
                            host="0.0.0.0", port=0)
            self.assertIn("F-09", str(ctx.exception))
        with mock.patch.dict(
                os.environ, {"UAOXXX_ALLOW_NON_LOOPBACK_HTTP": "1"}):
            srv = make_server(Kernel(), token_hash(TOKEN),
                              host="0.0.0.0", port=0)
            srv.server_close()
        srv = make_server(Kernel(), token_hash(TOKEN),
                          host="127.0.0.1", port=0)
        srv.server_close()


class TestF11SignatureLength(unittest.TestCase):
    def test_wrong_length_signatures_rejected(self):
        key = ActorKey()
        msg = b"guard"
        good = key.sign(msg)
        self.assertTrue(verify_ed25519(key.public_key_hex, msg, good))
        for bad in ("", good[:64], good[:-2], good + "00",
                    "00" * 63, "00" * 65, "zz" * 64):
            self.assertFalse(
                verify_ed25519(key.public_key_hex, msg, bad), bad[:20])


class _Server:
    def __enter__(self):
        self.kernel = Kernel()
        self.srv = make_server(self.kernel, token_hash(TOKEN),
                               host="127.0.0.1", port=0)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()
        self.kernel.close()

    def post(self, path, body):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": f"Bearer {TOKEN}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


class TestF10F19Genesis(unittest.TestCase):
    def test_genesis_requires_expected_key_and_freshness(self):
        admin_key = ActorKey()
        admin = Principal("root-admin", "service", "human-root",
                          admin_key.public_key_hex)
        with _Server() as s:
            dep = s.kernel.deployment_id
            payload = build_genesis_payload(admin_key, admin, dep)
            # F-10: no operator-configured expected key -> refused,
            # a transport token alone cannot choose the root admin.
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("UAOXXX_GENESIS_PUBLIC_KEY_HEX", None)
                code, _ = s.post("/api/bootstrap/genesis", payload)
                self.assertEqual(code, 403)
            # Wrong expected key -> first-comer refused.
            with mock.patch.dict(os.environ, {
                    "UAOXXX_GENESIS_PUBLIC_KEY_HEX":
                        ActorKey().public_key_hex}):
                code, _ = s.post("/api/bootstrap/genesis", payload)
                self.assertEqual(code, 403)
            # F-19: stale issued_at refused even with correct key.
            stale = dict(payload, issued_at=time.time() - 301)
            # Re-sign so only freshness can refuse it.
            from uaoxxx.kernel import genesis_signing_message
            stale["signature_hex"] = admin_key.sign(
                genesis_signing_message(
                    admin, deployment_id=dep,
                    nonce=stale["nonce"],
                    issued_at=stale["issued_at"]))
            with mock.patch.dict(os.environ, {
                    "UAOXXX_GENESIS_PUBLIC_KEY_HEX":
                        admin_key.public_key_hex}):
                code, body = s.post("/api/bootstrap/genesis", stale)
                self.assertEqual(code, 403, body)
                self.assertIn("fresh", json.dumps(body))
                # Control: fresh + expected key succeeds.
                code, body = s.post("/api/bootstrap/genesis", payload)
                self.assertEqual(code, 201, body)


class TestF20RequestSizeCap(unittest.TestCase):
    def test_oversized_content_length_413(self):
        from uaoxxx.ipc import MAX_REQUEST_BYTES
        with _Server() as s:
            conn = http.client.HTTPConnection("127.0.0.1", s.port,
                                              timeout=5)
            conn.putrequest("POST", "/api/submit")
            conn.putheader("Authorization", f"Bearer {TOKEN}")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length",
                           str(MAX_REQUEST_BYTES + 1))
            conn.endheaders(b"{}")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 413)
            resp.read()
            conn.close()


class TestF21LearningFreshness(unittest.TestCase):
    def test_stale_outcome_signature_refused(self):
        k = Kernel()
        admin_key = ActorKey()
        admin = Principal("root-admin", "service", "human-root",
                          admin_key.public_key_hex)
        k.register_principal(admin, genesis=True)
        with self.assertRaises(ValidationError) as ctx:
            k.record_later_outcome_signed(
                "decision-1", "success", admin, "00" * 64,
                "nonce-1", time.time() - 301)
        self.assertIn("fresh", str(ctx.exception))
        k.close()


class TestF13DomesticNoEffect(unittest.TestCase):
    def test_domestic_score_recorded_but_never_used(self):
        from uaoxxx.models import LogisticModel, ModelBundle
        bundle = ModelBundle(mode="weights")
        bundle.models = {
            "orchestrator": LogisticModel(
                role="orchestrator", path="o", sha256="0" * 64,
                weights={}, bias=2.0, features=[],
                decision_threshold=0.5),
            "domestic_model": LogisticModel(
                role="domestic_model", path="d", sha256="0" * 64,
                weights={}, bias=-50.0, features=[],
                decision_threshold=0.5),
        }
        first = bundle.propose({})
        bundle.models["domestic_model"].bias = 50.0
        second = bundle.propose({})
        self.assertEqual(first["proposal"], second["proposal"])
        self.assertEqual(first["score"], second["score"])
        self.assertNotEqual(first["scores"]["domestic_model"],
                            second["scores"]["domestic_model"])
        self.assertEqual(first["domestic_effect"],
                         "none_recorded_only")
        self.assertEqual(first["primary_role"], "orchestrator")


class TestF14F15ContextKeys(unittest.TestCase):
    def test_records_carry_actual_environment(self):
        from training.data import RUNTIME_CONTEXTS
        from training.kernel_scenarios import collect_kernel_outcomes
        records, _ = collect_kernel_outcomes(n=24, seed=99, cycle=3)
        for r in records:
            self.assertIn(r["context"], RUNTIME_CONTEXTS)
            # Default packs: name == environment.
            self.assertEqual(r["context"], r["shell_context"])

    def test_adapter_keys_cover_runtime_environments(self):
        from training.data import RUNTIME_CONTEXTS
        from training.models import make_domestic
        model = make_domestic(v3=True)
        for env in RUNTIME_CONTEXTS:
            self.assertIn(env, model.context_adapter)
        # Training on environment-keyed records moves that key.
        feats = {f: 0.5 for f in model.features}
        records = [{"features": feats, "context": "hospital",
                    "label": 1} for _ in range(20)]
        model.train(records, epochs=5, lr=0.5, projected=True)
        self.assertNotEqual(model.context_adapter["hospital"], 0.0)


class TestF16GateInvalidHeldOut(unittest.TestCase):
    def test_in_training_held_out_cannot_pass_gate(self):
        from training.remeasure import promotion_gate_decision
        checks = {"cycle6_floors_on_shift6": True,
                  "h10_hand_rule_gate_on_shift6": True,
                  "h10_hand_rule_gate_on_held_out": True,
                  "promotion_threshold_vs_candidate_0001_on_held_out":
                      True}
        decision = promotion_gate_decision(checks, True)
        self.assertFalse(decision["passed"])
        self.assertFalse(
            decision["held_out_checks_valid_for_promotion"])
        self.assertEqual(len(decision["invalid_checks"]), 2)
        self.assertTrue(all(decision["raw_checks"].values()))
        self.assertTrue(promotion_gate_decision(checks, False)
                        ["passed"])


class TestF34NonceCap(unittest.TestCase):
    def test_one_principal_cannot_starve_others(self):
        submitter = SignedSubmitter(Kernel())
        now = time.time()
        for i in range(MAX_NONCES_PER_PRINCIPAL):
            self.assertTrue(
                submitter._consume_nonce("flooder", f"n{i}", now))
        self.assertFalse(
            submitter._consume_nonce("flooder", "one-more", now))
        # Another principal is unaffected by the flooder's cap.
        self.assertTrue(submitter._consume_nonce("alice", "a1", now))
        # Replay still refused; expiry frees the flooder again.
        self.assertFalse(submitter._consume_nonce("alice", "a1", now))
        # R7-15: retention is issued_at + freshness + margin
        # (a future-dated request stays consumed while fresh),
        # so expiry frees the flooder after that, not at +301s.
        later = now + submitter.freshness_window + 61
        self.assertTrue(
            submitter._consume_nonce("flooder", "fresh", later))


class TestF38F39Permissions(unittest.TestCase):
    def test_anchor_and_state_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            state_dir = os.path.join(d, "state")
            state = os.path.join(state_dir, "s.sqlite3")
            k = Kernel(state_path=state, anchor_key=b"k" * 32,
                       deployment_id="dep-f38")
            k.close()
            self.assertEqual(
                stat.S_IMODE(os.stat(state_dir).st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE(os.stat(state).st_mode), 0o600)
            anchor = state + ".anchor.json"
            if os.path.exists(anchor):
                self.assertEqual(
                    stat.S_IMODE(os.stat(anchor).st_mode), 0o600)

    def test_ipc_socket_mode_600(self):
        from uaoxxx.ipc import KernelServer
        with tempfile.TemporaryDirectory() as d:
            sock = os.path.join(d, "k.sock")
            server = KernelServer(sock, Kernel())
            server.start()
            try:
                self.assertEqual(
                    stat.S_IMODE(os.stat(sock).st_mode), 0o600)
            finally:
                server.stop()


class TestF01F05ForgedBundle(unittest.TestCase):
    def test_verify_bundle_rejects_substituted_pin(self):
        from training.pipeline import verify_bundle
        with tempfile.TemporaryDirectory() as d:
            dst = os.path.join(d, "hf")
            shutil.copytree(os.path.join(ROOT, "artifacts", "hf"), dst)
            pin_path = os.path.join(dst, "model", "manifests",
                                    "pinned_public_key.json")
            with open(pin_path) as f:
                pin = json.load(f)
            pin["public_key_hex"] = ActorKey().public_key_hex
            with open(pin_path, "w") as f:
                json.dump(pin, f)
            result = verify_bundle(os.path.join(dst, "model"))
            self.assertFalse(result["passed"], result)

    def test_verify_local_artifacts_rejects_attacker_signature(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "verify_local_artifacts",
            os.path.join(ROOT, "scripts", "verify_local_artifacts.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as d:
            dst = os.path.join(d, "hf")
            shutil.copytree(os.path.join(ROOT, "artifacts", "hf"), dst)
            module.MODEL_ROOT = os.path.join(dst, "model")
            module.MANIFESTS = os.path.join(dst, "model", "manifests")
            # Re-sign the weights manifest with an attacker key:
            # self-consistent, but not the code-pinned signer.
            from training.data import canonical
            wm_path = os.path.join(module.MANIFESTS,
                                   "weights_manifest.json")
            with open(wm_path) as f:
                wm = json.load(f)
            body = {k: v for k, v in wm.items() if k != "signature"}
            attacker = ActorKey()
            wm["signature"] = {
                "algorithm": "Ed25519",
                "public_key_hex": attacker.public_key_hex,
                "signature_hex": attacker.sign(canonical(body))}
            with open(wm_path, "w") as f:
                json.dump(wm, f)
            problems, notes = [], []
            module.check_weights_manifest(problems, notes)
            self.assertTrue(
                any("INVALID" in p for p in problems), problems)


class TestF23F44Benchmark(unittest.TestCase):
    def test_benchmark_declares_non_durable(self):
        out = subprocess.run(
            [sys.executable, os.path.join(ROOT, "scripts",
                                          "benchmark.py"), "20"],
            capture_output=True, text=True, timeout=60,
            env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")))
        self.assertEqual(out.returncode, 0, out.stderr)
        report = json.loads(out.stdout)
        self.assertFalse(report["durable_state"])
        self.assertFalse(report["official_path"])


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
