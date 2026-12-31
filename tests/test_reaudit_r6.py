"""Re-audit R6 adversarial regression tests (15 new findings N-01..N-15).

Each test replays the re-auditor's confirmed exploit against the
remediation branch and asserts it is now refused / no longer
blocks legitimate use.  Measured load numbers are printed by the
N-01 test (slow connections held in the header gate, legitimate
request latency, thread count).
"""
import json, os, shutil, socket, sys, tempfile, threading, time
import unittest, urllib.error, urllib.request, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from test_audit_kernel import make_kernel, effect, sign
from uaoxxx.api import make_server, token_hash
from uaoxxx.categories import Effect, Principal
from uaoxxx.client import (ActorKey, build_genesis_payload,
                           build_outcome_payload, enroll_principal,
                           mature_capability, run_capability_check)
from uaoxxx.errors import ValidationError
from uaoxxx.kernel import Kernel
from uaoxxx.policy import OPERATION_MIN_COST

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text


def submit(k, alice, auth, key, e, adapter="mock"):
    return k.gateway.submit(
        alice, auth, e, adapter,
        signature_hex=sign(key, e, adapter,
                           deployment_id=k.deployment_id))


def matured_kernel(budget=1000.0):
    k, ak, bk, _ck, alice, bob, _c, auth = make_kernel(budget=budget)
    mature_capability(k, bk, bob, "internal:echo", resources=["r1"],
                      test_evidence=run_capability_check(
                          k, "internal:echo", ["r1"]))
    return k, ak, bk, alice, bob, auth


class TestTargetBypassesN02(unittest.TestCase):
    """N-02: all 10 auditor bypass forms (+variants) denied."""

    FORMS = [
        {"Target": "db/admin"},                    # case
        {"TARGET": "db/admin"},                    # case
        {"target": ["db/admin"]},                  # list value
        {"target": {"name": "db/admin"}},          # dict value
        {"target": "r1/../db/admin"},              # traversal
        {"host": "db/admin"},
        {"uri": "db/admin"},
        {"to": "db/admin"},
        {"file": "db/admin"},
        {"sql": "db/admin"},
        {"target_id": "db/admin"},                 # separator variant
        {"outer": {"Target": "db/admin"}},         # nested
        {"target": "r1/%2e%2e/db/admin"},          # encoded traversal
        {"target": "r1\\..\\db\\admin"},           # backslash
        {"target": 12345},                         # non-string
        {"target": ""},                            # empty/ambiguous
        {"destination": None},                     # null/ambiguous
    ]

    def test_every_bypass_form_denied(self):
        k, ak, _bk, alice, _bob, auth = matured_kernel()
        for params in self.FORMS:
            e = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                       params, 0.0, "R1")
            r = submit(k, alice, auth, ak, e)
            self.assertEqual(r.status, "denied", (params, r.reason))

    def test_legitimate_targets_still_execute(self):
        k, ak, _bk, alice, _bob, auth = matured_kernel()
        for params in ({"target": "r1"}, {"Target": "r1/sub"},
                       {"note": "db/admin is mentioned, not targeted"}):
            e = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                       params, 0.0, "R1")
            r = submit(k, alice, auth, ak, e)
            self.assertEqual(r.status, "executed", (params, r.reason))


class TestAmountCostH01(unittest.TestCase):
    def test_amount_in_parameters_is_charged(self):
        # Auditor: budget=5, amount=1e9, declared cost 0 executed.
        k, ak, _bk, alice, _bob, auth = matured_kernel(budget=5.0)
        e = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                   {"amount": 1e9}, 0.0, "R1")
        r = submit(k, alice, auth, ak, e)
        self.assertEqual(r.status, "denied", r.reason)

    def test_malformed_amount_fails_closed(self):
        k, ak, _bk, alice, _bob, auth = matured_kernel()
        for params in ({"amount": "1000000"}, {"Amount": -5},
                       {"total": True}):
            e = Effect(uuid.uuid4().hex, "echo", "alice", "r1",
                       params, 0.0, "R1")
            self.assertEqual(submit(k, alice, auth, ak, e).status,
                             "denied", params)

    def test_cost_floors_differentiated_by_risk(self):
        self.assertGreater(OPERATION_MIN_COST["pay"],
                           OPERATION_MIN_COST["echo"])
        self.assertGreater(OPERATION_MIN_COST["execute"],
                           OPERATION_MIN_COST["write"])


class TestReplayGateN03N04(unittest.TestCase):
    def test_full_tighten_on_one_operation_not_diluted(self):
        # Auditor: 3/3 echo decisions flip, 12 unrelated read
        # decisions diluted the rate to 0.2 and the gate passed.
        k = Kernel()
        r = k.learning.observe("error", "obs", "tighten echo", "L1",
                               "tighten", operation="echo")
        hist = ([{"decision": "accept", "context": "echo"}] * 3 +
                [{"decision": "accept", "context": "read",
                  "approval_present": True}] * 12)
        res = k.learning.replay_engine.replay(r, hist)
        self.assertEqual(res["samples"], 3)
        self.assertEqual(res["relevant_samples"], 3)
        self.assertEqual(res["total_history"], 15)
        self.assertEqual(res["change_rate"], 1.0)
        self.assertFalse(res["passed"])

    def test_relax_branch_flips_recorded_rejects(self):
        # N-04: approval_required is stored and replayed.
        k = Kernel()
        d = k.learning.record_decision(
            "reject", "echo", principal_id="alice",
            approval_present=False, approval_required=True)
        self.assertTrue(d["approval_required"])
        r = k.learning.observe("error", "obs", "relax echo", "L1",
                               "relax_derived_guard", operation="echo")
        hist = [dict(d),
                {"decision": "reject", "context": "echo",
                 "approval_required": False,
                 "approval_present": False},
                {"decision": "accept", "context": "echo",
                 "approval_present": True}]
        res = k.learning.replay_engine.replay(r, hist)
        self.assertEqual(res["decisions_changed"], 1)
        self.assertAlmostEqual(res["change_rate"], 1 / 3)


class TestLabellerM05N09(unittest.TestCase):
    def test_agent_cannot_label_another_agents_decision(self):
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        dave_key = ActorKey()
        dave = enroll_principal(k, k._admin_key, Principal(
            "dave", "agent", "human-dave", dave_key.public_key_hex))
        r = submit(k, alice, auth, ak, effect())
        self.assertEqual(r.status, "executed", r.reason)
        p = build_outcome_payload(dave_key, dave, r.decision_id,
                                  "failure", k.deployment_id)
        with self.assertRaises(ValidationError):
            k.record_later_outcome_signed(
                r.decision_id, "failure", dave, p["signature_hex"],
                p["nonce"], p["issued_at"])
        # Attested human distinct from requester still may.
        p = build_outcome_payload(bk, bob, r.decision_id, "failure",
                                  k.deployment_id)
        out = k.record_later_outcome_signed(
            r.decision_id, "failure", bob, p["signature_hex"],
            p["nonce"], p["issued_at"])
        self.assertEqual(out["decision_accuracy"], 0.0)

    def test_legacy_decision_without_requester_refused(self):
        k, _ak, bk, _ck, _alice, bob, _c, _auth = make_kernel()
        d = k.learning.record_decision("accept", "echo",
                                       principal_id=None)
        p = build_outcome_payload(bk, bob, d["decision_id"],
                                  "failure", k.deployment_id)
        with self.assertRaises(ValidationError):
            k.record_later_outcome_signed(
                d["decision_id"], "failure", bob, p["signature_hex"],
                p["nonce"], p["issued_at"])


class ApiCase(unittest.TestCase):
    def _serve(self, kernel=None, **kw):
        srv = make_server(kernel or Kernel(), token_hash("t" * 32),
                          host="127.0.0.1", port=0, **kw)
        t = threading.Thread(
            target=lambda: srv.serve_forever(poll_interval=0.02),
            daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, srv.server_address[1]

    def _http(self, port, path, body=None, token="t" * 32):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            method="POST" if body is not None else "GET",
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


class TestSlowConnectionDosN01(ApiCase):
    def test_legitimate_request_under_150_slow_connections(self):
        srv, port = self._serve()
        socks = []
        try:
            for _ in range(150):  # > 2x the 64 worker cap
                s = socket.create_connection(("127.0.0.1", port),
                                             timeout=10)
                # Partial headers, then trickle: the auditor's
                # attack.  No handler thread may be consumed.
                s.sendall(b"GET /api/status HTTP/1.1\r\n"
                          b"Host: x\r\nX-Trickle: 1\r\n")
                socks.append(s)
            time.sleep(0.5)
            pending = srv.pending_header_count()
            threads = threading.active_count()
            start = time.time()
            code, _body = self._http(port, "/api/status")
            elapsed = time.time() - start
            print(f"\nN-01 measured: slow_pending={pending} "
                  f"threads={threads} legit_status={code} "
                  f"legit_elapsed={elapsed:.3f}s")
            # R7 H-02: per-source pending cap (64) now bounds one
            # source's idle sockets; the old >=140 expectation was
            # the pre-cap behaviour.  Legit must still succeed.
            self.assertLessEqual(pending, 64)
            self.assertGreaterEqual(pending, 60)
            self.assertLess(threads, 40)
            self.assertEqual(code, 200)
            self.assertLess(elapsed, 5.0)
            # Still fine after another trickle round.
            for s in socks:
                try:
                    s.sendall(b"X-Trickle: 2\r\n")
                except OSError:
                    pass  # R7 H-02: evicted idle sockets are closed
            code, _ = self._http(port, "/api/status")
            self.assertEqual(code, 200)
        finally:
            for s in socks:
                s.close()


class TestThrottleN06(ApiCase):
    def test_correct_token_never_locked_out(self):
        _srv, port = self._serve()
        for _ in range(25):  # wrong tokens
            code, _ = self._http(port, "/api/status",
                                 token="wrong-token-value-1234")
            self.assertEqual(code, 401)
        for _ in range(25):  # no header at all
            code, _ = self._http(port, "/api/status", token=None)
            self.assertEqual(code, 401)
        code, _ = self._http(port, "/api/status")  # correct token
        self.assertEqual(code, 200)


class TestRefusedWindowN07(ApiCase):
    def test_no_refusal_entry_dropped(self):
        k, _ak, _bk, _ck, _a, _b, _c, _auth = make_kernel()
        _srv, port = self._serve(k)
        before = len(k.audit.entries)
        for _ in range(50):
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
        self.assertEqual(len(refused), 50)
        self.assertTrue(all(e.actor == "api" for e in refused))


class TestGenesisDocsN08N15(ApiCase):
    def test_env_override_no_longer_reopens_first_comer(self):
        os.environ.pop("UAOXXX_GENESIS_PUBLIC_KEY_HEX", None)
        os.environ["UAOXXX_ALLOW_FIRST_COMER_GENESIS"] = "1"
        self.addCleanup(os.environ.pop,
                        "UAOXXX_ALLOW_FIRST_COMER_GENESIS", None)
        k = Kernel()
        _srv, port = self._serve(k)
        _c, st = self._http(port, "/api/status")
        key = ActorKey()
        mallory = Principal("mallory", "service", None,
                            key.public_key_hex)
        code, _body = self._http(
            port, "/api/bootstrap/genesis",
            build_genesis_payload(key, mallory, st["deployment_id"]))
        self.assertEqual(code, 403)
        self.assertIsNone(k.admin_principal_id)

    def test_genesis_variable_documented(self):
        # README.md rewritten by S-FINAL 4.6; genesis variable is
        # documented in the owned docs and infra compose file.
        for rel in ("SECURITY.md", "DELIVERY.md",
                    os.path.join("infra", "docker-compose.yml"),
                    os.path.join("infra", "README.md")):
            with open(docpath(rel)) as f:
                assert_in(self, "UAOXXX_GENESIS_PUBLIC_KEY_HEX",
                              f.read(), rel)


class TestBundleFingerprintsN05N10N14(unittest.TestCase):
    def test_stale_remeasure_fingerprint_fails_verification(self):
        from training.pipeline import verify_bundle
        with tempfile.TemporaryDirectory() as d:
            hf = os.path.join(d, "hf")
            shutil.copytree(os.path.join(ROOT, "artifacts", "hf"), hf)
            # The auditor's move: edit a published threshold.
            wpath = os.path.join(
                hf, "model", "orchestrator", "candidates",
                "candidate-0005", "weights.json")
            with open(wpath) as f:
                weights = json.load(f)
            weights["decision_threshold"] = 0.99
            with open(wpath, "w") as f:
                json.dump(weights, f, indent=2, sort_keys=True)
            result = verify_bundle(os.path.join(hf, "model"))
            self.assertFalse(result["passed"])
            problems = [m.get("problem", "")
                        for m in result["file_mismatches"]]
            self.assertTrue(
                any("stale published_weights_sha256" in p
                    for p in problems), problems)

    def test_genuine_bundle_fingerprints_consistent(self):
        from training.pipeline import verify_bundle
        result = verify_bundle(os.path.join(ROOT, "artifacts", "hf",
                                            "model"))
        self.assertTrue(result["passed"], result["file_mismatches"])
        check = result["checks"]["remeasure_4_6_report"]
        self.assertEqual(
            check["published_weights_fingerprint_mismatches"], [])
        self.assertEqual(check["decision_threshold_mismatches"], [])

    def test_resign_published_tool(self):
        # N-10: the re-signing tool itself, with an ephemeral key
        # and an explicitly pinned public half (no real key).
        from training.resign_published import resign_published
        from training.signing import (generate_key, public_key_hex,
                                      verify_signed_dict)
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "key.pem")
            generate_key(key)
            pinned = public_key_hex(key)
            hf = os.path.join(d, "hf")
            manifests = os.path.join(hf, "model", "manifests")
            cand = os.path.join(hf, "model", "orchestrator",
                                "candidates", "candidate-0001")
            os.makedirs(manifests)
            os.makedirs(cand)
            with open(os.path.join(cand, "weights.json"), "w") as f:
                json.dump({"bias": 0.0}, f)
            for name in ("weights_manifest.json",
                         "published_bundle_signature.json"):
                with open(os.path.join(manifests, name), "w") as f:
                    json.dump({"candidate": None}, f)
            # Wrong key refused.
            other = os.path.join(d, "other.pem")
            generate_key(other)
            with self.assertRaises(RuntimeError):
                resign_published(hf, signing_key_path=other,
                                 pinned_public_key_hex=pinned)
            out = resign_published(hf, note="test",
                                   signing_key_path=key,
                                   pinned_public_key_hex=pinned)
            self.assertEqual(out["weights_entries"], 1)
            with open(os.path.join(manifests,
                                   "weights_manifest.json")) as f:
                wm = json.load(f)
            self.assertTrue(verify_signed_dict(
                wm, pinned_public_key_hex=pinned))
            # Stale remeasure fingerprint: refused (N-05).
            with open(os.path.join(
                    manifests, "remeasure_4_6_report.json"), "w") as f:
                json.dump({"training": {"candidate-0001": {
                    "vs_published_candidate_weights": {
                        "orchestrator": {
                            "published_weights_sha256": "0" * 64}}}}},
                    f)
            with self.assertRaises(RuntimeError):
                resign_published(hf, signing_key_path=key,
                                 pinned_public_key_hex=pinned)

    def test_promote_refuses_promoter_self_certification(self):
        # N-14: bundle signed by promoter's own (unpinned) key.
        from training.pipeline import PromotionRefused, promote_to_latest
        from training.signing import generate_key
        with tempfile.TemporaryDirectory() as d:
            key = os.path.join(d, "key.pem")
            generate_key(key)
            cycle = os.path.join(d, "model", "manifests",
                                 "cycle-0001")
            os.makedirs(cycle)
            with open(os.path.join(cycle, "bundle_signature.json"),
                      "w") as f:
                json.dump({"candidate": "candidate-0001",
                           "files": {}}, f)
            with self.assertRaises(PromotionRefused) as ctx:
                promote_to_latest(
                    {"reviewer": "svvvuy", "decision": "approved",
                     "candidate": "candidate-0001"},
                    "candidate-0001", out_root=d,
                    signing_key_path=key)
            assert_in(self, "not the pinned", str(ctx.exception))


class TestReleaseCheckN13(unittest.TestCase):
    def test_release_check_runs_all_steps_despite_lock_failure(self):
        with open(os.path.join(ROOT, "release-check.sh")) as f:
            script = f.read()
        # Failures are collected, demo+benchmark still run, and the
        # owner-signature failure is distinguished in the output.
        assert_in(self, "FAILURES", script)
        assert_in(self, "benchmark", script)
        assert_in(self, "owner signature", script)


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
