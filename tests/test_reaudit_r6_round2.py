"""Re-audit R6 round-2 adversarial regression tests.

Each test replays the round-2 auditor's measured finding:
 1. N-13 release-check.sh missing from the pushed tree (the
    script must be present, executable, collect-and-name every
    failure instead of stopping at the first);
 2. header-gate CPU spin: one unauthenticated 1-byte connection
    burned 3.0s CPU / 3.0s wall (level-triggered selector +
    MSG_PEEK never consumes the byte);
 3. H-04 activation unreachable: 3..100 real echo executions +
    3 human-labelled failures always failed "change rate above
    gate" (rate 1.0 by construction for a free operation);
 4. verify_bundle rejected an HF download as-is because HF
    auto-creates .gitattributes, misattributed to a stale
    signature;
 5. I-11 incomplete: /api/status disclosed model_dir as an
    absolute path.
"""
import json, os, re, shutil, socket, stat, sys, tempfile
import threading, time, unittest, urllib.request, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from test_audit_kernel import make_kernel, effect, sign
from uaoxxx.api import _scrub_absolute_paths, make_server, token_hash
from uaoxxx.client import (build_apply_evolution_payload,
                           build_outcome_payload)
from uaoxxx.errors import LearningError, ValidationError
from uaoxxx.kernel import Kernel

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def submit(k, alice, auth, key, e, adapter="mock"):
    return k.gateway.submit(
        alice, auth, e, adapter,
        signature_hex=sign(key, e, adapter,
                           deployment_id=k.deployment_id))


def label(k, bk, bob, decision_id, outcome):
    p = build_outcome_payload(bk, bob, decision_id, outcome,
                              k.deployment_id)
    return k.record_later_outcome_signed(
        decision_id, outcome, bob, p["signature_hex"], p["nonce"],
        p["issued_at"])


class TestReleaseCheckPushedN13(unittest.TestCase):
    def test_script_present_executable_collects_failures(self):
        path = os.path.join(ROOT, "release-check.sh")
        self.assertTrue(os.stat(path).st_mode & stat.S_IXUSR,
                        "release-check.sh must keep its exec bit")
        with open(path) as f:
            script = f.read()
        self.assertNotIn("set -euo pipefail", script)
        self.assertIn("\nset -uo pipefail\n", script)
        self.assertIn("FAILURES=()", script)
        for step in ("no duplication", "unit tests", "kernel lock",  # doc numbers moved to uao-doc CI (R7-04)
                     "CLI demo", "benchmark smoke"):
            self.assertIn(step, script)
        self.assertIn("RELEASE CHECK FAILED: ${FAILURES[*]}", script)
        self.assertIn("owner signature", script)


class _ServeMixin:
    def serve(self, kernel):
        srv = make_server(kernel, token_hash("t" * 32),
                          host="127.0.0.1", port=0)
        t = threading.Thread(
            target=lambda: srv.serve_forever(poll_interval=0.02),
            daemon=True)
        t.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]


class TestHeaderGateCpuSpin(_ServeMixin, unittest.TestCase):
    def test_one_byte_connection_does_not_spin_cpu(self):
        port = self.serve(Kernel(model_dir=""))
        conn = socket.create_connection(("127.0.0.1", port),
                                        timeout=5)
        self.addCleanup(conn.close)
        conn.sendall(b"G")  # one byte, headers never complete
        time.sleep(0.3)     # let the gate peek + unregister
        cpu0, t0 = time.process_time(), time.time()
        time.sleep(2.0)
        cpu = time.process_time() - cpu0
        wall = time.time() - t0
        print(f"\n[round2 gate] 1-byte conn: {cpu:.3f}s CPU / "
              f"{wall:.2f}s wall (auditor before: 3.0/3.0)")
        # Before the fix this was ~wall (100% of a core).
        self.assertLess(cpu, 0.5)
        # A legitimate request is still served promptly while the
        # trickler is pending.
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/status",
            headers={"Authorization": "Bearer " + "t" * 32})
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)
        self.assertLess(time.time() - t0, 2.0)
        # And the trickler itself, once it completes its headers,
        # is dispatched (backoff adds at most ~1s, never drops).
        conn.sendall(
            b"ET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"  # ed.7 R-05: foreign Host now 421
            b"Authorization: Bearer " + b"t" * 32 +
            b"\r\nConnection: close\r\n\r\n")
        conn.settimeout(5)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        self.assertIn(b" 200 ", data.split(b"\r\n", 1)[0])


class TestEvolutionActivationH04(unittest.TestCase):
    def _real_echo_history(self, n_exec, n_success_labels,
                           n_failure_labels):
        """n_exec REAL echo executions through the gateway (no
        seeded decisions); bob labels some outcomes via the
        official signed path.  Returns kernel + actors + step."""
        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        decision_ids = []
        for _ in range(n_exec):
            r = submit(k, alice, auth, ak, effect())
            self.assertEqual(r.status, "executed", r.reason)
            decision_ids.append(r.decision_id)
        for did in decision_ids[:n_success_labels]:
            label(k, bk, bob, did, "success")
        for did in decision_ids[n_success_labels:
                                n_success_labels
                                + n_failure_labels]:
            label(k, bk, bob, did, "failure")
        steps = [s for s in k.evolution.steps
                 if s.status == "proposed"]
        return k, ak, bk, alice, bob, auth, steps

    def test_positive_100_real_executions_activate(self):
        # The auditor's exact dead end, now passable honestly:
        # 100 real free echo executions (rate flips 100/100),
        # 10 outcomes labelled by attested human bob, 3 of them
        # failures.  No seeded approval_present decisions.
        k, ak, bk, alice, bob, auth, steps = \
            self._real_echo_history(100, 7, 3)
        self.assertTrue(steps, "failures must propose evolution")
        step = steps[-1]
        payload = build_apply_evolution_payload(
            bk, bob, step.step_id, step.record_id, k.deployment_id)
        out = k.apply_evolution_signed(
            step.step_id, bob, payload["signature_hex"],
            payload["nonce"], payload["issued_at"])
        self.assertEqual(out["status"], "applied")
        replay = out["replay"]
        print(f"\n[round2 H-04] samples={replay['samples']} "
              f"changed={replay['decisions_changed']} "
              f"rate={replay['change_rate']} "
              f"labelled={replay['labelled_relevant_samples']} "
              f"incorrect_accepts={replay['incorrect_accepts']} "
              f"evidence_backed="
              f"{replay['evidence_backed_tighten']}")
        self.assertEqual(replay["samples"], 100)
        self.assertEqual(replay["change_rate"], 1.0)
        self.assertTrue(replay["evidence_backed_tighten"])
        # The tightening is real: echo now requires approval.
        r = submit(k, alice, auth, ak, effect())
        self.assertEqual(r.status, "denied")
        self.assertIn("approval", r.reason)

    def test_negative_thin_evidence_still_refused(self):
        # Protection remains: 30 real executions but only the 3
        # failures labelled (labelled 3 < 10) -- unlabelled
        # volume earns no exception, activation is refused and
        # policy is unchanged.
        k, ak, bk, alice, bob, auth, steps = \
            self._real_echo_history(30, 0, 3)
        self.assertTrue(steps)
        step = steps[-1]
        payload = build_apply_evolution_payload(
            bk, bob, step.step_id, step.record_id, k.deployment_id)
        with self.assertRaises(LearningError):
            k.apply_evolution_signed(
                step.step_id, bob, payload["signature_hex"],
                payload["nonce"], payload["issued_at"])
        rec = k.learning.records[step.record_id]
        self.assertEqual(rec.replay["change_rate"], 1.0)
        self.assertEqual(
            rec.replay["labelled_relevant_samples"], 3)
        self.assertFalse(rec.replay["evidence_backed_tighten"])
        self.assertFalse(rec.replay["passed"])
        r = submit(k, alice, auth, ak, effect())
        self.assertEqual(r.status, "executed", r.reason)

    def test_negative_unscoped_and_relax_get_no_exception(self):
        k = Kernel()
        labelled = (
            [{"decision": "accept", "context": "echo",
              "outcome": "success", "correct": True}] * 7
            + [{"decision": "accept", "context": "echo",
                "outcome": "failure", "correct": False}] * 3)
        # Unscoped tighten: same evidence, no exception (blast
        # radius is every operation).
        r = k.learning.observe("error", "obs", "tighten all",
                               "L1", "tighten")
        res = k.learning.replay_engine.replay(r, labelled)
        self.assertEqual(res["change_rate"], 1.0)
        self.assertFalse(res["evidence_backed_tighten"])
        self.assertFalse(res["passed"])
        # Relax: plain rate gate, evidence never helps.
        r2 = k.learning.observe("approval", "obs", "relax echo",
                                "L1", "relax_derived_guard",
                                operation="echo")
        rejects = [{"decision": "reject", "context": "echo",
                    "approval_required": True,
                    "approval_present": False,
                    "outcome": "should_accept",
                    "correct": False}] * 12
        res2 = k.learning.replay_engine.replay(r2, rejects)
        self.assertEqual(res2["change_rate"], 1.0)
        self.assertFalse(res2["evidence_backed_tighten"])
        self.assertFalse(res2["passed"])
        # Incorrect REJECTS do not count as tighten evidence.
        r3 = k.learning.observe("error", "obs", "tighten echo",
                                "L1", "tighten", operation="echo")
        mixed = (
            [{"decision": "accept", "context": "echo",
              "outcome": "success", "correct": True}] * 7
            + [{"decision": "reject", "context": "echo",
                "outcome": "should_accept",
                "correct": False}] * 3)
        res3 = k.learning.replay_engine.replay(r3, mixed)
        self.assertEqual(res3["incorrect_accepts"], 0)
        self.assertFalse(res3["evidence_backed_tighten"])


class TestHfGitattributes(unittest.TestCase):
    def _copy_hf(self, d):
        hf = os.path.join(d, "hf")
        shutil.copytree(os.path.join(ROOT, "artifacts", "hf"), hf)
        return hf

    def test_hf_download_with_gitattributes_verifies(self):
        from training.pipeline import verify_bundle
        with tempfile.TemporaryDirectory() as d:
            hf = self._copy_hf(d)
            for sub in ("model", "dataset"):
                with open(os.path.join(hf, sub, ".gitattributes"),
                          "w") as f:
                    f.write("*.json filter=lfs diff=lfs "
                            "merge=lfs -text\n")
            result = verify_bundle(os.path.join(hf, "model"))
            self.assertTrue(result["passed"],
                            result["file_mismatches"])
            ignored = result["checks"][
                "published_bundle_signature"]["hf_metadata_ignored"]
            self.assertEqual(
                ignored,
                [os.path.join("dataset", ".gitattributes"),
                 os.path.join("model", ".gitattributes")])

    def test_unknown_uncovered_file_still_rejected(self):
        from training.pipeline import verify_bundle
        with tempfile.TemporaryDirectory() as d:
            hf = self._copy_hf(d)
            with open(os.path.join(hf, "model", ".gitattributes"),
                      "w") as f:
                f.write("*.json filter=lfs\n")
            with open(os.path.join(hf, "model", "evil.txt"),
                      "w") as f:
                f.write("not in the signed bundle\n")
            # Nested .gitattributes is NOT HF repo metadata.
            with open(os.path.join(hf, "model", "orchestrator",
                                   ".gitattributes"), "w") as f:
                f.write("nested\n")
            result = verify_bundle(os.path.join(hf, "model"))
            self.assertFalse(result["passed"])
            paths = [m["path"] for m in result["file_mismatches"]]
            self.assertIn(os.path.join("model", "evil.txt"), paths)
            self.assertIn(os.path.join(
                "model", "orchestrator", ".gitattributes"), paths)
            self.assertNotIn(
                os.path.join("model", ".gitattributes"), paths)


class TestStatusNoAbsolutePathsI11(_ServeMixin, unittest.TestCase):
    def test_status_model_dir_not_absolute(self):
        model_dir = os.path.join(ROOT, "artifacts", "hf", "model")
        port = self.serve(Kernel(model_dir=model_dir))
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/status",
            headers={"Authorization": "Bearer " + "t" * 32})
        with urllib.request.urlopen(req, timeout=5) as r:
            st = json.loads(r.read())
        self.assertEqual(st["model_dir"], "model")
        strings = []

        def collect(o):
            if isinstance(o, dict):
                for v in o.values():
                    collect(v)
            elif isinstance(o, list):
                for v in o:
                    collect(v)
            elif isinstance(o, str):
                strings.append(o)
        collect(st)
        for s in strings:
            self.assertNotIn(ROOT, s)
            self.assertIsNone(
                re.search(r"(?<![\w:])/(?:[\w.\-]+/)+", s),
                f"absolute path leaked in status: {s!r}")

    def test_scrub_unit(self):
        self.assertEqual(
            _scrub_absolute_paths(
                {"a": "/x/y/model", "b": ["see '/a/b/c.json' ok"],
                 "c": "orchestrator/candidates/w.json", "d": 3}),
            {"a": "model", "b": ["see 'c.json' ok"],
             "c": "orchestrator/candidates/w.json", "d": 3})


try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
