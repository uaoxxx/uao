"""Audit edition 8 (S-01..S-06) regression tests, attacker-shaped.

S-04: no internal exception text in any client-facing ipc.py reason
(unauthenticated submit / IPC frame / RPC frame, malformed
delegation_chain, capacity / unknown-outcome / gateway errors).
S-02: snapshot-push exec-bit rule documented + local index mode guard.
S-01/S-03/S-05: remediation doc states four published failures.
"""
import json
import os
import time
import subprocess
import sys
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from test_audit_interfaces import effect, make_kernel
from uaoxxx.categories import canonical_json
from uaoxxx.errors import CapacityError, UnknownOutcomeError
from uaoxxx.ipc import (PROTOCOL_VERSION, KernelRPCClient,
                        KernelRPCError, KernelRPCServer,
                        KernelRPCUnavailable, KernelServer,
                        _rpc_hmac,
                        SignedSubmitter, build_signed_request)

ROOT = os.path.join(os.path.dirname(__file__), "..")
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _docpaths import assert_in, assert_not_in, docpath, doc_text
MARKER = "SECRET-INTERNAL-DETAIL-7f3a"
LEAK_WORDS = ("canonical_json", "IEEE-754", "surrogate",
              "object keys must be strings", MARKER, "Traceback",
              "/home/", "Errno")


def assert_no_leak(case, reason):
    case.assertIsInstance(reason, str)
    for word in LEAK_WORDS:
        assert_not_in(case, word, reason)


class TestS04UnauthenticatedSubmit(unittest.TestCase):
    def test_auditor_vectors_generic_reason(self):
        k, *_ = make_kernel()
        sub = SignedSubmitter(k)
        for bad in (10 ** 400, "\ud800", {1: 2}):
            req = {"v": PROTOCOL_VERSION,
                   "deployment_id": k.deployment_id,
                   "principal_id": "alice", "signature": "00",
                   "x": bad}
            resp = sub.handle_request(req)
            self.assertEqual(resp["status"], "denied")
            self.assertEqual(resp["reason"], "malformed request")
            assert_no_leak(self, resp["reason"])


class TestS04AuthenticatedPaths(unittest.TestCase):
    def _signed(self, k, key):
        return build_signed_request(key, "alice", effect(),
                                    deployment_id=k.deployment_id)

    def test_malformed_delegation_chain_generic(self):
        k, key, *_ = make_kernel()
        req = self._signed(k, key)
        req["delegation_chain"] = [{"authority_id": MARKER}]
        req["delegation_signatures"] = []
        body = {kk: vv for kk, vv in req.items() if kk != "signature"}
        req["signature"] = key.sign(canonical_json(body))
        resp = SignedSubmitter(k).handle_request(req)
        self.assertEqual(resp["status"], "denied")
        self.assertEqual(resp["reason"], "malformed delegation_chain")
        assert_no_leak(self, resp["reason"])

    def test_gateway_exception_text_not_returned(self):
        cases = [
            (CapacityError(MARKER), "denied", "capacity exceeded"),
            (UnknownOutcomeError(MARKER), "unknown_outcome",
             "outcome unknown; reconciliation required"),
            (RuntimeError(MARKER), "unknown_outcome",
             "gateway error after acceptance; outcome unknown"),
        ]
        for exc, status, reason in cases:
            k, key, *_ = make_kernel()
            req = self._signed(k, key)
            with mock.patch.object(k.gateway, "submit",
                                   side_effect=exc):
                resp = SignedSubmitter(k).handle_request(req)
            self.assertEqual(resp["status"], status, exc)
            self.assertEqual(resp["reason"], reason, exc)
            assert_no_leak(self, resp["reason"])


class TestS04Frames(unittest.TestCase):
    def test_malformed_ipc_frame_generic(self):
        k, *_ = make_kernel()
        server = KernelServer(os.path.join(ROOT, "unused.sock"), k)
        for raw in (b'{"a":1,"a":2}\n', b'{"a":NaN}\n',
                    b'{"a":1e999}\n', b'not json\n'):
            payload = server.handle(raw)["payload"]
            self.assertEqual(payload["status"], "denied")
            self.assertEqual(payload["reason"], "malformed IPC")
            assert_no_leak(self, payload["reason"])

    def test_malformed_rpc_frame_generic(self):
        server = KernelRPCServer(
            os.path.join(ROOT, "unused-rpc.sock"), b"x" * 32,
            lambda path, req: (200, {}))
        for raw in (b'{"a":1,"a":2}\n', b'{"a":NaN}\n',
                    b'not json\n'):
            code, result, _nonce = server._handle(raw)
            self.assertEqual(code, 400)
            self.assertEqual(result["reason"], "malformed RPC frame")
            assert_no_leak(self, result["reason"])

    def test_rpc_dispatch_shape_error_generic(self):
        def handler(path, req):
            raise KeyError(MARKER)
        secret = b"x" * 32
        server = KernelRPCServer(
            os.path.join(ROOT, "unused-rpc.sock"), secret, handler)
        frame = {"v": 1, "path": "/api/submit", "req": {},
                 "nonce": uuid.uuid4().hex, "issued_at": time.time()}
        frame["hmac"] = _rpc_hmac(secret, frame)
        code, result, _n = server._handle(
            json.dumps(frame).encode())
        self.assertEqual(code, 403)
        self.assertEqual(result["reason"], "malformed request")
        assert_no_leak(self, result["reason"])


class TestS02ExecBitRule(unittest.TestCase):
    def test_rule_documented_and_local_index_mode(self):
        with open(docpath("docs/OWNER_GITHUB_STEPS.md"),
                  encoding="utf-8") as f:
            doc = f.read()
        # The push rule and the post-push published-mode check must
        # stay documented; snapshot pushes cannot preserve modes.
        assert_in(self, "استبعاد `release-check.sh` من دفعات snapshot",
                      doc)
        assert_in(self, "git ls-tree", doc)
        assert_in(self, "100755", doc)
        out = subprocess.run(
            ["git", "-C", ROOT, "ls-files", "-s", "release-check.sh"],
            capture_output=True, text=True, timeout=30)
        if out.returncode == 0 and out.stdout.strip():
            self.assertTrue(out.stdout.startswith("100755 "),
                            out.stdout)


class TestS01DocCorrection(unittest.TestCase):
    def test_four_published_failures_named(self):
        with open(docpath("docs/AUDIT_REMEDIATION.md"),
                  encoding="utf-8") as f:
            doc = f.read()
        for name in (
                "test_script_present_executable_collects_failures",
                "test_jsonschema_pinned_dev_only_and_ci_step",
                "test_workflow_name_and_no_pip_upgrade_locally",
                "test_verify_roadmap_steps_and_179_scope"):
            assert_in(self, name, doc)
        assert_not_in(self, "الاختبار الفاشل الباقي عند المدقق", doc)

    def test_current_state_docs_carry_ed8_qualifier(self):
        # Reviewer break: README/STATUS/DELIVERY repeated present-
        # tense signed-lock / push-preserves-bit claims.
        # README.md rewritten by S-FINAL 4.6; qualifier guarded in
        # the owned docs (STATUS/DELIVERY in ext/uao-doc).
        for name in ("STATUS.md", "DELIVERY.md"):
            with open(docpath(name),
                      encoding="utf-8") as f:
                doc = f.read()
            assert_in(self, "الإصدار 8", doc, name)
            assert_in(self, "e4ac68d", doc, name)
        with open(os.path.join(ROOT, "README.md"),
                  encoding="utf-8") as f:
            assert_not_in(self, "a push will preserve that", f.read())


class TestEd8ReviewBreaks(unittest.TestCase):
    """Independent reviewer breaks, fail-before/pass-after."""

    def test_version_reflection_not_amplified(self):
        k, *_ = make_kernel()
        req = {"v": "x" * 100000, "principal_id": "alice"}
        resp = SignedSubmitter(k).handle_request(req)
        self.assertEqual(resp["reason"],
                         "unsupported protocol version")
        self.assertLess(len(resp["reason"]), 64)

    def test_rpc_frame_noncanonical_generic_400(self):
        server = KernelRPCServer(
            os.path.join(ROOT, "unused-rpc.sock"), b"x" * 32,
            lambda path, req: (200, {}))
        for raw in (b'{"v":1,"hmac":"00","x":"\\ud800"}\n',
                    b'{"v":1,"hmac":"00","x":' + b'9' * 400
                    + b'}\n'):
            code, result, _n = server._handle(raw)
            self.assertEqual(code, 400)
            self.assertEqual(result["reason"],
                             "malformed RPC frame")

    def test_rpc_client_messages_generic(self):
        client = KernelRPCClient(
            os.path.join(ROOT, "no-such-kernel.sock"), b"x" * 32,
            timeout=2.0)
        with self.assertRaises(KernelRPCUnavailable) as ctx:
            client.call("/api/status", {})
        assert_no_leak(self, str(ctx.exception))
        assert_not_in(self, "no-such-kernel", str(ctx.exception))

    def test_api_inprocess_shape_error_generic(self):
        # Token-authenticated in-process dispatch must match the
        # official RPC path: no KeyError field-name leak.
        from uaoxxx.api import make_server, token_hash
        import http.client
        k, *_ = make_kernel()
        token = "t" * 40
        srv = make_server(k, token_hash(token), host="127.0.0.1",
                          port=0)
        port = srv.server_address[1]
        import threading
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port,
                                              timeout=5)
            conn.request("POST", "/api/grant", body="{}",
                         headers={
                             "Authorization": f"Bearer {token}",
                             "Content-Type": "application/json"})
            resp = conn.getresponse()
            body = json.loads(resp.read())
            self.assertEqual(resp.status, 403)
            self.assertEqual(body["reason"], "malformed request")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
