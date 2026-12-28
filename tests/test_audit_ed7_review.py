"""Independent-reviewer breaks of audit ed.7 (2026-12-28), attacker-shaped.

Reviewer 1: _thread.start_new and threading._start_new_thread are
equivalent spellings of the low-level thread starts R-02 patched;
bytes reached a real listener under a deny-all guard.  Deep nesting
made canonical_json raise RecursionError, not ValidationError.
Reviewer 2: R-04 legacy migration rebuilt legacy bytes from the JCS
message (lossy: integral floats lose .0, authority fingerprint is
already the JCS one), so pre-ed.7 grant/enrollment/register/ceremony
signatures with integral budget/expires_at did NOT verify; R-06
"every response" was false for BaseHTTPRequestHandler.send_error
(501/400 carried no CSP/X-Frame-Options); duplicate Host was not
refused and localhost. was rejected.
"""
import _thread
import hashlib
import http.client
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.api import make_server
from uaoxxx.approvals import Approval, ApprovalStore
from uaoxxx.categories import (Authority, Effect, Principal,
                               canonical_json, canonical_json_legacy)
from uaoxxx.client import ActorKey
from uaoxxx.delegation import DelegationAuthority
from uaoxxx.errors import ValidationError
from uaoxxx.kernel import (Kernel, _verify_either_canonical,
                           authority_signing_message,
                           enrollment_signing_message,
                           grant_signing_message,
                           identity_ceremony_signing_message)
from uaoxxx.shell import egress_guard

TOKEN = "ed7-review-token-0123456789abcdef"


class _Listener:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.got = []
        self._stop = False
        self.thread = threading.Thread(target=self._acc, daemon=True)
        self.thread.start()

    def _acc(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                self.got.append(c.recv(100))
            finally:
                c.close()

    def close(self):
        self._stop = True
        self.sock.close()


def _send(port, tag):
    s = socket.socket()
    try:
        s.connect(("127.0.0.1", port))
        s.sendall(tag)
    finally:
        s.close()


class TestEgressAliasSpellings(unittest.TestCase):
    def test_start_new_aliases_inherit_guard(self):
        lst = _Listener()
        try:
            errors = []

            def send(tag):
                try:
                    _send(lst.port, tag)
                except Exception as e:  # guard denial lands here
                    errors.append(type(e).__name__)

            with egress_guard(()):
                _thread.start_new(send, (b"via start_new alias",))
                alias = getattr(threading, "_start_new_thread", None)
                if alias is not None:
                    alias(send, (b"via threading._start_new_thread",))
                time.sleep(0.5)
            self.assertEqual(lst.got, [],
                             f"egress escaped guard: {lst.got}")
            self.assertTrue(errors, "no guard denial recorded")
        finally:
            lst.close()


class TestCanonicalDepth(unittest.TestCase):
    def test_deep_nesting_is_validation_error(self):
        deep = cur = []
        for _ in range(5000):
            nxt = []
            cur.append(nxt)
            cur = nxt
        with self.assertRaises(ValidationError):
            canonical_json(deep)


def _legacy_authority_fingerprint(auth):
    # Independent reconstruction of the pre-ed.7 fingerprint:
    # sha256 over json.dumps(sort_keys) of the typed fields, where
    # budget/expires_at are floats (1000.0, not 1000).
    return hashlib.sha256(canonical_json_legacy({
        "authority_id": auth.authority_id,
        "principal_id": auth.principal_id,
        "operations": sorted(auth.operations),
        "resources": sorted(auth.resources),
        "expires_at": auth.expires_at, "budget": auth.budget,
        "max_depth": auth.max_depth, "max_calls": auth.max_calls,
        "risk_ceiling": auth.risk_ceiling})).hexdigest()


class TestLegacyMigrationTyped(unittest.TestCase):
    def setUp(self):
        self.admin = ActorKey()
        self.auth = Authority(
            "auth-1", "alice", frozenset({"pay"}), frozenset(),
            1893456000.0, 1000.0, 3, 100, "R3")
        self.principal = Principal(
            "alice", "human", "human-alice",
            ActorKey().public_key_hex)

    def test_legacy_grant_integral_floats_verify(self):
        legacy = canonical_json_legacy({
            "deployment_id": "dep-x",
            "grant_authority": {
                "authority_id": "auth-1", "nonce": "n-1",
                "principal_id": "alice", "operations": ["pay"],
                "resources": [], "budget": 1000.0,
                "expires_at": 1893456000.0, "max_depth": 3,
                "max_calls": 100, "risk_ceiling": "R3"}})
        sig = self.admin.sign(legacy)
        msg = grant_signing_message(
            "alice", ["pay"], [], 1000.0, 1893456000.0, 3, 100, "R3",
            authority_id="auth-1", nonce="n-1", deployment_id="dep-x")
        legacy_msg = grant_signing_message(
            "alice", ["pay"], [], 1000.0, 1893456000.0, 3, 100, "R3",
            authority_id="auth-1", nonce="n-1", deployment_id="dep-x",
            legacy=True)
        self.assertEqual(legacy_msg, legacy)
        self.assertTrue(_verify_either_canonical(
            self.admin.public_key_hex, msg, sig,
            legacy_msg=legacy_msg))
        # Tampered budget still fails under either form.
        bad = grant_signing_message(
            "alice", ["pay"], [], 2000.0, 1893456000.0, 3, 100, "R3",
            authority_id="auth-1", nonce="n-1", deployment_id="dep-x")
        bad_legacy = grant_signing_message(
            "alice", ["pay"], [], 2000.0, 1893456000.0, 3, 100, "R3",
            authority_id="auth-1", nonce="n-1", deployment_id="dep-x",
            legacy=True)
        self.assertFalse(_verify_either_canonical(
            self.admin.public_key_hex, bad, sig,
            legacy_msg=bad_legacy))

    def test_legacy_enrollment_and_register_verify(self):
        fp = _legacy_authority_fingerprint(self.auth)
        legacy_enroll = canonical_json_legacy({
            "deployment_id": "dep-x",
            "enroll_principal": {
                "principal_id": "alice", "kind": "human",
                "human_identity_id": "human-alice",
                "public_key_ed25519":
                    self.principal.public_key_ed25519},
            "authority_fingerprint": fp})
        sig = self.admin.sign(legacy_enroll)
        self.assertTrue(_verify_either_canonical(
            self.admin.public_key_hex,
            enrollment_signing_message(
                self.principal, self.auth, deployment_id="dep-x"),
            sig,
            legacy_msg=enrollment_signing_message(
                self.principal, self.auth, deployment_id="dep-x",
                legacy=True)))
        legacy_reg = canonical_json_legacy({
            "deployment_id": "dep-x", "register_authority": fp,
            "principal_id": "alice"})
        sig = self.admin.sign(legacy_reg)
        self.assertTrue(_verify_either_canonical(
            self.admin.public_key_hex,
            authority_signing_message(self.auth,
                                      deployment_id="dep-x"),
            sig,
            legacy_msg=authority_signing_message(
                self.auth, deployment_id="dep-x", legacy=True)))

    def test_legacy_ceremony_message_rebuilt_typed(self):
        fp = _legacy_authority_fingerprint(self.auth)
        legacy = canonical_json_legacy({
            "deployment_id": "dep-x",
            "identity_attestation": {
                "principal": {
                    "principal_id": "alice", "kind": "human",
                    "human_identity_id": "human-alice",
                    "public_key_ed25519":
                        self.principal.public_key_ed25519},
                "authority_fingerprint": fp,
                "registrar_human_id": "human-reg",
                "nonce": "n-2", "expires_at": 1893456000.0}})
        rebuilt = identity_ceremony_signing_message(
            self.principal, self.auth,
            registrar_human_id="human-reg", nonce="n-2",
            expires_at=1893456000.0, deployment_id="dep-x",
            legacy=True)
        self.assertEqual(rebuilt, legacy)

    def test_legacy_approval_still_validates(self):
        approver_key = ActorKey()
        effect = Effect("e-1", "pay", "alice", None,
                        {"amount": 5.0}, 5.0, "R3", "idem-1")
        legacy_fp = hashlib.sha256(canonical_json_legacy({
            "operation": "pay", "principal_id": "alice",
            "resource": None, "parameters": {"amount": 5.0},
            "cost": 5.0, "risk": "R3", "capability_id": None,
            "idempotency_key": "idem-1"})).hexdigest()
        legacy_msg = canonical_json_legacy({
            "deployment_id": None,
            "approval_for_fingerprint": legacy_fp,
            "requester_principal_id": "alice",
            "approver_principal_id": "bob"})
        now = time.time()
        store = ApprovalStore(ttl_seconds=3600.0)
        row = Approval(
            "ap-1", legacy_fp, "alice", "human-alice", "bob",
            "human-bob", now, now + 3600, False, "human",
            approver_key.public_key_hex,
            approver_key.sign(legacy_msg), "R3", "pay")
        row.attribution = "human:human-bob"
        store._by_id["ap-1"] = row
        got = store.validate("ap-1", effect, now=now)
        self.assertEqual(got.approval_id, "ap-1")

    def test_legacy_delegation_link_verifies(self):
        parent_key = ActorKey()
        parent = Authority(
            "auth-p", "alice", frozenset({"pay"}), frozenset(),
            1893456000.0, 1000.0, 3, 100, "R3")
        child = Authority(
            "auth-c", "bob", frozenset({"pay"}), frozenset(),
            1893456000.0, 500.0, 2, 50, "R2")
        legacy_msg = canonical_json_legacy({
            "deployment_id": None,
            "delegation_link": {
                "nonce": "auth-c", "parent_authority_id": "auth-p",
                "parent_principal_id": "alice",
                "parent_fingerprint":
                    _legacy_authority_fingerprint(parent),
                "child_authority_id": "auth-c",
                "delegate_principal_id": "bob",
                "operations": ["pay"], "resources": [],
                "risk_ceiling": "R2", "budget": 500.0,
                "expires_at": 1893456000.0, "max_depth": 2,
                "max_calls": 50}})
        principals = {"alice": Principal(
            "alice", "human", "human-alice",
            parent_key.public_key_hex)}
        ok, why = DelegationAuthority().verify_signed_chain(
            [parent, child], [parent_key.sign(legacy_msg)],
            principals)
        self.assertTrue(ok, why)


class TestHttpErrorHeaders(unittest.TestCase):
    def setUp(self):
        self.server = make_server(
            Kernel(), hashlib.sha256(TOKEN.encode()).hexdigest(),
            host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _raw(self, request: bytes) -> bytes:
        s = socket.create_connection(("127.0.0.1", self.port),
                                     timeout=5)
        try:
            s.sendall(request)
            chunks = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)
        finally:
            s.close()

    def test_send_error_carries_security_headers(self):
        # Unsupported method -> BaseHTTPRequestHandler.send_error 501.
        resp = self._raw(b"PUT / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         b"Content-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")
        self.assertIn(b"501", resp.split(b"\r\n", 1)[0])
        self.assertIn(b"content-security-policy", resp.lower())
        self.assertIn(b"x-frame-options: deny", resp.lower())

    def test_duplicate_host_refused_and_localhost_dot_ok(self):
        resp = self._raw(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Host: evil.example\r\nConnection: close\r\n\r\n")
        self.assertIn(b"421", resp.split(b"\r\n", 1)[0])
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request("GET", "/", headers={"Host": "localhost."})
        resp2 = conn.getresponse()
        resp2.read()
        conn.close()
        self.assertEqual(resp2.status, 200)


if __name__ == "__main__":
    unittest.main()
