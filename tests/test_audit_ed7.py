"""Audit edition 7 (R-01..R-13) regression tests, attacker-shaped.

R-02/R-03: egress guard must be inherited by threads started via
_thread.start_new_thread / threading._start_joinable_thread and cut
_posixsubprocess.fork_exec, not only threading.Thread.start.
R-04: canonical_json must be real RFC 8785 JCS (ECMAScript numbers,
UTF-16 code-unit key order), as the contracts declare.
R-05/R-06/R-07: Host validation, framing/CSP headers, and no
internal exception text in malformed-request responses.
"""
import _thread
import hashlib
import http.client
import json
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
from uaoxxx.audit import AuditChain
from uaoxxx.categories import canonical_json, canonical_json_legacy
from uaoxxx.errors import ValidationError
from uaoxxx.kernel import Kernel
from uaoxxx.shell import egress_guard

TOKEN = "ed7-test-token-0123456789-abcdefghij"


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


class TestEgressThreadInheritance(unittest.TestCase):
    def test_low_level_thread_starts_inherit_guard(self):
        lst = _Listener()
        try:
            errors = []

            def send(tag):
                try:
                    _send(lst.port, tag)
                except Exception as e:  # guard denial lands here
                    errors.append(type(e).__name__)

            with egress_guard(()):
                _thread.start_new_thread(send, (b"via _thread",))
                joinable = getattr(threading, "_start_joinable_thread",
                                   None)
                if joinable is not None:
                    t = joinable(lambda: send(b"via joinable"))
                    t.join(5)
                time.sleep(0.5)
            self.assertEqual(lst.got, [],
                             f"egress escaped guard: {lst.got}")
            self.assertTrue(errors, "no guard denial recorded")
        finally:
            lst.close()

    def test_fork_exec_cut_under_guard(self):
        try:
            import _posixsubprocess
        except ImportError:
            self.skipTest("no _posixsubprocess")
        lst = _Listener()
        try:
            code = ("import socket;s=socket.socket();"
                    f"s.connect(('127.0.0.1',{lst.port}));"
                    "s.sendall(b'via fork_exec child')")
            with egress_guard(()):
                with self.assertRaises(Exception):
                    r, w = os.pipe()
                    try:
                        pid = _posixsubprocess.fork_exec(
                            [sys.executable.encode(), b"-c",
                             code.encode()],
                            [sys.executable.encode()], True, (),
                            None, None, -1, -1, -1, -1, -1, -1,
                            r, w, False, False, -1, None, None,
                            None, -1, None)
                    finally:
                        os.close(r)
                        os.close(w)
                    os.waitpid(pid, 0)
            time.sleep(0.5)
            self.assertEqual(lst.got, [])
        finally:
            lst.close()


class TestJCS(unittest.TestCase):
    def test_rfc8785_vectors(self):
        # Integral floats serialize as integers (ECMAScript).
        self.assertEqual(canonical_json({"c": 1.0}), b'{"c":1}')
        self.assertEqual(canonical_json({"c": -0.0}), b'{"c":0}')
        self.assertEqual(canonical_json([1e21]), b"[1e+21]")
        self.assertEqual(canonical_json([1e-7]), b"[1e-7]")
        self.assertEqual(canonical_json([0.000001]), b"[0.000001]")
        self.assertEqual(canonical_json([123456789.123456789]),
                         b"[123456789.12345679]")
        # Key order by UTF-16 code units: U+1F600 (0xD83D...) sorts
        # before U+FF61.
        out = canonical_json({"\U0001F600": 1, "｡": 2})
        self.assertLess(out.index("\U0001F600".encode()),
                        out.index("｡".encode()))
        # String escaping per JCS: only mandatory escapes.
        self.assertEqual(canonical_json({"a": 'x"y\\z\n'}),
                         b'{"a":"x\\"y\\\\z\\n"}')
        self.assertEqual(canonical_json({"a": "\x01"}),
                         b'{"a":"\\u0001"}')
        # Ints serialize as the IEEE-754 double JCS denotes.
        self.assertEqual(canonical_json({"n": 2**53}),
                         b'{"n":9007199254740992}')
        self.assertEqual(canonical_json({"n": 2**60}),
                         b'{"n":1152921504606847000}')


class TestJCSMigration(unittest.TestCase):
    def test_legacy_audit_chain_still_verifies(self):
        # Pre-ed.7 entry: integral float detail hashed legacy-style.
        c = AuditChain()
        e = c.append("grant", "alice", {"budget": 100.0})
        e.entry_hash = e.compute_hash_legacy()
        ok, why = c.verify()
        self.assertTrue(ok, why)
        # Tampering still fails under either hash.
        e.detail["budget"] = 200.0
        ok, _ = c.verify()
        self.assertFalse(ok)

    def test_surrogate_and_huge_int_refused(self):
        with self.assertRaises(ValidationError):
            canonical_json({"a": "\ud800"})
        with self.assertRaises(ValidationError):
            canonical_json({"n": 10**400})


class TestHttpHardening(unittest.TestCase):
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

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, hdrs, data

    def test_foreign_host_rejected(self):
        code, _, _ = self._req(
            "GET", "/api/status",
            headers={"Host": "evil.example",
                     "Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(code, 421)
        code, _, _ = self._req(
            "GET", "/",
            headers={"Host": "evil.example"})
        self.assertEqual(code, 421)
        code, _, _ = self._req(
            "GET", "/api/status",
            headers={"Host": f"127.0.0.1:{self.port}",
                     "Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(code, 200)

    def test_security_headers_on_index(self):
        code, hdrs, _ = self._req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("content-security-policy", hdrs)
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("x-content-type-options"),
                         "nosniff")

    def test_malformed_json_no_internal_detail(self):
        deep = ("[" * 100000 + "]" * 100000).encode()
        code, _, data = self._req(
            "POST", "/api/submit", body=deep,
            headers={"Authorization": f"Bearer {TOKEN}",
                     "Content-Type": "application/json"})
        self.assertEqual(code, 400)
        body = json.loads(data)
        self.assertNotIn("Stack overflow", body["reason"])
        self.assertNotIn("kB", body["reason"])


if __name__ == "__main__":
    unittest.main()
