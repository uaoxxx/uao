"""Adversarial tests for audit sections I/H/W/O/X (+ shell A-03/04/05).

Each test names the audit ID it kills. Kernel interface: genesis/admin-signed enrollment (N-02) + a
kernel-side authorities registry (see client.registered_authorities);
transports must never mint authority themselves.
"""
import contextlib, io, json, os, socket, sys, tempfile, threading, time
import unittest, urllib.error, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.categories import Authority, Effect, Principal, canonical_json
from uaoxxx.client import (run_capability_check, ActorKey, enroll_principal,
                           register_principal_with_authority, sign_request,
                           mature_capability)
from uaoxxx.errors import MutationError, UnknownOutcomeError
from uaoxxx.ipc import (KernelClient, KernelServer, SignedSubmitter,
                        build_signed_request)
from uaoxxx.kernel import Kernel
from uaoxxx.kernel_lock import KERNEL_FILES
from uaoxxx.shell import (AdapterRejectedError, ContextPack, DEFAULT_CONTEXTS,
                          HttpAdapter, OpenAIChatCompletionsAdapter,
                          OpenAICompatibleAdapter, Shell, WebhookAdapter,
                          default_adapters, mutation_signing_payload,
                          register_shell_adapters)
from uaoxxx.worker import Worker

def make_kernel(ops=("echo",), ceiling="R1", with_authority=True):
    k = Kernel()
    # P-02: genesis admin is a separate trust root, never the
    # requester alice.
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    k._admin_key = admin_key
    key = ActorKey()
    p = Principal("alice", "agent", "human-alice", key.public_key_hex)
    auth = None
    if with_authority:
        auth = Authority(uuid.uuid4().hex, "alice", frozenset(ops),
                         frozenset(), time.time() + 3600, 1000.0, 3, 1000, ceiling)
    p = enroll_principal(k, admin_key, p, auth)
    # P-05: mature any R2/R3 ops under test with attested human bob.
    bob_key = ActorKey()
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    from uaoxxx.policy import OPERATION_MIN_RISK
    for op in ops:
        item = k.inbox._items.get(f"internal:{op}")
        if item is not None and item.stage == "proposed":
            mature_capability(k, bob_key, bob, f"internal:{op}",
                                resources=["r1"], test_evidence=run_capability_check(k, f"internal:{op}", ["r1"]))
    return k, key, p, auth

def effect(op="echo", risk="R1", cost=0.0, params=None):
    # R7-10 fixture conformance: financial effects carry the
    # schema-declared amount field unless params are explicit.
    if params is None:
        params = {"amount": float(cost)} if op in ("pay", "transfer") else {}
    return Effect(uuid.uuid4().hex, op, "alice", None, params, cost, risk)

def raw_ipc(sock_path, raw: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(sock_path)
        s.sendall(raw if raw.endswith(b"\n") else raw + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data.decode())["payload"]

@contextlib.contextmanager
def ipc_server(kernel, **kw):
    with tempfile.TemporaryDirectory() as d:
        sock = os.path.join(d, "kernel.sock")
        server = KernelServer(sock, kernel, **kw)
        server.start()
        try:
            yield server, sock
        finally:
            server.stop()

class TestIPC(unittest.TestCase):
    def test_i01_registered_authority_executes(self):
        k, key, _, _ = make_kernel()
        with ipc_server(k) as (server, sock):
            c = KernelClient(sock, "alice", key, server.service_public_key_hex,
                                 deployment_id=k.deployment_id)
            resp = c.submit_effect("echo", {"msg": "hi"})
            self.assertEqual(resp["payload"]["status"], "executed")
            self.assertTrue(resp["service_signature_valid"])

    def test_i01_no_registered_authority_denied_and_audited(self):
        # Old behaviour: server granted itself R3 authority and executed.
        k, key, _, _ = make_kernel(with_authority=False)
        before = len(k.audit.entries)
        with ipc_server(k) as (_, sock):
            payload = raw_ipc(sock, json.dumps(
                build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id)).encode())
            self.assertEqual(payload["status"], "denied")
            self.assertIn("no authority registered", payload["reason"])
        self.assertEqual(k.adapters["mock"].executed, [])
        self.assertGreater(len(k.audit.entries), before)

    def test_i01_unregistered_principal_denied_and_audited(self):
        k, _, _, _ = make_kernel()
        stranger = ActorKey()
        before = len(k.audit.entries)
        with ipc_server(k) as (_, sock):
            req = build_signed_request(stranger, "mallory",
                                       Effect(uuid.uuid4().hex, "pay", "mallory",
                                              None, {}, 0.0, "R1"), deployment_id=k.deployment_id)
            payload = raw_ipc(sock, json.dumps(req).encode())
            self.assertEqual(payload["status"], "denied")
        self.assertGreater(len(k.audit.entries), before)

    def test_i01_authority_for_other_operation_does_not_execute_pay(self):
        k, key, _, _ = make_kernel(ops=("echo",))
        with ipc_server(k) as (_, sock):
            payload = raw_ipc(sock, json.dumps(
                build_signed_request(key, "alice", effect("pay"), deployment_id=k.deployment_id)).encode())
            self.assertEqual(payload["status"], "denied")
        self.assertEqual(k.adapters["mock"].executed, [])

    def test_i02_replay_same_signed_bytes_denied(self):
        k, key, _, _ = make_kernel()
        raw = json.dumps(build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id)).encode()
        with ipc_server(k) as (_, sock):
            first = raw_ipc(sock, raw)
            second = raw_ipc(sock, raw)
            third = raw_ipc(sock, raw)
        self.assertEqual(first["status"], "executed")
        self.assertEqual(second["status"], "denied")
        self.assertIn("replay", second["reason"])
        self.assertEqual(third["status"], "denied")
        self.assertEqual(len(k.adapters["mock"].executed), 1)

    def test_i02_stale_request_denied(self):
        k, key, _, _ = make_kernel()
        req = build_signed_request(key, "alice", effect(),
                                   issued_at=time.time() - 100_000, deployment_id=k.deployment_id)
        payload = SignedSubmitter(k).handle_request(req)
        self.assertEqual(payload["status"], "denied")
        self.assertIn("stale", payload["reason"])

    def test_i03_adapter_inside_signature(self):
        k, key, _, _ = make_kernel()
        req = build_signed_request(key, "alice", effect(), adapter="mock", deployment_id=k.deployment_id)
        req["adapter"] = "mcp"  # tamper after signing
        with ipc_server(k) as (_, sock):
            payload = raw_ipc(sock, json.dumps(req).encode())
            self.assertEqual(payload["status"], "denied")
            self.assertIn("signature", payload["reason"])
            # ...while a legitimately signed adapter choice is honoured
            # (mcp is allowed in the default lab context).
            ok = raw_ipc(sock, json.dumps(build_signed_request(
                key, "alice", effect(), adapter="mcp", deployment_id=k.deployment_id)).encode())
            self.assertEqual(ok["status"], "executed")
            self.assertEqual(ok["output"]["jsonrpc"], "2.0")

    def test_x01_ipc_bad_signature_denied(self):
        # Mutation killed: removing the IPC signature check.
        k, key, _, _ = make_kernel()
        req = build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id)
        req["signature"] = "00" * 64
        with ipc_server(k) as (_, sock):
            payload = raw_ipc(sock, json.dumps(req).encode())
        self.assertEqual(payload["status"], "denied")
        self.assertEqual(k.adapters["mock"].executed, [])
        # Wrong key entirely (valid signature, wrong signer) also denied.
        k2, _, _, _ = make_kernel()
        req2 = build_signed_request(ActorKey(), "alice", effect(), deployment_id=k.deployment_id)
        self.assertEqual(SignedSubmitter(k2).handle_request(req2)["status"], "denied")

    def test_i04_non_finite_or_string_cost_denied(self):
        for bad_cost in ("nan", "inf", "-inf", True, -1, None):
            k, key, _, _ = make_kernel()
            req = build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id)
            req["effect"]["cost"] = bad_cost
            req.pop("signature")
            req["signature"] = key.sign(canonical_json(req))  # validly signed, bad cost
            payload = SignedSubmitter(k).handle_request(req)
            self.assertEqual(payload["status"], "denied", bad_cost)
            self.assertIn("cost", payload["reason"])
            self.assertEqual(k.adapters["mock"].executed, [])
        # Raw NaN / 1e999 literals are rejected at parse time.
        k, key, _, _ = make_kernel()
        with ipc_server(k) as (_, sock):
            for literal in (b"NaN", b"Infinity", b"1e999"):
                raw = (b'{"v":2,"principal_id":"alice","effect":{"cost":'
                       + literal + b'}}')
                self.assertEqual(raw_ipc(sock, raw)["status"], "denied", literal)
        self.assertEqual(k.adapters["mock"].executed, [])

    def test_i05_idle_connection_does_not_block_others(self):
        k, key, _, _ = make_kernel()
        with ipc_server(k, connection_timeout=0.5) as (server, sock):
            idle = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            idle.connect(sock)  # sends nothing
            try:
                start = time.time()
                c = KernelClient(sock, "alice", key,
                                 server.service_public_key_hex, timeout=3,
                                 deployment_id=k.deployment_id)
                resp = c.submit_effect("echo", {})
                self.assertEqual(resp["payload"]["status"], "executed")
                self.assertLess(time.time() - start, 3)
            finally:
                idle.close()

    def test_i06_abrupt_disconnect_does_not_kill_server(self):
        k, key, _, _ = make_kernel()
        with ipc_server(k, connection_timeout=0.5) as (server, sock):
            for _ in range(3):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(sock)
                s.sendall(b'{"partial":')  # then vanish mid-request
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             b"\x01\x00\x00\x00\x00\x00\x00\x00")
                s.close()
            # Valid request, client vanishes without reading (BrokenPipe path).
            raw = json.dumps(build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id)).encode()
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock); s.sendall(raw + b"\n"); s.close()
            time.sleep(0.2)
            c = KernelClient(sock, "alice", key, server.service_public_key_hex,
                                 deployment_id=k.deployment_id)
            resp = c.submit_effect("echo", {})
            self.assertEqual(resp["payload"]["status"], "executed")

class TestWorker(unittest.TestCase):
    def test_w01_gateway_exception_recorded_and_worker_survives(self):
        class Flaky:
            def __init__(self): self.calls = 0
            def submit(self, *a, **kw):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("capacity boom")
                return "ok-result"
        w = Worker(Flaky()); w.start()
        w.submit(); w.submit()
        self.assertTrue(w.stop(timeout=5))
        self.assertEqual(len(w.errors), 1)
        self.assertIsInstance(w.errors[0], RuntimeError)
        self.assertEqual(w.results, ["ok-result"])

    def test_w01_stop_does_not_hang_on_blocked_gateway(self):
        release = threading.Event()
        class Blocking:
            def submit(self, *a, **kw):
                release.wait(10)
                return "late"
        w = Worker(Blocking()); w.start(); w.submit()
        time.sleep(0.1)
        start = time.time()
        drained = w.stop(timeout=0.3)
        elapsed = time.time() - start
        release.set()
        self.assertFalse(drained)
        self.assertLess(elapsed, 2.0)

    def test_w01_stop_when_never_started(self):
        self.assertTrue(Worker(object()).stop(timeout=0.1))

class StubHTTP:
    """Local HTTP stub recording hits; behaviour selected by mode."""
    def __init__(self, mode):
        self.mode = mode
        self.hits = []
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                outer.hits.append({"path": self.path, "body": body,
                                   "headers": dict(self.headers)})
                mode = outer.mode
                if mode == "drop":
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                if mode == "slow":
                    time.sleep(1.0)
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "/execute")
                    self.send_header("Content-Length", "0")
                    self.end_headers(); return
                if isinstance(mode, int):
                    payload = json.dumps({"error": "stub"}).encode()
                    self.send_response(mode)
                elif mode == "badjson":
                    payload = b"not-json{"
                    self.send_response(200)
                elif mode == "openai":
                    payload = json.dumps({
                        "id": "chatcmpl-1", "model": "stub-model",
                        "choices": [{"message": {"role": "assistant",
                                                 "content": "hello"}}],
                        "usage": {"total_tokens": 3}}).encode()
                    self.send_response(200)
                else:
                    payload = json.dumps({"status": "executed"}).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers(); self.wfile.write(payload)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
    def close(self):
        self.server.shutdown(); self.server.server_close()

class TestHttpAdapters(unittest.TestCase):
    def run_stub(self, mode, fn):
        stub = StubHTTP(mode)
        try:
            return fn(stub), stub
        finally:
            stub.close()

    def test_h01_5xx_is_unknown_and_never_resent(self):
        for code in (500, 502, 503):
            stub = StubHTTP(code)
            try:
                with self.assertRaises(UnknownOutcomeError, msg=str(code)):
                    HttpAdapter(stub.base).execute(effect())
                self.assertEqual(len(stub.hits), 1)  # exactly one dispatch
            finally:
                stub.close()

    def test_h01_4xx_is_pre_execution_rejection(self):
        for code in (400, 404, 422):
            stub = StubHTTP(code)
            try:
                with self.assertRaises(AdapterRejectedError, msg=str(code)) as cm:
                    HttpAdapter(stub.base).execute(effect())
                self.assertEqual(cm.exception.status_code, code)
                self.assertEqual(len(stub.hits), 1)
            finally:
                stub.close()

    def test_h01_timeout_drop_redirect_badjson_are_unknown(self):
        cases = [("slow", 0.15), ("drop", 5.0), ("redirect", 5.0), ("badjson", 5.0)]
        for mode, timeout in cases:
            stub = StubHTTP(mode)
            try:
                with self.assertRaises(UnknownOutcomeError, msg=mode):
                    HttpAdapter(stub.base, timeout=timeout).execute(effect())
                self.assertEqual(len(stub.hits), 1, mode)  # no resend, no redirect follow
            finally:
                stub.close()

    def test_h01_success_and_webhook_endpoint(self):
        stub = StubHTTP("ok")
        try:
            out = HttpAdapter(stub.base).execute(effect())
            self.assertEqual(out["status"], "executed")
            self.assertEqual(stub.hits[0]["path"], "/execute")
            WebhookAdapter(stub.base + "/hook").execute(effect())
            self.assertEqual(stub.hits[1]["path"], "/hook")
        finally:
            stub.close()

    def test_h02_openai_actually_speaks_chat_completions(self):
        stub = StubHTTP("openai")
        try:
            adapter = OpenAIChatCompletionsAdapter(
                base_url=stub.base + "/v1", model="stub-model", api_key="sk-test")
            out = adapter.execute(effect("complete", params={"prompt": "hi there"}))
            self.assertEqual(stub.hits[0]["path"], "/v1/chat/completions")
            sent = json.loads(stub.hits[0]["body"])
            self.assertEqual(sent["model"], "stub-model")
            self.assertEqual(sent["messages"],
                             [{"role": "user", "content": "hi there"}])
            self.assertEqual(stub.hits[0]["headers"].get("Authorization"),
                             "Bearer sk-test")
            self.assertEqual(out["choices"][0]["message"]["content"], "hello")
            self.assertFalse(out["mock"])
        finally:
            stub.close()

    def test_h02_openai_5xx_unknown_and_mock_labelled_and_alias(self):
        stub = StubHTTP(500)
        try:
            with self.assertRaises(UnknownOutcomeError):
                OpenAIChatCompletionsAdapter(base_url=stub.base).execute(effect("complete"))
            self.assertEqual(len(stub.hits), 1)
        finally:
            stub.close()
        out = OpenAIChatCompletionsAdapter().execute(effect("complete"))
        self.assertTrue(out["mock"])  # no base_url => honestly a mock
        self.assertIs(OpenAICompatibleAdapter, OpenAIChatCompletionsAdapter)

    def test_h01_through_gateway_unknown_vs_denied(self):
        for mode, expected in ((500, "unknown_outcome"), (400, "denied")):
            stub = StubHTTP(mode)
            try:
                k, key, p, auth = make_kernel()
                k.shell.mutate(DEFAULT_CONTEXTS[1])  # company: http allowed
                register_shell_adapters(k, http_base_url=stub.base)
                e = effect()
                sig = sign_request(key, e, "http", deployment_id=k.deployment_id)
                r = k.gateway.submit(p, auth, e, "http", signature_hex=sig)
                self.assertEqual(r.status, expected, mode)
                self.assertEqual(len(stub.hits), 1)
            finally:
                stub.close()

    def test_h03_default_adapters_wiring(self):
        adapters = default_adapters()
        self.assertNotIn("http", adapters)     # unconfigured => absent (fail closed)
        self.assertNotIn("webhook", adapters)
        k, _, _, _ = make_kernel()
        register_shell_adapters(k, http_base_url="http://127.0.0.1:9",
                                webhook_url="http://127.0.0.1:9/hook")
        self.assertIn("http", k.adapters)
        self.assertIn("webhook", k.adapters)
        self.assertIs(k.gateway.adapters, k.adapters)

@contextlib.contextmanager
def api_server(kernel, token="s3cret", **kw):
    from uaoxxx.api import make_server, token_hash
    srv = make_server(kernel, token_hash(token), **kw)
    t = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.02), daemon=True); t.start()
    try:
        yield srv, srv.server_address[1]
    finally:
        srv.shutdown(); srv.server_close()

def http(port, path, method="GET", token=None, body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={**({"Authorization": f"Bearer {token}"} if token else {}),
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

class TestAPI(unittest.TestCase):
    def test_x01_wrong_token_rejected_everywhere(self):
        # Mutation killed: API auth always returning True.
        k, key, _, _ = make_kernel()
        with api_server(k) as (_, port):
            for bad in (None, "wrong", ""):
                code, _ = http(port, "/api/status", token=bad)
                self.assertEqual(code, 401, bad)
                code, _ = http(port, "/api/audit/verify", token=bad)
                self.assertEqual(code, 401, bad)
                code, _ = http(port, "/api/submit", "POST", token=bad,
                               body=build_signed_request(key, "alice", effect(), deployment_id=k.deployment_id))
                self.assertEqual(code, 401, bad)
            code, body = http(port, "/api/status", token="s3cret")
            self.assertEqual(code, 200)
            self.assertTrue(body["audit_ok"])
        self.assertEqual(k.adapters["mock"].executed, [])

    def test_o01_submit_through_gateway_with_replay_protection(self):
        k, key, _, _ = make_kernel()
        with api_server(k) as (_, port):
            req = build_signed_request(key, "alice", effect(params={"msg": "hi"}), deployment_id=k.deployment_id)
            code, body = http(port, "/api/submit", "POST", token="s3cret", body=req)
            self.assertEqual((code, body["status"]), (200, "executed"))
            code, body = http(port, "/api/submit", "POST", token="s3cret", body=req)
            self.assertEqual((code, body["status"]), (403, "denied"))  # replay
            # Token alone authorises nothing: unsigned/forged effect denied.
            forged = build_signed_request(ActorKey(), "alice", effect(), deployment_id=k.deployment_id)
            code, body = http(port, "/api/submit", "POST", token="s3cret", body=forged)
            self.assertEqual((code, body["status"]), (403, "denied"))
        self.assertEqual(len(k.adapters["mock"].executed), 1)

    def test_o01_submit_without_registered_authority_denied(self):
        k, key, _, _ = make_kernel(with_authority=False)
        with api_server(k) as (_, port):
            code, body = http(port, "/api/submit", "POST", token="s3cret",
                              body=build_signed_request(key, "alice", effect("pay"), deployment_id=k.deployment_id))
            self.assertEqual((code, body["status"]), (403, "denied"))

    def test_o02_bind_from_env_and_explicit_param_wins(self):
        from uaoxxx.api import make_server, token_hash
        with mock.patch.dict(os.environ, {"UAOXXX_BIND_HOST": "127.0.0.1",
                                          "UAOXXX_PORT": "0"}):
            srv = make_server(Kernel(), token_hash("t"))
            self.assertEqual(srv.server_address[0], "127.0.0.1")
            srv.server_close()
        with mock.patch.dict(os.environ, {"UAOXXX_BIND_HOST": "0.0.0.0"}):
            srv = make_server(Kernel(), token_hash("t"), host="127.0.0.1", port=0)
            self.assertEqual(srv.server_address[0], "127.0.0.1")  # explicit wins
            srv.server_close()
        with self.assertRaises(ValueError):  # malformed token hash fails closed
            make_server(Kernel(), "not-a-hash")

    def test_o03_web_ui_fallback_after_pip_install(self):
        k, _, _, _ = make_kernel()
        with api_server(k, web_dir="/nonexistent-anywhere") as (_, port):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                html = r.read().decode()
            self.assertIn("uaoxxx", html)  # embedded fallback, not 404

class TestCLI(unittest.TestCase):
    def test_o04_token_not_accepted_from_argv(self):
        from uaoxxx.cli import main
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                main(["serve", "--token", "s3cret"])
        self.assertEqual(cm.exception.code, 2)

    def test_o04_serve_requires_token_env(self):
        from uaoxxx.cli import main
        with mock.patch.dict(os.environ, {}, clear=True):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["serve"]), 2)

    def test_o06_o07_docstring_and_help_are_honest(self):
        import uaoxxx.cli as cli
        self.assertNotIn("audit-verify", cli.__doc__)
        self.assertNotIn("ipc-demo", cli.__doc__)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit):
                cli.main(["--help"])
        help_text = out.getvalue()
        for cmd in ("status", "demo", "kernel-fingerprint", "kernel-lock",
                    "sign-lock", "verify-lock", "serve"):
            self.assertIn(cmd, help_text)

class TestShellMutation(unittest.TestCase):
    def _tmp_src(self, d):
        for name in KERNEL_FILES:
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            with open(os.path.join(d, name), "w") as f:
                f.write(f"# {name}\n")

    def test_a03_fingerprint_compared_to_pinned_reference(self):
        with tempfile.TemporaryDirectory() as d:
            self._tmp_src(d)
            shell = Shell(src_dir=d)
            m = shell.mutate(DEFAULT_CONTEXTS[1])  # company, known env
            self.assertEqual(m.status, "active")
            # Tamper with a kernel file after boot: reference comparison bites.
            with open(os.path.join(d, KERNEL_FILES[0]), "a") as f:
                f.write("# tampered\n")
            with self.assertRaises(MutationError):
                shell.mutate(DEFAULT_CONTEXTS[0])
            self.assertEqual(shell.context.name, "company")  # unchanged
        # A pinned expected fingerprint that does not match refuses outright.
        shell = Shell(expected_kernel_fingerprint="0" * 64)
        with self.assertRaises(MutationError):
            shell.mutate(DEFAULT_CONTEXTS[1])

    def test_a04_from_context_is_actual_previous_context(self):
        shell = Shell(context=DEFAULT_CONTEXTS[1])  # starts in company, not lab
        m = shell.mutate(DEFAULT_CONTEXTS[0])
        self.assertEqual(m.from_context, "company")
        self.assertEqual(m.to_context, "lab")
        m2 = shell.mutate(DEFAULT_CONTEXTS[3])
        self.assertEqual(m2.from_context, "lab")

    def test_a05_new_environment_requires_verified_human_signature(self):
        alien = ContextPack("orbital", "orbital_station", ["mock"], ["echo"])
        shell = Shell()
        with self.assertRaises(MutationError):
            shell.mutate(alien)  # no actor
        keyless = Principal("bob", "human", "human-bob")
        with self.assertRaises(MutationError):
            shell.mutate(alien, actor=keyless)  # identity object is not a signature
        key = ActorKey()
        bob = Principal("bob", "human", "human-bob", key.public_key_hex)
        with self.assertRaises(MutationError):
            shell.mutate(alien, actor=bob)  # key but no signature
        payload = mutation_signing_payload(shell.context.name, alien,
                                           shell.kernel_fingerprint)
        wrong = ActorKey().sign(canonical_json(payload))
        with self.assertRaises(MutationError):
            shell.mutate(alien, actor=bob, human_signature=wrong)
        self.assertEqual(shell.context.name, "lab")  # never switched on refusal
        good = key.sign(canonical_json(payload))
        m = shell.mutate(alien, actor=bob, human_signature=good)
        self.assertEqual(m.status, "active")
        self.assertEqual(m.human_signatures, [f"human-bob:{good}"])
        self.assertEqual(m.from_context, "lab")

# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
