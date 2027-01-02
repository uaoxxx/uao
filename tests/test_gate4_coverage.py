"""Gate 4 coverage: real branches of the adapter-process
protocol helpers and the canonical-PEM validator that the
full suite otherwise exercises only inside a child process
(coverage does not follow the spawned worker), plus the
validator's refusal branches.  Behavioural assertions
throughout; no src/ change for coverage."""
import base64
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

from uaoxxx import adapter_process as ap
from uaoxxx import shell
from uaoxxx.categories import Effect
from uaoxxx.unknown import UnknownOutcomeError


def _effect(**kw):
    return Effect("eff-1", "echo", "principal-1", **kw)


class TestFrames(unittest.TestCase):
    def test_frame_roundtrip_and_refusals(self):
        a, b = socket.socketpair()
        with a, b:
            ap._send_frame(a, {"type": "result", "ok": True})
            self.assertEqual(
                ap._recv_frame(b, time.monotonic() + 5),
                {"type": "result", "ok": True})
            with self.assertRaises(UnknownOutcomeError):
                ap._send_frame(a, {"blob": "x" * (ap._MAX_FRAME + 1)})
            # Oversize length header refuses before reading body.
            a.sendall(struct.pack(">I", ap._MAX_FRAME + 1))
            with self.assertRaises(UnknownOutcomeError):
                ap._recv_frame(b, time.monotonic() + 5)

    def test_recv_eof_and_timeout(self):
        a, b = socket.socketpair()
        a.close()
        with b:
            with self.assertRaises(EOFError):
                ap._recv_frame(b, time.monotonic() + 5)
        a, b = socket.socketpair()
        with a, b:
            with self.assertRaises(TimeoutError):
                ap._recv_frame(b, time.monotonic() + 0.05)
            with self.assertRaises(TimeoutError):
                ap._recv_exact(b, 4, time.monotonic() - 1)


class TestAdapterConfig(unittest.TestCase):
    def test_config_roundtrip_every_builtin_kind(self):
        adapters = [
            shell.MockAdapter(fail_mode="error"),
            shell.CompanyAdapter(),
            shell.McpAdapter(),
            shell.HumanAdapter(),
            shell.HttpAdapter("https://example.invalid:8443"),
            shell.WebhookAdapter("https://example.invalid/hook"),
            shell.OpenAIChatCompletionsAdapter(
                base_url="https://example.invalid/v1",
                model="m", api_key=None),
        ]
        for adapter in adapters:
            config = ap.adapter_config(adapter)
            self.assertIsNotNone(config, type(adapter).__name__)
            rebuilt = ap._build_adapter(config)
            self.assertIs(type(rebuilt), type(adapter))
            self.assertEqual(ap.adapter_config(rebuilt), config)

    def test_custom_adapter_has_no_config_and_unknown_kind(self):
        class Custom:
            def execute(self, effect):
                return {}
        self.assertIsNone(ap.adapter_config(Custom()))
        # A subclass of a builtin is custom, not builtin.
        class SubMock(shell.MockAdapter):
            pass
        self.assertIsNone(ap.adapter_config(SubMock()))
        with self.assertRaises(ValueError):
            ap._build_adapter({"kind": "nope"})

    def test_effect_dict_roundtrip(self):
        effect = _effect(resource="res", parameters={"a": 1},
                         cost=2.5, risk="R3",
                         capability_id="cap-1")
        back = ap._effect_from_dict(ap._effect_to_dict(effect))
        self.assertEqual(back.effect_id, "eff-1")
        self.assertEqual(back.parameters, {"a": 1})
        self.assertEqual(back.cost, 2.5)
        self.assertEqual(back.capability_id, "cap-1")
        minimal = ap._effect_from_dict(
            {"effect_id": "e", "operation": "echo",
             "principal_id": "p", "idempotency_key": "k"})
        self.assertEqual(minimal.parameters, {})
        self.assertEqual(minimal.risk, "R1")


class _FakeAdapter:
    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.executed = []
        self.queue = []
        self.calls = 0

    def execute(self, effect):
        self.calls += 1
        self.executed.append(effect.effect_id)
        return self.behaviour(effect)


class TestChildExecute(unittest.TestCase):
    def _run(self, adapter, **kw):
        a, b = socket.socketpair()
        try:
            return ap._child_execute(adapter, _effect(), (), a, **kw)
        finally:
            a.close(); b.close()

    def test_ok_and_state_delta(self):
        adapter = _FakeAdapter(lambda e: {"done": True})
        reply = self._run(adapter, mirror_scalars=True)
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["output"], {"done": True})
        self.assertEqual(reply["executed_delta"], ["eff-1"])
        self.assertEqual(reply["scalar_delta"], {"calls": 1})

    def test_rejected_unknown_and_adapter_errors(self):
        def rejected(e):
            raise shell.AdapterRejectedError(403, "no")
        reply = self._run(_FakeAdapter(rejected))
        self.assertEqual((reply["error"], reply["status_code"]),
                         ("rejected", 403))

        def unknown(e):
            raise UnknownOutcomeError("maybe")
        reply = self._run(_FakeAdapter(unknown))
        self.assertEqual(reply["error"], "unknown")

        def boom(e):
            raise ValueError("bad input")
        reply = self._run(_FakeAdapter(boom))
        self.assertEqual(reply["error"], "adapter")
        self.assertIn("ValueError", reply["detail"])

    def test_non_object_and_non_json_results(self):
        reply = self._run(_FakeAdapter(lambda e: ["not", "dict"]))
        self.assertEqual(reply["error"], "adapter")
        reply = self._run(_FakeAdapter(lambda e: {"x": object()}))
        self.assertEqual(reply["error"], "adapter")
        self.assertIn("JSON", reply["detail"])

    def test_proxy_roundtrip_variants(self):
        for proxy_reply, expected in (
                ({"type": "proxy_reply", "ok": True,
                  "result": {"via": "proxy"}}, "ok"),
                ({"type": "proxy_reply", "error": "rejected",
                  "status_code": 400, "detail": "bad"}, "rejected"),
                ({"type": "proxy_reply", "error": "unknown",
                  "detail": "lost"}, "unknown"),
                ({"type": "something_else"}, "unknown")):
            a, b = socket.socketpair()

            def serve():
                frame = ap._recv_frame(b, time.monotonic() + 5)
                assert frame["type"] == "proxy_request"
                ap._send_frame(b, proxy_reply)
            thread = threading.Thread(target=serve)
            thread.start()
            adapter = _FakeAdapter(
                lambda e: shell._post_json_once(
                    "https://example.invalid/execute", {}, 5.0,
                    allowed_origins=frozenset(
                        {("https", "example.invalid", 443)})))
            reply = ap._child_execute(
                adapter, _effect(),
                (("https", "example.invalid", 443),), a)
            thread.join(timeout=5)
            a.close(); b.close()
            if expected == "ok":
                self.assertEqual(reply["output"], {"via": "proxy"})
            else:
                self.assertEqual(reply["error"], expected,
                                 proxy_reply)


class TestParentSide(unittest.TestCase):
    def test_serve_proxy_denied_origin(self):
        a, b = socket.socketpair()
        with a, b:
            ap._serve_proxy(
                a, {"url": "https://evil.invalid/x"}, frozenset(),
                time.monotonic() + 5)
            reply = ap._recv_frame(b, time.monotonic() + 5)
            self.assertEqual(reply["error"], "unknown")
            self.assertIn("egress denied", reply["detail"])

    def test_serve_proxy_allowed_outcomes(self):
        allow = frozenset({("https", "example.invalid", 443)})
        frame = {"url": "https://example.invalid/execute",
                 "payload": {"a": 1}, "timeout": 5,
                 "headers": {}}
        outcomes = [
            ({"ok": 1}, None, "ok"),
            (None, shell.AdapterRejectedError(422, "no"),
             "rejected"),
            (None, UnknownOutcomeError("lost"), "unknown"),
        ]
        for result, error, expected in outcomes:
            a, b = socket.socketpair()
            with a, b, mock.patch.object(
                    shell, "_post_json_once_direct",
                    side_effect=error, return_value=result):
                ap._serve_proxy(a, frame, allow,
                                time.monotonic() + 5)
                reply = ap._recv_frame(b, time.monotonic() + 5)
            if expected == "ok":
                self.assertEqual(reply["result"], {"ok": 1})
            else:
                self.assertEqual(reply["error"], expected)

    def test_await_result_proxy_then_result_and_bad_type(self):
        a, b = socket.socketpair()
        with a, b:
            ap._send_frame(b, {"type": "proxy_request",
                               "url": "https://evil.invalid/"})
            ap._send_frame(b, {"type": "result", "ok": True,
                               "output": {}})
            # The denied proxy reply goes back on a; drain it
            # from b's side after _await_result returns would
            # deadlock, so serve in a thread.
            holder = {}

            def run():
                holder["reply"] = ap._await_result(
                    a, frozenset(), time.monotonic() + 5)
            thread = threading.Thread(target=run)
            thread.start()
            denied = ap._recv_frame(b, time.monotonic() + 5)
            self.assertEqual(denied["error"], "unknown")
            thread.join(timeout=5)
            self.assertEqual(holder["reply"]["type"], "result")
        a, b = socket.socketpair()
        with a, b:
            ap._send_frame(b, {"type": "mystery"})
            with self.assertRaises(UnknownOutcomeError):
                ap._await_result(a, frozenset(),
                                 time.monotonic() + 5)

    def test_mirror_state_and_raise_for_reply(self):
        adapter = _FakeAdapter(lambda e: {})
        adapter.executed = ["x"] * 10_005
        effect = _effect()
        ap._mirror_state(adapter, effect, {
            "executed_delta": ["eff-1"],
            "queued_delta": ["eff-1"],
            "scalar_delta": {"calls": 7, "executed": "no",
                             "missing": 1}})
        self.assertEqual(len(adapter.executed), 10_000)
        self.assertEqual(adapter.queue, [effect])
        self.assertEqual(adapter.calls, 7)
        self.assertEqual(
            ap._raise_for_reply({"ok": True, "output": {"a": 1}}),
            {"a": 1})
        with self.assertRaises(shell.AdapterRejectedError):
            ap._raise_for_reply({"error": "rejected",
                                 "status_code": 400})
        with self.assertRaises(UnknownOutcomeError):
            ap._raise_for_reply({"error": "unknown"})
        with self.assertRaises(RuntimeError):
            ap._raise_for_reply({"error": "adapter",
                                 "detail": "boom"})

    def test_state_delta_scalars(self):
        adapter = _FakeAdapter(lambda e: {})
        adapter.executed = ["a", "b"]
        adapter.queue = [_effect()]
        adapter.calls = 3
        delta = ap._state_delta(adapter, ["a"], 0,
                                {"calls": 1, "executed": []})
        self.assertEqual(delta["executed_delta"], ["b"])
        self.assertEqual(delta["queued_delta"], ["eff-1"])
        self.assertEqual(delta["scalar_delta"], {"calls": 3})


class TestCanonicalPemRefusals(unittest.TestCase):
    """Validator refusal branches in the cli loader (the
    training loader shares the rule; its carrier cases are
    in test_audit25)."""

    def _refused(self, data: bytes):
        from uaoxxx.cli import _load_signing_key
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.pem")
            with open(path, "wb") as f:
                f.write(data)
            with self.assertRaises(ValueError):
                _load_signing_key(path, "temp-passphrase")

    def _encrypted(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 \
            import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(
                b"temp-passphrase"))

    def test_refusal_branches(self):
        enc = self._encrypted()
        lines = enc.splitlines()
        begin, body, end = lines[0], lines[1:-1], lines[-1]
        join = lambda parts: b"\n".join(parts) + b"\n"
        der = base64.b64decode(b"".join(body))
        cases = [
            b"",                                   # too few lines
            enc.rstrip(b"\n"),                     # no final NL
            enc + b"\n",                           # blank line after
            b"\r" + enc,                           # bare CR
            enc.replace(b"\n", b"\r\n", 1),        # mixed endings
            join([b"-----BEGIN FOO-----"] + body
                 + [b"-----END FOO-----"]),        # wrong label
            join([begin] + body
                 + [b"-----END PRIVATE KEY-----"]),  # mismatched
            join([begin, b"short"] + body[1:] + [end]),
            join([begin] + body[:-1] + [b"===="] + [end]),
            # DER body that is not a SEQUENCE
            join([begin, base64.b64encode(b"\x04\x01x"), end]),
            # indefinite DER length
            join([begin, base64.b64encode(b"\x30\x80\x00\x00"),
                  end]),
            # non-minimal DER length (long form for 3 bytes)
            join([begin,
                  base64.b64encode(b"\x30\x81\x03\x02\x01\x00"),
                  end]),
            # SEQUENCE shorter than the body (trailing bytes)
            join([begin, base64.b64encode(der + b"\x00"), end]),
            # non-canonical base64 padding bits
            join([begin] + body[:-1]
                 + [body[-1][:-3] + b"B=="] + [end])
            if body[-1].endswith(b"A==") else
            join([begin] + body[:-1]
                 + [body[-1][:-2] + b"B="] + [end])
            if body[-1].endswith(b"=") else enc + b"x",
        ]
        for data in cases:
            self._refused(data)


# R5-1: isolate config/state from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
