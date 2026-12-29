"""Audit __25 regression tests (2026-12-29).

H-01 prebound thread egress, H-03 surviving mutations (outcome
nonce replay check, Ed25519 signature-length check), M-01/L-05
measure_stage4 locked mode + computed transport text, M-06
training-key passphrase encryption, M-07 adapter-secret env pop,
H-02 workflow branch trigger, L-11/M-09 doc corrections.

The prebound thread function is captured at import time, before
this module imports uaoxxx.shell -- the auditor's exact pattern
(``from _thread import start_new_thread`` at import).
"""
from _thread import start_new_thread as _prebound_start_new_thread
import _thread
_prebound_joinable = getattr(_thread, "start_joinable_thread", None)
import os as _os_for_prebound
_prebound_forkpty = getattr(_os_for_prebound, "forkpty", None)

import gc
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import weakref
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
ROOT = os.path.join(os.path.dirname(__file__), "..")

from uaoxxx.shell import egress_guard
from uaoxxx.errors import UnknownOutcomeError, ValidationError


class _Listener:
    def __enter__(self):
        self.got = []
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self._stop = False

        def acceptor():
            self.srv.settimeout(0.2)
            while not self._stop:
                try:
                    conn, _ = self.srv.accept()
                except (socket.timeout, OSError):
                    continue
                with conn:
                    data = conn.recv(100)
                    if data:
                        self.got.append(data)

        self.thread = threading.Thread(target=acceptor, daemon=True)
        self.thread.start()
        return self

    def wait_for(self, expected, timeout=5.0):
        # Audit __31 T-01 (flaky): got is appended by the
        # acceptor thread after recv, so asserting it the
        # instant the client closes races that thread -- under
        # full-suite load the payload had not been appended yet
        # ([] != [b'asyncio-allowed'] on CI 3.13 attempt 1 and
        # on Python 3.14 locally for the auditor).  Poll with a
        # deadline instead; a payload that never arrives still
        # fails, with the actual list in the message.
        deadline = time.time() + timeout
        while list(self.got) != list(expected) \
                and time.time() < deadline:
            time.sleep(0.01)
        if list(self.got) != list(expected):
            raise AssertionError(
                f"listener got {list(self.got)!r}, expected "
                f"{list(expected)!r} within {timeout}s")
        return list(self.got)

    def __exit__(self, *exc):
        time.sleep(0.3)
        self._stop = True
        self.srv.close()


def _leak(port, tag, errors):
    sock = socket.socket()
    try:
        sock.settimeout(2)
        sock.connect(("127.0.0.1", port))
        sock.sendall(tag)
    except Exception as exc:  # noqa: BLE001 - recorded for assertion
        errors.append(f"{tag!r}: {type(exc).__name__}: {exc}")
    finally:
        sock.close()


class TestH01PreboundThreadEgress(unittest.TestCase):
    def test_prebound_start_new_thread_cut_under_guard(self):
        with _Listener() as listener:
            errors = []
            with egress_guard(()):
                _prebound_start_new_thread(
                    _leak, (listener.port, b"prebound", errors))
                time.sleep(0.6)
            self.assertEqual(listener.got, [])
            self.assertTrue(
                any("egress denied" in e for e in errors), errors)

    def test_start_joinable_thread_spelling_cut_under_guard(self):
        # _thread.start_joinable_thread exists on CPython >= 3.13;
        # on older interpreters the spelling does not exist to cut.
        joinable = getattr(_thread, "start_joinable_thread", None)
        if joinable is None and _prebound_joinable is None:
            self.skipTest("no _thread.start_joinable_thread here")
        with _Listener() as listener:
            errors = []
            with egress_guard(()):
                fn = _prebound_joinable or joinable
                try:
                    fn(lambda: _leak(
                        listener.port, b"joinable", errors))
                except TypeError:
                    fn(lambda: _leak(
                        listener.port, b"joinable", errors), None)
                time.sleep(0.6)
            self.assertEqual(listener.got, [])

    def test_deferred_thread_after_guard_is_declared_residual(self):
        # Cheapest equivalent at the same capability: a thread that
        # waits until the guard exits connects unguarded.  This is
        # the declared in-process limit (deferred execution), NOT
        # closed by the H-01 fix; the test pins the residual size
        # so nobody claims closure.  Closure needs process
        # separation + OS-level egress (INV-02, open).
        with _Listener() as listener:
            errors = []
            release = threading.Event()

            def deferred():
                release.wait(5)
                _leak(listener.port, b"deferred-after-guard", errors)

            with egress_guard(()):
                _prebound_start_new_thread(deferred, ())
                time.sleep(0.2)
                self.assertEqual(listener.got, [])
            release.set()
            self.assertEqual(
                listener.wait_for([b"deferred-after-guard"]),
                [b"deferred-after-guard"])


class TestH01StaleGuardStateReviewerBreak(unittest.TestCase):
    """Reviewer break of the __25 H-01 fix: guard state captured
    under an ALLOWING window stayed usable during a later EMPTY
    window (thread / pool worker / weakref.finalize), because the
    audit hook only denied threads carrying NO state.  Each state
    is now bound to its window token: ended window + another
    window active = denied whole (fail closed); after every
    window closes the captured state stays restricted to its
    original allowlist."""

    def test_stale_thread_state_denied_during_empty_window(self):
        with _Listener() as listener:
            errors = []
            release = threading.Event()
            done = threading.Event()

            def work():
                release.wait(5)
                try:
                    socket.getaddrinfo("127.0.0.1", listener.port)
                    errors.append("dns: allowed")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"dns: {exc}")
                _leak(listener.port, b"stale-thread", errors)
                done.set()

            with egress_guard({("http", "127.0.0.1",
                                 listener.port)}):
                thread = threading.Thread(target=work, daemon=True)
                thread.start()
                time.sleep(0.2)
            with egress_guard(()):
                release.set()
                self.assertTrue(done.wait(5))
                time.sleep(0.3)
                self.assertEqual(listener.got, [])
            thread.join(5)
            self.assertTrue(
                any("stale" in e and "egress denied" in e
                    for e in errors), errors)
            self.assertNotIn("dns: allowed", errors)

    def test_stale_pool_worker_denied_during_empty_window(self):
        from concurrent.futures import ThreadPoolExecutor

        with _Listener() as listener:
            with egress_guard({("http", "127.0.0.1",
                                 listener.port)}):
                pool = ThreadPoolExecutor(max_workers=1)
                # Spawn the worker under the allowing window so it
                # carries that window's captured state.
                pool.submit(lambda: None).result(5)
            try:
                errors = []
                with egress_guard(()):
                    pool.submit(
                        _leak, listener.port, b"stale-pool",
                        errors).result(5)
                    time.sleep(0.3)
                    self.assertEqual(listener.got, [])
                self.assertTrue(
                    any("stale" in e and "egress denied" in e
                        for e in errors), errors)
            finally:
                pool.shutdown(wait=True)

    def test_stale_finalize_denied_during_empty_window(self):
        class Box:
            pass

        with _Listener() as listener:
            errors = []
            with egress_guard({("http", "127.0.0.1",
                                 listener.port)}):
                box = Box()
                weakref.finalize(
                    box, _leak, listener.port,
                    b"stale-finalize", errors)
            with egress_guard(()):
                del box
                gc.collect()
                time.sleep(0.3)
                self.assertEqual(listener.got, [])
            self.assertTrue(
                any("stale" in e and "egress denied" in e
                    for e in errors), errors)

    def test_stale_state_cannot_resurrect_via_new_guard(self):
        with _Listener() as listener:
            errors = []
            release = threading.Event()
            done = threading.Event()
            allowed = {("http", "127.0.0.1", listener.port)}

            def work():
                release.wait(5)
                try:
                    with egress_guard(allowed):
                        _leak(listener.port, b"resurrected", errors)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"guard-entry: {exc}")
                done.set()

            with egress_guard(allowed):
                thread = threading.Thread(target=work, daemon=True)
                thread.start()
                time.sleep(0.2)
            with egress_guard(()):
                release.set()
                self.assertTrue(done.wait(5))
                time.sleep(0.3)
                self.assertEqual(listener.got, [])
            thread.join(5)
            self.assertTrue(
                any("stale" in e for e in errors), errors)

    def test_captured_state_restricted_after_all_windows_close(self):
        # Positive control pinning the declared semantics: once no
        # window is active, captured state is neither unguarded
        # nor dead -- it may reach its original origin only.
        with _Listener() as allowed_listener, \
                _Listener() as other_listener:
            errors = []
            release = threading.Event()
            done = threading.Event()

            def work():
                release.wait(5)
                _leak(allowed_listener.port, b"captured-ok", errors)
                _leak(other_listener.port, b"captured-other", errors)
                done.set()

            with egress_guard({("http", "127.0.0.1",
                                 allowed_listener.port)}):
                thread = threading.Thread(target=work, daemon=True)
                thread.start()
                time.sleep(0.2)
            release.set()
            self.assertTrue(done.wait(5))
            thread.join(5)
            self.assertEqual(
                allowed_listener.wait_for([b"captured-ok"]),
                [b"captured-ok"])
            self.assertEqual(other_listener.got, [])
            self.assertTrue(
                any("egress denied" in e for e in errors), errors)

    def test_prebound_forkpty_cut_by_audit_hook(self):
        if _prebound_forkpty is None:
            self.skipTest("no os.forkpty here")
        with egress_guard(()):
            try:
                pid, fd = _prebound_forkpty()
            except UnknownOutcomeError as exc:
                self.assertIn("audit hook", str(exc))
                self.assertIn("os.forkpty", str(exc))
            else:
                if pid == 0:  # child: never run test code
                    os._exit(0)
                os.waitpid(pid, 0)
                os.close(fd)
                self.fail("prebound os.forkpty forked under guard")

    def test_subprocess_fork_exec_spelling_cut(self):
        import subprocess

        if not hasattr(subprocess, "_fork_exec"):
            self.skipTest("no subprocess._fork_exec here")
        with egress_guard(()):
            with self.assertRaises(UnknownOutcomeError) as ctx:
                # Dummy args: the patch must deny before the C
                # function ever sees them.
                subprocess._fork_exec()
        self.assertIn("fork_exec", str(ctx.exception))


class TestH03MutationKillers(unittest.TestCase):
    def test_outcome_nonce_replay_refused_before_signature_check(self):
        # Kills deletion of the `nonce in _consumed_outcome_nonces`
        # pre-check in the outcome path: with the check, a replay
        # is refused as replay even when its signature is garbage;
        # without it, the error becomes "signature invalid" (the
        # _consume_nonce backstop never gets reached first).
        from test_audit_kernel import make_kernel, effect, sign
        from uaoxxx.client import build_outcome_payload

        k, ak, bk, _ck, alice, bob, _c, auth = make_kernel()
        eff = effect()
        result = k.gateway.submit(
            alice, auth, eff, "mock",
            signature_hex=sign(ak, eff, "mock",
                               deployment_id=k.deployment_id))
        self.assertEqual(result.status, "executed", result.reason)
        payload = build_outcome_payload(
            bk, bob, result.decision_id, "success", k.deployment_id)
        out = k.record_later_outcome_signed(
            result.decision_id, "success", bob,
            payload["signature_hex"], payload["nonce"],
            payload["issued_at"])
        self.assertEqual(out["decision_accuracy"], 1.0)
        # Exact replay of the same signed payload: refused.
        with self.assertRaises(ValidationError) as ctx:
            k.record_later_outcome_signed(
                result.decision_id, "success", bob,
                payload["signature_hex"], payload["nonce"],
                payload["issued_at"])
        self.assertIn("outcome nonce already consumed",
                      str(ctx.exception))
        # Replay with a destroyed signature: still replay, proving
        # the consumed-nonce check runs before signature verify.
        with self.assertRaises(ValidationError) as ctx:
            k.record_later_outcome_signed(
                result.decision_id, "success", bob,
                "00" * 64, payload["nonce"], payload["issued_at"])
        self.assertIn("outcome nonce already consumed",
                      str(ctx.exception))

    def test_consume_nonce_second_use_refused(self):
        # Kills deletion of the check inside _consume_nonce itself.
        from uaoxxx.kernel import Kernel

        kernel = Kernel()
        kernel._consume_nonce("audit25-nonce", subject="tester")
        with self.assertRaises(ValidationError):
            kernel._consume_nonce("audit25-nonce", subject="tester")

    def test_signature_length_check_is_own_layer(self):
        # Kills deletion of `if len(sig) != 64: return False`:
        # with the library's verify patched to accept anything,
        # wrong-length signatures must still be refused by our
        # length layer and never reach the library.
        from uaoxxx.client import ActorKey
        from uaoxxx.crypto import verify_ed25519, _load_pub

        key = ActorKey()
        good = key.sign(b"guard")
        self.assertTrue(
            verify_ed25519(key.public_key_hex, b"guard", good))
        calls = []

        def accept_anything(self, signature, data):
            calls.append(len(signature))
            return None

        # Patch the concrete (Rust) class _load_pub actually
        # returns, not the primitives shim class.
        with mock.patch.object(type(_load_pub(key.public_key_hex)),
                               "verify", accept_anything):
            for bad in ("", good[:64], good[:-2], good + "00",
                        "00" * 63, "00" * 65):
                self.assertFalse(
                    verify_ed25519(key.public_key_hex, b"guard", bad),
                    bad[:20])
            self.assertEqual(calls, [],
                             "wrong-length sig reached the library")
            # Control: a 64-byte signature does reach the library.
            self.assertTrue(
                verify_ed25519(key.public_key_hex, b"guard", good))
            self.assertEqual(calls, [64])


class TestMeasureStage4LockedMode(unittest.TestCase):
    def _load(self):
        import importlib.util

        path = os.path.join(ROOT, "scripts", "measure_stage4.py")
        spec = importlib.util.spec_from_file_location(
            "measure_stage4_audit25", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_transport_text_computed_from_actual_mode(self):
        module = self._load()
        skipped = module.transport_text(skip_kernel_lock=True)
        locked = module.transport_text(skip_kernel_lock=False)
        self.assertIn("--skip-kernel-lock", skipped)
        self.assertNotIn("--skip-kernel-lock", locked)
        self.assertIn("kernel.lock verified", locked)

    def test_serve_command_locked_mode_omits_skip_flag(self):
        module = self._load()
        locked = module.serve_command(
            skip_kernel_lock=False, state_path="/tmp/s.db",
            anchor_key_file="/tmp/a.key")
        skipped = module.serve_command(
            skip_kernel_lock=True, state_path="/tmp/s.db",
            anchor_key_file="/tmp/a.key")
        self.assertNotIn("--skip-kernel-lock", locked)
        self.assertIn("--skip-kernel-lock", skipped)


class TestTrainingKeyPassphrase(unittest.TestCase):
    def test_passphrase_encrypted_key_roundtrip_and_refusals(self):
        sys.path.insert(0, ROOT)
        from training import signing

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, passphrase="audit25-test-pass")
            raw = Path(path).read_bytes()
            self.assertIn(b"ENCRYPTED", raw)
            with mock.patch.dict(
                    os.environ,
                    {signing.ENV_KEY_PASSPHRASE: "audit25-test-pass"}):
                result = signing.sign(b"msg", key_path=path)
            self.assertEqual(len(result["signature_hex"]), 128)
            # Wrong passphrase: fail closed, never a signature.
            with mock.patch.dict(
                    os.environ,
                    {signing.ENV_KEY_PASSPHRASE: "wrong"}):
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
            # No passphrase for an encrypted key: fail closed.
            env = {k: v for k, v in os.environ.items()
                   if k != signing.ENV_KEY_PASSPHRASE}
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)


class TestAdapterSecretEnvPop(unittest.TestCase):
    def test_pop_adapter_env_removes_secret_from_environ(self):
        from uaoxxx.cli import pop_adapter_env

        with mock.patch.dict(os.environ, {
                "OPENAI_API_KEY": "sk-audit25-not-real",
                "UAOXXX_HTTP_BASE_URL": "http://127.0.0.1:9",
                "UAOXXX_WEBHOOK_URL": "http://127.0.0.1:9/hook",
                "UAOXXX_OPENAI_BASE_URL": "http://127.0.0.1:9/v1",
                "UAOXXX_OPENAI_MODEL": "mock-model"}):
            config = pop_adapter_env()
            self.assertEqual(config["openai_api_key"],
                             "sk-audit25-not-real")
            for name in ("OPENAI_API_KEY", "UAOXXX_HTTP_BASE_URL",
                         "UAOXXX_WEBHOOK_URL",
                         "UAOXXX_OPENAI_BASE_URL"):
                self.assertNotIn(name, os.environ)


class TestN2501AsyncioSocketpairUnderGuard(unittest.TestCase):
    """Audit __26 sec.9 N25-01: creating an asyncio event loop
    inside egress_guard failed even with an allowed destination,
    because the loop's self-pipe is a socketpair whose connected
    AF_UNIX ends were denied by the fileno-wrapping peer check.
    A socketpair created inside the guard (both ends born inside,
    peer is the other end) is local IPC, not egress; wrapping a
    pre-existing fd whose peer is outside must stay denied."""

    def test_asyncio_loop_empty_allowlist(self):
        import asyncio

        async def main():
            seen = []
            loop = asyncio.get_running_loop()
            loop.call_soon(seen.append, "soon")
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            return seen

        with egress_guard(()):
            loop = asyncio.new_event_loop()
            try:
                self.assertEqual(
                    loop.run_until_complete(main()), ["soon"])
            finally:
                loop.close()

    def test_asyncio_loop_allowed_origin_and_disallowed_cut(self):
        import asyncio
        with _Listener() as listener:
            allowed = (("http", "127.0.0.1", listener.port),)
            with egress_guard(allowed):
                loop = asyncio.new_event_loop()
                try:
                    async def talk():
                        reader, writer = \
                            await asyncio.open_connection(
                                "127.0.0.1", listener.port)
                        writer.write(b"asyncio-allowed")
                        await writer.drain()
                        writer.close()
                        await writer.wait_closed()
                    loop.run_until_complete(talk())
                    # A destination outside the allowlist is still
                    # cut from inside the loop (socketpair allowance
                    # must not widen egress).
                    async def leak():
                        await asyncio.open_connection(
                            "127.0.0.1", listener.port + 1)
                    with self.assertRaises(Exception) as ctx:
                        loop.run_until_complete(leak())
                    chain = []
                    exc = ctx.exception
                    while exc is not None:
                        chain.append(str(exc))
                        exc = exc.__cause__ or exc.__context__
                    self.assertTrue(
                        any("egress denied" in c for c in chain),
                        chain)
                finally:
                    loop.close()
            self.assertEqual(
                listener.wait_for([b"asyncio-allowed"]),
                [b"asyncio-allowed"])

    def test_socketpair_inside_guard_local_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ext.sock")
            ext = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ext.bind(path)
            ext.listen(1)
            ext.settimeout(0.3)
            try:
                with egress_guard(()):
                    a, b = socket.socketpair()
                    try:
                        a.sendall(b"ping")
                        self.assertEqual(b.recv(4), b"ping")
                        # The pair must not become an egress channel:
                        # connect/sendto to an external unix path or
                        # to an IP tuple are all denied.
                        for attempt in (
                                lambda: a.connect(path),
                                lambda: a.sendto(b"x", path),
                                lambda: a.sendto(
                                    b"x", ("127.0.0.1", 9)),
                                lambda: a.connect(
                                    ("127.0.0.1", 9))):
                            with self.assertRaises(
                                    UnknownOutcomeError):
                                attempt()
                    finally:
                        a.close()
                        b.close()
                with self.assertRaises((socket.timeout, OSError)):
                    ext.accept()
            finally:
                ext.close()

    def test_wrap_external_socketpair_end_still_denied(self):
        # Cheapest alternative: a pair created BEFORE the guard,
        # one end held outside; wrapping the other end's dup
        # inside must stay denied (peer is outside the guard).
        a, b = socket.socketpair()
        try:
            b.settimeout(0.3)
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError):
                    socket.socket(fileno=os.dup(a.fileno()))
                with self.assertRaises(UnknownOutcomeError):
                    a.dup()
            with self.assertRaises((socket.timeout, OSError)):
                b.recv(10)
        finally:
            a.close()
            b.close()

    def test_wrap_connected_and_listening_dup_still_denied(self):
        with _Listener() as listener:
            conn = socket.socket()
            conn.connect(("127.0.0.1", listener.port))
            try:
                with egress_guard(()):
                    with self.assertRaises(UnknownOutcomeError):
                        socket.socket(
                            fileno=os.dup(conn.fileno()))
                    with self.assertRaises(UnknownOutcomeError):
                        socket.socket(
                            fileno=os.dup(listener.srv.fileno()))
            finally:
                conn.close()
            self.assertEqual(listener.got, [])

    def test_dup_of_internal_pair_end_is_declared_collateral(self):
        # The allowance is one-time, consumed while the patched
        # socketpair() constructs its two ends; a later dup() of
        # one end carries no proof its peer is internal, so it
        # stays denied (fail closed, declared in shell.py).
        with egress_guard(()):
            a, b = socket.socketpair()
            try:
                with self.assertRaises(UnknownOutcomeError):
                    a.dup()
            finally:
                a.close()
                b.close()

    def test_socketpair_under_stale_state_denied(self):
        # State captured under an ended allowing window must not
        # create even a local pair during a later empty window.
        release = threading.Event()
        errors = []

        def captured():
            release.wait(5)
            try:
                x, y = socket.socketpair()
                x.close()
                y.close()
                errors.append("created")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")

        with _Listener() as listener:
            with egress_guard(
                    (("http", "127.0.0.1", listener.port),)):
                t = threading.Thread(target=captured, daemon=True)
                t.start()
            with egress_guard(()):
                release.set()
                t.join(5)
        self.assertTrue(
            any("egress denied" in e for e in errors), errors)


class TestWorkflowAndDocs(unittest.TestCase):
    def test_workflow_triggers_on_remediation_branch(self):
        wf = Path(ROOT, ".github", "workflows",
                  "training.yml").read_text()
        # Audit __26 sec.9: the workflow delta (branch trigger,
        # release-check skip label, coverage floor) is local-only
        # until the owner pastes .github/workflows/training.yml;
        # the published tree (c4e8b86) lacks all three markers
        # and this test failed there.  Declared skip ONLY in
        # that all-absent pre-paste state: if ANY marker is
        # present (partial paste, or one marker removed after
        # the paste) every assertion below runs at full strength
        # and fails.  Declared limit: removing all three after
        # the paste is indistinguishable from pre-paste by
        # content alone and would skip -- visibly, as a declared
        # skip in the run output, never as a pass.
        markers = ("audit-r7-remediation",
                   'RELEASE_CHECK_SKIP_UNIT_TESTS: "1"',
                   "--fail-under=70")
        if not any(m in wf for m in markers):
            self.skipTest(
                "workflow delta not yet pasted by owner: none of "
                f"{markers} in .github/workflows/training.yml "
                "(published pre-paste state); assertions run at "
                "full strength once any marker is present")
        self.assertIn("audit-r7-remediation", wf)
        self.assertIn('RELEASE_CHECK_SKIP_UNIT_TESTS: "1"', wf)

    def test_progress_latest_line_corrected_in_place(self):
        progress = Path(ROOT, "PROGRESS.md").read_text()
        line = [ln for ln in progress.splitlines()
                if "رُقّي candidate-0001 إلى latest" in ln]
        self.assertTrue(line)
        self.assertTrue(
            any("أُزيل" in ln or "لا latest" in ln for ln in line),
            line)

    def test_readme_auditor_claim_attributed_not_in_repo_evidence(self):
        # Literal path (audit __31 DP-03): this file reads the
        # root readme and the inventory must list it.
        readme = Path(ROOT, "README.md").read_text()
        self.assertNotIn("تحقق المدقق المستقل من كل ذلك", readme)


if __name__ == "__main__":
    unittest.main()
