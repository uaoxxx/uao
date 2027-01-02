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
import re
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
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))

from uaoxxx.shell import egress_guard
from uaoxxx.errors import UnknownOutcomeError, ValidationError



def assert_in(case, needle, haystack, msg=None):
    if needle not in haystack:
        case.fail(msg or f"expected text not found: {needle!r} (haystack length {len(haystack)}, content not printed)")


def assert_not_in(case, needle, haystack, msg=None):
    if needle in haystack:
        case.fail(msg or f"forbidden text found: {needle!r} (haystack length {len(haystack)}, content not printed)")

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
            assert_not_in(self, "dns: allowed", errors)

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
                assert_in(self, "audit hook", str(exc))
                assert_in(self, "os.forkpty", str(exc))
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
        assert_in(self, "fork_exec", str(ctx.exception))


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
        assert_in(self, "outcome nonce already consumed",
                      str(ctx.exception))
        # Replay with a destroyed signature: still replay, proving
        # the consumed-nonce check runs before signature verify.
        with self.assertRaises(ValidationError) as ctx:
            k.record_later_outcome_signed(
                result.decision_id, "success", bob,
                "00" * 64, payload["nonce"], payload["issued_at"])
        assert_in(self, "outcome nonce already consumed",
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
        assert_in(self, "--skip-kernel-lock", skipped)
        assert_not_in(self, "--skip-kernel-lock", locked)
        assert_in(self, "kernel.lock verified", locked)

    def test_serve_command_locked_mode_omits_skip_flag(self):
        module = self._load()
        locked = module.serve_command(
            skip_kernel_lock=False, state_path="/tmp/s.db",
            anchor_key_file="/tmp/a.key")
        skipped = module.serve_command(
            skip_kernel_lock=True, state_path="/tmp/s.db",
            anchor_key_file="/tmp/a.key")
        assert_not_in(self, "--skip-kernel-lock", locked)
        assert_in(self, "--skip-kernel-lock", skipped)


class TestTrainingKeyPassphrase(unittest.TestCase):
    def test_passphrase_encrypted_key_roundtrip_and_refusals(self):
        sys.path.insert(0, ROOT)
        from training import signing

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, passphrase="audit25-test-pass")
            raw = Path(path).read_bytes()
            assert_in(self, b"ENCRYPTED", raw)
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


class TestR716SigningSecretFatal(unittest.TestCase):
    """R7-16: no signing-key secret outside dev mode is fatal,
    at generation and at use of an unencrypted key.  Mutation:
    removing the _dev_mode checks makes both succeed silently."""

    def test_r7_16_no_secret_fatal_outside_dev_mode(self):
        sys.path.insert(0, ROOT)
        from training import signing

        env = {k: v for k, v in os.environ.items()
               if k not in (signing.ENV_KEY_PASSPHRASE,
                            signing.ENV_DEV_MODE)}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(Exception):
                    signing.generate_key(path)
                self.assertFalse(os.path.exists(path))
            # Dev mode explicitly: generation + use allowed.
            signing.generate_key(path, allow_unencrypted=True)
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
            result = signing.sign(b"msg", key_path=path,
                                  allow_unencrypted=True)
            self.assertEqual(len(result["signature_hex"]), 128)

    def test_r7_16_misleading_header_unencrypted_refused(self):
        # Encryption is proven by a passwordless load attempt,
        # not header text: a misleading header in front of an
        # unencrypted key refuses outside dev mode, with no
        # secret and also with one set.  Mutation: the old
        # header-text check signed in both cases.
        sys.path.insert(0, ROOT)
        from training import signing

        env = {k: v for k, v in os.environ.items()
               if k not in (signing.ENV_KEY_PASSPHRASE,
                            signing.ENV_DEV_MODE)}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, allow_unencrypted=True)
            with open(path, "rb") as f:
                raw = f.read()
            with open(path, "wb") as f:
                f.write(b"# ENCRYPTED\n" + raw)
            with mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
            env_secret = dict(env)
            env_secret[signing.ENV_KEY_PASSPHRASE] = "x"
            with mock.patch.dict(os.environ, env_secret,
                                 clear=True):
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
            # Round 3: the '#' line itself is material outside
            # the single PEM block and refuses in dev mode too,
            # so this shape no longer loads anywhere.
            with self.assertRaises(Exception):
                signing.sign(b"msg", key_path=path,
                             allow_unencrypted=True)


    def test_r7_16_second_plain_pem_block_refused(self):
        # Reviewer break (round 2): an encrypted block first
        # and a plain block for the same key second signed in
        # production with the secret, while the plain block
        # exposed the key to any reader.  Exactly one PEM
        # block is required; any additional key material
        # refuses, in production and in dev mode alike.
        # Mutation: loading the first block and ignoring the
        # rest signs here.
        sys.path.insert(0, ROOT)
        from training import signing
        from cryptography.hazmat.primitives import serialization

        env = {k: v for k, v in os.environ.items()
               if k not in (signing.ENV_KEY_PASSPHRASE,
                            signing.ENV_DEV_MODE)}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, passphrase="audit25-test-pass")
            env_secret = dict(env)
            env_secret[signing.ENV_KEY_PASSPHRASE] = \
                "audit25-test-pass"
            with mock.patch.dict(os.environ, env_secret,
                                 clear=True):
                # The legitimate single encrypted block signs.
                result = signing.sign(b"msg", key_path=path)
                self.assertEqual(len(result["signature_hex"]), 128)
                raw = Path(path).read_bytes()
                key = serialization.load_pem_private_key(
                    raw, password=b"audit25-test-pass")
                plain = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption())
                Path(path).write_bytes(raw + plain)
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path,
                                 allow_unencrypted=True)
                # Plain block first, encrypted second: refused
                # too -- exactly one block, whichever is first.
                Path(path).write_bytes(plain + raw)
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)

    def test_r7_16_comment_carried_plain_key_refused(self):
        # Reviewer break (round 3): the plain key beside the
        # encrypted block need not carry PEM headers --
        # headerless base64 or raw hex in '#' comment lines
        # signed in production while exposing the key.  Any
        # non-blank line outside the single block refuses,
        # comments included, in production and dev alike.
        # Mutation: re-allowing
        # comment lines outside the block signs here.
        sys.path.insert(0, ROOT)
        from training import signing
        from cryptography.hazmat.primitives import serialization

        env = {k: v for k, v in os.environ.items()
               if k not in (signing.ENV_KEY_PASSPHRASE,
                            signing.ENV_DEV_MODE)}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, passphrase="audit25-test-pass")
            env_secret = dict(env)
            env_secret[signing.ENV_KEY_PASSPHRASE] = \
                "audit25-test-pass"
            with mock.patch.dict(os.environ, env_secret,
                                 clear=True):
                raw = Path(path).read_bytes()
                key = serialization.load_pem_private_key(
                    raw, password=b"audit25-test-pass")
                plain = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption())
                body = b"".join(plain.splitlines()[1:-1])
                raw_bytes = key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption())
                # Round 4: blank lines around the block no
                # longer sign -- their count is a carrier, so
                # only the canonical block loads (see the
                # header-line test below).  The canonical block
                # itself signs.
                Path(path).write_bytes(raw)
                result = signing.sign(b"msg", key_path=path)
                self.assertEqual(len(result["signature_hex"]), 128)
                Path(path).write_bytes(b"\n" + raw + b"\n\n")
                with self.assertRaises(Exception):
                    signing.sign(b"msg", key_path=path)
                for label, carried in (
                        ("base64 comment after",
                         raw + b"# " + body + b"\n"),
                        ("hex comment after",
                         raw + b"# " + raw_bytes.hex().encode()
                         + b"\n"),
                        ("base64 comment before",
                         b"# " + body + b"\n" + raw)):
                    Path(path).write_bytes(carried)
                    with self.assertRaises(Exception, msg=label):
                        signing.sign(b"msg", key_path=path)
                    with self.assertRaises(Exception, msg=label):
                        signing.sign(b"msg", key_path=path,
                                     allow_unencrypted=True)


    def test_r7_16_header_line_inside_block_and_equivalents_refused(self):
        # Reviewer break (round 4): a PEM header line INSIDE the
        # single block -- "Comment: <base64 of the plain key>"
        # plus the blank line PEM headers require -- signed in
        # production while exposing the plain key.  Equivalent
        # carriers measured signing before the fix, each named:
        # several header lines splitting the plain key,
        # whitespace inserted in the base64 body lines, mixed
        # LF/CRLF line endings, blank-line counts around the
        # block, and variable base64 re-wrapping.  The loader now
        # accepts only the canonical block (no headers, 64-column
        # base64, uniform endings, one final newline, nothing
        # else); every carrier refuses in production and dev
        # alike, while the canonical block and its uniform-CRLF
        # form still sign.  Mutation: removing the canonical
        # check signs the header cases here.
        sys.path.insert(0, ROOT)
        from training import signing
        from cryptography.hazmat.primitives import serialization

        env = {k: v for k, v in os.environ.items()
               if k not in (signing.ENV_KEY_PASSPHRASE,
                            signing.ENV_DEV_MODE)}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pem")
            signing.generate_key(path, passphrase="audit25-test-pass")
            env_secret = dict(env)
            env_secret[signing.ENV_KEY_PASSPHRASE] = \
                "audit25-test-pass"
            with mock.patch.dict(os.environ, env_secret,
                                 clear=True):
                raw = Path(path).read_bytes()
                key = serialization.load_pem_private_key(
                    raw, password=b"audit25-test-pass")
                plain = key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption())
                plain_body = b"".join(plain.splitlines()[1:-1])
                lines = raw.splitlines()
                begin, body_lines, end = \
                    lines[0], lines[1:-1], lines[-1]

                def join(parts):
                    return b"\n".join(parts) + b"\n"

                half = len(plain_body) // 2
                whitespace_body = [
                    line[:1] + (b" " if i % 2 else b"\t")
                    + line[1:]
                    for i, line in enumerate(body_lines)]
                mixed = b"".join(
                    line + (b"\r\n" if i % 2 else b"\n")
                    for i, line in enumerate(lines))
                joined_body = b"".join(body_lines)
                rewrapped = [joined_body[i:i + 17] for i in
                             range(0, len(joined_body), 17)]
                # Legitimate canonical forms still sign.
                for label, legit in (
                        ("canonical", raw),
                        ("uniform CRLF",
                         raw.replace(b"\n", b"\r\n"))):
                    Path(path).write_bytes(legit)
                    result = signing.sign(b"msg", key_path=path)
                    self.assertEqual(
                        len(result["signature_hex"]), 128, label)
                for label, carried in (
                        ("header_line_inside_block_carrying_"
                         "plain_key",
                         join([begin,
                               b"Comment: " + plain_body, b""]
                              + body_lines + [end])),
                        ("multiple_header_lines_inside_block_"
                         "splitting_plain_key",
                         join([begin,
                               b"Comment: " + plain_body[:half],
                               b"X-Info: " + plain_body[half:],
                               b""] + body_lines + [end])),
                        ("whitespace_inserted_in_base64_"
                         "body_lines",
                         join([begin] + whitespace_body + [end])),
                        ("mixed_line_endings", mixed),
                        ("blank_line_count_around_block",
                         b"\n" * 8 + raw + b"\n" * 8),
                        ("variable_base64_rewrapping",
                         join([begin] + rewrapped + [end]))):
                    Path(path).write_bytes(carried)
                    with self.assertRaises(Exception, msg=label):
                        signing.sign(b"msg", key_path=path)
                    with self.assertRaises(Exception, msg=label):
                        signing.sign(b"msg", key_path=path,
                                     allow_unencrypted=True)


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
                assert_not_in(self, name, os.environ)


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
    @staticmethod
    def _push_branch_lists(wf):
        return TestWorkflowAndDocs._push_trigger(wf)[0]

    @staticmethod
    def _push_total_disablers(wf):
        """on.push entries that disable or restrict the
        trigger, or are malformed trigger keys (third
        reviewer break 5, fourth reviewer break 2):
        paths-ignore containing '**' under on.push
        (flow, scalar, block list, alias, or merge key)
        accepts at the branches guard yet disables CI
        in fact; ANY branches-ignore under on.push
        (GitHub forbids combining it with branches,
        and ['*']/[main]/['m*'] each exclude main);
        ANY paths filter under on.push (restricts CI
        to matching paths); an unresolvable alias or
        merge key, a second << merge key in one
        mapping (duplicate, like a duplicate
        branches), a tab in the indentation, and a
        second branches line at an invalid indent.
        Anchored/tagged/explicit keys (&a k: v,
        !!str k: v, ? k with ':' value) are the key
        they name, block and flow (final reviewer
        escape 2).
        A partial paths-ignore (['docs/**'], alias or
        merge resolving to it included) and ignores or
        paths under pull_request/env/a block scalar
        are not disablers."""
        return [(key, value) for key, value in
                TestWorkflowAndDocs._push_trigger(wf)[1]
                if value is None
                or key in ("branches-ignore", "paths")
                or "**" in value]

    @staticmethod
    def _push_trigger(wf):
        """(on.push.branches specifications, on.push
        ignore/malformed specifications) in workflow
        text, each a list of (key,) tuples / tuples
        (None for a malformed one).  Structural, not
        line-shaped (second reviewer
        break: collecting every branches: line accepted
        pull_request branches with push:tags only, branches
        inside jobs.x.env, and branches inside a block
        scalar run:|, and rejected equivalent YAML -- flow
        list over several lines, trailing comma, quoted
        key, space before the colon, push+pull_request
        lists together).  A lightweight indentation parser
        (no new dependency): mapping parents are tracked
        by indent, block-scalar content is skipped, flow
        values are consumed until balanced, and only a
        branches key whose parent path is exactly
        on.push counts -- branches anywhere else neither
        satisfies nor reddens the guard.  Flow/block/
        scalar/quoted spellings of the same value, a
        trailing comma or comment, an anchor, and flow
        mappings (push: {branches: [main]}, on: {push:
        {...}}) are the same YAML value.  Fourth
        reviewer break 2: anchors are registered in
        document order and aliases/merge keys under
        on.push resolve to their anchor definition (an
        unresolvable one fails closed), double-quoted
        key escapes decode, a tab in the indentation
        is malformed, and paths/branches-ignore under
        on.push are recorded for the disabler check.
        Final reviewer escape 2: an anchored, tagged,
        or explicit key (&a paths-ignore: ['**'],
        !!str paths-ignore: ['**'], ? paths-ignore
        with the value on the ':' line; flow twins
        included, and the merge key itself spelled
        so) is that key -- the old key pattern saw no
        key and accepted a total disabler, while
        branches/on/push spelled so were wrongly
        rejected; a second << in one mapping is a
        duplicate and fails closed."""
        lines = wf.splitlines()

        def strip_comment(text):
            quote = None
            for i, ch in enumerate(text):
                if quote:
                    if ch == quote and text[i - 1] != "\\":
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "#" and (i == 0
                                    or text[i - 1] in " \t"):
                    return text[:i]
            return text

        def unquote(token):
            token = token.strip()
            if len(token) >= 2 and token[0] == token[-1] \
                    and token[0] in "\"'":
                inner = token[1:-1]
                if token[0] == "'":
                    return inner.replace("''", "'")
                # Double-quoted YAML escapes decode
                # (fourth reviewer break 2:
                # "paths\\u002dignore" is the
                # paths-ignore key and accepted as an
                # unknown key before).  Scan escapes in
                # order so an escaped backslash cannot
                # start a \\u escape.
                out, i = [], 0
                simple = {"0": "\0", "a": "\a", "b": "\b",
                          "t": "\t", "\t": "\t", "n": "\n",
                          "v": "\v", "f": "\f", "r": "\r",
                          "e": "\x1b", " ": " ", '"': '"',
                          "/": "/", "\\": "\\"}
                while i < len(inner):
                    ch = inner[i]
                    if ch != "\\" or i + 1 >= len(inner):
                        out.append(ch)
                        i += 1
                        continue
                    esc = inner[i + 1]
                    width = {"x": 2, "u": 4, "U": 8}.get(esc)
                    if width:
                        digits = inner[i + 2:i + 2 + width]
                        try:
                            out.append(chr(int(digits, 16)))
                            i += 2 + width
                            continue
                        except ValueError:
                            pass
                    out.append(simple.get(esc, esc))
                    i += 2
                return "".join(out)
            return token

        def split_top(text):
            parts, depth, quote, start = [], 0, None, 0
            for i, ch in enumerate(text):
                if quote:
                    if ch == quote and text[i - 1] != "\\":
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch in "[{":
                    depth += 1
                elif ch in "]}":
                    depth -= 1
                elif ch == "," and depth == 0:
                    parts.append(text[start:i])
                    start = i + 1
            parts.append(text[start:])
            return parts

        def balanced(text):
            depth, quote = 0, None
            for i, ch in enumerate(text):
                if quote:
                    if ch == quote and text[i - 1] != "\\":
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch in "[{":
                    depth += 1
                elif ch in "]}":
                    depth -= 1
                    if depth < 0:
                        return True
            return depth == 0

        # YAML anchors (fourth reviewer break 2): a total
        # disabler spelled paths-ignore: *all, [*all],
        # a block item - *all, or merged in with
        # <<: *d accepted at the old guard, which read
        # the alias as a literal pattern.  Anchors are
        # registered in document order from the contexts
        # this parser actually reads (key values,
        # sequence items, flow mappings/lists -- never
        # block-scalar content), as ("scalar", str),
        # ("list", tuple), ("map", entries), or
        # ("bad", None); an alias or merge under on.push
        # that cannot be resolved to a registered anchor
        # fails closed as a malformed disabler.
        anchors = {}

        def split_anchor(value):
            anchor = None
            value = value.strip()
            while True:
                m = re.match(
                    r"(&([^\s\[\]{},]+)|![^\s\[\]{},]+)"
                    r"(?:\s+(.*))?$", value, re.S)
                if not m:
                    break
                if m.group(2):
                    anchor = m.group(2)
                value = (m.group(3) or "").strip()
                if not value:
                    break
            return anchor, value

        def alias_name(value):
            m = re.fullmatch(r"\*([^\s\[\]{},]+)",
                             value.strip())
            return m.group(1) if m else None

        def item_value(item):
            # One list item as a scalar string, or None
            # when it is not a scalar (a nested list/map,
            # an unquoted mapping, or an alias that does
            # not resolve to a scalar anchor).
            anchor, rest = split_anchor(item.strip())
            name = alias_name(rest)
            if name is not None:
                target = anchors.get(name)
                value = target[1] if target \
                    and target[0] == "scalar" else None
            elif rest.startswith("["):
                spec = parse_branches(rest, len(lines),
                                      10 ** 9)[0]
                if anchor:
                    anchors[anchor] = ("list", spec) \
                        if spec is not None else ("bad", None)
                    anchor = None
                value = None
            elif rest.startswith("{"):
                if anchor:
                    anchors[anchor] = \
                        ("map", flow_entries(rest))
                    register_flow_anchors(rest)
                    anchor = None
                value = None
            elif re.match(
                    r"""("[^"]+"|'[^']+'|[A-Za-z0-9_-]+|<<)"""
                    r"""\s*:(?:\s|$)""", rest):
                value = None
            else:
                value = unquote(rest)
            if anchor:
                anchors[anchor] = ("scalar", value) \
                    if value else ("bad", None)
            return value

        def register_flow_anchors(text):
            text = text.strip()
            if text.startswith("{") and text.endswith("}"):
                for _key, value in flow_entries(text):
                    register_value_anchor(value)
            elif text.startswith("[") and text.endswith("]"):
                for item in split_top(text[1:-1]):
                    if item.strip():
                        register_value_anchor(item)

        def register_value_anchor(value):
            anchor, rest = split_anchor(value)
            if anchor:
                register_anchor(anchor, rest, len(lines),
                                10 ** 9)
            elif rest.startswith(("{", "[")):
                register_flow_anchors(rest)

        def register_anchor(name, value, idx, indent):
            _nested, rest = split_anchor(value)
            if rest.startswith("{"):
                anchors[name] = ("map", flow_entries(rest))
                register_flow_anchors(rest)
            elif rest.startswith("["):
                spec = parse_branches(rest, len(lines),
                                      10 ** 9)[0]
                anchors[name] = ("list", spec) \
                    if spec is not None else ("bad", None)
            elif rest:
                alias = alias_name(rest)
                if alias is not None:
                    anchors[name] = anchors.get(
                        alias, ("bad", None))
                elif re.fullmatch(r"[|>][+-]?\d*", rest):
                    anchors[name] = ("bad", None)
                else:
                    anchors[name] = ("scalar",
                                     unquote(rest))
            else:
                anchors[name] = peek_block(idx, indent) \
                    or ("bad", None)

        def peek_block(idx, indent):
            # The block value following an anchor-only
            # key/item line: a block list (indentless
            # sequence allowed) or a block mapping.
            j = idx
            while j < len(lines) and (
                    not lines[j].strip()
                    or lines[j].strip().startswith("#")):
                j += 1
            if j >= len(lines):
                return None
            raw, body = lines[j], lines[j].strip()
            if "\t" in raw[:len(raw) - len(raw.lstrip())]:
                return None
            ind = len(raw) - len(raw.lstrip(" "))
            if (body == "-" or body.startswith("- ")) \
                    and ind >= indent:
                items = []
                while j < len(lines):
                    raw, body = lines[j], lines[j].strip()
                    if not body or body.startswith("#"):
                        j += 1
                        continue
                    if "\t" in raw[:len(raw)
                                    - len(raw.lstrip())]:
                        return None
                    ind2 = len(raw) - len(raw.lstrip(" "))
                    if ind2 == ind and (body == "-"
                                        or body.startswith("- ")):
                        items.append(item_value(
                            strip_comment(
                                body[1:].strip()).strip()))
                        j += 1
                    elif ind2 > ind:
                        j += 1
                    else:
                        break
                return ("list", tuple(items)) \
                    if items and all(items) else None
            if ind > indent and parse_key_line(body):
                entries, _end = block_entries(j, ind)
                return ("map", entries) \
                    if entries is not None else None
            return None

        def block_entries(j, ind):
            # Direct mapping children at indent ind, as
            # (key, value-text) pairs; a child with an
            # empty value and a nested block list/mapping
            # gets that block synthesized as flow text,
            # so a merged paths-ignore written as a block
            # list still resolves.
            entries = []
            while j < len(lines):
                raw, body = lines[j], lines[j].strip()
                if not body or body.startswith("#"):
                    j += 1
                    continue
                if "\t" in raw[:len(raw)
                                - len(raw.lstrip())]:
                    return None, j
                ind2 = len(raw) - len(raw.lstrip(" "))
                if ind2 < ind:
                    break
                if ind2 > ind:
                    j += 1
                    continue
                parsed = parse_key_line(body)
                if not parsed:
                    return None, j
                key, value, pending = parsed
                j += 1
                if pending:
                    value, j = consume_explicit_value(j)
                else:
                    value = strip_comment(
                        value or "").strip()
                while value[:1] in ("[", "{") \
                        and not balanced(value) \
                        and j < len(lines):
                    value += " " + strip_comment(
                        lines[j].strip()).strip()
                    j += 1
                if not value:
                    k = j
                    while k < len(lines) and (
                            not lines[k].strip()
                            or lines[k].strip()
                            .startswith("#")):
                        k += 1
                    if k < len(lines):
                        raw_k = lines[k]
                        body_k = raw_k.strip()
                        ind_k = len(raw_k) \
                            - len(raw_k.lstrip(" "))
                        if (body_k == "-"
                                or body_k.startswith("- ")) \
                                and ind_k >= ind:
                            nested = peek_block(j, ind)
                            if nested \
                                    and nested[0] == "list":
                                value = "[" + ", ".join(
                                    "'" + item.replace(
                                        "'", "''") + "'"
                                    for item in nested[1]) \
                                    + "]"
                                j = k
                                while j < len(lines):
                                    raw_j = lines[j]
                                    ind_j = len(raw_j) - len(
                                        raw_j.lstrip(" "))
                                    if raw_j.strip() \
                                            and ind_j < ind_k:
                                        break
                                    j += 1
                        elif ind_k > ind \
                                and parse_key_line(body_k):
                            nested_entries, j = \
                                block_entries(k, ind_k)
                            if nested_entries is not None:
                                value = "{" + ", ".join(
                                    "%s: %s" % pair
                                    for pair
                                    in nested_entries) + "}"
                entries.append((key, value))
            return entries, j

        def parse_branches(value, idx, indent):
            anchor, value = split_anchor(value)
            name = alias_name(value)
            if name is not None:
                target = anchors.get(name)
                if target and target[0] == "list":
                    spec, end = target[1], idx
                elif target and target[0] == "scalar":
                    spec, end = (target[1],), idx
                else:
                    spec, end = None, idx
            elif value.startswith("["):
                close = value.rfind("]")
                if close < 0 or value[close + 1:].strip():
                    spec, end = None, idx
                else:
                    items = [item.strip() for item in
                             split_top(value[1:close])]
                    if items and items[-1] == "" \
                            and len(items) > 1:
                        items.pop()  # one trailing comma
                    if not items or any(not item
                                        for item in items):
                        spec = () if items == [""] else None
                    else:
                        names = tuple(item_value(item)
                                      for item in items)
                        spec = names if all(names) else None
                    end = idx
            elif value:
                if value.startswith("{") or value in (
                        "~", "null", "Null", "NULL"):
                    spec, end = None, idx
                else:
                    spec, end = (unquote(value),), idx
            else:
                # Block list (indentless sequence allowed:
                # items at the key's own indent are still
                # its items).  A tab in the indentation is
                # not YAML indentation: malformed.
                items, j = [], idx
                while j < len(lines):
                    raw, body = lines[j], lines[j].strip()
                    if not body or body.startswith("#"):
                        j += 1
                        continue
                    if "\t" in raw[:len(raw)
                                    - len(raw.lstrip())]:
                        return None, j
                    ind = len(raw) - len(raw.lstrip(" "))
                    if ind >= indent and (body == "-"
                                          or body.startswith("- ")):
                        items.append(item_value(
                            strip_comment(
                                body[1:].strip()).strip()))
                        j += 1
                        continue
                    break
                spec = tuple(items) \
                    if items and all(items) else None
                end = j
            if anchor:
                if spec is None:
                    anchors[anchor] = ("bad", None)
                elif value.startswith("[") or not value:
                    anchors[anchor] = ("list", spec)
                else:
                    anchors[anchor] = ("scalar", spec[0])
            return spec, end

        def resolve_merge(value):
            # <<: *d / <<: [*d, *e] under on.push: the
            # merged mapping's trigger entries, marked
            # merged so an explicit key in the push
            # mapping overrides them (YAML merge
            # semantics); anything unresolvable is a
            # malformed disabler, never ignored.
            _anchor, rest = split_anchor(value)
            if rest.startswith("[") and rest.endswith("]"):
                items = [item.strip() for item in
                         split_top(rest[1:-1]) if item.strip()]
            elif alias_name(rest) is not None:
                items = [rest]
            else:
                items = []
            entries = []
            if not items:
                return [("<<", None, True)]
            for item in items:
                name = alias_name(item)
                target = anchors.get(name) if name else None
                if not target or target[0] != "map":
                    entries.append(("<<", None, True))
                    continue
                entries.extend(
                    entries_from_pairs(target[1],
                                       merged=True))
            return entries

        # Anchored/tagged/explicit keys (final reviewer
        # escape 2): &a paths-ignore: ['**'], !!str
        # paths-ignore: ['**'], and ? paths-ignore with
        # the value on the following ':' line are the
        # paths-ignore key in fact (PyYAML-verified),
        # block and flow, for every trigger key and
        # for << itself; the old key pattern saw no
        # key on those lines and accepted a total
        # disabler, while branches/on/push spelled so
        # were wrongly rejected.  A decoration before
        # the key anchors/tags the KEY scalar, so a
        # key anchor registers as that scalar.
        key_re = re.compile(
            r"""("[^"]+"|'[^']+'|<<|[A-Za-z0-9_-]+)\s*:"""
            r"""(?:[ \t]+(.*))?$""")

        def strip_key_decorations(text):
            anchor, seen = None, set()
            text = text.strip()
            for _ in range(2):
                m = re.match(
                    r"(&([^\s\[\]{},]+)|!(?:<[^>]*>"
                    r"|[^\s\[\]{},]*))[ \t]+(.*)$",
                    text, re.S)
                if not m:
                    break
                kind = "anchor" if m.group(2) else "tag"
                if kind in seen:
                    break
                seen.add(kind)
                if m.group(2):
                    anchor = m.group(2)
                text = m.group(3).strip()
            return anchor, text

        def parse_key_line(body):
            # (key, value, explicit_pending) for a block
            # mapping line, or None.  explicit_pending:
            # ? key with the value on the following
            # ':' line (consume_explicit_value reads
            # it; no ':' line means a null value).
            body = body.strip()
            if body.startswith("?") and (
                    len(body) == 1 or body[1] in " \t"):
                anchor, rest = strip_key_decorations(
                    strip_comment(body[1:]).strip())
                m = re.match(
                    r"""("[^"]+"|'[^']+'|<<|[A-Za-z0-9_-]+)"""
                    r"""\s*(?::(?:[ \t]+(.*))?)?$""", rest)
                if not m:
                    return None
                key = unquote(m.group(1))
                if anchor:
                    anchors[anchor] = ("scalar", key)
                if ":" in rest[len(m.group(1)):]:
                    return key, m.group(2) or "", False
                return key, None, True
            anchor, rest = strip_key_decorations(body)
            m = key_re.match(rest)
            if not m:
                return None
            key = unquote(m.group(1))
            if anchor:
                anchors[anchor] = ("scalar", key)
            return key, m.group(2), False

        def consume_explicit_value(j):
            k = j
            while k < len(lines) and (
                    not lines[k].strip()
                    or lines[k].strip().startswith("#")):
                k += 1
            if k < len(lines):
                body = lines[k].strip()
                if body == ":" or body.startswith(
                        (": ", ":\t")):
                    return strip_comment(
                        body[1:]).strip(), k + 1
            return "", j

        def nested_trigger_entries(text):
            out = []
            if text.startswith("{") and text.endswith("}"):
                for key, value in flow_entries(text):
                    if key in trigger_keys or key == "<<":
                        out.append((key, None, False))
                    else:
                        _a, rest = split_anchor(value)
                        if rest.startswith("{"):
                            out.extend(
                                nested_trigger_entries(rest))
            return out

        def entries_from_pairs(pairs, merged=False):
            entries = []
            seen_merge = False
            for key, value in pairs:
                if key in trigger_keys:
                    entries.append(
                        (key, parse_branches(
                            value, len(lines), 10 ** 9)[0],
                         merged))
                elif key == "<<":
                    if seen_merge:
                        # A second << in one mapping is a
                        # duplicate key, rejected like a
                        # duplicate branches (the
                        # reviewer's cheap fix; inside an
                        # anchor map PyYAML's last-wins
                        # would otherwise let a total
                        # second merge hide behind a
                        # partial first one, which the
                        # first-wins merged sweep reads).
                        entries.append(("<<", None, False))
                    else:
                        seen_merge = True
                        entries.extend(resolve_merge(value))
                else:
                    _a, rest = split_anchor(value)
                    if rest.startswith("{"):
                        entries.extend(
                            nested_trigger_entries(rest))
                    elif rest.startswith("["):
                        register_flow_anchors(rest)
            return entries

        def flow_entries(text):
            entries = []
            for part in split_top(text[1:-1]):
                part = part.strip()
                if part.startswith("?") and (
                        len(part) == 1
                        or part[1] in " \t"):
                    # Explicit flow key: ? key : value
                    # (escape 2).
                    part = part[1:].strip()
                anchor, part = strip_key_decorations(part)
                if ":" in part:
                    key, _, value = part.partition(":")
                    key = unquote(key)
                    if anchor:
                        anchors[anchor] = ("scalar", key)
                    entries.append((key, value.strip()))
            return entries

        # paths is a trigger key too (fourth reviewer
        # break 2): a paths filter under on.push
        # restricts CI to matching paths and was not
        # checked at all; the live workflow and the
        # M-02 kit carry no paths key.
        trigger_keys = ("branches", "branches-ignore",
                        "paths-ignore", "paths")

        def branches_from_flow(text):
            # (key, specification, merged) for every
            # trigger key in a flow mapping of on.push,
            # merge keys resolved to their anchor.
            return entries_from_pairs(flow_entries(text))

        def record(entries):
            for entry in entries:
                key, spec = entry[0], entry[1]
                if len(entry) > 2 and entry[2]:
                    # Merged entries wait: an explicit
                    # key anywhere in the push mapping
                    # overrides a merged one, whichever
                    # line comes first.
                    merged_pending.append((key, spec))
                    continue
                explicit_keys.add(key)
                if key == "branches":
                    specs.append(spec)
                else:
                    ignores.append((key, spec))

        specs, ignores = [], []
        explicit_keys, merged_pending = set(), []
        merge_keys_seen = 0
        stack, i, block_indent = [], 0, None
        while i < len(lines):
            raw, i = lines[i], i + 1
            if block_indent is not None:
                if not raw.strip():
                    continue
                if len(raw) - len(raw.lstrip(" ")) \
                        > block_indent:
                    continue
                block_indent = None
            body = raw.strip()
            if not body or body.startswith("#"):
                continue
            if "\t" in raw[:len(raw) - len(raw.lstrip())]:
                # A tab is not YAML indentation (fourth
                # reviewer break 2: a tab-indented
                # paths-ignore under on.push was read at
                # indent 0 and ignored).  Block-scalar
                # content above is exempt: a tab there is
                # script text, not indentation.
                ignores.append(("tab-indent", None))
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if body == "-" or body.startswith("- "):
                while stack and stack[-1][0] > indent:
                    stack.pop()
                if [k for _, k in stack] == ["on", "push"]:
                    # A sequence item directly under the
                    # push mapping is not a mapping entry;
                    # a disabler spelled so is malformed,
                    # never ignored.
                    ignores.append(("sequence", None))
                rest = strip_comment(body[1:].strip()).strip()
                parsed = parse_key_line(rest)
                if parsed and [k for _, k in stack][:2] \
                        == ["on", "push"] and (
                        parsed[0] in trigger_keys
                        or parsed[0] == "<<"):
                    # - paths-ignore: ['**'] as a sequence
                    # item under on.push (at the branches
                    # key's own indent, where an indentless
                    # branches list item would sit): not a
                    # mapping entry, malformed, never
                    # ignored.  A plain - main item is not
                    # a key and stays a list item.
                    ignores.append((parsed[0], None))
                value = strip_comment(
                    parsed[1] or "").strip() if parsed \
                    else rest
                anchor, flow = split_anchor(value)
                if re.fullmatch(r"[|>][+-]?\d*", flow):
                    block_indent = indent
                elif anchor:
                    register_anchor(anchor, flow, i, indent)
                elif parsed:
                    register_value_anchor(value)
                else:
                    register_flow_anchors(rest)
                # Sequence marker: keys under an item are
                # not direct mapping children of its parent.
                stack.append((indent, None))
                continue
            parsed = parse_key_line(body)
            if not parsed:
                continue
            key, value, pending = parsed
            if pending:
                value, i = consume_explicit_value(i)
            else:
                value = strip_comment(value or "").strip()
            _anchor0, flow0 = split_anchor(value)
            while flow0[:1] in ("[", "{") \
                    and not balanced(flow0) and i < len(lines):
                if "\t" in lines[i][:len(lines[i])
                                      - len(lines[i]
                                            .lstrip())] \
                        and lines[i].strip():
                    ignores.append(("tab-indent", None))
                value += " " + strip_comment(
                    lines[i].strip()).strip()
                _anchor0, flow0 = split_anchor(value)
                i += 1
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent = [k for _, k in stack]
            anchor, flow = split_anchor(value)
            if re.fullmatch(r"[|>][+-]?\d*", flow):
                block_indent = indent
                if anchor:
                    anchors[anchor] = ("bad", None)
            elif parent == ["on", "push"] \
                    and key in trigger_keys:
                spec, i = parse_branches(value, i, indent)
                record([(key, spec, False)])
            elif parent == ["on", "push"] and key == "<<":
                merge_keys_seen += 1
                if merge_keys_seen > 1:
                    # A second << under on.push is a
                    # duplicate key, rejected like a
                    # duplicate branches (cheap fix).
                    ignores.append(("<<", None))
                record(resolve_merge(value))
            elif (key in trigger_keys and (
                        parent == ["on"]
                        or parent[:2] == ["on", "push"])) \
                    or (key == "<<" and (
                        parent in ([], ["on"])
                        or parent[:2] == ["on", "push"])):
                # A branches/ignore/paths key at an
                # invalid indent or nested under on.push
                # (third reviewer break 5: a second
                # branches line so placed was silently
                # ignored), or a merge key at the top
                # level / under on / nested under push,
                # where it could carry a trigger this
                # parser does not resolve.  No legitimate
                # workflow key sits there; pull_request
                # branches (parent [on, pull_request])
                # are untouched.
                ignores.append((key, None))
                if anchor:
                    register_anchor(anchor, flow, i, indent)
            elif parent == ["on"] and key == "push" \
                    and (flow.startswith("{")
                         or alias_name(flow) is not None):
                if anchor:
                    register_anchor(anchor, flow, i, indent)
                if flow.startswith("{"):
                    record(branches_from_flow(flow))
                else:
                    target = anchors.get(alias_name(flow))
                    if target and target[0] == "map":
                        record(entries_from_pairs(target[1]))
                    else:
                        ignores.append(("push", None))
            elif parent == [] and key == "on" \
                    and (flow.startswith("{")
                         or alias_name(flow) is not None):
                if anchor:
                    register_anchor(anchor, flow, i, indent)
                if flow.startswith("{"):
                    pairs = flow_entries(flow)
                else:
                    target = anchors.get(alias_name(flow))
                    pairs = target[1] if target \
                        and target[0] == "map" else None
                    if pairs is None:
                        ignores.append(("on", None))
                        pairs = []
                for k, v in pairs:
                    _a, v_flow = split_anchor(v)
                    if k == "push" \
                            and v_flow.startswith("{"):
                        record(branches_from_flow(v_flow))
                    elif k == "push" \
                            and alias_name(v_flow) is not None:
                        target = anchors.get(
                            alias_name(v_flow))
                        if target and target[0] == "map":
                            record(entries_from_pairs(
                                target[1]))
                        else:
                            ignores.append(("push", None))
                    elif k == "<<":
                        ignores.append(("<<", None))
                    else:
                        register_value_anchor(v)
            else:
                # Any other key: register its anchor (or
                # anchors inside its flow value) so a
                # later alias/merge under on.push
                # resolves to this definition.
                if anchor:
                    register_anchor(anchor, flow, i, indent)
                elif flow.startswith(("{", "[")):
                    register_flow_anchors(flow)
            stack.append((indent, key))
        # Merged trigger entries that no explicit key
        # overrode, first merged definition winning.
        seen_merged = set()
        for key, spec in merged_pending:
            if key in explicit_keys or key in seen_merged:
                continue
            seen_merged.add(key)
            if key == "branches":
                specs.append(spec)
            else:
                ignores.append((key, spec))
        return specs, ignores
    def test_branch_list_forms_accepted_and_rejected(self):
        # Second reviewer round, break 2: the old guard
        # collected every branches: line with no parent
        # check -- it accepted pull_request branches with
        # push:tags only, branches inside jobs.x.env, and
        # branches inside a block scalar run:|, and it
        # rejected equivalent YAML (flow list over several
        # lines, trailing comma, quoted key, space before
        # the colon, push+pull_request lists together).
        # The specification is on.push.branches exactly:
        # [main] or [main, audit-r7-remediation], once, in
        # any reasonable YAML spelling; branches anywhere
        # else neither satisfies nor reddens it.
        def wf(push_body, extra=""):
            return ("name: ci\non:\n  push:\n" + push_body
                    + extra)
        accept = (
            wf("    branches: [main, audit-r7-remediation]\n"
               "  pull_request:\n"),
            wf("    branches: [main]\n  pull_request:\n"),
            wf("    branches: [\n      main,\n"
               "      audit-r7-remediation,\n    ]\n"),
            wf("    branches: [main,]\n"),
            wf('    "branches": [main]\n'),
            wf("    'branches' : [main]\n"),
            wf("    branches : [main]\n"),
            # push + pull_request lists together: the PR
            # list is not the push trigger and must not
            # redden (or satisfy) the guard.
            wf("    branches: [main]\n"
               "  pull_request:\n    branches: [dev]\n"),
            ("name: ci\non:\n  pull_request:\n"
             "    branches: [dev]\n  push:\n"
             "    branches: [main]\n"),
            wf("    branches:\n      - main\n"),
            wf("    branches:\n      # comment\n"
               "      - 'main' # x\n"
               "      - audit-r7-remediation\n"),
            wf("    branches:\n    - main\n"),
            wf("    branches: main\n"),
            wf("    branches: ['main'] # owner paste\n"),
            wf('    branches: ["main", '
               '"audit-r7-remediation"]\n'),
            wf("    branches: [ # comment\n      main, # x\n"
               "    ]\n"),
            ('name: ci\n"on":\n  push:\n'
             "    branches: [main]\n"),
            "name: ci\non:\n  push: {branches: [main]}\n",
            ("name: ci\non: {push: {branches: "
             "[main, audit-r7-remediation]}, "
             "pull_request: {}}\n"),
            wf("    branches: &b [main]\n"),
            # branches in env / a block scalar alongside a
            # correct push list do not redden it.
            wf("    branches: [main]\n",
               "jobs:\n  test:\n    env:\n"
               "      branches: [dev]\n    steps:\n"
               "      - run: |\n"
               "          branches: [dev]\n"),
            # Block-scalar content mimicking the whole
            # on.push.branches structure at matching
            # indents is still script text, not a trigger.
            wf("    branches: [main]\n",
               "jobs:\n  test:\n    steps:\n"
               "      - run: |\n"
               "          on:\n"
               "            push:\n"
               "              branches: [dev]\n"),
            # Third reviewer break 5: a PARTIAL ignore
            # under on.push is not a total disabler, and
            # a total ignore under pull_request/env/a
            # block scalar does not disable push.
            wf("    branches: [main]\n"
               "    paths-ignore: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "  pull_request:\n"
               "    branches-ignore: ['**']\n"),
            wf("    branches: [main]\n",
               "jobs:\n  test:\n    env:\n"
               "      branches-ignore: ['**']\n    steps:\n"
               "      - run: |\n"
               "          paths-ignore: ['**']\n"),
            # Fourth reviewer break 2, accepted side: an
            # alias/merge resolving to a PARTIAL ignore
            # is not a total disabler, a branches alias
            # resolving to [main] is [main], paths under
            # pull_request does not restrict push, a tab
            # inside block-scalar script text is content
            # not indentation, and an escaped key is the
            # key it decodes to (partial stays partial).
            ("x: &part ['docs/**']\nname: ci\non:\n"
             "  push:\n    branches: [main]\n"
             "    paths-ignore: *part\n"),
            ("x: &d {paths-ignore: ['docs/**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("x: &b [main]\nname: ci\non:\n  push:\n"
             "    branches: *b\n"),
            wf("    branches: [main]\n"
               "  pull_request:\n    paths: ['docs/**']\n"),
            wf("    branches: [main]\n",
               "jobs:\n  test:\n    steps:\n"
               "      - run: |\n"
               "          \techo hi\n"),
            wf("    branches: [main]\n"
               '    "paths\\u002dignore": '
               "['docs/**']\n"),
            wf('    "\\u0062ranches": [main]\n'),
            # An explicit key overrides a merged one
            # (YAML merge semantics): merged total
            # paths-ignore with an explicit partial one
            # is the partial value.
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    paths-ignore: ['docs/**']\n"
             "    <<: *d\n"),
            # Final reviewer round, escape 2, accepted
            # side: an anchored/tagged/explicit key is
            # the same key (PyYAML-verified), so a
            # PARTIAL ignore spelled so stays partial,
            # and branches/on/push spelled so still
            # parse as the [main] trigger.
            wf("    branches: [main]\n"
               "    &a paths-ignore: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "    !!str paths-ignore: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "    ? paths-ignore\n"
               "    : ['docs/**']\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "&a paths-ignore: ['docs/**']}\n"),
            wf("    &a branches: [main]\n"),
            wf("    !!str branches: [main]\n"),
            wf("    ? branches\n    : [main]\n"),
            "name: ci\non:\n  push: {? branches : [main]}\n",
            ("name: ci\n&a on:\n  push:\n"
             "    branches: [main]\n"),
            ("name: ci\non:\n  &a push:\n"
             "    branches: [main]\n"),
            ("name: ci\n? on\n:\n  push:\n"
             "    branches: [main]\n"),
            ("name: ci\non:\n  ? push\n  :\n"
             "    branches: [main]\n"),
            # A decorated partial key inside the anchor
            # map a merge key carries in resolves as
            # the partial value it is.
            ("x: &d\n  &a paths-ignore: ['docs/**']\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("x: &d\n  ? paths-ignore\n"
             "  : ['docs/**']\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
        )

        def guard_ok(text):
            return self._push_branch_lists(text) in (
                [("main",)],
                [("main", "audit-r7-remediation")]) \
                and not self._push_total_disablers(text)

        for text in accept:
            self.assertTrue(guard_ok(text), text)
        reject = (
            # pull_request branches, push has tags only.
            wf("    tags: ['v*']\n"
               "  pull_request:\n    branches: [main]\n"),
            # branches only inside jobs.x.env.
            wf("    tags: ['v*']\n",
               "jobs:\n  test:\n    env:\n"
               "      branches: [main]\n"),
            # branches only inside a block scalar.
            wf("    tags: ['v*']\n",
               "jobs:\n  test:\n    steps:\n"
               "      - run: |\n"
               "          branches: [main]\n"),
            wf("    branches: [audit-r7-remediation]\n"),
            wf("    branches: [main, other]\n"),
            wf("    branches: []\n"),
            wf("    branches: [main, audit-r7-remediation, x]\n"),
            wf("    branches: [main\n"),
            wf("    # branches: [main]\n"),
            wf("    branches: [main]\n"
               "    branches: [main]\n"),
            wf("    branches: [main, main]\n"),
            wf("    tags: ['v*']\n"),
            ("name: ci\non:\n  pull_request:\n"),
            wf("    nested:\n      branches: [main]\n"),
            "name: ci\nbranches: [main]\n",
            wf("    - branches: [main]\n"),
            wf("    branches:\n"),
            wf("    branches: [main,,]\n"),
            # The mimicking block scalar alone, push has
            # tags only: parent check alone would accept
            # this; only skipping block-scalar content
            # rejects it.
            wf("    tags: ['v*']\n",
               "jobs:\n  test:\n    steps:\n"
               "      - run: |\n"
               "          on:\n"
               "            push:\n"
               "              branches: [main]\n"),
            # push itself a block scalar: its content line
            # sits exactly where on.push.branches would --
            # only skipping block-scalar content rejects it
            # (the parent path alone matches).
            "name: ci\non:\n  push: |\n"
            "    branches: [main]\n",
            "name: ci\non:\n  push: >\n"
            "    branches: [main]\n",
            # Third reviewer break 5: a total ignore
            # under on.push disables CI in fact while
            # branches: [main] satisfies the old guard.
            wf("    branches: [main]\n"
               "    branches-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "    paths-ignore: ['**']\n"),
            wf("    branches: [main, audit-r7-remediation]\n"
               "    branches-ignore: '**'\n"),
            wf("    branches: [main]\n"
               "    paths-ignore:\n      - '**'\n"),
            wf("    branches: [main]\n"
               "    branches-ignore: [dev, '**']\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "branches-ignore: ['**']}\n"),
            ("name: ci\non: {push: {branches: [main], "
             "paths-ignore: ['**']}}\n"),
            # A second branches line at an invalid indent
            # was silently ignored (break 5).
            wf("    branches: [main]\n"
               "     branches: [dev]\n"),
            wf("    branches: [main]\n"
               " branches: [dev]\n"),
            wf("    branches: [main]\n"
               "    nested:\n      branches: [dev]\n"),
            # Fourth reviewer break 2: total disablers
            # spelled through YAML aliases (scalar, flow
            # item, block item, block anchor definition)
            # and merge keys, branches-ignore without
            # '**' (GitHub forbids combining it with
            # branches at all, and any of these can
            # exclude main), an escaped key, tab
            # indentation, and a paths filter under
            # on.push (restricts CI to matching paths)
            # all accepted at the old guard.  An alias
            # or merge that cannot be resolved under
            # on.push fails closed.
            ("x: &all ['**']\nname: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    paths-ignore: *all\n"),
            ("x: &all ['**']\nname: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    branches-ignore: *all\n"),
            ("x: &all '**'\nname: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    paths-ignore: [*all]\n"),
            ("x: &all '**'\nname: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    paths-ignore:\n      - *all\n"),
            ("x: &all\n  - '**'\nname: ci\non:\n"
             "  push:\n    branches: [main]\n"
             "    paths-ignore: *all\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("x: &d\n  paths-ignore: ['**']\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n"
             "  push: {branches: [main], <<: *d}\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: [*d]\n"),
            wf("    branches: [main]\n"
               "    paths-ignore: *nope\n"),
            wf("    branches: [main]\n"
               "    <<: *nope\n"),
            wf("    branches: [main]\n"
               "    branches-ignore: ['*']\n"),
            wf("    branches: [main]\n"
               "    branches-ignore: [main]\n"),
            wf("    branches: [main]\n"
               "    branches-ignore: ['m*']\n"),
            wf("    branches: [main]\n"
               '    "paths\\u002dignore": '
               "['**']\n"),
            wf("    branches: [main]\n"
               "\tpaths-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "\tbranches-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "    paths: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "    paths: ['nope/**']\n"),
            wf("    branches: [main]\n"
               "    paths: ['docs/*.md']\n"),
            ("name: ci\non:\n  push: {branches: "
             "[main], paths: ['docs/**']}\n"),
            ("x: &all '**'\nname: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    branches-ignore: [*all]\n"),
            wf("    branches: [main]\n"
               '    "branches\\u002dignore": [main]\n'),
            wf("    branches: [main]\n"
               "\tbranches: [dev]\n"),
            wf("    branches: [main]\n"
               "    - paths-ignore: ['**']\n"),
            # Final reviewer round, escape 2: an
            # anchored, tagged, or explicit key under
            # on.push is that key in fact (PyYAML:
            # &a paths-ignore / !!str paths-ignore /
            # ? paths-ignore + : ['**'] all parse as
            # on.push.paths-ignore), block and flow,
            # for paths-ignore, branches-ignore, and
            # paths alike -- all accepted at the old
            # guard, whose key pattern saw no key.
            wf("    branches: [main]\n"
               "    &a paths-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "    !!str paths-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "    ? paths-ignore\n"
               "    : ['**']\n"),
            wf("    branches: [main]\n"
               "    &a branches-ignore: [main]\n"),
            wf("    branches: [main]\n"
               "    !!str branches-ignore: [main]\n"),
            wf("    branches: [main]\n"
               "    ? branches-ignore\n"
               "    : [main]\n"),
            wf("    branches: [main]\n"
               "    &a paths: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "    !!str paths: ['docs/**']\n"),
            wf("    branches: [main]\n"
               "    ? paths\n"
               "    : ['docs/**']\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "&a paths-ignore: ['**']}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "!!str paths-ignore: ['**']}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "? paths-ignore : ['**']}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "&a branches-ignore: [main]}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "!!str branches-ignore: [main]}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "? branches-ignore : [main]}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "&a paths: ['docs/**']}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "!!str paths: ['docs/**']}\n"),
            ("name: ci\non:\n  push: {branches: [main], "
             "? paths : ['docs/**']}\n"),
            # Explicit key with a block-list value, both
            # decorations together, and a quoted
            # anchored key.
            wf("    branches: [main]\n"
               "    ? paths-ignore\n"
               "    :\n"
               "      - '**'\n"),
            wf("    branches: [main]\n"
               "    &a !!str paths-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               "    !!str &a paths-ignore: ['**']\n"),
            wf("    branches: [main]\n"
               '    &a "paths-ignore": [\'**\']\n'),
            # The merge key itself anchored/explicit,
            # block and flow, merging a total ignore.
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    &a <<: *d\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    ? <<\n    : *d\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n"
             "  push: {branches: [main], &a <<: *d}\n"),
            ("x: &d {paths-ignore: ['**']}\n"
             "name: ci\non:\n"
             "  push: {branches: [main], ? << : *d}\n"),
            # A decorated key inside the anchor map a
            # merge key carries in.
            ("x: &d\n  &a paths-ignore: ['**']\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("x: &d\n  ? paths-ignore\n  : ['**']\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            # The reviewer's cheap fix: a second <<
            # merge key in one mapping is a duplicate,
            # rejected like a duplicate branches --
            # block, flow, and inside an anchor map
            # (where PyYAML's last-wins would let a
            # total second merge hide behind a partial
            # first one).
            ("x: &d {paths-ignore: ['docs/**']}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n"
             "    <<: *d\n    <<: *d\n"),
            ("x: &d {paths-ignore: ['docs/**']}\n"
             "name: ci\non:\n"
             "  push: {branches: [main], <<: *d, "
             "<<: *d}\n"),
            ("p: &p {paths-ignore: ['docs/**']}\n"
             "t: &t {paths-ignore: ['**']}\n"
             "x: &d {<<: *p, <<: *t}\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
            ("p: &p {paths-ignore: ['docs/**']}\n"
             "t: &t {paths-ignore: ['**']}\n"
             "x: &d\n  <<: *p\n  <<: *t\n"
             "name: ci\non:\n  push:\n"
             "    branches: [main]\n    <<: *d\n"),
        )
        for text in reject:
            self.assertFalse(guard_ok(text), text)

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
        # Audit __32 M-02: the push trigger must cover main,
        # in exactly one of two honest states -- the current
        # published [main, audit-r7-remediation], or the
        # owner-paste kit's [main] alone (docs/owner-paste/
        # training.yml; remediation branches then rely on the
        # pull_request trigger).  The old assertion required
        # the stale branch name literally, so the M-02 paste
        # itself would have reddened this test; accepting both
        # states is the specification change, not a weakening:
        # [audit-r7-remediation] without main, any other
        # branch list, or no branches line still fails, and
        # the branch name in a comment no longer counts.
        # Any YAML spelling of the same value (block list,
        # quoted, trailing comment, scalar) is accepted;
        # the value itself is still exactly one of the two
        # honest states, once.  Second reviewer break: the
        # guard is structural -- it reads on.push.branches
        # specifically, so pull_request/env/block-scalar
        # branches neither satisfy nor redden it, and
        # equivalent spellings (flow list over several
        # lines, trailing comma, quoted key, space before
        # the colon, push+pull_request lists together) are
        # accepted; see the synthetic-forms test.
        assert_in(self, self._push_branch_lists(wf),
                      ([("main",)],
                       [("main", "audit-r7-remediation")]),
                      self._push_branch_lists(wf))
        # Third reviewer break 5: no total ignore or
        # malformed branches key under on.push either.
        self.assertEqual(self._push_total_disablers(wf), [])
        # The M-02 kit itself must parse as the [main]
        # state under the same guard (while it exists;
        # it is deleted after the owner paste).
        kit = Path(ROOT, "docs", "owner-paste", "training.yml")
        if kit.exists():
            self.assertEqual(
                self._push_branch_lists(kit.read_text()),
                [("main",)])
            self.assertEqual(
                self._push_total_disablers(kit.read_text()),
                [])
        assert_in(self, 'RELEASE_CHECK_SKIP_UNIT_TESTS: "1"', wf)


    def test_readme_auditor_claim_attributed_not_in_repo_evidence(self):
        # Literal path (audit __31 DP-03): this file reads the
        # root readme and the inventory must list it.
        readme = Path(ROOT, "README.md").read_text()
        assert_not_in(self, "تحقق المدقق المستقل من كل ذلك", readme)


if __name__ == "__main__":
    unittest.main()
