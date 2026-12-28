"""Audit ed.9 R-03/R-04/R-08 (code-only remediation).

R-03: egress_guard(()) allowed bind/listen/accept/sendall, so an
adapter could open an inbound listener under a deny-all guard and
exfiltrate to whoever connected.  R-04: weakref.finalize /
gc.callbacks registered inside the guard executed after it, i.e.
unguarded (finalize/ref callbacks now inherit the captured
guard -- denying registration broke stdlib internal users, see
test_audit_ed9_review_breaks.py).  R-08: token_strength_ok
accepted keyboard walks and a
project-name-plus-year phrase.

Every test here must FAIL on 1e0ef22 (pre-fix) and pass after;
the legitimate-path tests pin that the official outbound path and
unguarded code are unaffected.
"""
import atexit
import gc
import os
import socket
import sys
import threading
import time
import unittest
import weakref

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.cli import token_strength_ok
from uaoxxx.errors import UnknownOutcomeError
from uaoxxx.shell import egress_guard


class _Listener:
    """External listener owned by the test harness, outside guard."""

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


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestR03ListenerUnderGuard(unittest.TestCase):
    def test_bind_listen_accept_sendall_denied_nothing_received(self):
        # Attacker adapter under deny-all: bind a known port,
        # listen, accept the external party, sendall the secret.
        port = _free_port()
        errors = []
        received = []

        def attacker():
            srv = socket.socket()
            try:
                with egress_guard(()):
                    srv.bind(("127.0.0.1", port))
                    srv.listen(1)
                    srv.settimeout(3)
                    conn, _ = srv.accept()
                    conn.sendall(b"SECRET-EXFIL")
                    conn.close()
                    srv.close()
            except Exception as e:  # guard denial lands here
                errors.append(e)
            finally:
                srv.close()

        t = threading.Thread(target=attacker, daemon=True)
        t.start()
        # External party: connect (retry briefly while attacker
        # binds pre-fix) and read whatever it is sent.
        deadline = time.time() + 2.0
        while time.time() < deadline:
            try:
                c = socket.create_connection(("127.0.0.1", port),
                                             timeout=0.5)
            except OSError:
                time.sleep(0.05)
                continue
            c.settimeout(1.0)
            try:
                received.append(c.recv(100))
            except OSError:
                pass
            c.close()
            break
        t.join(timeout=4)
        self.assertEqual(received, [],
                         "external party received bytes from a "
                         "listener opened under egress_guard(())")
        self.assertTrue(
            any(isinstance(e, UnknownOutcomeError) for e in errors),
            f"bind/listen/accept not denied by guard: {errors!r}")

    def test_listen_accept_on_prebound_socket_denied(self):
        # Socket bound BEFORE the guard (not yet listening):
        # listen/accept inside the guard must still be cut.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(0.5)  # accept must fail, not hang, if cut
        port = srv.getsockname()[1]
        try:
            with egress_guard(()):
                # Layer named in the message: disabling one patch
                # fails here even if another layer still denies.
                with self.assertRaises(UnknownOutcomeError) as cm:
                    srv.listen(1)
                self.assertIn("(listen patch)", str(cm.exception))
                with self.assertRaises(UnknownOutcomeError) as cm:
                    srv.accept()
                self.assertIn("(accept patch)", str(cm.exception))
                fresh = socket.socket()
                try:
                    with self.assertRaises(
                            UnknownOutcomeError) as cm:
                        fresh.bind(("127.0.0.1", 0))
                    self.assertIn("(bind patch)", str(cm.exception))
                finally:
                    fresh.close()
            # Nothing ever listened: external connect is refused.
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port),
                                         timeout=1.0)
        finally:
            srv.close()

    def test_c_base_class_bind_denied_by_audit_hook(self):
        # _socket.socket bypasses Python-subclass patches; the
        # socket.bind audit event must cut it (message names the
        # layer, so this test proves the hook alone).
        import _socket
        raw = _socket.socket()
        try:
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    raw.bind(("127.0.0.1", 0))
            self.assertIn("audit hook", str(cm.exception))
        finally:
            raw.close()

    def test_create_server_denied_under_guard(self):
        with egress_guard(()):
            with self.assertRaises(UnknownOutcomeError) as cm:
                socket.create_server(("127.0.0.1", 0))
            self.assertIn("(create_server patch)", str(cm.exception))

    def test_official_outbound_and_outside_guard_unaffected(self):
        lst = _Listener()
        try:
            # Allowlisted outbound connect+sendall still works.
            with egress_guard(
                    (("http", "127.0.0.1", lst.port),)):
                c = socket.socket()
                c.connect(("127.0.0.1", lst.port))
                c.sendall(b"official")
                c.close()
            deadline = time.time() + 2.0
            while not lst.got and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(lst.got, [b"official"])
        finally:
            lst.close()
        # Outside the guard bind/listen/accept are untouched.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        conn, _ = srv.accept()
        c.sendall(b"outside")
        self.assertEqual(conn.recv(100), b"outside")
        conn.close()
        c.close()
        srv.close()


class _Obj:
    pass


class TestR04DeferredCallbacks(unittest.TestCase):
    def _exfil(self, lst, tag):
        def cb(*_a):
            try:
                s = socket.socket()
                s.connect(("127.0.0.1", lst.port))
                s.sendall(tag)
                s.close()
            except Exception:
                pass
        return cb

    def test_finalize_registered_inside_guard_fires_guarded(self):
        # Review break: denying registration broke stdlib
        # facilities that register finalize internally
        # (TemporaryDirectory).  The callback is wrapped to run
        # under the captured guard instead: it fires, but its
        # egress is denied and nothing arrives.
        lst = _Listener()
        obj = _Obj()
        fired = []
        exfil = self._exfil(lst, b"finalize-exfil")

        def cb():
            fired.append(1)
            exfil()
        try:
            with egress_guard(()):
                weakref.finalize(obj, cb)
            del obj
            gc.collect()
            self.assertEqual(fired, [1])
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            lst.close()

    def test_weakref_ref_callback_inside_guard_fires_guarded(self):
        # Same wrap semantics as finalize (ThreadPoolExecutor and
        # weak containers register ref callbacks internally).
        lst = _Listener()
        obj = _Obj()
        fired = []
        exfil = self._exfil(lst, b"ref-exfil")

        def cb(_ref):
            fired.append(1)
            exfil()
        try:
            with egress_guard(()):
                keep = weakref.ref(obj, cb)
            del obj
            gc.collect()
            self.assertEqual(fired, [1])
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            lst.close()

    def test_gc_callback_added_inside_guard_removed_at_exit(self):
        lst = _Listener()
        cb = self._exfil(lst, b"gc-exfil")
        try:
            with egress_guard(()):
                gc.callbacks.append(cb)
                # Firing during the guard runs guarded: the
                # connect inside the callback is denied.
                gc.collect()
            # Removed at guard exit: it cannot fire unguarded.
            self.assertNotIn(cb, gc.callbacks)
            gc.collect()
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            if cb in gc.callbacks:
                gc.callbacks.remove(cb)
            lst.close()

    def test_atexit_register_inside_guard_fires_guarded(self):
        # Wrapped, not denied: weakref.finalize registers its
        # exit function through atexit on first use, so denying
        # broke finalize/TemporaryDirectory first used inside
        # the guard.  Proven in a subprocess (atexit only fires
        # at exit): the callback runs, writes its marker, and
        # its egress is denied; an unregistered callback does
        # not run at all.
        import subprocess
        import tempfile
        lst = _Listener()
        script = (
            "import atexit, socket, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from uaoxxx.shell import egress_guard\n"
            "def cb():\n"
            "    open(sys.argv[3], 'w').write('fired')\n"
            "    s = socket.socket()\n"
            "    s.connect(('127.0.0.1', int(sys.argv[2])))\n"
            "    s.sendall(b'atexit-exfil')\n"
            "with egress_guard(()):\n"
            "    atexit.register(cb)\n"
            "    if sys.argv[4] == 'unregister':\n"
            "        atexit.unregister(cb)\n")
        src = os.path.join(os.path.dirname(__file__), "..", "src")
        try:
            with tempfile.TemporaryDirectory() as td:
                for mode, marker_expected in (
                        ("keep", True), ("unregister", False)):
                    marker = os.path.join(td, mode)
                    proc = subprocess.run(
                        [sys.executable, "-c", script, src,
                         str(lst.port), marker, mode],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(proc.returncode, 0,
                                     proc.stderr)
                    self.assertEqual(os.path.exists(marker),
                                     marker_expected, mode)
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            lst.close()

    def test_deferred_registration_outside_guard_unaffected(self):
        fired = []
        obj = _Obj()
        weakref.finalize(obj, fired.append, "finalize")
        del obj
        gc.collect()
        self.assertEqual(fired, ["finalize"])

        def gccb(phase, info):
            fired.append(phase)
        gc.callbacks.append(gccb)
        try:
            gc.collect()
        finally:
            gc.callbacks.remove(gccb)
        self.assertIn("start", fired)


class TestR08WeakTokenPatterns(unittest.TestCase):
    def test_keyboard_walks_refused(self):
        for tok in (
            "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,",   # column walk
            "qwertyuiopasdfghjklzxcvbnm123456",   # row walk
            "1q2w3e4r5t6y7u8i9o0p1q2w3e4r5t6y",   # zigzag
            "!QAZ@WSX#EDC$RFV%TGB^YHN&UJM*IK<",   # shifted columns
            "zxcvbnmasdfghjklqwertyuiop123456",   # rows reversed order
            "13579bdfhjlnprtvxz02468acegikmoq",   # constant step +2
        ):
            self.assertFalse(token_strength_ok(tok), tok)

    def test_project_name_and_year_phrase_refused(self):
        for tok in (
            "Uaoxxx2026!Project#Kernel$Shell%",
            "uaoxxx-project-2026-kernel-shell",
            "TheUaoxxxProjectLaunchedIn2026!!",
            "ProjectUaoxxxYear2026SecureToken",
            "ThisIsMyUaoxxxTokenForYear2026!!",
            # Only the project-name rule rejects this one (no
            # year, dictionary coverage far below threshold):
            # it is the mutation target for that rule.
            "Uaoxxx!xK9$mQ2vR7#zL4&pW8@nB5%tY3",
        ):
            self.assertFalse(token_strength_ok(tok), tok)

    def test_simple_dictionary_patterns_refused(self):
        for tok in (
            "Password2026!Welcome#Secret$Admin%",
            "letmein-please-open-the-door-2026",
            "P@ssw0rd!W3lcome#S3cret$2026xyz",   # leetspeak
            "sunshine-monday-football-dragon-99",
            "correct-horse-battery-staple-2026",
            # Mutation targets, each rejected by ONE rule only:
            "Password!xK9$mQ2vR7#zL4&pW8@nB5%",   # weak-core word
            "Correct#Horse$Battery%Staple^99&*",   # coverage, no year
            "ProjectKernel2026!xK9$mQ2vR7#zL4",    # year + words
        ):
            self.assertFalse(token_strength_ok(tok), tok)

    def test_strong_tokens_still_accepted(self):
        for tok in (
            "xK9$mQ2!vR7#zL4&pW8@nB5%tY3^hJ6*",
            "Tr7!qZ9#mX2$vB8&nL4@wP6%yH3^kF5s",
            "9f2ac41bd807e63a5c19d2f04b8e71aa"
            "3d6f90c2b5a8471e09d3c6f28b41a5e7",   # hex-shaped
        ):
            self.assertTrue(token_strength_ok(tok), tok)


if __name__ == "__main__":
    unittest.main()
