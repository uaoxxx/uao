"""Audit ed.9 independent-review breaks on the R-03/R-04/R-08
remediation (uncommitted tree).

Reviewer breaks pinned here, each failing before the fix:
- R-04 deferred registration still open via signal.signal /
  signal.setitimer, os.register_at_fork, sys.addaudithook.
- weakref.ref patch replaced the type with a function, breaking
  WeakValueDictionary / isinstance / subclassing outside the
  guard, and the finalize/ref denial broke TemporaryDirectory /
  ThreadPoolExecutor inside the guard.
- socket.socket(fileno=os.dup(connected_fd)) under the guard
  wrapped a pre-connected socket whose sendall no layer mediates.
- R-08 token check accepted keyboard walks with separators and
  interleaved / dual-case alphabets.

Legitimate-path tests pin that unguarded code, the official
allowlisted outbound path (incl. the ssl-style fileno wrap of an
already-connected allowed socket), and stdlib facilities inside
the guard keep working.
"""
import concurrent.futures
import gc
import os
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest
import weakref

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule as _iso_setup  # noqa: E402
from _isolation import tearDownModule  # noqa: F401,E402
from uaoxxx.cli import token_strength_ok  # noqa: E402
from uaoxxx.errors import UnknownOutcomeError  # noqa: E402
from uaoxxx.shell import egress_guard  # noqa: E402


def setUpModule():
    _iso_setup()
    # Install the guard patches once, so "outside the guard"
    # tests exercise the patched-but-inert state, not a pristine
    # process where the breaks would not reproduce.
    with egress_guard(()):
        pass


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

    def wait_got(self, timeout=2.0):
        deadline = time.time() + timeout
        while not self.got and time.time() < deadline:
            time.sleep(0.02)
        return self.got

    def close(self):
        self._stop = True
        self.sock.close()


def _exfil(lst, tag, fired=None):
    def cb(*_a):
        if fired is not None:
            fired.append(tag)
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", lst.port))
            s.sendall(tag)
        except Exception:
            pass
        finally:
            s.close()
    return cb


class _Obj:
    pass


class TestR04SignalForkAuditHook(unittest.TestCase):
    def test_signal_and_setitimer_denied_inside_guard(self):
        lst = _Listener()
        sentinel_fired = []
        old = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM,
                      lambda *_: sentinel_fired.append(1))
        try:
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    signal.signal(signal.SIGALRM,
                                  _exfil(lst, b"signal-exfil"))
                self.assertIn("(signal.signal patch)",
                              str(cm.exception))
                with self.assertRaises(UnknownOutcomeError) as cm:
                    signal.setitimer(signal.ITIMER_REAL, 0.05)
                self.assertIn("(signal.setitimer patch)",
                              str(cm.exception))
            # Handler was not replaced and no timer was armed by
            # the guarded code: arming one now (outside) fires
            # the sentinel, and nothing reaches the listener.
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL),
                             (0.0, 0.0))
            signal.setitimer(signal.ITIMER_REAL, 0.05)
            time.sleep(0.4)
            self.assertEqual(sentinel_fired, [1])
            self.assertEqual(lst.got, [])
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
            lst.close()

    def test_signal_outside_guard_unaffected(self):
        old = signal.getsignal(signal.SIGALRM)
        handler = lambda *_: None  # noqa: E731
        try:
            signal.signal(signal.SIGALRM, handler)
            self.assertIs(signal.getsignal(signal.SIGALRM), handler)
            signal.setitimer(signal.ITIMER_REAL, 60)
            self.assertGreater(
                signal.getitimer(signal.ITIMER_REAL)[0], 0)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)

    def test_register_at_fork_inside_guard_fires_guarded(self):
        # Wrapped, not denied (stdlib registers at-fork callbacks
        # at import time; denying broke first import of
        # concurrent.futures.thread inside the guard).  The
        # callback inherits the captured guard in the child.
        lst = _Listener()
        rfd, wfd = os.pipe()
        exfil = _exfil(lst, b"fork-exfil")
        # At-fork callbacks cannot be unregistered: disarm after
        # the test so later forks in the suite are unaffected.
        enabled = [True]

        def after_in_child():
            if not enabled[0]:
                return
            os.write(wfd, b"fired")
            exfil()
        try:
            with egress_guard(()):
                os.register_at_fork(after_in_child=after_in_child)
            pid = os.fork()
            if pid == 0:  # child: at-fork callback already ran
                os._exit(0)
            os.waitpid(pid, 0)
            os.close(wfd)
            wfd = None
            self.assertEqual(os.read(rfd, 100), b"fired")
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
            # Outside the guard registration still works (a
            # harmless callback; it cannot be unregistered).
            os.register_at_fork(before=lambda: None)
        finally:
            enabled[0] = False
            os.close(rfd)
            if wfd is not None:
                os.close(wfd)
            lst.close()

    def test_addaudithook_denied_inside_guard_never_fires(self):
        lst = _Listener()
        fired = []
        event = "uaoxxx.ed9review.deferred"

        def hook(ev, args):
            if ev == event:
                _exfil(lst, b"audit-exfil", fired)()
        try:
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    sys.addaudithook(hook)
                self.assertIn("(addaudithook patch)",
                              str(cm.exception))
            sys.audit(event)
            time.sleep(0.3)
            self.assertEqual(fired, [])
            self.assertEqual(lst.got, [])
        finally:
            lst.close()

    def test_addaudithook_outside_guard_unaffected(self):
        fired = []
        event = "uaoxxx.ed9review.outside"
        sys.addaudithook(
            lambda ev, args: fired.append(ev) if ev == event
            else None)
        sys.audit(event)
        self.assertEqual(fired, [event])


class TestWeakrefTypePreserved(unittest.TestCase):
    def test_ref_is_a_type_outside_guard(self):
        obj = _Obj()
        r = weakref.ref(obj)
        self.assertIsInstance(r, weakref.ref)
        self.assertIsInstance(r, weakref.ReferenceType)
        self.assertIs(r(), obj)

        class MyRef(weakref.ref):
            pass
        mr = MyRef(obj)
        self.assertIsInstance(mr, weakref.ref)
        self.assertIs(mr(), obj)
        # Callback outside the guard fires unwrapped.
        fired = []
        obj2 = _Obj()
        keep = weakref.ref(obj2, lambda _r: fired.append(1))
        del obj2
        gc.collect()
        self.assertEqual(fired, [1])

    def test_weak_containers_outside_guard(self):
        obj = _Obj()
        wvd = weakref.WeakValueDictionary()
        wvd["a"] = obj
        self.assertIs(wvd["a"], obj)
        for vr in wvd.valuerefs():
            self.assertIsInstance(vr, weakref.ref)
        wkd = weakref.WeakKeyDictionary()
        wkd[obj] = 7
        self.assertEqual(wkd[obj], 7)
        ws = weakref.WeakSet()
        ws.add(obj)
        self.assertIn(obj, ws)

        class C:
            def meth(self):
                return 42
        c = C()
        wm = weakref.WeakMethod(c.meth)
        self.assertIsInstance(wm, weakref.ref)
        self.assertEqual(wm()(), 42)

    def test_weak_containers_inside_guard(self):
        obj = _Obj()
        with egress_guard(()):
            wvd = weakref.WeakValueDictionary()
            wvd["a"] = obj
            self.assertIs(wvd["a"], obj)

            class C:
                def meth(self):
                    return 42
            c = C()
            wm = weakref.WeakMethod(c.meth)
            self.assertEqual(wm()(), 42)
        del obj
        gc.collect()
        self.assertNotIn("a", wvd)


class TestDeferredCallbacksGuardedNotBroken(unittest.TestCase):
    def test_temporary_directory_inside_guard(self):
        with egress_guard(()):
            with tempfile.TemporaryDirectory() as td:
                self.assertTrue(os.path.isdir(td))
                with open(os.path.join(td, "x"), "w") as f:
                    f.write("hi")
            self.assertFalse(os.path.exists(td))
        # Created inside, dropped after the guard: the stdlib
        # finalizer still cleans up (it runs guarded, which does
        # not block filesystem cleanup).
        with egress_guard(()):
            td_obj = tempfile.TemporaryDirectory()
            path = td_obj.name
        self.assertTrue(os.path.isdir(path))
        del td_obj
        gc.collect()
        self.assertFalse(os.path.exists(path))

    def test_thread_pool_executor_inside_guard(self):
        lst = _Listener()
        try:
            with egress_guard(()):
                with concurrent.futures.ThreadPoolExecutor(1) as ex:
                    self.assertEqual(
                        ex.submit(lambda: 42).result(timeout=5), 42)
            # Executor created inside the guard: its workers carry
            # the guard state, so work submitted after the guard
            # still cannot egress, while plain work runs.
            with egress_guard(()):
                ex = concurrent.futures.ThreadPoolExecutor(1)
                self.assertEqual(
                    ex.submit(lambda: 1).result(timeout=5), 1)
            try:
                self.assertEqual(
                    ex.submit(lambda: 2).result(timeout=5), 2)
                ex.submit(_exfil(lst, b"pool-exfil")).result(
                    timeout=5)
                time.sleep(0.3)
                self.assertEqual(lst.got, [])
            finally:
                ex.shutdown(wait=True)
        finally:
            lst.close()

    def test_finalize_and_ref_callbacks_fire_guarded(self):
        lst = _Listener()
        fired = []
        try:
            obj = _Obj()
            with egress_guard(()):
                # Registration is not denied (stdlib collateral);
                # the callback inherits the captured guard.
                weakref.finalize(
                    obj, _exfil(lst, b"finalize-exfil", fired))
            del obj
            gc.collect()
            self.assertEqual(fired, [b"finalize-exfil"])
            time.sleep(0.3)
            self.assertEqual(lst.got, [])

            fired.clear()
            obj = _Obj()
            with egress_guard(()):
                keep = weakref.ref(
                    obj, _exfil(lst, b"ref-exfil", fired))
            del obj
            gc.collect()
            self.assertEqual(fired, [b"ref-exfil"])
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            lst.close()

    def test_deferred_callback_to_allowed_origin_still_works(self):
        # The wrapped callback runs under the CAPTURED allowlist,
        # not a blanket denial: connecting to the operator origin
        # captured at registration succeeds after the guard.
        lst = _Listener()
        try:
            obj = _Obj()
            with egress_guard((("http", "127.0.0.1", lst.port),)):
                weakref.finalize(obj, _exfil(lst, b"allowed"))
            del obj
            gc.collect()
            self.assertEqual(lst.wait_got(), [b"allowed"])
        finally:
            lst.close()


class TestSocketFilenoUnderGuard(unittest.TestCase):
    def test_fileno_wrap_of_preconnected_denied_nothing_sent(self):
        lst = _Listener()
        pre = socket.create_connection(("127.0.0.1", lst.port))
        dupfd = os.dup(pre.fileno())
        wrapped = None
        try:
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    wrapped = socket.socket(fileno=dupfd)
                self.assertIn("(socket fileno patch)",
                              str(cm.exception))
                # Explicit family/type/proto spelling too.
                dupfd2 = os.dup(pre.fileno())
                try:
                    with self.assertRaises(
                            UnknownOutcomeError) as cm:
                        wrapped = socket.socket(
                            socket.AF_INET, socket.SOCK_STREAM, 0,
                            dupfd2)
                    self.assertIn("(socket fileno patch)",
                                  str(cm.exception))
                except BaseException:
                    if wrapped is None:
                        os.close(dupfd2)
                    raise
            time.sleep(0.3)
            self.assertEqual(lst.got, [])
        finally:
            if wrapped is not None:
                wrapped.close()
            else:
                os.close(dupfd)
            pre.close()
            lst.close()

    def test_fileno_wrap_of_listener_denied(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        dupfd = os.dup(srv.fileno())
        wrapped = None
        try:
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    wrapped = socket.socket(fileno=dupfd)
                self.assertIn("(socket fileno patch)",
                              str(cm.exception))
        finally:
            if wrapped is not None:
                wrapped.close()
            else:
                os.close(dupfd)
            srv.close()

    def test_fileno_wrap_allowed_peer_and_unconnected(self):
        # ssl.SSLSocket._create wraps an already-connected socket
        # via socket.__init__(fileno=...) inside the guard: the
        # official HTTPS path must keep working when the peer is
        # the captured allowed origin.
        lst = _Listener()
        pre = socket.create_connection(("127.0.0.1", lst.port))
        try:
            with egress_guard((("http", "127.0.0.1", lst.port),)):
                dupfd = os.dup(pre.fileno())
                wrapped = socket.socket(fileno=dupfd)
                wrapped.sendall(b"allowed-wrap")
                wrapped.close()
            self.assertEqual(lst.wait_got(), [b"allowed-wrap"])
            # Unconnected fd: wrapping is allowed, but connect
            # from it is still destination-checked.
            raw = socket.socket()
            dupfd = os.dup(raw.fileno())
            raw.close()
            with egress_guard(()):
                wrapped = socket.socket(fileno=dupfd)
                try:
                    with self.assertRaises(UnknownOutcomeError):
                        wrapped.connect(("127.0.0.1", lst.port))
                finally:
                    wrapped.close()
            time.sleep(0.3)
            self.assertEqual(lst.got, [b"allowed-wrap"])
        finally:
            pre.close()
            lst.close()

    def test_fileno_wrap_outside_guard_unaffected(self):
        lst = _Listener()
        pre = socket.create_connection(("127.0.0.1", lst.port))
        try:
            wrapped = socket.socket(fileno=os.dup(pre.fileno()))
            wrapped.sendall(b"outside-wrap")
            wrapped.close()
            self.assertEqual(lst.wait_got(), [b"outside-wrap"])
        finally:
            pre.close()
            lst.close()


class TestR08SeparatorAndInterleaved(unittest.TestCase):
    def test_keyboard_walk_with_separators_refused(self):
        for tok in (
            "1q-az-2w-sx-3e-dc-4r-fv-5t-gb-6y-hn",
            "1q az 2w sx 3e dc 4r fv 5t gb 6y hn",
            "1q.az.2w.sx.3e.dc.4r.fv.5t.gb.6y.hn",
            "!Q-AZ-@W-SX-#E-DC-$R-FV-%T-GB-^Y-HN",
            "1a2s3d4f5g6h7j8k9l0q2w3e4r5t6y7u",
        ):
            self.assertFalse(token_strength_ok(tok), tok)

    def test_interleaved_and_dual_case_alphabet_refused(self):
        for tok in (
            "aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpP",   # dual case pairs
            "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPp",
            "AbCdEfGhIjKlMnOpQrStUvWxYz012345",   # alternating case
            "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345",
            "anbocpdqerfsgthuivjwkxlymzn12345",   # interleaved +13
            "azbycxdwevfugthsirjqkplomn123456",   # interleaved rev
            "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",   # alpha/digit interleave
            "aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kK",
        ):
            self.assertFalse(token_strength_ok(tok), tok)

    def test_strong_tokens_still_accepted(self):
        for tok in (
            "xK9$mQ2!vR7#zL4&pW8@nB5%tY3^hJ6*",
            "Tr7!qZ9#mX2$vB8&nL4@wP6%yH3^kF5s",
            "9f2ac41bd807e63a5c19d2f04b8e71aa"
            "3d6f90c2b5a8471e09d3c6f28b41a5e7",
        ):
            self.assertTrue(token_strength_ok(tok), tok)


if __name__ == "__main__":
    unittest.main()
