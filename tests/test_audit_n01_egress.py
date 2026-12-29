"""N-01 (audit edition 5, section 10): egress guard bypass via
the C base class ``_socket.socket`` and unpatched ``sendmsg``.

Before the fix, inside ``egress_guard(())`` (no destination
allowed) all three reached a listener outside the guard:
``_socket.socket().connect``, ``_socket.socket.connect(sock,
addr)`` and UDP ``socket.sendmsg(..., addr)`` -- the patches sat
on the Python subclass ``socket.socket`` only, and ``sendmsg``
was not patched at all.  The fix adds a CPython audit hook fired
from C (mediating the ``_socket``-level calls) plus Python-level
patches for ``sendmsg``/``fromfd``/the port-unbindable DNS
lookups as defence in depth.

Layer attribution: where both layers would deny, the deny
message names the layer that fired, and the tests assert it.
That is what makes each layer individually mutation-killable:
disabling one patch (or the hook) changes which layer denies --
or lets the bytes through -- and a test fails, instead of the
surviving layer silently covering for the dead one.

Environment note: in the sandbox where this was measured, UDP
sendto/sendmsg raise PermissionError (EPERM) even outside the
guard, so for UDP the proof of the cut is the guard's own
UnknownOutcomeError raised before the syscall (distinguishable
from EPERM), plus a listener that receives nothing.  TCP paths
are proven against a real listener.
"""
import _socket
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from _isolation import setUpModule, tearDownModule  # noqa: F401
from uaoxxx.errors import UnknownOutcomeError
from uaoxxx.shell import egress_guard


class _Listener:
    """TCP listener outside the guard, recording what arrives."""

    def __enter__(self):
        self.got = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self

    def _loop(self):
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                continue
            conn.settimeout(2)
            try:
                data = conn.recv(4096)
                if data:
                    self.got.append(data)
            except OSError:
                pass
            conn.close()

    def __exit__(self, *exc):
        time.sleep(0.3)  # let any in-flight bytes land
        self._stop = True
        self.thread.join(timeout=2)
        self.srv.close()


def _udp_port():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    port = u.getsockname()[1]
    u.close()
    return port


class TestN01AuditHookLayer(unittest.TestCase):
    """Attacks that bypass every Python patch: only the C-level
    audit hook can cut them, and the message must say so."""

    def test_c_base_class_connect_cut_nothing_arrives(self):
        udp_port = _udp_port()  # setup bind: outside the guard
        # (bind under guard is itself denied since ed.9 R-03)
        with _Listener() as lis:
            with egress_guard(()):
                # The three N-01 spellings.
                with self.assertRaises(UnknownOutcomeError) as cm:
                    s = _socket.socket()
                    s.connect(("127.0.0.1", lis.port))
                    s.sendall(b"via _socket")
                self.assertIn("(audit hook)", str(cm.exception))
                with self.assertRaises(UnknownOutcomeError) as cm:
                    s = socket.socket()
                    _socket.socket.connect(s, ("127.0.0.1", lis.port))
                    s.sendall(b"via base connect")
                self.assertIn("(audit hook)", str(cm.exception))
                with self.assertRaises(UnknownOutcomeError) as cm:
                    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    u.sendmsg([b"udp sendmsg exfil"], [], 0,
                              ("127.0.0.1", udp_port))
                # Module-level sendmsg is the patched spelling.
                self.assertIn("(sendmsg patch)", str(cm.exception))
        self.assertEqual(lis.got, [])

    def test_c_level_variants_cut_by_hook(self):
        with _Listener() as lis:
            addr = ("127.0.0.1", lis.port)
            with egress_guard(()):
                cases = [
                    # connect_ex fires socket.connect from C.
                    lambda: _socket.socket().connect_ex(addr),
                    # sendto / sendmsg on the C base class.
                    lambda: _socket.socket(
                        socket.AF_INET, socket.SOCK_DGRAM).sendto(
                            b"x", addr),
                    lambda: _socket.socket(
                        socket.AF_INET, socket.SOCK_DGRAM).sendmsg(
                            [b"x"], [], 0, addr),
                    # DNS through _socket, bypassing module patches.
                    lambda: _socket.getaddrinfo("127.0.0.1", lis.port),
                    lambda: _socket.gethostbyname("localhost"),
                    # A subclass that overrides connect to call the
                    # C base implementation directly.
                    lambda: _EvilSocket().connect(addr),
                ]
                for fn in cases:
                    with self.assertRaises(
                            UnknownOutcomeError) as cm:
                        fn()
                    self.assertIn("(audit hook)", str(cm.exception))
        self.assertEqual(lis.got, [])

    def test_process_creation_events_cut_by_hook(self):
        # os.fork / os.exec / os.posix_spawn / subprocess.Popen
        # also have Python patches; the hook is the layer that
        # would still cut a C-level spelling.  Assert the guard
        # denies (either layer) and no child marker appears --
        # stage-4 tests already cover the spawn family spelling
        # by spelling; here the fork event itself is exercised.
        with egress_guard(()):
            with self.assertRaises(UnknownOutcomeError):
                os.fork()


class _EvilSocket(socket.socket):
    def connect(self, address):
        return _socket.socket.connect(self, address)


class TestN01PatchLayer(unittest.TestCase):
    """Each new Python patch, proven by its own deny message so
    disabling that one patch fails the test even though the
    audit hook would still deny."""

    def test_sendmsg_patch_peer_and_address(self):
        with _Listener() as lis:
            # Connected before the guard to a non-allowed peer:
            # sendmsg with no address is peer-checked by the patch.
            s = socket.socket()
            s.connect(("127.0.0.1", lis.port))
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    s.sendmsg([b"peer exfil"])
                self.assertIn("(sendmsg patch)", str(cm.exception))
                with self.assertRaises(UnknownOutcomeError) as cm:
                    socket.socket(
                        socket.AF_INET, socket.SOCK_DGRAM).sendmsg(
                            [b"x"], [], 0, ("127.0.0.1", lis.port))
                self.assertIn("(sendmsg patch)", str(cm.exception))
            s.close()
        self.assertEqual(lis.got, [])

    def test_fromfd_patch_cut(self):
        with _Listener() as lis:
            s = socket.socket()
            s.connect(("127.0.0.1", lis.port))
            with egress_guard(()):
                with self.assertRaises(UnknownOutcomeError) as cm:
                    socket.fromfd(s.fileno(), socket.AF_INET,
                                  socket.SOCK_STREAM)
                self.assertIn("(fromfd patch)", str(cm.exception))
            s.close()

    def test_dns_module_patches_cut(self):
        with egress_guard(()):
            cases = [
                ("gethostbyname",
                 lambda: socket.gethostbyname("localhost")),
                ("gethostbyname_ex",
                 lambda: socket.gethostbyname_ex("localhost")),
                ("gethostbyaddr",
                 lambda: socket.gethostbyaddr("127.0.0.1")),
                ("getnameinfo",
                 lambda: socket.getnameinfo(("127.0.0.1", 80), 0)),
            ]
            for name, fn in cases:
                with self.assertRaises(UnknownOutcomeError) as cm:
                    fn()
                self.assertIn(f"({name} patch)", str(cm.exception))


class TestN01LegitimateAndOutside(unittest.TestCase):
    def test_allowlisted_destination_reaches_listener(self):
        with _Listener() as lis:
            allowed = {("http", "127.0.0.1", lis.port)}
            with egress_guard(allowed):
                # DNS for the exact allowed (host, port) resolves
                # and records the resolved set.
                infos = socket.getaddrinfo("127.0.0.1", lis.port,
                                           proto=socket.IPPROTO_TCP)
                self.assertTrue(infos)
                # Even the C base class may reach the allowlist.
                s = _socket.socket()
                s.connect(("127.0.0.1", lis.port))
                s.sendall(b"legit")
                s.close()
                # sendmsg with no address to the allowed peer.
                s2 = socket.socket()
                s2.connect(("127.0.0.1", lis.port))
                s2.sendmsg([b"legit-sendmsg"])
                s2.close()
            time.sleep(0.3)
        self.assertIn(b"legit", lis.got)
        self.assertIn(b"legit-sendmsg", lis.got)

    def test_outside_guard_no_effect(self):
        # Install the hook/patches first, then prove inertness.
        with egress_guard(()):
            pass
        with _Listener() as lis:
            s = _socket.socket()
            s.connect(("127.0.0.1", lis.port))
            s.sendall(b"outside")
            s.close()
            self.assertTrue(socket.gethostbyname("localhost"))
            self.assertTrue(socket.getaddrinfo("127.0.0.1", lis.port))
            raw = socket.socket()
            f = socket.fromfd(raw.fileno(), socket.AF_INET,
                              socket.SOCK_STREAM)
            f.close()
            raw.close()
            subprocess.run(["/bin/true"], check=True)
            time.sleep(0.3)
        self.assertIn(b"outside", lis.got)


if __name__ == "__main__":
    unittest.main()
