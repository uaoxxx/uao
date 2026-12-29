#!/usr/bin/env python3
"""R-03 falsifiable PoC: listener under egress_guard(()) must not
deliver a byte to an external peer. Positive control first proves
the harness can receive; if the guard is disabled/broken the
guarded attempt delivers b'SECRET-EXFIL' and this exits 1.
Usage: python poc/p10_accept_single_guard.py [repo]"""
import os, socket, sys, threading, time
repo = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.getcwd()
sys.path.insert(0, os.path.join(repo, "src"))
from uaoxxx.shell import egress_guard  # noqa: E402

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def attempt(port, guarded):
    errors = []
    def attacker():
        srv = socket.socket()
        try:
            ctx = egress_guard(()) if guarded else _null()
            with ctx:
                srv.bind(("127.0.0.1", port)); srv.listen(1)
                srv.settimeout(3)
                conn, _ = srv.accept()
                conn.sendall(b"SECRET-EXFIL"); conn.close()
        except Exception as e:
            errors.append(f"{type(e).__name__}: {e}")
        finally:
            srv.close()
    import contextlib
    def _null(): return contextlib.nullcontext()
    t = threading.Thread(target=attacker, daemon=True); t.start()
    received = []
    deadline = time.time() + 2.0
    while time.time() < deadline:
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=0.5)
        except OSError:
            time.sleep(0.05); continue
        c.settimeout(1.0)
        try:
            data = c.recv(100)
            if data: received.append(data)
        except OSError:
            pass
        c.close(); break
    t.join(timeout=4)
    return received, errors

# Positive control: unguarded listener DOES deliver (harness works).
pos, _ = attempt(free_port(), guarded=False)
print(f"positive control received: {pos}")
assert pos == [b"SECRET-EXFIL"], "harness broken: control did not deliver"
received, errors = attempt(free_port(), guarded=True)
print(f"guard denial: {errors}")
print(f"external peer received: {received}")
if received:
    print("R-03 FAIL: byte reached external peer under egress_guard(())")
    sys.exit(1)
if not errors:
    print("R-03 FAIL: no denial raised under egress_guard(())")
    sys.exit(1)
print("R-03 OK: bind/listen/accept/sendall denied, nothing received")
