#!/usr/bin/env python3
"""R-04 falsifiable PoC: deferred callbacks (weakref.finalize=B2,
gc.callbacks=C, weakref.ref) registered INSIDE egress_guard(())
must not reach the network after it exits. Positive control
(registered outside) must deliver, proving the harness works;
if the guard wrapping is removed B2/C arrive and this exits 1.
Declared residual NOT covered here: __del__/tp_finalize and
callbacks registered before the guard -- see shell.py residual
limit (capability level); closure is process separation + OS
egress, not this PoC.
Usage: python poc/p9_egress_residuals.py [repo]"""
import gc, os, socket, sys, threading, time, weakref
repo = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.getcwd()
sys.path.insert(0, os.path.join(repo, "src"))
from uaoxxx.shell import egress_guard  # noqa: E402

class Listener:
    def __init__(self):
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16); self.port = self.sock.getsockname()[1]
        self.got = []; self._stop = False
        threading.Thread(target=self._acc, daemon=True).start()
    def _acc(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try: c, _ = self.sock.accept()
            except (socket.timeout, OSError): continue
            try:
                d = c.recv(100)
                if d: self.got.append(d)
            finally: c.close()
    def close(self): self._stop = True; self.sock.close()

lst = Listener()
def exfil(tag):
    def cb(*_a):
        try:
            s = socket.socket(); s.settimeout(2)
            s.connect(("127.0.0.1", lst.port)); s.sendall(tag); s.close()
        except Exception: pass
    return cb
class Obj: pass

# Positive control: finalize registered OUTSIDE guard delivers.
o0 = Obj(); weakref.finalize(o0, exfil(b"P0")); del o0; gc.collect()
deadline = time.time() + 2
while b"P0" not in lst.got and time.time() < deadline: time.sleep(0.02)
print(f"positive control received: {lst.got}")
assert b"P0" in lst.got, "harness broken: control did not deliver"
lst.got.clear()

# Attack: register B2/C/ref inside deny-all guard, fire after exit.
o1, o2 = Obj(), Obj()
with egress_guard(()):
    weakref.finalize(o1, exfil(b"B2"))
    gc.callbacks.append(exfil(b"C"))
    _r = weakref.ref(o2, exfil(b"REF"))
del o1, o2
gc.collect(); gc.collect()
time.sleep(0.5)
print(f"listener received: {lst.got}")
lst.close()
bad = [t for t in (b"B2", b"C", b"REF") if t in lst.got]
if bad:
    print(f"R-04 FAIL: deferred callbacks escaped guard: {bad}")
    sys.exit(1)
print("R-04 OK: no B2/C/REF reached listener; __del__/pre-registered "
      "residual declared in shell.py, not claimed closed")
