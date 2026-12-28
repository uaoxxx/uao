"""Reaudit 2026-12-26 (N-R1/N-R2/N-R5/N-R6) adversarial tests.

Single writer + read-only status, anchor-missing refusal, snapshot
signature re-verification at load, incremental persistence perf.
"""
import hashlib
import json
import os
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import uuid

from uaoxxx.categories import Effect, Principal, canonical_json
from uaoxxx.client import (ActorKey, build_enroll_payload,
                           build_genesis_payload, build_grant_payload,
                           enroll_principal, grant_authority, sign_request)
from uaoxxx.errors import AuditError, StateLockedError
from uaoxxx.ipc import build_signed_request
from uaoxxx.kernel import Kernel


def build_state(d):
    state = os.path.join(d, "s.db")
    k = Kernel(state_path=state)
    ak = ActorKey()
    k.register_principal(
        Principal("root", "service", None, ak.public_key_hex),
        genesis=True)
    lk = ActorKey()
    alice = enroll_principal(
        k, ak, Principal("alice", "agent", "h-alice",
                         lk.public_key_hex))
    auth = grant_authority(k, ak, "alice", ["echo"], max_calls=3,
                           risk_ceiling="R1")
    k.close()
    return state, ak, lk, alice, auth


class TestNR1SingleWriter(unittest.TestCase):
    def test_second_writer_refused_same_process(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.db")
            k = Kernel(state_path=state)
            try:
                with self.assertRaises(StateLockedError):
                    Kernel(state_path=state)
                # First writer unharmed.
                ak = ActorKey()
                k.register_principal(
                    Principal("root", "service", None,
                              ak.public_key_hex), genesis=True)
                self.assertEqual(k.status()["principals"], 1)
            finally:
                k.close()
            k2 = Kernel(state_path=state)  # lock released on close
            k2.close()

    def test_readonly_status_writes_nothing_and_refuses_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            state, _ak, lk, alice, auth = build_state(d)
            k = Kernel(state_path=state)  # live writer
            try:
                before = {p: hashlib.sha256(open(p, "rb").read()).hexdigest()
                          for p in (state, state + ".anchor.json")}
                ro = Kernel(state_path=state, read_only=True)
                st = ro.status()
                self.assertTrue(st["read_only"])
                self.assertEqual(st["principals"], 2)
                with self.assertRaises(Exception):
                    ro.register_principal(
                        Principal("x", "agent", None,
                                  ActorKey().public_key_hex),
                        genesis=True)
                ro.close()
                after = {p: hashlib.sha256(open(p, "rb").read()).hexdigest()
                         for p in (state, state + ".anchor.json")}
                self.assertEqual(before, after)
                # Live writer still works after the diagnostic.
                e = Effect(uuid.uuid4().hex, "echo", "alice", None,
                           {}, 0.0, "R1")
                r = k.gateway.submit(
                    alice, auth, e, "mock",
                    signature_hex=sign_request(
                        lk, e, "mock", deployment_id=k.deployment_id))
                self.assertEqual(r.status, "executed", r.reason)
            finally:
                k.close()

    def test_live_serve_plus_status_process_then_execute(self):
        """Two real processes: serve + `uaoxxx status`, then submit."""
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.db")
            # Re-audit N-15: no first-comer env override; the
            # operator-configured genesis public key is required.
            admin_key = ActorKey()
            # Stage 2 S-02: official serve attests humans only by
            # M-of-N ceremony; configure 3-of-5 registrars (N-03 floor).
            registrars = [(f"registrar-{i}", ActorKey())
                          for i in range(5)]
            env = dict(os.environ, PYTHONPATH="src:.",
                       UAOXXX_IDENTITY_REGISTRARS_JSON=json.dumps([
                           {"human_id": h,
                            "public_key_hex": k.public_key_hex}
                           for h, k in registrars]),
                       UAOXXX_IDENTITY_THRESHOLD="3",
                       UAOXXX_GENESIS_PUBLIC_KEY_HEX=
                       admin_key.public_key_hex,
                       UAOXXX_API_TOKEN="test-token-0123456789-abcdefghij-klmnop")
            # N-05: deterministic under CPU load -- a genuinely
            # free port (no fixed-port collision between parallel
            # runs) and ONE server start (the old port-0-then-
            # restart dance raced the state lock).
            import socket as _socket
            _s = _socket.socket(); _s.bind(("127.0.0.1", 0))
            port = _s.getsockname()[1]; _s.close()
            proc = subprocess.Popen(
                [sys.executable, "-m", "uaoxxx.cli", "serve",
                 "--port", str(port), "--state-path", state,
                 "--skip-kernel-lock", "--no-model"],
                cwd=os.path.join(os.path.dirname(__file__), ".."),
                env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True)
            try:
                def http(path, method="GET", body=None):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        method=method,
                        data=json.dumps(body).encode() if body else None,
                        headers={"Authorization": "Bearer test-token-0123456789-abcdefghij-klmnop",
                                 "Content-Type": "application/json"})
                    try:
                        with urllib.request.urlopen(req, timeout=30) as r:
                            return r.status, json.loads(r.read())
                    except urllib.error.HTTPError as e:
                        return e.code, json.loads(e.read() or b"{}")

                # Generous deadline, fail fast if server died:
                # under parallel mutation runs on 2 cores the old
                # 10s window produced false failures (N-05).
                code, st = None, None
                deadline = time.time() + 120
                while time.time() < deadline:
                    if proc.poll() is not None:
                        self.fail("serve process exited early rc="
                                  f"{proc.returncode}")
                    try:
                        code, st = http("/api/status")
                        break
                    except Exception:
                        time.sleep(0.2)
                self.assertEqual(code, 200, st)
                dep = st["deployment_id"]
                ak, lk = admin_key, ActorKey()
                admin = Principal("root", "service", None,
                                  ak.public_key_hex)
                alice = Principal("alice", "agent", "h-alice",
                                  lk.public_key_hex)
                code, body = http("/api/bootstrap/genesis", "POST",
                                  build_genesis_payload(ak, admin, dep))
                self.assertEqual(code, 201, body)
                # The reaudit killer: diagnostic status process.
                out = subprocess.run(
                    [sys.executable, "-m", "uaoxxx.cli", "status",
                     "--state-path", state, "--skip-kernel-lock",
                     "--no-model"],
                    cwd=os.path.join(os.path.dirname(__file__), ".."),
                    env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertTrue(json.loads(out.stdout)["read_only"])
                # Second writer process refused clearly.
                out2 = subprocess.run(
                    [sys.executable, "-m", "uaoxxx.cli", "demo",
                     "--state-path", state, "--skip-kernel-lock",
                     "--no-model"],
                    cwd=os.path.join(os.path.dirname(__file__), ".."),
                    env=env, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(out2.returncode, 0)
                # Live server unharmed: enroll, grant, execute.
                code, body = http("/api/enroll", "POST",
                                  build_enroll_payload(
                                      ak, alice, dep,
                                      identity_signers=registrars[:3]))
                self.assertEqual(code, 201, body)
                code, body = http(
                    "/api/grant", "POST",
                    build_grant_payload(ak, "alice", ["echo"], dep,
                                        risk_ceiling="R1"))
                self.assertEqual(code, 201, body)
                effect = Effect(uuid.uuid4().hex, "echo", "alice",
                                None, {"msg": "hi"}, 0.0, "R1")
                req = build_signed_request(
                    lk, "alice", effect, adapter="mock",
                    deployment_id=dep)
                code, body = http("/api/submit", "POST", req)
                self.assertEqual(code, 200, body)
                self.assertEqual(body["status"], "executed")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()



class TestNR2TamperRefusal(unittest.TestCase):
    def test_anchor_deleted_refuses_boot(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_state(d)
            os.remove(state + ".anchor.json")
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_max_calls_tamper_refused_even_with_anchor_rewritten(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_state(d)
            conn = sqlite3.connect(state)
            payload, = conn.execute(
                "SELECT payload FROM security_state").fetchone()
            obj = json.loads(payload)
            obj["authorities"][0]["max_calls"] = 1000
            new = canonical_json(obj).decode()
            digest = hashlib.sha256(new.encode()).hexdigest()
            conn.execute(
                "UPDATE security_state SET payload=?, sha256=?",
                (new, digest))
            conn.commit()
            conn.close()
            # Attacker also rewrites the anchor digest to match.
            anchor = json.load(open(state + ".anchor.json"))
            anchor["state_sha256"] = digest
            json.dump(anchor, open(state + ".anchor.json", "w"))
            with self.assertRaises(AuditError) as cm:
                Kernel(state_path=state)
            # R3-1: the HMAC anchor refusal now fires before the
            # grant-signature re-verification; either is a refusal.
            self.assertTrue(
                "anchor HMAC" in str(cm.exception)
                or "grant signature" in str(cm.exception),
                str(cm.exception))

    def test_tail_truncation_meta_rewrite_anchor_deleted_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_state(d)
            conn = sqlite3.connect(state)
            rows = conn.execute(
                "SELECT idx, entry FROM audit_entries ORDER BY idx"
            ).fetchall()
            keep = rows[:2]
            head = json.loads(keep[-1][1])["entry_hash"]
            conn.execute("DELETE FROM audit_entries WHERE idx >= 2")
            conn.execute(
                "UPDATE audit_meta SET value=? WHERE key='chain'",
                (json.dumps({"length": 2, "head_hash": head},
                            sort_keys=True),))
            conn.commit()
            conn.close()
            os.remove(state + ".anchor.json")
            with self.assertRaises(AuditError):
                Kernel(state_path=state)

    def test_admin_substitution_refused(self):
        with tempfile.TemporaryDirectory() as d:
            state, *_ = build_state(d)
            conn = sqlite3.connect(state)
            payload, = conn.execute(
                "SELECT payload FROM security_state").fetchone()
            obj = json.loads(payload)
            for row in obj["principals"]:
                if row["principal_id"] == "root":
                    row["public_key_ed25519"] = \
                        ActorKey().public_key_hex
            new = canonical_json(obj).decode()
            digest = hashlib.sha256(new.encode()).hexdigest()
            conn.execute(
                "UPDATE security_state SET payload=?, sha256=?",
                (new, digest))
            conn.commit()
            conn.close()
            anchor = json.load(open(state + ".anchor.json"))
            anchor["state_sha256"] = digest
            json.dump(anchor, open(state + ".anchor.json", "w"))
            with self.assertRaises(AuditError):
                Kernel(state_path=state)


class TestNR5IncrementalPerf(unittest.TestCase):
    def test_durable_latency_flat_over_1500_requests(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.db")
            k = Kernel(state_path=state)
            try:
                ak = ActorKey()
                k.register_principal(
                    Principal("root", "service", None,
                              ak.public_key_hex), genesis=True)
                lk = ActorKey()
                alice = enroll_principal(
                    k, ak, Principal("alice", "agent", "h-alice",
                                     lk.public_key_hex))
                auth = grant_authority(
                    k, ak, "alice", ["echo"], max_calls=100000,
                    budget=1e9, risk_ceiling="R1")
                times = []
                for i in range(1500):
                    e = Effect(uuid.uuid4().hex, "echo", "alice",
                               None, {"i": i}, 0.0, "R1")
                    sig = sign_request(lk, e, "mock",
                                       deployment_id=k.deployment_id)
                    t = time.perf_counter()
                    r = k.gateway.submit(alice, auth, e, "mock",
                                         signature_hex=sig)
                    times.append((time.perf_counter() - t) * 1000)
                    self.assertEqual(r.status, "executed", r.reason)
                first = statistics.median(times[:100])
                last = statistics.median(times[-100:])
                # Flat, not linear-in-history (was 1.8 -> 59.8ms).
                # R6 L-08: median + generous bound; the regression
                # this guards is 30x growth, not machine noise.
                self.assertLess(last, max(5 * first, first + 10.0),
                                f"first100={first:.2f}ms "
                                f"last100={last:.2f}ms")
                self.assertLessEqual(len(k.learning.decisions), 1000)
            finally:
                k.close()
            k2 = Kernel(state_path=state)
            try:
                self.assertGreater(len(k2.learning.decisions), 0)
                self.assertGreater(len(k2.audit.entries), 3000)
            finally:
                k2.close()


# R5-1: isolate config/state (anchor key, high-water marks,
# default state path) from the real HOME for this module.
try:
    from _isolation import setUpModule, tearDownModule  # noqa: F401
except ImportError:  # run as tests.<module> from repo root
    from tests._isolation import setUpModule, tearDownModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
