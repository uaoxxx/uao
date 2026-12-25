"""Signed IPC to a separate kernel process over a Unix socket.

Protocol: one JSON line per request {principal_id, effect:{...},
signature} where signature is Ed25519 over the canonical request body,
verified by the kernel process with the principal's public key only.
Responses are signed with the kernel *service* key (not a human key).
"""
from __future__ import annotations
import json, os, socket, threading, uuid
from .categories import Effect, Principal, canonical_json
from .client import ActorKey
from .crypto import verify_ed25519
from .kernel import Kernel

class KernelServer:
    def __init__(self, socket_path: str, kernel: Kernel | None = None):
        self.socket_path = socket_path
        self.kernel = kernel or Kernel()
        self.service_key = ActorKey()  # service identity, never a human
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
    @property
    def service_public_key_hex(self) -> str:
        return self.service_key.public_key_hex
    def start(self):
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.socket_path)
        self._srv.listen(16)
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk: break
                    data += chunk
                resp = self.handle(data)
                conn.sendall(json.dumps(resp).encode() + b"\n")
    def handle(self, raw: bytes) -> dict:
        try:
            req = json.loads(raw.decode())
            body = {"principal_id": req["principal_id"], "effect": req["effect"]}
            principal = self.kernel.principals.get(req["principal_id"])
            if principal is None or not principal.public_key_ed25519:
                return self._signed({"status": "denied", "reason": "unknown principal"})
            if not verify_ed25519(principal.public_key_ed25519, canonical_json(body),
                                  req.get("signature", "")):
                return self._signed({"status": "denied", "reason": "bad IPC signature"})
            e = req["effect"]
            effect = Effect(e.get("effect_id") or uuid.uuid4().hex, e["operation"],
                            req["principal_id"], e.get("resource"),
                            e.get("parameters", {}), float(e.get("cost", 0)),
                            e.get("risk", "R1"),
                            e.get("idempotency_key") or uuid.uuid4().hex)
            authority = self.kernel.grant(req["principal_id"], [e["operation"]],
                                          risk_ceiling="R3")
            # Gateway re-verifies signature over fingerprint; sign that here is
            # impossible (no human key) — IPC layer already authenticated, so
            # submit via a principal view without key requirement is NOT done:
            # instead pass the IPC signature check as step-1 and call gateway
            # with signature over fingerprint supplied by client if present.
            result = self.kernel.gateway.submit(
                principal, authority, effect, req.get("adapter", "mock"),
                signature_hex=req.get("effect_signature"))
            return self._signed({"status": result.status, "reason": result.reason,
                                 "effect_id": result.effect_id, "output": result.output})
        except Exception as e:
            return self._signed({"status": "denied", "reason": f"malformed IPC: {e}"})
    def _signed(self, payload: dict) -> dict:
        return {"payload": payload,
                "service_signature": self.service_key.sign(canonical_json(payload))}
    def stop(self):
        self._stop.set()
        if self._srv: self._srv.close()
        if self._thread: self._thread.join(timeout=3)
        if os.path.exists(self.socket_path): os.unlink(self.socket_path)

class KernelClient:
    def __init__(self, socket_path: str, principal_id: str, key: ActorKey,
                 service_public_key_hex: str | None = None):
        self.socket_path, self.principal_id, self.key = socket_path, principal_id, key
        self.service_public_key_hex = service_public_key_hex
    def submit_effect(self, operation: str, parameters: dict | None = None,
                      risk: str = "R1", adapter: str = "mock") -> dict:
        effect_id = uuid.uuid4().hex
        effect_dict = {"effect_id": effect_id, "operation": operation,
                       "resource": None, "parameters": parameters or {},
                       "cost": 0, "risk": risk}
        # effect fingerprint signature (gateway step 1)
        probe = Effect(effect_id, operation, self.principal_id, None,
                       parameters or {}, 0.0, risk)
        # NOTE: idempotency_key differs server-side; fingerprint includes it,
        # so client sends the full probe fields incl. idempotency via effect
        # dict extension below.
        effect_dict["idempotency_key"] = probe.idempotency_key
        body = {"principal_id": self.principal_id, "effect": effect_dict}
        req = dict(body)
        req["signature"] = self.key.sign(canonical_json(body))
        req["effect_signature"] = self.key.sign(
            canonical_json({"fingerprint": probe.request_fingerprint()}))
        req["adapter"] = adapter
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.socket_path)
            s.sendall(json.dumps(req).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk: break
                data += chunk
        resp = json.loads(data.decode())
        if self.service_public_key_hex:
            ok = verify_ed25519(self.service_public_key_hex,
                                canonical_json(resp["payload"]),
                                resp.get("service_signature", ""))
            resp["service_signature_valid"] = ok
        return resp
