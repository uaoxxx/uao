"""Signed IPC to a separate kernel process over a Unix socket.

Protocol v2: one JSON line per request
  {v: 2, principal_id, adapter, nonce, issued_at, effect: {...},
   effect_signature, approval_id?, signature}
``signature`` is Ed25519 over the canonical JSON of *every* other field
(I-03: adapter, nonce, effect, effect_signature, approval_id are all
inside the signature; tampering with any of them invalidates it).
``effect_signature`` is the gateway step-1 signature over the effect
fingerprint, as before. Responses are signed with the kernel *service*
key (not a human key).

Security properties (adversarial audit):
  I-01  The server never grants itself authority. It only uses an
        authority already registered in the kernel for the authenticated
        principal (see client.registered_authorities for the assumed
        kernel interface). Unregistered principal, principal without a
        public key, or principal with no registered authority => denied
        and audited. The old ``kernel.grant(..., risk_ceiling="R3")``
        self-grant is gone.
  I-02  Replay: each (principal_id, nonce) is consumed exactly once,
        before dispatch, and ``issued_at`` must be fresh. Re-sending the
        identical signed bytes is denied. Nonce state is in-memory per
        SignedSubmitter instance: a server restart forgets consumed
        nonces, but the freshness window bounds that exposure and the
        kernel reconciler's idempotency registry is the backstop.
  I-04  cost must be a finite, non-negative JSON number. NaN/Infinity
        literals, "nan"/"inf" strings, bools and negatives are rejected
        before any authority/policy check.
  I-05  Thread per connection with a per-connection timeout and a bounded
        number of concurrent connections; one idle client cannot block
        others.
  I-06  BrokenPipe / abrupt client disconnect is caught per connection;
        the accept loop keeps serving.

The same SignedSubmitter core backs the HTTP API submit endpoint
(api.py, O-01), so both transports share authentication, replay and
authority rules. Note each transport instance keeps its own nonce set.
"""
from __future__ import annotations
import hashlib, json, math, os, socket, threading, time, uuid
from .categories import (Authority, Effect, RISK_LEVELS,
                         canonical_json, request_signing_message)
from .client import ActorKey, select_registered_authority
from .crypto import verify_ed25519
from .errors import CapacityError, CryptoError, UnknownOutcomeError
from .kernel import Kernel

PROTOCOL_VERSION = 2
MAX_REQUEST_BYTES = 1 << 20
MAX_NONCES = 100_000
# F-34: per-principal cap inside the global cap, so one authorised
# signer flooding fresh nonces cannot fill the whole store and deny
# every other principal until the window expires.  5000 fresh
# requests per principal per 300s window is far above legitimate
# signed-submit rates here; colluding principals can still fill the
# global cap (declared limit, fail-closed rather than forgetting).
MAX_NONCES_PER_PRINCIPAL = 5_000
FRESHNESS_WINDOW_SECONDS = 300.0

def _reject_constant(name: str):
    raise ValueError(f"non-finite JSON constant {name!r} rejected")

def _no_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key {k!r} rejected")
        obj[k] = v
    return obj

def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # e.g. 1e999 -> inf
        raise ValueError(f"non-finite JSON number {text!r} rejected")
    return value

def parse_request_json(raw: bytes) -> dict:
    """Strict JSON: no NaN/Infinity literals, no duplicate keys, object only."""
    req = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant,
                     parse_float=_finite_float,
                     object_pairs_hook=_no_duplicate_keys)
    if not isinstance(req, dict):
        raise ValueError("request must be a JSON object")
    return req

def authority_to_dict(a: Authority) -> dict:
    return {"authority_id": a.authority_id,
            "principal_id": a.principal_id,
            "operations": sorted(a.operations),
            "resources": sorted(a.resources),
            "expires_at": a.expires_at, "budget": a.budget,
            "max_depth": a.max_depth, "max_calls": a.max_calls,
            "risk_ceiling": a.risk_ceiling}

def authority_from_dict(row) -> Authority:
    if not isinstance(row, dict):
        raise ValueError("authority must be an object")
    return Authority(row["authority_id"], row["principal_id"],
                     frozenset(row["operations"]),
                     frozenset(row["resources"]),
                     row["expires_at"], row["budget"],
                     row["max_depth"], row["max_calls"],
                     row["risk_ceiling"])

def build_signed_request(key: ActorKey, principal_id: str, effect: Effect,
                         adapter: str = "mock", nonce: str | None = None,
                         issued_at: float | None = None,
                         approval_id: str | None = None,
                         deployment_id: str | None = None,
                         delegation_chain=None,
                         delegation_signatures=None) -> dict:
    """Build a fully-signed v2 request dict (used by client + API tests).
    R-01: deployment_id is inside the envelope and the effect
    signature; another deployment refuses both.  M-13: a delegation
    chain + link signatures may ride the envelope; both signatures
    cover them and the gateway verifies rooted attenuation + parent
    signatures exactly as in-process."""
    req = {
        "v": PROTOCOL_VERSION,
        "deployment_id": deployment_id,
        "principal_id": principal_id,
        "adapter": adapter,
        "nonce": nonce or uuid.uuid4().hex,
        "issued_at": time.time() if issued_at is None else issued_at,
        "effect": {
            "effect_id": effect.effect_id,
            "operation": effect.operation,
            "resource": effect.resource,
            "parameters": effect.parameters,
            "cost": effect.cost,
            "risk": effect.risk,
            "idempotency_key": effect.idempotency_key,
            "capability_id": effect.capability_id,
        },
        "effect_signature": key.sign(request_signing_message(
            effect, adapter, approval_id, delegation_chain,
            delegation_signatures, deployment_id=deployment_id)),
    }
    if approval_id is not None:
        req["approval_id"] = approval_id
    if delegation_chain:
        req["delegation_chain"] = [authority_to_dict(a)
                                   for a in delegation_chain]
        req["delegation_signatures"] = list(delegation_signatures or [])
    req["signature"] = key.sign(canonical_json(req))
    return req

class SignedSubmitter:
    """Transport-independent signed-submit core (IPC + HTTP API)."""

    def __init__(self, kernel: Kernel, freshness_window: float = FRESHNESS_WINDOW_SECONDS):
        self.kernel = kernel
        self.freshness_window = freshness_window
        # Insertion-ordered by consumption time (F-34 prune walks
        # only the expired prefix, not the whole dict per request).
        self._seen_nonces: dict[tuple[str, str], float] = {}
        self._nonce_counts: dict[str, int] = {}
        self._lock = threading.Lock()

    # -- audit best-effort: a denial must be auditable when possible, but a
    #    broken audit sink must not turn a denial into an execution.
    def _audit_deny(self, actor: str, why: str, effect_id: str | None = None):
        try:
            self.kernel.audit.append("deny", actor or "unknown",
                                     {"effect": effect_id, "step": "transport",
                                      "why": why})
        except Exception:
            pass

    def _deny(self, actor: str, why: str, effect_id: str | None = None) -> dict:
        self._audit_deny(actor, why, effect_id)
        return {"status": "denied", "reason": why, "effect_id": effect_id,
                "output": None}

    def _consume_nonce(self, principal_id: str, nonce: str, now: float) -> bool:
        """True if fresh (and now consumed), False if replay/capacity."""
        with self._lock:
            # F-34: prune only the expired prefix (insertion order
            # is consumption order); the old rebuild was O(n) on
            # every request once past half capacity.
            cutoff = now - self.freshness_window
            while self._seen_nonces:
                (old_principal, _), seen_at = next(
                    iter(self._seen_nonces.items()))
                if seen_at >= cutoff:
                    break
                del self._seen_nonces[(old_principal, _)]
                left = self._nonce_counts.get(old_principal, 1) - 1
                if left > 0:
                    self._nonce_counts[old_principal] = left
                else:
                    self._nonce_counts.pop(old_principal, None)
            key = (principal_id, nonce)
            if key in self._seen_nonces:
                return False
            if self._nonce_counts.get(principal_id, 0) >= \
                    MAX_NONCES_PER_PRINCIPAL:
                return False  # this principal only; others unaffected
            if len(self._seen_nonces) >= MAX_NONCES:
                return False  # fail closed rather than forget consumed nonces
            self._seen_nonces[key] = now
            self._nonce_counts[principal_id] = \
                self._nonce_counts.get(principal_id, 0) + 1
            return True

    def handle_request(self, req) -> dict:
        actor = req.get("principal_id") if isinstance(req, dict) else None
        actor = actor if isinstance(actor, str) else "unknown"
        try:
            return self._handle(req, actor)
        except Exception as e:  # malformed input must fail closed, not crash
            return self._deny(actor, f"malformed request: {e}")

    def _handle(self, req, actor: str) -> dict:
        if not isinstance(req, dict):
            return self._deny(actor, "request must be a JSON object")
        if req.get("v") != PROTOCOL_VERSION:
            return self._deny(actor, f"unsupported protocol version {req.get('v')!r}")
        if req.get("deployment_id") != self.kernel.deployment_id:
            return self._deny(
                actor, "deployment_id mismatch: request signed for "
                       "another deployment (R-01)")
        principal_id = req.get("principal_id")
        if not isinstance(principal_id, str) or not principal_id:
            return self._deny(actor, "principal_id must be a non-empty string")
        principals = getattr(self.kernel, "principals", None) or {}
        principal = principals.get(principal_id)
        if principal is None:
            return self._deny(principal_id, "unknown principal (not registered in kernel)")
        if not principal.public_key_ed25519:
            return self._deny(principal_id,
                              "principal has no public key; signed transport refused")
        # I-03: signature covers every field except itself.
        signature = req.get("signature")
        signed_body = {k: v for k, v in req.items() if k != "signature"}
        if not isinstance(signature, str) or not verify_ed25519(
                principal.public_key_ed25519, canonical_json(signed_body), signature):
            return self._deny(principal_id, "bad request signature")
        # Field validation (all fields are authenticated at this point).
        adapter = req.get("adapter", "mock")
        if not isinstance(adapter, str) or not adapter:
            return self._deny(principal_id, "adapter must be a non-empty string")
        nonce = req.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return self._deny(principal_id, "nonce required (replay protection)")
        issued_at = req.get("issued_at")
        if (isinstance(issued_at, bool) or not isinstance(issued_at, (int, float))
                or not math.isfinite(issued_at)):
            return self._deny(principal_id, "issued_at must be a finite number")
        now = time.time()
        if abs(now - float(issued_at)) > self.freshness_window:
            return self._deny(principal_id, "stale request (outside freshness window)")
        e = req.get("effect")
        if not isinstance(e, dict):
            return self._deny(principal_id, "effect must be an object")
        effect_id = e.get("effect_id")
        operation = e.get("operation")
        resource = e.get("resource")
        parameters = e.get("parameters", {})
        risk = e.get("risk", "R1")
        idempotency_key = e.get("idempotency_key")
        cost = e.get("cost", 0)
        if not isinstance(effect_id, str) or not effect_id:
            return self._deny(principal_id, "effect_id required")
        if not isinstance(operation, str) or not operation:
            return self._deny(principal_id, "operation required", effect_id)
        if resource is not None and not isinstance(resource, str):
            return self._deny(principal_id, "resource must be a string or null", effect_id)
        if not isinstance(parameters, dict):
            return self._deny(principal_id, "parameters must be an object", effect_id)
        if risk not in RISK_LEVELS:
            return self._deny(principal_id, f"unknown risk {risk!r}", effect_id)
        if not isinstance(idempotency_key, str) or not idempotency_key:
            return self._deny(principal_id, "idempotency_key required", effect_id)
        # I-04: finite numeric cost only; bool is an int subclass, reject it.
        if (isinstance(cost, bool) or not isinstance(cost, (int, float))
                or not math.isfinite(cost) or cost < 0):
            return self._deny(principal_id,
                              "cost must be a finite, non-negative number", effect_id)
        approval_id = req.get("approval_id")
        if approval_id is not None and not isinstance(approval_id, str):
            return self._deny(principal_id, "approval_id must be a string", effect_id)
        effect_signature = req.get("effect_signature")
        if effect_signature is not None and not isinstance(effect_signature, str):
            return self._deny(principal_id, "effect_signature must be a string", effect_id)
        # I-02: consume the nonce before dispatch, exactly once.
        if not self._consume_nonce(principal_id, nonce, now):
            return self._deny(principal_id, "replayed nonce (request already consumed)",
                              effect_id)
        # M-13: delegation chain over the transport.  The gateway
        # verifies root registration, attenuation and every parent
        # link signature; transport only parses shapes.
        delegation_chain = None
        delegation_signatures = None
        raw_chain = req.get("delegation_chain")
        if raw_chain is not None:
            if not isinstance(raw_chain, list) or not raw_chain \
                    or len(raw_chain) > 32:
                return self._deny(principal_id,
                                  "delegation_chain must be a "
                                  "non-empty list (max 32)", effect_id)
            try:
                delegation_chain = [authority_from_dict(r)
                                    for r in raw_chain]
            except Exception as e:
                return self._deny(principal_id,
                                  f"malformed delegation_chain: {e}",
                                  effect_id)
            delegation_signatures = req.get("delegation_signatures")
            if not isinstance(delegation_signatures, list) or not all(
                    isinstance(x, str) for x in delegation_signatures):
                return self._deny(principal_id,
                                  "delegation_signatures must be a "
                                  "list of hex strings", effect_id)
        # I-01: only a kernel-registered authority; never mint one here.
        if delegation_chain:
            authority = delegation_chain[-1]
        else:
            authority = select_registered_authority(
                self.kernel, principal_id, operation, resource, risk,
                float(cost))
        if authority is None:
            return self._deny(
                principal_id,
                "no authority registered in kernel for principal (fail closed)",
                effect_id)
        capability_id = e.get("capability_id")
        if capability_id is not None and not isinstance(capability_id, str):
            return self._deny(principal_id, "capability_id must be a string",
                              effect_id)
        effect = Effect(effect_id, operation, principal_id, resource, parameters,
                        float(cost), risk, idempotency_key,
                        capability_id=capability_id)
        try:
            result = self.kernel.gateway.submit(
                principal, authority, effect, adapter,
                signature_hex=effect_signature, approval_id=approval_id,
                delegation_chain=delegation_chain,
                delegation_signatures=delegation_signatures)
        except CapacityError as exc:
            return self._deny(principal_id, f"capacity: {exc}", effect_id)
        except UnknownOutcomeError as exc:
            # e.g. retry of an unreconciled unknown_outcome: say so honestly.
            return {"status": "unknown_outcome", "reason": str(exc),
                    "effect_id": effect_id, "output": None}
        except Exception as exc:
            # Cannot prove the effect was not dispatched: do not claim denied.
            return {"status": "unknown_outcome",
                    "reason": f"gateway error after acceptance; outcome unknown: {exc}",
                    "effect_id": effect_id, "output": None}
        return {"status": result.status, "reason": result.reason,
                "effect_id": result.effect_id, "output": result.output,
                "decision_id": result.decision_id,
                "effective_risk": result.effective_risk,
                "model_proposal": result.model_proposal}

class KernelServer:
    def __init__(self, socket_path: str, kernel: Kernel | None = None,
                 connection_timeout: float = 5.0, max_connections: int = 64):
        self.socket_path = socket_path
        self.kernel = kernel or Kernel()
        self.service_key = ActorKey()  # service identity, never a human
        self.submitter = SignedSubmitter(self.kernel)
        self.connection_timeout = connection_timeout
        self._slots = threading.BoundedSemaphore(max_connections)
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
    @property
    def service_public_key_hex(self) -> str:
        return self.service_key.public_key_hex
    def start(self):
        if os.path.exists(self.socket_path):
            # R6 L-05: only ever unlink a stale socket, never an
            # arbitrary file at the configured path.
            import stat as _stat
            if not _stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                raise OSError(
                    f"refusing to unlink non-socket path "
                    f"{self.socket_path!r} (R6 L-05)")
            os.unlink(self.socket_path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Restrictive umask before bind closes the permission
        # window; chmod failure is fatal (fail closed), not passed.
        old_umask = os.umask(0o177)
        try:
            self._srv.bind(self.socket_path)
        finally:
            os.umask(old_umask)
        try:
            os.chmod(self.socket_path, 0o600)
        except OSError:
            self._srv.close()
            self._srv = None
            raise
        self._srv.listen(64)
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="uaoxxx-ipc-accept")
        self._thread.start()
    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue  # transient accept error must not kill the server
            if not self._slots.acquire(blocking=False):
                try:
                    conn.close()  # at capacity: fail closed, keep serving others
                except OSError:
                    pass
                continue
            t = threading.Thread(target=self._serve_conn, args=(conn,),
                                 daemon=True, name="uaoxxx-ipc-conn")
            t.start()
    def _serve_conn(self, conn: socket.socket):
        try:
            conn.settimeout(self.connection_timeout)  # I-05
            data = b""
            while not data.endswith(b"\n") and len(data) <= MAX_REQUEST_BYTES:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            if not data.strip():
                return  # client went away without a request; nothing to do
            resp = self.handle(data)
            conn.sendall(json.dumps(resp).encode() + b"\n")
        except (BrokenPipeError, ConnectionResetError, socket.timeout, OSError):
            pass  # I-06: a dead/slow client never kills the server
        except Exception:
            pass  # per-connection isolation; accept loop is unaffected
        finally:
            self._slots.release()
            try:
                conn.close()
            except OSError:
                pass
    def handle(self, raw: bytes) -> dict:
        if len(raw) > MAX_REQUEST_BYTES:
            payload = {"status": "denied", "reason": "request too large",
                       "effect_id": None, "output": None}
            return self._signed(payload)
        try:
            req = parse_request_json(raw)
        except Exception as e:
            payload = {"status": "denied", "reason": f"malformed IPC: {e}",
                       "effect_id": None, "output": None}
            self.submitter._audit_deny("unknown", payload["reason"])
            return self._signed(payload)
        return self._signed(self.submitter.handle_request(req))
    def _signed(self, payload: dict) -> dict:
        return {"payload": payload,
                "service_signature": self.service_key.sign(canonical_json(payload))}
    def stop(self):
        self._stop.set()
        if self._srv:
            try:
                self._srv.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

class KernelClient:
    def __init__(self, socket_path: str, principal_id: str, key: ActorKey,
                 service_public_key_hex: str | None = None,
                 timeout: float = 10.0,
                 deployment_id: str | None = None):
        self.socket_path, self.principal_id, self.key = socket_path, principal_id, key
        self.service_public_key_hex = service_public_key_hex
        self.timeout = timeout
        # R-01: the target deployment's id (kernel status()); requests
        # signed for another deployment are refused there.
        self.deployment_id = deployment_id
    def submit_effect(self, operation: str, parameters: dict | None = None,
                      risk: str = "R1", adapter: str = "mock",
                      resource: str | None = None, cost: float = 0.0,
                      approval_id: str | None = None,
                      delegation_chain=None,
                      delegation_signatures=None) -> dict:
        if (isinstance(cost, bool) or not isinstance(cost, (int, float))
                or not math.isfinite(cost) or cost < 0):
            raise ValueError("cost must be a finite, non-negative number")
        effect = Effect(uuid.uuid4().hex, operation, self.principal_id, resource,
                        parameters or {}, float(cost), risk)
        req = build_signed_request(
            self.key, self.principal_id, effect, adapter=adapter,
            approval_id=approval_id, deployment_id=self.deployment_id,
            delegation_chain=delegation_chain,
            delegation_signatures=delegation_signatures)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect(self.socket_path)
            s.sendall(json.dumps(req).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n") and len(data) <= MAX_REQUEST_BYTES:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        resp = json.loads(data.decode())
        if self.service_public_key_hex:
            ok = verify_ed25519(self.service_public_key_hex,
                                canonical_json(resp["payload"]),
                                resp.get("service_signature", ""))
            resp["service_signature_valid"] = ok
            if not ok:
                raise CryptoError("IPC response service signature invalid (fail closed)")
        return resp

# Request fingerprint helper (diagnostics/tests): stable hash of signed bytes.
def request_fingerprint(req: dict) -> str:
    return hashlib.sha256(canonical_json(
        {k: v for k, v in req.items() if k != "signature"})).hexdigest()
