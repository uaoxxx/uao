"""Local authenticated HTTP API (stdlib http.server) + static Web UI.

Authentication: bearer token compared in constant time against a
SHA-256 hash supplied by the operator; unauthenticated requests fail
closed (401).  The token authenticates *transport* only -- every
state-changing endpoint additionally requires the relevant Ed25519
signature, verified by the kernel.  A token alone can execute,
enroll, grant or approve nothing.

Official bootstrap (comprehensive audit C-04): a fresh ``serve``
reaches a first executed effect through this interface only:

  GET  /api/status                 deployment_id, bootstrap_complete,
                                   model_mode, audit/anchor honesty
  POST /api/bootstrap/genesis      {principal, nonce, issued_at,
                                   signature_hex} -- genesis key signs
                                   kernel.genesis_signing_message;
                                   ONE-TIME, second genesis refused
  POST /api/enroll                 {principal, authority?,
                                   enrollment_signature_hex}
                                   admin-signed (client.build_enroll_payload)
  POST /api/grant                  {principal_id, operations, ...,
                                   authority_id, nonce, expires_at,
                                   admin_signature_hex}
  POST /api/authority              {authority, admin_signature_hex}
  POST /api/capabilities/discover  {capability, discoverer_id,
                                   signature_hex}
  POST /api/capabilities/mature    {capability_id, approver_id,
                                   resources, test_evidence, nonce,
                                   expires_at, approver_signature_hex}
  POST /api/approvals              {effect, requester_id,
                                   approver_id, signature_hex}
                                   -> {approval_id, ...}
  POST /api/submit                 signed v2 request
                                   (ipc.build_signed_request, incl.
                                   delegation_chain M-13)
                                   200 executed / 403 denied /
                                   202 unknown_outcome
  POST /api/reconcile              {effect_id, resolution, evidence}
                                   evidence signed by an adapter-bound
                                   principal or distinct attested
                                   human only (H-01); the signed
                                   evidence payload must carry
                                   payload["resolution"] == resolution
                                   (N-R3), and a refused reconcile is
                                   audited (reconcile_refused), not
                                   silently swallowed as a bare 403
  POST /api/adapter-bindings       {adapter, principal_id,
                                   admin_signature_hex} (H-01)
  POST /api/learning/outcome       {decision_id, outcome,
                                   principal_id, nonce, issued_at,
                                   signature_hex} (M-07; may create an
                                   audited evolution proposal)
  POST /api/learning/propose       signed evolution-proposal trigger
  POST /api/shell/mutate           {context, principal_id, nonce,
                                   issued_at, signature_hex} attested
                                   human shell mutation (M-07)
  GET  /api/audit/verify           chain + anchor verification
  GET  / , /index.html             Web UI shell (no data)

Client payload builders live in client.py (build_genesis_payload,
build_enroll_payload, build_grant_payload, build_mature_payload,
build_approval_payload, build_reconcile_payload,
build_outcome_payload, build_shell_mutate_payload); private keys
never leave the client.

Bind (O-02): explicit host/port win; else UAOXXX_BIND_HOST /
UAOXXX_PORT; else 127.0.0.1 and an ephemeral port.

Web UI (L-16): ONE source of truth -- the packaged
``uaoxxx/web/index.html`` (pyproject package-data).  An explicit
``web_dir``/``UAOXXX_WEB_DIR`` override wins for development; there
is no second copy in the repo root and no embedded duplicate page.

Deployment identity (S-01) and durable security state (C-02/C-05):
the official serve path builds the kernel via
``kernel.official_kernel``; state, audit chain and anchor persist
across restarts and ``/api/status`` reports them honestly.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .categories import Capability, Effect, Principal
from .crypto import verify_ed25519
from .errors import UaoxxxError
from .ipc import (MAX_REQUEST_BYTES, SignedSubmitter,
                  authority_from_dict, parse_request_json)
from .kernel import Kernel, genesis_signing_message

_POST_PATHS = {
    "/api/submit", "/api/bootstrap/genesis", "/api/enroll",
    "/api/grant", "/api/authority", "/api/capabilities/discover",
    "/api/capabilities/mature", "/api/approvals", "/api/reconcile",
    "/api/adapter-bindings", "/api/learning/outcome",
    "/api/learning/propose", "/api/learning/apply",
    "/api/shell/mutate",
}


def _resolve_web_index(web_dir: str | None) -> bytes:
    candidates: list[str] = []
    if web_dir:
        candidates.append(os.path.join(web_dir, "index.html"))
    env_dir = os.environ.get("UAOXXX_WEB_DIR")
    if env_dir:
        candidates.append(os.path.join(env_dir, "index.html"))
    try:  # the single packaged source (L-16)
        from importlib.resources import files
        candidates.append(str(files("uaoxxx").joinpath(
            "web", "index.html")))
    except Exception:
        pass
    candidates.append(os.path.join(os.path.dirname(__file__),
                                   "web", "index.html"))
    for path in candidates:
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            continue
    # Honest stub, not a duplicate UI copy: package data is missing.
    return (b"<!DOCTYPE html><html><head><meta charset='utf-8'>"
            b"<title>uaoxxx</title></head><body><h1>uaoxxx</h1>"
            b"<p>Web UI package data missing; API is available "
            b"under /api/status.</p></body></html>")


def _principal_from(row) -> Principal:
    if not isinstance(row, dict):
        raise ValueError("principal must be an object")
    return Principal(row["principal_id"], row["kind"],
                     row.get("human_identity_id"),
                     row.get("public_key_ed25519"))


def _effect_from(row, principal_id: str) -> Effect:
    if not isinstance(row, dict):
        raise ValueError("effect must be an object")
    return Effect(row["effect_id"], row["operation"], principal_id,
                  row.get("resource"), row.get("parameters", {}),
                  float(row.get("cost", 0.0)), row.get("risk", "R1"),
                  idempotency_key=row["idempotency_key"],
                  capability_id=row.get("capability_id"))


def make_server(kernel: Kernel, token_hash_hex: str,
                host: str | None = None, port: int | None = None,
                web_dir: str | None = None,
                expected_genesis_public_key_hex: str | None = None,
                allow_first_comer_genesis: bool = False):
    if (not isinstance(token_hash_hex, str) or len(token_hash_hex) != 64
            or any(c not in "0123456789abcdef"
                   for c in token_hash_hex.lower())):
        raise ValueError(
            "token_hash_hex must be a SHA-256 hex digest (fail closed)")
    if host is None:
        host = os.environ.get("UAOXXX_BIND_HOST", "127.0.0.1")
    if port is None:
        port = int(os.environ.get("UAOXXX_PORT", "0"))
    index_html = _resolve_web_index(web_dir)
    submitter = SignedSubmitter(kernel)
    _refused_window = {"start": 0.0, "count": 0, "suppressed": 0}

    def _min_failures(req: dict) -> int:
        v = req.get("min_failures", 3)
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError(
                "min_failures must be a positive integer (R6 M-08)")
        return v

    def dispatch(path: str, req: dict) -> tuple[int, dict]:
        """Signed official-path endpoints; kernel verifies all."""
        if path == "/api/submit":
            result = submitter.handle_request(req)
            code = {"executed": 200, "denied": 403,
                    "unknown_outcome": 202}.get(result["status"], 200)
            return code, result
        if path == "/api/bootstrap/genesis":
            principal = _principal_from(req.get("principal"))
            nonce, issued_at = req.get("nonce"), req.get("issued_at")
            if not isinstance(nonce, str) or not nonce or \
                    not isinstance(issued_at, (int, float)) or \
                    abs(time.time() - float(issued_at)) > 300:
                raise ValueError(
                    "genesis requires a fresh nonce/issued_at")
            if kernel.admin_principal_id is not None:
                return 409, {"status": "denied",
                             "reason": "genesis already complete for "
                                       "this deployment; genesis is "
                                       "one-time (C-04/C-05)"}
            expected = (expected_genesis_public_key_hex or
                        os.environ.get(
                            "UAOXXX_GENESIS_PUBLIC_KEY_HEX") or "")
            if expected:
                if (principal.public_key_ed25519 or "").lower() != \
                        expected.strip().lower():
                    raise ValueError(
                        "genesis principal key does not match the "
                        "operator-configured genesis public key; "
                        "first-comer genesis refused (R6 M-02)")
            elif not allow_first_comer_genesis and \
                    os.environ.get(
                        "UAOXXX_ALLOW_FIRST_COMER_GENESIS") != "1":
                raise ValueError(
                    "genesis requires operator-configured "
                    "UAOXXX_GENESIS_PUBLIC_KEY_HEX (or explicit "
                    "UAOXXX_ALLOW_FIRST_COMER_GENESIS=1); a transport "
                    "token alone must not choose the root admin "
                    "(R6 M-02)")
            if not principal.public_key_ed25519 or \
                    not verify_ed25519(
                        principal.public_key_ed25519,
                        genesis_signing_message(
                            principal,
                            deployment_id=kernel.deployment_id,
                            nonce=nonce, issued_at=issued_at),
                        req.get("signature_hex") or ""):
                raise ValueError(
                    "genesis proof-of-possession signature invalid; "
                    "open registration is refused (C-04)")
            kernel.register_principal(principal, genesis=True)
            return 201, {"status": "genesis_complete",
                         "admin_principal_id": principal.principal_id,
                         "deployment_id": kernel.deployment_id}
        if path == "/api/enroll":
            principal = _principal_from(req.get("principal"))
            authority = authority_from_dict(req["authority"]) \
                if req.get("authority") else None
            kernel.register_principal(
                principal, authority,
                enrollment_signature_hex=req.get(
                    "enrollment_signature_hex"))
            return 201, {"status": "enrolled",
                         "principal_id": principal.principal_id}
        if path == "/api/grant":
            auth = kernel.grant(
                req["principal_id"], req["operations"],
                resources=req.get("resources", ()),
                budget=req.get("budget", 1000.0),
                max_depth=req.get("max_depth", 3),
                max_calls=req.get("max_calls", 1000),
                risk_ceiling=req.get("risk_ceiling", "R3"),
                authority_id=req.get("authority_id"),
                nonce=req.get("nonce"),
                expires_at=req.get("expires_at"),
                admin_signature_hex=req.get("admin_signature_hex"))
            from .ipc import authority_to_dict
            return 201, {"status": "granted",
                         "authority": authority_to_dict(auth)}
        if path == "/api/authority":
            auth = kernel.register_authority(
                authority_from_dict(req.get("authority")),
                admin_signature_hex=req.get("admin_signature_hex"))
            from .ipc import authority_to_dict
            return 201, {"status": "registered",
                         "authority": authority_to_dict(auth)}
        if path == "/api/capabilities/discover":
            row = req.get("capability") or {}
            capability = Capability(
                row["capability_id"], row["operation"],
                row.get("risk", "R1"), tuple(row.get("resources", ())),
                row.get("description", ""))
            discoverer = kernel.principals.get(req.get("discoverer_id"))
            if discoverer is None:
                raise ValueError("discoverer is not registered")
            item = kernel.discover_capability(
                capability, discoverer,
                signature_hex=req.get("signature_hex"))
            return 201, {"status": "discovered",
                         "capability_id": capability.capability_id,
                         "stage": item.stage}
        if path == "/api/capabilities/mature":
            approver = kernel.principals.get(req.get("approver_id"))
            if approver is None:
                raise ValueError("approver is not registered")
            item = kernel.mature_capability(
                req["capability_id"], approver,
                resources=req.get("resources"),
                test_evidence=req.get("test_evidence"),
                approver_signature_hex=req.get(
                    "approver_signature_hex"),
                nonce=req.get("nonce"),
                expires_at=req.get("expires_at"))
            return 200, {"status": "matured",
                         "capability_id": req["capability_id"],
                         "stage": item.stage,
                         "resources": list(item.capability.resources)}
        if path == "/api/approvals":
            requester = kernel.principals.get(req.get("requester_id"))
            approver = kernel.principals.get(req.get("approver_id"))
            if requester is None or approver is None:
                raise ValueError(
                    "requester/approver is not registered")
            effect = _effect_from(req.get("effect"),
                                  requester.principal_id)
            approval = kernel.approve_effect(
                effect, requester, approver,
                signature_hex=req.get("signature_hex"))
            return 201, {"status": "approved",
                         "approval_id": approval.approval_id,
                         "effective_risk": approval.effective_risk,
                         "expires_at": approval.expires_at}
        if path == "/api/reconcile":
            from .categories import Evidence
            row = req.get("evidence") or {}
            try:
                evidence = Evidence(
                    row["evidence_id"], row["kind"], row["subject_id"],
                    row.get("payload", {}),
                    created_at=row.get("created_at", time.time()),
                    verified=True,
                    verification=row.get("verification"))
                result = kernel.reconcile_unknown(
                    req["effect_id"], evidence, req["resolution"])
            except (UaoxxxError, ValueError, KeyError, TypeError) as e:
                # N-R3: a refused reconcile (above all a resolution
                # that contradicts the signed evidence payload) is
                # an audited refusal, not a silent 403 -- the attempt
                # itself is evidence.  In durable mode audit.on_append
                # persists it.  The refusal then propagates to the
                # handler, which answers 403 denied.
                # R6 H-03: the audit actor is ALWAYS "api" -- the
                # claimed principal is unauthenticated caller text
                # and is recorded only as a claim.  Refusal entries
                # are rate-limited (20/min) so a token holder
                # cannot inflate the chain without bound.
                payload = row.get("payload") \
                    if isinstance(row, dict) else None
                verification = row.get("verification") \
                    if isinstance(row, dict) else None
                claimed = verification.get("principal_id") \
                    if isinstance(verification, dict) else None
                now = time.time()
                if now - _refused_window["start"] >= 60:
                    _refused_window.update(start=now, count=0)
                if _refused_window["count"] < 20:
                    _refused_window["count"] += 1
                    kernel.audit.append(
                        "reconcile_refused", "api",
                        {"effect": str(req.get("effect_id"))[:128],
                         "claimed_actor": str(claimed)[:128]
                         if claimed is not None else None,
                         "claimed_resolution":
                             str(req.get("resolution"))[:64],
                         "evidence_resolution": str(
                             payload.get("resolution"))[:64]
                         if isinstance(payload, dict) else None,
                         "reason": str(e)[:256],
                         "suppressed_refusals":
                             _refused_window["suppressed"]})
                    # R6 M-03: durable before answering, so
                    # SIGTERM cannot lose the refusal entry.
                    kernel.persist_now()
                else:
                    _refused_window["suppressed"] += 1
                raise
            return 200, result
        if path == "/api/adapter-bindings":
            result = kernel.bind_adapter_principal(
                req["adapter"], req["principal_id"],
                admin_signature_hex=req.get("admin_signature_hex"))
            return 201, {"status": "bound", **result}
        if path == "/api/learning/outcome":
            principal = kernel.principals.get(req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.record_later_outcome_signed(
                req["decision_id"], req["outcome"], principal,
                req.get("signature_hex"), req.get("nonce"),
                req.get("issued_at"))
            return 200, {"status": "recorded", **result}
        if path == "/api/learning/propose":
            principal = kernel.principals.get(req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.propose_evolution_signed(
                principal, req.get("signature_hex"), req.get("nonce"),
                req.get("issued_at"),
                min_failures=_min_failures(req))
            return 200, {"status": "proposed", **result}
        if path == "/api/learning/apply":
            principal = kernel.principals.get(req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.apply_evolution_signed(
                req["step_id"], principal, req.get("signature_hex"),
                req.get("nonce"), req.get("issued_at"))
            return 200, {"status": "applied", **result}
        if path == "/api/shell/mutate":
            principal = kernel.principals.get(req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.mutate_shell_signed(
                req["context"], principal, req.get("signature_hex"),
                req.get("nonce"), req.get("issued_at"))
            return 200, {"status": "mutated", **result}
        return 404, {"error": "not found"}

    _auth_failures: dict[str, list[float]] = {}

    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # R6 M-04: idle sockets die, threads recycle
        def log_message(self, *a):
            pass

        def _auth_ok(self) -> bool:
            ip = self.client_address[0] if self.client_address else "?"
            now = time.time()
            fails = [t for t in _auth_failures.get(ip, [])
                     if now - t < 60]
            _auth_failures[ip] = fails
            if len(fails) >= 20:  # R6 L-03: guessing throttle
                return False
            h = self.headers.get("Authorization", "")
            ok = h.startswith("Bearer ") and bool(h[7:]) and \
                hmac.compare_digest(
                    hashlib.sha256(h[7:].encode()).hexdigest(),
                    token_hash_hex.lower())
            if not ok:
                fails.append(now)
            return ok

        def _send(self, code, body: bytes, content_type: str):
            try:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass  # client went away; server keeps serving

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode(),
                       "application/json")

        def _unauthorized(self):
            return self._json(401,
                              {"error": "unauthorized (fail closed)"})

        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                return self._send(200, index_html,
                                  "text/html; charset=utf-8")
            if path == "/api/status":
                if not self._auth_ok():
                    return self._unauthorized()
                st = kernel.status()
                # R6 I-11: absolute anchor paths stay server-side.
                for k in ("anchor_key_file", "anchor_hwm_path",
                          "state_path", "anchor_path"):
                    if st.get(k):
                        st[k] = os.path.basename(str(st[k]))
                return self._json(200, st)
            if path == "/api/audit/verify":
                if not self._auth_ok():
                    return self._unauthorized()
                st = kernel.status()
                return self._json(200, {
                    "ok": st["audit_ok"], "chain_ok": st["chain_ok"],
                    "anchor_ok": st["anchor_ok"],
                    "detail": st["audit_detail"],
                    "anchor_detail": st["anchor_detail"],
                    "entries": st["audit_entries"]})
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            path = urlparse(self.path).path
            if path not in _POST_PATHS:
                return self._json(404, {"error": "not found"})
            if not self._auth_ok():
                return self._unauthorized()
            ctype = self.headers.get("Content-Type", "")
            if ctype and "application/json" not in ctype:
                return self._json(
                    415, {"error": "Content-Type must be "
                                   "application/json"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._json(411,
                                  {"error": "Content-Length required"})
            if length < 0 or length > MAX_REQUEST_BYTES:
                return self._json(413, {"error": "request too large"})
            raw = self.rfile.read(length) if length else b""
            try:
                req = parse_request_json(raw)
            except Exception as e:
                return self._json(400, {
                    "status": "denied",
                    "reason": f"malformed request: {e}",
                    "effect_id": None, "output": None})
            try:
                code, result = dispatch(path, req)
            except (UaoxxxError, ValueError, KeyError, TypeError) as e:
                return self._json(403, {"status": "denied",
                                        "reason": str(e)})
            except Exception:  # fail closed, never crash handler
                return self._json(500, {
                    "status": "error",
                    "reason": "internal error (fail closed)"})
            return self._json(code, result)

    server = _APIServer((host, port), Handler)
    return server


class _APIServer(ThreadingHTTPServer):
    """N-R7 (re-audit 2026-12-26): the stdlib default listen backlog
    (request_queue_size=5) reset connections under ~30 concurrent
    clients (2-6 ConnectionResetError per run).  The backlog must be
    a class attribute -- listen() runs inside the constructor, so
    setting it on the instance afterwards would change nothing.
    daemon_threads so a stuck handler thread cannot block shutdown.
    """
    daemon_threads = True
    request_queue_size = 128
    max_threads = 64

    def __init__(self, *a, **kw):
        import threading
        self._slots = threading.BoundedSemaphore(self.max_threads)
        super().__init__(*a, **kw)

    def process_request(self, request, client_address):
        # R6 M-04: bounded handler threads; excess connections are
        # closed immediately instead of spawning unbounded threads.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
