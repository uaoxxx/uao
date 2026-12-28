"""Local authenticated HTTP API (stdlib http.server) + static Web UI.

Authentication: bearer token compared in constant time against a
SHA-256 hash supplied by the operator; unauthenticated requests fail
closed (401).  The token authenticates *transport* only -- every
state-changing endpoint additionally requires the relevant Ed25519
signature, verified by the kernel.  A token alone can execute,
enroll, grant or approve nothing: an approval in particular
requires the approver's own valid Ed25519 signature at every risk
level (R0-R3, C-01), so naming an approver_id in the request body
without signature_hex is refused and audited as unauthenticated,
never attributed to the named approver.

Official bootstrap (comprehensive audit C-04): a fresh ``serve``
reaches a first executed effect through this interface only:

  GET  /api/status                 deployment_id, bootstrap_complete,
                                   model_mode, audit/anchor honesty
  POST /api/bootstrap/genesis      {principal, nonce, issued_at,
                                   signature_hex} -- genesis key signs
                                   kernel.genesis_signing_message;
                                   ONE-TIME, second genesis refused
  POST /api/enroll                 {principal, authority?,
                                   enrollment_signature_hex,
                                   identity_ceremony?}
                                   admin-signed admission; a
                                   human_identity_id additionally
                                   needs the M-of-N identity ceremony
                                   in quorum mode (S-02,
                                   client.build_enroll_payload)
  POST /api/identity/revoke-registrar {public_key_hex,
                                   admin_signature_hex} (S-02)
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
UAOXXX_PORT; else 127.0.0.1 and an ephemeral port.  A non-loopback
bind over plain HTTP is REFUSED unless the operator explicitly
acknowledges it with UAOXXX_ALLOW_NON_LOOPBACK_HTTP=1 (F-09: the
bearer token would travel in cleartext; the acknowledgement is for
deployments like the container image, where the host port stays
loopback or a TLS-terminating proxy fronts the service).

Web UI (L-16): ONE source of truth -- the packaged
``uaoxxx/web/index.html`` (pyproject package-data).  An explicit
``web_dir``/``UAOXXX_WEB_DIR`` override wins for development; there
is no second copy in the repo root and no embedded duplicate page.

Process separation (stage 2 S-01): the official ``serve`` path
runs this HTTP layer as a proxy in its own process; the kernel
(built via ``kernel.official_kernel``) lives in a separate kernel
process behind HMAC-signed Unix-socket RPC (ipc.KernelRPCServer /
make_dispatch).  The HTTP process holds no kernel object or state.
``make_server(kernel, ...)`` remains the declared in-process
embedding for tests; status reports ``process_separation`` with
both pids either way.  State, audit chain and anchor persist in
the kernel process across restarts.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import selectors
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .categories import (Capability, Effect, Principal,
                         normalize_identity_id)
from .crypto import verify_ed25519
from .errors import UaoxxxError
from .ipc import (MAX_REQUEST_BYTES, KernelRPCError,
                  KernelRPCUnavailable, SignedSubmitter,
                  authority_from_dict, parse_request_json)
from .kernel import Kernel, genesis_signing_message

# R6 round-2 I-11 (completed): /api/status must never disclose an
# absolute server path -- model_dir, models_loaded paths and any
# path embedded in a reason/warning string are reduced to their
# basename at the API boundary.  Kernel.status() itself stays
# complete for the local operator/CLI.
_ABS_PATH_RE = re.compile(r"(?<![\w:])/(?:[\w.\-]+/)+[\w.\-]*")


def _lookup_principal(kernel, raw_id):
    """Registry lookup by canonical identity id (stage 4)."""
    try:
        return kernel.principals.get(
            normalize_identity_id(raw_id, "principal_id"))
    except Exception:
        return None

def _scrub_absolute_paths(obj):
    if isinstance(obj, dict):
        return {k: _scrub_absolute_paths(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_absolute_paths(v) for v in obj]
    if isinstance(obj, str):
        return _ABS_PATH_RE.sub(
            lambda m: os.path.basename(m.group(0).rstrip("/"))
            or "/", obj)
    return obj

_POST_PATHS = {
    "/api/submit", "/api/bootstrap/genesis", "/api/enroll",
    "/api/grant", "/api/authority", "/api/capabilities/discover",
    "/api/capabilities/mature", "/api/approvals", "/api/reconcile",
    "/api/adapter-bindings", "/api/learning/outcome",
    "/api/learning/propose", "/api/learning/apply",
    "/api/shell/mutate", "/api/identity/revoke-registrar",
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


def _is_loopback_host(host) -> bool:
    """True for loopback bind hosts only (F-09).  Anything else --
    0.0.0.0, ::, a LAN address, a hostname we cannot prove local --
    is non-loopback and needs the explicit acknowledgement."""
    if not isinstance(host, str):
        return False
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "::1"):
        return True
    parts = h.split(".")
    return len(parts) == 4 and parts[0] == "127" and all(
        p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def make_dispatch(kernel: Kernel,
                  expected_genesis_public_key_hex: str | None = None):
    """The kernel-side API dispatch (S-01).

    In the official serve path this runs ONLY inside the separate
    kernel process, behind the HMAC-signed Unix-socket RPC
    (ipc.KernelRPCServer); the HTTP process proxies to it and holds
    no kernel state.  In-process embedding (tests) may call it via
    make_server(kernel, ...) -- declared in_process mode."""
    submitter = SignedSubmitter(kernel)

    def _min_failures(req: dict) -> int:
        v = req.get("min_failures", 3)
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError(
                "min_failures must be a positive integer (R6 M-08)")
        return v

    def dispatch(path: str, req: dict) -> tuple[int, dict]:
        """Signed official-path endpoints; kernel verifies all."""
        if path == "/api/status":
            return 200, kernel.status()
        if path == "/api/audit/verify":
            st = kernel.status()
            return 200, {"ok": st["audit_ok"],
                         "chain_ok": st["chain_ok"],
                         "anchor_ok": st["anchor_ok"],
                         "detail": st["audit_detail"],
                         "anchor_detail": st["anchor_detail"],
                         "entries": st["audit_entries"]}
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
            # R6 M-02 / re-audit N-08+N-15: the operator MUST
            # configure UAOXXX_GENESIS_PUBLIC_KEY_HEX (the genesis
            # admin's Ed25519 public key, hex) before first boot --
            # documented in README/SECURITY/compose.  There is no
            # environment override back to first-comer genesis.
            # Honest limit (N-06): this expected key itself comes
            # from operator environment/config, unlike the
            # code-pinned lock/model keys -- whoever controls the
            # deployment environment BEFORE first boot chooses the
            # genesis admin.  That is an operator trust decision
            # (pin it in deployment config / owner question), not
            # something in-process code can remove; after genesis
            # completes it is one-time and cannot be re-opened.
            expected = (expected_genesis_public_key_hex or
                        os.environ.get(
                            "UAOXXX_GENESIS_PUBLIC_KEY_HEX") or "")
            if not expected.strip():
                raise ValueError(
                    "genesis requires operator-configured "
                    "UAOXXX_GENESIS_PUBLIC_KEY_HEX; a transport "
                    "token alone must not choose the root admin "
                    "(R6 M-02)")
            if (principal.public_key_ed25519 or "").lower() != \
                    expected.strip().lower():
                raise ValueError(
                    "genesis principal key does not match the "
                    "operator-configured genesis public key; "
                    "first-comer genesis refused (R6 M-02)")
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
                    "enrollment_signature_hex"),
                identity_ceremony=req.get("identity_ceremony"))
            return 201, {"status": "enrolled",
                         "principal_id": principal.principal_id}
        if path == "/api/identity/revoke-registrar":
            result = kernel.revoke_identity_registrar(
                req.get("public_key_hex"),
                admin_signature_hex=req.get("admin_signature_hex"))
            return 200, {"status": "revoked", **result}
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
            discoverer = _lookup_principal(kernel, req.get("discoverer_id"))
            if discoverer is None:
                raise ValueError("discoverer is not registered")
            item = kernel.discover_capability(
                capability, discoverer,
                signature_hex=req.get("signature_hex"))
            return 201, {"status": "discovered",
                         "capability_id": capability.capability_id,
                         "stage": item.stage}
        if path == "/api/capabilities/mature":
            approver = _lookup_principal(kernel, req.get("approver_id"))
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
            requester = _lookup_principal(kernel, req.get("requester_id"))
            approver = _lookup_principal(kernel, req.get("approver_id"))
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
                # and is recorded only as a claim.
                # Re-audit N-07: EVERY refusal is appended and
                # persisted.  The previous global 20/min window
                # silently dropped 30 of 50 refusal entries, so a
                # token holder could fill the window with junk and
                # erase evidence of real refused reconciles in the
                # same minute.  Chain growth by an authenticated
                # token holder is itself audited activity; it is
                # not a reason to drop evidence.
                payload = row.get("payload") \
                    if isinstance(row, dict) else None
                verification = row.get("verification") \
                    if isinstance(row, dict) else None
                claimed = verification.get("principal_id") \
                    if isinstance(verification, dict) else None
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
                     "reason": str(e)[:256]})
                # R6 M-03: durable before answering, so SIGTERM
                # cannot lose the refusal entry.
                kernel.persist_now()
                raise
            return 200, result
        if path == "/api/adapter-bindings":
            result = kernel.bind_adapter_principal(
                req["adapter"], req["principal_id"],
                admin_signature_hex=req.get("admin_signature_hex"))
            return 201, {"status": "bound", **result}
        if path == "/api/learning/outcome":
            principal = _lookup_principal(kernel, req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.record_later_outcome_signed(
                req["decision_id"], req["outcome"], principal,
                req.get("signature_hex"), req.get("nonce"),
                req.get("issued_at"))
            return 200, {"status": "recorded", **result}
        if path == "/api/learning/propose":
            principal = _lookup_principal(kernel, req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.propose_evolution_signed(
                principal, req.get("signature_hex"), req.get("nonce"),
                req.get("issued_at"),
                min_failures=_min_failures(req))
            return 200, {"status": "proposed", **result}
        if path == "/api/learning/apply":
            principal = _lookup_principal(kernel, req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            result = kernel.apply_evolution_signed(
                req["step_id"], principal, req.get("signature_hex"),
                req.get("nonce"), req.get("issued_at"))
            return 200, {"status": "applied", **result}
        if path == "/api/shell/mutate":
            principal = _lookup_principal(kernel, req.get("principal_id"))
            if principal is None:
                raise ValueError("principal is not registered")
            co_principal = _lookup_principal(
                kernel, req.get("co_principal_id")) \
                if req.get("co_principal_id") else None
            result = kernel.mutate_shell_signed(
                req["context"], principal, req.get("signature_hex"),
                req.get("nonce"), req.get("issued_at"),
                co_actor=co_principal,
                co_signature_hex=req.get("co_signature_hex"))
            return 200, {"status": "mutated", **result}
        return 404, {"error": "not found"}

    return dispatch


def make_server(kernel: Kernel | None, token_hash_hex: str,
                host: str | None = None, port: int | None = None,
                web_dir: str | None = None,
                expected_genesis_public_key_hex: str | None = None,
                rpc_client=None):
    """HTTP API server.  With ``rpc_client`` (official serve, S-01)
    this process is a pure proxy to the separate kernel process and
    ``kernel`` must be None -- no shared memory with the kernel.
    With a kernel object it is the declared in-process embedding."""
    if rpc_client is not None and kernel is not None:
        raise ValueError(
            "make_server: pass either a kernel (in-process) or an "
            "rpc_client (separate kernel process), not both (S-01)")
    if rpc_client is None and kernel is None:
        raise ValueError(
            "make_server requires a kernel or an rpc_client "
            "(fail closed, S-01)")
    if (not isinstance(token_hash_hex, str) or len(token_hash_hex) != 64
            or any(c not in "0123456789abcdef"
                   for c in token_hash_hex.lower())):
        raise ValueError(
            "token_hash_hex must be a SHA-256 hex digest (fail closed)")
    if host is None:
        host = os.environ.get("UAOXXX_BIND_HOST", "127.0.0.1")
    if not _is_loopback_host(host) and os.environ.get(
            "UAOXXX_ALLOW_NON_LOOPBACK_HTTP") != "1":
        raise ValueError(
            f"refusing to bind non-loopback host {host!r} over "
            "plain HTTP (F-09): the API token would travel in "
            "cleartext. Bind 127.0.0.1 (default), front it with a "
            "TLS-terminating proxy, or explicitly acknowledge with "
            "UAOXXX_ALLOW_NON_LOOPBACK_HTTP=1.")
    if port is None:
        port = int(os.environ.get("UAOXXX_PORT", "0"))
    index_html = _resolve_web_index(web_dir)
    if rpc_client is not None:
        dispatch = rpc_client.call
        separation_mode = "separate_kernel_process"
    else:
        dispatch = make_dispatch(
            kernel, expected_genesis_public_key_hex)
        separation_mode = "in_process"
    _auth_failures: dict[str, list[float]] = {}
    # R7 re-verify N-04, second round: EVERY bearer attempt
    # reserves a per-source rate slot BEFORE the token is
    # compared.  Excess attempts get an immediate 429 without
    # evaluation, so 429 no longer distinguishes a wrong guess
    # from the correct token and the evaluated rate per source
    # is bounded by the slot schedule, not by thread count.
    # Tradeoff, stated plainly: under a guessing flood from the
    # same source the correct token can also receive 429 (it is
    # not evaluated either); it succeeds on retry once a slot
    # frees (~1s), so there is delay, never permanent lockout.
    _auth_attempts: dict[str, list[float]] = {}
    _auth_next_slot: dict[str, float] = {}
    _auth_evaluated = [0]
    _auth_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        # Headers are already complete before a handler thread is
        # allocated (see _APIServer header gate, re-audit N-01);
        # this per-read timeout bounds a trickling request BODY
        # (only reachable with a valid token: auth is checked
        # before the body is read) and a stalled response.
        timeout = 5
        def log_message(self, *a):
            pass

        def _auth_ok(self) -> bool:
            # Missing/empty bearer is not an attempt: no slot, no
            # evaluation, immediate 401.
            h = self.headers.get("Authorization", "")
            if not (h.startswith("Bearer ") and h[7:]):
                return False
            ip = self.client_address[0] \
                if self.client_address else "?"
            now = time.time()
            with _auth_lock:
                attempts = [t for t in _auth_attempts.get(ip, [])
                            if now - t < 60]
                # Spacing grows with recent reserved attempts:
                # first 3 free, then 5ms doubling to a 200ms cap
                # (sustained evaluated rate <= ~5/s per source).
                spacing = 0.0
                if len(attempts) >= 3:
                    spacing = min(
                        0.20,
                        0.005 * 2 ** min(len(attempts) - 3, 6))
                slot = max(now, _auth_next_slot.get(ip, 0.0))
                wait = slot - now
                if wait > 1.0:
                    # Excess: 429 WITHOUT comparing the token.
                    # Correct and wrong are indistinguishable
                    # here, and nothing is reserved, so the
                    # schedule does not extend under flood.
                    self._rate_limited = True
                    return False
                attempts.append(now)
                _auth_attempts[ip] = attempts
                _auth_next_slot[ip] = slot + spacing
                if len(_auth_attempts) > 1024:
                    for stale in [k for k, v in
                                  list(_auth_attempts.items())
                                  if not v or now - v[-1] >= 60]:
                        del _auth_attempts[stale]
                        _auth_next_slot.pop(stale, None)
                        _auth_failures.pop(stale, None)
                    while len(_auth_attempts) > 1024:
                        old_ip = next(iter(_auth_attempts))
                        del _auth_attempts[old_ip]
                        _auth_next_slot.pop(old_ip, None)
                        _auth_failures.pop(old_ip, None)
            if wait > 0:
                time.sleep(wait)
            with _auth_lock:
                _auth_evaluated[0] += 1
            if hmac.compare_digest(
                    hashlib.sha256(h[7:].encode()).hexdigest(),
                    token_hash_hex.lower()):
                # A correct token clears the attempt ramp so a
                # legitimate holder is not throttled by its own
                # history; reserved slots already handed out are
                # not revoked.
                with _auth_lock:
                    _auth_attempts.pop(ip, None)
                    _auth_failures.pop(ip, None)
                return True
            with _auth_lock:
                fails = [t for t in _auth_failures.get(ip, [])
                         if now - t < 60]
                fails.append(now)
                _auth_failures[ip] = fails
            return False

        def _send(self, code, body: bytes, content_type: str):
            try:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                # Audit ed.7 R-06: the page where the token is
                # typed must not be frameable or load subresources.
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    # index.html is one inline script/style block;
                    # allow exactly that, nothing external.
                    "default-src 'none'; script-src 'unsafe-inline'; "
                    "style-src 'unsafe-inline'; connect-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; "
                    "form-action 'self'")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass  # client went away; server keeps serving

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode(),
                       "application/json")

        def send_error(self, code, message=None, explain=None):
            # Ed.7 review break: R-06 claimed CSP/X-Frame-Options on
            # EVERY response, but BaseHTTPRequestHandler.send_error
            # (501 unsupported method, 400 malformed request line)
            # bypassed _send and carried neither.  Route it through
            # _send with a generic body (no internal detail, R-07).
            try:
                self._send(code, json.dumps(
                    {"error": "request refused"}).encode(),
                    "application/json")
            except Exception:
                pass

        def _unauthorized(self):
            if getattr(self, "_rate_limited", False):
                return self._json(429, {
                    "error": "too many failed auth attempts "
                             "from this source (rate limited)"})
            return self._json(401,
                              {"error": "unauthorized (fail closed)"})

        def _host_ok(self) -> bool:
            # Audit ed.7 R-05: no Host validation let DNS
            # rebinding reach even the unauthenticated surface
            # with a foreign Host.  Allow loopback names, the
            # bind host, and operator-declared proxy hosts only.
            # Ed.7 review: duplicate Host headers are ambiguous
            # (front/back ends may read different ones) -- refuse.
            hosts = self.headers.get_all("Host") or []
            if len(hosts) > 1:
                return False
            raw = (hosts[0] if hosts else "").strip().lower()
            if not raw:
                # HTTP/1.0 raw clients send no Host; browsers
                # (the rebinding vector) always do.  A present
                # foreign Host is refused below either way.
                return getattr(self, "request_version",
                               "HTTP/1.1") == "HTTP/1.0"
            name = raw[1:].split("]", 1)[0] if raw.startswith("[") \
                else raw.split(":", 1)[0]
            name = name.rstrip(".")  # localhost. == localhost
            allowed = {"127.0.0.1", "localhost", "::1",
                       str(host).lower().rstrip(".")}
            for h in os.environ.get(
                    "UAOXXX_ALLOWED_HOSTS", "").split(","):
                h = h.strip().lower()
                if not h:
                    continue
                # An operator-declared host:port must match the
                # port-stripped name compared here.
                allowed.add(h[1:].split("]", 1)[0]
                            if h.startswith("[")
                            else h.split(":", 1)[0].rstrip("."))
            return name in allowed

        def do_GET(self):
            if not self._host_ok():
                return self._json(421, {"error": "misdirected request"})
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                return self._send(200, index_html,
                                  "text/html; charset=utf-8")
            if path == "/api/status":
                if not self._auth_ok():
                    return self._unauthorized()
                try:
                    _code, st = dispatch("/api/status", {})
                except KernelRPCUnavailable as e:
                    return self._json(503, {
                        "status": "unknown_outcome",
                        "reason": str(e)})
                except KernelRPCError as e:
                    return self._json(502, {
                        "status": "error", "reason": str(e)})
                # R6 I-11 + round-2 completion: absolute paths
                # stay server-side -- anchor/state paths AND
                # model_dir / models_loaded paths / paths embedded
                # in reason strings (the round-2 audit found
                # model_dir still absolute).  Known path keys are
                # reduced to basename, then every remaining string
                # is scrubbed of absolute-path substrings.
                for k in ("anchor_key_file", "anchor_hwm_path",
                          "state_path", "anchor_path", "model_dir"):
                    if st.get(k):
                        st[k] = os.path.basename(str(st[k]))
                st = _scrub_absolute_paths(st)
                # S-01: which process holds the kernel, measured.
                st["process_separation"] = {
                    "mode": separation_mode,
                    "http_pid": os.getpid(),
                    "kernel_pid": st.get("kernel_process_pid")}
                return self._json(200, st)
            if path == "/api/audit/verify":
                if not self._auth_ok():
                    return self._unauthorized()
                try:
                    code, result = dispatch("/api/audit/verify", {})
                except KernelRPCUnavailable as e:
                    return self._json(503, {
                        "status": "unknown_outcome",
                        "reason": str(e)})
                except KernelRPCError as e:
                    return self._json(502, {
                        "status": "error", "reason": str(e)})
                return self._json(code, result)
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._host_ok():
                return self._json(421, {"error": "misdirected request"})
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
            except Exception:
                # Audit ed.7 R-07: internal exception text (parser
                # stack-overflow detail etc.) stays server-side.
                return self._json(400, {
                    "status": "denied",
                    "reason": "malformed request",
                    "effect_id": None, "output": None})
            try:
                code, result = dispatch(path, req)
            except KernelRPCUnavailable as e:
                # S-01 cut at the kernel-process boundary: the
                # request may have reached the kernel, so submit
                # is unknown_outcome (202), never denied/executed
                # from proxy memory (there is none).
                if path == "/api/submit":
                    return self._json(202, {
                        "status": "unknown_outcome",
                        "reason": str(e), "effect_id": None,
                        "output": None})
                return self._json(503, {
                    "status": "unknown_outcome", "reason": str(e)})
            except KernelRPCError as e:
                return self._json(502, {
                    "status": "error", "reason": str(e)})
            except (KeyError, TypeError):
                # ed8 review: match official RPC path; shape errors
                # carry internal field names, generic reason.
                return self._json(403, {"status": "denied",
                                        "reason": "malformed request"})
            except (UaoxxxError, ValueError) as e:
                return self._json(403, {"status": "denied",
                                        "reason": str(e)})
            except Exception:  # fail closed, never crash handler
                return self._json(500, {
                    "status": "error",
                    "reason": "internal error (fail closed)"})
            return self._json(code, result)

    server = _APIServer((host, port), Handler)
    server.auth_failure_count = lambda: sum(
        len(v) for v in _auth_failures.values())
    # Tokens actually compared (429 excess never reaches the
    # comparison); exposed so tests can prove non-evaluation.
    server.auth_evaluated_count = lambda: _auth_evaluated[0]
    return server


class _APIServer(ThreadingHTTPServer):
    """Threading HTTP server with a non-blocking header gate.

    N-R7: the stdlib default listen backlog (request_queue_size=5)
    reset connections under ~30 concurrent clients; the backlog is
    a class attribute because listen() runs in the constructor.
    daemon_threads so a stuck handler cannot block shutdown.

    Re-audit N-01 (regression from R6 M-04): a bare 64-thread cap
    with a per-read timeout let 64 unauthenticated slow-trickle
    connections (one header line every <10s, forever) exhaust every
    handler thread and refuse the legitimate token holder -- worse
    than the unbounded version, which answered under 400 sockets.
    The fix separates pre-auth from post-auth resources:

    * Accepted sockets first enter a single-threaded selector gate.
      No handler thread is allocated until the complete request
      headers have arrived (peeked with MSG_PEEK, never consumed,
      so the handler still parses the untouched byte stream).
    * The gate holds up to ``max_pending_headers`` sockets (1024)
      with NO thread per socket, a total header deadline of
      ``header_deadline_seconds`` from accept (not per-read, so
      trickling does not extend it), and a header size cap.
      Slow/incomplete connections die at the deadline; they never
      occupy a worker.
    * R7 H-02: one source may hold at most
      ``max_pending_per_source`` (64) pending/ready sockets, so a
      single unauthenticated client cannot fill the global 1024
      queue.  When a source is at its cap (or the global queue is
      full) and a new connection from that same source arrives,
      the OLDEST still-incomplete pending socket from that source
      is evicted to make room: idle/trickling sockets are
      sacrificed for the newest connection, which is how a
      legitimate request from the SAME address (shared NAT, or
      the local flood test) still gets in and completes its
      headers instead of being refused behind 1030 idle sockets.
      Complete-header (ready) sockets are never evicted.  Honest
      limits: a source flooding new connections continuously can
      evict its own earlier incomplete sockets (including a
      legitimate one that has not finished its headers yet --
      the window is the time to send one header block), and
      many distinct sources can still fill the global queue;
      there is no network-level DDoS protection here.
    * R6 round-2 (CPU spin): a level-triggered selector plus
      MSG_PEEK never consumes the peeked bytes, so an incomplete
      header stayed "readable" forever and one unauthenticated
      1-byte connection spun the gate thread at 100% CPU
      (measured 3.0s CPU / 3.0s wall).  After an incomplete peek
      the socket is therefore UNREGISTERED and re-registered only
      after a backoff (0.1s doubling to 1.0s while the peeked
      length is unchanged); the selector then fires once, the
      gate re-peeks, and either dispatches (headers complete),
      closes (peer gone / over cap), or unregisters again.  A
      trickler costs at most ~1 peek/second and a legitimate
      client that completes its headers late is dispatched with
      at most ~1s added latency, well inside the header deadline.
    * Only complete-header requests consume one of ``max_threads``
      worker slots.  A legitimate request therefore succeeds while
      tricklers are pending (at most ``max_pending_per_source``
      per source, R7 H-02): its headers complete immediately and
      it is dispatched ahead of them.  Complete
      requests that arrive while all workers are busy queue in the
      gate (bounded, with their own deadline) instead of being
      closed outright.
    * Unauthenticated complete requests are answered 401 by the
      handler without reading a body, so they recycle workers
      immediately; a trickling body is only reachable with a valid
      token and is bounded by Handler.timeout per read.
    """
    daemon_threads = True
    request_queue_size = 512
    max_threads = 64
    max_pending_headers = 1024
    max_pending_per_source = 64
    max_header_bytes = 16384
    header_deadline_seconds = 10.0
    ready_deadline_seconds = 30.0

    def __init__(self, *a, **kw):
        self._slots = threading.BoundedSemaphore(self.max_threads)
        self._gate_lock = threading.Lock()
        self._selector = selectors.DefaultSelector()
        # fd -> {sock, addr, deadline, peeked_len, registered,
        #        next_check, interval}  (round-2 CPU-spin fix)
        self._pending: dict[int, dict] = {}
        self._ready: list[tuple] = []         # (sock, addr, deadline)
        self._gate_stop = threading.Event()
        super().__init__(*a, **kw)
        self._gate_thread = threading.Thread(
            target=self._gate_loop, name="uaoxxx-header-gate",
            daemon=True)
        self._gate_thread.start()

    # -- accept path: register with the gate, never block ---------
    def process_request(self, request, client_address):
        source = client_address[0] if client_address else "?"
        evicted = None
        with self._gate_lock:
            per_source = sum(
                1 for e in self._pending.values()
                if e["addr"] and e["addr"][0] == source) + sum(
                1 for _s, addr, _d in self._ready
                if addr and addr[0] == source)
            full = len(self._pending) + len(self._ready) \
                >= self.max_pending_headers \
                or per_source >= self.max_pending_per_source
            if full:
                # R7 H-02: evict this source's oldest incomplete
                # pending socket (never a ready one) so the new
                # connection -- possibly the legitimate request
                # sharing the attacker's address -- gets the slot.
                candidates = [
                    e for e in self._pending.values()
                    if e["addr"] and e["addr"][0] == source]
                if candidates:
                    oldest = min(candidates,
                                 key=lambda e: e["accepted_at"])
                    evicted = oldest["sock"]
                    self._pending.pop(evicted.fileno(), None)
                    try:
                        self._selector.unregister(evicted)
                    except (KeyError, ValueError, OSError):
                        pass
                    full = False
            if not full:
                try:
                    request.setblocking(False)
                    self._selector.register(
                        request, selectors.EVENT_READ)
                    now = time.monotonic()
                    self._pending[request.fileno()] = {
                        "sock": request, "addr": client_address,
                        "accepted_at": now,
                        "deadline": now
                        + self.header_deadline_seconds,
                        "peeked_len": 0, "registered": True,
                        "next_check": 0.0, "interval": 0.0}
                except (OSError, ValueError):
                    full = True
        if evicted is not None:
            self.shutdown_request(evicted)
        if full:
            self.shutdown_request(request)

    def pending_header_count_for(self, source: str) -> int:
        """Pending+ready sockets currently held by one source."""
        with self._gate_lock:
            return sum(
                1 for e in self._pending.values()
                if e["addr"] and e["addr"][0] == source) + sum(
                1 for _s, addr, _d in self._ready
                if addr and addr[0] == source)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    # -- gate thread ------------------------------------------------
    def _gate_loop(self):
        while not self._gate_stop.is_set():
            try:
                events = self._selector.select(timeout=0.05)
            except (OSError, ValueError):
                break
            now = time.monotonic()
            for key, _mask in events:
                self._gate_readable(key.fileobj, now)
            self._gate_recheck(now)
            self._gate_expire(now)
            self._gate_dispatch(now)

    def _gate_recheck(self, now):
        """Re-register tricklers whose backoff elapsed (round-2).

        The level-triggered selector fires immediately on
        re-registration because the peeked bytes are still in the
        socket buffer; _gate_readable then decides dispatch /
        close / unregister-with-longer-backoff.  Between checks
        the socket generates no events at all, so the gate thread
        sleeps in select() instead of spinning."""
        with self._gate_lock:
            due = [e for e in self._pending.values()
                   if not e["registered"]
                   and now >= e["next_check"]]
            for entry in due:
                try:
                    self._selector.register(
                        entry["sock"], selectors.EVENT_READ)
                    entry["registered"] = True
                except (OSError, ValueError):
                    entry["next_check"] = now + 1.0

    def _gate_close(self, sock):
        with self._gate_lock:
            self._pending.pop(sock.fileno(), None)
            try:
                self._selector.unregister(sock)
            except (KeyError, ValueError, OSError):
                pass
        self.shutdown_request(sock)

    def _gate_readable(self, sock, now):
        with self._gate_lock:
            entry = self._pending.get(sock.fileno())
        if entry is None:
            return
        try:
            data = sock.recv(self.max_header_bytes + 1,
                             socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._gate_close(sock)
            return
        if not data:
            self._gate_close(sock)  # peer went away pre-headers
            return
        if b"\r\n\r\n" in data or b"\n\n" in data:
            with self._gate_lock:
                self._pending.pop(sock.fileno(), None)
                try:
                    self._selector.unregister(sock)
                except (KeyError, ValueError, OSError):
                    pass
                self._ready.append(
                    (sock, entry["addr"],
                     now + self.ready_deadline_seconds))
        elif len(data) > self.max_header_bytes:
            self._gate_close(sock)  # headers over cap: refuse
        else:
            # Incomplete headers (round-2 CPU spin): unregister
            # so the unconsumed peeked bytes cannot retrigger the
            # level-triggered selector in a busy loop.  Re-check
            # after a backoff that doubles (0.1s -> 1.0s cap)
            # while no new bytes arrive, and resets when they do.
            with self._gate_lock:
                current = self._pending.get(sock.fileno())
                if current is None:
                    return
                if len(data) == current["peeked_len"]:
                    current["interval"] = min(
                        max(current["interval"] * 2, 0.1), 1.0)
                else:
                    current["interval"] = 0.1
                    current["peeked_len"] = len(data)
                current["next_check"] = now + current["interval"]
                current["registered"] = False
                try:
                    self._selector.unregister(sock)
                except (KeyError, ValueError, OSError):
                    pass

    def _gate_expire(self, now):
        with self._gate_lock:
            expired = [e["sock"] for e in self._pending.values()
                       if now > e["deadline"]]
            ready_expired = [item for item in self._ready
                             if now > item[2]]
            self._ready = [item for item in self._ready
                           if now <= item[2]]
        for sock in expired:
            self._gate_close(sock)
        for sock, _addr, _deadline in ready_expired:
            self.shutdown_request(sock)

    def _gate_dispatch(self, now):
        while True:
            with self._gate_lock:
                if not self._ready:
                    return
                sock, addr, _deadline = self._ready[0]
                if not self._slots.acquire(blocking=False):
                    return  # workers busy; queue, do not close
                self._ready.pop(0)
            try:
                sock.setblocking(True)
                # ThreadingMixIn.process_request spawns the worker
                # thread running process_request_thread (which
                # releases the slot).  Bypass our own override.
                ThreadingHTTPServer.process_request(
                    self, sock, addr)
            except Exception:
                self._slots.release()
                self.shutdown_request(sock)

    def pending_header_count(self) -> int:
        with self._gate_lock:
            return len(self._pending) + len(self._ready)

    def server_close(self):
        self._gate_stop.set()
        gate = getattr(self, "_gate_thread", None)
        if gate is not None and gate.is_alive():
            gate.join(timeout=2)
        with self._gate_lock:
            pending = [e["sock"] for e in self._pending.values()]
            ready = [sock for sock, _a, _d in self._ready]
            self._pending.clear()
            self._ready.clear()
        for sock in pending + ready:
            self.shutdown_request(sock)
        try:
            self._selector.close()
        except Exception:
            pass
        super().server_close()

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
