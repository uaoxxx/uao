"""Local authenticated HTTP API (stdlib http.server) + static Web UI.

Authentication: bearer token compared in constant time against a SHA-256
hash supplied by the operator; unauthenticated requests fail closed
(401). The token itself is never accepted on a command line (O-04, see
cli.py: it comes from the environment).

Endpoints:
  GET  / , /index.html   Web UI shell (no data; token asked in-page)
  GET  /api/status       token required
  GET  /api/audit/verify token required
  POST /api/submit       token required (O-01). Body is the same fully
                         signed v2 request as IPC (ipc.build_signed_request):
                         token authenticates the *transport*, the Ed25519
                         signature + kernel-registered authority authorise
                         the effect through the gateway. A token alone
                         cannot execute anything. Responses: 200 executed,
                         403 denied, 202 unknown_outcome, body
                         {status, reason, effect_id, output}.

Bind (O-02): explicit host/port parameters win; otherwise
UAOXXX_BIND_HOST / UAOXXX_PORT from the environment; otherwise
127.0.0.1 and an ephemeral port. Binding beyond loopback is an explicit
operator choice (e.g. 0.0.0.0 inside a container with a published port).

Web UI (O-03): resolution order is explicit web_dir, UAOXXX_WEB_DIR,
package data (uaoxxx/web/index.html via importlib.resources, if the
parent adds it to pyproject package-data), the repo checkout's ../../web,
and finally an embedded fallback page -- so the UI works after
``pip install`` even though web/ is not yet packaged. Parent/pyproject
still should ship it properly:
    [tool.setuptools.package-data]
    uaoxxx = ["web/*.html"]
with web/index.html moved/copied under src/uaoxxx/web/.

This is a local service, not a public API (stdlib http.server).

Deployment identity (S-01): the official serve path (cli.py)
builds the kernel via ``kernel.official_kernel`` -- explicit
``--deployment-id``/``UAOXXX_DEPLOYMENT_ID`` or a random id
persisted in the durable state store, never derived from the
genesis admin key.  Embedders calling ``make_server`` directly
should pass such a kernel; ``/api/status`` announces
``deployment_id_source`` and warns when the programmatic
admin-key-derived fallback is in effect (shared across
deployments with the same admin key).
"""
from __future__ import annotations
import hashlib, hmac, json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from .ipc import MAX_REQUEST_BYTES, SignedSubmitter, parse_request_json
from .kernel import Kernel

_EMBEDDED_INDEX = b"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>uaoxxx</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;background:#0b0f14;color:#e6edf3}
.card{background:#121922;border:1px solid #26313f;border-radius:12px;padding:1rem;max-width:760px}
button{padding:.5rem 1rem;border-radius:8px;border:0;background:#2f81f7;color:#fff;cursor:pointer}
input{padding:.5rem;border-radius:8px;border:1px solid #26313f;background:#0b0f14;color:#e6edf3}
pre{white-space:pre-wrap;direction:ltr;text-align:left}</style></head>
<body><div class="card">
<h1>uaoxxx</h1>
<p>\xd9\x83\xd8\xa7\xd8\xa6\xd9\x86 \xd8\xb1\xd9\x82\xd9\x85\xd9\x8a \xd8\xad\xd9\x8a\xd9\x91: \xd9\x86\xd9\x88\xd8\xa7\xd8\xa9 \xd8\xab\xd8\xa7\xd8\xa8\xd8\xaa\xd8\xa9\xd8\x8c \xd8\xba\xd9\x84\xd8\xa7\xd9\x81 \xd9\x85\xd8\xaa\xd8\xad\xd9\x88\xd9\x91\xd9\x84\xd8\x8c \xd8\xaa\xd8\xb9\xd9\x84\xd9\x91\xd9\x85 \xd9\x88\xd8\xaa\xd8\xb7\xd9\x88\xd9\x91\xd8\xb1 \xd9\x88\xd8\xaa\xd8\xad\xd9\x88\xd9\x91\xd8\xb1. \xd9\x84\xd8\xa7 \xd9\x85\xd8\xb3\xd8\xaa\xd8\xae\xd8\xaf\xd9\x85 \xd9\x85\xd8\xad\xd8\xaf\xd8\xaf.</p>
<p dir="ltr" lang="en">Digital living system: immutable kernel, mutating shell,
learning / evolution / mutation. No specific user.</p>
<label>API token / \xd8\xb1\xd9\x85\xd8\xb2 \xd8\xa7\xd9\x84\xd9\x88\xd8\xb5\xd9\x88\xd9\x84
<input id="tok" type="password" autocomplete="off"></label>
<button onclick="load()">\xd8\xa7\xd9\x84\xd8\xad\xd8\xa7\xd9\x84\xd8\xa9 / Status</button>
<pre id="out">\xe2\x80\xa6</pre></div>
<script>
// Token stays in the page (memory only, never stored) and is entered once,
// not prompted on every click.
async function load(){
  const t = document.getElementById('tok').value;
  const r = await fetch('/api/status', {headers:{'Authorization':'Bearer '+t}});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}
</script></body></html>
"""

def _resolve_web_index(web_dir: str | None) -> bytes:
    candidates: list[str] = []
    if web_dir:
        candidates.append(os.path.join(web_dir, "index.html"))
    env_dir = os.environ.get("UAOXXX_WEB_DIR")
    if env_dir:
        candidates.append(os.path.join(env_dir, "index.html"))
    try:  # packaged data, once pyproject ships uaoxxx/web/*.html
        from importlib.resources import files
        candidates.append(str(files("uaoxxx").joinpath("web", "index.html")))
    except Exception:
        pass
    candidates.append(os.path.join(os.path.dirname(__file__), "..", "..", "web", "index.html"))
    for path in candidates:
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError:
            continue
    return _EMBEDDED_INDEX  # O-03 fallback: UI works after pip install

def make_server(kernel: Kernel, token_hash_hex: str, host: str | None = None,
                port: int | None = None, web_dir: str | None = None):
    if (not isinstance(token_hash_hex, str) or len(token_hash_hex) != 64
            or any(c not in "0123456789abcdef" for c in token_hash_hex.lower())):
        raise ValueError("token_hash_hex must be a SHA-256 hex digest (fail closed)")
    if host is None:
        host = os.environ.get("UAOXXX_BIND_HOST", "127.0.0.1")
    if port is None:
        port = int(os.environ.get("UAOXXX_PORT", "0"))
    index_html = _resolve_web_index(web_dir)
    submitter = SignedSubmitter(kernel)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _auth_ok(self) -> bool:
            h = self.headers.get("Authorization", "")
            if not h.startswith("Bearer ") or not h[7:]:
                return False
            digest = hashlib.sha256(h[7:].encode()).hexdigest()
            return hmac.compare_digest(digest, token_hash_hex.lower())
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
            self._send(code, json.dumps(obj).encode(), "application/json")
        def _unauthorized(self):
            return self._json(401, {"error": "unauthorized (fail closed)"})
        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                return self._send(200, index_html, "text/html; charset=utf-8")
            if path == "/api/status":
                if not self._auth_ok():
                    return self._unauthorized()
                return self._json(200, kernel.status())
            if path == "/api/audit/verify":
                if not self._auth_ok():
                    return self._unauthorized()
                ok, why = kernel.audit.verify()
                return self._json(200, {"ok": ok, "detail": why,
                                        "entries": len(kernel.audit.entries)})
            return self._json(404, {"error": "not found"})
        def do_POST(self):
            path = urlparse(self.path).path
            if path != "/api/submit":
                return self._json(404, {"error": "not found"})
            if not self._auth_ok():
                return self._unauthorized()
            ctype = self.headers.get("Content-Type", "")
            if ctype and "application/json" not in ctype:
                return self._json(415, {"error": "Content-Type must be application/json"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._json(411, {"error": "Content-Length required"})
            if length < 0 or length > MAX_REQUEST_BYTES:
                return self._json(413, {"error": "request too large"})
            raw = self.rfile.read(length) if length else b""
            try:
                req = parse_request_json(raw)
            except Exception as e:
                return self._json(400, {"status": "denied",
                                        "reason": f"malformed request: {e}",
                                        "effect_id": None, "output": None})
            result = submitter.handle_request(req)
            code = {"executed": 200, "denied": 403,
                    "unknown_outcome": 202}.get(result["status"], 200)
            return self._json(code, result)
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
