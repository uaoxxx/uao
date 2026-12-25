"""Local authenticated HTTP API (stdlib http.server) + static Web UI.

Authentication: bearer token compared in constant time against a SHA-256
hash supplied by the operator; unauthenticated requests fail closed.
Binds to 127.0.0.1 by default. This is a local service, not a public API.
"""
from __future__ import annotations
import hashlib, hmac, json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .kernel import Kernel

def make_server(kernel: Kernel, token_hash_hex: str, host="127.0.0.1", port=0,
                web_dir: str | None = None):
    web_dir = web_dir or os.path.join(os.path.dirname(__file__), "..", "..", "web")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _auth_ok(self) -> bool:
            h = self.headers.get("Authorization", "")
            if not h.startswith("Bearer "):
                return False
            digest = hashlib.sha256(h[7:].encode()).hexdigest()
            return hmac.compare_digest(digest, token_hash_hex)
        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
        def do_GET(self):
            if self.path in ("/", "/index.html"):
                try:
                    with open(os.path.join(web_dir, "index.html"), "rb") as f:
                        body = f.read()
                except OSError:
                    return self._json(404, {"error": "ui not found"})
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body); return
            if self.path == "/api/status":
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized (fail closed)"})
                return self._json(200, kernel.status())
            if self.path == "/api/audit/verify":
                if not self._auth_ok():
                    return self._json(401, {"error": "unauthorized (fail closed)"})
                ok, why = kernel.audit.verify()
                return self._json(200, {"ok": ok, "detail": why,
                                        "entries": len(kernel.audit.entries)})
            return self._json(404, {"error": "not found"})
    return ThreadingHTTPServer((host, port), Handler)

def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
