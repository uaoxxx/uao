"""CLI: status | demo | kernel-fingerprint | kernel-lock | verify-lock | serve

These are all the commands that exist (O-07: the old docstring advertised
two commands that were never implemented).

serve (O-02/O-04): the API token comes from the environment, never argv
(argv is visible in `ps` / `docker inspect`):
    UAOXXX_API_TOKEN=... uaoxxx serve [--host H] [--port P]
Bind host/port default to UAOXXX_BIND_HOST / UAOXXX_PORT, else
127.0.0.1:8765. Optional adapter wiring (H-03) from the environment:
UAOXXX_HTTP_BASE_URL, UAOXXX_WEBHOOK_URL, UAOXXX_OPENAI_BASE_URL,
UAOXXX_OPENAI_MODEL, OPENAI_API_KEY.
"""
from __future__ import annotations
import argparse, json, os, sys, time, uuid
from .categories import Authority, Effect, Principal, canonical_json
from .client import ActorKey, register_principal_with_authority, sign_request
from .kernel import Kernel
from .kernel_lock import kernel_fingerprint, write_lock, verify_lock

def _demo() -> dict:
    k = Kernel()
    key = ActorKey()
    alice = Principal("alice-agent", "agent", "human-alice", key.public_key_hex)
    # Authority is registered in the kernel with the principal (expected
    # register_principal(principal, authority) interface); transports and
    # the gateway only ever use registered authorities.
    auth = Authority(uuid.uuid4().hex, alice.principal_id, frozenset(["echo"]),
                     frozenset(), time.time() + 3600, 1000.0, 3, 1000, "R1")
    # Demo trust root: alice is the explicit genesis admin (N-02).
    alice = register_principal_with_authority(k, alice, auth, genesis=True)
    effect = Effect(uuid.uuid4().hex, "echo", alice.principal_id, None, {"msg": "hi"}, 0.0, "R1")
    sig = sign_request(key, effect, "mock")
    r = k.gateway.submit(alice, auth, effect, "mock", signature_hex=sig)
    return {"result": r.status, "reason": r.reason, "output": r.output,
            "latency_ms": round(r.latency_ms, 3), "status": k.status()}

def _serve(args) -> int:
    token = os.environ.get(args.token_env, "")
    if not token:
        print(f"error: API token environment variable {args.token_env} is "
              "unset or empty; refusing to serve without authentication "
              "(token is never taken from argv)", file=sys.stderr)
        return 2
    from .api import make_server, token_hash
    from .shell import register_shell_adapters
    kernel = Kernel()
    # H-03: wire http/webhook/openai adapters only when configured.
    register_shell_adapters(
        kernel,
        http_base_url=os.environ.get("UAOXXX_HTTP_BASE_URL") or None,
        webhook_url=os.environ.get("UAOXXX_WEBHOOK_URL") or None,
        openai_base_url=os.environ.get("UAOXXX_OPENAI_BASE_URL") or None,
        openai_model=os.environ.get("UAOXXX_OPENAI_MODEL", "mock-model"),
        openai_api_key=os.environ.get("OPENAI_API_KEY"))
    host = args.host or os.environ.get("UAOXXX_BIND_HOST", "127.0.0.1")
    port = args.port if args.port is not None else int(os.environ.get("UAOXXX_PORT", "8765"))
    srv = make_server(kernel, token_hash(token), host=host, port=port)
    print(f"serving on http://{host}:{srv.server_address[1]}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0

def main(argv=None) -> int:
    # allow_abbrev=False: otherwise "--token X" would be silently accepted
    # as an abbreviation of --token-env, defeating O-04.
    p = argparse.ArgumentParser(
        prog="uaoxxx", allow_abbrev=False,
        description="uaoxxx kernel/shell CLI. Commands: status, demo, "
                    "kernel-fingerprint, kernel-lock, verify-lock, serve.")
    sub = p.add_subparsers(
        dest="cmd", required=True,
        parser_class=lambda **kw: argparse.ArgumentParser(allow_abbrev=False, **kw))
    sub.add_parser("status", help="print kernel status JSON")
    sub.add_parser("demo", help="run a signed echo effect through the gateway")
    sub.add_parser("kernel-fingerprint", help="print the kernel fingerprint")
    lk = sub.add_parser("kernel-lock", help="write a kernel.lock file")
    lk.add_argument("path")
    vf = sub.add_parser("verify-lock", help="verify a kernel.lock file")
    vf.add_argument("path")
    sv = sub.add_parser(
        "serve", help="serve the local authenticated HTTP API + Web UI; "
                      "token from UAOXXX_API_TOKEN env (never argv)")
    sv.add_argument("--host", default=None,
                    help="bind host (default: UAOXXX_BIND_HOST or 127.0.0.1)")
    sv.add_argument("--port", type=int, default=None,
                    help="bind port (default: UAOXXX_PORT or 8765)")
    sv.add_argument("--token-env", default="UAOXXX_API_TOKEN",
                    help="name of env var holding the API token "
                         "(default: UAOXXX_API_TOKEN)")
    args = p.parse_args(argv)
    if args.cmd == "status":
        print(json.dumps(Kernel().status(), indent=2))
    elif args.cmd == "demo":
        print(json.dumps(_demo(), indent=2, ensure_ascii=False))
    elif args.cmd == "kernel-fingerprint":
        print(kernel_fingerprint())
    elif args.cmd == "kernel-lock":
        print(json.dumps(write_lock(args.path), indent=2))
    elif args.cmd == "verify-lock":
        ok = verify_lock(args.path)
        print(json.dumps({"lock_valid": ok}))
        return 0 if ok else 1
    elif args.cmd == "serve":
        return _serve(args)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
