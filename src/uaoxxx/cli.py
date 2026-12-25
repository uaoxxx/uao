"""CLI: status | demo | audit-verify | kernel-lock | serve | ipc-demo"""
from __future__ import annotations
import argparse, hashlib, json, os, sys, tempfile, uuid
from .categories import Effect, Principal, canonical_json
from .client import ActorKey
from .kernel import Kernel
from .kernel_lock import kernel_fingerprint, write_lock, verify_lock

def _demo() -> dict:
    k = Kernel()
    key = ActorKey()
    alice = k.register_principal(Principal("alice-agent", "agent", "human-alice", key.public_key_hex))
    auth = k.grant(alice.principal_id, ["echo"], risk_ceiling="R3")
    effect = Effect(uuid.uuid4().hex, "echo", alice.principal_id, None, {"msg": "hi"}, 0.0, "R1")
    sig = key.sign(canonical_json({"fingerprint": effect.request_fingerprint()}))
    r = k.gateway.submit(alice, auth, effect, "mock", signature_hex=sig)
    return {"result": r.status, "reason": r.reason, "output": r.output,
            "latency_ms": round(r.latency_ms, 3), "status": k.status()}

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="uaoxxx")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status"); sub.add_parser("demo")
    sub.add_parser("kernel-fingerprint")
    lk = sub.add_parser("kernel-lock"); lk.add_argument("path")
    vf = sub.add_parser("verify-lock"); vf.add_argument("path")
    sv = sub.add_parser("serve"); sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--token", required=True)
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
        from .api import make_server, token_hash
        srv = make_server(Kernel(), token_hash(args.token), port=args.port)
        print(f"serving on http://127.0.0.1:{args.port}", file=sys.stderr)
        srv.serve_forever()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
