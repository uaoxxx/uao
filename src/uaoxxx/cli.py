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

Durable state (P-04/C-02/C-05, reaudit N-R1): serve/demo default
to a single-writer durable state (exclusive flock; a second writer
is refused), while ``status`` opens it READ-ONLY and writes
nothing.  All default to a
durable SQLite state file (``--state-path``, else
``UAOXXX_STATE_PATH``, else
``~/.local/state/uaoxxx/gateway-state.sqlite3``) holding the FULL
security state + audit chain, with an HMAC-authenticated anchor file beside it
(``<state>.anchor.json``, key outside the state dir, R3-1); restart restores principals/authorities/
approvals/inbox/audit and a different-key genesis is refused.
In-memory ephemeral state requires the explicit ``--ephemeral``
opt-in and prints a warning.

Bootstrap (C-04): a fresh ``serve`` is bootstrapped over the signed
HTTP API only -- see api.py docstring / client.build_*_payload.
``demo`` is a self-contained signed echo on a FRESH deployment; on
an already-bootstrapped state file it refuses instead of minting a
new genesis admin.

Kernel lock + weights (H-02/C-03): official paths verify
``kernel.lock`` at boot (``--kernel-lock`` path; explicit
tests/development bypass ``--skip-kernel-lock``, warned) and load
verified published weights from ``--model-dir`` (default
``UAOXXX_MODEL_DIR`` or ``artifacts/hf/model``; ``--no-model`` runs
in declared rules mode, as does absent/corrupt weights -- see
``status`` model_mode/model_reason).

Deployment identity (S-01): these official paths never derive
``deployment_id`` from the genesis admin key.  It is explicit
(``--deployment-id`` / ``UAOXXX_DEPLOYMENT_ID``) or generated once
and persisted in the durable state store, so two environments
sharing one admin key refuse each other's signatures.  With
``--ephemeral`` and no explicit id a random per-process id is
generated instead (warned: signatures do not survive restart).
"""
from __future__ import annotations
import argparse, json, os, sys, time, uuid
from .categories import Authority, Effect, Principal, canonical_json
from .client import ActorKey, enroll_principal, grant_authority, sign_request
from .kernel import Kernel, official_kernel
from .kernel_lock import kernel_fingerprint, write_lock, verify_lock

def _kernel(args, read_only: bool = False) -> Kernel:
    """Official-run-path kernel (P-04/S-01): durable state and a
    persisted-or-explicit deployment_id by default; ephemeral is
    an explicit opt-in with a random per-process deployment_id."""
    if getattr(args, "skip_kernel_lock", False):
        print("warning: --skip-kernel-lock: kernel.lock NOT verified "
              "(tests/development bypass only, H-02)", file=sys.stderr)
    common = dict(
        model_dir="" if getattr(args, "no_model", False)
        else getattr(args, "model_dir", None),
        kernel_lock_path=getattr(args, "kernel_lock", None),
        anchor_key_file=getattr(args, "anchor_key_file", None),
        skip_kernel_lock=getattr(args, "skip_kernel_lock", False))
    if getattr(args, "ephemeral", False):
        print("warning: --ephemeral: security state is in-memory "
              "only and will NOT survive restart (P-04/C-02); "
              "deployment_id is random per-process unless "
              "--deployment-id/UAOXXX_DEPLOYMENT_ID is set (S-01)",
              file=sys.stderr)
        return official_kernel(
            deployment_id=getattr(args, "deployment_id", None),
            ephemeral=True, **common)
    return official_kernel(
        state_path=getattr(args, "state_path", None),
        deployment_id=getattr(args, "deployment_id", None),
        read_only=read_only, **common)

def _demo(kernel: Kernel | None = None) -> dict:
    k = kernel if kernel is not None else official_kernel(ephemeral=True)
    if k.admin_principal_id is not None:
        raise ValueError(
            "demo requires a fresh deployment: this state file is "
            "already bootstrapped (admin "
            f"{k.admin_principal_id!r}); refusing to mint a new "
            "genesis admin (C-05). Use --ephemeral or a fresh "
            "--state-path for the demo.")
    # P-02 role separation: a genesis admin (trust root, never
    # executes) enrolls and grants the demo agent alice.
    admin_key = ActorKey()
    k.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    key = ActorKey()
    alice = enroll_principal(k, admin_key, Principal(
        "alice-agent", "agent", "human-alice", key.public_key_hex))
    auth = grant_authority(k, admin_key, alice.principal_id, ["echo"],
                           risk_ceiling="R1")
    effect = Effect(uuid.uuid4().hex, "echo", alice.principal_id, None, {"msg": "hi"}, 0.0, "R1")
    sig = sign_request(key, effect, "mock", deployment_id=k.deployment_id)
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
    kernel = _kernel(args)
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
    finally:
        kernel.close()  # release the single-writer flock (N-R1)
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
    def _state_args(parser):
        parser.add_argument(
            "--state-path", default=None,
            help="durable gateway state SQLite path (default: "
                 "UAOXXX_STATE_PATH or ~/.local/state/uaoxxx/"
                 "gateway-state.sqlite3)")
        parser.add_argument(
            "--deployment-id", default=None,
            help="explicit deployment_id binding every signature "
                 "(default: UAOXXX_DEPLOYMENT_ID, else generated "
                 "once and persisted in the state store; never "
                 "derived from the admin key on official paths, S-01)")
        parser.add_argument(
            "--ephemeral", action="store_true",
            help="explicit opt-in to in-memory state that does not "
                 "survive restart (warned, P-04)")
        parser.add_argument(
            "--model-dir", default=None,
            help="published weights directory (default: "
                 "UAOXXX_MODEL_DIR or artifacts/hf/model; verified "
                 "signed manifest + hashes, propose-only, C-03)")
        parser.add_argument(
            "--no-model", action="store_true",
            help="disable published weights; declared rules mode")
        parser.add_argument(
            "--kernel-lock", default=None,
            help="kernel.lock path verified at boot (default: "
                 "UAOXXX_KERNEL_LOCK, ./kernel.lock, repo root)")
        parser.add_argument(
            "--anchor-key-file", default=None,
            help="anchor HMAC key file, OUTSIDE the state "
                 "directory (default: UAOXXX_ANCHOR_KEY_FILE or "
                 "~/.config/uaoxxx/anchor.key, generated 600 on "
                 "first boot of a fresh deployment; missing key "
                 "on an existing deployment refuses boot, R3-1)")
        parser.add_argument(
            "--skip-kernel-lock", action="store_true",
            help="explicit tests/development bypass of kernel.lock "
                 "boot verification (warned, H-02)")
        return parser
    _state_args(sub.add_parser("status", help="print kernel status JSON"))
    _state_args(sub.add_parser(
        "demo", help="run a signed echo effect through the gateway"))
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
    _state_args(sv)
    sv.add_argument("--token-env", default="UAOXXX_API_TOKEN",
                    help="name of env var holding the API token "
                         "(default: UAOXXX_API_TOKEN)")
    args = p.parse_args(argv)
    if args.cmd == "status":
        # N-R1: status is truly read-only -- it never writes the
        # chain/anchor/state and cannot disturb a live serve writer.
        k = _kernel(args, read_only=not getattr(args, "ephemeral", False))
        try:
            print(json.dumps(k.status(), indent=2))
        finally:
            k.close()
    elif args.cmd == "demo":
        k = _kernel(args)
        try:
            print(json.dumps(_demo(k), indent=2, ensure_ascii=False))
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        finally:
            k.close()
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
