"""CLI: status | demo | kernel-fingerprint | kernel-lock | sign-lock |
verify-lock | serve

These are all the commands that exist (O-07: the old docstring advertised
two commands that were never implemented).

serve (O-02/O-04, stage 2 S-01): the HTTP process is a proxy; the
kernel runs in a separate ``kernel-process`` child behind
HMAC-signed Unix-socket RPC and the proxy holds no kernel state.
Identity (S-02): quorum M-of-N registrars from
UAOXXX_IDENTITY_REGISTRARS_JSON + UAOXXX_IDENTITY_THRESHOLD by
default; --identity-dev-mode is the declared development opt-in.
The API token comes from the environment, never argv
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
``kernel.lock`` AND the owner's Ed25519 signature over it
(``kernel.lock.sig``; trusted key pinned in code --
``UAOXXX_PINNED_KERNEL_KEY_HEX`` may only confirm it, a differing
value refuses, F-06; tampered __pycache__ bytecode over an
untouched source also refuses, F-02) at boot (``--kernel-lock``
path; explicit tests/development bypass ``--skip-kernel-lock``,
warned and announced in status; ``UAOXXX_SKIP_KERNEL_LOCK=1`` in
the environment refuses instead, F-07) and load
verified published weights from ``--model-dir`` (default
``UAOXXX_MODEL_DIR`` or ``artifacts/hf/model``; ``--no-model`` runs
in declared rules mode, as does absent/corrupt weights -- see
``status`` model_mode/model_reason).

Signing the lock (owner only): ``uaoxxx sign-lock kernel.lock
--key <pem>`` writes ``kernel.lock.sig``.  The PEM passphrase is
read with ``getpass`` only — never argv (visible in ``ps``) and
never the environment.  Signing refuses when the lock fingerprint
does not match the current kernel files or when the key's public
half is not the trusted pinned key, so it cannot mint a signature
official boot would reject.  ``kernel-lock`` (regenerate) warns
that the new lock is unsigned; ``verify-lock`` checks fingerprint
AND signature and exits 1 if either fails.

Deployment identity (S-01): these official paths never derive
``deployment_id`` from the genesis admin key.  It is explicit
(``--deployment-id`` / ``UAOXXX_DEPLOYMENT_ID``) or generated once
and persisted in the durable state store, so two environments
sharing one admin key refuse each other's signatures.  With
``--ephemeral`` and no explicit id a random per-process id is
generated instead (warned: signatures do not survive restart).
"""
from __future__ import annotations
import argparse, getpass, json, os, secrets, shutil, subprocess
import sys, tempfile, time, uuid
from .categories import Authority, Effect, Principal, canonical_json
from .client import ActorKey, enroll_principal, grant_authority, sign_request
from .kernel import Kernel, official_kernel
from .kernel_lock import (canonical_lock_bytes, default_sig_path,
                          kernel_fingerprint,
                          resolve_pinned_kernel_lock_key, verify_lock,
                          verify_lock_signature, write_lock)

def _kernel(args, read_only: bool = False) -> Kernel:
    """Official-run-path kernel (P-04/S-01): durable state and a
    persisted-or-explicit deployment_id by default; ephemeral is
    an explicit opt-in with a random per-process deployment_id."""
    if getattr(args, "skip_kernel_lock", False):
        print("warning: --skip-kernel-lock: kernel.lock fingerprint "
              "AND owner signature NOT verified "
              "(tests/development bypass only, H-02)", file=sys.stderr)
    if getattr(args, "identity_dev_mode", False):
        print("warning: --identity-dev-mode: single-admin (1-of-1) "
              "human attestation, declared development mode only "
              "(S-02); official deployments use M-of-N identity "
              "registrars", file=sys.stderr)
    common = dict(
        identity_mode="development"
        if getattr(args, "identity_dev_mode", False)
        else "production"
        if getattr(args, "production", False) else None,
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

def _require_canonical_pem_block(raw: bytes) -> None:
    """Exactly one canonical PEM block, nothing else in the file.
    Same rule as training/signing.py (R7-16); duplicated
    because the cli cannot import the training package.

    R7-16: the file must be the sole (encrypted) PKCS8 body and
    nothing more.  Earlier rounds refused a second block and
    material outside the block, but a PEM header line INSIDE the
    block (``Comment: <base64 of the plain key>`` followed by a
    blank line) still signed in production while exposing the
    plain key to any reader, and equivalent carriers signed too:
    several header lines splitting the plain key, whitespace
    inserted in the base64 body lines, mixed LF/CRLF line
    endings, blank-line counts around the block, and variable
    base64 re-wrapping -- each encodes material the PEM parser
    ignores.  The only accepted shape is therefore canonical:
    one ``ENCRYPTED PRIVATE KEY`` or ``PRIVATE KEY`` block, no
    header lines, base64 wrapped at exactly 64 columns with
    canonical padding, a DER body whose top-level SEQUENCE
    consumes every byte, uniform line endings (all LF or all
    CRLF), exactly one final newline, and no blank lines or any
    other byte anywhere.  Anything else refuses, in dev mode
    too.  Extra fields inside the DER are refused by the key
    parser itself (measured); the salt/IV/ciphertext inside the
    encrypted body are the allowed sole encrypted body."""
    import base64
    import binascii
    import re

    def refuse(why: str):
        raise ValueError(
            f"signing key file is not a single canonical PEM "
            f"block ({why}); additional key material refused "
            f"(R7-16)")

    crlf = raw.count(b"\r\n")
    if b"\r" in raw.replace(b"\r\n", b""):
        refuse("bare CR byte")
    if crlf and crlf != raw.count(b"\n"):
        refuse("mixed line endings")
    ending = b"\r\n" if crlf else b"\n"
    if not raw.endswith(ending) or raw.endswith(ending + ending):
        refuse("exactly one final newline required")
    lines = raw[:-len(ending)].split(ending)
    if len(lines) < 3:
        refuse("too few lines")
    match = re.fullmatch(
        rb"-----BEGIN (ENCRYPTED PRIVATE KEY|PRIVATE KEY)-----",
        lines[0])
    if match is None or lines[-1] != \
            b"-----END " + match.group(1) + b"-----":
        refuse("BEGIN/END markers are not the sole canonical "
               "PKCS8 block")
    body_lines = lines[1:-1]
    for line in body_lines[:-1]:
        if re.fullmatch(rb"[A-Za-z0-9+/]{64}", line) is None:
            refuse("base64 body is not wrapped at exactly 64 "
                   "columns with no other bytes")
    if re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}",
                    body_lines[-1]) is None or \
            not 1 <= len(body_lines[-1]) <= 64:
        refuse("final base64 line is not canonical")
    body = b"".join(body_lines)
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        refuse("base64 body does not decode")
    if base64.b64encode(der) != body:
        refuse("base64 body is not the canonical encoding")
    if len(der) < 2 or der[0] != 0x30:
        refuse("DER body is not a SEQUENCE")
    length_byte = der[1]
    if length_byte < 0x80:
        header, length = 2, length_byte
    elif length_byte == 0x80:
        refuse("indefinite DER length")
    else:
        count = length_byte & 0x7F
        if count > 4 or len(der) < 2 + count or der[2] == 0:
            refuse("non-canonical DER length")
        length = int.from_bytes(der[2:2 + count], "big")
        if length < 128:
            refuse("non-minimal DER length")
        header = 2 + count
    if header + length != len(der):
        refuse("DER SEQUENCE does not consume the whole body")


def _load_signing_key(pem_path: str, password: str):
    """Load an Ed25519 private key from a PEM file.  ``password``
    comes from getpass only (the caller never takes it from argv or
    the environment); an empty password means an unencrypted PEM."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    with open(pem_path, "rb") as f:
        data = f.read()
    _require_canonical_pem_block(data)
    key = serialization.load_pem_private_key(
        data, password=password.encode() if password else None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(
            "signing key is not Ed25519; refusing to sign kernel.lock")
    return key

def _public_key_hex(key) -> str:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw).hex()

def _build_lock_signature(lock: dict, key) -> dict:
    """The ``kernel.lock.sig`` document for ``lock`` signed by
    ``key`` (an Ed25519 private key): signature over the canonical
    lock bytes, bound to the lock fingerprint."""
    return {"alg": "ed25519",
            "public_key_hex": _public_key_hex(key),
            "signature_hex": key.sign(
                canonical_lock_bytes(lock)).hex(),
            "kernel_fingerprint": lock["kernel_fingerprint"]}

def _sign_lock(args) -> int:
    # Refuse to sign a lock that does not match the current kernel
    # files: the owner signs a deliberate, verified lock, never a
    # stale or transplanted one.
    try:
        fingerprint_ok = verify_lock(args.path)
    except Exception as e:
        print(f"error: kernel.lock verification failed at "
              f"{args.path}: {e}; refusing to sign", file=sys.stderr)
        return 1
    if not fingerprint_ok:
        print(f"error: kernel.lock fingerprint mismatch at "
              f"{args.path}: kernel files differ from the locked "
              "fingerprint; refusing to sign. Regenerate with "
              "`uaoxxx kernel-lock kernel.lock` only as a "
              "deliberate kernel change, review it, then sign.",
              file=sys.stderr)
        return 1
    # Passphrase via getpass only: never argv, never environment.
    password = getpass.getpass(
        "Passphrase for kernel-lock signing key (empty if the PEM "
        "is unencrypted): ")
    try:
        key = _load_signing_key(args.key, password)
    except Exception as e:
        print(f"error: cannot load Ed25519 signing key from "
              f"{args.key}: {e}", file=sys.stderr)
        return 2
    finally:
        password = ""
    try:
        pinned, source = resolve_pinned_kernel_lock_key()
    except Exception as e:
        print(f"error: {e}; refusing to sign", file=sys.stderr)
        return 1
    if _public_key_hex(key) != pinned:
        print("error: signing key's public half does not match the "
              f"trusted pinned kernel-lock key (source: {source}); "
              "official boot would refuse this signature — not "
              "writing kernel.lock.sig", file=sys.stderr)
        return 1
    with open(args.path) as f:
        lock = json.load(f)
    sig = _build_lock_signature(lock, key)
    sig_path = default_sig_path(args.path)
    tmp_path = sig_path + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(sig, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp_path, sig_path)
    print(json.dumps({"signed": True, "lock": args.path,
                      "sig": sig_path,
                      "public_key_hex": sig["public_key_hex"],
                      "kernel_fingerprint":
                          sig["kernel_fingerprint"],
                      "kernel_lock_key_source": source}, indent=2))
    return 0

def _demo(kernel: Kernel | None = None) -> dict:
    k = kernel if kernel is not None else official_kernel(
        ephemeral=True, identity_mode="development")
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

def _forwarded_state_args(args) -> list:
    out = []
    for flag, attr in (("--state-path", "state_path"),
                       ("--deployment-id", "deployment_id"),
                       ("--model-dir", "model_dir"),
                       ("--kernel-lock", "kernel_lock"),
                       ("--anchor-key-file", "anchor_key_file")):
        value = getattr(args, attr, None)
        if value:
            out += [flag, str(value)]
    for flag, attr in (("--ephemeral", "ephemeral"),
                       ("--no-model", "no_model"),
                       ("--skip-kernel-lock", "skip_kernel_lock"),
                       ("--identity-dev-mode", "identity_dev_mode"),
                       ("--production", "production")):
        if getattr(args, attr, False):
            out.append(flag)
    return out


def pop_adapter_env() -> dict:
    """Capture adapter config/secrets from the environment and
    REMOVE them from ``os.environ`` (audit __25 M-07 mitigation).

    The adapter objects still hold the OpenAI key inside the
    kernel process -- INV-01 remains unmet and disclosed (C-01);
    this only stops the secret lingering in the process
    environment where any later in-process code, child process
    or environ dump would find it after startup."""
    config = {
        "http_base_url": os.environ.pop(
            "UAOXXX_HTTP_BASE_URL", None) or None,
        "webhook_url": os.environ.pop(
            "UAOXXX_WEBHOOK_URL", None) or None,
        "openai_base_url": os.environ.pop(
            "UAOXXX_OPENAI_BASE_URL", None) or None,
        "openai_model": os.environ.get(
            "UAOXXX_OPENAI_MODEL", "mock-model"),
        "openai_api_key": os.environ.pop("OPENAI_API_KEY", None),
    }
    return config


def _kernel_process(args) -> int:
    """Internal: the separate kernel process behind official serve
    (S-01).  Builds the kernel, wires adapters (egress-guarded in
    this process), and serves HMAC-signed RPC on a Unix socket.
    The HTTP proxy process never constructs a Kernel."""
    # Audit ed.7 R-11: the RPC secret arrives on stdin (a pipe
    # only the parent holds), never via the environment, where
    # any same-uid process could read it from /proc/<pid>/environ
    # and call the kernel without the HTTP token.
    import select as _select
    try:
        ready, _, _ = _select.select([sys.stdin], [], [], 10)
    except (OSError, ValueError):
        ready = True  # non-selectable stdin (tests): read directly
    secret = sys.stdin.readline().strip() if ready else ""
    if len(secret) < 32:
        print("error: RPC secret missing/short on stdin; "
              "kernel-process is internal to serve (S-01)",
              file=sys.stderr)
        return 2
    from .api import make_dispatch
    from .ipc import KernelRPCServer
    from .shell import register_shell_adapters
    kernel = _kernel(args)
    # M-07 mitigation: secrets leave os.environ at capture.
    # R7-12: adapter configuration (incl. the provider key) is
    # held here, but adapter code executes only in a separate
    # OS-isolated process (adapter_process); a builtin worker's
    # memory holds only its own adapter's config.
    register_shell_adapters(kernel, **pop_adapter_env())
    rpc = KernelRPCServer(args.socket_path, secret,
                          make_dispatch(kernel))
    rpc.start()
    print(f"kernel process pid={os.getpid()} rpc={args.socket_path}",
          file=sys.stderr, flush=True)
    import signal, threading
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        while not stop.wait(0.5):
            pass
    finally:
        rpc.stop()
        kernel.close()
    return 0


def token_strength_ok(token) -> bool:
    """M-04 (audit ed.6 sec.11): structural token strength.

    The old check (len>=32 and >=8 distinct) accepted
    ``"abcdefgh"*4``.  Require >=32 chars, >=12 distinct, no
    period of ANY unit length (token is not a repetition, full
    or truncated, of a unit that repeats at least twice -- a
    <=16 cap let a 17/20-char unit through, reviewer break), no
    alphabetical/numeric sequence run (constant step, wrapping
    within a-z/A-Z/0-9, >=8 long: the alphabet itself has high
    Shannon entropy and passed; also on the case-folded
    letter-only and digit-only subsequences at strides 1-3, so
    interleaved and dual-case alphabets -- ``aAbBcC...``,
    ``anbocp...``, ``a1b2c3...`` -- are refused, review break),
    no keyboard walk (audit ed.9 R-08: >=half of adjacent pairs
    are QWERTY neighbours -- ``1qaz2wsx...`` column walks and
    row walks passed every earlier check; scored on the whole
    token and on its alphanumeric-only and letter-only views, so
    separators between walk groups -- ``1q-az-2w-sx...`` -- do
    not dilute the score, review break), no project name, no
    simple dictionary pattern (common/password/project words,
    leetspeak-folded,
    covering most of the alphabetic content, a weak-core word
    anywhere, or a dictionary word beside a year -- a
    project-name-plus-year phrase passed before), and >=128
    bits of Shannon entropy over the character distribution
    (``len * H``).  ``secrets.token_urlsafe(32)`` and
    ``secrets.token_hex(32)`` pass with wide margin; periodic,
    sequential, keyboard, dictionary or low-alphabet strings
    do not.  This is a structural floor, not proof the
    operator generated the token randomly."""
    if not isinstance(token, str) or len(token) < 32:
        return False
    if len(set(token)) < 12:
        return False
    for period in range(1, len(token) // 2 + 1):
        unit = token[:period]
        if token == (unit * (len(token) // period + 1))[:len(token)]:
            return False
    # Sequence runs: same class (lower/upper/digit), constant
    # nonzero step modulo the class size (R-08: +-1 only let
    # 13579.../02468... through), >=8 in a row.
    def _class_index(c):
        for base, size in (("a", 26), ("A", 26), ("0", 10)):
            if base <= c < chr(ord(base) + size):
                return base, ord(c) - ord(base), size
        return None
    run, direction = 1, None
    for prev, cur in zip(token, token[1:]):
        a, b = _class_index(prev), _class_index(cur)
        step = None
        if a and b and a[0] == b[0]:
            delta = (b[1] - a[1]) % a[2]
            if delta:
                step = delta
        if step is not None and step == direction:
            run += 1
        elif step is not None:
            run, direction = 2, step
        else:
            run, direction = 1, None
        if run >= 8:
            return False
    # R-08 review break: the run check above is class- and
    # adjacency-bound, so interleaved / dual-case alphabets
    # passed (aAbBcC..., AbCdEf..., anbocp..., a1b2c3...).
    # Re-run it on the case-folded letter-only and digit-only
    # subsequences at strides 1-3: each interleaved strand is a
    # constant-step run there.  A random token's strands have no
    # 8-long constant-step run (measured on urlsafe/hex tokens).
    _seqs = (
        ([ord(c) - 97 for c in token.lower()
          if "a" <= c <= "z"], 26),
        ([ord(c) - 48 for c in token if "0" <= c <= "9"], 10),
    )
    for _seq, _size in _seqs:
        for _stride in (1, 2, 3):
            for _off in range(_stride):
                _sub = _seq[_off::_stride]
                run, direction = 1, None
                for prev, cur in zip(_sub, _sub[1:]):
                    delta = (cur - prev) % _size
                    if delta and delta == direction:
                        run += 1
                    elif delta:
                        run, direction = 2, delta
                    else:
                        run, direction = 1, None
                    if run >= 8:
                        return False
    # R-08 keyboard walk: fraction of adjacent pairs that are
    # neighbouring QWERTY keys (shifted symbols folded to their
    # base key).  Column walks (1qaz2wsx...) score ~0.75, row
    # walks ~0.9, zigzags (1q2w3e...) ~1.0; a random token
    # scores ~0.1.  Half is far from both.  Review break:
    # separators between walk groups (1q-az-2w-sx...) diluted
    # the whole-token fraction below half, so the walk is also
    # scored on the alphanumeric-only view (separators removed)
    # and the letter-only view (digit-interleaved walks such as
    # 1a2s3d4f...), each only when long enough to score.
    _rows = ("`1234567890-=", "qwertyuiop[]\\",
             "asdfghjkl;'", "zxcvbnm,./")
    _shifted = dict(zip('~!@#$%^&*()_+{}|:"<>?',
                        "`1234567890-=[]\\;',./"))
    _key_xy = {}
    for _y, _row in enumerate(_rows):
        for _x, _ch in enumerate(_row):
            _key_xy[_ch] = (_x + 0.25 * _y, _y)

    def _key(c):
        return _key_xy.get(_shifted.get(c, c.lower()))

    # The letter-only view uses a 2/3 threshold, not half: hex
    # tokens' letters are confined to a-f, whose keys cluster, so
    # half false-rejected ~1% of token_hex(32) (measured);
    # digit-interleaved walks score ~0.9 there.
    _views = (
        (token, 2),
        ("".join(c for c in token if c.isalnum()), 2),
        ("".join(c for c in token if c.isalpha()), 3),
    )
    for _view, _denom in _views:
        if len(_view) < 12:
            continue
        _neighbours = 0
        for prev, cur in zip(_view, _view[1:]):
            a, b = _key(prev), _key(cur)
            if a and b and a != b and abs(a[0] - b[0]) <= 1.0 \
                    and abs(a[1] - b[1]) <= 1:
                _neighbours += 1
        if _neighbours * _denom >= (_denom - 1) * (len(_view) - 1):
            return False
    # R-08 dictionary/phrase patterns.  Fold leetspeak, split
    # camelCase, take alphabetic runs, and segment them against
    # common English / password / project vocabulary (words of
    # >=3 letters; coverage counted only for >=4 to keep random
    # tokens clear).  Reject: the project name anywhere; a
    # weak-core password word anywhere; >=3 dictionary words
    # covering >=65% of the alphabetic content; or a year beside
    # a dictionary word covering >=35%.
    import re as _re
    _leet = str.maketrans("013457@$", "oieast as".replace(" ", ""))
    _folded = token.lower().translate(_leet)
    _alpha = "".join(c for c in _folded if c.isalpha())
    if "uaoxxx" in _alpha:
        return False
    _weak_core = (
        "password", "letmein", "welcome", "secret", "qwerty",
        "sunshine", "monkey", "dragon", "football", "superman",
        "iloveyou", "princess", "shadow", "master", "killer",
        "charlie", "thomas", "jordan", "michael", "hunter",
        "soccer", "hockey", "baseball", "batman", "trustno",
        "admin", "login", "passwd", "changeme", "default",
    )
    if any(w in _alpha for w in _weak_core):
        return False
    _words = frozenset((
        "the and for you are this that with from your yours mine "
        "ours have been will would could should there their what "
        "when where which while about after before under over "
        "again once here very just like make take know think "
        "feel want give find tell work call try ask need become "
        "leave mean keep begin seem help talk turn start show "
        "hear play move live bring happen write provide stand "
        "lose meet include continue learn change lead watch "
        "follow stop create speak read allow spend grow open "
        "walk teach offer remember consider appear wait serve "
        "send expect build stay fall reach kill remain suggest "
        "raise pass sell require report decide return explain "
        "hope develop carry break receive agree support produce "
        "cover catch draw choose cause point listen realize "
        "place close love time year people way thing woman life "
        "child world school state family student group country "
        "problem hand part case week company system program "
        "question government number night home water room mother "
        "area money story fact month different right study book "
        "job word business issue side kind head house service "
        "friend father power hour game line member city "
        "community name team minute idea body information parent "
        "face level office door health person heart light voice "
        "police mind price report view town road drive true "
        "difference value building action full model season "
        "society director early position player record paper "
        "space ground form event official matter center couple "
        "site project kernel shell gateway secure security "
        "token access private public control server network "
        "computer internet launch launched please correct horse "
        "battery staple monday tuesday wednesday thursday "
        "friday saturday sunday january february march april "
        "june july august september october november december "
        "summer winter spring autumn orange banana apple "
        "strawberry chocolate coffee sunshine monkey dragon "
        "football password welcome secret admin master shadow "
        "princess superman batman killer hunter soccer hockey "
        "baseball charlie thomas jordan michael george ranger "
        "buster hello world door open close free happy smile "
        "green blue black white silver golden diamond crystal "
        "thunder lightning rainbow ocean river mountain forest "
        "garden flower summer winter morning evening night "
        "today tomorrow yesterday forever always never "
        "together strong brave quiet gentle rapid solar lunar "
        "stellar cosmic atomic digital cyber virtual "
        "alpha bravo delta echo foxtrot golf hotel india "
        "juliet kilo lima november oscar papa quebec romeo "
        "sierra tango uniform victor whiskey xray yankee zulu"
    ).split())
    _camel = _re.sub(r"(?<=[a-z])(?=[A-Z])", " ", token)
    _runs = _re.findall(r"[a-z]+", _camel.lower().translate(_leet))
    _alpha_len = sum(len(r) for r in _runs)
    if _alpha_len >= 12:
        _matched_chars = 0
        _matched_words = 0
        for _run_text in _runs:
            # DP: max covered chars / word count for this run.
            _best = [(0, 0)] * (len(_run_text) + 1)
            for _i in range(len(_run_text)):
                if _best[_i + 1] < _best[_i]:
                    _best[_i + 1] = _best[_i]
                for _j in range(_i + 4, len(_run_text) + 1):
                    if _run_text[_i:_j] in _words:
                        _cand = (_best[_i][0] + (_j - _i),
                                 _best[_i][1] + 1)
                        if _cand > _best[_j]:
                            _best[_j] = _cand
            _matched_chars += _best[-1][0]
            _matched_words += _best[-1][1]
        if _matched_words >= 3 and \
                _matched_chars >= 0.65 * _alpha_len:
            return False
        if _matched_words >= 1 and \
                _matched_chars >= 0.35 * _alpha_len and \
                _re.search(r"(?:19|20)\d\d", token):
            return False
    import collections, math
    counts = collections.Counter(token)
    entropy = -sum((c / len(token)) * math.log2(c / len(token))
                   for c in counts.values())
    return len(token) * entropy >= 128.0


def _non_loopback_warning(host) -> bool:
    """L-06: one loopback predicate (api._is_loopback_host) for
    both the bind refusal and the warning; the old literal tuple
    in cli.py disagreed with it (e.g. 127.0.0.2)."""
    from .api import _is_loopback_host
    return not _is_loopback_host(host)


def _serve(args) -> int:
    token = os.environ.get(args.token_env, "")
    if not token:
        print(f"error: API token environment variable {args.token_env} is "
              "unset or empty; refusing to serve without authentication "
              "(token is never taken from argv)", file=sys.stderr)
        return 2
    if not token_strength_ok(token):
        print("error: API token is structurally weak (need >=32 "
              "characters, >=12 distinct, non-periodic, no "
              "sequence/keyboard/dictionary pattern, >=128 "
              "bits Shannon entropy; M-04/R-08); refusing to "
              "serve with a guessable transport token (F-08). "
              "Generate one: python3 -c \"import secrets; "
              "print(secrets.token_urlsafe(32))\"",
              file=sys.stderr)
        return 2
    from .api import _is_loopback_host, make_server, token_hash
    from .ipc import KernelRPCClient, KernelRPCUnavailable
    host = args.host or os.environ.get("UAOXXX_BIND_HOST", "127.0.0.1")
    port = args.port if args.port is not None else int(
        os.environ.get("UAOXXX_PORT", "8765"))
    if not _is_loopback_host(host) and os.environ.get(
            "UAOXXX_ALLOW_NON_LOOPBACK_HTTP") != "1":
        print(f"error: refusing to bind non-loopback host {host!r} "
              "over plain HTTP (F-09)", file=sys.stderr)
        return 2
    # S-01: spawn the kernel as a separate process; this HTTP
    # process is a proxy holding no kernel state or shared memory.
    secret = secrets.token_urlsafe(48)
    tmpdir = tempfile.mkdtemp(prefix="uaoxxx-kernel-")
    os.chmod(tmpdir, 0o700)
    sock = os.path.join(tmpdir, "kernel.sock")
    child_env = dict(os.environ)
    child_env.pop("UAOXXX_KERNEL_RPC_SECRET", None)
    child_env.pop(args.token_env, None)  # token is proxy-only
    # Same code in the child even when run from a source tree.
    pkg_parent = os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))
    child_env["PYTHONPATH"] = pkg_parent + (
        os.pathsep + child_env["PYTHONPATH"]
        if child_env.get("PYTHONPATH") else "")
    child = subprocess.Popen(
        [sys.executable, "-m", "uaoxxx.cli", "kernel-process",
         "--socket-path", sock] + _forwarded_state_args(args),
        env=child_env, stdin=subprocess.PIPE)
    try:
        child.stdin.write((secret + "\n").encode())
        child.stdin.close()
    except (BrokenPipeError, OSError):
        pass  # startup poll below reports the dead child
    # Adapter configuration/secrets belong to the kernel process;
    # drop them from the proxy's environment after spawning.
    for name in ("OPENAI_API_KEY", "UAOXXX_HTTP_BASE_URL",
                 "UAOXXX_WEBHOOK_URL", "UAOXXX_OPENAI_BASE_URL"):
        os.environ.pop(name, None)
    client = KernelRPCClient(sock, secret)
    try:
        deadline = time.time() + 120
        while True:
            if child.poll() is not None:
                print("error: kernel process exited during startup "
                      f"rc={child.returncode} (S-01)",
                      file=sys.stderr)
                return 1
            try:
                client.call("/api/status", {})
                break
            except KernelRPCUnavailable:
                if time.time() > deadline:
                    print("error: kernel process did not become "
                          "ready (S-01)", file=sys.stderr)
                    child.terminate()
                    return 1
                time.sleep(0.1)
        try:
            srv = make_server(None, token_hash(token), host=host,
                              port=port, rpc_client=client)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            child.terminate()
            return 2
        if _non_loopback_warning(host):
            print(f"warning: binding non-loopback {host} over plain "
                  "HTTP by explicit UAOXXX_ALLOW_NON_LOOPBACK_HTTP=1 "
                  "acknowledgement (F-09)", file=sys.stderr)
        print(f"serving on http://{host}:{srv.server_address[1]} "
              f"(http pid={os.getpid()}, kernel pid={child.pid}; "
              "separate kernel process, S-01)", file=sys.stderr)
        import signal, threading
        def _stop(signum, frame):
            threading.Thread(target=srv.shutdown,
                             daemon=True).start()
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        thread = threading.Thread(target=srv.serve_forever,
                                  daemon=True)
        thread.start()
        kernel_died = False
        try:
            while thread.is_alive():
                if child.poll() is not None:
                    # Fail closed: no kernel, no serving from
                    # proxy memory (there is none).
                    kernel_died = True
                    print("error: kernel process died; shutting "
                          "down HTTP proxy (S-01)", file=sys.stderr)
                    # Brief grace so an in-flight submit can
                    # answer 202 unknown_outcome at the cut
                    # instead of a dropped connection.
                    time.sleep(1.0)
                    srv.shutdown()
                    break
                thread.join(timeout=0.2)
        except KeyboardInterrupt:
            srv.shutdown()
        srv.server_close()
        return 1 if kernel_died else 0
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)

def _anchor_checkpoint(args) -> int:
    """Z-07: signed checkpoint of the audit-chain head, for
    append-only publication in uaoxxx/uao-anchor.  The signing
    key is read from a PEM file with a getpass passphrase,
    exactly like sign-lock; it never comes from argv/env."""
    from .anchor import make_checkpoint
    k = _kernel(args, read_only=not getattr(
        args, "ephemeral", False))
    try:
        password = getpass.getpass(
            "Passphrase for anchor signing key (empty if the "
            "PEM is unencrypted): ")
        try:
            key = _load_signing_key(args.key, password)
        except Exception as e:
            print(f"error: cannot load Ed25519 signing key "
                  f"from {args.key}: {e}", file=sys.stderr)
            return 2
        finally:
            password = ""
        doc = make_checkpoint(
            k.audit, k.deployment_id, key,
            prev_checkpoint_sha256=args.prev_checkpoint_sha256)
    finally:
        k.close()
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.out:
        tmp_path = args.out + ".tmp"
        with open(tmp_path, "w") as f:
            f.write(text)
        os.replace(tmp_path, args.out)
    print(text, end="")
    return 0


def _verify_anchor(args) -> int:
    """Z-07: verify a signed checkpoint against the local
    chain; a rewritten chain is refused (exit 1)."""
    from .anchor import verify_checkpoint
    with open(args.checkpoint) as f:
        doc = json.load(f)
    k = _kernel(args, read_only=not getattr(
        args, "ephemeral", False))
    try:
        ok, why = verify_checkpoint(
            doc, k.audit, args.pinned_key,
            deployment_id=k.deployment_id)
    finally:
        k.close()
    print(json.dumps({"anchor_valid": ok, "why": why},
                     indent=2))
    return 0 if ok else 1


def main(argv=None) -> int:
    # allow_abbrev=False: otherwise "--token X" would be silently accepted
    # as an abbreviation of --token-env, defeating O-04.
    p = argparse.ArgumentParser(
        prog="uaoxxx", allow_abbrev=False,
        description="uaoxxx kernel/shell CLI. Commands: status, demo, "
                    "kernel-fingerprint, kernel-lock, sign-lock, "
                    "verify-lock, serve.")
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
            "--identity-dev-mode", action="store_true",
            help="declared development identity mode: single-admin "
                 "(1-of-1) human attestation, announced in status; "
                 "official deployments omit this and configure "
                 "M-of-N identity registrars via "
                 "UAOXXX_IDENTITY_REGISTRARS_JSON + "
                 "UAOXXX_IDENTITY_THRESHOLD, M>=3 and N>=5 "
                 "(3-of-5 production floor, N-03/S-02)")
        parser.add_argument(
            "--production", action="store_true",
            help="production identity mode: refuse to boot "
                 "without five distinct registrar humans and "
                 "threshold 3 (3-of-5, b-5); development "
                 "1-of-1 is --identity-dev-mode, labelled")
        parser.add_argument(
            "--skip-kernel-lock", action="store_true",
            help="explicit tests/development bypass of kernel.lock "
                 "fingerprint + owner-signature boot verification "
                 "(warned, announced in status, H-02)")
        return parser
    _state_args(sub.add_parser("status", help="print kernel status JSON"))
    _state_args(sub.add_parser(
        "demo", help="run a signed echo effect through the gateway"))
    sub.add_parser("kernel-fingerprint", help="print the kernel fingerprint")
    lk = sub.add_parser(
        "kernel-lock",
        help="write a kernel.lock file (unsigned until the owner "
             "signs it with sign-lock; official boot refuses an "
             "unsigned lock)")
    lk.add_argument("path")
    sl = sub.add_parser(
        "sign-lock",
        help="owner only: sign a kernel.lock, writing "
             "kernel.lock.sig; PEM passphrase via getpass only "
             "(never argv/environment)",
        description="Owner only: sign a kernel.lock, writing "
                    "kernel.lock.sig beside it. The PEM passphrase "
                    "is read with getpass only — never argv, "
                    "never the environment.")
    sl.add_argument("path")
    sl.add_argument("--key", required=True,
                    help="path to the owner's Ed25519 private-key PEM")
    vf = sub.add_parser(
        "verify-lock",
        help="verify a kernel.lock fingerprint AND its owner "
             "signature (kernel.lock.sig); exit 1 if either fails")
    vf.add_argument("path")
    sv = sub.add_parser(
        "serve", help="serve the local authenticated HTTP API + Web UI; "
                      "token from UAOXXX_API_TOKEN env (never argv)")
    sv.add_argument("--host", default=None,
                    help="bind host (default: UAOXXX_BIND_HOST or 127.0.0.1)")
    sv.add_argument("--port", type=int, default=None,
                    help="bind port (default: UAOXXX_PORT or 8765)")
    _state_args(sv)
    kp = sub.add_parser(
        "kernel-process",
        help="internal: separate kernel process behind serve "
             "(HMAC-signed Unix-socket RPC, S-01); spawned by serve")
    kp.add_argument("--socket-path", required=True)
    _state_args(kp)
    ac = sub.add_parser(
        "anchor-checkpoint",
        help="write a signed audit-chain checkpoint for "
             "append-only publication (Z-07); key PEM "
             "passphrase via getpass only")
    ac.add_argument("--key", required=True,
                    help="path to the anchor Ed25519 private-key PEM")
    ac.add_argument("--out", default=None,
                    help="checkpoint JSON output path")
    ac.add_argument("--prev-checkpoint-sha256", default=None,
                    help="sha256 of the previous published "
                         "checkpoint (chain of checkpoints)")
    _state_args(ac)
    va = sub.add_parser(
        "verify-anchor",
        help="verify a signed checkpoint against the local "
             "audit chain (Z-07); rewritten chain exits 1")
    va.add_argument("--checkpoint", required=True)
    va.add_argument("--pinned-key", required=True,
                    help="pinned anchor public key hex")
    _state_args(va)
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
    elif args.cmd == "kernel-process":
        return _kernel_process(args)
    elif args.cmd == "demo":
        # Demo is declared development mode (S-02): it mints its
        # own throwaway operator identity with no registrar quorum.
        args.identity_dev_mode = True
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
        print("warning: القفل الجديد غير موقّع؛ الإقلاع الرسمي "
              "سيرفض حتى يوقّعه المالك "
              "(uaoxxx sign-lock kernel.lock --key <pem>)",
              file=sys.stderr)
    elif args.cmd == "sign-lock":
        return _sign_lock(args)
    elif args.cmd == "verify-lock":
        fingerprint_ok = False
        signature_ok = False
        key_source = None
        errors = []
        try:
            fingerprint_ok = bool(verify_lock(args.path))
            if not fingerprint_ok:
                errors.append(
                    "kernel.lock fingerprint mismatch: kernel "
                    "files differ from the locked fingerprint")
        except Exception as e:
            errors.append(f"kernel.lock verification failed: {e}")
        try:
            key_source = verify_lock_signature(args.path)
            signature_ok = True
        except Exception as e:
            errors.append(
                f"kernel.lock signature verification failed: {e}")
        ok = fingerprint_ok and signature_ok
        print(json.dumps(
            {"lock_valid": ok,
             "fingerprint_valid": fingerprint_ok,
             "signature_valid": signature_ok,
             "kernel_lock_key_source": key_source,
             "errors": errors}, indent=2))
        return 0 if ok else 1
    elif args.cmd == "serve":
        return _serve(args)
    elif args.cmd == "anchor-checkpoint":
        return _anchor_checkpoint(args)
    elif args.cmd == "verify-anchor":
        return _verify_anchor(args)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
