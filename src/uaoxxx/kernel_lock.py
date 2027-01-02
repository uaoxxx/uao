"""kernel.lock: fingerprint of the locked kernel files (not immutable: a tree writer can replace the pinned key and re-sign; see SECURITY.md) + KERNEL_ABI,
plus the owner's Ed25519 signature over that lock
(``kernel.lock.sig``, a separate file).

Shell mutation must prove the kernel fingerprint is unchanged
(shell-mutation.invalid_kernel_hash_mismatch).

A-01: the lock covers *every* governing module in ``src/uaoxxx`` — the
kernel proper, the shell it imports, and the interfaces (IPC/API/CLI/
worker/client/store) that can reach it.  A lock that omits ``kernel.py``
or ``shell.py`` while ``gateway.py`` imports the shell proves nothing.
Adding a module to the package means adding it here; ``verify_lock``
rejects a lock whose file list differs from ``KERNEL_FILES`` so an old
narrow lock cannot pass against new code.

Lock signature: a fingerprint alone proves nothing against a writer
who can regenerate ``kernel.lock`` after tampering with a kernel file,
so official boot additionally requires ``kernel.lock.sig`` — the
owner's Ed25519 signature over ``canonical_lock_bytes(lock)`` — and
refuses to start when it is missing or invalid.  The trusted public
key is the code-pinned constant ``PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX``
below; only an explicit ``pinned_hex`` argument (tests, with a
temporary key) may override it.  The ``UAOXXX_PINNED_KERNEL_KEY_HEX``
environment variable is accepted only when it EQUALS the code
constant -- a differing value refuses (audit F-06: whoever controls
the process environment must not substitute the trust root).  A
public-key file planted
in the repository or beside the lock is *never* read: whoever can
write the lock could plant their own key beside it.

Scope limit (re-audit N-03/R-02, stated at its real size):
this is in-process self-verification.  It refuses environment
substitution of the specific trust roots above and tampered
bytecode in every cache location this interpreter actually uses
(default __pycache__, PYTHONPYCACHEPREFIX mirror, loaded
modules' __cached__).  Official boot checks CONTENT, not
location (R-01): the loaded package's locked files must hash
to the lock fingerprint whether it lives in src/uaoxxx or in
site-packages (Docker), a src/uaoxxx beside the lock must hash
to it too, and relocating the lock without src/ beside it does
not skip the check (R-03).  A sitecustomize/usercustomize
loaded from outside the interpreter's own sysconfig directories
-- e.g. one PYTHONPATH directory, no tree/lock/bytecode touched
-- is refused, the in-memory OPERATION_MIN_RISK must equal
the locked policy.py literal (R-02), and an already-loaded
standard-library module shadowed from outside the
interpreter's own directories (Q-01: one uuid.py on
PYTHONPATH wrapping policy functions, tree/lock/bytecode and
every package module untouched) is refused.  What remains
open, stated plainly: controlling the process environment
ALONE still suffices to bypass this lock.  Any PYTHONPATH
directory is in-process code execution before and after the
check; shadowing a stdlib or dependency module first
imported after boot, .pth hooks, or replacing this package's
modules/interpreter all remain open at the same cost.  The
lock is NOT protection against whoever controls the process
environment.  Closing that needs an external verifier /
signed image / an environment that forbids PYTHONPATH, an
owner decision (OWNER_QUESTIONS item 21) -- not a claim made
here.  The
``public_key_hex`` inside the signature file is informational only
and must equal the trusted key, so a signature made by any other
key is refused even when it is self-consistent.
"""
from __future__ import annotations
import hashlib, importlib.util, json, marshal, os, re, sys
from .crypto import verify_ed25519
from .errors import MutationError

KERNEL_ABI = "uaoxxx-kernel-abi/1"
KERNEL_FILES = ["__init__.py", "adapter_process.py",
                "anchor.py", "api.py",
                "approvals.py", "audit.py",
                "categories.py", "cli.py", "client.py", "contracts.py",
                "crypto.py",
                "delegation.py", "errors.py", "evolution.py", "gateway.py",
                "inbox.py", "ipc.py", "kernel.py", "kernel_lock.py",
                "learning.py", "models.py", "policy.py", "sandbox.py",
                "shell.py",
                "store.py",
                "unknown.py", "worker.py",
                # F-35: the unauthenticated web UI served from / is
                # part of the locked surface, not a free-floating file.
                "web/index.html"]

# Owner's kernel-lock signing public key, pinned in code.  Rotating
# it is a deliberate kernel change: edit this constant, regenerate
# kernel.lock (kernel-lock), then re-sign it (sign-lock) — the old
# signature stops verifying the moment the constant changes.
PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX = \
    "66b113a4c1a71bea7cba3d7dbf12744a9c23a8d630120d24908b45d5bd324d5c"
ENV_KERNEL_LOCK_KEY = "UAOXXX_PINNED_KERNEL_KEY_HEX"

_SIG_FIELDS = {"alg", "public_key_hex", "signature_hex",
               "kernel_fingerprint"}


def kernel_fingerprint(src_dir: str | None = None) -> str:
    base = src_dir or os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    h.update(KERNEL_ABI.encode())
    for name in KERNEL_FILES:
        path = os.path.join(base, name)
        with open(path, "rb") as f:
            data = f.read()
        # Length-prefix each file so content cannot shift across boundaries.
        h.update(name.encode())
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    return h.hexdigest()

def write_lock(path: str, src_dir: str | None = None) -> dict:
    lock = {"kernel_abi": KERNEL_ABI, "kernel_fingerprint": kernel_fingerprint(src_dir),
            "files": list(KERNEL_FILES)}
    with open(path, "w") as f:
        json.dump(lock, f, indent=2, sort_keys=True)
    return lock

_PYC_OPT = re.compile(r"\.opt-(\d+)\.pyc$")

def _pyc_matches_source(pyc_path: str, source_path: str) -> bool:
    """True iff the .pyc is exactly what this interpreter compiles
    from the current source bytes at this path.  Anything we cannot
    prove (foreign magic, truncated, different code object) is a
    mismatch -- fail closed (F-02)."""
    try:
        with open(pyc_path, "rb") as f:
            data = f.read()
        with open(source_path, "rb") as f:
            source = f.read()
    except OSError:
        return False
    if len(data) < 16 or data[:4] != importlib.util.MAGIC_NUMBER:
        return False
    m = _PYC_OPT.search(os.path.basename(pyc_path))
    optimize = int(m.group(1)) if m else 0
    try:
        cached = marshal.loads(data[16:])
        # Compile under the cached code's own filename: the same
        # source legitimately compiles with a relative or
        # ../-containing path depending on how it was imported,
        # and co_filename is part of code equality.  The proof
        # needed is code == compile(source), not path spelling.
        code = compile(source, cached.co_filename, "exec",
                       dont_inherit=True, optimize=optimize)
    except Exception:
        return False
    # Code-object equality (deep: nested constants included), not
    # marshal-byte equality -- interning makes the bytes differ for
    # identical code.
    return cached == code

def check_bytecode_integrity(src_dir: str | None = None) -> None:
    """Refuse (raise MutationError) when any bytecode the interpreter
    could execute for a kernel module does not provably match its
    locked .py source (F-02: tampered __pycache__ with an untouched
    source previously booted with lock_valid=true, e.g. pay R3->R0;
    N-01: same via PYTHONPYCACHEPREFIX mirror -- every cache
    location this interpreter resolves is checked).
    A .pyc for a module that is not a locked kernel file is also
    refused.  Deleting __pycache__ is always a safe remedy: the
    interpreter recompiles from the verified source."""
    base = src_dir or os.path.dirname(os.path.abspath(__file__))
    py_files = [n for n in KERNEL_FILES if n.endswith(".py")]
    stems = {n[:-3]: n for n in py_files}
    candidates: list[tuple[str, str | None]] = []
    cache = os.path.join(base, "__pycache__")
    if os.path.isdir(cache):
        for name in sorted(os.listdir(cache)):
            if name.endswith(".pyc"):
                stem = name.split(".")[0]
                candidates.append((os.path.join(cache, name),
                                   stems.get(stem)))
    for name in py_files:  # legacy beside-source bytecode
        legacy = os.path.join(base, name[:-3] + ".pyc")
        if os.path.isfile(legacy):
            candidates.append((legacy, name))
    # N-01 (re-audit 5ed7d6c): PYTHONPYCACHEPREFIX moves the cache
    # the interpreter actually loads from outside base/__pycache__.
    # cache_from_source resolves the real location for THIS
    # interpreter (prefix mirror included); check every locked
    # module there, plus unknown .pyc in that mirror directory,
    # plus __cached__ of every already-loaded uaoxxx module.
    seen = {os.path.realpath(c) for c, _ in candidates}
    def _add(pyc_path, source_name):
        rp = os.path.realpath(pyc_path)
        if rp not in seen and os.path.isfile(pyc_path):
            seen.add(rp)
            candidates.append((pyc_path, source_name))
    mirror_dirs = set()
    for name in py_files:
        try:
            cached = importlib.util.cache_from_source(
                os.path.join(base, name))
        except Exception:
            continue
        mirror_dirs.add(os.path.dirname(cached))
        _add(cached, name)
        # optimized variants beside the resolved cache file
        cdir, cbase = os.path.dirname(cached), os.path.basename(cached)
        stem_part = cbase.split(".")[0]
        if os.path.isdir(cdir):
            for other in sorted(os.listdir(cdir)):
                if other.startswith(stem_part + ".") and \
                        other.endswith(".pyc"):
                    _add(os.path.join(cdir, other), name)
    for mdir in mirror_dirs:
        if os.path.isdir(mdir) and \
                os.path.realpath(mdir) != os.path.realpath(cache):
            for name in sorted(os.listdir(mdir)):
                if name.endswith(".pyc"):
                    stem = name.split(".")[0]
                    _add(os.path.join(mdir, name), stems.get(stem))
    for mod_name, mod in list(sys.modules.items()):
        if mod_name == "uaoxxx" or mod_name.startswith("uaoxxx."):
            cached = getattr(mod, "__cached__", None)
            src = getattr(mod, "__file__", None)
            if cached and src and src.endswith(".py") and \
                    os.path.realpath(os.path.dirname(
                        os.path.abspath(src))) == \
                    os.path.realpath(base):
                # Only modules loaded FROM this tree: checking a
                # loaded module against some other tree's stub
                # sources would refuse legitimate verification of
                # a copied tree.
                stem = os.path.basename(src)[:-3]
                _add(cached, stems.get(stem))
    for pyc_path, source_name in candidates:
        if source_name is None:
            raise MutationError(
                f"bytecode {pyc_path!r} has no locked kernel source; "
                "official startup refused (F-02) -- delete "
                "__pycache__ and restart from verified source")
        if not _pyc_matches_source(
                pyc_path, os.path.join(base, source_name)):
            raise MutationError(
                f"bytecode {pyc_path!r} does not match its locked "
                f"source {source_name!r}; official startup refused "
                "(F-02) -- delete __pycache__ and restart from "
                "verified source")

def verify_lock(path: str, src_dir: str | None = None) -> bool:
    with open(path) as f:
        lock = json.load(f)
    if lock.get("kernel_abi") != KERNEL_ABI:
        raise MutationError("KERNEL_ABI mismatch")
    if lock.get("files") != KERNEL_FILES:
        raise MutationError(
            "kernel.lock file list does not cover all governing files")
    if lock.get("kernel_fingerprint") != kernel_fingerprint(src_dir):
        return False
    # Source matches the lock; the bytecode that will actually run
    # must match that source too (F-02).
    check_bytecode_integrity(src_dir)
    return True

def canonical_lock_bytes(lock: dict) -> bytes:
    """The exact bytes the owner signs: canonical JSON of the lock."""
    return json.dumps(lock, sort_keys=True,
                      separators=(",", ":")).encode()

def default_sig_path(lock_path: str) -> str:
    """``kernel.lock`` -> ``kernel.lock.sig`` (beside the lock)."""
    return lock_path + ".sig"

def resolve_pinned_kernel_lock_key(
        pinned_hex: str | None = None) -> tuple[str, str]:
    """(trusted public key hex, source) with source in
    ``{"arg", "env", "code"}``.

    Resolution order is exactly: explicit argument (tests, with a
    temporary key), then the code-pinned constant.  The
    ``UAOXXX_PINNED_KERNEL_KEY_HEX`` environment variable may only
    CONFIRM the code constant: a value equal to it is accepted and
    reported as source ``"env"``; a differing value refuses
    (F-06 -- the process environment must not substitute the trust
    root and boot a re-locked, attacker-signed kernel).  No key is
    ever read from a file in the repository or beside the lock.
    An explicitly supplied but malformed/empty value refuses (fail
    closed) instead of silently falling back to a different key.
    """
    if pinned_hex is not None:
        value, source = pinned_hex, "arg"
    elif ENV_KERNEL_LOCK_KEY in os.environ:
        value, source = os.environ[ENV_KERNEL_LOCK_KEY], "env"
    else:
        value, source = PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX, "code"
    if not isinstance(value, str):
        raise MutationError(
            f"pinned kernel-lock key from {source} is not a string; "
            "refusing")
    value = value.strip().lower()
    if len(value) != 64 or any(c not in "0123456789abcdef"
                               for c in value):
        raise MutationError(
            f"pinned kernel-lock key from {source} is not 64 hex "
            "characters; refusing (no fallback to another key source)")
    if source == "env" and value != PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX:
        raise MutationError(
            f"{ENV_KERNEL_LOCK_KEY} differs from the code-pinned "
            "kernel-lock key; the environment may confirm the pin "
            "but never substitute it -- refusing (F-06)")
    return value, source

def verify_lock_signature(lock_path: str,
                          sig_path: str | None = None,
                          pinned_hex: str | None = None) -> str:
    """Verify ``kernel.lock.sig`` against the trusted pinned key.

    Returns the trusted-key source (``"arg"`` / ``"env"`` /
    ``"code"``) so callers can announce it in status.  Raises
    ``MutationError`` — an explicit refusal — when the signature
    file is missing, malformed, made by a key other than the
    trusted one, bound to a different fingerprint, or simply does
    not verify over ``canonical_lock_bytes(lock)``.
    """
    pinned, source = resolve_pinned_kernel_lock_key(pinned_hex)
    sig_path = sig_path or default_sig_path(lock_path)
    if not os.path.isfile(sig_path):
        raise MutationError(
            f"kernel.lock signature missing: {sig_path} not found; "
            "an unsigned kernel.lock is refused — the owner must "
            "sign it (uaoxxx sign-lock kernel.lock --key <pem>) "
            "before official boot")
    with open(lock_path) as f:
        lock = json.load(f)
    if not isinstance(lock, dict):
        raise MutationError("kernel.lock is not a JSON object; refusing")
    with open(sig_path) as f:
        sig = json.load(f)
    if not isinstance(sig, dict) or set(sig) != _SIG_FIELDS:
        raise MutationError(
            "kernel.lock.sig must be a JSON object with exactly "
            f"{sorted(_SIG_FIELDS)}; refusing")
    if sig.get("alg") != "ed25519":
        raise MutationError(
            f"kernel.lock.sig alg {sig.get('alg')!r} is not "
            "'ed25519'; refusing")
    signer = sig.get("public_key_hex")
    if not isinstance(signer, str) or signer.strip().lower() != pinned:
        raise MutationError(
            "kernel.lock.sig public_key_hex does not match the "
            f"trusted pinned kernel-lock key (source: {source}); "
            "a signature by any other key is refused, including a "
            "self-consistent one")
    fingerprint = lock.get("kernel_fingerprint")
    if not isinstance(fingerprint, str) or \
            sig.get("kernel_fingerprint") != fingerprint:
        raise MutationError(
            "kernel.lock.sig kernel_fingerprint does not match "
            "kernel.lock; the signature was made for a different "
            "lock (stale or transplanted) — refusing")
    signature_hex = sig.get("signature_hex")
    if not isinstance(signature_hex, str) or \
            len(signature_hex.strip()) != 128 or \
            any(c not in "0123456789abcdefABCDEF"
                for c in signature_hex.strip()):
        raise MutationError(
            "kernel.lock.sig signature_hex is not 128 hex "
            "characters; refusing")
    if not verify_ed25519(pinned, canonical_lock_bytes(lock),
                          signature_hex.strip().lower()):
        raise MutationError(
            "kernel.lock.sig Ed25519 signature does not verify "
            "over the canonical kernel.lock bytes; refusing")
    return source
