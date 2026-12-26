"""kernel.lock: fingerprint of immutable kernel files + KERNEL_ABI,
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
temporary key) or the ``UAOXXX_PINNED_KERNEL_KEY_HEX`` environment
variable may override it, in that order.  A public-key file planted
in the repository or beside the lock is *never* read: whoever can
write the lock could plant their own key beside it.  The
``public_key_hex`` inside the signature file is informational only
and must equal the trusted key, so a signature made by any other
key is refused even when it is self-consistent.
"""
from __future__ import annotations
import hashlib, json, os
from .crypto import verify_ed25519
from .errors import MutationError

KERNEL_ABI = "uaoxxx-kernel-abi/1"
KERNEL_FILES = ["__init__.py", "api.py", "approvals.py", "audit.py",
                "categories.py", "cli.py", "client.py", "crypto.py",
                "delegation.py", "errors.py", "evolution.py", "gateway.py",
                "inbox.py", "ipc.py", "kernel.py", "kernel_lock.py",
                "learning.py", "models.py", "policy.py", "shell.py",
                "store.py",
                "unknown.py", "worker.py"]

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

def verify_lock(path: str, src_dir: str | None = None) -> bool:
    with open(path) as f:
        lock = json.load(f)
    if lock.get("kernel_abi") != KERNEL_ABI:
        raise MutationError("KERNEL_ABI mismatch")
    if lock.get("files") != KERNEL_FILES:
        raise MutationError(
            "kernel.lock file list does not cover all governing files")
    return lock.get("kernel_fingerprint") == kernel_fingerprint(src_dir)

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

    Resolution order is exactly: explicit argument, then the
    ``UAOXXX_PINNED_KERNEL_KEY_HEX`` environment variable, then the
    code-pinned constant.  No key is ever read from a file in the
    repository or beside the lock.  An explicitly supplied but
    malformed/empty value refuses (fail closed) instead of silently
    falling back to a different key.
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
