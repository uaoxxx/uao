"""kernel.lock: fingerprint of immutable kernel files + KERNEL_ABI.
Shell mutation must prove the kernel fingerprint is unchanged
(shell-mutation.invalid_kernel_hash_mismatch).

A-01: the lock covers *every* governing module in ``src/uaoxxx`` — the
kernel proper, the shell it imports, and the interfaces (IPC/API/CLI/
worker/client/store) that can reach it.  A lock that omits ``kernel.py``
or ``shell.py`` while ``gateway.py`` imports the shell proves nothing.
Adding a module to the package means adding it here; ``verify_lock``
rejects a lock whose file list differs from ``KERNEL_FILES`` so an old
narrow lock cannot pass against new code.
"""
from __future__ import annotations
import hashlib, json, os
from .errors import MutationError

KERNEL_ABI = "uaoxxx-kernel-abi/1"
KERNEL_FILES = ["__init__.py", "api.py", "approvals.py", "audit.py",
                "categories.py", "cli.py", "client.py", "crypto.py",
                "delegation.py", "errors.py", "evolution.py", "gateway.py",
                "inbox.py", "ipc.py", "kernel.py", "kernel_lock.py",
                "learning.py", "models.py", "policy.py", "shell.py",
                "store.py",
                "unknown.py", "worker.py"]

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
