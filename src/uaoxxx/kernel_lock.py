"""kernel.lock: fingerprint of immutable kernel files + KERNEL_ABI.
Shell mutation must prove the kernel fingerprint is unchanged
(shell-mutation.invalid_kernel_hash_mismatch)."""
from __future__ import annotations
import hashlib, json, os
from .errors import MutationError

KERNEL_ABI = "uaoxxx-kernel-abi/1"
KERNEL_FILES = ["categories.py", "policy.py", "approvals.py", "delegation.py",
                "audit.py", "unknown.py", "inbox.py", "crypto.py", "gateway.py",
                "learning.py", "evolution.py", "errors.py", "kernel_lock.py"]

def kernel_fingerprint(src_dir: str | None = None) -> str:
    base = src_dir or os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    h.update(KERNEL_ABI.encode())
    for name in KERNEL_FILES:
        path = os.path.join(base, name)
        h.update(name.encode())
        with open(path, "rb") as f:
            h.update(f.read())
    return h.hexdigest()

def write_lock(path: str, src_dir: str | None = None) -> dict:
    lock = {"kernel_abi": KERNEL_ABI, "kernel_fingerprint": kernel_fingerprint(src_dir),
            "files": KERNEL_FILES}
    with open(path, "w") as f:
        json.dump(lock, f, indent=2, sort_keys=True)
    return lock

def verify_lock(path: str, src_dir: str | None = None) -> bool:
    with open(path) as f:
        lock = json.load(f)
    if lock.get("kernel_abi") != KERNEL_ABI:
        raise MutationError("KERNEL_ABI mismatch")
    return lock.get("kernel_fingerprint") == kernel_fingerprint(src_dir)
