"""Verify-only cryptography for the kernel.

The kernel stores Ed25519 *public* keys only and therefore cannot sign as a
human. Signing helpers live in `client.py` (outside the kernel trust boundary)
for actors/tests. SSHSIG verification delegates to the real `ssh-keygen -Y
verify` when available; it is never simulated.
"""
from __future__ import annotations
import base64, subprocess, tempfile, os
from .errors import CryptoError

def _load_pub(hex_key: str):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as e:
        raise CryptoError("cryptography package unavailable; failing closed") from e
    try:
        raw = bytes.fromhex(hex_key)
    except ValueError as e:
        raise CryptoError("public key is not hex") from e
    if len(raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)

def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """Return True iff signature verifies. Malformed input -> False (fail closed)."""
    try:
        sig = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    if len(sig) != 64:
        return False
    pub = _load_pub(public_key_hex)
    from cryptography.exceptions import InvalidSignature
    try:
        pub.verify(sig, message)
        return True
    except InvalidSignature:
        return False

def verify_sshsig(public_key_openssh: str, namespace: str, message: bytes,
                  signature_armored: str, identity: str = "uaoxxx") -> bool:
    """Verify an SSHSIG signature with the real ssh-keygen binary.

    public_key_openssh: e.g. 'ssh-ed25519 AAAA... comment'
    Returns False on any failure (fail closed). Raises CryptoError only if
    ssh-keygen itself is unavailable, so callers cannot mistake absence of
    the verifier for a valid signature.
    """
    import shutil
    if shutil.which("ssh-keygen") is None:
        raise CryptoError("ssh-keygen unavailable; cannot verify SSHSIG (fail closed)")
    with tempfile.TemporaryDirectory() as d:
        allowed = os.path.join(d, "allowed_signers")
        sigfile = os.path.join(d, "sig")
        parts = public_key_openssh.strip().split()
        if len(parts) < 2:
            return False
        with open(allowed, "w") as f:
            f.write(f'{identity} namespaces="{namespace}" {parts[0]} {parts[1]}\n')
        with open(sigfile, "w") as f:
            f.write(signature_armored)
        r = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", identity,
             "-n", namespace, "-s", sigfile],
            input=message, capture_output=True, timeout=15)
        return r.returncode == 0

def b64e(raw: bytes) -> str: return base64.b64encode(raw).decode()
