"""Verify-only cryptography for the kernel.

The kernel stores Ed25519 *public* keys only and therefore cannot sign as a
human. Signing helpers live in `client.py` (outside the kernel trust boundary)
for actors/tests. SSHSIG verification delegates to the real `ssh-keygen -Y
verify` when available; it is never simulated.
"""
from __future__ import annotations
import base64, os, re, subprocess, tempfile
from .errors import CryptoError

def _load_pub(hex_key: str):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as e:
        raise CryptoError("cryptography package unavailable; failing closed") from e
    try:
        raw = bytes.fromhex(hex_key)
    except (ValueError, TypeError) as e:
        raise CryptoError("public key is not hex") from e
    if len(raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)

def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """Return True iff signature verifies. Malformed input -> False (fail closed)."""
    if not isinstance(public_key_hex, str) or not isinstance(signature_hex, str):
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    try:
        sig = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    if len(sig) != 64:
        return False
    try:
        pub = _load_pub(public_key_hex)
    except CryptoError:
        # A malformed key is a failed verification, not a crash; only a
        # missing cryptography package is an environment failure.
        try:
            raw = bytes.fromhex(public_key_hex)
        except ValueError:
            return False
        if len(raw) != 32:
            return False
        raise
    from cryptography.exceptions import InvalidSignature
    try:
        pub.verify(sig, bytes(message))
        return True
    except InvalidSignature:
        return False

# A-06: identity/namespace/key material are interpolated into an
# allowed_signers line, so anything that could break out of its field
# (whitespace, quotes, commas, newlines, comment/option syntax) is
# rejected outright instead of escaped-and-hoped.
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+\-]*$")
_SAFE_KEY_TYPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+\-]*$")
_SAFE_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,3}$")

def verify_sshsig(public_key_openssh: str, namespace: str, message: bytes,
                  signature_armored: str, identity: str = "uaoxxx") -> bool:
    """Verify an SSHSIG signature with the real ssh-keygen binary.

    public_key_openssh: e.g. 'ssh-ed25519 AAAA... comment'
    Returns False on any failure (fail closed), including an identity or
    namespace that is not a plain token. Raises CryptoError only if
    ssh-keygen itself is unavailable, so callers cannot mistake absence of
    the verifier for a valid signature.
    """
    import shutil
    if not isinstance(namespace, str) or not _SAFE_TOKEN.match(namespace):
        return False
    if not isinstance(identity, str) or not _SAFE_TOKEN.match(identity):
        return False
    if not isinstance(public_key_openssh, str) or not isinstance(signature_armored, str):
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    parts = public_key_openssh.strip().split()
    if len(parts) < 2:
        return False
    if not _SAFE_KEY_TYPE.match(parts[0]) or not _SAFE_B64.match(parts[1]):
        return False
    if shutil.which("ssh-keygen") is None:
        raise CryptoError("ssh-keygen unavailable; cannot verify SSHSIG (fail closed)")
    with tempfile.TemporaryDirectory() as d:
        allowed = os.path.join(d, "allowed_signers")
        sigfile = os.path.join(d, "sig")
        with open(allowed, "w") as f:
            f.write(f'{identity} namespaces="{namespace}" {parts[0]} {parts[1]}\n')
        with open(sigfile, "w") as f:
            f.write(signature_armored)
        r = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", identity,
             "-n", namespace, "-s", sigfile],
            input=bytes(message), capture_output=True, timeout=15)
        return r.returncode == 0

def b64e(raw: bytes) -> str: return base64.b64encode(raw).decode()


def openssh_ed25519_line(public_key_hex: str) -> str:
    """OpenSSH authorized-keys line for a raw Ed25519 public key."""
    import struct
    raw = bytes.fromhex(public_key_hex)
    if len(raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 bytes")
    blob = (struct.pack(">I", 11) + b"ssh-ed25519" +
            struct.pack(">I", 32) + raw)
    return "ssh-ed25519 " + base64.b64encode(blob).decode()
