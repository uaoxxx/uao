"""Ed25519 signing for training artifacts. Private key lives OUTSIDE the
repo (~/workspace/uaoxxx-signing/, mode 600) and is never committed.
Only the public key + signatures enter manifests. Fail closed if the
cryptography package is unavailable."""
from __future__ import annotations
import os

KEY_DIR = os.path.expanduser("~/workspace/uaoxxx-signing")
KEY_PATH = os.path.join(KEY_DIR, "training_ed25519_private.pem")

def _load_or_create_key():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
    except ImportError as e:
        raise RuntimeError("cryptography unavailable; refusing to sign (fail closed)") from e
    os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key

def sign(message: bytes) -> dict:
    from cryptography.hazmat.primitives import serialization
    key = _load_or_create_key()
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"algorithm": "Ed25519", "public_key_hex": pub.hex(),
            "signature_hex": key.sign(message).hex()}
