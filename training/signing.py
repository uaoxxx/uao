"""Ed25519 signing for training artifacts (audit T-13/T-14).

The private key lives OUTSIDE the repo (default
~/workspace/uaoxxx-signing/training_ed25519_private.pem, mode 600) and is
never committed. Only the public key + signatures enter manifests.

Fail-closed rules:
* ``sign()`` NEVER generates a key silently. A missing key is an explicit
  ``SigningKeyMissing`` failure.
* Key generation happens only through an explicit opt-in: the
  ``allow_generation=True`` parameter, the ``UAOXXX_ALLOW_KEY_GENERATION=1``
  environment flag, or ``python -m training.signing --generate-key``.
* The key path is injectable (``key_path=`` parameter or the
  ``UAOXXX_TRAINING_KEY_PATH`` environment variable) so tests and CI can
  point at a tmp directory and never write into ~/workspace/uaoxxx-signing.
"""
from __future__ import annotations
import argparse
import os

KEY_DIR = os.path.expanduser("~/workspace/uaoxxx-signing")
KEY_PATH = os.path.join(KEY_DIR, "training_ed25519_private.pem")
ENV_KEY_PATH = "UAOXXX_TRAINING_KEY_PATH"
ENV_ALLOW_GENERATION = "UAOXXX_ALLOW_KEY_GENERATION"


class SigningKeyMissing(RuntimeError):
    """Raised instead of silently generating a fresh signing key (T-13)."""


def resolve_key_path(key_path: str | None = None) -> str:
    """Injectable key location: parameter > env > documented default."""
    return key_path or os.environ.get(ENV_KEY_PATH) or KEY_PATH


def _generation_allowed(allow_generation: bool) -> bool:
    return bool(allow_generation) or \
        os.environ.get(ENV_ALLOW_GENERATION) == "1"


def generate_key(key_path: str | None = None) -> str:
    """Explicitly generate a new key. Refuses to overwrite an existing one."""
    path = resolve_key_path(key_path)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)
        from cryptography.hazmat.primitives import serialization
    except ImportError as e:
        raise RuntimeError(
            "cryptography unavailable; refusing to sign (fail closed)") from e
    if os.path.exists(path):
        raise SigningKeyMissing(
            f"signing key already exists at {path}; refusing to overwrite")
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return path


def _load_key(key_path: str | None = None, allow_generation: bool = False):
    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as e:
        raise RuntimeError(
            "cryptography unavailable; refusing to sign (fail closed)") from e
    path = resolve_key_path(key_path)
    if not os.path.exists(path):
        if not _generation_allowed(allow_generation):
            raise SigningKeyMissing(
                f"training signing key not found at {path}; refusing to "
                "generate one silently (T-13). Provision the existing key, "
                "pass key_path=/UAOXXX_TRAINING_KEY_PATH, or opt in "
                "explicitly with allow_generation=True / "
                "UAOXXX_ALLOW_KEY_GENERATION=1 / "
                "`python -m training.signing --generate-key`.")
        generate_key(path)
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def sign(message: bytes, key_path: str | None = None,
         allow_generation: bool = False) -> dict:
    from cryptography.hazmat.primitives import serialization
    key = _load_key(key_path, allow_generation=allow_generation)
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"algorithm": "Ed25519", "public_key_hex": pub.hex(),
            "signature_hex": key.sign(message).hex()}


def verify_signature(signature: dict, message: bytes) -> bool:
    """External verification of a sign() dict; False on any mismatch."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(signature["public_key_hex"]))
        pub.verify(bytes.fromhex(signature["signature_hex"]), message)
        return True
    except Exception:
        return False


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="training.signing")
    ap.add_argument("--generate-key", action="store_true",
                    help="explicitly generate a new signing key (T-13)")
    ap.add_argument("--key-path", default=None,
                    help="key location (default: UAOXXX_TRAINING_KEY_PATH "
                         "or ~/workspace/uaoxxx-signing/...)")
    args = ap.parse_args(argv)
    if not args.generate_key:
        ap.error("nothing to do: pass --generate-key to create a key "
                 "explicitly; signing never generates one silently")
    print(generate_key(args.key_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
