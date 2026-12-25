"""Actor-side signing. Deliberately outside the kernel: private keys never
enter kernel modules. Used by CLI/IPC clients and tests."""
from __future__ import annotations
from .errors import CryptoError

class ActorKey:
    def __init__(self, private_bytes: bytes | None = None):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError as e:
            raise CryptoError("cryptography unavailable") from e
        self._serialization = serialization
        self._key = (Ed25519PrivateKey.from_private_bytes(private_bytes)
                     if private_bytes else Ed25519PrivateKey.generate())
    @property
    def public_key_hex(self) -> str:
        return self._key.public_key().public_bytes(
            self._serialization.Encoding.Raw,
            self._serialization.PublicFormat.Raw).hex()
    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()
