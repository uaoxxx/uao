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
import json
import os

KEY_DIR = os.path.expanduser("~/workspace/uaoxxx-signing")
KEY_PATH = os.path.join(KEY_DIR, "training_ed25519_private.pem")
ENV_KEY_PATH = "UAOXXX_TRAINING_KEY_PATH"
ENV_ALLOW_GENERATION = "UAOXXX_ALLOW_KEY_GENERATION"
# Audit __25 M-06: optional passphrase encryption at rest.  When
# set at generation time the PEM is BestAvailableEncryption-
# encrypted; loading an encrypted key requires the same env var
# and fails closed without/with a wrong one.  The EXISTING key
# stays unencrypted (mode 600 only) until the owner re-encrypts
# or rotates it -- that is an owner step, never done silently
# here, and TPM/HSM (v3) remains unmet.
ENV_KEY_PASSPHRASE = "UAOXXX_TRAINING_KEY_PASSPHRASE"
# R7-16: absence of the signing-key secret is fatal outside
# development mode.  Dev mode is explicit only: the
# allow_unencrypted=True parameter or UAOXXX_DEV_MODE=1 (test
# fixtures with throwaway keys).  Production generation without
# a passphrase, and production use of an unencrypted key, both
# refuse instead of silently continuing at mode-600-only.
ENV_DEV_MODE = "UAOXXX_DEV_MODE"


class SigningKeyMissing(RuntimeError):
    """Raised instead of silently generating a fresh signing key (T-13)."""


def resolve_key_path(key_path: str | None = None) -> str:
    """Injectable key location: parameter > env > documented default."""
    return key_path or os.environ.get(ENV_KEY_PATH) or KEY_PATH


def _dev_mode(allow_unencrypted: bool = False) -> bool:
    return bool(allow_unencrypted) or \
        os.environ.get(ENV_DEV_MODE) == "1"


def _generation_allowed(allow_generation: bool) -> bool:
    return bool(allow_generation) or \
        os.environ.get(ENV_ALLOW_GENERATION) == "1"


def generate_key(key_path: str | None = None,
                 passphrase: str | None = None,
                 allow_unencrypted: bool = False) -> str:
    """Explicitly generate a new key. Refuses to overwrite an existing one.

    ``passphrase`` (or UAOXXX_TRAINING_KEY_PASSPHRASE) encrypts
    the PEM at rest (M-06).  R7-16: without a secret this is
    fatal outside development mode (allow_unencrypted=True or
    UAOXXX_DEV_MODE=1); an unencrypted production key is never
    created silently."""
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
    secret = passphrase or os.environ.get(ENV_KEY_PASSPHRASE)
    if not secret and not _dev_mode(allow_unencrypted):
        raise SigningKeyMissing(
            f"refusing to generate an unencrypted signing key at "
            f"{path}: no secret provided (pass passphrase= or set "
            f"{ENV_KEY_PASSPHRASE}); unencrypted keys are "
            f"development-only (allow_unencrypted=True or "
            f"{ENV_DEV_MODE}=1) (fail closed, R7-16)")
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    encryption = (serialization.BestAvailableEncryption(
                      secret.encode())
                  if secret else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            encryption)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return path


def _require_canonical_pem_block(raw: bytes, path: str) -> None:
    """Exactly one canonical PEM block, nothing else in the file.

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
        raise RuntimeError(
            f"training signing key at {path} is not a single "
            f"canonical PEM block ({why}); additional key "
            f"material refuses (fail closed, R7-16)")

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


def _load_key(key_path: str | None = None, allow_generation: bool = False,
              allow_unencrypted: bool = False):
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
        generate_key(path, allow_unencrypted=allow_unencrypted)
    with open(path, "rb") as f:
        raw = f.read()
    _require_canonical_pem_block(raw, path)
    secret = os.environ.get(ENV_KEY_PASSPHRASE)
    # R7-16: encryption is proven by an actual load attempt
    # without a password, never by header text -- a misleading
    # header in front of an unencrypted key once signed with no
    # secret at all.  If the key loads passwordless it IS
    # unencrypted, whatever its header claims, and outside
    # development mode it refuses even when a secret happens to
    # be set: the owner re-encrypts/rotates it, or explicitly
    # runs in development mode.
    try:
        unencrypted_key = serialization.load_pem_private_key(
            raw, password=None)
    except (ValueError, TypeError):
        unencrypted_key = None
    if unencrypted_key is not None:
        if not _dev_mode(allow_unencrypted):
            raise RuntimeError(
                f"training signing key at {path} is unencrypted "
                f"(it loads without a password); refusing to "
                f"sign outside development mode "
                f"(allow_unencrypted=True or {ENV_DEV_MODE}=1); "
                f"re-encrypt or rotate it and set "
                f"{ENV_KEY_PASSPHRASE} (fail closed, R7-16)")
        return unencrypted_key
    if not secret:
        raise RuntimeError(
            f"training signing key at {path} does not load "
            f"without a password and no secret is set "
            f"({ENV_KEY_PASSPHRASE}); refusing to sign "
            f"(fail closed, R7-16/M-06)")
    try:
        return serialization.load_pem_private_key(
            raw, password=secret.encode())
    except (ValueError, TypeError) as e:
        # Encrypted key + missing/wrong passphrase, or a corrupt
        # key: fail closed with the cause named, never sign.
        raise RuntimeError(
            f"training signing key at {path} could not be loaded "
            f"(encrypted key needs {ENV_KEY_PASSPHRASE}; wrong or "
            "missing passphrase, or corrupt key); refusing to "
            "sign (fail closed, M-06)") from e


def sign(message: bytes, key_path: str | None = None,
         allow_generation: bool = False,
         allow_unencrypted: bool = False) -> dict:
    from cryptography.hazmat.primitives import serialization
    key = _load_key(key_path, allow_generation=allow_generation,
                    allow_unencrypted=allow_unencrypted)
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"algorithm": "Ed25519", "public_key_hex": pub.hex(),
            "signature_hex": key.sign(message).hex()}


# Audit R6 H-05: the training public key pin is a CODE CONSTANT here,
# identical to src/uaoxxx/models.py PINNED_MODEL_PUBLIC_KEY_HEX (the
# runtime pin), so the external verifier and the runtime share one
# trust root. It must NEVER be read from inside the bundle under
# verification: manifests/pinned_public_key.json travels with the
# weights, so whoever can write the bundle could substitute
# weights+key+signatures together and pass a bundle-sourced pin
# (reproduced by the R6 auditor). The bundle pin file is now only a
# consistency check: if present it must equal this constant, and a
# difference fails verification. Rotating the key is a code change
# here AND in src/uaoxxx/models.py, reviewed as such.
PINNED_TRAINING_PUBLIC_KEY_HEX = (
    "9633233cc1dc6d57a4e049765b391267fde52375384398181136999fa32be96c")

# Kept for locating the bundle's own pin file (consistency check only,
# never a trust root -- see above).
PINNED_PUBLIC_KEY_RELPATH = os.path.join(
    "artifacts", "hf", "model", "manifests", "pinned_public_key.json")

def pinned_public_key_path(root: str | None = None) -> str:
    base = root or os.path.join(os.path.dirname(__file__), "..")
    return os.path.join(base, PINNED_PUBLIC_KEY_RELPATH)

def load_pinned_public_key(path: str | None = None,
                           root: str | None = None) -> str | None:
    """Public key hex declared by a pin FILE, or None if absent.
    Accepts the pinned_public_key.json shape ({public_key_hex: ...})
    or a bare hex string file. CONSISTENCY CHECK ONLY (R6 H-05): a
    pin file inside a bundle is attacker-writable with the bundle, so
    its value must be compared against PINNED_TRAINING_PUBLIC_KEY_HEX
    and never used as the verification trust root itself."""
    path = path or pinned_public_key_path(root)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        text = f.read().strip()
    try:
        obj = json.loads(text)
    except ValueError:
        return text or None
    if isinstance(obj, dict):
        return obj.get("public_key_hex") or obj.get("public_key_ed25519")
    return None

def public_key_hex(key_path: str | None = None,
                   allow_unencrypted: bool = False) -> str:
    """Public half of the existing signing key (never generates one,
    never exposes the private half)."""
    from cryptography.hazmat.primitives import serialization
    key = _load_key(key_path, allow_generation=False,
                    allow_unencrypted=allow_unencrypted)
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def verify_signature(signature: dict, message: bytes,
                     pinned_public_key_hex: str | None = None) -> bool:
    """External verification of a sign() dict; False on any mismatch.
    When pinned_public_key_hex is given (H-07), the signer must BE the
    pinned key -- a self-consistent signature by any other key fails."""
    if pinned_public_key_hex is not None and (
            not isinstance(signature, dict)
            or signature.get("public_key_hex") != pinned_public_key_hex):
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(signature["public_key_hex"]))
        pub.verify(bytes.fromhex(signature["signature_hex"]), message)
        return True
    except Exception:
        return False


def verify_signed_dict(obj: dict,
                       pinned_public_key_hex: str | None = None) -> bool:
    """Verify obj["signature"] over the canonical form of obj without
    the signature field (the pipeline's manifest signing convention),
    optionally bound to the pinned public key (H-07)."""
    if not isinstance(obj, dict) or "signature" not in obj:
        return False
    body = {k: v for k, v in obj.items() if k != "signature"}
    return verify_signature(obj["signature"], _canonical(body),
                            pinned_public_key_hex=pinned_public_key_hex)

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="training.signing")
    ap.add_argument("--generate-key", action="store_true",
                    help="explicitly generate a new signing key (T-13)")
    ap.add_argument("--dev", action="store_true",
                    help="development mode: allow an unencrypted "
                         "key (R7-16); production requires "
                         "UAOXXX_TRAINING_KEY_PASSPHRASE")
    ap.add_argument("--key-path", default=None,
                    help="key location (default: UAOXXX_TRAINING_KEY_PATH "
                         "or ~/workspace/uaoxxx-signing/...)")
    args = ap.parse_args(argv)
    if not args.generate_key:
        ap.error("nothing to do: pass --generate-key to create a key "
                 "explicitly; signing never generates one silently")
    print(generate_key(args.key_path,
                       allow_unencrypted=args.dev))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
