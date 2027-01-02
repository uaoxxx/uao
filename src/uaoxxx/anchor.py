"""Signed external anchor checkpoints (Z-07).

A checkpoint binds {deployment_id, chain length, chain head
hash, previous checkpoint hash} under an Ed25519 signature.
Published append-only in the independent public repository
``uaoxxx/uao-anchor`` (owner/auditor creates it; see
SECURITY.md), it makes a full local rewrite of the audit chain
detectable by anyone: the rewritten chain is internally
consistent, but its head at the checkpointed length differs
from the signed head, and the forger cannot re-sign.

Verification never trusts a key carried inside the checkpoint
document: the caller pins the expected public key, exactly as
kernel.lock verification pins its key in code.  An optional
RFC 3161 timestamp (``build_timestamp_request`` /
``verify_timestamp`` via the system ``openssl ts``) binds the
checkpoint bytes to a public TSA's clock.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import subprocess
import tempfile
import time

from .audit import GENESIS, AuditChain
from .categories import canonical_json
from .crypto import verify_ed25519
from .errors import AuditError

CHECKPOINT_VERSION = 1


def checkpoint_body(chain: AuditChain, deployment_id: str,
                    prev_checkpoint_sha256: str | None = None,
                    anchored_at: float | None = None) -> dict:
    ok, why = chain.verify()
    if not ok:
        raise AuditError(
            f"refusing to checkpoint an invalid chain: {why}")
    return {
        "version": CHECKPOINT_VERSION,
        "deployment_id": deployment_id,
        "length": len(chain.entries),
        "head_hash": chain.head_hash,
        "anchored_at": time.time() if anchored_at is None
        else float(anchored_at),
        "prev_checkpoint_sha256": prev_checkpoint_sha256,
    }


def _public_key_hex(private_key) -> str:
    from cryptography.hazmat.primitives import serialization
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw).hex()


def sign_checkpoint(body: dict, private_key) -> dict:
    """Sign a checkpoint body with an Ed25519 private key
    (held outside the host being anchored, per b-4)."""
    signature = private_key.sign(canonical_json(body))
    doc = {
        "body": body,
        "alg": "ed25519",
        "public_key_hex": _public_key_hex(private_key),
        "signature_hex": signature.hex(),
    }
    doc["checkpoint_sha256"] = hashlib.sha256(
        canonical_json(doc)).hexdigest()
    return doc


def make_checkpoint(chain: AuditChain, deployment_id: str,
                    private_key,
                    prev_checkpoint_sha256: str | None = None
                    ) -> dict:
    return sign_checkpoint(
        checkpoint_body(chain, deployment_id,
                        prev_checkpoint_sha256),
        private_key)


def verify_checkpoint(doc, chain: AuditChain,
                      pinned_public_key_hex: str,
                      deployment_id: str | None = None
                      ) -> tuple[bool, str]:
    """Verify a signed checkpoint against a local chain.

    False (with the reason) on: malformed document, key not
    matching the caller's pin, bad signature, wrong
    deployment, a chain shorter than the checkpoint
    (truncation/rollback), or a head mismatch at the
    checkpointed length (the chain was rewritten)."""
    if not isinstance(doc, dict) or not isinstance(
            doc.get("body"), dict):
        return False, "checkpoint document malformed"
    body = doc["body"]
    if doc.get("alg") != "ed25519":
        return False, "checkpoint alg is not ed25519"
    if doc.get("public_key_hex") != pinned_public_key_hex:
        return False, ("checkpoint key does not match the "
                       "pinned anchor key (substituted trust "
                       "root refused)")
    if not verify_ed25519(pinned_public_key_hex,
                          canonical_json(body),
                          doc.get("signature_hex") or ""):
        return False, "checkpoint signature invalid"
    digest = hashlib.sha256(canonical_json(
        {k: doc[k] for k in
         ("body", "alg", "public_key_hex", "signature_hex")
         if k in doc})).hexdigest()
    if doc.get("checkpoint_sha256") != digest:
        return False, "checkpoint_sha256 mismatch"
    if body.get("version") != CHECKPOINT_VERSION:
        return False, "checkpoint version unsupported"
    if deployment_id is not None and \
            body.get("deployment_id") != deployment_id:
        return False, "checkpoint deployment mismatch"
    length = body.get("length")
    if isinstance(length, bool) or not isinstance(length, int) \
            or length < 0:
        return False, "checkpoint length malformed"
    ok, why = chain.verify()
    if not ok:
        return False, f"local chain invalid: {why}"
    if len(chain.entries) < length:
        return False, ("chain shorter than checkpoint "
                       "(truncation/rollback)")
    head = (chain.entries[length - 1].entry_hash
            if length else GENESIS)
    if head != body.get("head_hash"):
        return False, ("anchored head mismatch at checkpointed "
                       "length: the local chain was rewritten "
                       "after anchoring (Z-07)")
    return True, "ok"


# --- RFC 3161 ----------------------------------------------------

def _der_length(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def build_timestamp_request(data: bytes,
                            nonce: int | None = None) -> bytes:
    """DER RFC 3161 TimeStampReq for sha256(data), certReq
    true.  Send it to a public TSA; verify the reply with
    ``verify_timestamp``."""
    if nonce is None:
        nonce = secrets.randbits(63)
    # AlgorithmIdentifier sha256: OID 2.16.840.1.101.3.4.2.1
    alg_id = _der(0x30, _der(0x06, bytes.fromhex(
        "608648016503040201")) + _der(0x05, b""))
    imprint = _der(0x30, alg_id + _der(
        0x04, hashlib.sha256(data).digest()))
    version = _der(0x02, b"\x01")
    nonce_der = _der(0x02, nonce.to_bytes(
        max(1, (nonce.bit_length() + 8) // 8), "big"))
    cert_req = _der(0x01, b"\xff")
    return _der(0x30, version + imprint + nonce_der + cert_req)


def verify_timestamp(data: bytes, response_der: bytes,
                     ca_file: str) -> tuple[bool, str]:
    """Verify an RFC 3161 response with ``openssl ts``.
    Absence of openssl is declared, never a silent pass."""
    openssl = shutil.which("openssl")
    if openssl is None:
        return False, ("openssl not available; RFC 3161 "
                       "timestamp unverified (declared)")
    with tempfile.TemporaryDirectory() as d:
        data_path = os.path.join(d, "data")
        resp_path = os.path.join(d, "response.tsr")
        with open(data_path, "wb") as f:
            f.write(data)
        with open(resp_path, "wb") as f:
            f.write(response_der)
        result = subprocess.run(
            [openssl, "ts", "-verify", "-data", data_path,
             "-in", resp_path, "-CAfile", ca_file],
            capture_output=True, text=True, timeout=30)
    if result.returncode == 0 and \
            "Verification: OK" in result.stdout + result.stderr:
        return True, "ok"
    return False, ("RFC 3161 verification failed: "
                   + (result.stdout + result.stderr)
                   .strip()[-300:])
