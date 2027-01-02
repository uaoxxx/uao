#!/usr/bin/env python3
"""Thin IPC client for the Rust kernel (rust/ipc/schema.json).

Lives outside src/uaoxxx deliberately: adding a module there would
change the kernel.lock-covered surface and require owner re-signing
before any merge. Signing helpers are reused from uaoxxx.client /
uaoxxx.ipc so envelopes are byte-identical to the Python kernel's.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
import uuid

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src")
)

from uaoxxx.categories import canonical_json  # noqa: E402


class RustKernelClient:
    """One JSON line per request over a unix socket; persistent conn."""

    def __init__(self, socket_path: str, timeout: float = 30.0):
        self.socket_path = socket_path
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout)
        self._sock.connect(socket_path)
        self._file = self._sock.makefile("rwb")

    def close(self) -> None:
        try:
            self._file.close()
        finally:
            self._sock.close()

    def __enter__(self) -> "RustKernelClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def call(self, request: dict) -> dict:
        line = json.dumps(request).encode() + b"\n"
        self._file.write(line)
        self._file.flush()
        response = self._file.readline()
        if not response:
            raise ConnectionError("rust kernel closed the connection")
        return json.loads(response.decode())

    def status(self) -> dict:
        return self.call({"method": "status"})

    def submit_signed(self, key, principal_id: str, effect, adapter: str = "mock",
                      approval_id: str | None = None,
                      deployment_id: str | None = None,
                      authority_id: str | None = ...,
                      delegation_chain=None,
                      delegation_signatures=None,
                      effect_signature: str | None = None) -> dict:
        """Build the Python IPC v2 envelope and submit it.

        authority_id: ... (default) omits the field (kernel selects a
        covering registered authority, as Python IPC does); a string
        selects that registered authority; None presents no authority.
        """
        from uaoxxx.ipc import build_signed_request

        req = build_signed_request(
            key, principal_id, effect, adapter,
            approval_id=approval_id, deployment_id=deployment_id,
            delegation_chain=delegation_chain,
            delegation_signatures=delegation_signatures)
        if effect_signature is not None:
            req["effect_signature"] = effect_signature
        if authority_id is not ...:
            req["authority_id"] = authority_id
        if effect_signature is not None or authority_id is not ...:
            # Re-sign the envelope over the modified body.
            body = {k: v for k, v in req.items() if k != "signature"}
            req["signature"] = key.sign(canonical_json(body))
        return self.call(req)


def wait_for_socket(path: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            try:
                with RustKernelClient(path, timeout=2.0) as client:
                    client.status()
                return
            except OSError:
                pass
        time.sleep(0.05)
    raise TimeoutError(f"rust kernel socket {path} did not come up")


def fresh_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"
