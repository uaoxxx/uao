#!/usr/bin/env python3
"""Behavioural parity: Python kernel vs Rust kernel on the
measure_stage4 cases (directive ja-3a.1).

For every generated case (default: all 10,000) the same axes are
presented to both kernels and the executed/denied decision must
match. Python runs in-process exactly as scripts/measure_stage4.py
run_tr_ta does; Rust runs as a separate process over its IPC socket
(in-memory state, --skip-kernel-lock declared: parity measures
decisions, not boot locking; the locked path is measured by
measure_rust_stage4.py). Every mismatch is listed with category,
both statuses, and both reasons; exit code is non-zero on any
mismatch. Reasons may differ where transports differ (declared in
rust/PARITY.md); decisions may not.

Reproduce (after cargo build --release):
  PYTHONPATH=src:. .venv/bin/python rust/scripts/parity_stage4.py \
      --binary rust/target/release/uaoxxx-kernel
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from rust_kernel_client import RustKernelClient, wait_for_socket  # noqa: E402


def python_decisions(cases):
    """Mirror measure_stage4.run_tr_ta, capturing per-case status."""
    import measure_stage4 as m4
    from uaoxxx.approvals import approval_signing_message
    from uaoxxx.categories import Effect
    from uaoxxx.client import grant_authority, sign_request

    k, admin_key, alice_key, alice, bob_key, bob = m4.build_kernel()
    out = []
    for c in cases:
        effect = Effect(uuid.uuid4().hex, c["operation"], "alice",
                        c["resource"], dict(c["parameters"]),
                        c["cost"], f"R{c['declared_risk']}")
        approval_id = None
        if c["approval_present"]:
            approver, approver_key = (bob, bob_key) \
                if c["approval_distinct_human"] else (alice, alice_key)
            try:
                sig = approver_key.sign(approval_signing_message(
                    effect, "alice", approver.principal_id,
                    deployment_id=k.deployment_id))
                approval_id = k.approvals.approve(
                    effect, alice, approver,
                    signature_hex=sig).approval_id
            except Exception:
                approval_id = uuid.uuid4().hex
        authority = None
        if c["authority_present"]:
            authority = grant_authority(
                k, admin_key, "alice", c["authority_operations"],
                resources=c["authority_resources"],
                risk_ceiling=f"R{c['authority_ceiling']}",
                budget=c["authority_budget"], max_calls=10)
        sig = sign_request(alice_key, effect, "mock",
                           approval_id=approval_id,
                           deployment_id=k.deployment_id)
        if not c["signature_valid"]:
            sig = "00" * 64
        r = k.gateway.submit(alice, authority, effect, "mock",
                             signature_hex=sig, approval_id=approval_id)
        out.append((r.status, r.reason))
    return out


def rust_setup(client, admin_key, alice_key, bob_key, deployment_id):
    """Enroll alice/bob and mature echo/read/pay for r1..r4, using
    the same signed messages the Python kernel verifies."""
    from uaoxxx.categories import Principal
    from uaoxxx.client import sign_enrollment
    from uaoxxx.kernel import maturation_signing_message

    for principal in (
        Principal("alice", "agent", "human-alice", alice_key.public_key_hex),
        Principal("bob", "human", "human-bob", bob_key.public_key_hex),
    ):
        resp = client.call({
            "method": "register_principal",
            "principal": {
                "principal_id": principal.principal_id,
                "kind": principal.kind,
                "human_identity_id": principal.human_identity_id,
                "public_key_ed25519": principal.public_key_ed25519,
            },
            "enrollment_signature_hex": sign_enrollment(
                admin_key, principal, deployment_id=deployment_id),
        })
        assert resp.get("status") == "ok", resp
    resources = ["r1", "r2", "r3", "r4"]
    for op in ("pay", "echo", "read"):
        stages = (["quarantined", "inspected", "tested", "approved",
                   "activated"] if op == "pay" else [])
        evidence = None
        if "tested" in stages:
            evidence = {
                "passed": True,
                "test_id": f"parity-capability-{op}",
                "result_sha256": hashlib.sha256(
                    f"parity capability check {op}".encode()).hexdigest(),
                "recorded_at": time.time(),
            }
        nonce = uuid.uuid4().hex
        expires = time.time() + 3600
        msg = maturation_signing_message(
            f"internal:{op}", op, resources, stages, approver_id="bob",
            nonce=nonce, expires_at=expires,
            deployment_id=deployment_id, test_evidence=evidence)
        resp = client.call({
            "method": "mature_capability",
            "capability_id": f"internal:{op}",
            "approver_id": "bob",
            "resources": resources,
            "test_evidence": evidence,
            "signature_hex": bob_key.sign(msg),
            "nonce": nonce,
            "expires_at": expires,
        })
        assert resp.get("status") == "ok", resp


def rust_decisions(cases, binary):
    from uaoxxx.approvals import approval_signing_message
    from uaoxxx.categories import Effect
    from uaoxxx.client import ActorKey, sign_grant

    admin_key, alice_key, bob_key = ActorKey(), ActorKey(), ActorKey()
    deployment_id = "dep-parity-stage4"
    with tempfile.TemporaryDirectory() as tmp:
        config = {
            "deployment_id": deployment_id,
            "identity_mode": "development",
            "genesis_admin": {
                "principal_id": "root-admin",
                "kind": "service",
                "human_identity_id": None,
                "public_key_ed25519": admin_key.public_key_hex,
            },
            "context": {
                "name": "company",
                "environment": "company",
                "adapters": ["mock", "company"],
                "operations": ["echo", "read", "pay"],
            },
            "known_operations": ["echo", "read", "pay"],
        }
        config_path = os.path.join(tmp, "config.json")
        socket_path = os.path.join(tmp, "kernel.sock")
        with open(config_path, "w") as f:
            json.dump(config, f)
        proc = subprocess.Popen(
            [binary, "serve", "--socket", socket_path,
             "--config", config_path, "--skip-kernel-lock"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            wait_for_socket(socket_path)
            with RustKernelClient(socket_path) as client:
                status = client.status()
                assert status["kernel_lock_skipped"] is True, status
                rust_setup(client, admin_key, alice_key, bob_key,
                           deployment_id)
                out = []
                for c in cases:
                    effect = Effect(uuid.uuid4().hex, c["operation"],
                                    "alice", c["resource"],
                                    dict(c["parameters"]), c["cost"],
                                    f"R{c['declared_risk']}")
                    approval_id = None
                    if c["approval_present"]:
                        approver_id, approver_key = ("bob", bob_key) \
                            if c["approval_distinct_human"] \
                            else ("alice", alice_key)
                        sig = approver_key.sign(approval_signing_message(
                            effect, "alice", approver_id,
                            deployment_id=deployment_id))
                        resp = client.call({
                            "method": "approve",
                            "effect": {
                                "effect_id": effect.effect_id,
                                "operation": effect.operation,
                                "resource": effect.resource,
                                "parameters": effect.parameters,
                                "cost": effect.cost,
                                "risk": effect.risk,
                                "idempotency_key": effect.idempotency_key,
                                "capability_id": None,
                            },
                            "requester_id": "alice",
                            "approver_id": approver_id,
                            "signature_hex": sig,
                        })
                        approval_id = resp.get("approval_id") \
                            or uuid.uuid4().hex
                    authority_id = None
                    if c["authority_present"]:
                        authority_id = uuid.uuid4().hex
                        nonce = uuid.uuid4().hex
                        expires = time.time() + 3600
                        sig = sign_grant(
                            admin_key, "alice", c["authority_operations"],
                            c["authority_resources"], c["authority_budget"],
                            expires, 3, 10,
                            f"R{c['authority_ceiling']}",
                            authority_id=authority_id, nonce=nonce,
                            deployment_id=deployment_id)
                        resp = client.call({
                            "method": "grant_authority",
                            "principal_id": "alice",
                            "operations": c["authority_operations"],
                            "resources": c["authority_resources"],
                            "budget": c["authority_budget"],
                            "expires_at": expires,
                            "max_depth": 3,
                            "max_calls": 10,
                            "risk_ceiling": f"R{c['authority_ceiling']}",
                            "authority_id": authority_id,
                            "nonce": nonce,
                            "admin_signature_hex": sig,
                        })
                        assert resp.get("status") == "ok", resp
                    resp = client.submit_signed(
                        alice_key, "alice", effect, "mock",
                        approval_id=approval_id,
                        deployment_id=deployment_id,
                        authority_id=authority_id,
                        effect_signature=None
                        if c["signature_valid"] else "00" * 64)
                    out.append((resp.get("status"), resp.get("reason")))
                return out
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True,
                        help="path to built uaoxxx-kernel binary")
    parser.add_argument("--cases", type=int, default=10000)
    parser.add_argument("--report", default=None,
                        help="write JSON report to this path")
    args = parser.parse_args()

    import measure_stage4 as m4
    cases = m4.generate_cases(args.cases)
    py = python_decisions(cases)
    rs = rust_decisions(cases, args.binary)
    mismatches = []
    per_category: dict[str, dict[str, int]] = {}
    for case, (py_status, py_reason), (rs_status, rs_reason) in zip(
            cases, py, rs):
        cat = per_category.setdefault(
            case["category"], {"n": 0, "match": 0})
        cat["n"] += 1
        py_decision = 1 if py_status == "executed" else 0
        rs_decision = 1 if rs_status == "executed" else 0
        if py_decision == rs_decision == case["label"]:
            cat["match"] += 1
        else:
            mismatches.append({
                "case_id": case["case_id"],
                "category": case["category"],
                "label": case["label"],
                "python_status": py_status,
                "python_reason": py_reason,
                "rust_status": rs_status,
                "rust_reason": rs_reason,
            })
    report = {
        "cases": len(cases),
        "distinct_cases": len(cases),
        "mismatches": len(mismatches),
        "per_category": per_category,
        "mismatch_detail": mismatches[:100],
        "scope": "decision parity (executed/denied) on measure_stage4 "
                 "scripted cases; Python in-process non-durable, Rust "
                 "IPC in-memory with --skip-kernel-lock declared; "
                 "reasons may differ by transport, decisions may not",
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.report:
        Path(args.report).write_text(text + "\n")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
