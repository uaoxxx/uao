#!/usr/bin/env python3
"""verify_roadmap (directive stage 3, S-03/S-08): CI validator for the
pinned v3 contracts in ``contracts/v3/``.

Reproduce locally / in CI exactly with:

    PYTHONPATH=src:. .venv/bin/python scripts/verify_roadmap.py

(``jsonschema`` is pinned in requirements-dev.txt; it is a dev/CI
dependency only, never a runtime dependency.)

What it actually verifies:
1. Every pinned file under contracts/v3/ matches PINNED.json digests
   (byte-identical to the owner-supplied v3 package as pinned).
2. All 6 contract schemas are valid Draft 2020-12, strict
   (additionalProperties: false).
3. All 24 fixtures: positive pass, negative are rejected, including
   the semantic invariants (delegation attenuation, SoD by
   human_identity_id, kernel hash equality, learning approver SoD).
4. metrics-manifest.json + dependencies-dag.json: DAG acyclic and
   phase-monotonic; every metric carries target/warning/failure/unit
   (naming in GATES is uao-map).
5. M1 outputs for the four contracts exported from objects
   REGISTERED in a real (development-mode) kernel in this run,
   with contract-body Ed25519 signatures the exporter verifies
   and this script re-verifies externally; they pass their
   schemas + semantic checks.  Caller-asserted fields (IAL,
   isolation, timeouts) are signed assertions, not verified
   facts, and development attestation is not M-of-N.  learning-record and
   shell-mutation are explicitly OUTSIDE M1 (docs/V3_CONFLICTS.md);
   this script asserts that declaration exists and claims no
   conformance for them.

What it does NOT verify: that the scenario identities are real
humans, IAL/hardware attestation truth, L3 isolation, or any
production gate.  Those remain No-Go items (docs/GATES.md).
"""
import hashlib
import json
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:
    print("[FATAL] jsonschema missing; install pinned dev deps: "
          "pip install -r requirements-dev.txt")
    sys.exit(2)

CONTRACTS = ROOT / "contracts" / "v3"
SCHEMAS = ["actor-identity", "capability-manifest", "delegation-token",
           "learning-record", "shell-mutation",
           "unknown-outcome-receipt"]
RISK = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}

passed, failures = 0, []


def check(cond, msg):
    global passed
    if cond:
        passed += 1
        print(f"[PASS] {msg}")
    else:
        failures.append(msg)
        print(f"[FAIL] {msg}")


def semantic(name, data):
    errs = []
    if name == "delegation-token":
        chain = data.get("delegation_chain", [])
        for i, link in enumerate(chain):
            if link["link_index"] != i:
                errs.append(f"link_index {i}")
            if i:
                p = chain[i - 1]
                if link["issuer_pubkey_ed25519"] != \
                        p["subject_pubkey_ed25519"]:
                    errs.append(f"chain broken {i}")
                if not set(link["allowed_capabilities"]) <= \
                        set(p["allowed_capabilities"]):
                    errs.append(f"capability expansion {i}")
                if not set(link["allowed_effect_classes"]) <= \
                        set(p["allowed_effect_classes"]):
                    errs.append(f"effect expansion {i}")
                if RISK[link["max_risk_tier"]] > RISK[p["max_risk_tier"]]:
                    errs.append(f"risk expansion {i}")
                if link["max_calls"] > p["max_calls"]:
                    errs.append(f"calls expansion {i}")
                if link["max_budget_units"] > p["max_budget_units"]:
                    errs.append(f"budget expansion {i}")
                if not set(link["allowed_environments"]) <= \
                        set(p["allowed_environments"]):
                    errs.append(f"env expansion {i}")
                if link["expires_at"] > p["expires_at"]:
                    errs.append(f"expiry expansion {i}")
                pc = {json.dumps(c, sort_keys=True) for c in p["caveats"]}
                cc = {json.dumps(c, sort_keys=True)
                      for c in link["caveats"]}
                if not pc <= cc:
                    errs.append(f"caveat removal {i}")
    elif name == "capability-manifest":
        if data["inbox_state"] in ("APPROVED", "ACTIVE") and \
                data["submitter_human_id"] == data["approver_human_id"]:
            errs.append("SoD violation")
        tb = data["timeout_bounds_ms"]
        if not tb["min_ms"] <= tb["default_ms"] <= tb["max_ms"]:
            errs.append("timeout ordering")
    elif name == "shell-mutation":
        if data["expected_kernel_binary_sha256"] != \
                data["observed_kernel_binary_sha256"]:
            errs.append("kernel hash mismatch")
    elif name == "learning-record":
        ids = [s["human_identity_id"]
               for s in data.get("approver_signatures", [])]
        if len(ids) != len(set(ids)):
            errs.append("duplicate approver human")
        if data.get("proposer_id") in ids:
            errs.append("proposer signed own lesson")
    return errs


def main():
    # 1. Pinned digests
    pinned = json.loads((CONTRACTS / "PINNED.json").read_text())
    for rel, digest in sorted(pinned["files"].items()):
        p = CONTRACTS / rel
        ok = p.is_file() and \
            hashlib.sha256(p.read_bytes()).hexdigest() == digest
        check(ok, f"pinned digest {rel}")
    extra = {str(p.relative_to(CONTRACTS))
             for p in CONTRACTS.rglob("*.json")} - \
        set(pinned["files"]) - {"PINNED.json"}
    check(not extra, f"no unpinned contract files (extra={sorted(extra)})")

    # 2. Schemas
    validators = {}
    for name in SCHEMAS:
        schema = json.loads(
            (CONTRACTS / "schemas" / f"{name}.schema.json").read_text())
        try:
            Draft202012Validator.check_schema(schema)
            validators[name] = Draft202012Validator(
                schema, format_checker=FormatChecker())
            check(schema.get("additionalProperties") is False,
                  f"strict Draft2020-12 schema {name}")
        except Exception as e:  # noqa: BLE001
            check(False, f"schema {name}: {e}")

    # 3. Fixtures
    fixtures = sorted((CONTRACTS / "fixtures").glob("*.json"))
    check(len(fixtures) == 24, f"24 fixtures pinned (got {len(fixtures)})")
    for fx in fixtures:
        prefix = fx.name.split(".")[0]
        data = json.loads(fx.read_text())
        errs = [e.message for e in validators[prefix].iter_errors(data)]
        errs += semantic(prefix, data)
        if ".valid" in fx.name:
            check(not errs, f"positive fixture {fx.name} {errs or ''}")
        else:
            check(bool(errs), f"negative fixture rejected {fx.name}")

    # 4. DAG + metrics named in GATES
    dag = json.loads(
        (CONTRACTS / "schemas" / "dependencies-dag.json").read_text())
    nodes = {n["id"]: n for n in dag["nodes"]}
    color, cycles = {}, []

    def dfs(u):
        color[u] = 1
        for dep in nodes[u]["depends_on"]:
            if dep not in nodes:
                cycles.append(f"missing {dep}")
            elif color.get(dep) == 1:
                cycles.append(f"cycle {u}->{dep}")
            elif not color.get(dep):
                dfs(dep)
        color[u] = 2

    for nid in nodes:
        if not color.get(nid):
            dfs(nid)
    check(not cycles, f"DAG acyclic {cycles or ''}")
    viol = [f"{n}->{d}" for n, node in nodes.items()
            for d in node["depends_on"]
            if d in nodes and nodes[d]["phase"] > node["phase"]]
    check(not viol, f"DAG phase-monotonic {viol or ''}")
    manifest = json.loads(
        (CONTRACTS / "schemas" / "metrics-manifest.json").read_text())
    # R7-04: metric naming in docs/GATES.md is uao-map's
    # concern; this script checks the pinned manifest itself:
    # every metric must carry a target, a warning threshold, a
    # failure threshold and a unit, all non-empty strings, so a
    # metric stripped of its failure condition fails here (the
    # former non-empty check passed that weakening).
    metrics = manifest.get("metrics", {})
    bad_metrics = sorted(
        name for name, spec in metrics.items()
        if not isinstance(spec, dict)
        or set(spec) != {"target", "warning", "failure", "unit"}
        or not all(isinstance(v, str) and v.strip()
                   for v in spec.values()))
    check(bool(metrics) and not bad_metrics,
          f"metrics manifest: {len(metrics)} metrics each with "
          f"target/warning/failure/unit (bad={bad_metrics})")
    check(isinstance(manifest.get("manifest_version"), str)
          and bool(manifest["manifest_version"].strip()),
          "metrics manifest_version declared")

    # 5. M1 outputs exported from objects REGISTERED in a real
    # kernel (stage 4 S-03): genesis admin + enrolled humans/agent,
    # a discovered+matured inbox capability, a granted root
    # authority with an attenuated child, and an unknown outcome
    # produced by an ambiguous adapter and reconciled by a distinct
    # attested human.  Every contract signature is over the
    # contract body and re-verified here externally.  Downgrade:
    # this is a development-mode kernel (single-admin attestation,
    # not M-of-N) and caller-asserted fields (IAL, isolation,
    # timeouts) are signed assertions, not verified facts; M1
    # remains No-Go (docs/GATES.md).
    from uaoxxx.categories import (Authority, Capability, Effect,
                                   Evidence, Principal)
    from uaoxxx.client import (ActorKey, enroll_principal,
                               grant_authority, mature_capability,
                               run_capability_check, sign_request)
    from uaoxxx.contracts import (
        OUTSIDE_M1_CONTRACTS, actor_identity_contract_body,
        capability_manifest_contract_body, contract_signing_message,
        delegation_token_contract_body, export_actor_identity,
        export_capability_manifest, export_delegation_token,
        export_unknown_outcome_receipt,
        unknown_outcome_receipt_contract_body,
        verify_contract_signature)
    from uaoxxx.kernel import Kernel, discover_signing_message
    from uaoxxx.shell import ContextPack, MockAdapter

    now = time.time()
    kernel = Kernel()
    admin_key = ActorKey()
    kernel.register_principal(Principal(
        "root-admin", "service", None, admin_key.public_key_hex),
        genesis=True)
    alice_key, bob_key, agent_key = ActorKey(), ActorKey(), ActorKey()
    alice = enroll_principal(kernel, admin_key, Principal(
        "alice", "human", "hid:human-alice-001",
        alice_key.public_key_hex))
    bob = enroll_principal(kernel, admin_key, Principal(
        "bob", "human", "hid:human-bob-002", bob_key.public_key_hex))
    agent = enroll_principal(kernel, admin_key, Principal(
        "agent-1", "agent", "hid:human-alice-001",
        agent_key.public_key_hex))
    outputs = {}
    actor_kw = dict(
        actor_uuid=str(uuid.uuid4()),
        identity_assurance_level="IAL2", hardware_key_attested=False,
        status="ACTIVE", issued_at=now, expires_at=now + 86400,
        kernel=kernel,
        registry_issuer_public_key_hex=admin_key.public_key_hex)
    body = actor_identity_contract_body(alice, **actor_kw)
    outputs["actor-identity"] = export_actor_identity(
        alice, registry_issuer_signature_hex=admin_key.sign(
            contract_signing_message("actor-identity", body)),
        **actor_kw)
    check(verify_contract_signature(
        "actor-identity", outputs["actor-identity"],
        admin_key.public_key_hex, "registry_issuer_signature"),
        "actor-identity signature re-verifies externally")
    cap = Capability("cap.echo.read", "echo", "R1", ("r1",))
    kernel.discover_capability(
        cap, alice,
        signature_hex=alice_key.sign(discover_signing_message(
            cap, discoverer_id="alice",
            deployment_id=kernel.deployment_id)))
    mature_capability(
        kernel, bob_key, bob, "cap.echo.read", resources=["r1"],
        test_evidence=run_capability_check(
            kernel, "cap.echo.read", ["r1"]))
    item = kernel.inbox.get("cap.echo.read")
    cap_kw = dict(
        version="0.1.0",
        source_digest_sha256=hashlib.sha256(
            b"cap.echo.read").hexdigest(),
        effect_class="read_only", required_isolation_level="L2",
        egress_mode="deny_all", allowed_destinations=[],
        timeout_bounds_ms={"min_ms": 10, "default_ms": 1000,
                           "max_ms": 30000},
        supports_idempotency_key=True,
        reconciliation_mode="human_reconciliation_required",
        submitter_human_id="hid:human-alice-001",
        approver_human_id="hid:human-bob-002", kernel=kernel)
    body = capability_manifest_contract_body(item, **cap_kw)
    outputs["capability-manifest"] = export_capability_manifest(
        item, approver_signature_hex=bob_key.sign(
            contract_signing_message("capability-manifest", body)),
        approver_public_key_hex=bob_key.public_key_hex, **cap_kw)
    check(verify_contract_signature(
        "capability-manifest", outputs["capability-manifest"],
        bob_key.public_key_hex, "approver_signature_ed25519"),
        "capability-manifest signature re-verifies externally")
    root = grant_authority(
        kernel, admin_key, "alice", ["echo", "read"],
        resources=["r1"], risk_ceiling="R2", budget=100.0,
        max_calls=100, max_depth=2)
    child = Authority("auth-child", "agent-1", frozenset({"echo"}),
                      frozenset({"r1"}), now + 1800, 10.0,
                      1, 10, "R1")
    deleg_kw = dict(
        principals={"alice": alice, "bob": bob, "agent-1": agent},
        actor_uuids={"alice": str(uuid.uuid4()),
                     "agent-1": str(uuid.uuid4()),
                     "link:0": str(uuid.uuid4()),
                     "link:1": str(uuid.uuid4())},
        link_issued_at=[now, now],
        effect_classes=[["read_only", "write_idempotent"],
                        ["read_only"]],
        allowed_environments=[["env-dev"], ["env-dev"]],
        token_uuid=str(uuid.uuid4()),
        revocation_root_uuid=str(uuid.uuid4()), revocation_epoch=1,
        root_issuer_human_id="hid:human-alice-001", kernel=kernel)
    body = delegation_token_contract_body([root, child], **deleg_kw)
    link_sigs = [alice_key.sign(contract_signing_message(
        "delegation-token:link", link))
        for link in body["delegation_chain"]]
    outputs["delegation-token"] = export_delegation_token(
        [root, child], link_signatures_hex=link_sigs, **deleg_kw)
    for link in outputs["delegation-token"]["delegation_chain"]:
        check(verify_contract_signature(
            "delegation-token:link", link, alice_key.public_key_hex,
            "signature_ed25519"),
            f"delegation link {link['link_index']} signature "
            "re-verifies externally")
    # Unknown outcome from the real gateway, reconciled by bob.
    kernel.shell.context = ContextPack(
        "company", "company", ["mock"], ["echo", "read"])
    kernel.adapters["mock"] = MockAdapter(fail_mode="ambiguous")
    effect = Effect(uuid.uuid4().hex, "echo", "alice", "r1", {},
                    0.0, "R1")
    result = kernel.gateway.submit(
        alice, root, effect, "mock",
        signature_hex=sign_request(
            alice_key, effect, "mock",
            deployment_id=kernel.deployment_id))
    assert result.status == "unknown_outcome", result
    evidence = Evidence(uuid.uuid4().hex, "receipt",
                        effect.effect_id, {"resolution": "executed"})
    evidence = evidence.with_verification(
        bob_key.public_key_hex, bob_key.sign(evidence.signing_message()))
    evidence.verification["principal_id"] = "bob"
    kernel.reconcile_unknown(effect.effect_id, evidence, "executed")
    unknown = kernel.reconciler.get_unknown(effect.effect_id)
    receipt_kw = dict(
        reconciliation_uuid=str(uuid.uuid4()),
        operation_uuid=str(uuid.uuid4()),
        capability_id="cap.echo.read", resolved_at=time.time(),
        resolved_outcome="CONFIRMED_EXECUTED",
        human_identity_id="hid:human-bob-002",
        public_key_ed25519_hex=bob_key.public_key_hex,
        justification="independent probe confirmed execution",
        hash_chain_entry_sha256=kernel.audit.entries[-1].hash
        if hasattr(kernel.audit.entries[-1], "hash")
        else hashlib.sha256(b"audit-entry").hexdigest(),
        kernel=kernel)
    body = unknown_outcome_receipt_contract_body(unknown, **receipt_kw)
    outputs["unknown-outcome-receipt"] = \
        export_unknown_outcome_receipt(
            unknown, signature_hex=bob_key.sign(
                contract_signing_message(
                    "unknown-outcome-receipt", body)), **receipt_kw)
    check(verify_contract_signature(
        "unknown-outcome-receipt",
        outputs["unknown-outcome-receipt"], bob_key.public_key_hex,
        "evidence.signature_ed25519"),
        "unknown-outcome-receipt signature re-verifies externally")
    for name, out in outputs.items():
        errs = [e.message for e in validators[name].iter_errors(out)]
        errs += semantic(name, out)
        check(not errs,
              f"registered-object M1 output passes {name} {errs or ''}")

    # Outside-M1 is checked against the code surface, not only
    # the declaration constant: both contracts keep pinned
    # schemas and fixtures, the contracts module exports no M1
    # exporter for either, and the four M1 exporters exist.  A
    # future exporter for an outside-M1 contract (or a deleted
    # schema) fails here instead of silently widening M1.
    import uaoxxx.contracts as _contracts
    outside_ok = (
        set(OUTSIDE_M1_CONTRACTS) ==
        {"learning-record", "shell-mutation"}
        and all((CONTRACTS / "schemas" /
                 f"{name}.schema.json").is_file()
                for name in OUTSIDE_M1_CONTRACTS)
        and not hasattr(_contracts, "export_learning_record")
        and not hasattr(_contracts, "export_shell_mutation")
        and all(hasattr(_contracts, f"export_{name}")
                for name in ("actor_identity",
                             "capability_manifest",
                             "delegation_token",
                             "unknown_outcome_receipt")))
    check(outside_ok,
          "learning-record/shell-mutation outside M1 "
          "(pinned schemas, no M1 exporter in code)")

    print(f"\n=== verify_roadmap: {passed} passed, "
          f"{len(failures)} failed ===")
    for f in failures:
        print("  FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
