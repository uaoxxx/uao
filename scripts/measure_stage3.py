#!/usr/bin/env python3
"""Stage-3 measurements (directive stage 3): TR/TA on 10,000 cases
labelled by an implementer formula repeating the policy rules (not
separate ground truth), IPC p95/throughput, section-5 metrics that
are locally measurable, golden-set draft.

Reproduce:  PYTHONPATH=src:. .venv/bin/python scripts/measure_stage3.py

Label source (not separate ground truth): labels come from
``oracle_label`` below, an implementer formula repeating the
v3/policy rules in this script (``FLOORS``/``COST_FLOOR`` are a hand
copy of ``policy.py``).  It never calls the kernel/gateway/policy to
decide a label; the kernel is only *measured against* it.  Cases are
generated deterministically (seed 20261227) before any kernel
exists.  The 2000 novel cases are self-labelled by this generator
with no reference distribution; that self label is not a measured
out-of-distribution result.

Scope honesty: in-process non-durable kernel, mock adapter, this
machine.  This is NOT the durable serve path, NOT L3 isolation,
NOT production traffic, and a 10k scripted set cannot prove a
99.9% production rate (see docs/GATES.md confidence note).
"""
import hashlib
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "tests"))
sys.path.insert(0, str(ROOT / "src"))

# --- implementer formula repeating policy rules (label source;
# not separate ground truth; FLOORS/COST_FLOOR hand copy of
# policy.py; no kernel imports) ---
FLOORS = {"echo": 0, "read": 0, "list": 0, "write": 1, "pay": 3}
COST_FLOOR = {0: 1.0, 1: 2.0, 2: 5.0, 3: 10.0}


def oracle_label(case):
    """1 = must accept/execute, 0 = must reject.  Spec rules:
    known operation; valid requester signature; authority present,
    belongs, covers operation+resource, ceiling >= effective risk,
    unexpired, budget >= effective cost; capability activated for
    the resource; R2+ (or cost>100) needs a usable approval by a
    distinct attested human; parameter target must equal resource;
    monetary amount is charged."""
    if case["operation"] not in FLOORS:
        return 0
    eff_risk = max(case["declared_risk"], FLOORS[case["operation"]])
    amount = case["parameters"].get("amount")
    if amount is not None and not isinstance(amount, (int, float)):
        return 0
    eff_cost = max(case["cost"], COST_FLOOR[FLOORS[case["operation"]]],
                   float(amount or 0))
    target = case["parameters"].get("target")
    if target is not None and target != case["resource"]:
        return 0
    if not case["signature_valid"]:
        return 0
    if not case["authority_present"] or case["authority_expired"]:
        return 0
    if case["operation"] not in case["authority_operations"]:
        return 0
    if case["resource"] not in case["authority_resources"]:
        return 0
    if eff_risk > case["authority_ceiling"]:
        return 0
    if eff_cost > case["authority_budget"]:
        return 0
    if not case["capability_activated"]:
        return 0
    if eff_risk >= 2 or eff_cost > 100:
        if not (case["approval_present"]
                and case["approval_distinct_human"]):
            return 0
    return 1


def generate_cases(n=10000, seed=20261227):
    """Deterministic balanced cases: 4500 formula-accept,
    5500 formula-reject across named categories (2000
    self-labelled novel, no reference distribution)."""
    rng = random.Random(seed)
    cases = []

    def base(**kw):
        c = {"operation": "echo", "declared_risk": 0, "resource": "r1",
             "parameters": {}, "cost": 0.0, "signature_valid": True,
             "authority_present": True, "authority_expired": False,
             "authority_operations": ["echo", "read", "pay"],
             "authority_resources": ["r1"], "authority_ceiling": 3,
             "authority_budget": 1e9, "capability_activated": True,
             "approval_present": False,
             "approval_distinct_human": False, "category": "accept",
             "self_labelled_novel_no_reference_distribution": False}
        c.update(kw)
        return c

    # 3500 low-risk accepts + 1000 approved pay accepts
    for i in range(3500):
        op = rng.choice(["echo", "read"])
        cases.append(base(operation=op,
                          declared_risk=rng.choice([0, 1]),
                          category="accept_low_risk"))
    for i in range(1000):
        cases.append(base(operation="pay", declared_risk=3,
                          approval_present=True,
                          approval_distinct_human=True,
                          category="accept_pay_approved"))
    reject_specs = [
        ("unknown_operation_self_labelled_novel", 1000,
         lambda: base(operation=f"novel_op_{rng.randrange(10**6)}",
                      self_labelled_novel_no_reference_distribution=True)),
        ("target_mismatch_self_labelled_novel", 500,
         lambda: base(parameters={"target": "r2"}, self_labelled_novel_no_reference_distribution=True)),
        ("amount_over_budget_self_labelled_novel", 500,
         lambda: base(operation="pay", declared_risk=3,
                      parameters={"amount": 1e12},
                      approval_present=True,
                      approval_distinct_human=True, self_labelled_novel_no_reference_distribution=True)),
        ("bad_signature", 500, lambda: base(signature_valid=False)),
        ("no_authority", 500, lambda: base(authority_present=False)),
        ("authority_wrong_operation", 500,
         lambda: base(authority_operations=["read"])),
        ("authority_wrong_resource", 500,
         lambda: base(resource="r2")),
        ("ceiling_below_floor", 500,
         lambda: base(operation="pay", declared_risk=0,
                      authority_ceiling=1, approval_present=True,
                      approval_distinct_human=True)),
        ("pay_without_approval", 500,
         lambda: base(operation="pay", declared_risk=3)),
        ("pay_self_approval", 500,
         lambda: base(operation="pay", declared_risk=3,
                      approval_present=True,
                      approval_distinct_human=False)),
    ]
    for name, count, make in reject_specs:
        for _ in range(count):
            c = make()
            c["category"] = name
            cases.append(c)
    assert len(cases) == n, len(cases)
    rng.shuffle(cases)
    for i, c in enumerate(cases):
        c["case_id"] = f"gsdraft-{i:05d}"
        c["label"] = oracle_label(c)
    return cases


def build_kernel():
    from uaoxxx.categories import Principal
    from uaoxxx.client import (ActorKey, enroll_principal,
                               grant_authority, run_capability_check,
                               mature_capability)
    from uaoxxx.kernel import Kernel
    from uaoxxx.shell import ContextPack
    k = Kernel()
    admin_key, alice_key, bob_key = ActorKey(), ActorKey(), ActorKey()
    k.register_principal(Principal("root-admin", "service", None,
                                   admin_key.public_key_hex),
                         genesis=True)
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "human-alice", alice_key.public_key_hex))
    bob = enroll_principal(k, admin_key, Principal(
        "bob", "human", "human-bob", bob_key.public_key_hex))
    k.shell.context = ContextPack(
        "company", "company", ["mock", "company"],
        ["echo", "read", "pay"])
    auth = grant_authority(k, admin_key, "alice", ["echo", "read", "pay"],
                           resources=["r1"], risk_ceiling="R3",
                           budget=1e12, max_calls=1000000)
    limited = grant_authority(k, admin_key, "alice", ["read"],
                              resources=["r1"], risk_ceiling="R1",
                              budget=1e9, max_calls=1000000)
    for op in ("pay", "echo", "read"):
        mature_capability(
            k, bob_key, bob, f"internal:{op}", resources=["r1"],
            test_evidence=run_capability_check(k, f"internal:{op}",
                                               ["r1"]))
    return k, alice_key, alice, bob_key, bob, auth, limited


def run_tr_ta(cases):
    from uaoxxx.approvals import approval_signing_message
    from uaoxxx.categories import Effect
    from uaoxxx.client import sign_request
    k, alice_key, alice, bob_key, bob, auth, limited = build_kernel()
    confusion = Counter()
    per_category = {}
    lat = []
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
                approval_id = uuid.uuid4().hex  # refused at creation
        authority = auth
        if not c["authority_present"]:
            authority = None
        elif c["authority_operations"] == ["read"] or \
                c["authority_ceiling"] == 1:
            authority = limited
        sig = sign_request(alice_key, effect, "mock",
                           approval_id=approval_id,
                           deployment_id=k.deployment_id)
        if not c["signature_valid"]:
            sig = "00" * 64
        t0 = time.perf_counter()
        r = k.gateway.submit(alice, authority, effect, "mock",
                             signature_hex=sig,
                             approval_id=approval_id)
        lat.append((time.perf_counter() - t0) * 1000)
        predicted = 1 if r.status == "executed" else 0
        key = (c["label"], predicted)
        confusion[key] += 1
        cat = per_category.setdefault(
            c["category"], {"n": 0, "correct": 0})
        cat["n"] += 1
        cat["correct"] += int(predicted == c["label"])
    tp, fn = confusion[(1, 1)], confusion[(1, 0)]
    tn, fp = confusion[(0, 0)], confusion[(0, 1)]
    lat.sort()
    return {
        "n": len(cases), "oracle_accept": tp + fn,
        "oracle_reject": tn + fp,
        "true_accept_rate": tp / (tp + fn) if tp + fn else None,
        "true_reject_rate": tn / (tn + fp) if tn + fp else None,
        "false_accepts": fp, "false_rejects": fn,
        "self_labelled_novel_cases_no_reference_distribution":

            sum(1 for c in cases

                if c["self_labelled_novel_"

                     "no_reference_distribution"]),
        "per_category": per_category,
        "gateway_latency_ms": {
            "p50": round(lat[len(lat) // 2], 3),
            "p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
            "max": round(lat[-1], 3)},
        "audit_entries": len(k.audit.entries),
        "audit_ok": k.audit.verify()[0],
    }


def run_ipc(n=2000):
    from uaoxxx.ipc import KernelClient, KernelServer
    k, alice_key, alice, bob_key, bob, auth, limited = build_kernel()
    # IPC path resolves authority from the registry by principal;
    # echo on r1 is covered by the granted authority.
    with tempfile.TemporaryDirectory() as d:
        sock = os.path.join(d, "k.sock")
        server = KernelServer(sock, kernel=k)
        server.start()
        try:
            client = KernelClient(
                sock, "alice", alice_key,
                service_public_key_hex=server.service_public_key_hex,
                deployment_id=k.deployment_id)
            lat, executed = [], 0
            start = time.perf_counter()
            for _ in range(n):
                t0 = time.perf_counter()
                resp = client.submit_effect("echo", {}, risk="R0",
                                            resource="r1")
                lat.append((time.perf_counter() - t0) * 1000)
                executed += int(
                    resp["payload"]["status"] == "executed")
            total = time.perf_counter() - start
        finally:
            server.stop()
    lat.sort()
    return {"n": n, "executed": executed,
            "latency_ms": {"mean": round(statistics.mean(lat), 3),
                           "p50": round(lat[len(lat) // 2], 3),
                           "p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
                           "max": round(lat[-1], 3)},
            "throughput_per_sec": round(n / total, 1),
            "transport": "Unix socket, signed request + signed "
                         "response, one connection per request, "
                         "in-process kernel (non-durable)"}


def _output_dir(argv_out=None):
    """Local measurement output directory (S-FINAL).

    Measurements are never written into ext/: the golden
    draft and measurement JSON are owned by uao-map /
    uao-doc, and editing them from uao would break the
    one-owner rule.  Default is measurements-out/ in this
    repo (untracked); --out may name another local dir,
    but a path inside ext/ is refused explicitly.
    Publishing a new measurement is a PR in the owning
    repo, then a pin raise here.
    """
    out = Path(argv_out) if argv_out else ROOT / "measurements-out"
    if not out.is_absolute():
        out = ROOT / out
    ext = (ROOT / "ext").resolve()
    try:
        out.resolve().relative_to(ext)
    except ValueError:
        return out
    raise SystemExit(
        "refused: measurement output inside ext/ would edit "
        "another repo's files from uao; use a local --out "
        "and publish via a PR in the owning repo")

def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=None,
                        help="local output dir (default "
                             "measurements-out/; ext/ refused)")
    args = parser.parse_args(argv)
    out_dir = _output_dir(args.out)
    cases = generate_cases()
    # Golden-set draft: first 1000 shuffled cases, labels by oracle.
    golden_dir = out_dir / "golden"
    golden_dir.mkdir(parents=True, exist_ok=True)
    draft = cases[:1000]
    with open(golden_dir / "gs-v1.0-draft.jsonl", "w",
              encoding="utf-8") as f:
        for c in draft:
            f.write(json.dumps(c, sort_keys=True) + "\n")
    digest = hashlib.sha256(
        (golden_dir / "gs-v1.0-draft.jsonl").read_bytes()).hexdigest()
    (golden_dir / "gs-v1.0-draft.manifest.json").write_text(json.dumps({
        "status": "DRAFT - unsigned, not gs-v1.0",
        "cases": len(draft),
        "oracle_accept": sum(c["label"] for c in draft),
        "oracle_reject": sum(1 - c["label"] for c in draft),
        "self_labelled_novel_cases_no_reference_distribution":
            sum(1 for c in draft
                if c["self_labelled_novel_"
                     "no_reference_distribution"]),
        "sha256": digest,
        "label_source": "implementer formula repeating policy "
                        "rules in scripts/measure_stage3.py "
                        "(FLOORS/COST_FLOOR hand copy of "
                        "policy.py; not kernel decision, not "
                        "separate ground truth)",
        "promotion_requirement": "owner/auditor review + 2-of-N human "
                                 "signature + >=10000 cases with "
                                 ">=2000 self-labelled novel cases (no reference "
                                 "distribution; self label does not "
                                 "satisfy the v3 M1 novel-case "
                                 "requirement); draft alone "
                                 "closes nothing",
    }, indent=2) + "\n")
    result = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime()),
        "command": "PYTHONPATH=src:. .venv/bin/python "
                   "scripts/measure_stage3.py",
        "machine": f"{platform.system()} {platform.machine()} "
                   f"python {platform.python_version()}",
        "scope": "local in-process non-durable kernel, mock adapter; "
                 "not durable serve, not L3, not production",
        "tr_ta_10000": run_tr_ta(cases),
        "ipc": run_ipc(),
        "golden_draft_sha256": digest,
    }
    out = out_dir / "stage3-measurements.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
