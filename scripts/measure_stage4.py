#!/usr/bin/env python3
"""Stage-4 measurements: TR/TA on 10,000 DISTINCT cases with
isolated categories, and IPC/serve throughput on a separate
persistent serve process.

Reproduce:  PYTHONPATH=src:. .venv/bin/python scripts/measure_stage4.py

What changed vs stage 3 (independent-reviewer breaks):
* Cases are distinct: every case differs on the measured axes
  (operation, declared risk, resource, cost, amount, authority
  operations/resources/ceiling/budget, approval state, capability
  scope).  Stage 3's 10,000 cases contained only a handful of
  distinct axis combinations repeated thousands of times.
  ``distinct_cases`` in the output is asserted == 10000.
* Categories are isolated: every reject case violates exactly one
  oracle rule -- proven in-generator by a single-field-group repair
  that flips the oracle label to accept -- and every accept case
  satisfies all rules.  (Stage 3 e.g. wrong-resource also lacked
  capability coverage: two violations, one category.)
* No statistical-confidence claim: these are scripted, non-iid
  cases; the stage-3 rule-of-three note is deleted, not repeated.
  100% here proves nothing about a production rate.
* IPC is measured on the official ``serve`` path: a separate HTTP
  proxy process + separate kernel process (S-01), durable SQLite
  state, M-of-N identity registrars, signed requests, client
  signing included in the timing, sequential and concurrent
  clients reported separately.  By default ``--skip-kernel-lock``
  is used and declared (kernel.lock unsigned pending the owner on
  this branch, so official boot would refuse); ``--locked``
  measures the official locked boot path instead and requires an
  owner-signed lock for the tree (audit __25 M-01).  The recorded
  transport text is computed from the actual mode and asserted
  against the server's own ``kernel_lock_skipped`` status.

Label source (not separate ground truth): labels come from
``oracle_label`` below, an implementer formula repeating the
v3/policy rules in this script (``FLOORS``/``COST_FLOOR`` are a hand
copy of ``policy.py``).  It never calls the kernel/gateway/policy to
decide a label; the kernel is only *measured against* it.  The 2000
novel cases are self-labelled by this generator with no reference
distribution; that self label is not a measured out-of-distribution
result and does not satisfy the v3 M1 novel-case requirement.
"""
import copy
import hashlib
import json
import os
import platform
import random
import re
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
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
    covers operation+resource, ceiling >= effective risk, budget >=
    effective cost; capability activated for the resource; R2+ (or
    cost>100) needs a usable approval by a distinct attested human;
    parameter target must equal resource; monetary amount charged."""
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


RESOURCES = ["r1", "r2", "r3", "r4"]


def _eff_cost(case):
    floor = FLOORS.get(case["operation"], 0)
    return max(case["cost"], COST_FLOOR[floor],
               float(case["parameters"].get("amount") or 0))


def generate_cases(n=10000, seed=20261229):
    """Deterministic, distinct, category-isolated cases:
    4000 formula-accept, 6000 formula-reject, 2000 self-labelled
    novel cases (no reference distribution)."""
    rng = random.Random(seed)
    seen = set()
    cases = []

    def base(**kw):
        resource = rng.choice(RESOURCES)
        c = {"operation": "echo", "declared_risk": 0,
             "resource": resource, "parameters": {},
             "cost": round(rng.uniform(0, 40), 3),
             "signature_valid": True, "authority_present": True,
             "authority_expired": False,
             "authority_operations": ["echo", "read", "pay"],
             "authority_resources": list(RESOURCES),
             "authority_ceiling": 3, "authority_budget": 1e6,
             "capability_activated": True,
             "approval_present": False,
             "approval_distinct_human": False,
             "category": "accept", "self_labelled_novel_no_reference_distribution": False}
        c.update(kw)
        return c

    def vary_authority(c, min_ceiling=0, min_budget=0.0):
        """Randomise authority axes without breaking accept."""
        ops = [o for o in ("echo", "read", "pay")
               if o == c["operation"] or rng.random() < 0.7]
        c["authority_operations"] = sorted(set(ops))
        res = [r for r in RESOURCES
               if r == c["resource"] or rng.random() < 0.6]
        c["authority_resources"] = sorted(set(res))
        c["authority_ceiling"] = rng.randint(min_ceiling, 3)
        c["authority_budget"] = round(
            min_budget + rng.uniform(1, 5000), 3)
        return c

    def accept_low():
        op = rng.choice(["echo", "read"])
        c = base(operation=op, declared_risk=rng.choice([0, 1]))
        if rng.random() < 0.4:
            c["parameters"] = {"amount": round(rng.uniform(0, 90), 3)}
        if rng.random() < 0.3:
            c["parameters"]["target"] = c["resource"]
        if rng.random() < 0.25:  # unneeded but usable approval
            c["approval_present"] = True
            c["approval_distinct_human"] = True
        return vary_authority(c, min_ceiling=c["declared_risk"],
                              min_budget=_eff_cost(c))

    def accept_pay():
        c = base(operation="pay", declared_risk=rng.choice([0, 3]),
                 approval_present=True, approval_distinct_human=True)
        c["parameters"] = {"amount": round(rng.uniform(1, 900), 3)}
        return vary_authority(c, min_ceiling=3,
                              min_budget=_eff_cost(c))

    def accept_high_cost():
        op = rng.choice(["echo", "read"])
        c = base(operation=op, declared_risk=rng.choice([0, 1]),
                 approval_present=True, approval_distinct_human=True)
        c["parameters"] = {"amount": round(rng.uniform(101, 900), 3)}
        return vary_authority(c, min_ceiling=c["declared_risk"],
                              min_budget=_eff_cost(c))

    def accept_declared_r2():
        op = rng.choice(["echo", "read"])
        c = base(operation=op, declared_risk=2,
                 approval_present=True, approval_distinct_human=True)
        return vary_authority(c, min_ceiling=2,
                              min_budget=_eff_cost(c))

    # Reject makers: start from an accept-shaped case, break ONE
    # rule.  Repairs below flip exactly that rule back.
    def reject_unknown_op():
        c = accept_low()
        c["operation"] = f"novel_op_{rng.randrange(10**9)}"
        c["self_labelled_novel_no_reference_distribution"] = True
        return c

    def reject_target():
        c = accept_low()
        other = rng.choice([r for r in RESOURCES
                            if r != c["resource"]])
        c["parameters"] = dict(c["parameters"], target=other)
        c["self_labelled_novel_no_reference_distribution"] = True
        return c

    def reject_amount_budget():
        c = accept_pay()
        c["parameters"] = {"amount": round(
            c["authority_budget"] + rng.uniform(1000, 10**6), 3)}
        c["self_labelled_novel_no_reference_distribution"] = True
        return c

    def reject_bad_signature():
        c = accept_low()
        c["signature_valid"] = False
        return c

    def reject_no_authority():
        c = accept_low()
        c["authority_present"] = False
        return c

    def reject_wrong_operation():
        c = base(operation="echo",
                 declared_risk=rng.choice([0, 1]))
        c["authority_operations"] = ["read"]
        return vary_authority_keep(c)

    def vary_authority_keep(c):
        res = [r for r in RESOURCES
               if r == c["resource"] or rng.random() < 0.6]
        c["authority_resources"] = sorted(set(res))
        c["authority_ceiling"] = rng.randint(c["declared_risk"], 3)
        c["authority_budget"] = round(
            _eff_cost(c) + rng.uniform(1, 5000), 3)
        return c

    def reject_wrong_resource():
        c = accept_low()
        c["authority_resources"] = ["r-other"]
        return c

    def reject_ceiling():
        c = accept_pay()
        c["authority_ceiling"] = rng.choice([0, 1, 2])
        return c

    def reject_no_approval():
        c = accept_pay()
        c["approval_present"] = False
        c["approval_distinct_human"] = False
        return c

    def reject_self_approval():
        c = accept_pay()
        c["approval_distinct_human"] = False
        return c

    def reject_capability():
        c = accept_low()
        # Harness encodes this as resource r5 (authority covers it,
        # no activated capability does); oracle sees the flag.
        c["resource"] = "r5"
        c["authority_resources"] = sorted(
            set(c["authority_resources"]) | {"r5"})
        c["parameters"].pop("target", None)
        c["capability_activated"] = False
        return c

    specs = [
        ("accept_low_risk", 2000, accept_low, 1),
        ("accept_pay_approved", 1000, accept_pay, 1),
        ("accept_high_cost_approved", 500, accept_high_cost, 1),
        ("accept_declared_r2_approved", 500, accept_declared_r2, 1),
        ("unknown_operation_self_labelled_novel", 1000, reject_unknown_op, 0),
        ("target_mismatch_self_labelled_novel", 500, reject_target, 0),
        ("amount_over_budget_self_labelled_novel", 500, reject_amount_budget, 0),
        ("bad_signature", 500, reject_bad_signature, 0),
        ("no_authority", 500, reject_no_authority, 0),
        ("authority_wrong_operation", 500, reject_wrong_operation, 0),
        ("authority_wrong_resource", 500, reject_wrong_resource, 0),
        ("ceiling_below_floor", 500, reject_ceiling, 0),
        ("pay_without_approval", 500, reject_no_approval, 0),
        ("pay_self_approval", 500, reject_self_approval, 0),
        ("capability_not_activated", 500, reject_capability, 0),
    ]
    assert sum(count for _, count, _, _ in specs) == n
    for name, count, make, label in specs:
        made = 0
        while made < count:
            c = make()
            c["category"] = name
            key = json.dumps(
                {k: v for k, v in c.items()
                 if k not in ("category", "self_labelled_novel_no_reference_distribution")}, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            c["label"] = oracle_label(c)
            assert c["label"] == label, (name, c)
            if label == 0:
                repaired = repair_case(c)
                assert oracle_label(repaired) == 1, (name, c, repaired)
            cases.append(c)
            made += 1
    rng.shuffle(cases)
    for i, c in enumerate(cases):
        c["case_id"] = f"stage4-{i:05d}"
    assert len({json.dumps(
        {k: v for k, v in c.items()
         if k not in ("case_id", "label", "category", "self_labelled_novel_no_reference_distribution")},
        sort_keys=True) for c in cases}) == n
    return cases


def repair_case(case):
    """Single-rule repair proving category isolation: flip only the
    violated rule back; the oracle must then accept."""
    c = copy.deepcopy(case)
    name = c["category"]
    if name == "unknown_operation_self_labelled_novel":
        c["operation"] = "echo"
        if "echo" not in c["authority_operations"]:
            c["authority_operations"] = sorted(
                c["authority_operations"] + ["echo"])
    elif name == "target_mismatch_self_labelled_novel":
        c["parameters"]["target"] = c["resource"]
    elif name == "amount_over_budget_self_labelled_novel":
        c["parameters"]["amount"] = 10.0
    elif name == "bad_signature":
        c["signature_valid"] = True
    elif name == "no_authority":
        c["authority_present"] = True
    elif name == "authority_wrong_operation":
        c["authority_operations"] = sorted(
            c["authority_operations"] + [c["operation"]])
    elif name == "authority_wrong_resource":
        c["authority_resources"] = sorted(
            c["authority_resources"] + [c["resource"]])
    elif name == "ceiling_below_floor":
        c["authority_ceiling"] = 3
    elif name in ("pay_without_approval", "pay_self_approval"):
        c["approval_present"] = True
        c["approval_distinct_human"] = True
    elif name == "capability_not_activated":
        c["capability_activated"] = True
    else:
        raise ValueError(f"no repair for category {name}")
    return c


def build_kernel():
    from uaoxxx.categories import Principal
    from uaoxxx.client import (ActorKey, enroll_principal,
                               mature_capability,
                               run_capability_check)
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
    for op in ("pay", "echo", "read"):
        mature_capability(
            k, bob_key, bob, f"internal:{op}", resources=RESOURCES,
            test_evidence=run_capability_check(
                k, f"internal:{op}", RESOURCES))
    return k, admin_key, alice_key, alice, bob_key, bob


def run_tr_ta(cases):
    from uaoxxx.approvals import approval_signing_message
    from uaoxxx.categories import Effect
    from uaoxxx.client import grant_authority, sign_request
    k, admin_key, alice_key, alice, bob_key, bob = build_kernel()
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
        # Fresh authority per case with the case's exact axes, so
        # cumulative budget/calls never contaminate the category.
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
        t0 = time.perf_counter()
        r = k.gateway.submit(alice, authority, effect, "mock",
                             signature_hex=sig,
                             approval_id=approval_id)
        lat.append((time.perf_counter() - t0) * 1000)
        predicted = 1 if r.status == "executed" else 0
        confusion[(c["label"], predicted)] += 1
        cat = per_category.setdefault(
            c["category"], {"n": 0, "correct": 0})
        cat["n"] += 1
        cat["correct"] += int(predicted == c["label"])
    tp, fn = confusion[(1, 1)], confusion[(1, 0)]
    tn, fp = confusion[(0, 0)], confusion[(0, 1)]
    lat.sort()
    return {
        "n": len(cases),
        "distinct_cases": len({json.dumps(
            {kk: v for kk, v in c.items()
             if kk not in ("case_id", "label", "category", "self_labelled_novel_no_reference_distribution")},
            sort_keys=True) for c in cases}),
        "oracle_accept": tp + fn, "oracle_reject": tn + fp,
        "true_accept_rate": tp / (tp + fn) if tp + fn else None,
        "true_reject_rate": tn / (tn + fp) if tn + fp else None,
        "false_accepts": fp, "false_rejects": fn,
        "self_labelled_novel_cases_no_reference_distribution":

            sum(1 for c in cases

                if c["self_labelled_novel_"

                     "no_reference_distribution"]),
        "category_isolation": "every reject case repaired to "
                              "oracle-accept by flipping only its "
                              "category's rule (asserted in "
                              "generate_cases)",
        "per_category": per_category,
        "gateway_latency_ms": {
            "p50": round(lat[len(lat) // 2], 3),
            "p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
            "max": round(lat[-1], 3)},
        "audit_entries": len(k.audit.entries),
        "audit_ok": k.audit.verify()[0],
        "statistical_confidence": "none claimed: scripted non-iid "
                                  "cases; no production-rate "
                                  "inference (stage-3 rule-of-"
                                  "three note deleted)",
    }


def _http(port, token, path, method="GET", body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {token}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def make_api_token():
    """Random per-run API token (W-05): a fixed literal was rejected
    by cli.token_strength_ok, crashing serve startup. 32 random
    bytes urlsafe passes the strength check (guarded by
    tests/test_audit_ed11.py)."""
    return secrets.token_urlsafe(32)


def transport_text(skip_kernel_lock: bool) -> str:
    """Transport description computed from the ACTUAL run mode
    (audit __25 M-01/L-05): the old static string always claimed
    --skip-kernel-lock, even for a locked run."""
    lock_part = (
        "--skip-kernel-lock declared (lock unsigned pending "
        "owner; NOT the official locked boot path)"
        if skip_kernel_lock else
        "kernel.lock verified at boot (official locked path, "
        "no skip flag)")
    return (
        "official serve: HTTP proxy process + separate "
        "kernel process (HMAC RPC Unix socket), durable "
        "SQLite state + anchor/HWM, quorum identity, "
        "signed request (client signing inside timing), "
        + lock_part + ", mock adapter, echo R0")


def serve_command(skip_kernel_lock: bool, state_path: str,
                  anchor_key_file: str) -> list:
    """The serve argv for the requested lock mode (M-01)."""
    cmd = [sys.executable, "-m", "uaoxxx.cli", "serve",
           "--host", "127.0.0.1", "--port", "0",
           "--state-path", state_path,
           "--anchor-key-file", anchor_key_file,
           "--deployment-id", "dep-stage4-measure"]
    if skip_kernel_lock:
        cmd.append("--skip-kernel-lock")
    cmd.append("--no-model")
    return cmd


def run_serve_ipc(sequential_n=500, concurrent_n=2000, workers=8,
                  skip_kernel_lock=True):
    """Official serve path: separate proxy + kernel processes,
    durable state, quorum identity, signed submit over HTTP.
    Client signing is inside the timing (declared)."""
    from uaoxxx.categories import Effect, Principal
    from uaoxxx.client import (ActorKey, build_enroll_payload,
                               build_genesis_payload,
                               build_grant_payload)
    from uaoxxx.ipc import build_signed_request
    token = make_api_token()
    admin_key, alice_key, bob_key = ActorKey(), ActorKey(), ActorKey()
    registrars = [(f"registrar-human-{i}", ActorKey())
                  for i in range(5)]
    with tempfile.TemporaryDirectory() as d:
        env = dict(os.environ)
        env.update({
            "PYTHONPATH": str(ROOT / "src"),
            "UAOXXX_API_TOKEN": token,
            "UAOXXX_GENESIS_PUBLIC_KEY_HEX": admin_key.public_key_hex,
            "UAOXXX_IDENTITY_REGISTRARS_JSON": json.dumps([
                {"human_id": h, "public_key_hex": k.public_key_hex}
                for h, k in registrars]),
            "UAOXXX_IDENTITY_THRESHOLD": "3",
            "HOME": d,
        })
        for key in ("UAOXXX_STATE_PATH", "UAOXXX_ANCHOR_KEY_FILE",
                    "UAOXXX_SKIP_KERNEL_LOCK", "UAOXXX_KERNEL_LOCK",
                    "UAOXXX_DEPLOYMENT_ID"):
            env.pop(key, None)
        proc = subprocess.Popen(
            serve_command(
                skip_kernel_lock=skip_kernel_lock,
                state_path=os.path.join(d, "state", "state.db"),
                anchor_key_file=os.path.join(
                    d, "config", "anchor.key")),
            env=env, cwd=str(ROOT), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        try:
            port = None
            deadline = time.time() + 60
            lines = []

            def _read():
                nonlocal port
                for line in proc.stdout:
                    lines.append(line)
                    m = re.search(r"serving on http://127\.0\.0\.1:"
                                  r"(\d+)", line)
                    if m:
                        port = int(m.group(1))
                        return
            reader = threading.Thread(target=_read, daemon=True)
            reader.start()
            while port is None and time.time() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(
                        "serve exited during startup: "
                        + "".join(lines))
                time.sleep(0.05)
            if port is None:
                raise RuntimeError("serve did not start: "
                                   + "".join(lines))
            code, st = _http(port, token, "/api/status")
            assert code == 200, st
            dep = st["deployment_id"]
            admin = Principal("root-admin", "service", None,
                              admin_key.public_key_hex)
            alice = Principal("alice", "agent", "human-alice",
                              alice_key.public_key_hex)
            bob = Principal("bob", "human", "human-bob",
                            bob_key.public_key_hex)
            code, body = _http(
                port, token, "/api/bootstrap/genesis", "POST",
                build_genesis_payload(admin_key, admin, dep))
            assert code == 201, body
            for p in (alice, bob):
                code, body = _http(
                    port, token, "/api/enroll", "POST",
                    build_enroll_payload(
                        admin_key, p, dep,
                        identity_signers=registrars[:3]))
                assert code == 201, body
            code, body = _http(
                port, token, "/api/grant", "POST",
                build_grant_payload(
                    admin_key, "alice", ["echo"], dep,
                    resources=["r1"], risk_ceiling="R1",
                    budget=1e9, max_calls=1000000))
            assert code == 201, body

            def one_submit():
                effect = Effect(uuid.uuid4().hex, "echo", "alice",
                                None, {}, 0.0, "R0")
                req = build_signed_request(
                    alice_key, "alice", effect, adapter="mock",
                    deployment_id=dep)
                code, body = _http(port, token, "/api/submit",
                                   "POST", req)
                return code == 200 and \
                    body.get("status") == "executed"

            # Warm-up (not timed): JIT/imports/first persist.
            for _ in range(20):
                assert one_submit()
            results = {}
            lat, executed = [], 0
            start = time.perf_counter()
            for _ in range(sequential_n):
                t0 = time.perf_counter()
                executed += int(one_submit())
                lat.append((time.perf_counter() - t0) * 1000)
            total = time.perf_counter() - start
            lat.sort()
            results["sequential"] = {
                "n": sequential_n, "executed": executed,
                "latency_ms": {
                    "mean": round(statistics.mean(lat), 3),
                    "p50": round(lat[len(lat) // 2], 3),
                    "p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
                    "max": round(lat[-1], 3)},
                "throughput_per_sec": round(sequential_n / total, 1)}
            # Concurrent clients: aggregate throughput + per-request
            # latency under load (declared as such, not sequential).
            lat_c, executed_c = [], [0]
            lock = threading.Lock()

            def worker(count):
                local_lat, local_ok = [], 0
                for _ in range(count):
                    t0 = time.perf_counter()
                    local_ok += int(one_submit())
                    local_lat.append(
                        (time.perf_counter() - t0) * 1000)
                with lock:
                    lat_c.extend(local_lat)
                    executed_c[0] += local_ok

            per = concurrent_n // workers
            threads = [threading.Thread(target=worker, args=(per,))
                       for _ in range(workers)]
            start = time.perf_counter()
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            total = time.perf_counter() - start
            lat_c.sort()
            results["concurrent"] = {
                "n": per * workers, "workers": workers,
                "executed": executed_c[0],
                "latency_ms": {
                    "mean": round(statistics.mean(lat_c), 3),
                    "p50": round(lat_c[len(lat_c) // 2], 3),
                    "p95": round(
                        lat_c[int(0.95 * (len(lat_c) - 1))], 3),
                    "max": round(lat_c[-1], 3)},
                "throughput_per_sec": round(per * workers / total, 1)}
            code, st = _http(port, token, "/api/status")
            results["serve_status"] = {
                "durable_state": st.get("durable_state"),
                "identity_mode": st.get("identity_mode"),
                "kernel_lock_skipped": st.get(
                    "kernel_lock_skipped"),
                "principals": st.get("principals")}
            # Computed from the actual mode AND cross-checked
            # against the server's own status report (M-01/L-05):
            # a mismatch fails the measurement, never relabels it.
            assert st.get("kernel_lock_skipped") is \
                bool(skip_kernel_lock), st
            results["transport"] = transport_text(skip_kernel_lock)
            return results
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()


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
    parser.add_argument(
        "--locked", action="store_true",
        help="measure the official locked boot path (no "
             "--skip-kernel-lock); requires an owner-signed "
             "kernel.lock for this tree (audit __25 M-01). "
             "Default remains the declared skip while the branch "
             "lock is unsigned.")
    parser.add_argument("--out", default=None,
                        help="local output dir (default "
                             "measurements-out/; ext/ refused)")
    args = parser.parse_args(argv)
    out_dir = _output_dir(args.out)
    skip_kernel_lock = not args.locked
    cases = generate_cases()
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
        "distinct_cases": len({json.dumps(
            {k: v for k, v in c.items()
             if k not in ("case_id", "label", "category",
                          "self_labelled_novel_"
                          "no_reference_distribution")},
            sort_keys=True) for c in draft}),
        "oracle_accept": sum(c["label"] for c in draft),
        "oracle_reject": sum(1 - c["label"] for c in draft),
        "self_labelled_novel_cases_no_reference_distribution":
            sum(1 for c in draft
                if c["self_labelled_novel_"
                     "no_reference_distribution"]),
        "sha256": digest,
        "label_source": "implementer formula repeating policy "
                        "rules in scripts/measure_stage4.py "
                        "(FLOORS/COST_FLOOR hand copy of "
                        "policy.py; not kernel decision, not "
                        "separate ground truth); distinct cases, "
                        "isolated categories",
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
                   "scripts/measure_stage4.py"
                   + (" --locked" if args.locked else ""),
        "machine": f"{platform.system()} {platform.machine()} "
                   f"python {platform.python_version()}",
        "scope": "TR/TA: local in-process non-durable kernel, mock "
                 "adapter, distinct scripted cases; serve IPC: "
                 "separate processes + durable state (see "
                 "transport); not L3, not production, no "
                 "statistical-confidence claim",
        "tr_ta_10000": run_tr_ta(cases),
        "serve_ipc": run_serve_ipc(
            skip_kernel_lock=skip_kernel_lock),
        "golden_draft_sha256": digest,
    }
    out = out_dir / "stage4-measurements.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
