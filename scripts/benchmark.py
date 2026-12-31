#!/usr/bin/env python3
"""Local micro-benchmark. Measures THIS machine, in-process, mock adapter.
It does NOT measure 10k concurrent agents, SLA, RPO or RTO — those remain
unverified targets (see ext/uao-doc/project/METRICS.md).
F-23/F-44: the kernel here is NON-DURABLE (Kernel() with no
state_path, direct gateway.submit, no HTTP/IPC/SQLite) -- these
numbers do NOT represent the official durable serve path, which is
slower.  Timing uses time.perf_counter(), not time.time()."""
import json, os, statistics, sys, time, uuid
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.categories import Effect, Principal, canonical_json
from uaoxxx.client import ActorKey, enroll_principal, grant_authority, sign_request
from uaoxxx.kernel import Kernel
from uaoxxx.shell import DEFAULT_CONTEXTS

def main(n=2000):
    k = Kernel(); admin_key, key = ActorKey(), ActorKey()
    # P-02: genesis admin is trust root, never the executor.
    k.register_principal(Principal("root-admin", "service", None,
                                   admin_key.public_key_hex), genesis=True)
    alice = enroll_principal(k, admin_key, Principal(
        "alice", "agent", "h-alice", key.public_key_hex))
    # M-05 (R7): each echo is charged the kernel effective-cost floor
    # (1.0) against the authority budget, so the old default budget
    # (1000) exhausted at n=1001 and the documented n=2000 run
    # failed.  Grant exactly n calls and n * unit cost, derived
    # from the policy floor -- still far under the grant caps
    # (budget <= 1e12, max_calls <= 1e6, L-07).
    unit_cost = k.policy.effective_cost(
        Effect("probe", "echo", "alice", None, {}, 0, "R1")) or 1.0
    auth = grant_authority(k, admin_key, "alice", ["echo"], risk_ceiling="R3",
                           budget=n * unit_cost, max_calls=n)
    lat = []
    start = time.perf_counter()
    for _ in range(n):
        e = Effect(uuid.uuid4().hex, "echo", "alice", None, {}, 0, "R1")
        sig = sign_request(key, e, "mock", deployment_id=k.deployment_id)
        t0 = time.perf_counter()
        r = k.gateway.submit(alice, auth, e, "mock", signature_hex=sig)
        lat.append((time.perf_counter() - t0) * 1000)
        assert r.status == "executed", r
    total = time.perf_counter() - start
    lat.sort()
    p95 = lat[int(0.95 * (len(lat) - 1))]
    # shell mutation switch time, measured
    switches = []
    for ctx in DEFAULT_CONTEXTS * 3:
        m = k.shell.mutate(ctx)
        switches.append(m.switch_seconds * 1000)
    print(json.dumps({
        "sample_n": n, "adapter": "mock (in-process)", "machine_local": True,
        "durable_state": False, "official_path": False,
        "note": "non-durable in-process kernel; NOT the official "
                "durable serve path (F-23)",
        "gateway_latency_ms": {"mean": round(statistics.mean(lat), 3),
                               "p50": round(lat[len(lat)//2], 3),
                               "p95": round(p95, 3), "max": round(lat[-1], 3)},
        "throughput_per_sec": round(n / total, 1),
        "audit_entries": len(k.audit.entries), "audit_ok": k.audit.verify()[0],
        "shell_switch_ms": {"mean": round(statistics.mean(switches), 3),
                            "max": round(max(switches), 3), "n": len(switches)},
        "contexts_supported_local": len(DEFAULT_CONTEXTS),
    }, indent=2))

if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 2000)
