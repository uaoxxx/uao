#!/usr/bin/env python3
"""Stage-4 performance measurement for the Rust kernel (ja-3).

Measures the official path: separate Rust kernel process over the
IPC unix socket, durable state (journal + HMAC anchor, fsync before
every response), signed requests with client signing inside the
timing, sequential and concurrent clients reported separately with
p50/p95/max and throughput. Target (unchanged): >=1000/s and
p95 <= 20ms on the locked path, max declared.

Lock honesty: by default the kernel is booted WITHOUT
--skip-kernel-lock and must verify kernel.lock + owner signature;
the recorded kernel_lock_skipped comes from the kernel's own
status and is asserted against the requested mode. Writing
docs/measurements/stage4-measurements.json is refused for a skipped
run unless --allow-skipped-write is given, and then the file
declares kernel_lock_skipped: true. No number measured with the
lock skipped is ever published as a locked-path number.

Reproduce (after cargo build --release and owner signing):
  PYTHONPATH=src:. .venv/bin/python rust/scripts/measure_rust_stage4.py \
      --binary rust/target/release/uaoxxx-kernel \
      --kernel-lock kernel.lock --src-dir src/uaoxxx --rust-dir rust \
      --write-measurements
Development smoke (declared skipped, not publishable as locked):
  ... --skip-kernel-lock
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from rust_kernel_client import RustKernelClient, wait_for_socket  # noqa: E402
from parity_stage4 import rust_setup  # noqa: E402


def percentile(sorted_values, q):
    if not sorted_values:
        return None
    idx = min(len(sorted_values) - 1, int(q * (len(sorted_values) - 1)))
    return round(sorted_values[idx], 3)


def summarise(latencies_ms, elapsed_s, executed):
    lat = sorted(latencies_ms)
    return {
        "n": len(lat),
        "executed": executed,
        "latency_ms": {
            "mean": round(sum(lat) / len(lat), 3) if lat else None,
            "p50": percentile(lat, 0.50),
            "p95": percentile(lat, 0.95),
            "max": round(lat[-1], 3) if lat else None,
        },
        "throughput_per_sec": round(len(lat) / elapsed_s, 1)
        if elapsed_s > 0 else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--kernel-lock", default=str(ROOT / "kernel.lock"))
    parser.add_argument("--src-dir", default=str(ROOT / "src" / "uaoxxx"))
    parser.add_argument("--rust-dir", default=str(ROOT / "rust"))
    parser.add_argument("--binary-sha256", default=None)
    parser.add_argument("--skip-kernel-lock", action="store_true",
                        help="declared development mode; numbers are "
                             "NOT locked-path numbers")
    parser.add_argument("--sequential", type=int, default=500)
    parser.add_argument("--concurrent", type=int, default=2000)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--write-measurements", action="store_true")
    parser.add_argument("--allow-skipped-write", action="store_true")
    args = parser.parse_args()

    from uaoxxx.categories import Effect
    from uaoxxx.client import ActorKey, sign_grant

    admin_key, alice_key, bob_key = ActorKey(), ActorKey(), ActorKey()
    deployment_id = "dep-rust-stage4-measure"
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
        state_dir = os.path.join(tmp, "state")
        anchor_key = os.path.join(tmp, "config-dir", "anchor.key")
        with open(config_path, "w") as f:
            json.dump(config, f)
        cmd = [args.binary, "serve", "--socket", socket_path,
               "--config", config_path,
               "--state-dir", state_dir,
               "--anchor-key-file", anchor_key]
        if args.skip_kernel_lock:
            cmd.append("--skip-kernel-lock")
        else:
            cmd += ["--kernel-lock", args.kernel_lock,
                    "--src-dir", args.src_dir,
                    "--rust-dir", args.rust_dir]
            if args.binary_sha256:
                cmd += ["--binary-sha256", args.binary_sha256]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        try:
            wait_for_socket(socket_path)
            with RustKernelClient(socket_path) as client:
                status = client.status()
                assert status["kernel_lock_skipped"] is \
                    args.skip_kernel_lock, status
                assert status["durable_state"] is True, status
                rust_setup(client, admin_key, alice_key, bob_key,
                           deployment_id)
                # One standing authority for the measurement.
                authority_id = uuid.uuid4().hex
                nonce = uuid.uuid4().hex
                expires = time.time() + 3600
                ops = ["echo", "read", "pay"]
                res = ["r1", "r2", "r3", "r4"]
                sig = sign_grant(
                    admin_key, "alice", ops, res, 1e12, expires, 3,
                    1_000_000, "R3", authority_id=authority_id,
                    nonce=nonce, deployment_id=deployment_id)
                resp = client.call({
                    "method": "grant_authority",
                    "principal_id": "alice",
                    "operations": ops,
                    "resources": res,
                    "budget": 1e12,
                    "expires_at": expires,
                    "max_depth": 3,
                    "max_calls": 1_000_000,
                    "risk_ceiling": "R3",
                    "authority_id": authority_id,
                    "nonce": nonce,
                    "admin_signature_hex": sig,
                })
                assert resp.get("status") == "ok", resp

                def one_request(conn) -> tuple[float, bool]:
                    effect = Effect(uuid.uuid4().hex, "echo", "alice",
                                    "r1", {}, 0.0, "R0")
                    t0 = time.perf_counter()
                    resp = conn.submit_signed(
                        alice_key, "alice", effect, "mock",
                        deployment_id=deployment_id,
                        authority_id=authority_id)
                    return (time.perf_counter() - t0) * 1000, \
                        resp.get("status") == "executed"

                # Sequential.
                lat, executed = [], 0
                t0 = time.perf_counter()
                for _ in range(args.sequential):
                    ms, ok = one_request(client)
                    lat.append(ms)
                    executed += int(ok)
                sequential = summarise(lat, time.perf_counter() - t0,
                                       executed)

                # Concurrent: one connection per worker.
                per_worker = args.concurrent // args.workers
                results: list[tuple[list, int]] = []

                def worker():
                    with RustKernelClient(socket_path) as conn:
                        w_lat, w_exec = [], 0
                        for _ in range(per_worker):
                            ms, ok = one_request(conn)
                            w_lat.append(ms)
                            w_exec += int(ok)
                        results.append((w_lat, w_exec))

                threads = [threading.Thread(target=worker)
                           for _ in range(args.workers)]
                t0 = time.perf_counter()
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                elapsed = time.perf_counter() - t0
                all_lat = [ms for w_lat, _ in results for ms in w_lat]
                concurrent = summarise(
                    all_lat, elapsed,
                    sum(w_exec for _, w_exec in results))
                concurrent["workers"] = args.workers
                final_status = client.status()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    lock_part = (
        "--skip-kernel-lock declared (NOT the official locked boot "
        "path; these numbers must not be published as locked)"
        if args.skip_kernel_lock else
        "kernel.lock verified at boot (official locked path, no "
        "skip flag)")
    report = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "command": "rust/scripts/measure_rust_stage4.py "
                   f"--binary {args.binary}"
                   + (" --skip-kernel-lock" if args.skip_kernel_lock
                      else " (locked)"),
        "machine": f"{platform.system()} {platform.machine()} "
                   f"python {platform.python_version()}",
        "scope": "Rust kernel IPC: separate process, durable journal "
                 "+ HMAC anchor with fsync before every response, "
                 "signed request (client signing inside timing), "
                 + lock_part + ", mock adapter, echo R0; adapter "
                 "dispatch external (authorization measured)",
        "target": {"throughput_per_sec_min": 1000, "p95_ms_max": 20},
        "serve_ipc": {
            "sequential": sequential,
            "concurrent": concurrent,
            "serve_status": {
                "durable_state": final_status["durable_state"],
                "identity_mode": final_status["identity_mode"],
                "kernel_lock_skipped":
                    final_status["kernel_lock_skipped"],
                "kernel_lock_verified":
                    final_status["kernel_lock_verified"],
                "binary_sha256": final_status["binary_sha256"],
                "rust_fingerprint": final_status["rust_fingerprint"],
                "principals": final_status["principals"],
            },
            "transport": "unix socket JSON lines (IPC v2 envelope), "
                         + lock_part,
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.write_measurements:
        if args.skip_kernel_lock and not args.allow_skipped_write:
            print("REFUSING to write stage4-measurements.json from a "
                  "skipped-lock run without --allow-skipped-write",
                  file=sys.stderr)
            return 2
        out = ROOT / "docs" / "measurements" / "stage4-measurements.json"
        out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"wrote {out}")
    # Gate verdict is printed, never hidden: exit non-zero when the
    # locked target is missed on a locked run.
    if not args.skip_kernel_lock:
        ok = (
            sequential["throughput_per_sec"] >= 1000
            and sequential["latency_ms"]["p95"] <= 20
            and concurrent["throughput_per_sec"] >= 1000
            and concurrent["latency_ms"]["p95"] <= 20
            and sequential["executed"] == sequential["n"]
            and concurrent["executed"] == concurrent["n"])
        print(f"ja-3 target met: {ok}")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
