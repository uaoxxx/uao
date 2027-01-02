# uaoxxx Rust kernel (round 19, ja-3 / ja-3a / Z-04)

Trusted kernel rewritten in Rust per owner/auditor decision b-4:
gateway, policy, signature/identity/approval/nonce verification,
audit chain and anchor, durable state, and `kernel.lock`
verification at boot. The shell, adapters, training, and tools stay
in Python and talk to this kernel over the documented IPC schema
(`ipc/schema.json`). The Python kernel path is **not deleted**: it
stays until behavioural parity is measured (ja-3a.1), and no two
trusted paths are claimed equivalent before that measurement.

## Layout

- `src/json.rs` — strict JSON parser + RFC 8785 (JCS) and legacy
  canonical forms, byte-compatible with `categories.py`.
- `src/categories.rs` — Principal/Capability/Authority/Effect,
  identity normalization, fingerprints, request signing message.
- `src/policy.rs` — PolicyEngine port: risk/cost floors, financial
  schema (R7-10), parameter target/amount/token pricing,
  tighten/relax bounds.
- `src/crypto.rs` — verify-only Ed25519 (strict), SHA-256, HMAC.
- `src/approvals.rs` — single-use signed approvals, SoD (C-01).
- `src/delegation.rs` — attenuation + signed delegation links.
- `src/audit.rs` — hash chain + HMAC anchor snapshot.
- `src/kernel.rs` — registry, identity (development / M-of-N
  quorum, 3-of-5 floor), gateway decision steps, durable journal
  state with anchor, IPC method dispatch.
- `src/lock.rs` — `kernel.lock` verification: Python files, Rust
  source, `Cargo.lock`, owner signature against the code-pinned
  key, declared binary hash.
- `src/ipc.rs` — unix-socket server, one JSON line per request.
- `scripts/rust_kernel_client.py` — thin Python IPC client (kept
  outside `src/uaoxxx` so the lock-covered surface is unchanged).
- `scripts/parity_stage4.py` — 10,000-case decision parity vs the
  Python kernel.
- `scripts/measure_rust_stage4.py` — locked-path performance
  measurement; refuses to publish skipped-lock numbers as locked.
- `ci/rust-ci.yml` — owner-paste CI kit (see `ci/README.md`).
- `PARITY.md` — what is ported, what is not, declared differences.
- `MUTATIONS.md` — mutation guards A-E and their killing tests.

`#![forbid(unsafe_code)]` in both lib and binary; no unsafe module.

## Build and run

```sh
cd rust && cargo build --locked --release
./target/release/uaoxxx-kernel serve \
  --socket /run/uaoxxx/kernel.sock \
  --config config.json \
  --state-dir /var/lib/uaoxxx/state \
  --anchor-key-file ~/.config/uaoxxx/anchor.key \
  --kernel-lock ../kernel.lock --src-dir ../src/uaoxxx --rust-dir .
```

Official boot refuses when the lock is unsigned, wrongly signed,
or does not cover the Python files, the Rust source, and
`Cargo.lock`. `--skip-kernel-lock` is a declared development mode
announced in `status` (`kernel_lock_skipped: true`), never the
official path. Signing remains owner-only:
`python -m uaoxxx.cli sign-lock kernel.lock` after regenerating the
lock with `uaoxxx-kernel write-lock` (which never signs).

Durable state is an append-only hash-chained journal
(`journal.jsonl`, fsync before every response) plus an
HMAC-authenticated anchor (`anchor.json`) whose key file must live
outside the state directory. Boot replays and verifies both and
refuses rollback/truncation/tampering.

## Declared limits

- Adapter execution is external: an `executed` decision means
  authorized, reserved, approval consumed, dispatch intent durable
  before the response. The caller dispatches and reports outcomes.
- No learning/model proposal (rules mode, as the Python runtime
  runs today), no shell mutation/evolution, no unknown-outcome
  reconciliation in this kernel yet — see `PARITY.md`.
- Whoever controls the process environment or replaces the binary
  is outside what `kernel.lock` can prove (owner item 21).
