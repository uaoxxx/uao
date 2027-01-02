# Behavioural parity: Rust kernel vs Python kernel (ja-3a.1)

Status: **not yet measured.** No cargo/rustc was available in the
implementer environment (apt package lists empty; network limited
to GitHub/PyPI/crates.io), so the Rust code below is written and
statically checked but not compiled, tested, or measured locally.
Parity is claimed only after `scripts/parity_stage4.py` runs green
in CI on the same head: every `measure_stage4` case (10,000)
presented to both kernels, executed/denied decisions equal, every
mismatch listed. Until then the Python kernel path stays.

## Ported (same rules, same signed bytes)

- Canonical JSON: RFC 8785 JCS for new material, legacy
  `json.dumps(sort_keys)` form for verifying pre-ed.7 artefacts
  (approvals, delegation links, audit entries, anchors, enrollment
  and ceremony signatures).
- Identity normalization (NFKC, strip, case-fold), principal /
  authority / effect validation, authority `covers`.
- Policy: operation risk floors, cost floors, financial schema
  with declared amount field and priced currency (R7-10),
  parameter amount/target/token pricing, classification
  fail-closed, tighten/relax bounded effects.
- Gateway decision steps: registry authentication, genesis-admin
  refusal, effect signature, authority provenance and signed
  delegation chains, revocation tombstones, replay/idempotency,
  context pack, capability inbox gate, policy, cumulative
  calls/budget, approval validation with distinct-human and
  attested-by checks, reservation, dispatch intent, executed
  record.
- Approvals: fingerprint-bound, single-use, signed at every risk,
  SoD on human identity, attestation, expiry, bounded store.
- Identity: development single-admin mode declared in status;
  quorum mode with M-of-N ceremony, 3-of-5 production floor,
  distinct human/key, self-attestation and registrar/admin key
  separation, ceremony nonce single-use, registrar revocation.
  Production identity still needs five real people (b-5); without
  registrars configured, quorum mode refuses attestation.
- Transport: IPC v2 envelope signature over every field, freshness
  window, nonce consumed once and retained past the window
  (Z-22: never evicted inside the window; expired nonces are
  refused by freshness), per-principal and global nonce caps.
- Audit hash chain and HMAC anchor; durable journal state with
  boot replay, anchor prefix verification, rollback refusal.
- `kernel.lock`: Python file list/fingerprint algorithm identical;
  extended with Rust source files, `Cargo.lock` hash, and optional
  declared binary hash; owner signature verified against the
  code-pinned key, environment may only confirm the pin (F-06).

## Not ported (declared, not hidden)

- Adapter execution and egress isolation: external to this kernel.
  `executed` = authorized + reserved + intent durable. The Python
  gateway executes the adapter inside the call; decision parity
  compares executed/denied, not adapter output.
- Learning records, model proposal/gate, shell mutation,
  evolution, unknown-outcome reconciliation, later-outcome
  recording, HTTP API, web UI. Model gate is rules-mode (no
  proposal), matching the Python runtime with no promoted bundle.
- Python state format (SQLite snapshot) is not read; Rust state is
  its own journal. Migration of a live Python deployment is not
  implemented.
- SSHSIG verification (crypto.py) is not ported; Ed25519 only.

## Declared differences

- `authority_id` IPC extension inside the envelope signature:
  string selects one registered authority, explicit null presents
  none, absent keeps Python selection. Deny reasons for the
  no-authority case come from the transport, not policy.
- Case folding follows Unicode default folding with explicit
  sharp-s/final-sigma handling; exotic foldings Python's
  `str.casefold` performs beyond that may differ.
- JSON integers beyond i64 parse as the double they denote
  (JCS-identical; legacy printing of such values differs from
  Python arbitrary-precision ints). No signed field carries one.
- Approval/decision ids are hash-derived, not uuid4; uniqueness
  and single-use semantics are the same.
- Anchor file is overwritten in place after journal fsync (a torn
  anchor refuses boot) instead of Python's tmp+rename; the anchor
  is never ahead of durable journal state either way.
