# Rust CI kit (owner paste)

`rust-ci.yml` in this directory is a kit, not a live workflow.
Kai has not applied it: workflow files in this repository are
pasted by the owner (the connector cannot write
`.github/workflows/*`).

Owner step: copy `rust/ci/rust-ci.yml` to
`.github/workflows/rust-ci.yml` unchanged, after matching its
SHA-256 fingerprint:

```
a554aec5c6b41d625b517c442a1ee7b161c9d32f78cc9fb4dc8506f7e2546f89  rust/ci/rust-ci.yml
```

The workflow gates on: `cargo test --locked`,
`cargo clippy --locked --all-targets -- -D warnings`,
`cargo audit`, `cargo llvm-cov --locked --fail-under-lines 80`,
a reproducible release build (built twice, SHA-256 compared and
declared in the run summary), the 10,000-case Python/Rust parity
run, and a declared skip-lock performance smoke. The locked
ja-3 measurement itself needs the owner-signed `kernel.lock` and
is run without `--skip-kernel-lock`; CI green on the smoke is not
the ja-3 gate.
