# Mutation guards A-E (ja-3a.2)

The directive requires the five mutations A-E to be re-applied in
Rust and killed. The original five are not enumerated in the
directive text delivered to this implementer, so the mapping below
is the implementer's correspondence to the five load-bearing
guards of the decision path; the auditor should confirm or replace
it with the original list. Each mutation is killed by a named test
that fails when the guard is removed — to be demonstrated by
actually applying each mutation in CI/review, not claimed from the
test existing. None of this has run locally (no cargo/rustc in the
implementer environment).

| # | Mutation (guard removed/weakened) | Killing test |
|---|---|---|
| A | Request/effect signature verification removed or always true | `tests/kernel_tests.rs::mutation_a_bad_signature_denied`; `crypto::tests::rfc8032_test_vector_1` (tampered byte) |
| B | Operation risk floor removed (declared risk trusted, pay R0 executes without approval) | `policy::tests::pay_declared_r0_is_raised_to_r3`; `tests/kernel_tests.rs::echo_executes_and_pay_needs_approval` |
| C | Approval SoD / single-use removed (self-approval or reuse executes) | `tests/kernel_tests.rs::mutation_c_self_approval_and_reuse_denied` |
| D | Audit hash-chain / anchor verification removed (tamper or truncation accepted) | `audit::tests::chain_detects_tamper_and_truncation`; `audit::tests::anchor_hmac_rejects_rewrite`; `tests/kernel_tests.rs::durable_state_survives_restart_and_tamper_refuses_boot` |
| E | kernel.lock signature / pinned-key check removed (unsigned, wrongly signed, tampered source, or env-substituted key boots) | `tests/kernel_tests.rs::mutation_e_lock_signature_and_tamper_refused`; `lock::tests::env_key_may_confirm_never_substitute` |

Additional guard tests beyond A-E: unknown operation fail-closed,
financial schema undeclared field and unpriced currency, parameter
target outside resource, delegation depth strictly decreases,
identity normalization variants, empty authority resources grant
nothing, nonce/fingerprint replay, cumulative budget, identity
quorum threshold and same-registrar-twice, JCS/legacy number
forms, strict JSON duplicate-key and non-finite rejection.
