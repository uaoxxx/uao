# IdP (design only, untested — L-15)

Status: **nothing here is provisioned, run, or measured.** No code
in `src/` speaks OIDC. The only related artifact is a
reference-only `quay.io/keycloak/keycloak:24.0` service behind the
`reference-only` profile in `infra/docker-compose.yml`; it is not
started by a plain `docker compose up`.

Design intent (not implemented): Keycloak/Dex/Ory OIDC issuing
actor identities bound to `human_identity_id`, with an IAL2/IAL3
enrolment ceremony. That ceremony is still undefined (see
`docs/CONTRADICTIONS.md`), and the identity registrars who would
run it are real people the project does not yet have — the M-of-N
registry in code verifies signatures, it does not prove a human
was identity-proofed.

Local substitutes actually exercised: bearer-token API auth
(transport only, never authority) plus Ed25519 principal keys and
the M-of-N registrar ceremony in `serve`. These are not an IdP and
must not be described as one.

What closing this item requires: a running IdP, a defined and
reviewed enrolment ceremony with named registrars, token-to-
`human_identity_id` binding tests against the real issuer, and
revocation propagation measured end to end. Until then M1/M6 stay
No-Go on this item (`docs/GATES.md`).
