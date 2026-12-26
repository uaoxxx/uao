# Infrastructure — definitions only, honestly labelled

Verified on the build machine: **docker and podman are NOT installed**.
Therefore no container has been built or run here. What WAS done for
the R6 audit remediation (M-11/M-12/M-13/L-20) is a **layout
simulation only**: the files the Dockerfile copies (pyproject,
requirements, `src/`, `kernel.lock`, `kernel.lock.sig`,
`artifacts/hf/model`) were assembled in a scratch `/app`-shaped tree,
`HOME` pointed at a nonexistent path (like user `nobody`), state and
anchor-key paths placed in separate directories as compose now does,
and `serve` booted from that tree: `kernel_lock_verified=true`,
`kernel_lock_signature_verified=true`, anchor key created on the
separate anchor path. That is NOT a docker build/run, NOT run as
`nobody`, and does not prove the image builds. Status of each item:

| Item | Definition | Tested? |
|---|---|---|
| Containers | root `Dockerfile` (= `containers/Dockerfile`), `docker-compose.yml` | No — layout simulation only (above), no container runtime |
| KMS/HSM | `kms/README.md` (Vault + SoftHSM/PKCS#11 design) | No |
| IdP | `idp/README.md` (Keycloak OIDC design) | No; local API uses bearer token |
| HA/DR | `ha/README.md` (PostgreSQL + Patroni design) | No; RPO/RTO unverified |
| microVM | `containers/README.md` (Firecracker design) | No |
| Provider | mock adapter + HTTP adapter contract | Mock yes (tests); real provider no |

In `docker-compose.yml`, postgres/vault/keycloak are **reference-only
definitions**: no code in `src/` connects to them, and they sit behind
the `reference-only` compose profile so a plain `docker compose up`
does not start them (L-20). The kernel service gets its anchor key on
a separate `anchorkey` volume via `UAOXXX_ANCHOR_KEY_FILE`, outside the
state volume, because the kernel refuses an anchor key inside the
state directory (M-13).

Local substitutes actually exercised: SQLite (stdlib) audit persistence
test, mock provider matching the adapter contract, Unix-socket IPC.
