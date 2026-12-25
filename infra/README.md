# Infrastructure — definitions only, honestly labelled

Verified on the build machine: **docker and podman are NOT installed**.
Therefore nothing in this directory has been run. Status of each item:

| Item | Definition | Tested? |
|---|---|---|
| Containers | `docker-compose.yml`, `containers/Dockerfile` | No — no container runtime |
| KMS/HSM | `kms/README.md` (Vault + SoftHSM/PKCS#11 design) | No |
| IdP | `idp/README.md` (Keycloak OIDC design) | No; local API uses bearer token |
| HA/DR | `ha/README.md` (PostgreSQL + Patroni design) | No; RPO/RTO unverified |
| microVM | `containers/README.md` (Firecracker design) | No |
| Provider | mock adapter + HTTP adapter contract | Mock yes (tests); real provider no |

Local substitutes actually exercised: SQLite (stdlib) audit persistence
test, mock provider matching the adapter contract, Unix-socket IPC.
