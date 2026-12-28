# HA/DR (design only, untested — L-15)

Status: **nothing here is provisioned, run, or measured.** No
container runtime (docker/podman) exists on the build machine, and
no code in `src/` connects to PostgreSQL. The only related artifact
is a reference-only `postgres:16` service behind the
`reference-only` profile in `infra/docker-compose.yml`; it is not
started by a plain `docker compose up` and the kernel does not use
it (durable state is local SQLite).

Design intent (not implemented): PostgreSQL + Patroni for state,
WAL archiving for point-in-time recovery, and replication of the
external audit anchor to an independent location.

Unverified targets, stated as targets only: RPO <= 1 min,
RTO <= 5 min, SLA 99.9%. None has been measured; `docs/GATES.md`
records M6 as No-Go and the corresponding metrics as not measured.

What closing this item requires (owner/infrastructure, not code
alone): real hosts or a cloud account, a Patroni cluster actually
running, failover drills with measured RPO/RTO under load, backup
restore rehearsals, and an anchor replica outside the primary's
failure domain. Until a drill report exists, HA/DR must not be
claimed in any release note.
