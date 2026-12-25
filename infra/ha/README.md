# HA/DR (design, untested)
PostgreSQL + Patroni, WAL archiving, external audit anchor replication.
Targets RPO <=1min / RTO <=5min / SLA 99.9% are UNVERIFIED until measured
under failover drills (Phase 6/7).
