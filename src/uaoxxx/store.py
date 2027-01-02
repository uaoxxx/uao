"""SQLite persistence: audit chain + durable gateway/security state.

Concurrency (comprehensive-audit C-01): every public method of both
stores runs under a per-store ``threading.RLock``; connections use
WAL + ``busy_timeout`` and explicit ``BEGIN IMMEDIATE`` transactions
(``isolation_level=None`` so Python's implicit transaction handling
can never nest inside a manual one).  A shared connection is therefore
never driven by two threads at once, and a second process sharing the
file waits on the SQLite write lock instead of raising
``OperationalError`` mid-request.

Durable security state (C-02/C-05/H-12): ``GatewayStateStore`` also
persists, in the *same* database and transaction as the audit chain,
a JSON snapshot of the kernel security state (principals,
authorities, attestations, approvals, inbox, reconciler, learning)
with its SHA-256 digest, plus the hash-chained audit entries and a
``{length, head_hash}`` meta expectation.  Loading verifies the chain,
the meta expectation and the snapshot digest, and refuses (fail
closed) on tampering or tail truncation.  The kernel additionally
keeps an anchor file beside the state file carrying
``{length, head_hash, state_sha256}``; see kernel.py.  Honest limit:
an attacker with write access to the whole disk can rewrite DB and
anchor consistently -- that needs an external transparency log/WORM,
documented as a gap, not claimed here.

Single writer (reaudit N-R1, R3-4): a writer store holds an
exclusive non-blocking ``flock`` on the DATABASE FILE ITSELF for its
lifetime -- not on a sidecar ``<path>.writer.lock`` (deleting that
file used to admit a second live writer, R3-4; a symlink alias now
locks the same inode too).  A second writer (same or another
process) is refused with ``StateLockedError`` instead of corrupting
the live kernel's chain.  ``read_only=True`` opens SQLite
``mode=ro``, creates nothing, and refuses every mutation -- that is
what ``uaoxxx status`` uses, so a diagnostic command cannot disturb
a live server.

Consumption bound to the chain (R3-2/R3-3):
``verify_consumption_against_chain`` recomputes consumed
fingerprints/idempotency keys, cumulative authority usage and
consumed grant/maturation nonces from the audit chain's
``dispatch_intent``/grant/maturation entries and refuses boot when
the tables hold LESS than the chain proves was consumed (zeroed
usage, deleted fingerprints).  Tables holding MORE is allowed:
reservation precedes the intent entry, so a crash/failure between
them leaves a consumed-but-unexecuted reservation, which only
restricts further -- fail-safe, never a bypass.

Incremental persistence (N-R5): audit entries are append-only (only
new rows inserted), learning decisions/outcomes/records are upserted
by id only when changed, and the security snapshot itself is the
small core registry state -- no full-history rewrite per request.

SQLCipher is not available on the build machine, so
encryption-at-rest is NOT claimed; see uao-map:project/docs/GAPS.md.
"""
from __future__ import annotations
import contextlib
import fcntl
import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict

from .audit import AuditChain, AuditEntry, GENESIS, _entry_from_dict
from .categories import canonical_json
from .errors import AuditError, CapacityError, StateLockedError

_BUSY_TIMEOUT_MS = 30_000

# R7-15: a consumed nonce is retained for the whole validity
# of the message it guards, per nonce (``retain_until``), never
# for one fixed window.  Outcome/transport signatures carry an
# issued_at freshness window of +/-300s (kernel.py, ipc.py): a
# nonce consumed at t can only be replayed until
# issued_at+300 <= t+600, so the default retention of 660s
# covers every replayable instant for those.  An identity
# ceremony nonce guards signatures valid until the ceremony
# expires_at, up to 7 days out: it is retained until that
# expiry (plus margin), so eviction at 660s can never make it
# reusable inside its validity.  Rows/entries past their own
# retain_until are evicted instead of growing without bound.
# Grant/maturation nonces are NOT evicted: their signatures
# carry an absolute expiry up to the grant TTL cap and minting
# one requires an admin/approver signature, so their count is
# bounded by signed grants, declared as such.
NONCE_FRESHNESS_SECONDS = 300.0
NONCE_RETENTION_SECONDS = 660.0
NONCE_RETENTION_MARGIN_SECONDS = 60.0
# Z-22: bounded growth without reopening H-01.  In-window
# nonces are NEVER evicted by count; when a cap is reached,
# consuming a NEW nonce is refused (fail closed) until rows
# pass their own retain_until.  A replayed in-window nonce
# therefore stays refused after any flood, and memory/disk
# after N out-of-window requests is bounded by eviction.
MAX_OUTCOME_NONCES = 100_000
MAX_OUTCOME_NONCES_PER_SUBJECT = 20_000


def _connect(path: str, read_only: bool = False) -> sqlite3.Connection:
    if read_only:
        # mode=ro: creates no file, no WAL sidecars are written by us,
        # and any attempted write raises at the SQLite layer too.
        uri = "file:" + os.path.abspath(path) + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False,
                               timeout=_BUSY_TIMEOUT_MS / 1000.0,
                               isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA query_only=ON")
        return conn
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)  # F-38
    conn = sqlite3.connect(path, check_same_thread=False,
                           timeout=_BUSY_TIMEOUT_MS / 1000.0,
                           isolation_level=None)
    conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA journal_mode=WAL")
    # WAL+NORMAL: durable across process crash; an OS crash may
    # lose the last transaction (anchor/meta then refuse boot
    # rather than silently accept a truncated chain).
    conn.execute("PRAGMA synchronous=NORMAL")
    # F-38: WAL sidecars carry state bytes too; keep them 0600
    # like the database file itself (SQLite creates them with the
    # process umask).
    for suffix in ("", "-wal", "-shm"):
        try:
            os.chmod(path + suffix, 0o600)
        except OSError:
            pass
    return conn


@contextlib.contextmanager
def _immediate_tx(conn: sqlite3.Connection):
    """One BEGIN IMMEDIATE transaction; caller holds the store lock."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    conn.execute("COMMIT")


def _chain_meta(conn: sqlite3.Connection, table: str) -> dict | None:
    row = conn.execute(
        f"SELECT value FROM {table} WHERE key = 'chain'").fetchone()
    if row is None:
        return None
    try:
        meta = json.loads(row[0])
    except ValueError as e:
        raise AuditError("audit meta is not JSON (fail closed)") from e
    if not isinstance(meta, dict) \
            or not isinstance(meta.get("length"), int) \
            or isinstance(meta.get("length"), bool) or meta["length"] < 0 \
            or not isinstance(meta.get("head_hash"), str):
        raise AuditError("audit meta malformed (fail closed)")
    return meta


def _stored_entries(conn: sqlite3.Connection,
                    table: str) -> list[AuditEntry]:
    entries = []
    for (text,) in conn.execute(
            f"SELECT entry FROM {table} ORDER BY idx"):
        try:
            obj = json.loads(text)
        except ValueError as e:
            raise AuditError("stored audit entry is not JSON") from e
        entries.append(_entry_from_dict(obj))
    return entries


def _verify_stored_chain(entries: list[AuditEntry],
                         meta: dict | None) -> AuditChain:
    chain = AuditChain()
    chain.entries = entries
    if meta is None:
        if entries:
            raise AuditError(
                "stored chain has no meta expectation; truncation "
                "cannot be ruled out (fail closed)")
        return chain
    if len(entries) != meta["length"]:
        raise AuditError(
            f"stored chain length {len(entries)} != meta length "
            f"{meta['length']} (tail truncation/extension?)")
    expected_head = meta["head_hash"] if meta["length"] else GENESIS
    ok, why = chain.verify(expected_head=expected_head,
                           expected_length=meta["length"])
    if not ok:
        raise AuditError(f"stored audit chain verification failed: {why}")
    return chain


def _append_chain_tx(conn: sqlite3.Connection, entries_table: str,
                     meta_table: str, chain: AuditChain) -> None:
    """Append-only chain write inside an open transaction.

    Only entries past the stored length are inserted; the stored
    prefix must match the in-memory chain exactly, so a truncated or
    replaced in-memory chain can never overwrite the stored one.
    New entries' linkage/hashes are verified before insertion.
    """
    meta = _chain_meta(conn, meta_table)
    stored_len = meta["length"] if meta else 0
    if meta is None:
        n = conn.execute(
            f"SELECT COUNT(*) FROM {entries_table}").fetchone()[0]
        if n:
            raise AuditError(
                "stored chain has no meta expectation; refusing to "
                "overwrite an unverifiable chain (fail closed)")
    if len(chain.entries) < stored_len:
        raise AuditError(
            "save would truncate the stored audit chain (refused)")
    if stored_len > 0 and \
            chain.entries[stored_len - 1].entry_hash != meta["head_hash"]:
        raise AuditError(
            "save would replace the stored audit prefix (refused)")
    prev = meta["head_hash"] if stored_len else GENESIS
    for e in chain.entries[stored_len:]:
        if e.prev_hash != prev or e.entry_hash != e.compute_hash():
            raise AuditError(
                "refusing to persist an invalid audit entry "
                f"at index {e.index}")
        prev = e.entry_hash
    conn.executemany(
        f"INSERT INTO {entries_table}(idx, entry) VALUES (?, ?)",
        [(e.index, json.dumps(asdict(e), sort_keys=True,
                               allow_nan=False))
         for e in chain.entries[stored_len:]])
    conn.execute(
        f"INSERT OR REPLACE INTO {meta_table}(key, value) "
        "VALUES ('chain', ?)",
        (json.dumps({"length": len(chain.entries),
                     "head_hash": chain.head_hash}, sort_keys=True),))


def _acquire_writer_lock(path: str):
    """flock the database file itself (R3-4), held for the store's
    lifetime.  Returns the open fd; raises StateLockedError when a
    live writer already holds it.  Deleting any sidecar file cannot
    release this lock, and a symlink alias locks the same inode."""
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)  # F-38
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        os.close(fd)
        raise StateLockedError(
            f"state file {path!r} already has a live writer "
            "(another kernel/serve process); second writer "
            "refused -- use `uaoxxx status` (read-only) for "
            "diagnostics or stop the first writer (N-R1/R3-4)") from e
    return fd


def _release_writer_lock_fd(fd) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


class AuditStore:
    """Standalone audit-chain SQLite store (K-21), thread-safe."""

    def __init__(self, path: str, read_only: bool = False):
        self.path = path
        self.read_only = read_only
        self._lock = threading.RLock()
        self._writer_lock_fh = None
        if not read_only:
            # N-R1/R3-4: exactly one writer per state file, flock
            # on the database file itself (see _acquire_writer_lock).
            self._writer_lock_fh = _acquire_writer_lock(path)
        try:
            self.conn = _connect(path, read_only=read_only)
        except BaseException:
            self._release_writer_lock()
            raise
        if read_only:
            return
        with self._lock:
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS audit "
                "(idx INTEGER PRIMARY KEY, entry TEXT NOT NULL)")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS meta "
                "(key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    def _release_writer_lock(self) -> None:
        fd, self._writer_lock_fh = self._writer_lock_fh, None
        _release_writer_lock_fd(fd)

    def save(self, chain: AuditChain) -> int:
        if self.read_only:
            raise AuditError("audit store is read-only; save refused")
        ok, why = chain.verify()
        if not ok:
            raise AuditError(f"refusing to save an invalid chain: {why}")
        with self._lock, _immediate_tx(self.conn):
            meta = _chain_meta(self.conn, "meta")
            stored = _stored_entries(self.conn, "audit")
            if stored and meta is None:
                raise AuditError(
                    "stored chain has no meta expectation; refusing "
                    "to overwrite an unverifiable chain (fail closed)")
            if meta is not None and len(stored) != meta["length"]:
                raise AuditError(
                    "stored entries do not match meta length; "
                    "database was tampered with, refusing to save "
                    "over it")
            _append_chain_tx(self.conn, "audit", "meta", chain)
        return len(chain.entries)

    def load(self) -> AuditChain:
        """Load and verify; raises AuditError on tamper/truncation.
        Also reads a kernel state DB (audit_entries/audit_meta)."""
        with self._lock:
            existing = {r[0] for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if "audit" in existing:
                return _verify_stored_chain(
                    _stored_entries(self.conn, "audit"),
                    _chain_meta(self.conn, "meta")
                    if "meta" in existing else None)
            if "audit_entries" in existing:
                return _verify_stored_chain(
                    _stored_entries(self.conn, "audit_entries"),
                    _chain_meta(self.conn, "audit_meta")
                    if "audit_meta" in existing else None)
            return AuditChain()

    def close(self):
        with self._lock:
            self.conn.close()
        self._release_writer_lock()


class GatewayStateStore:
    """Durable gateway + kernel security state (N-03, C-01/C-02/C-05).

    Consumed fingerprints/idempotency keys, cumulative authority
    usage, consumed grant/maturation/outcome nonces (H-01/R7-15:
    outcome nonces survive restart in this table and are evicted
    only past their own per-nonce ``retain_until`` -- the
    freshness default for freshness-window signatures, the
    ceremony expiry (up to 7 days) for identity nonces; a legacy
    identity row with no recorded ``retain_until`` is never
    evicted on the freshness default),
    the deployment identity,
    the full security-state snapshot and the audit hash chain all
    live in one SQLite file.  Reservation is one ``BEGIN IMMEDIATE``
    transaction under the store lock: check-everything-then-consume,
    so concurrent threads (or processes) cannot both reserve the
    same fingerprint or overspend an authority's max_calls/budget.
    """

    def __init__(self, path: str, read_only: bool = False):
        self.path = path
        self.read_only = read_only
        self._lock = threading.RLock()
        self._writer_lock_fh = None
        if not read_only:
            # N-R1/R3-4: exactly one writer per state file, flock
            # on the database file itself (see _acquire_writer_lock).
            self._writer_lock_fh = _acquire_writer_lock(path)
        try:
            self.conn = _connect(path, read_only=read_only)
        except BaseException:
            self._release_writer_lock()
            raise
        if read_only:
            return
        with self._lock:
            for ddl in (
                "CREATE TABLE IF NOT EXISTS consumed_fingerprints ("
                "fingerprint TEXT PRIMARY KEY, "
                "idempotency_key TEXT NOT NULL, "
                "effect_id TEXT NOT NULL, consumed_at REAL NOT NULL)",
                "CREATE TABLE IF NOT EXISTS consumed_idempotency ("
                "idempotency_key TEXT PRIMARY KEY, "
                "fingerprint TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS consumed_grant_nonces ("
                "nonce TEXT PRIMARY KEY, authority_id TEXT NOT NULL, "
                "signature_sha256 TEXT NOT NULL, "
                "consumed_at REAL NOT NULL)",
                "CREATE TABLE IF NOT EXISTS "
                "consumed_maturation_nonces ("
                "nonce TEXT PRIMARY KEY, capability_id TEXT NOT NULL, "
                "signature_sha256 TEXT NOT NULL, "
                "consumed_at REAL NOT NULL)",
                "CREATE TABLE IF NOT EXISTS "
                "consumed_outcome_nonces ("
                "nonce TEXT PRIMARY KEY, subject TEXT NOT NULL, "
                "signature_sha256 TEXT NOT NULL, "
                "consumed_at REAL NOT NULL, retain_until REAL)",
                "CREATE TABLE IF NOT EXISTS deployment_identity ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "deployment_id TEXT NOT NULL, created_at REAL NOT NULL)",
                "CREATE TABLE IF NOT EXISTS authority_usage ("
                "authority_id TEXT PRIMARY KEY, calls INTEGER NOT NULL, "
                "spent REAL NOT NULL)",
                # C-02/C-05: full security state + audit chain.
                "CREATE TABLE IF NOT EXISTS security_state ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "payload TEXT NOT NULL, sha256 TEXT NOT NULL, "
                "updated_at REAL NOT NULL)",
                "CREATE TABLE IF NOT EXISTS audit_entries ("
                "idx INTEGER PRIMARY KEY, entry TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS audit_meta ("
                "key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                # N-R5 incremental learning persistence: rows are
                # upserted by id only when they change.
                "CREATE TABLE IF NOT EXISTS learning_decisions ("
                "decision_id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS learning_outcomes ("
                "idx INTEGER PRIMARY KEY AUTOINCREMENT, "
                "payload TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS learning_records ("
                "record_id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
            ):
                self.conn.execute(ddl)
            # R7-15 migration: per-nonce retain_until on stores
            # created before it existed.  Legacy rows keep NULL:
            # freshness rows derive consumed_at + default
            # retention, but identity rows are never evicted on
            # that default -- their retain_until is recorded
            # from the persisted ceremony proof at kernel boot
            # (re-seed write-back), and until then the row
            # stands (evicting it broke the next boot's chain
            # check while the ceremony was still valid).
            cols = {r[1] for r in self.conn.execute(
                "PRAGMA table_info(consumed_outcome_nonces)")}
            if "retain_until" not in cols:
                self.conn.execute(
                    "ALTER TABLE consumed_outcome_nonces "
                    "ADD COLUMN retain_until REAL")

    def _release_writer_lock(self) -> None:
        fd, self._writer_lock_fh = self._writer_lock_fh, None
        _release_writer_lock_fd(fd)

    def _require_writer(self, what: str) -> None:
        if self.read_only:
            raise AuditError(
                f"state store is read-only; {what} refused (N-R1)")

    # -- deployment identity -------------------------------------------
    def deployment_id(self, explicit: str | None = None) -> str:
        """This state file's deployment identity (S-01).

        Generated once (random, NOT derived from any key) and
        persisted.  A later explicit id that differs from the
        persisted one is refused rather than silently re-binding
        every signature to a new deployment.  Read-only stores never
        create one: a missing identity returns the explicit id or
        None (fresh/unbootstrapped state, declared by status)."""
        if self.read_only:
            with self._lock:
                try:
                    row = self.conn.execute(
                        "SELECT deployment_id FROM deployment_identity "
                        "WHERE id = 1").fetchone()
                except sqlite3.Error:
                    row = None
            if row is not None:
                if explicit is not None and explicit != row[0]:
                    raise ValueError(
                        "explicit deployment_id differs from the id "
                        "persisted in this state store (S-01)")
                return row[0]
            return explicit
        with self._lock, _immediate_tx(self.conn):
            row = self.conn.execute(
                "SELECT deployment_id FROM deployment_identity "
                "WHERE id = 1").fetchone()
            if row is not None:
                if explicit is not None and explicit != row[0]:
                    raise ValueError(
                        "explicit deployment_id differs from the id "
                        "persisted in this state store (S-01); "
                        "refusing to re-bind the deployment")
                return row[0]
            dep = explicit or ("dep-" + uuid.uuid4().hex)
            self.conn.execute(
                "INSERT INTO deployment_identity VALUES (1, ?, ?)",
                (dep, time.time()))
            return dep

    def has_prior_activity(self) -> bool:
        """True if this file already served a deployment (any consumed
        fingerprint/nonce/usage) -- used to refuse a fresh genesis on
        a legacy state file that has no security snapshot (C-05)."""
        with self._lock:
            existing = {r[0] for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            for table in ("consumed_fingerprints",
                          "consumed_grant_nonces",
                          "consumed_maturation_nonces",
                          "consumed_outcome_nonces",
                          "authority_usage"):
                if table not in existing:
                    continue
                n = self.conn.execute(
                    f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                if n:
                    return True
            return False

    # -- security snapshot + audit chain (C-02/C-05) --------------------
    def save_security_state(self, snapshot: dict,
                            chain: AuditChain,
                            learning_delta: dict | None = None) -> str:
        """Persist core snapshot + new audit entries in ONE transaction.

        Incremental (N-R5): only audit entries past the stored length
        are inserted, and ``learning_delta`` upserts only changed
        learning decisions/records and appends only new outcomes --
        per-request cost does not grow with total history.
        Returns the core snapshot SHA-256 (also stored beside the
        payload and mirrored into the kernel's anchor file)."""
        self._require_writer("save_security_state")
        payload = canonical_json(snapshot).decode()
        digest = hashlib.sha256(payload.encode()).hexdigest()
        with self._lock, _immediate_tx(self.conn):
            _append_chain_tx(self.conn, "audit_entries", "audit_meta",
                             chain)
            self.conn.execute(
                "INSERT OR REPLACE INTO security_state"
                "(id, payload, sha256, updated_at) VALUES (1, ?, ?, ?)",
                (payload, digest, time.time()))
            delta = learning_delta or {}
            for row in delta.get("decisions", []):
                self.conn.execute(
                    "INSERT OR REPLACE INTO learning_decisions"
                    "(decision_id, payload) VALUES (?, ?)",
                    (row["decision_id"],
                     json.dumps(row, sort_keys=True, allow_nan=False)))
            for row in delta.get("records", []):
                self.conn.execute(
                    "INSERT OR REPLACE INTO learning_records"
                    "(record_id, payload) VALUES (?, ?)",
                    (row["record_id"],
                     json.dumps(row, sort_keys=True, allow_nan=False)))
            for row in delta.get("outcomes", []):
                self.conn.execute(
                    "INSERT INTO learning_outcomes(payload) VALUES (?)",
                    (json.dumps(row, sort_keys=True, allow_nan=False),))
            # N-R6 retention: learning tables mirror the in-memory
            # caps; pruning here is the declared cap policy (oldest
            # completed first is approximated by insertion order for
            # outcomes; decisions keep the newest MAX rows by rowid
            # of last upsert).  The audit chain is never pruned here.
            # Stage 4: prune only when the cap is actually exceeded
            # (the unconditional NOT-IN delete scanned the table on
            # every durable save, twice per submit).
            if delta.get("outcomes"):
                excess = self.conn.execute(
                    "SELECT COUNT(*) FROM learning_outcomes"
                ).fetchone()[0] - 1000
                if excess > 0:
                    self.conn.execute(
                        "DELETE FROM learning_outcomes WHERE idx IN "
                        "(SELECT idx FROM learning_outcomes "
                        " ORDER BY idx ASC LIMIT ?)", (excess,))
        return digest

    def _load_learning(self, snapshot: dict | None) -> dict:
        """Assemble learning state: incremental tables win; a legacy
        snapshot-embedded learning section is the fallback."""
        existing = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "learning_decisions" not in existing:
            return (snapshot or {}).get("learning", {}) or {}
        decisions = [json.loads(r[0]) for r in self.conn.execute(
            "SELECT payload FROM learning_decisions ORDER BY rowid")]
        records = [json.loads(r[0]) for r in self.conn.execute(
            "SELECT payload FROM learning_records ORDER BY rowid")] \
            if "learning_records" in existing else []
        outcomes = [json.loads(r[0]) for r in self.conn.execute(
            "SELECT payload FROM learning_outcomes ORDER BY idx")] \
            if "learning_outcomes" in existing else []
        if not decisions and not records and not outcomes:
            return (snapshot or {}).get("learning", {}) or {}
        return {"records": records, "decisions": decisions,
                "outcomes": outcomes}

    def load_security_state(self) -> tuple[dict | None, AuditChain,
                                           str | None, dict]:
        """Verified load: (snapshot|None, audit chain, digest|None,
        learning).  Raises AuditError on any tampering: chain/meta
        mismatch (including tail truncation), snapshot digest
        mismatch, or a snapshot that is not a JSON object.  A legacy
        file with no snapshot and no audit entries returns
        (None, empty, None, {}).  Read-only stores load identically
        and write nothing."""
        with self._lock:
            existing = {r[0] for r in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if "audit_entries" not in existing:
                return None, AuditChain(), None, {}
            chain = _verify_stored_chain(
                _stored_entries(self.conn, "audit_entries"),
                _chain_meta(self.conn, "audit_meta")
                if "audit_meta" in existing else None)
            row = self.conn.execute(
                "SELECT payload, sha256 FROM security_state "
                "WHERE id = 1").fetchone() \
                if "security_state" in existing else None
            if row is None:
                if chain.entries:
                    raise AuditError(
                        "audit chain present but security snapshot "
                        "missing (tamper? fail closed)")
                return None, chain, None, {}
            payload, digest = row
            actual = hashlib.sha256(payload.encode()).hexdigest()
            if actual != digest:
                raise AuditError(
                    "security snapshot digest mismatch (tamper? "
                    "fail closed)")
            try:
                snapshot = json.loads(payload)
            except ValueError as e:
                raise AuditError(
                    "security snapshot is not JSON (fail closed)") from e
            if not isinstance(snapshot, dict):
                raise AuditError(
                    "security snapshot is not an object (fail closed)")
            return snapshot, chain, digest, self._load_learning(snapshot)

    def verify_consumption_against_chain(self, chain: AuditChain) -> None:
        """R3-2/R3-3: tables must hold at least what the chain proves.

        Recompute from audit entries: dispatch_intent carries the
        request fingerprint, idempotency key and the exact authority
        charges reserved before dispatch; authority_grant /
        capability_matured carry their single-use nonces.  Zeroing
        ``authority_usage`` (R3-2) or deleting consumed fingerprints
        (R3-3) therefore refuses boot instead of re-arming signed
        caps / replaying an executed request.  Extra table rows are
        allowed (reservation precedes the intent entry; a failure
        between them consumes without executing -- fail-safe).
        Pre-R3 intent entries lack charge/idempotency detail: their
        fingerprints are still checked, their usage is a declared
        migration limit (uao-doc:project/docs/AUDIT_REMEDIATION.md R3)."""
        exp_fp: dict[str, str | None] = {}
        exp_usage: dict[str, dict] = {}
        exp_grant_nonces: set[str] = set()
        exp_maturation_nonces: set[str] = set()
        exp_outcome_nonces: set[str] = set()
        for e in chain.entries:
            d = e.detail or {}
            if e.event == "dispatch_intent":
                fp = d.get("fingerprint")
                if isinstance(fp, str) and fp:
                    exp_fp[fp] = d.get("idempotency_key")
                for charge in d.get("authority_charges") or []:
                    if not isinstance(charge, dict):
                        raise AuditError(
                            "dispatch_intent authority_charges "
                            "malformed (fail closed, R3-2)")
                    aid, cost = charge.get("authority_id"), \
                        charge.get("cost")
                    if not isinstance(aid, str) or \
                            not isinstance(cost, (int, float)) or \
                            isinstance(cost, bool):
                        raise AuditError(
                            "dispatch_intent authority charge "
                            "malformed (fail closed, R3-2)")
                    u = exp_usage.setdefault(
                        aid, {"calls": 0, "spent": 0.0})
                    u["calls"] += 1
                    u["spent"] += float(cost)
            elif e.event == "authority_grant":
                if isinstance(d.get("grant_nonce"), str):
                    exp_grant_nonces.add(d["grant_nonce"])
            elif e.event == "capability_matured":
                if isinstance(d.get("maturation_nonce"), str):
                    exp_maturation_nonces.add(d["maturation_nonce"])
            elif isinstance(d.get("outcome_nonce"), str):
                # H-01: signed outcome/evolution/shell operations
                # record their consumed nonce in the chain, so
                # deleting it from the table refuses boot.
                # R7-15: only while the guarded message is still
                # valid -- past that its row may legitimately be
                # evicted.  Freshness-window nonces: 660s from
                # the chain entry.  Identity ceremony nonces:
                # until the ceremony expiry recorded in the
                # entry (legacy entries without it: the 7-day
                # ceremony cap from the entry).
                retain_until = d.get("outcome_nonce_retain_until")
                if isinstance(retain_until, (int, float)) and \
                        not isinstance(retain_until, bool):
                    still_valid = time.time() <= retain_until
                elif d["outcome_nonce"].startswith("identity:"):
                    still_valid = e.timestamp >= time.time() - (
                        7 * 24 * 3600
                        + NONCE_RETENTION_MARGIN_SECONDS)
                else:
                    still_valid = e.timestamp >= time.time() - \
                        NONCE_RETENTION_SECONDS
                if still_valid:
                    exp_outcome_nonces.add(d["outcome_nonce"])
        with self._lock:
            def rows(table, cols):
                if not self._table_exists(table):
                    return []
                return self.conn.execute(
                    f"SELECT {cols} FROM {table}").fetchall()
            have_fp = {r[0]: r[1] for r in rows(
                "consumed_fingerprints",
                "fingerprint, idempotency_key")}
            have_idem = {r[0]: r[1] for r in rows(
                "consumed_idempotency",
                "idempotency_key, fingerprint")}
            have_usage = {r[0]: {"calls": r[1], "spent": r[2]}
                          for r in rows(
                              "authority_usage",
                              "authority_id, calls, spent")}
            have_grant = {r[0] for r in rows(
                "consumed_grant_nonces", "nonce")}
            have_maturation = {r[0] for r in rows(
                "consumed_maturation_nonces", "nonce")}
            have_outcome = {r[0] for r in rows(
                "consumed_outcome_nonces", "nonce")}
        for fp, idem in exp_fp.items():
            if fp not in have_fp:
                raise AuditError(
                    "consumed fingerprint proven by the audit chain "
                    "is missing from consumed_fingerprints (deleted "
                    "replay protection; boot refused, R3-3)")
            if idem is not None and have_idem.get(idem) != fp:
                raise AuditError(
                    "consumed idempotency key proven by the audit "
                    "chain is missing/mismatched in "
                    "consumed_idempotency (boot refused, R3-3)")
        for aid, exp in exp_usage.items():
            have = have_usage.get(aid, {"calls": 0, "spent": 0.0})
            if have["calls"] < exp["calls"] or \
                    have["spent"] < exp["spent"] - 1e-9:
                raise AuditError(
                    f"authority_usage for {aid!r} holds "
                    f"calls={have['calls']} spent={have['spent']} "
                    f"but the audit chain proves calls={exp['calls']} "
                    f"spent={exp['spent']} were reserved (zeroed/"
                    "rolled-back usage; boot refused, R3-2)")
        if not exp_grant_nonces <= have_grant:
            raise AuditError(
                "consumed grant nonce proven by the audit chain is "
                "missing from consumed_grant_nonces (boot refused, "
                "R3-3)")
        if not exp_maturation_nonces <= have_maturation:
            raise AuditError(
                "consumed maturation nonce proven by the audit chain "
                "is missing from consumed_maturation_nonces (boot "
                "refused, R3-3)")
        if not exp_outcome_nonces <= have_outcome:
            raise AuditError(
                "consumed outcome nonce proven by the audit chain "
                "is missing from consumed_outcome_nonces (deleted "
                "replay protection; boot refused, H-01/R3-3)")

    # -- single-use nonces ----------------------------------------------
    def _consume_nonce(self, table: str, nonce: str, subject: str,
                      signature_sha256: str, now: float) -> bool:
        self._require_writer("consume nonce")
        with self._lock:
            try:
                with _immediate_tx(self.conn):
                    self.conn.execute(
                        f"INSERT INTO {table} VALUES (?, ?, ?, ?)",
                        (nonce, subject, signature_sha256, now))
                return True
            except sqlite3.IntegrityError:
                return False

    def consume_grant_nonce(self, nonce: str, authority_id: str,
                            signature_sha256: str, now: float) -> bool:
        """Atomically consume a grant nonce exactly once (P-01)."""
        return self._consume_nonce("consumed_grant_nonces", nonce,
                                   authority_id, signature_sha256, now)

    def consume_maturation_nonce(self, nonce: str, capability_id: str,
                                 signature_sha256: str,
                                 now: float) -> bool:
        """Atomically consume a maturation nonce once (Q-01)."""
        return self._consume_nonce("consumed_maturation_nonces", nonce,
                                   capability_id, signature_sha256, now)

    def _nonce_consumed(self, table: str, nonce: str) -> bool:
        with self._lock:
            if not self._table_exists(table):
                return False
            row = self.conn.execute(
                f"SELECT 1 FROM {table} WHERE nonce = ?",
                (nonce,)).fetchone()
            return row is not None

    def grant_nonce_consumed(self, nonce: str) -> bool:
        return self._nonce_consumed("consumed_grant_nonces", nonce)

    def maturation_nonce_consumed(self, nonce: str) -> bool:
        return self._nonce_consumed("consumed_maturation_nonces", nonce)

    def consume_outcome_nonce(self, nonce: str, subject: str,
                              signature_sha256: str, now: float,
                              retain_until: float | None = None
                              ) -> bool:
        """Atomically consume an outcome/transport nonce once (H-01).

        Flooding fresh nonces cannot make a consumed nonce
        reusable inside its message validity, in this process or
        after restart; rows are evicted only past their own
        ``retain_until`` (R7-15: default now+660s for freshness-
        window signatures; identity ceremony nonces pass their
        ceremony expiry, up to 7 days)."""
        if retain_until is None:
            retain_until = now + NONCE_RETENTION_SECONDS
        self._require_writer("consume nonce")
        with self._lock:
            try:
                with _immediate_tx(self.conn):
                    # Z-22 caps, checked inside the write
                    # transaction: an existing nonce is a
                    # replay (False); a new nonce at capacity
                    # is refused, never by evicting an
                    # in-window nonce (H-01).
                    exists = self.conn.execute(
                        "SELECT 1 FROM consumed_outcome_nonces "
                        "WHERE nonce = ?", (nonce,)).fetchone()
                    if exists is not None:
                        return False
                    total, mine = self.conn.execute(
                        "SELECT COUNT(*), COALESCE(SUM("
                        "subject = ?), 0) FROM "
                        "consumed_outcome_nonces WHERE "
                        "COALESCE(retain_until, "
                        "consumed_at + ?) >= ?",
                        (subject, NONCE_RETENTION_SECONDS,
                         now)).fetchone()
                    if mine >= MAX_OUTCOME_NONCES_PER_SUBJECT:
                        raise CapacityError(
                            "outcome nonce capacity for this "
                            "subject reached; refusing new nonce "
                            "fail-closed, in-window nonces are "
                            "never evicted (Z-22/H-01)")
                    if total >= MAX_OUTCOME_NONCES:
                        raise CapacityError(
                            "outcome nonce capacity reached; "
                            "refusing new nonce fail-closed, "
                            "in-window nonces are never evicted "
                            "(Z-22/H-01)")
                    self.conn.execute(
                        "INSERT INTO consumed_outcome_nonces "
                        "VALUES (?, ?, ?, ?, ?)",
                        (nonce, subject, signature_sha256, now,
                         float(retain_until)))
                return True
            except sqlite3.IntegrityError:
                return False

    def outcome_nonce_consumed(self, nonce: str) -> bool:
        return self._nonce_consumed("consumed_outcome_nonces", nonce)

    def consumed_outcome_nonces(self) -> dict[str, float]:
        """nonce -> consumed_at."""
        with self._lock:
            if not self._table_exists("consumed_outcome_nonces"):
                return {}
            return {r[0]: r[1] for r in self.conn.execute(
                "SELECT nonce, consumed_at "
                "FROM consumed_outcome_nonces")}

    def consumed_outcome_nonce_retain_until(
            self) -> dict[str, float]:
        """nonce -> retain_until.  Legacy NULL freshness rows
        derive it from consumed_at + default retention; legacy
        NULL identity rows are omitted (their validity is the
        ceremony expiry, recorded by the kernel re-seed from
        the persisted proof -- deriving the freshness default
        for them evicted a still-valid ceremony nonce)."""
        with self._lock:
            if not self._table_exists("consumed_outcome_nonces"):
                return {}
            cols = {r[1] for r in self.conn.execute(
                "PRAGMA table_info(consumed_outcome_nonces)")}
            if "retain_until" not in cols:
                return {n: at + NONCE_RETENTION_SECONDS
                        for n, at in
                        self.consumed_outcome_nonces().items()
                        if not n.startswith("identity:")}
            out = {}
            for nonce, retain_until, consumed_at in \
                    self.conn.execute(
                        "SELECT nonce, retain_until, consumed_at "
                        "FROM consumed_outcome_nonces"):
                if retain_until is not None:
                    out[nonce] = retain_until
                elif not nonce.startswith("identity:"):
                    out[nonce] = consumed_at + \
                        NONCE_RETENTION_SECONDS
            return out

    def record_outcome_nonce_retention(
            self, nonce: str, subject: str,
            signature_sha256: str, consumed_at: float,
            retain_until: float) -> None:
        """R7-15 re-seed write-back: record a consumed nonce's
        retain_until in the store (inserting the row if a
        legacy eviction removed it), never shortening an
        already-recorded retention."""
        self._require_writer("record nonce retention")
        with self._lock:
            if not self._table_exists("consumed_outcome_nonces"):
                return
            cols = {r[1] for r in self.conn.execute(
                "PRAGMA table_info(consumed_outcome_nonces)")}
            if "retain_until" not in cols:
                return
            with _immediate_tx(self.conn):
                self.conn.execute(
                    "INSERT INTO consumed_outcome_nonces "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(nonce) DO UPDATE SET "
                    "retain_until = MAX("
                    "COALESCE(retain_until, 0), "
                    "excluded.retain_until)",
                    (nonce, subject, signature_sha256,
                     float(consumed_at), float(retain_until)))

    def evict_outcome_nonces(self, now: float) -> int:
        """R7-15: delete outcome/transport nonce rows whose own
        retain_until is before ``now`` (their guarded message is
        no longer valid).  A row retained for a 7-day ceremony
        is never evicted by the 660s freshness default, and a
        legacy identity row with no recorded retain_until is
        never evicted here at all: its validity is unknown to
        the store, the kernel re-seed records it from the
        ceremony proof, and evicting it at boot deleted replay
        protection the chain still proved, breaking the next
        boot.  Returns row count."""
        self._require_writer("evict outcome nonces")
        with self._lock:
            if not self._table_exists("consumed_outcome_nonces"):
                return 0
            cols = {r[1] for r in self.conn.execute(
                "PRAGMA table_info(consumed_outcome_nonces)")}
            with _immediate_tx(self.conn):
                if "retain_until" in cols:
                    cur = self.conn.execute(
                        "DELETE FROM consumed_outcome_nonces "
                        "WHERE COALESCE(retain_until, "
                        "consumed_at + ?) < ? "
                        "AND NOT (retain_until IS NULL "
                        "AND nonce LIKE 'identity:%')",
                        (NONCE_RETENTION_SECONDS, now))
                else:
                    cur = self.conn.execute(
                        "DELETE FROM consumed_outcome_nonces "
                        "WHERE consumed_at + ? < ? "
                        "AND nonce NOT LIKE 'identity:%'",
                        (NONCE_RETENTION_SECONDS, now))
            return cur.rowcount

    # -- replay / usage reads -------------------------------------------
    def _table_exists(self, table: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name = ?", (table,)).fetchone() is not None

    def fingerprint_consumed(self, fingerprint: str) -> bool:
        with self._lock:
            if not self._table_exists("consumed_fingerprints"):
                return False
            row = self.conn.execute(
                "SELECT 1 FROM consumed_fingerprints "
                "WHERE fingerprint = ?", (fingerprint,)).fetchone()
            return row is not None

    def idempotency_fingerprint(self, key: str) -> str | None:
        with self._lock:
            if not self._table_exists("consumed_idempotency"):
                return None
            row = self.conn.execute(
                "SELECT fingerprint FROM consumed_idempotency "
                "WHERE idempotency_key = ?", (key,)).fetchone()
            return row[0] if row else None

    def usage(self, authority_id: str) -> dict:
        with self._lock:
            if not self._table_exists("authority_usage"):
                return {"calls": 0, "spent": 0.0}
            row = self.conn.execute(
                "SELECT calls, spent FROM authority_usage "
                "WHERE authority_id = ?", (authority_id,)).fetchone()
            return {"calls": row[0], "spent": row[1]} if row else \
                {"calls": 0, "spent": 0.0}

    def reserve(self, fingerprint: str, idempotency_key: str,
                effect_id: str, charges: list,
                now: float) -> tuple[bool, str]:
        """Atomically consume fingerprint/idempotency and charge usage.

        ``charges`` is a list of ``(authority, cost)``; every
        authority's cumulative max_calls/budget is checked inside the
        transaction.  Returns (False, reason) consuming nothing on
        any refusal.  The store lock + BEGIN IMMEDIATE make the
        check-and-consume indivisible across threads and processes
        (C-01): exactly max_calls reservations can ever succeed."""
        with self._lock, _immediate_tx(self.conn):
            cur = self.conn
            if cur.execute(
                    "SELECT 1 FROM consumed_fingerprints "
                    "WHERE fingerprint = ?", (fingerprint,)).fetchone():
                return False, ("replay rejected: request fingerprint "
                               "already consumed")
            row = cur.execute(
                "SELECT fingerprint FROM consumed_idempotency "
                "WHERE idempotency_key = ?",
                (idempotency_key,)).fetchone()
            if row is not None:
                return False, ("replay rejected: idempotency key "
                               "already consumed"
                               + (" for a different request"
                                  if row[0] != fingerprint else ""))
            for auth, cost in charges:
                u = cur.execute(
                    "SELECT calls, spent FROM authority_usage "
                    "WHERE authority_id = ?",
                    (auth.authority_id,)).fetchone()
                calls, spent = (u[0], u[1]) if u else (0, 0.0)
                if calls + 1 > auth.max_calls:
                    return False, "authority max_calls exhausted"
                if spent + cost > auth.budget:
                    return False, ("cumulative cost exceeds authority "
                                   "budget")
            cur.execute(
                "INSERT INTO consumed_fingerprints VALUES (?, ?, ?, ?)",
                (fingerprint, idempotency_key, effect_id, now))
            cur.execute(
                "INSERT INTO consumed_idempotency VALUES (?, ?)",
                (idempotency_key, fingerprint))
            for auth, cost in charges:
                cur.execute(
                    "INSERT INTO authority_usage VALUES (?, 1, ?) "
                    "ON CONFLICT(authority_id) DO UPDATE SET "
                    "calls = calls + 1, spent = spent + excluded.spent",
                    (auth.authority_id, cost))
            return True, "ok"

    def close(self):
        with self._lock:
            self.conn.close()
        self._release_writer_lock()
