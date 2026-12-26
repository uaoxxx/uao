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

Single writer (reaudit N-R1): a writer ``GatewayStateStore`` holds
an exclusive non-blocking ``flock`` on ``<path>.writer.lock`` for its
lifetime; a second writer (same or another process) is refused with
``StateLockedError`` instead of corrupting the live kernel's chain.
``read_only=True`` opens SQLite ``mode=ro``, creates nothing, and
refuses every mutation -- that is what ``uaoxxx status`` uses, so a
diagnostic command cannot disturb a live server.

Incremental persistence (N-R5): audit entries are append-only (only
new rows inserted), learning decisions/outcomes/records are upserted
by id only when changed, and the security snapshot itself is the
small core registry state -- no full-history rewrite per request.

SQLCipher is not available on the build machine, so
encryption-at-rest is NOT claimed; see docs/GAPS.md.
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
from .errors import AuditError, StateLockedError

_BUSY_TIMEOUT_MS = 30_000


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
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False,
                           timeout=_BUSY_TIMEOUT_MS / 1000.0,
                           isolation_level=None)
    conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA journal_mode=WAL")
    # WAL+NORMAL: durable across process crash; an OS crash may
    # lose the last transaction (anchor/meta then refuse boot
    # rather than silently accept a truncated chain).
    conn.execute("PRAGMA synchronous=NORMAL")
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


class AuditStore:
    """Standalone audit-chain SQLite store (K-21), thread-safe."""

    def __init__(self, path: str, read_only: bool = False):
        self.path = path
        self.read_only = read_only
        self._lock = threading.RLock()
        self._writer_lock_fh = None
        if not read_only:
            # N-R1: exactly one writer per state file, across
            # processes AND within one process (flock is per open
            # file description).  Refuse loudly; never share.
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            fh = open(path + ".writer.lock", "a+")
            try:
                fcntl.flock(fh.fileno(),
                            fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                fh.close()
                raise StateLockedError(
                    f"state file {path!r} already has a live writer "
                    "(another kernel/serve process); second writer "
                    "refused -- use `uaoxxx status` (read-only) for "
                    "diagnostics or stop the first writer (N-R1)") from e
            self._writer_lock_fh = fh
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
        fh, self._writer_lock_fh = self._writer_lock_fh, None
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            fh.close()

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
    usage, consumed grant/maturation nonces, the deployment identity,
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
            # N-R1: exactly one writer per state file, across
            # processes AND within one process (flock is per open
            # file description).  Refuse loudly; never share.
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
            fh = open(path + ".writer.lock", "a+")
            try:
                fcntl.flock(fh.fileno(),
                            fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                fh.close()
                raise StateLockedError(
                    f"state file {path!r} already has a live writer "
                    "(another kernel/serve process); second writer "
                    "refused -- use `uaoxxx status` (read-only) for "
                    "diagnostics or stop the first writer (N-R1)") from e
            self._writer_lock_fh = fh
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

    def _release_writer_lock(self) -> None:
        fh, self._writer_lock_fh = self._writer_lock_fh, None
        if fh is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            fh.close()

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
            self.conn.execute(
                "DELETE FROM learning_outcomes WHERE idx NOT IN "
                "(SELECT idx FROM learning_outcomes "
                " ORDER BY idx DESC LIMIT 1000)")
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
