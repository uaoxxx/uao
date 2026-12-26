"""SQLite persistence for the audit chain (stdlib sqlite3, actually tested).
SQLCipher is not available on the build machine, so encryption-at-rest is
NOT claimed; see docs/GAPS.md.

K-21: the store keeps an expected ``{length, head_hash}`` in a ``meta``
table, written in the same transaction as the entries.  ``load()``
verifies the chain *and* the meta expectation and raises ``AuditError``
on any mismatch — including tail truncation, which a bare hash chain
cannot see.  ``save()`` is append-only: it refuses to shrink the stored
chain or to replace its prefix, instead of the old silent
DELETE-and-rewrite.  A legacy database with entries but no meta row
cannot be truncation-checked and is refused on load (fail closed).
The meta row lives in the same database, so this detects truncation/
tampering of the entries, not an attacker who rewrites entries and
meta consistently — that needs the external anchor (K-22) stored
elsewhere.
"""
from __future__ import annotations
import json, os, sqlite3, time, uuid
from dataclasses import asdict
from .audit import AuditChain, AuditEntry, GENESIS, _entry_from_dict
from .errors import AuditError

class AuditStore:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS audit (idx INTEGER PRIMARY KEY, entry TEXT NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.conn.commit()

    def _meta(self) -> dict | None:
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key = 'chain'").fetchone()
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

    def _stored_entries(self) -> list[AuditEntry]:
        entries = []
        for (text,) in self.conn.execute("SELECT entry FROM audit ORDER BY idx"):
            try:
                obj = json.loads(text)
            except ValueError as e:
                raise AuditError("stored audit entry is not JSON") from e
            entries.append(_entry_from_dict(obj))
        return entries

    def save(self, chain: AuditChain) -> int:
        ok, why = chain.verify()
        if not ok:
            raise AuditError(f"refusing to save an invalid chain: {why}")
        meta = self._meta()
        stored = self._stored_entries()
        if stored and meta is None:
            raise AuditError(
                "stored chain has no meta expectation; refusing to overwrite "
                "an unverifiable chain (fail closed)")
        if meta is not None:
            # Append-only: the new chain must extend the stored one.
            if len(chain.entries) < meta["length"]:
                raise AuditError(
                    "save would truncate the stored audit chain (refused)")
            if meta["length"] > 0 and \
                    chain.entries[meta["length"] - 1].entry_hash != meta["head_hash"]:
                raise AuditError(
                    "save would replace the stored audit prefix (refused)")
            if len(stored) != meta["length"]:
                raise AuditError(
                    "stored entries do not match meta length; database was "
                    "tampered with, refusing to save over it")
        with self.conn:  # one transaction: entries + meta expectation
            self.conn.execute("DELETE FROM audit")
            self.conn.executemany(
                "INSERT INTO audit(idx, entry) VALUES (?, ?)",
                [(e.index, json.dumps(asdict(e), sort_keys=True, allow_nan=False))
                 for e in chain.entries])
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('chain', ?)",
                (json.dumps({"length": len(chain.entries),
                             "head_hash": chain.head_hash}, sort_keys=True),))
        return len(chain.entries)

    def load(self) -> AuditChain:
        """Load and verify; raises AuditError on tamper/truncation."""
        meta = self._meta()
        chain = AuditChain()
        chain.entries = self._stored_entries()
        if meta is None:
            if chain.entries:
                raise AuditError(
                    "stored chain has no meta expectation; truncation "
                    "cannot be ruled out (fail closed)")
            return chain
        if len(chain.entries) != meta["length"]:
            raise AuditError(
                f"stored chain length {len(chain.entries)} != meta length "
                f"{meta['length']} (tail truncation/extension?)")
        expected_head = meta["head_hash"] if meta["length"] else GENESIS
        ok, why = chain.verify(expected_head=expected_head,
                               expected_length=meta["length"])
        if not ok:
            raise AuditError(f"stored audit chain verification failed: {why}")
        return chain

    def close(self):
        self.conn.close()

class GatewayStateStore:
    """Durable gateway replay/usage state (N-03).

    Consumed request fingerprints, consumed idempotency keys and
    cumulative authority usage (calls + spent budget) live in SQLite,
    so replay protection and cumulative bounds survive a kernel
    restart.  Reservation is one ``BEGIN IMMEDIATE`` transaction:
    check-everything-then-consume, so two processes sharing the file
    cannot both reserve the same fingerprint or overspend an authority.
    """

    def __init__(self, path: str):
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS consumed_fingerprints ("
            "fingerprint TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL,"
            " effect_id TEXT NOT NULL, consumed_at REAL NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS consumed_idempotency ("
            "idempotency_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS consumed_grant_nonces ("
            "nonce TEXT PRIMARY KEY, authority_id TEXT NOT NULL,"
            " signature_sha256 TEXT NOT NULL, consumed_at REAL NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS consumed_maturation_nonces ("
            "nonce TEXT PRIMARY KEY, capability_id TEXT NOT NULL,"
            " signature_sha256 TEXT NOT NULL, consumed_at REAL NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS deployment_identity ("
            "id INTEGER PRIMARY KEY CHECK (id = 1),"
            " deployment_id TEXT NOT NULL, created_at REAL NOT NULL)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS authority_usage ("
            "authority_id TEXT PRIMARY KEY, calls INTEGER NOT NULL,"
            " spent REAL NOT NULL)")
        self.conn.commit()

    def deployment_id(self, explicit: str | None = None) -> str:
        """This state file's deployment identity (S-01).

        Generated once (random, NOT derived from any key) and
        persisted, so two official deployments sharing one genesis
        admin key still have different deployment_ids and refuse
        each other's signatures.  An explicit id is recorded on
        first use; a later explicit id that differs from the
        persisted one is refused rather than silently re-binding
        every signature to a new deployment."""
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            row = cur.execute(
                "SELECT deployment_id FROM deployment_identity "
                "WHERE id = 1").fetchone()
            if row is not None:
                if explicit is not None and explicit != row[0]:
                    cur.execute("ROLLBACK")
                    raise ValueError(
                        "explicit deployment_id differs from the id "
                        "persisted in this state store (S-01); "
                        "refusing to re-bind the deployment")
                cur.execute("COMMIT")
                return row[0]
            dep = explicit or ("dep-" + uuid.uuid4().hex)
            cur.execute(
                "INSERT INTO deployment_identity VALUES (1, ?, ?)",
                (dep, time.time()))
            cur.execute("COMMIT")
            return dep
        except Exception:
            try:
                cur.execute("ROLLBACK")
            except Exception:
                pass
            raise

    def consume_grant_nonce(self, nonce: str, authority_id: str,
                            signature_sha256: str, now: float) -> bool:
        """Atomically consume a grant nonce exactly once (P-01).

        Returns False (consuming nothing) if the nonce was already
        consumed -- e.g. a replayed admin grant signature, including
        after a kernel restart on the same state file."""
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO consumed_grant_nonces VALUES (?, ?, ?, ?)",
                    (nonce, authority_id, signature_sha256, now))
            return True
        except sqlite3.IntegrityError:
            return False

    def consume_maturation_nonce(self, nonce: str, capability_id: str,
                                 signature_sha256: str, now: float) -> bool:
        """Atomically consume a maturation nonce once (Q-01), so a
        captured approver signature cannot re-mature/re-scope a
        capability, including after restart on the same state file."""
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO consumed_maturation_nonces "
                    "VALUES (?, ?, ?, ?)",
                    (nonce, capability_id, signature_sha256, now))
            return True
        except sqlite3.IntegrityError:
            return False

    def grant_nonce_consumed(self, nonce: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM consumed_grant_nonces WHERE nonce = ?",
            (nonce,)).fetchone()
        return row is not None

    def fingerprint_consumed(self, fingerprint: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM consumed_fingerprints WHERE fingerprint = ?",
            (fingerprint,)).fetchone()
        return row is not None

    def idempotency_fingerprint(self, key: str) -> str | None:
        row = self.conn.execute(
            "SELECT fingerprint FROM consumed_idempotency"
            " WHERE idempotency_key = ?", (key,)).fetchone()
        return row[0] if row else None

    def usage(self, authority_id: str) -> dict:
        row = self.conn.execute(
            "SELECT calls, spent FROM authority_usage WHERE authority_id = ?",
            (authority_id,)).fetchone()
        return {"calls": row[0], "spent": row[1]} if row else \
            {"calls": 0, "spent": 0.0}

    def reserve(self, fingerprint: str, idempotency_key: str,
                effect_id: str, charges: list, now: float) -> tuple[bool, str]:
        """Atomically consume fingerprint/idempotency and charge usage.

        ``charges`` is a list of ``(authority, cost)``; every authority's
        cumulative max_calls/budget is checked inside the transaction.
        Returns (False, reason) consuming nothing on any refusal."""
        cur = self.conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            if cur.execute(
                    "SELECT 1 FROM consumed_fingerprints"
                    " WHERE fingerprint = ?", (fingerprint,)).fetchone():
                cur.execute("ROLLBACK")
                return False, ("replay rejected: request fingerprint "
                               "already consumed")
            row = cur.execute(
                "SELECT fingerprint FROM consumed_idempotency"
                " WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
            if row is not None and row[0] != fingerprint:
                cur.execute("ROLLBACK")
                return False, ("replay rejected: idempotency key already "
                               "consumed for a different request")
            if row is not None:
                cur.execute("ROLLBACK")
                return False, ("replay rejected: request fingerprint "
                               "already consumed")
            for auth, cost in charges:
                u = cur.execute(
                    "SELECT calls, spent FROM authority_usage"
                    " WHERE authority_id = ?", (auth.authority_id,)).fetchone()
                calls, spent = (u[0], u[1]) if u else (0, 0.0)
                if calls + 1 > auth.max_calls:
                    cur.execute("ROLLBACK")
                    return False, "authority max_calls exhausted"
                if spent + cost > auth.budget:
                    cur.execute("ROLLBACK")
                    return False, "cumulative cost exceeds authority budget"
            cur.execute(
                "INSERT INTO consumed_fingerprints VALUES (?, ?, ?, ?)",
                (fingerprint, idempotency_key, effect_id, now))
            cur.execute(
                "INSERT INTO consumed_idempotency VALUES (?, ?)",
                (idempotency_key, fingerprint))
            for auth, cost in charges:
                cur.execute(
                    "INSERT INTO authority_usage VALUES (?, 1, ?)"
                    " ON CONFLICT(authority_id) DO UPDATE SET"
                    " calls = calls + 1, spent = spent + excluded.spent",
                    (auth.authority_id, cost))
            cur.execute("COMMIT")
            return True, "ok"
        except Exception:
            try:
                cur.execute("ROLLBACK")
            except Exception:
                pass
            raise

    def close(self):
        self.conn.close()
