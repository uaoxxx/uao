"""SQLite persistence for the audit chain (stdlib sqlite3, actually tested).
SQLCipher is not available on the build machine, so encryption-at-rest is
NOT claimed; see docs/GAPS.md."""
from __future__ import annotations
import json, sqlite3
from dataclasses import asdict
from .audit import AuditChain, AuditEntry

class AuditStore:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS audit (idx INTEGER PRIMARY KEY, entry TEXT NOT NULL)")
        self.conn.commit()
    def save(self, chain: AuditChain) -> int:
        self.conn.execute("DELETE FROM audit")
        self.conn.executemany(
            "INSERT INTO audit(idx, entry) VALUES (?, ?)",
            [(e.index, json.dumps(asdict(e), sort_keys=True)) for e in chain.entries])
        self.conn.commit()
        return len(chain.entries)
    def load(self) -> AuditChain:
        chain = AuditChain()
        for (text,) in self.conn.execute("SELECT entry FROM audit ORDER BY idx"):
            chain.entries.append(AuditEntry(**json.loads(text)))
        return chain
    def close(self):
        self.conn.close()
