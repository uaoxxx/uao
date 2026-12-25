"""AuditChain (hash chain) + ExternalAnchor.

The chain detects modification/replacement of any entry. The external anchor
(a separately stored {length, head_hash} snapshot, e.g. on another medium)
additionally detects truncation/rollback and deletion of the tail, which a
bare chain cannot. Anchoring here is a local file abstraction; production
anchoring (transparency log / WORM) is documented as a gap, not claimed.
"""
from __future__ import annotations
import hashlib, json, os, time
from dataclasses import dataclass, field, asdict
from .categories import canonical_json
from .errors import AuditError

GENESIS = "0" * 64

@dataclass
class AuditEntry:
    index: int
    timestamp: float
    event: str
    actor: str
    detail: dict
    prev_hash: str
    entry_hash: str = ""
    def compute_hash(self) -> str:
        body = {"index": self.index, "timestamp": self.timestamp, "event": self.event,
                "actor": self.actor, "detail": self.detail, "prev_hash": self.prev_hash}
        return hashlib.sha256(canonical_json(body)).hexdigest()

class AuditChain:
    def __init__(self):
        self.entries: list[AuditEntry] = []
    @property
    def head_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS
    def append(self, event: str, actor: str, detail: dict | None = None,
               timestamp: float | None = None) -> AuditEntry:
        e = AuditEntry(len(self.entries), time.time() if timestamp is None else timestamp,
                       event, actor, detail or {}, self.head_hash)
        e.entry_hash = e.compute_hash()
        self.entries.append(e)
        return e
    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if e.index != i: return False, f"index gap at {i} (deletion?)"
            if e.prev_hash != prev: return False, f"prev_hash break at {i}"
            if e.entry_hash != e.compute_hash(): return False, f"hash mismatch at {i} (replacement?)"
            prev = e.entry_hash
        return True, "ok"
    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(asdict(e), sort_keys=True) for e in self.entries)
    @classmethod
    def from_jsonl(cls, text: str) -> "AuditChain":
        c = cls()
        for line in text.splitlines():
            if line.strip():
                c.entries.append(AuditEntry(**json.loads(line)))
        return c

@dataclass
class ExternalAnchor:
    """Snapshot stored outside the chain's own storage."""
    path: str | None = None
    _snapshot: dict | None = field(default=None, repr=False)
    def anchor(self, chain: AuditChain) -> dict:
        snap = {"length": len(chain.entries), "head_hash": chain.head_hash,
                "anchored_at": time.time()}
        self._snapshot = snap
        if self.path:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f: json.dump(snap, f)
            os.replace(tmp, self.path)
        return snap
    def load(self) -> dict | None:
        if self.path and os.path.exists(self.path):
            with open(self.path) as f: return json.load(f)
        return self._snapshot
    def verify_against(self, chain: AuditChain) -> tuple[bool, str]:
        snap = self.load()
        if snap is None:
            return False, "no anchor snapshot (fail closed)"
        ok, why = chain.verify()
        if not ok: return False, why
        if len(chain.entries) < snap["length"]:
            return False, "chain shorter than anchor (truncation/rollback/deletion)"
        if snap["length"] > 0 and chain.entries[snap["length"]-1].entry_hash != snap["head_hash"]:
            return False, "anchored head mismatch (replacement/rollback)"
        return True, "ok"
