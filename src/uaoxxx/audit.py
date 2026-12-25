"""AuditChain (hash chain) + ExternalAnchor.

The chain detects modification/replacement of any entry. The external anchor
(a separately stored {length, head_hash} snapshot, e.g. on another medium)
additionally detects truncation/rollback and deletion of the tail, which a
bare chain cannot. Anchoring here is a local file abstraction; production
anchoring (transparency log / WORM) is documented as a gap, not claimed.

Honesty about roots (K-10/K-22): ``verify()`` with no expected head/length
checks only internal consistency — a truncated or wholly forged chain is
internally consistent.  Full verification is ``verify(expected_head=...,
expected_length=...)`` or ``ExternalAnchor.verify_against`` with a snapshot
taken earlier and stored elsewhere.  The kernel anchors at boot and after
every gateway audit append, and ``Kernel.status`` reports the anchored
check, so the anchor is actually used rather than decorative.
"""
from __future__ import annotations
import hashlib, json, math, os, time
from dataclasses import dataclass, field, asdict
from .categories import canonical_json, require_finite
from .errors import AuditError, ValidationError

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

def _entry_from_dict(obj) -> AuditEntry:
    if not isinstance(obj, dict):
        raise AuditError("audit entry is not an object")
    try:
        e = AuditEntry(index=obj["index"], timestamp=obj["timestamp"],
                       event=obj["event"], actor=obj["actor"],
                       detail=obj["detail"], prev_hash=obj["prev_hash"],
                       entry_hash=obj["entry_hash"])
    except (KeyError, TypeError) as exc:
        raise AuditError(f"malformed audit entry: {exc}") from exc
    if isinstance(e.index, bool) or not isinstance(e.index, int) or e.index < 0:
        raise AuditError("audit entry index invalid")
    if not isinstance(e.timestamp, (int, float)) or isinstance(e.timestamp, bool) \
            or not math.isfinite(float(e.timestamp)):
        raise AuditError("audit entry timestamp not finite")
    if not isinstance(e.detail, dict) or not isinstance(e.event, str) \
            or not isinstance(e.actor, str) or not isinstance(e.prev_hash, str) \
            or not isinstance(e.entry_hash, str):
        raise AuditError("audit entry field types invalid")
    return e

class AuditChain:
    def __init__(self):
        self.entries: list[AuditEntry] = []
    @property
    def head_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS
    def append(self, event: str, actor: str, detail: dict | None = None,
               timestamp: float | None = None) -> AuditEntry:
        try:
            ts = time.time() if timestamp is None else require_finite(timestamp, "timestamp")
        except ValidationError as e:
            raise AuditError(str(e)) from e
        e = AuditEntry(len(self.entries), ts, event, actor, detail or {},
                       self.head_hash)
        try:
            e.entry_hash = e.compute_hash()
        except (ValueError, TypeError) as exc:
            # e.g. NaN in detail: refuse rather than chain a poisoned entry.
            raise AuditError(f"audit detail not canonically encodable: {exc}") from exc
        self.entries.append(e)
        return e
    def verify(self, expected_head: str | None = None,
               expected_length: int | None = None) -> tuple[bool, str]:
        """Internal consistency, plus rooted checks when expectations given.

        Without ``expected_head``/``expected_length`` a True result means
        only "internally consistent", never "complete / untruncated".
        """
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if e.index != i: return False, f"index gap at {i} (deletion?)"
            if e.prev_hash != prev: return False, f"prev_hash break at {i}"
            try:
                digest = e.compute_hash()
            except (ValueError, TypeError):
                return False, f"unhashable entry at {i}"
            if e.entry_hash != digest: return False, f"hash mismatch at {i} (replacement?)"
            prev = e.entry_hash
        if expected_length is not None and len(self.entries) != expected_length:
            return False, (f"length {len(self.entries)} != expected "
                           f"{expected_length} (truncation/extension?)")
        if expected_head is not None and self.head_hash != expected_head:
            return False, "head hash != expected head (rollback/replacement?)"
        return True, "ok"
    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(asdict(e), sort_keys=True, allow_nan=False)
                         for e in self.entries)
    @classmethod
    def from_jsonl(cls, text: str, expected_head: str | None = None,
                   expected_length: int | None = None) -> "AuditChain":
        """Parse *and verify*; a tampered/truncated text raises AuditError."""
        c = cls()
        for line in text.splitlines():
            if line.strip():
                try:
                    obj = json.loads(line)
                except ValueError as exc:
                    raise AuditError(f"audit line is not JSON: {exc}") from exc
                c.entries.append(_entry_from_dict(obj))
        ok, why = c.verify(expected_head=expected_head,
                           expected_length=expected_length)
        if not ok:
            raise AuditError(f"audit chain verification failed on load: {why}")
        return c

@dataclass
class ExternalAnchor:
    """Snapshot stored outside the chain's own storage."""
    path: str | None = None
    _snapshot: dict | None = field(default=None, repr=False)
    def anchor(self, chain: AuditChain) -> dict:
        ok, why = chain.verify()
        if not ok:
            raise AuditError(f"refusing to anchor an invalid chain: {why}")
        snap = {"length": len(chain.entries), "head_hash": chain.head_hash,
                "anchored_at": time.time()}
        self._snapshot = snap
        if self.path:
            parent = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(parent, exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f: json.dump(snap, f)
            os.replace(tmp, self.path)
        return snap
    def load(self) -> dict | None:
        if self.path and os.path.exists(self.path):
            with open(self.path) as f:
                snap = json.load(f)
        else:
            snap = self._snapshot
        if snap is None:
            return None
        if not isinstance(snap, dict) \
                or not isinstance(snap.get("length"), int) \
                or isinstance(snap.get("length"), bool) \
                or snap["length"] < 0 \
                or not isinstance(snap.get("head_hash"), str):
            raise AuditError("anchor snapshot malformed (fail closed)")
        return snap
    def verify_against(self, chain: AuditChain) -> tuple[bool, str]:
        try:
            snap = self.load()
        except (AuditError, ValueError, OSError) as e:
            return False, f"anchor unreadable (fail closed): {e}"
        if snap is None:
            return False, "no anchor snapshot (fail closed)"
        ok, why = chain.verify()
        if not ok: return False, why
        if len(chain.entries) < snap["length"]:
            return False, "chain shorter than anchor (truncation/rollback/deletion)"
        if snap["length"] > 0 and chain.entries[snap["length"]-1].entry_hash != snap["head_hash"]:
            return False, "anchored head mismatch (replacement/rollback)"
        if snap["length"] == 0 and snap["head_hash"] != GENESIS:
            return False, "anchored genesis mismatch"
        return True, "ok"
