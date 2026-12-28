"""AuditChain (hash chain) + ExternalAnchor.

The chain detects modification/replacement of any entry. The external anchor
(a separately stored {length, head_hash} snapshot, e.g. on another medium)
additionally detects truncation/rollback and deletion of the tail, which a
bare chain cannot. Anchoring here is a local file abstraction; production
anchoring (transparency log / WORM) is documented as a gap, not claimed.

Keyed anchor (reaudit R3-1): when a key is configured the anchor snapshot
carries an HMAC-SHA256 over its canonical body, keyed by a secret held
OUTSIDE the state directory (kernel.py resolves/generates it in a separate
config directory, mode 600).  Rewriting the anchor file beside the state
DB -- the R3-1 tail-erasure attack -- then fails verification at boot,
because the forger does not hold the key.  Restoring an older consistent
copy of DB + anchor together (reaudit R4-1) is refused by the keyed
high-water mark kernel.py keeps beside the anchor key, outside the state
directory, advancing on every durable save.  Honest limits: a disk writer
who ALSO obtains the anchor key defeats this, and deleting state + mark +
key together is a new deployment / owner decision; external
KMS/transparency log/WORM is an owner decision, not claimed here.

Honesty about roots (K-10/K-22): ``verify()`` with no expected head/length
checks only internal consistency — a truncated or wholly forged chain is
internally consistent.  Full verification is ``verify(expected_head=...,
expected_length=...)`` or ``ExternalAnchor.verify_against`` with a snapshot
taken earlier and stored elsewhere.  The kernel anchors at boot and after
every gateway audit append, and ``Kernel.status`` reports the anchored
check, so the anchor is actually used rather than decorative.
"""
from __future__ import annotations
import hashlib, hmac, json, math, os, threading, time
from dataclasses import dataclass, field, asdict
from .categories import (canonical_json, canonical_json_legacy,
                         require_finite)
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

    def compute_hash_legacy(self) -> str:
        body = {"index": self.index, "timestamp": self.timestamp,
                "event": self.event, "actor": self.actor,
                "detail": self.detail, "prev_hash": self.prev_hash}
        return hashlib.sha256(
            canonical_json_legacy(body)).hexdigest()

    def hash_matches(self) -> bool:
        # Ed.7 R-04 migration: pre-JCS entries hashed integral
        # floats as 1.0; accept either hash on verify, write JCS.
        return self.entry_hash in (self.compute_hash(),
                                   self.compute_hash_legacy())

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
    """Hash chain; appends are lock-serialised (C-01: concurrent
    gateway threads must never mint two entries with one index).

    Retention (M-06): entries are retained in memory for the life of
    the process -- pruning would break index/head verification.
    In durable mode every entry is also persisted incrementally to
    SQLite (store.GatewayStateStore) and anchored on disk, so the
    in-memory list is a cache of the durable chain, not the only
    copy; its size is reported in Kernel.status() (audit_entries).
    Decision/evidence/learning records, which carry no chain
    invariant, are capped instead (learning.py, gateway.py)."""
    def __init__(self):
        self.entries: list[AuditEntry] = []
        self._lock = threading.RLock()
        # Optional kernel hook: called (outside the chain lock) after
        # each append so durable mode persists entry+snapshot+anchor
        # before the operation that audited returns (C-02).
        self.on_append = None
    @property
    def head_hash(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS
    def append(self, event: str, actor: str, detail: dict | None = None,
               timestamp: float | None = None) -> AuditEntry:
        try:
            ts = time.time() if timestamp is None else require_finite(timestamp, "timestamp")
        except ValidationError as e:
            raise AuditError(str(e)) from e
        with self._lock:
            e = AuditEntry(len(self.entries), ts, event, actor,
                           detail or {}, self.head_hash)
            try:
                e.entry_hash = e.compute_hash()
            except (ValueError, TypeError) as exc:
                # e.g. NaN in detail: refuse rather than chain a
                # poisoned entry.
                raise AuditError(
                    f"audit detail not canonically encodable: {exc}"
                ) from exc
            self.entries.append(e)
        if self.on_append is not None:
            self.on_append(e)
        return e
    def verify(self, expected_head: str | None = None,
               expected_length: int | None = None) -> tuple[bool, str]:
        """Internal consistency, plus rooted checks when expectations given.

        Without ``expected_head``/``expected_length`` a True result means
        only "internally consistent", never "complete / untruncated".
        """
        entries = list(self.entries)  # snapshot: appends may race
        prev = GENESIS
        for i, e in enumerate(entries):
            if e.index != i: return False, f"index gap at {i} (deletion?)"
            if e.prev_hash != prev: return False, f"prev_hash break at {i}"
            try:
                matched = e.hash_matches()
            except (ValueError, TypeError):
                return False, f"unhashable entry at {i}"
            if not matched: return False, f"hash mismatch at {i} (replacement?)"
            prev = e.entry_hash
        if expected_length is not None and len(entries) != expected_length:
            return False, (f"length {len(entries)} != expected "
                           f"{expected_length} (truncation/extension?)")
        head = entries[-1].entry_hash if entries else GENESIS
        if expected_head is not None and head != expected_head:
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
    """Snapshot stored outside the chain's own storage.

    ``extra_provider`` (wired by Kernel in durable mode) contributes
    extra fields merged into every snapshot -- the security-state
    digest and deployment_id -- so the on-disk anchor beside the
    state file binds the snapshot as well as the chain head
    (C-02/C-05/H-12).

    ``key`` (R3-1): HMAC key held outside the state directory.
    Snapshots written with a key carry ``hmac_sha256``; loading one
    with a key configured REQUIRES a valid HMAC -- an unsigned or
    re-written anchor is refused, never silently re-anchored.
    ``allow_unsigned_legacy`` is the explicit one-time owner
    migration for pre-R3 unsigned anchors (kernel gates it behind
    an env opt-in and announces it); it never applies when an HMAC
    is present but invalid."""
    path: str | None = None
    key: bytes | None = field(default=None, repr=False)
    key_source: str | None = None
    allow_unsigned_legacy: bool = False
    _snapshot: dict | None = field(default=None, repr=False)
    extra_provider = None
    _lock = threading.RLock()
    def _sign(self, snap: dict) -> dict:
        if self.key:
            body = {k: v for k, v in snap.items()
                    if k != "hmac_sha256"}
            body["anchor_auth"] = "hmac-sha256"
            snap = dict(body)
            snap["hmac_sha256"] = hmac.new(
                self.key, canonical_json(body),
                hashlib.sha256).hexdigest()
        return snap
    def _verify_auth(self, snap: dict) -> None:
        mac = snap.get("hmac_sha256")
        if self.key:
            if not isinstance(mac, str) or not mac:
                if self.allow_unsigned_legacy:
                    return
                raise AuditError(
                    "anchor snapshot is unsigned but an anchor key "
                    "is configured; refusing a re-written/legacy "
                    "anchor (R3-1) -- restore the signed anchor, or "
                    "migrate explicitly after manual verification "
                    "(UAOXXX_ANCHOR_MIGRATE_UNSIGNED=1)")
            body = {k: v for k, v in snap.items()
                    if k != "hmac_sha256"}
            expected = hmac.new(self.key, canonical_json(body),
                                hashlib.sha256).hexdigest()
            legacy = hmac.new(self.key, canonical_json_legacy(body),
                              hashlib.sha256).hexdigest()
            if not (hmac.compare_digest(mac, expected)
                    or hmac.compare_digest(mac, legacy)):
                raise AuditError(
                    "anchor HMAC verification failed; anchor was "
                    "re-written without the anchor key (R3-1, "
                    "fail closed)")
        elif mac is not None:
            raise AuditError(
                "anchor snapshot is HMAC-authenticated but no "
                "anchor key is configured to verify it (R3-1, "
                "fail closed)")
    def anchor(self, chain: AuditChain) -> dict:
        # Fast path: a previous snapshot already verified the prefix;
        # verify only the tail past it (anchoring after every gateway
        # audit append must not be O(n^2) hashing, C-01 load test).
        # Any doubt falls back to full verification.
        ok, why = False, "no prior snapshot"
        try:
            prior = self.load()
        except (AuditError, ValueError, OSError):
            if self.path and os.path.exists(self.path):
                # R3-1: an existing anchor that does not verify
                # (forged/unsigned/malformed) is never silently
                # overwritten by re-anchoring the live chain.
                raise
            prior = None
        entries = list(chain.entries)
        if prior is not None and (
                len(entries) < prior["length"] or
                (prior["length"] > 0 and
                 entries[prior["length"] - 1].entry_hash !=
                 prior["head_hash"])):
            raise AuditError(
                "refusing to re-anchor a chain that rolls back the "
                "anchored prefix (truncation/replacement, R3-1)")
        if prior is not None and 0 < prior["length"] <= len(entries) \
                and entries[prior["length"] - 1].entry_hash == \
                prior["head_hash"]:
            ok, why = True, "ok"
            prev = prior["head_hash"]
            for i in range(prior["length"], len(entries)):
                e = entries[i]
                if e.index != i or e.prev_hash != prev \
                        or not e.hash_matches():
                    ok, why = False, f"tail break at {i}"
                    break
                prev = e.entry_hash
        if not ok:
            ok, why = chain.verify()
        if not ok:
            raise AuditError(f"refusing to anchor an invalid chain: {why}")
        snap = {"length": len(chain.entries), "head_hash": chain.head_hash,
                "anchored_at": time.time()}
        if self.extra_provider is not None:
            extra = self.extra_provider()
            if isinstance(extra, dict):
                snap.update(extra)
        snap = self._sign(snap)
        with self._lock:
            self._snapshot = snap
            if self.path:
                parent = os.path.dirname(os.path.abspath(self.path))
                if not os.path.isdir(parent):
                    os.makedirs(parent, mode=0o700, exist_ok=True)
                tmp = f"{self.path}.{threading.get_ident()}.tmp"
                # F-38: anchor snapshot is 0600 like the state DB,
                # never umask-default 0644.
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT |
                             os.O_TRUNC, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w") as f:
                        json.dump(snap, f)
                except BaseException:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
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
        self._verify_auth(snap)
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
