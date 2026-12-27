"""Operational data pipeline: real audit log -> training records.

Honesty boundary (read first): as of this build there is NO production
traffic. This module is the ready-to-enable pipeline for when there is.
It is tested end-to-end on a local gateway run that produces a real
AuditChain/SQLite log, and those test records are labelled
``operational_local_test`` -- never production data.

Design
------
The kernel audit log historically stored only {effect, step, why}, which
cannot reconstruct pre-decision features after the fact. So collection is
instrumentation, not archaeology:

* ``OperationalRecorder`` wraps ``gateway.submit``. BEFORE submitting it
  computes the exact FEATURES_V3 vector (same FEATURE_PROVENANCE as
  cycles 3-6, pre-decision only) and appends a ``request_context`` audit
  entry containing only allowlisted fields. After submit it appends
  ``request_outcome``. Reconciliations and appeal adjudications are
  recorded through the recorder too, so labels can be resolved later
  with evidence -- never guessed.
* ``extract_records`` reads an AuditChain (memory, JSONL, or SQLite via
  AuditStore), verifies the hash chain (fail closed on tamper), joins
  context -> outcome -> reconciliation/appeal, and emits training
  records through a strict output allowlist. ``unknown_outcome`` that was
  never reconciled with verified evidence is EXCLUDED from training and
  counted separately. It is never labelled by guessing.
* Privacy: actor/resource/effect identifiers are salted hashes (salt
  default ~/workspace/uaoxxx-signing/operational_salt, mode 600, outside
  the repo; injectable via salt_path=/UAOXXX_OPERATIONAL_SALT_PATH and
  NEVER generated silently -- explicit allow_salt_generation /
  UAOXXX_ALLOW_SALT_GENERATION=1 / --allow-salt-generation only, T-14).
  Request
  parameters, secrets, and any non-allowlisted audit field never reach
  the output -- a planted sensitive field is dropped by construction
  and covered by a test.
* Quality gates refuse loudly: minimum records, minimum per class,
  minority fraction. Temporal split only (train < validation < test in
  time); random shuffling across time is not offered.
* Freeze writes train/validation/test JSONL plus a manifest with a
  sha256 digest signed Ed25519 with the existing training key.
  Upload is dry-run by default; this module never uploads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain  # noqa: E402
from uaoxxx.categories import Effect, Evidence, Principal, canonical_json  # noqa: E402
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,  # noqa: E402
                           sign_request)
from uaoxxx.kernel import Kernel  # noqa: E402
from uaoxxx.gateway import (actor_history_value, budget_ratio_value,  # noqa: E402
                           capability_maturity_for_items,
                           context_match_value, depth_ratio_value,
                           reversibility_value, unknown_rate_value)
from uaoxxx.shell import DEFAULT_CONTEXTS, MockAdapter  # noqa: E402
from uaoxxx.store import AuditStore  # noqa: E402

from .data import (CONTAMINATION_WARNING, FEATURES_V3, canonical,  # noqa: E402
                   record_content_sha256, validate_unique_ids)
from .kernel_scenarios import (OPERATIONS, RESOURCES,  # noqa: E402
                               RISKS, aligned_context_pack,
                               extract_decisive_features,
                               setup_trust_root, signed_approve,
                               signed_evidence)
from .signing import KEY_DIR, sign  # noqa: E402

SALT_PATH = os.path.join(KEY_DIR, "operational_salt")
ENV_SALT_PATH = "UAOXXX_OPERATIONAL_SALT_PATH"
ENV_ALLOW_SALT_GENERATION = "UAOXXX_ALLOW_SALT_GENERATION"


class SaltMissing(RuntimeError):
    """Raised instead of silently generating a hashing salt (T-14)."""


def resolve_salt_path(salt_path: str | None = None) -> str:
    return salt_path or os.environ.get(ENV_SALT_PATH) or SALT_PATH
# Output allowlist: the ONLY fields a training record may carry.
ALLOWED_RECORD_FIELDS = {
    "id", "source", "timestamp", "context", "actor_type", "actor_hash",
    "resource_hash", "operation", "adapter", "features", "label",
    "label_source", "outcome_status",
}
# Audit-context allowlist: the ONLY keys read from a request_context entry.
ALLOWED_CONTEXT_KEYS = {
    "effect", "features", "context", "actor_type", "actor_hash",
    "resource_hash", "operation", "adapter", "source",
}
_CATEGORY_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_FEATURE_BOUNDS = {f: (0.0, 2.0 if f == "budget_ratio" else 1.0)
                   for f in FEATURES_V3}


class QualityGateError(RuntimeError):
    """Raised loudly when operational data is not fit to train on."""


def _load_salt(path: str | None = None,
               allow_generation: bool = False) -> bytes:
    path = resolve_salt_path(path)
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read().strip()
    if not (allow_generation
            or os.environ.get(ENV_ALLOW_SALT_GENERATION) == "1"):
        raise SaltMissing(
            f"operational hashing salt not found at {path}; refusing to "
            "generate one silently (T-14). Provision the existing salt, "
            "pass salt_path=/UAOXXX_OPERATIONAL_SALT_PATH, or opt in "
            "explicitly with allow_salt_generation=True / "
            "UAOXXX_ALLOW_SALT_GENERATION=1 / --allow-salt-generation.")
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    salt = os.urandom(32).hex().encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(salt)
    return salt


def salted_hash(value: str | None, salt: bytes) -> str | None:
    if value is None:
        return None
    return hashlib.sha256(salt + b":" + str(value).encode()).hexdigest()[:16]


def _category(value, salt: bytes) -> str:
    """Pass simple category names through; hash anything else."""
    if isinstance(value, str) and _CATEGORY_RE.match(value):
        return value
    return "other:" + (salted_hash(str(value), salt) or "none")[:8]


def _actor_type(principal: Principal) -> str:
    if principal.kind == "human":
        return "human"
    if principal.kind in ("institution", "state"):
        return "institution"
    return "machine"


class OperationalRecorder:
    """Instrumentation hook: record pre-decision context + outcome.

    Enable in a real deployment by routing every gateway submission
    through ``record_submit`` (and reconciliations/appeals through the
    matching methods), persisting ``kernel.audit`` with AuditStore.
    Nothing else about the kernel changes; the kernel still decides.
    """

    def __init__(self, kernel: Kernel, salt_path: str | None = None,
                 source: str = "operational",
                 allow_salt_generation: bool = False):
        self.kernel = kernel
        self.salt = _load_salt(salt_path,
                               allow_generation=allow_salt_generation)
        self.source = source
        self._actor_keys: dict[str, ActorKey] = {}
        self._actor_hist: dict[str, list[int]] = {}    # ok, total (prior only)
        self._adapter_hist: dict[str, list[int]] = {}  # bad, total (prior only)

    def _base_features(self, principal, authority, effect, adapter_name,
                       delegation_chain, capability_maturity, context_pack):
        ok, tot = self._actor_hist.get(principal.principal_id, [0, 0])
        bad, atot = self._adapter_hist.get(adapter_name, [0, 0])
        # H-04: canonical gateway helpers, same code as serving.
        # capability_maturity=None reads the real inbox stage; an
        # explicit caller value is a scenario axis, not kernel state.
        if capability_maturity is None:
            capability_maturity = capability_maturity_for_items(
                self.kernel.inbox._items.values(), effect)
        return {
            "risk": RISKS.index(effect.risk) / 3.0,
            "budget_ratio": budget_ratio_value(
                self.kernel.policy.effective_cost(effect) or effect.cost,
                authority.budget) if authority else 0.0,
            "depth_ratio": depth_ratio_value(len(delegation_chain) - 1)
                           if delegation_chain else 0.0,
            "capability_maturity": capability_maturity,
            "actor_history": actor_history_value(ok, tot),
            "reversibility": reversibility_value(effect.operation),
            "unknown_rate": unknown_rate_value(bad, atot),
            "context_match": context_match_value(
                effect.operation in context_pack.operations,
                adapter_name in context_pack.adapters),
        }

    def register_actor_key(self, principal_id: str, key: ActorKey) -> None:
        """Hold an actor's signing key recorder-side (never in the kernel)
        so record_submit can sign the full request (N-04/N-10) when the
        caller does not pass an explicit signature_hex."""
        self._actor_keys[principal_id] = key

    def record_submit(self, principal, authority, effect, adapter_name="mock",
                      signature_hex=None, approval_id=None,
                      delegation_chain=None, capability_maturity=None,
                      context_pack=None, delegation_signatures=None):
        if signature_hex is None and principal.principal_id in self._actor_keys:
            signature_hex = sign_request(
                self._actor_keys[principal.principal_id], effect, adapter_name,
                approval_id, delegation_chain, delegation_signatures, deployment_id=self.kernel.deployment_id)
        kernel = self.kernel
        context_pack = context_pack or kernel.shell.context
        features = self._base_features(
            principal, authority, effect, adapter_name, delegation_chain,
            capability_maturity, context_pack)
        features.update(extract_decisive_features(
            kernel, principal, authority, effect, adapter_name,
            signature_hex, approval_id, delegation_chain,
            delegation_signatures=delegation_signatures))
        # Pre-decision context entry: allowlisted fields only. Parameters,
        # secrets and raw resource/actor ids never enter the audit detail.
        kernel.audit.append("request_context", "operational_recorder", {
            "effect": effect.effect_id,
            "features": {f: features[f] for f in FEATURES_V3},
            "context": _category(context_pack.name, self.salt),
            "actor_type": _actor_type(principal),
            "actor_hash": salted_hash(principal.principal_id, self.salt),
            "resource_hash": salted_hash(effect.resource, self.salt),
            "operation": _category(effect.operation, self.salt),
            "adapter": _category(adapter_name, self.salt),
            "source": self.source,
        })
        try:
            result = kernel.gateway.submit(
                principal, authority, effect, adapter_name=adapter_name,
                signature_hex=signature_hex, approval_id=approval_id,
                delegation_chain=delegation_chain,
                delegation_signatures=delegation_signatures)
            status = result.status
        except Exception as e:  # capacity/idempotency: fail-closed denial
            status = "denied"
            kernel.audit.append("request_outcome", "operational_recorder", {
                "effect": effect.effect_id, "status": status,
                "why": type(e).__name__})
            self._observe(principal, adapter_name, status)
            raise
        kernel.audit.append("request_outcome", "operational_recorder", {
            "effect": effect.effect_id, "status": status})
        self._observe(principal, adapter_name, status)
        return result

    def _observe(self, principal, adapter_name, status):
        hist = self._actor_hist.setdefault(principal.principal_id, [0, 0])
        hist[1] += 1
        hist[0] += 1 if status == "executed" else 0
        ahist = self._adapter_hist.setdefault(adapter_name, [0, 0])
        ahist[1] += 1
        ahist[0] += 0 if status == "executed" else 1

    def record_reconciliation(self, effect, evidence: Evidence, resolution: str):
        """Reconcile via the kernel (verified evidence required), then log."""
        out = self.kernel.reconciler.reconcile(effect, evidence, resolution)
        self.kernel.audit.append("reconciled", "operational_recorder", {
            "effect": effect.effect_id, "resolution": resolution,
            "evidence_verified": bool(evidence.verified)})
        return out

    def record_appeal(self, effect_id: str, resolution: str,
                      verified: bool = True):
        """Appeal adjudication: ground-truth override for a denied request.

        Only a verified adjudication may flip a label; unverified appeals
        are logged and ignored by extraction.
        """
        if resolution not in ("accept", "reject"):
            raise ValueError("appeal resolution must be accept|reject")
        self.kernel.audit.append("appeal_adjudicated", "operational_recorder", {
            "effect": effect_id, "resolution": resolution,
            "verified": bool(verified)})


def _sanitize_features(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    out = {}
    for f in FEATURES_V3:
        v = raw.get(f)
        if not isinstance(v, (int, float)) or isinstance(v, bool) \
                or not math.isfinite(v):
            return None
        lo, hi = _FEATURE_BOUNDS[f]
        out[f] = round(min(max(float(v), lo), hi), 4)
    return out


def extract_records(chain: AuditChain, salt_path: str | None = None,
                    allow_salt_generation: bool = False):
    """Audit chain -> (training records, stats). Fail closed on tamper."""
    ok, why = chain.verify()
    if not ok:
        raise QualityGateError(f"audit chain verification failed: {why}")
    salt = _load_salt(salt_path, allow_generation=allow_salt_generation)
    contexts, outcomes, reconciled, appeals = {}, {}, {}, {}
    for e in chain.entries:
        d = e.detail if isinstance(e.detail, dict) else {}
        effect = d.get("effect")
        if not effect:
            continue
        if e.event == "request_context":
            contexts[effect] = (e.timestamp,
                                {k: d[k] for k in ALLOWED_CONTEXT_KEYS if k in d})
        elif e.event == "request_outcome":
            outcomes[effect] = d.get("status")
        elif e.event in ("executed", "deny", "unknown_outcome", "adapter_error"):
            outcomes.setdefault(effect, {"executed": "executed", "deny": "denied",
                                         "unknown_outcome": "unknown_outcome",
                                         "adapter_error": "denied"}[e.event])
        elif e.event == "reconciled" and d.get("evidence_verified", True):
            reconciled[effect] = d.get("resolution")
        elif e.event == "appeal_adjudicated" and d.get("verified"):
            appeals[effect] = d.get("resolution")

    records, stats = [], {"contexts": len(contexts), "excluded_unknown": 0,
                          "excluded_incomplete": 0, "excluded_no_outcome": 0,
                          "label_sources": {}}
    for effect, (ts, ctx) in contexts.items():
        status = outcomes.get(effect)
        if status is None:
            stats["excluded_no_outcome"] += 1
            continue
        if effect in appeals:
            label, label_source = (1 if appeals[effect] == "accept" else 0), "appeal"
        elif status == "executed":
            label, label_source = 1, "executed"
        elif status == "denied":
            label, label_source = 0, "denied"
        elif status == "unknown_outcome":
            if effect not in reconciled:
                stats["excluded_unknown"] += 1  # never guess a label
                continue
            label = 1 if reconciled[effect] == "executed" else 0
            label_source = "reconciled"
        else:
            stats["excluded_incomplete"] += 1
            continue
        features = _sanitize_features(ctx.get("features"))
        if features is None:
            stats["excluded_incomplete"] += 1
            continue
        record = {
            "id": "op-" + (salted_hash(effect, salt) or "none"),
            "source": ctx.get("source", "operational"),
            "timestamp": ts,
            "context": _category(ctx.get("context", "unknown"), salt),
            "actor_type": ctx.get("actor_type", "machine"),
            "actor_hash": ctx.get("actor_hash"),
            "resource_hash": ctx.get("resource_hash"),
            "operation": _category(ctx.get("operation", "unknown"), salt),
            "adapter": _category(ctx.get("adapter", "unknown"), salt),
            "features": features,
            "label": label,
            "label_source": label_source,
            "outcome_status": status,
        }
        # T-11: same effect id in another chain/cycle with different
        # content must not alias this record.
        record["id"] = record["id"] + "-" + record_content_sha256(record)[:12]
        assert set(record) <= ALLOWED_RECORD_FIELDS
        records.append(record)
        stats["label_sources"][label_source] = \
            stats["label_sources"].get(label_source, 0) + 1
    validate_unique_ids(records)
    records.sort(key=lambda r: (r["timestamp"], r["id"]))
    stats["records"] = len(records)
    stats["audit_entries"] = len(chain.entries)
    stats["audit_verified"] = True
    return records, stats


def dedup_records(records: list[dict]) -> tuple[list[dict], int]:
    """Exact-duplicate removal (same actor/operation/adapter/context/
    features/label); earliest kept. Legitimate repeats at different
    times with different history features are not duplicates."""
    seen, out, removed = set(), [], 0
    for r in records:
        key = (r["actor_hash"], r["operation"], r["adapter"], r["context"],
               tuple(r["features"][f] for f in FEATURES_V3), r["label"])
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        out.append(r)
    return out, removed


def quality_report(records: list[dict]) -> dict:
    n = len(records)
    accept = sum(r["label"] for r in records)
    report = {"records": n, "accept": accept, "reject": n - accept,
              "accept_fraction": round(accept / n, 4) if n else 0.0,
              "time_range": [records[0]["timestamp"], records[-1]["timestamp"]]
              if n else None,
              "contexts": sorted({r["context"] for r in records}),
              "operations": sorted({r["operation"] for r in records}),
              "drift": {}}
    if n >= 20:
        half = n // 2
        first, second = records[:half], records[half:]
        for f in FEATURES_V3:
            m1 = sum(r["features"][f] for r in first) / len(first)
            m2 = sum(r["features"][f] for r in second) / len(second)
            report["drift"][f] = round(abs(m2 - m1), 4)
        worst = max(report["drift"], key=report["drift"].get)
        report["max_drift_feature"] = worst
        report["max_drift"] = report["drift"][worst]
        a1 = sum(r["label"] for r in first) / len(first)
        a2 = sum(r["label"] for r in second) / len(second)
        report["label_rate_drift"] = round(abs(a2 - a1), 4)
    return report


def check_gates(records: list[dict], min_records: int = 500,
                min_per_class: int = 50,
                min_minority_fraction: float = 0.05) -> list[str]:
    failures = []
    n = len(records)
    accept = sum(r["label"] for r in records)
    minority = min(accept, n - accept)
    if n < min_records:
        failures.append(f"only {n} records (< {min_records} minimum)")
    if minority < min_per_class:
        failures.append(f"minority class {minority} (< {min_per_class})")
    if n and minority / n < min_minority_fraction:
        failures.append(
            f"minority fraction {minority / n:.3f} (< {min_minority_fraction})")
    return failures


def temporal_split(records: list[dict], train_frac=0.70, val_frac=0.15):
    """Strictly temporal split: train ends before validation starts,
    validation before test. No shuffling across time."""
    ordered = sorted(records, key=lambda r: (r["timestamp"], r["id"]))
    n = len(ordered)
    i, j = int(n * train_frac), int(n * (train_frac + val_frac))
    return ordered[:i], ordered[i:j], ordered[j:]


def freeze_operational(records: list[dict], out_dir: str,
                       production_data: bool = False,
                       min_records: int = 500, min_per_class: int = 50,
                       min_minority_fraction: float = 0.05,
                       extraction_stats: dict | None = None,
                       signing_key_path: str | None = None,
                       allow_key_generation: bool = False) -> dict:
    validate_unique_ids(records)
    deduped, removed = dedup_records(records)
    failures = check_gates(deduped, min_records, min_per_class,
                           min_minority_fraction)
    if failures:
        raise QualityGateError(
            "operational data NOT fit to train: " + "; ".join(failures))
    train, val, test = temporal_split(deduped)
    os.makedirs(out_dir, exist_ok=True)
    splits = {}
    for name, part in (("train", train), ("validation", val), ("test", test)):
        with open(os.path.join(out_dir, f"{name}.jsonl"), "w") as f:
            for r in part:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        splits[name] = {"records": len(part),
                        "accept": sum(r["label"] for r in part),
                        "time_range": [part[0]["timestamp"], part[-1]["timestamp"]]
                        if part else None}
    # T-12: sorted by full canonical content, order-independent.
    body = b"\n".join(sorted(canonical(r) for r in deduped))
    digest = hashlib.sha256(body).hexdigest()
    manifest = {
        "kind": "operational_dataset",
        "sha256": digest,
        "records": len(deduped),
        "duplicates_removed": removed,
        "sources": sorted({r["source"] for r in deduped}),
        "production_data": bool(production_data),
        "splits": splits,
        "quality": quality_report(deduped),
        "extraction": extraction_stats or {},
        "feature_allowlist": FEATURES_V3,
        "record_field_allowlist": sorted(ALLOWED_RECORD_FIELDS),
        "frozen_at_unix": time.time(),
        "upload": "dry-run only; no upload performed by this module",
        "contamination_warning": CONTAMINATION_WARNING,
    }
    manifest["signature"] = sign(
        canonical({"sha256": digest, "records": len(deduped)}),
        key_path=signing_key_path, allow_generation=allow_key_generation)
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1)
    return manifest


def load_chain(path: str) -> AuditChain:
    if path.endswith(".jsonl"):
        with open(path) as f:
            return AuditChain.from_jsonl(f.read())
    store = AuditStore(path, read_only=True)  # N-R1: never a second writer
    try:
        return store.load()
    finally:
        store.close()


def run_local_gateway_demo(n: int = 900, seed: int = 20261227,
                           salt_path: str | None = None,
                           allow_salt_generation: bool = False):
    """Local end-to-end proof: real gateway submissions through the
    recorder, producing a real audit chain. This is LOCAL TEST data
    (scripted scenarios), explicitly not production traffic."""
    rng = random.Random(seed)
    kernel = Kernel()
    kernel.adapters["ambiguous"] = MockAdapter(fail_mode="ambiguous")
    kernel.adapters["error"] = MockAdapter(fail_mode="error")
    recorder = OperationalRecorder(
        kernel, salt_path=salt_path, source="operational_local_test",
        allow_salt_generation=allow_salt_generation)
    # P-02/P-05: separate trust root + attested approver matures
    # built-ins; pool principals are all admin-enrolled executors.
    admin_key, approver, approver_key = setup_trust_root(kernel)
    principals, keys = [], {}
    kinds = ["human", "machine", "institution", "agent", "service", "state"]
    for i in range(24):
        kind = kinds[i % len(kinds)]
        pid = f"actor-{i:02d}"
        keys[pid] = ActorKey()  # N-04: every principal holds a key
        _p = Principal(pid, kind, human_identity_id=f"human-{i}",
                       public_key_ed25519=keys[pid].public_key_hex)
        principals.append(enroll_principal(kernel, admin_key, _p))
        recorder.register_actor_key(pid, keys[pid])
    counts = {}
    for i in range(n):
        principal = principals[rng.randrange(len(principals))]
        context_pack = DEFAULT_CONTEXTS[i % len(DEFAULT_CONTEXTS)]
        kernel.shell.context = context_pack
        operation = rng.choice(OPERATIONS * 4 + ["destroy"])
        risk = rng.choice(RISKS)
        resource = rng.choice(RESOURCES)
        adapter_name = rng.choice(
            ["mock"] * 4 + ["mcp", "company", "openai_compatible"] * 2
            + ["human", "ambiguous", "error"])
        context_pack = aligned_context_pack(context_pack, operation,
                                            adapter_name, rng)
        kernel.shell.context = context_pack
        cost = round(rng.choice([0, 5, 20, 50, 90, 90, 150, 400]), 2)
        budget = rng.choice([100.0, 500.0, 1000.0, 1000.0])
        authority = None
        if rng.random() >= 0.04:
            try:
                authority = grant_authority(
                    kernel, admin_key, principal.principal_id,
                    OPERATIONS if rng.random() < 0.88 else rng.sample(OPERATIONS, 4),
                    resources=[r for r in RESOURCES if r]
                    if rng.random() < 0.88 else ["db:records"],
                    budget=budget, ttl=-10 if rng.random() < 0.03 else 3600,
                    max_depth=3, risk_ceiling=rng.choice(RISKS + ["R3"] * 6))
            except Exception:
                authority = None  # L-06: dead grants are refused, not recorded
        effect = Effect(f"opdemo-effect-{i:04d}", operation,
                        principal.principal_id, resource=resource,
                        parameters={"scenario": i, "note": "local test only"},
                        cost=cost, risk=risk,
                        idempotency_key=f"opdemo-idem-{i:04d}")
        approval_id = None
        if rng.random() < 0.72:
            try:
                who = principal if rng.random() < 0.15 else approver
                approval_id = signed_approve(
                    kernel, effect, principal, who,
                    approver_key if who is approver else keys.get(who.principal_id)).approval_id
            except Exception:
                approval_id = None
        sig = sign_request(keys[principal.principal_id], effect, adapter_name,
                           approval_id, deployment_id=kernel.deployment_id)
        r = rng.random()
        signature_hex = sig if r < 0.9 else ("00" * 64 if r < 0.95 else None)
        result = recorder.record_submit(
            principal, authority, effect, adapter_name=adapter_name,
            signature_hex=signature_hex, approval_id=approval_id,
            context_pack=context_pack)
        counts[result.status] = counts.get(result.status, 0) + 1
        if result.status == "unknown_outcome" and rng.random() < 0.6:
            resolution = "executed" if rng.random() < 0.7 else "not_executed"
            recorder.record_reconciliation(
                effect, signed_evidence(f"ev-{i}", "receipt",
                                        effect.effect_id,
                                        {"resolution": resolution}, approver_key),
                resolution)
        elif result.status == "denied" and rng.random() < 0.03:
            recorder.record_appeal(effect.effect_id, "accept", verified=True)
    return kernel, recorder, counts


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="training.operational")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("collect", "report", "freeze"):
        sp = sub.add_parser(name)
        sp.add_argument("--db", required=True,
                        help="SQLite audit store path or audit .jsonl")
        sp.add_argument("--salt-path", default=None,
                        help="hashing salt location (default: "
                             "UAOXXX_OPERATIONAL_SALT_PATH or "
                             "~/workspace/uaoxxx-signing/operational_salt)")
        sp.add_argument("--allow-salt-generation", action="store_true",
                        help="explicitly generate the salt if missing "
                             "(never generated silently, T-14)")
        if name == "collect":
            sp.add_argument("--out", required=True)
        if name == "freeze":
            sp.add_argument("--out-dir", required=True)
            sp.add_argument("--min-records", type=int, default=500)
            sp.add_argument("--min-per-class", type=int, default=50)
            sp.add_argument("--production", action="store_true",
                            help="assert this is real production audit data")
    args = p.parse_args(argv)
    chain = load_chain(args.db)
    try:
        records, stats = extract_records(
            chain, salt_path=args.salt_path,
            allow_salt_generation=args.allow_salt_generation)
    except SaltMissing as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    if args.cmd == "collect":
        with open(args.out, "w") as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        print(json.dumps({"collected": len(records), "stats": stats,
                          "out": args.out}, ensure_ascii=False))
    elif args.cmd == "report":
        deduped, removed = dedup_records(records)
        print(json.dumps({"stats": stats, "duplicates_removed": removed,
                          "quality": quality_report(deduped),
                          "gate_failures": check_gates(deduped)},
                         ensure_ascii=False, indent=1))
    elif args.cmd == "freeze":
        try:
            manifest = freeze_operational(
                records, args.out_dir, production_data=args.production,
                min_records=args.min_records,
                min_per_class=args.min_per_class, extraction_stats=stats)
        except QualityGateError as e:
            print(f"REFUSED: {e}", file=sys.stderr)
            return 2
        print(json.dumps({k: manifest[k] for k in
                          ("sha256", "records", "duplicates_removed",
                           "production_data", "splits", "upload")},
                         ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
