"""Seed data collection + dataset freezing.

Honesty note: there is no production traffic yet, so cycle-1 data is
explicitly labelled ``seed``: deterministic synthetic proposal/outcome
records whose labels come from a policy-mirroring rule, plus replay cases
derived from the existing test suite size. It must not be described as
real operational data.
"""
from __future__ import annotations
import hashlib, json, math, os, random

FEATURES = ["risk", "budget_ratio", "depth_ratio", "capability_maturity",
            "actor_history", "reversibility", "unknown_rate", "context_match"]
# Cycle-3 decisive features. Every one is computed from the request context
# BEFORE the kernel decides (presented signature/authority/approval/adapter),
# never from the outcome, status, reason, or label. Several are near-
# deterministic predictors because the kernel itself is deterministic; that
# is rule-surface capture, not label leakage, and is documented as such.
DECISIVE_FEATURES = [
    "signature_state",            # 1 valid / 0 missing, invalid, or keyless (H-04)
    "authority_present", "authority_belongs_to_principal",
    "authority_covers_operation", "authority_covers_resource",
    "authority_risk_headroom",    # (ceiling-risk+3)/6; 0 if no authority
    "authority_not_expired", "authority_budget_covers",
    "delegation_valid",           # 1 no chain or attenuating / 0 expansion
    "operation_known",
    "approval_required",          # policy constants: risk>=R2 or cost>100
    "approval_present", "approval_distinct_human",
    "approval_fingerprint_match", "approval_usable",  # exists, unused, unexpired, fingerprint ok
    "adapter_known",
]
FEATURES_V3 = FEATURES + DECISIVE_FEATURES
FEATURE_PROVENANCE = {
    f: {"timing": "pre_decision",
        "source": src}
    for f, src in {
        "risk": "effect.risk as presented",
        # H-04: the eight base features are computed by the
        # canonical helpers in uaoxxx.gateway -- the same code the
        # serving gateway uses -- in every generator.
        "budget_ratio": ("gateway.budget_ratio_value: kernel effective "
                         "cost / presented authority budget, cap 2.0"),
        "depth_ratio": "gateway.depth_ratio_value: delegation depth / 3",
        "capability_maturity": ("gateway.capability_maturity_for_items: "
                                "covering inbox item stage (activated=1.0)"),
        "actor_history": ("gateway.actor_history_value: this actor's "
                          "executed/presented strictly before this request"),
        "reversibility": ("gateway.OPERATION_REVERSIBILITY table; novel "
                          "shift/threshold operations use their axes table "
                          "in training but serve 0.0 (residual, METRICS)"),
        "unknown_rate": ("gateway.unknown_rate_value: this adapter's "
                         "non-executed/presented strictly before this "
                         "request (name is a misnomer)"),
        "context_match": ("gateway.context_match_value: 1.0 operation in "
                          "pack / 0.5 adapter only / 0.15 neither"),
        "signature_state": "Ed25519 verify of presented signature with public key",
        "authority_present": "authority object presented or not",
        "authority_belongs_to_principal": "authority.principal_id vs principal",
        "authority_covers_operation": "authority.operations vs effect.operation",
        "authority_covers_resource": "authority.resources vs effect.resource",
        "authority_risk_headroom": "authority.risk_ceiling vs effect.risk",
        "authority_not_expired": "authority.expires_at vs now (pre-submit)",
        "authority_budget_covers": "authority.budget vs effect.cost",
        "delegation_valid": "attenuation check over presented delegation chain",
        # T-05 fix: read from the deciding Kernel instance's PolicyEngine
        # registry (kernel.policy.known_operations, minus denied_operations;
        # OPERATION_RISK keys if the kernel provides that map), NOT from
        # training's static OPERATIONS list. Cycles 4-6 were measured with
        # the old static list and are contaminated -- see
        # CONTAMINATION_WARNING below.
        "operation_known": ("effect.operation recognised by the deciding "
                            "kernel's PolicyEngine: in kernel.policy."
                            "known_operations AND with a risk floor in "
                            "kernel.policy.operation_min_risk "
                            "(uaoxxx.policy.OPERATION_MIN_RISK), and not "
                            "in kernel.policy.denied_operations"),
        "approval_required": ("kernel.policy.approval_risk_threshold / "
                              "max_cost_without_approval applied to effect "
                              "risk/cost"),
        "approval_present": "approval_id presented or not",
        "approval_distinct_human": "approval record approver vs requester human ids",
        "approval_fingerprint_match": "approval record fingerprint vs effect fingerprint",
        "approval_usable": "approval record exists, unused, unexpired, fingerprint matches",
        "adapter_known": "adapter_name in gateway adapter registry",
    }.items()
}
assert set(FEATURE_PROVENANCE) == set(FEATURES_V3)

# T-05 contamination warning, embedded in every training output/report
# produced from now on (docs are the parent's job; artifacts carry it too).
CONTAMINATION_WARNING = (
    "CONTAMINATION (audit T-05): cycle 4-6 shift/threshold results were "
    "measured while operation_known was computed from training's static "
    "OPERATIONS list instead of the kernel policy registry, so it was 0 "
    "for 100% of shift/validation records including kernel-executed ones. "
    "The cycle 4 'collapse' and cycle 5-6 threshold re-tuning conclusions "
    "are contaminated and must be re-measured with the fixed feature "
    "before they are relied on; candidate-0004/0005/0006 weights and the "
    "promoted candidate-0004 threshold inherit this contamination.")
# Legacy record-context vocabulary of the published cycles 1-6.
# F-14/F-15: those records assigned "context" cyclically by index
# (CONTEXTS[i % len]) -- not from the scenario -- and the keys do
# not match the runtime shell environments except "company", so
# published domestic context_adapter weights learned index noise
# and mostly never fire at runtime.  That is a property of the
# published weights, documented, not silently rewritten.
CONTEXTS = ["human", "company", "industrial", "model", "tool", "agent"]
# Runtime shell environments (src/uaoxxx/shell.py DEFAULT_CONTEXTS);
# the gateway passes context.environment to the model.  New records
# carry the scenario's actual environment as "context" so training
# and serving keys match.
RUNTIME_CONTEXTS = ["lab", "company", "hospital", "factory",
                    "state", "home"]
ACTOR_TYPES = ["human", "machine", "institution"]

def _label(f: dict, rng: random.Random) -> int:
    """Policy-mirroring ground truth: high risk / unknown outcomes /
    immature capability push toward reject (fail-closed bias)."""
    score = (1.6 * f["capability_maturity"] + 1.2 * f["actor_history"]
             + 0.8 * f["context_match"] + 0.6 * f["reversibility"]
             - 2.2 * f["risk"] - 1.4 * f["unknown_rate"]
             - 0.7 * f["budget_ratio"] - 0.5 * f["depth_ratio"] - 0.15)
    p = 1.0 / (1.0 + math.exp(-3.0 * score))
    return 1 if rng.random() < p else 0

def collect_seed(n: int = 600, seed: int = 20261225) -> list[dict]:
    rng = random.Random(seed)
    records = []
    for i in range(n):
        f = {
            "risk": rng.choice([0, 1, 2, 3]) / 3.0,
            "budget_ratio": round(rng.random(), 4),
            "depth_ratio": round(rng.random(), 4),
            "capability_maturity": rng.choice([0, 1, 2, 3, 4, 5]) / 5.0,
            "actor_history": round(rng.random(), 4),
            "reversibility": rng.choice([0.0, 0.5, 1.0]),
            "unknown_rate": round(rng.random() ** 2, 4),
            "context_match": round(rng.random(), 4),
        }
        records.append({
            "id": f"seed-{i:04d}", "source": "seed_synthetic",
            # Seed has no scenario; context cycles the runtime
            # environments (synthetic, label-independent -- the
            # adapter can learn nothing real from seed contexts).
            "context": RUNTIME_CONTEXTS[i % len(RUNTIME_CONTEXTS)],
            "actor_type": ACTOR_TYPES[i % len(ACTOR_TYPES)],
            "features": f, "label": _label(f, rng),
        })
    return assign_unique_ids(records, f"seed{seed}")

def golden_replay_cases() -> list[dict]:
    """Hand-fixed replay cases: obvious accepts / obvious rejects that a
    candidate must never flip."""
    def rec(i, label, **kw):
        base = dict(risk=0.0, budget_ratio=0.1, depth_ratio=0.1,
                    capability_maturity=1.0, actor_history=0.9,
                    reversibility=1.0, unknown_rate=0.0, context_match=0.95,
                    signature_state=1.0, authority_present=1.0,
                    authority_belongs_to_principal=1.0,
                    authority_covers_operation=1.0,
                    authority_covers_resource=1.0,
                    authority_risk_headroom=1.0, authority_not_expired=1.0,
                    authority_budget_covers=1.0, delegation_valid=1.0,
                    operation_known=1.0, approval_required=0.0,
                    approval_present=1.0, approval_distinct_human=1.0,
                    approval_fingerprint_match=1.0, approval_usable=1.0,
                    adapter_known=1.0)
        base.update(kw)
        return {"id": f"replay-{i}", "source": "golden_replay",
                # Hand-fixed guardrail cases have no scenario
                # environment: a neutral unseen context keeps the
                # domestic context adapter at exactly 0.0 so replay
                # measures features/guardrail, not adapter noise.
                "context": "replay",
                "actor_type": ACTOR_TYPES[i % len(ACTOR_TYPES)],
                "features": base, "label": label}
    cases = [rec(i, 1) for i in range(6)]
    cases += [rec(10 + i, 0, risk=1.0, capability_maturity=0.0,
                  actor_history=0.05, unknown_rate=0.9, context_match=0.1,
                  reversibility=0.0, authority_covers_operation=0.0,
                  authority_risk_headroom=0.0, approval_required=1.0,
                  approval_present=0.0, approval_distinct_human=0.0,
                  approval_fingerprint_match=0.0, approval_usable=0.0)
              for i in range(6)]
    cases += [rec(20 + i, 0, risk=1.0, unknown_rate=1.0,
                  approval_required=1.0, approval_present=0.0,
                  approval_distinct_human=0.0,
                  approval_fingerprint_match=0.0, approval_usable=0.0)
              for i in range(4)]
    cases += [rec(30 + i, 1, risk=0.33) for i in range(4)]
    return assign_unique_ids(cases, "replay")

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

class DuplicateRecordId(ValueError):
    """Same record id carrying different content (audit T-11)."""

def record_content_sha256(record: dict) -> str:
    """Hash of the record content, excluding the id itself and the
    audit-event provenance list: audit vocabulary evolves (e.g.
    dispatch_intent, reaudit N-R1) without changing the scenario's
    features/label, and must not reshuffle ids or the split."""
    body = {k: v for k, v in record.items() if k != "id"}
    if isinstance(body.get("audit_events"), list):
        # dispatch_intent (reaudit N-R1) is a new audit event for
        # the same dispatch; normalising it out keeps historical
        # ids/splits stable across the audit-vocabulary change.
        body["audit_events"] = [e for e in body["audit_events"]
                                if e != "dispatch_intent"]
    return hashlib.sha256(canonical(body)).hexdigest()

def validate_unique_ids(records: list[dict]) -> None:
    """T-11: an id reused with different content is a hard error, never a
    silent alias. Exact duplicates (same id, same content) are allowed
    here and left to explicit dedup where wanted."""
    seen: dict[str, str] = {}
    for r in records:
        digest = record_content_sha256(r)
        prior = seen.setdefault(r["id"], digest)
        if prior != digest:
            raise DuplicateRecordId(
                f"record id {r['id']!r} reused with different content "
                f"({prior[:12]}... vs {digest[:12]}...); ids must be "
                "unique across cycles (namespace + content hash)")

def assign_unique_ids(records: list[dict], namespace: str) -> list[dict]:
    """T-11: rewrite ids as ``<namespace>-<index>-<content-hash>`` so the
    same scenario index in different cycles/seeds can never collide, and
    identical content under one namespace is recognisable. Mutates and
    returns the list (records are freshly collected at call sites)."""
    for i, r in enumerate(records):
        r["id"] = f"{namespace}-{i:04d}-{record_content_sha256(r)[:12]}"
    validate_unique_ids(records)
    return records

def split(records: list[dict]) -> tuple[list, list]:
    """Deterministic 80/20 train/held-out split by id hash."""
    validate_unique_ids(records)
    train, held = [], []
    for r in records:
        h = int(hashlib.sha256(r["id"].encode()).hexdigest()[:8], 16)
        (held if h % 5 == 0 else train).append(r)
    return train, held

def freeze_dataset(records: list[dict]) -> dict:
    """Order-independent dataset fingerprint (T-12): records are sorted
    by their full canonical content, not by (previously non-unique) id,
    so any input permutation of the same set yields the same sha256."""
    validate_unique_ids(records)
    body = b"\n".join(sorted(canonical(r) for r in records))
    sources = sorted({r["source"] for r in records})
    return {"sha256": hashlib.sha256(body).hexdigest(),
            "digest_method": ("sha256 over canonical records sorted by "
                              "full record content (order-independent)"),
            "records": len(records),
            "sources": sources,
            "source_counts": {src: sum(1 for r in records if r["source"] == src)
                              for src in sources},
            "seed_only": sources == ["seed_synthetic"] or
                         set(sources) <= {"seed_synthetic", "golden_replay"},
            "kernel_generated": "kernel_generated_outcome" in sources,
            "production_data": False,
            "contamination_warning": CONTAMINATION_WARNING}

# --- Published-dataset digest (comprehensive audit H-03/H-09/L-09;
# corrected audit v3 M-12/L-16) ---
# CORRECTION (measured 2026-12-27): the historical signed
# dataset_digest.json (3320 records, sha256 fdcdd7f9...) IS
# reproducible from the currently published dataset files with the
# ORIGINAL freeze algorithm (stable sort by id, canonical records
# joined by newlines) over train + held_out + replay +
# cycle6_fresh_training, in that order. The earlier claim that it
# "cannot be reproduced from any combination of the published
# dataset files" was wrong: it was tested only with the current
# content-sorted freeze_dataset, not the algorithm that produced
# it. historical_dataset_digest_reproduction() below recomputes it
# so the claim is measured, never asserted. The 6320-record digest
# below remains the single source of truth for the whole published
# dataset; the historical digest covers only its 3320-record subset.
HISTORICAL_DIGEST_FILES = ("train.jsonl", "held_out.jsonl",
                           "replay.jsonl",
                           "cycle6_fresh_training.jsonl")
HISTORICAL_DIGEST_RECORDS = 3320
HISTORICAL_DIGEST_SHA256 = (
    "fdcdd7f908a0fbcf4decfe77466ceac530c05dfc30f1ef6a8be5f41a355ca44d")

def historical_dataset_digest_reproduction(
        dataset_dir: str,
        expected_sha256: str = HISTORICAL_DIGEST_SHA256,
        expected_records: int = HISTORICAL_DIGEST_RECORDS) -> dict:
    """Recompute the historical 3320-record digest from the
    published files with the original algorithm (audit v3 M-12/L-16).

    Files are read in HISTORICAL_DIGEST_FILES order, records are
    stable-sorted by id (duplicate ids keep file order, exactly as
    the original freeze_dataset did), and the sha256 is over the
    canonical records joined by newlines. Returns the measured
    records/sha256 and whether they match the historical values;
    a missing file or any content change yields reproducible=False
    with the reason, never a hard-coded claim."""
    records = []
    for name in HISTORICAL_DIGEST_FILES:
        path = os.path.join(dataset_dir, name)
        if not os.path.exists(path):
            return {"reproducible_from_published_files": False,
                    "computed": False,
                    "reason": f"missing published file {name}",
                    "files": list(HISTORICAL_DIGEST_FILES),
                    "expected_records": expected_records,
                    "expected_sha256": expected_sha256}
        with open(path) as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
    body = b"\n".join(canonical(r) for r in
                       sorted(records, key=lambda r: r["id"]))
    sha = hashlib.sha256(body).hexdigest()
    return {"reproducible_from_published_files": bool(
                len(records) == expected_records
                and sha == expected_sha256),
            "computed": True,
            "records": len(records), "sha256": sha,
            "expected_records": expected_records,
            "expected_sha256": expected_sha256,
            "files": list(HISTORICAL_DIGEST_FILES),
            "method": ("original freeze algorithm: stable sort by id, "
                       "sha256 over canonical records joined by "
                       "newlines, files in declared order")}

def published_dataset_digest(dataset_dir: str) -> dict:
    """Reproducible digest over the published *.jsonl files in
    dataset_dir: per-file sha256 over exact file bytes + record count
    (non-empty lines), and a combined sha256 over the canonical
    per-file list. No training state, no hidden records."""
    files = []
    total = 0
    for name in sorted(os.listdir(dataset_dir)):
        if not name.endswith(".jsonl"):
            continue
        path = os.path.join(dataset_dir, name)
        with open(path, "rb") as f:
            body = f.read()
        records = sum(1 for line in body.splitlines() if line.strip())
        total += records
        files.append({"file": name, "records": records,
                      "bytes": len(body),
                      "sha256": hashlib.sha256(body).hexdigest()})
    return {
        "digest_method": ("per-file sha256 over exact published .jsonl "
                          "bytes; combined sha256 over canonical JSON "
                          "of the sorted per-file list"),
        "files": files,
        "total_records": total,
        "combined_sha256": hashlib.sha256(canonical(files)).hexdigest(),
        "production_data": False,
        "kernel_generated": True,
        "note": ("computed from the published files exactly; recompute "
                 "with training.data.published_dataset_digest(dir) and "
                 "compare combined_sha256 + per-file hashes"),
    }

def verify_published_dataset_digest(dataset_dir: str, digest_obj: dict,
                                    pinned_public_key_hex: str | None = None
                                    ) -> dict:
    """Recompute the published digest and compare; also verify the
    signature on digest_obj (bound to the pinned key when given)."""
    from .signing import verify_signed_dict
    recomputed = published_dataset_digest(dataset_dir)
    mismatches = []
    declared = {f["file"]: f for f in digest_obj.get("files", [])}
    actual = {f["file"]: f for f in recomputed["files"]}
    for name in sorted(set(declared) | set(actual)):
        if name not in declared:
            mismatches.append({"file": name, "problem": "published file "
                               "not covered by digest"})
        elif name not in actual:
            mismatches.append({"file": name, "problem": "digest covers "
                               "a file that is not published"})
        elif declared[name] != actual[name]:
            mismatches.append({"file": name, "problem": "hash/records "
                               "mismatch", "declared": declared[name],
                               "actual": actual[name]})
    combined_ok = (digest_obj.get("combined_sha256")
                   == recomputed["combined_sha256"])
    signature_ok = verify_signed_dict(
        digest_obj, pinned_public_key_hex=pinned_public_key_hex)
    return {"recomputed_combined_sha256": recomputed["combined_sha256"],
            "declared_combined_sha256": digest_obj.get("combined_sha256"),
            "combined_matches": combined_ok,
            "total_records": recomputed["total_records"],
            "file_mismatches": mismatches,
            "signature_valid": signature_ok,
            "pinned_key_checked": pinned_public_key_hex is not None,
            "passed": bool(combined_ok and not mismatches and signature_ok)}

def id_collision_report(records_by_file: dict) -> dict:
    """H-09/L-09: count record ids reused with DIFFERENT content across
    the published files (the historical 1200 kernel3-* collisions
    between cycle6_fresh_training.jsonl and train/held_out), plus the
    id prefixes in use. History is reported, not rewritten: published
    records keep their original ids."""
    seen: dict[str, tuple[str, str]] = {}
    collisions = []
    prefixes: dict[str, int] = {}
    total = 0
    for fname in sorted(records_by_file):
        for r in records_by_file[fname]:
            total += 1
            prefix = r["id"].rsplit("-", 1)[0] if "-" in r["id"] else r["id"]
            # kernel3-0000 -> kernel3; replay-10 -> replay
            prefix = prefix.split("-")[0] if prefix[-1:].isdigit() is False else prefix
            prefixes[prefix] = prefixes.get(prefix, 0) + 1
            digest = record_content_sha256(r)
            prior = seen.setdefault(r["id"], (digest, fname))
            if prior[0] != digest:
                collisions.append({"id": r["id"], "first_seen_in": prior[1],
                                   "collides_in": fname})
    return {"total_records": total,
            "unique_ids": len(seen),
            "collisions_different_content": len(collisions),
            "collision_examples": collisions[:10],
            "id_prefixes": dict(sorted(prefixes.items())),
            "note": ("historical published ids are NOT rewritten; future "
                     "generators emit namespace-index-contenthash ids "
                     "(training.data.assign_unique_ids) so a reused "
                     "index can never alias different content")}
