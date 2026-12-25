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
    "signature_state",            # 1 valid / 0.5 no key required / 0 missing-or-invalid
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
        "budget_ratio": "effect.cost / granted budget as presented",
        "depth_ratio": "delegation depth as presented",
        "capability_maturity": "scenario capability maturity as presented",
        "actor_history": "actor outcomes strictly before this request",
        "reversibility": "operation class table",
        "unknown_rate": "adapter outcomes strictly before this request",
        "context_match": "shell context pack vs operation/adapter",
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
CONTEXTS = ["human", "company", "industrial", "model", "tool", "agent"]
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
            "context": CONTEXTS[i % len(CONTEXTS)],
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
                "context": CONTEXTS[i % len(CONTEXTS)],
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
    """Hash of the full record content, excluding the id itself."""
    return hashlib.sha256(
        canonical({k: v for k, v in record.items() if k != "id"})).hexdigest()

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
