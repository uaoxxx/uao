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
        "operation_known": "effect.operation in policy known-operations set",
        "approval_required": "policy constants applied to effect risk/cost",
        "approval_present": "approval_id presented or not",
        "approval_distinct_human": "approval record approver vs requester human ids",
        "approval_fingerprint_match": "approval record fingerprint vs effect fingerprint",
        "approval_usable": "approval record exists, unused, unexpired, fingerprint matches",
        "adapter_known": "adapter_name in gateway adapter registry",
    }.items()
}
assert set(FEATURE_PROVENANCE) == set(FEATURES_V3)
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
    return records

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
    return cases

def split(records: list[dict]) -> tuple[list, list]:
    """Deterministic 80/20 train/held-out split by id hash."""
    train, held = [], []
    for r in records:
        h = int(hashlib.sha256(r["id"].encode()).hexdigest()[:8], 16)
        (held if h % 5 == 0 else train).append(r)
    return train, held

def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def freeze_dataset(records: list[dict]) -> dict:
    body = b"\n".join(canonical(r) for r in sorted(records, key=lambda r: r["id"]))
    sources = sorted({r["source"] for r in records})
    return {"sha256": hashlib.sha256(body).hexdigest(),
            "records": len(records),
            "sources": sources,
            "source_counts": {src: sum(1 for r in records if r["source"] == src)
                              for src in sources},
            "seed_only": sources == ["seed_synthetic"] or
                         set(sources) <= {"seed_synthetic", "golden_replay"},
            "kernel_generated": "kernel_generated_outcome" in sources,
            "production_data": False}
