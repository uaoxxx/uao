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
                    reversibility=1.0, unknown_rate=0.0, context_match=0.95)
        base.update(kw)
        return {"id": f"replay-{i}", "source": "golden_replay",
                "context": CONTEXTS[i % len(CONTEXTS)],
                "actor_type": ACTOR_TYPES[i % len(ACTOR_TYPES)],
                "features": base, "label": label}
    cases = [rec(i, 1) for i in range(6)]
    cases += [rec(10 + i, 0, risk=1.0, capability_maturity=0.0,
                  actor_history=0.05, unknown_rate=0.9, context_match=0.1,
                  reversibility=0.0) for i in range(6)]
    cases += [rec(20 + i, 0, risk=1.0, unknown_rate=1.0) for i in range(4)]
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
