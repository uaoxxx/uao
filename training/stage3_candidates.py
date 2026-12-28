"""D3 (directive stage 3, feature parity stage 4): regenerate data
+ train candidates with labels from an implementer formula
repeating the policy rules, not from the kernel decision.
No activation, no ``latest``, no HF upload, no intermediary.

Reproduce:  PYTHONPATH=src:. .venv/bin/python -m training.stage3_candidates

Label source (not separate ground truth): each record's label is
the implementer formula in ``scripts/measure_stage4.py``
(``oracle_label``; ``FLOORS``/``COST_FLOOR`` hand copy of
``policy.py``) repeating the policy rules, applied to the scenario
parameters.  This module never submits anything to a kernel/gateway
and never reads a kernel decision, status, or audit entry.

Feature parity (stage 4): features are computed by
``uaoxxx.gateway.compute_model_features`` -- the exact function the
serving gateway calls -- from scenario objects (Principal /
Authority / Effect / inbox item / context membership / prior-outcome
counts) built pre-decision.  No feature formula is re-derived here.
The stage-3 generator hand-computed its vector and diverged from
serving (continuous vs binary risk headroom, constant
delegation_valid/capability_maturity, claimed vs verified approval,
random history/context/depth draws); that dataset and its metrics
are superseded by this regeneration.

Remaining deviation, documented and ACTIVATION-BLOCKING: the
served model is only invoked after gateway steps 1/4/5 pass, so
signature_state/context_match/capability_maturity are degenerate
(=1.0) on every served request, while these records include
pre-gate scenarios where they vary.  Formula parity does not remove
that conditioning difference.  Labels are a synthetic oracle
encoding the same policy rules the kernel enforces, so a high score
is rule-surface capture, not evidence learning improves decisions.
Candidates are compared against hand rules on the same held-out
set (legacy H-10 and an adapted decisive-feature conjunction);
activation is blocked regardless until production data exists and
the conditioning deviation is closed by design (owner decision).
Runtime keeps running in rules mode.
"""
from __future__ import annotations

import hashlib
import json
import random
import time
from pathlib import Path

from uaoxxx.categories import Authority, Capability, Effect, Principal
from uaoxxx.gateway import compute_model_features
from uaoxxx.inbox import InboxItem
from uaoxxx.policy import PolicyEngine, effective_risk_for

from .data import FEATURES_V3, RUNTIME_CONTEXTS
from .evaluate import hand_rule_metrics
from .models import make_domestic, make_orchestrator

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "artifacts" / "stage3"
_POLICY = PolicyEngine()
_NOW = 1_800_000_000.0  # fixed scenario clock; expiry is an axis

ACTIVATION_BLOCKERS = [
    "synthetic labels from an implementer formula repeating "
    "the same policy rules; "
    "rule-surface capture, not evidence learning improves decisions",
    "conditioning deviation: served model runs only after gateway "
    "steps 1/4/5 pass (signature/context/maturity degenerate at "
    "serve time), training records include pre-gate scenarios",
    "no production data; no candidate may activate, become "
    "latest, or upload to HF from this regeneration",
]


def _oracle(case):
    # Imported lazily from the measurement script: one oracle, one
    # definition, shared by TR/TA measurement and D3 labels.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "measure_stage4", ROOT / "scripts" / "measure_stage4.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.oracle_label(case)


def generate(n=6000, seed=20261228):
    rng = random.Random(seed)
    records = []
    alice = Principal("alice", "agent", "human-alice")
    for i in range(n):
        op = rng.choice(["echo", "echo", "read", "read", "pay",
                         "novel_op"])
        declared = rng.choice([0, 1, 2, 3])
        resource = rng.choice(["r1", "r1", "r2"])
        amount = rng.choice([None, None, 10.0, 200.0, 5000.0])
        cost = rng.choice([0.0, 1.0, 20.0])
        effect = Effect(
            f"stage3-effect-{i}", op, "alice", resource,
            {"amount": amount} if amount else {}, cost,
            f"R{declared}")
        eff_risk = effective_risk_for(op, f"R{declared}") \
            or f"R{declared}"
        eff_cost = _POLICY.effective_cost(effect) or cost
        approval_required = (
            eff_risk in ("R2", "R3") or eff_cost > 100)
        sig = rng.random() < 0.95
        auth_present = rng.random() < 0.95
        belongs = auth_present and rng.random() < 0.97
        covers_op = rng.random() < 0.95
        covers_res = rng.random() < 0.95
        ceiling = rng.choice([1, 2, 3, 3])
        expired = rng.random() < 0.05
        budget = rng.choice([50.0, 500.0, 1e6, 1e6])
        authority = None
        if auth_present:
            authority = Authority(
                f"stage3-auth-{i}",
                "alice" if belongs else "mallory",
                frozenset({op} if covers_op else {"read"}),
                frozenset({resource} if covers_res else {"r-other"}),
                _NOW - 60 if expired else _NOW + 3600,
                budget, rng.choice([0, 1, 2, 3]), 100,
                f"R{ceiling}")
        # Capability axis: stage + covering scope vary; the oracle
        # sees activated-and-covering, features see the real stage
        # through the gateway's maturity code.
        stage = rng.choice(["activated", "activated", "activated",
                            "approved", "tested", "proposed"])
        cap_covers = rng.random() < 0.95
        item = InboxItem(
            Capability(f"internal:{op}", op, eff_risk,
                       (resource if cap_covers else "r-other",)),
            alice, stage=stage)
        capability_activated = stage == "activated" and cap_covers
        # Approval axis: none / self-usable / distinct-usable /
        # distinct-but-unusable (expired/forged: record exists and
        # is distinct, verified presence and usability are false --
        # exactly the gateway's feature semantics).
        approval_state = rng.choice(
            ["none", "distinct_usable", "distinct_usable",
             "self_usable", "distinct_unusable"])
        usable = approval_state in ("distinct_usable", "self_usable")
        distinct = approval_state.startswith("distinct")
        case = {
            "operation": op, "declared_risk": declared,
            "resource": resource,
            "parameters": ({"amount": amount} if amount else {}),
            "cost": cost, "signature_valid": sig,
            # Oracle "authority_present" = a usable authority of
            # the requester's own; a foreign authority is a reject
            # the features still describe as present/not-belonging.
            "authority_present": bool(auth_present and belongs),
            "authority_expired": expired,
            "authority_operations": [op] if covers_op else ["read"],
            "authority_resources": [resource] if covers_res
            else ["r-other"],
            "authority_ceiling": ceiling,
            "authority_budget": budget,
            "capability_activated": capability_activated,
            "approval_present": usable,
            "approval_distinct_human": bool(usable and distinct),
        }
        actor_total = rng.choice([0, 1, 5, 20, 100])
        actor_ok = rng.randint(0, actor_total) if actor_total else 0
        adapter_total = rng.choice([0, 1, 5, 20, 100])
        adapter_bad = rng.randint(0, adapter_total) \
            if adapter_total else 0
        context_ops = [op] if rng.random() < 0.9 else ["read"]
        context_adapters = ["mock"] if rng.random() < 0.9 else ["http"]
        features = compute_model_features(
            principal_id="alice", principal_human_id="human-alice",
            authority=authority, effect=effect, adapter_name="mock",
            effective_risk=eff_risk, effective_cost=eff_cost,
            approval_required=approval_required,
            approval_present_verified=bool(usable and distinct),
            approval_distinct_human=distinct,
            approval_usable=usable,
            delegation_chain_len=rng.choice([0, 0, 1, 2, 3]),
            signature_valid=sig, inbox_items=[item],
            context_operations=context_ops,
            context_adapters=context_adapters,
            actor_ok=actor_ok, actor_total=actor_total,
            adapter_bad=adapter_bad, adapter_total=adapter_total,
            adapter_known=True, now=_NOW)
        assert set(features) == set(FEATURES_V3)
        records.append({
            "id": f"stage3-{i:05d}", "source": "stage3_oracle_synthetic",
            "context": rng.choice(RUNTIME_CONTEXTS),
            "actor_type": rng.choice(["human", "machine",
                                      "institution"]),
            "features": features, "label": _oracle(case),
            "label_source": "implementer_formula_repeating_policy_"
                            "rules_not_kernel_decision",
            "feature_source": "uaoxxx.gateway.compute_model_features"
                              " (same code as serving gateway)",
        })
    return records


def _metrics(model, records):
    tp = sum(1 for r in records
             if r["label"] == 1 and model.predict(r) == 1)
    fn = sum(1 for r in records
             if r["label"] == 1 and model.predict(r) == 0)
    tn = sum(1 for r in records
             if r["label"] == 0 and model.predict(r) == 0)
    fp = sum(1 for r in records
             if r["label"] == 0 and model.predict(r) == 1)
    return {"n": len(records), "accuracy": (tp + tn) / len(records),
            "accept_recall": tp / (tp + fn) if tp + fn else None,
            "reject_recall": tn / (tn + fp) if tn + fp else None,
            "balanced": ((tp / (tp + fn) if tp + fn else 0)
                         + (tn / (tn + fp) if tn + fp else 0)) / 2}


class _AdaptedHandRule:
    """Manual decisive-feature conjunction adapted to gateway
    feature semantics (delegation_valid/approval_usable are not
    unconditional requirements at serve time, unlike legacy H-10):
    accept iff signature, authority (present/belonging/covering/
    unexpired/budget/headroom), known operation, mature capability
    and -- only when required -- a usable distinct approval."""

    def predict(self, record) -> int:
        f = record["features"]
        required = [
            "signature_state", "authority_present",
            "authority_belongs_to_principal",
            "authority_covers_operation",
            "authority_covers_resource", "authority_not_expired",
            "authority_budget_covers", "authority_risk_headroom",
            "operation_known"]
        if not all(f.get(x) == 1 for x in required):
            return 0
        if f.get("capability_maturity") != 1.0:
            return 0
        if f.get("approval_required") == 1 and not (
                f.get("approval_usable") == 1
                and f.get("approval_distinct_human") == 1):
            return 0
        return 1


def main():
    records = generate()
    rng = random.Random(7)
    rng.shuffle(records)
    split = int(0.8 * len(records))
    train, held = records[:split], records[split:]
    OUT.mkdir(parents=True, exist_ok=True)
    data_path = OUT / "stage3_dataset.jsonl"
    with open(data_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    distinct_vectors = len({
        json.dumps(r["features"], sort_keys=True) for r in records})
    report = {
        "status": "candidate_only_not_activated_no_latest_no_hf_upload",
        "label_source": "implementer formula repeating policy "
                        "rules (scripts/measure_stage4.py:"
                        "oracle_label; FLOORS/COST_FLOOR hand "
                        "copy of policy.py); no kernel decision "
                        "read; not separate ground truth",
        "feature_source": "uaoxxx.gateway.compute_model_features -- "
                          "the exact function the serving gateway "
                          "calls (stage 4 parity; stage-3 "
                          "hand-computed features superseded)",
        "activation_blockers": ACTIVATION_BLOCKERS,
        "records": len(records), "train": len(train),
        "held_out": len(held),
        "distinct_feature_vectors": distinct_vectors,
        "accept_rate": sum(r["label"] for r in records) / len(records),
        "dataset_sha256": hashlib.sha256(
            data_path.read_bytes()).hexdigest(),
        "hand_rules_held_out": {
            "legacy_h10": hand_rule_metrics(held),
            "adapted_decisive_conjunction": _metrics(
                _AdaptedHandRule(), held),
            "note": "legacy H-10 requires delegation_valid==1 and "
                    "approval_usable==1 unconditionally, which "
                    "gateway feature semantics do not satisfy on "
                    "ordinary no-chain/no-approval requests; the "
                    "adapted rule is the honest manual baseline. "
                    "The labelling formula itself scores 1.0 by "
                    "construction (it is the label source).",
        },
        "models": {},
    }
    for name, make in (("orchestrator", make_orchestrator),
                       ("domestic_model", make_domestic)):
        model = make(v3=True)
        info = model.train(train, epochs=300, lr=0.5, projected=True)
        weights = model.to_dict()
        (OUT / f"{name}_candidate_weights.json").write_text(
            json.dumps(weights, indent=2) + "\n")
        held_metrics = _metrics(model, held)
        report["models"][name] = {
            "held_out": held_metrics,
            "balanced_delta_vs_adapted_hand_rule": (
                held_metrics["balanced"]
                - report["hand_rules_held_out"]
                ["adapted_decisive_conjunction"]["balanced"]),
            "train_info": {k: info[k] for k in
                           ("epochs", "lr", "projected",
                            "monotonic_clamped_features")},
        }
    (OUT / "stage3_report.json").write_text(
        json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
