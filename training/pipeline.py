"""Joint training cycles: collect -> freeze+sign -> train both on the same
snapshot -> evaluate -> candidate artifacts + signed manifests + anchor.

Cycle 1: labelled seed data. Cycle 2: kernel-generated outcomes (scripted
scenarios actually run through ToolGateway; not production traffic), plus
an explicit comparison against the previous candidate on the same held-out
set. Promotion to latest is never executed here; it requires an explicit
approval record (svvvuy, or the owner's documented waiver for these stages)
and is performed by the parent/owner after review.
"""
from __future__ import annotations
import hashlib, json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain, ExternalAnchor  # noqa: E402
from .data import collect_seed, golden_replay_cases, split, freeze_dataset, canonical
from .kernel_scenarios import collect_kernel_outcomes
from .models import make_orchestrator, make_domestic, LogisticModel
from .evaluate import evaluate, accuracy, monotonic_violations
from .signing import sign

ROOT = os.path.join(os.path.dirname(__file__), "..")
CANDIDATE_ID = "candidate-0001"  # cycle-1 default (back-compat for tests)

class PromotionRefused(Exception):
    pass

def promote_to_latest(approval: dict | None, candidate: str = CANDIDATE_ID) -> None:
    """Hard gate: no latest without an explicit approval record — svvvuy
    approval, or the owner's waiver (2026-12-25: 'no reviewer needed at
    these stages'). Even then, promotion is executed by the parent/owner,
    never inside the training pipeline."""
    ok = bool(approval) and approval.get("decision") == "approved" \
        and approval.get("candidate") == candidate \
        and (approval.get("reviewer") == "svvvuy"
             or approval.get("owner_waiver") is True)
    if not ok:
        raise PromotionRefused(
            "promotion to latest refused: requires svvvuy approval or "
            f"documented owner waiver for {candidate}")
    raise PromotionRefused("approval present but promotion is executed by "
                           "the owner/parent after review, not here")

def _write(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        if isinstance(obj, str):
            f.write(obj)
        else:
            json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)

def _load_previous(out: str, prev_id: str):
    models = {}
    for role in ("orchestrator", "domestic_model"):
        path = os.path.join(out, "model", role, "candidates", prev_id, "weights.json")
        if os.path.exists(path):
            with open(path) as f:
                models[role] = LogisticModel.from_dict(json.load(f))
    return models or None

def _compare(prev: dict, orchestrator, domestic, held, replay) -> dict:
    """Same held-out + replay for both candidates; honest verdict."""
    def side(model):
        return {"held_out": accuracy(model, held), "replay": accuracy(model, replay),
                "monotonic_passed": monotonic_violations(model, held)["passed"]}
    comp = {"previous_candidate": "candidate-0001",
            "evaluated_on": "cycle-2 held-out + golden replay (same sets, both candidates)",
            "orchestrator": {"previous": side(prev["orchestrator"]),
                             "current": side(orchestrator)},
            "domestic_model": {"previous": side(prev["domestic_model"]),
                               "current": side(domestic)}}
    deltas = {}
    for role in ("orchestrator", "domestic_model"):
        deltas[role] = round(comp[role]["current"]["held_out"]["accuracy"]
                             - comp[role]["previous"]["held_out"]["accuracy"], 4)
    comp["held_out_accuracy_delta"] = deltas
    improved = all(d > 0 for d in deltas.values())
    comp["improved_on_held_out"] = improved
    comp["recommendation"] = (
        "candidate-0002 improves held-out accuracy for both models on "
        "kernel-generated outcomes; promotion is the parent/owner decision "
        "(reviewer waived by owner for these stages)"
        if improved else
        "candidate-0002 does NOT clearly improve over candidate-0001/latest "
        "on the same held-out set; do not promote on accuracy grounds")
    comp["caveat"] = ("cycle-1 held-out was seed-labelled, cycle-2 held-out is "
                      "kernel-generated; cross-cycle headline numbers are not "
                      "directly comparable — this same-set comparison is")
    return comp

def run_cycle(out_root: str | None = None, cycle: int = 1) -> dict:
    out = out_root or os.path.join(ROOT, "artifacts", "hf")
    candidate = f"candidate-{cycle:04d}"
    chain = AuditChain()
    scenario_summary = None
    if cycle == 1:
        records = collect_seed()
        source_note = "seed_synthetic (labelled; not operational data)"
    else:
        records, scenario_summary = collect_kernel_outcomes()
        source_note = scenario_summary["source_note"]
    replay = golden_replay_cases()
    chain.append("training.collect", "kai",
                 {"cycle": cycle, "records": len(records),
                  "source": records[0]["source"], "replay_cases": len(replay)})
    frozen = freeze_dataset(records + replay)
    signature = sign(canonical(frozen))
    chain.append("training.freeze", "kai", {"dataset_sha256": frozen["sha256"]})

    train, held = split(records)
    orchestrator, domestic = make_orchestrator(), make_domestic()
    orch_report = orchestrator.train(train)
    dom_report = domestic.train(train)
    chain.append("training.train_both", "kai",
                 {"dataset_sha256": frozen["sha256"], "train_records": len(train),
                  "held_out_records": len(held)})

    evaluation = evaluate(orchestrator, domestic, held, replay)
    gate_passed = (
        evaluation["monotonic_safety"]["orchestrator"]["passed"]
        and evaluation["monotonic_safety"]["domestic_model"]["passed"]
        and evaluation["replay"]["orchestrator"]["accuracy"] == 1.0
        and evaluation["replay"]["domestic_model"]["accuracy"] == 1.0)
    evaluation["gate"] = {
        "passed": gate_passed,
        "criteria": "monotonic safety + replay 100%",
        "promotion": ("candidates only here; latest promotion is parent/owner "
                      "decision (svvvuy approval or documented owner waiver)")}
    chain.append("training.evaluate", "kai", {"gate_passed": gate_passed})

    comparison = None
    if cycle > 1:
        prev = _load_previous(out, f"candidate-{cycle - 1:04d}")
        if prev:
            comparison = _compare(prev, orchestrator, domestic, held, replay)
            evaluation["comparison_vs_previous"] = comparison

    anchor = ExternalAnchor()
    snap = anchor.anchor(chain)
    ok, why = anchor.verify_against(chain)
    anchor_proof = {"length": snap["length"], "head_hash": snap["head_hash"],
                    "verified": ok, "verify_detail": why,
                    "chain_jsonl_sha256": hashlib.sha256(chain.to_jsonl().encode()).hexdigest(),
                    "note": "local anchor abstraction; production WORM/transparency log is a documented gap"}
    chain.append("training.anchor", "kai", {"head_hash": snap["head_hash"]})

    training_report = {
        "candidate": candidate, "cycle": cycle,
        "seed_only": frozen["seed_only"],
        "kernel_generated": frozen["kernel_generated"],
        "production_data": False, "source_note": source_note,
        "scenario_summary": scenario_summary,
        "dataset_sha256": frozen["sha256"],
        "records": {"total": len(records), "train": len(train),
                    "held_out": len(held), "replay": len(replay)},
        "orchestrator": orch_report, "domestic_model": dom_report,
        "kernel_trained": False,
        "roles": "orchestrator+domestic propose; kernel decides",
        "trained_at_unix": time.time()}
    manifests = {
        "dataset_digest.json": {**frozen, "signature": signature},
        "training_report.json": training_report,
        "evaluation_report.json": evaluation,
        "anchor_proof.json": anchor_proof,
    }
    bundle_digest = hashlib.sha256(
        b"".join(canonical(manifests[k]) for k in sorted(manifests))).hexdigest()
    manifests["bundle_signature.json"] = {
        "bundle_sha256": bundle_digest, "signature": sign(bundle_digest.encode())}

    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "orchestrator", "candidates", candidate, "weights.json"),
           orchestrator.to_dict())
    _write(os.path.join(model_dir, "domestic_model", "candidates", candidate, "weights.json"),
           domestic.to_dict())
    for name, obj in manifests.items():
        _write(os.path.join(model_dir, "manifests", name), obj)
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. "
           f"Latest candidate: `{candidate}` (cycle {cycle}). Promotion to "
           "`latest/` requires svvvuy approval or the owner's documented "
           "waiver for these stages, executed by the parent/owner. Kernel "
           "has no weights and is never trained. "
           + ("Cycle 1 is seed data" if cycle == 1 else
              "Cycle 2 data is kernel-generated outcomes from scripted local "
              "scenarios, not production traffic")
           + " — see manifests/.\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "train.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in train) + "\n")
    _write(os.path.join(ds_dir, "held_out.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in held) + "\n")
    _write(os.path.join(ds_dir, "replay.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in replay) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           f"# uaoxxx/dataset\n\nCycle-{cycle} dataset. {source_note}. "
           f"Digest: `{frozen['sha256']}`. Not production data.\n")
    return {"candidate": candidate, "cycle": cycle, "frozen": frozen,
            "training_report": training_report, "evaluation": evaluation,
            "comparison": comparison, "anchor_proof": anchor_proof, "out": out}

if __name__ == "__main__":
    cycle = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    result = run_cycle(cycle=cycle)
    ev = result["evaluation"]
    print(json.dumps({"candidate": result["candidate"], "cycle": cycle,
                      "dataset_sha256": result["frozen"]["sha256"],
                      "records": result["training_report"]["records"],
                      "scenario_summary": result["training_report"]["scenario_summary"],
                      "held_out": ev["held_out"], "replay": ev["replay"],
                      "alignment": ev["orchestrator_model_alignment"],
                      "bias_gap": {k: v["max_context_accuracy_gap"]
                                   for k, v in ev["bias"].items()},
                      "comparison": result["comparison"],
                      "gate": ev["gate"]}, indent=2, ensure_ascii=False))
