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
# Pre-declared BEFORE cycle-3 results are seen (declared in code + docs):
PROMOTION_THRESHOLD = {
    "min_delta_points": 3.0,
    "rule": ("recommend promotion only if BOTH models gain >= +3.0 points "
             "vs candidate-0001/latest on the same held-out, OR one gains "
             ">= +3.0 and the other does not regress; AND monotonic "
             "violations == 0 AND replay == 100% for both"),
    "declared": "before cycle-3 training/evaluation"}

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

def _side(model, held, replay):
    return {"held_out": accuracy(model, held), "replay": accuracy(model, replay),
            "monotonic_passed": monotonic_violations(model, held)["passed"],
            "features": model.features}

def _compare(prev: dict, orchestrator, domestic, held, replay,
             prev_id: str = "candidate-0001", cycle: int = 2) -> dict:
    """Same held-out + replay for both candidates; honest verdict.
    Previous candidates are evaluated AS-IS with their original feature
    sets (that is the latest/candidate being replaced); records carry the
    legacy features too, so this is exact, not an approximation."""
    comp = {"previous_candidate": prev_id,
            "evaluated_on": f"cycle-{cycle} held-out + golden replay (same sets, both candidates)",
            "method": ("previous candidate evaluated as-is with its original "
                       "features; current with its features; same records"),
            "orchestrator": {"previous": _side(prev["orchestrator"], held, replay),
                             "current": _side(orchestrator, held, replay)},
            "domestic_model": {"previous": _side(prev["domestic_model"], held, replay),
                               "current": _side(domestic, held, replay)}}
    deltas = {}
    for role in ("orchestrator", "domestic_model"):
        deltas[role] = round(comp[role]["current"]["held_out"]["accuracy"]
                             - comp[role]["previous"]["held_out"]["accuracy"], 4)
    comp["held_out_accuracy_delta"] = deltas
    comp["improved_on_held_out"] = all(d > 0 for d in deltas.values())
    return comp

def _promotion_verdict(comp_vs_latest: dict, evaluation: dict) -> dict:
    """Apply the pre-declared threshold; no post-hoc threshold shopping."""
    d = {k: round(v * 100, 2)
         for k, v in comp_vs_latest["held_out_accuracy_delta"].items()}
    mono_ok = all(evaluation["monotonic_safety"][r]["passed"]
                  for r in ("orchestrator", "domestic_model"))
    replay_ok = all(evaluation["replay"][r]["accuracy"] == 1.0
                    for r in ("orchestrator", "domestic_model"))
    both = all(v >= PROMOTION_THRESHOLD["min_delta_points"] for v in d.values())
    one = (max(d.values()) >= PROMOTION_THRESHOLD["min_delta_points"]
           and min(d.values()) >= 0)
    recommend = bool((both or one) and mono_ok and replay_ok)
    return {"threshold": PROMOTION_THRESHOLD,
            "delta_points_vs_candidate_0001_latest": d,
            "monotonic_ok": mono_ok, "replay_100": replay_ok,
            "recommend_promotion": recommend,
            "verdict": ("PROMOTE: pre-declared threshold met" if recommend else
                        "DO NOT PROMOTE: pre-declared threshold not met")}

def run_cycle(out_root: str | None = None, cycle: int = 1) -> dict:
    out = out_root or os.path.join(ROOT, "artifacts", "hf")
    candidate = f"candidate-{cycle:04d}"
    chain = AuditChain()
    scenario_summary = None
    if cycle == 1:
        records = collect_seed()
        source_note = "seed_synthetic (labelled; not operational data)"
    elif cycle == 2:
        records, scenario_summary = collect_kernel_outcomes()
        source_note = scenario_summary["source_note"]
    else:
        records, scenario_summary = collect_kernel_outcomes(
            n=1200, seed=20261227, cycle=3)
        source_note = (scenario_summary["source_note"] +
                       "; cycle 3: decisive pre-decision features, broader "
                       "approval/authority/adapter failure scenarios")
    replay = golden_replay_cases()
    chain.append("training.collect", "kai",
                 {"cycle": cycle, "records": len(records),
                  "source": records[0]["source"], "replay_cases": len(replay)})
    frozen = freeze_dataset(records + replay)
    signature = sign(canonical(frozen))
    chain.append("training.freeze", "kai", {"dataset_sha256": frozen["sha256"]})

    train, held = split(records)
    orchestrator, domestic = make_orchestrator(v3=cycle >= 3), make_domestic(v3=cycle >= 3)
    # Cycle>=3 hyperparams chosen on train-internal validation only
    # (projected gradient, 1000 epochs, lr 1.0); held-out untouched.
    hp = {"epochs": 1000, "lr": 1.0, "projected": True} if cycle >= 3 else {}
    orch_report = orchestrator.train(train, **hp)
    dom_report = domestic.train(train, **hp)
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
    if cycle == 2:
        prev = _load_previous(out, "candidate-0001")
        if prev:
            comparison = _compare(prev, orchestrator, domestic, held, replay,
                                  "candidate-0001", cycle)
            improved = comparison["improved_on_held_out"]
            comparison["recommendation"] = (
                "candidate-0002 improves held-out accuracy for both models on "
                "kernel-generated outcomes; promotion is the parent/owner decision "
                "(reviewer waived by owner for these stages)"
                if improved else
                "candidate-0002 does NOT clearly improve over candidate-0001/latest "
                "on the same held-out set; do not promote on accuracy grounds")
            comparison["caveat"] = ("cycle-1 held-out was seed-labelled, cycle-2 held-out is "
                                    "kernel-generated; cross-cycle headline numbers are not "
                                    "directly comparable — this same-set comparison is")
            evaluation["comparison_vs_previous"] = comparison
    elif cycle >= 3:
        comparisons = {}
        for prev_id in ("candidate-0001", "candidate-0002"):
            prev = _load_previous(out, prev_id)
            if prev:
                comparisons[prev_id] = _compare(
                    prev, orchestrator, domestic, held, replay, prev_id, cycle)
        # Ablation: same cycle-3 train data, legacy 8/5 features only.
        # Isolates the feature expansion from the data change.
        abl_orch, abl_dom = make_orchestrator(), make_domestic()
        abl_orch.train(train, **hp); abl_dom.train(train, **hp)
        ablation = {
            "method": ("legacy-feature models retrained on the SAME cycle-3 "
                       "train split; difference vs candidate-0003 isolates "
                       "the decisive-feature expansion"),
            "orchestrator_legacy_features": _side(abl_orch, held, replay),
            "domestic_legacy_features": _side(abl_dom, held, replay),
            "candidate_0003_orchestrator": _side(orchestrator, held, replay),
            "candidate_0003_domestic": _side(domestic, held, replay)}
        verdict = (_promotion_verdict(comparisons["candidate-0001"], evaluation)
                   if "candidate-0001" in comparisons else None)
        comparison = {"comparisons": comparisons, "ablation": ablation,
                      "promotion_verdict": verdict,
                      "caveat": ("decisive features are pre-decision observables; "
                                 "several are near-deterministic because the "
                                 "kernel is deterministic — gains show rule-"
                                 "surface capture on scripted scenarios, not "
                                 "production generalization")}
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
              f"Cycle {cycle} data is kernel-generated outcomes from scripted "
              "local scenarios, not production traffic")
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
    cycle = int(sys.argv[1]) if len(sys.argv) > 1 else 3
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
