"""One joint training cycle: collect -> freeze+sign -> train both on the
same snapshot -> evaluate -> write candidate artifacts + signed manifests
+ audit anchor proof. Promotion to latest is gated on svvvuy approval."""
from __future__ import annotations
import hashlib, json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain, ExternalAnchor  # noqa: E402
from .data import collect_seed, golden_replay_cases, split, freeze_dataset, canonical
from .models import make_orchestrator, make_domestic
from .evaluate import evaluate
from .signing import sign

ROOT = os.path.join(os.path.dirname(__file__), "..")
CANDIDATE_ID = "candidate-0001"

class PromotionRefused(Exception):
    pass

def promote_to_latest(approval: dict | None) -> None:
    """Hard gate: no latest without explicit svvvuy approval record."""
    if not approval or approval.get("reviewer") != "svvvuy" \
            or approval.get("decision") != "approved" \
            or approval.get("candidate") != CANDIDATE_ID:
        raise PromotionRefused(
            "promotion to latest refused: requires svvvuy approval record "
            f"for {CANDIDATE_ID}")
    raise PromotionRefused("approval present but promotion is executed by "
                           "the owner/parent after PR review, not here")

def _write(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        if isinstance(obj, str):
            f.write(obj)
        else:
            json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)

def run_cycle(out_root: str | None = None) -> dict:
    out = out_root or os.path.join(ROOT, "artifacts", "hf")
    chain = AuditChain()
    records = collect_seed()
    replay = golden_replay_cases()
    chain.append("training.collect", "kai",
                 {"records": len(records), "source": "seed_synthetic",
                  "replay_cases": len(replay)})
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
    evaluation["gate"] = {"passed": gate_passed,
                          "criteria": "monotonic safety + replay 100% (seed cycle)",
                          "promotion": "candidates only; latest needs svvvuy"}
    chain.append("training.evaluate", "kai", {"gate_passed": gate_passed})

    anchor = ExternalAnchor()
    snap = anchor.anchor(chain)
    ok, why = anchor.verify_against(chain)
    anchor_proof = {"length": snap["length"], "head_hash": snap["head_hash"],
                    "verified": ok, "verify_detail": why,
                    "chain_jsonl_sha256": hashlib.sha256(chain.to_jsonl().encode()).hexdigest(),
                    "note": "local anchor abstraction; production WORM/transparency log is a documented gap"}
    chain.append("training.anchor", "kai", {"head_hash": snap["head_hash"]})

    training_report = {
        "candidate": CANDIDATE_ID, "cycle": 1, "seed_only": True,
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
    _write(os.path.join(model_dir, "orchestrator", "candidates", CANDIDATE_ID, "weights.json"),
           orchestrator.to_dict())
    _write(os.path.join(model_dir, "domestic_model", "candidates", CANDIDATE_ID, "weights.json"),
           domestic.to_dict())
    for name, obj in manifests.items():
        _write(os.path.join(model_dir, "manifests", name), obj)
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. "
           f"Candidates only (`{CANDIDATE_ID}`); `latest/` is promoted only "
           "after svvvuy approval. Kernel has no weights and is never trained. "
           "Cycle 1 is seed data — see manifests/.\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "train.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in train) + "\n")
    _write(os.path.join(ds_dir, "held_out.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in held) + "\n")
    _write(os.path.join(ds_dir, "replay.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in replay) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           "# uaoxxx/dataset\n\nCycle-1 seed dataset (synthetic, labelled). "
           f"Digest: `{frozen['sha256']}`. Not production data.\n")
    return {"candidate": CANDIDATE_ID, "frozen": frozen,
            "training_report": training_report, "evaluation": evaluation,
            "anchor_proof": anchor_proof, "out": out}

if __name__ == "__main__":
    result = run_cycle()
    ev = result["evaluation"]
    print(json.dumps({"candidate": result["candidate"],
                      "dataset_sha256": result["frozen"]["sha256"],
                      "records": result["training_report"]["records"],
                      "held_out": ev["held_out"], "replay": ev["replay"],
                      "alignment": ev["orchestrator_model_alignment"],
                      "gate": ev["gate"]}, indent=2))
