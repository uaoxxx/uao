"""Joint training cycles: collect -> freeze+sign -> train both on the same
snapshot -> evaluate -> candidate artifacts + signed manifests + anchor.

Cycle 1: labelled seed data. Cycle 2: kernel-generated outcomes (scripted
scenarios actually run through ToolGateway; not production traffic), plus
an explicit comparison against the previous candidate on the same held-out
set. Promotion to latest is a separate explicit step
(``promote_to_latest`` with an approval record -- svvvuy, or the owner's
documented waiver for these stages -- and an explicit out_root); training
itself never promotes.
"""
from __future__ import annotations
import hashlib, json, os, shutil, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.audit import AuditChain, ExternalAnchor  # noqa: E402
from .data import (CONTAMINATION_WARNING, collect_seed,
                   golden_replay_cases, split, freeze_dataset, canonical)
from .kernel_scenarios import collect_kernel_outcomes
from .models import make_orchestrator, make_domestic, LogisticModel
from .evaluate import evaluate, accuracy, monotonic_violations
from .signing import sign, verify_signature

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

class ManifestConflict(RuntimeError):
    """Refusing to overwrite a preserved per-cycle manifest (T-04)."""

def _serialized(obj) -> bytes:
    """Exact bytes _write puts on disk, so hashes are externally checkable."""
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    if isinstance(obj, str):
        return obj.encode()
    return json.dumps(obj, indent=2, ensure_ascii=False,
                      sort_keys=True).encode()

def _sha256_bytes(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()

def _write_no_overwrite_different(path: str, obj) -> None:
    """T-04: preserved artifacts may be rewritten only byte-identically."""
    body = _serialized(obj)
    if os.path.exists(path):
        with open(path, "rb") as f:
            if f.read() != body:
                raise ManifestConflict(
                    f"refusing to overwrite preserved artifact {path} "
                    "with different content (T-04); use a new cycle/"
                    "candidate instead")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(body)

def write_cycle_artifacts(out: str, cycle: int, candidate: str,
                          weights_by_role: dict, manifests: dict,
                          extra_files: dict | None = None,
                          signing_key_path: str | None = None,
                          allow_key_generation: bool = False) -> dict:
    """Write candidate weights + per-cycle manifests as one signed bundle.

    T-01/T-02: weights.json files are hashed (sha256 over exact file
    bytes) into weights_manifest.json, and the signed bundle digest
    covers BOTH every manifest and every weights file (path -> sha256
    map in bundle_signature.json), so substituted weights are detected.
    T-04: manifests are preserved under model/manifests/cycle-XXXX/ and
    never overwritten with different content; model/manifests/*.json is
    only a latest-cycle mirror for back-compat readers.
    """
    model_dir = os.path.join(out, "model")
    cycle_dir_name = f"cycle-{cycle:04d}"
    weights_info = {}
    files: dict[str, str] = {}
    for role, weights in sorted(weights_by_role.items()):
        rel = f"{role}/candidates/{candidate}/weights.json"
        body = _serialized(weights)
        weights_info[role] = {"path": rel, "sha256": _sha256_bytes(body),
                              "bytes": len(body)}
        files[rel] = weights_info[role]["sha256"]
    manifests = dict(manifests)
    manifests["weights_manifest.json"] = {
        "candidate": candidate, "cycle": cycle, "weights": weights_info,
        "hash_method": "sha256 over exact weights.json file bytes",
        "contamination_warning": CONTAMINATION_WARNING}
    for name, obj in manifests.items():
        files[f"manifests/{cycle_dir_name}/{name}"] = _sha256_bytes(
            _serialized(obj))
    for name, obj in (extra_files or {}).items():
        files[f"manifests/{cycle_dir_name}/{name}"] = _sha256_bytes(
            _serialized(obj))
    bundle_digest = _sha256_bytes(canonical(
        {"candidate": candidate, "cycle": cycle, "files": files}))
    bundle = {"candidate": candidate, "cycle": cycle,
              "bundle_sha256": bundle_digest,
              "covers": ("weights.json for every role + every manifest "
                         "in manifests/" + cycle_dir_name + "/ "
                         "(bundle_signature.json itself excluded)"),
              "files": files,
              "signature": sign(bundle_digest.encode(),
                                key_path=signing_key_path,
                                allow_generation=allow_key_generation)}
    manifests["bundle_signature.json"] = bundle
    # Weights: preserved per candidate, never silently replaced.
    for role, weights in weights_by_role.items():
        _write_no_overwrite_different(
            os.path.join(model_dir, role, "candidates", candidate,
                         "weights.json"), weights)
    cycle_dir = os.path.join(model_dir, "manifests", cycle_dir_name)
    for name, obj in manifests.items():
        _write_no_overwrite_different(os.path.join(cycle_dir, name), obj)
    for name, obj in (extra_files or {}).items():
        _write_no_overwrite_different(os.path.join(cycle_dir, name), obj)
    # Latest-cycle mirror (back-compat); preserved copies live above.
    for name, obj in manifests.items():
        _write(os.path.join(model_dir, "manifests", name), obj)
    return bundle

def verify_bundle(out: str, cycle: int) -> dict:
    """External verification (T-01): recompute every file hash in the
    signed bundle for a cycle and verify the bundle signature. Anyone
    with the artifact tree can run this; no training state needed."""
    model_dir = os.path.join(out, "model")
    path = os.path.join(model_dir, "manifests", f"cycle-{cycle:04d}",
                        "bundle_signature.json")
    with open(path) as f:
        bundle = json.load(f)
    mismatches = []
    for rel, expected in sorted(bundle["files"].items()):
        fpath = os.path.join(model_dir, rel)
        if not os.path.exists(fpath):
            mismatches.append({"path": rel, "problem": "missing"})
            continue
        with open(fpath, "rb") as f:
            actual = _sha256_bytes(f.read())
        if actual != expected:
            mismatches.append({"path": rel, "problem": "sha256 mismatch",
                               "expected": expected, "actual": actual})
    digest = _sha256_bytes(canonical(
        {"candidate": bundle["candidate"], "cycle": bundle["cycle"],
         "files": bundle["files"]}))
    return {"candidate": bundle["candidate"], "cycle": cycle,
            "bundle_sha256": bundle["bundle_sha256"],
            "digest_matches": digest == bundle["bundle_sha256"],
            "signature_valid": verify_signature(
                bundle["signature"], bundle["bundle_sha256"].encode()),
            "file_mismatches": mismatches,
            "passed": digest == bundle["bundle_sha256"]
            and not mismatches
            and verify_signature(bundle["signature"],
                                 bundle["bundle_sha256"].encode())}

def verify_anchor_proof(proof: dict) -> dict:
    """External anchor verification (T-06): rebuild the chain from the
    chain_jsonl embedded in / saved beside the proof and check length,
    head hash and chain integrity -- no in-process state trusted."""
    try:
        chain = AuditChain.from_jsonl(proof["chain_jsonl"])
    except Exception as e:  # tampered/unparseable chain: fail, don't raise
        return {"chain_verified": False, "detail": f"{type(e).__name__}: {e}",
                "length_matches": False, "head_matches": False,
                "chain_jsonl_sha256_matches":
                    _sha256_bytes(proof["chain_jsonl"].encode())
                    == proof.get("chain_jsonl_sha256"),
                "passed": False}
    ok, why = chain.verify()
    return {"chain_verified": ok, "detail": why,
            "length_matches": len(chain.entries) == proof["length"],
            "head_matches": chain.head_hash == proof["head_hash"],
            "chain_jsonl_sha256_matches":
                _sha256_bytes(proof["chain_jsonl"].encode())
                == proof["chain_jsonl_sha256"],
            "passed": bool(ok and len(chain.entries) == proof["length"]
                           and chain.head_hash == proof["head_hash"])}

def _approval_ok(approval, candidate) -> tuple[bool, str]:
    if not approval or approval.get("decision") != "approved":
        return False, "no approved approval record"
    if approval.get("candidate") != candidate:
        return False, f"approval is for {approval.get('candidate')!r}, not {candidate}"
    if approval.get("reviewer") == "svvvuy":
        return True, "svvvuy approval"
    if approval.get("owner_waiver") is True and (
            approval.get("waiver_note") or approval.get("evidence")):
        return True, "documented owner waiver"
    return False, ("requires svvvuy approval or a documented owner waiver "
                   "(owner_waiver=True plus waiver_note/evidence)")

def promote_to_latest(approval: dict | None, candidate: str = CANDIDATE_ID,
                      out_root: str | None = None,
                      signing_key_path: str | None = None,
                      allow_key_generation: bool = False) -> dict:
    """Local, honest promotion (T-01/T-02): copy a signed candidate's
    weights to <role>/latest/weights.json and write a signed
    promotion manifest, gated on svvvuy approval or a documented owner
    waiver. Refuses (PromotionRefused, with the reason) when approval is
    missing/undocumented, when out_root is not explicit, when the
    candidate has no signed bundle covering its weights, when bundle
    verification fails, or when latest already holds different weights
    without approval['replace_existing']=True. Uploading latest/ to HF
    remains a separate owner step; upload_hf refuses latest/ by design.
    """
    ok, why = _approval_ok(approval, candidate)
    if not ok:
        raise PromotionRefused(
            f"promotion to latest refused for {candidate}: {why}")
    if not out_root:
        raise PromotionRefused(
            "promotion to latest refused: approval present but out_root "
            "must be given explicitly so the promotion target is never "
            "implicit")
    model_dir = os.path.join(out_root, "model")
    # Find the signed cycle bundle covering this candidate's weights.
    bundle, cycle = None, None
    manifests_root = os.path.join(model_dir, "manifests")
    if os.path.isdir(manifests_root):
        for name in sorted(os.listdir(manifests_root)):
            if not name.startswith("cycle-"):
                continue
            bpath = os.path.join(manifests_root, name,
                                 "bundle_signature.json")
            if os.path.exists(bpath):
                with open(bpath) as f:
                    found = json.load(f)
                if found.get("candidate") == candidate:
                    bundle, cycle = found, int(name.split("-")[1])
    if bundle is None:
        raise PromotionRefused(
            f"promotion refused: no signed bundle manifest covers "
            f"{candidate} weights (unsigned candidates cannot be promoted)")
    check = verify_bundle(out_root, cycle)
    if not check["passed"]:
        raise PromotionRefused(
            f"promotion refused: bundle verification failed for "
            f"{candidate}: {check}")
    promoted = {}
    for role in ("orchestrator", "domestic_model"):
        rel = f"{role}/candidates/{candidate}/weights.json"
        if rel not in bundle["files"]:
            raise PromotionRefused(
                f"promotion refused: bundle does not cover {rel}")
        src = os.path.join(model_dir, rel)
        dst = os.path.join(model_dir, role, "latest", "weights.json")
        with open(src, "rb") as f:
            body = f.read()
        if os.path.exists(dst):
            with open(dst, "rb") as f:
                existing = f.read()
            if existing != body and not approval.get("replace_existing"):
                raise PromotionRefused(
                    f"promotion refused: {role}/latest already holds "
                    "different weights; set replace_existing=True in the "
                    "approval record to replace them")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(body)
        promoted[role] = {"path": f"{role}/latest/weights.json",
                          "sha256": _sha256_bytes(body),
                          "source": rel}
    promotion = {"candidate": candidate, "cycle": cycle,
                 "approval_basis": why, "approval": approval,
                 "bundle_sha256": bundle["bundle_sha256"],
                 "promoted_weights": promoted,
                 "promoted_at_unix": time.time(),
                 "contamination_warning": CONTAMINATION_WARNING}
    promotion["signature"] = sign(canonical(promotion),
                                  key_path=signing_key_path,
                                  allow_generation=allow_key_generation)
    promo_dir = os.path.join(manifests_root, "promotions")
    _write(os.path.join(promo_dir, f"promotion-{candidate}.json"), promotion)
    _write(os.path.join(manifests_root, "promotion.json"), promotion)
    return promotion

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

def run_cycle(out_root: str | None = None, cycle: int = 1,
              signing_key_path: str | None = None,
              allow_key_generation: bool = False) -> dict:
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
    signature = sign(canonical(frozen), key_path=signing_key_path,
                     allow_generation=allow_key_generation)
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
    evaluation["contamination_warning"] = CONTAMINATION_WARNING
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

    chain.append("training.anchor", "training_pipeline",
                 {"candidate": candidate, "cycle": cycle})
    anchor = ExternalAnchor()
    snap = anchor.anchor(chain)
    ok, why = anchor.verify_against(chain)
    chain_jsonl = chain.to_jsonl() + "\n"
    # T-06: the full chain is embedded in the proof and saved beside it
    # (audit_chain.jsonl in the cycle manifest dir, covered by the signed
    # bundle), so anyone can verify length/head/integrity externally via
    # verify_anchor_proof -- not just this process trusting itself.
    anchor_proof = {"length": snap["length"], "head_hash": snap["head_hash"],
                    "verified": ok, "verify_detail": why,
                    "chain_jsonl": chain_jsonl,
                    "chain_file": f"manifests/cycle-{cycle:04d}/audit_chain.jsonl",
                    "chain_jsonl_sha256": hashlib.sha256(chain_jsonl.encode()).hexdigest(),
                    "external_verification": "training.pipeline.verify_anchor_proof(anchor_proof)",
                    "note": "local anchor abstraction; production WORM/transparency log is a documented gap"}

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
        "contamination_warning": CONTAMINATION_WARNING,
        "trained_at_unix": time.time()}
    manifests = {
        "dataset_digest.json": {**frozen, "signature": signature},
        "training_report.json": training_report,
        "evaluation_report.json": evaluation,
        "anchor_proof.json": anchor_proof,
    }
    bundle = write_cycle_artifacts(
        out, cycle, candidate,
        {"orchestrator": orchestrator.to_dict(),
         "domestic_model": domestic.to_dict()},
        manifests, extra_files={"audit_chain.jsonl": chain_jsonl},
        signing_key_path=signing_key_path,
        allow_key_generation=allow_key_generation)
    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. "
           f"Latest candidate: `{candidate}` (cycle {cycle}). Promotion to "
           "`latest/` requires svvvuy approval or the owner's documented "
           "waiver for these stages, via training.pipeline.promote_to_latest "
           "with an explicit out_root. Kernel has no weights and is never "
           "trained. "
           + ("Cycle 1 is seed data" if cycle == 1 else
              f"Cycle {cycle} data is kernel-generated outcomes from scripted "
              "local scenarios, not production traffic")
           + f" — see manifests/cycle-{cycle:04d}/ (signed bundle covers "
             "weights + manifests).\n\n" + CONTAMINATION_WARNING + "\n")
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
            "comparison": comparison, "anchor_proof": anchor_proof,
            "bundle": bundle, "out": out}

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
