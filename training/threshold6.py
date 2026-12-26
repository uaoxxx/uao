"""Cycle 6: safety-margin threshold selection, fresh final shift.

Cycle 5 lesson: thresholds chosen on validation at the edge of an 86%
reject-recall constraint transferred optimistically -- final reject-recall
80.72-83.10%, below the pre-declared 85% floor, although balanced accuracy
(<=83.22%) and accept-recall (<=84.54%) recovered.

Cycle 6, declared BEFORE any cycle-6 evaluation:
- Cycle-4 and cycle-5 shift sets are exposed: NOT tuned on, NOT judges,
  NOT training data here.
- Thresholds are chosen ONLY on a new validation set with its own axes,
  maximizing balanced accuracy subject to a SAFETY MARGIN:
  validation reject_recall >= 0.90 (not 0.85) AND replay == 100%.
  The full validation curve is documented for every bundle/role.
- Bundles: candidate-0003/0004/0005 with margin-chosen thresholds, plus
  candidate-0006 (class-balanced, broader fresh training on TRAINING axes
  only). The threshold is part of each bundle.
- Final judge: a brand-new shift set, axes programmatically disjoint from
  training, cycle-4 shift, cycle-5 validation+final, and cycle-6
  validation. Generated after thresholds are frozen; touched exactly once.
- Promotion floors (same as cycle 5) in CYCLE6_PROMOTION_THRESHOLD.

If the reject-recall floor fails again, the honest conclusion is that the
safety margin did not suffice and no further tuning cycle on this pattern
is justified without real operational data.
"""
from __future__ import annotations
import copy, json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.shell import ContextPack  # noqa: E402
from .threshold import collect_axes_outcomes, threshold_curve, _side  # noqa: E402

VALIDATION6_AXES = {
    "operations": ["forecast", "allocate", "publish", "reconcile"],
    "unknown_operation": "vaporize",
    "adapters": {"nats_bus": None, "sse_stream": None,
                 "opcua_link": "ambiguous", "lorawan_gateway": "error"},
    "shell_contexts": [
        ContextPack("stadium", "sports", ["nats_bus", "sse_stream"],
                    ["forecast", "publish"]),
        ContextPack("courthouse", "legal", ["opcua_link", "nats_bus"],
                    ["allocate", "reconcile"]),
        ContextPack("bakery", "food", ["sse_stream", "lorawan_gateway"],
                    ["forecast", "allocate"]),
        ContextPack("sawmill", "forestry", ["opcua_link", "lorawan_gateway"],
                    ["publish", "reconcile"]),
    ],
    "record_contexts": ["sports", "legal", "food", "forestry"],
    "resources": ["match:scoreboard", "case:docket", "oven:temperature",
                  "timber:inventory", None],
    "reversibility": {"forecast": 1.0, "allocate": 0.5, "publish": 0.0,
                      "reconcile": 0.5, "vaporize": 0.0},
}
FINAL6_SHIFT_AXES = {
    "operations": ["vaccinate", "dredge", "weld", "catalog"],
    "unknown_operation": "incinerate",
    "adapters": {"zigbee_mesh": None, "snmp_poll": None,
                 "rs485_bus": "ambiguous", "ble_beacon": "error"},
    "shell_contexts": [
        ContextPack("pharmacy", "pharmaceutical",
                    ["zigbee_mesh", "snmp_poll"], ["vaccinate", "catalog"]),
        ContextPack("shipyard", "shipbuilding",
                    ["rs485_bus", "zigbee_mesh"], ["dredge", "weld"]),
        ContextPack("foundry", "metallurgy",
                    ["snmp_poll", "ble_beacon"], ["weld", "catalog"]),
        ContextPack("library_archives", "archival",
                    ["rs485_bus", "ble_beacon"], ["catalog", "vaccinate"]),
    ],
    "record_contexts": ["pharmaceutical", "shipbuilding", "metallurgy",
                        "archival"],
    "resources": ["prescription:inventory", "hull:plates", "furnace:charge",
                  "manuscript:collection", None],
    "reversibility": {"vaccinate": 0.0, "dredge": 0.5, "weld": 0.0,
                      "catalog": 1.0, "incinerate": 0.0},
}

THRESHOLD6_CRITERION = {
    "declared": "before cycle-6 validation/final evaluation",
    "grid": "0.05..0.95 step 0.01",
    "rule": ("maximize balanced accuracy on the cycle-6 VALIDATION set "
             "only, subject to reject_recall >= 0.90 (SAFETY MARGIN: "
             "cycle 5 chose at the edge of an 86% validation constraint "
             "and final reject-recall fell to 80.72-83.10%, below the "
             "85% floor) AND golden replay accuracy == 100%; ties broken "
             "by higher reject_recall, then threshold closest to 0.5"),
    "domestic_adoption": ("adopt a tuned domestic threshold only if its "
                          "validation balanced accuracy improves >= +1.0 "
                          "point over threshold 0.5; otherwise keep 0.5"),
    "guardrail": ("constitutional guardrail (risk>=1 and unknown>=0.5) "
                  "forces reject at any threshold"),
    "exposed_sets": ("cycle-4 shift and cycle-5 validation/final are "
                     "exposed: not tuned on, not judges, not training "
                     "data in cycle 6"),
}
CYCLE6_PROMOTION_THRESHOLD = {
    "declared": "before cycle-6 final shift evaluation",
    "rule": ("recommend promotion of a bundle only if on the cycle-6 "
             "final shift set: orchestrator balanced_accuracy >= 75% AND "
             "accept_recall >= 60% AND reject_recall >= 85% AND domestic "
             "balanced_accuracy does not regress > 2 points vs "
             "candidate-0003/latest (original threshold) on the same set "
             "AND monotonic violations == 0 AND replay == 100% for both"),
    "if_floor_fails_again": ("conclude the safety margin did not suffice; "
                             "no further tuning cycle on this pattern "
                             "without real operational data"),
}


def select_threshold_margin(model, validation, replay, floor=0.90):
    """Max balanced s.t. validation reject_recall>=floor and replay==100%."""
    curve = threshold_curve(model, validation, replay)
    eligible = [c for c in curve if c["reject_recall"] is not None
                and c["reject_recall"] >= floor
                and c["replay_accuracy"] == 1.0]
    if not eligible:
        return {"selected_threshold": 0.5, "eligible": False,
                "reject_recall_floor": floor, "curve": curve,
                "note": "no threshold met margin constraints on "
                        "validation; kept 0.5"}
    best = max(eligible, key=lambda c: (c["balanced_accuracy"],
                                        c["reject_recall"],
                                        -abs(c["threshold"] - 0.5)))
    at_half = next(c for c in curve if c["threshold"] == 0.5)
    return {"selected_threshold": best["threshold"], "eligible": True,
            "reject_recall_floor": floor, "at_selected": best,
            "at_0_5": at_half,
            "validation_balanced_gain_points":
                round((best["balanced_accuracy"]
                       - at_half["balanced_accuracy"]) * 100, 2),
            "curve": curve}


def _all_prior_axes():
    from .data import CONTEXTS
    from .kernel_scenarios import ADAPTERS, OPERATIONS, RESOURCES
    from .shift import (NEW_OPERATIONS, RECORD_CONTEXTS, SHIFT_CONTEXTS,
                        SHIFT_RESOURCES)
    from .threshold import FINAL_SHIFT_AXES, VALIDATION_AXES
    prior = {
        "ops": set(OPERATIONS) | {"destroy", "purge"} | set(NEW_OPERATIONS),
        "adapters": set(ADAPTERS) | {"http", "webhook", "grpc_bridge",
                                     "satellite_link", "legacy_soap"},
        "shell": {c.name for c in SHIFT_CONTEXTS},
        "record": set(CONTEXTS) | set(RECORD_CONTEXTS),
        "resources": {r for r in RESOURCES if r}
                     | {r for r in SHIFT_RESOURCES if r},
    }
    for axes in (VALIDATION_AXES, FINAL_SHIFT_AXES):
        prior["ops"] |= set(axes["operations"]) | {axes["unknown_operation"]}
        prior["adapters"] |= set(axes["adapters"])
        prior["shell"] |= {c.name for c in axes["shell_contexts"]}
        prior["record"] |= set(axes["record_contexts"])
        prior["resources"] |= {r for r in axes["resources"] if r}
    return prior


def _axes6_disjoint_assertions():
    prior = _all_prior_axes()
    seen = {}
    for name, axes in (("validation6", VALIDATION6_AXES),
                       ("final6", FINAL6_SHIFT_AXES)):
        vals = {
            "ops": set(axes["operations"]) | {axes["unknown_operation"]},
            "adapters": set(axes["adapters"]),
            "shell": {c.name for c in axes["shell_contexts"]},
            "record": set(axes["record_contexts"]),
            "resources": {r for r in axes["resources"] if r},
        }
        for key, v in vals.items():
            assert not (v & prior[key]), (name, key, "overlaps prior axes",
                                          v & prior[key])
            assert not (v & seen.get(key, set())), (name, key,
                                                    "validation6/final6 overlap")
            seen.setdefault(key, set()).update(v)


def run_cycle6(out_root: str | None = None,
               signing_key_path: str | None = None,
               allow_key_generation: bool = False) -> dict:
    """Margin threshold selection + one-shot final shift evaluation.

    Order enforced by construction: validation generated, candidate-0006
    trained (training axes only), thresholds selected/frozen, THEN the
    final shift set is generated and evaluated exactly once.
    """
    import hashlib
    from .data import (CONTAMINATION_WARNING, canonical, freeze_dataset,
                       golden_replay_cases)
    from .evaluate import alignment
    from .kernel_scenarios import collect_kernel_outcomes
    from .models import LogisticModel, make_domestic, make_orchestrator
    from .pipeline import _write, write_cycle_artifacts
    from .signing import sign
    root = os.path.join(os.path.dirname(__file__), "..")
    out = out_root or os.path.join(root, "artifacts", "hf")
    replay = golden_replay_cases()
    _axes6_disjoint_assertions()

    def load(candidate):
        models = {}
        for role in ("orchestrator", "domestic_model"):
            path = os.path.join(out, "model", role, "candidates",
                                candidate, "weights.json")
            with open(path) as f:
                models[role] = LogisticModel.from_dict(json.load(f))
        return models

    prior = {c: load(c) for c in
             ("candidate-0003", "candidate-0004", "candidate-0005")}

    # 1) candidate-0006: class-balanced, broader training on TRAINING
    #    axes only (cycle-4 train+held_out artifacts + fresh kernel
    #    scenarios on training axes, new seed). No exposed shift/
    #    validation axes anywhere in training.
    train_records = []
    for fname in ("train.jsonl", "held_out.jsonl"):
        with open(os.path.join(out, "dataset", fname)) as f:
            train_records += [json.loads(line) for line in f if line.strip()]
    fresh, fresh_summary = collect_kernel_outcomes(
        n=1200, seed=20270115, cycle=3,
        id_namespace="cycle6-fresh-seed20270115")
    assert not ({r["operation"] for r in fresh}
                & set(VALIDATION6_AXES["operations"]
                      + FINAL6_SHIFT_AXES["operations"]))
    all_train = train_records + fresh
    n_pos = sum(r["label"] for r in all_train)
    n_neg = len(all_train) - n_pos
    class_weight = {1: round(len(all_train) / (2 * n_pos), 4),
                    0: round(len(all_train) / (2 * n_neg), 4)}
    c6 = {"orchestrator": make_orchestrator(v3=True),
          "domestic_model": make_domestic(v3=True)}
    hp = {"epochs": 1000, "lr": 1.0, "projected": True,
          "class_weight": class_weight}
    c6_train_report = {role: m.train(all_train, **hp)
                       for role, m in c6.items()}

    # 2) New validation set (own axes) -> margin threshold selection ONLY.
    validation, val_summary = collect_axes_outcomes(
        VALIDATION6_AXES, n=600, seed=20270110, prefix="val6")
    selection = {}
    for label, models in (("candidate_0003", prior["candidate-0003"]),
                          ("candidate_0004", prior["candidate-0004"]),
                          ("candidate_0005", prior["candidate-0005"]),
                          ("candidate_0006", c6)):
        selection[label] = {role: select_threshold_margin(m, validation,
                                                          replay)
                            for role, m in models.items()}

    def adopted_threshold(label, role):
        sel = selection[label][role]
        if role == "domestic_model" and (
                not sel["eligible"]
                or sel["validation_balanced_gain_points"] < 1.0):
            return 0.5
        return sel["selected_threshold"]

    def with_threshold(model, t):
        m = copy.deepcopy(model)
        m.decision_threshold = t
        return m

    bundles = {
        "candidate_0003_original_threshold": {
            role: with_threshold(prior["candidate-0003"][role], 0.5)
            for role in prior["candidate-0003"]},
    }
    for cand in ("candidate-0003", "candidate-0004", "candidate-0005",
                 "candidate-0006"):
        models = c6 if cand == "candidate-0006" else prior[cand]
        label = cand.replace("-", "_")
        bundles[f"{label}_margin_threshold"] = {
            role: with_threshold(models[role],
                                 adopted_threshold(label, role))
            for role in models}
    for role in c6:
        c6[role].decision_threshold = adopted_threshold("candidate_0006",
                                                        role)

    # 3) Final shift set: generated now, evaluated exactly once.
    final_records, final_summary = collect_axes_outcomes(
        FINAL6_SHIFT_AXES, n=600, seed=20270120, prefix="shift6")
    majority = round(max(final_summary["label_balance"].values())
                     / len(final_records), 4)
    final_eval = {name: {role: _side(m, final_records, replay)
                         for role, m in models.items()}
                  for name, models in bundles.items()}

    base_dom_bal = final_eval["candidate_0003_original_threshold"][
        "domestic_model"]["shift_balanced"]["balanced_accuracy"]
    verdicts = {}
    for name, ev in final_eval.items():
        orch, dom = ev["orchestrator"], ev["domestic_model"]
        ob, db = orch["shift_balanced"], dom["shift_balanced"]
        checks = {
            "orchestrator_balanced>=75%": ob["balanced_accuracy"] >= 0.75,
            "accept_recall>=60%": ob["accept_recall"] >= 0.60,
            "reject_recall>=85%": ob["reject_recall"] >= 0.85,
            "domestic_balanced_within_2pts_of_latest":
                db["balanced_accuracy"] >= base_dom_bal - 0.02,
            "monotonic_violations==0":
                orch["monotonic_violations"] == 0
                and dom["monotonic_violations"] == 0,
            "replay==100%": orch["replay"]["accuracy"] == 1.0
                            and dom["replay"]["accuracy"] == 1.0,
        }
        verdicts[name] = {"meets_promotion_threshold": all(checks.values()),
                          "checks": checks}
    recommend = [n for n, v in verdicts.items()
                 if v["meets_promotion_threshold"]
                 and n != "candidate_0003_original_threshold"]
    reject_floor_met = any(
        final_eval[n]["orchestrator"]["shift_balanced"]["reject_recall"]
        >= 0.85 for n in verdicts
        if n != "candidate_0003_original_threshold")

    frozen_val = freeze_dataset(validation)
    frozen_final = freeze_dataset(final_records)
    frozen_train = freeze_dataset(all_train + replay)
    report = {
        "cycle": 6,
        "test": ("safety-margin threshold selection (validation "
                 "reject-recall >=90%); one-shot evaluation on brand-new "
                 "final shift axes"),
        "threshold_criterion": THRESHOLD6_CRITERION,
        "promotion_threshold": CYCLE6_PROMOTION_THRESHOLD,
        "methodology": ("cycle-4/5 shift sets exposed: not tuned on, not "
                        "judges, not training data. Thresholds chosen on "
                        "cycle-6 validation axes only with a 90% "
                        "reject-recall safety margin. Final axes "
                        "programmatically disjoint from training, "
                        "cycle-4 shift, cycle-5 validation+final, and "
                        "cycle-6 validation; final set generated after "
                        "thresholds frozen, evaluated exactly once."),
        "validation_summary": val_summary,
        "validation_majority_baseline": round(
            max(val_summary["label_balance"].values()) / len(validation), 4),
        "threshold_selection": {
            label: {role: {k: v for k, v in sel.items() if k != "curve"}
                    for role, sel in roles.items()}
            for label, roles in selection.items()},
        "threshold_curves_validation_only": {
            label: {role: sel["curve"] for role, sel in roles.items()}
            for label, roles in selection.items()},
        "adopted_thresholds": {
            name: {role: m.decision_threshold for role, m in models.items()}
            for name, models in bundles.items()},
        "candidate_0006_training": {
            "class_weight": class_weight,
            "train_records": len(all_train),
            "label_balance": {"accept": n_pos, "reject": n_neg},
            "source": ("cycle-4 training artifacts train+held_out plus "
                       "1200 fresh kernel scenarios on TRAINING axes "
                       "(seed 20270115); exposed shift/validation axes "
                       "excluded"),
            "fresh_summary": fresh_summary,
            "reports": c6_train_report},
        "final_shift_summary": final_summary,
        "final_majority_baseline": majority,
        "final_evaluation": final_eval,
        "verdicts": verdicts,
        "recommend_promotion_of": recommend,
        "reject_recall_floor_met_by_any_margin_bundle": reject_floor_met,
        "conclusion_if_floor_failed": (
            None if recommend else
            "safety margin did not suffice; no further tuning cycle on "
            "this pattern is justified without real operational data"),
        "alignment_final": {
            name: alignment(models["orchestrator"], models["domestic_model"],
                            final_records)
            for name, models in bundles.items()},
        "validation_dataset": {**frozen_val,
                               "signature": sign(canonical(frozen_val), key_path=signing_key_path,
                                allow_generation=allow_key_generation)},
        "final_shift_dataset": {**frozen_final,
                                "signature": sign(canonical(frozen_final), key_path=signing_key_path,
                                allow_generation=allow_key_generation)},
        "contamination_warning": CONTAMINATION_WARNING,
        "limits": ("scripted kernel-generated scenarios, not production; "
                   "validation and final axes share scenario mechanics, "
                   "so threshold transfer is tested across axis names, "
                   "not across truly different decision surfaces; "
                   "unknown_outcome label noise is unobservable "
                   "pre-decision; single validation and final seed"),
    }
    training_report = {
        "candidate": "candidate-0006", "cycle": 6,
        "kernel_generated": True, "production_data": False,
        "source_note": ("class-balanced broader training on training axes "
                        "only + safety-margin validation-chosen decision "
                        "thresholds; final shift evaluation-only"),
        "records": {"train": len(all_train),
                    "validation_threshold_only": len(validation),
                    "final_shift_evaluation_only": len(final_records),
                    "replay": len(replay)},
        "dataset_sha256": frozen_train["sha256"],
        "orchestrator": c6_train_report["orchestrator"],
        "domestic_model": c6_train_report["domestic_model"],
        "adopted_thresholds": {role: c6[role].decision_threshold
                               for role in c6},
        "kernel_trained": False, "trained_at_unix": time.time(),
        "contamination_warning": CONTAMINATION_WARNING}
    manifests = {
        "dataset_digest.json": {**frozen_train,
                                "signature": sign(canonical(frozen_train), key_path=signing_key_path,
                                allow_generation=allow_key_generation)},
        "training_report.json": training_report,
        "evaluation_report.json": {
            "final_shift": final_eval, "verdicts": verdicts,
            "recommend_promotion_of": recommend,
            "gate": {"criteria": CYCLE6_PROMOTION_THRESHOLD["rule"],
                     "promotion": "parent/owner decision"}},
        "threshold6_report.json": report,
    }
    for prior_name in ("anchor_proof.json", "shift_report.json",
                       "threshold_report.json"):
        path = os.path.join(out, "model", "manifests", prior_name)
        if os.path.exists(path):
            with open(path) as f:
                manifests[prior_name] = json.load(f)
    bundle = write_cycle_artifacts(
        out, 6, "candidate-0006",
        {"orchestrator": c6["orchestrator"].to_dict(),
         "domestic_model": c6["domestic_model"].to_dict()},
        manifests, signing_key_path=signing_key_path,
        allow_key_generation=allow_key_generation)
    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. Latest "
           "candidate: `candidate-0006` (cycle 6, class-balanced broader "
           "training + safety-margin validation-chosen decision "
           "thresholds embedded in weights; see "
           "manifests/cycle-0006/threshold6_report.json). Promotion to `latest/` "
           "is the parent/owner decision. Kernel has no weights and is "
           "never trained. Data is kernel-generated scripted scenarios, "
           "not production traffic.\n" + "\n" + CONTAMINATION_WARNING + "\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "cycle6_fresh_training.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in fresh) + "\n")
    _write(os.path.join(ds_dir, "validation6_threshold.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in validation) + "\n")
    _write(os.path.join(ds_dir, "shift6_evaluation.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in final_records) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           "# uaoxxx/dataset\n\nCycle-4 training data (train/held_out/"
           "replay) + shift_evaluation.jsonl (cycle 4, evaluation only) + "
           "validation_threshold.jsonl / shift5_evaluation.jsonl "
           "(cycle 5) + cycle6_fresh_training.jsonl (training axes only) "
           "+ validation6_threshold.jsonl (cycle 6, threshold selection "
           "only) + shift6_evaluation.jsonl (cycle 6 final shift, "
           "evaluation only, touched once). Kernel-generated scripted "
           "scenarios, not production data.\n")
    return {"candidate": "candidate-0006", "cycle": 6, "report": report,
            "bundle": bundle,
            "out": out}


if __name__ == "__main__":
    result = run_cycle6()
    r = result["report"]
    print(json.dumps({
        "validation_balance": r["validation_summary"]["label_balance"],
        "threshold_selection": {
            label: {role: {"selected": sel["selected_threshold"],
                           "eligible": sel["eligible"],
                           "at_selected": sel.get("at_selected"),
                           "at_0_5": sel.get("at_0_5"),
                           "gain_points": sel.get(
                               "validation_balanced_gain_points")}
                    for role, sel in roles.items()}
            for label, roles in r["threshold_selection"].items()},
        "adopted_thresholds": r["adopted_thresholds"],
        "final_balance": r["final_shift_summary"]["label_balance"],
        "final_outcomes": r["final_shift_summary"]["outcome_counts"],
        "final_majority_baseline": r["final_majority_baseline"],
        "final_evaluation": r["final_evaluation"],
        "verdicts": r["verdicts"],
        "recommend_promotion_of": r["recommend_promotion_of"],
        "reject_recall_floor_met_by_any_margin_bundle":
            r["reject_recall_floor_met_by_any_margin_bundle"],
    }, indent=2, ensure_ascii=False))
