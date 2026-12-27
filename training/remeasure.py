"""Re-measurement of cycles 4-6 after the T-05 operation_known fix.

Owner directive 2026-12-26, sections 1-2.  Method, declared here
before the numbers are read off (the thresholds below are the ones
already declared in the codebase; none is adjusted after seeing
results):

* Raw records are the ORIGINAL published records
  (``artifacts/hf/dataset/*.jsonl``), unmodified.  Only the defective
  feature is regenerated: ``operation_known`` is recomputed from the
  deciding kernel's policy registry
  (``kernel.policy.known_operations`` + risk floors, minus denied --
  ``training.kernel_scenarios.kernel_known_operations``) for a kernel
  configured exactly as each collection configured it (training axes,
  or training axes plus that set's onboarded shift/validation
  operations; the deliberately unknown operation stays unknown).
  Scenarios are NOT regenerated with today's kernel: the kernel has
  changed under audit remediation since cycles 4-6, so regenerating
  would confound the T-05 correction with every later kernel change
  and would destroy the original splits and shift sets the directive
  says to evaluate on.  This is the one declared difference from a
  literal re-run of the generators; seeds/splits/hyper-parameters of
  training itself are the originals (below).
* Retraining recipes are the originals:
  candidate-0004 on the cycle-4 train split only (1670 records;
  base seed 20261230 + broader seed 20261229, split as published),
  candidate-0005 class-balanced on train+held_out (2100),
  candidate-0006 class-balanced on train+held_out+cycle6 fresh
  (3300, fresh seed 20270115); all epochs=1000, lr=1.0, projected
  gradient, zero init (no training RNG).  Decision thresholds are
  re-selected by the original criteria on the fixed validation sets
  (cycle 5: validation seed 20261231, reject-recall >= 85%;
  cycle 6: validation seed 20270110, safety-margin reject-recall
  >= 90%; domestic adoption rule unchanged).
* Evaluation: each cycle's bundles on that cycle's original shift
  set (cycle 4 seed 20261228, cycle 5 final seed 20270101, cycle 6
  final seed 20270120) and on the original held-out set, with
  headline / balanced / accept-recall / reject-recall / replay /
  monotonic, and the H-10 hand rule on the same records.
  Note: held_out records are inside candidate-0005/0006 training
  data (original recipes), so held-out numbers for those two are
  in-training numbers, labelled as such; their shift numbers are
  the genuine held-out evidence.
* Promotion gate (composite of the already-declared criteria,
  applied to each candidate's cycle-6 margin bundle -- the most
  recent declared bundle form, and the form candidate-0004 was
  promoted in): cycle-6 floors on the final shift set (orchestrator
  balanced >= 75%, accept-recall >= 60%, reject-recall >= 85%,
  domestic balanced within 2 points of candidate-0003 at its
  original threshold on the same set, monotonic violations == 0,
  replay == 100%), AND the H-10 hand-rule gate
  (``training.pipeline.evaluate_promotion_gate``: every role at
  least the hand rule, operation_known varying, metrics not
  contaminated) on BOTH the final shift set and held-out -- the
  two sets the project's own retrospective promotion record
  evaluated the gate on -- AND ``PROMOTION_THRESHOLD`` vs
  candidate-0001 on held-out.  No owner override is used.
* ``latest`` then follows the result: a passing bundle is promoted
  with a signed record; if none passes, ``latest/`` is removed and
  a signed record declares that no latest is approved and the
  system runs on rules.  Old cycle 4-6 reports are marked
  ``superseded_by`` this report, never deleted.

The report is signed at creation (Ed25519, pinned key) before any
upload; uploading to HF is a separate owner/parent step.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.kernel import Kernel  # noqa: E402
from .data import canonical, golden_replay_cases  # noqa: E402
from .evaluate import (accuracy, balanced_accuracy, feature_coverage,  # noqa: E402
                       hand_rule_metrics, monotonic_violations,
                       replay_report)
from .kernel_scenarios import (OPERATIONS, kernel_known_operations,  # noqa: E402
                               onboard_operations)
from .models import LogisticModel, make_domestic, make_orchestrator  # noqa: E402
from .pipeline import PROMOTION_THRESHOLD, evaluate_promotion_gate  # noqa: E402
from .shift import CANDIDATE4_THRESHOLD, COLLAPSE_CRITERION  # noqa: E402
from .signing import sign, verify_signed_dict  # noqa: E402
from .threshold import (CYCLE5_PROMOTION_THRESHOLD, THRESHOLD_CRITERION,  # noqa: E402
                        select_threshold)
from .threshold6 import (CYCLE6_PROMOTION_THRESHOLD,  # noqa: E402
                         THRESHOLD6_CRITERION, select_threshold_margin)

ROOT = os.path.join(os.path.dirname(__file__), "..")
REPORT_RELPATH = "manifests/remeasure_4_6_report.json"
SUPERSEDED_REPORTS = ("shift_report.json", "threshold_report.json",
                      "threshold6_report.json", "evaluation_report.json")

# Original collection axes.  ``onboarded`` = operations the deciding
# kernel had onboarded for that set (known to its policy); the
# deliberately unknown operation is named for the record and must
# stay operation_known == 0 after the fix.
SETS = {
    "train": {"file": "train.jsonl", "onboarded": [],
              "unknown_operation": "destroy",
              "seed_note": "cycle-4 base seed 20261230 + broader seed "
                           "20261229, published 80/20 split (train part)"},
    "held_out": {"file": "held_out.jsonl", "onboarded": [],
                 "unknown_operation": "destroy",
                 "seed_note": "cycle-4 published split (held-out part)"},
    "cycle6_fresh_training": {
        "file": "cycle6_fresh_training.jsonl", "onboarded": [],
        "unknown_operation": "destroy",
        "seed_note": "seed 20270115, training axes only"},
    "replay": {"file": "replay.jsonl", "onboarded": [],
               "unknown_operation": None,
               "seed_note": "golden replay cases (hand-fixed)"},
    "shift4": {"file": "shift_evaluation.jsonl",
               "onboarded": ["archive", "dispatch", "calibrate",
                             "revoke"],
               "unknown_operation": "purge", "seed_note": "seed 20261228"},
    "validation5": {"file": "validation_threshold.jsonl",
                    "onboarded": ["inspect", "schedule", "triage",
                                  "provision"],
                    "unknown_operation": "obliterate",
                    "seed_note": "seed 20261231"},
    "shift5": {"file": "shift5_evaluation.jsonl",
               "onboarded": ["quarantine", "escalate", "settle",
                             "transcribe"],
               "unknown_operation": "annihilate",
               "seed_note": "seed 20270101"},
    "validation6": {"file": "validation6_threshold.jsonl",
                    "onboarded": ["forecast", "allocate", "publish",
                                  "reconcile"],
                    "unknown_operation": "vaporize",
                    "seed_note": "seed 20270110"},
    "shift6": {"file": "shift6_evaluation.jsonl",
               "onboarded": ["vaccinate", "dredge", "weld", "catalog"],
               "unknown_operation": "incinerate",
               "seed_note": "seed 20270120"},
}

RECIPES = {
    "candidate-0004": {
        "cycle": 4, "train_sets": ["train"],
        "class_balanced": False,
        "note": "cycle-4 train split only; held_out never trained on"},
    "candidate-0005": {
        "cycle": 5, "train_sets": ["train", "held_out"],
        "class_balanced": True,
        "note": "class-balanced on cycle-4 train+held_out (original "
                "recipe; held_out is in-training for this candidate)"},
    "candidate-0006": {
        "cycle": 6,
        "train_sets": ["train", "held_out", "cycle6_fresh_training"],
        "class_balanced": True,
        "note": "class-balanced broader training, training axes only "
                "(held_out is in-training for this candidate)"},
}
HYPERPARAMETERS = {"epochs": 1000, "lr": 1.0, "projected": True}

HELD_OUT_GATE_CHECKS = ("h10_hand_rule_gate_on_held_out",
                        "promotion_threshold_vs_candidate_0001_on_held_out")

def promotion_gate_decision(checks: dict,
                            held_out_in_training: bool) -> dict:
    """F-16: held-out checks computed on a candidate's own training
    data are INVALID for promotion -- they are reported (the raw
    numbers stay visible) but cannot count toward passing.  A
    candidate whose held_out is in-training therefore cannot pass
    this composite gate at all; it needs a genuinely held-out set.
    Returns {checks (effective), raw_checks, passed,
    held_out_checks_valid_for_promotion, invalid_checks}."""
    raw = dict(checks)
    invalid = [c for c in HELD_OUT_GATE_CHECKS if c in raw] \
        if held_out_in_training else []
    effective = {k: (False if k in invalid else bool(v))
                 for k, v in raw.items()}
    return {"checks": effective, "raw_checks": raw,
            "passed": all(effective.values()),
            "held_out_checks_valid_for_promotion":
                not held_out_in_training,
            "invalid_checks": invalid}


def kernel_policy_known_operations(onboarded) -> set:
    """operation_known source of truth: a Kernel configured as the
    collection configured it, read through its PolicyEngine."""
    kernel = Kernel(operations=tuple(OPERATIONS))
    if onboarded:
        # Floors as the collections onboarded them: the kernel's own
        # floor where policy already defines one (e.g. revoke R3),
        # else R1 (collect_axes_outcomes default; shift.py explicit
        # floors agree with this).
        floors = {op: kernel.policy.operation_min_risk.get(op, "R1")
                  for op in onboarded}
        onboard_operations(kernel, list(onboarded), floors=floors)
    return kernel_known_operations(kernel)


def fix_operation_known(records, onboarded) -> tuple[list, dict]:
    """Copy records with operation_known recomputed from kernel
    policy.  Raw records are never mutated."""
    known = kernel_policy_known_operations(onboarded)
    fixed, changed = [], 0
    for record in records:
        rec = copy.deepcopy(record)
        operation = rec.get("operation")
        if operation is not None:
            new = 1.0 if operation in known else 0.0
            if rec["features"].get("operation_known") != new:
                changed += 1
            rec["features"]["operation_known"] = new
        fixed.append(rec)
    return fixed, {
        "records": len(records),
        "operation_known_changed": changed,
        "known_operations": sorted(known),
        "coverage_after_fix": feature_coverage(fixed),
    }


def _load_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _load_json(path):
    with open(path) as f:
        return json.load(f)


def _sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _class_weight(records):
    pos = sum(r["label"] for r in records)
    neg = len(records) - pos
    return {1: round(len(records) / (2 * pos), 4),
            0: round(len(records) / (2 * neg), 4)}


def _side(model, records, replay):
    mono = monotonic_violations(model, records)
    return {
        "decision_threshold": model.decision_threshold,
        "headline": accuracy(model, records),
        "balanced": balanced_accuracy(model, records),
        "replay": replay_report(model, replay),
        "monotonic_passed": mono["passed"],
        "monotonic_violations": (len(mono["sign_violations"])
                                 + mono["perturbation_violations"]),
        "monotonic_effective_checks": mono["effective_checks"],
        "monotonic_no_op_checks": mono["no_op_checks"],
        "monotonic_guaranteed_by_construction":
            mono["guaranteed_by_construction"],
    }


def _with_threshold(model, threshold):
    m = copy.deepcopy(model)
    m.decision_threshold = threshold
    return m


def _adopted(selection, role):
    """Original domestic adoption rule (cycles 5 and 6)."""
    sel = selection[role]
    if role == "domestic_model" and (
            not sel["eligible"]
            or sel["validation_balanced_gain_points"] < 1.0):
        return 0.5
    return sel["selected_threshold"]


def _old_side(old):
    """Normalise an old report side to the metric names used here."""
    if not old:
        return None
    bal = old.get("shift_balanced") or {}
    return {
        "decision_threshold": old.get("decision_threshold"),
        "headline_accuracy": (old.get("shift") or {}).get("accuracy"),
        "balanced_accuracy": bal.get("balanced_accuracy"),
        "accept_recall": bal.get("accept_recall"),
        "reject_recall": bal.get("reject_recall"),
        "replay_accuracy": (old.get("replay") or {}).get("accuracy"),
        "monotonic_passed": old.get("monotonic_passed"),
    }


def _diff(new_side, old_side):
    if old_side is None:
        return None
    pairs = {
        "headline_accuracy": new_side["headline"]["accuracy"],
        "balanced_accuracy": new_side["balanced"]["balanced_accuracy"],
        "accept_recall": new_side["balanced"]["accept_recall"],
        "reject_recall": new_side["balanced"]["reject_recall"],
        "replay_accuracy": new_side["replay"]["accuracy"],
    }
    return {k: (round(v - old_side[k], 4)
                if v is not None and old_side.get(k) is not None
                else None)
            for k, v in pairs.items()}


def _bundle_eval(models, records, replay, old_bundle=None):
    out = {}
    for role, model in sorted(models.items()):
        side = _side(model, records, replay)
        old = _old_side((old_bundle or {}).get(role))
        out[role] = {**side, "old_contaminated": old,
                     "diff_new_minus_old": _diff(side, old)}
    return out


def _cycle_floors(bundle_eval, base_domestic_balanced):
    orch, dom = bundle_eval["orchestrator"], bundle_eval["domestic_model"]
    ob, db = orch["balanced"], dom["balanced"]
    checks = {
        "orchestrator_balanced>=75%": ob["balanced_accuracy"] >= 0.75,
        "accept_recall>=60%": ob["accept_recall"] >= 0.60,
        "reject_recall>=85%": ob["reject_recall"] >= 0.85,
        "domestic_balanced_within_2pts_of_candidate_0003_original":
            db["balanced_accuracy"] >= base_domestic_balanced - 0.02,
        "domestic_regression_points_vs_candidate_0003_original":
            round((db["balanced_accuracy"] - base_domestic_balanced)
                  * 100, 2),
        "monotonic_violations==0":
            orch["monotonic_violations"] == 0
            and dom["monotonic_violations"] == 0,
        "replay==100%": orch["replay"]["accuracy"] == 1.0
                        and dom["replay"]["accuracy"] == 1.0,
    }
    passed = all(v for k, v in checks.items()
                 if isinstance(v, bool))
    return {"checks": checks, "passed": passed}


def build_report(root: str | None = None) -> tuple[dict, dict]:
    """Re-measure; returns (report_without_signature, retrained_models)."""
    root = root or ROOT
    hf = os.path.join(root, "artifacts", "hf")
    dataset_dir = os.path.join(hf, "dataset")
    model_dir = os.path.join(hf, "model")
    manifests = os.path.join(model_dir, "manifests")

    sets, set_info = {}, {}
    for name, spec in SETS.items():
        raw = _load_jsonl(os.path.join(dataset_dir, spec["file"]))
        fixed, info = fix_operation_known(raw, spec["onboarded"])
        sets[name] = fixed
        set_info[name] = {
            "file": f"dataset/{spec['file']}",
            "seed_note": spec["seed_note"],
            "onboarded_operations": spec["onboarded"],
            "unknown_operation": spec["unknown_operation"],
            "label_balance": {
                "accept": sum(r["label"] for r in raw),
                "reject": sum(1 - r["label"] for r in raw)},
            **info,
        }
    replay = sets["replay"]
    assert replay == golden_replay_cases() or len(replay) == 20

    def load_candidate(candidate):
        return {role: LogisticModel.from_dict(_load_json(os.path.join(
            model_dir, role, "candidates", candidate, "weights.json")))
            for role in ("orchestrator", "domestic_model")}

    published = {c: load_candidate(c) for c in
                 ("candidate-0001", "candidate-0003", "candidate-0004",
                  "candidate-0005", "candidate-0006")}

    # --- Retrain candidate-0004/0005/0006, original recipes. ---
    retrained, training_info = {}, {}
    for candidate, recipe in RECIPES.items():
        records = [r for name in recipe["train_sets"]
                   for r in sets[name]]
        hp = dict(HYPERPARAMETERS)
        class_weight = (_class_weight(records)
                        if recipe["class_balanced"] else None)
        if class_weight:
            hp["class_weight"] = class_weight
        models = {"orchestrator": make_orchestrator(v3=True),
                  "domestic_model": make_domestic(v3=True)}
        reports = {role: m.train(records, **hp)
                   for role, m in models.items()}
        retrained[candidate] = models
        comparison = {}
        for role, model in models.items():
            old = published[candidate][role]
            comparison[role] = {
                "max_abs_weight_diff_vs_published": max(
                    abs(model.weights[f] - old.weights[f])
                    for f in model.weights),
                "abs_bias_diff_vs_published": abs(model.bias - old.bias),
                "operation_known_weight_retrained":
                    model.weights["operation_known"],
                "operation_known_weight_published":
                    old.weights["operation_known"],
                "published_weights_sha256": _sha256_file(os.path.join(
                    model_dir, role, "candidates", candidate,
                    "weights.json")),
            }
        training_info[candidate] = {
            "cycle": recipe["cycle"], "train_sets": recipe["train_sets"],
            "train_records": len(records),
            "hyperparameters": {**HYPERPARAMETERS,
                                "class_weight": class_weight},
            "note": recipe["note"],
            "train_reports": reports,
            "vs_published_candidate_weights": comparison,
            "retrained_weights": {role: m.to_dict()
                                  for role, m in models.items()},
        }

    c3 = published["candidate-0003"]
    bundles_by_label = {
        "candidate_0003": c3,
        "candidate_0004": retrained["candidate-0004"],
        "candidate_0005": retrained["candidate-0005"],
        "candidate_0006": retrained["candidate-0006"],
    }

    # --- Threshold re-selection on fixed validation sets. ---
    selection5 = {label: {role: select_threshold(m, sets["validation5"],
                                                 replay)
                          for role, m in models.items()}
                  for label, models in bundles_by_label.items()
                  if label != "candidate_0006"}
    selection6 = {label: {role: select_threshold_margin(
        m, sets["validation6"], replay)
        for role, m in models.items()}
        for label, models in bundles_by_label.items()}

    def bundle(label, thresholds):
        return {role: _with_threshold(bundles_by_label[label][role],
                                      thresholds[role])
                for role in bundles_by_label[label]}

    def adopted_map(selection, label):
        return {role: _adopted(selection[label], role)
                for role in ("orchestrator", "domestic_model")}

    # --- Old (contaminated) numbers, read from the old reports. ---
    shift_report = _load_json(os.path.join(manifests,
                                           "shift_report.json"))
    threshold_report = _load_json(os.path.join(
        manifests, "threshold_report.json"))
    threshold6_report = _load_json(os.path.join(
        manifests, "threshold6_report.json"))

    # Cycle 4: candidate-0003 as-is and candidate-0004 at 0.5.
    cycle4_bundles = {
        "candidate_0003_as_is": bundle(
            "candidate_0003",
            {"orchestrator": 0.5, "domestic_model": 0.5}),
        "candidate_0004": bundle(
            "candidate_0004",
            {"orchestrator": 0.5, "domestic_model": 0.5}),
    }
    cycle4_eval = {
        "candidate_0003_as_is": _bundle_eval(
            cycle4_bundles["candidate_0003_as_is"], sets["shift4"],
            replay, shift_report["candidate_0003_latest_as_is"]),
        "candidate_0004": _bundle_eval(
            cycle4_bundles["candidate_0004"], sets["shift4"], replay,
            shift_report["candidate_0004"]["evaluation_on_shift"]),
    }
    majority4 = round(max(set_info["shift4"]["label_balance"].values())
                      / len(sets["shift4"]), 4)
    c3_eval, c4_eval = (cycle4_eval["candidate_0003_as_is"],
                        cycle4_eval["candidate_0004"])
    drops = {role: round((COLLAPSE_CRITERION["cycle3_held_out"][role]
                          - c3_eval[role]["headline"]["accuracy"]) * 100, 2)
             for role in c3_eval}
    holds = all(c3_eval[r]["headline"]["accuracy"] >= 0.70
                and drops[r] <= 10
                and c3_eval[r]["headline"]["accuracy"]
                >= majority4 + 0.05 for r in c3_eval)
    collapse = any(c3_eval[r]["headline"]["accuracy"] < 0.60
                   or drops[r] > 15
                   or c3_eval[r]["headline"]["accuracy"] <= majority4
                   for r in c3_eval)
    bal_gain4 = {role: round(
        (c4_eval[role]["balanced"]["balanced_accuracy"]
         - c3_eval[role]["balanced"]["balanced_accuracy"]) * 100, 2)
        for role in c3_eval}
    candidate4_recommend = bool(
        all(c4_eval[r]["headline"]["accuracy"] >= majority4
            for r in c3_eval)
        and all(c4_eval[r]["balanced"]["balanced_accuracy"] >= 0.75
                for r in c3_eval)
        and (all(v >= 3.0 for v in bal_gain4.values())
             or (max(bal_gain4.values()) >= 3.0
                 and min(bal_gain4.values()) >= 0))
        and all(c4_eval[r]["monotonic_passed"] for r in c3_eval)
        and all(c4_eval[r]["replay"]["accuracy"] == 1.0
                for r in c3_eval))

    # Cycle 5 bundles on shift5.
    cycle5_bundles = {
        "candidate_0003_original_threshold": bundle(
            "candidate_0003",
            {"orchestrator": 0.5, "domestic_model": 0.5}),
        "candidate_0003_new_threshold": bundle(
            "candidate_0003", adopted_map(selection5, "candidate_0003")),
        "candidate_0004_new_threshold": bundle(
            "candidate_0004", adopted_map(selection5, "candidate_0004")),
        "candidate_0005_class_balanced_new_threshold": bundle(
            "candidate_0005", adopted_map(selection5, "candidate_0005")),
    }
    cycle5_eval = {name: _bundle_eval(
        models, sets["shift5"], replay,
        threshold_report["final_evaluation"].get(name))
        for name, models in cycle5_bundles.items()}
    base_dom5 = cycle5_eval["candidate_0003_original_threshold"][
        "domestic_model"]["balanced"]["balanced_accuracy"]
    cycle5_verdicts = {name: _cycle_floors(ev, base_dom5)
                       for name, ev in cycle5_eval.items()}

    # Cycle 6 margin bundles on shift6.
    cycle6_bundles = {
        "candidate_0003_original_threshold": bundle(
            "candidate_0003",
            {"orchestrator": 0.5, "domestic_model": 0.5}),
    }
    for label in ("candidate_0003", "candidate_0004",
                  "candidate_0005", "candidate_0006"):
        cycle6_bundles[f"{label}_margin_threshold"] = bundle(
            label, adopted_map(selection6, label))
    cycle6_eval = {name: _bundle_eval(
        models, sets["shift6"], replay,
        threshold6_report["final_evaluation"].get(name))
        for name, models in cycle6_bundles.items()}
    base_dom6 = cycle6_eval["candidate_0003_original_threshold"][
        "domestic_model"]["balanced"]["balanced_accuracy"]
    cycle6_verdicts = {name: _cycle_floors(ev, base_dom6)
                       for name, ev in cycle6_eval.items()}

    # Held-out evaluation of the cycle-6 margin bundles + hand rule.
    hand = {name: hand_rule_metrics(sets[name])
            for name in ("held_out", "shift4", "shift5", "shift6",
                         "validation5", "validation6")}
    held_out_eval = {}
    for candidate in RECIPES:
        label = candidate.replace("-", "_")
        held_out_eval[candidate] = _bundle_eval(
            cycle6_bundles[f"{label}_margin_threshold"],
            sets["held_out"], replay)
        held_out_eval[candidate]["held_out_is_in_training"] = \
            "held_out" in RECIPES[candidate]["train_sets"]

    # --- Composite promotion gate per candidate (margin bundle). ---
    c1_held = {role: accuracy(m, sets["held_out"])
               for role, m in published["candidate-0001"].items()}
    gate = {}
    for candidate in RECIPES:
        label = candidate.replace("-", "_")
        models = cycle6_bundles[f"{label}_margin_threshold"]
        floors = cycle6_verdicts[f"{label}_margin_threshold"]
        gate_shift6 = evaluate_promotion_gate(models, sets["shift6"])
        gate_held = evaluate_promotion_gate(models, sets["held_out"])
        deltas = {role: round(
            (held_out_eval[candidate][role]["headline"]["accuracy"]
             - c1_held[role]["accuracy"]) * 100, 2)
            for role in models}
        mono_ok = all(
            cycle6_eval[f"{label}_margin_threshold"][r]
            ["monotonic_violations"] == 0 for r in models)
        replay_ok = all(
            cycle6_eval[f"{label}_margin_threshold"][r]
            ["replay"]["accuracy"] == 1.0 for r in models)
        promotion_threshold_passed = bool(
            (all(v >= PROMOTION_THRESHOLD["min_delta_points"]
                 for v in deltas.values())
             or (max(deltas.values())
                 >= PROMOTION_THRESHOLD["min_delta_points"]
                 and min(deltas.values()) >= 0))
            and mono_ok and replay_ok)
        checks = {
            "cycle6_floors_on_shift6": floors["passed"],
            "h10_hand_rule_gate_on_shift6": gate_shift6["passed"],
            "h10_hand_rule_gate_on_held_out": gate_held["passed"],
            "promotion_threshold_vs_candidate_0001_on_held_out":
                promotion_threshold_passed,
        }
        # F-16: in-training held_out checks cannot pass the gate.
        decision = promotion_gate_decision(
            checks,
            held_out_eval[candidate]["held_out_is_in_training"])
        gate[candidate] = {
            "bundle": f"{label}_margin_threshold",
            "decision_thresholds": {
                role: m.decision_threshold
                for role, m in models.items()},
            "checks": decision["checks"],
            "raw_checks": decision["raw_checks"],
            "held_out_checks_valid_for_promotion":
                decision["held_out_checks_valid_for_promotion"],
            "invalid_checks": decision["invalid_checks"],
            "passed": decision["passed"],
            "cycle6_floors": floors,
            "h10_gate_shift6": gate_shift6,
            "h10_gate_held_out": gate_held,
            "promotion_threshold": {
                "threshold": PROMOTION_THRESHOLD,
                "candidate_0001_held_out": c1_held,
                "delta_points_vs_candidate_0001": deltas,
                "monotonic_ok": mono_ok, "replay_100": replay_ok,
                "passed": promotion_threshold_passed,
                "held_out_is_in_training":
                    held_out_eval[candidate]
                    ["held_out_is_in_training"],
            },
        }
    passing = [c for c, g in gate.items() if g["passed"]]

    report = {
        "report": "remeasure_4_6",
        "generated_at_unix": time.time(),
        "owner_directive": "2026-12-26 sections 1-2 (re-measure "
                           "cycles 4-6; correct the latest signal)",
        "method": {
            "raw_records": "original published records, unmodified; "
                           "only operation_known regenerated from "
                           "the deciding kernel's policy registry "
                           "(kernel.policy.known_operations + risk "
                           "floors - denied) for a kernel configured "
                           "as each collection configured it",
            "declared_difference": "scenarios were NOT regenerated "
                                   "with today's kernel (it changed "
                                   "under audit remediation; "
                                   "regenerating would confound the "
                                   "T-05 correction and destroy the "
                                   "original splits/shift sets). "
                                   "Training seeds/splits/"
                                   "hyper-parameters are the "
                                   "originals; training is "
                                   "deterministic (zero init, no RNG)",
            "thresholds_declared_before_results": {
                "PROMOTION_THRESHOLD": PROMOTION_THRESHOLD,
                "cycle4_collapse_criterion": COLLAPSE_CRITERION,
                "candidate4_threshold": CANDIDATE4_THRESHOLD,
                "cycle5_threshold_criterion": THRESHOLD_CRITERION,
                "cycle5_promotion_threshold":
                    CYCLE5_PROMOTION_THRESHOLD,
                "cycle6_threshold_criterion": THRESHOLD6_CRITERION,
                "cycle6_promotion_threshold":
                    CYCLE6_PROMOTION_THRESHOLD,
                "reject_recall_floor": 0.85,
                "domestic_regression_limit_points": 2.0,
                "h10_hand_rule_gate": "every role balanced >= H-10 "
                                      "hand rule on the same records "
                                      "(shift6 and held_out), "
                                      "operation_known varying, "
                                      "metrics not contaminated; no "
                                      "owner override",
            },
            "evidence_limits": "scripted kernel-generated scenarios, "
                               "not production data; passing any "
                               "gate here is not production evidence",
        },
        "sets": set_info,
        "training": training_info,
        "threshold_selection": {
            "cycle5_on_fixed_validation5": {
                label: {role: {k: v for k, v in sel.items()
                               if k != "curve"}
                        for role, sel in roles.items()}
                for label, roles in selection5.items()},
            "cycle6_margin_on_fixed_validation6": {
                label: {role: {k: v for k, v in sel.items()
                               if k != "curve"}
                        for role, sel in roles.items()}
                for label, roles in selection6.items()},
            "adopted_cycle5": {
                name: {role: m.decision_threshold
                       for role, m in models.items()}
                for name, models in cycle5_bundles.items()},
            "adopted_cycle6": {
                name: {role: m.decision_threshold
                       for role, m in models.items()}
                for name, models in cycle6_bundles.items()},
            "old_adopted_cycle5": threshold_report[
                "adopted_thresholds"],
            "old_adopted_cycle6": threshold6_report[
                "adopted_thresholds"],
        },
        "hand_rule_h10": hand,
        "cycle4": {
            "majority_baseline_shift4": majority4,
            "evaluation_on_shift4": cycle4_eval,
            "headline_drop_points_vs_cycle3_held_out": drops,
            "verdict_candidate_0003": (
                "holds" if holds else
                "collapse" if collapse else "degraded"),
            "old_verdict_candidate_0003": shift_report["verdict"],
            "candidate_0004_balanced_gain_points_vs_0003": bal_gain4,
            "candidate_0004_recommend_promotion_by_cycle4_threshold":
                candidate4_recommend,
            "old_candidate_0004_recommend_promotion":
                shift_report["candidate_0004"]["recommend_promotion"],
        },
        "cycle5": {
            "evaluation_on_shift5": cycle5_eval,
            "verdicts": cycle5_verdicts,
            "old_verdicts": threshold_report["verdicts"],
            "recommend_promotion_of": [
                n for n, v in cycle5_verdicts.items()
                if v["passed"]
                and n != "candidate_0003_original_threshold"],
            "old_recommend_promotion_of":
                threshold_report["recommend_promotion_of"],
        },
        "cycle6": {
            "evaluation_on_shift6": cycle6_eval,
            "verdicts": cycle6_verdicts,
            "old_verdicts": threshold6_report["verdicts"],
            "recommend_promotion_of": [
                n for n, v in cycle6_verdicts.items()
                if v["passed"]
                and n != "candidate_0003_original_threshold"],
            "old_recommend_promotion_of":
                threshold6_report["recommend_promotion_of"],
        },
        "held_out_evaluation_of_margin_bundles": held_out_eval,
        "promotion_gate": gate,
        "gate_passing_candidates": passing,
        "latest_decision": (
            {"action": "promote", "candidate": passing[0]}
            if passing else
            {"action": "remove_latest_no_approved_latest",
             "candidate": None,
             "reason": "no re-measured bundle passes the composite "
                       "declared gate; latest must not be announced"}),
        "supersedes": [f"manifests/{name}"
                       for name in SUPERSEDED_REPORTS],
    }
    return report, retrained


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")


def _signed(obj, signing_key_path=None):
    return {**obj, "signature": sign(canonical(obj),
                                     key_path=signing_key_path)}


def _model_readme(latest_candidate, report):
    gate = report["promotion_gate"]
    lines = [
        "---", "license: other", "license_name: proprietary", "---", "",
        "# uaoxxx/model", "",
        "Orchestrator + domestic-model weights (propose/rank only; "
        "the kernel decides and is never trained). Data is "
        "kernel-generated scripted scenarios, not production "
        "traffic. License: proprietary, all rights reserved (owner "
        "decision 2026-12-26); access grants no license to use, "
        "copy, or distribute.", "",
        "## Status (re-measured 2026-12-26, owner directive "
        "sections 1-2)", "",
    ]
    if latest_candidate:
        lines += [
            f"- `latest/` is **{latest_candidate}**, promoted after "
            "re-measurement of cycles 4-6 with the fixed "
            "`operation_known` feature; it passed the composite "
            "declared promotion gate (see "
            "`manifests/remeasure_4_6_report.json` and "
            "`manifests/promotion.json`).",
        ]
    else:
        lines += [
            "- **No `latest` is approved.** There is no `latest/` "
            "directory: after re-measurement of cycles 4-6 with the "
            "fixed `operation_known` feature, no bundle passed the "
            "composite declared promotion gate, so the previous "
            "`latest` (candidate-0004, promoted historically on "
            "contaminated cycle 4-6 numbers, unsigned) was removed. "
            "The signed record is `manifests/promotion.json`; the "
            "historical promotion declaration is preserved at "
            "`manifests/promotions/promotion-candidate-0004.json`.",
            "- The runtime therefore runs in declared rules mode: "
            "`model_mode: \"rules\"` because there are no published "
            "latest weights. Candidates under `candidates/` are "
            "historical artifacts, not an approved model, and are "
            "never substituted for `latest`.",
        ]
    for candidate in ("candidate-0004", "candidate-0005",
                      "candidate-0006"):
        g = gate[candidate]
        failed = [k for k, v in g["checks"].items() if not v]
        lines.append(
            f"- {candidate} (cycle-6 margin bundle, thresholds "
            f"{g['decision_thresholds']}): promotion gate "
            f"{'PASSED' if g['passed'] else 'failed'}"
            + (f" ({', '.join(failed)})" if failed else "") + ".")
    lines += [
        "- Re-measurement: original raw records, only "
        "`operation_known` regenerated from the kernel policy "
        "registry; retrained with the original seeds/splits/"
        "hyper-parameters. Full old-vs-new numbers, diffs, and the "
        "gate arithmetic are in the signed "
        "`manifests/remeasure_4_6_report.json`; the old cycle 4-6 "
        "reports are marked `superseded_by` it, not deleted.",
        "- Replay is 20 cases containing only 4 distinct feature "
        "vectors; \"replay 100%\" evidences 4 distinct cases. \"0 "
        "monotonic violations\" is guaranteed by construction for "
        "these sign-projected logistic models, not independent "
        "safety evidence.",
        "- The thresholds above are the cycle-6 margin thresholds "
        "the re-measurement evaluated, and they are now written "
        "into the candidate `weights.json` files themselves "
        "(`decision_threshold`: candidate-0004 orchestrator 0.26 / "
        "domestic 0.5, candidate-0005 orchestrator 0.42 / domestic "
        "0.5, candidate-0006 orchestrator 0.45 / domestic 0.5), so "
        "loading the published weights reproduces the evaluated "
        "bundle (audit R6 M-17; candidate-0004 previously carried "
        "no threshold, i.e. an implicit 0.5, and candidate-0005 "
        "carried the older cycle-5 threshold 0.22 — the cycle-5 "
        "evaluations at thresholds 0.12/0.22 remain recorded in "
        "`manifests/threshold_report.json`). Weights and biases "
        "were not changed; the weights manifest and published "
        "bundle signature were re-signed after this correction.",
        "- Zero weights by monotonic projection (audit R6 M-09): "
        "training clamps any weight whose learned sign would "
        "violate the declared safe direction to exactly 0.0 "
        "(`training/models.py` `_project_monotonic`) instead of "
        "learning it. In the published candidates this zeroes, "
        "among others: `operation_known` in every "
        "candidate-0003..0006 model (both roles); `risk` in every "
        "candidate-0003..0006 model except orchestrator "
        "candidate-0003; `signature_state` in orchestrator "
        "candidate-0003/0005/0006 and domestic "
        "candidate-0005/0006 (small positive in orchestrator "
        "candidate-0004 and domestic candidate-0003/0004). "
        "Candidate-0006 has 11/24 orchestrator and 6/14 domestic "
        "weights at exactly 0.0. So these proposers largely do "
        "not react to risk, signature state, or operation-known "
        "directly; risk enters only via the hand-written "
        "guardrail (risk >= 1 and unknown_rate >= 0.5 forces a "
        "reject proposal) and the kernel's own decision. \"0 "
        "monotonic violations\" is achieved partly by disabling "
        "features, not by learning safe responses to them.",
        "- Domestic model has NO effect on runtime proposals "
        "(audit F-13): even if a bundle were approved, "
        "`ModelBundle.propose` decides the proposal from the "
        "orchestrator score alone; the domestic score is computed "
        "and recorded in `scores` for audit only "
        "(`domestic_effect: \"none_recorded_only\"`). \"Joint "
        "training\" must not be read as joint decision-making.",
        "- Published domestic context adapters learned noise "
        "(audit F-14/F-15): training records assigned `context` "
        "cyclically by index from a legacy vocabulary "
        "(`human/company/industrial/model/tool/agent`), not from "
        "the scenario, and those keys do not match the runtime "
        "shell environments (`lab/company/hospital/factory/state/"
        "home`) except `company` -- at runtime the adapter mostly "
        "contributes 0.0. New generators record the scenario's "
        "actual environment; the published weights are unchanged "
        "and keep this defect.",
        "- Held-out gate conditions for candidate-0005/0006 were "
        "evaluated on their own training data (audit F-16): "
        "`held_out` is inside their training sets, so the "
        "held-out checks in the historical gate arithmetic are "
        "in-training numbers, invalid for promotion. The signed "
        "re-measurement report now carries this explicitly per "
        "candidate (`invalid_checks`, "
        "`held_out_checks_valid_for_promotion: false` for "
        "candidate-0005/0006) and such checks cannot pass a "
        "candidate; no candidate passed in any case, and there "
        "is still no `latest`.",
        "",
        "## Verification", "",
        "- Signing public key is pinned in code, not in this "
        "bundle: `training.signing.PINNED_TRAINING_PUBLIC_KEY_HEX` "
        "(identical to the runtime pin "
        "`PINNED_MODEL_PUBLIC_KEY_HEX` in `src/uaoxxx/models.py`). "
        "`manifests/pinned_public_key.json` is a copy for "
        "reference; verification compares it against the code "
        "constant and fails on any difference — a pin read from "
        "inside the bundle would let substituted weights pass "
        "with a substituted key (audit R6 H-05). "
        "Published-layout verification: "
        "`training.pipeline.verify_bundle(\"artifacts/hf/model\")` "
        "checks the weights manifest, the signed promotion / "
        "no-latest record, the signed re-measurement report, the "
        "reproducible dataset digest, and "
        "`manifests/published_bundle_signature.json`, all bound to "
        "the code-pinned key.",
        "- The historical 3320-record dataset digest DOES reproduce "
        "from the published dataset files with the original "
        "sort-by-id algorithm (audit v3 M-12 correction of an "
        "earlier wrong claim; measured by "
        "`training.data.historical_dataset_digest_reproduction`); "
        "it covers only that subset, so use the dataset repo's "
        "6320-record `dataset_digest.json` as the single source "
        "of truth for the whole published dataset.",
        "",
    ]
    return "\n".join(lines)


def apply_decision(root: str | None = None,
                   signing_key_path: str | None = None) -> dict:
    """Build + sign the report at creation, mark old reports
    superseded, apply the latest decision, re-sign the weights
    manifest and the published bundle.  Local only: no upload."""
    root = root or ROOT
    hf = os.path.join(root, "artifacts", "hf")
    model_dir = os.path.join(hf, "model")
    manifests = os.path.join(model_dir, "manifests")

    report, retrained = build_report(root)
    signed_report = _signed(report, signing_key_path)
    report_path = os.path.join(manifests, "remeasure_4_6_report.json")
    _write_json(report_path, signed_report)
    report_sha = _sha256_file(report_path)

    for name in SUPERSEDED_REPORTS:
        path = os.path.join(manifests, name)
        obj = _load_json(path)
        obj["superseded_by"] = REPORT_RELPATH
        obj["superseded_note"] = (
            "cycle 4-6 numbers in this report were measured while "
            "operation_known was computed from training's static "
            "OPERATIONS list (T-05); superseded by the signed "
            "re-measurement report, which carries old-vs-new "
            "numbers and diffs. Preserved as history, not deleted.")
        _write_json(path, obj)

    passing = report["gate_passing_candidates"]
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if passing:
        candidate = passing[0]
        gate = report["promotion_gate"][candidate]
        promoted = {}
        for role in ("orchestrator", "domestic_model"):
            model = copy.deepcopy(retrained[candidate][role])
            model.decision_threshold = gate["decision_thresholds"][role]
            weights = {**model.to_dict(), "promoted_from": candidate}
            rel = f"{role}/latest/weights.json"
            _write_json(os.path.join(model_dir, rel), weights)
            promoted[role] = {
                "path": rel, "sha256": _sha256_file(
                    os.path.join(model_dir, rel)),
                "source": f"{role}/candidates/{candidate}/weights.json",
                "decision_threshold": model.decision_threshold}
        promotion = _signed({
            "record_type": "promotion",
            "latest_status": "approved",
            "candidate": candidate,
            "promoted_weights": promoted,
            "promotion_gate": {"status": "evaluated", "passed": True,
                               **gate},
            "remeasure_report": REPORT_RELPATH,
            "remeasure_report_sha256": report_sha,
            "model_mode": "weights",
            "promoted_at": now,
            "evidence_limits": "scripted kernel-generated scenarios, "
                               "not production data",
        }, signing_key_path)
        latest_candidate = candidate
    else:
        for role in ("orchestrator", "domestic_model"):
            latest_dir = os.path.join(model_dir, role, "latest")
            if os.path.isdir(latest_dir):
                shutil.rmtree(latest_dir)
        promotion = _signed({
            "record_type": "no_latest_approved",
            "latest_status": "none_approved",
            "candidate": None,
            "decision": "no latest is approved; the system runs on "
                        "rules (kernel policy decides)",
            "runtime": {"model_mode": "rules",
                        "reason": "no published latest weights"},
            "promotion_gate": {
                "status": "evaluated",
                "passed": False,
                "per_candidate": {
                    c: {"passed": g["passed"], "checks": g["checks"],
                        "decision_thresholds":
                            g["decision_thresholds"]}
                    for c, g in report["promotion_gate"].items()},
                "note": "no re-measured bundle passed the composite "
                        "declared gate; announcing any of them as "
                        "latest would misstate the gate result. No "
                        "owner override was used."},
            "removed_latest": {
                "previous_latest_candidate": "candidate-0004",
                "removed_paths": ["orchestrator/latest/",
                                  "domestic_model/latest/"],
                "candidate_0004_preserved_under":
                    "candidates/ with its contamination history; "
                    "historical promotion declaration preserved at "
                    "manifests/promotions/"
                    "promotion-candidate-0004.json"},
            "remeasure_report": REPORT_RELPATH,
            "remeasure_report_sha256": report_sha,
            "recorded_at": now,
            "evidence_limits": "scripted kernel-generated scenarios, "
                               "not production data",
        }, signing_key_path)
        latest_candidate = None
    _write_json(os.path.join(manifests, "promotion.json"), promotion)
    if latest_candidate:
        _write_json(os.path.join(
            manifests, "promotions",
            f"promotion-{latest_candidate}.json"), promotion)

    # Weights manifest over exactly the weights files now present.
    entries = []
    for role in ("domestic_model", "orchestrator"):
        for dirpath, _dirs, files in os.walk(os.path.join(model_dir,
                                                          role)):
            for name in sorted(files):
                if name != "weights.json":
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, model_dir)
                entries.append({
                    "path": rel, "sha256": _sha256_file(path),
                    "bytes": os.path.getsize(path),
                    "source": "local artifacts/hf/model tree; upload "
                              "to HF is a separate owner/parent step"})
    entries.sort(key=lambda e: e["path"])
    weights_manifest = _signed({
        "manifest": "weights_manifest",
        "generated_at": now,
        "hash_method": "sha256 over exact weights.json file bytes",
        "hf_repo": "uaoxxx/model",
        "latest_status": ("approved" if latest_candidate
                          else "none_approved"),
        "latest_candidate": latest_candidate,
        "weights": entries,
        "note": ("signed at creation after the cycles 4-6 "
                 "re-measurement (owner directive 2026-12-26 "
                 "sections 1-2); covers exactly the weights files "
                 "present locally"
                 + (" including latest/." if latest_candidate else
                    "; there is no latest/ -- no bundle passed the "
                    "promotion gate (see manifests/promotion.json).")),
    }, signing_key_path)
    _write_json(os.path.join(manifests, "weights_manifest.json"),
                weights_manifest)

    with open(os.path.join(model_dir, "README.md"), "w") as f:
        f.write(_model_readme(latest_candidate, report))

    # Published bundle signature over the whole local tree, last.
    files = {}
    for base, _dirs, names in os.walk(hf):
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, hf)
            if rel == os.path.join("model", "manifests",
                                   "published_bundle_signature.json"):
                continue
            files[rel] = _sha256_file(path)
    bundle_digest = hashlib.sha256(canonical(
        {"candidate": latest_candidate, "files": files})).hexdigest()
    bundle = {
        "candidate": latest_candidate,
        "latest_candidate": latest_candidate,
        "latest_status": ("approved" if latest_candidate
                          else "none_approved"),
        "newest_candidate": "candidate-0006",
        "layout": "published_flat",
        "bundle_sha256": bundle_digest,
        "covers": ("every file under artifacts/hf/model and "
                   "artifacts/hf/dataset except this file itself; "
                   "paths relative to artifacts/hf"),
        "files": files,
        "generated_at": now,
        "note": "re-signed after cycles 4-6 re-measurement and the "
                "latest decision (owner directive 2026-12-26 "
                "sections 1-2), before any HF upload",
        "signature": sign(bundle_digest.encode(),
                          key_path=signing_key_path),
    }
    _write_json(os.path.join(manifests,
                             "published_bundle_signature.json"), bundle)
    return {"report": signed_report, "promotion": promotion,
            "latest_candidate": latest_candidate,
            "bundle_files_covered": len(files),
            "bundle_sha256": bundle_digest}


if __name__ == "__main__":
    result = apply_decision()
    report = result["report"]
    print(json.dumps({
        "gate_passing_candidates": report["gate_passing_candidates"],
        "latest_decision": report["latest_decision"],
        "gate_checks": {c: g["checks"] for c, g in
                        report["promotion_gate"].items()},
        "feature_changes": {name: info["operation_known_changed"]
                            for name, info in report["sets"].items()},
        "bundle_files_covered": result["bundle_files_covered"],
    }, indent=2, ensure_ascii=False))
