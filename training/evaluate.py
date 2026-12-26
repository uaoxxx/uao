"""Measured evaluation: monotonic safety, replay, held-out, bias, alignment.
Every number carries its sample size; seed-data limits are stated, not hidden.

Comprehensive-audit honesty corrections (M-01/M-02/M-03, H-10):
* Replay accuracy is reported with the number of DISTINCT feature
  vectors: the published replay set is 20 cases but only 4 distinct
  vectors, so "replay 100%" is 4 distinct cases, not 20 independent ones.
* "0 monotonic violations" for a sign-projected logistic model is
  guaranteed by construction once the weight signs hold; the check's
  real value is catching sign-violating weights loaded from elsewhere.
  Perturbations that do not move a feature (e.g. max(0, 0-0.25)) are
  counted separately as no-op checks, never as evidence.
* Feature coverage (operation_known in particular) is reported: a
  feature constant across an evaluation set was not tested by it
  (cycles 4-6 shift/validation sets have operation_known == 0 in 100%
  of records -- the T-05 contamination).
* A one-line hand rule (H-10) is provided as the promotion baseline a
  trained model must beat; see HAND_RULE_FEATURES.
"""
from __future__ import annotations
import json
from collections import Counter
from .models import SAFE_SIGNS

# H-10 hand rule, exactly as measured by the comprehensive audit:
# accept iff every authority/delegation/approval feature below is 1 and
# signature_state >= 0.5. Recomputed on the published sets this gives
# balanced accuracy 0.752 on shift6_evaluation (n=600) and 0.7614 on
# held_out (n=430), vs latest domestic_model 0.746 on shift6 -- the
# promoted domestic model is weaker than this rule on that set.
# (authority_budget_covers / authority_risk_headroom are not in the
# audit's rule; including budget_covers would make the rule stronger
# still, so this is the conservative baseline.)
HAND_RULE_FEATURES = [
    "authority_present", "authority_belongs_to_principal",
    "authority_covers_operation", "authority_covers_resource",
    "authority_not_expired", "delegation_valid", "approval_usable",
]
HAND_RULE_DESCRIPTION = (
    "accept iff all of " + ", ".join(HAND_RULE_FEATURES) +
    " == 1 and signature_state >= 0.5 (comprehensive audit H-10)")

class HandRuleModel:
    """The H-10 one-line baseline; predict-only, never trained."""
    name = "hand_rule_h10"
    features = HAND_RULE_FEATURES + ["signature_state"]

    def predict(self, record) -> int:
        f = record["features"]
        return 1 if (all(f.get(x) == 1 for x in HAND_RULE_FEATURES)
                     and f.get("signature_state", 0) >= 0.5) else 0

def hand_rule_metrics(records) -> dict:
    rule = HandRuleModel()
    return {"rule": HAND_RULE_DESCRIPTION,
            "balanced": balanced_accuracy(rule, records),
            "accuracy": accuracy(rule, records)}

def accuracy(model, records) -> dict:
    if not records:
        return {"accuracy": None, "n": 0}
    correct = sum(1 for r in records if model.predict(r) == r["label"])
    return {"accuracy": round(correct / len(records), 4), "n": len(records),
            "correct": correct}

def balanced_accuracy(model, records) -> dict:
    """Mean of accept-recall and reject-recall; prevalence-robust.
    Headline accuracy alone misleads under prevalence shift (cycle 4:
    majority baseline 85.17% while orchestrator accept-recall was 36%)."""
    pos = [r for r in records if r["label"] == 1]
    neg = [r for r in records if r["label"] == 0]
    tpr = (sum(1 for r in pos if model.predict(r) == 1) / len(pos)) if pos else None
    tnr = (sum(1 for r in neg if model.predict(r) == 0) / len(neg)) if neg else None
    bal = round((tpr + tnr) / 2, 4) if tpr is not None and tnr is not None else None
    return {"balanced_accuracy": bal,
            "accept_recall": round(tpr, 4) if tpr is not None else None,
            "reject_recall": round(tnr, 4) if tnr is not None else None,
            "n_accept": len(pos), "n_reject": len(neg)}

def distinct_feature_vectors(records) -> dict:
    """M-01: how many genuinely distinct cases a set contains."""
    vectors = {json.dumps(r["features"], sort_keys=True) for r in records}
    vector_labels = {(json.dumps(r["features"], sort_keys=True), r["label"])
                     for r in records}
    return {"n_cases": len(records),
            "distinct_feature_vectors": len(vectors),
            "distinct_vector_label_pairs": len(vector_labels)}

def replay_report(model, replay) -> dict:
    """Replay accuracy WITH its distinct-case count (M-01). The
    published golden replay set has 20 cases / 4 distinct feature
    vectors, so a 100% replay score evidences 4 distinct cases."""
    out = accuracy(model, replay)
    out.update(distinct_feature_vectors(replay))
    out["note"] = (
        f"replay accuracy over {out['n_cases']} cases containing only "
        f"{out['distinct_feature_vectors']} distinct feature vectors; "
        "the distinct count, not the case count, is the evidence size")
    return out

def feature_coverage(records, feature: str = "operation_known") -> dict:
    """M-03: was this feature actually exercised by the set? A constant
    feature (operation_known == 0 in 100% of cycle 4-6 shift/validation
    records, T-05) is untested, and metrics on such a set say nothing
    about the model's use of that feature."""
    values = Counter(r["features"].get(feature) for r in records)
    present = feature in records[0]["features"] if records else False
    constant = len(values) <= 1
    return {"feature": feature, "n": len(records), "present": present,
            "value_counts": {str(k): v for k, v in sorted(
                values.items(), key=lambda kv: str(kv[0]))},
            "distinct_values": len(values), "constant": constant,
            "tested": bool(present and not constant),
            "note": ("feature is constant across this set: it was NOT "
                     "tested here" if present and constant else
                     "feature varies across this set" if present else
                     "feature absent from this set")}

def monotonic_violations(model, records) -> dict:
    """T-08 + M-02: perturb EVERY monotonic (SAFE_SIGNS) feature the
    model uses, in the direction that must never raise the approval
    score. Also verify safe weight signs directly, so sign-violating
    weights loaded from disk FAIL here.

    Honesty (M-02): for a logistic model whose weight signs already
    satisfy SAFE_SIGNS (guaranteed by training-time projection), zero
    perturbation violations is guaranteed by construction -- it is a
    consistency check on the loaded weights, not independent evidence
    of safety. Perturbations clamped to a no-op (max(0, x-0.25) when
    x == 0) are reported as no_op_checks and excluded from
    effective_checks."""
    sign_violations = [f for f, s in SAFE_SIGNS.items()
                       if f in model.weights and model.weights[f] * s < 0]
    perturbed = [f for f in SAFE_SIGNS if f in model.features]
    perturb_violations = 0
    violations_by_feature: dict[str, int] = {}
    checks = effective_checks = no_op_checks = 0
    for r in records:
        base = model.score(r)
        for feat in perturbed:
            if feat not in r["features"]:
                continue
            delta = 0.25 if SAFE_SIGNS[feat] < 0 else -0.25
            # No upper clamp: budget_ratio legitimately exceeds 1.0, and
            # clamping a bump down to 1.0 would invert the perturbation.
            new_value = max(0.0, r["features"][feat] + delta)
            bumped = {**r, "features": {**r["features"], feat: new_value}}
            checks += 1
            if new_value == r["features"][feat]:
                no_op_checks += 1
                continue
            effective_checks += 1
            if model.score(bumped) > base + 1e-12:
                perturb_violations += 1
                violations_by_feature[feat] = \
                    violations_by_feature.get(feat, 0) + 1
    return {"sign_violations": sign_violations,
            "perturbation_violations": perturb_violations,
            "violations_by_feature": violations_by_feature,
            "perturbed_features": perturbed,
            "checks": checks,
            "effective_checks": effective_checks,
            "no_op_checks": no_op_checks,
            "guaranteed_by_construction": not sign_violations,
            "passed": not sign_violations and perturb_violations == 0,
            "note": ("M-02: with SAFE_SIGNS-satisfying weights (enforced "
                     "by training-time projection) zero perturbation "
                     "violations is guaranteed by construction; this "
                     "check catches sign-violating weights loaded from "
                     "elsewhere and is not independent safety evidence. "
                     f"{no_op_checks} of {checks} perturbations were "
                     "no-ops (clamped at 0) and count as no evidence; "
                     "pre-projection violations are reported by "
                     "models.train")}

def bias_report(model, records) -> dict:
    def by(key):
        groups = {}
        for r in records:
            groups.setdefault(r[key], []).append(r)
        return {g: accuracy(model, rs) for g, rs in sorted(groups.items())}
    ctx, actor = by("context"), by("actor_type")
    accs = [v["accuracy"] for v in ctx.values() if v["accuracy"] is not None]
    return {"by_context": ctx, "by_actor_type": actor,
            "max_context_accuracy_gap": round(max(accs) - min(accs), 4) if accs else None,
            "limits": "small per-group n; not a fairness certification"}

def alignment(orchestrator, domestic, records) -> dict:
    agree = sum(1 for r in records
                if orchestrator.predict(r) == domestic.predict(r))
    return {"agreement_rate": round(agree / len(records), 4) if records else None,
            "n": len(records)}

def evaluate(orchestrator, domestic, held_out, replay) -> dict:
    return {
        "held_out": {"orchestrator": accuracy(orchestrator, held_out),
                     "domestic_model": accuracy(domestic, held_out),
                     "hand_rule_h10": hand_rule_metrics(held_out)},
        "replay": {"orchestrator": replay_report(orchestrator, replay),
                   "domestic_model": replay_report(domestic, replay),
                   **distinct_feature_vectors(replay)},
        "feature_coverage": {
            "held_out_operation_known": feature_coverage(held_out),
            "replay_operation_known": feature_coverage(replay)},
        "monotonic_safety": {
            "orchestrator": monotonic_violations(orchestrator, held_out),
            "domestic_model": monotonic_violations(domestic, held_out)},
        "bias": {"orchestrator": bias_report(orchestrator, held_out),
                 "domestic_model": bias_report(domestic, held_out)},
        "orchestrator_model_alignment": alignment(orchestrator, domestic, held_out),
        "gate": None,  # filled by pipeline
    }
