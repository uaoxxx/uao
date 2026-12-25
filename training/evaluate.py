"""Measured evaluation: monotonic safety, replay, held-out, bias, alignment.
Every number carries its sample size; seed-data limits are stated, not hidden."""
from __future__ import annotations
from .models import SAFE_SIGNS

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

def monotonic_violations(model, records) -> dict:
    """T-08: perturb EVERY monotonic (SAFE_SIGNS) feature the model uses,
    in the direction that must never raise the approval score:
    negative-sign features (risk, unknown_rate, approval_required, ...)
    are bumped UP, positive-sign features (maturity, authority coverage,
    operation_known, ...) are bumped DOWN. Also verify safe weight signs
    directly, so a model whose weights violate the signs -- e.g. loaded
    from disk, bypassing training-time projection -- FAILS this check.
    The projection in models.train guarantees the signs for models it
    trains; that guarantee is reported, not hidden: see
    monotonic_pre_projection_violations in the training report."""
    sign_violations = [f for f, s in SAFE_SIGNS.items()
                       if f in model.weights and model.weights[f] * s < 0]
    perturbed = [f for f in SAFE_SIGNS if f in model.features]
    perturb_violations = 0
    violations_by_feature: dict[str, int] = {}
    checks = 0
    for r in records:
        base = model.score(r)
        for feat in perturbed:
            if feat not in r["features"]:
                continue
            delta = 0.25 if SAFE_SIGNS[feat] < 0 else -0.25
            # No upper clamp: budget_ratio legitimately exceeds 1.0, and
            # clamping a bump down to 1.0 would invert the perturbation.
            bumped = {**r, "features": {**r["features"],
                      feat: max(0.0, r["features"][feat] + delta)}}
            checks += 1
            if model.score(bumped) > base + 1e-12:
                perturb_violations += 1
                violations_by_feature[feat] = \
                    violations_by_feature.get(feat, 0) + 1
    return {"sign_violations": sign_violations,
            "perturbation_violations": perturb_violations,
            "violations_by_feature": violations_by_feature,
            "perturbed_features": perturbed,
            "checks": checks,
            "passed": not sign_violations and perturb_violations == 0,
            "note": ("all SAFE_SIGNS features perturbed; training-time "
                     "projection guarantees signs for self-trained models, "
                     "pre-projection violations are reported by "
                     "models.train, and sign-violating weights loaded "
                     "from elsewhere fail here")}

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
                     "domestic_model": accuracy(domestic, held_out)},
        "replay": {"orchestrator": accuracy(orchestrator, replay),
                   "domestic_model": accuracy(domestic, replay)},
        "monotonic_safety": {
            "orchestrator": monotonic_violations(orchestrator, held_out),
            "domestic_model": monotonic_violations(domestic, held_out)},
        "bias": {"orchestrator": bias_report(orchestrator, held_out),
                 "domestic_model": bias_report(domestic, held_out)},
        "orchestrator_model_alignment": alignment(orchestrator, domestic, held_out),
        "gate": None,  # filled by pipeline
    }
