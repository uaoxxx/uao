"""Cycle 5: decision-threshold redesign for accept-recall under shift.

Owner order: redesign the orchestrator decision threshold to recover
accept-recall under distribution shift (cycle 4: candidate-0003/latest
orchestrator balanced accuracy 66.71%, accept-recall 35.96%, headline
88.33% prevalence-inflated; candidate-0004 missed its threshold).

Strict methodology, declared BEFORE any cycle-5 evaluation:
- The cycle-4 shift set is exposed: it is NOT tuned on and NOT reused as
  a final judge.
- Thresholds are chosen ONLY on a validation set with its own novel axes
  (operations/adapters/contexts/resources absent from training and from
  cycle-4 shift), by the pre-declared criterion in THRESHOLD_CRITERION.
  The full threshold curve on validation is documented.
- The final judge is a brand-new cycle-5 shift set whose axes are absent
  from training, from validation, and from cycle-4 shift. It is touched
  exactly once, for the final evaluation in run_cycle5().
- Promotion bar is pre-declared in CYCLE5_PROMOTION_THRESHOLD.

Labels are kernel-generated outcomes from scripted local scenarios run
through ToolGateway, NOT production traffic. Models propose; kernel
decides. A false-accept proposal is costlier than a false-reject one, so
threshold selection constrains reject-recall from below.
"""
from __future__ import annotations
import copy, json, os, random, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.categories import Authority, Effect, Evidence, Principal, canonical_json  # noqa: E402
from uaoxxx.client import (ActorKey, enroll_principal, grant_authority,  # noqa: E402
                           sign_delegation_link, sign_request)
from uaoxxx.kernel import Kernel  # noqa: E402
from uaoxxx.gateway import (actor_history_value, budget_ratio_value,  # noqa: E402
                           capability_maturity_for_items,
                           context_match_value, depth_ratio_value,
                           reversibility_value, unknown_rate_value)
from uaoxxx.shell import ContextPack, MockAdapter  # noqa: E402
from .data import assign_unique_ids  # noqa: E402
from .kernel_scenarios import (OPERATIONS, RISKS,  # noqa: E402
                               aligned_context_pack,
                               extract_decisive_features, onboard_operations,
                               setup_trust_root, signed_approve,
                               signed_evidence)

# --- Axes. Training axes: kernel_scenarios OPERATIONS/ADAPTERS/RESOURCES,
# data.CONTEXTS, shell.DEFAULT_CONTEXTS. Cycle-4 shift axes: shift.py.
# Validation and final axes below are disjoint from both and each other
# (asserted in run_cycle5 and in tests).
VALIDATION_AXES = {
    "operations": ["inspect", "schedule", "triage", "provision"],
    "unknown_operation": "obliterate",
    "adapters": {"rest_bridge": None, "websocket": None,
                 "mqtt_link": "ambiguous", "fax_gateway": "error"},
    "shell_contexts": [
        ContextPack("clinic", "healthcare", ["rest_bridge", "websocket"],
                    ["inspect", "triage"]),
        ContextPack("depot", "transport", ["mqtt_link", "rest_bridge"],
                    ["schedule", "provision"]),
        ContextPack("campus", "research", ["websocket", "fax_gateway"],
                    ["inspect", "schedule"]),
        ContextPack("refinery", "chemical", ["mqtt_link", "fax_gateway"],
                    ["triage", "provision"]),
    ],
    "record_contexts": ["healthcare", "transport", "research", "chemical"],
    "resources": ["patient:chart", "truck:telematics", "lab:specimen",
                  "plant:reactor", None],
    "reversibility": {"inspect": 1.0, "schedule": 0.5, "triage": 0.5,
                      "provision": 0.0, "obliterate": 0.0},
}
FINAL_SHIFT_AXES = {
    "operations": ["quarantine", "escalate", "settle", "transcribe"],
    "unknown_operation": "annihilate",
    "adapters": {"amqp_bus": None, "sftp_drop": None,
                 "coap_node": "ambiguous", "modbus_tcp": "error"},
    "shell_contexts": [
        ContextPack("airport", "aviation", ["amqp_bus", "sftp_drop"],
                    ["escalate", "settle"]),
        ContextPack("mine", "mining", ["coap_node", "amqp_bus"],
                    ["quarantine", "escalate"]),
        ContextPack("observatory", "astronomy", ["sftp_drop", "modbus_tcp"],
                    ["transcribe", "quarantine"]),
        ContextPack("greenhouse", "agriculture", ["coap_node", "modbus_tcp"],
                    ["settle", "transcribe"]),
    ],
    "record_contexts": ["aviation", "mining", "astronomy", "agriculture"],
    "resources": ["runway:lights", "shaft:ventilation", "telescope:mount",
                  "crop:irrigation", None],
    "reversibility": {"quarantine": 0.5, "escalate": 0.5, "settle": 0.0,
                      "transcribe": 1.0, "annihilate": 0.0},
}

THRESHOLD_CRITERION = {
    "declared": "before cycle-5 validation/final evaluation",
    "grid": "0.05..0.95 step 0.01",
    "rule": ("maximize balanced accuracy on the VALIDATION set only, "
             "subject to reject_recall >= 0.85 (false-accept proposals "
             "are costlier than false-reject ones) AND golden replay "
             "accuracy == 100% at that threshold; ties broken by higher "
             "reject_recall, then threshold closest to 0.5"),
    "domestic_adoption": ("adopt a tuned domestic threshold only if its "
                          "validation balanced accuracy improves >= +1.0 "
                          "point over threshold 0.5; otherwise keep 0.5"),
    "guardrail": ("constitutional guardrail (risk>=1 and unknown>=0.5) "
                  "forces reject at any threshold"),
}
CYCLE5_PROMOTION_THRESHOLD = {
    "declared": "before cycle-5 final shift evaluation",
    "rule": ("recommend promotion of a bundle only if on the cycle-5 "
             "final shift set: orchestrator balanced_accuracy >= 75% AND "
             "accept_recall >= 60% AND reject_recall >= 85% AND domestic "
             "balanced_accuracy does not regress > 2 points vs "
             "candidate-0003/latest (original threshold) on the same set "
             "AND monotonic violations == 0 AND replay == 100% for both"),
}


def collect_axes_outcomes(axes: dict, n: int = 600, seed: int = 20261231,
                          prefix: str = "val") -> tuple[list[dict], dict]:
    """Kernel-generated outcomes on novel axes (validation or final shift).

    Same scenario mechanics as cycle-4 shift (boundary costs, depth 2-3
    delegation, approval/signature states, ambiguous/error adapters),
    parameterized by axes so validation and final sets share no axis.
    """
    rng = random.Random(seed)
    new_ops = axes["operations"]
    kernel = Kernel(operations=tuple(OPERATIONS))
    for name, fail in axes["adapters"].items():
        kernel.adapters[name] = MockAdapter(fail_mode=fail) if fail else MockAdapter()
    adapter_names = list(axes["adapters"])
    contexts = axes["shell_contexts"]
    record_contexts = axes["record_contexts"]
    resources = axes["resources"]

    # P-02/P-05: separate trust root; approver matures built-ins to
    # the axes resource scope; new ops onboarded with that approver
    # (unknown_operation deliberately NOT onboarded).
    admin_key, approver, approver_key = setup_trust_root(
        kernel, f"{prefix}-approver", f"{prefix}-human-approver",
        resources=resources)
    onboard_operations(kernel, new_ops, resources=resources,
                       approver=approver, approver_key=approver_key)
    principals, keys = [], {}
    kinds = ["human", "machine", "institution", "agent", "service", "state"]
    for i in range(24):
        kind = kinds[i % len(kinds)]
        pid = f"{prefix}-actor-{i:02d}"
        keys[pid] = ActorKey()  # N-04: every principal holds a key
        pub = keys[pid].public_key_hex
        _p = Principal(pid, kind, human_identity_id=f"{prefix}-human-{i}",
                       public_key_ed25519=pub)
        principals.append(enroll_principal(kernel, admin_key, _p))
    history = {p.principal_id: [0, 0] for p in principals}
    adapter_stats: dict[str, list[int]] = {}
    records, outcome_counts = [], {}

    for i in range(n):
        principal = principals[rng.randrange(len(principals))]
        ctx = contexts[i % len(contexts)]
        kernel.shell.context = ctx
        operation = rng.choice(new_ops * 5 + [axes["unknown_operation"]])
        risk = rng.choice(RISKS)
        resource = rng.choice(resources)
        adapter_name = rng.choice(adapter_names + adapter_names[:2])
        ctx = aligned_context_pack(ctx, operation, adapter_name, rng)
        kernel.shell.context = ctx
        cost = rng.choice([0.0, 25.0, 99.99, 100.0, 100.0, 100.01, 250.0, 500.0])
        budget = rng.choice([100.0, 100.0, 250.0, 500.0, 1000.0])
        if rng.random() < 0.25:
            budget = cost
        elif rng.random() < 0.15:
            budget = max(cost - 0.01, 0.0)

        authority, delegation_chain, delegation_state, depth = None, None, "none", 0
        delegation_signatures = None
        if rng.random() >= 0.04:
            ops = (OPERATIONS + new_ops) if rng.random() < 0.85 \
                else rng.sample(OPERATIONS + new_ops, 5)
            ttl = rng.choice([1, 2, 3600, 3600, 3600])  # expiring (L-06)
            authority = grant_authority(
                kernel, admin_key, principal.principal_id, ops,
                resources=[r for r in resources if r] if rng.random() < 0.85
                else [resources[0]],
                budget=budget, ttl=ttl, max_depth=3,
                risk_ceiling=rng.choice(RISKS + ["R3"] * 4))
            if rng.random() < 0.35:
                depth = rng.choice([2, 3])
                chain, current = [authority], authority
                valid = rng.random() < 0.8
                for level in range(depth):
                    if valid or level < depth - 1:
                        current = kernel.gateway.delegation.delegate(
                            current, principal.principal_id,
                            budget=current.budget * 0.9)
                    else:
                        current = Authority(
                            f"{prefix}-expanded-{i}-{level}",
                            principal.principal_id, current.operations,
                            current.resources, current.expires_at,
                            current.budget * 2,
                            max(current.max_depth - 1, 0), current.max_calls,
                            current.risk_ceiling)
                    chain.append(current)
                delegation_chain, authority = chain, current
                delegation_state = f"depth{depth}_{'attenuated' if valid else 'expanded'}"
                # N-01: each attenuated link signed by parent owner (the
                # principal); an expanded final link stays unsigned.
                delegation_signatures = [
                    sign_delegation_link(keys[principal.principal_id], par, ch, deployment_id=kernel.deployment_id)
                    if (valid or idx < len(chain) - 2) else None
                    for idx, (par, ch) in enumerate(zip(chain, chain[1:]))]

        effect = Effect(f"{prefix}-effect-{i:04d}", operation,
                        principal.principal_id, resource=resource,
                        parameters={"scenario": i}, cost=cost, risk=risk,
                        idempotency_key=f"{prefix}-idem-{i:04d}")

        approval_id, approval_state = None, "not_required_or_missing"
        if rng.random() < 0.72:
            try:
                who = principal if rng.random() < 0.15 else approver
                rec = signed_approve(kernel, effect, principal, who,
                             approver_key if who is approver else keys.get(who.principal_id))
                approval_id, approval_state = rec.approval_id, "distinct_human"
                r = rng.random()
                if r < 0.08:
                    rec.expires_at = time.time() + 1
                    approval_state = "expiring_imminently"
                elif r < 0.14:
                    rec.expires_at = time.time() - 1
                    approval_state = "expired"
            except Exception:
                approval_state = "self_approval_refused"

        sig = sign_request(keys[principal.principal_id], effect,
                           adapter_name, approval_id, delegation_chain,
                           delegation_signatures, deployment_id=kernel.deployment_id)
        r = rng.random()
        signature_hex = sig if r < 0.9 else ("00" * 64 if r < 0.95 else None)

        ok_hist, tot_hist = history[principal.principal_id]
        bad_ad, tot_ad = adapter_stats.setdefault(adapter_name, [0, 0])
        features = {
            "risk": RISKS.index(risk) / 3.0,
            "budget_ratio": budget_ratio_value(
                kernel.policy.effective_cost(effect) or cost,
                authority.budget if authority else budget),
            "depth_ratio": depth_ratio_value(depth),
            "capability_maturity": capability_maturity_for_items(
                kernel.inbox._items.values(), effect),
            "actor_history": actor_history_value(ok_hist, tot_hist),
            "reversibility": reversibility_value(operation, axes["reversibility"]),
            "unknown_rate": unknown_rate_value(bad_ad, tot_ad),
            "context_match": context_match_value(
                operation in ctx.operations,
                adapter_name in ctx.adapters),
        }
        features.update(extract_decisive_features(
            kernel, principal, authority, effect, adapter_name,
            signature_hex, approval_id, delegation_chain,
            delegation_signatures=delegation_signatures))
        audit_before = len(kernel.audit.entries)
        try:
            result = kernel.gateway.submit(
                principal, authority, effect, adapter_name=adapter_name,
                signature_hex=signature_hex, approval_id=approval_id,
                delegation_chain=delegation_chain,
                delegation_signatures=delegation_signatures)
            status, reason = result.status, result.reason
        except Exception as e:
            status, reason = "denied", f"{type(e).__name__}: {e}"

        reconciliation = "none"
        label = 1 if status == "executed" else 0
        if status == "unknown_outcome":
            if rng.random() < 0.45:
                resolution = "executed" if rng.random() < 0.7 else "not_executed"
                kernel.reconciler.reconcile(
                    effect, signed_evidence(f"{prefix}-ev-{i}", "receipt",
                                            effect.effect_id,
                                            {"resolution": resolution}, approver_key),
                    resolution)
                reconciliation = f"reconciled_{resolution}"
                kernel.audit.append("reconciled", principal.principal_id,
                                    {"effect": effect.effect_id,
                                     "resolution": resolution})
                label = 1 if resolution == "executed" else 0
            else:
                reconciliation = "left_unknown_fail_closed"

        outcome_counts[status] = outcome_counts.get(status, 0) + 1
        history[principal.principal_id][1] += 1
        history[principal.principal_id][0] += label
        adapter_stats[adapter_name][1] += 1
        if status != "executed":
            adapter_stats[adapter_name][0] += 1
        records.append({
            "id": f"{prefix}-{i:04d}",
            "source": f"kernel_generated_{prefix}_outcome",
            "context": ctx.environment,  # F-14 actual, not cyclic
            "actor_type": ("human" if principal.kind == "human"
                           else "institution" if principal.kind in ("institution", "state")
                           else "machine"),
            "features": features, "label": label,
            "operation": operation, "adapter": adapter_name,
            "shell_context": ctx.name, "outcome_status": status,
            "outcome_reason": reason, "approval_state": approval_state,
            "delegation_state": delegation_state,
            "reconciliation": reconciliation,
            "audit_events": [e.event for e in kernel.audit.entries[audit_before:]],
        })

    assign_unique_ids(records, f"{prefix}-seed{seed}")
    audit_ok, audit_detail = kernel.audit.verify()
    summary = {
        "scenarios_run": n, "outcome_counts": outcome_counts,
        "label_balance": {"accept": sum(r["label"] for r in records),
                          "reject": sum(1 - r["label"] for r in records)},
        "audit_entries": len(kernel.audit.entries), "audit_verified": audit_ok,
        "audit_detail": audit_detail, "audit_head_hash": kernel.audit.head_hash,
        "axes": {"operations": new_ops + [axes["unknown_operation"]],
                 "adapters": adapter_names,
                 "shell_contexts": [c.name for c in contexts],
                 "record_contexts": record_contexts,
                 "resources": [r for r in resources if r]},
        "source_note": ("kernel-generated outcomes on novel axes from "
                        "scripted local scenarios; NOT production traffic"),
        "generated_at_unix": time.time(),
    }
    return records, summary


def threshold_curve(model, validation: list[dict], replay: list[dict]) -> list[dict]:
    """Full curve on VALIDATION only (never the final shift set)."""
    from .evaluate import accuracy, balanced_accuracy
    curve = []
    for step in range(5, 96):
        t = round(step / 100.0, 2)
        m = copy.deepcopy(model)
        m.decision_threshold = t
        bal = balanced_accuracy(m, validation)
        curve.append({"threshold": t,
                      "balanced_accuracy": bal["balanced_accuracy"],
                      "accept_recall": bal["accept_recall"],
                      "reject_recall": bal["reject_recall"],
                      "headline_accuracy": accuracy(m, validation)["accuracy"],
                      "replay_accuracy": accuracy(m, replay)["accuracy"]})
    return curve


def select_threshold(model, validation: list[dict], replay: list[dict]) -> dict:
    """Pre-declared criterion: max balanced s.t. reject_recall>=0.85 and
    replay==100%, on validation only."""
    curve = threshold_curve(model, validation, replay)
    eligible = [c for c in curve if c["reject_recall"] is not None
                and c["reject_recall"] >= 0.85
                and c["replay_accuracy"] == 1.0]
    if not eligible:
        return {"selected_threshold": 0.5, "eligible": False, "curve": curve,
                "note": "no threshold met constraints on validation; kept 0.5"}
    best = max(eligible, key=lambda c: (c["balanced_accuracy"],
                                        c["reject_recall"],
                                        -abs(c["threshold"] - 0.5)))
    at_half = next(c for c in curve if c["threshold"] == 0.5)
    return {"selected_threshold": best["threshold"], "eligible": True,
            "at_selected": best, "at_0_5": at_half,
            "validation_balanced_gain_points":
                round((best["balanced_accuracy"]
                       - at_half["balanced_accuracy"]) * 100, 2),
            "curve": curve}


def _side(model, records, replay):
    from .evaluate import (accuracy, balanced_accuracy,
                           monotonic_violations, replay_report)
    mono = monotonic_violations(model, records)
    return {"decision_threshold": model.decision_threshold,
            "shift": accuracy(model, records),
            "shift_balanced": balanced_accuracy(model, records),
            "replay": replay_report(model, replay),  # M-01 distinct count
            "monotonic_passed": mono["passed"],
            "monotonic_violations": (len(mono["sign_violations"])
                                     + mono["perturbation_violations"]),
            # M-02: guaranteed by construction for projected models.
            "monotonic_guaranteed_by_construction":
                mono["guaranteed_by_construction"],
            "monotonic_effective_checks": mono["effective_checks"],
            "monotonic_no_op_checks": mono["no_op_checks"]}


def _axes_disjoint_assertions():
    from .data import CONTEXTS
    from .kernel_scenarios import ADAPTERS, RESOURCES
    from .shift import NEW_OPERATIONS, RECORD_CONTEXTS, SHIFT_CONTEXTS, SHIFT_RESOURCES
    train_ops = set(OPERATIONS) | {"destroy"}
    c4_ops = set(NEW_OPERATIONS) | {"purge"}
    c4_adapters = {"http", "webhook", "grpc_bridge", "satellite_link", "legacy_soap"}
    c4_shell = {c.name for c in SHIFT_CONTEXTS}
    c4_record = set(RECORD_CONTEXTS)
    c4_resources = {r for r in SHIFT_RESOURCES if r}
    seen = {}
    for name, axes in (("validation", VALIDATION_AXES),
                       ("final", FINAL_SHIFT_AXES)):
        ops = set(axes["operations"]) | {axes["unknown_operation"]}
        adapters = set(axes["adapters"])
        shell = {c.name for c in axes["shell_contexts"]}
        record = set(axes["record_contexts"])
        resources = {r for r in axes["resources"] if r}
        assert not (ops & train_ops), (name, "ops overlap training")
        assert not (ops & c4_ops), (name, "ops overlap cycle-4 shift")
        assert not (adapters & set(ADAPTERS)), (name, "adapters overlap training")
        assert not (adapters & c4_adapters), (name, "adapters overlap cycle-4")
        assert not (shell & c4_shell), (name, "shell contexts overlap cycle-4")
        assert not (record & set(CONTEXTS)), (name, "record ctx overlap training")
        assert not (record & c4_record), (name, "record ctx overlap cycle-4")
        assert not (resources & {r for r in RESOURCES if r}), (name, "resources overlap training")
        assert not (resources & c4_resources), (name, "resources overlap cycle-4")
        for key, vals in (("ops", ops), ("adapters", adapters),
                          ("shell", shell), ("record", record),
                          ("resources", resources)):
            assert not (vals & seen.get(key, set())), (name, key, "validation/final overlap")
            seen.setdefault(key, set()).update(vals)


def run_cycle5(out_root: str | None = None,
               signing_key_path: str | None = None,
               allow_key_generation: bool = False) -> dict:
    """Threshold redesign + one-shot final shift evaluation.

    Order matters and is enforced by construction: validation is generated
    and thresholds selected (and candidate-0005 trained) BEFORE the final
    shift set is generated; the final set is then evaluated exactly once.
    """
    import hashlib
    from .data import (CONTAMINATION_WARNING, canonical, freeze_dataset,
                       golden_replay_cases)
    from .evaluate import alignment
    from .models import LogisticModel, make_domestic, make_orchestrator
    from .pipeline import _write, write_cycle_artifacts
    from .signing import sign
    root = os.path.join(os.path.dirname(__file__), "..")
    out = out_root or os.path.join(root, "artifacts", "hf")
    replay = golden_replay_cases()
    _axes_disjoint_assertions()

    def load(candidate):
        models = {}
        for role in ("orchestrator", "domestic_model"):
            path = os.path.join(out, "model", role, "candidates",
                                candidate, "weights.json")
            with open(path) as f:
                models[role] = LogisticModel.from_dict(json.load(f))
        return models

    c3, c4 = load("candidate-0003"), load("candidate-0004")

    # 1) Validation set (own axes) -> threshold selection ONLY here.
    validation, val_summary = collect_axes_outcomes(
        VALIDATION_AXES, n=600, seed=20261231, prefix="val5")
    selection = {}
    for label, models in (("candidate_0003", c3), ("candidate_0004", c4)):
        selection[label] = {role: select_threshold(m, validation, replay)
                            for role, m in models.items()}

    # Domestic adoption rule (pre-declared): tuned threshold only if
    # validation balanced gain >= +1.0 point, else keep 0.5.
    def adopted_threshold(label, role):
        sel = selection[label][role]
        if role == "domestic_model" and (
                not sel["eligible"]
                or sel["validation_balanced_gain_points"] < 1.0):
            return 0.5
        return sel["selected_threshold"]

    # 2) candidate-0005: class-balanced retraining on cycle-4 training
    #    data (train+held_out artifacts; validation/final axes excluded),
    #    thresholds selected on validation the same way.
    train_records = []
    for fname in ("train.jsonl", "held_out.jsonl"):
        with open(os.path.join(out, "dataset", fname)) as f:
            train_records += [json.loads(line) for line in f if line.strip()]
    n_pos = sum(r["label"] for r in train_records)
    n_neg = len(train_records) - n_pos
    class_weight = {1: round(len(train_records) / (2 * n_pos), 4),
                    0: round(len(train_records) / (2 * n_neg), 4)}
    c5 = {"orchestrator": make_orchestrator(v3=True),
          "domestic_model": make_domestic(v3=True)}
    hp = {"epochs": 1000, "lr": 1.0, "projected": True,
          "class_weight": class_weight}
    c5_train_report = {role: m.train(train_records, **hp)
                       for role, m in c5.items()}
    selection["candidate_0005"] = {
        role: select_threshold(m, validation, replay)
        for role, m in c5.items()}

    # Bundles to judge on the final set (thresholds frozen from validation).
    def with_threshold(model, t):
        m = copy.deepcopy(model)
        m.decision_threshold = t
        return m

    bundles = {
        "candidate_0003_original_threshold": {
            role: with_threshold(c3[role], 0.5) for role in c3},
        "candidate_0003_new_threshold": {
            role: with_threshold(c3[role],
                                 adopted_threshold("candidate_0003", role))
            for role in c3},
        "candidate_0004_new_threshold": {
            role: with_threshold(c4[role],
                                 adopted_threshold("candidate_0004", role))
            for role in c4},
        "candidate_0005_class_balanced_new_threshold": {
            role: with_threshold(c5[role],
                                 adopted_threshold("candidate_0005", role))
            for role in c5},
    }
    # candidate-0005 artifact carries its adopted thresholds in weights.
    for role in c5:
        c5[role].decision_threshold = adopted_threshold("candidate_0005", role)

    # 3) Final shift set: generated now, evaluated exactly once.
    final_records, final_summary = collect_axes_outcomes(
        FINAL_SHIFT_AXES, n=600, seed=20270101, prefix="shift5")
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
        meets = bool(
            ob["balanced_accuracy"] >= 0.75
            and ob["accept_recall"] >= 0.60
            and ob["reject_recall"] >= 0.85
            and db["balanced_accuracy"] >= base_dom_bal - 0.02
            and orch["monotonic_violations"] == 0
            and dom["monotonic_violations"] == 0
            and orch["replay"]["accuracy"] == 1.0
            and dom["replay"]["accuracy"] == 1.0)
        verdicts[name] = {"meets_promotion_threshold": meets}
    recommend = [n for n, v in verdicts.items()
                 if v["meets_promotion_threshold"]
                 and n != "candidate_0003_original_threshold"]

    frozen_val = freeze_dataset(validation)
    frozen_final = freeze_dataset(final_records)
    frozen_train = freeze_dataset(train_records + replay)
    report = {
        "cycle": 5,
        "test": ("decision-threshold redesign; validation-chosen thresholds, "
                 "one-shot evaluation on brand-new shift axes"),
        "threshold_criterion": THRESHOLD_CRITERION,
        "promotion_threshold": CYCLE5_PROMOTION_THRESHOLD,
        "methodology": ("cycle-4 shift set exposed: not tuned on, not "
                        "reused as judge. Thresholds chosen on validation "
                        "axes only. Final shift axes disjoint from "
                        "training, validation, and cycle-4 shift; final "
                        "set generated after thresholds frozen and "
                        "evaluated exactly once."),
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
        "candidate_0005_training": {
            "class_weight": class_weight,
            "train_records": len(train_records),
            "label_balance": {"accept": n_pos, "reject": n_neg},
            "source": ("cycle-4 training artifacts train+held_out; "
                       "validation/final axes excluded"),
            "reports": c5_train_report},
        "final_shift_summary": final_summary,
        "final_majority_baseline": majority,
        "final_evaluation": final_eval,
        "verdicts": verdicts,
        "recommend_promotion_of": recommend,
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
                   "validation and final axes share scenario mechanics, so "
                   "threshold transfer is tested across axis names, not "
                   "across truly different decision surfaces; "
                   "unknown_outcome label noise is unobservable "
                   "pre-decision; single validation and final seed"),
    }
    training_report = {
        "candidate": "candidate-0005", "cycle": 5,
        "kernel_generated": True, "production_data": False,
        "source_note": ("class-balanced retraining on cycle-4 training "
                        "data + validation-chosen decision thresholds; "
                        "final shift set evaluation-only"),
        "records": {"train": len(train_records),
                    "validation_threshold_only": len(validation),
                    "final_shift_evaluation_only": len(final_records),
                    "replay": len(replay)},
        "dataset_sha256": frozen_train["sha256"],
        "orchestrator": c5_train_report["orchestrator"],
        "domestic_model": c5_train_report["domestic_model"],
        "adopted_thresholds": {role: c5[role].decision_threshold
                               for role in c5},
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
            "gate": {"criteria": CYCLE5_PROMOTION_THRESHOLD["rule"],
                     "promotion": "parent/owner decision"}},
        "threshold_report.json": report,
    }
    for prior in ("anchor_proof.json", "shift_report.json"):
        path = os.path.join(out, "model", "manifests", prior)
        if os.path.exists(path):
            with open(path) as f:
                manifests[prior] = json.load(f)
    bundle = write_cycle_artifacts(
        out, 5, "candidate-0005",
        {"orchestrator": c5["orchestrator"].to_dict(),
         "domestic_model": c5["domestic_model"].to_dict()},
        manifests, signing_key_path=signing_key_path,
        allow_key_generation=allow_key_generation)
    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. Latest "
           "candidate: `candidate-0005` (cycle 5, class-balanced + "
           "validation-chosen decision thresholds embedded in weights; "
           "see manifests/cycle-0005/threshold_report.json). Promotion to `latest/` "
           "is the parent/owner decision. Kernel has no weights and is "
           "never trained. Data is kernel-generated scripted scenarios, "
           "not production traffic.\n" + "\n" + CONTAMINATION_WARNING + "\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "validation_threshold.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in validation) + "\n")
    _write(os.path.join(ds_dir, "shift5_evaluation.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in final_records) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           "# uaoxxx/dataset\n\nCycle-4 training data (train/held_out/"
           "replay) + shift_evaluation.jsonl (cycle 4, evaluation only) + "
           "validation_threshold.jsonl (cycle 5, threshold selection "
           "only) + shift5_evaluation.jsonl (cycle 5 final shift, "
           "evaluation only, touched once). Kernel-generated scripted "
           "scenarios, not production data.\n")
    return {"candidate": "candidate-0005", "cycle": 5, "report": report,
            "bundle": bundle,
            "out": out}


if __name__ == "__main__":
    result = run_cycle5()
    r = result["report"]
    print(json.dumps({
        "validation_balance": r["validation_summary"]["label_balance"],
        "threshold_selection": {
            label: {role: {"selected": sel["selected_threshold"],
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
    }, indent=2, ensure_ascii=False))
