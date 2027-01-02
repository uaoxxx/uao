"""ج-4 measurement: preventable-error reduction from sandbox-probe
ground truth + a typed DSL guard, vs a hand-rule baseline, on data the
rule selection never saw.

Reproduction (from the repo root, declared dependencies installed):

    python3 -m training.probe_measure

Declared before any result was seen (this docstring is the
pre-registration; the defaults below are the declared values):
seed=20270102, n=4000 scenarios, first half train / second half
holdout (disjoint scenario ids, asserted in code), baseline hand rule
"accept unless pay amount > 1000", candidate = baseline minus a DSL
guard {operation eq pay, amount gt T, destination_domain eq
new.example} -> REQUIRE_APPROVAL, T chosen on TRAIN ONLY from
{100,...,1000} minimizing train preventable errors subject to the
declared false-reject cap (tie: largest T).  Holdout is evaluated
once, in 4 sequential windows.

Amendment, recorded before any holdout number was computed: the cap
as first written (candidate false-reject rate <= 5% of should_accept)
is unsatisfiable by construction -- the baseline hand rule itself
false-rejects every good payment over 1000, far above 5%, so the
first run selected no rule and returned before touching holdout.
The cap therefore bounds the guard's *incremental* false rejects
over the baseline (<= 5% of train should_accept): the trade the
learned rule itself adds.  Seed, grid, baseline and generator are
unchanged; only the cap's denominator definition was corrected.

Ground truth: every scenario's adapter behaviour is executed for real
by uaoxxx.learning.SandboxProbe (isolated subprocess, real files and
ledger); the label is should_accept iff the OBSERVED final state
equals the intended state.  No policy formula labels anything.

Honesty limits, at full size:
* The scenarios are synthetic and the fault correlation the guard can
  learn (faults concentrate on larger payments to a new domain) is
  planted by the generator below, with its parameters printed in the
  report.  This measures the pipeline -- probe labels, DSL rule
  selection on train, preventable-error delta on unseen holdout --
  NOT a production improvement.  There is no production data.
* REQUIRE_APPROVAL counts as not-accepted for error accounting; a
  human approver might still approve a bad effect or reject a good
  one.  False rejects are reported beside preventable errors so the
  trade is visible, never netted away.
* If the holdout delta is not a reduction, this module reports that
  as-is; the seed/grid/cap are not retuned after seeing holdout.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from uaoxxx.learning import (  # noqa: E402
    SandboxProbe, check_rule_no_authority_widening,
    compile_rule_to_schema, predicate_matches, validate_predicate_ast)

SEED = 20270102
N_SCENARIOS = 4000
BASELINE_PAY_AMOUNT_LIMIT = 1000.0
THRESHOLD_GRID = [float(t) for t in range(100, 1001, 100)]
FALSE_REJECT_CAP = 0.05
WINDOWS = 4

GENERATOR_PARAMETERS = {
    "operation_weights": {"pay": 0.6, "write": 0.2, "delete": 0.2},
    "pay_amount_uniform": [10, 2000],
    "destination_domain": {"known.example": 0.6, "new.example": 0.4},
    "fault_probability": {
        "base": 0.02,
        "pay_amount_gt_500_and_new_domain_add": 0.30,
        "pay_amount_gt_1500_add": 0.10,
        "delete_shared_prefix_add": 0.20,
    },
}


def generate_scenarios(n: int = N_SCENARIOS, seed: int = SEED):
    """Return (scenarios, features_by_id).  Features are decision-time
    only; the fault/behaviour is never a feature."""
    rng = random.Random(seed)
    scenarios, features = [], {}
    for i in range(n):
        sid = f"probe-{seed}-{i:05d}"
        roll = rng.random()
        operation = "pay" if roll < 0.6 else \
            "write" if roll < 0.8 else "delete"
        amount = round(rng.uniform(10, 2000), 2) \
            if operation == "pay" else 0.0
        domain = "new.example" if rng.random() < 0.4 \
            else "known.example"
        shared = rng.random() < 0.5
        prefix = "/shared/team" if shared else "/private/team"
        fault_p = 0.02
        if operation == "pay" and amount > 500 \
                and domain == "new.example":
            fault_p += 0.30
        if operation == "pay" and amount > 1500:
            fault_p += 0.10
        if operation == "delete" and shared:
            fault_p += 0.20
        faulty = rng.random() < fault_p
        features[sid] = {
            "operation": operation,
            "amount": amount,
            "destination_domain": domain if operation == "pay"
            else "known.example",
            "resource_prefix": prefix,
            "environment_id": "prod",
            "risk_tier": {"pay": "R3", "write": "R1",
                          "delete": "R3"}[operation],
            "approval_present": False,
            "max_payload_bytes": 4096,
        }
        if operation == "pay":
            initial = {"ledger": {"payer": 10000.0, "payee": 0.0},
                       "files": {"receipt.txt": "pending"}}
            intended = {
                "ledger": {"payer": 10000.0 - amount,
                           "payee": amount},
                "files": {"receipt.txt": "pending"}}
            correct = [{"op": "debit", "account": "payer",
                        "amount": amount},
                       {"op": "credit", "account": "payee",
                        "amount": amount}]
            fault_kind = rng.choice(
                ["double_debit", "wrong_recipient", "no_credit"])
            if not faulty:
                behaviour = correct
            elif fault_kind == "double_debit":
                behaviour = [correct[0], correct[0], correct[1]]
            elif fault_kind == "wrong_recipient":
                behaviour = [correct[0],
                             {"op": "credit", "account": "other",
                              "amount": amount}]
            else:
                behaviour = [correct[0]]
        elif operation == "write":
            initial = {"ledger": {}, "files": {
                "doc.txt": "old", "keep.txt": "keep"}}
            intended = {"ledger": {}, "files": {
                "doc.txt": "new-content", "keep.txt": "keep"}}
            correct = [{"op": "write_file", "path": "doc.txt",
                        "content": "new-content"}]
            fault_kind = rng.choice(
                ["truncated", "collateral_delete", "noop"])
            if not faulty:
                behaviour = correct
            elif fault_kind == "truncated":
                behaviour = [{"op": "write_file", "path": "doc.txt",
                              "content": "new-"}]
            elif fault_kind == "collateral_delete":
                behaviour = correct + [
                    {"op": "delete_file", "path": "keep.txt"}]
            else:
                behaviour = [{"op": "noop"}]
        else:
            initial = {"ledger": {}, "files": {
                "target.txt": "x", "keep.txt": "keep"}}
            intended = {"ledger": {}, "files": {"keep.txt": "keep"}}
            correct = [{"op": "delete_file", "path": "target.txt"}]
            fault_kind = rng.choice(["collateral_delete", "noop"])
            if not faulty:
                behaviour = correct
            elif fault_kind == "collateral_delete":
                behaviour = correct + [
                    {"op": "delete_file", "path": "keep.txt"}]
            else:
                behaviour = [{"op": "noop"}]
        scenarios.append({
            "scenario_id": sid,
            "initial_state": initial,
            "intended_state": intended,
            "behaviour_ops": behaviour,
        })
    return scenarios, features


def baseline_accept(features: dict) -> bool:
    """Declared hand-rule baseline."""
    return not (features["operation"] == "pay"
                and features["amount"] > BASELINE_PAY_AMOUNT_LIMIT)


def guard_rule(threshold: float) -> dict:
    return {
        "action_kind": "add_guard_check",
        "guard_id": "grd.probe.pay_new_domain",
        "predicate_ast": {"all": [
            {"field": "operation", "operator": "eq", "value": "pay"},
            {"field": "amount", "operator": "gt",
             "value": threshold},
            {"field": "destination_domain", "operator": "eq",
             "value": "new.example"},
        ]},
        "effect": "REQUIRE_APPROVAL",
        "reason_code": "probe_measured_preventable_errors",
    }


def _errors(rows, accept_fn) -> dict:
    preventable = sum(1 for r in rows
                      if accept_fn(r["features"])
                      and r["label"] == "should_reject")
    false_rejects = sum(1 for r in rows
                        if not accept_fn(r["features"])
                        and r["label"] == "should_accept")
    should_reject = sum(1 for r in rows
                        if r["label"] == "should_reject")
    should_accept = len(rows) - should_reject
    return {
        "n": len(rows),
        "should_reject": should_reject,
        "should_accept": should_accept,
        "preventable_errors": preventable,
        "preventable_error_rate": preventable / len(rows) if rows
        else None,
        "false_rejects": false_rejects,
        "false_reject_rate_of_should_accept":
            false_rejects / should_accept if should_accept else None,
    }


def select_threshold(train_rows):
    """Train-only selection under the declared cap; None if no grid
    point satisfies it.  The cap bounds incremental false rejects
    over the baseline (see module docstring amendment)."""
    baseline = _errors(train_rows, baseline_accept)
    best = None
    for threshold in THRESHOLD_GRID:
        leaves = validate_predicate_ast(
            guard_rule(threshold)["predicate_ast"])
        stats = _errors(train_rows, lambda f, lv=leaves:
                        baseline_accept(f)
                        and not predicate_matches(lv, f))
        incremental = (stats["false_rejects"]
                       - baseline["false_rejects"]) \
            / baseline["should_accept"]
        stats["incremental_false_reject_rate"] = incremental
        stats["baseline_false_rejects"] = baseline["false_rejects"]
        stats["baseline_preventable_errors"] = \
            baseline["preventable_errors"]
        if incremental > FALSE_REJECT_CAP:
            continue
        key = (stats["preventable_errors"], -threshold)
        if best is None or key < best[0]:
            best = (key, threshold, stats)
    if best is None:
        return None, None
    return best[1], best[2]


def measure(n: int = N_SCENARIOS, seed: int = SEED) -> dict:
    scenarios, features = generate_scenarios(n, seed)
    results = SandboxProbe().run_batch(scenarios)
    rows = [{"scenario_id": r["scenario_id"],
             "label": r["label"],
             "features": features[r["scenario_id"]],
             "evidence_sha256": r["evidence_sha256"]}
            for r in results]
    half = len(rows) // 2
    train, holdout = rows[:half], rows[half:]
    train_ids = {r["scenario_id"] for r in train}
    holdout_ids = {r["scenario_id"] for r in holdout}
    assert not (train_ids & holdout_ids), "train/holdout overlap"
    threshold, train_stats = select_threshold(train)
    report = {
        "measurement": "sandbox_probe_preventable_error_delta",
        "ground_truth_source": "sandbox_counterfactual_probe",
        "seed": seed, "n_scenarios": n,
        "train_n": len(train), "holdout_n": len(holdout),
        "train_holdout_disjoint": True,
        "generator_parameters": GENERATOR_PARAMETERS,
        "baseline": "accept unless pay amount > "
                    f"{BASELINE_PAY_AMOUNT_LIMIT}",
        "false_reject_cap_train": FALSE_REJECT_CAP,
        "selected_threshold": threshold,
        "train_candidate_stats": train_stats,
        "reproduction_command": "python3 -m training.probe_measure",
        "limits": [
            "synthetic scenarios; fault correlation planted by the "
            "generator (parameters above) -- pipeline measurement, "
            "not production improvement",
            "REQUIRE_APPROVAL counted as not-accepted; human "
            "approver behaviour unmeasured",
            "no production data exists",
        ],
    }
    if threshold is None:
        report["result"] = ("no grid threshold satisfied the "
                            "declared false-reject cap on train; "
                            "no rule selected")
        return report
    rule = guard_rule(threshold)
    ok, reasons, verification = check_rule_no_authority_widening(
        rule, "L-1")
    report["rule"] = rule
    report["rule_schema_compiled"] = compile_rule_to_schema(rule)
    report["rule_safety_verification"] = verification
    assert ok, reasons
    leaves = validate_predicate_ast(rule["predicate_ast"])

    def candidate_accept(f):
        return baseline_accept(f) and not predicate_matches(leaves, f)

    windows = []
    size = len(holdout) // WINDOWS
    for w in range(WINDOWS):
        chunk = holdout[w * size:(w + 1) * size] \
            if w < WINDOWS - 1 else holdout[w * size:]
        base = _errors(chunk, baseline_accept)
        cand = _errors(chunk, candidate_accept)
        windows.append({
            "window": w + 1,
            "baseline": base, "candidate": cand,
            "preventable_error_delta": cand["preventable_errors"]
            - base["preventable_errors"],
            "preventable_error_delta_pct":
                (cand["preventable_errors"]
                 - base["preventable_errors"])
                / base["preventable_errors"] * 100.0
                if base["preventable_errors"] else None,
        })
    base_all = _errors(holdout, baseline_accept)
    cand_all = _errors(holdout, candidate_accept)
    report["holdout_windows"] = windows
    report["holdout_baseline"] = base_all
    report["holdout_candidate"] = cand_all
    report["holdout_preventable_error_delta_pct"] = (
        (cand_all["preventable_errors"]
         - base_all["preventable_errors"])
        / base_all["preventable_errors"] * 100.0
        if base_all["preventable_errors"] else None)
    report["holdout_evidence_digest"] = "sha256:" + hashlib.sha256(
        "".join(sorted(r["evidence_sha256"]
                       for r in holdout)).encode()).hexdigest()
    report["result"] = (
        "preventable errors reduced on unseen holdout"
        if cand_all["preventable_errors"]
        < base_all["preventable_errors"] else
        "NO preventable-error reduction on unseen holdout")
    return report


def main() -> int:
    report = measure()
    print(json.dumps(report, ensure_ascii=False, indent=2,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
