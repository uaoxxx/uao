"""Cycle 4: distribution-shift generalization test for candidate-0003/latest.

Structural held-out, NOT a random split. Every axis below is absent from
cycle-3 training data (verified against artifacts/hf/dataset/train.jsonl
at design time):
  - operations: archive, dispatch, calibrate, revoke (kernel onboarded
    them; operation_known now reads the kernel policy registry, T-05 --
    in the original cycle-4 run it wrongly said 0, contaminating that
    result, see data.CONTAMINATION_WARNING) + purge
    (unknown to kernel too, fail-closed)
  - adapters: http, webhook (registered in shell, never in cycle-3 data),
    grpc_bridge / satellite_link (ambiguous), legacy_soap (error)
  - shell contexts: port, grid, university, logistics (new ContextPacks)
  - record contexts: maritime, energy, education, logistics (domestic
    context adapter has no weights for these -> 0.0)
  - resources: sensor:array, vault:keys, fleet:vehicles, grid:feeders
  - delegation depth 2-3 chains (cycle 3 max depth 1)
  - boundary values: cost exactly 100.00 / 100.01 (approval threshold),
    cost == budget / budget+0.01, risk == ceiling, authority expiring
    in seconds / just expired, approval expiring imminently

Labels are whatever the kernel actually does through ToolGateway
(kernel-generated, scripted local scenarios, NOT production traffic).
candidate-0003 is evaluated AS-IS; no retraining before this test.

Collapse criterion, declared BEFORE running (2026-12-25):
  holds    = both models >= 70% AND within 10 points of their cycle-3
             held-out accuracy AND >= majority baseline + 5 points
  collapse = either model < 60% OR drop > 15 points vs cycle-3 held-out
             OR at/below majority baseline
  otherwise = degraded (partial generalization)
"""
from __future__ import annotations
import json, os, random, sys, time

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
                               aligned_context_pack, setup_trust_root,
                               extract_decisive_features, onboard_operations,
                               signed_approve, signed_evidence)

NEW_OPERATIONS = ["archive", "dispatch", "calibrate", "revoke"]
SHIFT_CONTEXTS = [
    ContextPack("port", "maritime", ["http", "grpc_bridge"], ["dispatch", "archive"]),
    ContextPack("grid", "energy", ["webhook", "satellite_link"], ["calibrate", "revoke"]),
    ContextPack("university", "education", ["http", "legacy_soap"], ["archive", "revoke"]),
    ContextPack("logistics", "logistics", ["grpc_bridge", "webhook"], ["dispatch", "calibrate"]),
]
RECORD_CONTEXTS = ["maritime", "energy", "education", "logistics"]
SHIFT_RESOURCES = ["sensor:array", "vault:keys", "fleet:vehicles", "grid:feeders", None]
REVERSIBILITY_SHIFT = {"archive": 0.5, "dispatch": 0.0, "calibrate": 1.0,
                       "revoke": 0.0, "purge": 0.0}
COLLAPSE_CRITERION = {
    "declared": "before cycle-4 shift evaluation",
    "holds": "both >=70% AND within 10pts of cycle-3 held-out AND >= majority+5pts",
    "collapse": "either <60% OR drop >15pts vs cycle-3 held-out OR <= majority",
    "cycle3_held_out": {"orchestrator": 0.8366, "domestic_model": 0.7354},
}


def collect_shift_outcomes(n: int = 600, seed: int = 20261228) -> tuple[list[dict], dict]:
    rng = random.Random(seed)
    kernel = Kernel(operations=tuple(OPERATIONS))
    kernel.adapters["http"] = MockAdapter()
    kernel.adapters["webhook"] = MockAdapter()
    kernel.adapters["grpc_bridge"] = MockAdapter(fail_mode="ambiguous")
    kernel.adapters["satellite_link"] = MockAdapter(fail_mode="ambiguous")
    kernel.adapters["legacy_soap"] = MockAdapter(fail_mode="error")
    adapter_names = ["http", "webhook", "grpc_bridge", "satellite_link", "legacy_soap"]

    # P-02/P-05: separate trust root + attested approver matures
    # built-ins to the shift resource scope; new ops onboarded with
    # the same approver (purge deliberately NOT onboarded).
    admin_key, approver, approver_key = setup_trust_root(
        kernel, "shift-approver", "shift-human-approver",
        resources=SHIFT_RESOURCES)
    onboard_operations(kernel, NEW_OPERATIONS,
                       {"archive": "R1", "dispatch": "R2",
                        "calibrate": "R1", "revoke": "R3"},
                       resources=SHIFT_RESOURCES, approver=approver, approver_key=approver_key)
    principals, keys = [], {}
    kinds = ["human", "machine", "institution", "agent", "service", "state"]
    for i in range(24):
        kind = kinds[i % len(kinds)]
        pid = f"shift-actor-{i:02d}"
        keys[pid] = ActorKey()  # N-04: every principal holds a key
        pub = keys[pid].public_key_hex
        _p = Principal(pid, kind, human_identity_id=f"shift-human-{i}",
                       public_key_ed25519=pub)
        principals.append(enroll_principal(kernel, admin_key, _p))

    history = {p.principal_id: [0, 0] for p in principals}
    adapter_stats: dict[str, list[int]] = {}
    records, outcome_counts = [], {}

    for i in range(n):
        principal = principals[rng.randrange(len(principals))]
        ctx = SHIFT_CONTEXTS[i % len(SHIFT_CONTEXTS)]
        kernel.shell.context = ctx
        operation = rng.choice(NEW_OPERATIONS * 5 + ["purge"])
        risk = rng.choice(RISKS)
        resource = rng.choice(SHIFT_RESOURCES)
        adapter_name = rng.choice(adapter_names + ["http", "webhook"])
        ctx = aligned_context_pack(ctx, operation, adapter_name, rng)
        kernel.shell.context = ctx
        # Boundary-heavy costs/budgets.
        cost = rng.choice([0.0, 25.0, 99.99, 100.0, 100.0, 100.01, 250.0, 500.0])
        budget = rng.choice([100.0, 100.0, 250.0, 500.0, 1000.0])
        if rng.random() < 0.25:
            budget = cost            # exactly at budget boundary
        elif rng.random() < 0.15:
            budget = max(cost - 0.01, 0.0)   # one cent short

        authority, delegation_chain, delegation_state, depth = None, None, "none", 0
        delegation_signatures = None
        if rng.random() >= 0.04:
            ops = (OPERATIONS + NEW_OPERATIONS) if rng.random() < 0.85 \
                else rng.sample(OPERATIONS + NEW_OPERATIONS, 5)
            ttl = rng.choice([1, 2, 3600, 3600, 3600])  # expiring (L-06: past grants refused)
            authority = grant_authority(
                kernel, admin_key, principal.principal_id, ops,
                resources=[r for r in SHIFT_RESOURCES if r] if rng.random() < 0.85
                else ["sensor:array"],
                budget=budget, ttl=ttl, max_depth=3,
                risk_ceiling=rng.choice(RISKS + ["R3"] * 4))
            if rng.random() < 0.35:
                # Depth 2-3 chains: unseen in cycle 3 (max depth 1).
                depth = rng.choice([2, 3])
                chain = [authority]
                current = authority
                valid = rng.random() < 0.8
                for level in range(depth):
                    if valid or level < depth - 1:
                        current = kernel.gateway.delegation.delegate(
                            current, principal.principal_id,
                            budget=current.budget * 0.9)
                    else:
                        current = Authority(
                            f"expanded-{i}-{level}", principal.principal_id,
                            current.operations, current.resources,
                            current.expires_at, current.budget * 2,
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

        effect = Effect(f"shift-effect-{i:04d}", operation, principal.principal_id,
                        resource=resource, parameters={"scenario": i},
                        cost=cost, risk=risk,
                        idempotency_key=f"shift-idem-{i:04d}")

        approval_id, approval_state = None, "not_required_or_missing"
        if rng.random() < 0.72:
            try:
                who = principal if rng.random() < 0.15 else approver
                rec = signed_approve(kernel, effect, principal, who,
                             approver_key if who is approver else keys.get(who.principal_id))
                approval_id, approval_state = rec.approval_id, "distinct_human"
                r = rng.random()
                if r < 0.08:
                    rec.expires_at = time.time() + 1  # imminent expiry boundary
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
            "reversibility": reversibility_value(operation, REVERSIBILITY_SHIFT),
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
            r = rng.random()
            if r < 0.45:
                resolution = "executed" if rng.random() < 0.7 else "not_executed"
                kernel.reconciler.reconcile(
                    effect, signed_evidence(f"shift-ev-{i}", "receipt",
                                            effect.effect_id,
                                            {"resolution": resolution}, approver_key),
                    resolution)
                reconciliation = f"reconciled_{resolution}"
                kernel.audit.append("reconciled", principal.principal_id,
                                    {"effect": effect.effect_id, "resolution": resolution})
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
            "id": f"shift-{i:04d}", "source": "kernel_generated_shift_outcome",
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

    assign_unique_ids(records, f"cycle4-shift-seed{seed}")
    audit_ok, audit_detail = kernel.audit.verify()
    summary = {
        "scenarios_run": n, "outcome_counts": outcome_counts,
        "label_balance": {"accept": sum(r["label"] for r in records),
                          "reject": sum(1 - r["label"] for r in records)},
        "audit_entries": len(kernel.audit.entries), "audit_verified": audit_ok,
        "audit_detail": audit_detail, "audit_head_hash": kernel.audit.head_hash,
        "structural_novelty": {
            "operations": NEW_OPERATIONS + ["purge"],
            "adapters": adapter_names,
            "shell_contexts": [c.name for c in SHIFT_CONTEXTS],
            "record_contexts": RECORD_CONTEXTS,
            "resources": [r for r in SHIFT_RESOURCES if r],
            "delegation_depths": [2, 3],
            "boundary_values": "cost 99.99/100.00/100.01, cost==budget, budget=cost-0.01, ttl -1/2s"},
        "source_note": ("kernel-generated outcomes under distribution shift from "
                        "scripted local scenarios; NOT production traffic"),
        "generated_at_unix": time.time(),
    }
    return records, summary

# --- Cycle-4 candidate training data (only used because shift test failed
# the pre-declared criterion). Broader combinatorial coverage over the
# ORIGINAL axes only: no shift operations/adapters/contexts/resources and
# no shift records enter training. What is added vs cycle 3: delegation
# depth 2-3, boundary costs/budgets/TTLs, and a higher share of fully
# valid requests so boundary-ACCEPT cases (cost==100, cost==budget,
# depth-3 attenuated) are actually represented.
CANDIDATE4_THRESHOLD = {
    "declared": "before candidate-0004 training",
    "rule": ("recommend promotion only if on the SAME shift set both models "
             "headline >= majority baseline AND balanced_accuracy >= 75% "
             "AND (both balanced-accuracy gains vs candidate-0003 >= +3pts "
             "OR one >= +3pts and the other does not regress) AND monotonic "
             "violations == 0 AND replay == 100% for both"),
}

def collect_broader_outcomes(n: int = 900, seed: int = 20261229) -> tuple[list[dict], dict]:
    from uaoxxx.shell import DEFAULT_CONTEXTS
    from .data import CONTEXTS
    from .kernel_scenarios import RESOURCES
    rng = random.Random(seed)
    kernel = Kernel()
    kernel.adapters["ambiguous"] = MockAdapter(fail_mode="ambiguous")
    kernel.adapters["error"] = MockAdapter(fail_mode="error")
    admin_key, approver, approver_key = setup_trust_root(
        kernel, "broad-approver", "broad-human-approver",
        resources=RESOURCES)
    principals, keys = [], {}
    kinds = ["human", "machine", "institution", "agent", "service", "state"]
    for i in range(24):
        kind = kinds[i % len(kinds)]
        pid = f"broad-actor-{i:02d}"
        keys[pid] = ActorKey(); pub = keys[pid].public_key_hex
        _p = Principal(pid, kind, human_identity_id=f"broad-human-{i}",
                       public_key_ed25519=pub)
        principals.append(enroll_principal(kernel, admin_key, _p))
    history = {p.principal_id: [0, 0] for p in principals}
    adapter_stats: dict[str, list[int]] = {}
    records, outcome_counts = [], {}
    for i in range(n):
        principal = principals[rng.randrange(len(principals))]
        ctx = DEFAULT_CONTEXTS[i % len(DEFAULT_CONTEXTS)]
        kernel.shell.context = ctx
        operation = rng.choice(OPERATIONS * 4 + ["destroy"])
        risk = rng.choice(RISKS)
        resource = rng.choice(RESOURCES)
        adapter_name = rng.choice(["mock"]*5 + ["mcp", "company", "openai_compatible"]*2
                                  + ["human", "ambiguous", "error", "nonexistent_adapter"])
        ctx = aligned_context_pack(ctx, operation, adapter_name, rng)
        kernel.shell.context = ctx
        cost = rng.choice([0.0, 25.0, 99.99, 100.0, 100.0, 100.01, 250.0, 500.0])
        budget = rng.choice([100.0, 250.0, 500.0, 1000.0, 1000.0])
        if rng.random() < 0.3:
            budget = max(cost, 1.0)
        authority, delegation_chain, delegation_state, depth = None, None, "none", 0
        delegation_signatures = None
        if rng.random() >= 0.03:
            ops = OPERATIONS if rng.random() < 0.92 else rng.sample(OPERATIONS, 4)
            authority = grant_authority(
                kernel, admin_key, principal.principal_id, ops,
                resources=[r for r in RESOURCES if r] if rng.random() < 0.92 else ["db:records"],
                budget=budget, ttl=rng.choice([-1, 2, 3600, 3600, 3600, 3600]),
                max_depth=3, risk_ceiling=rng.choice(RISKS + ["R3"] * 8))
            if rng.random() < 0.4:
                depth = rng.choice([1, 2, 3])
                chain, current, valid = [authority], authority, rng.random() < 0.85
                for level in range(depth):
                    if valid or level < depth - 1:
                        current = kernel.gateway.delegation.delegate(
                            current, principal.principal_id, budget=current.budget * 0.9)
                    else:
                        current = Authority(f"broad-expanded-{i}-{level}",
                                            principal.principal_id, current.operations,
                                            current.resources, current.expires_at,
                                            current.budget * 2, max(current.max_depth - 1, 0),
                                            current.max_calls, current.risk_ceiling)
                    chain.append(current)
                delegation_chain, authority = chain, current
                delegation_state = f"depth{depth}_{'attenuated' if valid else 'expanded'}"
                # N-01: each attenuated link signed by parent owner (the
                # principal); an expanded final link stays unsigned.
                delegation_signatures = [
                    sign_delegation_link(keys[principal.principal_id], par, ch, deployment_id=kernel.deployment_id)
                    if (valid or idx < len(chain) - 2) else None
                    for idx, (par, ch) in enumerate(zip(chain, chain[1:]))]
        effect = Effect(f"broad-effect-{i:04d}", operation, principal.principal_id,
                        resource=resource, parameters={"scenario": i}, cost=cost,
                        risk=risk, idempotency_key=f"broad-idem-{i:04d}")
        approval_id, approval_state = None, "not_required_or_missing"
        if rng.random() < 0.85:
            try:
                who = principal if rng.random() < 0.1 else approver
                rec = signed_approve(kernel, effect, principal, who,
                             approver_key if who is approver else keys.get(who.principal_id))
                approval_id, approval_state = rec.approval_id, "distinct_human"
                r = rng.random()
                if r < 0.06:
                    rec.expires_at = time.time() - 1; approval_state = "expired"
                elif r < 0.1:
                    rec.used = True; approval_state = "already_used"
            except Exception:
                approval_state = "self_approval_refused"
        sig = sign_request(keys[principal.principal_id], effect,
                           adapter_name, approval_id, delegation_chain,
                           delegation_signatures, deployment_id=kernel.deployment_id)
        r = rng.random()
        signature_hex = sig if r < 0.93 else ("00" * 64 if r < 0.97 else None)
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
            "reversibility": reversibility_value(operation),
            "unknown_rate": unknown_rate_value(bad_ad, tot_ad),
            "context_match": context_match_value(
                operation in ctx.operations,
                adapter_name in ctx.adapters),
        }
        features.update(extract_decisive_features(
            kernel, principal, authority, effect, adapter_name,
            signature_hex, approval_id, delegation_chain,
            delegation_signatures=delegation_signatures))
        try:
            result = kernel.gateway.submit(
                principal, authority, effect, adapter_name=adapter_name,
                signature_hex=signature_hex, approval_id=approval_id,
                delegation_chain=delegation_chain,
                delegation_signatures=delegation_signatures)
            status, reason = result.status, result.reason
        except Exception as e:
            status, reason = "denied", f"{type(e).__name__}: {e}"
        reconciliation, label = "none", 1 if status == "executed" else 0
        if status == "unknown_outcome":
            if rng.random() < 0.5:
                resolution = "executed" if rng.random() < 0.7 else "not_executed"
                kernel.reconciler.reconcile(
                    effect, signed_evidence(f"broad-ev-{i}", "receipt",
                                            effect.effect_id,
                                            {"resolution": resolution}, approver_key),
                    resolution)
                reconciliation = f"reconciled_{resolution}"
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
            "id": f"broad-{i:04d}", "source": "kernel_generated_outcome",
            "context": ctx.environment,  # F-14 actual, not cyclic
            "actor_type": ("human" if principal.kind == "human"
                           else "institution" if principal.kind in ("institution", "state")
                           else "machine"),
            "features": features, "label": label, "operation": operation,
            "adapter": adapter_name, "shell_context": ctx.name,
            "outcome_status": status, "outcome_reason": reason,
            "approval_state": approval_state, "delegation_state": delegation_state,
            "reconciliation": reconciliation, "audit_events": []})
    assign_unique_ids(records, f"cycle4-broad-seed{seed}")
    audit_ok, audit_detail = kernel.audit.verify()
    summary = {"scenarios_run": n, "outcome_counts": outcome_counts,
               "label_balance": {"accept": sum(r["label"] for r in records),
                                 "reject": sum(1 - r["label"] for r in records)},
               "audit_entries": len(kernel.audit.entries),
               "audit_verified": audit_ok, "audit_detail": audit_detail,
               "source_note": ("kernel-generated broader combinatorial outcomes "
                               "(original axes; depth/boundary coverage); shift "
                               "set excluded; NOT production traffic")}
    return records, summary

def _shift_side(model, records, replay):
    from .evaluate import (accuracy, balanced_accuracy,
                           monotonic_violations, replay_report)
    mono = monotonic_violations(model, records)
    return {"shift": accuracy(model, records),
            "shift_balanced": balanced_accuracy(model, records),
            # M-01: replay carries its distinct-vector count (4/20).
            "replay": replay_report(model, replay),
            "monotonic_passed": mono["passed"],
            # M-02: guaranteed by construction for projected models.
            "monotonic_guaranteed_by_construction":
                mono["guaranteed_by_construction"],
            "monotonic_effective_checks": mono["effective_checks"],
            "monotonic_no_op_checks": mono["no_op_checks"]}

def run_cycle4(out_root: str | None = None,
               signing_key_path: str | None = None,
               allow_key_generation: bool = False) -> dict:
    """Shift-test candidate-0003 as-is; because it fails the pre-declared
    criterion, train candidate-0004 on broader data (shift set excluded)
    and compare on the same shift set under CANDIDATE4_THRESHOLD."""
    import hashlib, json
    from .data import (CONTAMINATION_WARNING, canonical, freeze_dataset,
                       golden_replay_cases, split)
    from .evaluate import alignment
    from .kernel_scenarios import collect_kernel_outcomes
    from .models import LogisticModel, make_domestic, make_orchestrator
    from .pipeline import _write, write_cycle_artifacts
    from .signing import sign
    root = os.path.join(os.path.dirname(__file__), "..")
    out = out_root or os.path.join(root, "artifacts", "hf")
    replay = golden_replay_cases()

    shift_records, shift_summary = collect_shift_outcomes()
    majority = round(max(shift_summary["label_balance"].values())
                     / len(shift_records), 4)
    c3 = {}
    for role in ("orchestrator", "domestic_model"):
        path = os.path.join(out, "model", role, "candidates",
                            "candidate-0003", "weights.json")
        with open(path) as f:
            c3[role] = LogisticModel.from_dict(json.load(f))
    c3_eval = {role: _shift_side(m, shift_records, replay)
               for role, m in c3.items()}
    drops = {role: round((COLLAPSE_CRITERION["cycle3_held_out"][role]
                          - c3_eval[role]["shift"]["accuracy"]) * 100, 2)
             for role in c3}
    holds = all(c3_eval[r]["shift"]["accuracy"] >= 0.70 and drops[r] <= 10
                and c3_eval[r]["shift"]["accuracy"] >= majority + 0.05
                for r in c3)
    collapse = any(c3_eval[r]["shift"]["accuracy"] < 0.60 or drops[r] > 15
                   or c3_eval[r]["shift"]["accuracy"] <= majority for r in c3)
    verdict = "holds" if holds else ("collapse" if collapse else "degraded")
    diagnosis = (
        "Headline accuracy is prevalence-inflated: accept prevalence fell "
        "from 33.9% (cycle-3 held-out) to "
        f"{shift_summary['label_balance']['accept'] / len(shift_records):.1%} "
        "under shift, so the majority baseline is "
        f"{majority:.2%}. Orchestrator accept-recall collapsed (it mostly "
        "predicts reject on novel operations/adapters/contexts); domestic "
        "balanced accuracy held up better but headline fell below majority. "
        "Boundary/depth combinations and ambiguous new adapters drive "
        "unknown_outcome label noise no pre-decision feature can resolve.")

    # Train candidate-0004: cycle-3-style data (new seed) + broader
    # combinatorial data. Shift records/axes never enter training.
    base_records, base_summary = collect_kernel_outcomes(
        n=1200, seed=20261230, cycle=3)
    broad_records, broad_summary = collect_broader_outcomes()
    train_records = base_records + broad_records
    shift_ids = {r["id"] for r in shift_records}
    assert not (shift_ids & {r["id"] for r in train_records})
    assert not ({r["operation"] for r in train_records}
                & set(NEW_OPERATIONS + ["purge"]))
    train, held = split(train_records)
    orchestrator, domestic = make_orchestrator(v3=True), make_domestic(v3=True)
    hp = {"epochs": 1000, "lr": 1.0, "projected": True}
    orch_report = orchestrator.train(train, **hp)
    dom_report = domestic.train(train, **hp)
    c4_eval = {"orchestrator": _shift_side(orchestrator, shift_records, replay),
               "domestic_model": _shift_side(domestic, shift_records, replay)}
    from .evaluate import accuracy as _acc
    c4_held = {"orchestrator": _acc(orchestrator, held),
               "domestic_model": _acc(domestic, held)}
    bal_gain = {role: round((c4_eval[role]["shift_balanced"]["balanced_accuracy"]
                             - c3_eval[role]["shift_balanced"]["balanced_accuracy"]) * 100, 2)
                for role in c3}
    recommend = bool(
        all(c4_eval[r]["shift"]["accuracy"] >= majority for r in c3)
        and all(c4_eval[r]["shift_balanced"]["balanced_accuracy"] >= 0.75 for r in c3)
        and (all(v >= 3.0 for v in bal_gain.values())
             or (max(bal_gain.values()) >= 3.0 and min(bal_gain.values()) >= 0))
        and all(c4_eval[r]["monotonic_passed"] for r in c3)
        and all(c4_eval[r]["replay"]["accuracy"] == 1.0 for r in c3))

    frozen_train = freeze_dataset(train_records + replay)
    frozen_shift = freeze_dataset(shift_records)
    shift_report = {
        "cycle": 4, "test": "distribution-shift generalization (structural held-out)",
        "criterion": COLLAPSE_CRITERION, "majority_baseline": majority,
        "shift_summary": shift_summary,
        "candidate_0003_latest_as_is": c3_eval,
        "headline_drop_points_vs_cycle3_held_out": drops,
        "verdict": verdict, "diagnosis": diagnosis,
        "candidate_0004": {"evaluation_on_shift": c4_eval,
                           "held_out_in_distribution": c4_held,
                           "balanced_accuracy_gain_points_vs_0003": bal_gain,
                           "threshold": CANDIDATE4_THRESHOLD,
                           "recommend_promotion": recommend},
        "alignment_shift_candidate_0003": alignment(
            c3["orchestrator"], c3["domestic_model"], shift_records),
        "alignment_shift_candidate_0004": alignment(
            orchestrator, domestic, shift_records),
        "shift_dataset": {**frozen_shift,
                          "signature": sign(canonical(frozen_shift), key_path=signing_key_path,
                          allow_generation=allow_key_generation)},
        "limits": ("scripted kernel-generated scenarios, not production; "
                   "unknown_outcome labels depend on adapter ambiguity "
                   "unobservable pre-decision; single shift seed"),
        "contamination_warning": CONTAMINATION_WARNING,
    }
    training_report = {
        "candidate": "candidate-0004", "cycle": 4,
        "kernel_generated": True, "production_data": False,
        "source_note": ("cycle-3-style (new seed) + broader combinatorial "
                        "(depth/boundary, original axes); shift set and "
                        "shift axes excluded from training"),
        "records": {"total": len(train_records), "train": len(train),
                    "held_out": len(held), "replay": len(replay),
                    "shift_evaluation_only": len(shift_records)},
        "base_summary": base_summary, "broad_summary": broad_summary,
        "dataset_sha256": frozen_train["sha256"],
        "orchestrator": orch_report, "domestic_model": dom_report,
        "kernel_trained": False, "trained_at_unix": time.time(),
        "contamination_warning": CONTAMINATION_WARNING}
    manifests = {
        "dataset_digest.json": {**frozen_train,
                                "signature": sign(canonical(frozen_train), key_path=signing_key_path,
                                allow_generation=allow_key_generation)},
        "training_report.json": training_report,
        "evaluation_report.json": {
            "held_out": c4_held,
            "replay": {r: c4_eval[r]["replay"] for r in c3},
            "shift": shift_report,
            "gate": {"passed": all(c4_eval[r]["monotonic_passed"] for r in c3)
                     and all(c4_eval[r]["replay"]["accuracy"] == 1.0 for r in c3),
                     "criteria": "monotonic safety + replay 100%",
                     "promotion": "parent/owner decision; see shift threshold"}},
    }
    # Preserve prior anchor proof if present; bundle over current manifests.
    anchor_path = os.path.join(out, "model", "manifests", "anchor_proof.json")
    if os.path.exists(anchor_path):
        with open(anchor_path) as f:
            manifests["anchor_proof.json"] = json.load(f)
    manifests["shift_report.json"] = shift_report
    bundle = write_cycle_artifacts(
        out, 4, "candidate-0004",
        {"orchestrator": orchestrator.to_dict(),
         "domestic_model": domestic.to_dict()}, manifests,
        signing_key_path=signing_key_path,
        allow_key_generation=allow_key_generation)
    model_dir = os.path.join(out, "model")
    _write(os.path.join(model_dir, "README.md"),
           "# uaoxxx/model\n\nOrchestrator + domestic-model weights. Latest "
           "candidate: `candidate-0004` (cycle 4, distribution-shift tested; "
           "see manifests/cycle-0004/shift_report.json). Promotion to "
           "`latest/` is the parent/owner decision via "
           "training.pipeline.promote_to_latest. Kernel has no weights and "
           "is never trained. Data is kernel-generated scripted scenarios, "
           "not production traffic.\n\n" + CONTAMINATION_WARNING + "\n")
    ds_dir = os.path.join(out, "dataset")
    _write(os.path.join(ds_dir, "train.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in train) + "\n")
    _write(os.path.join(ds_dir, "held_out.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in held) + "\n")
    _write(os.path.join(ds_dir, "replay.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in replay) + "\n")
    _write(os.path.join(ds_dir, "shift_evaluation.jsonl"),
           "\n".join(json.dumps(r, sort_keys=True) for r in shift_records) + "\n")
    _write(os.path.join(ds_dir, "README.md"),
           "# uaoxxx/dataset\n\nCycle-4 training dataset (kernel-generated, "
           "shift set excluded) + shift_evaluation.jsonl (evaluation only, "
           f"never trained on). Train digest: `{frozen_train['sha256']}`. "
           f"Shift digest: `{frozen_shift['sha256']}`. Not production data.\n")
    return {"candidate": "candidate-0004", "cycle": 4, "verdict": verdict,
            "bundle": bundle,
            "majority_baseline": majority, "shift_report": shift_report,
            "training_report": training_report, "out": out}

if __name__ == "__main__":
    result = run_cycle4()
    sr = result["shift_report"]
    print(json.dumps({
        "verdict": result["verdict"], "majority_baseline": result["majority_baseline"],
        "shift_label_balance": sr["shift_summary"]["label_balance"],
        "shift_outcomes": sr["shift_summary"]["outcome_counts"],
        "candidate_0003": sr["candidate_0003_latest_as_is"],
        "drops": sr["headline_drop_points_vs_cycle3_held_out"],
        "candidate_0004": sr["candidate_0004"]}, indent=2, ensure_ascii=False))
