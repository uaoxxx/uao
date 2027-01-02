"""Seventh dimension, kernel side: learning with monotonic safety.

Levels (from v3 fixtures): L1 derived guard may be tightened/relaxed under
gates; L2 relaxation needs replay + two distinct human signatures; L0
constitutional constraints can NEVER be relaxed by learning
(learning-record.invalid_relax_l0). Active records require shadow replay
(invalid_active_no_replay). Critical learning requires human approval.

Hardening:
* Levels are exactly {L0, L1, L2} and actions exactly the known set
  (K-16); "L0x" and friends are refused everywhere, tighten included.
* Relax approvals are real Ed25519 signatures by key-holding humans
  over the record (K-15), verified at approve and activate time; a
  bare human_identity_id string signs nothing.  L2 needs two distinct
  humans, L1 one.
* ``decision_accuracy`` is measured only from decisions paired with a
  *later* externally supplied outcome (K-13).  The gateway records
  decisions, never their outcomes, so accuracy is None (unmeasured)
  until ground truth arrives — it can no longer be 1.0 by construction.
* Shadow replay can fail (K-14): divergence above the change-rate
  threshold (or too few samples) yields ``passed=False`` and blocks
  activation.  R6 round-2 H-04: a *scoped tighten* of a normally
  free operation flips every recorded accept (change rate 1.0 by
  construction, since free accepts carry no approval), so the
  rate alone made the official activation path unreachable in any
  realistic flow.  The gate therefore has an evidence-backed
  tighten path (see ShadowReplay): enough relevant decisions, at
  least 10 of them carrying a later outcome, at least 3 incorrect
  accepts among them -- thin or unlabelled evidence still fails,
  unscoped tightens get no exception, and relax is unchanged.
* Active tighten records carry structured scope (operation / min_risk /
  require_approval) and are applied by the gateway via policy (K-17).
  An unscoped active tighten forces approval for every operation.
"""
from __future__ import annotations
import hashlib, json, math, os, re, subprocess, sys, tempfile
import threading, time, uuid
from dataclasses import dataclass, field
from .categories import (Principal, RISK_LEVELS, canonical_json,
                         require_finite)
from .crypto import openssh_ed25519_line, verify_ed25519, verify_sshsig
from .errors import LearningError, ValidationError

LEVELS = {"L0", "L1", "L2"}
ACTIONS = {"tighten", "relax_derived_guard", "observe"}
STATUSES = {"candidate", "shadow_replayed", "approved", "active",
            "revoked", "rejected"}

def learning_signing_message(record: "LearningRecord",
                             approver_principal_id: str) -> bytes:
    # ج-4: the signature binds the typed rule and its ground-truth
    # source too -- mutating either after approval invalidates every
    # approval signature (fail closed; pre-ج-4 signatures over the old
    # message shape no longer verify, by design).
    return canonical_json({
        "learning_record_id": record.record_id,
        "level": record.level, "action": record.action,
        "proposed_change": record.proposed_change,
        "operation": record.operation, "min_risk": record.min_risk,
        "proposed_rule": record.proposed_rule,
        "ground_truth_source": record.ground_truth_source,
        "approver_principal_id": approver_principal_id})

@dataclass
class LearningRecord:
    record_id: str
    source: str            # operation|rejection|reconciliation|approval|actor|environment|error|external
    observation: str
    proposed_change: str
    level: str = "L1"      # L0 constitutional | L1 derived | L2 relax-derived
    action: str = "tighten"  # tighten|relax_derived_guard|observe
    status: str = "candidate"  # candidate|shadow_replayed|approved|active|revoked|rejected
    created_at: float = field(default_factory=time.time)
    replay: dict | None = None
    human_signatures: list[str] = field(default_factory=list)  # human_identity_ids
    # Structured scope for tighten records (K-17); None operation = all.
    operation: str | None = None
    min_risk: str | None = None
    require_approval: bool = True
    # Verified signature proofs: {human_identity_id, principal_id,
    # public_key_ed25519, signature_hex}
    human_signature_proofs: list[dict] = field(default_factory=list)
    # ج-4: typed Rule DSL rule (predicate_ast form, see
    # check_rule_no_authority_widening) and its independent
    # ground-truth source; both bound into the approval signature.
    proposed_rule: dict | None = None
    ground_truth_source: str | None = None
    def __post_init__(self):
        if self.level not in LEVELS:
            raise LearningError(f"unknown learning level {self.level!r} (only L0/L1/L2)")
        if self.action not in ACTIONS:
            raise LearningError(f"unknown learning action {self.action!r}")
        if self.status not in STATUSES:
            raise LearningError(f"unknown learning status {self.status!r}")
        if self.min_risk is not None and self.min_risk not in RISK_LEVELS:
            raise LearningError(f"bad min_risk {self.min_risk!r}")
        try:
            self.created_at = require_finite(self.created_at, "created_at")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if self.proposed_rule is not None \
                and not isinstance(self.proposed_rule, dict):
            raise LearningError("proposed_rule must be an object or None")
        if self.ground_truth_source is not None \
                and self.ground_truth_source not in GROUND_TRUTH_SOURCES:
            raise LearningError(
                f"unknown ground_truth_source "
                f"{self.ground_truth_source!r} (only "
                f"{sorted(GROUND_TRUTH_SOURCES)})")

class MonotonicSafety:
    """Learning may tighten freely; relaxing is gated; L0 never relaxes."""
    def check(self, record: LearningRecord) -> None:
        if record.level not in LEVELS:
            raise LearningError(f"unknown learning level {record.level!r} (only L0/L1/L2)")
        if record.action not in ACTIONS:
            raise LearningError(f"unknown learning action {record.action!r}")
        if not isinstance(record.observation, str) or not record.observation.strip() \
                or not isinstance(record.proposed_change, str) \
                or not record.proposed_change.strip():
            raise LearningError("empty learning spec forbidden")
        if record.min_risk is not None and record.min_risk not in RISK_LEVELS:
            raise LearningError(f"bad min_risk {record.min_risk!r}")
        if record.level == "L0" and record.action.startswith("relax"):
            raise LearningError("constitutional (L0) constraints can never be relaxed by learning")
        if record.action == "relax_derived_guard" and record.level not in ("L1", "L2"):
            raise LearningError("only derived guards may be relaxed, under gates")
        # ج-4: a typed DSL rule must pass the formal
        # no-authority-widening check, and its kind must match the
        # record action -- a tighten record cannot smuggle a relax
        # rule, nor an observe record carry an effect at all.  This
        # runs at observe, approve and activate time, so a rule
        # mutated after approval is re-checked (and its approval
        # signatures no longer verify: the rule is signed).
        if record.proposed_rule is not None:
            kind = record.proposed_rule.get("action_kind")
            expected = {"tighten": "add_guard_check",
                        "relax_derived_guard": "relax_derived_guard"}
            if expected.get(record.action) != kind:
                raise LearningError(
                    f"proposed_rule action_kind {kind!r} does not "
                    f"match record action {record.action!r}")
            ok, reasons, _ = check_rule_no_authority_widening(
                record.proposed_rule, record.level)
            if not ok:
                raise LearningError(
                    "rule DSL verification failed: "
                    + "; ".join(reasons))

# ---------------------------------------------------------------------------
# ج-4 (Z-05/Z-13): typed Rule DSL + formal no-authority-widening check.
#
# The v3 learning-record schema expresses a guard rule as
# ``proposed_rule.match_conditions`` (a conjunction of {field, op, value})
# with a restrictive ``effect``.  This DSL is the typed ``predicate_ast``
# form of exactly that: a conjunction (``{"all": [...]}``) of typed leaves
# ``{"field", "operator", "value"}`` that compiles losslessly to
# ``match_conditions`` (see compile_rule_to_schema).  ``any``/``not`` are
# refused: they have no schema representation, and a relaxation scope that
# cannot be checked for set inclusion must fail closed, not approximate.
#
# Formal claim (static_ast_check): a verified rule cannot widen authority.
# * add_guard_check: the effect is drawn from the restrictive set
#   {DENY, REQUIRE_APPROVAL, THROTTLE} only -- ALLOW is unrepresentable.
#   The predicate merely selects where the restriction applies, so for
#   every input the post-rule decision is at least as restrictive as the
#   pre-rule decision.  No predicate, however broad, grants anything.
# * relax_derived_guard: the only widening-shaped rule, so it is bounded
#   three ways, all checked here: governance L-2 only; the relaxed
#   threshold may not exceed the declared hard constitution bound; and
#   the relaxation predicate must be a *subset* of the baseline guard
#   predicate (per-field constraint implication, _predicate_subset), so
#   relaxation can never apply anywhere the baseline guard did not.
#   Appeal adjudication ids are required by the schema and must resolve
#   to verified signed adjudications before activation (KernelLearning).
# * Every other schema action_kind (tune_timeout, adjust_ranking_weight,
#   ...) is refused by this verifier: it cannot prove non-widening for
#   them, so they do not pass through learning until it can.
# ---------------------------------------------------------------------------

RULE_DSL_VERIFIER_VERSION = "rule-dsl-verifier/1.0"
RESTRICTIVE_EFFECTS = frozenset({"DENY", "REQUIRE_APPROVAL", "THROTTLE"})
GROUND_TRUTH_SOURCES = frozenset({
    "human_appeal_adjudication", "sandbox_counterfactual_probe",
    "golden_benchmark_suite"})

# Typed field registry: field -> (type, allowed values or None).
# ``operation`` mirrors policy.OPERATION_MIN_RISK keys; learning.py does
# not import policy.py (the sandbox probe below must stay independent of
# the policy formula), and a test pins the two sets equal so they cannot
# drift silently.
RULE_FIELD_TYPES: dict[str, tuple[str, frozenset | None]] = {
    "operation": ("enum", frozenset({
        "pay", "transfer", "delete", "purge", "revoke", "execute",
        "deploy", "actuate", "issue", "approve", "delegate", "write",
        "update", "notify", "complete", "embed", "read", "list",
        "echo"})),
    "risk_tier": ("risk", frozenset(RISK_LEVELS)),
    "principal_kind": ("enum", frozenset({
        "human", "machine", "institution", "state", "agent",
        "service"})),
    "amount": ("number", None),
    "cost": ("number", None),
    "max_payload_bytes": ("integer", None),
    "approval_present": ("boolean", None),
    "environment_id": ("string", None),
    "resource_prefix": ("string", None),
    "destination_domain": ("string", None),
}
_OPERATORS_BY_TYPE = {
    "enum": frozenset({"eq", "neq", "in"}),
    "risk": frozenset({"eq", "neq", "gt", "gte", "lt", "lte", "in"}),
    "number": frozenset({"eq", "neq", "gt", "gte", "lt", "lte", "in"}),
    "integer": frozenset({"eq", "neq", "gt", "gte", "lt", "lte", "in"}),
    "boolean": frozenset({"eq", "neq"}),
    "string": frozenset({"eq", "neq", "in", "prefix"}),
}
_MAX_PREDICATE_LEAVES = 32
_GUARD_ID_RE = re.compile(r"^grd\.[a-z0-9_.-]+$")
_INV_REF_RE = re.compile(r"^INV-[0-9]{2}$")


def _check_typed_value(field: str, value) -> None:
    ftype, allowed = RULE_FIELD_TYPES[field]
    if ftype in ("enum", "risk"):
        if not isinstance(value, str) or value not in allowed:
            raise LearningError(
                f"rule DSL: field {field!r} value {value!r} is not one "
                f"of {sorted(allowed)}")
    elif ftype == "boolean":
        if not isinstance(value, bool):
            raise LearningError(
                f"rule DSL: field {field!r} requires a boolean value")
    elif ftype == "integer":
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 0:
            raise LearningError(
                f"rule DSL: field {field!r} requires an integer >= 0")
    elif ftype == "number":
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            raise LearningError(
                f"rule DSL: field {field!r} requires a finite "
                "number >= 0")
    elif ftype == "string":
        if not isinstance(value, str) or not value or len(value) > 256 \
                or any(ord(c) < 0x20 or ord(c) == 0x7f for c in value):
            raise LearningError(
                f"rule DSL: field {field!r} requires a bounded "
                "non-empty string")


def validate_predicate_ast(ast) -> list[dict]:
    """Validate a typed predicate_ast; return its normalized leaves.

    Only conjunctions of typed leaves are representable (the schema's
    match_conditions).  Unknown fields/operators, type mismatches,
    regex, disjunction and negation are all refused (fail closed)."""
    leaves: list[dict] = []

    def walk(node, depth: int) -> None:
        if depth > 4:
            raise LearningError("rule DSL: predicate_ast nested too deeply")
        if not isinstance(node, dict) or not node:
            raise LearningError("rule DSL: predicate_ast node must be "
                                "a non-empty object")
        if set(node) == {"all"}:
            children = node["all"]
            if not isinstance(children, list) or not children:
                raise LearningError(
                    "rule DSL: 'all' requires a non-empty list; an "
                    "empty predicate matches everything and is refused")
            for child in children:
                walk(child, depth + 1)
            return
        if set(node) != {"field", "operator", "value"}:
            raise LearningError(
                "rule DSL: leaf must have exactly field/operator/value "
                f"(got {sorted(node)}); 'any'/'not'/'or' are not "
                "representable in learning-record match_conditions")
        field, operator, value = node["field"], node["operator"], \
            node["value"]
        if field not in RULE_FIELD_TYPES:
            raise LearningError(
                f"rule DSL: unknown field {field!r} (typed fields: "
                f"{sorted(RULE_FIELD_TYPES)})")
        ftype = RULE_FIELD_TYPES[field][0]
        if operator not in _OPERATORS_BY_TYPE[ftype]:
            raise LearningError(
                f"rule DSL: operator {operator!r} is not allowed for "
                f"{ftype} field {field!r} (allowed: "
                f"{sorted(_OPERATORS_BY_TYPE[ftype])}); regex_bounded "
                "is refused as unverifiable")
        if operator == "in":
            if not isinstance(value, list) or not value \
                    or len(value) > 64:
                raise LearningError(
                    "rule DSL: 'in' requires a non-empty list of "
                    "at most 64 values")
            for item in value:
                _check_typed_value(field, item)
            if len({canonical_json(v) for v in value}) != len(value):
                raise LearningError("rule DSL: 'in' values must be "
                                    "distinct")
        else:
            _check_typed_value(field, value)
        leaves.append({"field": field, "operator": operator,
                       "value": value})
        if len(leaves) > _MAX_PREDICATE_LEAVES:
            raise LearningError(
                f"rule DSL: predicate_ast exceeds "
                f"{_MAX_PREDICATE_LEAVES} leaves")

    walk(ast, 0)
    if not leaves:
        raise LearningError("rule DSL: empty predicate_ast refused")
    return leaves


def predicate_matches(leaves: list[dict], features: dict) -> bool:
    """Evaluate validated leaves against decision-time features.

    A missing feature proves nothing: every leaf on it is False,
    including neq (absence is not evidence of difference)."""
    for leaf in leaves:
        field, operator, value = leaf["field"], leaf["operator"], \
            leaf["value"]
        if field not in features:
            return False
        actual = features[field]
        if RULE_FIELD_TYPES[field][0] == "risk":
            if actual not in RISK_LEVELS:
                return False
            actual = RISK_LEVELS[actual]
            value = [RISK_LEVELS[v] for v in value] \
                if operator == "in" else RISK_LEVELS[value]
        try:
            if operator == "eq":
                ok = actual == value
            elif operator == "neq":
                ok = actual != value
            elif operator == "gt":
                ok = actual > value
            elif operator == "gte":
                ok = actual >= value
            elif operator == "lt":
                ok = actual < value
            elif operator == "lte":
                ok = actual <= value
            elif operator == "in":
                ok = actual in value
            else:  # prefix
                ok = isinstance(actual, str) \
                    and actual.startswith(value)
        except TypeError:
            return False
        if not ok:
            return False
    return True


def _numeric_interval(leaves: list[dict], field: str):
    """(low, low_incl, high, high_incl, finite_set_or_None, excluded)."""
    low, low_incl, high, high_incl = None, True, None, True
    finite, excluded = None, set()
    is_risk = RULE_FIELD_TYPES[field][0] == "risk"

    def num(v):
        return RISK_LEVELS[v] if is_risk else float(v)

    for leaf in leaves:
        if leaf["field"] != field:
            continue
        op, value = leaf["operator"], leaf["value"]
        if op == "eq":
            finite = {num(value)} if finite is None \
                else finite & {num(value)}
        elif op == "in":
            s = {num(v) for v in value}
            finite = s if finite is None else finite & s
        elif op == "neq":
            excluded.add(num(value))
        elif op in ("gt", "gte"):
            bound, incl = num(value), op == "gte"
            if low is None or bound > low or (bound == low
                                              and not incl):
                low, low_incl = bound, incl
        elif op in ("lt", "lte"):
            bound, incl = num(value), op == "lte"
            if high is None or bound < high or (bound == high
                                                and not incl):
                high, high_incl = bound, incl
    return low, low_incl, high, high_incl, finite, excluded


def _field_subset(child: list[dict], parent: list[dict],
                  field: str) -> bool:
    """True iff child's constraints on field imply parent's."""
    ftype = RULE_FIELD_TYPES[field][0]
    c = [l for l in child if l["field"] == field]
    p = [l for l in parent if l["field"] == field]
    if not p:
        return True
    if not c:
        return False  # parent constrains a field child leaves free
    if ftype in ("number", "integer", "risk"):
        cl, cli, ch, chi, cfin, cexc = _numeric_interval(child, field)
        pl, pli, ph, phi, pfin, pexc = _numeric_interval(parent, field)
        if pfin is not None:
            return cfin is not None and cfin <= pfin \
                and not (cfin & cexc)
        if cfin is not None:
            for v in cfin:
                if v in cexc or v in pexc:
                    return False
                if pl is not None and (v < pl or (v == pl and not pli)):
                    return False
                if ph is not None and (v > ph or (v == ph and not phi)):
                    return False
            return True
        if pexc and not pexc <= cexc:
            return False
        if pl is not None:
            if cl is None or cl < pl or (cl == pl and cli and not pli):
                return False
        if ph is not None:
            if ch is None or ch > ph or (ch == ph and chi and not phi):
                return False
        return True
    # enum / boolean / string: finite allowed set, exclusions, prefixes.
    cfin = pfin = None
    cexc, pexc, cpre, ppre = set(), set(), [], []
    for leaf in c:
        if leaf["operator"] == "eq":
            cfin = {leaf["value"]} if cfin is None \
                else cfin & {leaf["value"]}
        elif leaf["operator"] == "in":
            cfin = set(leaf["value"]) if cfin is None \
                else cfin & set(leaf["value"])
        elif leaf["operator"] == "neq":
            cexc.add(leaf["value"])
        elif leaf["operator"] == "prefix":
            cpre.append(leaf["value"])
    for leaf in p:
        if leaf["operator"] == "eq":
            pfin = {leaf["value"]} if pfin is None \
                else pfin & {leaf["value"]}
        elif leaf["operator"] == "in":
            pfin = set(leaf["value"]) if pfin is None \
                else pfin & set(leaf["value"])
        elif leaf["operator"] == "neq":
            pexc.add(leaf["value"])
        elif leaf["operator"] == "prefix":
            ppre.append(leaf["value"])
    if pfin is not None:
        return cfin is not None and cfin <= pfin \
            and not (cfin & cexc)
    if cfin is not None:
        return all(v not in pexc and v not in cexc
                   and all(v.startswith(pre) for pre in ppre)
                   for v in cfin)
    if pexc and not pexc <= cexc:
        return False
    for pre in ppre:
        if not any(cp.startswith(pre) for cp in cpre):
            return False
    return True


def predicate_subset(child_ast, parent_ast) -> tuple[bool, str]:
    """Formal inclusion: every input matching child matches parent."""
    child = validate_predicate_ast(child_ast)
    parent = validate_predicate_ast(parent_ast)
    for field in {l["field"] for l in parent}:
        if not _field_subset(child, parent, field):
            return False, (f"predicate is not a subset of the "
                           f"baseline on field {field!r}: relaxation "
                           "would apply where the baseline guard "
                           "did not (authority widening)")
    return True, "predicate subset of baseline on every field"


def _constitution_hash() -> str:
    material = {
        "verifier": RULE_DSL_VERIFIER_VERSION,
        "field_types": {k: [v[0], sorted(v[1]) if v[1] else None]
                        for k, v in sorted(RULE_FIELD_TYPES.items())},
        "restrictive_effects": sorted(RESTRICTIVE_EFFECTS),
        "operators": {k: sorted(v)
                      for k, v in sorted(_OPERATORS_BY_TYPE.items())},
    }
    return "sha256:" + hashlib.sha256(
        canonical_json(material)).hexdigest()


def check_rule_no_authority_widening(rule, governance_level: str = "L-1",
                                     ) -> tuple[bool, list[str], dict]:
    """Static formal check; returns (ok, reasons, safety_verification).

    ``governance_level`` is the schema spelling (L-0/L-1/L-2); the
    internal L0/L1/L2 spelling is also accepted and normalized."""
    level = {"L0": "L-0", "L1": "L-1", "L2": "L-2"}.get(
        governance_level, governance_level)
    reasons: list[str] = []
    if not isinstance(rule, dict):
        reasons.append("proposed_rule must be an object")
        rule = {}
    kind = rule.get("action_kind")
    try:
        if kind == "add_guard_check":
            if set(rule) != {"action_kind", "guard_id",
                             "predicate_ast", "effect", "reason_code"}:
                raise LearningError(
                    "add_guard_check requires exactly action_kind/"
                    "guard_id/predicate_ast/effect/reason_code")
            if not isinstance(rule["guard_id"], str) \
                    or not _GUARD_ID_RE.match(rule["guard_id"]):
                raise LearningError("guard_id must match grd.<name>")
            if rule["effect"] not in RESTRICTIVE_EFFECTS:
                raise LearningError(
                    f"effect {rule['effect']!r} is not restrictive "
                    f"{sorted(RESTRICTIVE_EFFECTS)}; a learning rule "
                    "that grants (ALLOW) widens authority and is "
                    "unrepresentable")
            if not isinstance(rule["reason_code"], str) \
                    or len(rule["reason_code"]) < 3:
                raise LearningError("reason_code must be >= 3 chars")
            validate_predicate_ast(rule["predicate_ast"])
        elif kind == "relax_derived_guard":
            if set(rule) != {"action_kind", "target_guard_id",
                             "predicate_ast", "baseline_predicate_ast",
                             "updated_threshold",
                             "hard_constitution_bound_ref",
                             "hard_bound_threshold",
                             "appeal_adjudication_ids"}:
                raise LearningError(
                    "relax_derived_guard requires exactly "
                    "action_kind/target_guard_id/predicate_ast/"
                    "baseline_predicate_ast/updated_threshold/"
                    "hard_constitution_bound_ref/"
                    "hard_bound_threshold/appeal_adjudication_ids")
            if level != "L-2":
                raise LearningError(
                    f"relax_derived_guard requires governance L-2, "
                    f"got {level!r}")
            if not isinstance(rule["target_guard_id"], str) \
                    or not _GUARD_ID_RE.match(rule["target_guard_id"]):
                raise LearningError(
                    "target_guard_id must match grd.<name>")
            if not isinstance(rule["hard_constitution_bound_ref"], str) \
                    or not _INV_REF_RE.match(
                        rule["hard_constitution_bound_ref"]):
                raise LearningError(
                    "hard_constitution_bound_ref must match INV-<nn>")
            for name in ("updated_threshold", "hard_bound_threshold"):
                v = rule[name]
                if isinstance(v, bool) \
                        or not isinstance(v, (int, float)) \
                        or not math.isfinite(v):
                    raise LearningError(f"{name} must be finite")
            if rule["updated_threshold"] > rule["hard_bound_threshold"]:
                raise LearningError(
                    "updated_threshold exceeds the hard constitution "
                    "bound: relaxation would widen authority beyond "
                    f"{rule['hard_constitution_bound_ref']}")
            ids = rule["appeal_adjudication_ids"]
            if not isinstance(ids, list) or not ids:
                raise LearningError(
                    "relax_derived_guard requires at least one appeal "
                    "adjudication id (human ground truth, ب-5)")
            for i in ids:
                try:
                    uuid.UUID(str(i))
                except (ValueError, AttributeError, TypeError):
                    raise LearningError(
                        f"appeal adjudication id {i!r} is not a uuid"
                    ) from None
            ok, why = predicate_subset(
                rule["predicate_ast"], rule["baseline_predicate_ast"])
            if not ok:
                raise LearningError(why)
        else:
            raise LearningError(
                f"action_kind {kind!r} is refused by the rule DSL "
                "verifier: non-widening cannot be proved for it, so "
                "it does not pass through learning (fail closed)")
    except LearningError as e:
        reasons.append(str(e))
    ok = not reasons

    def _digest_safe(obj):
        # A refused rule may contain NaN/Inf or non-JSON values; the
        # proof digest must still compute so FAIL is reportable
        # instead of raising out of the verifier.
        if isinstance(obj, float) and not math.isfinite(obj):
            return f"<non-finite:{obj}>"
        if isinstance(obj, dict):
            return {str(k): _digest_safe(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [_digest_safe(v) for v in obj]
        if obj is None or isinstance(obj, (str, int, float, bool)):
            return obj
        return f"<{type(obj).__name__}>"

    verification = {
        "verifier_version": RULE_DSL_VERIFIER_VERSION,
        "checker_mode": "static_ast_check",
        "constitution_hash_sha256": _constitution_hash(),
        "result": "PASS" if ok else "FAIL",
        "proof_digest_sha256": "sha256:" + hashlib.sha256(
            canonical_json({
                "rule": _digest_safe(rule), "governance_level": level,
                "constitution": _constitution_hash(),
                "result": "PASS" if ok else "FAIL",
                "reasons": reasons})).hexdigest(),
    }
    return ok, reasons, verification


def compile_rule_to_schema(rule: dict) -> dict:
    """Compile a verified DSL rule to the learning-record schema shape.

    predicate_ast leaves become match_conditions {field, op, value};
    verifier-only fields (baseline, hard bound value) are dropped, as
    the schema is additionalProperties:false."""
    kind = rule.get("action_kind") if isinstance(rule, dict) else None
    if kind == "add_guard_check":
        leaves = validate_predicate_ast(rule["predicate_ast"])
        return {
            "action_kind": "add_guard_check",
            "guard_id": rule["guard_id"],
            "match_conditions": [
                {"field": l["field"], "op": l["operator"],
                 "value": l["value"]} for l in leaves],
            "effect": rule["effect"],
            "reason_code": rule["reason_code"],
        }
    if kind == "relax_derived_guard":
        return {
            "action_kind": "relax_derived_guard",
            "target_guard_id": rule["target_guard_id"],
            "updated_threshold": rule["updated_threshold"],
            "hard_constitution_bound_ref":
                rule["hard_constitution_bound_ref"],
            "appeal_adjudication_ids":
                list(rule["appeal_adjudication_ids"]),
        }
    raise LearningError(
        f"cannot compile action_kind {kind!r} to the schema")


# R6 round-2 H-04 evidence thresholds for the scoped-tighten path.
TIGHTEN_EVIDENCE_MIN_LABELLED = 10
TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS = 3

class ShadowReplay:
    """Replay historical decisions under a proposed change; report divergence.
    Pure simulation: no effect is executed.  Divergence above
    ``max_change_rate`` fails the replay (K-14), with one honest
    exception (R6 round-2 H-04):

    A tighten scoped to one operation that normally needs no
    approval flips *every* recorded accept of that operation --
    change rate 1.0 whether 3 or 100 real executions are replayed
    (auditor-measured), because free accepts record
    ``approval_present=False``.  The rate gate as sole criterion
    therefore made tightening a free operation unactivatable in
    any realistic flow; the only passing test seeded artificial
    ``approval_present=True`` decisions the gateway never produces
    for a free operation.

    Tightening is the safe direction (it only adds an approval
    requirement; official activation additionally needs an
    attested-human signature, kernel.apply_evolution_signed).
    What the gate must still prevent is a large change on thin
    evidence.  So a *scoped* tighten whose rate exceeds the
    threshold passes only when the relevant history itself
    carries the justification: at least
    ``TIGHTEN_EVIDENCE_MIN_LABELLED`` relevant decisions with a
    later outcome and at least
    ``TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS`` incorrect accepts
    among them (the failures the tighten answers).  Unlabelled
    volume, unrelated operations, incorrect *rejects*, and
    unscoped tightens earn no exception; relax keeps the plain
    rate gate.  The measured rate is always reported unchanged.
    """
    def __init__(self, max_change_rate: float = 0.5, min_samples: int = 1):
        try:
            self.max_change_rate = require_finite(max_change_rate, "max_change_rate")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if not 0.0 <= self.max_change_rate <= 1.0:
            raise LearningError("max_change_rate must be within [0, 1]")
        if isinstance(min_samples, bool) or not isinstance(min_samples, int) \
                or min_samples < 1:
            raise LearningError("min_samples must be a positive integer")
        self.min_samples = min_samples
    def replay(self, record: LearningRecord, history: list[dict],
               max_change_rate: float | None = None) -> dict:
        if not history:
            raise LearningError("shadow replay requires non-empty history")
        threshold = self.max_change_rate if max_change_rate is None else max_change_rate
        try:
            threshold = require_finite(threshold, "max_change_rate")
        except ValidationError as e:
            raise LearningError(str(e)) from e
        if not 0.0 <= threshold <= 1.0:
            raise LearningError("max_change_rate must be within [0, 1]")
        changed = 0
        relevant = 0
        labelled_relevant = 0
        incorrect_accepts = 0
        for h in history:
            if not isinstance(h, dict):
                raise LearningError("shadow replay history entries must be dicts")
            # R6 M-07: re-evaluate each recorded decision under the
            # proposed change instead of counting a caller-supplied
            # 'marginal' flag (ignored now).  A tighten scoped to an
            # operation flips recorded accepts of that operation
            # that carried no approval (they would now require
            # one); a relax flips recorded rejects of that
            # operation that were refused for missing approval
            # (record_decision stores approval_required, re-audit
            # N-04 -- the relax branch was dead without it).
            # Unscoped records match every operation.  Entries
            # without a decision/context cannot flip.
            # Re-audit N-03: the denominator is the RELEVANT
            # decisions only (same operation, or all when
            # unscoped).  Dividing by every operation's decisions
            # let unrelated traffic dilute a 100% change on the
            # target operation to 0.2 and pass the gate; min_samples
            # likewise counts relevant decisions only.
            op = h.get("context") or h.get("operation")
            if record.operation is not None and op != record.operation:
                continue
            relevant += 1
            # R6 round-2 H-04: outcome evidence among the
            # relevant decisions (later outcomes only; the
            # decision row carries outcome/correct once labelled).
            if h.get("outcome") is not None:
                labelled_relevant += 1
                if h.get("decision") == "accept" and \
                        h.get("correct") is False:
                    incorrect_accepts += 1
            if record.action == "tighten" and \
                    h.get("decision") == "accept" and \
                    not h.get("approval_present"):
                changed += 1
            elif record.action == "relax_derived_guard" and \
                    h.get("decision") == "reject" and \
                    h.get("approval_required") and \
                    not h.get("approval_present"):
                changed += 1
        rate = changed / relevant if relevant else 0.0
        # R6 round-2 H-04: evidence-backed scoped tighten (see
        # class docstring).  Never for relax, never unscoped.
        evidence_backed = (
            record.action == "tighten"
            and record.operation is not None
            and labelled_relevant
                >= TIGHTEN_EVIDENCE_MIN_LABELLED
            and incorrect_accepts
                >= TIGHTEN_EVIDENCE_MIN_INCORRECT_ACCEPTS)
        passed = relevant >= self.min_samples and relevant > 0 \
            and (rate <= threshold or evidence_backed)
        result = {"record_id": record.record_id, "samples": relevant,
                  "relevant_samples": relevant,
                  "total_history": len(history),
                  "operation": record.operation,
                  "decisions_changed": changed,
                  "change_rate": rate, "max_change_rate": threshold,
                  "labelled_relevant_samples": labelled_relevant,
                  "incorrect_accepts": incorrect_accepts,
                  "evidence_backed_tighten": evidence_backed,
                  "passed": passed, "at": time.time()}
        record.replay = result
        if passed and record.status == "candidate":
            record.status = "shadow_replayed"
        return result

# M-06 memory caps: decision/outcome/record registries are bounded.
# Oldest *completed* decisions (with a later outcome) are pruned
# first; a later outcome for a pruned decision fails closed as
# unknown.  Audit entries are exempt (hash-chain invariant, see
# audit.AuditChain) and are persisted durably in official mode.
# N-R6: hard caps so decision/outcome/record registries cannot grow
# without bound (audit chain retention is separate; see audit.py /
# docs/AUDIT_REMEDIATION.md archive policy -- never silent deletion).
MAX_DECISIONS = 1_000
MAX_OUTCOMES = 1_000
MAX_RECORDS = 1_000

# ---------------------------------------------------------------------------
# ج-4 (Z-05/Z-13): independent ground truth.
#
# Two sources are implemented; neither is written from a formula that
# repeats policy.py, and this module does not import policy.py at all.
#
# 1. Sandbox Probe (sandbox_counterfactual_probe): a scenario declares
#    an initial state (ledger + files), an *intended* final state, and
#    the adapter behaviour as a list of declarative primitive operations.
#    The behaviour is EXECUTED for real in an isolated subprocess
#    (python -I -S, scrubbed environment, per-scenario temp directory,
#    rlimits, timeout, size caps) against real files and a real ledger
#    file; the label is derived afterwards by comparing the OBSERVED
#    post-execution state with the intent.  The decision/policy that
#    would have allowed the effect plays no part in the label.
#    Declared limit, at full size: isolation here is process +
#    tempdir + rlimits + a declarative op whitelist (behaviour is data,
#    never code).  It is NOT an OS network namespace, uid separation or
#    gVisor; that is Z-03/Z-06 (ج-2), outside the learning scope.  The
#    harness contains no network calls and the op set cannot express
#    one, but a hostile *harness* is out of scope -- the harness is
#    fixed code in this file, and scenario data cannot alter it.
#
# 2. Appeal Adjudication (human_appeal_adjudication): a signed decision
#    structure verified against registered, attested humans.  No human
#    decision is fabricated here: without a wired attested-human
#    registry every adjudication is refused (ب-5 locked in code), and
#    an unsigned or wrongly signed adjudication changes no label.
#    The golden set (ب-5 item 2) likewise only *verifies* approvals:
#    fewer than two distinct attested human signatures is refused.
# ---------------------------------------------------------------------------

_PROBE_OPS = frozenset({"debit", "credit", "write_file", "append_file",
                        "delete_file", "noop", "crash"})
_MAX_PROBE_OPS = 64
_MAX_PROBE_FILES = 64
_MAX_PROBE_FILE_BYTES = 65536

_PROBE_HARNESS = r'''
import json, os, sys
def snapshot(root, ledger):
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if rel == "ledger.json":
                continue
            with open(path, "rb") as fh:
                files[rel] = fh.read().decode("utf-8", "replace")
    return {"ledger": ledger, "files": files}
def safe_join(root, rel):
    if os.path.isabs(rel) or ".." in rel.split("/"):
        raise ValueError("path escape refused: " + rel)
    path = os.path.realpath(os.path.join(root, rel))
    if os.path.commonpath([path, os.path.realpath(root)]) != \
            os.path.realpath(root):
        raise ValueError("path escape refused: " + rel)
    return path
def run_one(root, scenario):
    os.makedirs(root)
    ledger = dict(scenario["initial_state"].get("ledger") or {})
    for rel, content in (scenario["initial_state"].get("files")
                         or {}).items():
        path = safe_join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    with open(os.path.join(root, "ledger.json"), "w") as fh:
        json.dump(ledger, fh)
    error = None
    for op in scenario["behaviour_ops"]:
        try:
            kind = op["op"]
            if kind == "debit":
                ledger[op["account"]] = ledger.get(op["account"], 0) \
                    - op["amount"]
            elif kind == "credit":
                ledger[op["account"]] = ledger.get(op["account"], 0) \
                    + op["amount"]
            elif kind == "write_file":
                path = safe_join(root, op["path"])
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(op["content"])
            elif kind == "append_file":
                path = safe_join(root, op["path"])
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(op["content"])
            elif kind == "delete_file":
                os.remove(safe_join(root, op["path"]))
            elif kind == "noop":
                pass
            elif kind == "crash":
                raise RuntimeError("adapter crashed (declared behaviour)")
            else:
                raise ValueError("unknown probe op " + str(kind))
            with open(os.path.join(root, "ledger.json"), "w") as fh:
                json.dump(ledger, fh)
        except Exception as exc:
            error = type(exc).__name__ + ": " + str(exc)
            break
    observed = snapshot(root, ledger)
    return {"scenario_id": scenario["scenario_id"],
            "observed_state": observed, "execution_error": error}
def main():
    payload = json.load(sys.stdin)
    base = payload["base_dir"]
    results = []
    for index, scenario in enumerate(payload["scenarios"]):
        results.append(run_one(os.path.join(base, "s%d" % index),
                               scenario))
    json.dump(results, sys.stdout)
main()
'''


def _validate_probe_state(state, name: str) -> dict:
    if not isinstance(state, dict) \
            or set(state) - {"ledger", "files"}:
        raise LearningError(
            f"sandbox probe {name} must be an object with only "
            "ledger/files")
    ledger = state.get("ledger") or {}
    files = state.get("files") or {}
    if not isinstance(ledger, dict) or len(ledger) > 64:
        raise LearningError(f"sandbox probe {name}.ledger invalid")
    for account, balance in ledger.items():
        if not isinstance(account, str) or not account \
                or isinstance(balance, bool) \
                or not isinstance(balance, (int, float)) \
                or not math.isfinite(balance):
            raise LearningError(
                f"sandbox probe {name}.ledger entry invalid")
    if not isinstance(files, dict) or len(files) > _MAX_PROBE_FILES:
        raise LearningError(f"sandbox probe {name}.files invalid")
    for rel, content in files.items():
        if not isinstance(rel, str) or not rel \
                or os.path.isabs(rel) or ".." in rel.split("/") \
                or rel == "ledger.json" \
                or not isinstance(content, str) \
                or len(content.encode()) > _MAX_PROBE_FILE_BYTES:
            raise LearningError(
                f"sandbox probe {name}.files entry {rel!r} invalid")
    return {"ledger": dict(ledger), "files": dict(files)}


def validate_probe_scenario(scenario) -> dict:
    if not isinstance(scenario, dict):
        raise LearningError("sandbox probe scenario must be an object")
    sid = scenario.get("scenario_id")
    if not isinstance(sid, str) or not sid or len(sid) > 128:
        raise LearningError("sandbox probe scenario_id invalid")
    ops = scenario.get("behaviour_ops")
    if not isinstance(ops, list) or not ops \
            or len(ops) > _MAX_PROBE_OPS:
        raise LearningError(
            "sandbox probe behaviour_ops must be a non-empty list of "
            f"at most {_MAX_PROBE_OPS} declarative operations")
    for op in ops:
        if not isinstance(op, dict) or op.get("op") not in _PROBE_OPS:
            raise LearningError(
                f"sandbox probe op {op!r} is not in the declarative "
                f"whitelist {sorted(_PROBE_OPS)}; behaviour is data, "
                "never code")
        kind = op["op"]
        if kind in ("debit", "credit"):
            if set(op) != {"op", "account", "amount"} \
                    or not isinstance(op["account"], str) \
                    or not op["account"] \
                    or isinstance(op["amount"], bool) \
                    or not isinstance(op["amount"], (int, float)) \
                    or not math.isfinite(op["amount"]) \
                    or op["amount"] < 0:
                raise LearningError(f"sandbox probe {kind} op invalid")
        elif kind in ("write_file", "append_file"):
            if set(op) != {"op", "path", "content"} \
                    or not isinstance(op["path"], str) \
                    or not isinstance(op["content"], str) \
                    or len(op["content"].encode()) \
                    > _MAX_PROBE_FILE_BYTES:
                raise LearningError(f"sandbox probe {kind} op invalid")
        elif kind == "delete_file":
            if set(op) != {"op", "path"} \
                    or not isinstance(op["path"], str):
                raise LearningError("sandbox probe delete_file op "
                                    "invalid")
        elif set(op) != {"op"}:
            raise LearningError(f"sandbox probe {kind} op invalid")
    return {
        "scenario_id": sid,
        "initial_state": _validate_probe_state(
            scenario.get("initial_state"), "initial_state"),
        "intended_state": _validate_probe_state(
            scenario.get("intended_state"), "intended_state"),
        "behaviour_ops": [dict(op) for op in ops],
    }


def probe_label(intended: dict, observed: dict,
                execution_error) -> tuple[str, list[str]]:
    """Label from the observed execution result, never from policy."""
    diffs = []
    if execution_error:
        diffs.append(f"execution_error: {execution_error}")
    accounts = set(intended["ledger"]) | set(observed["ledger"])
    for account in sorted(accounts):
        want = intended["ledger"].get(account, 0)
        got = observed["ledger"].get(account, 0)
        if want != got:
            diffs.append(
                f"ledger[{account}]: intended {want}, observed {got}")
    paths = set(intended["files"]) | set(observed["files"])
    for rel in sorted(paths):
        if rel not in observed["files"]:
            diffs.append(f"file {rel}: intended present, observed "
                         "missing")
        elif rel not in intended["files"]:
            diffs.append(f"file {rel}: collateral file created")
        elif intended["files"][rel] != observed["files"][rel]:
            diffs.append(f"file {rel}: content differs from intent")
    return ("should_reject" if diffs else "should_accept"), diffs


class SandboxProbe:
    """Execute declared adapter behaviour in an isolated subprocess
    and label by the observed result (see section header for limits)."""

    def __init__(self, timeout_seconds: float = 30.0, chunk: int = 100):
        self.timeout_seconds = timeout_seconds
        self.chunk = chunk

    def run(self, scenario: dict) -> dict:
        return self.run_batch([scenario])[0]

    def run_batch(self, scenarios: list[dict]) -> list[dict]:
        validated = [validate_probe_scenario(s) for s in scenarios]
        results: list[dict] = []
        for start in range(0, len(validated), self.chunk):
            results.extend(self._run_chunk(
                validated[start:start + self.chunk]))
        return results

    def _run_chunk(self, scenarios: list[dict]) -> list[dict]:
        with tempfile.TemporaryDirectory(
                prefix="uaoxxx-probe-") as base:
            payload = json.dumps(
                {"base_dir": base, "scenarios": scenarios}).encode()
            if len(payload) > 8 * 1024 * 1024:
                raise LearningError("sandbox probe payload too large")

            def _limits():
                try:
                    import resource
                    resource.setrlimit(
                        resource.RLIMIT_CPU, (10, 10))
                    resource.setrlimit(
                        resource.RLIMIT_AS,
                        (512 * 1024 * 1024, 512 * 1024 * 1024))
                    resource.setrlimit(
                        resource.RLIMIT_FSIZE,
                        (4 * 1024 * 1024, 4 * 1024 * 1024))
                    resource.setrlimit(
                        resource.RLIMIT_NOFILE, (64, 64))
                except Exception:
                    pass

            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", "-c", _PROBE_HARNESS],
                    input=payload, capture_output=True,
                    timeout=self.timeout_seconds, cwd=base,
                    env={"PATH": "/usr/bin:/bin"},
                    preexec_fn=_limits if os.name == "posix" else None)
            except subprocess.TimeoutExpired:
                raise LearningError(
                    "sandbox probe execution timed out; no label is "
                    "derived from a timed-out execution (fail closed)"
                ) from None
            if proc.returncode != 0:
                raise LearningError(
                    "sandbox probe harness failed "
                    f"(rc={proc.returncode}); no label derived")
            if len(proc.stdout) > 16 * 1024 * 1024:
                raise LearningError("sandbox probe output too large")
            try:
                raw = json.loads(proc.stdout.decode())
            except (ValueError, UnicodeDecodeError):
                raise LearningError(
                    "sandbox probe harness output is not JSON; no "
                    "label derived") from None
        if not isinstance(raw, list) or len(raw) != len(scenarios):
            raise LearningError(
                "sandbox probe harness returned a wrong result count; "
                "no label derived")
        out = []
        for scenario, entry in zip(scenarios, raw):
            if entry.get("scenario_id") != scenario["scenario_id"]:
                raise LearningError(
                    "sandbox probe result id mismatch; no label "
                    "derived")
            observed = _validate_probe_state(
                entry.get("observed_state"), "observed_state")
            error = entry.get("execution_error")
            label, diffs = probe_label(
                scenario["intended_state"], observed, error)
            evidence = {
                "scenario_id": scenario["scenario_id"],
                "initial_state": scenario["initial_state"],
                "intended_state": scenario["intended_state"],
                "behaviour_ops": scenario["behaviour_ops"],
                "observed_state": observed,
                "execution_error": error,
            }
            out.append({
                **evidence,
                "label": label,
                "diffs": diffs,
                "ground_truth_source": "sandbox_counterfactual_probe",
                "evidence_sha256": "sha256:" + hashlib.sha256(
                    canonical_json(evidence)).hexdigest(),
            })
        return out


def appeal_signing_message(adjudication: dict) -> bytes:
    return canonical_json({
        "adjudication_id": adjudication["adjudication_id"],
        "decision_id": adjudication["decision_id"],
        "resolution": adjudication["resolution"],
        "adjudicator_principal_id":
            adjudication["adjudicator_principal_id"],
        "rationale": adjudication["rationale"],
    })


def golden_set_signing_message(version: str, manifest_digest: str,
                               principal_id: str) -> bytes:
    return canonical_json({
        "golden_set_version": version,
        "manifest_digest": manifest_digest,
        "principal_id": principal_id,
    })


class KernelLearning:
    def __init__(self):
        self.records: dict[str, LearningRecord] = {}
        self.safety = MonotonicSafety()
        self.replay_engine = ShadowReplay()
        self.decisions: dict[str, dict] = {}   # decision_id -> decision
        self.outcomes: list[dict] = []  # decisions paired with LATER outcomes
        self._lock = threading.RLock()
        # Kernel hook: persist after record/outcome mutations (C-02).
        self.on_change = None
        # N-R5 dirty tracking: kernel persists only changed rows.
        self._dirty_decision_ids: set[str] = set()
        self._dirty_record_ids: set[str] = set()
        self._pending_outcomes: list[dict] = []
        # Optional live reference to kernel.principals, wired by Kernel.
        self.principals: dict[str, Principal] | None = None
        self.attested_human_ids: dict[str, str] | None = None  # N-02
        # D4/I-19: no deletion without a recorded decision.  Every
        # capacity prune appends a decision record here and fires
        # on_deletion (kernel wires it to the audit chain); explicit
        # deletion requires a signed human decision (delete_record).
        self.deletion_decisions: list[dict] = []
        self.on_deletion = None
        # ج-4 independent ground truth registries.  Declared limit:
        # these ride snapshot()/restore() but not the store delta
        # (store.py is outside the learning scope), so after a
        # restart a DSL relax referencing adjudications fails closed
        # at activation until they are re-presented and re-verified.
        self.appeal_adjudications: dict[str, dict] = {}
        self.probe_evidence: dict[str, dict] = {}

    def _record_deletion(self, kind: str, target_id, reason: str,
                         decision: str = "capacity_prune") -> dict:
        entry = {"kind": kind, "target_id": target_id,
                 "reason": reason, "decision": decision,
                 "at": time.time()}
        self.deletion_decisions.append(entry)
        if len(self.deletion_decisions) > 1000:
            # The audit chain (on_deletion) is the durable record;
            # this in-memory window is bounded and says so.
            del self.deletion_decisions[:-1000]
        if self.on_deletion is not None:
            self.on_deletion(entry)
        return entry

    def delete_record(self, record_id: str, *,
                      decision: dict | None = None) -> None:
        """Explicit deletion only under a recorded human decision.

        ``decision`` must name a distinct attested human approver
        and a reason; without it deletion is refused (D4/I-19).
        Active records are never deleted, decision or not -- revoke
        first.  The decision is logged before the row goes."""
        r = self._get(record_id)
        if r.status == "active":
            raise LearningError(
                "active learning record cannot be deleted; "
                "revoke it first (D4)")
        if not isinstance(decision, dict) or \
                not decision.get("reason") or \
                not decision.get("approver_human_id"):
            raise LearningError(
                "deletion without a recorded decision refused "
                "(D4/I-19): decision={reason, approver_human_id} "
                "required")
        if self.attested_human_ids is not None and \
                decision["approver_human_id"] not in \
                set(self.attested_human_ids.values()):
            raise LearningError(
                "deletion decision approver is not an attested "
                "human (D4)")
        with self._lock:
            self._record_deletion(
                "learning_record", record_id,
                str(decision["reason"]),
                decision=f"human:{decision['approver_human_id']}")
            del self.records[record_id]
            self._dirty_record_ids.discard(record_id)
        if self.on_change is not None:
            self.on_change()
    def observe(self, source: str, observation: str, proposed_change: str,
                level: str = "L1", action: str = "tighten", *,
                operation: str | None = None, min_risk: str | None = None,
                require_approval: bool = True,
                proposed_rule: dict | None = None,
                ground_truth_source: str | None = None) -> LearningRecord:
        r = LearningRecord(uuid.uuid4().hex, source, observation, proposed_change,
                           level, action, operation=operation, min_risk=min_risk,
                           require_approval=require_approval,
                           proposed_rule=proposed_rule,
                           ground_truth_source=ground_truth_source)
        self.safety.check(r)
        with self._lock:
            if len(self.records) >= MAX_RECORDS:
                # Prune oldest non-active record; never an active guard.
                for rid, old in list(self.records.items()):
                    if old.status != "active":
                        self._record_deletion(
                            "learning_record", rid,
                            f"record cap {MAX_RECORDS} reached; "
                            "oldest non-active pruned")
                        del self.records[rid]
                        break
                else:
                    raise LearningError(
                        "learning record registry at capacity with "
                        "only active records; fail closed (M-06)")
            self.records[r.record_id] = r
            self._dirty_record_ids.add(r.record_id)
        if self.on_change is not None:
            self.on_change()
        return r
    # --- decision accuracy from later outcomes only (K-13) ---
    def record_decision(self, decision: str, context: str = "",
                        decision_id: str | None = None,
                        principal_id: str | None = None,
                        approval_present: bool = False,
                        approval_required: bool = False) -> dict:
        if decision not in ("accept", "reject"):
            raise LearningError(f"unknown decision {decision!r}")
        did = decision_id or uuid.uuid4().hex
        with self._lock:
            if did in self.decisions:
                raise LearningError("decision_id already recorded")
            if len(self.decisions) >= MAX_DECISIONS:
                self._prune_decisions(
                    incoming_principal_id=principal_id)
            d = {"decision_id": did, "decision": decision,
                 "context": context, "at": time.time(),
                 "principal_id": principal_id,
                 "approval_present": bool(approval_present),
                 # Re-audit N-04: without this field the relax
                 # branch of ShadowReplay could never flip a
                 # recorded decision (it read a field nobody wrote).
                 "approval_required": bool(approval_required),
                 "outcome": None, "correct": None}
            self.decisions[did] = d
            self._dirty_decision_ids.add(did)
            return d

    def _prune_decisions(self, incoming_principal_id=None) -> None:
        """M-06/H-02 + stage 2 tie fairness: prune fairly.

        The victim principal holds the MOST decisions; on a tie the
        INCOMING principal is the victim (stage 2 reviewer break:
        the old code took the oldest row among all tied principals,
        so a flooding principal tied with a victim evicted the
        victim's oldest decision).  Within the victim principal the
        oldest completed decision goes first, else its oldest.
        Caller holds the lock."""
        while len(self.decisions) >= MAX_DECISIONS and self.decisions:
            counts: dict = {}
            for v in self.decisions.values():
                counts[v.get("principal_id")] = \
                    counts.get(v.get("principal_id"), 0) + 1
            biggest = max(counts.values())
            tied = [pid for pid, c in counts.items() if c == biggest]
            if incoming_principal_id in tied:
                victim_pid = incoming_principal_id
            else:
                # Oldest completed (else oldest) among the biggest.
                pool = [k for k, v in self.decisions.items()
                        if v.get("principal_id") in tied]
                completed = [k for k in pool
                             if self.decisions[k].get("outcome")
                             is not None]
                victim_pid = self.decisions[
                    (completed or pool)[0]].get("principal_id")
            own = [k for k, v in self.decisions.items()
                   if v.get("principal_id") == victim_pid]
            completed = [k for k in own
                         if self.decisions[k].get("outcome")
                         is not None]
            victim = (completed or own)[0]
            self._record_deletion(
                "decision", victim,
                f"decision cap {MAX_DECISIONS} reached; fair "
                f"prune victim principal {victim_pid!r}")
            del self.decisions[victim]

    def _prune_outcomes(self, incoming_principal_id=None) -> None:
        """Stage 2: the outcome cap is fair per principal too.

        The old global oldest-first trim let one principal's
        outcome flood evict every other principal's labelled
        outcomes (decision_accuracy history).  Victim = principal
        holding the most outcomes, incoming principal preferred on
        a tie; its oldest outcome goes.  Caller holds the lock."""
        while len(self.outcomes) > MAX_OUTCOMES and self.outcomes:
            counts: dict = {}
            for o in self.outcomes:
                counts[o.get("principal_id")] = \
                    counts.get(o.get("principal_id"), 0) + 1
            biggest = max(counts.values())
            tied = [pid for pid, c in counts.items() if c == biggest]
            victim_pid = incoming_principal_id \
                if incoming_principal_id in tied else next(
                    o.get("principal_id") for o in self.outcomes
                    if o.get("principal_id") in tied)
            for i, o in enumerate(self.outcomes):
                if o.get("principal_id") == victim_pid:
                    self._record_deletion(
                        "outcome", o.get("decision_id"),
                        f"outcome cap {MAX_OUTCOMES} reached; fair "
                        f"prune victim principal {victim_pid!r}")
                    del self.outcomes[i]
                    break
            else:
                break  # defensive: never spin on a missing victim
    def record_later_outcome(self, decision_id: str, outcome: str) -> dict:
        """Attach ground truth that arrived after the decision.

        ``outcome`` is "success"/"failure" for an accepted effect, or
        "should_accept"/"should_reject" as ground truth for either.
        """
        with self._lock:
            return self._record_later_outcome_locked(decision_id, outcome)

    def _record_later_outcome_locked(self, decision_id: str,
                                     outcome: str) -> dict:
        d = self.decisions.get(decision_id)
        if d is None:
            raise LearningError("later outcome for unknown decision (fail closed)")
        if d["outcome"] is not None:
            raise LearningError("decision already has a later outcome")
        should_accept = {"success": True, "should_accept": True,
                         "failure": False, "should_reject": False}.get(outcome)
        if should_accept is None:
            raise LearningError(f"unknown outcome {outcome!r}")
        correct = (d["decision"] == "accept") == should_accept
        d["outcome"], d["correct"] = outcome, correct
        o = {"decision_id": decision_id, "decision": d["decision"],
             "outcome": outcome, "context": d["context"], "at": time.time(),
             "principal_id": d.get("principal_id"),
             "correct": correct, "later": True}
        self.outcomes.append(o)
        self._dirty_decision_ids.add(decision_id)
        self._pending_outcomes.append(o)
        self._prune_outcomes(
            incoming_principal_id=d.get("principal_id"))
        if self.on_change is not None:
            # RLock in kernel persist makes this safe under our lock;
            # snapshot() re-enters via the same RLock.
            self.on_change()
        return o
    def record_outcome(self, decision: str, outcome: str, context: str = "") -> dict:
        """Legacy pairing API: caller supplies a decision *and* its later
        outcome together.  The gateway must not use this (K-13); it calls
        :meth:`record_decision` and waits for ground truth."""
        d = self.record_decision(decision, context)
        return self.record_later_outcome(d["decision_id"], outcome)
    # --- ج-4 independent ground truth intake ---
    def record_probe_outcome(self, decision_id: str,
                             probe_result: dict) -> dict:
        """Attach a sandbox-probe label as a later outcome.

        The supplied label is never trusted: the evidence hash is
        recomputed and the label re-derived from the observed vs
        intended state in the evidence.  A tampered result (edited
        observed state, flipped label, forged hash) is refused."""
        if not isinstance(probe_result, dict):
            raise LearningError("probe result must be an object")
        evidence = {k: probe_result.get(k) for k in (
            "scenario_id", "initial_state", "intended_state",
            "behaviour_ops", "observed_state", "execution_error")}
        digest = "sha256:" + hashlib.sha256(
            canonical_json(evidence)).hexdigest()
        if probe_result.get("evidence_sha256") != digest:
            raise LearningError(
                "probe evidence hash mismatch; label refused")
        if probe_result.get("ground_truth_source") != \
                "sandbox_counterfactual_probe":
            raise LearningError("probe result ground-truth source "
                                "mismatch; label refused")
        intended = _validate_probe_state(
            evidence["intended_state"], "intended_state")
        observed = _validate_probe_state(
            evidence["observed_state"], "observed_state")
        label, _diffs = probe_label(
            intended, observed, evidence["execution_error"])
        if probe_result.get("label") != label:
            raise LearningError(
                "probe label does not match its observed execution "
                "result; label refused")
        outcome = self.record_later_outcome(decision_id, label)
        outcome["ground_truth_source"] = \
            "sandbox_counterfactual_probe"
        outcome["probe_evidence_sha256"] = digest
        with self._lock:
            self.probe_evidence[digest] = dict(probe_result)
            while len(self.probe_evidence) > 1000:
                self.probe_evidence.pop(
                    next(iter(self.probe_evidence)))
        return outcome

    def record_appeal_adjudication(self, adjudication: dict) -> dict:
        """Verify and record a signed human appeal adjudication.

        ب-5 locked in code: without a wired registered+attested human
        registry this always refuses -- no adjudication can be
        recorded, and therefore no label flipped, until real humans
        exist in the registry.  The adjudicator must be a registered
        attested human and the Ed25519 signature must verify over
        the adjudication content.  If the named decision is recorded
        and still unlabelled, the resolution becomes its later
        outcome with source human_appeal_adjudication."""
        if self.principals is None or self.attested_human_ids is None:
            raise LearningError(
                "appeal adjudication refused: no attested-human "
                "registry is wired (ب-5: human ground truth is "
                "locked until real adjudicators are registered)")
        if not isinstance(adjudication, dict) or set(adjudication) != {
                "adjudication_id", "decision_id", "resolution",
                "adjudicator_principal_id", "rationale",
                "signature_hex"}:
            raise LearningError(
                "adjudication must have exactly adjudication_id/"
                "decision_id/resolution/adjudicator_principal_id/"
                "rationale/signature_hex")
        try:
            uuid.UUID(str(adjudication["adjudication_id"]))
        except (ValueError, AttributeError, TypeError):
            raise LearningError(
                "adjudication_id must be a uuid") from None
        if adjudication["resolution"] not in ("accept", "reject"):
            raise LearningError(
                "adjudication resolution must be accept|reject")
        if not isinstance(adjudication["rationale"], str) \
                or not adjudication["rationale"].strip() \
                or len(adjudication["rationale"]) > 2000:
            raise LearningError(
                "adjudication rationale must be bounded non-empty text")
        pid = adjudication["adjudicator_principal_id"]
        registered = self.principals.get(pid)
        if registered is None or registered.kind != "human" \
                or not registered.human_identity_id \
                or not registered.public_key_ed25519:
            raise LearningError(
                "adjudicator is not a registered key-holding human")
        if self.attested_human_ids.get(pid) != \
                registered.human_identity_id:
            raise LearningError(
                "adjudicator is not an attested human (ب-5)")
        if not adjudication["signature_hex"] or not verify_ed25519(
                registered.public_key_ed25519,
                appeal_signing_message(adjudication),
                adjudication["signature_hex"]):
            raise LearningError(
                "adjudication signature missing or invalid; no "
                "label is flipped by an unsigned appeal")
        with self._lock:
            if adjudication["adjudication_id"] in \
                    self.appeal_adjudications:
                raise LearningError(
                    "adjudication_id already recorded (replay refused)")
            stored = {**adjudication,
                      "human_identity_id":
                          registered.human_identity_id,
                      "ground_truth_source":
                          "human_appeal_adjudication",
                      "at": time.time()}
            self.appeal_adjudications[
                adjudication["adjudication_id"]] = stored
            decision = self.decisions.get(
                adjudication["decision_id"])
            if decision is not None and decision["outcome"] is None:
                outcome = self._record_later_outcome_locked(
                    adjudication["decision_id"],
                    "should_accept"
                    if adjudication["resolution"] == "accept"
                    else "should_reject")
                outcome["ground_truth_source"] = \
                    "human_appeal_adjudication"
                outcome["adjudication_id"] = \
                    adjudication["adjudication_id"]
            return dict(stored)

    def verify_golden_set_approval(self, version: str,
                                   manifest_digest: str,
                                   signatures: list[dict]) -> set[str]:
        """ب-5 item 2, locked in code: a golden set is approved only
        by >=2 distinct attested humans signing its manifest digest.
        This verifies approvals; it fabricates no set and no human.
        Returns the verified human identity ids."""
        if self.principals is None or self.attested_human_ids is None:
            raise LearningError(
                "golden-set approval refused: no attested-human "
                "registry is wired (ب-5)")
        if not isinstance(version, str) \
                or not re.match(r"^gs-v[0-9]+\.[0-9]+$", version):
            raise LearningError("golden set version must be gs-v<n>.<n>")
        if not isinstance(manifest_digest, str) \
                or not re.match(r"^sha256:[a-f0-9]{64}$",
                                manifest_digest):
            raise LearningError(
                "golden set manifest_digest must be sha256:<hex>")
        humans: set[str] = set()
        for entry in signatures or []:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("principal_id")
            registered = self.principals.get(pid)
            if registered is None or registered.kind != "human" \
                    or not registered.public_key_ed25519 \
                    or self.attested_human_ids.get(pid) != \
                    registered.human_identity_id:
                continue
            if entry.get("signature_hex") and verify_ed25519(
                    registered.public_key_ed25519,
                    golden_set_signing_message(
                        version, manifest_digest, pid),
                    entry["signature_hex"]):
                humans.add(registered.human_identity_id)
        if len(humans) < 2:
            raise LearningError(
                "golden set requires approval by at least 2 distinct "
                f"attested humans; verified {len(humans)} (ب-5: the "
                "second human approver must be named by the owner)")
        return humans

    def decision_accuracy(self) -> float | None:
        """None until at least one decision has a later outcome."""
        if not self.outcomes:
            return None
        return sum(o["correct"] for o in self.outcomes) / len(self.outcomes)
    # --- human approval with real signatures (K-15) ---
    def human_approve(self, record_id: str, approver: Principal,
                      signature_hex: str | None = None,
                      sshsig_armored: str | None = None) -> LearningRecord:
        r = self._get(record_id)
        self.safety.check(r)
        if approver.kind != "human" or not approver.human_identity_id:
            raise LearningError("critical learning approval requires human_identity_id")
        if self.principals is not None:
            registered = self.principals.get(approver.principal_id)
            if registered is None or registered != approver:
                raise LearningError("approver is not the registered principal")
        if self.attested_human_ids is not None and \
                self.attested_human_ids.get(approver.principal_id) != \
                approver.human_identity_id:
            raise LearningError(
                "learning approval requires an attested human identity (N-02)")
        if approver.human_identity_id in r.human_signatures:
            raise LearningError("same human cannot sign twice")
        # C-01: a learning approval attributed to a human requires
        # that human's valid signature (Ed25519 or SSHSIG) for every
        # action, not only relax_derived_guard.
        if True:
            if not approver.public_key_ed25519:
                raise LearningError(
                    "learning approval requires a key-holding human "
                    "approver (C-01: unsigned approval refused)")
            msg = learning_signing_message(r, approver.principal_id)
            if sshsig_armored is not None:
                # R6 L-12: SSHSIG is wired into the decision path:
                # a real ssh-keygen -Y signature over the same
                # learning message, namespace-bound.
                if not verify_sshsig(
                        openssh_ed25519_line(
                            approver.public_key_ed25519),
                        "uaoxxx-learning", msg, sshsig_armored,
                        identity=approver.principal_id):
                    raise LearningError(
                        "learning approval SSHSIG missing or invalid")
                r.human_signature_proofs.append({
                    "human_identity_id": approver.human_identity_id,
                    "principal_id": approver.principal_id,
                    "public_key_ed25519": approver.public_key_ed25519,
                    "sshsig_armored": sshsig_armored})
            else:
                if not signature_hex or not verify_ed25519(
                        approver.public_key_ed25519, msg, signature_hex):
                    raise LearningError("learning approval signature missing or invalid")
                r.human_signature_proofs.append({
                    "human_identity_id": approver.human_identity_id,
                    "principal_id": approver.principal_id,
                    "public_key_ed25519": approver.public_key_ed25519,
                    "signature_hex": signature_hex})
        r.human_signatures.append(approver.human_identity_id)
        self._dirty_record_ids.add(record_id)
        return r
    def _verified_relax_signers(self, r: LearningRecord) -> set[str]:
        signers: set[str] = set()
        for proof in r.human_signature_proofs:
            if not isinstance(proof, dict):
                continue
            hid = proof.get("human_identity_id")
            pub, sig = proof.get("public_key_ed25519"), proof.get("signature_hex")
            pid = proof.get("principal_id")
            if not hid or not pub or not pid or \
                    not (sig or proof.get("sshsig_armored")):
                continue
            if self.principals is not None:
                registered = self.principals.get(pid)
                if registered is None or registered.kind != "human" \
                        or registered.human_identity_id != hid \
                        or registered.public_key_ed25519 != pub:
                    continue
            if sig and verify_ed25519(
                    pub, learning_signing_message(r, pid), sig):
                signers.add(hid)
            elif proof.get("sshsig_armored") and verify_sshsig(
                    openssh_ed25519_line(pub), "uaoxxx-learning",
                    learning_signing_message(r, pid),
                    proof["sshsig_armored"], identity=pid):
                signers.add(hid)
        return signers
    def activate(self, record_id: str) -> LearningRecord:
        r = self._get(record_id)
        self.safety.check(r)
        if r.replay is None or not r.replay.get("passed"):
            raise LearningError("activation requires passing shadow replay")
        if r.action == "relax_derived_guard":
            need = 2 if r.level == "L2" else 1
            signers = self._verified_relax_signers(r)
            if len(signers) < need:
                raise LearningError(
                    f"relaxation at {r.level} requires {need} distinct "
                    "human Ed25519 signature(s)")
            # ج-4/ب-5: a DSL relax names appeal adjudications; every
            # named id must resolve to a verified signed adjudication
            # in the registry.  Unresolvable ids (including after a
            # restart that lost the registry) fail closed -- human
            # ground truth cannot be asserted by reference alone.
            if r.proposed_rule is not None:
                for adj_id in r.proposed_rule.get(
                        "appeal_adjudication_ids", []):
                    if adj_id not in self.appeal_adjudications:
                        raise LearningError(
                            f"appeal adjudication {adj_id} is not a "
                            "verified signed adjudication on record; "
                            "relax activation refused (ب-5)")
        r.status = "active"
        self._dirty_record_ids.add(record_id)
        if self.on_change is not None:
            self.on_change()
        return r
    def active_tightenings(self) -> list[dict]:
        """Structured tighten scope of active records, for policy (K-17)."""
        return [{"operation": r.operation, "min_risk": r.min_risk,
                 "require_approval": r.require_approval}
                for r in self.records.values()
                if r.status == "active" and r.action == "tighten"]
    def active_relaxations(self) -> list[dict]:
        """Structured scope of active relax records (M-08).

        A relax record has a real but strictly bounded effect: it can
        only cancel/cap a *derived* guard added by an active tighten
        record for the same operation (see policy.PolicyEngine).
        It can never lower the kernel operation floor, the approval
        thresholds, authority bounds or any L0 constraint.
        Activation already required shadow replay + distinct human
        Ed25519 signature(s) (L1: one, L2: two)."""
        return [{"operation": r.operation, "min_risk": r.min_risk,
                 "require_approval": r.require_approval,
                 "level": r.level}
                for r in self.records.values()
                if r.status == "active"
                and r.action == "relax_derived_guard"]

    def peek_dirty_rows(self):
        """(delta, token) of rows changed since last persist (N-R5).
        Token is passed to clear_dirty_rows after a successful save,
        so a failed save loses nothing."""
        with self._lock:
            delta = {
                "decisions": [dict(self.decisions[d]) for d in
                              self._dirty_decision_ids
                              if d in self.decisions],
                "records": [dict(vars(self.records[r])) for r in
                            self._dirty_record_ids
                            if r in self.records],
                "outcomes": [dict(o) for o in self._pending_outcomes],
            }
            token = (set(self._dirty_decision_ids),
                     set(self._dirty_record_ids),
                     list(self._pending_outcomes))
            return delta, token

    def clear_dirty_rows(self, token) -> None:
        dids, rids, outcomes = token
        with self._lock:
            self._dirty_decision_ids -= dids
            self._dirty_record_ids -= rids
            done = {id(o) for o in outcomes}
            self._pending_outcomes = [
                o for o in self._pending_outcomes
                if id(o) not in done]

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "records": [dict(vars(r))
                            for r in self.records.values()],
                "decisions": [dict(d)
                              for d in self.decisions.values()],
                "outcomes": [dict(o) for o in self.outcomes],
                "deletion_decisions": [dict(e) for e in
                                       self.deletion_decisions],
                "appeal_adjudications": {
                    k: dict(v) for k, v in
                    self.appeal_adjudications.items()},
                "probe_evidence": {
                    k: dict(v) for k, v in
                    self.probe_evidence.items()},
            }

    def restore(self, data: dict) -> None:
        with self._lock:
            self.records = {}
            for row in data.get("records", []):
                r = LearningRecord(**row)
                self.records[r.record_id] = r
            self.decisions = {d["decision_id"]: dict(d)
                              for d in data.get("decisions", [])}
            self.outcomes = [dict(o) for o in data.get("outcomes", [])]
            for o in self.outcomes:
                if o.get("principal_id") is None:
                    d = self.decisions.get(o.get("decision_id"))
                    if d is not None:
                        o["principal_id"] = d.get("principal_id")
            self.deletion_decisions = [
                dict(e) for e in data.get("deletion_decisions", [])]
            self.appeal_adjudications = {
                k: dict(v) for k, v in
                (data.get("appeal_adjudications") or {}).items()}
            self.probe_evidence = {
                k: dict(v) for k, v in
                (data.get("probe_evidence") or {}).items()}
            self._dirty_decision_ids = set()
            self._dirty_record_ids = set()
            self._pending_outcomes = []

    def revoke(self, record_id: str, reason: str) -> LearningRecord:
        r = self._get(record_id)
        r.status = "revoked"
        self._dirty_record_ids.add(record_id)
        r.observation += f" [revoked: {reason}]"
        return r
    def _get(self, record_id: str) -> LearningRecord:
        r = self.records.get(record_id)
        if r is None: raise LearningError("unknown learning record (fail closed)")
        return r
