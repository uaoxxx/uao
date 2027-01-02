"""PolicyEngine: fail-closed. Unknown operation/risk/context => deny.

K-02: risk is not whatever the requester declares.  ``OPERATION_MIN_RISK``
is the kernel-owned floor per operation; the effective risk of an effect
is ``max(declared, floor)`` and every gate (authority ceiling, approval,
distinct human) is evaluated at the effective risk.  An operation with
no floor entry is unknown and denied, even if it was listed in
``known_operations`` — registering a new operation means giving it a
floor in ``operation_min_risk``.

K-17: active *tighten* learning records are synced into the engine by
the gateway (``set_tightenings``) and raise the floor / force approval
for the operations they name (all operations when unnamed).

M-08: active *relax_derived_guard* records (shadow-replayed and
signed by distinct attested human(s) at activation, learning.py) have
a real but strictly bounded effect via ``set_relaxations``: a relax
scoped to one operation cancels that operation's tighten-added
approval requirement (when the record's ``require_approval`` is
False) and caps its tighten-added risk floor at the record's
``min_risk``.  A relax can NEVER lower the kernel operation floor,
the R2/R3 approval thresholds, authority bounds, capability or
signature gates -- those are not derived guards.  Unscoped relax
records (operation=None) have no policy effect.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from .categories import Authority, Effect, Principal, RISK_LEVELS, require_finite
from .errors import ValidationError

OPERATION_MIN_RISK: dict[str, str] = {
    # R3 — irreversible / money-moving / destructive
    "pay": "R3", "transfer": "R3", "delete": "R3", "purge": "R3",
    "revoke": "R3",
    # R2 — execution, deployment, physical actuation, granting
    "execute": "R2", "deploy": "R2", "actuate": "R2", "issue": "R2",
    "approve": "R2", "delegate": "R2",
    # R1 — mutation / communication / generation
    "write": "R1", "update": "R1", "notify": "R1", "complete": "R1",
    "embed": "R1",
    # R0 — read-only
    "read": "R0", "list": "R0", "echo": "R0",
}

# R6 H-01: cost is not whatever the requester declares either.
# Every operation has a kernel-owned minimum cost, differentiated by
# its risk floor (re-audit R6: a uniform 1.0 floor was only a call
# counter); the effective cost is max(declared, floor, amount named
# in parameters), so declaring cost=0 can never make execution free
# against a cumulative budget or the approval threshold, and an
# effect carrying amount=1e9 is charged 1e9 however small its
# declared cost is.  Declared cost remains a lower bound the
# requester may raise (e.g. a priced transfer).  Financial
# operations are bounded by their declared schema amount field
# (R7-10, below), not by these keys; for other operations the
# monetary keys below remain a pricing lower bound, and an
# adapter whose parameters encode value under other names must
# declare cost (declared residual, uao-map:project/docs/GAPS.md).
_COST_FLOOR_BY_RISK = {"R0": 1.0, "R1": 2.0, "R2": 5.0, "R3": 10.0}
OPERATION_MIN_COST: dict[str, float] = {
    op: _COST_FLOOR_BY_RISK[risk]
    for op, risk in OPERATION_MIN_RISK.items()}

# R7-10: the budget is enforced on an amount field DECLARED in
# each financial operation's parameter schema, never on a guessed
# key name.  A financial operation whose schema declares no amount
# field is refused outright, a financial effect that does not
# carry the declared amount field is refused, and any parameter
# field the schema does not declare is refused -- so value cannot
# be encoded under another name (any language, abbreviation or
# respelling) beside a small declared amount.  Declared non-amount
# fields are scalar strings/bools only: a numeric or nested value
# anywhere but the amount field is refused, because the adapter
# contract is to move exactly the declared amount field's value.
# The legacy monetary-key pricing below remains only as an
# additional lower bound for non-financial operations; it is no
# longer the mechanism that bounds a financial operation.
#
# Classification is part of registration (R7-10): every operation
# is either financial (schema with a declared amount field) or
# explicitly declared non-financial.  An operation in neither set
# -- e.g. a newly onboarded money-moving operation outside the
# built-in financial set -- is refused, never silently treated as
# non-financial.  Declared residual
# R7-10-RESIDUAL-OPERATOR-CLASSIFICATION: the kernel cannot tell
# a money-moving operation from any other new operation; an
# operator who classifies one as non-financial takes that
# declaration on themselves, at full size.
#
# Currency is priced, not decorative (R7-10): a currency field
# must name a currency the schema prices into budget units
# (``currency_rates``: currency -> budget units per currency
# unit, operator-configured; empty by default).  An unpriced or
# malformed currency refuses the effect -- amount=1000 in a
# high-value currency is not charged as 1000 budget units.  No
# currency field means the amount is already in budget units.
#
# Declared residual R7-10-RESIDUAL-ENCODED-STRING-VALUE, at full
# size: allowed string fields (reference/description and target
# identifiers) can encode arbitrary value for a downstream system
# that chooses to interpret them that way; the kernel cannot
# distinguish an opaque reference from an encoded amount.  The
# adapter contract is to move exactly the declared amount and
# treat strings as opaque; a downstream system that derives value
# from them is outside this bound.  String length/control bounds
# below limit the channel, they do not close it.
FINANCIAL_OPERATIONS = frozenset({"pay", "transfer"})
NON_FINANCIAL_OPERATIONS = frozenset(
    set(OPERATION_MIN_RISK) - set(FINANCIAL_OPERATIONS))
_FINANCIAL_ALLOWED_FIELDS = frozenset({
    "amount", "currency", "reference", "description",
    "target", "recipient", "destination", "account", "iban",
    "payee", "beneficiary", "receiver", "wallet", "address"})
OPERATION_PARAMETER_SCHEMAS: dict[str, dict] = {
    op: {"amount_field": "amount",
         "allowed_fields": _FINANCIAL_ALLOWED_FIELDS,
         "currency_field": "currency",
         "currency_rates": {}}
    for op in FINANCIAL_OPERATIONS}
_MAX_FINANCIAL_STRING = 256


def financial_schema_violation(operation: str, parameters,
                               schemas: dict | None = None,
                               financial_operations=None) -> str | None:
    """Why a financial effect violates its declared schema, or
    None.  Non-financial operations have no schema obligation."""
    financial = (FINANCIAL_OPERATIONS if financial_operations is None
                 else financial_operations)
    if operation not in financial:
        return None
    schema = (OPERATION_PARAMETER_SCHEMAS if schemas is None
              else schemas).get(operation)
    if not isinstance(schema, dict) or not schema.get("amount_field"):
        return (f"financial operation {operation!r} has no declared "
                "amount field in its parameter schema (fail "
                "closed, R7-10)")
    amount_field = schema["amount_field"]
    allowed = schema.get("allowed_fields") or frozenset({amount_field})
    if not isinstance(parameters, dict):
        return ("financial operation parameters must be an object "
                "carrying the declared amount field (fail closed, "
                "R7-10)")
    if amount_field not in parameters:
        return (f"financial operation {operation!r} does not carry "
                f"its declared amount field {amount_field!r} (fail "
                "closed, R7-10)")
    for key, value in parameters.items():
        if key not in allowed:
            return (f"parameter field {key!r} is not declared in "
                    f"the {operation!r} schema; value may only be "
                    f"carried by the declared amount field "
                    f"{amount_field!r} (fail closed, R7-10)")
        if key == amount_field:
            if isinstance(value, bool) or \
                    not isinstance(value, (int, float)):
                return (f"declared amount field {amount_field!r} "
                        "must be a number (fail closed, R7-10)")
            try:
                require_finite(value, "declared amount", minimum=0.0)
            except ValidationError:
                return (f"declared amount field {amount_field!r} "
                        "must be finite and >= 0 (fail closed, "
                        "R7-10)")
        elif key == schema.get("currency_field", "currency"):
            # The currency field is a priced string only: a
            # bool (or any non-string) here is not a declared
            # bool field, it is an unpriced currency (R7-10
            # reviewer break: currency=true executed unpriced
            # through the bool-field allowance below).
            if not isinstance(value, str):
                return (f"currency field {key!r} must be a "
                        "priced currency string; a non-string "
                        "currency cannot be charged against the "
                        "budget (fail closed, R7-10)")
            if len(value) > _MAX_FINANCIAL_STRING or any(
                    ord(c) < 0x20 or ord(c) == 0x7f
                    for c in value):
                return (f"declared field {key!r} exceeds the "
                        "string bound for financial parameters "
                        "(fail closed, R7-10)")
            rates = schema.get("currency_rates") or {}
            if value not in rates:
                return (f"currency {value!r} is not priced "
                        "in the schema currency_rates; an "
                        "unpriced currency cannot be charged "
                        "against the budget (fail closed, "
                        "R7-10)")
            try:
                rate = require_finite(rates[value],
                                      "currency rate",
                                      minimum=0.0)
            except ValidationError:
                return (f"currency {value!r} has a malformed "
                        "schema rate (fail closed, R7-10)")
            if rate <= 0:
                return (f"currency {value!r} has a "
                        "non-positive schema rate (fail "
                        "closed, R7-10)")
            continue
        elif isinstance(value, bool):
            continue
        elif isinstance(value, str):
            if len(value) > _MAX_FINANCIAL_STRING or any(
                    ord(c) < 0x20 or ord(c) == 0x7f
                    for c in value):
                return (f"declared field {key!r} exceeds the "
                        "string bound for financial parameters "
                        "(fail closed, R7-10)")
            continue
        else:
            return (f"declared field {key!r} must be a string/bool; "
                    "numeric or nested values may only be carried "
                    f"by the declared amount field {amount_field!r} "
                    "(fail closed, R7-10)")
    # Every field is individually valid; the priced amount as a
    # whole must still be computable.  An overflow to inf (e.g.
    # amount=50 at rate 1e308) is unpriceable, never zero
    # (R7-10 reviewer break).
    if declared_amount(operation, parameters, schemas,
                       financial_operations) is None:
        return ("declared amount cannot be priced in budget "
                "units (overflow or uncomputable); an "
                "unpriceable financial effect is refused, "
                "never charged as zero (fail closed, R7-10)")
    return None


def declared_amount(operation: str, parameters,
                    schemas: dict | None = None,
                    financial_operations=None) -> float | None:
    """The schema-declared amount of a financial effect, or None
    when the operation is not financial / carries no valid amount
    (the violation check above is what refuses those)."""
    financial = (FINANCIAL_OPERATIONS if financial_operations is None
                 else financial_operations)
    if operation not in financial or not isinstance(parameters, dict):
        return None
    schema = (OPERATION_PARAMETER_SCHEMAS if schemas is None
              else schemas).get(operation) or {}
    value = parameters.get(schema.get("amount_field"))
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        amount = require_finite(value, "declared amount",
                                minimum=0.0)
    except ValidationError:
        return None
    currency = parameters.get(schema.get("currency_field",
                                         "currency"))
    if currency is None:
        return amount  # already in budget units
    rates = schema.get("currency_rates") or {}
    rate = rates.get(currency) if isinstance(currency, str) \
        else None
    if isinstance(rate, bool) or \
            not isinstance(rate, (int, float)) or rate <= 0:
        return None  # unpriced currency: violation check refuses
    try:
        return require_finite(amount * rate,
                              "declared amount in budget units",
                              minimum=0.0)
    except (ValidationError, OverflowError):
        return None  # overflow: violation check refuses

# Monetary parameter keys (normalised: lower-case, separators
# removed) whose numeric value is a kernel-priced cost lower bound.
AMOUNT_PARAMETER_KEYS = frozenset({
    "amount", "value", "total", "price", "sum", "paymentamount",
    "transferamount", "amt", "fee", "charge", "cost", "balance",
    "payment", "salary", "rent", "deposit", "withdrawal"})

# M-08 (audit ed.6 sec.11): exact-key lists are bypassed by
# renaming (amount_sar, sar_amount, paymentAmount, total_price).
# Keys are therefore also matched by WORD: split on separators
# and camelCase, and any monetary/target word makes the key
# monetary/target.  Token-count keys (total_tokens, max_tokens)
# are not money -- max_tokens is priced separately (M-07) -- but
# the token exemption must not swallow a financial word:
# token_amount / token_price are money, total_tokens is a count
# (reviewer break: the blanket token exemption priced
# token_amount at 0).  Only the weak count modifiers total/value
# are exempted by a token word; any strong financial word prices
# the key regardless of token(s) elsewhere in the name.
# Residual, declared: for NON-financial operations a name with
# no monetary/target word at all (e.g. "x9") still encodes
# value/target invisibly to this key pricing.  Financial
# operations no longer rely on it: their declared schema
# (R7-10, above) refuses undeclared fields outright.
AMOUNT_KEY_WORDS = frozenset({
    "amount", "price", "total", "sum", "fee", "charge", "cost",
    "payment", "balance", "amt", "value", "salary", "rent",
    "deposit", "withdrawal", "money", "cash", "fare", "tariff",
    "gross", "credit", "debit", "principal", "usd"})
# Weak modifiers: with a token word they name a count
# (total_tokens, token_value), not money.
_WEAK_AMOUNT_WORDS = frozenset({"total", "value"})
TARGET_KEY_WORDS = frozenset({
    "target", "destination", "recipient", "iban", "command",
    "cmd", "shell", "script", "wallet", "account", "resource",
    "endpoint", "host", "hostname", "server", "database", "table",
    "bucket", "queue", "topic", "channel", "address", "path",
    "file", "filename", "filepath", "directory", "folder",
    "domain", "url", "uri", "sql", "query", "swift", "bic",
    "payee", "beneficiary", "receiver"})

def _key_words(key) -> list[str]:
    if not isinstance(key, str):
        return []
    words, cur = [], ""
    for i, c in enumerate(key.strip()):
        if c in "_- .":
            if cur:
                words.append(cur.lower()); cur = ""
        elif c.isupper() and cur and not cur[-1].isupper():
            words.append(cur.lower()); cur = c
        else:
            cur += c
    if cur:
        words.append(cur.lower())
    return words

def _is_amount_key(key) -> bool:
    if _normalise_key(key) in AMOUNT_PARAMETER_KEYS:
        return True
    words = _key_words(key)
    if any(w in ("token", "tokens") for w in words):
        return any(w in AMOUNT_KEY_WORDS - _WEAK_AMOUNT_WORDS
                   for w in words)
    return any(w in AMOUNT_KEY_WORDS for w in words)

def _is_target_key(key) -> bool:
    if _normalise_key(key) in TARGET_PARAMETER_KEYS:
        return True
    return any(w in TARGET_KEY_WORDS for w in _key_words(key))

def _normalise_key(key) -> str | None:
    if not isinstance(key, str):
        return None
    return "".join(c for c in key.strip().lower()
                   if c not in "_- .")

def parameter_amount_cost(parameters) -> float | None:
    """Largest monetary amount named anywhere in parameters, or
    None when a monetary key carries a malformed value (non-numeric,
    bool, negative, non-finite): ambiguous money fails closed."""
    best = 0.0
    stack = [parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if _is_amount_key(k):
                    if isinstance(v, bool) or \
                            not isinstance(v, (int, float)):
                        return None
                    try:
                        amount = require_finite(
                            v, "parameter amount", minimum=0.0)
                    except ValidationError:
                        return None
                    best = max(best, amount)
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return best

# M-07 (audit ed.6 sec.11): a requester-chosen max_tokens is
# spend the fixed operation floor did not price.  Kernel unit
# price per requested output token; the adapter additionally
# pins the model to the operator's and caps max_tokens
# (shell.OpenAIChatCompletionsAdapter).  This prices the
# request, not the provider's invoice -- actual per-model
# pricing remains operator configuration, declared in
# uao-doc:project/docs/AUDIT_REMEDIATION.md sec.11.
TOKEN_COST_UNIT = 0.01

def parameter_token_cost(parameters) -> float | None:
    """max_tokens anywhere in parameters, priced; None if a
    max_tokens key is malformed (non-int, bool, <=0): fail
    closed rather than dispatch unpriced generation."""
    best = 0.0
    stack = [parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if _normalise_key(k) in ("maxtokens", "maxoutputtokens"):
                    if isinstance(v, bool) or not isinstance(v, int) \
                            or v <= 0:
                        return None
                    best = max(best, v * TOKEN_COST_UNIT)
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return best

# R6 H-02 / re-audit N-02: parameter keys that name an execution
# target.  Matching is case-insensitive and separator-insensitive
# ("Target", "TARGET", "target_id" all match), the value must be a
# plain string (a list/dict/number under a target key is ambiguous
# and refused, never ignored), and the normalised target must be
# the declared resource or under it; with resource=None (internal
# operation) no target may be named.  Path normalisation rejects
# ".." segments (raw, percent-encoded, or backslash-separated), so
# "r1/../db/admin" cannot prefix-match resource "r1".
TARGET_PARAMETER_KEYS = frozenset({
    "resource", "resourceid", "target", "targetid", "destination",
    "destinationid", "dest", "db", "database", "dbname", "table",
    "tablename", "schema", "account", "accountid", "path", "url",
    "uri", "endpoint", "recipient", "recipientid", "host",
    "hostname", "to", "file", "filename", "filepath", "sql",
    "bucket", "queue", "topic", "channel", "address", "server",
    "location", "directory", "folder", "domain", "iban",
    "command", "cmd", "shell", "script", "wallet", "query",
    "swift", "bic", "payee", "beneficiary", "receiver"})

def _normalise_target(value: str) -> str | None:
    """Normalised target path, or None if it is ambiguous/unsafe:
    empty, control characters, backslashes, or any ".." segment
    after repeated percent-decoding."""
    from urllib.parse import unquote
    text = value.strip()
    if not text or any(ord(c) < 0x20 or ord(c) == 0x7f
                       for c in text):
        return None
    for _ in range(4):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    if "\\" in text or "\x00" in text:
        return None
    segments = [s for s in text.split("/") if s not in ("", ".")]
    if any(s == ".." for s in segments):
        return None
    if not segments:
        return None
    prefix = "/" if text.startswith("/") else ""
    return prefix + "/".join(segments)

def parameter_target_violations(parameters,
                                resource: str | None) -> list[str]:
    """Every way parameters name a target outside ``resource``.

    Returns human-readable violations; empty means every named
    target is exactly the declared resource or under it.  Nested
    dicts/lists are walked; a target key with a non-string or
    empty value is a violation (ambiguous), not a pass."""
    violations: list[str] = []
    normalised_resource = (_normalise_target(resource)
                           if isinstance(resource, str) else None)
    if resource is not None and normalised_resource is None:
        violations.append(
            f"declared resource {resource!r} is not a normalisable "
            "target (fail closed, R6 H-02/N-02)")
    stack = [parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if _is_target_key(k):
                    if not isinstance(v, str) or not v.strip():
                        violations.append(
                            f"parameter {k!r} names a target with a "
                            f"non-string/empty value {v!r}; ambiguous "
                            "targets are refused (fail closed, "
                            "R6 H-02/N-02)")
                    else:
                        target = _normalise_target(v)
                        if target is None:
                            violations.append(
                                f"parameter target {v!r} is not "
                                "normalisable (traversal/encoding/"
                                "control characters; fail closed, "
                                "R6 H-02/N-02)")
                        elif resource is None:
                            violations.append(
                                "parameters name an execution target "
                                f"{v!r} but no resource is declared; "
                                "resource=None is an internal "
                                "operation only (fail closed, "
                                "R6 H-02)")
                        elif normalised_resource is not None and \
                                target != normalised_resource and \
                                not target.startswith(
                                    normalised_resource.rstrip("/")
                                    + "/"):
                            violations.append(
                                f"parameter target {v!r} is outside "
                                f"declared resource {resource!r} "
                                "(fail closed, R6 H-02/N-02)")
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return violations

def parameter_targets(parameters) -> list[str]:
    """String target values named in parameters (any key casing)."""
    out = []
    stack = [parameters]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if _is_target_key(k) and \
                        isinstance(v, str) and v:
                    out.append(v)
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return out

def effective_risk_for(operation: str, declared_risk: str,
                       floors: dict[str, str] | None = None) -> str | None:
    """Effective risk, or None if the operation has no floor (unknown)."""
    floor = (floors if floors is not None else OPERATION_MIN_RISK).get(operation)
    if floor is None or declared_risk not in RISK_LEVELS or floor not in RISK_LEVELS:
        return None
    return floor if RISK_LEVELS[floor] > RISK_LEVELS[declared_risk] else declared_risk

@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    requires_approval: bool = False
    requires_distinct_human: bool = False
    effective_risk: str | None = None
    effective_cost: float | None = None

@dataclass
class PolicyEngine:
    # Operations this deployment recognises; empty registry denies everything.
    # Recognition alone is not enough: an operation also needs a risk floor.
    known_operations: set[str] = field(default_factory=set)
    denied_operations: set[str] = field(default_factory=set)
    approval_risk_threshold: str = "R2"   # >= threshold needs approval
    distinct_human_threshold: str = "R3"  # >= threshold needs distinct human
    max_cost_without_approval: float = 100.0
    operation_min_risk: dict[str, str] = field(
        default_factory=lambda: dict(OPERATION_MIN_RISK))
    operation_min_cost: dict[str, float] = field(
        default_factory=lambda: dict(OPERATION_MIN_COST))
    # R7-10: financial operations and their declared parameter
    # schemas (amount field + allowed fields).  Registering a
    # financial operation without a schema amount field makes
    # every such effect refuse (fail closed).
    financial_operations: frozenset = FINANCIAL_OPERATIONS
    # R7-10: explicit non-financial classification.  An operation
    # in neither set is unclassified and refused in evaluate();
    # onboarding a new operation means declaring it here or as
    # financial with a schema amount field.
    non_financial_operations: frozenset = NON_FINANCIAL_OPERATIONS
    operation_schemas: dict[str, dict] = field(
        default_factory=lambda: {
            op: {**schema,
                 "currency_rates": dict(
                     schema.get("currency_rates") or {})}
            for op, schema in
            OPERATION_PARAMETER_SCHEMAS.items()})
    # Active tighten records synced by the gateway: list of dicts with
    # optional "operation", "min_risk", "require_approval" (K-17).
    tightenings: list[dict] = field(default_factory=list)
    # Active relax records synced by the gateway (M-08, bounded above).
    relaxations: list[dict] = field(default_factory=list)

    def __post_init__(self):
        for name in ("approval_risk_threshold", "distinct_human_threshold"):
            if getattr(self, name) not in RISK_LEVELS:
                raise ValidationError(f"bad {name}")
        self.max_cost_without_approval = require_finite(
            self.max_cost_without_approval, "max_cost_without_approval", minimum=0.0)
        for op, floor in self.operation_min_risk.items():
            if floor not in RISK_LEVELS:
                raise ValidationError(f"bad risk floor for {op!r}")
        for op, floor in self.operation_min_cost.items():
            self.operation_min_cost[op] = require_finite(
                floor, f"cost floor for {op!r}", minimum=0.0)

    def set_tightenings(self, tightenings: list[dict]) -> None:
        cleaned = []
        for t in tightenings or []:
            if not isinstance(t, dict):
                continue
            min_risk = t.get("min_risk")
            if min_risk is not None and min_risk not in RISK_LEVELS:
                continue
            cleaned.append({"operation": t.get("operation"),
                            "min_risk": min_risk,
                            "require_approval": bool(t.get("require_approval", True))})
        self.tightenings = cleaned

    def set_relaxations(self, relaxations: list[dict]) -> None:
        cleaned = []
        for r in relaxations or []:
            if not isinstance(r, dict) or not r.get("operation"):
                continue  # unscoped relax: no policy effect (M-08)
            min_risk = r.get("min_risk")
            if min_risk is not None and min_risk not in RISK_LEVELS:
                continue
            cleaned.append({"operation": r["operation"],
                            "min_risk": min_risk,
                            "require_approval": bool(
                                r.get("require_approval", True))})
        self.relaxations = cleaned

    def _relax_for(self, operation: str) -> dict | None:
        for r in self.relaxations:
            if r["operation"] == operation:
                return r
        return None

    def effective_risk(self, effect: Effect) -> str | None:
        eff = effective_risk_for(effect.operation, effect.risk,
                                 self.operation_min_risk)
        if eff is None:
            return None
        base = eff
        for t in self.tightenings:
            if t["operation"] in (None, effect.operation) and t["min_risk"]:
                if RISK_LEVELS[t["min_risk"]] > RISK_LEVELS[eff]:
                    eff = t["min_risk"]
        relax = self._relax_for(effect.operation)
        if relax is not None and relax["min_risk"] is not None \
                and RISK_LEVELS[eff] > RISK_LEVELS[relax["min_risk"]]:
            # Cap the tighten-added floor, never below the kernel
            # base floor / declared risk (M-08 bound).
            eff = relax["min_risk"] \
                if RISK_LEVELS[relax["min_risk"]] >= RISK_LEVELS[base] \
                else base
        return eff

    def effective_cost(self, effect: Effect) -> float | None:
        floor = self.operation_min_cost.get(effect.operation)
        if floor is None:
            return None
        try:
            declared = require_finite(effect.cost, "cost", minimum=0.0)
        except ValidationError:
            return None
        amount = parameter_amount_cost(effect.parameters)
        if amount is None:
            return None  # malformed monetary parameter: fail closed
        # R7-10: the schema-declared amount is priced exactly;
        # schema violations are refused in evaluate() before any
        # authority/budget check can pass.
        schema_amount = declared_amount(
            effect.operation, effect.parameters,
            self.operation_schemas, self.financial_operations)
        if schema_amount is None:
            if effect.operation in self.financial_operations:
                # R7-10: an uncomputable declared amount for a
                # financial operation is unpriceable (None =
                # unbounded/fail closed), never zero -- pricing
                # overflow as 0.0 executed it inside budget.
                return None
            schema_amount = 0.0
        tokens = parameter_token_cost(effect.parameters)
        if tokens is None:
            return None  # malformed max_tokens: fail closed (M-07)
        return max(declared, floor, amount, schema_amount, tokens)

    def evaluate(self, principal: Principal, authority: Authority | None,
                 effect: Effect, now: float | None = None) -> PolicyDecision:
        if effect.operation in self.denied_operations:
            return PolicyDecision(False, "operation explicitly denied")
        if effect.operation not in self.known_operations:
            return PolicyDecision(False, "unknown operation (fail closed)")
        eff_risk = self.effective_risk(effect)
        if eff_risk is None:
            return PolicyDecision(
                False, "operation has no kernel risk floor (fail closed)")
        # R7-10: classification first -- an operation declared
        # neither financial nor non-financial (e.g. a new
        # money-moving operation outside the built-in set) is
        # refused, never priced as non-financial by default.
        if effect.operation not in self.financial_operations and \
                effect.operation not in \
                self.non_financial_operations:
            return PolicyDecision(
                False,
                f"operation {effect.operation!r} is unclassified: "
                "declare it financial with a schema amount field "
                "or explicitly non-financial (fail closed, "
                "R7-10)",
                effective_risk=eff_risk)
        # R7-10: financial schema first -- no declared amount
        # field in the schema, no amount carried, or any
        # undeclared/numeric/nested field refuses the effect
        # before budget arithmetic is even consulted.
        violation = financial_schema_violation(
            effect.operation, effect.parameters,
            self.operation_schemas, self.financial_operations)
        if violation is not None:
            return PolicyDecision(
                False, violation, effective_risk=eff_risk,
                effective_cost=self.effective_cost(effect))
        cost = self.effective_cost(effect)
        if cost is None:
            return PolicyDecision(
                False, "operation has no kernel cost floor or cost "
                       "is malformed (fail closed, R6 H-01)",
                effective_risk=eff_risk)
        # R6 H-02 / re-audit N-02: a target named in parameters
        # must be the declared, authority-checked resource, under
        # strict normalisation (case-insensitive keys, string
        # values only, no traversal/encoding tricks).
        violations = parameter_target_violations(
            effect.parameters, effect.resource)
        if violations:
            return PolicyDecision(
                False, violations[0],
                effective_risk=eff_risk, effective_cost=cost)
        if authority is None:
            return PolicyDecision(False, "no authority presented (fail closed)",
                                  effective_risk=eff_risk,
                                  effective_cost=cost)
        if authority.principal_id != principal.principal_id:
            return PolicyDecision(False, "authority does not belong to principal",
                                  effective_risk=eff_risk,
                                  effective_cost=cost)
        ok, why = authority.covers(effect.operation, effect.resource, eff_risk,
                                   cost, now=now)
        if not ok:
            return PolicyDecision(False, why, effective_risk=eff_risk,
                                  effective_cost=cost)
        tightened = any(t["operation"] in (None, effect.operation)
                        and t["require_approval"] for t in self.tightenings)
        relax = self._relax_for(effect.operation)
        if relax is not None and not relax["require_approval"]:
            # M-08: signed relax cancels the tighten-added approval
            # requirement only; threshold/cost rules below still apply.
            tightened = False
        needs = (tightened
                 or RISK_LEVELS[eff_risk] >= RISK_LEVELS[self.approval_risk_threshold]
                 or cost > self.max_cost_without_approval)
        distinct = RISK_LEVELS[eff_risk] >= RISK_LEVELS[self.distinct_human_threshold]
        return PolicyDecision(True, "policy satisfied", needs, distinct,
                              eff_risk, cost)
