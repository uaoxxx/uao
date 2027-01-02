//! PolicyEngine: fail-closed (port of `policy.py`).
//! Unknown operation/risk/context => deny. Risk and cost are not
//! whatever the requester declares: kernel-owned floors apply, the
//! financial schema prices the declared amount field, parameter
//! targets must be the declared resource, and tighten/relax learning
//! records have only their bounded effects (K-02, K-17, M-08, R7-10).

use crate::categories::{
    require_finite_f64, risk_level, risk_name, Authority, Effect, Principal, VResult,
};
use crate::json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub fn operation_min_risk() -> BTreeMap<String, String> {
    let rows: [(&str, &str); 19] = [
        ("pay", "R3"),
        ("transfer", "R3"),
        ("delete", "R3"),
        ("purge", "R3"),
        ("revoke", "R3"),
        ("execute", "R2"),
        ("deploy", "R2"),
        ("actuate", "R2"),
        ("issue", "R2"),
        ("approve", "R2"),
        ("delegate", "R2"),
        ("write", "R1"),
        ("update", "R1"),
        ("notify", "R1"),
        ("complete", "R1"),
        ("embed", "R1"),
        ("read", "R0"),
        ("list", "R0"),
        ("echo", "R0"),
    ];
    rows.iter()
        .map(|(op, risk)| (op.to_string(), risk.to_string()))
        .collect()
}

fn cost_floor_by_risk(risk: &str) -> f64 {
    match risk {
        "R0" => 1.0,
        "R1" => 2.0,
        "R2" => 5.0,
        _ => 10.0,
    }
}

pub fn operation_min_cost() -> BTreeMap<String, f64> {
    operation_min_risk()
        .iter()
        .map(|(op, risk)| (op.clone(), cost_floor_by_risk(risk)))
        .collect()
}

pub fn financial_operations() -> BTreeSet<String> {
    ["pay", "transfer"].iter().map(|s| s.to_string()).collect()
}

pub fn non_financial_operations() -> BTreeSet<String> {
    let fin = financial_operations();
    operation_min_risk()
        .keys()
        .filter(|op| !fin.contains(*op))
        .cloned()
        .collect()
}

const FINANCIAL_ALLOWED_FIELDS: [&str; 14] = [
    "amount",
    "currency",
    "reference",
    "description",
    "target",
    "recipient",
    "destination",
    "account",
    "iban",
    "payee",
    "beneficiary",
    "receiver",
    "wallet",
    "address",
];
const MAX_FINANCIAL_STRING: usize = 256;

#[derive(Clone, Debug)]
pub struct FinancialSchema {
    pub amount_field: String,
    pub allowed_fields: BTreeSet<String>,
    pub currency_field: String,
    pub currency_rates: BTreeMap<String, f64>,
}

pub fn default_operation_schemas() -> BTreeMap<String, FinancialSchema> {
    let mut out = BTreeMap::new();
    for op in financial_operations() {
        out.insert(
            op,
            FinancialSchema {
                amount_field: "amount".to_string(),
                allowed_fields: FINANCIAL_ALLOWED_FIELDS
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                currency_field: "currency".to_string(),
                currency_rates: BTreeMap::new(),
            },
        );
    }
    out
}

fn financial_string_violation(key: &str, value: &str) -> Option<String> {
    // Python len() counts code points; chars().count() matches.
    if value.chars().count() > MAX_FINANCIAL_STRING
        || value.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
    {
        return Some(format!(
            "declared field {key:?} exceeds the string bound for financial parameters (fail closed, R7-10)"
        ));
    }
    None
}

/// Why a financial effect violates its declared schema, or None.
pub fn financial_schema_violation(
    operation: &str,
    parameters: &Value,
    schemas: &BTreeMap<String, FinancialSchema>,
    financial: &BTreeSet<String>,
) -> Option<String> {
    if !financial.contains(operation) {
        return None;
    }
    let Some(schema) = schemas.get(operation) else {
        return Some(format!(
            "financial operation {operation:?} has no declared amount field in its parameter schema (fail closed, R7-10)"
        ));
    };
    if schema.amount_field.is_empty() {
        return Some(format!(
            "financial operation {operation:?} has no declared amount field in its parameter schema (fail closed, R7-10)"
        ));
    }
    let Some(pairs) = parameters.as_obj() else {
        return Some(
            "financial operation parameters must be an object carrying the declared amount field (fail closed, R7-10)"
                .to_string(),
        );
    };
    if parameters.get(&schema.amount_field).is_none() {
        return Some(format!(
            "financial operation {operation:?} does not carry its declared amount field {:?} (fail closed, R7-10)",
            schema.amount_field
        ));
    }
    for (key, value) in pairs {
        if !schema.allowed_fields.contains(key) {
            return Some(format!(
                "parameter field {key:?} is not declared in the {operation:?} schema; value may only be carried by the declared amount field {:?} (fail closed, R7-10)",
                schema.amount_field
            ));
        }
        if *key == schema.amount_field {
            match value.as_f64() {
                Some(amount) if amount >= 0.0 && amount.is_finite() => {}
                _ => {
                    return Some(format!(
                        "declared amount field {:?} must be finite and >= 0 (fail closed, R7-10)",
                        schema.amount_field
                    ))
                }
            }
        } else if *key == schema.currency_field {
            let Some(currency) = value.as_str() else {
                return Some(format!(
                    "currency field {key:?} must be a priced currency string; a non-string currency cannot be charged against the budget (fail closed, R7-10)"
                ));
            };
            if let Some(v) = financial_string_violation(key, currency) {
                return Some(v);
            }
            let Some(rate) = schema.currency_rates.get(currency) else {
                return Some(format!(
                    "currency {currency:?} is not priced in the schema currency_rates; an unpriced currency cannot be charged against the budget (fail closed, R7-10)"
                ));
            };
            if !rate.is_finite() || *rate < 0.0 {
                return Some(format!(
                    "currency {currency:?} has a malformed schema rate (fail closed, R7-10)"
                ));
            }
            if *rate <= 0.0 {
                return Some(format!(
                    "currency {currency:?} has a non-positive schema rate (fail closed, R7-10)"
                ));
            }
        } else if value.as_bool().is_some() {
            continue;
        } else if let Some(text) = value.as_str() {
            if let Some(v) = financial_string_violation(key, text) {
                return Some(v);
            }
        } else {
            return Some(format!(
                "declared field {key:?} must be a string/bool; numeric or nested values may only be carried by the declared amount field {:?} (fail closed, R7-10)",
                schema.amount_field
            ));
        }
    }
    if declared_amount(operation, parameters, schemas, financial).is_none() {
        return Some(
            "declared amount cannot be priced in budget units (overflow or uncomputable); an unpriceable financial effect is refused, never charged as zero (fail closed, R7-10)"
                .to_string(),
        );
    }
    None
}

/// The schema-declared amount of a financial effect in budget units.
pub fn declared_amount(
    operation: &str,
    parameters: &Value,
    schemas: &BTreeMap<String, FinancialSchema>,
    financial: &BTreeSet<String>,
) -> Option<f64> {
    if !financial.contains(operation) {
        return None;
    }
    let schema = schemas.get(operation)?;
    let amount = parameters.get(&schema.amount_field)?.as_f64()?;
    if !amount.is_finite() || amount < 0.0 {
        return None;
    }
    match parameters.get(&schema.currency_field) {
        None => Some(amount),
        Some(Value::Str(currency)) => {
            let rate = schema.currency_rates.get(currency)?;
            if !rate.is_finite() || *rate <= 0.0 {
                return None;
            }
            let priced = amount * rate;
            if priced.is_finite() && priced >= 0.0 {
                Some(priced)
            } else {
                None
            }
        }
        Some(_) => None,
    }
}

const AMOUNT_PARAMETER_KEYS: [&str; 17] = [
    "amount",
    "value",
    "total",
    "price",
    "sum",
    "paymentamount",
    "transferamount",
    "amt",
    "fee",
    "charge",
    "cost",
    "balance",
    "payment",
    "salary",
    "rent",
    "deposit",
    "withdrawal",
];
const AMOUNT_KEY_WORDS: [&str; 24] = [
    "amount",
    "price",
    "total",
    "sum",
    "fee",
    "charge",
    "cost",
    "payment",
    "balance",
    "amt",
    "value",
    "salary",
    "rent",
    "deposit",
    "withdrawal",
    "money",
    "cash",
    "fare",
    "tariff",
    "gross",
    "credit",
    "debit",
    "principal",
    "usd",
];
const TARGET_KEY_WORDS: [&str; 38] = [
    "target",
    "destination",
    "recipient",
    "iban",
    "command",
    "cmd",
    "shell",
    "script",
    "wallet",
    "account",
    "resource",
    "endpoint",
    "host",
    "hostname",
    "server",
    "database",
    "table",
    "bucket",
    "queue",
    "topic",
    "channel",
    "address",
    "path",
    "file",
    "filename",
    "filepath",
    "directory",
    "folder",
    "domain",
    "url",
    "uri",
    "sql",
    "query",
    "swift",
    "bic",
    "payee",
    "beneficiary",
    "receiver",
];
const TARGET_PARAMETER_KEYS: [&str; 50] = [
    "resource",
    "resourceid",
    "target",
    "targetid",
    "destination",
    "destinationid",
    "dest",
    "db",
    "database",
    "dbname",
    "table",
    "tablename",
    "schema",
    "account",
    "accountid",
    "path",
    "url",
    "uri",
    "endpoint",
    "recipient",
    "recipientid",
    "host",
    "hostname",
    "to",
    "file",
    "filename",
    "filepath",
    "sql",
    "bucket",
    "queue",
    "topic",
    "channel",
    "address",
    "server",
    "location",
    "directory",
    "folder",
    "domain",
    "iban",
    "command",
    "cmd",
    "shell",
    "script",
    "wallet",
    "query",
    "swift",
    "bic",
    "payee",
    "beneficiary",
    "receiver",
];

fn key_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for c in key.trim().chars() {
        if matches!(c, '_' | '-' | ' ' | '.') {
            if !cur.is_empty() {
                words.push(cur.to_lowercase());
                cur = String::new();
            }
        } else if c.is_uppercase()
            && !cur.is_empty()
            && !cur.chars().last().map(|p| p.is_uppercase()).unwrap_or(false)
        {
            words.push(cur.to_lowercase());
            cur = c.to_string();
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        words.push(cur.to_lowercase());
    }
    words
}

fn normalise_key(key: &str) -> String {
    key.trim()
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' ' | '.'))
        .collect()
}

fn is_amount_key(key: &str) -> bool {
    if AMOUNT_PARAMETER_KEYS.contains(&normalise_key(key).as_str()) {
        return true;
    }
    let words = key_words(key);
    let strong = |w: &String| {
        AMOUNT_KEY_WORDS.contains(&w.as_str())
            && w != "total"
            && w != "value"
    };
    if words.iter().any(|w| w == "token" || w == "tokens") {
        return words.iter().any(strong);
    }
    words
        .iter()
        .any(|w| AMOUNT_KEY_WORDS.contains(&w.as_str()))
}

fn is_target_key(key: &str) -> bool {
    if TARGET_PARAMETER_KEYS.contains(&normalise_key(key).as_str()) {
        return true;
    }
    key_words(key)
        .iter()
        .any(|w| TARGET_KEY_WORDS.contains(&w.as_str()))
}

/// Largest monetary amount named anywhere in parameters, or None
/// when a monetary key carries a malformed value (fail closed).
pub fn parameter_amount_cost(parameters: &Value) -> Option<f64> {
    let mut best = 0.0f64;
    let mut stack: Vec<&Value> = vec![parameters];
    while let Some(node) = stack.pop() {
        match node {
            Value::Obj(pairs) => {
                for (k, v) in pairs {
                    if is_amount_key(k) {
                        let amount = v.as_f64()?;
                        if !amount.is_finite() || amount < 0.0 {
                            return None;
                        }
                        if amount > best {
                            best = amount;
                        }
                    }
                    stack.push(v);
                }
            }
            Value::Arr(items) => stack.extend(items.iter()),
            _ => {}
        }
    }
    Some(best)
}

pub const TOKEN_COST_UNIT: f64 = 0.01;

/// max_tokens anywhere in parameters, priced; None if malformed.
pub fn parameter_token_cost(parameters: &Value) -> Option<f64> {
    let mut best = 0.0f64;
    let mut stack: Vec<&Value> = vec![parameters];
    while let Some(node) = stack.pop() {
        match node {
            Value::Obj(pairs) => {
                for (k, v) in pairs {
                    let nk = normalise_key(k);
                    if nk == "maxtokens" || nk == "maxoutputtokens" {
                        match v {
                            Value::Int(i) if *i > 0 => {
                                let priced = *i as f64 * TOKEN_COST_UNIT;
                                if priced > best {
                                    best = priced;
                                }
                            }
                            _ => return None,
                        }
                    }
                    stack.push(v);
                }
            }
            Value::Arr(items) => stack.extend(items.iter()),
            _ => {}
        }
    }
    Some(best)
}

fn percent_decode_once(text: &str) -> String {
    // urllib.parse.unquote: %XX bytes, invalid sequences left as-is,
    // UTF-8 decoded with replacement.
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalise_target(value: &str) -> Option<String> {
    let mut text = value.trim().to_string();
    if text.is_empty()
        || text.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
    {
        return None;
    }
    for _ in 0..4 {
        let decoded = percent_decode_once(&text);
        if decoded == text {
            break;
        }
        text = decoded;
    }
    if text.contains('\\') || text.contains('\0') {
        return None;
    }
    let segments: Vec<&str> = text
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.iter().any(|s| *s == "..") {
        return None;
    }
    if segments.is_empty() {
        return None;
    }
    let prefix = if text.starts_with('/') { "/" } else { "" };
    Some(format!("{prefix}{}", segments.join("/")))
}

/// Every way parameters name a target outside `resource`.
pub fn parameter_target_violations(parameters: &Value, resource: Option<&str>) -> Vec<String> {
    let mut violations = Vec::new();
    let normalised_resource = resource.and_then(normalise_target);
    if let Some(resource) = resource {
        if normalised_resource.is_none() {
            violations.push(format!(
                "declared resource {resource:?} is not a normalisable target (fail closed, R6 H-02/N-02)"
            ));
        }
    }
    let mut stack: Vec<&Value> = vec![parameters];
    while let Some(node) = stack.pop() {
        match node {
            Value::Obj(pairs) => {
                for (k, v) in pairs {
                    if is_target_key(k) {
                        match v.as_str() {
                            Some(text) if !text.trim().is_empty() => {
                                match normalise_target(text) {
                                    None => violations.push(format!(
                                        "parameter target {text:?} is not normalisable (traversal/encoding/control characters; fail closed, R6 H-02/N-02)"
                                    )),
                                    Some(target) => {
                                        if resource.is_none() {
                                            violations.push(format!(
                                                "parameters name an execution target {text:?} but no resource is declared; resource=None is an internal operation only (fail closed, R6 H-02)"
                                            ));
                                        } else if let (Some(res), Some(norm)) =
                                            (resource, &normalised_resource)
                                        {
                                            if target != *norm
                                                && !target.starts_with(
                                                    &format!("{}/", norm.trim_end_matches('/')),
                                                )
                                            {
                                                violations.push(format!(
                                                    "parameter target {text:?} is outside declared resource {res:?} (fail closed, R6 H-02/N-02)"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            _ => violations.push(format!(
                                "parameter {k:?} names a target with a non-string/empty value; ambiguous targets are refused (fail closed, R6 H-02/N-02)"
                            )),
                        }
                    }
                    stack.push(v);
                }
            }
            Value::Arr(items) => stack.extend(items.iter()),
            _ => {}
        }
    }
    violations
}

/// Effective risk, or None if the operation has no floor (unknown).
pub fn effective_risk_for(
    operation: &str,
    declared_risk: &str,
    floors: &BTreeMap<String, String>,
) -> Option<String> {
    let floor = floors.get(operation)?;
    let declared_level = risk_level(declared_risk)?;
    let floor_level = risk_level(floor)?;
    Some(risk_name(declared_level.max(floor_level)).to_string())
}

#[derive(Clone, Debug)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    pub requires_approval: bool,
    pub requires_distinct_human: bool,
    pub effective_risk: Option<String>,
    pub effective_cost: Option<f64>,
}

impl PolicyDecision {
    fn deny(reason: String) -> PolicyDecision {
        PolicyDecision {
            allowed: false,
            reason,
            requires_approval: false,
            requires_distinct_human: false,
            effective_risk: None,
            effective_cost: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tightening {
    pub operation: Option<String>,
    pub min_risk: Option<String>,
    pub require_approval: bool,
}

#[derive(Clone, Debug)]
pub struct Relaxation {
    pub operation: String,
    pub min_risk: Option<String>,
    pub require_approval: bool,
}

#[derive(Clone, Debug)]
pub struct PolicyEngine {
    pub known_operations: BTreeSet<String>,
    pub denied_operations: BTreeSet<String>,
    pub approval_risk_threshold: String,
    pub distinct_human_threshold: String,
    pub max_cost_without_approval: f64,
    pub operation_min_risk: BTreeMap<String, String>,
    pub operation_min_cost: BTreeMap<String, f64>,
    pub financial_operations: BTreeSet<String>,
    pub non_financial_operations: BTreeSet<String>,
    pub operation_schemas: BTreeMap<String, FinancialSchema>,
    pub tightenings: Vec<Tightening>,
    pub relaxations: Vec<Relaxation>,
}

impl PolicyEngine {
    pub fn new(known_operations: BTreeSet<String>) -> VResult<PolicyEngine> {
        Ok(PolicyEngine {
            known_operations,
            denied_operations: BTreeSet::new(),
            approval_risk_threshold: "R2".to_string(),
            distinct_human_threshold: "R3".to_string(),
            max_cost_without_approval: 100.0,
            operation_min_risk: operation_min_risk(),
            operation_min_cost: operation_min_cost(),
            financial_operations: financial_operations(),
            non_financial_operations: non_financial_operations(),
            operation_schemas: default_operation_schemas(),
            tightenings: Vec::new(),
            relaxations: Vec::new(),
        })
    }

    pub fn validate(&self) -> VResult<()> {
        if risk_level(&self.approval_risk_threshold).is_none() {
            return Err("bad approval_risk_threshold".into());
        }
        if risk_level(&self.distinct_human_threshold).is_none() {
            return Err("bad distinct_human_threshold".into());
        }
        require_finite_f64(
            self.max_cost_without_approval,
            "max_cost_without_approval",
            Some(0.0),
        )?;
        for (op, floor) in &self.operation_min_risk {
            if risk_level(floor).is_none() {
                return Err(format!("bad risk floor for {op:?}"));
            }
        }
        for (op, floor) in &self.operation_min_cost {
            require_finite_f64(*floor, &format!("cost floor for {op:?}"), Some(0.0))?;
        }
        Ok(())
    }

    pub fn set_tightenings(&mut self, tightenings: Vec<Tightening>) {
        self.tightenings = tightenings
            .into_iter()
            .filter(|t| {
                t.min_risk
                    .as_ref()
                    .map(|r| risk_level(r).is_some())
                    .unwrap_or(true)
            })
            .collect();
    }

    pub fn set_relaxations(&mut self, relaxations: Vec<Relaxation>) {
        self.relaxations = relaxations
            .into_iter()
            .filter(|r| {
                !r.operation.is_empty()
                    && r.min_risk
                        .as_ref()
                        .map(|x| risk_level(x).is_some())
                        .unwrap_or(true)
            })
            .collect();
    }

    fn relax_for(&self, operation: &str) -> Option<&Relaxation> {
        self.relaxations.iter().find(|r| r.operation == operation)
    }

    pub fn effective_risk(&self, effect: &Effect) -> Option<String> {
        let base = effective_risk_for(
            &effect.operation,
            &effect.risk,
            &self.operation_min_risk,
        )?;
        let mut eff = base.clone();
        for t in &self.tightenings {
            let applies = t
                .operation
                .as_deref()
                .map(|op| op == effect.operation)
                .unwrap_or(true);
            if applies {
                if let Some(min_risk) = &t.min_risk {
                    if risk_level(min_risk).unwrap_or(0) > risk_level(&eff).unwrap_or(0) {
                        eff = min_risk.clone();
                    }
                }
            }
        }
        if let Some(relax) = self.relax_for(&effect.operation) {
            if let Some(min_risk) = &relax.min_risk {
                if risk_level(&eff).unwrap_or(0) > risk_level(min_risk).unwrap_or(0) {
                    eff = if risk_level(min_risk).unwrap_or(0)
                        >= risk_level(&base).unwrap_or(0)
                    {
                        min_risk.clone()
                    } else {
                        base
                    };
                }
            }
        }
        Some(eff)
    }

    pub fn effective_cost(&self, effect: &Effect) -> Option<f64> {
        let floor = *self.operation_min_cost.get(&effect.operation)?;
        let declared = require_finite_f64(effect.cost, "cost", Some(0.0)).ok()?;
        let amount = parameter_amount_cost(&effect.parameters)?;
        let schema_amount = match declared_amount(
            &effect.operation,
            &effect.parameters,
            &self.operation_schemas,
            &self.financial_operations,
        ) {
            Some(v) => v,
            None => {
                if self.financial_operations.contains(&effect.operation) {
                    return None;
                }
                0.0
            }
        };
        let tokens = parameter_token_cost(&effect.parameters)?;
        Some(
            declared
                .max(floor)
                .max(amount)
                .max(schema_amount)
                .max(tokens),
        )
    }

    pub fn evaluate(
        &self,
        principal: &Principal,
        authority: Option<&Authority>,
        effect: &Effect,
        now: f64,
    ) -> PolicyDecision {
        if self.denied_operations.contains(&effect.operation) {
            return PolicyDecision::deny("operation explicitly denied".into());
        }
        if !self.known_operations.contains(&effect.operation) {
            return PolicyDecision::deny("unknown operation (fail closed)".into());
        }
        let Some(eff_risk) = self.effective_risk(effect) else {
            return PolicyDecision::deny(
                "operation has no kernel risk floor (fail closed)".into(),
            );
        };
        let mut decision = PolicyDecision::deny(String::new());
        decision.effective_risk = Some(eff_risk.clone());
        if !self.financial_operations.contains(&effect.operation)
            && !self.non_financial_operations.contains(&effect.operation)
        {
            decision.reason = format!(
                "operation {:?} is unclassified: declare it financial with a schema amount field or explicitly non-financial (fail closed, R7-10)",
                effect.operation
            );
            return decision;
        }
        if let Some(violation) = financial_schema_violation(
            &effect.operation,
            &effect.parameters,
            &self.operation_schemas,
            &self.financial_operations,
        ) {
            decision.reason = violation;
            decision.effective_cost = self.effective_cost(effect);
            return decision;
        }
        let Some(cost) = self.effective_cost(effect) else {
            decision.reason =
                "operation has no kernel cost floor or cost is malformed (fail closed, R6 H-01)"
                    .into();
            return decision;
        };
        decision.effective_cost = Some(cost);
        let violations =
            parameter_target_violations(&effect.parameters, effect.resource.as_deref());
        if let Some(first) = violations.into_iter().next() {
            decision.reason = first;
            return decision;
        }
        let Some(authority) = authority else {
            decision.reason = "no authority presented (fail closed)".into();
            return decision;
        };
        if authority.principal_id != principal.principal_id {
            decision.reason = "authority does not belong to principal".into();
            return decision;
        }
        let (ok, why) = authority.covers(
            &effect.operation,
            effect.resource.as_deref(),
            &eff_risk,
            cost,
            now,
        );
        if !ok {
            decision.reason = why;
            return decision;
        }
        let mut tightened = self.tightenings.iter().any(|t| {
            t.require_approval
                && t.operation
                    .as_deref()
                    .map(|op| op == effect.operation)
                    .unwrap_or(true)
        });
        if let Some(relax) = self.relax_for(&effect.operation) {
            if !relax.require_approval {
                tightened = false;
            }
        }
        let needs = tightened
            || risk_level(&eff_risk).unwrap_or(0)
                >= risk_level(&self.approval_risk_threshold).unwrap_or(2)
            || cost > self.max_cost_without_approval;
        let distinct = risk_level(&eff_risk).unwrap_or(0)
            >= risk_level(&self.distinct_human_threshold).unwrap_or(3);
        PolicyDecision {
            allowed: true,
            reason: "policy satisfied".into(),
            requires_approval: needs,
            requires_distinct_human: distinct,
            effective_risk: Some(eff_risk),
            effective_cost: Some(cost),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn principal() -> Principal {
        Principal::new("alice", "agent", Some("human-alice"), None).unwrap()
    }
    fn authority() -> Authority {
        Authority::new(
            "a1",
            "alice",
            vec!["echo".into(), "pay".into()],
            vec!["r1".into()],
            9e18,
            1e6,
            3,
            1000,
            "R3",
        )
        .unwrap()
    }
    fn effect(op: &str, params: &str, risk: &str) -> Effect {
        Effect::new(
            "e1",
            op,
            "alice",
            Some("r1"),
            parse(params.as_bytes()).unwrap(),
            0.0,
            risk,
            "idem-1",
            None,
        )
        .unwrap()
    }

    #[test]
    fn pay_declared_r0_is_raised_to_r3() {
        // Mutation B guard: removing the operation floor must fail here.
        let policy =
            PolicyEngine::new(["echo", "pay"].iter().map(|s| s.to_string()).collect()).unwrap();
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("pay", "{\"amount\":10}", "R0"),
            0.0,
        );
        assert!(d.allowed);
        assert_eq!(d.effective_risk.as_deref(), Some("R3"));
        assert!(d.requires_approval);
        assert!(d.requires_distinct_human);
    }

    #[test]
    fn unknown_operation_fail_closed() {
        let policy =
            PolicyEngine::new(["echo"].iter().map(|s| s.to_string()).collect()).unwrap();
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("novel_op", "{}", "R0"),
            0.0,
        );
        assert!(!d.allowed);
    }

    #[test]
    fn financial_schema_refuses_undeclared_field() {
        let policy =
            PolicyEngine::new(["pay"].iter().map(|s| s.to_string()).collect()).unwrap();
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("pay", "{\"amount\":10,\"sar_amount\":99999}", "R3"),
            0.0,
        );
        assert!(!d.allowed);
        // Unpriced currency refuses too.
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("pay", "{\"amount\":10,\"currency\":\"SAR\"}", "R3"),
            0.0,
        );
        assert!(!d.allowed);
    }

    #[test]
    fn target_outside_resource_refused() {
        let policy =
            PolicyEngine::new(["echo"].iter().map(|s| s.to_string()).collect()).unwrap();
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("echo", "{\"target\":\"r2\"}", "R0"),
            0.0,
        );
        assert!(!d.allowed);
        let d = policy.evaluate(
            &principal(),
            Some(&authority()),
            &effect("echo", "{\"target\":\"r1/../r2\"}", "R0"),
            0.0,
        );
        assert!(!d.allowed);
    }
}
