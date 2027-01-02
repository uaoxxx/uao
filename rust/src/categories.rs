//! The five categories (port of `categories.py`): Principal,
//! Capability, Authority, Effect, Evidence digest inputs.
//! Constructors validate and fail closed; every numeric field must
//! be finite, because NaN compares false against every bound.

use crate::crypto::sha256_hex;
use crate::json::{canonical_json, canonical_json_legacy, Value};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

pub type VResult<T> = Result<T, String>;

pub fn risk_level(risk: &str) -> Option<u8> {
    match risk {
        "R0" => Some(0),
        "R1" => Some(1),
        "R2" => Some(2),
        "R3" => Some(3),
        _ => None,
    }
}

pub fn risk_name(level: u8) -> &'static str {
    match level {
        0 => "R0",
        1 => "R1",
        2 => "R2",
        _ => "R3",
    }
}

pub const ACTOR_KINDS: [&str; 6] = [
    "human",
    "machine",
    "institution",
    "state",
    "agent",
    "service",
];

fn req_str(v: &str, name: &str) -> VResult<String> {
    if v.trim().is_empty() {
        return Err(format!("{name} must be a non-empty string"));
    }
    Ok(v.to_string())
}

/// Unicode general category Cf (format) ranges, for identity
/// validation parity with Python `unicodedata.category(ch) in
/// ("Cc", "Cf")`. Cc is U+0000..U+001F and U+007F..U+009F.
fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F
        | 0x0890..=0x0891 | 0x08E2 | 0x180E | 0x200B..=0x200F
        | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD
        | 0x13430..=0x13438 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0001 | 0xE0020..=0xE007F)
}

fn is_control_char(c: char) -> bool {
    (c as u32) < 0x20 || (0x7f..0xa0).contains(&(c as u32))
}

/// Canonical identity identifier (stage 4): NFKC, stripped,
/// case-folded. Spelling variants are ONE identity everywhere.
/// Internal whitespace, control and format characters are refused.
/// Case folding follows Unicode default case folding for the
/// mappings Rust `to_lowercase` does not perform (sharp s, final
/// sigma); see rust/PARITY.md for the declared residue.
pub fn normalize_identity_id(v: &str, name: &str) -> VResult<String> {
    let nfkc: String = v.nfkc().collect();
    let stripped = nfkc.trim();
    let mut out = String::new();
    for ch in stripped.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    if out.is_empty() {
        return Err(format!("{name} must be a non-empty string"));
    }
    for ch in out.chars() {
        if ch.is_whitespace() || is_control_char(ch) || is_format_char(ch) {
            return Err(format!(
                "{name} contains whitespace/control/format characters: {v:?}"
            ));
        }
    }
    Ok(out)
}

pub fn require_finite(v: &Value, name: &str, minimum: Option<f64>) -> VResult<f64> {
    let out = v
        .as_f64()
        .ok_or_else(|| format!("{name} must be a finite number"))?;
    if !out.is_finite() {
        return Err(format!("{name} must be finite (NaN/Inf rejected)"));
    }
    if let Some(min) = minimum {
        if out < min {
            return Err(format!("{name} must be >= {min}"));
        }
    }
    Ok(out)
}

pub fn require_finite_f64(v: f64, name: &str, minimum: Option<f64>) -> VResult<f64> {
    if !v.is_finite() {
        return Err(format!("{name} must be finite (NaN/Inf rejected)"));
    }
    if let Some(min) = minimum {
        if v < min {
            return Err(format!("{name} must be >= {min}"));
        }
    }
    Ok(v)
}

pub fn check_finite_tree(v: &Value, name: &str, depth: usize) -> VResult<()> {
    if depth > 200 {
        return Err(format!("{name} nested too deeply"));
    }
    match v {
        Value::Float(f) if !f.is_finite() => {
            Err(format!("{name} contains a non-finite number"))
        }
        Value::Obj(pairs) => {
            for (_, val) in pairs {
                check_finite_tree(val, name, depth + 1)?;
            }
            Ok(())
        }
        Value::Arr(items) => {
            for val in items {
                check_finite_tree(val, name, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn fingerprint(obj: &Value) -> VResult<String> {
    let bytes = canonical_json(obj).map_err(|e| e.0)?;
    Ok(sha256_hex(&bytes))
}

fn str_set(values: &[String], name: &str) -> VResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for v in values {
        req_str(v, &format!("{name} entry"))?;
        out.insert(v.clone());
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Principal {
    pub principal_id: String,
    pub kind: String,
    pub human_identity_id: Option<String>,
    pub public_key_ed25519: Option<String>,
}

impl Principal {
    pub fn new(
        principal_id: &str,
        kind: &str,
        human_identity_id: Option<&str>,
        public_key_ed25519: Option<&str>,
    ) -> VResult<Principal> {
        let principal_id = normalize_identity_id(principal_id, "principal_id")?;
        if !ACTOR_KINDS.contains(&kind) {
            return Err(format!("unknown actor kind {kind:?}"));
        }
        let human_identity_id = match human_identity_id {
            Some(h) => Some(normalize_identity_id(h, "human_identity_id")?),
            None => None,
        };
        if kind == "human" && human_identity_id.is_none() {
            return Err("human principal requires human_identity_id (SoD)".into());
        }
        let public_key_ed25519 = match public_key_ed25519 {
            Some(k) => {
                let raw = crate::crypto::hex_decode(k)
                    .ok_or_else(|| "public_key_ed25519 must be hex".to_string())?;
                if raw.len() != 32 {
                    return Err("Ed25519 public key must be 32 bytes".into());
                }
                Some(k.to_lowercase())
            }
            None => None,
        };
        Ok(Principal {
            principal_id,
            kind: kind.to_string(),
            human_identity_id,
            public_key_ed25519,
        })
    }

    pub fn from_value(v: &Value) -> VResult<Principal> {
        let principal_id = v
            .get("principal_id")
            .and_then(Value::as_str)
            .ok_or("principal_id must be a non-empty string")?;
        let kind = v
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("kind must be a non-empty string")?;
        let human = match v.get("human_identity_id") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => return Err("human_identity_id must be a string or null".into()),
        };
        let key = match v.get("public_key_ed25519") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => return Err("public_key_ed25519 must be hex".into()),
        };
        Principal::new(principal_id, kind, human, key)
    }

    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            ("principal_id", Value::s(&self.principal_id)),
            ("kind", Value::s(&self.kind)),
            (
                "human_identity_id",
                self.human_identity_id
                    .as_ref()
                    .map(|h| Value::s(h))
                    .unwrap_or(Value::Null),
            ),
            (
                "public_key_ed25519",
                self.public_key_ed25519
                    .as_ref()
                    .map(|k| Value::s(k))
                    .unwrap_or(Value::Null),
            ),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Capability {
    pub capability_id: String,
    pub operation: String,
    pub risk: String,
    pub resources: Vec<String>,
    pub description: String,
}

impl Capability {
    pub fn new(
        capability_id: &str,
        operation: &str,
        risk: &str,
        resources: Vec<String>,
        description: &str,
    ) -> VResult<Capability> {
        req_str(capability_id, "capability_id")?;
        req_str(operation, "operation")?;
        if risk_level(risk).is_none() {
            return Err(format!("unknown risk {risk:?}"));
        }
        let resources: Vec<String> = str_set(&resources, "resources")?.into_iter().collect();
        Ok(Capability {
            capability_id: capability_id.to_string(),
            operation: operation.to_string(),
            risk: risk.to_string(),
            resources,
            description: description.to_string(),
        })
    }
    pub fn from_value(v: &Value) -> VResult<Capability> {
        let capability_id = v
            .get("capability_id")
            .and_then(Value::as_str)
            .ok_or("capability_id must be a non-empty string")?;
        let operation = v
            .get("operation")
            .and_then(Value::as_str)
            .ok_or("operation must be a non-empty string")?;
        let risk = v.get("risk").and_then(Value::as_str).unwrap_or("R1");
        let resources = string_list(v.get("resources"))?;
        let description = v.get("description").and_then(Value::as_str).unwrap_or("");
        Capability::new(capability_id, operation, risk, resources, description)
    }
    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            ("capability_id", Value::s(&self.capability_id)),
            ("operation", Value::s(&self.operation)),
            ("risk", Value::s(&self.risk)),
            (
                "resources",
                Value::Arr(self.resources.iter().map(|r| Value::s(r)).collect()),
            ),
            ("description", Value::s(&self.description)),
        ])
    }
}

pub fn string_list(v: Option<&Value>) -> VResult<Vec<String>> {
    match v {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Arr(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return Err("must be an iterable of strings".into()),
                }
            }
            Ok(out)
        }
        _ => Err("must be an iterable of strings".into()),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Authority {
    pub authority_id: String,
    pub principal_id: String,
    pub operations: BTreeSet<String>,
    pub resources: BTreeSet<String>,
    pub expires_at: f64,
    pub budget: f64,
    pub max_depth: i64,
    pub max_calls: i64,
    pub risk_ceiling: String,
}

impl Authority {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authority_id: &str,
        principal_id: &str,
        operations: Vec<String>,
        resources: Vec<String>,
        expires_at: f64,
        budget: f64,
        max_depth: i64,
        max_calls: i64,
        risk_ceiling: &str,
    ) -> VResult<Authority> {
        req_str(authority_id, "authority_id")?;
        let principal_id = normalize_identity_id(principal_id, "principal_id")?;
        let operations = str_set(&operations, "operations")?;
        let resources = str_set(&resources, "resources")?;
        if operations.is_empty() {
            return Err("authority must grant at least one operation".into());
        }
        let expires_at = require_finite_f64(expires_at, "expires_at", None)?;
        let budget = require_finite_f64(budget, "budget", Some(0.0))?;
        if max_depth < 0 {
            return Err("max_depth must be >= 0".into());
        }
        if max_calls < 0 {
            return Err("max_calls must be >= 0".into());
        }
        if max_depth > 64 {
            return Err("max_depth above sanity ceiling 64 (L-07)".into());
        }
        if max_calls > 10_000_000 {
            return Err("max_calls above sanity ceiling 10000000 (L-07)".into());
        }
        if risk_level(risk_ceiling).is_none() {
            return Err("bad risk_ceiling".into());
        }
        Ok(Authority {
            authority_id: authority_id.to_string(),
            principal_id,
            operations,
            resources,
            expires_at,
            budget,
            max_depth,
            max_calls,
            risk_ceiling: risk_ceiling.to_string(),
        })
    }

    pub fn from_value(v: &Value) -> VResult<Authority> {
        let authority_id = v
            .get("authority_id")
            .and_then(Value::as_str)
            .ok_or("authority_id must be a non-empty string")?;
        let principal_id = v
            .get("principal_id")
            .and_then(Value::as_str)
            .ok_or("principal_id must be a non-empty string")?;
        let operations = string_list(v.get("operations"))?;
        let resources = string_list(v.get("resources"))?;
        let expires_at = require_finite(
            v.get("expires_at").ok_or("expires_at required")?,
            "expires_at",
            None,
        )?;
        let budget = require_finite(v.get("budget").ok_or("budget required")?, "budget", Some(0.0))?;
        let max_depth = int_field(v.get("max_depth"), "max_depth")?;
        let max_calls = match v.get("max_calls") {
            None => 1000,
            Some(x) => int_field(Some(x), "max_calls")?,
        };
        let risk_ceiling = v
            .get("risk_ceiling")
            .and_then(Value::as_str)
            .unwrap_or("R1");
        Authority::new(
            authority_id,
            principal_id,
            operations,
            resources,
            expires_at,
            budget,
            max_depth,
            max_calls,
            risk_ceiling,
        )
    }

    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            ("authority_id", Value::s(&self.authority_id)),
            ("principal_id", Value::s(&self.principal_id)),
            (
                "operations",
                Value::Arr(self.operations.iter().map(|o| Value::s(o)).collect()),
            ),
            (
                "resources",
                Value::Arr(self.resources.iter().map(|r| Value::s(r)).collect()),
            ),
            ("expires_at", Value::Float(self.expires_at)),
            ("budget", Value::Float(self.budget)),
            ("max_depth", Value::Int(self.max_depth)),
            ("max_calls", Value::Int(self.max_calls)),
            ("risk_ceiling", Value::s(&self.risk_ceiling)),
        ])
    }

    pub fn is_expired(&self, now: f64) -> bool {
        now >= self.expires_at
    }

    /// `Authority.covers`: empty resources grants NO named resource.
    pub fn covers(
        &self,
        operation: &str,
        resource: Option<&str>,
        risk: &str,
        cost: f64,
        now: f64,
    ) -> (bool, String) {
        let Some(level) = risk_level(risk) else {
            return (false, "unknown risk (fail closed)".into());
        };
        if let Err(e) = require_finite_f64(cost, "cost", Some(0.0)) {
            return (false, e);
        }
        if self.is_expired(now) {
            return (false, "authority expired".into());
        }
        if !self.operations.contains(operation) {
            return (false, "operation not granted".into());
        }
        if let Some(resource) = resource {
            if !self.resources.contains(resource) {
                return (false, "resource not granted".into());
            }
        }
        if level > risk_level(&self.risk_ceiling).unwrap_or(0) {
            return (false, "risk above ceiling".into());
        }
        if cost > self.budget {
            return (false, "cost exceeds budget".into());
        }
        (true, "ok".into())
    }

    fn fingerprint_obj(&self) -> Value {
        self.to_value()
    }
    pub fn authority_fingerprint(&self) -> VResult<String> {
        fingerprint(&self.fingerprint_obj())
    }
    pub fn authority_fingerprint_legacy(&self) -> VResult<String> {
        let bytes = canonical_json_legacy(&self.fingerprint_obj()).map_err(|e| e.0)?;
        Ok(sha256_hex(&bytes))
    }
}

pub fn int_field(v: Option<&Value>, name: &str) -> VResult<i64> {
    match v {
        Some(Value::Int(i)) => Ok(*i),
        _ => Err(format!("{name} must be an integer")),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Effect {
    pub effect_id: String,
    pub operation: String,
    pub principal_id: String,
    pub resource: Option<String>,
    pub parameters: Value,
    pub cost: f64,
    pub risk: String,
    pub idempotency_key: String,
    pub capability_id: Option<String>,
}

impl Effect {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        effect_id: &str,
        operation: &str,
        principal_id: &str,
        resource: Option<&str>,
        parameters: Value,
        cost: f64,
        risk: &str,
        idempotency_key: &str,
        capability_id: Option<&str>,
    ) -> VResult<Effect> {
        req_str(effect_id, "effect_id")?;
        req_str(operation, "operation")?;
        let principal_id = normalize_identity_id(principal_id, "principal_id")?;
        req_str(idempotency_key, "idempotency_key")?;
        if let Some(r) = resource {
            req_str(r, "resource")?;
        }
        if let Some(c) = capability_id {
            req_str(c, "capability_id")?;
        }
        if parameters.as_obj().is_none() {
            return Err("parameters must be a dict".into());
        }
        check_finite_tree(&parameters, "parameters", 0)?;
        if risk_level(risk).is_none() {
            return Err("bad risk".into());
        }
        let cost = require_finite_f64(cost, "cost", Some(0.0))?;
        Ok(Effect {
            effect_id: effect_id.to_string(),
            operation: operation.to_string(),
            principal_id,
            resource: resource.map(str::to_string),
            parameters,
            cost,
            risk: risk.to_string(),
            idempotency_key: idempotency_key.to_string(),
            capability_id: capability_id.map(str::to_string),
        })
    }

    fn fingerprint_obj(&self) -> VResult<Value> {
        require_finite_f64(self.cost, "cost", Some(0.0))?;
        check_finite_tree(&self.parameters, "parameters", 0)?;
        Ok(Value::obj(vec![
            ("operation", Value::s(&self.operation)),
            ("principal_id", Value::s(&self.principal_id)),
            (
                "resource",
                self.resource
                    .as_ref()
                    .map(|r| Value::s(r))
                    .unwrap_or(Value::Null),
            ),
            ("parameters", self.parameters.clone()),
            ("cost", Value::Float(self.cost)),
            ("risk", Value::s(&self.risk)),
            (
                "capability_id",
                self.capability_id
                    .as_ref()
                    .map(|c| Value::s(c))
                    .unwrap_or(Value::Null),
            ),
            ("idempotency_key", Value::s(&self.idempotency_key)),
        ]))
    }

    pub fn request_fingerprint(&self) -> VResult<String> {
        fingerprint(&self.fingerprint_obj()?)
    }
    pub fn request_fingerprint_legacy(&self) -> VResult<String> {
        let bytes = canonical_json_legacy(&self.fingerprint_obj()?).map_err(|e| e.0)?;
        Ok(sha256_hex(&bytes))
    }
}

/// Bytes the requester signs (`categories.request_signing_message`).
pub fn request_signing_message(
    effect: &Effect,
    adapter_name: &str,
    approval_id: Option<&str>,
    delegation_chain: &[Authority],
    delegation_signatures: &[String],
    deployment_id: Option<&str>,
) -> VResult<Vec<u8>> {
    let mut chain_fps = Vec::new();
    for a in delegation_chain {
        chain_fps.push(Value::s(&a.authority_fingerprint()?));
    }
    let obj = Value::obj(vec![
        (
            "deployment_id",
            deployment_id.map(Value::s).unwrap_or(Value::Null),
        ),
        ("fingerprint", Value::s(&effect.request_fingerprint()?)),
        ("adapter", Value::s(adapter_name)),
        (
            "approval_id",
            approval_id.map(Value::s).unwrap_or(Value::Null),
        ),
        ("delegation_chain", Value::Arr(chain_fps)),
        (
            "delegation_signatures",
            Value::Arr(
                delegation_signatures
                    .iter()
                    .map(|s| Value::s(s))
                    .collect(),
            ),
        ),
    ]);
    canonical_json(&obj).map_err(|e| e.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_normalization_variants_are_one() {
        assert_eq!(normalize_identity_id(" Alice ", "x").unwrap(), "alice");
        assert_eq!(normalize_identity_id("ALICE", "x").unwrap(), "alice");
        // Full-width spelling folds via NFKC.
        assert_eq!(normalize_identity_id("ＡＬＩＣＥ", "x").unwrap(), "alice");
        assert!(normalize_identity_id("a b", "x").is_err());
        assert!(normalize_identity_id("a\u{200b}b", "x").is_err());
        assert!(normalize_identity_id("", "x").is_err());
    }

    #[test]
    fn empty_resources_grants_no_named_resource() {
        let a = Authority::new(
            "a1",
            "alice",
            vec!["echo".into()],
            vec![],
            9e18,
            100.0,
            3,
            10,
            "R3",
        )
        .unwrap();
        assert!(!a.covers("echo", Some("r1"), "R0", 1.0, 0.0).0);
        assert!(a.covers("echo", None, "R0", 1.0, 0.0).0);
    }
}
