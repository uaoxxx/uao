//! AuditChain (hash chain) + ExternalAnchor (port of `audit.py`).
//! The chain detects modification/replacement of any entry; the
//! HMAC-authenticated anchor snapshot additionally detects
//! truncation/rollback. `verify` with no expected head/length checks
//! only internal consistency — never completeness.

use crate::categories::VResult;
use crate::crypto::{ct_eq, hmac_sha256_hex, sha256_hex};
use crate::json::{canonical_json, canonical_json_legacy, Value};

pub const GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub index: i64,
    pub timestamp: f64,
    pub event: String,
    pub actor: String,
    pub detail: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    fn body(&self) -> Value {
        Value::obj(vec![
            ("index", Value::Int(self.index)),
            ("timestamp", Value::Float(self.timestamp)),
            ("event", Value::s(&self.event)),
            ("actor", Value::s(&self.actor)),
            ("detail", self.detail.clone()),
            ("prev_hash", Value::s(&self.prev_hash)),
        ])
    }
    pub fn compute_hash(&self) -> VResult<String> {
        Ok(sha256_hex(
            &canonical_json(&self.body()).map_err(|e| e.0)?,
        ))
    }
    pub fn compute_hash_legacy(&self) -> VResult<String> {
        Ok(sha256_hex(
            &canonical_json_legacy(&self.body()).map_err(|e| e.0)?,
        ))
    }
    pub fn hash_matches(&self) -> bool {
        // Ed.7 R-04 migration: accept either hash on verify, write JCS.
        self.compute_hash().map(|h| h == self.entry_hash).unwrap_or(false)
            || self
                .compute_hash_legacy()
                .map(|h| h == self.entry_hash)
                .unwrap_or(false)
    }
    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            ("index", Value::Int(self.index)),
            ("timestamp", Value::Float(self.timestamp)),
            ("event", Value::s(&self.event)),
            ("actor", Value::s(&self.actor)),
            ("detail", self.detail.clone()),
            ("prev_hash", Value::s(&self.prev_hash)),
            ("entry_hash", Value::s(&self.entry_hash)),
        ])
    }
    pub fn from_value(v: &Value) -> VResult<AuditEntry> {
        let index = match v.get("index") {
            Some(Value::Int(i)) if *i >= 0 => *i,
            _ => return Err("audit entry index invalid".into()),
        };
        let timestamp = v
            .get("timestamp")
            .and_then(Value::as_f64)
            .filter(|t| t.is_finite())
            .ok_or("audit entry timestamp not finite")?;
        let event = v
            .get("event")
            .and_then(Value::as_str)
            .ok_or("audit entry field types invalid")?
            .to_string();
        let actor = v
            .get("actor")
            .and_then(Value::as_str)
            .ok_or("audit entry field types invalid")?
            .to_string();
        let detail = v
            .get("detail")
            .filter(|d| d.as_obj().is_some())
            .ok_or("audit entry field types invalid")?
            .clone();
        let prev_hash = v
            .get("prev_hash")
            .and_then(Value::as_str)
            .ok_or("audit entry field types invalid")?
            .to_string();
        let entry_hash = v
            .get("entry_hash")
            .and_then(Value::as_str)
            .ok_or("audit entry field types invalid")?
            .to_string();
        Ok(AuditEntry {
            index,
            timestamp,
            event,
            actor,
            detail,
            prev_hash,
            entry_hash,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditChain {
    pub entries: Vec<AuditEntry>,
}

impl AuditChain {
    pub fn new() -> AuditChain {
        AuditChain { entries: Vec::new() }
    }
    pub fn head_hash(&self) -> String {
        self.entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS.to_string())
    }
    pub fn append(
        &mut self,
        event: &str,
        actor: &str,
        detail: Value,
        timestamp: f64,
    ) -> VResult<AuditEntry> {
        if !timestamp.is_finite() {
            return Err("timestamp must be finite".into());
        }
        let mut entry = AuditEntry {
            index: self.entries.len() as i64,
            timestamp,
            event: event.to_string(),
            actor: actor.to_string(),
            detail,
            prev_hash: self.head_hash(),
            entry_hash: String::new(),
        };
        entry.entry_hash = entry
            .compute_hash()
            .map_err(|e| format!("audit detail not canonically encodable: {e}"))?;
        self.entries.push(entry.clone());
        Ok(entry)
    }
    pub fn verify(
        &self,
        expected_head: Option<&str>,
        expected_length: Option<usize>,
    ) -> (bool, String) {
        let mut prev = GENESIS.to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.index != i as i64 {
                return (false, format!("index gap at {i} (deletion?)"));
            }
            if e.prev_hash != prev {
                return (false, format!("prev_hash break at {i}"));
            }
            if !e.hash_matches() {
                return (false, format!("hash mismatch at {i} (replacement?)"));
            }
            prev = e.entry_hash.clone();
        }
        if let Some(expected) = expected_length {
            if self.entries.len() != expected {
                return (
                    false,
                    format!(
                        "length {} != expected {expected} (truncation/extension?)",
                        self.entries.len()
                    ),
                );
            }
        }
        if let Some(expected) = expected_head {
            if self.head_hash() != expected {
                return (false, "head hash != expected head (rollback/replacement?)".into());
            }
        }
        (true, "ok".into())
    }
}

/// HMAC-authenticated anchor snapshot (audit.py `ExternalAnchor`
/// signing/verification core; file handling lives in kernel.rs).
pub fn anchor_sign(snapshot: &Value, key: Option<&[u8]>) -> VResult<Value> {
    let Some(key) = key else {
        return Ok(snapshot.clone());
    };
    let mut pairs: Vec<(String, Value)> = snapshot
        .as_obj()
        .ok_or("anchor snapshot malformed (fail closed)")?
        .iter()
        .filter(|(k, _)| k != "hmac_sha256")
        .cloned()
        .collect();
    pairs.retain(|(k, _)| k != "anchor_auth");
    pairs.push(("anchor_auth".to_string(), Value::s("hmac-sha256")));
    let body = Value::Obj(pairs.clone());
    let mac = hmac_sha256_hex(key, &canonical_json(&body).map_err(|e| e.0)?);
    pairs.push(("hmac_sha256".to_string(), Value::s(&mac)));
    Ok(Value::Obj(pairs))
}

pub fn anchor_verify_auth(snapshot: &Value, key: Option<&[u8]>) -> VResult<()> {
    let mac = snapshot.get("hmac_sha256");
    match key {
        Some(key) => {
            let Some(Value::Str(mac)) = mac else {
                return Err(
                    "anchor snapshot is unsigned but an anchor key is configured; refusing a re-written/legacy anchor (R3-1)"
                        .into(),
                );
            };
            if mac.is_empty() {
                return Err(
                    "anchor snapshot is unsigned but an anchor key is configured; refusing a re-written/legacy anchor (R3-1)"
                        .into(),
                );
            }
            let body = Value::Obj(
                snapshot
                    .as_obj()
                    .ok_or("anchor snapshot malformed (fail closed)")?
                    .iter()
                    .filter(|(k, _)| k != "hmac_sha256")
                    .cloned()
                    .collect(),
            );
            let expected =
                hmac_sha256_hex(key, &canonical_json(&body).map_err(|e| e.0)?);
            let legacy =
                hmac_sha256_hex(key, &canonical_json_legacy(&body).map_err(|e| e.0)?);
            if !(ct_eq(mac, &expected) || ct_eq(mac, &legacy)) {
                return Err(
                    "anchor HMAC verification failed; anchor was re-written without the anchor key (R3-1, fail closed)"
                        .into(),
                );
            }
            Ok(())
        }
        None => {
            if mac.is_some() {
                return Err(
                    "anchor snapshot is HMAC-authenticated but no anchor key is configured to verify it (R3-1, fail closed)"
                        .into(),
                );
            }
            Ok(())
        }
    }
}

/// `ExternalAnchor.verify_against` core on an already-loaded snapshot.
pub fn anchor_verify_against(snapshot: &Value, chain: &AuditChain) -> (bool, String) {
    let length = match snapshot.get("length") {
        Some(Value::Int(i)) if *i >= 0 => *i as usize,
        _ => return (false, "anchor snapshot malformed (fail closed)".into()),
    };
    let Some(head) = snapshot.get("head_hash").and_then(Value::as_str) else {
        return (false, "anchor snapshot malformed (fail closed)".into());
    };
    let (ok, why) = chain.verify(None, None);
    if !ok {
        return (false, why);
    }
    if chain.entries.len() < length {
        return (
            false,
            "chain shorter than anchor (truncation/rollback/deletion)".into(),
        );
    }
    if length > 0 && chain.entries[length - 1].entry_hash != head {
        return (false, "anchored head mismatch (replacement/rollback)".into());
    }
    if length == 0 && head != GENESIS {
        return (false, "anchored genesis mismatch".into());
    }
    (true, "ok".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_detects_tamper_and_truncation() {
        // Mutation D guard: removing hash verification must fail here.
        let mut chain = AuditChain::new();
        chain
            .append("boot", "kernel", Value::obj(vec![]), 1.0)
            .unwrap();
        chain
            .append(
                "executed",
                "alice",
                Value::obj(vec![("effect", Value::s("e1"))]),
                2.0,
            )
            .unwrap();
        assert!(chain.verify(None, None).0);
        let head = chain.head_hash();
        let mut tampered = chain.clone();
        tampered.entries[1].actor = "mallory".to_string();
        assert!(!tampered.verify(None, None).0);
        let mut truncated = chain.clone();
        truncated.entries.pop();
        assert!(!truncated.verify(Some(&head), Some(2)).0);
        // Anchor detects the same truncation.
        let snap = Value::obj(vec![
            ("length", Value::Int(2)),
            ("head_hash", Value::s(&head)),
        ]);
        assert!(anchor_verify_against(&snap, &chain).0);
        assert!(!anchor_verify_against(&snap, &truncated).0);
    }

    #[test]
    fn anchor_hmac_rejects_rewrite() {
        let key = b"test-anchor-key";
        let snap = Value::obj(vec![
            ("length", Value::Int(1)),
            ("head_hash", Value::s(GENESIS)),
        ]);
        let signed = anchor_sign(&snap, Some(key)).unwrap();
        assert!(anchor_verify_auth(&signed, Some(key)).is_ok());
        assert!(anchor_verify_auth(&snap, Some(key)).is_err());
        assert!(anchor_verify_auth(&signed, None).is_err());
        assert!(anchor_verify_auth(&signed, Some(b"wrong")).is_err());
    }
}
