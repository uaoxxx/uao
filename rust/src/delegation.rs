//! DelegationAuthority: mathematical attenuation (port of
//! `delegation.py`). A child authority is valid iff every bound is
//! <= the parent's bound and depth strictly decreases; every link
//! must be signed by the parent authority's owner (N-01).

use crate::categories::{risk_level, Authority, Principal, VResult};
use crate::crypto::verify_ed25519;
use crate::json::{canonical_json, canonical_json_legacy, Value};
use std::collections::HashMap;

pub fn delegation_signing_message(
    parent: &Authority,
    child: &Authority,
    deployment_id: Option<&str>,
    legacy: bool,
) -> VResult<Vec<u8>> {
    let parent_fp = if legacy {
        parent.authority_fingerprint_legacy()?
    } else {
        parent.authority_fingerprint()?
    };
    let link = Value::obj(vec![
        ("nonce", Value::s(&child.authority_id)),
        ("parent_authority_id", Value::s(&parent.authority_id)),
        ("parent_principal_id", Value::s(&parent.principal_id)),
        ("parent_fingerprint", Value::s(&parent_fp)),
        ("child_authority_id", Value::s(&child.authority_id)),
        ("delegate_principal_id", Value::s(&child.principal_id)),
        (
            "operations",
            Value::Arr(child.operations.iter().map(|o| Value::s(o)).collect()),
        ),
        (
            "resources",
            Value::Arr(child.resources.iter().map(|r| Value::s(r)).collect()),
        ),
        ("risk_ceiling", Value::s(&child.risk_ceiling)),
        ("budget", Value::Float(child.budget)),
        ("expires_at", Value::Float(child.expires_at)),
        ("max_depth", Value::Int(child.max_depth)),
        ("max_calls", Value::Int(child.max_calls)),
    ]);
    let obj = Value::obj(vec![
        (
            "deployment_id",
            deployment_id.map(Value::s).unwrap_or(Value::Null),
        ),
        ("delegation_link", link),
    ]);
    if legacy {
        canonical_json_legacy(&obj).map_err(|e| e.0)
    } else {
        canonical_json(&obj).map_err(|e| e.0)
    }
}

pub fn attenuation_violations(parent: &Authority, child: &Authority) -> Vec<String> {
    let mut v = Vec::new();
    if !child.operations.is_subset(&parent.operations) {
        v.push("operations expand parent".into());
    }
    if !child.resources.is_subset(&parent.resources) {
        v.push("resources expand parent".into());
    }
    if child.expires_at > parent.expires_at {
        v.push("expiry expands parent".into());
    }
    if child.budget > parent.budget {
        v.push("budget expands parent".into());
    }
    if child.max_depth >= parent.max_depth {
        v.push("depth does not strictly decrease".into());
    }
    if child.max_calls > parent.max_calls {
        v.push("max_calls expands parent".into());
    }
    if risk_level(&child.risk_ceiling).unwrap_or(0)
        > risk_level(&parent.risk_ceiling).unwrap_or(0)
    {
        v.push("risk ceiling expands parent".into());
    }
    v
}

pub fn attenuation_ok(chain: &[Authority]) -> bool {
    if chain.is_empty() {
        return false;
    }
    chain
        .windows(2)
        .all(|pair| attenuation_violations(&pair[0], &pair[1]).is_empty())
}

/// Rooted attenuation + every link signed by its parent owner.
pub fn verify_signed_chain(
    chain: &[Authority],
    signatures: Option<&[String]>,
    principals: &HashMap<String, Principal>,
    expected_root: Option<&Authority>,
    deployment_id: Option<&str>,
) -> (bool, String) {
    if chain.is_empty() {
        return (false, "empty delegation chain".into());
    }
    if let Some(root) = expected_root {
        if chain[0] != *root {
            return (
                false,
                "delegation chain root is not a registered authority".into(),
            );
        }
    }
    if !attenuation_ok(chain) {
        return (false, "delegation chain expands authority".into());
    }
    if chain.len() == 1 {
        return (true, "ok".into());
    }
    let Some(signatures) = signatures else {
        return (
            false,
            "delegation links must each carry the parent owner's signature (N-01)".into(),
        );
    };
    if signatures.len() != chain.len() - 1 {
        return (
            false,
            "delegation links must each carry the parent owner's signature (N-01)".into(),
        );
    }
    for i in 0..chain.len() - 1 {
        let parent = &chain[i];
        let child = &chain[i + 1];
        let signer = principals.get(&parent.principal_id);
        let Some(key) = signer.and_then(|p| p.public_key_ed25519.as_ref()) else {
            return (
                false,
                "delegation parent has no registered key; cannot verify link signature (fail closed)"
                    .into(),
            );
        };
        let msg = match delegation_signing_message(parent, child, deployment_id, false) {
            Ok(m) => m,
            Err(e) => return (false, e),
        };
        let legacy_msg =
            match delegation_signing_message(parent, child, deployment_id, true) {
                Ok(m) => m,
                Err(e) => return (false, e),
            };
        if !verify_ed25519(key, &msg, &signatures[i])
            && !verify_ed25519(key, &legacy_msg, &signatures[i])
        {
            return (
                false,
                "delegation link signature invalid: parent owner did not sign this delegation (N-01)"
                    .into(),
            );
        }
    }
    (true, "ok".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority(id: &str, depth: i64, budget: f64) -> Authority {
        Authority::new(
            id,
            "alice",
            vec!["echo".into()],
            vec!["r1".into()],
            9e18,
            budget,
            depth,
            10,
            "R1",
        )
        .unwrap()
    }

    #[test]
    fn depth_must_strictly_decrease() {
        // Mutation guard: >= becoming > must fail here.
        assert!(!attenuation_ok(&[authority("a", 2, 100.0), authority("b", 2, 50.0)]));
        assert!(attenuation_ok(&[authority("a", 2, 100.0), authority("b", 1, 50.0)]));
        assert!(!attenuation_ok(&[authority("a", 2, 100.0), authority("b", 1, 101.0)]));
    }
}
