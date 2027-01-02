//! ApprovalStore: fingerprint-bound, single-use, signed, no
//! self-approval (port of `approvals.py`). Separation of duties is
//! keyed on human_identity_id; every approval at every risk needs a
//! key-holding approver's real signature, verified at approve time
//! and again at consume time (C-01).

use crate::categories::{risk_level, Effect, Principal, VResult};
use crate::crypto::verify_ed25519;
use crate::json::{canonical_json, canonical_json_legacy, Value};
use crate::policy::effective_risk_for;
use std::collections::{BTreeMap, HashMap};

pub fn approval_signing_message(
    effect: &Effect,
    requester_principal_id: &str,
    approver_principal_id: &str,
    deployment_id: Option<&str>,
    legacy: bool,
) -> VResult<Vec<u8>> {
    let fingerprint = if legacy {
        effect.request_fingerprint_legacy()?
    } else {
        effect.request_fingerprint()?
    };
    let obj = Value::obj(vec![
        (
            "deployment_id",
            deployment_id.map(Value::s).unwrap_or(Value::Null),
        ),
        ("approval_for_fingerprint", Value::s(&fingerprint)),
        ("requester_principal_id", Value::s(requester_principal_id)),
        ("approver_principal_id", Value::s(approver_principal_id)),
    ]);
    if legacy {
        canonical_json_legacy(&obj).map_err(|e| e.0)
    } else {
        canonical_json(&obj).map_err(|e| e.0)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Approval {
    pub approval_id: String,
    pub effect_fingerprint: String,
    pub requester_principal_id: String,
    pub requester_human_id: Option<String>,
    pub approver_principal_id: String,
    pub approver_human_id: Option<String>,
    pub created_at: f64,
    pub expires_at: f64,
    pub used: bool,
    pub approver_kind: String,
    pub approver_public_key_ed25519: Option<String>,
    pub signature_hex: Option<String>,
    pub effective_risk: String,
    pub operation: String,
    pub approver_operator_human_id: Option<String>,
    pub attribution: String,
}

impl Approval {
    pub fn to_value(&self) -> Value {
        let opt = |v: &Option<String>| {
            v.as_ref().map(|s| Value::s(s)).unwrap_or(Value::Null)
        };
        Value::obj(vec![
            ("approval_id", Value::s(&self.approval_id)),
            ("effect_fingerprint", Value::s(&self.effect_fingerprint)),
            (
                "requester_principal_id",
                Value::s(&self.requester_principal_id),
            ),
            ("requester_human_id", opt(&self.requester_human_id)),
            (
                "approver_principal_id",
                Value::s(&self.approver_principal_id),
            ),
            ("approver_human_id", opt(&self.approver_human_id)),
            ("created_at", Value::Float(self.created_at)),
            ("expires_at", Value::Float(self.expires_at)),
            ("used", Value::Bool(self.used)),
            ("approver_kind", Value::s(&self.approver_kind)),
            (
                "approver_public_key_ed25519",
                opt(&self.approver_public_key_ed25519),
            ),
            ("signature_hex", opt(&self.signature_hex)),
            ("effective_risk", Value::s(&self.effective_risk)),
            ("operation", Value::s(&self.operation)),
            (
                "approver_operator_human_id",
                opt(&self.approver_operator_human_id),
            ),
            ("attribution", Value::s(&self.attribution)),
        ])
    }

    pub fn from_value(v: &Value) -> VResult<Approval> {
        let text = |key: &str| -> VResult<String> {
            v.get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("approval field {key} malformed"))
        };
        let opt_text = |key: &str| -> Option<String> {
            v.get(key).and_then(Value::as_str).map(str::to_string)
        };
        let num = |key: &str| -> VResult<f64> {
            v.get(key)
                .and_then(Value::as_f64)
                .filter(|x| x.is_finite())
                .ok_or_else(|| format!("approval field {key} malformed"))
        };
        let mut approval = Approval {
            approval_id: text("approval_id")?,
            effect_fingerprint: text("effect_fingerprint")?,
            requester_principal_id: text("requester_principal_id")?,
            requester_human_id: opt_text("requester_human_id"),
            approver_principal_id: text("approver_principal_id")?,
            approver_human_id: opt_text("approver_human_id"),
            created_at: num("created_at")?,
            expires_at: num("expires_at")?,
            used: v.get("used").and_then(Value::as_bool).unwrap_or(false),
            approver_kind: opt_text("approver_kind").unwrap_or_default(),
            approver_public_key_ed25519: opt_text("approver_public_key_ed25519"),
            signature_hex: opt_text("signature_hex"),
            effective_risk: opt_text("effective_risk").unwrap_or_else(|| "R1".into()),
            operation: opt_text("operation").unwrap_or_default(),
            approver_operator_human_id: opt_text("approver_operator_human_id"),
            attribution: opt_text("attribution").unwrap_or_default(),
        };
        // Pre-stage-2 rows: derive attribution; signature/attestation
        // checks in validate() still govern.
        if approval.attribution.is_empty() {
            if let Some(human) = approval.approver_human_id.clone() {
                if approval.approver_kind == "human" {
                    approval.attribution = format!("human:{human}");
                } else {
                    approval.approver_operator_human_id = Some(human.clone());
                    approval.attribution = format!("operator:{human}");
                }
            }
        }
        Ok(approval)
    }
}

pub struct ApprovalStore {
    pub ttl: f64,
    pub max_approvals: usize,
    by_id: HashMap<String, Approval>,
}

impl ApprovalStore {
    pub fn new(ttl_seconds: f64, max_approvals: usize) -> VResult<ApprovalStore> {
        if !ttl_seconds.is_finite() || ttl_seconds <= 0.0 {
            return Err("ttl_seconds must be > 0".into());
        }
        if max_approvals == 0 {
            return Err("max_approvals must be a positive int".into());
        }
        Ok(ApprovalStore {
            ttl: ttl_seconds,
            max_approvals,
            by_id: HashMap::new(),
        })
    }

    pub fn get(&self, approval_id: &str) -> Option<&Approval> {
        self.by_id.get(approval_id)
    }
    pub fn snapshot(&self) -> Vec<Approval> {
        let mut rows: Vec<Approval> = self.by_id.values().cloned().collect();
        rows.sort_by(|a, b| a.approval_id.cmp(&b.approval_id));
        rows
    }
    pub fn restore(&mut self, rows: Vec<Approval>) {
        self.by_id = rows
            .into_iter()
            .map(|a| (a.approval_id.clone(), a))
            .collect();
    }
    pub fn mark_used(&mut self, approval_id: &str) {
        if let Some(a) = self.by_id.get_mut(approval_id) {
            a.used = true;
        }
    }
    pub fn insert_restored(&mut self, approval: Approval) {
        self.by_id.insert(approval.approval_id.clone(), approval);
    }

    fn check_attested(
        attested: Option<&HashMap<String, String>>,
        p: &Principal,
        role: &str,
    ) -> VResult<()> {
        let Some(attested) = attested else {
            return Ok(());
        };
        let ok = p
            .human_identity_id
            .as_ref()
            .map(|h| attested.get(&p.principal_id) == Some(h))
            .unwrap_or(false);
        if !ok {
            return Err(format!(
                "{role} human identity is not attested (N-02: self-claimed human_identity_id does not count)"
            ));
        }
        Ok(())
    }

    fn check_registered(
        principals: Option<&HashMap<String, Principal>>,
        p: &Principal,
        role: &str,
    ) -> VResult<()> {
        let Some(principals) = principals else {
            return Ok(());
        };
        match principals.get(&p.principal_id) {
            Some(registered) if registered == p => Ok(()),
            _ => Err(format!("{role} is not the registered principal")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &mut self,
        effect: &Effect,
        requester: &Principal,
        approver: &Principal,
        now: f64,
        signature_hex: Option<&str>,
        effective_risk: Option<&str>,
        principals: Option<&HashMap<String, Principal>>,
        attested: Option<&HashMap<String, String>>,
        operation_min_risk: &BTreeMap<String, String>,
        deployment_id: Option<&str>,
        approval_id: String,
    ) -> VResult<Approval> {
        if !now.is_finite() {
            return Err("now must be a finite number".into());
        }
        let fingerprint = effect.request_fingerprint()?;
        Self::check_registered(principals, requester, "requester")?;
        Self::check_registered(principals, approver, "approver")?;
        Self::check_attested(attested, requester, "requester")?;
        Self::check_attested(attested, approver, "approver")?;
        if effect.principal_id != requester.principal_id {
            return Err("effect principal does not match requester".into());
        }
        let mut eff = effective_risk_for(&effect.operation, &effect.risk, operation_min_risk)
            .ok_or("unknown operation (fail closed)")?;
        if let Some(raised) = effective_risk {
            let Some(level) = risk_level(raised) else {
                return Err("bad effective_risk".into());
            };
            if level > risk_level(&eff).unwrap_or(0) {
                eff = raised.to_string();
            }
        }
        if approver.principal_id == requester.principal_id {
            return Err("self-approval forbidden (same principal)".into());
        }
        let Some(requester_human) = &requester.human_identity_id else {
            return Err(
                "approval requires requester human/operator identity (SoD)".into(),
            );
        };
        let Some(approver_human) = &approver.human_identity_id else {
            return Err(
                "approval requires approver human/operator identity (SoD)".into(),
            );
        };
        if requester_human == approver_human {
            return Err("self-approval forbidden (same human_identity_id)".into());
        }
        if risk_level(&eff).unwrap_or(0) >= 2 && approver.kind != "human" {
            return Err(
                "R2+ approval requires a distinct human approver; agent approval refused at R2+ (stage 2)"
                    .into(),
            );
        }
        let Some(approver_key) = &approver.public_key_ed25519 else {
            return Err(
                "approver without a registered key cannot approve (C-01: unsigned approval refused at every risk)"
                    .into(),
            );
        };
        let msg = approval_signing_message(
            effect,
            &requester.principal_id,
            &approver.principal_id,
            deployment_id,
            false,
        )?;
        let Some(signature_hex) = signature_hex else {
            return Err(
                "approval signature missing or invalid (C-01: no approval is attributed to a human without their valid signature, at any risk)"
                    .into(),
            );
        };
        if !verify_ed25519(approver_key, &msg, signature_hex) {
            return Err(
                "approval signature missing or invalid (C-01: no approval is attributed to a human without their valid signature, at any risk)"
                    .into(),
            );
        }
        let approval = Approval {
            approval_id,
            effect_fingerprint: fingerprint,
            requester_principal_id: requester.principal_id.clone(),
            requester_human_id: Some(requester_human.clone()),
            approver_principal_id: approver.principal_id.clone(),
            approver_human_id: Some(approver_human.clone()),
            created_at: now,
            expires_at: now + self.ttl,
            used: false,
            approver_kind: approver.kind.clone(),
            approver_public_key_ed25519: Some(approver_key.clone()),
            signature_hex: Some(signature_hex.to_string()),
            effective_risk: eff,
            operation: effect.operation.clone(),
            approver_operator_human_id: if approver.kind == "human" {
                None
            } else {
                Some(approver_human.clone())
            },
            attribution: if approver.kind == "human" {
                format!("human:{approver_human}")
            } else {
                format!("operator:{approver_human}")
            },
        };
        // Bounded store: prune expired, never evict live approvals.
        self.by_id.retain(|_, rec| now < rec.expires_at);
        if self.by_id.len() >= self.max_approvals {
            return Err(format!(
                "approval store full of live approvals ({}); refusing new approval rather than evicting or growing (I-17)",
                self.max_approvals
            ));
        }
        self.by_id
            .insert(approval.approval_id.clone(), approval.clone());
        Ok(approval)
    }

    /// All consume checks WITHOUT marking used (M-04).
    #[allow(clippy::too_many_arguments)]
    pub fn validate(
        &self,
        approval_id: &str,
        effect: &Effect,
        now: f64,
        requester: Option<&Principal>,
        effective_risk: Option<&str>,
        principals: Option<&HashMap<String, Principal>>,
        attested: Option<&HashMap<String, String>>,
        operation_min_risk: &BTreeMap<String, String>,
        deployment_id: Option<&str>,
    ) -> VResult<Approval> {
        if !now.is_finite() {
            return Err("now must be a finite number".into());
        }
        let fingerprint = effect.request_fingerprint()?;
        let Some(a) = self.by_id.get(approval_id) else {
            return Err("unknown approval (fail closed)".into());
        };
        let a = a.clone();
        if a.used {
            return Err("approval already used (single-use)".into());
        }
        if now >= a.expires_at {
            return Err("approval expired".into());
        }
        if a.effect_fingerprint != fingerprint
            && a.effect_fingerprint != effect.request_fingerprint_legacy()?
        {
            return Err("approval fingerprint mismatch".into());
        }
        if a.requester_principal_id != effect.principal_id {
            return Err("approval requester mismatch".into());
        }
        if let Some(requester) = requester {
            Self::check_registered(principals, requester, "requester")?;
            if requester.principal_id != a.requester_principal_id
                || requester.human_identity_id != a.requester_human_id
            {
                return Err("approval requester/operator mismatch".into());
            }
        }
        let mut eff = effective_risk_for(&effect.operation, &effect.risk, operation_min_risk)
            .ok_or("unknown operation (fail closed)")?;
        if let Some(raised) = effective_risk {
            if let Some(level) = risk_level(raised) {
                if level > risk_level(&eff).unwrap_or(0) {
                    eff = raised.to_string();
                }
            }
        }
        if risk_level(&a.effective_risk).unwrap_or(0) < risk_level(&eff).unwrap_or(0) {
            return Err("approval granted below effective risk".into());
        }
        match (&a.requester_human_id, &a.approver_human_id) {
            (Some(r), Some(ap)) if r != ap => {}
            _ => return Err("approval SoD identities missing or identical".into()),
        }
        if let Some(attested) = attested {
            if attested.get(&a.approver_principal_id) != a.approver_human_id.as_ref()
                || attested.get(&a.requester_principal_id)
                    != a.requester_human_id.as_ref()
            {
                return Err("approval human identity is not attested (N-02)".into());
            }
        }
        if risk_level(&eff).unwrap_or(0) >= 2 && a.approver_kind != "human" {
            return Err(
                "R2+ approval requires a distinct human approver; agent approval refused at R2+ (stage 2)"
                    .into(),
            );
        }
        if a.approver_kind == "human" {
            let want = format!(
                "human:{}",
                a.approver_human_id.as_deref().unwrap_or("")
            );
            if a.attribution != want || a.approver_operator_human_id.is_some() {
                return Err("human approval attribution malformed (stage 2)".into());
            }
        } else if a.approver_operator_human_id != a.approver_human_id
            || a.attribution
                != format!(
                    "operator:{}",
                    a.approver_human_id.as_deref().unwrap_or("")
                )
        {
            return Err(
                "non-human approval without explicit operator attribution refused (stage 2)"
                    .into(),
            );
        }
        let (Some(key), Some(sig)) = (&a.approver_public_key_ed25519, &a.signature_hex)
        else {
            return Err("unsigned approval cannot authorise any risk (C-01)".into());
        };
        let msg = approval_signing_message(
            effect,
            &a.requester_principal_id,
            &a.approver_principal_id,
            deployment_id,
            false,
        )?;
        let legacy_msg = approval_signing_message(
            effect,
            &a.requester_principal_id,
            &a.approver_principal_id,
            deployment_id,
            true,
        )?;
        if !verify_ed25519(key, &msg, sig) && !verify_ed25519(key, &legacy_msg, sig) {
            return Err("approval signature does not verify".into());
        }
        if let Some(principals) = principals {
            match principals.get(&a.approver_principal_id) {
                Some(registered)
                    if registered.public_key_ed25519
                        == a.approver_public_key_ed25519
                        && registered.human_identity_id == a.approver_human_id
                        && registered.kind == a.approver_kind => {}
                _ => return Err("approver is not the registered principal".into()),
            }
        }
        Ok(a)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verified_present(
        &self,
        approval_id: Option<&str>,
        effect: &Effect,
        now: f64,
        requester: Option<&Principal>,
        principals: Option<&HashMap<String, Principal>>,
        attested: Option<&HashMap<String, String>>,
        operation_min_risk: &BTreeMap<String, String>,
        deployment_id: Option<&str>,
    ) -> bool {
        let Some(approval_id) = approval_id else {
            return false;
        };
        if approval_id.is_empty() {
            return false;
        }
        self.validate(
            approval_id,
            effect,
            now,
            requester,
            None,
            principals,
            attested,
            operation_min_risk,
            deployment_id,
        )
        .is_ok()
    }
}
