//! Rust trusted kernel: registry, identity, gateway decision,
//! durable state (directive ja-3a). Behavioural port of the Python
//! kernel's decision path (`kernel.py` registry/identity rules,
//! `gateway.py` submit steps, `ipc.py` signed transport).
//!
//! Declared boundaries (rust/PARITY.md): adapter execution stays in
//! the Python shell — an "executed" decision here means authorized,
//! reserved, approval consumed, and dispatch intent durable before
//! the response; the caller dispatches the adapter and reports the
//! outcome. Learning/model proposal, shell mutation, evolution, and
//! unknown-outcome reconciliation are not ported; the model gate is
//! rules-mode (no proposal), exactly as the Python runtime runs
//! today with no promoted bundle.

use crate::approvals::{Approval, ApprovalStore};
use crate::audit::{
    anchor_sign, anchor_verify_against, anchor_verify_auth, AuditChain, AuditEntry, GENESIS,
};
use crate::categories::{
    normalize_identity_id, request_signing_message, string_list, Authority, Capability,
    Effect, Principal, VResult,
};
use crate::crypto::{hex_decode, hex_encode, sha256_hex, verify_ed25519};
use crate::delegation::verify_signed_chain;
use crate::json::{canonical_json, canonical_json_legacy, parse, Value};
use crate::lock::LockReport;
use crate::policy::{PolicyEngine, Relaxation, Tightening};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SIGNATURE_TTL_SECONDS: f64 = 7.0 * 24.0 * 3600.0;
pub const MAX_GRANT_DEPTH: i64 = 16;
pub const MAX_GRANT_CALLS: i64 = 1_000_000;
pub const MAX_GRANT_BUDGET: f64 = 1e12;
pub const FRESHNESS_WINDOW_SECONDS: f64 = 300.0;
pub const MAX_NONCES: usize = 100_000;
pub const MAX_NONCES_PER_PRINCIPAL: usize = 5_000;
pub const DEFAULT_OPERATIONS: [&str; 19] = [
    "echo", "read", "list", "write", "update", "approve", "pay", "transfer", "delete",
    "purge", "revoke", "execute", "deploy", "notify", "actuate", "issue", "complete",
    "embed", "delegate",
];

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return hex_encode(&buf);
        }
    }
    // Fallback only if /dev/urandom is unavailable: hash of time+pid.
    // Declared weaker; ids remain unique via the kernel counter mix
    // at call sites that need uniqueness.
    let seed = format!("{}:{}", now_secs(), std::process::id());
    sha256_hex(seed.as_bytes())[..bytes * 2].to_string()
}

#[derive(Clone, Debug)]
pub struct ContextPack {
    pub name: String,
    pub environment: String,
    pub adapters: Vec<String>,
    pub operations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub deployment_id: Option<String>,
    pub identity_mode: Option<String>,
    pub identity_registrars: Vec<(String, String)>,
    pub identity_threshold: Option<i64>,
    pub identity_revoked_keys: Vec<String>,
    pub genesis_admin: Option<Principal>,
    pub context: ContextPack,
    pub known_operations: Vec<String>,
    pub denied_operations: Vec<String>,
    pub tightenings: Vec<Tightening>,
    pub relaxations: Vec<Relaxation>,
    pub approval_ttl_seconds: f64,
    pub read_only: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            deployment_id: None,
            identity_mode: None,
            identity_registrars: Vec::new(),
            identity_threshold: None,
            identity_revoked_keys: Vec::new(),
            genesis_admin: None,
            context: ContextPack {
                name: "default".into(),
                environment: "default".into(),
                adapters: vec!["mock".into()],
                operations: DEFAULT_OPERATIONS.iter().map(|s| s.to_string()).collect(),
            },
            known_operations: DEFAULT_OPERATIONS.iter().map(|s| s.to_string()).collect(),
            denied_operations: Vec::new(),
            tightenings: Vec::new(),
            relaxations: Vec::new(),
            approval_ttl_seconds: 900.0,
            read_only: false,
        }
    }
}

impl Config {
    pub fn from_value(v: &Value) -> VResult<Config> {
        let mut cfg = Config::default();
        if let Some(id) = v.get("deployment_id").and_then(Value::as_str) {
            cfg.deployment_id = Some(id.to_string());
        }
        if let Some(mode) = v.get("identity_mode").and_then(Value::as_str) {
            cfg.identity_mode = Some(mode.to_string());
        }
        if let Some(rows) = v.get("identity_registrars").and_then(Value::as_arr) {
            for row in rows {
                let human = row
                    .get("human_id")
                    .and_then(Value::as_str)
                    .ok_or("identity registrar needs human_id and a 64-hex Ed25519 public_key_hex (S-02)")?;
                let key = row
                    .get("public_key_hex")
                    .and_then(Value::as_str)
                    .ok_or("identity registrar needs human_id and a 64-hex Ed25519 public_key_hex (S-02)")?;
                cfg.identity_registrars
                    .push((human.to_string(), key.to_string()));
            }
        }
        if let Some(Value::Int(t)) = v.get("identity_threshold") {
            cfg.identity_threshold = Some(*t);
        }
        cfg.identity_revoked_keys = string_list(v.get("identity_revoked_keys"))?;
        if let Some(admin) = v.get("genesis_admin") {
            if admin.as_obj().is_some() {
                cfg.genesis_admin = Some(Principal::from_value(admin)?);
            }
        }
        if let Some(ctx) = v.get("context") {
            if let Some(name) = ctx.get("name").and_then(Value::as_str) {
                cfg.context.name = name.to_string();
            }
            if let Some(env) = ctx.get("environment").and_then(Value::as_str) {
                cfg.context.environment = env.to_string();
            }
            if ctx.get("adapters").is_some() {
                cfg.context.adapters = string_list(ctx.get("adapters"))?;
            }
            if ctx.get("operations").is_some() {
                cfg.context.operations = string_list(ctx.get("operations"))?;
            }
        }
        if v.get("known_operations").is_some() {
            cfg.known_operations = string_list(v.get("known_operations"))?;
        }
        cfg.denied_operations = string_list(v.get("denied_operations"))?;
        if let Some(rows) = v.get("tightenings").and_then(Value::as_arr) {
            for row in rows {
                cfg.tightenings.push(Tightening {
                    operation: row
                        .get("operation")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    min_risk: row
                        .get("min_risk")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    require_approval: row
                        .get("require_approval")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                });
            }
        }
        if let Some(rows) = v.get("relaxations").and_then(Value::as_arr) {
            for row in rows {
                if let Some(op) = row.get("operation").and_then(Value::as_str) {
                    cfg.relaxations.push(Relaxation {
                        operation: op.to_string(),
                        min_risk: row
                            .get("min_risk")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        require_approval: row
                            .get("require_approval")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                    });
                }
            }
        }
        if let Some(ttl) = v.get("approval_ttl_seconds").and_then(Value::as_f64) {
            cfg.approval_ttl_seconds = ttl;
        }
        if let Some(ro) = v.get("read_only").and_then(Value::as_bool) {
            cfg.read_only = ro;
        }
        Ok(cfg)
    }
}

/// Identity config resolution (`kernel._resolve_identity_config`):
/// a registrar configuration IS a quorum claim; M>=3 and N>=5 on
/// every path, development is the no-registrars single-admin mode.
fn resolve_identity_config(
    cfg: &Config,
) -> VResult<(String, HashMap<String, String>, Option<i64>, HashSet<String>)> {
    let revoked: HashSet<String> = cfg
        .identity_revoked_keys
        .iter()
        .map(|k| k.to_lowercase())
        .collect();
    let mode = cfg.identity_mode.as_deref();
    if let Some(m) = mode {
        if !matches!(m, "development" | "quorum") {
            return Err(format!("unknown identity_mode {m:?} (S-02)"));
        }
    }
    if !cfg.identity_registrars.is_empty() {
        let mut table: HashMap<String, String> = HashMap::new();
        let mut keys: HashSet<String> = HashSet::new();
        for (human, key) in &cfg.identity_registrars {
            let hid = normalize_identity_id(human, "registrar human_id")?;
            if key.len() != 64 || hex_decode(key).map(|r| r.len()) != Some(32) {
                return Err(
                    "identity registrar needs human_id and a 64-hex Ed25519 public_key_hex (S-02)"
                        .into(),
                );
            }
            let key = key.to_lowercase();
            if table.contains_key(&hid) {
                return Err(format!(
                    "duplicate identity registrar human {hid:?}; one human is one registrar (S-02)"
                ));
            }
            if keys.contains(&key) {
                return Err(
                    "duplicate identity registrar key; one key is one registrar (S-02)"
                        .into(),
                );
            }
            table.insert(hid, key.clone());
            keys.insert(key);
        }
        let Some(threshold) = cfg.identity_threshold else {
            return Err("identity threshold M must be an integer (S-02)".into());
        };
        if table.len() < 5 || threshold < 3 {
            return Err(format!(
                "identity quorum must meet the v3 production floor M>=3 and N>=5 (3-of-5 minimum, N-03); {threshold}-of-{} identity attestation is refused on the official path and cannot be opened as development mode (S-02)",
                table.len()
            ));
        }
        if threshold as usize > table.len() {
            return Err("identity threshold M exceeds registrar count N (S-02)".into());
        }
        return Ok(("quorum".into(), table, Some(threshold), revoked));
    }
    match mode {
        Some("development") | None => Ok(("development".into(), HashMap::new(), None, revoked)),
        Some("quorum") => Ok((
            "quorum_unconfigured".into(),
            HashMap::new(),
            None,
            revoked,
        )),
        _ => Err("unknown identity_mode (S-02)".into()),
    }
}

#[derive(Clone, Debug)]
pub struct CapabilityItem {
    pub capability: Capability,
    pub discoverer: Principal,
    pub stage: String,
    pub approver_human_id: Option<String>,
    pub internal: bool,
}

const STAGES: [&str; 7] = [
    "proposed",
    "discovered",
    "quarantined",
    "inspected",
    "tested",
    "approved",
    "activated",
];

fn next_stage(stage: &str) -> Option<&'static str> {
    match stage {
        "proposed" | "discovered" => Some("quarantined"),
        "quarantined" => Some("inspected"),
        "inspected" => Some("tested"),
        "tested" => Some("approved"),
        "approved" => Some("activated"),
        _ => None,
    }
}

struct Journal {
    dir: PathBuf,
    anchor_key: Vec<u8>,
    file: std::fs::File,
    length: u64,
    head: String,
}

pub struct Kernel {
    pub deployment_id: Option<String>,
    pub identity_mode: String,
    registrars: HashMap<String, String>,
    identity_threshold: Option<i64>,
    identity_revoked_keys: HashSet<String>,
    pub admin_principal_id: Option<String>,
    principals: HashMap<String, Principal>,
    attested_human_ids: HashMap<String, String>,
    attested_by: HashMap<String, String>,
    authorities: HashMap<String, Authority>,
    revoked_authorities: HashSet<String>,
    revoked_principals: HashSet<String>,
    revoked_keys: HashSet<String>,
    revocation_epoch: i64,
    pub policy: PolicyEngine,
    approvals: ApprovalStore,
    pub audit: AuditChain,
    capabilities: HashMap<String, CapabilityItem>,
    context: ContextPack,
    usage: HashMap<String, (i64, f64)>,
    consumed_fingerprints: HashSet<String>,
    consumed_idempotency: HashMap<String, String>,
    consumed_nonces: HashMap<(String, String), f64>,
    consumed_grant_nonces: HashSet<String>,
    consumed_maturation_nonces: HashSet<String>,
    consumed_ceremony_nonces: HashSet<String>,
    pub read_only: bool,
    pub kernel_lock_skipped: bool,
    pub lock_report: Option<LockReport>,
    journal: Option<Journal>,
    pending: Vec<Value>,
    counter: u64,
}

// ---------------------------------------------------------- signing messages

fn principal_dict(p: &Principal) -> Value {
    p.to_value()
}

fn opt_str(v: Option<&str>) -> Value {
    v.map(Value::s).unwrap_or(Value::Null)
}

fn canon(obj: &Value, legacy: bool) -> VResult<Vec<u8>> {
    if legacy {
        canonical_json_legacy(obj).map_err(|e| e.0)
    } else {
        canonical_json(obj).map_err(|e| e.0)
    }
}

pub fn enrollment_signing_message(
    principal: &Principal,
    authority: Option<&Authority>,
    deployment_id: Option<&str>,
    legacy: bool,
) -> VResult<Vec<u8>> {
    let fp = match authority {
        Some(a) if legacy => Some(a.authority_fingerprint_legacy()?),
        Some(a) => Some(a.authority_fingerprint()?),
        None => None,
    };
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("enroll_principal", principal_dict(principal)),
            ("authority_fingerprint", opt_str(fp.as_deref())),
        ]),
        legacy,
    )
}

pub fn identity_ceremony_signing_message(
    principal: &Principal,
    authority: Option<&Authority>,
    registrar_human_id: &str,
    nonce: &str,
    expires_at: f64,
    deployment_id: Option<&str>,
    legacy: bool,
) -> VResult<Vec<u8>> {
    let fp = match authority {
        Some(a) if legacy => Some(a.authority_fingerprint_legacy()?),
        Some(a) => Some(a.authority_fingerprint()?),
        None => None,
    };
    let attestation = Value::obj(vec![
        ("principal", principal_dict(principal)),
        ("authority_fingerprint", opt_str(fp.as_deref())),
        (
            "registrar_human_id",
            Value::s(&normalize_identity_id(
                registrar_human_id,
                "registrar_human_id",
            )?),
        ),
        ("nonce", Value::s(nonce)),
        ("expires_at", Value::Float(expires_at)),
    ]);
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("identity_attestation", attestation),
        ]),
        legacy,
    )
}

pub fn authority_signing_message(
    authority: &Authority,
    deployment_id: Option<&str>,
    legacy: bool,
) -> VResult<Vec<u8>> {
    let fp = if legacy {
        authority.authority_fingerprint_legacy()?
    } else {
        authority.authority_fingerprint()?
    };
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("register_authority", Value::s(&fp)),
            ("principal_id", Value::s(&authority.principal_id)),
        ]),
        legacy,
    )
}

pub fn revocation_signing_message(
    kind: &str,
    target_id: &str,
    deployment_id: Option<&str>,
) -> VResult<Vec<u8>> {
    if kind != "authority" && kind != "principal" {
        return Err(format!(
            "revocation kind must be authority|principal, got {kind:?}"
        ));
    }
    let target = if kind == "principal" {
        normalize_identity_id(target_id, "principal_id")?
    } else {
        target_id.to_string()
    };
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            (
                "revoke",
                Value::obj(vec![
                    ("kind", Value::s(kind)),
                    ("target_id", Value::s(&target)),
                ]),
            ),
        ]),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn grant_signing_message(
    principal_id: &str,
    operations: &[String],
    resources: &[String],
    budget: f64,
    expires_at: f64,
    max_depth: i64,
    max_calls: i64,
    risk_ceiling: &str,
    authority_id: &str,
    nonce: &str,
    deployment_id: Option<&str>,
) -> VResult<Vec<u8>> {
    if authority_id.is_empty() || nonce.is_empty() {
        return Err("grant requires authority_id and nonce (P-01)".into());
    }
    let mut ops = operations.to_vec();
    ops.sort();
    let mut res = resources.to_vec();
    res.sort();
    let grant = Value::obj(vec![
        ("authority_id", Value::s(authority_id)),
        ("nonce", Value::s(nonce)),
        (
            "principal_id",
            Value::s(&normalize_identity_id(principal_id, "principal_id")?),
        ),
        (
            "operations",
            Value::Arr(ops.iter().map(|o| Value::s(o)).collect()),
        ),
        (
            "resources",
            Value::Arr(res.iter().map(|r| Value::s(r)).collect()),
        ),
        ("budget", Value::Float(budget)),
        ("expires_at", Value::Float(expires_at)),
        ("max_depth", Value::Int(max_depth)),
        ("max_calls", Value::Int(max_calls)),
        ("risk_ceiling", Value::s(risk_ceiling)),
    ]);
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("grant_authority", grant),
        ]),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn maturation_signing_message(
    capability_id: &str,
    operation: &str,
    resources: &[String],
    stages: &[String],
    approver_id: &str,
    nonce: &str,
    expires_at: f64,
    deployment_id: Option<&str>,
    test_evidence: Option<&Value>,
) -> VResult<Vec<u8>> {
    if nonce.is_empty() {
        return Err("maturation requires a nonce (Q-01)".into());
    }
    let mut res = resources.to_vec();
    res.sort();
    let body = Value::obj(vec![
        ("capability_id", Value::s(capability_id)),
        ("operation", Value::s(operation)),
        (
            "resources",
            Value::Arr(res.iter().map(|r| Value::s(r)).collect()),
        ),
        (
            "stages",
            Value::Arr(stages.iter().map(|s| Value::s(s)).collect()),
        ),
        ("approver_id", Value::s(approver_id)),
        ("nonce", Value::s(nonce)),
        ("expires_at", Value::Float(expires_at)),
        (
            "test_evidence",
            test_evidence.cloned().unwrap_or(Value::Null),
        ),
    ]);
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("mature_capability", body),
        ]),
        false,
    )
}

pub fn discover_signing_message(
    capability: &Capability,
    discoverer_id: &str,
    deployment_id: Option<&str>,
) -> VResult<Vec<u8>> {
    let body = Value::obj(vec![
        ("capability_id", Value::s(&capability.capability_id)),
        ("operation", Value::s(&capability.operation)),
        ("risk", Value::s(&capability.risk)),
        (
            "resources",
            Value::Arr(capability.resources.iter().map(|r| Value::s(r)).collect()),
        ),
        ("description", Value::s(&capability.description)),
        ("discoverer_id", Value::s(discoverer_id)),
    ]);
    canon(
        &Value::obj(vec![
            ("deployment_id", opt_str(deployment_id)),
            ("discover_capability", body),
        ]),
        false,
    )
}

pub fn derive_deployment_id(admin_public_key_hex: &str) -> String {
    let digest = sha256_hex(format!("uaoxxx-deployment:{admin_public_key_hex}").as_bytes());
    format!("dep-{}", &digest[..32])
}

// --------------------------------------------------------------- boot/state

fn load_anchor_key(path: &Path) -> VResult<Vec<u8>> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| {
        format!(
            "anchor key file {path:?} unreadable ({e}); boot refused (R3-1) -- restore the key from backup or set UAOXXX_ANCHOR_KEY_FILE to its location"
        )
    })?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "anchor key file {path:?} is group/other-accessible (mode {:o}); chmod 600 it -- boot refused (R3-1)",
            meta.permissions().mode() & 0o777
        ));
    }
    let raw = std::fs::read(path).map_err(|e| format!("anchor key unreadable: {e}"))?;
    let text = String::from_utf8_lossy(&raw).trim().to_string();
    let key = hex_decode(&text).unwrap_or_else(|| raw.clone());
    let key: Vec<u8> = if hex_decode(&text).is_some() {
        key
    } else {
        text.into_bytes()
    };
    if key.len() < 32 {
        return Err(format!(
            "anchor key in {path:?} is shorter than 32 bytes; boot refused (R3-1)"
        ));
    }
    Ok(key)
}

fn generate_anchor_key(path: &Path) -> VResult<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create anchor key directory: {e}"))?;
    }
    let key = hex_decode(&random_hex(32)).unwrap_or_default();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            format!(
                "cannot create anchor key file {path:?} ({e}); set UAOXXX_ANCHOR_KEY_FILE to a writable path OUTSIDE the state directory -- boot refused (R3-1)"
            )
        })?;
    file.write_all(format!("{}\n", hex_encode(&key)).as_bytes())
        .map_err(|e| format!("cannot write anchor key: {e}"))?;
    Ok(key)
}

impl Kernel {
    pub fn boot(
        cfg: Config,
        state_dir: Option<&Path>,
        anchor_key_file: Option<&Path>,
        lock_report: Option<LockReport>,
        kernel_lock_skipped: bool,
    ) -> VResult<Kernel> {
        let (identity_mode, registrars, identity_threshold, identity_revoked_keys) =
            resolve_identity_config(&cfg)?;
        let mut policy = PolicyEngine::new(cfg.known_operations.iter().cloned().collect())?;
        policy.denied_operations = cfg.denied_operations.iter().cloned().collect();
        policy.set_tightenings(cfg.tightenings.clone());
        policy.set_relaxations(cfg.relaxations.clone());
        policy.validate()?;
        let mut kernel = Kernel {
            deployment_id: cfg.deployment_id.clone(),
            identity_mode,
            registrars,
            identity_threshold,
            identity_revoked_keys,
            admin_principal_id: None,
            principals: HashMap::new(),
            attested_human_ids: HashMap::new(),
            attested_by: HashMap::new(),
            authorities: HashMap::new(),
            revoked_authorities: HashSet::new(),
            revoked_principals: HashSet::new(),
            revoked_keys: HashSet::new(),
            revocation_epoch: 1,
            policy,
            approvals: ApprovalStore::new(cfg.approval_ttl_seconds, 10_000)?,
            audit: AuditChain::new(),
            capabilities: HashMap::new(),
            context: cfg.context.clone(),
            usage: HashMap::new(),
            consumed_fingerprints: HashSet::new(),
            consumed_idempotency: HashMap::new(),
            consumed_nonces: HashMap::new(),
            consumed_grant_nonces: HashSet::new(),
            consumed_maturation_nonces: HashSet::new(),
            consumed_ceremony_nonces: HashSet::new(),
            read_only: cfg.read_only,
            kernel_lock_skipped,
            lock_report,
            journal: None,
            pending: Vec::new(),
            counter: 0,
        };

        let mut restored = false;
        if let Some(dir) = state_dir {
            kernel.open_journal(dir, anchor_key_file)?;
            restored = !kernel.audit.entries.is_empty()
                || kernel.admin_principal_id.is_some();
        }
        if kernel.deployment_id.is_none() {
            if let Some(admin) = &cfg.genesis_admin {
                if let Some(key) = &admin.public_key_ed25519 {
                    kernel.deployment_id = Some(derive_deployment_id(key));
                }
            }
        }
        // Seed internal capabilities for known operations (P-05):
        // R2/R3 proposed only, R0/R1 activated with restricted scope.
        // Seeding is config-derived and idempotent across restarts;
        // matured state from the journal wins.
        let known: Vec<String> = kernel.policy.known_operations.iter().cloned().collect();
        for op in known {
            if let Some(floor) = kernel.policy.operation_min_risk.get(&op).cloned() {
                let cap_id = format!("internal:{op}");
                if !kernel.capabilities.contains_key(&cap_id) {
                    let capability = Capability::new(
                        &cap_id,
                        &op,
                        &floor,
                        vec![format!("internal:{op}")],
                        "kernel-shipped internal capability",
                    )?;
                    let high = crate::categories::risk_level(&floor).unwrap_or(0) >= 2;
                    let stage = if high { "proposed" } else { "activated" };
                    let system = Principal::new("kernel-internal", "service", None, None)?;
                    kernel.capabilities.insert(
                        cap_id,
                        CapabilityItem {
                            capability,
                            discoverer: system,
                            stage: stage.to_string(),
                            approver_human_id: None,
                            internal: true,
                        },
                    );
                }
            }
        }
        if !kernel.read_only {
            let detail = Value::obj(vec![
                ("abi", Value::s(crate::lock::KERNEL_ABI)),
                (
                    "deployment_id",
                    opt_str(kernel.deployment_id.as_deref()),
                ),
                ("read_only", Value::Bool(kernel.read_only)),
                ("durable_state", Value::Bool(state_dir.is_some())),
                ("restored_security_state", Value::Bool(restored)),
                (
                    "kernel_lock_verified",
                    Value::Bool(kernel.lock_report.is_some()),
                ),
                (
                    "kernel_lock_skipped",
                    Value::Bool(kernel.kernel_lock_skipped),
                ),
                ("identity_mode", Value::s(&kernel.identity_mode)),
                ("model_mode", Value::s("rules")),
                ("adapter_execution", Value::s("external")),
            ]);
            kernel.audit_append("kernel_boot", "kernel", detail)?;
        }
        if let Some(admin) = cfg.genesis_admin.clone() {
            kernel.register_genesis(admin)?;
        }
        kernel.flush()?;
        Ok(kernel)
    }

    fn open_journal(
        &mut self,
        dir: &Path,
        anchor_key_file: Option<&Path>,
    ) -> VResult<()> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create state directory: {e}"))?;
        let journal_path = dir.join("journal.jsonl");
        let anchor_path = dir.join("anchor.json");
        let existing = journal_path.exists()
            && std::fs::metadata(&journal_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
        // Anchor key must live OUTSIDE the state directory (R3-1/R4-2).
        let key_file: PathBuf = match anchor_key_file {
            Some(p) => p.to_path_buf(),
            None => {
                return Err(
                    "durable state requires an anchor key file outside the state directory (UAOXXX_ANCHOR_KEY_FILE); boot refused (R3-1)"
                        .into(),
                )
            }
        };
        let dir_real = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let key_parent_real = key_file
            .parent()
            .and_then(|p| std::fs::canonicalize(p).ok())
            .unwrap_or_default();
        if key_parent_real.starts_with(&dir_real) {
            return Err(
                "anchor key file resolves inside the state directory; the key must live OUTSIDE it (realpath containment, R4-2) or a state-dir writer can read it and forge the anchor"
                    .into(),
            );
        }
        let anchor_key = if key_file.exists() {
            load_anchor_key(&key_file)?
        } else if existing || anchor_path.exists() || self.read_only {
            return Err(
                "anchor key file missing for an existing persisted deployment; boot refused (R3-1) -- refusing to generate a new key and silently re-anchor possibly-tampered state"
                    .into(),
            );
        } else {
            generate_anchor_key(&key_file)?
        };

        // Replay journal, verifying its hash chain.
        let mut heads: Vec<String> = vec![GENESIS.to_string()];
        let mut audit_heads: Vec<String> = vec![GENESIS.to_string()];
        let mut length: u64 = 0;
        let mut head = GENESIS.to_string();
        if existing {
            let text = std::fs::read_to_string(&journal_path)
                .map_err(|e| format!("journal unreadable: {e}"))?;
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let record = parse(line.as_bytes())
                    .map_err(|e| format!("journal record not JSON: {}", e.0))?;
                let seq = match record.get("seq") {
                    Some(Value::Int(i)) => *i,
                    _ => return Err("journal record seq malformed; boot refused".into()),
                };
                if seq != length as i64 {
                    return Err("journal sequence gap; boot refused (rollback?)".into());
                }
                if record.get("prev").and_then(Value::as_str) != Some(head.as_str()) {
                    return Err("journal prev_hash break; boot refused".into());
                }
                let body = Value::obj(vec![
                    ("seq", Value::Int(seq)),
                    ("prev", Value::s(&head)),
                    (
                        "kind",
                        record.get("kind").cloned().unwrap_or(Value::Null),
                    ),
                    (
                        "data",
                        record.get("data").cloned().unwrap_or(Value::Null),
                    ),
                ]);
                let computed =
                    sha256_hex(&canonical_json(&body).map_err(|e| e.0)?);
                if record.get("hash").and_then(Value::as_str) != Some(computed.as_str()) {
                    return Err("journal hash mismatch; boot refused".into());
                }
                head = computed;
                length += 1;
                heads.push(head.clone());
                match record.get("kind").and_then(Value::as_str) {
                    Some("audit") => {
                        let entry = AuditEntry::from_value(
                            record.get("data").ok_or("journal audit data missing")?,
                        )?;
                        audit_heads.push(entry.entry_hash.clone());
                        self.audit.entries.push(entry);
                    }
                    Some("event") => {
                        let event =
                            record.get("data").ok_or("journal event data missing")?;
                        self.apply_event(event)?;
                    }
                    _ => return Err("journal record kind unknown; boot refused".into()),
                }
            }
            let (ok, why) = self.audit.verify(None, None);
            if !ok {
                return Err(format!(
                    "audit chain verification failed at boot: {why}; boot refused"
                ));
            }
        }
        // Anchor must exist for existing state and be a prefix of
        // both chains (a crash between journal sync and anchor write
        // leaves the anchor behind, never ahead).
        if existing {
            let anchor_raw = std::fs::read(&anchor_path).map_err(|_| {
                "anchor snapshot missing for existing persisted state; boot refused (rollback/truncation cannot be excluded, R3-1)"
                    .to_string()
            })?;
            let anchor = parse(&anchor_raw)
                .map_err(|e| format!("anchor snapshot malformed: {}", e.0))?;
            anchor_verify_auth(&anchor, Some(&anchor_key))?;
            let (ok, why) = anchor_verify_against(&anchor, &self.audit);
            if !ok {
                return Err(format!("anchor verification failed at boot: {why}"));
            }
            let anchor_journal_length = match anchor.get("journal_length") {
                Some(Value::Int(i)) if *i >= 0 => *i as usize,
                _ => {
                    return Err(
                        "anchor journal_length malformed; boot refused".into()
                    )
                }
            };
            if anchor_journal_length > length as usize {
                return Err(
                    "anchor is ahead of the journal (state rolled back/truncated); boot refused"
                        .into(),
                );
            }
            if anchor.get("journal_head").and_then(Value::as_str)
                != heads.get(anchor_journal_length).map(|s| s.as_str())
            {
                return Err(
                    "anchor journal head mismatch (state replacement/rollback); boot refused"
                        .into(),
                );
            }
            if let Some(dep) = anchor.get("deployment_id").and_then(Value::as_str) {
                if self.deployment_id.is_none() {
                    self.deployment_id = Some(dep.to_string());
                }
            }
            let _ = audit_heads;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&journal_path)
            .map_err(|e| format!("cannot open journal: {e}"))?;
        self.journal = Some(Journal {
            dir: dir.to_path_buf(),
            anchor_key,
            file,
            length,
            head,
        });
        Ok(())
    }

    fn apply_event(&mut self, event: &Value) -> VResult<()> {
        let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "principal_registered" => {
                let principal = Principal::from_value(
                    event.get("principal").ok_or("event principal missing")?,
                )?;
                if event.get("admin").and_then(Value::as_bool) == Some(true) {
                    self.admin_principal_id = Some(principal.principal_id.clone());
                }
                if let Some(attested_by) =
                    event.get("attested_by").and_then(Value::as_str)
                {
                    if let Some(human) = &principal.human_identity_id {
                        self.attested_human_ids
                            .insert(principal.principal_id.clone(), human.clone());
                        self.attested_by
                            .insert(principal.principal_id.clone(), attested_by.to_string());
                    }
                }
                self.principals
                    .insert(principal.principal_id.clone(), principal);
            }
            "authority_registered" => {
                let authority = Authority::from_value(
                    event.get("authority").ok_or("event authority missing")?,
                )?;
                self.authorities
                    .insert(authority.authority_id.clone(), authority);
            }
            "approval_created" => {
                let approval = Approval::from_value(
                    event.get("approval").ok_or("event approval missing")?,
                )?;
                self.approvals.insert_restored(approval);
            }
            "approval_used" => {
                if let Some(id) = event.get("approval_id").and_then(Value::as_str) {
                    self.approvals.mark_used(id);
                }
            }
            "reserve" => {
                if let Some(fp) = event.get("fingerprint").and_then(Value::as_str) {
                    self.consumed_fingerprints.insert(fp.to_string());
                }
                if let (Some(key), Some(fp)) = (
                    event.get("idempotency_key").and_then(Value::as_str),
                    event.get("fingerprint").and_then(Value::as_str),
                ) {
                    self.consumed_idempotency
                        .insert(key.to_string(), fp.to_string());
                }
                if let Some(charges) = event.get("charges").and_then(Value::as_arr) {
                    for charge in charges {
                        if let (Some(id), Some(cost)) = (
                            charge.get("authority_id").and_then(Value::as_str),
                            charge.get("cost").and_then(Value::as_f64),
                        ) {
                            let usage = self.usage.entry(id.to_string()).or_insert((0, 0.0));
                            usage.0 += 1;
                            usage.1 += cost;
                        }
                    }
                }
            }
            "nonce_consumed" => {
                if let (Some(p), Some(n), Some(retain)) = (
                    event.get("principal_id").and_then(Value::as_str),
                    event.get("nonce").and_then(Value::as_str),
                    event.get("retain_until").and_then(Value::as_f64),
                ) {
                    self.consumed_nonces
                        .insert((p.to_string(), n.to_string()), retain);
                }
            }
            "grant_nonce" => {
                if let Some(n) = event.get("nonce").and_then(Value::as_str) {
                    self.consumed_grant_nonces.insert(n.to_string());
                }
            }
            "maturation_nonce" => {
                if let Some(n) = event.get("nonce").and_then(Value::as_str) {
                    self.consumed_maturation_nonces.insert(n.to_string());
                }
            }
            "ceremony_nonce" => {
                if let Some(n) = event.get("nonce").and_then(Value::as_str) {
                    self.consumed_ceremony_nonces.insert(n.to_string());
                }
            }
            "revoked" => {
                let target = event
                    .get("target_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                match event.get("kind").and_then(Value::as_str) {
                    Some("authority") => {
                        self.revoked_authorities.insert(target);
                    }
                    Some("principal") => {
                        if let Some(p) = self.principals.get(&target) {
                            if let Some(key) = &p.public_key_ed25519 {
                                self.revoked_keys.insert(key.clone());
                            }
                        }
                        self.revoked_principals.insert(target);
                    }
                    _ => {}
                }
                if let Some(Value::Int(epoch)) = event.get("revocation_epoch") {
                    self.revocation_epoch = *epoch;
                }
            }
            "registrar_revoked" => {
                if let Some(key) = event.get("public_key_hex").and_then(Value::as_str) {
                    self.identity_revoked_keys.insert(key.to_lowercase());
                }
                if let Some(Value::Int(epoch)) = event.get("revocation_epoch") {
                    self.revocation_epoch = *epoch;
                }
            }
            "capability" => {
                let capability = Capability::from_value(
                    event.get("capability").ok_or("event capability missing")?,
                )?;
                let discoverer = Principal::from_value(
                    event.get("discoverer").ok_or("event discoverer missing")?,
                )?;
                let stage = event
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or("discovered")
                    .to_string();
                if !STAGES.contains(&stage.as_str()) {
                    return Err(format!("stored inbox stage {stage:?} invalid (fail closed)"));
                }
                self.capabilities.insert(
                    capability.capability_id.clone(),
                    CapabilityItem {
                        capability,
                        discoverer,
                        stage,
                        approver_human_id: event
                            .get("approver_human_id")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        internal: event
                            .get("internal")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    },
                );
            }
            _ => return Err(format!("unknown journal event type {kind:?}; boot refused")),
        }
        Ok(())
    }

    fn record_event(&mut self, event: Value) {
        self.pending.push(Value::obj(vec![
            ("kind", Value::s("event")),
            ("data", event),
        ]));
    }

    pub fn audit_append(
        &mut self,
        event: &str,
        actor: &str,
        detail: Value,
    ) -> VResult<AuditEntry> {
        let entry = self.audit.append(event, actor, detail, now_secs())?;
        self.pending.push(Value::obj(vec![
            ("kind", Value::s("audit")),
            ("data", entry.to_value()),
        ]));
        Ok(entry)
    }

    /// Make pending audit/event records durable before the caller
    /// sees the result: one journal append + fdatasync, then the
    /// HMAC anchor overwrite + fdatasync. In-memory mode is a no-op
    /// and is declared as non-durable in status.
    pub fn flush(&mut self) -> VResult<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let Some(journal) = &mut self.journal else {
            self.pending.clear();
            return Ok(());
        };
        let mut text = String::new();
        for record in self.pending.drain(..) {
            let kind = record.get("kind").cloned().unwrap_or(Value::Null);
            let data = record.get("data").cloned().unwrap_or(Value::Null);
            let body = Value::obj(vec![
                ("seq", Value::Int(journal.length as i64)),
                ("prev", Value::s(&journal.head)),
                ("kind", kind.clone()),
                ("data", data.clone()),
            ]);
            let hash = sha256_hex(&canonical_json(&body).map_err(|e| e.0)?);
            let line = Value::obj(vec![
                ("seq", Value::Int(journal.length as i64)),
                ("prev", Value::s(&journal.head)),
                ("kind", kind),
                ("data", data),
                ("hash", Value::s(&hash)),
            ]);
            text.push_str(&line.to_wire());
            text.push('\n');
            journal.head = hash;
            journal.length += 1;
        }
        journal
            .file
            .write_all(text.as_bytes())
            .map_err(|e| format!("journal write failed: {e}"))?;
        journal
            .file
            .sync_data()
            .map_err(|e| format!("journal sync failed: {e}"))?;
        // Anchor after journal: anchor never ahead of durable state.
        let snapshot = Value::obj(vec![
            ("length", Value::Int(self.audit.entries.len() as i64)),
            ("head_hash", Value::s(&self.audit.head_hash())),
            ("anchored_at", Value::Float(now_secs())),
            ("journal_length", Value::Int(journal.length as i64)),
            ("journal_head", Value::s(&journal.head)),
            ("state_sha256", Value::s(&journal.head)),
            (
                "deployment_id",
                opt_str(self.deployment_id.as_deref()),
            ),
        ]);
        let signed = anchor_sign(&snapshot, Some(&journal.anchor_key))?;
        let anchor_path = journal.dir.join("anchor.json");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut anchor_file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&anchor_path)
                .map_err(|e| format!("anchor write failed: {e}"))?;
            anchor_file
                .write_all(signed.to_wire().as_bytes())
                .map_err(|e| format!("anchor write failed: {e}"))?;
            anchor_file
                .sync_data()
                .map_err(|e| format!("anchor sync failed: {e}"))?;
        }
        Ok(())
    }

    fn next_id(&mut self, purpose: &str) -> String {
        self.counter += 1;
        let seed = format!(
            "{purpose}:{}:{}:{}",
            self.counter,
            now_secs(),
            random_hex(16)
        );
        sha256_hex(seed.as_bytes())[..32].to_string()
    }

    fn require_writer(&self, what: &str) -> VResult<()> {
        if self.read_only {
            return Err(format!(
                "read-only kernel refuses {what} (N-R1: status diagnostics never mutate state)"
            ));
        }
        Ok(())
    }

    fn admin(&self) -> Option<&Principal> {
        self.admin_principal_id
            .as_ref()
            .and_then(|id| self.principals.get(id))
    }

    fn verify_admin_signature(
        &self,
        message: &[u8],
        legacy_message: Option<&[u8]>,
        signature_hex: Option<&str>,
        what: &str,
    ) -> VResult<()> {
        let Some(admin) = self.admin() else {
            return Err(format!(
                "no genesis admin enrolled; cannot {what} (fail closed)"
            ));
        };
        let Some(key) = &admin.public_key_ed25519 else {
            return Err("genesis admin has no registered key (fail closed)".into());
        };
        let Some(sig) = signature_hex else {
            return Err(format!(
                "admin signature required to {what} (N-02); unsigned request refused"
            ));
        };
        if verify_ed25519(key, message, sig) {
            return Ok(());
        }
        if let Some(legacy) = legacy_message {
            if legacy != message && verify_ed25519(key, legacy, sig) {
                return Ok(());
            }
        }
        Err(format!("admin signature invalid for {what} (N-02)"))
    }
}

// ------------------------------------------------------------ registry

impl Kernel {
    fn validate_authority_caps(&self, authority: &Authority) -> VResult<()> {
        if authority.budget > MAX_GRANT_BUDGET {
            return Err(format!(
                "authority budget above cap {MAX_GRANT_BUDGET} (L-07/R7 M-01)"
            ));
        }
        if !(0..=MAX_GRANT_DEPTH).contains(&authority.max_depth) {
            return Err(format!(
                "authority max_depth must be an integer in [0, {MAX_GRANT_DEPTH}] (L-07/R7 M-01)"
            ));
        }
        if !(1..=MAX_GRANT_CALLS).contains(&authority.max_calls) {
            return Err(format!(
                "authority max_calls must be an integer in [1, {MAX_GRANT_CALLS}] (L-07/R7 M-01)"
            ));
        }
        let now = now_secs();
        if authority.expires_at <= now {
            return Err(
                "authority expires_at is in the past; refusing to register an already-expired authority (L-06/R7 M-01)"
                    .into(),
            );
        }
        if authority.expires_at > now + MAX_SIGNATURE_TTL_SECONDS {
            return Err(
                "authority expires_at beyond the 7-day signature expiry cap (R-05/R7 M-01); re-grant instead of registering far-future authority"
                    .into(),
            );
        }
        Ok(())
    }

    fn register_authority_unchecked(
        &mut self,
        authority: Authority,
        source: &str,
        nonce: Option<&str>,
        signature_hex: Option<&str>,
    ) -> VResult<Authority> {
        self.validate_authority_caps(&authority)?;
        if self.revoked_authorities.contains(&authority.authority_id) {
            return Err("authority is revoked; re-registration refused (R7 M-02)".into());
        }
        if self.revoked_principals.contains(&authority.principal_id) {
            return Err("principal is revoked; authority registration refused (R7 M-02)".into());
        }
        if !self.principals.contains_key(&authority.principal_id) {
            return Err("cannot register authority for unregistered principal".into());
        }
        if let Some(existing) = self.authorities.get(&authority.authority_id) {
            if *existing != authority {
                return Err(
                    "authority_id already registered with different fields (refusing silent replacement)"
                        .into(),
                );
            }
            return Ok(existing.clone());
        }
        self.authorities
            .insert(authority.authority_id.clone(), authority.clone());
        self.record_event(Value::obj(vec![
            ("type", Value::s("authority_registered")),
            ("authority", authority.to_value()),
        ]));
        let mut detail = vec![
            ("authority_id", Value::s(&authority.authority_id)),
            ("principal_id", Value::s(&authority.principal_id)),
            (
                "operations",
                Value::Arr(authority.operations.iter().map(|o| Value::s(o)).collect()),
            ),
            (
                "resources",
                Value::Arr(authority.resources.iter().map(|r| Value::s(r)).collect()),
            ),
            ("expires_at", Value::Float(authority.expires_at)),
            ("budget", Value::Float(authority.budget)),
            ("max_calls", Value::Int(authority.max_calls)),
            ("risk_ceiling", Value::s(&authority.risk_ceiling)),
            ("source", Value::s(source)),
        ];
        if let Some(nonce) = nonce {
            detail.push(("grant_nonce", Value::s(nonce)));
        }
        if let Some(sig) = signature_hex {
            let digest = match hex_decode(sig) {
                Some(raw) => sha256_hex(&raw),
                None => sha256_hex(sig.as_bytes()),
            };
            detail.push(("signature_sha256", Value::s(&digest)));
        }
        let event = if source == "grant" {
            "authority_grant"
        } else {
            "authority_registered"
        };
        let actor = self
            .admin_principal_id
            .clone()
            .unwrap_or_else(|| "kernel".to_string());
        self.audit_append(event, &actor, Value::obj(detail))?;
        Ok(authority)
    }

    pub fn register_genesis(&mut self, principal: Principal) -> VResult<Principal> {
        self.require_writer("genesis enrollment")?;
        if let Some(admin_id) = &self.admin_principal_id {
            let admin = self.principals.get(admin_id).cloned();
            if let Some(admin) = admin {
                if principal.principal_id == admin.principal_id
                    && principal.public_key_ed25519 == admin.public_key_ed25519
                {
                    return Ok(admin);
                }
            }
            return Err(
                "genesis admin already enrolled for this deployment; a new genesis admin (different key/id) is refused (C-05/N-02)"
                    .into(),
            );
        }
        if principal.public_key_ed25519.is_none() {
            return Err("genesis admin must hold an Ed25519 key (N-02)".into());
        }
        if self.identity_mode != "development" {
            if let Some(key) = &principal.public_key_ed25519 {
                if self.registrars.values().any(|k| k == key) {
                    return Err(
                        "genesis admin key is also a configured identity registrar key; admin and registrars must be separate key holders (S-02 stage 4)"
                            .into(),
                    );
                }
            }
            if principal.human_identity_id.is_some() || principal.kind == "human" {
                return Err(
                    "genesis admin is the service trust root, not a human: in quorum identity mode it carries no human_identity_id and attests no human (S-02); enroll humans by M-of-N ceremony"
                        .into(),
                );
            }
        }
        if self.deployment_id.is_none() {
            if let Some(key) = &principal.public_key_ed25519 {
                self.deployment_id = Some(derive_deployment_id(key));
            }
        }
        self.admin_principal_id = Some(principal.principal_id.clone());
        let attested_by = if principal.human_identity_id.is_some() {
            Some(principal.principal_id.clone())
        } else {
            None
        };
        if let (Some(human), Some(by)) = (&principal.human_identity_id, &attested_by) {
            self.attested_human_ids
                .insert(principal.principal_id.clone(), human.clone());
            self.attested_by
                .insert(principal.principal_id.clone(), by.clone());
        }
        self.principals
            .insert(principal.principal_id.clone(), principal.clone());
        self.record_event(Value::obj(vec![
            ("type", Value::s("principal_registered")),
            ("principal", principal.to_value()),
            ("admin", Value::Bool(true)),
            ("attested_by", opt_str(attested_by.as_deref())),
        ]));
        self.audit_append(
            "genesis_enrollment",
            &principal.principal_id.clone(),
            Value::obj(vec![("principal", principal_dict(&principal))]),
        )?;
        Ok(principal)
    }

    fn verify_identity_ceremony(
        &self,
        principal: &Principal,
        authority: Option<&Authority>,
        ceremony: Option<&Value>,
    ) -> VResult<(String, f64, Vec<String>)> {
        if self.identity_mode == "quorum_unconfigured" {
            return Err(
                "human identity attestation refused: identity registrars are not configured (quorum_unconfigured; no 1-of-1 fallback, S-02). Configure registrars + threshold (M>=3, N>=5, the v3 3-of-5 production floor, N-03)"
                    .into(),
            );
        }
        if self.identity_mode != "quorum" {
            return Err("identity ceremony presented outside quorum mode (S-02)".into());
        }
        let threshold = self.identity_threshold.unwrap_or(0);
        let Some(ceremony) = ceremony.filter(|c| c.as_obj().is_some()) else {
            return Err(format!(
                "human identity attestation requires an M-of-N identity ceremony ({threshold}-of-{} registrar signatures); admin signature alone attests no human (S-02)",
                self.registrars.len()
            ));
        };
        let nonce = ceremony
            .get("nonce")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .ok_or("identity ceremony requires a nonce (S-02)")?
            .to_string();
        let expires_at = ceremony
            .get("expires_at")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite())
            .ok_or("identity ceremony expires_at invalid (S-02)")?;
        let now = now_secs();
        if expires_at <= now {
            return Err("identity ceremony expired (S-02)".into());
        }
        if expires_at > now + MAX_SIGNATURE_TTL_SECONDS {
            return Err("identity ceremony expires beyond the 7-day cap (S-02/R-05)".into());
        }
        let signatures = ceremony
            .get("signatures")
            .and_then(Value::as_arr)
            .filter(|rows| !rows.is_empty())
            .ok_or("identity ceremony requires registrar signatures (S-02)")?;
        let mut seen_humans: HashSet<String> = HashSet::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut signers: Vec<String> = Vec::new();
        for entry in signatures {
            let hid_raw = entry.get("registrar_human_id").and_then(Value::as_str);
            let key_raw = entry.get("public_key_hex").and_then(Value::as_str);
            let sig = entry.get("signature_hex").and_then(Value::as_str);
            let (Some(hid_raw), Some(key_raw), Some(sig)) = (hid_raw, key_raw, sig) else {
                return Err(
                    "identity ceremony signature needs registrar_human_id, public_key_hex and signature_hex (S-02)"
                        .into(),
                );
            };
            if hid_raw.is_empty() || sig.is_empty() {
                return Err(
                    "identity ceremony signature needs registrar_human_id, public_key_hex and signature_hex (S-02)"
                        .into(),
                );
            }
            let hid = normalize_identity_id(hid_raw, "registrar_human_id")?;
            let key = key_raw.to_lowercase();
            if seen_humans.contains(&hid) || seen_keys.contains(&key) {
                return Err(
                    "same human/key signed the identity ceremony twice; one human counts once (S-02)"
                        .into(),
                );
            }
            seen_humans.insert(hid.clone());
            seen_keys.insert(key.clone());
            if Some(&hid) == principal.human_identity_id.as_ref() {
                return Err(
                    "identity ceremony self-attestation refused: a registrar cannot attest their own human identity (S-02)"
                        .into(),
                );
            }
            if let Some(admin) = self.admin() {
                if admin.public_key_ed25519.as_deref() == Some(key.as_str()) {
                    return Err(
                        "identity registrar key is the genesis admin key; admin and registrars must be separate key holders (S-02 stage 4)"
                            .into(),
                    );
                }
            }
            if principal.public_key_ed25519.as_deref() == Some(key.as_str()) {
                return Err(
                    "identity ceremony self-attestation refused: registrar key is the attested principal's own key (S-02 stage 4)"
                        .into(),
                );
            }
            if self.registrars.get(&hid) != Some(&key) {
                return Err(format!(
                    "identity registrar {hid:?} with that key is not in the configured registry (S-02)"
                ));
            }
            if self.identity_revoked_keys.contains(&key)
                || self.revoked_keys.contains(&key)
            {
                return Err(
                    "identity registrar key is revoked; its signature attests nothing (S-02)"
                        .into(),
                );
            }
            let msg = identity_ceremony_signing_message(
                principal,
                authority,
                &hid,
                &nonce,
                expires_at,
                self.deployment_id.as_deref(),
                false,
            )?;
            let legacy_msg = identity_ceremony_signing_message(
                principal,
                authority,
                &hid,
                &nonce,
                expires_at,
                self.deployment_id.as_deref(),
                true,
            )?;
            if !verify_ed25519(&key, &msg, sig)
                && !verify_ed25519(&key, &legacy_msg, sig)
            {
                return Err(format!(
                    "identity ceremony signature by {hid:?} does not verify (S-02)"
                ));
            }
            signers.push(hid);
        }
        if (seen_humans.len() as i64) < threshold {
            return Err(format!(
                "identity ceremony insufficient: {} distinct registrar human(s), threshold is {threshold}-of-{} (S-02)",
                seen_humans.len(),
                self.registrars.len()
            ));
        }
        Ok((nonce, expires_at, signers))
    }

    pub fn register_principal(
        &mut self,
        principal: Principal,
        authority: Option<Authority>,
        enrollment_signature_hex: Option<&str>,
        identity_ceremony: Option<&Value>,
    ) -> VResult<Principal> {
        self.require_writer("enrollment")?;
        if self.revoked_principals.contains(&principal.principal_id) {
            return Err(
                "principal is revoked; re-enrollment under the same principal_id (including with a new key) is refused (R7 M-02)"
                    .into(),
            );
        }
        if let Some(key) = &principal.public_key_ed25519 {
            if self.revoked_keys.contains(key) {
                return Err(
                    "public key is revoked; re-enrollment of the same key under any principal_id is refused (R7 re-verify N-05)"
                        .into(),
                );
            }
            for other in self.principals.values() {
                if other.principal_id != principal.principal_id
                    && other.public_key_ed25519.as_ref() == Some(key)
                {
                    return Err(format!(
                        "public key already registered to principal {:?}; one key cannot enroll as a second principal (separation, stage 4)",
                        other.principal_id
                    ));
                }
            }
        }
        if let Some(authority) = &authority {
            self.validate_authority_caps(authority)?;
            if self.revoked_authorities.contains(&authority.authority_id) {
                return Err("authority is revoked; re-registration refused (R7 M-02)".into());
            }
            if authority.principal_id != principal.principal_id {
                return Err("authority does not belong to principal".into());
            }
        }
        if self.admin_principal_id.is_none() {
            return Err(
                "first registration must be explicit genesis admin; open registration is refused (N-02)"
                    .into(),
            );
        }
        if let Some(existing) = self.principals.get(&principal.principal_id) {
            if *existing != principal {
                return Err(
                    "principal_id already registered with different fields (refusing silent replacement)"
                        .into(),
                );
            }
            if authority.is_none() {
                return Ok(existing.clone());
            }
        }
        if self.identity_mode != "development"
            && matches!(principal.kind.as_str(), "agent" | "machine" | "service")
            && principal.human_identity_id.is_none()
        {
            return Err(format!(
                "{} principal without a human operator (human_identity_id) refused in quorum identity mode: enroll with an operator attested by M-of-N ceremony (S-02 stage 4)",
                principal.kind
            ));
        }
        let msg = enrollment_signing_message(
            &principal,
            authority.as_ref(),
            self.deployment_id.as_deref(),
            false,
        )?;
        let legacy_msg = enrollment_signing_message(
            &principal,
            authority.as_ref(),
            self.deployment_id.as_deref(),
            true,
        )?;
        self.verify_admin_signature(
            &msg,
            Some(&legacy_msg),
            enrollment_signature_hex,
            "enroll a principal",
        )?;
        let mut attested_by: Option<String> = None;
        let mut ceremony_proof: Option<(String, f64, Vec<String>)> = None;
        if principal.human_identity_id.is_some() {
            if principal.kind == "human" {
                for other in self.principals.values() {
                    if other.kind == "human"
                        && other.human_identity_id == principal.human_identity_id
                        && other.principal_id != principal.principal_id
                    {
                        return Err(
                            "human identity already registered under another principal_id; one human, one human principal (S-02)"
                                .into(),
                        );
                    }
                }
            }
            if self.identity_mode == "development" {
                attested_by = self.admin_principal_id.clone();
            } else {
                let proof = self.verify_identity_ceremony(
                    &principal,
                    authority.as_ref(),
                    identity_ceremony,
                )?;
                if self.consumed_ceremony_nonces.contains(&proof.0) {
                    return Err(
                        "identity ceremony nonce already consumed; replay refused (S-02)"
                            .into(),
                    );
                }
                self.consumed_ceremony_nonces.insert(proof.0.clone());
                self.record_event(Value::obj(vec![
                    ("type", Value::s("ceremony_nonce")),
                    ("nonce", Value::s(&proof.0)),
                ]));
                attested_by = Some(format!(
                    "quorum:{}-of-{}",
                    self.identity_threshold.unwrap_or(0),
                    self.registrars.len()
                ));
                ceremony_proof = Some(proof);
            }
        } else if identity_ceremony.is_some() {
            return Err(
                "identity ceremony for a principal with no human_identity_id refused (S-02)"
                    .into(),
            );
        }
        if let (Some(human), Some(by)) = (&principal.human_identity_id, &attested_by) {
            self.attested_human_ids
                .insert(principal.principal_id.clone(), human.clone());
            self.attested_by
                .insert(principal.principal_id.clone(), by.clone());
        }
        self.principals
            .insert(principal.principal_id.clone(), principal.clone());
        self.record_event(Value::obj(vec![
            ("type", Value::s("principal_registered")),
            ("principal", principal.to_value()),
            ("admin", Value::Bool(false)),
            ("attested_by", opt_str(attested_by.as_deref())),
        ]));
        let mut detail = vec![
            ("principal", principal_dict(&principal)),
            ("attested_by", opt_str(attested_by.as_deref())),
        ];
        if let Some((nonce, expires_at, signers)) = ceremony_proof {
            detail.push((
                "outcome_nonce",
                Value::s(&format!("identity:{nonce}")),
            ));
            detail.push((
                "outcome_nonce_retain_until",
                Value::Float(expires_at + 60.0),
            ));
            detail.push((
                "identity_ceremony",
                Value::obj(vec![
                    (
                        "threshold",
                        Value::Int(self.identity_threshold.unwrap_or(0)),
                    ),
                    ("registrars", Value::Int(self.registrars.len() as i64)),
                    (
                        "signers",
                        Value::Arr(signers.iter().map(|s| Value::s(s)).collect()),
                    ),
                ]),
            ));
        }
        let actor = self.admin_principal_id.clone().unwrap_or_default();
        self.audit_append("enrollment", &actor, Value::obj(detail))?;
        if let Some(authority) = authority {
            self.register_authority_unchecked(
                authority,
                "enrollment",
                None,
                enrollment_signature_hex,
            )?;
        }
        Ok(principal)
    }

    pub fn register_authority(
        &mut self,
        authority: Authority,
        admin_signature_hex: Option<&str>,
    ) -> VResult<Authority> {
        self.require_writer("authority registration")?;
        self.validate_authority_caps(&authority)?;
        if self.revoked_authorities.contains(&authority.authority_id) {
            return Err("authority is revoked; re-registration refused (R7 M-02)".into());
        }
        if let Some(existing) = self.authorities.get(&authority.authority_id) {
            if *existing == authority {
                return Ok(existing.clone());
            }
        }
        let msg = authority_signing_message(
            &authority,
            self.deployment_id.as_deref(),
            false,
        )?;
        let legacy_msg = authority_signing_message(
            &authority,
            self.deployment_id.as_deref(),
            true,
        )?;
        self.verify_admin_signature(
            &msg,
            Some(&legacy_msg),
            admin_signature_hex,
            "register an authority",
        )?;
        self.register_authority_unchecked(
            authority,
            "register_authority",
            None,
            admin_signature_hex,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn grant_authority(
        &mut self,
        principal_id: &str,
        operations: Vec<String>,
        resources: Vec<String>,
        budget: f64,
        expires_at: f64,
        max_depth: i64,
        max_calls: i64,
        risk_ceiling: &str,
        authority_id: &str,
        nonce: &str,
        admin_signature_hex: Option<&str>,
    ) -> VResult<Authority> {
        self.require_writer("authority grant")?;
        let principal_id = normalize_identity_id(principal_id, "principal_id")?;
        if !self.principals.contains_key(&principal_id) {
            return Err("cannot grant authority to unregistered principal".into());
        }
        if self.revoked_authorities.contains(authority_id) {
            return Err("authority_id is revoked; grant refused (R7 M-02)".into());
        }
        if !budget.is_finite() || budget < 0.0 {
            return Err("budget must be a finite number >= 0".into());
        }
        if budget > MAX_GRANT_BUDGET {
            return Err(format!("grant budget above cap {MAX_GRANT_BUDGET} (L-07)"));
        }
        if !(0..=MAX_GRANT_DEPTH).contains(&max_depth) {
            return Err(format!(
                "grant max_depth must be an integer in [0, {MAX_GRANT_DEPTH}] (L-07)"
            ));
        }
        if !(1..=MAX_GRANT_CALLS).contains(&max_calls) {
            return Err(format!(
                "grant max_calls must be an integer in [1, {MAX_GRANT_CALLS}] (L-07)"
            ));
        }
        if authority_id.is_empty() || nonce.is_empty() || !expires_at.is_finite() {
            return Err(
                "grant requires authority_id, nonce and absolute expires_at inside the admin signature (P-01)"
                    .into(),
            );
        }
        let now = now_secs();
        if expires_at <= now {
            return Err(
                "grant expires_at is in the past; refusing to mint an already-expired authority (L-06)"
                    .into(),
            );
        }
        if expires_at > now + MAX_SIGNATURE_TTL_SECONDS {
            return Err(
                "grant expires_at beyond the 7-day signature expiry cap (R-05); re-grant instead of signing far-future authority"
                    .into(),
            );
        }
        let msg = grant_signing_message(
            &principal_id,
            &operations,
            &resources,
            budget,
            expires_at,
            max_depth,
            max_calls,
            risk_ceiling,
            authority_id,
            nonce,
            self.deployment_id.as_deref(),
        )?;
        self.verify_admin_signature(&msg, None, admin_signature_hex, "grant an authority")?;
        let sig_hash = admin_signature_hex
            .and_then(hex_decode)
            .map(|raw| sha256_hex(&raw))
            .unwrap_or_default();
        if self.authorities.contains_key(authority_id) {
            let actor = self.admin_principal_id.clone().unwrap_or_default();
            self.audit_append(
                "authority_grant_refused",
                &actor,
                Value::obj(vec![
                    ("authority_id", Value::s(authority_id)),
                    ("grant_nonce", Value::s(nonce)),
                    ("principal_id", Value::s(&principal_id)),
                    ("signature_sha256", Value::s(&sig_hash)),
                    ("why", Value::s("authority_id already registered (P-01)")),
                ]),
            )?;
            let _ = self.flush();
            return Err("authority_id already registered; grant refused (P-01)".into());
        }
        if self.consumed_grant_nonces.contains(nonce) {
            let actor = self.admin_principal_id.clone().unwrap_or_default();
            self.audit_append(
                "authority_grant_refused",
                &actor,
                Value::obj(vec![
                    ("authority_id", Value::s(authority_id)),
                    ("grant_nonce", Value::s(nonce)),
                    ("principal_id", Value::s(&principal_id)),
                    ("signature_sha256", Value::s(&sig_hash)),
                    (
                        "why",
                        Value::s(
                            "grant nonce already consumed; signature replay refused (P-01)",
                        ),
                    ),
                ]),
            )?;
            let _ = self.flush();
            return Err(
                "grant nonce already consumed; grant signature replay refused (P-01)"
                    .into(),
            );
        }
        self.consumed_grant_nonces.insert(nonce.to_string());
        self.record_event(Value::obj(vec![
            ("type", Value::s("grant_nonce")),
            ("nonce", Value::s(nonce)),
        ]));
        let authority = Authority::new(
            authority_id,
            &principal_id,
            operations,
            resources,
            expires_at,
            budget,
            max_depth,
            max_calls,
            risk_ceiling,
        )?;
        self.register_authority_unchecked(
            authority,
            "grant",
            Some(nonce),
            admin_signature_hex,
        )
    }

    pub fn revoke(
        &mut self,
        kind: &str,
        target_id: &str,
        admin_signature_hex: Option<&str>,
    ) -> VResult<Value> {
        self.require_writer("revocation")?;
        let msg =
            revocation_signing_message(kind, target_id, self.deployment_id.as_deref())?;
        self.verify_admin_signature(&msg, None, admin_signature_hex, "revoke")?;
        let target = if kind == "principal" {
            normalize_identity_id(target_id, "principal_id")?
        } else {
            target_id.to_string()
        };
        let already = match kind {
            "authority" => self.revoked_authorities.contains(&target),
            _ => self.revoked_principals.contains(&target),
        };
        match kind {
            "authority" => {
                self.revoked_authorities.insert(target.clone());
            }
            _ => {
                if let Some(p) = self.principals.get(&target) {
                    if let Some(key) = &p.public_key_ed25519 {
                        self.revoked_keys.insert(key.clone());
                    }
                }
                self.revoked_principals.insert(target.clone());
            }
        }
        if !already {
            self.revocation_epoch += 1;
        }
        self.record_event(Value::obj(vec![
            ("type", Value::s("revoked")),
            ("kind", Value::s(kind)),
            ("target_id", Value::s(&target)),
            ("revocation_epoch", Value::Int(self.revocation_epoch)),
        ]));
        let actor = self.admin_principal_id.clone().unwrap_or_default();
        self.audit_append(
            if kind == "authority" {
                "authority_revoked"
            } else {
                "principal_revoked"
            },
            &actor,
            Value::obj(vec![
                ("kind", Value::s(kind)),
                ("target_id", Value::s(&target)),
                ("revocation_epoch", Value::Int(self.revocation_epoch)),
                ("already_revoked", Value::Bool(already)),
            ]),
        )?;
        Ok(Value::obj(vec![
            ("revoked", Value::Bool(true)),
            ("kind", Value::s(kind)),
            ("target_id", Value::s(&target)),
            ("revocation_epoch", Value::Int(self.revocation_epoch)),
        ]))
    }

    pub fn revoke_identity_registrar(
        &mut self,
        public_key_hex: &str,
        admin_signature_hex: Option<&str>,
    ) -> VResult<Value> {
        self.require_writer("registrar revocation")?;
        if public_key_hex.len() != 64 {
            return Err("registrar public_key_hex must be 64 hex (S-02)".into());
        }
        let key = public_key_hex.to_lowercase();
        let msg = canon(
            &Value::obj(vec![
                (
                    "deployment_id",
                    opt_str(self.deployment_id.as_deref()),
                ),
                ("revoke_identity_registrar_key", Value::s(&key)),
            ]),
            false,
        )?;
        self.verify_admin_signature(
            &msg,
            None,
            admin_signature_hex,
            "revoke an identity registrar key",
        )?;
        let already = self.identity_revoked_keys.contains(&key);
        self.identity_revoked_keys.insert(key.clone());
        if !already {
            self.revocation_epoch += 1;
        }
        self.record_event(Value::obj(vec![
            ("type", Value::s("registrar_revoked")),
            ("public_key_hex", Value::s(&key)),
            ("revocation_epoch", Value::Int(self.revocation_epoch)),
        ]));
        let actor = self.admin_principal_id.clone().unwrap_or_default();
        self.audit_append(
            "identity_registrar_key_revoked",
            &actor,
            Value::obj(vec![
                ("public_key_hex", Value::s(&key)),
                ("revocation_epoch", Value::Int(self.revocation_epoch)),
                ("already_revoked", Value::Bool(already)),
            ]),
        )?;
        Ok(Value::obj(vec![
            ("revoked", Value::Bool(true)),
            ("public_key_hex", Value::s(&key)),
            ("revocation_epoch", Value::Int(self.revocation_epoch)),
        ]))
    }
}

// ------------------------------------------------- approvals/capabilities

fn validate_test_evidence(evidence: Option<&Value>) -> VResult<Value> {
    let Some(evidence) = evidence.filter(|e| e.as_obj().is_some()) else {
        return Err(
            "tested stage requires caller test evidence (Q-03); no default passed:True is accepted"
                .into(),
        );
    };
    if evidence.get("passed").and_then(Value::as_bool) != Some(true) {
        return Err("test evidence must record passed=True (Q-03)".into());
    }
    match evidence.get("test_id").and_then(Value::as_str) {
        Some(id) if !id.trim().is_empty() => {}
        _ => return Err("test evidence requires a test_id (Q-03)".into()),
    }
    let digest = evidence
        .get("result_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    if digest.len() != 64
        || !digest
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err("test evidence requires result_sha256 (64 hex) (Q-03)".into());
    }
    if digest.chars().all(|c| c == '0') {
        return Err(
            "test evidence result_sha256 is the zero digest; no test result hashes to it (R-03)"
                .into(),
        );
    }
    if digest.chars().collect::<HashSet<_>>().len() == 1 {
        return Err(
            "test evidence result_sha256 is a trivial repeated-character digest; no test result hashes to it (S-04)"
                .into(),
        );
    }
    let recorded_at = evidence
        .get("recorded_at")
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .ok_or("test evidence requires finite recorded_at (Q-03)")?;
    if recorded_at <= 0.0 {
        return Err(
            "test evidence recorded_at must be a real timestamp, not 0/negative (R-03)"
                .into(),
        );
    }
    let now = now_secs();
    if recorded_at > now + 3600.0 {
        return Err(
            "test evidence recorded_at is implausibly in the future (R-03)".into(),
        );
    }
    if recorded_at < now - 365.0 * 24.0 * 3600.0 {
        return Err(
            "test evidence recorded_at is older than one year; stale evidence does not mature a capability (S-04)"
                .into(),
        );
    }
    Ok(evidence.clone())
}

impl Kernel {
    pub fn approve_effect(
        &mut self,
        effect: &Effect,
        requester_id: &str,
        approver_id: &str,
        signature_hex: Option<&str>,
    ) -> VResult<Approval> {
        self.require_writer("approval")?;
        let requester = self
            .principals
            .get(&normalize_identity_id(requester_id, "principal_id")?)
            .cloned()
            .ok_or("requester is not the registered principal")?;
        let approver = self
            .principals
            .get(&normalize_identity_id(approver_id, "principal_id")?)
            .cloned()
            .ok_or("approver is not the registered principal")?;
        let approval_id = self.next_id("approval");
        let approval = self.approvals.approve(
            effect,
            &requester,
            &approver,
            now_secs(),
            signature_hex,
            None,
            Some(&self.principals),
            Some(&self.attested_human_ids),
            &self.policy.operation_min_risk,
            self.deployment_id.as_deref(),
            approval_id,
        )?;
        self.record_event(Value::obj(vec![
            ("type", Value::s("approval_created")),
            ("approval", approval.to_value()),
        ]));
        self.audit_append(
            "approval_created",
            &approver.principal_id.clone(),
            Value::obj(vec![
                ("approval_id", Value::s(&approval.approval_id)),
                (
                    "effect_fingerprint",
                    Value::s(&approval.effect_fingerprint),
                ),
                ("attribution", Value::s(&approval.attribution)),
                ("effective_risk", Value::s(&approval.effective_risk)),
            ]),
        )?;
        Ok(approval)
    }

    pub fn discover_capability(
        &mut self,
        capability: Capability,
        discoverer_id: &str,
        signature_hex: Option<&str>,
    ) -> VResult<Value> {
        self.require_writer("capability discovery")?;
        let discoverer = self
            .principals
            .get(&normalize_identity_id(discoverer_id, "principal_id")?)
            .cloned()
            .ok_or("discoverer is not the registered principal")?;
        if self.capabilities.contains_key(&capability.capability_id) {
            return Err("capability already in inbox".into());
        }
        let floor = self
            .policy
            .operation_min_risk
            .get(&capability.operation)
            .ok_or("capability operation has no kernel risk floor (fail closed)")?
            .clone();
        if crate::categories::risk_level(&capability.risk).unwrap_or(0)
            < crate::categories::risk_level(&floor).unwrap_or(0)
        {
            return Err("capability risk below operation floor".into());
        }
        let key = discoverer
            .public_key_ed25519
            .as_ref()
            .ok_or("discoverer has no registered key; signed discovery impossible")?;
        let msg = discover_signing_message(
            &capability,
            &discoverer.principal_id,
            self.deployment_id.as_deref(),
        )?;
        let Some(sig) = signature_hex else {
            return Err("discovery signature required".into());
        };
        if !verify_ed25519(key, &msg, sig) {
            return Err("discovery signature invalid".into());
        }
        let item = CapabilityItem {
            capability: capability.clone(),
            discoverer: discoverer.clone(),
            stage: "discovered".to_string(),
            approver_human_id: None,
            internal: false,
        };
        self.capabilities
            .insert(capability.capability_id.clone(), item);
        self.record_event(Value::obj(vec![
            ("type", Value::s("capability")),
            ("capability", capability.to_value()),
            ("discoverer", discoverer.to_value()),
            ("stage", Value::s("discovered")),
            ("approver_human_id", Value::Null),
            ("internal", Value::Bool(false)),
        ]));
        self.audit_append(
            "capability_discovered",
            &discoverer.principal_id.clone(),
            Value::obj(vec![
                ("capability_id", Value::s(&capability.capability_id)),
                ("operation", Value::s(&capability.operation)),
            ]),
        )?;
        Ok(Value::obj(vec![
            ("capability_id", Value::s(&capability.capability_id)),
            ("stage", Value::s("discovered")),
        ]))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mature_capability(
        &mut self,
        capability_id: &str,
        approver_id: &str,
        resources: Option<Vec<String>>,
        test_evidence: Option<&Value>,
        signature_hex: Option<&str>,
        nonce: Option<&str>,
        expires_at: Option<f64>,
    ) -> VResult<Value> {
        self.require_writer("capability maturation")?;
        let Some(item) = self.capabilities.get(capability_id).cloned() else {
            return Err("capability not in inbox (fail closed)".into());
        };
        let approver = self
            .principals
            .get(&normalize_identity_id(approver_id, "principal_id")?)
            .cloned()
            .ok_or("capability approver is not the registered principal")?;
        if Some(&approver.principal_id) == self.admin_principal_id.as_ref() {
            return Err(
                "genesis admin cannot approve capability maturation (P-02/Q-04 role separation)"
                    .into(),
            );
        }
        if approver.kind != "human"
            || approver.human_identity_id.is_none()
            || self.attested_human_ids.get(&approver.principal_id)
                != approver.human_identity_id.as_ref()
        {
            return Err(
                "capability maturation requires an attested human approver (P-05/Q-04)"
                    .into(),
            );
        }
        if let Some(resources) = &resources {
            if resources.iter().any(|r| r == "*") {
                return Err(
                    "capability activation scope '*' refused (P-05); declare the exact resources"
                        .into(),
                );
            }
        }
        let final_resources: Vec<String> = match &resources {
            Some(rows) => {
                let set: BTreeSet<String> = rows.iter().cloned().collect();
                set.into_iter().collect()
            }
            None => item.capability.resources.clone(),
        };
        let mut stages: Vec<String> = Vec::new();
        let mut stage = item.stage.clone();
        while let Some(next) = next_stage(&stage) {
            stage = next.to_string();
            stages.push(stage.clone());
        }
        let Some(key) = approver.public_key_ed25519.clone() else {
            return Err(
                "capability approver has no registered key; signed maturation approval impossible (Q-01)"
                    .into(),
            );
        };
        let (Some(sig), Some(nonce), Some(expires_at)) =
            (signature_hex, nonce, expires_at)
        else {
            return Err(
                "capability maturation requires the approver's Ed25519 signature, nonce and expires_at (Q-01); the public Principal object is not approval"
                    .into(),
            );
        };
        let now = now_secs();
        if expires_at <= now {
            return Err("maturation approval expired (Q-01)".into());
        }
        if expires_at > now + MAX_SIGNATURE_TTL_SECONDS {
            return Err(
                "maturation approval expires beyond the 7-day signature expiry cap (R-05)"
                    .into(),
            );
        }
        let evidence = if stages.iter().any(|s| s == "tested") {
            Some(validate_test_evidence(test_evidence)?)
        } else {
            None
        };
        let msg = maturation_signing_message(
            capability_id,
            &item.capability.operation,
            &final_resources,
            &stages,
            &approver.principal_id,
            nonce,
            expires_at,
            self.deployment_id.as_deref(),
            evidence.as_ref(),
        )?;
        if !verify_ed25519(&key, &msg, sig) {
            let _ = self.audit_append(
                "capability_maturation_refused",
                "unauthenticated",
                Value::obj(vec![
                    ("capability_id", Value::s(capability_id)),
                    ("operation", Value::s(&item.capability.operation)),
                    (
                        "claimed_approver_id",
                        Value::s(&approver.principal_id),
                    ),
                    ("authenticated", Value::Bool(false)),
                    ("why", Value::s("maturation signature invalid for approver (Q-01)")),
                ]),
            );
            let _ = self.flush();
            return Err("maturation signature invalid for approver (Q-01)".into());
        }
        if stages.iter().any(|s| s == "approved")
            && item.discoverer.human_identity_id.is_some()
            && approver.human_identity_id == item.discoverer.human_identity_id
        {
            return Err("approver must be a different human than discoverer".into());
        }
        if self.consumed_maturation_nonces.contains(nonce) {
            return Err(
                "maturation nonce already consumed; signature replay refused (Q-01)"
                    .into(),
            );
        }
        // Apply: re-scope + walk to activated (pre-validated above).
        let mut updated = item.clone();
        updated.capability.resources = final_resources;
        updated.stage = "activated".to_string();
        updated.approver_human_id = approver.human_identity_id.clone();
        self.capabilities
            .insert(capability_id.to_string(), updated.clone());
        self.consumed_maturation_nonces.insert(nonce.to_string());
        self.record_event(Value::obj(vec![
            ("type", Value::s("maturation_nonce")),
            ("nonce", Value::s(nonce)),
        ]));
        self.record_event(Value::obj(vec![
            ("type", Value::s("capability")),
            ("capability", updated.capability.to_value()),
            ("discoverer", updated.discoverer.to_value()),
            ("stage", Value::s("activated")),
            (
                "approver_human_id",
                opt_str(updated.approver_human_id.as_deref()),
            ),
            ("internal", Value::Bool(updated.internal)),
        ]));
        let sig_hash = hex_decode(sig)
            .map(|raw| sha256_hex(&raw))
            .unwrap_or_default();
        self.audit_append(
            "capability_matured",
            &approver.principal_id.clone(),
            Value::obj(vec![
                ("capability_id", Value::s(capability_id)),
                ("operation", Value::s(&updated.capability.operation)),
                (
                    "resources",
                    Value::Arr(
                        updated
                            .capability
                            .resources
                            .iter()
                            .map(|r| Value::s(r))
                            .collect(),
                    ),
                ),
                (
                    "stages",
                    Value::Arr(stages.iter().map(|s| Value::s(s)).collect()),
                ),
                (
                    "approver_human_id",
                    opt_str(approver.human_identity_id.as_deref()),
                ),
                ("maturation_nonce", Value::s(nonce)),
                ("signature_sha256", Value::s(&sig_hash)),
                (
                    "test_evidence",
                    evidence.unwrap_or(Value::Null),
                ),
            ]),
        )?;
        Ok(Value::obj(vec![
            ("capability_id", Value::s(capability_id)),
            ("stage", Value::s("activated")),
            (
                "resources",
                Value::Arr(
                    updated
                        .capability
                        .resources
                        .iter()
                        .map(|r| Value::s(r))
                        .collect(),
                ),
            ),
        ]))
    }
}

// ------------------------------------------------------------ gateway submit

fn effect_from_value(
    e: &Value,
    principal_id: &str,
) -> Result<Effect, String> {
    let effect_id = e
        .get("effect_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("effect_id required")?;
    let operation = e
        .get("operation")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("operation required")?;
    let resource = match e.get("resource") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => return Err("resource must be a string or null".into()),
    };
    let parameters = e
        .get("parameters")
        .cloned()
        .unwrap_or_else(|| Value::obj(vec![]));
    if parameters.as_obj().is_none() {
        return Err("parameters must be an object".into());
    }
    let risk = e.get("risk").and_then(Value::as_str).unwrap_or("R1");
    if crate::categories::risk_level(risk).is_none() {
        return Err("unknown risk".into());
    }
    let idempotency_key = e
        .get("idempotency_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("idempotency_key required")?;
    let cost_value = e.get("cost").cloned().unwrap_or(Value::Int(0));
    let cost = cost_value
        .as_f64()
        .filter(|c| c.is_finite() && *c >= 0.0)
        .ok_or("cost must be a finite, non-negative number")?;
    let capability_id = match e.get("capability_id") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => return Err("capability_id must be a string".into()),
    };
    Effect::new(
        effect_id,
        operation,
        principal_id,
        resource,
        parameters,
        cost,
        risk,
        idempotency_key,
        capability_id,
    )
}

impl Kernel {
    fn deny(
        &mut self,
        step: Value,
        reason: &str,
        effect_id: Option<&str>,
        principal_id: &str,
        authenticated: bool,
        adapter: &str,
        decision_id: &str,
        effective_risk: Option<&str>,
    ) -> Value {
        let mut detail = vec![
            (
                "effect",
                effect_id.map(Value::s).unwrap_or(Value::Null),
            ),
            ("step", step),
            ("why", Value::s(&reason.chars().take(512).collect::<String>())),
            ("decision_id", Value::s(decision_id)),
            ("adapter", Value::s(adapter)),
        ];
        let actor = if authenticated {
            principal_id.to_string()
        } else {
            detail.push((
                "claimed_principal_id",
                Value::s(&principal_id.chars().take(128).collect::<String>()),
            ));
            detail.push(("authenticated", Value::Bool(false)));
            "unauthenticated".to_string()
        };
        let _ = self.audit_append("deny", &actor, Value::obj(detail));
        let _ = self.flush();
        Value::obj(vec![
            ("status", Value::s("denied")),
            ("reason", Value::s(reason)),
            (
                "effect_id",
                effect_id.map(Value::s).unwrap_or(Value::Null),
            ),
            ("output", Value::Null),
            ("decision_id", Value::s(decision_id)),
            (
                "effective_risk",
                effective_risk.map(Value::s).unwrap_or(Value::Null),
            ),
            ("model_proposal", Value::Null),
        ])
    }

    fn select_registered_authority(
        &self,
        principal_id: &str,
        operation: &str,
        resource: Option<&str>,
        risk: &str,
        cost: f64,
    ) -> Option<Authority> {
        let mut candidates: Vec<Authority> = self
            .authorities
            .values()
            .filter(|a| a.principal_id == principal_id)
            .cloned()
            .collect();
        candidates.sort_by(|a, b| a.authority_id.cmp(&b.authority_id));
        for a in &candidates {
            if a.covers(operation, resource, risk, cost, now_secs()).0 {
                return Some(a.clone());
            }
        }
        candidates.into_iter().next()
    }

    fn consume_transport_nonce(
        &mut self,
        principal_id: &str,
        nonce: &str,
        now: f64,
        issued_at: f64,
    ) -> bool {
        let retain_until = issued_at + FRESHNESS_WINDOW_SECONDS + 60.0;
        // Prune expired only; never evict inside the freshness window
        // (Z-22: a nonce inside the window is never dropped, what
        // left the window is refused by freshness, not memory).
        self.consumed_nonces.retain(|_, retain| *retain >= now);
        let key = (principal_id.to_string(), nonce.to_string());
        if self.consumed_nonces.contains_key(&key) {
            return false;
        }
        let per_principal = self
            .consumed_nonces
            .keys()
            .filter(|(p, _)| p == principal_id)
            .count();
        if per_principal >= MAX_NONCES_PER_PRINCIPAL {
            return false;
        }
        if self.consumed_nonces.len() >= MAX_NONCES {
            return false;
        }
        self.consumed_nonces.insert(key, retain_until);
        self.record_event(Value::obj(vec![
            ("type", Value::s("nonce_consumed")),
            ("principal_id", Value::s(principal_id)),
            ("nonce", Value::s(nonce)),
            ("retain_until", Value::Float(retain_until)),
        ]));
        let transport_nonce = format!("ipc:{principal_id}:{nonce}");
        let _ = self.audit_append(
            "ipc_nonce_consumed",
            principal_id,
            Value::obj(vec![
                ("outcome_nonce", Value::s(&transport_nonce)),
                (
                    "outcome_nonce_retain_until",
                    Value::Float(retain_until),
                ),
                ("transport", Value::s("signed_submit")),
            ]),
        );
        true
    }

    /// Signed transport + gateway decision (ipc.SignedSubmitter +
    /// gateway.ToolGateway.submit steps 0-10; adapter dispatch is
    /// external, see module docs).
    pub fn submit_envelope(&mut self, req: &Value) -> Value {
        let decision_id = self.next_id("decision");
        let mut claimed = req
            .get("principal_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let adapter_claimed = req
            .get("adapter")
            .and_then(Value::as_str)
            .unwrap_or("mock")
            .to_string();
        macro_rules! deny {
            ($step:expr, $reason:expr, $effect:expr, $auth:expr) => {
                return self.deny(
                    $step,
                    $reason,
                    $effect,
                    &claimed,
                    $auth,
                    &adapter_claimed,
                    &decision_id,
                    None,
                )
            };
        }
        if req.as_obj().is_none() {
            deny!(Value::s("transport"), "request must be a JSON object", None, false);
        }
        if req.get("v") != Some(&Value::Int(2)) {
            deny!(
                Value::s("transport"),
                "unsupported protocol version",
                None,
                false
            );
        }
        let req_deployment = req.get("deployment_id").and_then(Value::as_str);
        if req_deployment != self.deployment_id.as_deref() {
            deny!(
                Value::s("transport"),
                "deployment_id mismatch: request signed for another deployment (R-01)",
                None,
                false
            );
        }
        let Some(principal_raw) = req.get("principal_id").and_then(Value::as_str) else {
            deny!(
                Value::s("transport"),
                "principal_id must be a non-empty string",
                None,
                false
            );
        };
        if principal_raw.is_empty() {
            deny!(
                Value::s("transport"),
                "principal_id must be a non-empty string",
                None,
                false
            );
        }
        let principal_id = match normalize_identity_id(principal_raw, "principal_id") {
            Ok(id) => id,
            Err(_) => deny!(
                Value::s("transport"),
                "principal_id is not a valid identity id",
                None,
                false
            ),
        };
        // Attribution after authentication uses the canonical id.
        claimed = principal_id.clone();
        let Some(principal) = self.principals.get(&principal_id).cloned() else {
            deny!(
                Value::s("transport"),
                "unknown principal (not registered in kernel)",
                None,
                false
            );
        };
        let Some(principal_key) = principal.public_key_ed25519.clone() else {
            deny!(
                Value::s("transport"),
                "principal has no public key; signed transport refused",
                None,
                false
            );
        };
        // Envelope signature covers every field except itself (I-03).
        // The signed body is verified exactly as presented; the
        // method field, when present, is inside the signature.
        let signature = req.get("signature").and_then(Value::as_str);
        let signed_body = Value::Obj(
            req.as_obj()
                .map(|pairs| {
                    pairs
                        .iter()
                        .filter(|(k, _)| k != "signature")
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
        );
        let body_bytes = match canonical_json(&signed_body) {
            Ok(b) => b,
            Err(_) => deny!(
                Value::s("transport"),
                "malformed request",
                None,
                false
            ),
        };
        match signature {
            Some(sig) if verify_ed25519(&principal_key, &body_bytes, sig) => {}
            _ => deny!(
                Value::s("transport"),
                "bad request signature",
                None,
                false
            ),
        }
        // Authenticated from here; attribution starts now (H-02).
        let adapter = req.get("adapter").and_then(Value::as_str).unwrap_or("mock");
        if adapter.is_empty() {
            deny!(
                Value::s("transport"),
                "adapter must be a non-empty string",
                None,
                true
            );
        }
        let adapter = adapter.to_string();
        let Some(nonce) = req.get("nonce").and_then(Value::as_str).filter(|n| !n.is_empty())
        else {
            deny!(
                Value::s("transport"),
                "nonce required (replay protection)",
                None,
                true
            );
        };
        let nonce = nonce.to_string();
        let Some(issued_at) = req
            .get("issued_at")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite())
        else {
            deny!(
                Value::s("transport"),
                "issued_at must be a finite number",
                None,
                true
            );
        };
        let now = now_secs();
        if (now - issued_at).abs() > FRESHNESS_WINDOW_SECONDS {
            deny!(
                Value::s("transport"),
                "stale request (outside freshness window)",
                None,
                true
            );
        }
        let Some(effect_value) = req.get("effect").filter(|e| e.as_obj().is_some()) else {
            deny!(
                Value::s("transport"),
                "effect must be an object",
                None,
                true
            );
        };
        let effect = match effect_from_value(effect_value, &principal_id) {
            Ok(e) => e,
            Err(why) => {
                let effect_id = effect_value
                    .get("effect_id")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                return self.deny(
                    Value::s("transport"),
                    &why,
                    effect_id.as_deref(),
                    &principal_id,
                    true,
                    &adapter,
                    &decision_id,
                    None,
                );
            }
        };
        let approval_id = match req.get("approval_id") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.clone()),
            _ => deny!(
                Value::s("transport"),
                "approval_id must be a string",
                Some(&effect.effect_id.clone()),
                true
            ),
        };
        let effect_signature = match req.get("effect_signature") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.clone()),
            _ => deny!(
                Value::s("transport"),
                "effect_signature must be a string",
                Some(&effect.effect_id.clone()),
                true
            ),
        };
        if !self.consume_transport_nonce(&principal_id, &nonce, now, issued_at) {
            return self.deny(
                Value::s("transport"),
                "replayed nonce (request already consumed)",
                Some(&effect.effect_id),
                &principal_id,
                true,
                &adapter,
                &decision_id,
                None,
            );
        }
        // Delegation chain parsing (gateway verifies it).
        let mut delegation_chain: Vec<Authority> = Vec::new();
        let mut delegation_signatures: Vec<String> = Vec::new();
        if let Some(raw_chain) = req.get("delegation_chain") {
            let Some(rows) = raw_chain.as_arr().filter(|r| !r.is_empty() && r.len() <= 32)
            else {
                return self.deny(
                    Value::s("transport"),
                    "delegation_chain must be a non-empty list (max 32)",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter,
                    &decision_id,
                    None,
                );
            };
            for row in rows {
                match Authority::from_value(row) {
                    Ok(a) => delegation_chain.push(a),
                    Err(_) => {
                        return self.deny(
                            Value::s("transport"),
                            "malformed delegation_chain",
                            Some(&effect.effect_id),
                            &principal_id,
                            true,
                            &adapter,
                            &decision_id,
                            None,
                        )
                    }
                }
            }
            match req.get("delegation_signatures") {
                Some(Value::Arr(items))
                    if items.iter().all(|i| i.as_str().is_some()) =>
                {
                    delegation_signatures = items
                        .iter()
                        .filter_map(|i| i.as_str().map(str::to_string))
                        .collect();
                }
                _ => {
                    return self.deny(
                        Value::s("transport"),
                        "delegation_signatures must be a list of hex strings",
                        Some(&effect.effect_id),
                        &principal_id,
                        true,
                        &adapter,
                        &decision_id,
                        None,
                    )
                }
            }
        }
        // Optional explicit authority selection (inside the envelope
        // signature): a string names one registered authority of
        // this principal; explicit null presents no authority (the
        // gateway/policy deny path); absent keeps Python IPC
        // selection of a covering registered authority.
        let authority = if !delegation_chain.is_empty() {
            delegation_chain.last().cloned()
        } else if let Some(explicit) = req.get("authority_id") {
            match explicit {
                Value::Null => None,
                Value::Str(id) => self
                    .authorities
                    .get(id)
                    .filter(|a| a.principal_id == principal_id)
                    .cloned(),
                _ => None,
            }
        } else {
            self.select_registered_authority(
                &principal_id,
                &effect.operation,
                effect.resource.as_deref(),
                &effect.risk,
                effect.cost,
            )
        };
        let Some(authority) = authority else {
            return self.deny(
                Value::s("transport"),
                "no authority registered in kernel for principal (fail closed)",
                Some(&effect.effect_id),
                &principal_id,
                true,
                &adapter,
                &decision_id,
                None,
            );
        };
        self.gateway_submit(
            principal,
            authority,
            effect,
            &adapter,
            effect_signature.as_deref(),
            approval_id.as_deref(),
            delegation_chain,
            delegation_signatures,
            &decision_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn gateway_submit(
        &mut self,
        principal: Principal,
        authority: Authority,
        effect: Effect,
        adapter: &str,
        signature_hex: Option<&str>,
        approval_id: Option<&str>,
        delegation_chain: Vec<Authority>,
        delegation_signatures: Vec<String>,
        decision_id: &str,
    ) -> Value {
        let principal_id = principal.principal_id.clone();
        macro_rules! deny {
            ($step:expr, $reason:expr, $auth:expr, $risk:expr) => {
                return self.deny(
                    Value::Int($step),
                    $reason,
                    Some(&effect.effect_id),
                    &principal_id,
                    $auth,
                    adapter,
                    decision_id,
                    $risk,
                )
            };
        }
        if self.read_only {
            deny!(0, "read-only kernel refuses execution (N-R1)", false, None);
        }
        let fingerprint = match effect.request_fingerprint() {
            Ok(fp) => fp,
            Err(e) => deny!(1, &format!("malformed effect: {e}"), false, None),
        };
        // Step 1 — authenticate against the registry.
        let Some(registered) = self.principals.get(&principal_id).cloned() else {
            deny!(1, "principal not registered in kernel", false, None);
        };
        if registered != principal {
            deny!(
                1,
                "presented principal differs from registered principal",
                false,
                None
            );
        }
        if Some(&principal_id) == self.admin_principal_id.as_ref() {
            deny!(
                1,
                "genesis admin is the trust root, not an executor; admin-requested effects refused (P-02)",
                false,
                None
            );
        }
        if effect.principal_id != principal_id {
            deny!(1, "effect principal mismatch", false, None);
        }
        let Some(key) = registered.public_key_ed25519.clone() else {
            deny!(
                1,
                "principal has no registered key; keyless execution refused (N-04)",
                false,
                None
            );
        };
        let msg = match request_signing_message(
            &effect,
            adapter,
            approval_id,
            &delegation_chain,
            &delegation_signatures,
            self.deployment_id.as_deref(),
        ) {
            Ok(m) => m,
            Err(e) => deny!(1, &format!("malformed effect: {e}"), false, None),
        };
        match signature_hex {
            Some(sig) if verify_ed25519(&key, &msg, sig) => {}
            _ => deny!(1, "signature verification failed", false, None),
        }
        // Step 2 — authority provenance.
        let mut usage_authorities: Vec<Authority> = Vec::new();
        let mut authority = authority;
        if !delegation_chain.is_empty() {
            if delegation_chain.last() != Some(&authority) {
                deny!(
                    2,
                    "presented authority is not the delegation chain head",
                    true,
                    None
                );
            }
            let root = self.authorities.get(&delegation_chain[0].authority_id).cloned();
            match root {
                Some(root) if root == delegation_chain[0] => {
                    if delegation_chain
                        .last()
                        .map(|a| a.principal_id.as_str())
                        != Some(principal_id.as_str())
                    {
                        deny!(
                            2,
                            "delegation beneficiary is not the requester",
                            true,
                            None
                        );
                    }
                    let (ok, why) = verify_signed_chain(
                        &delegation_chain,
                        Some(&delegation_signatures),
                        &self.principals,
                        Some(&root),
                        self.deployment_id.as_deref(),
                    );
                    if !ok {
                        deny!(2, &why, true, None);
                    }
                }
                _ => deny!(
                    2,
                    "delegation chain root is not a registered authority",
                    true,
                    None
                ),
            }
            usage_authorities = delegation_chain.clone();
        } else {
            match self.authorities.get(&authority.authority_id).cloned() {
                Some(registered_auth) if registered_auth == authority => {
                    authority = registered_auth;
                }
                Some(_) => deny!(
                    2,
                    "presented authority differs from registered authority",
                    true,
                    None
                ),
                None => deny!(2, "authority not registered in kernel", true, None),
            }
            usage_authorities = vec![authority.clone()];
        }
        for link in &usage_authorities {
            if self.revoked_authorities.contains(&link.authority_id) {
                deny!(
                    2,
                    "authority revoked (delegation chain link revoked; R7 N-01)",
                    true,
                    None
                );
            }
        }
        if self.revoked_principals.contains(&principal_id) {
            deny!(2, "principal revoked (R7 M-02)", true, None);
        }
        // Step 3 — replay precheck.
        if self.consumed_fingerprints.contains(&fingerprint)
            || self
                .consumed_idempotency
                .contains_key(&effect.idempotency_key)
        {
            deny!(
                3,
                "replay rejected: request fingerprint already consumed",
                true,
                None
            );
        }
        // Step 4 — context pack and adapter existence.
        if !self.context.operations.contains(&effect.operation) {
            deny!(
                4,
                &format!(
                    "operation {:?} not in context pack {:?} (fail closed)",
                    effect.operation, self.context.name
                ),
                true,
                None
            );
        }
        let mut adapter_name = adapter.to_string();
        if adapter_name == "auto" {
            adapter_name = self
                .context
                .adapters
                .first()
                .cloned()
                .unwrap_or_else(|| "auto".to_string());
        }
        if !self.context.adapters.contains(&adapter_name) {
            deny!(
                4,
                &format!(
                    "adapter {:?} not in context pack {:?} (fail closed)",
                    adapter_name, self.context.name
                ),
                true,
                None
            );
        }
        // Step 5 — capability inbox, mandatory.
        let covers = |item: &CapabilityItem| -> bool {
            if item.stage != "activated" {
                return false;
            }
            if item.capability.operation != effect.operation {
                return false;
            }
            match &effect.resource {
                None => item
                    .capability
                    .resources
                    .contains(&format!("internal:{}", effect.operation)),
                Some(resource) => {
                    item.capability.resources.iter().any(|r| r == "*")
                        || item.capability.resources.contains(resource)
                }
            }
        };
        if let Some(capability_id) = &effect.capability_id {
            match self.capabilities.get(capability_id) {
                None => deny!(5, "capability not in inbox (fail closed)", true, None),
                Some(item) if item.stage != "activated" => {
                    let why = format!(
                        "capability {capability_id:?} is {}, not activated",
                        item.stage
                    );
                    deny!(5, &why, true, None);
                }
                Some(item) if !covers(item) => {
                    deny!(5, "capability does not cover operation/resource", true, None)
                }
                _ => {}
            }
        } else if !self.capabilities.values().any(|item| covers(item)) {
            deny!(
                5,
                "no activated capability for operation (inbox gate mandatory, fail closed)",
                true,
                None
            );
        }
        // Step 6 — policy at effective risk. Model gate is rules-mode:
        // no proposal, so it can neither allow nor tighten (C-03 with
        // no promoted bundle, as in the Python runtime today).
        let decision = self
            .policy
            .evaluate(&registered, Some(&authority), &effect, now_secs());
        let eff_risk = decision.effective_risk.clone();
        let eff_cost = decision
            .effective_cost
            .or_else(|| self.policy.effective_cost(&effect))
            .unwrap_or(f64::INFINITY);
        if !decision.allowed {
            return self.deny(
                Value::Int(6),
                &decision.reason,
                Some(&effect.effect_id),
                &principal_id,
                true,
                &adapter_name,
                decision_id,
                eff_risk.as_deref(),
            );
        }
        let requires_approval = decision.requires_approval;
        let requires_distinct_human = decision.requires_distinct_human;
        // Step 7 — cumulative max_calls / budget precheck.
        for auth in &usage_authorities {
            let usage = self
                .usage
                .get(&auth.authority_id)
                .copied()
                .unwrap_or((0, 0.0));
            if usage.0 + 1 > auth.max_calls {
                return self.deny(
                    Value::Int(7),
                    "authority max_calls exhausted",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
            if usage.1 + eff_cost > auth.budget {
                return self.deny(
                    Value::Int(7),
                    "cumulative cost exceeds authority budget",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
        }
        // Steps 8+9 — validate approval, reserve, consume approval.
        // The kernel mutex (ipc.rs) makes this atomic against other
        // submissions, as the Python reserve lock does.
        let mut approval: Option<Approval> = None;
        if requires_approval {
            let Some(approval_id) = approval_id else {
                return self.deny(
                    Value::Int(8),
                    "approval required but not presented",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            };
            match self.approvals.validate(
                approval_id,
                &effect,
                now_secs(),
                Some(&registered),
                eff_risk.as_deref(),
                Some(&self.principals),
                Some(&self.attested_human_ids),
                &self.policy.operation_min_risk,
                self.deployment_id.as_deref(),
            ) {
                Ok(found) => approval = Some(found),
                Err(why) => {
                    return self.deny(
                        Value::Int(8),
                        &why,
                        Some(&effect.effect_id),
                        &principal_id,
                        true,
                        &adapter_name,
                        decision_id,
                        eff_risk.as_deref(),
                    )
                }
            }
            let found = approval.clone().unwrap();
            if requires_distinct_human
                && (found.approver_kind != "human"
                    || found.approver_human_id.is_none()
                    || found.approver_human_id == registered.human_identity_id)
            {
                return self.deny(
                    Value::Int(8),
                    "R3 requires an independent human approver",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
            if requires_distinct_human
                && self.attested_by.get(&found.approver_principal_id)
                    == Some(&principal_id)
            {
                return self.deny(
                    Value::Int(8),
                    "approver was attested by the requester; not independent (P-02)",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
        }
        if self.consumed_fingerprints.contains(&fingerprint)
            || self
                .consumed_idempotency
                .contains_key(&effect.idempotency_key)
        {
            return self.deny(
                Value::Int(9),
                "replay rejected: request fingerprint already consumed",
                Some(&effect.effect_id),
                &principal_id,
                true,
                &adapter_name,
                decision_id,
                eff_risk.as_deref(),
            );
        }
        for auth in &usage_authorities {
            let usage = self
                .usage
                .get(&auth.authority_id)
                .copied()
                .unwrap_or((0, 0.0));
            if usage.0 + 1 > auth.max_calls {
                return self.deny(
                    Value::Int(9),
                    "authority max_calls exhausted",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
            if usage.1 + eff_cost > auth.budget {
                return self.deny(
                    Value::Int(9),
                    "cumulative cost exceeds authority budget",
                    Some(&effect.effect_id),
                    &principal_id,
                    true,
                    &adapter_name,
                    decision_id,
                    eff_risk.as_deref(),
                );
            }
        }
        // Reserve fingerprint/idempotency/usage, then consume approval.
        self.consumed_fingerprints.insert(fingerprint.clone());
        self.consumed_idempotency
            .insert(effect.idempotency_key.clone(), fingerprint.clone());
        let mut charges: Vec<Value> = Vec::new();
        for auth in &usage_authorities {
            let usage = self
                .usage
                .entry(auth.authority_id.clone())
                .or_insert((0, 0.0));
            usage.0 += 1;
            usage.1 += eff_cost;
            charges.push(Value::obj(vec![
                ("authority_id", Value::s(&auth.authority_id)),
                ("cost", Value::Float(eff_cost)),
            ]));
        }
        self.record_event(Value::obj(vec![
            ("type", Value::s("reserve")),
            ("fingerprint", Value::s(&fingerprint)),
            ("idempotency_key", Value::s(&effect.idempotency_key)),
            ("effect_id", Value::s(&effect.effect_id)),
            ("charges", Value::Arr(charges.clone())),
        ]));
        if let Some(found) = &approval {
            self.approvals.mark_used(&found.approval_id);
            self.record_event(Value::obj(vec![
                ("type", Value::s("approval_used")),
                ("approval_id", Value::s(&found.approval_id)),
            ]));
        }
        // Step 10 — dispatch intent durable BEFORE authorization is
        // returned (adapter dispatch is external; see module docs).
        let intent = Value::obj(vec![
            ("effect", Value::s(&effect.effect_id)),
            ("adapter", Value::s(&adapter_name)),
            ("decision_id", Value::s(decision_id)),
            ("fingerprint", Value::s(&fingerprint)),
            ("idempotency_key", Value::s(&effect.idempotency_key)),
            ("authority_charges", Value::Arr(charges)),
        ]);
        if self
            .audit_append("dispatch_intent", &principal_id, intent)
            .is_err()
        {
            return self.deny(
                Value::Int(10),
                "dispatch_intent could not be recorded before dispatch; adapter not executed (fail closed, N-R1)",
                Some(&effect.effect_id),
                &principal_id,
                true,
                &adapter_name,
                decision_id,
                eff_risk.as_deref(),
            );
        }
        let evidence_digest = crate::categories::fingerprint(&Value::obj(vec![
            ("kind", Value::s("receipt")),
            ("subject_id", Value::s(&effect.effect_id)),
            (
                "payload",
                Value::obj(vec![
                    ("adapter", Value::s(&adapter_name)),
                    ("context", Value::s(&self.context.name)),
                    (
                        "effective_risk",
                        opt_str(eff_risk.as_deref()),
                    ),
                    ("dispatch", Value::s("authorized_external_adapter")),
                ]),
            ),
        ]))
        .unwrap_or_default();
        let _ = self.audit_append(
            "executed",
            &principal_id,
            Value::obj(vec![
                ("effect", Value::s(&effect.effect_id)),
                ("evidence", Value::s(&evidence_digest)),
                ("effective_risk", opt_str(eff_risk.as_deref())),
                ("adapter", Value::s(&adapter_name)),
                ("decision_id", Value::s(decision_id)),
            ]),
        );
        if let Err(why) = self.flush() {
            // Reservation/intent may not be durable: outcome unknown,
            // never a silent "executed" (N-R1).
            return Value::obj(vec![
                ("status", Value::s("unknown_outcome")),
                (
                    "reason",
                    Value::s(&format!(
                        "persist failed before authorization returned ({why}); outcome unknown until reconciled (N-R1)"
                    )),
                ),
                ("effect_id", Value::s(&effect.effect_id)),
                ("output", Value::Null),
                ("decision_id", Value::s(decision_id)),
                ("effective_risk", opt_str(eff_risk.as_deref())),
                ("model_proposal", Value::Null),
            ]);
        }
        Value::obj(vec![
            ("status", Value::s("executed")),
            ("reason", Value::s("ok")),
            ("effect_id", Value::s(&effect.effect_id)),
            ("output", Value::Null),
            ("decision_id", Value::s(decision_id)),
            ("effective_risk", opt_str(eff_risk.as_deref())),
            ("model_proposal", Value::Null),
            ("dispatch", Value::s("authorized_external_adapter")),
            ("evidence_digest", Value::s(&evidence_digest)),
        ])
    }

    pub fn status(&self) -> Value {
        let (chain_ok, _) = self.audit.verify(None, None);
        Value::obj(vec![
            ("abi", Value::s(crate::lock::KERNEL_ABI)),
            (
                "deployment_id",
                opt_str(self.deployment_id.as_deref()),
            ),
            ("identity_mode", Value::s(&self.identity_mode)),
            (
                "identity_threshold",
                self.identity_threshold.map(Value::Int).unwrap_or(Value::Null),
            ),
            (
                "identity_registrars",
                Value::Int(self.registrars.len() as i64),
            ),
            (
                "admin_principal_id",
                opt_str(self.admin_principal_id.as_deref()),
            ),
            ("principals", Value::Int(self.principals.len() as i64)),
            ("authorities", Value::Int(self.authorities.len() as i64)),
            (
                "capabilities_activated",
                Value::Int(
                    self.capabilities
                        .values()
                        .filter(|c| c.stage == "activated")
                        .count() as i64,
                ),
            ),
            (
                "audit_entries",
                Value::Int(self.audit.entries.len() as i64),
            ),
            ("audit_head", Value::s(&self.audit.head_hash())),
            ("audit_ok", Value::Bool(chain_ok)),
            ("durable_state", Value::Bool(self.journal.is_some())),
            ("read_only", Value::Bool(self.read_only)),
            (
                "kernel_lock_verified",
                Value::Bool(self.lock_report.is_some()),
            ),
            (
                "kernel_lock_skipped",
                Value::Bool(self.kernel_lock_skipped),
            ),
            (
                "kernel_lock_key_source",
                self.lock_report
                    .as_ref()
                    .map(|r| Value::s(&r.signature_key_source))
                    .unwrap_or(Value::Null),
            ),
            (
                "python_fingerprint",
                self.lock_report
                    .as_ref()
                    .map(|r| Value::s(&r.python_fingerprint))
                    .unwrap_or(Value::Null),
            ),
            (
                "rust_fingerprint",
                self.lock_report
                    .as_ref()
                    .and_then(|r| r.rust_fingerprint.as_ref())
                    .map(|f| Value::s(f))
                    .unwrap_or(Value::Null),
            ),
            (
                "cargo_lock_sha256",
                self.lock_report
                    .as_ref()
                    .and_then(|r| r.cargo_lock_sha256.as_ref())
                    .map(|f| Value::s(f))
                    .unwrap_or(Value::Null),
            ),
            (
                "binary_sha256",
                self.lock_report
                    .as_ref()
                    .map(|r| Value::s(&r.binary_sha256))
                    .unwrap_or(Value::Null),
            ),
            (
                "binary_matches_declared",
                self.lock_report
                    .as_ref()
                    .and_then(|r| r.binary_matches_declared)
                    .map(Value::Bool)
                    .unwrap_or(Value::Null),
            ),
            ("revocation_epoch", Value::Int(self.revocation_epoch)),
            ("model_mode", Value::s("rules")),
            ("adapter_execution", Value::s("external")),
            (
                "context",
                Value::obj(vec![
                    ("name", Value::s(&self.context.name)),
                    ("environment", Value::s(&self.context.environment)),
                    (
                        "adapters",
                        Value::Arr(
                            self.context.adapters.iter().map(|a| Value::s(a)).collect(),
                        ),
                    ),
                    (
                        "operations",
                        Value::Arr(
                            self.context
                                .operations
                                .iter()
                                .map(|o| Value::s(o))
                                .collect(),
                        ),
                    ),
                ]),
            ),
        ])
    }

    /// IPC dispatch. Submit envelopes are the Python v2 shape;
    /// admin methods carry their own signatures inside the fields
    /// named in rust/ipc/schema.json.
    pub fn handle(&mut self, req: &Value) -> Value {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let result: VResult<Value> = match method {
            "" | "submit" => return self.submit_envelope(req),
            "status" => Ok(self.status()),
            "anchor_now" => self.flush().map(|_| {
                Value::obj(vec![
                    ("anchored", Value::Bool(self.journal.is_some())),
                    (
                        "audit_entries",
                        Value::Int(self.audit.entries.len() as i64),
                    ),
                    ("audit_head", Value::s(&self.audit.head_hash())),
                ])
            }),
            "register_principal" => (|| {
                let principal = Principal::from_value(
                    req.get("principal").ok_or("principal required")?,
                )?;
                let authority = match req.get("authority") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(Authority::from_value(v)?),
                };
                let enrolled = self.register_principal(
                    principal,
                    authority,
                    req.get("enrollment_signature_hex")
                        .and_then(Value::as_str),
                    req.get("identity_ceremony"),
                )?;
                self.flush()?;
                Ok(Value::obj(vec![("principal", enrolled.to_value())]))
            })(),
            "grant_authority" => (|| {
                let authority = self.grant_authority(
                    req.get("principal_id")
                        .and_then(Value::as_str)
                        .ok_or("principal_id required")?,
                    string_list(req.get("operations"))?,
                    string_list(req.get("resources"))?,
                    req.get("budget")
                        .and_then(Value::as_f64)
                        .ok_or("budget required")?,
                    req.get("expires_at")
                        .and_then(Value::as_f64)
                        .ok_or("expires_at required")?,
                    crate::categories::int_field(req.get("max_depth"), "max_depth")
                        .unwrap_or(3),
                    crate::categories::int_field(req.get("max_calls"), "max_calls")
                        .unwrap_or(1000),
                    req.get("risk_ceiling")
                        .and_then(Value::as_str)
                        .unwrap_or("R3"),
                    req.get("authority_id")
                        .and_then(Value::as_str)
                        .ok_or("authority_id required")?,
                    req.get("nonce")
                        .and_then(Value::as_str)
                        .ok_or("nonce required")?,
                    req.get("admin_signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(Value::obj(vec![("authority", authority.to_value())]))
            })(),
            "register_authority" => (|| {
                let authority = Authority::from_value(
                    req.get("authority").ok_or("authority required")?,
                )?;
                let registered = self.register_authority(
                    authority,
                    req.get("admin_signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(Value::obj(vec![("authority", registered.to_value())]))
            })(),
            "revoke" => (|| {
                let out = self.revoke(
                    req.get("kind").and_then(Value::as_str).ok_or("kind required")?,
                    req.get("target_id")
                        .and_then(Value::as_str)
                        .ok_or("target_id required")?,
                    req.get("admin_signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(out)
            })(),
            "revoke_identity_registrar" => (|| {
                let out = self.revoke_identity_registrar(
                    req.get("public_key_hex")
                        .and_then(Value::as_str)
                        .ok_or("public_key_hex required")?,
                    req.get("admin_signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(out)
            })(),
            "approve" => (|| {
                let effect_value = req.get("effect").ok_or("effect required")?;
                let requester_id = req
                    .get("requester_id")
                    .and_then(Value::as_str)
                    .ok_or("requester_id required")?;
                let effect = effect_from_value(
                    effect_value,
                    &normalize_identity_id(requester_id, "principal_id")?,
                )?;
                let approval = self.approve_effect(
                    &effect,
                    requester_id,
                    req.get("approver_id")
                        .and_then(Value::as_str)
                        .ok_or("approver_id required")?,
                    req.get("signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(Value::obj(vec![
                    ("approval_id", Value::s(&approval.approval_id)),
                    ("attribution", Value::s(&approval.attribution)),
                    ("effective_risk", Value::s(&approval.effective_risk)),
                    ("expires_at", Value::Float(approval.expires_at)),
                ]))
            })(),
            "discover_capability" => (|| {
                let capability = Capability::from_value(
                    req.get("capability").ok_or("capability required")?,
                )?;
                let out = self.discover_capability(
                    capability,
                    req.get("discoverer_id")
                        .and_then(Value::as_str)
                        .ok_or("discoverer_id required")?,
                    req.get("signature_hex").and_then(Value::as_str),
                )?;
                self.flush()?;
                Ok(out)
            })(),
            "mature_capability" => (|| {
                let resources = match req.get("resources") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(string_list(Some(v))?),
                };
                let out = self.mature_capability(
                    req.get("capability_id")
                        .and_then(Value::as_str)
                        .ok_or("capability_id required")?,
                    req.get("approver_id")
                        .and_then(Value::as_str)
                        .ok_or("approver_id required")?,
                    resources,
                    req.get("test_evidence"),
                    req.get("signature_hex").and_then(Value::as_str),
                    req.get("nonce").and_then(Value::as_str),
                    req.get("expires_at").and_then(Value::as_f64),
                )?;
                self.flush()?;
                Ok(out)
            })(),
            other => Err(format!("unknown method {other:?} (fail closed)")),
        };
        match result {
            Ok(mut value) => {
                if let Value::Obj(pairs) = &mut value {
                    pairs.insert(0, ("status".to_string(), Value::s("ok")));
                }
                value
            }
            Err(why) => {
                let _ = self.flush();
                Value::obj(vec![
                    ("status", Value::s("denied")),
                    ("reason", Value::s(&why)),
                ])
            }
        }
    }
}
