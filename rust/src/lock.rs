//! kernel.lock verification at boot (port/extension of
//! `kernel_lock.py`, directive ja-3a.4).
//!
//! The lock covers: the Python kernel files (same list, same
//! fingerprint algorithm as `kernel_lock.kernel_fingerprint`), the
//! Rust source tree, and `Cargo.lock`. The built binary's SHA-256 is
//! computed at boot and reported in status; when the lock (or the
//! operator, via `--binary-sha256`) declares a binary hash, boot
//! refuses on mismatch. A lock without a declared binary hash does
//! not claim to cover the binary — status says so explicitly.
//!
//! The trusted public key is the code-pinned constant. The
//! `UAOXXX_PINNED_KERNEL_KEY_HEX` environment variable may only
//! CONFIRM it; a differing value refuses (F-06). No key is ever read
//! from a file in the repository or beside the lock. An explicit
//! `pinned_hex` argument exists for tests with a temporary key only;
//! the CLI exposes no such flag.
//!
//! Declared limit (owner item 21, unchanged): whoever controls the
//! process environment / replaces the binary itself is outside what
//! a lock can prove. This refuses tampered files and unsigned or
//! wrongly-signed locks; it is not protection against the operator
//! of the machine.

use crate::categories::VResult;
use crate::crypto::{hex_encode, verify_ed25519, PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX};
use crate::json::{canonical_json_legacy, parse, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const KERNEL_ABI: &str = "uaoxxx-kernel-abi/1";
pub const ENV_KERNEL_LOCK_KEY: &str = "UAOXXX_PINNED_KERNEL_KEY_HEX";

/// Same list as `kernel_lock.KERNEL_FILES` (gate4-rebuilt tree).
pub const KERNEL_FILES: [&str; 26] = [
    "__init__.py",
    "adapter_process.py",
    "api.py",
    "approvals.py",
    "audit.py",
    "categories.py",
    "cli.py",
    "client.py",
    "contracts.py",
    "crypto.py",
    "delegation.py",
    "errors.py",
    "evolution.py",
    "gateway.py",
    "inbox.py",
    "ipc.py",
    "kernel.py",
    "kernel_lock.py",
    "learning.py",
    "models.py",
    "policy.py",
    "shell.py",
    "store.py",
    "unknown.py",
    "worker.py",
    "web/index.html",
];

fn fingerprint_files(base: &Path, files: &[String]) -> VResult<String> {
    let mut h = Sha256::new();
    h.update(KERNEL_ABI.as_bytes());
    for name in files {
        let path = base.join(name);
        let data = std::fs::read(&path)
            .map_err(|e| format!("kernel.lock: cannot read {}: {e}", path.display()))?;
        h.update(name.as_bytes());
        h.update((data.len() as u64).to_be_bytes());
        h.update(&data);
    }
    Ok(hex_encode(&h.finalize()))
}

pub fn python_kernel_fingerprint(src_dir: &Path) -> VResult<String> {
    let files: Vec<String> = KERNEL_FILES.iter().map(|s| s.to_string()).collect();
    fingerprint_files(src_dir, &files)
}

/// Rust files the lock must cover, relative to the rust/ directory:
/// every .rs under src/, Cargo.toml, Cargo.lock, rust-toolchain.toml,
/// and the IPC schema. Test code is not in the binary and is excluded
/// by declaration (rust/README.md).
pub fn rust_lock_files(rust_dir: &Path) -> VResult<Vec<String>> {
    let mut files = vec![
        "Cargo.lock".to_string(),
        "Cargo.toml".to_string(),
        "ipc/schema.json".to_string(),
        "rust-toolchain.toml".to_string(),
    ];
    let src = rust_dir.join("src");
    let mut stack: Vec<PathBuf> = vec![src];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| format!("kernel.lock: cannot list {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("kernel.lock: {e}"))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().map(|x| x == "rs").unwrap_or(false) {
                let rel = path
                    .strip_prefix(rust_dir)
                    .map_err(|e| format!("kernel.lock: {e}"))?;
                files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

pub fn rust_kernel_fingerprint(rust_dir: &Path) -> VResult<(String, Vec<String>)> {
    let files = rust_lock_files(rust_dir)?;
    let fp = fingerprint_files(rust_dir, &files)?;
    Ok((fp, files))
}

pub fn file_sha256(path: &Path) -> VResult<String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    h.update(&data);
    Ok(hex_encode(&h.finalize()))
}

/// Exact bytes the owner signs: `json.dumps(lock, sort_keys=True,
/// separators=(",", ":"))` with ensure_ascii=True (Python default in
/// `canonical_lock_bytes`).
pub fn canonical_lock_bytes(lock: &Value) -> VResult<Vec<u8>> {
    let legacy = canonical_json_legacy(lock).map_err(|e| e.0)?;
    let text = String::from_utf8(legacy).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if (ch as u32) < 0x80 {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(out.into_bytes())
}

pub fn resolve_pinned_key(pinned_hex: Option<&str>) -> VResult<(String, &'static str)> {
    let (value, source) = if let Some(v) = pinned_hex {
        (v.to_string(), "arg")
    } else if let Ok(v) = std::env::var(ENV_KERNEL_LOCK_KEY) {
        (v, "env")
    } else {
        (PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX.to_string(), "code")
    };
    let value = value.trim().to_lowercase();
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "pinned kernel-lock key from {source} is not 64 hex characters; refusing (no fallback to another key source)"
        ));
    }
    if source == "env" && value != PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX {
        return Err(format!(
            "{ENV_KERNEL_LOCK_KEY} differs from the code-pinned kernel-lock key; the environment may confirm the pin but never substitute it -- refusing (F-06)"
        ));
    }
    Ok((value, source))
}

#[derive(Clone, Debug)]
pub struct LockReport {
    pub python_fingerprint: String,
    pub rust_fingerprint: Option<String>,
    pub cargo_lock_sha256: Option<String>,
    pub binary_sha256: String,
    pub binary_declared: Option<String>,
    pub binary_matches_declared: Option<bool>,
    pub signature_key_source: String,
}

/// Verify lock + signature. `src_dir` is src/uaoxxx, `rust_dir` is
/// rust/. Either may be None only when the lock does not claim to
/// cover it; a lock claiming Rust coverage with no rust_dir refuses.
pub fn verify_lock(
    lock_path: &Path,
    sig_path: Option<&Path>,
    src_dir: Option<&Path>,
    rust_dir: Option<&Path>,
    declared_binary_sha256: Option<&str>,
    pinned_hex: Option<&str>,
) -> VResult<LockReport> {
    let (pinned, source) = resolve_pinned_key(pinned_hex)?;
    let lock_raw = std::fs::read(lock_path)
        .map_err(|e| format!("kernel.lock unreadable {}: {e}", lock_path.display()))?;
    let lock = parse(&lock_raw).map_err(|e| format!("kernel.lock is not JSON: {}", e.0))?;
    if lock.as_obj().is_none() {
        return Err("kernel.lock is not a JSON object; refusing".into());
    }
    if lock.get("kernel_abi").and_then(Value::as_str) != Some(KERNEL_ABI) {
        return Err("KERNEL_ABI mismatch".into());
    }
    let files: Vec<String> = match lock.get("files") {
        Some(Value::Arr(items)) => items
            .iter()
            .map(|i| i.as_str().map(str::to_string))
            .collect::<Option<Vec<String>>>()
            .ok_or("kernel.lock file list does not cover all governing files")?,
        _ => return Err("kernel.lock file list does not cover all governing files".into()),
    };
    if files != KERNEL_FILES {
        return Err("kernel.lock file list does not cover all governing files".into());
    }
    let Some(lock_fingerprint) = lock
        .get("kernel_fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return Err("kernel.lock kernel_fingerprint missing; refusing".into());
    };
    let python_fingerprint = match src_dir {
        Some(dir) => {
            let fp = python_kernel_fingerprint(dir)?;
            if fp != lock_fingerprint {
                return Err(
                    "kernel.lock fingerprint does not match the Python kernel files; refusing"
                        .into(),
                );
            }
            fp
        }
        None => lock_fingerprint.clone(),
    };

    // Rust coverage (ja-3a.4): required when rust_dir is given.
    let mut rust_fingerprint = None;
    let mut cargo_lock_sha256 = None;
    let mut lock_binary_declared: Option<String> = None;
    if let Some(rust_dir) = rust_dir {
        let (fp, expected_files) = rust_kernel_fingerprint(rust_dir)?;
        let rust_section = lock.get("rust").ok_or(
            "kernel.lock has no rust section; Rust source is not lock-covered, refusing official boot (ja-3a.4)",
        )?;
        let declared_files: Vec<String> = match rust_section.get("files") {
            Some(Value::Arr(items)) => items
                .iter()
                .map(|i| i.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .ok_or("kernel.lock rust.files malformed; refusing")?,
            _ => return Err("kernel.lock rust.files malformed; refusing".into()),
        };
        if declared_files != expected_files {
            return Err(
                "kernel.lock rust.files does not cover all Rust kernel files; refusing"
                    .into(),
            );
        }
        if rust_section.get("fingerprint").and_then(Value::as_str) != Some(fp.as_str()) {
            return Err(
                "kernel.lock rust fingerprint does not match the Rust source; refusing"
                    .into(),
            );
        }
        let cargo_sha = file_sha256(&rust_dir.join("Cargo.lock"))?;
        if rust_section
            .get("cargo_lock_sha256")
            .and_then(Value::as_str)
            != Some(cargo_sha.as_str())
        {
            return Err(
                "kernel.lock Cargo.lock hash does not match rust/Cargo.lock; refusing"
                    .into(),
            );
        }
        lock_binary_declared = rust_section
            .get("binary_sha256")
            .and_then(Value::as_str)
            .map(str::to_string);
        rust_fingerprint = Some(fp);
        cargo_lock_sha256 = Some(cargo_sha);
    }

    // Signature: exact field set, pinned key, fingerprint binding.
    let sig_path_buf;
    let sig_path = match sig_path {
        Some(p) => p,
        None => {
            sig_path_buf = PathBuf::from(format!("{}.sig", lock_path.display()));
            &sig_path_buf
        }
    };
    let sig_raw = std::fs::read(sig_path).map_err(|_| {
        format!(
            "kernel.lock signature missing: {} not found; an unsigned kernel.lock is refused — the owner must sign it before official boot",
            sig_path.display()
        )
    })?;
    let sig = parse(&sig_raw).map_err(|e| format!("kernel.lock.sig is not JSON: {}", e.0))?;
    let sig_fields: Vec<String> = match sig.as_obj() {
        Some(pairs) => {
            let mut keys: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
            keys.sort();
            keys
        }
        None => Vec::new(),
    };
    if sig_fields
        != vec![
            "alg".to_string(),
            "kernel_fingerprint".to_string(),
            "public_key_hex".to_string(),
            "signature_hex".to_string(),
        ]
    {
        return Err(
            "kernel.lock.sig must be a JSON object with exactly ['alg', 'kernel_fingerprint', 'public_key_hex', 'signature_hex']; refusing"
                .into(),
        );
    }
    if sig.get("alg").and_then(Value::as_str) != Some("ed25519") {
        return Err("kernel.lock.sig alg is not 'ed25519'; refusing".into());
    }
    let signer = sig
        .get("public_key_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if signer != pinned {
        return Err(format!(
            "kernel.lock.sig public_key_hex does not match the trusted pinned kernel-lock key (source: {source}); a signature by any other key is refused, including a self-consistent one"
        ));
    }
    if sig.get("kernel_fingerprint").and_then(Value::as_str)
        != Some(lock_fingerprint.as_str())
    {
        return Err(
            "kernel.lock.sig kernel_fingerprint does not match kernel.lock; the signature was made for a different lock (stale or transplanted) — refusing"
                .into(),
        );
    }
    let signature_hex = sig
        .get("signature_hex")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if signature_hex.len() != 128
        || !signature_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err("kernel.lock.sig signature_hex is not 128 hex characters; refusing".into());
    }
    if !verify_ed25519(&pinned, &canonical_lock_bytes(&lock)?, &signature_hex) {
        return Err(
            "kernel.lock.sig Ed25519 signature does not verify over the canonical kernel.lock bytes; refusing"
                .into(),
        );
    }

    // Binary hash: computed always, enforced when declared.
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot locate current binary: {e}"))?;
    let binary_sha256 = file_sha256(&exe)?;
    let binary_declared = declared_binary_sha256
        .map(|s| s.trim().to_lowercase())
        .or(lock_binary_declared);
    let binary_matches_declared = binary_declared
        .as_ref()
        .map(|declared| declared == &binary_sha256);
    if binary_matches_declared == Some(false) {
        return Err(
            "built binary SHA-256 does not match the declared binary hash; refusing"
                .into(),
        );
    }

    Ok(LockReport {
        python_fingerprint,
        rust_fingerprint,
        cargo_lock_sha256,
        binary_sha256,
        binary_declared,
        binary_matches_declared,
        signature_key_source: source.to_string(),
    })
}

/// Build the lock object for a tree (used by `uaoxxx-kernel
/// write-lock`; signing remains owner-only and is not done here).
pub fn build_lock(
    src_dir: &Path,
    rust_dir: Option<&Path>,
    binary_sha256: Option<&str>,
) -> VResult<Value> {
    let mut pairs = vec![
        (
            "files".to_string(),
            Value::Arr(KERNEL_FILES.iter().map(|f| Value::s(f)).collect()),
        ),
        ("kernel_abi".to_string(), Value::s(KERNEL_ABI)),
        (
            "kernel_fingerprint".to_string(),
            Value::s(&python_kernel_fingerprint(src_dir)?),
        ),
    ];
    if let Some(rust_dir) = rust_dir {
        let (fp, files) = rust_kernel_fingerprint(rust_dir)?;
        let mut rust_pairs = vec![
            (
                "cargo_lock_sha256".to_string(),
                Value::s(&file_sha256(&rust_dir.join("Cargo.lock"))?),
            ),
            (
                "files".to_string(),
                Value::Arr(files.iter().map(|f| Value::s(f)).collect()),
            ),
            ("fingerprint".to_string(), Value::s(&fp)),
        ];
        if let Some(binary) = binary_sha256 {
            rust_pairs.push(("binary_sha256".to_string(), Value::s(binary)));
        }
        pairs.push(("rust".to_string(), Value::Obj(rust_pairs)));
    }
    Ok(Value::Obj(pairs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_key_may_confirm_never_substitute() {
        // Mutation E guard (partial): a differing env key refuses.
        std::env::set_var(ENV_KERNEL_LOCK_KEY, "00".repeat(32));
        assert!(resolve_pinned_key(None).is_err());
        std::env::set_var(ENV_KERNEL_LOCK_KEY, PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX);
        assert_eq!(resolve_pinned_key(None).unwrap().1, "env");
        std::env::remove_var(ENV_KERNEL_LOCK_KEY);
        assert_eq!(resolve_pinned_key(None).unwrap().1, "code");
    }
}
