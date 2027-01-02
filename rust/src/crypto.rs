//! Verify-only cryptography for the kernel (port of `crypto.py`).
//! The kernel stores Ed25519 *public* keys only and cannot sign as a
//! human. Malformed input verifies as false (fail closed).

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Owner's kernel-lock signing public key, pinned in code — the same
/// constant as `kernel_lock.PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX`.
/// Rotating it is a deliberate kernel change in both kernels.
pub const PINNED_KERNEL_LOCK_PUBLIC_KEY_HEX: &str =
    "66b113a4c1a71bea7cba3d7dbf12744a9c23a8d630120d24908b45d5bd324d5c";

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn hex_encode(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn sha256_parts(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    hex_encode(&h.finalize())
}

/// HMAC-SHA256 hex (anchor authentication, audit.py `_sign`).
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex_encode(&outer.finalize())
}

/// Constant-time equality for MAC comparison.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// True iff the Ed25519 signature verifies. Strict verification
/// (canonical S, no small-order public key) matches the Python
/// kernel's OpenSSL-backed `verify_ed25519` rejection behaviour for
/// malleable signatures; malformed input is false, never a panic.
pub fn verify_ed25519(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Some(pub_raw) = hex_decode(public_key_hex) else {
        return false;
    };
    let Some(sig_raw) = hex_decode(signature_hex) else {
        return false;
    };
    if pub_raw.len() != 32 || sig_raw.len() != 64 {
        return false;
    }
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&pub_raw);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_raw);
    let Ok(key) = VerifyingKey::from_bytes(&pub_bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    key.verify_strict(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032 section 7.1, TEST 1 (empty message).
        let pub_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                       5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        assert!(verify_ed25519(pub_hex, b"", sig_hex));
        assert!(!verify_ed25519(pub_hex, b"x", sig_hex));
        // Tampered signature byte must fail (mutation A guard).
        let mut bad = sig_hex.to_string();
        bad.replace_range(0..2, "00");
        assert!(!verify_ed25519(pub_hex, b"", &bad));
        assert!(!verify_ed25519("zz", b"", sig_hex));
        assert!(!verify_ed25519(pub_hex, b"", "00"));
    }

    #[test]
    fn hmac_rfc4231_case_1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
