//! uaoxxx trusted kernel in Rust (directive round 19, ja-3a/Z-04):
//! gateway, policy, signature/identity/approval/nonce verification,
//! audit chain and anchor, durable state, kernel.lock boot
//! verification. The Python kernel remains in place until
//! behavioural parity is measured (ja-3a.1); no path is deleted.

#![forbid(unsafe_code)]

pub mod approvals;
pub mod audit;
pub mod categories;
pub mod crypto;
pub mod delegation;
pub mod ipc;
pub mod json;
pub mod kernel;
pub mod lock;
pub mod policy;
