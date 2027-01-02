//! Integration tests for the Rust kernel decision path.
//! Mutation guards A-E are named in rust/MUTATIONS.md; each test
//! below marked MUTATION-x fails if that guard is removed.

use ed25519_dalek::{Signer, SigningKey};
use uaoxxx_kernel::categories::{request_signing_message, Authority, Effect, Principal};
use uaoxxx_kernel::crypto::{hex_encode, sha256_hex};
use uaoxxx_kernel::json::{canonical_json, parse, Value};
use uaoxxx_kernel::kernel::{
    enrollment_signing_message, grant_signing_message, identity_ceremony_signing_message,
    maturation_signing_message, now_secs, Config, Kernel,
};
use uaoxxx_kernel::approvals::approval_signing_message;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pub_hex(k: &SigningKey) -> String {
    hex_encode(&k.verifying_key().to_bytes())
}
fn sign(k: &SigningKey, msg: &[u8]) -> String {
    hex_encode(&k.sign(msg).to_bytes())
}

#[allow(dead_code)]
struct Fixture {
    kernel: Kernel,
    admin: SigningKey,
    alice: SigningKey,
    bob: SigningKey,
    counter: u64,
}

fn config_with_admin(admin: &SigningKey) -> Config {
    let mut cfg = Config::default();
    cfg.deployment_id = Some("dep-test".to_string());
    cfg.genesis_admin = Some(
        Principal::new("root-admin", "service", None, Some(&pub_hex(admin))).unwrap(),
    );
    cfg.context.name = "company".to_string();
    cfg.context.environment = "company".to_string();
    cfg.context.adapters = vec!["mock".to_string()];
    cfg.context.operations = vec!["echo".into(), "read".into(), "pay".into()];
    cfg.known_operations = vec!["echo".into(), "read".into(), "pay".into()];
    cfg
}

fn fixture() -> Fixture {
    let admin = key(1);
    let alice = key(2);
    let bob = key(3);
    let cfg = config_with_admin(&admin);
    let mut kernel = Kernel::boot(cfg, None, None, None, true).unwrap();
    for (id, kind, human, k) in [
        ("alice", "agent", "human-alice", &alice),
        ("bob", "human", "human-bob", &bob),
    ] {
        let principal =
            Principal::new(id, kind, Some(human), Some(&pub_hex(k))).unwrap();
        let msg = enrollment_signing_message(&principal, None, Some("dep-test"), false)
            .unwrap();
        kernel
            .register_principal(principal, None, Some(&sign(&admin, &msg)), None)
            .unwrap();
    }
    // Grant alice echo/read/pay on r1..r4.
    let expires = now_secs() + 3600.0;
    let ops: Vec<String> = vec!["echo".into(), "read".into(), "pay".into()];
    let res: Vec<String> = vec!["r1".into(), "r2".into(), "r3".into(), "r4".into()];
    let msg = grant_signing_message(
        "alice",
        &ops,
        &res,
        1_000_000.0,
        expires,
        3,
        100_000,
        "R3",
        "auth-alice",
        "grant-nonce-1",
        Some("dep-test"),
    )
    .unwrap();
    kernel
        .grant_authority(
            "alice",
            ops,
            res.clone(),
            1_000_000.0,
            expires,
            3,
            100_000,
            "R3",
            "auth-alice",
            "grant-nonce-1",
            Some(&sign(&admin, &msg)),
        )
        .unwrap();
    // Mature internal:pay for r1..r4 with bob's signed approval.
    let stages: Vec<String> = vec![
        "quarantined".into(),
        "inspected".into(),
        "tested".into(),
        "approved".into(),
        "activated".into(),
    ];
    let evidence = Value::obj(vec![
        ("passed", Value::Bool(true)),
        ("test_id", Value::s("capability-check-pay")),
        (
            "result_sha256",
            Value::s(&sha256_hex(b"capability check result")),
        ),
        ("recorded_at", Value::Float(now_secs())),
    ]);
    let msg = maturation_signing_message(
        "internal:pay",
        "pay",
        &res,
        &stages,
        "bob",
        "maturation-nonce-1",
        now_secs() + 3600.0,
        Some("dep-test"),
        Some(&evidence),
    )
    .unwrap();
    kernel
        .mature_capability(
            "internal:pay",
            "bob",
            Some(res),
            Some(&evidence),
            Some(&sign(&bob, &msg)),
            Some("maturation-nonce-1"),
            Some(now_secs() + 3600.0),
        )
        .unwrap();
    // echo/read seed activated only for internal:<op>; re-scope them
    // to r1..r4 the same signed way (stages=[] when activated).
    for op in ["echo", "read"] {
        let cap_id = format!("internal:{op}");
        let res: Vec<String> = vec!["r1".into(), "r2".into(), "r3".into(), "r4".into()];
        let msg = maturation_signing_message(
            &cap_id,
            op,
            &res,
            &[],
            "bob",
            &format!("maturation-nonce-{op}"),
            now_secs() + 3600.0,
            Some("dep-test"),
            None,
        )
        .unwrap();
        kernel
            .mature_capability(
                &cap_id,
                "bob",
                Some(res),
                None,
                Some(&sign(&bob, &msg)),
                Some(&format!("maturation-nonce-{op}")),
                Some(now_secs() + 3600.0),
            )
            .unwrap();
    }
    Fixture {
        kernel,
        admin,
        alice,
        bob,
        counter: 0,
    }
}

impl Fixture {
    fn effect(
        &mut self,
        operation: &str,
        resource: &str,
        parameters: &str,
        cost: f64,
        risk: &str,
    ) -> Effect {
        self.counter += 1;
        Effect::new(
            &format!("effect-{}", self.counter),
            operation,
            "alice",
            Some(resource),
            parse(parameters.as_bytes()).unwrap(),
            cost,
            risk,
            &format!("idem-{}", self.counter),
            None,
        )
        .unwrap()
    }

    fn envelope(&mut self, effect: &Effect, approval_id: Option<&str>) -> Value {
        self.counter += 1;
        let effect_sig = sign(
            &self.alice,
            &request_signing_message(
                effect,
                "mock",
                approval_id,
                &[],
                &[],
                Some("dep-test"),
            )
            .unwrap(),
        );
        let mut pairs = vec![
            ("v".to_string(), Value::Int(2)),
            ("deployment_id".to_string(), Value::s("dep-test")),
            ("principal_id".to_string(), Value::s("alice")),
            ("adapter".to_string(), Value::s("mock")),
            (
                "nonce".to_string(),
                Value::s(&format!("nonce-{}", self.counter)),
            ),
            ("issued_at".to_string(), Value::Float(now_secs())),
            (
                "effect".to_string(),
                Value::obj(vec![
                    ("effect_id", Value::s(&effect.effect_id)),
                    ("operation", Value::s(&effect.operation)),
                    (
                        "resource",
                        effect
                            .resource
                            .as_ref()
                            .map(|r| Value::s(r))
                            .unwrap_or(Value::Null),
                    ),
                    ("parameters", effect.parameters.clone()),
                    ("cost", Value::Float(effect.cost)),
                    ("risk", Value::s(&effect.risk)),
                    ("idempotency_key", Value::s(&effect.idempotency_key)),
                    ("capability_id", Value::Null),
                ]),
            ),
            ("effect_signature".to_string(), Value::s(&effect_sig)),
        ];
        if let Some(id) = approval_id {
            pairs.push(("approval_id".to_string(), Value::s(id)));
        }
        let body = Value::Obj(pairs.clone());
        let signature = sign(&self.alice, &canonical_json(&body).unwrap());
        pairs.push(("signature".to_string(), Value::s(&signature)));
        Value::Obj(pairs)
    }

    fn approve(&mut self, effect: &Effect) -> String {
        let msg = approval_signing_message(
            effect,
            "alice",
            "bob",
            Some("dep-test"),
            false,
        )
        .unwrap();
        let approval = self
            .kernel
            .approve_effect(effect, "alice", "bob", Some(&sign(&self.bob, &msg)))
            .unwrap();
        approval.approval_id
    }
}

fn status(resp: &Value) -> &str {
    resp.get("status").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn echo_executes_and_pay_needs_approval() {
    let mut fx = fixture();
    let effect = fx.effect("echo", "r1", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "executed");

    // MUTATION-B: pay declared R0 must still be R3 and require a
    // distinct-human approval; removing the floor executes this.
    let effect = fx.effect("pay", "r1", "{\"amount\":10}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    let resp = fx.kernel.handle(&env);
    assert_eq!(status(&resp), "denied");
    assert_eq!(
        resp.get("effective_risk").and_then(Value::as_str),
        Some("R3")
    );

    let effect = fx.effect("pay", "r1", "{\"amount\":10}", 0.0, "R0");
    let approval_id = fx.approve(&effect);
    let env = fx.envelope(&effect, Some(&approval_id));
    assert_eq!(status(&fx.kernel.handle(&env)), "executed");
}

#[test]
fn mutation_a_bad_signature_denied() {
    let mut fx = fixture();
    let effect = fx.effect("echo", "r1", "{}", 0.0, "R0");
    let mut env = fx.envelope(&effect, None);
    // Corrupt the envelope signature.
    if let Value::Obj(pairs) = &mut env {
        for (k, v) in pairs.iter_mut() {
            if k == "signature" {
                *v = Value::s(&"00".repeat(64));
            }
        }
    }
    assert_eq!(status(&fx.kernel.handle(&env)), "denied");
    // Corrupt only the effect signature (envelope re-signed): the
    // gateway step-1 check must still deny.
    let effect = fx.effect("echo", "r1", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    let mut pairs: Vec<(String, Value)> = env
        .as_obj()
        .unwrap()
        .iter()
        .filter(|(k, _)| k != "signature")
        .cloned()
        .collect();
    for (k, v) in pairs.iter_mut() {
        if k == "effect_signature" {
            *v = Value::s(&"00".repeat(64));
        }
    }
    let body = Value::Obj(pairs.clone());
    let signature = sign(&fx.alice, &canonical_json(&body).unwrap());
    pairs.push(("signature".to_string(), Value::s(&signature)));
    assert_eq!(status(&fx.kernel.handle(&Value::Obj(pairs))), "denied");
}

#[test]
fn mutation_c_self_approval_and_reuse_denied() {
    let mut fx = fixture();
    let effect = fx.effect("pay", "r1", "{\"amount\":10}", 0.0, "R3");
    // Alice approving her own effect: refused at creation.
    let msg =
        approval_signing_message(&effect, "alice", "alice", Some("dep-test"), false)
            .unwrap();
    assert!(fx
        .kernel
        .approve_effect(&effect, "alice", "alice", Some(&sign(&fx.alice, &msg)))
        .is_err());
    // Single use: second submission with the same approval denied
    // (fresh effect idempotency, same approval).
    let approval_id = fx.approve(&effect);
    let env = fx.envelope(&effect, Some(&approval_id));
    assert_eq!(status(&fx.kernel.handle(&env)), "executed");
    let effect2 = fx.effect("pay", "r1", "{\"amount\":10}", 0.0, "R3");
    let env2 = fx.envelope(&effect2, Some(&approval_id));
    assert_eq!(status(&fx.kernel.handle(&env2)), "denied");
}

#[test]
fn replay_nonce_and_fingerprint_denied() {
    let mut fx = fixture();
    let effect = fx.effect("echo", "r1", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "executed");
    // Identical signed bytes replayed.
    assert_eq!(status(&fx.kernel.handle(&env)), "denied");
    // Fresh nonce, same effect fingerprint/idempotency.
    let env2 = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env2)), "denied");
}

#[test]
fn unknown_operation_target_and_capability_denied() {
    let mut fx = fixture();
    let effect = fx.effect("novel_op", "r1", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "denied");

    let effect = fx.effect("echo", "r1", "{\"target\":\"r2\"}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "denied");

    // r5: authority does not cover it and no capability does.
    let effect = fx.effect("echo", "r5", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "denied");
}

#[test]
fn cumulative_budget_enforced() {
    let mut fx = fixture();
    // Two approved pays of 600k each against a 1M budget: second
    // must deny on cumulative spend even though each fits alone.
    for want in ["executed", "denied"] {
        let effect = fx.effect("pay", "r1", "{\"amount\":600000}", 0.0, "R3");
        let approval_id = fx.approve(&effect);
        let env = fx.envelope(&effect, Some(&approval_id));
        assert_eq!(status(&fx.kernel.handle(&env)), want);
    }
}

#[test]
fn durable_state_survives_restart_and_tamper_refuses_boot() {
    let base = std::env::temp_dir().join(format!(
        "uaoxxx-rust-test-{}",
        std::process::id()
    ));
    let state_dir = base.join("state");
    let key_file = base.join("config").join("anchor.key");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();

    let admin = key(1);
    let alice = key(2);
    let bob = key(3);
    let boot = |admin: &SigningKey| {
        Kernel::boot(
            config_with_admin(admin),
            Some(&state_dir),
            Some(&key_file),
            None,
            true,
        )
    };
    let mut fx = Fixture {
        kernel: boot(&admin).unwrap(),
        admin: key(1),
        alice: key(2),
        bob: key(3),
        counter: 0,
    };
    // Enroll + grant + mature through the same fixture steps by
    // rebuilding on the durable kernel.
    for (id, kind, human, k) in [
        ("alice", "agent", "human-alice", &alice),
        ("bob", "human", "human-bob", &bob),
    ] {
        let principal =
            Principal::new(id, kind, Some(human), Some(&pub_hex(k))).unwrap();
        let msg = enrollment_signing_message(&principal, None, Some("dep-test"), false)
            .unwrap();
        fx.kernel
            .register_principal(principal, None, Some(&sign(&admin, &msg)), None)
            .unwrap();
    }
    let expires = now_secs() + 3600.0;
    let ops: Vec<String> = vec!["echo".into()];
    let res: Vec<String> = vec!["r1".into()];
    let msg = grant_signing_message(
        "alice",
        &ops,
        &res,
        1000.0,
        expires,
        3,
        100,
        "R3",
        "auth-durable",
        "grant-nonce-durable",
        Some("dep-test"),
    )
    .unwrap();
    fx.kernel
        .grant_authority(
            "alice",
            ops,
            res.clone(),
            1000.0,
            expires,
            3,
            100,
            "R3",
            "auth-durable",
            "grant-nonce-durable",
            Some(&sign(&admin, &msg)),
        )
        .unwrap();
    let msg = maturation_signing_message(
        "internal:echo",
        "echo",
        &res,
        &[],
        "bob",
        "maturation-durable",
        now_secs() + 3600.0,
        Some("dep-test"),
        None,
    )
    .unwrap();
    fx.kernel
        .mature_capability(
            "internal:echo",
            "bob",
            Some(res),
            None,
            Some(&sign(&bob, &msg)),
            Some("maturation-durable"),
            Some(now_secs() + 3600.0),
        )
        .unwrap();
    fx.kernel.flush().unwrap();
    let effect = fx.effect("echo", "r1", "{}", 0.0, "R0");
    let env = fx.envelope(&effect, None);
    assert_eq!(status(&fx.kernel.handle(&env)), "executed");
    drop(fx);

    // Restart: replay of the same envelope is refused from durable
    // nonce/fingerprint state.
    let mut kernel2 = boot(&admin).unwrap();
    assert_eq!(status(&kernel2.handle(&env)), "denied");
    drop(kernel2);

    // Tamper with the journal: boot must refuse.
    let journal = state_dir.join("journal.jsonl");
    let mut text = std::fs::read_to_string(&journal).unwrap();
    text = text.replacen("alice", "mallory", 1);
    std::fs::write(&journal, text).unwrap();
    assert!(boot(&admin).is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn identity_quorum_requires_three_distinct_registrars() {
    let admin = key(1);
    let registrars: Vec<SigningKey> = (10..15).map(key).collect();
    let mut cfg = config_with_admin(&admin);
    cfg.identity_mode = Some("quorum".to_string());
    cfg.identity_threshold = Some(3);
    cfg.identity_registrars = registrars
        .iter()
        .enumerate()
        .map(|(i, k)| (format!("registrar-{i}"), pub_hex(k)))
        .collect();
    let mut kernel = Kernel::boot(cfg, None, None, None, true).unwrap();
    let bob = key(3);
    let principal =
        Principal::new("bob", "human", Some("human-bob"), Some(&pub_hex(&bob))).unwrap();
    let enroll_msg =
        enrollment_signing_message(&principal, None, Some("dep-test"), false).unwrap();
    let ceremony = |signers: &[usize]| -> Value {
        let rows: Vec<Value> = signers
            .iter()
            .map(|&i| {
                let msg = identity_ceremony_signing_message(
                    &principal,
                    None,
                    &format!("registrar-{i}"),
                    "ceremony-nonce-1",
                    now_secs() + 3600.0,
                    Some("dep-test"),
                    false,
                )
                .unwrap();
                Value::obj(vec![
                    (
                        "registrar_human_id",
                        Value::s(&format!("registrar-{i}")),
                    ),
                    ("public_key_hex", Value::s(&pub_hex(&registrars[i]))),
                    ("signature_hex", Value::s(&sign(&registrars[i], &msg))),
                ])
            })
            .collect();
        Value::obj(vec![
            ("nonce", Value::s("ceremony-nonce-1")),
            ("expires_at", Value::Float(now_secs() + 3600.0)),
            ("signatures", Value::Arr(rows)),
        ])
    };
    // Two registrars: below the 3-of-5 floor.
    assert!(kernel
        .register_principal(
            principal.clone(),
            None,
            Some(&sign(&admin, &enroll_msg)),
            Some(&ceremony(&[0, 1])),
        )
        .is_err());
    // Same registrar twice counts once.
    assert!(kernel
        .register_principal(
            principal.clone(),
            None,
            Some(&sign(&admin, &enroll_msg)),
            Some(&ceremony(&[0, 0, 1])),
        )
        .is_err());
    // Three distinct registrars: enrolled.
    assert!(kernel
        .register_principal(
            principal,
            None,
            Some(&sign(&admin, &enroll_msg)),
            Some(&ceremony(&[0, 1, 2])),
        )
        .is_ok());
}

#[test]
fn mutation_e_lock_signature_and_tamper_refused() {
    use uaoxxx_kernel::lock::{
        build_lock, canonical_lock_bytes, verify_lock, KERNEL_FILES,
    };
    let base = std::env::temp_dir().join(format!(
        "uaoxxx-rust-lock-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let src_dir = base.join("src").join("uaoxxx");
    let rust_dir = base.join("rust");
    std::fs::create_dir_all(src_dir.join("web")).unwrap();
    std::fs::create_dir_all(rust_dir.join("src")).unwrap();
    std::fs::create_dir_all(rust_dir.join("ipc")).unwrap();
    for name in KERNEL_FILES {
        std::fs::write(src_dir.join(name), format!("# {name}\n")).unwrap();
    }
    std::fs::write(rust_dir.join("src").join("lib.rs"), "// kernel\n").unwrap();
    std::fs::write(rust_dir.join("Cargo.toml"), "[package]\n").unwrap();
    std::fs::write(rust_dir.join("Cargo.lock"), "version = 3\n").unwrap();
    std::fs::write(rust_dir.join("rust-toolchain.toml"), "[toolchain]\n").unwrap();
    std::fs::write(rust_dir.join("ipc").join("schema.json"), "{}\n").unwrap();

    let owner = key(42);
    let lock_value = build_lock(&src_dir, Some(&rust_dir), None).unwrap();
    let lock_path = base.join("kernel.lock");
    std::fs::write(&lock_path, lock_value.to_wire()).unwrap();
    let fingerprint = lock_value
        .get("kernel_fingerprint")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    let signature = sign(&owner, &canonical_lock_bytes(&lock_value).unwrap());
    let sig_value = Value::obj(vec![
        ("alg", Value::s("ed25519")),
        ("public_key_hex", Value::s(&pub_hex(&owner))),
        ("signature_hex", Value::s(&signature)),
        ("kernel_fingerprint", Value::s(&fingerprint)),
    ]);
    let sig_path = base.join("kernel.lock.sig");
    std::fs::write(&sig_path, sig_value.to_wire()).unwrap();

    // Correct lock + owner signature verifies (temporary pinned key).
    assert!(verify_lock(
        &lock_path,
        Some(&sig_path),
        Some(&src_dir),
        Some(&rust_dir),
        None,
        Some(&pub_hex(&owner)),
    )
    .is_ok());
    // Wrong pinned key (self-consistent attacker signature) refused.
    assert!(verify_lock(
        &lock_path,
        Some(&sig_path),
        Some(&src_dir),
        Some(&rust_dir),
        None,
        Some(&pub_hex(&key(43))),
    )
    .is_err());
    // Tampered Rust source refused.
    std::fs::write(rust_dir.join("src").join("lib.rs"), "// tampered\n").unwrap();
    assert!(verify_lock(
        &lock_path,
        Some(&sig_path),
        Some(&src_dir),
        Some(&rust_dir),
        None,
        Some(&pub_hex(&owner)),
    )
    .is_err());
    // Missing signature refused, never silently accepted.
    std::fs::write(rust_dir.join("src").join("lib.rs"), "// kernel\n").unwrap();
    std::fs::remove_file(&sig_path).unwrap();
    assert!(verify_lock(
        &lock_path,
        Some(&sig_path),
        Some(&src_dir),
        Some(&rust_dir),
        None,
        Some(&pub_hex(&owner)),
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn authority_type_is_used() {
    // Keep the Authority import exercised for delegation-shaped data.
    let a = Authority::new(
        "a1",
        "alice",
        vec!["echo".into()],
        vec!["r1".into()],
        now_secs() + 60.0,
        10.0,
        1,
        10,
        "R1",
    )
    .unwrap();
    assert!(a.covers("echo", Some("r1"), "R0", 1.0, now_secs()).0);
}
