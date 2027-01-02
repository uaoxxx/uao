//! uaoxxx-kernel binary: official boot verifies kernel.lock
//! (Python files + Rust source + Cargo.lock + owner signature)
//! before serving; `--skip-kernel-lock` is a declared development
//! mode announced in status, never the official path.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use uaoxxx_kernel::json::{parse, Value};
use uaoxxx_kernel::kernel::{Config, Kernel};
use uaoxxx_kernel::lock;

fn usage() -> &'static str {
    "usage:\n  uaoxxx-kernel serve --socket PATH --config PATH [--state-dir PATH --anchor-key-file PATH]\n                      [--kernel-lock PATH --src-dir PATH --rust-dir PATH]\n                      [--binary-sha256 HEX] [--skip-kernel-lock]\n  uaoxxx-kernel write-lock --kernel-lock PATH --src-dir PATH [--rust-dir PATH] [--binary-sha256 HEX]\n  uaoxxx-kernel fingerprint --src-dir PATH [--rust-dir PATH]"
}

struct Args {
    socket: Option<PathBuf>,
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    anchor_key_file: Option<PathBuf>,
    kernel_lock: Option<PathBuf>,
    src_dir: Option<PathBuf>,
    rust_dir: Option<PathBuf>,
    binary_sha256: Option<String>,
    skip_kernel_lock: bool,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut args = Args {
        socket: None,
        config: None,
        state_dir: None,
        anchor_key_file: None,
        kernel_lock: None,
        src_dir: None,
        rust_dir: None,
        binary_sha256: None,
        skip_kernel_lock: false,
    };
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let value = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            rest.get(*i)
                .cloned()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag {
            "--socket" => args.socket = Some(PathBuf::from(value(&mut i)?)),
            "--config" => args.config = Some(PathBuf::from(value(&mut i)?)),
            "--state-dir" => args.state_dir = Some(PathBuf::from(value(&mut i)?)),
            "--anchor-key-file" => {
                args.anchor_key_file = Some(PathBuf::from(value(&mut i)?))
            }
            "--kernel-lock" => {
                args.kernel_lock = Some(PathBuf::from(value(&mut i)?))
            }
            "--src-dir" => args.src_dir = Some(PathBuf::from(value(&mut i)?)),
            "--rust-dir" => args.rust_dir = Some(PathBuf::from(value(&mut i)?)),
            "--binary-sha256" => args.binary_sha256 = Some(value(&mut i)?),
            "--skip-kernel-lock" => args.skip_kernel_lock = true,
            other => return Err(format!("unknown argument {other:?}\n{}", usage())),
        }
        i += 1;
    }
    Ok(args)
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().collect();
    let Some(command) = argv.get(1).map(String::as_str) else {
        return Err(usage().to_string());
    };
    let args = parse_args(&argv[2..])?;
    match command {
        "fingerprint" => {
            let src_dir = args.src_dir.ok_or("--src-dir required")?;
            let mut pairs = vec![(
                "python_fingerprint".to_string(),
                Value::s(&lock::python_kernel_fingerprint(&src_dir)?),
            )];
            if let Some(rust_dir) = &args.rust_dir {
                let (fp, files) = lock::rust_kernel_fingerprint(rust_dir)?;
                pairs.push(("rust_fingerprint".to_string(), Value::s(&fp)));
                pairs.push((
                    "rust_files".to_string(),
                    Value::Arr(files.iter().map(|f| Value::s(f)).collect()),
                ));
                pairs.push((
                    "cargo_lock_sha256".to_string(),
                    Value::s(&lock::file_sha256(&rust_dir.join("Cargo.lock"))?),
                ));
            }
            println!("{}", Value::Obj(pairs).to_wire());
            Ok(())
        }
        "write-lock" => {
            // Regenerates kernel.lock content only. Signing is
            // owner-only (python -m uaoxxx.cli sign-lock) and is
            // never done here.
            let lock_path = args.kernel_lock.ok_or("--kernel-lock required")?;
            let src_dir = args.src_dir.ok_or("--src-dir required")?;
            let lock_value = lock::build_lock(
                &src_dir,
                args.rust_dir.as_deref(),
                args.binary_sha256.as_deref(),
            )?;
            // Pretty print like kernel_lock.write_lock (indent=2,
            // sort_keys) for reviewable diffs.
            let mut text = pretty_json(&lock_value);
            text.push('\n');
            std::fs::write(&lock_path, text)
                .map_err(|e| format!("cannot write kernel.lock: {e}"))?;
            println!(
                "kernel.lock written to {} (unsigned; owner signature required before official boot)",
                lock_path.display()
            );
            Ok(())
        }
        "serve" => {
            let socket = args.socket.ok_or("--socket required")?;
            let config_path = args.config.ok_or("--config required")?;
            let config_raw = std::fs::read(&config_path)
                .map_err(|e| format!("config unreadable: {e}"))?;
            let config_value = parse(&config_raw)
                .map_err(|e| format!("config is not JSON: {}", e.0))?;
            let config = Config::from_value(&config_value)?;
            let lock_report = if args.skip_kernel_lock {
                eprintln!(
                    "WARNING: --skip-kernel-lock declared; this is NOT the official locked boot path"
                );
                None
            } else {
                let lock_path = args
                    .kernel_lock
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("kernel.lock"));
                let src_dir = args
                    .src_dir
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("src/uaoxxx"));
                let rust_dir = args
                    .rust_dir
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("rust"));
                Some(lock::verify_lock(
                    &lock_path,
                    None,
                    Some(&src_dir),
                    Some(&rust_dir),
                    args.binary_sha256.as_deref(),
                    None,
                )?)
            };
            let anchor_key_file = args.anchor_key_file.clone().or_else(|| {
                std::env::var("UAOXXX_ANCHOR_KEY_FILE")
                    .ok()
                    .map(PathBuf::from)
            });
            let kernel = Kernel::boot(
                config,
                args.state_dir.as_deref(),
                anchor_key_file.as_deref(),
                lock_report,
                args.skip_kernel_lock,
            )?;
            eprintln!(
                "uaoxxx-kernel serving on {} (kernel_lock_skipped={})",
                socket.display(),
                args.skip_kernel_lock
            );
            uaoxxx_kernel::ipc::serve(&socket, kernel)
        }
        other => Err(format!("unknown command {other:?}\n{}", usage())),
    }
}

fn pretty_json(v: &Value) -> String {
    fn write(v: &Value, indent: usize, out: &mut String) {
        match v {
            Value::Obj(pairs) => {
                let mut sorted: Vec<&(String, Value)> = pairs.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                if sorted.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (k, val)) in sorted.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    out.push_str(&Value::s(k).to_wire());
                    out.push_str(": ");
                    write(val, indent + 1, out);
                    if i + 1 < sorted.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
            Value::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    write(item, indent + 1, out);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push(']');
            }
            other => out.push_str(&other.to_wire()),
        }
    }
    let mut out = String::new();
    write(v, 0, &mut out);
    out
}

fn main() {
    if let Err(why) = run() {
        eprintln!("uaoxxx-kernel: {why}");
        std::process::exit(1);
    }
}
