//! Unix-socket IPC server: one JSON line per request, one JSON
//! line per response (schema: rust/ipc/schema.json).
//! Thread per connection, bounded concurrency, per-connection
//! timeout, 1 MiB request cap — one idle client cannot block others
//! (I-05), abrupt disconnects are caught per connection (I-06).
//! The socket file is 0600; filesystem permissions are the transport
//! boundary for admin methods, whose payloads are additionally
//! signature-verified inside the kernel.

use crate::categories::VResult;
use crate::json::{parse, Value};
use crate::kernel::Kernel;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_REQUEST_BYTES: usize = 1 << 20;
pub const MAX_CONNECTIONS: usize = 64;

pub fn serve(socket_path: &Path, kernel: Kernel) -> VResult<()> {
    if socket_path.exists() {
        std::fs::remove_file(socket_path)
            .map_err(|e| format!("cannot remove stale socket: {e}"))?;
    }
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create socket directory: {e}"))?;
        }
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("cannot bind {}: {e}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot chmod socket: {e}"))?;
    let kernel = Arc::new(Mutex::new(kernel));
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            // Capacity: fail closed, never queue unboundedly.
            let mut stream = stream;
            let _ = stream.write_all(
                b"{\"status\":\"denied\",\"reason\":\"capacity exceeded\"}\n",
            );
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let kernel = Arc::clone(&kernel);
        let active = Arc::clone(&active);
        std::thread::spawn(move || {
            handle_connection(stream, &kernel);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn handle_connection(stream: UnixStream, kernel: &Arc<Mutex<Kernel>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut writer = stream;
    loop {
        let mut line = Vec::new();
        // Bounded read: at most MAX_REQUEST_BYTES + newline.
        let mut limited = reader.by_ref().take((MAX_REQUEST_BYTES + 2) as u64);
        let mut buf = Vec::new();
        match limited.read_until(b'\n', &mut buf) {
            Ok(0) => return,
            Ok(_) => line = buf,
            Err(_) => return,
        }
        if line.len() > MAX_REQUEST_BYTES + 1 {
            let _ = writer.write_all(
                b"{\"status\":\"denied\",\"reason\":\"request too large\"}\n",
            );
            return;
        }
        let trimmed: Vec<u8> = line
            .iter()
            .copied()
            .filter(|b| *b != b'\n' && *b != b'\r')
            .collect();
        if trimmed.is_empty() {
            continue;
        }
        let response = match parse(&trimmed) {
            Ok(req) => {
                if req.as_obj().is_none() {
                    Value::obj(vec![
                        ("status", Value::s("denied")),
                        ("reason", Value::s("request must be a JSON object")),
                    ])
                } else {
                    match kernel.lock() {
                        Ok(mut guard) => guard.handle(&req),
                        Err(_) => Value::obj(vec![
                            ("status", Value::s("unknown_outcome")),
                            (
                                "reason",
                                Value::s("kernel lock poisoned; outcome unknown"),
                            ),
                        ]),
                    }
                }
            }
            Err(_) => Value::obj(vec![
                ("status", Value::s("denied")),
                ("reason", Value::s("malformed request")),
            ]),
        };
        let mut out = response.to_wire().into_bytes();
        out.push(b'\n');
        if writer.write_all(&out).is_err() {
            return;
        }
        let _ = writer.flush();
    }
}

