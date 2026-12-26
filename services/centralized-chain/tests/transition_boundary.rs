//! Static boundary checks for the pure deterministic transition module.
//!
//! These tests scan source text instead of executing transitions: the module must
//! not gain a dependency on the clock, network, storage, HTTP or the application
//! adapter, and the HTTP handlers must no longer mutate state directly.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).expect("read transition source directory") {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().and_then(|value| value.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn transition_module_has_no_clock_network_storage_http_or_adapter_dependencies() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("transition");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(!files.is_empty(), "transition module sources must exist");

    let forbidden = [
        "now_unix",
        "SystemTime",
        "UNIX_EPOCH",
        "Utc::now",
        "chrono",
        "axum",
        "tokio",
        "reqwest",
        "rusqlite",
        "sqlite",
        "DidResolver",
        "controller_resolver",
        "resolve_document",
        "AppState",
        "StateSnapshot",
        "crate::db",
        "crate::api",
        "crate::app",
        "crate::auth",
        "crate::error",
        "std::time",
        "std::net",
        "std::fs",
        "std::process",
        "TcpStream",
        "UdpSocket",
        "Command::new",
    ];
    for file in &files {
        let source = fs::read_to_string(file).expect("read transition source");
        for token in forbidden {
            assert!(
                !source.contains(token),
                "{} must not reference prohibited token `{token}`",
                file.display()
            );
        }
    }
}

#[test]
fn api_handlers_do_not_mutate_state_directly() {
    let source = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("api.rs"),
    )
    .expect("read api.rs");
    let forbidden = [
        ".anchors.insert(",
        ".anchors.get_mut(",
        ".next_anchor_seq =",
        ".next_participant_id =",
        ".participants.insert(",
        ".participants.get_mut(",
        ".service_identities.insert(",
        ".service_identities.get_mut(",
        ".host_bindings.insert(",
        ".host_bindings.get_mut(",
        ".dids.insert(",
        ".dids.get_mut(",
        ".role_bindings.push(",
        ".anchor_types.insert(",
        ".business_types.insert(",
        ".anchor_idempotency",
        ".account_participant.insert(",
        ".did_participant.insert(",
    ];
    for token in forbidden {
        assert!(
            !source.contains(token),
            "api.rs must not mutate state directly (`{token}`); use a transition command"
        );
    }
}
