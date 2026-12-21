//! M3.0a V2: consume the same golden wire fixtures as chain-sdk.
//!
//! CI checks out the chain-sdk tag pinned in `Cargo.toml` into `.ci/chain-sdk`
//! and sets `CHAIN_OWNER_CHAIN_SDK_DIR`. Local development may instead use a
//! sibling `../chain-sdk` checkout.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use chain_sdk::{AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor};

fn fixture_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("CHAIN_OWNER_CHAIN_SDK_DIR") {
        let dir = PathBuf::from(root).join("tests/fixtures/m3");
        assert!(
            dir.is_dir(),
            "CHAIN_OWNER_CHAIN_SDK_DIR does not contain shared chain-sdk fixtures: {}",
            dir.display()
        );
        return dir;
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let candidates = [
        repo_root.join("../chain-sdk/tests/fixtures/m3"),
        repo_root.join(".ci/chain-sdk/tests/fixtures/m3"),
    ];
    candidates
        .into_iter()
        .find(|dir| dir.is_dir())
        .unwrap_or_else(|| {
            panic!(
                "shared chain-sdk m3 fixtures not found; set CHAIN_OWNER_CHAIN_SDK_DIR to a chain-sdk checkout or place one at {}",
                repo_root.join(".ci/chain-sdk").display()
            )
        })
}

fn fixture(name: &str) -> String {
    let path = fixture_dir().join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

#[test]
fn shared_anchor_and_attestation_fixtures_decode_to_the_same_types() {
    let record: AnchorRecord = serde_json::from_str(&fixture("anchor_record.json")).unwrap();
    assert_eq!(record.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        record.subject,
        Some(AnchorSubject::Email("alice@example.com".into()))
    );
    let attested: AttestedAnchor = serde_json::from_str(&fixture("attested_anchor.json")).unwrap();
    assert_eq!(
        format!(
            "AnchorAttestation-v1\n{}\n{}\n{}",
            attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
        ),
        fixture("attested_anchor_input.txt").trim_end()
    );
}
