//! M3.0a V2: consume the same golden wire fixtures as chain-sdk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use chain_sdk::{AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor};

fn fixture_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../chain-sdk/tests/fixtures/m3")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_dir().join(name)).unwrap()
}

#[test]
fn shared_anchor_and_attestation_fixtures_decode_to_the_same_types() {
    let record: AnchorRecord = serde_json::from_str(&fixture("anchor_record.json")).unwrap();
    assert_eq!(record.anchor_type, AnchorType::KeyEncryption);
    assert_eq!(
        record.subject,
        Some(AnchorSubject::Email("alice@example.com".into()))
    );
    let attested: AttestedAnchor =
        serde_json::from_str(&fixture("attested_anchor.json")).unwrap();
    assert_eq!(
        format!(
            "AnchorAttestation-v1\n{}\n{}\n{}",
            attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
        ),
        fixture("attested_anchor_input.txt").trim_end()
    );
}
