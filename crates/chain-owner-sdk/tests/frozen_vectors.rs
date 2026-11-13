//! Frozen, cross-implementation vectors for the M1 shared domain.
//!
//! These values are intentionally hard-coded: changing them is a contract
//! change and requires review. They complement the round-trip tests in the
//! modules.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_owner_sdk::governance::{delegated_anchor_payload_hash, registration_signing_input};
use chain_owner_sdk::proof::encode_signature_hex;
use chain_owner_sdk::{BusinessType, ChainRole, GovernanceProof, ProofPurpose, RegistrationFields};

const VC_HASH: &str = "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn registration_signing_input_is_frozen() {
    let fields = RegistrationFields {
        participant_id: 7,
        controller_did: "did:web:issuer.example.com".into(),
        operator: "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty".into(),
        chain_role: ChainRole::Issuer,
        business_types: vec![BusinessType::EmailGateway, BusinessType::Warrant],
        authorized_domains: vec!["a.example.com".into(), "b.example.com".into()],
    };
    let bytes = registration_signing_input(&fields).unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "ParticipantRegistration-v1\n7\ndid:web:issuer.example.com\n5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty\nIssuer\nEmailGateway,Warrant\na.example.com,b.example.com"
    );
}

#[test]
fn delegated_payload_hash_is_frozen() {
    let hash = delegated_anchor_payload_hash(
        "did:key:z6MkIssuer",
        "did:key:z6MkSubject",
        "EmailBindingVC",
        VC_HASH,
    )
    .unwrap();
    assert_eq!(
        hash,
        "blake2b:9ff683802e326bf6d583e1295785c0ad6f13a3126516be8684fad2db09272486"
    );
}

#[test]
fn governance_proof_canonical_json_is_frozen() {
    let proof = GovernanceProof {
        version: GovernanceProof::VERSION,
        purpose: ProofPurpose::ParticipantRegistration,
        signer_did: Some("did:key:z6MkIssuer".into()),
        participant_id: 7,
        timestamp: 1_700_000_000,
        controller_did: Some("did:web:issuer.example.com".into()),
        new_operator: None,
        new_controller_did: None,
        did_web_doc_hash: None,
        signature: vec![1, 2, 3],
    };
    let bytes = proof.to_bytes().unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        r#"{"controller_did":"did:web:issuer.example.com","did_web_doc_hash":null,"new_controller_did":null,"new_operator":null,"participant_id":7,"purpose":"participant_registration","signature":[1,2,3],"signer_did":"did:key:z6MkIssuer","timestamp":1700000000,"version":1}"#
    );
    assert_eq!(encode_signature_hex(&proof.signature), "010203");
}

#[test]
fn proof_roundtrip_preserves_all_fields() {
    let proof = GovernanceProof {
        version: GovernanceProof::VERSION,
        purpose: ProofPurpose::OperatorRotation,
        signer_did: None,
        participant_id: 9,
        timestamp: 1_700_000_001,
        controller_did: None,
        new_operator: Some("5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty".into()),
        new_controller_did: None,
        did_web_doc_hash: None,
        signature: vec![4; 64],
    };
    let decoded = GovernanceProof::from_bytes(&proof.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded, proof);
}
