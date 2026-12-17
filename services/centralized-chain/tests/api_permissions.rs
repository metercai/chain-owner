//! Permission and signature checks against a live service.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use centralized_chain_service::{AppState, GenesisParticipant, ServiceConfig, router};
use chain_sdk::keyvault_core::crypto::{
    decode_did_key_pubkey, ed25519::verify, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};
use chain_sdk::{AttestedAnchor, BusinessType, ChainRole, SelfIdentityBinding};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct Fixture {
    base: String,
    vault: MemoryKeystore,
    owner: KeyId,
    issuer: KeyId,
    verifier: KeyId,
}

async fn fixture() -> Fixture {
    let vault = MemoryKeystore::new();
    let owner = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let issuer = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let verifier = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let ss58 = |key: &KeyId| key.0.strip_prefix("chain-account/").unwrap().to_string();

    let mut config = ServiceConfig::default();
    config.service.listen = "127.0.0.1:0".into();
    config.service.root_controller = ss58(&owner);
    config.storage.url = "sqlite://:memory:".into();
    config.genesis.root_controller = ss58(&owner);
    config.genesis.mode = "if-empty".into();
    config.genesis.participants = vec![
        GenesisParticipant {
            participant_id: 0,
            controller_did: "did:web:identity.example.com:chain-owner".into(),
            operator: ss58(&owner),
            chain_role: ChainRole::ChainOwner,
            business_types: vec![BusinessType::ChainOwner],
            authorized_domains: vec![],
            active: true,
        },
        GenesisParticipant {
            participant_id: 1,
            controller_did: "did:web:issuer.example.com".into(),
            operator: ss58(&issuer),
            chain_role: ChainRole::Issuer,
            business_types: vec![BusinessType::Warrant],
            authorized_domains: vec!["issuer.example.com".into()],
            active: true,
        },
        GenesisParticipant {
            participant_id: 2,
            controller_did: "did:web:verifier.example.com".into(),
            operator: ss58(&verifier),
            chain_role: ChainRole::Verifier,
            business_types: vec![BusinessType::RelyingParty],
            authorized_domains: vec![],
            active: true,
        },
    ];
    config.admin_token = Some("test-admin".into());
    config.attestation.seed_hex = "11".repeat(32);
    let state = AppState::new(config).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router(state)).await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    Fixture {
        base: format!("http://{address}"),
        vault,
        owner,
        issuer,
        verifier,
    }
}

async fn post(
    fixture: &Fixture,
    key: &KeyId,
    op: &str,
    path: &str,
    body: Value,
) -> reqwest::Response {
    let canonical = chain_sdk::canonical_json(&body).unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(op.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(&canonical);
    let signature = fixture
        .vault
        .sign_checked(
            key,
            &payload,
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0;
    reqwest::Client::new()
        .post(format!("{}{path}", fixture.base))
        .header("x-chain-signer", &key.0)
        .header("x-chain-signature", hex::encode(signature))
        .header("x-chain-op", op)
        .json(&body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn verifier_cannot_create_anchor() {
    let fixture = fixture().await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"}
    });
    let response = post(
        &fixture,
        &fixture.verifier,
        "create_anchor",
        "/anchors",
        body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn issuer_can_create_anchor_after_registration() {
    let fixture = fixture().await;
    let register = json!({"anchor_type": {"kind": "EmailBinding"}});
    let response = post(
        &fixture,
        &fixture.owner,
        "register_anchor_type",
        "/anchor-types",
        register,
    )
    .await;
    assert!(response.status().is_success());

    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let value: Value = response.json().await.unwrap();
    let anchor_id = value["anchor_id"].as_str().unwrap();

    let anchor: Value = reqwest::get(format!("{}/anchors/{anchor_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anchor["submitter_id"], 1);
    assert_eq!(anchor["issuer_did"], "did:web:issuer.example.com");
}

#[tokio::test]
async fn non_root_cannot_register_participant() {
    let fixture = fixture().await;
    let body = json!({
        "controller_did": "did:web:new.example.com",
        "operator": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        "chain_role": "Issuer",
        "business_types": [],
        "authorized_domains": [],
        "did_signature": "00"
    });
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_participant",
        "/participants",
        body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn invalid_signature_is_rejected() {
    let fixture = fixture().await;
    let body = json!({"anchor_type": {"kind": "EmailBinding"}, "payload_hash": "blake2b:aa", "valid_until": 0});
    let canonical = chain_sdk::canonical_json(&body).unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/anchors", fixture.base))
        .header("x-chain-signer", &fixture.issuer.0)
        .header("x-chain-signature", "00".repeat(64))
        .header("x-chain-op", "create_anchor")
        .body(canonical)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn business_types_do_not_affect_authorization() {
    let fixture = fixture().await;
    let register = json!({"anchor_type": {"kind": "EmailBinding"}});
    let response = post(
        &fixture,
        &fixture.owner,
        "register_anchor_type",
        "/anchor-types",
        register,
    )
    .await;
    assert!(response.status().is_success());

    // Issuer has business_types = [Warrant], not EmailBinding, but may still
    // create an EmailBinding anchor: authorization only uses chain_role.
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:bb",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
}

async fn register_anchor_type(fixture: &Fixture, anchor_type: &str) {
    let register = json!({"anchor_type": {"kind": anchor_type}});
    let response = post(
        fixture,
        &fixture.owner,
        "register_anchor_type",
        "/anchor-types",
        register,
    )
    .await;
    assert!(response.status().is_success());
}

#[tokio::test]
async fn create_anchor_rejects_unauthorized_subject_domain() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@other.example.com"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["code"], "DOMAIN_NOT_AUTHORIZED");
}

#[tokio::test]
async fn create_anchor_requires_matching_subject_kind() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;

    let missing = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0
    });
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        missing,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);

    let wrong = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Domain", "value": "issuer.example.com"}
    });
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        wrong,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn key_encryption_anchor_persists_subject_and_public_payload() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "KeyEncryption").await;
    let body = json!({
        "anchor_type": {"kind": "KeyEncryption"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "public_payload": {"enc_pub_b64": "AAAA"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let created: Value = response.json().await.unwrap();
    let anchor_id = created["anchor_id"].as_str().unwrap();

    let anchor: Value = reqwest::get(format!("{}/anchors/{anchor_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        anchor["subject"],
        json!({"kind":"Email","value":"alice@issuer.example.com"})
    );
    assert_eq!(anchor["public_payload"], json!({"enc_pub_b64":"AAAA"}));
}

#[tokio::test]
async fn anchor_attestation_proofs_are_nonce_bound() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let created: Value = response.json().await.unwrap();
    let anchor_id = created["anchor_id"].as_str().unwrap();

    let response = reqwest::get(format!(
        "{}/anchors/{anchor_id}/attested?nonce=bm9uY2U",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let attested: AttestedAnchor = response.json().await.unwrap();
    assert_eq!(attested.proof.version, 1);
    assert_eq!(attested.proof.nonce, "bm9uY2U");

    let signer_seed: [u8; 32] = [0x11; 32];
    let signer = SigningKey::from_bytes(&signer_seed);
    let expected_did = encode_did_key(&signer.verifying_key().to_bytes());
    assert_eq!(attested.proof.signer, expected_did);

    let input = format!(
        "AnchorAttestation-v1\n{}\n{}\n{}",
        attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
    );
    let public = decode_did_key_pubkey(&attested.proof.signer).unwrap();
    let signature = hex::decode(&attested.proof.signature).unwrap();
    assert!(verify(&public, input.as_bytes(), &signature));

    let record: chain_sdk::AnchorRecord = serde_json::from_str(&attested.anchor_json).unwrap();
    assert_eq!(record.anchor_id, anchor_id);

    let response = reqwest::get(format!("{}/anchors/{anchor_id}/attested", fixture.base))
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn did_records_are_readable_after_create_update_delete() {
    let fixture = fixture().await;
    let did = "did:web:issuer.example.com";
    let create = json!({"did": did, "doc_hash": "blake2b:aa"});
    let response = post(&fixture, &fixture.owner, "create_did", "/dids", create).await;
    assert!(response.status().is_success());

    let record: Value = reqwest::get(format!("{}/dids/{did}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["did"], did);
    assert_eq!(record["method"], "web");

    let update = json!({"new_hash": "blake2b:bb"});
    let response = post(
        &fixture,
        &fixture.owner,
        "update_did",
        &format!("/dids/{did}/update"),
        update,
    )
    .await;
    assert!(response.status().is_success());
    let record: Value = reqwest::get(format!("{}/dids/{did}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["doc_hash"], "blake2b:bb");

    let response = post(
        &fixture,
        &fixture.owner,
        "delete_did",
        &format!("/dids/{did}/delete"),
        json!({}),
    )
    .await;
    assert!(response.status().is_success());
    let response = reqwest::get(format!("{}/dids/{did}", fixture.base))
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn anchor_list_requires_a_subject_filter() {
    let fixture = fixture().await;
    let full = reqwest::get(format!("{}/anchors", fixture.base))
        .await
        .unwrap();
    assert_eq!(full.status(), reqwest::StatusCode::BAD_REQUEST);
    let scoped = reqwest::get(format!(
        "{}/anchors?subject=alice%40issuer.example.com",
        fixture.base
    ))
    .await
    .unwrap();
    assert!(scoped.status().is_success());
    let anchors: Value = scoped.json().await.unwrap();
    assert!(anchors.as_array().unwrap().is_empty());
}

fn service_credential(
    fixture: &Fixture,
    service_id: &str,
    did: &str,
    subject_kind: &str,
    role: &str,
    epoch: u64,
) -> Value {
    let authority = fixture
        .issuer
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let mut binding = SelfIdentityBinding {
        version: 1,
        binding_id: format!("binding-{epoch}"),
        service_id: service_id.to_string(),
        subject_did: did.to_string(),
        subject_kind: subject_kind.to_string(),
        roles: vec![role.to_string()],
        scope_kind: "system".into(),
        scope_id: service_id.to_string(),
        authority_kind: "chain_account".into(),
        authority,
        issued_at: 1,
        valid_from: 0,
        valid_until: None,
        epoch,
        signature: String::new(),
    };
    let preimage = binding.canonical_preimage();
    let signature = futures_executor::block_on(async {
        fixture
            .vault
            .sign_checked(
                &fixture.issuer,
                preimage.as_bytes(),
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .unwrap()
    });
    binding.signature = hex::encode(signature.0);
    serde_json::to_value(binding).unwrap()
}

#[tokio::test]
async fn service_registry_and_service_id_anchor_flow() {
    let fixture = fixture().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();

    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({
            "operator": issuer_ss58,
            "service_kind": "base_gateway",
            "scope_id": "service:base",
            "authority_signature": ""
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service",
        "/services",
        json!({"service_id": "service:base", "service_kind": "base_gateway"}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let credential = service_credential(
        &fixture,
        "service:base",
        "did:web:issuer.example.com",
        "issuer_did",
        "issuer",
        1,
    );
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_did",
        "/services/service:base/dids",
        json!({
            "did": "did:web:issuer.example.com",
            "role": "issuer",
            "credential": credential
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let service: Value = reqwest::get(format!("{}/services/service:base", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(service["issuer_did"]["did"], "did:web:issuer.example.com");
    assert_eq!(service["issuer_did"]["state"], "active");

    let response = post(
        &fixture,
        &fixture.owner,
        "register_anchor_type",
        "/anchor-types",
        json!({"anchor_type": {"kind": "EmailBinding"}}),
    )
    .await;
    assert!(response.status().is_success());

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        json!({
            "anchor_type": {"kind": "EmailBinding"},
            "payload_hash": "blake2b:aa",
            "valid_until": 0,
            "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
            "service_id": "service:base"
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let created: Value = response.json().await.unwrap();
    let anchor: Value = reqwest::get(format!(
        "{}/anchors/{}",
        fixture.base,
        created["anchor_id"].as_str().unwrap()
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(anchor["service_id"], "service:base");

    let response = post(
        &fixture,
        &fixture.issuer,
        "revoke_service_did",
        "/services/service:base/dids/did:web:issuer.example.com/revoke",
        json!({}),
    )
    .await;
    assert!(response.status().is_success());
    let service: Value = reqwest::get(format!("{}/services/service:base", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(service["issuer_did"]["state"], "revoked");
}
