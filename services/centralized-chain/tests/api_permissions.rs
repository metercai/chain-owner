//! Permission and signature checks against a live service.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use centralized_chain_service::{AppState, GenesisParticipant, ServiceConfig, router};
use chain_sdk::{BusinessType, ChainRole};
use keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};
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
        "valid_until": 0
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
        "valid_until": 0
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
        "valid_until": 0
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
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
