//! Permission and signature checks against a live service.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use centralized_chain_service::{AppState, GenesisParticipant, ServiceConfig, router};
use chain_owner_sdk::authority::PlatformAuthorityDelegation;
use chain_owner_sdk::governance::{
    controller_did_rotation_signing_input, operator_rotation_signing_input,
};
use chain_owner_sdk::proof::{build_controller_did_proof, build_operator_rotation_proof};
use chain_sdk::keyvault_core::crypto::{
    decode_did_key_pubkey, ed25519::verify, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};
use chain_sdk::{AttestedAnchor, BusinessType, ChainRole, SelfIdentityBinding, ServiceKind};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const DEFAULT_SERVICE_ID: &str = "service:fixture";
const SECOND_SERVICE_ID: &str = "service:second";

struct Fixture {
    base: String,
    state: Arc<AppState>,
    vault: Arc<MemoryKeystore>,
    owner: KeyId,
    issuer: KeyId,
    verifier: KeyId,
    config: ServiceConfig,
    server: tokio::task::JoinHandle<()>,
}

async fn fixture_with_storage(seed: Option<String>, storage_url: &str) -> Fixture {
    let vault = Arc::new(MemoryKeystore::new());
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
    config.storage.url = storage_url.to_string();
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
    config.attestation.seed_hex = seed.unwrap_or_default();
    spawn_fixture(config, vault, owner, issuer, verifier).await
}

async fn spawn_fixture(
    config: ServiceConfig,
    vault: Arc<MemoryKeystore>,
    owner: KeyId,
    issuer: KeyId,
    verifier: KeyId,
) -> Fixture {
    let state = AppState::new(config.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router_state = state.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(router_state)).await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let fixture = Fixture {
        base: format!("http://{address}"),
        state,
        vault,
        owner,
        issuer,
        verifier,
        config,
        server,
    };
    ensure_fixture_service(&fixture).await;
    fixture
}

async fn restart_fixture(fixture: Fixture) -> Fixture {
    let Fixture {
        base: _,
        state,
        vault,
        owner,
        issuer,
        verifier,
        config,
        server,
    } = fixture;
    server.abort();
    let _ = server.await;
    drop(state);
    spawn_fixture(config, vault, owner, issuer, verifier).await
}

async fn shutdown_fixture(fixture: Fixture) -> ServiceConfig {
    let Fixture {
        state,
        server,
        config,
        ..
    } = fixture;
    server.abort();
    let _ = server.await;
    drop(state);
    config
}

async fn fixture_with_seed(seed: Option<String>) -> Fixture {
    fixture_with_storage(seed, "sqlite://:memory:").await
}

async fn fixture() -> Fixture {
    fixture_with_seed(Some("11".repeat(32))).await
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signer_did(seed: u8) -> String {
    let signer = SigningKey::from_bytes(&[seed; 32]);
    encode_did_key(&signer.verifying_key().to_bytes())
}

fn verify_attestation(
    domain: &str,
    record_json: &str,
    proof: &Value,
    expected_signer: &str,
    expected_nonce: &str,
) {
    assert_eq!(proof["version"], 1);
    assert_eq!(proof["nonce"], expected_nonce);
    assert_eq!(proof["signer"], expected_signer);
    let input = format!(
        "{domain}\n{}\n{}\n{record_json}",
        proof["nonce"].as_str().unwrap(),
        proof["attested_at"].as_u64().unwrap()
    );
    let public = decode_did_key_pubkey(expected_signer).unwrap();
    let signature = hex::decode(proof["signature"].as_str().unwrap()).unwrap();
    assert!(verify(&public, input.as_bytes(), &signature));
}

async fn post(
    fixture: &Fixture,
    key: &KeyId,
    op: &str,
    path: &str,
    body: Value,
) -> reqwest::Response {
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let signature = sign_request(fixture, key, op, path, &body, timestamp, &nonce).await;
    signed_http(fixture, key, op, path, &body, &signature, timestamp, &nonce)
        .send()
        .await
        .unwrap()
}

async fn sign_request(
    fixture: &Fixture,
    key: &KeyId,
    op: &str,
    path: &str,
    body: &Value,
    timestamp: u64,
    nonce: &str,
) -> String {
    let canonical = chain_sdk::canonical_json(body).unwrap();
    let payload = chain_sdk::request_auth::request_signing_input(
        "POST", path, op, timestamp, nonce, &canonical,
    );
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
    hex::encode(signature)
}

#[allow(clippy::too_many_arguments)]
fn signed_http(
    fixture: &Fixture,
    key: &KeyId,
    op: &str,
    path: &str,
    body: &Value,
    signature: &str,
    timestamp: u64,
    nonce: &str,
) -> reqwest::RequestBuilder {
    reqwest::Client::new()
        .post(format!("{}{path}", fixture.base))
        .header("x-chain-version", "2")
        .header("x-chain-timestamp", timestamp.to_string())
        .header("x-chain-nonce", nonce)
        .header("x-chain-signer", &key.0)
        .header("x-chain-signature", signature)
        .header("x-chain-op", op)
        .json(body)
}

#[tokio::test]
async fn verifier_cannot_create_anchor() {
    let fixture = fixture().await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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
async fn address_fact_anchors_have_one_service_owner() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    register_anchor_type(&fixture, "KeyEncryption").await;
    ensure_issuer_service(&fixture, SECOND_SERVICE_ID, 2).await;

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "Alice@issuer.example.com",
            0,
            "blake2b:first",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "KeyEncryption",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:second",
        ),
    )
    .await;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "another active fact anchor under the same service is allowed"
    );

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "ALICE@issuer.example.com",
            0,
            "blake2b:conflict",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ADDRESS_ISSUER_CONFLICT");
    assert_eq!(error["details"]["requested_service_id"], SECOND_SERVICE_ID);
    assert_eq!(error["details"]["existing_service_id"], DEFAULT_SERVICE_ID);
    assert_eq!(
        error["details"]["subject"]["value"],
        "alice@issuer.example.com"
    );
    assert!(error["details"]["existing_anchor_id"].is_string());

    let listed: Value = reqwest::get(format!(
        "{}/anchors?subject=alice%40issuer.example.com",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(
        listed.as_array().unwrap().len(),
        2,
        "a refused create must not add an anchor"
    );

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "bob@issuer.example.com",
            0,
            "blake2b:bob",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn revoked_address_anchor_releases_service_ownership() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    ensure_issuer_service(&fixture, SECOND_SERVICE_ID, 2).await;

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:first",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let first_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:conflict",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let response = post(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &format!("/anchors/{first_id}/revoke"),
        json!({}),
    )
    .await;
    assert!(response.status().is_success());

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:new-owner",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn expired_anchor_does_not_own_address_but_cannot_be_renewed_after_a_new_owner() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    ensure_issuer_service(&fixture, SECOND_SERVICE_ID, 2).await;

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            1,
            "blake2b:expired",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let expired_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "alice@issuer.example.com",
            now_unix() + 3_600,
            "blake2b:new-owner",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let new_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let response = post(
        &fixture,
        &fixture.issuer,
        "renew_anchor",
        &format!("/anchors/{expired_id}/renew"),
        json!({"valid_until": now_unix() + 7_200}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ADDRESS_ISSUER_CONFLICT");
    assert_eq!(error["details"]["existing_anchor_id"], new_id);

    let old: Value = reqwest::get(format!("{}/anchors/{expired_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(old["valid_until"], 1, "a refused renew must not mutate");

    let response = post(
        &fixture,
        &fixture.issuer,
        "renew_anchor",
        &format!("/anchors/{new_id}/renew"),
        json!({"valid_until": now_unix() + 7_200}),
    )
    .await;
    assert!(
        response.status().is_success(),
        "the current owner can still renew its own anchor"
    );
}

#[tokio::test]
async fn concurrent_services_cannot_both_claim_one_address() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    ensure_issuer_service(&fixture, SECOND_SERVICE_ID, 2).await;

    let first = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:first",
        ),
    );
    let second = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            SECOND_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:second",
        ),
    );
    let (first, second) = tokio::join!(first, second);
    let statuses = [first.status(), second.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == reqwest::StatusCode::CREATED)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == reqwest::StatusCode::CONFLICT)
            .count(),
        1
    );

    let listed: Value = reqwest::get(format!(
        "{}/anchors?subject=alice%40issuer.example.com",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn issuer_rotation_within_one_service_keeps_address_ownership() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:old-issuer",
        ),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let response = post(
        &fixture,
        &fixture.owner,
        "update_authorized_domains",
        "/participants/0/domains",
        json!({"domains": ["issuer.example.com"]}),
    )
    .await;
    assert!(response.status().is_success());

    let credential = root_service_credential(
        &fixture,
        DEFAULT_SERVICE_ID,
        "did:web:identity.example.com:chain-owner",
        "issuer_did",
        "issuer",
        3,
    );
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_did",
        &format!("/services/{DEFAULT_SERVICE_ID}/dids"),
        json!({
            "did": "did:web:identity.example.com:chain-owner",
            "role": "issuer",
            "credential": credential
        }),
    )
    .await;
    assert!(
        response.status().is_success(),
        "rotating the service issuer must succeed"
    );

    let response = post(
        &fixture,
        &fixture.owner,
        "create_anchor",
        "/anchors",
        address_anchor_body(
            "EmailBinding",
            DEFAULT_SERVICE_ID,
            "alice@issuer.example.com",
            0,
            "blake2b:new-issuer",
        ),
    )
    .await;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "a new issuer under the same ServiceID keeps the address"
    );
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
async fn root_operator_rotation_is_rejected() {
    let fixture = fixture().await;
    let new_operator_key = fixture
        .vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let new_operator = new_operator_key
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let timestamp = now_unix();
    let signature = fixture
        .vault
        .sign_checked(
            &new_operator_key,
            &operator_rotation_signing_input(0, &new_operator, timestamp),
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0;
    let proof = build_operator_rotation_proof(0, &new_operator, timestamp, signature).unwrap();
    let response = post(
        &fixture,
        &fixture.owner,
        "update_operator",
        "/participants/0/operator",
        json!({
            "new_operator": new_operator,
            "new_operator_signature": hex::encode(proof)
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["code"], "ROOT_OPERATOR_ROTATION_FORBIDDEN");
    let participant: Value = reqwest::get(format!("{}/participants/0", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        participant["operator"].as_str().unwrap(),
        fixture.owner.0.strip_prefix("chain-account/").unwrap()
    );
}

#[tokio::test]
async fn self_controller_update_requires_proof() {
    let fixture = fixture().await;
    let new_vault = MemoryKeystore::new();
    let new_did_key = new_vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(bytes) = new_vault.public_key(&new_did_key).await.unwrap() else {
        panic!("expected ed25519 key");
    };
    let new_did = encode_did_key(&bytes);

    let without_proof = post(
        &fixture,
        &fixture.issuer,
        "update_controller_did",
        "/participants/1/controller-did",
        json!({"controller_did": new_did.clone()}),
    )
    .await;
    assert_eq!(without_proof.status(), reqwest::StatusCode::BAD_REQUEST);

    let timestamp = now_unix();
    let signature = new_vault
        .sign_checked(
            &new_did_key,
            &controller_did_rotation_signing_input(1, &new_did, timestamp),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let proof = build_controller_did_proof(1, &new_did, &new_did, timestamp, signature).unwrap();
    let response = post(
        &fixture,
        &fixture.issuer,
        "update_controller_did",
        "/participants/1/controller-did",
        json!({
            "controller_did": new_did.clone(),
            "new_did_signature": hex::encode(proof)
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let record: Value = reqwest::get(format!("{}/participants/1", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["controller_did"], serde_json::json!(new_did));
}

#[tokio::test]
async fn domain_updates_are_root_only() {
    let fixture = fixture().await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "update_authorized_domains",
        "/participants/1/domains",
        json!({"domains": ["self.example.com"]}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    let response = post(
        &fixture,
        &fixture.owner,
        "update_authorized_domains",
        "/participants/1/domains",
        json!({"domains": ["root.example.com"]}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let participant: Value = reqwest::get(format!("{}/participants/1", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        participant["authorized_domains"],
        json!(["root.example.com"])
    );
}

#[tokio::test]
async fn governance_proof_replay_is_rejected() {
    let fixture = fixture().await;
    let new_operator_key = fixture
        .vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let new_operator = new_operator_key
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let timestamp = now_unix();
    let signature = fixture
        .vault
        .sign_checked(
            &new_operator_key,
            &operator_rotation_signing_input(1, &new_operator, timestamp),
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0;
    let proof = build_operator_rotation_proof(1, &new_operator, timestamp, signature).unwrap();
    let body = json!({
        "new_operator": new_operator,
        "new_operator_signature": hex::encode(proof)
    });
    let response = post(
        &fixture,
        &fixture.owner,
        "update_operator",
        "/participants/1/operator",
        body.clone(),
    )
    .await;
    assert!(response.status().is_success());
    let response = post(
        &fixture,
        &fixture.owner,
        "update_operator",
        "/participants/1/operator",
        body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PROOF_REPLAY");
}

#[tokio::test]
async fn invalid_signature_is_rejected() {
    let fixture = fixture().await;
    let body = json!({"anchor_type": {"kind": "EmailBinding"}, "payload_hash": "blake2b:aa", "valid_until": 0});
    let canonical = chain_sdk::canonical_json(&body).unwrap();
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/anchors", fixture.base))
        .header("x-chain-version", "2")
        .header("x-chain-timestamp", timestamp.to_string())
        .header("x-chain-nonce", nonce)
        .header("x-chain-signer", &fixture.issuer.0)
        .header("x-chain-signature", "00".repeat(64))
        .header("x-chain-op", "create_anchor")
        .body(canonical)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "UNAUTHORIZED");
    assert_eq!(error["details"]["reason"], "signature_mismatch");
}

#[tokio::test]
async fn v1_write_signature_is_rejected() {
    let fixture = fixture().await;
    let body = email_anchor_body(None);
    let canonical = chain_sdk::canonical_json(&body).unwrap();
    let mut payload = b"create_anchor\n".to_vec();
    payload.extend_from_slice(&canonical);
    let signature = fixture
        .vault
        .sign_checked(
            &fixture.issuer,
            &payload,
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0;
    let response = reqwest::Client::new()
        .post(format!("{}/anchors", fixture.base))
        .header("x-chain-signer", &fixture.issuer.0)
        .header("x-chain-signature", hex::encode(signature))
        .header("x-chain-op", "create_anchor")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn request_nonce_replay_is_rejected() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = email_anchor_body(None);
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let signature = sign_request(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &body,
        timestamp,
        &nonce,
    )
    .await;
    let first = signed_http(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &body,
        &signature,
        timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::CREATED);
    let second = signed_http(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &body,
        &signature,
        timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(second.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = second.json().await.unwrap();
    assert_eq!(error["code"], "REQUEST_REPLAY");
}

#[tokio::test]
async fn request_signature_binds_path_and_timestamp() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let first = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(None),
    )
    .await;
    assert_eq!(first.status(), reqwest::StatusCode::CREATED);
    let first_id = first.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    let second = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(None),
    )
    .await;
    assert_eq!(second.status(), reqwest::StatusCode::CREATED);
    let second_id = second.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let body = json!({});
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let first_path = format!("/anchors/{first_id}/revoke");
    let second_path = format!("/anchors/{second_id}/revoke");
    let signature = sign_request(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &first_path,
        &body,
        timestamp,
        &nonce,
    )
    .await;
    let response = signed_http(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &second_path,
        &body,
        &signature,
        timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    let record: Value = reqwest::get(format!("{}/anchors/{second_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["revoked"], false);

    let expired_timestamp = timestamp.saturating_sub(301);
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let body = email_anchor_body(None);
    let signature = sign_request(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &body,
        expired_timestamp,
        &nonce,
    )
    .await;
    let response = signed_http(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &body,
        &signature,
        expired_timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "REQUEST_EXPIRED");
}

#[tokio::test]
async fn request_body_limit_is_enforced() {
    let fixture = fixture().await;
    let mut body = email_anchor_body(None);
    body["public_payload"] = json!({"blob": "x".repeat(70_000)});
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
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
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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

fn email_anchor_body(idempotency_key: Option<&str>) -> Value {
    let mut body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    if let Some(key) = idempotency_key {
        body["idempotency_key"] = json!(key);
    }
    body
}

fn address_anchor_body(
    anchor_type: &str,
    service_id: &str,
    email: &str,
    valid_until: u64,
    payload_hash: &str,
) -> Value {
    json!({
        "anchor_type": {"kind": anchor_type},
        "payload_hash": payload_hash,
        "valid_until": valid_until,
        "subject": {"kind": "Email", "value": email},
        "service_id": service_id
    })
}

async fn ensure_issuer_service(fixture: &Fixture, service_id: &str, epoch: u64) {
    let response = post(
        fixture,
        &fixture.owner,
        "register_service",
        "/services",
        json!({"service_id": service_id, "service_kind": "base_gateway"}),
    )
    .await;
    let status = response.status();
    assert!(status.is_success(), "register_service failed: {status}");

    let credential = root_service_credential(
        fixture,
        service_id,
        "did:web:issuer.example.com",
        "issuer_did",
        "issuer",
        epoch,
    );
    let response = post(
        fixture,
        &fixture.owner,
        "register_service_did",
        &format!("/services/{service_id}/dids"),
        json!({
            "did": "did:web:issuer.example.com",
            "role": "issuer",
            "credential": credential
        }),
    )
    .await;
    let status = response.status();
    assert!(status.is_success(), "register_service_did failed: {status}");
}

async fn health(base: &str) -> Value {
    reqwest::get(format!("{base}/health"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn metrics(base: &str) -> String {
    reqwest::get(format!("{base}/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[tokio::test]
async fn create_anchor_rejects_unauthorized_subject_domain() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@other.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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
        "valid_until": 0,
        "service_id": DEFAULT_SERVICE_ID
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
        "subject": {"kind": "Domain", "value": "issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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
async fn scoped_anchor_requires_service_id() {
    let fixture = fixture().await;
    for (anchor_type, subject) in [
        (
            "EmailBinding",
            json!({"kind": "Email", "value": "alice@issuer.example.com"}),
        ),
        (
            "KeyEncryption",
            json!({"kind": "Email", "value": "alice@issuer.example.com"}),
        ),
        (
            "DomainControl",
            json!({"kind": "Domain", "value": "issuer.example.com"}),
        ),
    ] {
        register_anchor_type(&fixture, anchor_type).await;
        let mut body = email_anchor_body(None);
        body["anchor_type"] = json!({"kind": anchor_type});
        body["subject"] = subject;
        body.as_object_mut().unwrap().remove("service_id");
        let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "INVALID_ARGUMENT");
    }
}

#[tokio::test]
async fn idempotent_create_anchor_replays_without_state_or_audit_changes() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = email_anchor_body(Some("idempotent-create"));

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let anchor_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let before = health(&fixture.base).await;
    let metrics_before = metrics(&fixture.base).await;
    let mut events = fixture.state.events.subscribe();
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let replay_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(replay_id, anchor_id);
    let after = health(&fixture.base).await;
    assert_eq!(before["state_hash"], after["state_hash"]);
    assert_eq!(before["audit_head"], after["audit_head"]);
    assert_eq!(metrics_before, metrics(&fixture.base).await);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), events.recv())
            .await
            .is_err(),
        "an idempotent replay must not emit AnchorCreated"
    );

    // A revoked original still returns the original id and never creates a
    // replacement anchor.
    let revoke = post(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &format!("/anchors/{anchor_id}/revoke"),
        json!({}),
    )
    .await;
    assert!(revoke.status().is_success());
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let replay_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(replay_id, anchor_id);
}

#[tokio::test]
async fn idempotent_create_anchor_rejects_conflicts_and_invalid_keys() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(Some("conflict-key")),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let changed = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:bb",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "idempotency_key": "conflict-key",
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        changed,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["code"], "IDEMPOTENCY_KEY_CONFLICT");

    for key in [String::new(), "x".repeat(129), "bad\nkey".into()] {
        let mut body = email_anchor_body(Some(&key));
        body["idempotency_key"] = json!(key);
        let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let value: Value = response.json().await.unwrap();
        assert_eq!(value["code"], "INVALID_IDEMPOTENCY_KEY");
    }

    // A rejected request must not consume the key.
    let unauthorized = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@other.example.com"},
        "idempotency_key": "retry-after-failure",
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        unauthorized,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(Some("retry-after-failure")),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn concurrent_idempotent_create_anchor_creates_one_anchor() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = email_anchor_body(Some("concurrent-key"));
    let (first, second) = tokio::join!(
        post(
            &fixture,
            &fixture.issuer,
            "create_anchor",
            "/anchors",
            body.clone(),
        ),
        post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body,)
    );
    let statuses = [first.status(), second.status()];
    assert!(statuses.contains(&reqwest::StatusCode::CREATED));
    assert!(statuses.contains(&reqwest::StatusCode::OK));
    let first_id = first.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    let second_id = second.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(first_id, second_id);
    assert!(
        metrics(&fixture.base)
            .await
            .contains("chain_owner_anchors_total 1")
    );
}

#[tokio::test]
async fn idempotent_create_anchor_survives_snapshot_and_restore() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = email_anchor_body(Some("snapshot-key"));
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let anchor_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    let client = reqwest::Client::new();
    let snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let restore = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert!(restore.status().is_success());

    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let replay_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(replay_id, anchor_id);
}

#[tokio::test]
async fn snapshot_signature_and_monotonic_floor() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(None),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let client = reqwest::Client::new();
    let first: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["manifest"]["version"], "chain-owner-snapshot/2");
    assert!(!first["signature"].as_str().unwrap().is_empty());

    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(None),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let second: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let restore_old = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&first)
        .send()
        .await
        .unwrap();
    assert_eq!(restore_old.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = restore_old.json().await.unwrap();
    assert_eq!(error["code"], "SNAPSHOT_HEAD_REGRESSION");

    let restore_current = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&second)
        .send()
        .await
        .unwrap();
    assert_eq!(restore_current.status(), reqwest::StatusCode::OK);

    let mut tampered = second;
    tampered["signature"] = json!("00".repeat(64));
    let restore_tampered = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&tampered)
        .send()
        .await
        .unwrap();
    assert_eq!(
        restore_tampered.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );
    let error: Value = restore_tampered.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_SNAPSHOT_SIGNATURE");
}

#[tokio::test]
async fn idempotent_create_anchor_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let storage_url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("service.db").display()
    );
    let fixture = fixture_with_storage(Some("11".repeat(32)), &storage_url).await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = email_anchor_body(Some("restart-key"));
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let anchor_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();

    let fixture = restart_fixture(fixture).await;
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let replay_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(replay_id, anchor_id);
}

#[tokio::test]
async fn startup_rejects_a_tampered_audit_chain() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("service.db");
    let storage_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let fixture = fixture_with_storage(Some("11".repeat(32)), &storage_url).await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        email_anchor_body(Some("audit-key")),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let config = shutdown_fixture(fixture).await;
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("UPDATE audit SET operation = 'tampered' WHERE id = 1", [])
        .unwrap();
    drop(conn);
    assert!(AppState::new(config).is_err());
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
        "public_payload": {"enc_pub_b64": "AAAA"},
        "service_id": DEFAULT_SERVICE_ID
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
        "subject": {"kind": "Email", "value": "alice@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID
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
async fn participant_attestation_is_domain_separated_and_current() {
    let fixture = fixture().await;
    let response = reqwest::get(format!(
        "{}/participants/1/attested?nonce=nonce-1",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    let participant_json = body["participant_json"].as_str().unwrap();
    verify_attestation(
        "ParticipantAttestation-v1",
        participant_json,
        &body["proof"],
        &signer_did(0x11),
        "nonce-1",
    );
    let participant: Value = serde_json::from_str(participant_json).unwrap();
    assert_eq!(participant["participant_id"], 1);
    assert_eq!(participant["active"], true);

    // The same proof bytes must not verify under another record domain.
    let wrong_domain_input = format!(
        "AnchorAttestation-v1\n{}\n{}\n{}",
        body["proof"]["nonce"].as_str().unwrap(),
        body["proof"]["attested_at"].as_u64().unwrap(),
        participant_json
    );
    let public = decode_did_key_pubkey(body["proof"]["signer"].as_str().unwrap()).unwrap();
    let signature = hex::decode(body["proof"]["signature"].as_str().unwrap()).unwrap();
    assert!(!verify(&public, wrong_domain_input.as_bytes(), &signature));

    // New nonces produce new signatures, and state changes are read fresh.
    let domains = json!({"domains": ["issuer.example.com", "issuer2.example.com"]});
    let update = post(
        &fixture,
        &fixture.owner,
        "update_authorized_domains",
        "/participants/1/domains",
        domains,
    )
    .await;
    assert!(update.status().is_success());
    let response = reqwest::get(format!(
        "{}/participants/1/attested?nonce=nonce-2",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    let participant_json = body["participant_json"].as_str().unwrap();
    verify_attestation(
        "ParticipantAttestation-v1",
        participant_json,
        &body["proof"],
        &signer_did(0x11),
        "nonce-2",
    );
    let participant: Value = serde_json::from_str(participant_json).unwrap();
    assert_eq!(participant["authorized_domains"][1], "issuer2.example.com");

    // Lookup by DID uses the same signed record format.
    let response = reqwest::get(format!(
        "{}/participants/by-did/did:web:issuer.example.com/attested?nonce=nonce-3",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    verify_attestation(
        "ParticipantAttestation-v1",
        body["participant_json"].as_str().unwrap(),
        &body["proof"],
        &signer_did(0x11),
        "nonce-3",
    );

    // Missing records, empty nonces, and oversized nonces fail without a proof.
    let response = reqwest::get(format!(
        "{}/participants/999/attested?nonce=x",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["code"], "PARTICIPANT_NOT_FOUND");
    for nonce in ["", &"x".repeat(257)] {
        let response = reqwest::get(format!(
            "{}/participants/1/attested?nonce={nonce}",
            fixture.base
        ))
        .await
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn attested_reads_fail_closed_without_a_signer() {
    let fixture = fixture_with_seed(None).await;
    for path in [
        "/participants/1/attested?nonce=x",
        "/participants/by-did/did:web:issuer.example.com/attested?nonce=x",
        "/services/missing/attested?nonce=x",
    ] {
        let response = reqwest::get(format!("{}{path}", fixture.base))
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "ATTESTATION_UNAVAILABLE");
    }
}

#[tokio::test]
async fn service_attestation_is_domain_separated() {
    let fixture = fixture().await;
    let response = reqwest::get(format!(
        "{}/services/missing/attested?nonce=x",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["code"], "SERVICE_NOT_FOUND");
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
    service_credential_with(
        fixture,
        service_id,
        did,
        subject_kind,
        vec![role.to_string()],
        &format!("binding-{epoch}"),
        epoch,
    )
}

fn service_credential_with(
    fixture: &Fixture,
    service_id: &str,
    did: &str,
    subject_kind: &str,
    roles: Vec<String>,
    binding_id: &str,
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
        binding_id: binding_id.to_string(),
        service_id: service_id.to_string(),
        subject_did: did.to_string(),
        subject_kind: subject_kind.to_string(),
        roles,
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

fn root_service_credential(
    fixture: &Fixture,
    service_id: &str,
    did: &str,
    subject_kind: &str,
    role: &str,
    epoch: u64,
) -> Value {
    let authority = fixture
        .owner
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let mut binding = SelfIdentityBinding {
        version: 1,
        binding_id: format!("fixture-{role}-{epoch}"),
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
                &fixture.owner,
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

fn platform_authority_signature(
    fixture: &Fixture,
    operator: &str,
    service_kind: ServiceKind,
    scope_id: &str,
) -> String {
    let authority = fixture
        .owner
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let delegation = PlatformAuthorityDelegation::new(
        authority,
        operator.to_string(),
        service_kind,
        scope_id.to_string(),
        "",
    );
    let input = delegation.signing_input().unwrap();
    let signature = futures_executor::block_on(async {
        fixture
            .vault
            .sign_checked(
                &fixture.owner,
                &input,
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .unwrap()
    });
    hex::encode(signature.0)
}

async fn ensure_fixture_service(fixture: &Fixture) {
    let existing = reqwest::get(format!("{}/services/{DEFAULT_SERVICE_ID}", fixture.base))
        .await
        .unwrap();
    let needs_binding = if existing.status() == reqwest::StatusCode::NOT_FOUND {
        let response = post(
            fixture,
            &fixture.owner,
            "register_service",
            "/services",
            json!({
                "service_id": DEFAULT_SERVICE_ID,
                "service_kind": "base_gateway"
            }),
        )
        .await;
        assert!(
            response.status().is_success(),
            "fixture service registration failed: {}",
            response.status()
        );
        true
    } else {
        assert!(existing.status().is_success());
        let record: Value = existing.json().await.unwrap();
        record["issuer_did"].is_null()
    };
    if !needs_binding {
        return;
    }
    let credential = root_service_credential(
        fixture,
        DEFAULT_SERVICE_ID,
        "did:web:issuer.example.com",
        "issuer_did",
        "issuer",
        1,
    );
    let response = post(
        fixture,
        &fixture.owner,
        "register_service_did",
        &format!("/services/{DEFAULT_SERVICE_ID}/dids"),
        json!({
            "did": "did:web:issuer.example.com",
            "role": "issuer",
            "credential": credential
        }),
    )
    .await;
    assert!(
        response.status().is_success(),
        "fixture issuer binding failed: {}",
        response.status()
    );
}

#[tokio::test]
async fn platform_authority_requires_root_signed_delegation() {
    let fixture = fixture().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();
    let body = json!({
        "operator": issuer_ss58,
        "service_kind": "base_gateway",
        "scope_id": "service:base",
        "authority_signature": ""
    });
    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_AUTHORITY_DELEGATION");

    let signature = platform_authority_signature(
        &fixture,
        issuer_ss58,
        ServiceKind::BaseGateway,
        "service:base",
    );
    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({
            "operator": issuer_ss58,
            "service_kind": "base_gateway",
            "scope_id": "service:base",
            "authority_signature": signature
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let record: Value = response.json().await.unwrap();
    assert_eq!(record["platform_authority_delegation"]["version"], 1);
    assert_eq!(
        record["platform_authority_delegation"]["operator"],
        serde_json::json!(issuer_ss58)
    );
    assert_eq!(
        record["platform_authority_delegation"]["scope_id"],
        "service:base"
    );
}

#[tokio::test]
async fn service_registry_and_service_id_anchor_flow() {
    let fixture = fixture().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();
    let signature = platform_authority_signature(
        &fixture,
        issuer_ss58,
        ServiceKind::BaseGateway,
        "service:base",
    );

    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({
            "operator": issuer_ss58,
            "service_kind": "base_gateway",
            "scope_id": "service:base",
            "authority_signature": signature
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

    let wrong_role = service_credential_with(
        &fixture,
        "service:base",
        "did:web:issuer.example.com",
        "issuer_did",
        vec!["service".into()],
        "binding-role-mismatch",
        2,
    );
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_did",
        "/services/service:base/dids",
        json!({
            "did": "did:web:issuer.example.com",
            "role": "issuer",
            "credential": wrong_role
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_SERVICE_BINDING");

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
            "credential": credential.clone()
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

    let response = reqwest::get(format!(
        "{}/services/service:base/attested?nonce=service-nonce",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let attested: Value = response.json().await.unwrap();
    let service_json = attested["service_json"].as_str().unwrap();
    verify_attestation(
        "ServiceAttestation-v1",
        service_json,
        &attested["proof"],
        &signer_did(0x11),
        "service-nonce",
    );
    let signed_service: Value = serde_json::from_str(service_json).unwrap();
    assert_eq!(signed_service["service_id"], "service:base");
    assert_eq!(signed_service["state"], "active");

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
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "BINDING_ID_REPLAY");

    let service: Value = reqwest::get(format!("{}/services/service:base", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(service["issuer_did"]["state"], "revoked");
}
