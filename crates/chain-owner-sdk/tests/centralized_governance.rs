//! Centralized backend contract tests: signed governance requests, owner check,
//! error mapping and next-id.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chain_owner_sdk::{
    AnchorType, ChainOwnerConfig, ChainOwnerError, ChainOwnerSdk, ChainRole,
    build_centralized_chain_owner_sdk_with_vault,
};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const VC_HASH: &str = "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_vc_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "chain-owner-centralized-vc-{}-{}",
        std::process::id(),
        now_unix()
    ))
}

fn owner_json() -> serde_json::Value {
    json!({
        "participant_id": 0,
        "controller_did": "did:web:identity.example.com:chain-owner",
        "operator": ALICE,
        "chain_role": "ChainOwner",
        "business_types": ["ChainOwner"],
        "authorized_domains": [],
        "active": true
    })
}

async fn mount_owner(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/participants/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(owner_json()))
        .mount(server)
        .await;
}

async fn setup(server: &MockServer) -> (Arc<MemoryKeystore>, ChainOwnerConfig, [u8; 32]) {
    let vault = Arc::new(MemoryKeystore::new());
    let chain = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let public = vault.public_key(&chain).await.unwrap();
    let PublicKey::Sr25519(public) = public else {
        panic!("expected sr25519");
    };
    let mut config = ChainOwnerConfig::default();
    config.mode = chain_sdk::config::ChainSdkMode::Centralized;
    config.owner = chain_owner_sdk::OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: ALICE.into(),
    };
    config.key_vault.scheme = "memory-keystore".into();
    config.key_vault.keys.operator = chain.0.clone();
    config.key_vault.keys.participant_did = did.0.clone();
    config.centralized_endpoint = server.uri();
    config.did_vc_storage_path = temp_vc_path();
    (vault, config, public)
}

async fn sdk(server: &MockServer) -> (Arc<dyn ChainOwnerSdk>, Arc<MemoryKeystore>, [u8; 32]) {
    let (vault, config, public) = setup(server).await;
    let sdk = build_centralized_chain_owner_sdk_with_vault(&config, vault.clone())
        .await
        .unwrap();
    (sdk, vault, public)
}

fn verify_request(request: &wiremock::Request, public: &[u8; 32], op: &str) -> serde_json::Value {
    assert_eq!(request.headers.get("x-chain-op").unwrap(), op);
    assert_eq!(
        request.headers.get("x-chain-op").unwrap().to_str().unwrap(),
        op
    );
    let signer = request
        .headers
        .get("x-chain-signer")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(signer.starts_with("chain-account/"));
    let signature = hex::decode(
        request
            .headers
            .get("x-chain-signature")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        request
            .headers
            .get("x-chain-version")
            .unwrap()
            .to_str()
            .unwrap(),
        "2"
    );
    let timestamp: u64 = request
        .headers
        .get("x-chain-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let nonce = request
        .headers
        .get("x-chain-nonce")
        .unwrap()
        .to_str()
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    let canonical = chain_sdk::canonical_json(&body).unwrap();
    let payload = chain_sdk::request_auth::request_signing_input(
        "POST",
        request.url.path(),
        op,
        timestamp,
        nonce,
        &canonical,
    );
    assert!(chain_sdk::keyvault_core::crypto::sr25519::verify(
        public, &payload, &signature
    ));
    body
}

#[tokio::test]
async fn owner_not_registered_is_reported() {
    let server = MockServer::start().await;
    let (vault, config, _) = setup(&server).await;
    let result = build_centralized_chain_owner_sdk_with_vault(&config, vault).await;
    assert!(matches!(result, Err(ChainOwnerError::OwnerNotRegistered)));
}

#[tokio::test]
async fn register_participant_is_signed_and_posted() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("POST"))
        .and(path("/participants"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"participant_id": 1})))
        .mount(&server)
        .await;
    let (sdk, _, public) = sdk(&server).await;

    let id = sdk
        .register_participant(
            "did:web:issuer.example.com",
            ALICE,
            ChainRole::Issuer,
            vec![chain_owner_sdk::BusinessType::EmailBinding],
            vec!["mail.example.com".into()],
            &[9, 8, 7],
        )
        .await
        .unwrap();
    assert_eq!(id, 1);

    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.method == wiremock::http::Method::POST)
        .unwrap();
    let body = verify_request(request, &public, "register_participant");
    assert_eq!(body["did_signature"], "090807");
    assert_eq!(body["controller_did"], "did:web:issuer.example.com");
    assert_eq!(body["chain_role"], "Issuer");
}

#[tokio::test]
async fn next_participant_id_uses_endpoint() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("GET"))
        .and(path("/participants/next-id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"participant_id": 5})))
        .mount(&server)
        .await;
    let (sdk, _, _) = sdk(&server).await;
    assert_eq!(sdk.next_participant_id().await.unwrap(), 5);
}

#[tokio::test]
async fn update_authorized_domains_is_signed_and_posted() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("POST"))
        .and(path("/participants/1/domains"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let (sdk, _, public) = sdk(&server).await;

    sdk.update_authorized_domains(1, vec!["mail.example.com".into()])
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.method == wiremock::http::Method::POST)
        .unwrap();
    let body = verify_request(request, &public, "update_authorized_domains");
    assert_eq!(body["domains"], json!(["mail.example.com"]));
}

#[tokio::test]
async fn delegated_anchor_posts_hex_authorization() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("POST"))
        .and(path("/delegated-anchors"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"anchor_id": "anchor:1"})))
        .mount(&server)
        .await;
    let (sdk, _, public) = sdk(&server).await;
    let anchor_id = sdk
        .submit_delegated_anchor(
            "did:key:z6MkIssuer",
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
            &[1, 2, 3],
            0,
        )
        .await
        .unwrap();
    assert_eq!(anchor_id, "anchor:1");
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.method == wiremock::http::Method::POST)
        .unwrap();
    let body = verify_request(request, &public, "submit_delegated_anchor");
    assert_eq!(body["authorization_signature"], "010203");
    assert_eq!(body["vc_hash"], VC_HASH);
}

#[tokio::test]
async fn register_anchor_type_posts() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("POST"))
        .and(path("/anchor-types"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let (sdk, _, _) = sdk(&server).await;
    sdk.register_anchor_type(AnchorType::IssuedVc)
        .await
        .unwrap();
}

#[tokio::test]
async fn structured_error_maps_to_not_chain_owner() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    Mock::given(method("POST"))
        .and(path("/participants"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "code": "NOT_CHAIN_OWNER",
            "message": "caller is not chain owner"
        })))
        .mount(&server)
        .await;
    let (sdk, _, _) = sdk(&server).await;
    let result = sdk
        .register_participant(
            "did:web:issuer.example.com",
            ALICE,
            ChainRole::Issuer,
            vec![],
            vec![],
            &[],
        )
        .await;
    assert!(matches!(result, Err(ChainOwnerError::NotChainOwner)));
}

#[tokio::test]
async fn owner_identity_mismatch_is_rejected() {
    let server = MockServer::start().await;
    let mut owner = owner_json();
    owner["operator"] = json!("5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty");
    Mock::given(method("GET"))
        .and(path("/participants/0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(owner))
        .mount(&server)
        .await;
    let (vault, config, _) = setup(&server).await;
    let result = build_centralized_chain_owner_sdk_with_vault(&config, vault).await;
    assert!(matches!(
        result,
        Err(ChainOwnerError::OwnerIdentityMismatch(_))
    ));
}
