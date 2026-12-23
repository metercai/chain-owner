//! Centralized backend contract tests: signed governance requests, owner check,
//! error mapping and next-id.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chain_owner_sdk::{
    AnchorType, ChainOwnerConfig, ChainOwnerError, ChainOwnerSdk, ChainRole, HostBindingStatus,
    build_centralized_chain_owner_sdk_with_vault,
};
use chain_sdk::did_sdk::host::{
    HOST_BINDING_ACCEPT_PURPOSE, HOST_BINDING_ISSUE_PURPOSE, HOST_EXECUTION_PROOF_PROFILE,
    HOST_PRINCIPAL_BINDING_PROFILE, HostBindingAuthorityProof, HostBindingClaims, HostBindingState,
    HostExecutionProof, HostRef, PrincipalHostBinding,
};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey};
use serde_json::json;
use wiremock::matchers::{header, method, path};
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

fn sample_host_ref() -> HostRef {
    HostRef {
        host_id: format!("host_{}", "0".repeat(64)),
        host_did: "did:key:test-host".into(),
        host_key_binding_hash: format!("blake2b:{}", "1".repeat(64)),
        generation: 1,
    }
}

fn sample_host_binding_claims(host_ref: &HostRef) -> HostBindingClaims {
    HostBindingClaims {
        issuer: "did:key:test-authority".into(),
        subject_kind: "service".into(),
        subject_id: "service:base".into(),
        host_id: host_ref.host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: 1_700_000_000,
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: format!("blake2b:{}", "2".repeat(64)),
        initial_hkb_generation: 1,
        issuer_host: host_ref.clone(),
    }
}

fn sample_host_proof(host_ref: &HostRef, purpose: &str) -> HostExecutionProof {
    HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: purpose.into(),
        payload_hash: format!("blake2b:{}", "3".repeat(64)),
        host_id: host_ref.host_id.clone(),
        host_did: host_ref.host_did.clone(),
        host_key_binding_hash: host_ref.host_key_binding_hash.clone(),
        generation: host_ref.generation,
        issued_at: 1_700_000_000,
        nonce: "4".repeat(64),
        signature: Vec::new(),
    }
}

fn sample_principal_host_binding(
    claims: &HostBindingClaims,
    host_acceptance: &HostExecutionProof,
) -> PrincipalHostBinding {
    PrincipalHostBinding {
        profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
        claims: claims.clone(),
        authority_proof: HostBindingAuthorityProof::did_key_ed25519(&claims.issuer, "00"),
        issuer_host_proof: sample_host_proof(&claims.issuer_host, HOST_BINDING_ISSUE_PURPOSE),
        host_acceptance: host_acceptance.clone(),
    }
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

#[tokio::test]
async fn service_host_binding_authority_requests_are_signed_and_parsed() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    let authority_host = sample_host_ref();
    let claims = sample_host_binding_claims(&authority_host);
    let host_acceptance = sample_host_proof(&authority_host, HOST_BINDING_ACCEPT_PURPOSE);
    let binding = sample_principal_host_binding(&claims, &host_acceptance);
    let binding_hash = format!("blake2b:{}", "5".repeat(64));
    let active = HostBindingStatus {
        binding_hash: binding_hash.clone(),
        state: "active".into(),
        valid_until: None,
        revoked_at: None,
    };
    let revoked = HostBindingStatus {
        binding_hash: binding_hash.clone(),
        state: "revoked".into(),
        valid_until: None,
        revoked_at: Some(1_700_000_001),
    };

    Mock::given(method("POST"))
        .and(path("/service-host-bindings/offer"))
        .and(header("x-chain-op", "offer_service_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"claims": claims.clone()})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/service-host-bindings"))
        .and(header("x-chain-op", "issue_service_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(binding.clone())))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/service-host-bindings/{binding_hash}/status"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(active.clone())))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/service-host-bindings/{binding_hash}/revoke"
        )))
        .and(header("x-chain-op", "revoke_service_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(revoked.clone())))
        .mount(&server)
        .await;

    let (sdk, _, public) = sdk(&server).await;
    let offered = sdk
        .offer_service_host_binding(
            "service:base",
            &claims.host_id,
            &claims.initial_host_key_binding_hash,
            claims.initial_hkb_generation,
        )
        .await
        .unwrap();
    assert_eq!(offered, claims);
    let issued = sdk
        .issue_service_host_binding(&claims, &host_acceptance)
        .await
        .unwrap();
    assert_eq!(issued, binding);
    assert_eq!(
        sdk.service_host_binding_status(&binding_hash)
            .await
            .unwrap(),
        active
    );
    assert_eq!(
        sdk.revoke_service_host_binding(&binding_hash)
            .await
            .unwrap(),
        revoked
    );

    let requests = server.received_requests().await.unwrap();
    let offer_request = requests
        .iter()
        .find(|request| request.url.path() == "/service-host-bindings/offer")
        .unwrap();
    let body = verify_request(offer_request, &public, "offer_service_host_binding");
    assert_eq!(body["service_id"], "service:base");
    assert_eq!(body["host_id"], claims.host_id);
    assert_eq!(body["initial_hkb_generation"], 1);
    let issue_request = requests
        .iter()
        .find(|request| request.url.path() == "/service-host-bindings")
        .unwrap();
    let body = verify_request(issue_request, &public, "issue_service_host_binding");
    assert_eq!(body["claims"]["subject_id"], "service:base");
    assert!(body.get("host_acceptance").is_some());
    let status_path = format!("/service-host-bindings/{binding_hash}/status");
    assert!(
        requests
            .iter()
            .any(|request| request.method == wiremock::http::Method::GET
                && request.url.path() == status_path)
    );
    let revoke_path = format!("/service-host-bindings/{binding_hash}/revoke");
    let revoke_request = requests
        .iter()
        .find(|request| request.url.path() == revoke_path)
        .unwrap();
    verify_request(revoke_request, &public, "revoke_service_host_binding");
}

#[tokio::test]
async fn participant_host_binding_authority_requests_are_signed_and_parsed() {
    let server = MockServer::start().await;
    mount_owner(&server).await;
    let authority_host = sample_host_ref();
    let mut claims = sample_host_binding_claims(&authority_host);
    claims.subject_kind = "participant".into();
    claims.subject_id = "1".into();
    let host_acceptance = sample_host_proof(&authority_host, HOST_BINDING_ACCEPT_PURPOSE);
    let binding = sample_principal_host_binding(&claims, &host_acceptance);
    let binding_hash = format!("blake2b:{}", "6".repeat(64));
    let active = HostBindingStatus {
        binding_hash: binding_hash.clone(),
        state: "active".into(),
        valid_until: None,
        revoked_at: None,
    };
    let revoked = HostBindingStatus {
        binding_hash: binding_hash.clone(),
        state: "revoked".into(),
        valid_until: None,
        revoked_at: Some(1_700_000_001),
    };

    Mock::given(method("POST"))
        .and(path("/participant-host-bindings/offer"))
        .and(header("x-chain-op", "offer_participant_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"claims": claims.clone()})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/participant-host-bindings"))
        .and(header("x-chain-op", "issue_participant_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(binding.clone())))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/participant-host-bindings/{binding_hash}/status"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(active.clone())))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/participant-host-bindings/{binding_hash}/revoke"
        )))
        .and(header("x-chain-op", "revoke_participant_host_binding"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(revoked.clone())))
        .mount(&server)
        .await;

    let (sdk, _, public) = sdk(&server).await;
    let offered = sdk
        .offer_participant_host_binding(
            1,
            &claims.host_id,
            &claims.initial_host_key_binding_hash,
            claims.initial_hkb_generation,
        )
        .await
        .unwrap();
    assert_eq!(offered, claims);
    let issued = sdk
        .issue_participant_host_binding(&claims, &host_acceptance)
        .await
        .unwrap();
    assert_eq!(issued, binding);
    assert_eq!(
        sdk.participant_host_binding_status(&binding_hash)
            .await
            .unwrap(),
        active
    );
    assert_eq!(
        sdk.revoke_participant_host_binding(&binding_hash)
            .await
            .unwrap(),
        revoked
    );

    let requests = server.received_requests().await.unwrap();
    let offer_request = requests
        .iter()
        .find(|request| request.url.path() == "/participant-host-bindings/offer")
        .unwrap();
    let body = verify_request(offer_request, &public, "offer_participant_host_binding");
    assert_eq!(body["participant_id"], 1);
    assert_eq!(body["host_id"], claims.host_id);
    assert_eq!(body["initial_hkb_generation"], 1);
    let issue_request = requests
        .iter()
        .find(|request| request.url.path() == "/participant-host-bindings")
        .unwrap();
    let body = verify_request(issue_request, &public, "issue_participant_host_binding");
    assert_eq!(body["claims"]["subject_kind"], "participant");
    assert_eq!(body["claims"]["subject_id"], "1");
    assert!(body.get("host_acceptance").is_some());
    let status_path = format!("/participant-host-bindings/{binding_hash}/status");
    assert!(
        requests
            .iter()
            .any(|request| request.method == wiremock::http::Method::GET
                && request.url.path() == status_path)
    );
    let revoke_path = format!("/participant-host-bindings/{binding_hash}/revoke");
    let revoke_request = requests
        .iter()
        .find(|request| request.url.path() == revoke_path)
        .unwrap();
    verify_request(revoke_request, &public, "revoke_participant_host_binding");
}
