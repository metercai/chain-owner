//! Permission and signature checks against a live service.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use async_trait::async_trait;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use centralized_chain_service::{
    AppState, GenesisParticipant, HostAuthority, HostBindingRecord, ServiceConfig, router,
};
use chain_owner_sdk::ChainOwnerError;
use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_owner_sdk::governance::{
    controller_did_rotation_signing_input, operator_rotation_signing_input,
};
use chain_owner_sdk::proof::{build_controller_did_proof, build_operator_rotation_proof};
#[cfg(feature = "test-host-provider")]
use chain_sdk::ServiceKind;
use chain_sdk::did_sdk::host::proof::payload_hash;
use chain_sdk::did_sdk::host::{
    AttestedHostIdentityStatus, HOST_BINDING_ACCEPT_PURPOSE, HOST_BINDING_ISSUE_PURPOSE,
    HOST_EXECUTION_PROOF_PROFILE, HOST_IDENTITY_ANCHOR_PROFILE, HOST_IDENTITY_ANCHOR_PURPOSE,
    HOST_KEY_BINDING_PROFILE, HOST_PRINCIPAL_BINDING_PROFILE, HOST_ROOT_SCHEME,
    HostBindingAuthorityProof, HostBindingClaims, HostBindingState, HostExecutionProof,
    HostIdentityAnchor, HostIdentityAnchorClaim, HostIdentityStatus, HostIdentityStatusKind,
    HostKeyBinding, HostRef, PrincipalHostBinding, verify_host_identity_status_proof,
};
use chain_sdk::did_sdk::person_control::{
    AttestedHostCurrentCredential, AttestedHostOperationVerification, AttestedPersonControlState,
    AttestedPersonDeletionReceipt, AttestedRecoveryTransitionReceipt, BackupHeadAnchor,
    BackupHeadAnchorBody, HostCurrentCredentialRequest, HostCurrentCredentialRequestBody,
    HostOperation, HostOperationBody, InitialRegistration, InitialRegistrationBody,
    PERSON_DELETION_MAX_AGE_SECS, PersonActiveHost, PersonControlState, PersonDeletion,
    PersonDeletionBody, RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
    RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
    RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN, RecoveryTransition, RecoveryTransitionBody,
    sign_object, verify_attested_host_current_credential,
    verify_attested_host_operation_verification, verify_attested_person_control_state,
    verify_attested_person_deletion_receipt, verify_attested_recovery_transition_receipt,
};
#[cfg(feature = "test-host-provider")]
use chain_sdk::did_sdk::{
    AuthorityDelegationAuthoritySigner, AuthorityDelegationClaims, AuthorityDelegationMode,
    DidSdkError, issue_authority_delegation,
};
use chain_sdk::did_sdk::{
    ProviderAuthorityProof, SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME,
    SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE, SERVICE_IDENTITY_BINDING_PROFILE,
    ServiceIdentityBinding, ServiceIdentityBindingClaims,
};
use chain_sdk::keyvault_core::crypto::{
    decode_did_key_pubkey, ed25519::sign_with_seed, ed25519::verify, ed25519_dalek::SigningKey,
    encode_did_key,
};
use chain_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};
use chain_sdk::{AttestedAnchor, BusinessType, ChainRole, DidDocument, VerificationMethod};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const DEFAULT_SERVICE_ID: &str = "did:web:fixture.example.com";
const SECOND_SERVICE_ID: &str = "did:web:second.example.com";

struct Fixture {
    base: String,
    state: Arc<AppState>,
    vault: Arc<MemoryKeystore>,
    owner: KeyId,
    issuer: KeyId,
    verifier: KeyId,
    config: ServiceConfig,
    resolver: Arc<TestServiceDidWeb>,
    server: tokio::task::JoinHandle<()>,
}

const TEST_SERVICE_ISSUER_METHOD_FRAGMENT: &str = "issuer-mail";
const TEST_SERVICE_METHOD_FRAGMENT: &str = "service";

fn test_service_document(service_id: &str) -> DidDocument {
    let mut document = DidDocument {
        id: service_id.to_string(),
        verification_methods: Vec::new(),
        authentication: Vec::new(),
        assertion_method: Vec::new(),
    };
    for (fragment, assertion) in [
        ("service", false),
        ("issuer", true),
        ("issuer-mail", true),
        ("issuer-mail-2", true),
        ("issuer-platform", true),
        ("person-issuer", true),
    ] {
        let id = format!("{service_id}#{fragment}");
        let mut public_key = [7u8; 32];
        for (index, byte) in service_id.bytes().chain(fragment.bytes()).enumerate() {
            public_key[index % 32] = public_key[index % 32].wrapping_mul(31).wrapping_add(byte);
            public_key[(index + 13) % 32] ^= byte.rotate_left(1);
        }
        document.verification_methods.push(VerificationMethod {
            id: id.clone(),
            controller: service_id.to_string(),
            public_key_bytes: public_key.to_vec(),
        });
        if assertion {
            document.assertion_method.push(id);
        } else {
            document.authentication.push(id);
        }
    }
    document
}

fn test_service_document_with_key(service_id: &str, public_key: [u8; 32]) -> DidDocument {
    let mut document = test_service_document(service_id);
    for method in &mut document.verification_methods {
        method.public_key_bytes = public_key.to_vec();
    }
    document
}

/// Test did:web resolver: serves registered documents, and a default service document for any
/// did:web DID used by the fixture.
#[derive(Default)]
struct TestServiceDidWeb {
    documents: std::sync::RwLock<std::collections::HashMap<String, DidDocument>>,
}

impl TestServiceDidWeb {
    fn insert(&self, document: DidDocument) {
        self.documents
            .write()
            .unwrap()
            .insert(document.id.clone(), document);
    }
}

#[async_trait]
impl ControllerDidResolver for TestServiceDidWeb {
    async fn resolve_document(&self, did: &str) -> Result<DidDocument, ChainOwnerError> {
        if let Some(document) = self.documents.read().unwrap().get(did) {
            return Ok(document.clone());
        }
        if did.starts_with("did:web:") {
            return Ok(test_service_document(did));
        }
        Err(ChainOwnerError::DidWebResolution(format!(
            "test resolver has no document for {did}"
        )))
    }
}

fn service_method_uri(service_id: &str) -> String {
    format!("{service_id}#{TEST_SERVICE_ISSUER_METHOD_FRAGMENT}")
}

fn service_auth_method_uri(service_id: &str) -> String {
    format!("{service_id}#{TEST_SERVICE_METHOD_FRAGMENT}")
}

async fn fixture_with_storage(seed: Option<String>, storage_url: &str) -> Fixture {
    fixture_with_storage_and_host(seed, storage_url, None).await
}

async fn fixture_with_storage_and_host(
    seed: Option<String>,
    storage_url: &str,
    host: Option<(Arc<HostAuthority>, std::path::PathBuf)>,
) -> Fixture {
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
    let host_authority = if let Some((authority, home)) = host {
        config.host.enabled = true;
        config.host.home = home;
        config.host_bindings.enabled = true;
        Some(authority)
    } else {
        None
    };
    let resolver = Arc::new(TestServiceDidWeb::default());
    spawn_fixture(
        config,
        vault,
        owner,
        issuer,
        verifier,
        resolver,
        host_authority,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_fixture(
    config: ServiceConfig,
    vault: Arc<MemoryKeystore>,
    owner: KeyId,
    issuer: KeyId,
    verifier: KeyId,
    resolver: Arc<TestServiceDidWeb>,
    host_authority: Option<Arc<HostAuthority>>,
) -> Fixture {
    let state = AppState::new_with_controller_resolver_and_host_authority(
        config.clone(),
        resolver.clone(),
        host_authority,
    )
    .unwrap();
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
        resolver,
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
        resolver,
        server,
    } = fixture;
    server.abort();
    let _ = server.await;
    drop(state);
    spawn_fixture(config, vault, owner, issuer, verifier, resolver, None).await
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
async fn host_identity_anchor_requires_dedicated_registration_path() {
    let fixture = fixture().await;
    let register = json!({"anchor_type": {"kind": "HostIdentityAnchor"}});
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
        "anchor_type": {"kind": "HostIdentityAnchor"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Host", "value": "host_abc"}
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issuer_can_create_anchor_with_host_evidence_fields() {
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

    let host_id = "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".to_string();
    let host_did = host_id.clone();
    let host_key_binding_hash = format!("blake2b:{}", "22".repeat(32));
    let host_ref = json!({
        "host_id": &host_id,
        "host_key_binding_hash": &host_key_binding_hash,
    });
    let host_proof = json!({
        "profile": "host.execution-proof/v2",
        "purpose": "anchor.email-binding.issue",
        "payload_hash": format!("blake2b:{}", "33".repeat(32)),
        "host_id": &host_id,
        "host_key_binding_hash": &host_key_binding_hash,
        "issued_at": 1_700_000_000u64,
        "nonce": "ab".repeat(32),
        "signature": vec![0u8; 64],
    });
    let subject_host = host_did.clone();
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:host-evidence",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "bob@issuer.example.com"},
        "service_id": DEFAULT_SERVICE_ID,
        "profile": "anchor.email-binding/v2",
        "issuer_host": host_ref,
        "issuer_host_proof": host_proof,
        "subject_host": subject_host,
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
    assert_eq!(anchor["profile"], "anchor.email-binding/v2");
    assert_eq!(anchor["issuer_host"]["host_id"], host_id);
    assert_eq!(
        anchor["issuer_host_proof"]["purpose"],
        "anchor.email-binding.issue"
    );
    assert_eq!(anchor["subject_host"], subject_host);
}

#[tokio::test]
async fn address_fact_anchors_have_one_service_owner() {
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
            "EmailBinding",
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
    assert_eq!(response.status(), reqwest::StatusCode::GONE);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ANCHOR_RENEWAL_RETIRED");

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
    assert_eq!(response.status(), reqwest::StatusCode::GONE);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ANCHOR_RENEWAL_RETIRED");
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

    // Key rotation uses a new verification method id and an overlapping active binding for
    // the same role/scope; the old method stays active during the overlap.
    let rotated_method = format!("{DEFAULT_SERVICE_ID}#issuer-mail-2");
    let credential = root_service_credential(
        &fixture,
        DEFAULT_SERVICE_ID,
        &rotated_method,
        "issuer",
        Some("mail"),
        3,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{DEFAULT_SERVICE_ID}/role-bindings"),
        json!({"credential": credential}),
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
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PROOF_REPLAY");

    // A snapshot/restore round-trip keeps the proof ledger and still rejects the proof.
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
    assert!(
        snapshot["state"]["consumed_governance_proofs"]
            .as_object()
            .is_some_and(|proofs| !proofs.is_empty())
    );
    let restore = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert!(restore.status().is_success());
    let after_restore = post(
        &fixture,
        &fixture.owner,
        "update_operator",
        "/participants/1/operator",
        body,
    )
    .await;
    assert_eq!(
        after_restore.status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );
    let error: Value = after_restore.json().await.unwrap();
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

    // The nonce ledger is part of the state snapshot: a restore must not make the
    // consumed request acceptable again.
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
    assert!(
        snapshot["state"]["consumed_request_nonces"]
            .as_object()
            .unwrap()
            .contains_key(&fixture.issuer.0)
    );
    let restore = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert!(restore.status().is_success());
    let after_restore = signed_http(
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
    assert_eq!(after_restore.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = after_restore.json().await.unwrap();
    assert_eq!(error["code"], "REQUEST_REPLAY");
}

#[tokio::test]
async fn failed_request_does_not_consume_request_nonce() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    register_anchor_type(&fixture, "DomainControl").await;
    let timestamp = chain_sdk::request_auth::current_request_timestamp();
    let nonce = chain_sdk::request_auth::generate_request_nonce().unwrap();
    let invalid = json!({
        "anchor_type": {"kind": "DomainControl"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Domain", "value": "other.example.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let signature = sign_request(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &invalid,
        timestamp,
        &nonce,
    )
    .await;
    let rejected = signed_http(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &invalid,
        &signature,
        timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::FORBIDDEN);
    assert_eq!(
        rejected.json::<Value>().await.unwrap()["code"],
        "DOMAIN_NOT_AUTHORIZED"
    );

    let valid = email_anchor_body(None);
    let signature = sign_request(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &valid,
        timestamp,
        &nonce,
    )
    .await;
    let accepted = signed_http(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        &valid,
        &signature,
        timestamp,
        &nonce,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(accepted.status(), reqwest::StatusCode::CREATED);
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

    let verification_method = service_method_uri(service_id);
    let credential = root_service_credential(
        fixture,
        service_id,
        &verification_method,
        "issuer",
        Some("mail"),
        epoch,
    )
    .await;
    let response = post(
        fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": credential}),
    )
    .await;
    let status = response.status();
    assert!(
        status.is_success(),
        "register_service_role_binding failed: {status}"
    );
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
async fn domain_control_rejects_unauthorized_subject_domain() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "DomainControl").await;
    let body = json!({
        "anchor_type": {"kind": "DomainControl"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Domain", "value": "other.example.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["code"], "DOMAIN_NOT_AUTHORIZED");

    // The DomainControl v1 policy still permits the issuer's authorized domain.
    let allowed = json!({
        "anchor_type": {"kind": "DomainControl"},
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
        allowed,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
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
    register_anchor_type(&fixture, "DomainControl").await;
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
        "anchor_type": {"kind": "DomainControl"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Domain", "value": "other.example.com"},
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
    assert_eq!(first["manifest"]["version"], "chain-owner-snapshot/4");
    assert!(!first["signature"].as_str().unwrap().is_empty());

    // No legacy v2 snapshot compatibility: the old manifest version is rejected outright.
    let mut legacy = first.clone();
    legacy["manifest"]["version"] = json!("chain-owner-snapshot/2");
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&legacy)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "UNSUPPORTED_SNAPSHOT_VERSION");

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
async fn email_binding_anchor_persists_subject_and_public_payload() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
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
        "AnchorProof-v1\n{}\n{}\n{}",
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
        "AnchorProof-v1\n{}\n{}\n{}",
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

async fn ensure_sib_host_support(fixture: &Fixture, service_id: &str) {
    if !fixture.state.config.host_bindings.enabled {
        return;
    }
    let issuer_host_seed = [0x6c; 32];
    let issuer_host_hkb = test_host_key_binding(&issuer_host_seed, [0x6d; 32], 1, None, 1, None);
    let now = now_unix();
    let issuer_did = fixture
        .state
        .attestation
        .as_ref()
        .map(|signer| signer.signer_did().to_string())
        .unwrap_or_else(|| signer_did(0x11));
    let issuer_host = fixture
        .state
        .host_authority
        .as_ref()
        .map(|authority| authority.host_ref())
        .unwrap_or_else(|| HostRef::from_binding(&issuer_host_hkb));
    let mut state_guard = fixture.state.state.write().await;
    let state = Arc::make_mut(&mut *state_guard);
    if !state
        .authority_key_bindings
        .contains_key(&issuer_host_hkb.host_id)
    {
        state.authority_key_bindings.insert(
            issuer_host_hkb.host_id.clone(),
            chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBinding {
                key_did: issuer_host_hkb.host_id.clone(),
                role: chain_sdk::did_sdk::host_lifecycle::AuthorityKeyRole::Host,
                principal_kind: chain_sdk::did_sdk::host_lifecycle::AuthorityPrincipalKind::Host,
                principal_id: issuer_host_hkb.host_id.clone(),
                verification_method: None,
                bound_at: now.saturating_sub(60).max(1),
                retired_at: None,
            },
        );
    }
    let has_service_binding = state.host_bindings.values().any(|record| {
        if record.state != "active"
            || record.subject_kind != "service"
            || record.subject_id != service_id
        {
            return false;
        }
        serde_json::from_str::<HostBindingClaims>(&record.claims_json).is_ok_and(|claims| {
            claims.is_active_at(now)
                && claims.subject_kind == "service"
                && claims.subject_id == service_id
        })
    });
    if !has_service_binding {
        let claims = HostBindingClaims {
            issuer: issuer_did.clone(),
            subject_kind: "service".into(),
            subject_id: service_id.to_string(),
            host_id: issuer_host_hkb.host_id.clone(),
            role: None,
            scope: None,
            workspace: None,
            valid_from: now.saturating_sub(60).max(1),
            valid_until: Some(now + 3_600),
            binding_state: HostBindingState::Active,
            initial_host_key_binding_hash: issuer_host_hkb.binding_hash(),
            issuer_host,
        };
        let claims_json = serde_json::to_string(&claims).unwrap();
        let binding_hash = payload_hash(claims_json.as_bytes());
        state.host_bindings.insert(
            binding_hash.clone(),
            HostBindingRecord {
                binding_hash,
                subject_kind: "service".into(),
                subject_id: service_id.to_string(),
                host_id: issuer_host_hkb.host_id.clone(),
                issuer_did,
                claims_json,
                valid_until: Some(now + 3_600),
                state: "active".into(),
                created_at: now,
                updated_at: now,
                revoked_at: None,
            },
        );
    }
    let has_host_anchor = state.anchors.values().any(|anchor| {
        anchor.anchor_type == chain_sdk::AnchorType::HostIdentityAnchor
            && matches!(
                anchor.subject.as_ref(),
                Some(chain_sdk::AnchorSubject::Host(host)) if host == &issuer_host_hkb.host_id
            )
    });
    if !has_host_anchor {
        let authority_host_seed = [0x64; 32];
        let authority_hkb =
            test_host_key_binding(&authority_host_seed, [0x65; 32], 1, None, 1, None);
        let authority_binding = test_host_binding(
            &[0x66; 32],
            &authority_hkb,
            &authority_host_seed,
            &issuer_host_hkb,
            &issuer_host_seed,
            now,
        );
        let body = test_initial_host_identity_anchor(
            &issuer_host_hkb,
            &issuer_host_seed,
            authority_binding,
        );
        let public_payload = serde_json::to_value(&body).unwrap();
        let anchor = chain_sdk::AnchorRecord {
            anchor_id: format!("0x{}", "0".repeat(64)),
            anchor_type: chain_sdk::AnchorType::HostIdentityAnchor,
            submitter_id: 1,
            issuer_did: issuer_host_hkb.host_id.clone(),
            delegated_by_did: None,
            payload_hash: payload_hash(public_payload.to_string().as_bytes()),
            revoked: false,
            created_at: now,
            valid_until: 0,
            subject: Some(chain_sdk::AnchorSubject::Host(
                issuer_host_hkb.host_id.clone(),
            )),
            public_payload: Some(public_payload),
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        state.insert_anchor(anchor);
    }
    state.refresh_hash();
}

#[cfg(feature = "test-host-provider")]
async fn service_credential(
    fixture: &Fixture,
    service_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    epoch: u64,
) -> Value {
    service_credential_with(
        fixture,
        service_id,
        verification_method,
        role,
        scope,
        &format!("binding-{epoch}"),
        epoch,
    )
    .await
}

#[cfg(feature = "test-host-provider")]
async fn service_credential_with(
    fixture: &Fixture,
    service_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    binding_id: &str,
    epoch: u64,
) -> Value {
    let authority = fixture
        .issuer
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    service_binding_credential(
        fixture,
        &fixture.issuer,
        &authority,
        service_id,
        verification_method,
        role,
        scope,
        binding_id,
        epoch,
    )
    .await
}

async fn root_service_credential(
    fixture: &Fixture,
    service_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    epoch: u64,
) -> Value {
    let authority = fixture
        .owner
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    service_binding_credential(
        fixture,
        &fixture.owner,
        &authority,
        service_id,
        verification_method,
        role,
        scope,
        &format!("fixture-{role}-{epoch}"),
        epoch,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn service_binding_credential(
    fixture: &Fixture,
    authority_key: &KeyId,
    authority: &str,
    service_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    binding_id: &str,
    epoch: u64,
) -> Value {
    ensure_sib_host_support(fixture, service_id).await;
    build_service_binding_credential(
        fixture,
        authority_key,
        authority,
        service_id,
        verification_method,
        role,
        scope,
        binding_id,
        epoch,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_service_binding_credential(
    fixture: &Fixture,
    authority_key: &KeyId,
    authority: &str,
    service_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    binding_id: &str,
    epoch: u64,
) -> Value {
    let issuer_host_seed = [0x6c; 32];
    let issuer_host_hkb = test_host_key_binding(&issuer_host_seed, [0x6d; 32], 1, None, 1, None);
    let claims = ServiceIdentityBindingClaims {
        binding_id: binding_id.to_string(),
        service_id: service_id.to_string(),
        verification_method: verification_method.to_string(),
        role: role.to_string(),
        scope: scope.map(str::to_string),
        authority_kind: "chain_account".into(),
        authority: authority.to_string(),
        issued_at: 1,
        valid_from: 1,
        valid_until: None,
        epoch,
        issuer_host: HostRef::from_binding(&issuer_host_hkb),
    };
    let claims_input = claims.signing_input().unwrap();
    let authority_signature = futures_executor::block_on(async {
        fixture
            .vault
            .sign_checked(
                authority_key,
                &claims_input,
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .unwrap()
    });
    let issuer_host_proof = test_host_execution_proof(
        &issuer_host_hkb,
        &issuer_host_seed,
        SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
        &claims_input,
        0x63,
    );
    let binding = ServiceIdentityBinding {
        profile: SERVICE_IDENTITY_BINDING_PROFILE.into(),
        claims,
        authority_proof: ProviderAuthorityProof {
            scheme: SERVICE_IDENTITY_BINDING_AUTHORITY_SCHEME.into(),
            data: json!({
                "signer": authority,
                "signature": hex::encode(authority_signature.0),
            }),
        },
        issuer_host_proof,
    };
    serde_json::to_value(binding).unwrap()
}

#[cfg(feature = "test-host-provider")]
struct RootDelegationSigner {
    vault: Arc<MemoryKeystore>,
    key: KeyId,
    issuer: String,
}

#[cfg(feature = "test-host-provider")]
#[async_trait]
impl AuthorityDelegationAuthoritySigner for RootDelegationSigner {
    fn issuer(&self) -> &str {
        &self.issuer
    }

    async fn sign_authority_delegation_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        self.vault
            .sign(&self.key, signing_input)
            .await
            .map(|signature| signature.0)
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
    }
}

#[cfg(feature = "test-host-provider")]
async fn platform_authority_credential(
    fixture: &Fixture,
    operator: &str,
    service_kind: ServiceKind,
    scope_id: &str,
) -> Value {
    let authority = fixture
        .owner
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let participant_id = {
        let state = fixture.state.state.read().await;
        *state
            .account_participant
            .get(operator)
            .expect("operator participant mapping")
    };
    let host_authority = fixture
        .state
        .host_authority
        .as_ref()
        .expect("host-enabled fixture");
    let host_context = host_authority.context();
    let signer = RootDelegationSigner {
        vault: fixture.vault.clone(),
        key: fixture.owner.clone(),
        issuer: authority.clone(),
    };
    let service_kind = serde_json::to_value(service_kind)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let credential = issue_authority_delegation(
        host_context,
        &signer,
        AuthorityDelegationClaims {
            issuer: authority,
            delegate: operator.to_string(),
            delegate_participant_id: participant_id,
            delegation_mode: AuthorityDelegationMode::PlatformRecord,
            service_kind: Some(service_kind),
            scope_id: Some(scope_id.to_string()),
            delegation_id: None,
            service_id: None,
            valid_from: None,
            valid_until: None,
            epoch: None,
            issuer_host: host_context.host_ref(),
        },
    )
    .await
    .unwrap();
    serde_json::to_value(credential).unwrap()
}

#[cfg(feature = "test-host-provider")]
async fn ensure_participant_host_binding(
    fixture: &Fixture,
    participant_id: u32,
) -> PrincipalHostBinding {
    let now = now_unix();
    let target_seed = [0x52; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x53; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    issue_participant_host_binding_for(fixture, participant_id, &target_hkb, &target_seed).await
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
        !record["role_bindings"].as_array().is_some_and(|bindings| {
            bindings
                .iter()
                .any(|binding| binding["state"] == "active" && binding["role"] == "issuer")
        })
    };
    if !needs_binding {
        return;
    }
    let verification_method = service_method_uri(DEFAULT_SERVICE_ID);
    let credential = root_service_credential(
        fixture,
        DEFAULT_SERVICE_ID,
        &verification_method,
        "issuer",
        Some("mail"),
        1,
    )
    .await;
    let response = post(
        fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{DEFAULT_SERVICE_ID}/role-bindings"),
        json!({"credential": credential}),
    )
    .await;
    assert!(
        response.status().is_success(),
        "fixture issuer role binding failed: {}",
        response.status()
    );
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn platform_authority_requires_root_signed_delegation() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();
    let owner_ss58 = fixture.owner.0.strip_prefix("chain-account/").unwrap();
    let credential = platform_authority_credential(
        &fixture,
        issuer_ss58,
        ServiceKind::BaseGateway,
        "did:web:base.example.com",
    )
    .await;
    let mut invalid = credential.clone();
    invalid["claims"]["service_kind"] = json!("advanced_platform");
    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({"credential": invalid}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_AUTHORITY_DELEGATION");

    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({"credential": credential.clone()}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PARTICIPANT_HOST_BINDING_REQUIRED");

    ensure_participant_host_binding(&fixture, 1).await;
    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let record: Value = response.json().await.unwrap();
    assert_eq!(
        record["authority_delegation"]["profile"],
        "credential.authority-delegation/v2"
    );
    assert_eq!(
        record["authority_delegation"]["claims"]["issuer"],
        serde_json::json!(owner_ss58)
    );
    assert_eq!(
        record["authority_delegation"]["claims"]["delegate"],
        serde_json::json!(issuer_ss58)
    );
    assert_eq!(
        record["authority_delegation"]["claims"]["delegation_mode"],
        "platform_record"
    );
    assert_eq!(
        record["authority_delegation"]["claims"]["scope_id"],
        "did:web:base.example.com"
    );
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn platform_authority_use_requires_active_participant_host_binding() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();
    let binding = ensure_participant_host_binding(&fixture, 1).await;
    let credential = platform_authority_credential(
        &fixture,
        issuer_ss58,
        ServiceKind::BaseGateway,
        "did:web:base.example.com",
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service",
        "/services",
        json!({"service_id": "did:web:base.example.com", "service_kind": "base_gateway"}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let binding_hash = binding.binding_hash().unwrap();
    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_participant_host_binding",
        &format!("/participant-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);

    let now = now_unix();
    let target_seed = [0x54; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x55; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let response = post(
        &fixture,
        &fixture.issuer,
        "offer_service_host_binding",
        "/service-host-bindings/offer",
        json!({
            "service_id": "did:web:base.example.com",
            "host_id": target_hkb.host_id,
            "initial_host_key_binding_hash": target_hkb.binding_hash(),
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn service_registry_and_service_id_anchor_flow() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let issuer_ss58 = fixture.issuer.0.strip_prefix("chain-account/").unwrap();
    ensure_participant_host_binding(&fixture, 1).await;
    let credential = platform_authority_credential(
        &fixture,
        issuer_ss58,
        ServiceKind::BaseGateway,
        "did:web:base.example.com",
    )
    .await;

    let response = post(
        &fixture,
        &fixture.owner,
        "approve_platform_authority",
        "/service-authorities",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service",
        "/services",
        json!({"service_id": "did:web:base.example.com", "service_kind": "base_gateway"}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let base_service_id = "did:web:base.example.com";
    let base_issuer_method = service_method_uri(base_service_id);

    // Role/relationship mismatch: an issuer method is in assertionMethod, not authentication.
    let wrong_role = service_credential_with(
        &fixture,
        base_service_id,
        &base_issuer_method,
        "service",
        None,
        "binding-role-mismatch",
        2,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_role_binding",
        &format!("/services/{base_service_id}/role-bindings"),
        json!({"credential": wrong_role}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_SERVICE_BINDING");

    let credential = service_credential(
        &fixture,
        base_service_id,
        &base_issuer_method,
        "issuer",
        Some("mail"),
        1,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_role_binding",
        &format!("/services/{base_service_id}/role-bindings"),
        json!({"credential": credential.clone()}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let service: Value = reqwest::get(format!("{}/services/{base_service_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        service["role_bindings"][0]["verification_method"],
        base_issuer_method
    );
    assert_eq!(service["role_bindings"][0]["role"], "issuer");
    assert_eq!(service["role_bindings"][0]["scope"], "mail");
    assert_eq!(service["role_bindings"][0]["state"], "active");

    let response = reqwest::get(format!(
        "{}/services/did:web:base.example.com/attested?nonce=service-nonce",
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
    assert_eq!(signed_service["service_id"], "did:web:base.example.com");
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
            "service_id": "did:web:base.example.com"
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
    assert_eq!(anchor["service_id"], "did:web:base.example.com");

    let encoded_method = base_issuer_method.replace('#', "%23");
    let response = post(
        &fixture,
        &fixture.issuer,
        "revoke_service_role_binding",
        &format!("/services/{base_service_id}/role-bindings/{encoded_method}/revoke"),
        json!({}),
    )
    .await;
    assert!(response.status().is_success());

    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_role_binding",
        &format!("/services/{base_service_id}/role-bindings"),
        json!({"credential": credential.clone()}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "BINDING_ID_REPLAY");

    let service: Value = reqwest::get(format!("{}/services/{base_service_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(service["role_bindings"][0]["state"], "revoked");

    // The binding-id ledger is part of the snapshot, so a restore keeps rejecting it.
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
    assert!(
        snapshot["state"]["consumed_service_binding_ids"]
            .as_object()
            .is_some_and(|ids| !ids.is_empty())
    );
    let restore = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert!(restore.status().is_success());
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_service_role_binding",
        &format!("/services/{base_service_id}/role-bindings"),
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "BINDING_ID_REPLAY");
}

#[tokio::test]
async fn service_role_bindings_validate_did_web_documents_and_authority() {
    let fixture = fixture().await;
    let service_id = "did:web:role-binding.example.com";

    let response = post(
        &fixture,
        &fixture.owner,
        "register_service",
        "/services",
        json!({"service_id": service_id, "service_kind": "base_gateway"}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    // A service-role role binding lives in the did:web `authentication` relationship.
    let credential = root_service_credential(
        &fixture,
        service_id,
        &service_auth_method_uri(service_id),
        "service",
        None,
        1,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let created: Value = response.json().await.unwrap();
    assert_eq!(created["role"], "service");
    assert_eq!(created["scope"], Value::Null);
    assert_eq!(created["state"], "active");

    // An issuer credential whose method is only in `authentication` is rejected.
    let wrong_relationship = root_service_credential(
        &fixture,
        service_id,
        &service_auth_method_uri(service_id),
        "issuer",
        Some("mail"),
        2,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": wrong_relationship}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_SERVICE_BINDING");

    // A method missing from the did:web document is rejected.
    let missing_method = root_service_credential(
        &fixture,
        service_id,
        &format!("{service_id}#missing-method"),
        "issuer",
        Some("mail"),
        3,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": missing_method}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    // A verification method whose controller is not the ServiceID is rejected.
    let mut wrong_controller = test_service_document(service_id);
    for method in &mut wrong_controller.verification_methods {
        if method.id == format!("{service_id}#issuer-mail") {
            method.controller = "did:web:other.example.com".into();
        }
    }
    fixture.resolver.insert(wrong_controller);
    let controller_mismatch = root_service_credential(
        &fixture,
        service_id,
        &format!("{service_id}#issuer-mail"),
        "issuer",
        Some("mail"),
        4,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": controller_mismatch}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    // A credential signed by an unapproved authority is forbidden.
    fixture.resolver.insert(test_service_document(service_id));
    let verifier_operator = fixture
        .verifier
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let unauthorized = service_binding_credential(
        &fixture,
        &fixture.verifier,
        &verifier_operator,
        service_id,
        &format!("{service_id}#issuer-mail"),
        "issuer",
        Some("mail"),
        "unapproved-authority-binding",
        5,
    )
    .await;
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": unauthorized}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // Only the originally accepted service-role binding remains stored.
    let service: Value = reqwest::get(format!("{}/services/{service_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bindings = service["role_bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0]["role"], "service");
}

fn did_key_for_seed(seed: &[u8; 32]) -> String {
    let signing_key = SigningKey::from_bytes(seed);
    encode_did_key(&signing_key.verifying_key().to_bytes())
}

fn test_host_key_binding(
    seed: &[u8; 32],
    _root: [u8; 32],
    _generation: u64,
    _previous: Option<(&HostKeyBinding, &[u8; 32])>,
    valid_from: u64,
    valid_until: Option<u64>,
) -> HostKeyBinding {
    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id: did_key_for_seed(seed),
        issued_at: valid_from.max(1),
        valid_from: Some(valid_from),
        valid_until,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: "test.provider".into(),
        signature: Vec::new(),
    };
    binding.signature = sign_with_seed(seed, &binding.signing_input());
    binding
}

fn test_host_execution_proof(
    binding: &HostKeyBinding,
    seed: &[u8; 32],
    purpose: &str,
    payload: &[u8],
    nonce_seed: u8,
) -> HostExecutionProof {
    let mut proof = HostExecutionProof {
        profile: HOST_EXECUTION_PROOF_PROFILE.into(),
        purpose: purpose.into(),
        payload_hash: payload_hash(payload),
        host_id: binding.host_id.clone(),
        host_key_binding_hash: binding.binding_hash(),
        issued_at: now_unix().max(1),
        nonce: hex::encode([nonce_seed; 32]),
        signature: Vec::new(),
    };
    proof.signature = sign_with_seed(seed, &proof.signing_input());
    proof
}

#[allow(clippy::too_many_arguments)]
fn test_host_binding(
    authority_issuer_seed: &[u8; 32],
    authority_hkb: &HostKeyBinding,
    authority_host_seed: &[u8; 32],
    target_hkb: &HostKeyBinding,
    target_seed: &[u8; 32],
    now: u64,
) -> PrincipalHostBinding {
    let issuer_did = did_key_for_seed(authority_issuer_seed);
    let claims = HostBindingClaims {
        issuer: issuer_did.clone(),
        subject_kind: "address".into(),
        subject_id: "alice@example.com".into(),
        host_id: target_hkb.host_id.clone(),
        role: Some("mail-sender".into()),
        scope: Some("example.com".into()),
        workspace: None,
        valid_from: now.saturating_sub(60).max(1),
        valid_until: Some(now + 3_600),
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: target_hkb.binding_hash(),
        issuer_host: HostRef::from_binding(authority_hkb),
    };
    let claims_input = claims.signing_input().unwrap();
    let issuer_host_proof = test_host_execution_proof(
        authority_hkb,
        authority_host_seed,
        HOST_BINDING_ISSUE_PURPOSE,
        &claims_input,
        0x11,
    );
    let host_acceptance = test_host_execution_proof(
        target_hkb,
        target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x12,
    );
    let authority_signature = sign_with_seed(authority_issuer_seed, &claims_input);
    PrincipalHostBinding {
        profile: HOST_PRINCIPAL_BINDING_PROFILE.into(),
        claims,
        authority_proof: HostBindingAuthorityProof::did_key_ed25519(
            &issuer_did,
            &hex::encode(authority_signature),
        ),
        issuer_host_proof,
        host_acceptance,
    }
}

fn test_initial_host_identity_anchor(
    target_hkb: &HostKeyBinding,
    target_seed: &[u8; 32],
    binding: PrincipalHostBinding,
) -> HostIdentityAnchor {
    let claim = HostIdentityAnchorClaim {
        profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
        host_key_binding: target_hkb.clone(),
        initial_authority_host_bindings: vec![binding],
    };
    let input = claim.signing_input().unwrap();
    let host_proof = test_host_execution_proof(
        target_hkb,
        target_seed,
        HOST_IDENTITY_ANCHOR_PURPOSE,
        &input,
        0x13,
    );
    HostIdentityAnchor { claim, host_proof }
}

async fn register_host_authority_service(fixture: &Fixture, service_id: &str) {
    let response = post(
        fixture,
        &fixture.owner,
        "register_service",
        "/services",
        json!({"service_id": service_id, "service_kind": "base_gateway"}),
    )
    .await;
    assert!(
        response.status().is_success(),
        "register service failed: {}",
        response.status()
    );
    let verification_method = service_method_uri(service_id);
    let credential = root_service_credential(
        fixture,
        service_id,
        &verification_method,
        "issuer",
        Some("mail"),
        2,
    )
    .await;
    let response = post(
        fixture,
        &fixture.owner,
        "register_service_role_binding",
        &format!("/services/{service_id}/role-bindings"),
        json!({"credential": credential}),
    )
    .await;
    assert!(
        response.status().is_success(),
        "register service issuer failed: {}",
        response.status()
    );
}

async fn fetch_host_identity_status(
    fixture: &Fixture,
    host_id: &str,
    nonce: &str,
) -> AttestedHostIdentityStatus {
    let response = reqwest::get(format!(
        "{}/hosts/{host_id}/identity-status?nonce={nonce}",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.json().await.unwrap()
}

fn verify_host_status(
    attested: &AttestedHostIdentityStatus,
    host_id: &str,
    nonce: &str,
) -> HostIdentityStatus {
    let roots = chain_sdk::did_sdk::AnchorProofRoots::from_dids([signer_did(0x11)]).unwrap();
    verify_host_identity_status_proof(attested, nonce, host_id, &roots).unwrap()
}

#[tokio::test]
async fn host_identity_anchor_registration_currentness_and_replacement() {
    let fixture = fixture().await;
    let authority_issuer_seed = [0x71; 32];
    let authority_issuer_public = SigningKey::from_bytes(&authority_issuer_seed)
        .verifying_key()
        .to_bytes();
    fixture.resolver.insert(test_service_document_with_key(
        "did:web:host-authority.example.com",
        authority_issuer_public,
    ));
    register_host_authority_service(&fixture, "did:web:host-authority.example.com").await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;

    let now = now_unix();
    let authority_seed = [0x31; 32];
    let target_seed = [0x32; 32];
    let authority_hkb = test_host_key_binding(
        &authority_seed,
        [0x41; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x42; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = test_host_binding(
        &authority_issuer_seed,
        &authority_hkb,
        &authority_seed,
        &target_hkb,
        &target_seed,
        now,
    );
    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let created: Value = response.json().await.unwrap();
    let anchor_id = created["anchor_id"].as_str().unwrap().to_string();
    let attested_anchor: chain_sdk::AttestedAnchor =
        serde_json::from_value(created["attested_anchor"].clone()).unwrap();
    {
        use chain_sdk::did_sdk::{
            AnchorEvidence, AnchorProofV1Verifier, AnchorProofVerifier, Expectation,
        };
        let roots = chain_sdk::did_sdk::AnchorProofRoots::from_dids([signer_did(0x11)]).unwrap();
        let evidence = AnchorEvidence {
            anchor_json: attested_anchor.anchor_json.clone(),
            proof: attested_anchor.proof.clone(),
        };
        AnchorProofV1Verifier
            .verify(
                &evidence,
                &Expectation::new(anchor_id.clone(), attested_anchor.proof.nonce.clone()),
                &roots,
            )
            .unwrap();
    }

    let record: Value = reqwest::get(format!("{}/anchors/{anchor_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record["anchor_type"], json!({"kind": "HostIdentityAnchor"}));
    assert_eq!(
        record["subject"],
        json!({"kind": "Host", "value": target_hkb.host_id})
    );
    assert_eq!(record["issuer_did"], target_hkb.host_id);
    let listed: Value = reqwest::get(format!(
        "{}/anchors?subject={}&anchor_type=HostIdentityAnchor",
        fixture.base, target_hkb.host_id
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["anchor_id"], anchor_id);

    let nonce = "host-status-nonce-1";
    let attested = fetch_host_identity_status(&fixture, &target_hkb.host_id, nonce).await;
    let status = verify_host_status(&attested, &target_hkb.host_id, nonce);
    assert_eq!(status.status, HostIdentityStatusKind::Active);
    assert_eq!(status.current_anchor_id, anchor_id);
    assert_eq!(status.host_key_binding_hash, target_hkb.binding_hash());

    // v8 has no HostDID generation chain: the same HostID must not accept a second anchor.
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    let response = post(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &format!("/anchors/{anchor_id}/revoke"),
        json!({}),
    )
    .await;
    assert!(response.status().is_success());
    let nonce = "host-status-nonce-2";
    let attested = fetch_host_identity_status(&fixture, &target_hkb.host_id, nonce).await;
    let status = verify_host_status(&attested, &target_hkb.host_id, nonce);
    assert_eq!(status.status, HostIdentityStatusKind::Revoked);
    assert_eq!(status.current_anchor_id, anchor_id);
}

#[tokio::test]
async fn host_identity_anchor_rejects_invalid_authority_proof() {
    let fixture = fixture().await;
    let authority_issuer_seed = [0x72; 32];
    let authority_issuer_public = SigningKey::from_bytes(&authority_issuer_seed)
        .verifying_key()
        .to_bytes();
    fixture.resolver.insert(test_service_document_with_key(
        "did:web:host-authority.example.com",
        authority_issuer_public,
    ));
    register_host_authority_service(&fixture, "did:web:host-authority.example.com").await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;

    let now = now_unix();
    let authority_seed = [0x35; 32];
    let target_seed = [0x36; 32];
    let authority_hkb = test_host_key_binding(
        &authority_seed,
        [0x45; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x46; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let mut binding = test_host_binding(
        &authority_issuer_seed,
        &authority_hkb,
        &authority_seed,
        &target_hkb,
        &target_seed,
        now,
    );
    binding.authority_proof.data["signature"] = json!("00".repeat(64));
    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
}

#[cfg(feature = "test-host-provider")]
async fn fixture_with_host_binding_authority() -> (tempfile::TempDir, Fixture) {
    use chain_sdk::did_sdk::host::HostFingerprintProvider;

    struct FixedProvider;

    impl HostFingerprintProvider for FixedProvider {
        fn provider_id(&self) -> &str {
            "test.provider"
        }

        fn read(&self) -> Result<String, chain_sdk::did_sdk::DidSdkError> {
            Ok("chain-owner-host-binding-test-fingerprint".into())
        }
    }

    let home = tempfile::tempdir().unwrap();
    let store_config = chain_sdk::did_sdk::DidSdkConfig {
        store_root: home.path().join("store"),
        store_scope: chain_sdk::did_sdk::StoreScope::for_host_home(home.path()).unwrap(),
        password_file: home.path().join("store.password"),
        ..chain_sdk::did_sdk::DidSdkConfig::default()
    };
    let store = store_config.open_store().unwrap();
    let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![Arc::new(FixedProvider)];
    let trust_roots_path = home.path().join("trust-roots.json");
    std::fs::write(
        &trust_roots_path,
        r#"["did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP"]"#,
    )
    .unwrap();
    let runtime = chain_sdk::HostRuntime::initialize_main_with_providers_and_trust_roots(
        home.path(),
        providers,
        &store,
        chain_sdk::did_sdk::TrustRootSource::File(trust_roots_path),
    )
    .await
    .unwrap();
    let authority = Arc::new(HostAuthority::new(runtime.context()));
    let fixture = fixture_with_storage_and_host(
        Some("11".repeat(32)),
        "sqlite://:memory:",
        Some((authority, home.path().to_path_buf())),
    )
    .await;
    (home, fixture)
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn service_identity_binding_requires_service_host_and_current_host() {
    use chain_sdk::AnchorSubject;

    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let authority = fixture
        .owner
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let issuer_host_hkb = test_host_key_binding(&[0x6c; 32], [0x6d; 32], 1, None, 1, None);

    let create_service = |service_id: &'static str| {
        let fixture = &fixture;
        async move {
            let response = post(
                fixture,
                &fixture.owner,
                "register_service",
                "/services",
                json!({"service_id": service_id, "service_kind": "base_gateway"}),
            )
            .await;
            assert_eq!(response.status(), reqwest::StatusCode::CREATED);
        }
    };

    create_service("did:web:sib-policy-a.example.com").await;
    let credential = build_service_binding_credential(
        &fixture,
        &fixture.owner,
        &authority,
        "did:web:sib-policy-a.example.com",
        &service_method_uri("did:web:sib-policy-a.example.com"),
        "issuer",
        Some("mail"),
        "sib-policy-a-1",
        2,
    );
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        "/services/did:web:sib-policy-a.example.com/role-bindings",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "SERVICE_HOST_BINDING_REQUIRED");

    ensure_sib_host_support(&fixture, "did:web:sib-policy-a.example.com").await;
    let credential = build_service_binding_credential(
        &fixture,
        &fixture.owner,
        &authority,
        "did:web:sib-policy-a.example.com",
        &service_method_uri("did:web:sib-policy-a.example.com"),
        "issuer",
        Some("mail"),
        "sib-policy-a-2",
        2,
    );
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        "/services/did:web:sib-policy-a.example.com/role-bindings",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    create_service("did:web:sib-policy-b.example.com").await;
    ensure_sib_host_support(&fixture, "did:web:sib-policy-b.example.com").await;
    {
        let mut state_guard = fixture.state.state.write().await;
        let state = Arc::make_mut(&mut *state_guard);
        let anchor_id = state
            .anchors
            .iter()
            .find_map(|(anchor_id, anchor)| {
                (anchor.anchor_type == chain_sdk::AnchorType::HostIdentityAnchor
                    && matches!(
                        anchor.subject.as_ref(),
                        Some(AnchorSubject::Host(host)) if host == &issuer_host_hkb.host_id
                    ))
                .then(|| anchor_id.clone())
            })
            .expect("seeded SIB host anchor");
        let record = state.anchors.get_mut(&anchor_id).unwrap();
        let mut body: HostIdentityAnchor =
            serde_json::from_value(record.public_payload.clone().expect("host anchor payload"))
                .unwrap();
        body.claim.host_key_binding.valid_until = Some(now_unix().saturating_sub(1));
        record.public_payload = Some(serde_json::to_value(body).unwrap());
        state.refresh_hash();
    }
    let credential = build_service_binding_credential(
        &fixture,
        &fixture.owner,
        &authority,
        "did:web:sib-policy-b.example.com",
        &service_method_uri("did:web:sib-policy-b.example.com"),
        "issuer",
        Some("mail"),
        "sib-policy-b-1",
        2,
    );
    let response = post(
        &fixture,
        &fixture.owner,
        "register_service_role_binding",
        "/services/did:web:sib-policy-b.example.com/role-bindings",
        json!({"credential": credential}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "HOST_IDENTITY_NOT_CURRENT");
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn service_host_binding_issuance_status_and_initial_anchor_flow() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;
    let now = now_unix();
    let target_seed = [0x52; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x53; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let offer_body = json!({
        "service_id": DEFAULT_SERVICE_ID,
        "host_id": target_hkb.host_id,
        "initial_host_key_binding_hash": target_hkb.binding_hash(),
    });

    let unauthorized = post(
        &fixture,
        &fixture.issuer,
        "offer_service_host_binding",
        "/service-host-bindings/offer",
        offer_body.clone(),
    )
    .await;
    assert_eq!(unauthorized.status(), reqwest::StatusCode::FORBIDDEN);

    let offer = post(
        &fixture,
        &fixture.owner,
        "offer_service_host_binding",
        "/service-host-bindings/offer",
        offer_body,
    )
    .await;
    assert_eq!(offer.status(), reqwest::StatusCode::OK);
    let offer: Value = offer.json().await.unwrap();
    let claims: HostBindingClaims = serde_json::from_value(offer["claims"].clone()).unwrap();
    assert_eq!(claims.subject_kind, "service");
    assert_eq!(claims.subject_id, DEFAULT_SERVICE_ID);
    assert_eq!(claims.issuer, signer_did(0x11));
    assert_eq!(
        claims.initial_host_key_binding_hash,
        target_hkb.binding_hash()
    );
    let host_ref_response = reqwest::get(format!("{}/host-authority", fixture.base))
        .await
        .unwrap();
    assert_eq!(host_ref_response.status(), reqwest::StatusCode::OK);
    let host_ref: Value = host_ref_response.json().await.unwrap();
    let authority_host_ref: HostRef = serde_json::from_value(host_ref["host_ref"].clone()).unwrap();
    assert_eq!(claims.issuer_host, authority_host_ref);

    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        &target_hkb,
        &target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x54,
    );
    let issue = post(
        &fixture,
        &fixture.owner,
        "issue_service_host_binding",
        "/service-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::OK);
    let binding: PrincipalHostBinding = issue.json().await.unwrap();
    assert_eq!(binding.claims.subject_kind, "service");
    assert_eq!(binding.claims.subject_id, DEFAULT_SERVICE_ID);
    assert_eq!(binding.claims.issuer, signer_did(0x11));
    binding
        .verify_did_key_authority_signature(&claims_input)
        .unwrap();
    let binding_hash = binding.binding_hash().unwrap();
    let status_response = reqwest::get(format!(
        "{}/service-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(status_response.status(), reqwest::StatusCode::OK);
    let status: Value = status_response.json().await.unwrap();
    assert_eq!(status["state"], "active");

    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let registration = post(
        &fixture,
        &fixture.owner,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(registration.status(), reqwest::StatusCode::CREATED);

    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_service_host_binding",
        &format!("/service-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);
    let revoked: Value = revoke.json().await.unwrap();
    assert_eq!(revoked["state"], "revoked");
    let status_after = reqwest::get(format!(
        "{}/service-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap();
    let status_after: Value = status_after.json().await.unwrap();
    assert_eq!(status_after["state"], "revoked");

    let audit: Value = reqwest::get(format!("{}/audit-log?limit=100", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let operations: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["operation"].as_str())
        .collect();
    assert!(operations.contains(&"issue_service_host_binding"));
    assert!(operations.contains(&"revoke_service_host_binding"));
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn service_host_binding_survives_snapshot_and_restore() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x71; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x72; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_service_host_binding_for(&fixture, &target_hkb, &target_seed).await;
    let binding_hash = binding.binding_hash().unwrap();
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
    assert_eq!(
        snapshot["state"]["host_bindings"][binding_hash.as_str()]["state"],
        "active"
    );

    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_service_host_binding",
        &format!("/service-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);

    let restore = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    let restore_status = restore.status();
    assert_eq!(restore_status, reqwest::StatusCode::CONFLICT);
    let restore_error: Value = restore.json().await.unwrap();
    assert_eq!(restore_error["code"], "HOST_ROLE_AUTHORITY_REGRESSION");
    let status: Value = reqwest::get(format!(
        "{}/service-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(status["state"], "revoked");

    let mut tampered = snapshot.clone();
    tampered["state"]["host_bindings"][binding_hash.as_str()]["state"] = json!("revoked");
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&tampered)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_SNAPSHOT_STATE");
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn revoking_service_revokes_its_active_service_host_bindings() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x73; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x74; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_service_host_binding_for(&fixture, &target_hkb, &target_seed).await;
    let binding_hash = binding.binding_hash().unwrap();
    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_service",
        &format!("/services/{DEFAULT_SERVICE_ID}/revoke"),
        json!({}),
    )
    .await;
    assert!(revoke.status().is_success());

    let snapshot: Value = reqwest::Client::new()
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let record = &snapshot["state"]["host_bindings"][binding_hash.as_str()];
    assert_eq!(record["state"], "revoked");
    assert!(record["revoked_at"].as_u64().is_some());
    assert_host_role_retired(&fixture, &target_hkb.host_id, &"a1".repeat(32)).await;
}

#[cfg(feature = "test-host-provider")]
async fn assert_host_role_retired(fixture: &Fixture, host_id: &str, nonce: &str) {
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/authority-key-bindings/{host_id}?nonce={nonce}",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let status = chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatus::verify_proof(
        &proof,
        &[signer_did(0x11)],
        nonce,
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        status.status,
        chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatusKind::Bound
    );
    assert!(
        status.binding.unwrap().retired_at.is_some(),
        "Host role lifetime must be persisted as retired"
    );
}

#[cfg(feature = "test-host-provider")]
async fn issue_service_host_binding_for(
    fixture: &Fixture,
    target_hkb: &HostKeyBinding,
    target_seed: &[u8; 32],
) -> PrincipalHostBinding {
    let offer = post(
        fixture,
        &fixture.owner,
        "offer_service_host_binding",
        "/service-host-bindings/offer",
        json!({
            "service_id": DEFAULT_SERVICE_ID,
            "host_id": target_hkb.host_id,
            "initial_host_key_binding_hash": target_hkb.binding_hash(),
        }),
    )
    .await;
    assert_eq!(offer.status(), reqwest::StatusCode::OK);
    let offer: Value = offer.json().await.unwrap();
    let claims: HostBindingClaims = serde_json::from_value(offer["claims"].clone()).unwrap();
    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        target_hkb,
        target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x55,
    );
    let issue = post(
        fixture,
        &fixture.owner,
        "issue_service_host_binding",
        "/service-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::OK);
    issue.json().await.unwrap()
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn revoked_service_host_binding_cannot_anchor_a_new_host() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;
    let now = now_unix();
    let target_seed = [0x61; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x62; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_service_host_binding_for(&fixture, &target_hkb, &target_seed).await;
    let binding_hash = binding.binding_hash().unwrap();
    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_service_host_binding",
        &format!("/service-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);
    assert_host_role_retired(&fixture, &target_hkb.host_id, &"a2".repeat(32)).await;

    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let registration = post(
        &fixture,
        &fixture.owner,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(registration.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = registration.json().await.unwrap();
    assert_eq!(error["code"], "HOST_ROLE_HISTORY_FORBIDDEN");
}

#[cfg(feature = "test-host-provider")]
async fn offer_participant_host_binding_claims(
    fixture: &Fixture,
    participant_id: u32,
    target_hkb: &HostKeyBinding,
) -> HostBindingClaims {
    let offer = post(
        fixture,
        &fixture.owner,
        "offer_participant_host_binding",
        "/participant-host-bindings/offer",
        json!({
            "participant_id": participant_id,
            "host_id": target_hkb.host_id,
            "initial_host_key_binding_hash": target_hkb.binding_hash(),
        }),
    )
    .await;
    assert_eq!(offer.status(), reqwest::StatusCode::OK);
    let offer: Value = offer.json().await.unwrap();
    serde_json::from_value(offer["claims"].clone()).unwrap()
}

#[cfg(feature = "test-host-provider")]
async fn issue_participant_host_binding_for(
    fixture: &Fixture,
    participant_id: u32,
    target_hkb: &HostKeyBinding,
    target_seed: &[u8; 32],
) -> PrincipalHostBinding {
    let claims = offer_participant_host_binding_claims(fixture, participant_id, target_hkb).await;
    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        target_hkb,
        target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x56,
    );
    let issue = post(
        fixture,
        &fixture.owner,
        "issue_participant_host_binding",
        "/participant-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::OK);
    issue.json().await.unwrap()
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn participant_host_binding_requires_root_for_offer_issue_and_revoke() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x81; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x82; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let offer_body = json!({
        "participant_id": 1,
        "host_id": target_hkb.host_id,
        "initial_host_key_binding_hash": target_hkb.binding_hash(),
    });
    let unauthorized_offer = post(
        &fixture,
        &fixture.issuer,
        "offer_participant_host_binding",
        "/participant-host-bindings/offer",
        offer_body,
    )
    .await;
    assert_eq!(unauthorized_offer.status(), reqwest::StatusCode::FORBIDDEN);

    let claims = offer_participant_host_binding_claims(&fixture, 1, &target_hkb).await;
    assert_eq!(claims.subject_kind, "participant");
    assert_eq!(claims.subject_id, "1");
    assert_eq!(claims.issuer, signer_did(0x11));
    assert_eq!(
        claims.initial_host_key_binding_hash,
        target_hkb.binding_hash()
    );
    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        &target_hkb,
        &target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x91,
    );
    let unauthorized_issue = post(
        &fixture,
        &fixture.issuer,
        "issue_participant_host_binding",
        "/participant-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance.clone()}),
    )
    .await;
    assert_eq!(unauthorized_issue.status(), reqwest::StatusCode::FORBIDDEN);

    let issue = post(
        &fixture,
        &fixture.owner,
        "issue_participant_host_binding",
        "/participant-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::OK);
    let binding: PrincipalHostBinding = issue.json().await.unwrap();
    let binding_hash = binding.binding_hash().unwrap();
    let status: Value = reqwest::get(format!(
        "{}/participant-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(status["state"], "active");

    let unauthorized_revoke = post(
        &fixture,
        &fixture.issuer,
        "revoke_participant_host_binding",
        &format!("/participant-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(unauthorized_revoke.status(), reqwest::StatusCode::FORBIDDEN);
    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_participant_host_binding",
        &format!("/participant-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);
    let revoked: Value = revoke.json().await.unwrap();
    assert_eq!(revoked["state"], "revoked");
    assert_host_role_retired(&fixture, &target_hkb.host_id, &"a3".repeat(32)).await;
    let status: Value = reqwest::get(format!(
        "{}/participant-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(status["state"], "revoked");

    let audit: Value = reqwest::get(format!("{}/audit-log?limit=100", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let operations: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["operation"].as_str())
        .collect();
    assert!(operations.contains(&"issue_participant_host_binding"));
    assert!(operations.contains(&"revoke_participant_host_binding"));
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn participant_host_binding_initial_anchor_flow() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;
    let now = now_unix();
    let target_seed = [0x83; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x84; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_participant_host_binding_for(&fixture, 1, &target_hkb, &target_seed).await;
    assert_eq!(binding.claims.subject_kind, "participant");
    assert_eq!(binding.claims.subject_id, "1");
    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let registration = post(
        &fixture,
        &fixture.owner,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(registration.status(), reqwest::StatusCode::CREATED);
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn revoked_participant_host_binding_cannot_anchor_a_new_host() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;
    let now = now_unix();
    let target_seed = [0x85; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x86; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_participant_host_binding_for(&fixture, 1, &target_hkb, &target_seed).await;
    let binding_hash = binding.binding_hash().unwrap();
    let revoke = post(
        &fixture,
        &fixture.owner,
        "revoke_participant_host_binding",
        &format!("/participant-host-bindings/{binding_hash}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(revoke.status(), reqwest::StatusCode::OK);

    let anchor = test_initial_host_identity_anchor(&target_hkb, &target_seed, binding);
    let registration = post(
        &fixture,
        &fixture.owner,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    assert_eq!(registration.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = registration.json().await.unwrap();
    assert_eq!(error["code"], "HOST_ROLE_HISTORY_FORBIDDEN");
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn deactivating_participant_revokes_its_host_bindings() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x87; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x88; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let binding = issue_participant_host_binding_for(&fixture, 1, &target_hkb, &target_seed).await;
    let binding_hash = binding.binding_hash().unwrap();
    let deactivate = post(
        &fixture,
        &fixture.owner,
        "deactivate_participant",
        "/participants/1/deactivate",
        json!({}),
    )
    .await;
    assert_eq!(deactivate.status(), reqwest::StatusCode::OK);

    let status: Value = reqwest::get(format!(
        "{}/participant-host-bindings/{binding_hash}/status",
        fixture.base
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(status["state"], "revoked");
    let snapshot: Value = reqwest::Client::new()
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snapshot["state"]["host_bindings"][binding_hash.as_str()]["state"],
        "revoked"
    );
    assert!(
        snapshot["state"]["host_bindings"][binding_hash.as_str()]["revoked_at"]
            .as_u64()
            .is_some()
    );

    let offer_again = post(
        &fixture,
        &fixture.owner,
        "offer_participant_host_binding",
        "/participant-host-bindings/offer",
        json!({
            "participant_id": 1,
            "host_id": target_hkb.host_id,
            "initial_host_key_binding_hash": target_hkb.binding_hash(),
        }),
    )
    .await;
    assert_eq!(offer_again.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = offer_again.json().await.unwrap();
    assert_eq!(error["code"], "PARTICIPANT_INACTIVE");
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn participant_host_binding_issue_rechecks_active_participant() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x89; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x8a; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let claims = offer_participant_host_binding_claims(&fixture, 2, &target_hkb).await;
    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        &target_hkb,
        &target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x92,
    );
    let deactivate = post(
        &fixture,
        &fixture.owner,
        "deactivate_participant",
        "/participants/2/deactivate",
        json!({}),
    )
    .await;
    assert_eq!(deactivate.status(), reqwest::StatusCode::OK);
    let issue = post(
        &fixture,
        &fixture.owner,
        "issue_participant_host_binding",
        "/participant-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = issue.json().await.unwrap();
    assert_eq!(error["code"], "PARTICIPANT_INACTIVE");
}

#[cfg(feature = "test-host-provider")]
#[tokio::test]
async fn participant_host_binding_rejects_noncanonical_subject_id() {
    let (_home, fixture) = fixture_with_host_binding_authority().await;
    let now = now_unix();
    let target_seed = [0x8b; 32];
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x8c; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let mut claims = offer_participant_host_binding_claims(&fixture, 1, &target_hkb).await;
    claims.subject_id = "01".into();
    let claims_input = claims.signing_input().unwrap();
    let host_acceptance = test_host_execution_proof(
        &target_hkb,
        &target_seed,
        HOST_BINDING_ACCEPT_PURPOSE,
        &claims_input,
        0x93,
    );
    let issue = post(
        &fixture,
        &fixture.owner,
        "issue_participant_host_binding",
        "/participant-host-bindings",
        json!({"claims": claims, "host_acceptance": host_acceptance}),
    )
    .await;
    assert_eq!(issue.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = issue.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_HOST_BINDING");
}

#[tokio::test]
async fn retired_anchor_types_reject_new_issuance() {
    let fixture = fixture().await;
    for anchor_type in [
        json!({"kind": "DidDocument"}),
        json!({"kind": "Warrant"}),
        json!({"kind": "Delegation"}),
        json!({"kind": "OrgMembership"}),
        json!({"kind": "GatewayAccess"}),
        json!({"kind": "Custom", "name": "Contract"}),
    ] {
        let register = post(
            &fixture,
            &fixture.owner,
            "register_anchor_type",
            "/anchor-types",
            json!({"anchor_type": anchor_type.clone()}),
        )
        .await;
        assert!(register.status().is_client_error());

        let create = post(
            &fixture,
            &fixture.owner,
            "create_anchor",
            "/anchors",
            json!({
                "anchor_type": anchor_type,
                "payload_hash": format!("blake2b:{}", "0".repeat(64)),
                "valid_until": 0,
            }),
        )
        .await;
        assert!(create.status().is_client_error());
    }
}

// ===== v0.9 Person Provider Registry =====

fn person_provider_payload(display_name: &str) -> Value {
    json!({
        "display_name": display_name,
        "service_id": "did:web:provider.example.com",
        "verification_method": "did:web:provider.example.com#person-issuer",
        "assurance": ["phase1-simple"],
        "auth_endpoint": "https://provider.example.com/person/enroll",
        "auth_metadata": {"protocol": "simple-enrollment-v1"},
        "valid_from": 1,
        "valid_until": null
    })
}

async fn register_person_provider(
    fixture: &Fixture,
    provider_id: &str,
    display_name: &str,
) -> Value {
    let mut body = person_provider_payload(display_name);
    body["provider_id"] = json!(provider_id);
    if provider_id.starts_with("did:web:") {
        body["service_id"] = json!(provider_id);
        body["verification_method"] = json!(format!("{provider_id}#person-issuer"));
    }
    let response = post(
        fixture,
        &fixture.owner,
        "register_person_provider",
        "/person-providers",
        body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    response.json().await.unwrap()
}

#[tokio::test]
async fn person_provider_registry_governance_flow() {
    let fixture = fixture().await;
    let provider_a = "did:web:provider-a.example.com";
    let provider_b = "did:web:provider-b.example.com";

    let empty: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(empty.is_empty());
    let response = reqwest::get(format!("{}/person-providers/default", fixture.base))
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_DEFAULT_NOT_FOUND");

    let mut body = person_provider_payload("Provider A");
    body["provider_id"] = json!(provider_a);
    let response = post(
        &fixture,
        &fixture.issuer,
        "register_person_provider",
        "/person-providers",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    let response = post(
        &fixture,
        &fixture.owner,
        "register_person_provider",
        "/person-providers",
        body.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let record: Value = response.json().await.unwrap();
    assert_eq!(record["provider_id"], provider_a);
    assert_eq!(record["state"], "active");
    assert_eq!(record["default"], false);
    assert_eq!(record["revision"], 1);
    assert_eq!(record["created_at"], record["updated_at"]);
    let mut keys: Vec<&str> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "assurance",
            "auth_endpoint",
            "auth_metadata",
            "created_at",
            "default",
            "display_name",
            "provider_id",
            "revision",
            "service_id",
            "state",
            "updated_at",
            "valid_from",
            "valid_until",
            "verification_method",
        ],
        "a provider record must not contain PersonID, address or person profile fields"
    );

    // Duplicate registration is a conflict; malformed metadata is unprocessable.
    let response = post(
        &fixture,
        &fixture.owner,
        "register_person_provider",
        "/person-providers",
        body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_ALREADY_EXISTS");
    let mut invalid = person_provider_payload("Invalid Provider");
    invalid["provider_id"] = json!("did:web:bad-provider.example.com");
    invalid["service_id"] = json!("not-a-service-id");
    let response = post(
        &fixture,
        &fixture.owner,
        "register_person_provider",
        "/person-providers",
        invalid,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "INVALID_PERSON_PROVIDER");

    let record_b = register_person_provider(&fixture, provider_b, "Provider B").await;
    assert_eq!(record_b["revision"], 1);

    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["provider_id"], provider_a);
    assert_eq!(listed[1]["provider_id"], provider_b);
    assert!(listed.iter().all(|record| record["default"] == false));

    let response = reqwest::get(format!(
        "{}/person-providers/{provider_a}/attested?nonce=provider-nonce",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let attested: Value = response.json().await.unwrap();
    let provider_json = attested["provider_json"].as_str().unwrap();
    verify_attestation(
        "PersonProviderAttestation-v1",
        provider_json,
        &attested["proof"],
        &signer_did(0x11),
        "provider-nonce",
    );
    let signed_provider: Value = serde_json::from_str(provider_json).unwrap();
    assert_eq!(signed_provider["provider_id"], provider_a);

    // Only root can select the default.
    let response = post(
        &fixture,
        &fixture.issuer,
        "set_default_person_provider",
        &format!("/person-providers/{provider_a}/default"),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider_a}/default"),
        json!({"expected_revision": 1}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let default_a: Value = response.json().await.unwrap();
    assert_eq!(default_a["default"], true);
    assert_eq!(default_a["revision"], 2);

    let default: Value = reqwest::get(format!("{}/person-providers/default", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(default["provider_id"], provider_a);
    let response = reqwest::get(format!(
        "{}/person-providers/default/attested?nonce=default-nonce",
        fixture.base
    ))
    .await
    .unwrap();
    let default_attested: Value = response.json().await.unwrap();
    verify_attestation(
        "PersonProviderAttestation-v1",
        default_attested["provider_json"].as_str().unwrap(),
        &default_attested["proof"],
        &signer_did(0x11),
        "default-nonce",
    );

    // Switching the default clears the previous flag and bumps both revisions atomically.
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider_b}/default"),
        json!({"expected_revision": 1}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let default_b: Value = response.json().await.unwrap();
    assert_eq!(default_b["default"], true);
    assert_eq!(default_b["revision"], 2);
    let record_a: Value = reqwest::get(format!("{}/person-providers/{provider_a}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(record_a["default"], false);
    assert_eq!(record_a["revision"], 3);
    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .filter(|record| record["default"] == true)
            .count(),
        1
    );

    // Stale expected_revision is a conflict; an identical update is an unchanged no-op.
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider_a}/default"),
        json!({"expected_revision": 1}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_REVISION_CONFLICT");

    let mut renamed = person_provider_payload("Provider A renamed");
    renamed["expected_revision"] = json!(3);
    let response = post(
        &fixture,
        &fixture.issuer,
        "update_person_provider",
        &format!("/person-providers/{provider_a}/update"),
        renamed.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let response = post(
        &fixture,
        &fixture.owner,
        "update_person_provider",
        &format!("/person-providers/{provider_a}/update"),
        renamed.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let updated: Value = response.json().await.unwrap();
    assert_eq!(updated["display_name"], "Provider A renamed");
    assert_eq!(updated["revision"], 4);
    renamed["expected_revision"] = json!(999);
    let response = post(
        &fixture,
        &fixture.owner,
        "update_person_provider",
        &format!("/person-providers/{provider_a}/update"),
        renamed,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let unchanged: Value = response.json().await.unwrap();
    assert_eq!(unchanged["revision"], 4);

    // Suspending the default clears it; suspended providers stay readable but not listed.
    let response = post(
        &fixture,
        &fixture.owner,
        "suspend_person_provider",
        &format!("/person-providers/{provider_b}/suspend"),
        json!({"expected_revision": 2}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let suspended: Value = response.json().await.unwrap();
    assert_eq!(suspended["state"], "suspended");
    assert_eq!(suspended["default"], false);
    assert_eq!(suspended["revision"], 3);
    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["provider_id"], provider_a);
    let response = reqwest::get(format!("{}/person-providers/default", fixture.base))
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider_b}/default"),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_NOT_ACTIVE");
    let suspended_record: Value =
        reqwest::get(format!("{}/person-providers/{provider_b}", fixture.base))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(suspended_record["state"], "suspended");

    let response = post(
        &fixture,
        &fixture.owner,
        "activate_person_provider",
        &format!("/person-providers/{provider_b}/activate"),
        json!({"expected_revision": 3}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "AUTHORITY_KEY_ALREADY_OWNED");

    // Reactivation requires a fresh issuer key. Rotate while suspended, then activate.
    fixture
        .resolver
        .insert(test_service_document_with_key(provider_b, [0x77; 32]));
    let mut rotated = person_provider_payload("Provider B");
    rotated["provider_id"] = json!(provider_b);
    rotated["service_id"] = json!(provider_b);
    rotated["verification_method"] = json!(format!("{provider_b}#person-issuer"));
    rotated["expected_revision"] = json!(3);
    let response = post(
        &fixture,
        &fixture.owner,
        "update_person_provider",
        &format!("/person-providers/{provider_b}/update"),
        rotated,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let refreshed: Value = response.json().await.unwrap();
    assert_eq!(refreshed["revision"], 4);

    let response = post(
        &fixture,
        &fixture.owner,
        "activate_person_provider",
        &format!("/person-providers/{provider_b}/activate"),
        json!({"expected_revision": 4}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let activated: Value = response.json().await.unwrap();
    assert_eq!(activated["state"], "active");
    assert_eq!(activated["revision"], 5);
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider_b}/default"),
        json!({"expected_revision": 5}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    // Revocation is terminal, idempotent and clears default/listing availability.
    let response = post(
        &fixture,
        &fixture.owner,
        "revoke_person_provider",
        &format!("/person-providers/{provider_a}/revoke"),
        json!({"expected_revision": 4}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let revoked: Value = response.json().await.unwrap();
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["revision"], 5);
    let response = post(
        &fixture,
        &fixture.owner,
        "revoke_person_provider",
        &format!("/person-providers/{provider_a}/revoke"),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let revoked_again: Value = response.json().await.unwrap();
    assert_eq!(revoked_again["revision"], 5);
    let response = post(
        &fixture,
        &fixture.owner,
        "activate_person_provider",
        &format!("/person-providers/{provider_a}/activate"),
        json!({}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_REVOKED");
    let mut revoked_update = person_provider_payload("Provider A forever");
    revoked_update["expected_revision"] = json!(5);
    let response = post(
        &fixture,
        &fixture.owner,
        "update_person_provider",
        &format!("/person-providers/{provider_a}/update"),
        revoked_update,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PERSON_PROVIDER_REVOKED");

    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["provider_id"], provider_b);

    let response = reqwest::get(format!(
        "{}/person-providers/attested?nonce=list-nonce",
        fixture.base
    ))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let attested_list: Value = response.json().await.unwrap();
    let providers_json = attested_list["providers_json"].as_str().unwrap();
    verify_attestation(
        "PersonProviderListAttestation-v1",
        providers_json,
        &attested_list["proof"],
        &signer_did(0x11),
        "list-nonce",
    );
    let signed_list: Vec<Value> = serde_json::from_str(providers_json).unwrap();
    assert_eq!(signed_list.len(), 1);
    assert_eq!(signed_list[0]["provider_id"], provider_b);
    assert_eq!(signed_list[0]["default"], true);

    let response = reqwest::get(format!(
        "{}/person-providers/{provider_a}/attested?nonce=revoked-nonce",
        fixture.base
    ))
    .await
    .unwrap();
    let revoked_attested: Value = response.json().await.unwrap();
    verify_attestation(
        "PersonProviderAttestation-v1",
        revoked_attested["provider_json"].as_str().unwrap(),
        &revoked_attested["proof"],
        &signer_did(0x11),
        "revoked-nonce",
    );
    let signed_revoked: Value =
        serde_json::from_str(revoked_attested["provider_json"].as_str().unwrap()).unwrap();
    assert_eq!(signed_revoked["state"], "revoked");

    let audit: Value = reqwest::get(format!("{}/audit-log?limit=200", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let operations: Vec<&str> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["operation"].as_str())
        .collect();
    for operation in [
        "register_person_provider",
        "update_person_provider",
        "suspend_person_provider",
        "activate_person_provider",
        "set_default_person_provider",
        "revoke_person_provider",
    ] {
        assert!(
            operations.contains(&operation),
            "missing audit op {operation}"
        );
    }
}

#[tokio::test]
async fn person_provider_registry_survives_snapshot_restore_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let storage_url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("service.db").display()
    );
    let fixture = fixture_with_storage(Some("11".repeat(32)), &storage_url).await;
    let provider = "did:web:snapshot-provider.example.com";
    register_person_provider(&fixture, provider, "Snapshot Provider").await;
    let response = post(
        &fixture,
        &fixture.owner,
        "set_default_person_provider",
        &format!("/person-providers/{provider}/default"),
        json!({"expected_revision": 1}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);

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
    assert_eq!(
        snapshot["state"]["person_providers"][provider]["default"],
        true
    );
    assert_eq!(
        snapshot["state"]["person_providers"][provider]["revision"],
        2
    );

    let response = post(
        &fixture,
        &fixture.owner,
        "suspend_person_provider",
        &format!("/person-providers/{provider}/suspend"),
        json!({"expected_revision": 2}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(listed.is_empty());

    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "PROVIDER_AUTHORITY_REGRESSION");
    let restored: Value = reqwest::get(format!("{}/person-providers/{provider}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restored["state"], "suspended");
    assert_eq!(restored["revision"], 3);
    let default_response = reqwest::get(format!("{}/person-providers/default", fixture.base))
        .await
        .unwrap();
    assert_eq!(default_response.status(), reqwest::StatusCode::NOT_FOUND);

    let fixture = restart_fixture(fixture).await;
    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(listed.is_empty());
    let persisted: Value = reqwest::get(format!("{}/person-providers/{provider}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(persisted["state"], "suspended");
    assert_eq!(persisted["revision"], 3);
}

#[tokio::test]
async fn person_provider_concurrent_default_and_revision_are_serialized() {
    let fixture = fixture().await;
    let provider_a = "did:web:concurrent-a.example.com";
    let provider_b = "did:web:concurrent-b.example.com";
    register_person_provider(&fixture, provider_a, "Concurrent A").await;
    register_person_provider(&fixture, provider_b, "Concurrent B").await;

    let path_a = format!("/person-providers/{provider_a}/default");
    let path_b = format!("/person-providers/{provider_b}/default");
    let (response_a, response_b) = tokio::join!(
        post(
            &fixture,
            &fixture.owner,
            "set_default_person_provider",
            &path_a,
            json!({}),
        ),
        post(
            &fixture,
            &fixture.owner,
            "set_default_person_provider",
            &path_b,
            json!({}),
        )
    );
    assert_eq!(response_a.status(), reqwest::StatusCode::OK);
    assert_eq!(response_b.status(), reqwest::StatusCode::OK);
    let listed: Vec<Value> = reqwest::get(format!("{}/person-providers", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .filter(|record| record["default"] == true)
            .count(),
        1
    );

    // Two updates based on the same revision: exactly one wins, the other conflicts.
    let record_a: Value = reqwest::get(format!("{}/person-providers/{provider_a}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let revision = record_a["revision"].as_u64().unwrap();
    let mut first = person_provider_payload("Concurrent A first");
    first["expected_revision"] = json!(revision);
    let mut second = person_provider_payload("Concurrent A second");
    second["expected_revision"] = json!(revision);
    let path = format!("/person-providers/{provider_a}/update");
    let (first_response, second_response) = tokio::join!(
        post(
            &fixture,
            &fixture.owner,
            "update_person_provider",
            &path,
            first
        ),
        post(
            &fixture,
            &fixture.owner,
            "update_person_provider",
            &path,
            second
        )
    );
    let statuses = [first_response.status(), second_response.status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == reqwest::StatusCode::OK)
            .count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == reqwest::StatusCode::CONFLICT)
            .count(),
        1,
        "{statuses:?}"
    );
}

#[tokio::test]
async fn email_binding_v1_accepts_qq_domain_without_authorized_domain() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let participant: Value = reqwest::get(format!("{}/participants/1", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        participant["authorized_domains"]
            .as_array()
            .unwrap()
            .iter()
            .all(|domain| domain != "qq.com")
    );
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "alice@qq.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let anchor_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    let anchor: Value = reqwest::get(format!("{}/anchors/{anchor_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anchor["anchor_type"]["kind"], "EmailBinding");
    assert_eq!(anchor["subject"]["value"], "alice@qq.com");

    let listing: Value = reqwest::get(format!("{}/issuance-policies", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let email_policy = listing["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|definition| {
            definition["policy_id"] == "email-binding-structural" && definition["version"] == 1
        })
        .unwrap();
    assert_eq!(email_policy["rule"]["kind"], "email_binding_structural");
    assert_eq!(
        listing["active"]["EmailBinding"]["policy_id"],
        "email-binding-structural"
    );
    assert_eq!(listing["active"]["EmailBinding"]["enabled"], true);
}

#[tokio::test]
async fn issuance_policy_v2_can_cap_validity_and_disable_fails_closed() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cap = now + 3600;
    let v2 = json!({
        "policy_id": "email-binding-structural",
        "version": 2,
        "anchor_type": {"kind": "EmailBinding"},
        "description": "v2 structural policy with a validity cap",
        "rule": {"kind": "email_binding_structural"},
        "max_valid_until": cap
    });
    let response = post(
        &fixture,
        &fixture.owner,
        "register_issuance_policy",
        "/issuance-policies",
        v2.clone(),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let response = post(
        &fixture,
        &fixture.owner,
        "register_issuance_policy",
        "/issuance-policies",
        v2,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ISSUANCE_POLICY_ALREADY_EXISTS");

    let response = post(
        &fixture,
        &fixture.owner,
        "activate_issuance_policy",
        "/issuance-policies/activate",
        json!({
            "anchor_type": {"kind": "EmailBinding"},
            "policy_id": "email-binding-structural",
            "version": 2
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "capped@qq.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let anchor_id = response.json::<Value>().await.unwrap()["anchor_id"]
        .as_str()
        .unwrap()
        .to_string();
    let anchor: Value = reqwest::get(format!("{}/anchors/{anchor_id}", fixture.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anchor["valid_until"], cap);

    let response = post(
        &fixture,
        &fixture.owner,
        "disable_issuance_policy",
        "/issuance-policies/disable",
        json!({"anchor_type": {"kind": "EmailBinding"}}),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:bb",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "blocked@qq.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ISSUANCE_POLICY_DISABLED");

    // Re-activating the immutable v1 definition restores structural-only issue.
    let response = post(
        &fixture,
        &fixture.owner,
        "activate_issuance_policy",
        "/issuance-policies/activate",
        json!({
            "anchor_type": {"kind": "EmailBinding"},
            "policy_id": "email-binding-structural",
            "version": 1
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = json!({
        "anchor_type": {"kind": "EmailBinding"},
        "payload_hash": "blake2b:cc",
        "valid_until": 0,
        "subject": {"kind": "Email", "value": "restored@qq.com"},
        "service_id": DEFAULT_SERVICE_ID
    });
    let response = post(&fixture, &fixture.issuer, "create_anchor", "/anchors", body).await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn activating_unknown_issuance_policy_fails_closed() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "EmailBinding").await;
    let response = post(
        &fixture,
        &fixture.owner,
        "activate_issuance_policy",
        "/issuance-policies/activate",
        json!({
            "anchor_type": {"kind": "EmailBinding"},
            "policy_id": "no-such-policy",
            "version": 77
        }),
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["code"], "ISSUANCE_POLICY_NOT_FOUND");
}

// ===== PersonControlState / One-Host =====

fn pc_digest(byte: u8) -> String {
    format!("blake2b:{}", hex::encode([byte; 32]))
}

fn pc_backup_set(byte: u8) -> String {
    chain_sdk::keyvault_core::sd::base64url_encode(&[byte; 32])
}

fn pc_provider_document(service_id: &str, public_key: [u8; 32]) -> chain_sdk::DidDocument {
    let method = format!("{service_id}#person-issuer");
    chain_sdk::DidDocument {
        id: service_id.to_string(),
        verification_methods: vec![chain_sdk::VerificationMethod {
            id: method.clone(),
            controller: service_id.to_string(),
            public_key_bytes: public_key.to_vec(),
        }],
        authentication: Vec::new(),
        assertion_method: vec![method],
    }
}

fn pc_active_host(hkb: &HostKeyBinding, hia_id: &str, authority: &str) -> PersonActiveHost {
    PersonActiveHost {
        host_id: hkb.host_id.clone(),
        host_key_binding_hash: hkb.binding_hash(),
        hia_id: hia_id.to_string(),
        person_authority: authority.to_string(),
    }
}

async fn pc_register_host(
    fixture: &Fixture,
    authority_issuer_seed: &[u8; 32],
    authority_hkb: &HostKeyBinding,
    authority_host_seed: &[u8; 32],
    target_hkb: &HostKeyBinding,
    target_seed: &[u8; 32],
    now: u64,
) -> String {
    let binding = test_host_binding(
        authority_issuer_seed,
        authority_hkb,
        authority_host_seed,
        target_hkb,
        target_seed,
        now,
    );
    let anchor = test_initial_host_identity_anchor(target_hkb, target_seed, binding);
    let response = post(
        fixture,
        &fixture.issuer,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&anchor).unwrap(),
    )
    .await;
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "HIA registration failed: {value}"
    );
    value["anchor_id"].as_str().unwrap().to_string()
}

async fn pc_read_json(response: reqwest::Response) -> (reqwest::StatusCode, Value) {
    let status = response.status();
    let text = response.text().await.unwrap();
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value)
}

fn pc_registration(
    body: InitialRegistrationBody,
    host_seed: &[u8; 32],
    provider_seed: &[u8; 32],
) -> InitialRegistration {
    let host_acceptance = body.sign_host_acceptance(host_seed).unwrap();
    InitialRegistration::sign_provider(body, host_acceptance, provider_seed).unwrap()
}

fn pc_transition(
    body: RecoveryTransitionBody,
    r0_seed: &[u8; 32],
    new_host_seed: &[u8; 32],
    r1_seed: &[u8; 32],
) -> RecoveryTransition {
    RecoveryTransition {
        old_recovery_authority_signature: sign_object(
            RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
            &body,
            r0_seed,
        )
        .unwrap(),
        new_host_key_acceptance_signature: sign_object(
            RECOVERY_TRANSITION_HOST_KEY_DOMAIN,
            &body,
            new_host_seed,
        )
        .unwrap(),
        new_recovery_authority_proof_of_possession: sign_object(
            RECOVERY_TRANSITION_RECOVERY_AUTHORITY_DOMAIN,
            &body,
            r1_seed,
        )
        .unwrap(),
        body,
    }
}

fn pc_deletion_body(state: &PersonControlState, nonce: &str, issued_at: u64) -> PersonDeletionBody {
    PersonDeletionBody {
        person_id: state.person_id.clone(),
        previous_epoch: state.epoch,
        previous_state_digest: state.state_digest.clone(),
        nonce: nonce.into(),
        issued_at,
    }
}

fn pc_deletion(
    body: PersonDeletionBody,
    host_seed: &[u8; 32],
    recovery_seed: &[u8; 32],
) -> PersonDeletion {
    PersonDeletion::sign(body, host_seed, recovery_seed).unwrap()
}

#[tokio::test]
#[ignore = "legacy HIA v2 Person flow is retired by the WP2 Profile Host model"]
async fn person_control_state_one_host_end_to_end() {
    let fixture = fixture().await;
    let trust_root = signer_did(0x11);
    let now = now_unix();
    let provider_seed = [0x61u8; 32];
    let provider_service = "did:web:provider.example.com";
    let provider_public = SigningKey::from_bytes(&provider_seed)
        .verifying_key()
        .to_bytes();
    fixture
        .resolver
        .insert(pc_provider_document(provider_service, provider_public));
    let provider_record = register_person_provider(&fixture, provider_service, "Provider A").await;
    assert_eq!(provider_record["provider_id"], provider_service);

    let authority_issuer_seed = [0x71u8; 32];
    let authority_public = SigningKey::from_bytes(&authority_issuer_seed)
        .verifying_key()
        .to_bytes();
    fixture.resolver.insert(test_service_document_with_key(
        "did:web:host-authority.example.com",
        authority_public,
    ));
    register_host_authority_service(&fixture, "did:web:host-authority.example.com").await;
    register_anchor_type(&fixture, "HostIdentityAnchor").await;
    let authority_seed = [0x31u8; 32];
    let authority_hkb = test_host_key_binding(
        &authority_seed,
        [0x41; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let h0_seed = [0x32u8; 32];
    let h1_seed = [0x33u8; 32];
    let h0_hkb = test_host_key_binding(
        &h0_seed,
        [0x42; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let h1_hkb = test_host_key_binding(
        &h1_seed,
        [0x43; 32],
        1,
        None,
        now.saturating_sub(60),
        Some(now + 3_600),
    );
    let hia0 = pc_register_host(
        &fixture,
        &authority_issuer_seed,
        &authority_hkb,
        &authority_seed,
        &h0_hkb,
        &h0_seed,
        now,
    )
    .await;
    let hia1 = pc_register_host(
        &fixture,
        &authority_issuer_seed,
        &authority_hkb,
        &authority_seed,
        &h1_hkb,
        &h1_seed,
        now,
    )
    .await;

    let a0_seed = [0xa0u8; 32];
    let a0_did = did_key_for_seed(&a0_seed);
    let r0_seed = [0xb0u8; 32];
    let r0_did = did_key_for_seed(&r0_seed);
    let a1_seed = [0xa1u8; 32];
    let a1_did = did_key_for_seed(&a1_seed);
    let r1_seed = [0xb1u8; 32];
    let r1_did = did_key_for_seed(&r1_seed);
    let a0_b_seed = [0xa2u8; 32];
    let a0_b_did = did_key_for_seed(&a0_b_seed);
    let r0_b_seed = [0xb2u8; 32];
    let r0_b_did = did_key_for_seed(&r0_b_seed);
    let a1_b_seed = [0xa3u8; 32];
    let a1_b_did = did_key_for_seed(&a1_b_seed);
    let r1_b_seed = [0xb3u8; 32];
    let r1_b_did = did_key_for_seed(&r1_b_seed);
    let person_a = "person:00112233445566778899aabbccddeeff";
    let person_b = "person:ffeeddccbbaa99887766554433221100";
    let host_a0 = pc_active_host(&h0_hkb, &hia0, &a0_did);
    let host_a1 = pc_active_host(&h1_hkb, &hia1, &a1_did);
    let host_b0 = pc_active_host(&h0_hkb, &hia0, &a0_b_did);

    let body_a = InitialRegistrationBody {
        provider_id: provider_service.into(),
        person_id: person_a.into(),
        canonical_nickname: "alice test".into(),
        active_host: host_a0.clone(),
        recovery_authority: r0_did.clone(),
    };
    let registration_a = pc_registration(body_a.clone(), &h0_seed, &provider_seed);
    let client = reqwest::Client::new();
    let registration_nonce = "pcs-registration-a";
    let response = client
        .post(format!(
            "{}/person-control-states?nonce={registration_nonce}",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_a).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "registration failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        registration_nonce,
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a.epoch, 1);
    assert_eq!(state_a.canonical_nickname, "alice test");
    assert_eq!(state_a.active_host, host_a0);
    assert_eq!(state_a.recovery_authority, r0_did);
    assert!(state_a.active_backup_set_id.is_none());

    // Exact retry is idempotent; different authority for the same existing Person conflicts.
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-a2",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_a).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "idempotent retry failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a_retry = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        "pcs-registration-a2",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a_retry, state_a);

    let mut conflicting_body = body_a.clone();
    conflicting_body.canonical_nickname = "alice other".into();
    let conflicting = pc_registration(conflicting_body, &h0_seed, &provider_seed);
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-conflict",
            fixture.base
        ))
        .json(&serde_json::to_value(&conflicting).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "conflict expected: {value}"
    );

    // Bad Provider/HostKey signatures and mismatched HIA evidence are rejected.
    let mut bad_provider_signature = registration_a.clone();
    bad_provider_signature.provider_signature = body_a.sign_provider(&h0_seed).unwrap();
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-bad-provider",
            fixture.base
        ))
        .json(&serde_json::to_value(&bad_provider_signature).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "bad Provider signature: {value}"
    );

    let mut bad_host_signature = registration_a.clone();
    bad_host_signature.host_key_acceptance_signature =
        body_a.sign_host_acceptance(&h1_seed).unwrap();
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-bad-host",
            fixture.base
        ))
        .json(&serde_json::to_value(&bad_host_signature).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "bad Host acceptance: {value}"
    );

    let mut bad_hia_body = body_a.clone();
    bad_hia_body.person_id = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    bad_hia_body.canonical_nickname = "bad hia".into();
    bad_hia_body.active_host.host_key_binding_hash = h1_hkb.binding_hash();
    let bad_hia = pc_registration(bad_hia_body, &h0_seed, &provider_seed);
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-bad-hia",
            fixture.base
        ))
        .json(&serde_json::to_value(&bad_hia).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "bad HIA evidence: {value}"
    );

    // Person B cannot register on H0 while A is active there, even with valid H0/R0 evidence.
    let body_b = InitialRegistrationBody {
        provider_id: provider_service.into(),
        person_id: person_b.into(),
        canonical_nickname: "bob test".into(),
        active_host: host_b0.clone(),
        recovery_authority: r0_b_did.clone(),
    };
    let registration_b = pc_registration(body_b.clone(), &h0_seed, &provider_seed);
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-b",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "second Person on occupied Host must conflict: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_HOST_OCCUPIED");

    let response = client
        .get(format!(
            "{}/person-control-states/{person_a}?nonce=pcs-read-a",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(status, reqwest::StatusCode::OK, "PCS read failed: {value}");
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        "pcs-read-a",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a, state_a_retry);

    // Current-Host credential for A; wrong HostKey is rejected even for the right Person.
    let credential_body_a = HostCurrentCredentialRequestBody {
        person_id: person_a.into(),
        host_id: state_a.active_host.host_id.clone(),
        hia_id: state_a.active_host.hia_id.clone(),
        host_key_binding_hash: state_a.active_host.host_key_binding_hash.clone(),
        nonce: "00112233445566778899aabbccddee40".into(),
        issued_at: now_unix(),
    };
    let credential_request_a =
        HostCurrentCredentialRequest::sign(credential_body_a.clone(), &h0_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&credential_request_a).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "credential failed: {value}"
    );
    let attested: AttestedHostCurrentCredential = serde_json::from_value(value).unwrap();
    let credential_a =
        verify_attested_host_current_credential(&attested, &trust_root, person_a, now_unix())
            .unwrap();
    assert!(credential_a.matches_state(&state_a));
    assert_eq!(credential_a.host_epoch, 1);
    assert_eq!(credential_a.person_authority, a0_did);

    let wrong_host_credential =
        HostCurrentCredentialRequest::sign(credential_body_a.clone(), &h1_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&wrong_host_credential).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong HostKey: {value}"
    );

    // Head anchor: current HostKey required, monotonic, idempotent, no rollback.
    let set1 = pc_backup_set(0x51);
    assert_eq!(set1.len(), 43);
    let head_body = BackupHeadAnchorBody {
        person_id: person_a.into(),
        backup_set_id: set1.clone(),
        revision: 1,
        digest: pc_digest(0x11),
        nonce: "00112233445566778899aabbccddeeff".into(),
        issued_at: now_unix(),
    };
    let head_anchor = BackupHeadAnchor::sign(head_body.clone(), &h0_seed).unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_anchor).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "head anchor failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a_head = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        &head_body.nonce,
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        state_a_head.active_backup_set_id.as_deref(),
        Some(set1.as_str())
    );
    assert_eq!(state_a_head.backup_head.as_ref().unwrap().revision, 1);
    assert_eq!(state_a_head.state_digest, state_a.state_digest);

    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_anchor).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "head idempotency failed: {value}"
    );

    let mut head_revision_2 = head_body.clone();
    head_revision_2.revision = 2;
    head_revision_2.digest = pc_digest(0x22);
    head_revision_2.nonce = "00112233445566778899aabbccddeef0".into();
    let head_anchor_2 = BackupHeadAnchor::sign(head_revision_2.clone(), &h0_seed).unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_anchor_2).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "head revision 2 failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a_head = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        &head_revision_2.nonce,
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a_head.backup_head.as_ref().unwrap().revision, 2);

    let mut head_rollback = head_body.clone();
    head_rollback.revision = 1;
    head_rollback.digest = pc_digest(0x33);
    head_rollback.nonce = "00112233445566778899aabbccddeef1".into();
    let head_anchor_rollback = BackupHeadAnchor::sign(head_rollback, &h0_seed).unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_anchor_rollback).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "rollback expected: {value}"
    );

    let mut head_wrong_host = head_body.clone();
    head_wrong_host.revision = 3;
    head_wrong_host.nonce = "00112233445566778899aabbccddeef2".into();
    let head_wrong_host = BackupHeadAnchor::sign(head_wrong_host, &h1_seed).unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_wrong_host).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "old/other Host head: {value}"
    );

    // Online high-risk verification for A on H0.
    let operation_body = HostOperationBody {
        person_id: person_a.into(),
        backup_set_id: set1.clone(),
        method: "object.put".into(),
        target: "objects/catalog".into(),
        request_digest: pc_digest(0x44),
        nonce: "00112233445566778899aabbccddee10".into(),
        issued_at: now_unix(),
    };
    let operation = HostOperation::sign(operation_body.clone(), &h0_seed).unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&operation).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "host operation verify failed: {value}"
    );
    let attested: AttestedHostOperationVerification = serde_json::from_value(value).unwrap();
    let verification =
        verify_attested_host_operation_verification(&attested, &trust_root, &operation, now_unix())
            .unwrap();
    assert_eq!(verification.person_id, person_a);
    assert_eq!(verification.host_epoch, 1);
    assert_eq!(verification.host_id, h0_hkb.host_id);
    assert!(verification.matches_operation(&operation.body));

    let wrong_operation_signature = HostOperation::sign(operation_body.clone(), &h1_seed).unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&wrong_operation_signature).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong operation key: {value}"
    );

    // Recovery transition: pseudo-switch, wrong R0, wrong previous digest and missing H1 HIA all fail.
    let transition_nonce = "00112233445566778899aabbccddee20";
    let valid_transition_body = RecoveryTransitionBody {
        person_id: person_a.into(),
        previous_epoch: state_a_head.epoch,
        previous_state_digest: state_a_head.state_digest.clone(),
        new_active_host: host_a1.clone(),
        new_recovery_authority: r1_did.clone(),
        nonce: transition_nonce.into(),
        issued_at: now_unix(),
    };
    let mut pseudo_body = valid_transition_body.clone();
    pseudo_body.new_active_host = host_a0.clone();
    pseudo_body.new_active_host.person_authority = a1_did.clone();
    let pseudo = pc_transition(pseudo_body, &r0_seed, &h0_seed, &r1_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&pseudo).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "pseudo-switch expected conflict: {value}"
    );

    let mut wrong_r0 = pc_transition(
        valid_transition_body.clone(),
        &[0xeeu8; 32],
        &h1_seed,
        &r1_seed,
    );
    wrong_r0.old_recovery_authority_signature = sign_object(
        RECOVERY_TRANSITION_OLD_RECOVERY_AUTHORITY_DOMAIN,
        &valid_transition_body,
        &a0_seed,
    )
    .unwrap();
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&wrong_r0).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong R0 expected: {value}"
    );

    let mut wrong_previous = valid_transition_body.clone();
    wrong_previous.previous_state_digest = pc_digest(0x77);
    wrong_previous.nonce = "00112233445566778899aabbccddee21".into();
    let wrong_previous = pc_transition(wrong_previous, &r0_seed, &h1_seed, &r1_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&wrong_previous).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "wrong previous digest expected: {value}"
    );

    let mut missing_hia_body = valid_transition_body.clone();
    missing_hia_body.new_active_host.hia_id =
        "0x00000000000000000000000000000000000000000000000000000000000000ff".into();
    missing_hia_body.new_active_host.person_authority = a1_did.clone();
    missing_hia_body.nonce = "00112233445566778899aabbccddee22".into();
    let missing_hia = pc_transition(missing_hia_body, &r0_seed, &h1_seed, &r1_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&missing_hia).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "missing H1 HIA expected unprocessable: {value}"
    );

    // Valid transition switches A to H1/A1/R1 atomically.
    let transition = pc_transition(valid_transition_body.clone(), &r0_seed, &h1_seed, &r1_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&transition).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "transition failed: {value}"
    );
    let attested_receipt: AttestedRecoveryTransitionReceipt =
        serde_json::from_value(value).unwrap();
    let receipt =
        verify_attested_recovery_transition_receipt(&attested_receipt, &trust_root).unwrap();
    assert_eq!(receipt.person_id, person_a);
    assert_eq!(receipt.previous_epoch, 1);
    assert_eq!(receipt.current_epoch, 2);
    assert_eq!(receipt.previous_recovery_authority, r0_did);
    assert_eq!(receipt.current_recovery_authority, r1_did);
    assert_eq!(receipt.previous_active_host, host_a0);
    assert_eq!(receipt.current_active_host, host_a1);
    assert_eq!(
        receipt.transition_digest,
        transition.transition_digest().unwrap()
    );

    let response = client
        .get(format!(
            "{}/person-control-states/{person_a}?nonce=pcs-read-after-transition",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "PCS read after transition: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a2 = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        "pcs-read-after-transition",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a2.epoch, 2);
    assert_eq!(state_a2.active_host, host_a1);
    assert_eq!(state_a2.recovery_authority, r1_did);
    assert_eq!(
        state_a2.previous_state_digest.as_deref(),
        Some(state_a_head.state_digest.as_str())
    );
    assert_eq!(
        state_a2.active_backup_set_id.as_deref(),
        Some(set1.as_str())
    );
    assert_eq!(state_a2.backup_head.as_ref().unwrap().revision, 2);
    assert!(receipt.matches_state(&state_a2));
    assert!(!receipt.matches_state(&state_a));

    // Exact transition replay returns the same receipt and does not advance the epoch.
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&transition).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "transition replay failed: {value}"
    );
    let attested_receipt: AttestedRecoveryTransitionReceipt =
        serde_json::from_value(value).unwrap();
    let replayed =
        verify_attested_recovery_transition_receipt(&attested_receipt, &trust_root).unwrap();
    assert_eq!(replayed, receipt);
    let response = client
        .get(format!(
            "{}/person-control-states/{person_a}?nonce=pcs-read-after-replay",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "PCS read after replay: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a2_after = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        "pcs-read-after-replay",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_a2_after, state_a2);

    // A different transition for the already-consumed epoch is rejected.
    let mut stale_body = valid_transition_body.clone();
    stale_body.nonce = "00112233445566778899aabbccddee23".into();
    let stale = pc_transition(stale_body, &r0_seed, &h1_seed, &r1_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&stale).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "stale transition expected conflict: {value}"
    );

    // A's commit freed H0, so B can now register there with the same H0/R0 evidence.
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-b",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "registration B on freed H0 failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_b = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_b,
        "pcs-registration-b",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_b.active_host, host_b0);

    // B cannot migrate onto H1 while A is active there. A valid R0/H1/R1 signature set is not
    // enough: Host occupancy is part of the transition.
    let mut occupied_target = host_a1.clone();
    occupied_target.person_authority = a1_b_did.clone();
    let occupied_transition_body = RecoveryTransitionBody {
        person_id: person_b.into(),
        previous_epoch: state_b.epoch,
        previous_state_digest: state_b.state_digest.clone(),
        new_active_host: occupied_target.clone(),
        new_recovery_authority: r1_b_did.clone(),
        nonce: "00112233445566778899aabbccddee24".into(),
        issued_at: now_unix(),
    };
    let occupied_transition =
        pc_transition(occupied_transition_body, &r0_b_seed, &h1_seed, &r1_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&occupied_transition).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "transition onto occupied Host must conflict: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_HOST_OCCUPIED");

    // Replaying A's last accepted transition remains idempotent: H1 is its own current Host (the
    // occupancy check must not treat that as a conflict), and H0 is now reused by B.
    let response = client
        .post(format!(
            "{}/person-control-states/{person_a}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&transition).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "transition replay after Host reuse failed: {value}"
    );
    let attested_receipt: AttestedRecoveryTransitionReceipt =
        serde_json::from_value(value).unwrap();
    let replayed_after_reuse =
        verify_attested_recovery_transition_receipt(&attested_receipt, &trust_root).unwrap();
    assert_eq!(replayed_after_reuse, receipt);

    // Existing PCS cannot be overwritten by replaying initial enrollment.
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-a-again",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_a).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "re-registration expected conflict: {value}"
    );

    // Old Host cannot obtain a new credential, anchor a head or pass online high-risk checks for A.
    let stale_credential_body = HostCurrentCredentialRequestBody {
        person_id: person_a.into(),
        host_id: host_a0.host_id.clone(),
        hia_id: host_a0.hia_id.clone(),
        host_key_binding_hash: host_a0.host_key_binding_hash.clone(),
        nonce: "00112233445566778899aabbccddee41".into(),
        issued_at: now_unix(),
    };
    let stale_credential_request =
        HostCurrentCredentialRequest::sign(stale_credential_body, &h0_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&stale_credential_request).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert!(
        status.is_client_error(),
        "old Host credential must fail: {value}"
    );

    let mut refreshed_old_host_credential_body = credential_body_a.clone();
    refreshed_old_host_credential_body.nonce = "00112233445566778899aabbccddee42".into();
    refreshed_old_host_credential_body.host_id = host_a1.host_id.clone();
    refreshed_old_host_credential_body.hia_id = host_a1.hia_id.clone();
    refreshed_old_host_credential_body.host_key_binding_hash =
        host_a1.host_key_binding_hash.clone();
    let old_key_new_fields =
        HostCurrentCredentialRequest::sign(refreshed_old_host_credential_body, &h0_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&old_key_new_fields).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "old HostKey for new fields: {value}"
    );

    let old_operation = HostOperation::sign(
        HostOperationBody {
            person_id: person_a.into(),
            backup_set_id: set1.clone(),
            method: "object.put".into(),
            target: "objects/catalog".into(),
            request_digest: pc_digest(0x55),
            nonce: "00112233445566778899aabbccddee30".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&old_operation).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "old Host operation expected: {value}"
    );

    let old_head = BackupHeadAnchor::sign(
        BackupHeadAnchorBody {
            person_id: person_a.into(),
            backup_set_id: set1.clone(),
            revision: 3,
            digest: pc_digest(0x66),
            nonce: "00112233445566778899aabbccddee31".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&old_head).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "old Host head expected: {value}"
    );

    // New H1 issues credentials, verifies operations and creates a new active collection.
    let h1_credential_body = HostCurrentCredentialRequestBody {
        person_id: person_a.into(),
        host_id: host_a1.host_id.clone(),
        hia_id: host_a1.hia_id.clone(),
        host_key_binding_hash: host_a1.host_key_binding_hash.clone(),
        nonce: "00112233445566778899aabbccddee43".into(),
        issued_at: now_unix(),
    };
    let h1_credential_request =
        HostCurrentCredentialRequest::sign(h1_credential_body, &h1_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&h1_credential_request).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "H1 credential failed: {value}"
    );
    let attested: AttestedHostCurrentCredential = serde_json::from_value(value).unwrap();
    let credential_a2 =
        verify_attested_host_current_credential(&attested, &trust_root, person_a, now_unix())
            .unwrap();
    assert!(credential_a2.matches_state(&state_a2));
    assert_eq!(credential_a2.host_epoch, 2);
    assert_eq!(credential_a2.person_authority, a1_did);

    let h1_operation = HostOperation::sign(
        HostOperationBody {
            person_id: person_a.into(),
            backup_set_id: set1.clone(),
            method: "object.put".into(),
            target: "objects/catalog".into(),
            request_digest: pc_digest(0x56),
            nonce: "00112233445566778899aabbccddee32".into(),
            issued_at: now_unix(),
        },
        &h1_seed,
    )
    .unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&h1_operation).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "H1 operation failed: {value}"
    );
    let attested: AttestedHostOperationVerification = serde_json::from_value(value).unwrap();
    let verification = verify_attested_host_operation_verification(
        &attested,
        &trust_root,
        &h1_operation,
        now_unix(),
    )
    .unwrap();
    assert_eq!(verification.host_epoch, 2);
    assert_eq!(verification.host_id, h1_hkb.host_id);

    let set2 = pc_backup_set(0x52);
    let new_collection_body = BackupHeadAnchorBody {
        person_id: person_a.into(),
        backup_set_id: set2.clone(),
        revision: 1,
        digest: pc_digest(0x57),
        nonce: "00112233445566778899aabbccddee33".into(),
        issued_at: now_unix(),
    };
    let new_collection = BackupHeadAnchor::sign(new_collection_body.clone(), &h1_seed).unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set2}", fixture.base))
        .json(&serde_json::to_value(&new_collection).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "new collection anchor failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_a3 = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        &new_collection_body.nonce,
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        state_a3.active_backup_set_id.as_deref(),
        Some(set2.as_str())
    );
    assert_eq!(state_a3.backup_head.as_ref().unwrap().revision, 1);
    assert_eq!(state_a3.state_digest, state_a2.state_digest);
    assert_eq!(state_a3.epoch, 2);

    // Person B uses H0/HIA0 after A's transition freed it, for credentials, head anchors and
    // high-risk verification.
    let credential_body_b = HostCurrentCredentialRequestBody {
        person_id: person_b.into(),
        host_id: state_b.active_host.host_id.clone(),
        hia_id: state_b.active_host.hia_id.clone(),
        host_key_binding_hash: state_b.active_host.host_key_binding_hash.clone(),
        nonce: "00112233445566778899aabbccddee44".into(),
        issued_at: now_unix(),
    };
    let credential_request_b =
        HostCurrentCredentialRequest::sign(credential_body_b, &h0_seed).unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&credential_request_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "B credential failed after A switch: {value}"
    );
    let attested: AttestedHostCurrentCredential = serde_json::from_value(value).unwrap();
    let credential_b =
        verify_attested_host_current_credential(&attested, &trust_root, person_b, now_unix())
            .unwrap();
    assert!(credential_b.matches_state(&state_b));

    let operation_b = HostOperation::sign(
        HostOperationBody {
            person_id: person_b.into(),
            backup_set_id: set1.clone(),
            method: "object.put".into(),
            target: "objects/b".into(),
            request_digest: pc_digest(0x58),
            nonce: "00112233445566778899aabbccddee34".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&operation_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "B operation failed after A switch: {value}"
    );

    let head_b = BackupHeadAnchor::sign(
        BackupHeadAnchorBody {
            person_id: person_b.into(),
            backup_set_id: set1.clone(),
            revision: 1,
            digest: pc_digest(0x59),
            nonce: "00112233445566778899aabbccddee35".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&head_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "B head anchor failed after A switch: {value}"
    );

    // Deleting B requires the current HostKey (H0) and current R0. Wrong, stale and
    // mismatched-state attempts fail without freeing H0.
    let before_deletion_snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        before_deletion_snapshot["state"]["person_deletion_tombstones"].is_null(),
        "tombstones must be absent before deletion"
    );
    let deletion_nonce = "00112233445566778899aabbccddee70";
    let deletion_body = pc_deletion_body(&state_b, deletion_nonce, now_unix());

    let wrong_host_deletion = pc_deletion(deletion_body.clone(), &h1_seed, &r0_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce={deletion_nonce}",
            fixture.base
        ))
        .json(&serde_json::to_value(&wrong_host_deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong deletion HostKey expected: {value}"
    );

    let wrong_recovery_deletion = pc_deletion(deletion_body.clone(), &h0_seed, &r1_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce={deletion_nonce}",
            fixture.base
        ))
        .json(&serde_json::to_value(&wrong_recovery_deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong deletion recovery authority expected: {value}"
    );

    let stale_deletion_body = pc_deletion_body(
        &state_b,
        "00112233445566778899aabbccddee71",
        now_unix().saturating_sub(PERSON_DELETION_MAX_AGE_SECS + 5),
    );
    let stale_deletion = pc_deletion(stale_deletion_body, &h0_seed, &r0_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce=00112233445566778899aabbccddee71",
            fixture.base
        ))
        .json(&serde_json::to_value(&stale_deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "stale deletion expected: {value}"
    );
    assert_eq!(value["code"], "PERSON_DELETION_STALE");

    let mut wrong_state_deletion_body =
        pc_deletion_body(&state_b, "00112233445566778899aabbccddee72", now_unix());
    wrong_state_deletion_body.previous_state_digest = pc_digest(0x5f);
    let wrong_state_deletion = pc_deletion(wrong_state_deletion_body, &h0_seed, &r0_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce=00112233445566778899aabbccddee72",
            fixture.base
        ))
        .json(&serde_json::to_value(&wrong_state_deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "wrong deletion state digest expected: {value}"
    );
    assert_eq!(value["code"], "PERSON_DELETION_CONFLICT");

    // Current HostKey + current R0 delete B, free H0 and return an attested receipt.
    let deletion = pc_deletion(deletion_body.clone(), &h0_seed, &r0_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce={deletion_nonce}",
            fixture.base
        ))
        .json(&serde_json::to_value(&deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "Person deletion failed: {value}"
    );
    let attested_deletion: AttestedPersonDeletionReceipt = serde_json::from_value(value).unwrap();
    let deletion_receipt = verify_attested_person_deletion_receipt(
        &attested_deletion,
        &trust_root,
        person_b,
        deletion_nonce,
    )
    .unwrap();
    assert_eq!(deletion_receipt.person_id, person_b);
    assert_eq!(deletion_receipt.previous_epoch, state_b.epoch);
    assert_eq!(deletion_receipt.previous_state_digest, state_b.state_digest);
    assert_eq!(deletion_receipt.host_id, state_b.active_host.host_id);
    assert_eq!(
        deletion_receipt.deletion_digest,
        deletion.deletion_digest().unwrap()
    );
    assert!(deletion_receipt.retired_at > 0);

    // Exact replay of the same signed deletion is idempotent, even with a fresh query nonce.
    let replay_nonce = "pcs-deletion-b-replay";
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce={replay_nonce}",
            fixture.base
        ))
        .json(&serde_json::to_value(&deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "deletion replay failed: {value}"
    );
    let attested_replay: AttestedPersonDeletionReceipt = serde_json::from_value(value).unwrap();
    let replayed_receipt = verify_attested_person_deletion_receipt(
        &attested_replay,
        &trust_root,
        person_b,
        replay_nonce,
    )
    .unwrap();
    assert_eq!(replayed_receipt, deletion_receipt);

    // A different deletion for an already-deleted Person conflicts.
    let different_deletion = pc_deletion(
        pc_deletion_body(&state_b, "00112233445566778899aabbccddee73", now_unix()),
        &h0_seed,
        &r0_b_seed,
    );
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce=00112233445566778899aabbccddee73",
            fixture.base
        ))
        .json(&serde_json::to_value(&different_deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "different deletion after tombstone expected: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_STATE_DELETED");

    // A tombstoned Person cannot be read, recovered, credentialed, operated on, headed or
    // registered again.
    let response = client
        .get(format!(
            "{}/person-control-states/{person_b}?nonce=after-deletion-read",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned PCS read expected Gone: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_STATE_DELETED");

    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-b-resurrect",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "tombstoned Person resurrection expected conflict: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_STATE_DELETED");

    let tombstoned_recovery_body = RecoveryTransitionBody {
        person_id: person_b.into(),
        previous_epoch: state_b.epoch,
        previous_state_digest: state_b.state_digest.clone(),
        new_active_host: occupied_target,
        new_recovery_authority: r1_b_did.clone(),
        nonce: "00112233445566778899aabbccddee74".into(),
        issued_at: now_unix(),
    };
    let tombstoned_recovery =
        pc_transition(tombstoned_recovery_body, &r0_b_seed, &h1_seed, &r1_b_seed);
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/recovery-transitions",
            fixture.base
        ))
        .json(&serde_json::to_value(&tombstoned_recovery).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned Person recovery expected Gone: {value}"
    );

    let deleted_credential_request = HostCurrentCredentialRequest::sign(
        HostCurrentCredentialRequestBody {
            person_id: person_b.into(),
            host_id: state_b.active_host.host_id.clone(),
            hia_id: state_b.active_host.hia_id.clone(),
            host_key_binding_hash: state_b.active_host.host_key_binding_hash.clone(),
            nonce: "00112233445566778899aabbccddee75".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(&serde_json::to_value(&deleted_credential_request).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned Person credential expected Gone: {value}"
    );

    let deleted_operation = HostOperation::sign(
        HostOperationBody {
            person_id: person_b.into(),
            backup_set_id: set1.clone(),
            method: "object.put".into(),
            target: "objects/deleted".into(),
            request_digest: pc_digest(0x5b),
            nonce: "00112233445566778899aabbccddee76".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .post(format!("{}/host-operations/verify", fixture.base))
        .json(&serde_json::to_value(&deleted_operation).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned Person operation expected Gone: {value}"
    );

    let deleted_head = BackupHeadAnchor::sign(
        BackupHeadAnchorBody {
            person_id: person_b.into(),
            backup_set_id: set1.clone(),
            revision: 2,
            digest: pc_digest(0x5c),
            nonce: "00112233445566778899aabbccddee77".into(),
            issued_at: now_unix(),
        },
        &h0_seed,
    )
    .unwrap();
    let response = client
        .put(format!("{}/backup-heads/{set1}", fixture.base))
        .json(&serde_json::to_value(&deleted_head).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "tombstoned Person head expected Gone: {value}"
    );

    // Deletion frees H0 immediately: a new Person can register there.
    let person_c = "person:11223344556677889900aabbccddeeff";
    let a0_c_seed = [0xc0u8; 32];
    let a0_c_did = did_key_for_seed(&a0_c_seed);
    let r0_c_seed = [0xd0u8; 32];
    let r0_c_did = did_key_for_seed(&r0_c_seed);
    let mut host_c0 = host_b0.clone();
    host_c0.person_authority = a0_c_did;
    let body_c = InitialRegistrationBody {
        provider_id: provider_service.into(),
        person_id: person_c.into(),
        canonical_nickname: "carol test".into(),
        active_host: host_c0.clone(),
        recovery_authority: r0_c_did,
    };
    let registration_c = pc_registration(body_c, &h0_seed, &provider_seed);
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-c",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_c).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "registration C on Host freed by deletion failed: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_c = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_c,
        "pcs-registration-c",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_c.active_host, host_c0);

    // C now occupies H0, so another Person cannot register there.
    let person_d = "person:ffeeddccbbaa99887766554433220001";
    let a0_d_seed = [0xc1u8; 32];
    let a0_d_did = did_key_for_seed(&a0_d_seed);
    let r0_d_seed = [0xd1u8; 32];
    let r0_d_did = did_key_for_seed(&r0_d_seed);
    let mut host_d0 = host_b0.clone();
    host_d0.person_authority = a0_d_did;
    let registration_d = pc_registration(
        InitialRegistrationBody {
            provider_id: provider_service.into(),
            person_id: person_d.into(),
            canonical_nickname: "dave test".into(),
            active_host: host_d0,
            recovery_authority: r0_d_did,
        },
        &h0_seed,
        &provider_seed,
    );
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-d",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_d).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "H0 must stay exclusive to C: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_HOST_OCCUPIED");

    // Snapshot/restore preserves the tombstone, the freed/reused Host occupancy and the state
    // hash commitment to both.
    let after_deletion_snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        after_deletion_snapshot["state"]["person_deletion_tombstones"][person_b]["receipt"]["host_id"]
            == state_b.active_host.host_id
    );
    assert!(
        after_deletion_snapshot["state"]["person_control_states"]
            .get(person_b)
            .is_none()
    );
    assert!(
        after_deletion_snapshot["state"]["person_control_states"]
            .get(person_c)
            .is_some()
    );
    assert_ne!(
        after_deletion_snapshot["manifest"]["state_hash"],
        before_deletion_snapshot["manifest"]["state_hash"]
    );
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&after_deletion_snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "restore with tombstone failed"
    );
    let response = client
        .get(format!(
            "{}/person-control-states/{person_b}?nonce=after-restore-deleted-read",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::GONE,
        "restored tombstone must stay Gone: {value}"
    );
    let response = client
        .post(format!(
            "{}/person-control-states/{person_b}/deletions?nonce=after-restore-replay",
            fixture.base
        ))
        .json(&serde_json::to_value(&deletion).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "restored deletion replay failed: {value}"
    );
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-b-after-restore",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_b).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "restored tombstone must block resurrection: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_STATE_DELETED");
    let response = client
        .post(format!(
            "{}/person-control-states?nonce=pcs-registration-d-after-restore",
            fixture.base
        ))
        .json(&serde_json::to_value(&registration_d).unwrap())
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "restored Host occupancy must block D: {value}"
    );
    assert_eq!(value["code"], "PERSON_CONTROL_HOST_OCCUPIED");
    let response = client
        .get(format!(
            "{}/person-control-states/{person_c}?nonce=pcs-read-c-after-restore",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "C state after restore: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let restored_c = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_c,
        "pcs-read-c-after-restore",
        now_unix(),
    )
    .unwrap();
    assert_eq!(restored_c, state_c);

    // Revoking H1's host-level anchor does not rewrite PCS, but it stops Host-level evidence use.
    let response = post(
        &fixture,
        &fixture.issuer,
        "revoke_anchor",
        &format!("/anchors/{hia1}/revoke"),
        json!({}),
    )
    .await;
    assert!(
        response.status().is_success(),
        "revoke HIA1 failed: {}",
        response.status()
    );
    let response = client
        .post(format!("{}/host-current-credentials", fixture.base))
        .json(
            &serde_json::to_value(
                HostCurrentCredentialRequest::sign(
                    HostCurrentCredentialRequestBody {
                        person_id: person_a.into(),
                        host_id: host_a1.host_id.clone(),
                        hia_id: host_a1.hia_id.clone(),
                        host_key_binding_hash: host_a1.host_key_binding_hash.clone(),
                        nonce: "00112233445566778899aabbccddee45".into(),
                        issued_at: now_unix(),
                    },
                    &h1_seed,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        "revoked HIA1 must stop credential issuance: {value}"
    );
    let response = client
        .get(format!(
            "{}/person-control-states/{person_a}?nonce=pcs-read-after-hia-revoke",
            fixture.base
        ))
        .send()
        .await
        .unwrap();
    let (status, value) = pc_read_json(response).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "PCS read after HIA revoke: {value}"
    );
    let attested: AttestedPersonControlState = serde_json::from_value(value).unwrap();
    let state_after_revoke = verify_attested_person_control_state(
        &attested,
        &trust_root,
        person_a,
        "pcs-read-after-hia-revoke",
        now_unix(),
    )
    .unwrap();
    assert_eq!(state_after_revoke.epoch, 2);
    assert_eq!(state_after_revoke.active_host, host_a1);
}

// ===== Profile Host v4 end-to-end =====

struct ProfileEnrollmentFixture {
    reservation: chain_sdk::did_sdk::host_lifecycle::HostReservation,
    bootstrap: chain_sdk::did_sdk::host_lifecycle::HostBootstrapBinding,
    claim: chain_sdk::did_sdk::host_lifecycle::HostClaim,
    activation: chain_sdk::did_sdk::host_lifecycle::ProviderHostActivation,
    a0_seed: [u8; 32],
    r0_seed: [u8; 32],
    host_seed: [u8; 32],
    provider_seed: [u8; 32],
    person_id: String,
    provider_id: String,
    host_id: String,
    hia_id: String,
}

async fn make_profile_reservation(
    fixture: &Fixture,
    person_byte: u8,
    host_byte: u8,
    nonce_byte: u8,
) -> ProfileEnrollmentFixture {
    let now = now_unix();
    let provider_seed = [0x61u8; 32];
    let provider_id = "did:web:profile-provider.example.com".to_string();
    let provider_public = SigningKey::from_bytes(&provider_seed)
        .verifying_key()
        .to_bytes();
    fixture.resolver.insert(test_service_document_with_key(
        &provider_id,
        provider_public,
    ));
    let mut provider_body = person_provider_payload("Profile Provider");
    provider_body["provider_id"] = json!(provider_id);
    provider_body["service_id"] = json!(provider_id);
    provider_body["verification_method"] = json!(format!("{provider_id}#person-issuer"));
    let response = post(
        fixture,
        &fixture.owner,
        "register_person_provider",
        "/person-providers",
        provider_body,
    )
    .await;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);

    let a0_seed = [0xa0u8; 32];
    let r0_seed = [0xb0u8; 32];
    let host_seed = [host_byte; 32];
    let a0 = did_key_for_seed(&a0_seed);
    let r0 = did_key_for_seed(&r0_seed);
    let host_id = did_key_for_seed(&host_seed);
    let person_id = format!("person:{}", format!("{person_byte:02x}").repeat(16));
    let reserve_nonce = format!("{nonce_byte:02x}").repeat(32);
    let hkb = test_host_key_binding(
        &host_seed,
        [0x41; 32],
        1,
        None,
        now.saturating_sub(60),
        None,
    );
    let hkb_hash = hkb.binding_hash();
    let authorization = chain_sdk::did_sdk::host_lifecycle::ProviderReservationAuthorization {
        profile: "aimail.provider-reservation-authorization/v1".into(),
        provider_id: provider_id.clone(),
        provider_service_id: provider_id.clone(),
        verification_method: format!("{provider_id}#person-issuer"),
        reservation_nonce: reserve_nonce.clone(),
        person_id: person_id.clone(),
        person_authority: a0.clone(),
        recovery_authority: r0.clone(),
        host_id: host_id.clone(),
        host_key_binding_hash: hkb_hash.clone(),
        issued_at: now,
        expires_at: now + 600,
        provider_signature: String::new(),
    }
    .sign(&provider_seed)
    .unwrap();
    authorization.validate_at(now).unwrap();
    let authorization_digest = authorization.provider_authorization_digest().unwrap();
    let body = chain_sdk::did_sdk::host_lifecycle::HostReservationBody {
        profile: "aimail.host-reservation/v1".into(),
        kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Enrollment,
        host_id: host_id.clone(),
        host_key_binding_hash: hkb_hash,
        person_id: person_id.clone(),
        person_authority: a0,
        recovery_authority: r0,
        reservation_nonce: reserve_nonce.clone(),
        provider_id: Some(provider_id.clone()),
        provider_authorization: Some(authorization),
        provider_authorization_digest: Some(authorization_digest),
        previous_epoch: None,
        previous_state_digest: None,
    };
    let reservation = chain_sdk::did_sdk::host_lifecycle::HostReservation::sign_enrollment(
        body, hkb, &a0_seed, &r0_seed, &host_seed,
    )
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/host-reservations", fixture.base))
        .json(&reservation)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = response.json().await.unwrap();
    let receipt = chain_sdk::did_sdk::host_lifecycle::HostReservationReceiptPayload::verify_proof(
        &proof,
        &[signer_did(0x11)],
        &reserve_nonce,
    )
    .unwrap();
    let bootstrap = receipt.host_bootstrap_binding;
    let claim = receipt.host_claim;
    let acceptance = chain_sdk::did_sdk::host_lifecycle::HostBootstrapAcceptance::for_binding(
        &bootstrap,
        person_id.clone(),
        did_key_for_seed(&a0_seed),
        did_key_for_seed(&r0_seed),
        now_unix().max(bootstrap.issued_at),
        &host_seed,
    )
    .unwrap();
    let hia = chain_sdk::did_sdk::host_lifecycle::HostIdentityAnchorV3::for_acceptance(
        &acceptance,
        &bootstrap,
        &host_seed,
    )
    .unwrap();
    let initial_body = InitialRegistrationBody {
        provider_id: provider_id.clone(),
        person_id: person_id.clone(),
        canonical_nickname: "profile person".into(),
        active_host: PersonActiveHost {
            host_id: host_id.clone(),
            host_key_binding_hash: hkb_hash_for(&claim),
            hia_id: claim.hia_id.clone(),
            person_authority: did_key_for_seed(&a0_seed),
        },
        recovery_authority: did_key_for_seed(&r0_seed),
    };
    let initial =
        chain_sdk::did_sdk::host_lifecycle::HostInitialRegistration::sign(initial_body, &host_seed)
            .unwrap();
    let activation = chain_sdk::did_sdk::host_lifecycle::ProviderHostActivation {
        profile: "aimail.provider-host-activation/v1".into(),
        provider_id: provider_id.clone(),
        provider_service_id: provider_id.clone(),
        verification_method: format!("{provider_id}#person-issuer"),
        reservation_id: reservation.reservation_id().unwrap(),
        reserved_hia_id: reservation.reserved_hia_id().unwrap(),
        host_id: host_id.clone(),
        host_key_binding_hash: hkb_hash_for(&claim),
        host_identity_anchor: hia,
        host_bootstrap_acceptance: acceptance,
        initial_registration: initial,
        provider_signature: String::new(),
    }
    .sign(&provider_seed)
    .unwrap();
    let activation_digest = activation.activation_digest().unwrap();
    assert!(!activation_digest.is_empty());
    let hia_id = reservation.reserved_hia_id().unwrap();
    ProfileEnrollmentFixture {
        reservation,
        bootstrap,
        claim,
        activation,
        a0_seed,
        r0_seed,
        host_seed,
        provider_seed,
        person_id,
        provider_id,
        host_id,
        hia_id,
    }
}

fn hkb_hash_for(claim: &chain_sdk::did_sdk::host_lifecycle::HostClaim) -> String {
    claim.host_key_binding_hash.clone()
}

#[tokio::test]
async fn profile_host_enrollment_currentness_backup_snapshot_and_deletion() {
    let fixture = fixture().await;
    let now = now_unix();
    let profile = make_profile_reservation(&fixture, 0x11, 0x32, 0x77).await;
    let reservation_id = profile.reservation.reservation_id().unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/enrollment-activation",
            fixture.base
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "activation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let activation_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload::verify_proof(
            &proof,
            &[signer_did(0x11)],
            &profile.reservation.body.reservation_nonce,
        )
        .unwrap();
    assert_eq!(activation_receipt.person_control_state.epoch, 1);

    // Signed reads and registry status.
    let lifecycle: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/hosts/{}/lifecycle-status?nonce={}",
        fixture.base,
        profile.host_id,
        "11".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let lifecycle_value = chain_sdk::did_sdk::host_lifecycle::HostLifecycleStatus::verify_proof(
        &lifecycle,
        &[signer_did(0x11)],
        &"11".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        lifecycle_value.host_claim_state,
        chain_sdk::did_sdk::host_lifecycle::HostClaimState::Active
    );
    let bundle: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "22".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let bundle_value = chain_sdk::did_sdk::host_lifecycle::HostCurrentnessBundle::verify_proof(
        &bundle,
        &[signer_did(0x11)],
        &"22".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(bundle_value.person_control_state.epoch, 1);
    let registry: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/authority-key-bindings/{}?nonce={}",
        fixture.base,
        profile.host_id,
        "33".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let binding_status =
        chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatus::verify_proof(
            &registry,
            &[signer_did(0x11)],
            &"33".repeat(32),
            now_unix(),
        )
        .unwrap();
    assert_eq!(
        binding_status.status,
        chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatusKind::Bound
    );
    let unbound_registry: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/authority-key-bindings/{}?nonce={}",
        fixture.base,
        did_key_for_seed(&[0x99; 32]),
        "44".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let unbound = chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatus::verify_proof(
        &unbound_registry,
        &[signer_did(0x11)],
        &"44".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        unbound.status,
        chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatusKind::Unbound
    );

    // Profile backup-head route: new collection rev1, then rev2, then an inactive-collection
    // switch at its existing high-water.
    let set_a = pc_backup_set(0xa1);
    let set_b = pc_backup_set(0xb1);
    let digest_a1 = pc_digest(0x01);
    let digest_a2 = pc_digest(0x02);
    let digest_b1 = pc_digest(0x03);
    let mut nonce_counter = 0u8;
    let mut head = |set: &str, revision: u64, digest: &str| {
        nonce_counter += 1;
        let body = chain_sdk::did_sdk::person_control::BackupHeadAnchorBody {
            person_id: profile.person_id.clone(),
            backup_set_id: set.to_string(),
            revision,
            digest: digest.to_string(),
            nonce: format!("{:02x}", nonce_counter + 0x40).repeat(32),
            issued_at: now,
        };
        let signature = sign_object(
            chain_sdk::did_sdk::person_control::BACKUP_HEAD_ANCHOR_DOMAIN,
            &body,
            &profile.host_seed,
        )
        .unwrap();
        (body, signature)
    };
    for (set, revision, digest, expected_status) in [
        (&set_a, 1, &digest_a1, StatusCode::OK),
        (&set_a, 2, &digest_a2, StatusCode::OK),
        (&set_b, 1, &digest_b1, StatusCode::OK),
        (&set_a, 2, &digest_a2, StatusCode::OK),
    ] {
        let (body, signature) = head(set, revision, digest);
        let response = reqwest::Client::new()
            .put(format!("{}/backup-heads/{set}", fixture.base))
            .json(&BackupHeadAnchor {
                body,
                host_signature: signature,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
    }
    let snapshot: Value = reqwest::Client::new()
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snapshot["manifest"]["version"], "chain-owner-snapshot/4");
    assert!(
        snapshot["manifest"]["authority_floor_version"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let (body, signature) = head(&set_b, 2, &pc_digest(0x04));
    let response = reqwest::Client::new()
        .put(format!("{}/backup-heads/{set_b}", fixture.base))
        .json(&BackupHeadAnchor {
            body,
            host_signature: signature,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let restore = reqwest::Client::new()
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status(), StatusCode::CONFLICT);
    let error: Value = restore.json().await.unwrap();
    assert_eq!(error["code"], "REPLAY_LEDGER_AUTHORITY_REGRESSION");

    // Exact replay and a fresh no-op both retain the existing write receipt shape.
    let replay_response = reqwest::Client::new()
        .put(format!("{}/backup-heads/{set_b}", fixture.base))
        .json(&BackupHeadAnchor {
            body: chain_sdk::did_sdk::person_control::BackupHeadAnchorBody {
                person_id: profile.person_id.clone(),
                backup_set_id: set_b.clone(),
                revision: 2,
                digest: pc_digest(0x04),
                nonce: "99".repeat(32),
                issued_at: now,
            },
            host_signature: sign_object(
                chain_sdk::did_sdk::person_control::BACKUP_HEAD_ANCHOR_DOMAIN,
                &chain_sdk::did_sdk::person_control::BackupHeadAnchorBody {
                    person_id: profile.person_id.clone(),
                    backup_set_id: set_b.clone(),
                    revision: 2,
                    digest: pc_digest(0x04),
                    nonce: "99".repeat(32),
                    issued_at: now,
                },
                &profile.host_seed,
            )
            .unwrap(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replay_response.status(), StatusCode::OK);
    let receipt: Value = replay_response.json().await.unwrap();
    assert!(receipt["state_json"].is_string());
    assert!(receipt["proof"]["signature"].is_string());

    // Active Person deletion produces a HostProof result with the immutable retirement leaf.
    let pcs = activation_receipt.person_control_state;
    let deletion_nonce = "ab".repeat(16);
    let deletion_body = PersonDeletionBody {
        person_id: profile.person_id.clone(),
        previous_epoch: pcs.epoch,
        previous_state_digest: pcs.state_digest.clone(),
        nonce: deletion_nonce.clone(),
        issued_at: now,
    };
    let deletion =
        PersonDeletion::sign(deletion_body, &profile.host_seed, &profile.r0_seed).unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/person-control-states/{}/deletions",
            fixture.base, profile.person_id
        ))
        .json(&deletion)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = response.json().await.unwrap();
    let result = chain_sdk::did_sdk::host_lifecycle::HostDeletionResultPayload::verify_proof_with_current_recovery_authority(
        &proof,
        &[signer_did(0x11)],
        &deletion_nonce,
        &did_key_for_seed(&profile.r0_seed),
    )
    .unwrap();
    assert_eq!(result.retired_host_claims.len(), 1);
    assert_eq!(result.host_retirement_attestations.len(), 1);
    let replay = reqwest::Client::new()
        .post(format!(
            "{}/person-control-states/{}/deletions",
            fixture.base, profile.person_id
        ))
        .json(&deletion)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_proof: chain_sdk::did_sdk::host_lifecycle::HostProof = replay.json().await.unwrap();
    chain_sdk::did_sdk::host_lifecycle::HostDeletionResultPayload::verify_proof_with_current_recovery_authority(
        &replay_proof,
        &[signer_did(0x11)],
        &deletion_nonce,
        &did_key_for_seed(&profile.r0_seed),
    )
    .unwrap();
    let tombstoned = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "55".repeat(32)
    ))
    .await
    .unwrap();
    assert_eq!(tombstoned.status(), StatusCode::GONE);
    let retired_status: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/hosts/{}/lifecycle-status?nonce={}",
        fixture.base,
        profile.host_id,
        "66".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let retired_status = chain_sdk::did_sdk::host_lifecycle::HostLifecycleStatus::verify_proof(
        &retired_status,
        &[signer_did(0x11)],
        &"66".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        retired_status.host_claim_state,
        chain_sdk::did_sdk::host_lifecycle::HostClaimState::Retired
    );
    let retirement_proof: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/hosts/{}/retirement-attestation?nonce={}",
        fixture.base,
        profile.host_id,
        "77".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    chain_sdk::did_sdk::host_lifecycle::HostRetirementAttestation::verify_read_proof(
        &retirement_proof,
        &[signer_did(0x11)],
        &"77".repeat(32),
        now_unix(),
    )
    .unwrap();
    let _ = (
        profile.a0_seed,
        profile.bootstrap,
        profile.provider_seed,
        profile.provider_id,
        profile.hia_id,
        profile.claim.host_id,
    );
}

async fn activate_profile_enrollment(
    fixture: &Fixture,
    profile: &ProfileEnrollmentFixture,
) -> chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload {
    let reservation_id = profile.reservation.reservation_id().unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/enrollment-activation",
            fixture.base
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "activation failed: {text}");
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload::verify_proof(
        &proof,
        &[signer_did(0x11)],
        &profile.reservation.body.reservation_nonce,
    )
    .unwrap()
}

#[tokio::test]
async fn profile_host_enrollment_activation_replay_preserves_original_receipt() {
    let fixture = fixture().await;
    let profile = make_profile_reservation(&fixture, 0x2a, 0x3b, 0x7a).await;
    let reservation_id = profile.reservation.reservation_id().unwrap();
    let activation_nonce = profile.reservation.body.reservation_nonce.clone();
    let client = reqwest::Client::new();
    let response = client
        .post(format!(
            "{}/host-reservations/{reservation_id}/enrollment-activation",
            fixture.base
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "activation failed: {text}");
    let first_raw: Value = serde_json::from_str(&text).unwrap();
    let first_proof: chain_sdk::did_sdk::host_lifecycle::HostProof =
        serde_json::from_str(&text).unwrap();
    let first_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload::verify_proof(
            &first_proof,
            &[signer_did(0x11)],
            &activation_nonce,
        )
        .unwrap();
    assert_eq!(
        first_raw["payload"]["state_version"].as_u64(),
        Some(first_receipt.state_version)
    );
    assert_eq!(
        first_raw["payload"]["audit_id"].as_u64(),
        Some(first_receipt.audit_id)
    );
    assert!(first_receipt.state_version > 0);
    assert!(first_receipt.audit_id > 0);

    let activation_snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let activation_state_version = activation_snapshot["manifest"]["state_version"]
        .as_u64()
        .unwrap();
    let activation_audit_id = activation_snapshot["manifest"]["audit_id"]
        .as_u64()
        .unwrap();
    assert_eq!(first_receipt.state_version, activation_state_version);
    assert_eq!(first_receipt.audit_id, activation_audit_id);
    let events = activation_snapshot["state"]["host_claim_history"][profile.host_id.as_str()]
        .as_array()
        .unwrap();
    let activated_events: Vec<&Value> = events
        .iter()
        .filter(|event| event["event"] == "activated")
        .collect();
    assert_eq!(activated_events.len(), 1);
    assert_eq!(
        activated_events[0]["state_version"].as_u64(),
        Some(first_receipt.state_version)
    );
    assert_eq!(
        activated_events[0]["audit_id"].as_u64(),
        Some(first_receipt.audit_id)
    );

    // Advance the PCS and global state version through unrelated backup-head commits.
    let backup_set = pc_backup_set(0xc1);
    for (revision, digest_byte, nonce_byte) in [(1u64, 0x11u8, 0x81u8), (2, 0x12, 0x82)] {
        let body = chain_sdk::did_sdk::person_control::BackupHeadAnchorBody {
            person_id: profile.person_id.clone(),
            backup_set_id: backup_set.clone(),
            revision,
            digest: pc_digest(digest_byte),
            nonce: format!("{nonce_byte:02x}").repeat(32),
            issued_at: now_unix(),
        };
        let signature = sign_object(
            chain_sdk::did_sdk::person_control::BACKUP_HEAD_ANCHOR_DOMAIN,
            &body,
            &profile.host_seed,
        )
        .unwrap();
        let response = client
            .put(format!("{}/backup-heads/{backup_set}", fixture.base))
            .json(&BackupHeadAnchor {
                body,
                host_signature: signature,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let later_snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let later_state_version = later_snapshot["manifest"]["state_version"]
        .as_u64()
        .unwrap();
    assert_eq!(later_state_version, activation_state_version + 2);
    let current_pcs = &later_snapshot["state"]["person_control_states"][profile.person_id.as_str()];
    assert_eq!(current_pcs["active_backup_set_id"], json!(backup_set));
    assert!(current_pcs["backup_head"].is_object());
    assert_ne!(
        current_pcs,
        &serde_json::to_value(&first_receipt.person_control_state).unwrap()
    );

    // Re-sign the original activation payload with fresh proof metadata.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let replay = client
        .post(format!(
            "{}/host-reservations/{reservation_id}/enrollment-activation",
            fixture.base
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    let replay_status = replay.status();
    let replay_text = replay.text().await.unwrap();
    assert_eq!(
        replay_status,
        StatusCode::OK,
        "replay failed: {replay_text}"
    );
    let replay_raw: Value = serde_json::from_str(&replay_text).unwrap();
    let replay_proof: chain_sdk::did_sdk::host_lifecycle::HostProof =
        serde_json::from_str(&replay_text).unwrap();
    let replay_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload::verify_proof(
            &replay_proof,
            &[signer_did(0x11)],
            &activation_nonce,
        )
        .unwrap();
    assert_eq!(replay_receipt, first_receipt);
    assert_eq!(replay_receipt.state_version, activation_state_version);
    assert_eq!(replay_receipt.audit_id, activation_audit_id);
    assert_eq!(replay_raw["payload"], first_raw["payload"]);
    assert_eq!(replay_raw["proof"]["domain"], first_raw["proof"]["domain"]);
    assert_eq!(replay_raw["proof"]["nonce"], json!(activation_nonce));
    assert!(
        replay_raw["proof"]["attested_at"].as_u64().unwrap()
            > first_raw["proof"]["attested_at"].as_u64().unwrap()
    );
    assert_ne!(
        replay_raw["proof"]["signature"],
        first_raw["proof"]["signature"]
    );
    let unchanged_snapshot: Value = client
        .post(format!("{}/snapshot", fixture.base))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        unchanged_snapshot["manifest"]["state_version"].as_u64(),
        Some(later_state_version)
    );
    assert_eq!(
        unchanged_snapshot["state"]["person_control_states"][profile.person_id.as_str()],
        current_pcs.clone()
    );

    // The new provenance fields are part of the signed payload; changing either invalidates it.
    for (field, replacement) in [
        ("state_version", first_receipt.state_version + 1),
        ("audit_id", first_receipt.audit_id + 1),
    ] {
        let mut tampered = first_raw.clone();
        tampered["payload"][field] = json!(replacement);
        let tampered_proof: chain_sdk::did_sdk::host_lifecycle::HostProof =
            serde_json::from_value(tampered).unwrap();
        assert!(
            chain_sdk::did_sdk::host_lifecycle::HostEnrollmentActivationReceiptPayload::verify_proof(
                &tampered_proof,
                &[signer_did(0x11)],
                &activation_nonce,
            )
            .is_err(),
            "tampered {field} must fail proof verification"
        );
    }
}

#[tokio::test]
async fn profile_host_enrollment_activation_replay_fails_closed_without_original_event() {
    let fixture = fixture().await;
    let profile = make_profile_reservation(&fixture, 0x2b, 0x3c, 0x7b).await;
    let first = activate_profile_enrollment(&fixture, &profile).await;
    assert!(first.state_version > 0);
    {
        let mut guard = fixture.state.state.write().await;
        let state = Arc::make_mut(&mut *guard);
        let events = state.host_claim_history.get_mut(&profile.host_id).unwrap();
        let before = events.len();
        events.retain(|event| event.event != "activated");
        assert_eq!(events.len(), before - 1);
        state.refresh_hash();
    }
    let reservation_id = profile.reservation.reservation_id().unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/enrollment-activation",
            fixture.base
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "missing original activation metadata must fail closed: {body}"
    );
    let error: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(error["code"], "INTERNAL");
    assert!(error.get("payload").is_none());
}

#[tokio::test]
async fn profile_host_enrollment_cancel_tombstones_and_replays() {
    let fixture = fixture().await;
    let profile = make_profile_reservation(&fixture, 0x21, 0x34, 0x78).await;
    let reservation_id = profile.reservation.reservation_id().unwrap();
    let nonce = "88".repeat(32);
    let cancel = chain_sdk::did_sdk::host_lifecycle::HostReservationCancel {
        profile: "aimail.host-reservation-cancel/v1".into(),
        reservation_id: reservation_id.clone(),
        reserved_hia_id: profile.reservation.reserved_hia_id().unwrap(),
        reservation_kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Enrollment,
        host_id: profile.host_id.clone(),
        host_key_binding_hash: profile.claim.host_key_binding_hash.clone(),
        person_id: profile.person_id.clone(),
        previous_epoch: None,
        previous_state_digest: None,
        nonce: nonce.clone(),
        issued_at: now_unix(),
        signature: String::new(),
    }
    .sign(&profile.r0_seed)
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/cancel",
            fixture.base
        ))
        .json(&cancel)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "cancel failed: {text}");
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let receipt =
        chain_sdk::did_sdk::host_lifecycle::HostReservationCancelReceiptPayload::verify_proof(
            &proof,
            &[signer_did(0x11)],
            &nonce,
        )
        .unwrap();
    assert_eq!(
        receipt.person_tombstone.as_ref().unwrap().person_id,
        profile.person_id
    );
    let replay = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/cancel",
            fixture.base
        ))
        .json(&cancel)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let tombstoned = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "12".repeat(32)
    ))
    .await
    .unwrap();
    assert_eq!(tombstoned.status(), StatusCode::GONE);
    let query_rejected = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{reservation_id}/cancel?nonce={}",
            fixture.base,
            "00".repeat(32)
        ))
        .json(&cancel)
        .send()
        .await
        .unwrap();
    assert_eq!(query_rejected.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn profile_host_migration_retires_source_and_keeps_person_current() {
    let fixture = fixture().await;
    let now = now_unix();
    let profile = make_profile_reservation(&fixture, 0x41, 0x36, 0x79).await;
    let enrollment = activate_profile_enrollment(&fixture, &profile).await;
    let source_pcs = enrollment.person_control_state;

    let a1_seed = [0xa1u8; 32];
    let r1_seed = [0xb1u8; 32];
    let target_seed = [0x38u8; 32];
    let a1 = did_key_for_seed(&a1_seed);
    let r1 = did_key_for_seed(&r1_seed);
    let target_host = did_key_for_seed(&target_seed);
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x42; 32],
        1,
        None,
        now.saturating_sub(60),
        None,
    );
    let target_hkb_hash = target_hkb.binding_hash();
    let nonce = "89".repeat(32);
    let migration_body = chain_sdk::did_sdk::host_lifecycle::HostReservationBody {
        profile: "aimail.host-reservation/v1".into(),
        kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Migration,
        host_id: target_host.clone(),
        host_key_binding_hash: target_hkb_hash.clone(),
        person_id: profile.person_id.clone(),
        person_authority: a1.clone(),
        recovery_authority: r1.clone(),
        reservation_nonce: nonce.clone(),
        provider_id: None,
        provider_authorization: None,
        provider_authorization_digest: None,
        previous_epoch: Some(source_pcs.epoch),
        previous_state_digest: Some(source_pcs.state_digest.clone()),
    };
    let migration_reservation =
        chain_sdk::did_sdk::host_lifecycle::HostReservation::sign_migration(
            migration_body,
            target_hkb,
            &a1_seed,
            &r1_seed,
            &profile.r0_seed,
            &target_seed,
        )
        .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/host-reservations", fixture.base))
        .json(&migration_reservation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "migration reservation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let migration_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
            &proof,
            &[signer_did(0x11)],
            &nonce,
            &did_key_for_seed(&profile.r0_seed),
        )
        .unwrap();
    let bootstrap = migration_receipt.host_bootstrap_binding;
    let target_claim = migration_receipt.host_claim;
    let acceptance = chain_sdk::did_sdk::host_lifecycle::HostBootstrapAcceptance::for_binding(
        &bootstrap,
        profile.person_id.clone(),
        a1.clone(),
        r1.clone(),
        now_unix().max(bootstrap.issued_at),
        &target_seed,
    )
    .unwrap();
    let hia = chain_sdk::did_sdk::host_lifecycle::HostIdentityAnchorV3::for_acceptance(
        &acceptance,
        &bootstrap,
        &target_seed,
    )
    .unwrap();
    let transition_nonce = "8a".repeat(32);
    let transition_body = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2Body {
        person_id: profile.person_id.clone(),
        previous_epoch: source_pcs.epoch,
        previous_state_digest: source_pcs.state_digest.clone(),
        new_active_host: PersonActiveHost {
            host_id: target_host.clone(),
            host_key_binding_hash: target_hkb_hash,
            hia_id: target_claim.hia_id.clone(),
            person_authority: a1.clone(),
        },
        new_recovery_authority: r1.clone(),
        reservation_id: migration_reservation.reservation_id().unwrap(),
        host_identity_anchor_hash: hia.host_identity_anchor_hash().unwrap(),
        host_bootstrap_acceptance_hash: acceptance.host_bootstrap_acceptance_hash().unwrap(),
        nonce: transition_nonce.clone(),
        issued_at: now_unix(),
    };
    let transition = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2::sign(
        transition_body,
        hia,
        acceptance,
        &profile.r0_seed,
        &target_seed,
        &a1_seed,
        &r1_seed,
    )
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{}/migration-activation",
            fixture.base,
            migration_reservation.reservation_id().unwrap()
        ))
        .json(&transition)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "migration activation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let migration_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostMigrationActivationReceiptPayload::verify_proof(
            &proof,
            &[signer_did(0x11)],
            &transition_nonce,
        )
        .unwrap();
    assert_eq!(migration_receipt.person_control_state.epoch, 2);
    assert_eq!(
        migration_receipt.previous_host_claim.host_id,
        profile.host_id
    );
    let bundle: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "13".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let bundle = chain_sdk::did_sdk::host_lifecycle::HostCurrentnessBundle::verify_proof(
        &bundle,
        &[signer_did(0x11)],
        &"13".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(bundle.host_claim.host_id, target_host);
    assert_eq!(bundle.person_control_state.recovery_authority, r1);

    // A second migration must be allowed even though the first source HIA is now historically
    // Retired: only the current PCS Host's HIA governs source eligibility.
    let a2_seed = [0xa2u8; 32];
    let r2_seed = [0xb2u8; 32];
    let target2_seed = [0x39u8; 32];
    let a2 = did_key_for_seed(&a2_seed);
    let r2 = did_key_for_seed(&r2_seed);
    let target2_host = did_key_for_seed(&target2_seed);
    let target2_hkb = test_host_key_binding(
        &target2_seed,
        [0x43; 32],
        1,
        None,
        now.saturating_sub(60),
        None,
    );
    let target2_hkb_hash = target2_hkb.binding_hash();
    let nonce2 = "8b".repeat(32);
    let migration2_body = chain_sdk::did_sdk::host_lifecycle::HostReservationBody {
        profile: "aimail.host-reservation/v1".into(),
        kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Migration,
        host_id: target2_host.clone(),
        host_key_binding_hash: target2_hkb_hash.clone(),
        person_id: profile.person_id.clone(),
        person_authority: a2.clone(),
        recovery_authority: r2.clone(),
        reservation_nonce: nonce2.clone(),
        provider_id: None,
        provider_authorization: None,
        provider_authorization_digest: None,
        previous_epoch: Some(bundle.person_control_state.epoch),
        previous_state_digest: Some(bundle.person_control_state.state_digest.clone()),
    };
    let migration2_reservation =
        chain_sdk::did_sdk::host_lifecycle::HostReservation::sign_migration(
            migration2_body,
            target2_hkb,
            &a2_seed,
            &r2_seed,
            &r1_seed,
            &target2_seed,
        )
        .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/host-reservations", fixture.base))
        .json(&migration2_reservation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "second migration reservation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let migration2_receipt = chain_sdk::did_sdk::host_lifecycle::HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
        &proof,
        &[signer_did(0x11)],
        &nonce2,
        &r1,
    )
    .unwrap();
    let bootstrap2 = migration2_receipt.host_bootstrap_binding;
    let target2_claim = migration2_receipt.host_claim;
    let acceptance2 = chain_sdk::did_sdk::host_lifecycle::HostBootstrapAcceptance::for_binding(
        &bootstrap2,
        profile.person_id.clone(),
        a2.clone(),
        r2.clone(),
        now_unix().max(bootstrap2.issued_at),
        &target2_seed,
    )
    .unwrap();
    let hia2 = chain_sdk::did_sdk::host_lifecycle::HostIdentityAnchorV3::for_acceptance(
        &acceptance2,
        &bootstrap2,
        &target2_seed,
    )
    .unwrap();
    let transition2_nonce = "8c".repeat(32);
    let transition2_body = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2Body {
        person_id: profile.person_id.clone(),
        previous_epoch: bundle.person_control_state.epoch,
        previous_state_digest: bundle.person_control_state.state_digest.clone(),
        new_active_host: PersonActiveHost {
            host_id: target2_host.clone(),
            host_key_binding_hash: target2_hkb_hash,
            hia_id: target2_claim.hia_id.clone(),
            person_authority: a2.clone(),
        },
        new_recovery_authority: r2.clone(),
        reservation_id: migration2_reservation.reservation_id().unwrap(),
        host_identity_anchor_hash: hia2.host_identity_anchor_hash().unwrap(),
        host_bootstrap_acceptance_hash: acceptance2.host_bootstrap_acceptance_hash().unwrap(),
        nonce: transition2_nonce.clone(),
        issued_at: now_unix(),
    };
    let transition2 = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2::sign(
        transition2_body,
        hia2,
        acceptance2,
        &r1_seed,
        &target2_seed,
        &a2_seed,
        &r2_seed,
    )
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{}/migration-activation",
            fixture.base,
            migration2_reservation.reservation_id().unwrap()
        ))
        .json(&transition2)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "second migration activation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let migration2_receipt =
        chain_sdk::did_sdk::host_lifecycle::HostMigrationActivationReceiptPayload::verify_proof(
            &proof,
            &[signer_did(0x11)],
            &transition2_nonce,
        )
        .unwrap();
    assert_eq!(migration2_receipt.person_control_state.epoch, 3);
    assert_eq!(
        migration2_receipt.person_control_state.active_host.host_id,
        target2_host
    );
    let bundle2: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "14".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let bundle = chain_sdk::did_sdk::host_lifecycle::HostCurrentnessBundle::verify_proof(
        &bundle2,
        &[signer_did(0x11)],
        &"14".repeat(32),
        now_unix(),
    )
    .unwrap();

    // Deleting a twice-migrated Person preserves both historical source retirements and includes
    // all three Host identities and leaves in the deletion evidence.
    let deletion_nonce = "ac".repeat(16);
    let deletion_body = PersonDeletionBody {
        person_id: profile.person_id.clone(),
        previous_epoch: bundle.person_control_state.epoch,
        previous_state_digest: bundle.person_control_state.state_digest.clone(),
        nonce: deletion_nonce.clone(),
        issued_at: now,
    };
    let deletion = PersonDeletion::sign(deletion_body, &target2_seed, &r2_seed).unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/person-control-states/{}/deletions",
            fixture.base, profile.person_id
        ))
        .json(&deletion)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "deletion after migration failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let result = chain_sdk::did_sdk::host_lifecycle::HostDeletionResultPayload::verify_proof_with_current_recovery_authority(
        &proof,
        &[signer_did(0x11)],
        &deletion_nonce,
        &r2,
    )
    .unwrap();
    assert_eq!(result.retired_host_claims.len(), 3);
    assert_eq!(result.host_retirement_attestations.len(), 3);
}

#[tokio::test]
async fn profile_host_legacy_currentness_and_hia_management_are_refused() {
    let fixture = fixture().await;
    let profile = make_profile_reservation(&fixture, 0x45, 0x39, 0x7b).await;
    activate_profile_enrollment(&fixture, &profile).await;

    let old_pcs = reqwest::get(format!(
        "{}/person-control-states/{}?nonce={}",
        fixture.base,
        profile.person_id,
        "47".repeat(32)
    ))
    .await
    .unwrap();
    assert_eq!(old_pcs.status(), StatusCode::GONE);
    assert_eq!(
        old_pcs.json::<Value>().await.unwrap()["code"],
        "LEGACY_CURRENTNESS_READ_RETIRED"
    );
    let identity_status = reqwest::get(format!(
        "{}/hosts/{}/identity-status?nonce={}",
        fixture.base,
        profile.host_id,
        "48".repeat(32)
    ))
    .await
    .unwrap();
    assert_eq!(identity_status.status(), StatusCode::GONE);
    let old_registration = reqwest::Client::new()
        .post(format!(
            "{}/person-control-states?nonce={}",
            fixture.base,
            "49".repeat(32)
        ))
        .json(&profile.activation)
        .send()
        .await
        .unwrap();
    assert_eq!(old_registration.status(), StatusCode::GONE);
    assert_eq!(
        old_registration.json::<Value>().await.unwrap()["code"],
        "LEGACY_PCS_REGISTRATION_RETIRED"
    );
    let anchor_id = profile.activation.host_identity_anchor.anchor_id.clone();
    let attested = reqwest::get(format!(
        "{}/anchors/{}/attested?nonce={}",
        fixture.base,
        anchor_id,
        "4a".repeat(32)
    ))
    .await
    .unwrap();
    assert_eq!(attested.status(), StatusCode::CONFLICT);
    let legacy_hia = post(
        &fixture,
        &fixture.issuer,
        "register_host_identity_anchor",
        "/host-identity-anchors",
        serde_json::to_value(&profile.activation.host_identity_anchor).unwrap(),
    )
    .await;
    assert_eq!(legacy_hia.status(), StatusCode::CONFLICT);
    let renew = post(
        &fixture,
        &fixture.issuer,
        "renew_anchor",
        &format!("/anchors/{anchor_id}/renew"),
        json!({"valid_until": now_unix() + 60}),
    )
    .await;
    assert_eq!(renew.status(), StatusCode::GONE);

    // A raw HIA v3 object and a generic HostIdentityAnchor create body for a claimed Host both
    // reach the transition-level Profile guard and return the stable 409, not a parse 400.
    let raw_hia = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        serde_json::to_value(&profile.activation.host_identity_anchor).unwrap(),
    )
    .await;
    assert_eq!(raw_hia.status(), StatusCode::CONFLICT);
    assert_eq!(
        raw_hia.json::<Value>().await.unwrap()["code"],
        "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN"
    );
    let claimed_hia_body = json!({
        "anchor_type": {"kind": "HostIdentityAnchor"},
        "payload_hash": "blake2b:aa",
        "valid_until": 0,
        "subject": {"kind": "Host", "value": profile.host_id}
    });
    let claimed_hia = post(
        &fixture,
        &fixture.issuer,
        "create_anchor",
        "/anchors",
        claimed_hia_body,
    )
    .await;
    assert_eq!(claimed_hia.status(), StatusCode::CONFLICT);
    assert_eq!(
        claimed_hia.json::<Value>().await.unwrap()["code"],
        "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN"
    );
}

#[tokio::test]
async fn profile_host_migration_cancel_preserves_person_and_retires_target_keys() {
    let fixture = fixture().await;
    let now = now_unix();
    let profile = make_profile_reservation(&fixture, 0x47, 0x3a, 0x7c).await;
    let enrollment = activate_profile_enrollment(&fixture, &profile).await;
    let source_pcs = enrollment.person_control_state;
    let a1_seed = [0xa2u8; 32];
    let r1_seed = [0xb2u8; 32];
    let target_seed = [0x3bu8; 32];
    let a1 = did_key_for_seed(&a1_seed);
    let r1 = did_key_for_seed(&r1_seed);
    let target_host = did_key_for_seed(&target_seed);
    let target_hkb = test_host_key_binding(
        &target_seed,
        [0x44; 32],
        1,
        None,
        now.saturating_sub(60),
        None,
    );
    let target_hkb_hash = target_hkb.binding_hash();
    let nonce = "8b".repeat(32);
    let migration_body = chain_sdk::did_sdk::host_lifecycle::HostReservationBody {
        profile: "aimail.host-reservation/v1".into(),
        kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Migration,
        host_id: target_host.clone(),
        host_key_binding_hash: target_hkb_hash.clone(),
        person_id: profile.person_id.clone(),
        person_authority: a1.clone(),
        recovery_authority: r1.clone(),
        reservation_nonce: nonce.clone(),
        provider_id: None,
        provider_authorization: None,
        provider_authorization_digest: None,
        previous_epoch: Some(source_pcs.epoch),
        previous_state_digest: Some(source_pcs.state_digest.clone()),
    };
    let reservation = chain_sdk::did_sdk::host_lifecycle::HostReservation::sign_migration(
        migration_body,
        target_hkb,
        &a1_seed,
        &r1_seed,
        &profile.r0_seed,
        &target_seed,
    )
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!("{}/host-reservations", fixture.base))
        .json(&reservation)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "migration reservation failed: {text}"
    );
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let migration_receipt = chain_sdk::did_sdk::host_lifecycle::HostReservationReceiptPayload::verify_proof_with_current_recovery_authority(
        &proof,
        &[signer_did(0x11)],
        &nonce,
        &did_key_for_seed(&profile.r0_seed),
    )
    .unwrap();
    let bootstrap = migration_receipt.host_bootstrap_binding;
    let target_claim = migration_receipt.host_claim;
    let acceptance = chain_sdk::did_sdk::host_lifecycle::HostBootstrapAcceptance::for_binding(
        &bootstrap,
        profile.person_id.clone(),
        a1.clone(),
        r1.clone(),
        now_unix().max(bootstrap.issued_at),
        &target_seed,
    )
    .unwrap();
    let hia = chain_sdk::did_sdk::host_lifecycle::HostIdentityAnchorV3::for_acceptance(
        &acceptance,
        &bootstrap,
        &target_seed,
    )
    .unwrap();
    let transition_nonce = "8b".repeat(32);
    let transition_body = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2Body {
        person_id: profile.person_id.clone(),
        previous_epoch: source_pcs.epoch,
        previous_state_digest: source_pcs.state_digest.clone(),
        new_active_host: PersonActiveHost {
            host_id: target_host.clone(),
            host_key_binding_hash: target_hkb_hash.clone(),
            hia_id: target_claim.hia_id.clone(),
            person_authority: a1.clone(),
        },
        new_recovery_authority: r1.clone(),
        reservation_id: reservation.reservation_id().unwrap(),
        host_identity_anchor_hash: hia.host_identity_anchor_hash().unwrap(),
        host_bootstrap_acceptance_hash: acceptance.host_bootstrap_acceptance_hash().unwrap(),
        nonce: transition_nonce.clone(),
        issued_at: now_unix(),
    };
    let transition = chain_sdk::did_sdk::host_lifecycle::RecoveryTransitionV2::sign(
        transition_body,
        hia,
        acceptance,
        &profile.r0_seed,
        &target_seed,
        &a1_seed,
        &r1_seed,
    )
    .unwrap();
    let cancel_nonce = "8c".repeat(32);
    let cancel = chain_sdk::did_sdk::host_lifecycle::HostReservationCancel {
        profile: "aimail.host-reservation-cancel/v1".into(),
        reservation_id: reservation.reservation_id().unwrap(),
        reserved_hia_id: reservation.reserved_hia_id().unwrap(),
        reservation_kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Migration,
        host_id: target_host.clone(),
        host_key_binding_hash: target_hkb_hash,
        person_id: profile.person_id.clone(),
        previous_epoch: Some(source_pcs.epoch),
        previous_state_digest: Some(source_pcs.state_digest.clone()),
        nonce: cancel_nonce.clone(),
        issued_at: now,
        signature: String::new(),
    }
    .sign(&profile.r0_seed)
    .unwrap();
    let response = reqwest::Client::new()
        .post(format!(
            "{}/host-reservations/{}/cancel",
            fixture.base,
            reservation.reservation_id().unwrap()
        ))
        .json(&cancel)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "migration cancel failed: {text}");
    let proof: chain_sdk::did_sdk::host_lifecycle::HostProof = serde_json::from_str(&text).unwrap();
    let receipt = chain_sdk::did_sdk::host_lifecycle::HostReservationCancelReceiptPayload::verify_proof_with_current_recovery_authority(
        &proof,
        &[signer_did(0x11)],
        &cancel_nonce,
        &did_key_for_seed(&profile.r0_seed),
    )
    .unwrap();
    assert!(receipt.person_tombstone.is_none());
    let bundle: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/person-control-states/{}/host-currentness?nonce={}",
        fixture.base,
        profile.person_id,
        "8d".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let bundle = chain_sdk::did_sdk::host_lifecycle::HostCurrentnessBundle::verify_proof(
        &bundle,
        &[signer_did(0x11)],
        &"8d".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(bundle.person_control_state.epoch, 1);
    assert_eq!(
        bundle.person_control_state.active_host.host_id,
        profile.host_id
    );
    for key in [a1, r1] {
        let registry: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
            "{}/authority-key-bindings/{key}?nonce={}",
            fixture.base,
            "8e".repeat(32)
        ))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        let status = chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBindingStatus::verify_proof(
            &registry,
            &[signer_did(0x11)],
            &"8e".repeat(32),
            now_unix(),
        )
        .unwrap();
        assert!(status.binding.unwrap().retired_at.is_some());
    }
    let lifecycle: chain_sdk::did_sdk::host_lifecycle::HostProof = reqwest::get(format!(
        "{}/hosts/{target_host}/lifecycle-status?nonce={}",
        fixture.base,
        "8f".repeat(32)
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let lifecycle = chain_sdk::did_sdk::host_lifecycle::HostLifecycleStatus::verify_proof(
        &lifecycle,
        &[signer_did(0x11)],
        &"8f".repeat(32),
        now_unix(),
    )
    .unwrap();
    assert_eq!(
        lifecycle.host_claim_state,
        chain_sdk::did_sdk::host_lifecycle::HostClaimState::Retired
    );

    let activation_url = format!(
        "{}/host-reservations/{}/migration-activation",
        fixture.base,
        reservation.reservation_id().unwrap()
    );
    let retired_attempt = reqwest::Client::new()
        .post(&activation_url)
        .json(&transition)
        .send()
        .await
        .unwrap();
    assert_eq!(retired_attempt.status(), StatusCode::GONE);
    assert_eq!(
        retired_attempt.json::<Value>().await.unwrap()["code"],
        "HOST_CLAIM_RETIRED"
    );

    let deletion_nonce = "91".repeat(16);
    let deletion = PersonDeletion::sign(
        PersonDeletionBody {
            person_id: profile.person_id.clone(),
            previous_epoch: source_pcs.epoch,
            previous_state_digest: source_pcs.state_digest.clone(),
            nonce: deletion_nonce,
            issued_at: now,
        },
        &profile.host_seed,
        &profile.r0_seed,
    )
    .unwrap();
    let deleted = reqwest::Client::new()
        .post(format!(
            "{}/person-control-states/{}/deletions",
            fixture.base, profile.person_id
        ))
        .json(&deletion)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let tombstoned_attempt = reqwest::Client::new()
        .post(&activation_url)
        .json(&transition)
        .send()
        .await
        .unwrap();
    assert_eq!(tombstoned_attempt.status(), StatusCode::GONE);
    assert_eq!(
        tombstoned_attempt.json::<Value>().await.unwrap()["code"],
        "PERSON_TOMBSTONED"
    );
}

fn enrollment_reservation_with_provider_fields(
    provider_id: &str,
    provider_seed: &[u8; 32],
    provider_service_id: &str,
    verification_method: &str,
    person_byte: u8,
    host_byte: u8,
    nonce_byte: u8,
) -> chain_sdk::did_sdk::host_lifecycle::HostReservation {
    let now = now_unix();
    let a0_seed = [0xa7u8; 32];
    let r0_seed = [0xb7u8; 32];
    let host_seed = [host_byte; 32];
    let a0 = did_key_for_seed(&a0_seed);
    let r0 = did_key_for_seed(&r0_seed);
    let host_id = did_key_for_seed(&host_seed);
    let person_id = format!("person:{}", format!("{person_byte:02x}").repeat(16));
    let reserve_nonce = format!("{nonce_byte:02x}").repeat(32);
    let hkb = test_host_key_binding(
        &host_seed,
        [0x45; 32],
        1,
        None,
        now.saturating_sub(60),
        None,
    );
    let hkb_hash = hkb.binding_hash();
    let authorization = chain_sdk::did_sdk::host_lifecycle::ProviderReservationAuthorization {
        profile: "aimail.provider-reservation-authorization/v1".into(),
        provider_id: provider_id.to_string(),
        provider_service_id: provider_service_id.to_string(),
        verification_method: verification_method.to_string(),
        reservation_nonce: reserve_nonce.clone(),
        person_id: person_id.clone(),
        person_authority: a0.clone(),
        recovery_authority: r0.clone(),
        host_id,
        host_key_binding_hash: hkb_hash.clone(),
        issued_at: now,
        expires_at: now + 600,
        provider_signature: String::new(),
    }
    .sign(provider_seed)
    .unwrap();
    let authorization_digest = authorization.provider_authorization_digest().unwrap();
    let body = chain_sdk::did_sdk::host_lifecycle::HostReservationBody {
        profile: "aimail.host-reservation/v1".into(),
        kind: chain_sdk::did_sdk::host_lifecycle::ReservationKind::Enrollment,
        host_id: did_key_for_seed(&host_seed),
        host_key_binding_hash: hkb_hash,
        person_id,
        person_authority: a0,
        recovery_authority: r0,
        reservation_nonce: reserve_nonce,
        provider_id: Some(provider_id.to_string()),
        provider_authorization: Some(authorization),
        provider_authorization_digest: Some(authorization_digest),
        previous_epoch: None,
        previous_state_digest: None,
    };
    chain_sdk::did_sdk::host_lifecycle::HostReservation::sign_enrollment(
        body, hkb, &a0_seed, &r0_seed, &host_seed,
    )
    .unwrap()
}

#[tokio::test]
async fn enrollment_reservation_rejects_provider_service_and_method_mismatch() {
    let fixture = fixture().await;
    let profile = make_profile_reservation(&fixture, 0x51, 0x46, 0x94).await;
    let method = format!("{}#person-issuer", profile.provider_id);
    let cases = [
        (
            profile.provider_id.as_str(),
            "did:web:other-provider.example.com",
            method.as_str(),
        ),
        (
            profile.provider_id.as_str(),
            profile.provider_id.as_str(),
            "did:web:profile-provider.example.com#wrong-issuer",
        ),
    ];
    for (index, (provider_id, service_id, verification_method)) in cases.into_iter().enumerate() {
        let reservation = enrollment_reservation_with_provider_fields(
            provider_id,
            &profile.provider_seed,
            service_id,
            verification_method,
            0x52 + index as u8,
            0x47 + index as u8,
            0x95 + index as u8,
        );
        let response = reqwest::Client::new()
            .post(format!("{}/host-reservations", fixture.base))
            .json(&reservation)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "INVALID_PROVIDER_AUTHORIZATION");
    }
}

#[tokio::test]
async fn snapshot_v4_envelope_floor_and_audit_regressions() {
    let fixture = fixture().await;
    register_anchor_type(&fixture, "IssuedVc").await;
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
    assert_eq!(snapshot["manifest"]["version"], "chain-owner-snapshot/4");
    assert!(!snapshot["audit"].as_array().unwrap().is_empty());

    // A realistic old v3 snapshot lacks the v4 floor and must still map to the version code.
    let legacy_v3 = json!({
        "manifest": {
            "version": "chain-owner-snapshot/3",
            "exported_at": snapshot["manifest"]["exported_at"],
            "state_hash": snapshot["manifest"]["state_hash"],
            "audit_head": snapshot["manifest"]["audit_head"],
            "audit_id": snapshot["manifest"]["audit_id"]
        },
        "state": {},
        "audit": [],
        "signer": snapshot["signer"],
        "signature": snapshot["signature"]
    });
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&legacy_v3)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "UNSUPPORTED_SNAPSHOT_VERSION"
    );

    let mut missing_floor = snapshot.clone();
    missing_floor
        .as_object_mut()
        .unwrap()
        .remove("authority_floor");
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&missing_floor)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "AUTHORITY_FLOOR_INCOMPLETE"
    );

    let mut partial_floor = snapshot.clone();
    partial_floor["authority_floor"]
        .as_object_mut()
        .unwrap()
        .remove("host_claims");
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&partial_floor)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "AUTHORITY_FLOOR_INCOMPLETE"
    );

    let mut omitted_audit = snapshot.clone();
    omitted_audit["audit"] = json!([]);
    let response = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&omitted_audit)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        response.json::<Value>().await.unwrap()["code"],
        "INVALID_SNAPSHOT_STATE"
    );

    let accepted = client
        .post(format!("{}/restore", fixture.base))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
}
