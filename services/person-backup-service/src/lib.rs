//! Independent Person Backup Service.
//!
//! This opaque-ciphertext storage service exposes the did-sdk `backup_v2`
//! collection/catalog/object API: signed catalogs, per-host identity
//! snapshots, and dated private blocks. It has its own binary, TOML config
//! and SQLite store; it never reads chain-owner State/anchors and never
//! decrypts backup content. Every write additionally requires an online
//! current-Host check against chain-owner; reads remain capability-only.

mod backup_v2;
mod config;
mod error;
mod host_check;
mod rate_limit;
mod request_auth;

pub use config::{
    ChainOwnerSection, LimitsSection, PersonBackupConfig, ServiceSection, StorageSection,
};
pub use error::BackupError;
pub use host_check::{HOST_OPERATION_HEADER, MAX_HOST_OPERATION_HEADER_LEN};
pub use request_auth::REQUEST_SIGNATURE_DOMAIN;

use std::path::Path as FilePath;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::DefaultBodyLimit;
use axum::http::{StatusCode, Uri};
use axum::routing::get;
use axum::{Json, Router};
use did_sdk::backup_v2::{PERSON_BACKUP_CATALOG_PROFILE, PERSON_BACKUP_OBJECT_PROFILE};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use rate_limit::V2RateLimiter;
use request_auth::RequestAuth;

// Shared replay ledger. Collection data lives in the tables created by backup_v2::initialize_schema.
const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS used_request_nonces (
    signer TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (signer, nonce)
);
"#;

struct BackupState {
    config: PersonBackupConfig,
    db: Mutex<Connection>,
    v2_rate_limiter: V2RateLimiter,
    host_operation_verifier: Option<host_check::HostVerifier>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn db_error(error: rusqlite::Error) -> BackupError {
    BackupError::internal(format!("backup store error: {error}"))
}

fn request_target(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| uri.path().to_string())
}

/// Validate the derived 43-character unpadded base64url collection handle.
fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
    let valid = backup_id.len() == 43
        && did_sdk::keyvault_core::sd::canonical_base64url_decode(backup_id)
            .is_ok_and(|bytes| bytes.len() == 32);
    if !valid {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_id",
            "backup_id must be the 43-character unpadded base64url collection handle",
        ));
    }
    Ok(())
}

fn build_state(config: PersonBackupConfig) -> Result<Arc<BackupState>, BackupError> {
    config.validate().map_err(|message| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_configuration",
            message,
        )
    })?;
    let path = config.storage.path.clone();
    if path != ":memory:" {
        if let Some(parent) = FilePath::new(&path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                BackupError::internal(format!("create backup data directory: {error}"))
            })?;
        }
    }
    let conn = Connection::open(&path)
        .map_err(|error| BackupError::internal(format!("open backup store: {error}")))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(db_error)?;
    conn.execute_batch(SCHEMA).map_err(db_error)?;
    backup_v2::initialize_schema(&conn)?;
    let v2_rate_limiter = V2RateLimiter::new(config.service.rate_limit_v2_max_signers);
    let host_operation_verifier = host_check::HostVerifier::from_config(&config.chain_owner)?;
    Ok(Arc::new(BackupState {
        config,
        db: Mutex::new(conn),
        v2_rate_limiter,
        host_operation_verifier,
    }))
}

/// Build the HTTP router backed by config's service-owned SQLite store.
///
/// This is used by the binary and by tests. It does not check the
/// `service.enabled` flag; the executable checks that feature flag before it
/// binds a listener.
pub fn build_router_from_config(config: PersonBackupConfig) -> Result<Router, BackupError> {
    let state = build_state(config)?;
    let body_limit = usize::try_from(state.config.body_limit()).unwrap_or(usize::MAX);
    Ok(Router::new()
        .route("/health", get(health))
        .merge(backup_v2::router())
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state))
}

/// Run the independent service until cancelled.
///
/// The feature flag `[service].enabled` must be true. The service defaults to
/// disabled in [`PersonBackupConfig::default`].
pub async fn serve(config: PersonBackupConfig) -> Result<(), BackupError> {
    if !config.service.enabled {
        return Err(BackupError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_disabled",
            "person backup service is disabled; set service.enabled=true",
        ));
    }
    config.validate().map_err(|message| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_configuration",
            message,
        )
    })?;
    let listen = config.service.listen.clone();
    let app = build_router_from_config(config)?;
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|error| BackupError::internal(format!("bind {listen}: {error}")))?;
    eprintln!("person-backup-service listening on http://{listen}");
    axum::serve(listener, app)
        .await
        .map_err(|error| BackupError::internal(format!("serve: {error}")))
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "person-backup-service",
        "profile": PERSON_BACKUP_CATALOG_PROFILE,
        "object_profile": PERSON_BACKUP_OBJECT_PROFILE,
    }))
}

fn consume_nonce(
    tx: &Transaction<'_>,
    auth: &RequestAuth,
    now: u64,
    skew_secs: u64,
) -> Result<(), BackupError> {
    tx.execute(
        "DELETE FROM used_request_nonces WHERE expires_at < ?1",
        params![now as i64],
    )
    .map_err(db_error)?;
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM used_request_nonces WHERE signer = ?1 AND nonce = ?2",
            params![&auth.signer, &auth.nonce],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    if exists.is_some() {
        return Err(BackupError::new(
            StatusCode::CONFLICT,
            "request_replay",
            "request nonce was already used by this signer",
        ));
    }
    tx.execute(
        "INSERT INTO used_request_nonces (signer, nonce, expires_at) VALUES (?1, ?2, ?3)",
        params![
            &auth.signer,
            &auth.nonce,
            auth.timestamp.saturating_add(skew_secs) as i64
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::config::{ChainOwnerSection, LimitsSection, ServiceSection, StorageSection};
    use crate::host_check::HOST_OPERATION_HEADER;
    use crate::request_auth::{
        NONCE_HEADER, SIGNATURE_HEADER, SIGNER_HEADER, TIMESTAMP_HEADER, body_sha256_hex,
        request_signing_text,
    };
    use axum::body::{Body, Bytes};
    use axum::extract::State;
    use axum::http::{HeaderValue, Request, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use did_sdk::backup::{BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE};
    use did_sdk::backup_v2::BackupCatalog;
    use did_sdk::keyvault_core::sd::base64url_encode;
    use did_sdk::person_control::{
        AttestedHostOperationVerification, HOST_OPERATION_MAX_AGE_SECS,
        HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN, HostOperation, HostOperationBody,
        HostOperationVerification, InitialRegistrationBody, PersonActiveHost, PersonControlState,
    };
    use did_sdk::{
        AnchorProof, CATALOG_SALT_BYTES, CanonicalNickname, CollectionKeyMaterial,
        ExistingPassphrase, KUnlock, NewProfilePassphrase, PassphraseContext,
    };
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;
    use tempfile::{TempDir, tempdir};
    use tokio::sync::oneshot;
    use tower::ServiceExt as _;

    static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

    #[derive(Clone)]
    struct TestSigner {
        seed: [u8; 32],
        did: String,
    }

    impl TestSigner {
        fn new(label: &str) -> Self {
            let seed: [u8; 32] =
                Sha256::digest(format!("person-backup-test-{label}").as_bytes()).into();
            let public = did_sdk::crypto::ed25519::public_key_from_seed(&seed);
            let did = did_sdk::crypto::encode_did_key(&public);
            Self { seed, did }
        }

        fn sign(&self, input: &[u8]) -> Vec<u8> {
            did_sdk::crypto::ed25519::sign_with_seed(&self.seed, input)
        }
    }

    trait RequestSigner {
        fn signer_did(&self) -> &str;
        fn signer_signature(&self, message: &[u8]) -> Vec<u8>;
    }

    impl RequestSigner for TestSigner {
        fn signer_did(&self) -> &str {
            &self.did
        }

        fn signer_signature(&self, message: &[u8]) -> Vec<u8> {
            self.sign(message)
        }
    }

    impl RequestSigner for CollectionKeyMaterial {
        fn signer_did(&self) -> &str {
            self.access_authority()
        }

        fn signer_signature(&self, message: &[u8]) -> Vec<u8> {
            self.sign_access_request(message).to_vec()
        }
    }

    struct TestApp {
        router: Router,
        _dir: TempDir,
        path: PathBuf,
        mock: Arc<MockChainOwner>,
    }

    const TEST_PASSPHRASE: &str = "V7!kQ2@mR9#xW4$zB8%pL5^tJ3&cF6*";
    const TEST_CATALOG_SALT: [u8; CATALOG_SALT_BYTES] = [0x5a; CATALOG_SALT_BYTES];

    static TEST_MATERIAL: OnceLock<CollectionKeyMaterial> = OnceLock::new();

    fn test_material() -> &'static CollectionKeyMaterial {
        TEST_MATERIAL.get_or_init(|| {
            let nickname = CanonicalNickname::parse("backup-test-person").unwrap();
            let context = PassphraseContext::new(nickname.clone());
            let new_passphrase = NewProfilePassphrase::new(TEST_PASSPHRASE, &context).unwrap();
            let unlock = KUnlock::generate().unwrap();
            let material = CollectionKeyMaterial::derive(
                &nickname,
                &new_passphrase,
                &unlock,
                &TEST_CATALOG_SALT,
            )
            .unwrap();
            let existing = ExistingPassphrase::new(TEST_PASSPHRASE.as_bytes());
            let reopened = CollectionKeyMaterial::derive_existing(
                &nickname,
                &existing,
                &unlock,
                &TEST_CATALOG_SALT,
            )
            .unwrap();
            assert_eq!(material.backup_set_id(), reopened.backup_set_id());
            assert_eq!(material.access_authority(), reopened.access_authority());
            assert_eq!(material.root_key(), reopened.root_key());
            material
        })
    }

    fn test_backup_set_id() -> &'static str {
        test_material().backup_set_id()
    }

    fn other_backup_set_id() -> String {
        base64url_encode(&[0x77u8; 32])
    }

    fn test_trust_signer() -> TestSigner {
        TestSigner::new("chain-owner-attestation-root")
    }

    struct TestHost {
        signer: TestSigner,
        person_id: String,
    }

    static TEST_HOST: OnceLock<TestHost> = OnceLock::new();

    fn test_host() -> &'static TestHost {
        TEST_HOST.get_or_init(|| TestHost {
            signer: TestSigner::new("current-host"),
            person_id: v2_person_id().to_string(),
        })
    }

    fn nonce() -> String {
        let serial = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let digest = Sha256::digest(format!("person-backup-nonce-{serial}").as_bytes());
        hex::encode(&digest[..16])
    }

    fn backup_set_id_from_target(target: &str) -> &str {
        if let Some(rest) = target.strip_prefix("/person-backups/") {
            let id = rest.split('/').next().unwrap_or_default();
            if !id.is_empty() {
                return id;
            }
        }
        test_backup_set_id()
    }

    fn owner_and_recovery() -> (TestSigner, TestSigner) {
        (TestSigner::new("owner"), TestSigner::new("recovery"))
    }

    #[allow(clippy::too_many_arguments)]
    fn host_operation(
        host: &TestSigner,
        person_id: &str,
        backup_set_id: &str,
        method: &str,
        target: &str,
        body: &[u8],
        nonce: &str,
        issued_at: u64,
    ) -> HostOperation {
        let request_digest =
            did_sdk::person_control::host_operation_request_digest(method, target, body).unwrap();
        HostOperation::sign(
            HostOperationBody {
                person_id: person_id.to_string(),
                backup_set_id: backup_set_id.to_string(),
                method: method.to_string(),
                target: target.to_string(),
                request_digest,
                nonce: nonce.to_string(),
                issued_at,
            },
            &host.seed,
        )
        .unwrap()
    }

    fn encode_host_operation(operation: &HostOperation) -> String {
        base64url_encode(&serde_json::to_vec(operation).unwrap())
    }

    fn signed_request_with_operation<S: RequestSigner + ?Sized>(
        method: &str,
        target: &str,
        signer: &S,
        body: Vec<u8>,
        timestamp: u64,
        nonce: &str,
        operation: Option<&HostOperation>,
    ) -> Request<Body> {
        let signer_did = signer.signer_did();
        let text = request_signing_text(
            method,
            target,
            signer_did,
            timestamp,
            nonce,
            &body_sha256_hex(&body),
        );
        let signature = hex::encode(signer.signer_signature(text.as_bytes()));
        let mut builder = Request::builder()
            .method(method)
            .uri(target)
            .header(SIGNER_HEADER, signer_did)
            .header(TIMESTAMP_HEADER, timestamp.to_string())
            .header(NONCE_HEADER, nonce)
            .header(SIGNATURE_HEADER, signature)
            .header("content-type", "application/json");
        if let Some(operation) = operation {
            builder = builder.header(HOST_OPERATION_HEADER, encode_host_operation(operation));
        }
        builder.body(Body::from(body)).unwrap()
    }

    /// Signed HTTP request. Writes automatically carry a valid HostOperation
    /// signed by the test current Host for the request's collection/person.
    fn signed_request<S: RequestSigner + ?Sized>(
        method: &str,
        target: &str,
        signer: &S,
        body: Vec<u8>,
        timestamp: u64,
        nonce: &str,
    ) -> Request<Body> {
        let operation = if matches!(method, "PUT" | "POST") {
            Some(host_operation(
                &test_host().signer,
                &test_host().person_id,
                backup_set_id_from_target(target),
                method,
                target,
                &body,
                nonce,
                timestamp,
            ))
        } else {
            None
        };
        signed_request_with_operation(
            method,
            target,
            signer,
            body,
            timestamp,
            nonce,
            operation.as_ref(),
        )
    }

    fn signed_request_without_host_operation<S: RequestSigner + ?Sized>(
        method: &str,
        target: &str,
        signer: &S,
        body: Vec<u8>,
        timestamp: u64,
        nonce: &str,
    ) -> Request<Body> {
        signed_request_with_operation(method, target, signer, body, timestamp, nonce, None)
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let (status, _, value) = send_with_headers(app, request).await;
        (status, value)
    }

    async fn send_with_headers(
        app: &Router,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    fn v2_person_id() -> did_sdk::PersonId {
        did_sdk::PersonId::parse("person:0123456789abcdef0123456789abcdef").unwrap()
    }

    fn empty_store_snapshot() -> BackupStoreSnapshot {
        BackupStoreSnapshot {
            profile: PERSON_BACKUP_STORE_SNAPSHOT_PROFILE.into(),
            keyvault: Vec::new(),
            credentials: Vec::new(),
            documents: Vec::new(),
            did_documents: Vec::new(),
            local_dids: Vec::new(),
            did_records: Vec::new(),
            active_identity: None,
        }
    }

    fn sign_v2_catalog(mut catalog: BackupCatalog, signer: &TestSigner) -> BackupCatalog {
        let input = catalog.owner_signing_input().unwrap();
        catalog.seal(&signer.did, &signer.sign(&input)).unwrap();
        catalog
    }

    fn new_v2_catalog(owner: &TestSigner, recovery: Option<&TestSigner>) -> BackupCatalog {
        let fallback_recovery = TestSigner::new("default-recovery");
        let recovery = recovery.unwrap_or(&fallback_recovery);
        let unsigned = BackupCatalog::build(
            test_material(),
            TEST_CATALOG_SALT,
            v2_person_id(),
            owner.did.clone(),
            recovery.did.clone(),
            V2_CREATED_AT,
        )
        .unwrap();
        sign_v2_catalog(unsigned, owner)
    }

    fn put_v2_catalog_request(catalog: &BackupCatalog, signer: &TestSigner) -> Request<Body> {
        let target = format!(
            "/person-backups/{}/catalog/{}",
            catalog.backup_set_id, catalog.catalog_revision
        );
        let body = serde_json::to_vec(catalog).unwrap();
        signed_request("PUT", &target, signer, body, now_unix(), &nonce())
    }

    const V2_CREATED_AT: &str = "2026-12-30T00:00:00Z";

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum MockBehavior {
        Valid,
        Reject401,
        Reject500,
        UntrustedSigner,
        StaleProof,
        AttestWithoutHostCheck,
        MismatchedResult,
        Timeout,
        InvalidJson,
    }

    #[derive(Clone)]
    struct MockState {
        behavior: MockBehavior,
        persons: Arc<HashMap<String, PersonControlState>>,
        trust_seed: [u8; 32],
        trust_did: String,
        hits: Arc<AtomicUsize>,
    }

    fn person_control_state(person_id: &str, host_id: &str) -> PersonControlState {
        let nickname = CanonicalNickname::parse("backup-test-person").unwrap();
        let person_authority = TestSigner::new("person-authority").did;
        let recovery_authority = TestSigner::new("person-recovery-authority").did;
        PersonControlState::initial(&InitialRegistrationBody {
            provider_id: "provider:test".into(),
            person_id: person_id.to_string(),
            canonical_nickname: nickname.as_str().to_string(),
            active_host: PersonActiveHost {
                host_id: host_id.to_string(),
                host_key_binding_hash: format!("blake2b:{}", "11".repeat(32)),
                hia_id: "hia-test-current".into(),
                person_authority,
            },
            recovery_authority,
        })
        .unwrap()
    }

    fn default_mock_persons() -> HashMap<String, PersonControlState> {
        let mut persons = HashMap::new();
        persons.insert(
            v2_person_id().to_string(),
            person_control_state(v2_person_id().as_str(), &test_host().signer.did),
        );
        persons
    }

    fn other_person_id() -> String {
        "person:fedcba9876543210fedcba9876543210".into()
    }

    fn attest_verification(
        signer: &TestSigner,
        verification: &HostOperationVerification,
        nonce: &str,
        attested_at: u64,
    ) -> AttestedHostOperationVerification {
        let verification_json = serde_json::to_string(verification).unwrap();
        let input = format!(
            "{HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN}\n{nonce}\n{attested_at}\n{verification_json}"
        );
        let signature = signer.sign(input.as_bytes());
        AttestedHostOperationVerification {
            verification_json,
            proof: AnchorProof {
                version: 1,
                nonce: nonce.to_string(),
                attested_at,
                signer: signer.did.clone(),
                signature: hex::encode(signature),
            },
        }
    }

    async fn mock_verify(State(state): State<MockState>, body: Bytes) -> Response {
        state.hits.fetch_add(1, Ordering::SeqCst);
        match state.behavior {
            MockBehavior::Reject401 => {
                return (StatusCode::UNAUTHORIZED, "rejected").into_response();
            }
            MockBehavior::Reject500 => {
                return (StatusCode::INTERNAL_SERVER_ERROR, "failed").into_response();
            }
            MockBehavior::InvalidJson => {
                return (StatusCode::OK, "not json").into_response();
            }
            MockBehavior::Timeout => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            _ => {}
        }
        let Ok(operation) = serde_json::from_slice::<HostOperation>(&body) else {
            return (StatusCode::BAD_REQUEST, "invalid operation").into_response();
        };
        let now = now_unix();
        let Some(person) = state.persons.get(&operation.body.person_id) else {
            return (StatusCode::NOT_FOUND, "no person control state").into_response();
        };
        if state.behavior != MockBehavior::AttestWithoutHostCheck
            && let Err(error) = operation.verify_for_state(person, now)
        {
            return (StatusCode::FORBIDDEN, error.to_string()).into_response();
        }
        let Ok(mut verification) = HostOperationVerification::issue(&operation.body, person) else {
            return (StatusCode::UNPROCESSABLE_ENTITY, "issue failed").into_response();
        };
        if state.behavior == MockBehavior::MismatchedResult {
            verification.nonce = nonce();
        }
        let signer = if state.behavior == MockBehavior::UntrustedSigner {
            TestSigner::new("untrusted-chain-owner")
        } else {
            TestSigner {
                seed: state.trust_seed,
                did: state.trust_did.clone(),
            }
        };
        let attested_at = if state.behavior == MockBehavior::StaleProof {
            now.saturating_sub(HOST_OPERATION_MAX_AGE_SECS + 100)
        } else {
            now
        };
        let attested =
            attest_verification(&signer, &verification, &operation.body.nonce, attested_at);
        Json(attested).into_response()
    }

    struct MockChainOwner {
        endpoint: String,
        trust_root: String,
        timeout_ms: u64,
        hits: Arc<AtomicUsize>,
        shutdown: Mutex<Option<oneshot::Sender<()>>>,
    }

    impl MockChainOwner {
        fn chain_owner_section(&self) -> ChainOwnerSection {
            ChainOwnerSection {
                endpoint: self.endpoint.clone(),
                attestation_trust_root: self.trust_root.clone(),
                timeout_ms: self.timeout_ms,
            }
        }

        async fn shutdown(&self) {
            if let Some(sender) = self.shutdown.lock().unwrap().take() {
                let _ = sender.send(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn mock_chain_owner_with_timeout(
        persons: HashMap<String, PersonControlState>,
        behavior: MockBehavior,
        timeout_ms: u64,
    ) -> Arc<MockChainOwner> {
        let trust = test_trust_signer();
        let hits = Arc::new(AtomicUsize::new(0));
        let state = MockState {
            behavior,
            persons: Arc::new(persons),
            trust_seed: trust.seed,
            trust_did: trust.did.clone(),
            hits: hits.clone(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/host-operations/verify", post(mock_verify))
            .with_state(state);
        let (sender, receiver) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = receiver.await;
                })
                .await;
        });
        Arc::new(MockChainOwner {
            endpoint: format!("http://{address}"),
            trust_root: trust.did,
            timeout_ms,
            hits,
            shutdown: Mutex::new(Some(sender)),
        })
    }

    async fn mock_chain_owner(
        persons: HashMap<String, PersonControlState>,
        behavior: MockBehavior,
    ) -> Arc<MockChainOwner> {
        mock_chain_owner_with_timeout(persons, behavior, 2_000).await
    }

    async fn default_mock_chain_owner() -> Arc<MockChainOwner> {
        mock_chain_owner(default_mock_persons(), MockBehavior::Valid).await
    }

    async fn test_app_with_mock(
        mock: Arc<MockChainOwner>,
        limits: LimitsSection,
        service: ServiceSection,
    ) -> TestApp {
        let dir = tempdir().unwrap();
        let path = dir.path().join("person-backups.sqlite");
        let config = PersonBackupConfig {
            service,
            storage: StorageSection {
                path: path.to_string_lossy().to_string(),
            },
            limits,
            chain_owner: mock.chain_owner_section(),
        };
        TestApp {
            router: build_router_from_config(config).unwrap(),
            _dir: dir,
            path,
            mock,
        }
    }

    async fn test_app(limits: LimitsSection) -> TestApp {
        test_app_with_mock(default_mock_chain_owner().await, limits, enabled_service()).await
    }

    fn enabled_service() -> ServiceSection {
        ServiceSection {
            enabled: true,
            ..ServiceSection::default()
        }
    }

    async fn test_app_with_service(limits: LimitsSection, service: ServiceSection) -> TestApp {
        test_app_with_mock(default_mock_chain_owner().await, limits, service).await
    }

    async fn test_app_with_chain_owner(
        chain_owner: ChainOwnerSection,
        limits: LimitsSection,
    ) -> TestApp {
        let mock = default_mock_chain_owner().await;
        let dir = tempdir().unwrap();
        let path = dir.path().join("person-backups.sqlite");
        let config = PersonBackupConfig {
            service: ServiceSection {
                enabled: true,
                ..ServiceSection::default()
            },
            storage: StorageSection {
                path: path.to_string_lossy().to_string(),
            },
            limits,
            chain_owner,
        };
        TestApp {
            router: build_router_from_config(config).unwrap(),
            _dir: dir,
            path,
            mock,
        }
    }

    async fn default_app() -> TestApp {
        test_app(LimitsSection {
            max_identity_bytes: 65_536,
            max_full_bytes: 65_536,
            ..LimitsSection::default()
        })
        .await
    }

    fn db_scalar(app: &TestApp, sql: &str) -> i64 {
        let conn = rusqlite::Connection::open(&app.path).unwrap();
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn nonce_is_used(app: &TestApp, signer: &str, nonce: &str) -> bool {
        let conn = rusqlite::Connection::open(&app.path).unwrap();
        conn.query_row(
            "SELECT 1 FROM used_request_nonces WHERE signer = ?1 AND nonce = ?2",
            rusqlite::params![signer, nonce],
            |_| Ok(()),
        )
        .optional()
        .unwrap()
        .is_some()
    }

    fn stored_counts(app: &TestApp) -> (i64, i64, i64, i64) {
        (
            db_scalar(app, "SELECT COUNT(*) FROM backup_v2_collections"),
            db_scalar(app, "SELECT COUNT(*) FROM backup_v2_catalogs"),
            db_scalar(app, "SELECT COUNT(*) FROM backup_v2_identity_snapshots"),
            db_scalar(app, "SELECT COUNT(*) FROM backup_v2_private_blocks"),
        )
    }

    async fn create_collection(
        app: &TestApp,
        owner: &TestSigner,
        recovery: Option<&TestSigner>,
    ) -> BackupCatalog {
        let catalog = new_v2_catalog(owner, recovery);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog, owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        catalog
    }

    async fn assert_rejected_without_side_effects(
        app: &TestApp,
        request: Request<Body>,
        signer: &str,
        nonce: &str,
        expected: StatusCode,
    ) -> Value {
        let before = stored_counts(app);
        let (status, value) = send(&app.router, request).await;
        assert_eq!(status, expected, "{value}");
        assert_eq!(stored_counts(app), before);
        assert!(!nonce_is_used(app, signer, nonce));
        value
    }

    #[tokio::test]
    async fn backup_v2_catalog_create_and_fetch_latest_or_specific() {
        let app = default_app().await;
        let (owner, recovery) = owner_and_recovery();
        let backup_set_id = test_backup_set_id();
        let catalog = new_v2_catalog(&owner, Some(&recovery));
        let digest = catalog.catalog_digest().unwrap();

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["catalog_revision"], 1);
        assert_eq!(value["catalog_digest"], digest);
        assert_eq!(value["owner_authority"], owner.did);

        for target in [
            format!("/person-backups/{backup_set_id}/catalog"),
            format!("/person-backups/{backup_set_id}/catalog/1"),
            format!("/person-backups/{backup_set_id}/catalog?revision=1"),
        ] {
            let (status, value) = send(
                &app.router,
                signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{target}: {value}");
            assert_eq!(value, serde_json::to_value(&catalog).unwrap());
            BackupCatalog::open(&serde_json::to_vec(&value).unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn backup_v2_identity_and_private_objects_are_independently_downloadable() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-object-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-host-a").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["object_ref"], snapshot.object_ref());

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let access = test_material();
        let latest_identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &latest_identity_target,
                access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&snapshot).unwrap());
        let exact_identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &exact_identity_target,
                access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&snapshot).unwrap());

        let block = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "independent-private-block"}),
            )
            .unwrap();
        let catalog3 = sign_v2_catalog(catalog2.append_private_block(&block).unwrap(), &owner);
        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog3, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        for target in [
            format!("/person-backups/{backup_set_id}/private/2026-12-30?sequence=1"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30/1"),
        ] {
            let (status, value) = send(
                &app.router,
                signed_request("GET", &target, access, Vec::new(), now_unix(), &nonce()),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{value}");
            assert_eq!(value, serde_json::to_value(&block).unwrap());
        }
    }

    #[tokio::test]
    async fn backup_v2_access_authority_can_read_but_cannot_write() {
        let app = default_app().await;
        let (owner, recovery) = owner_and_recovery();
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-access-host").did;
        let catalog1 = new_v2_catalog(&owner, Some(&recovery));
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let access = test_material();
        let catalog_target = format!("/person-backups/{backup_set_id}/catalog");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["backup_access_authority"], access.access_authority());

        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                access,
                serde_json::to_vec(&snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "not_authorized_for_backup_set");

        let catalog2_target = format!("/person-backups/{backup_set_id}/catalog/2");
        let catalog2_body = serde_json::to_vec(&catalog2).unwrap();
        for (method, target) in [
            ("PUT", catalog2_target.clone()),
            (
                "POST",
                format!("/person-backups/{backup_set_id}/catalog/publish"),
            ),
        ] {
            let (status, value) = send(
                &app.router,
                signed_request(
                    method,
                    &target,
                    access,
                    catalog2_body.clone(),
                    now_unix(),
                    &nonce(),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
            assert_eq!(value["error"], "not_authorized_for_backup_set");
        }

        // The denied writes did not change the collection; owner can still publish.
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "access-denied-write"}),
            )
            .unwrap();
        let catalog3 = sign_v2_catalog(catalog2.append_private_block(&block).unwrap(), &owner);
        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                access,
                serde_json::to_vec(&block).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &format!("/person-backups/{backup_set_id}/catalog/3"),
                access,
                serde_json::to_vec(&catalog3).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    }

    #[tokio::test]
    async fn backup_v2_rejects_tampered_catalog_and_anonymous_requests() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-tamper-owner");
        let backup_set_id = test_backup_set_id();
        let catalog = new_v2_catalog(&owner, None);
        let mut tampered = serde_json::to_value(&catalog).unwrap();
        tampered["owner_signature"] = json!("00".repeat(64));
        let target = format!("/person-backups/{backup_set_id}/catalog/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &target,
                &owner,
                serde_json::to_vec(&tampered).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "catalog_signature_invalid");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        for (method, target) in [
            ("GET", format!("/person-backups/{backup_set_id}/catalog")),
            (
                "GET",
                format!("/person-backups/{backup_set_id}/identity/did:key:missing"),
            ),
            (
                "GET",
                format!("/person-backups/{backup_set_id}/private/2026-12-30"),
            ),
        ] {
            let (status, _) = send(
                &app.router,
                Request::builder()
                    .method(method)
                    .uri(&target)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {target}");
        }
    }

    #[tokio::test]
    async fn backup_v2_rejects_object_that_does_not_match_catalog_reference() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-digest-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-digest-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let mut altered = snapshot.clone();
        altered.digest = format!("blake2b:{}", "00".repeat(32));
        altered.validate_structure().unwrap();
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&altered).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_reference_mismatch");
    }

    #[tokio::test]
    async fn backup_v2_catalog_reference_size_metadata_is_consistent() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-size-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-size-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let mut altered = snapshot.clone();
        altered.size += 1;
        altered.validate_structure().unwrap();
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&altered).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_reference_mismatch");
    }

    #[tokio::test]
    async fn backup_v2_rejects_rollback_wrong_ids_and_pinned_authority_changes() {
        let app = default_app().await;
        let (owner, recovery) = owner_and_recovery();
        let other = TestSigner::new("v2-other");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_a = TestSigner::new("v2-host-a-rollback").did;
        let host_b = TestSigner::new("v2-host-b-rollback").did;
        let catalog1 = new_v2_catalog(&owner, Some(&recovery));

        let wrong_set_target = format!("/person-backups/{}/catalog/1", other_backup_set_id());
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &wrong_set_target,
                &owner,
                serde_json::to_vec(&catalog1).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_backup_set_mismatch");

        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &format!("/person-backups/{backup_set_id}/catalog/2"),
                &owner,
                serde_json::to_vec(&catalog1).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_mismatch");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_a = catalog1
            .seal_identity_snapshot(
                material,
                &host_a,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let wrong_host_target = format!("/person-backups/{backup_set_id}/identity/{host_b}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &wrong_host_target,
                &owner,
                serde_json::to_vec(&snapshot_a).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_path_mismatch");

        let mut wrong_revision_snapshot = snapshot_a.clone();
        wrong_revision_snapshot.catalog_revision = 3;
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_a}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&wrong_revision_snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_catalog_revision_conflict");

        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_a).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        // Identical object retry is idempotent while the object is still an orphan.
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_a).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");

        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot_a).unwrap(),
            &owner,
        );
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        // Once referenced by the published catalog, the same path is immutable.
        let mut altered = snapshot_a.clone();
        altered.created_at = "2026-12-30T09:59:59Z".into();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&altered).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_conflict");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_rollback");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::OK, "{value}");

        let snapshot_b = catalog1
            .seal_identity_snapshot(
                material,
                &host_b,
                1,
                None,
                "2026-12-30T00:03:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let alt_catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot_b).unwrap(),
            &owner,
        );
        let (status, value) =
            send(&app.router, put_v2_catalog_request(&alt_catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_conflict");

        let mut skipped = catalog2.clone();
        skipped.catalog_revision = 4;
        skipped.previous_catalog_digest = Some(catalog2.catalog_digest().unwrap());
        let skipped = sign_v2_catalog(skipped, &owner);
        let (status, value) = send(&app.router, put_v2_catalog_request(&skipped, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_gap");

        let attacker_catalog = new_v2_catalog(&other, Some(&recovery));
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(&attacker_catalog, &other),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "owner_authority_mismatch");

        let mut changed_access = catalog1.clone();
        changed_access.backup_access_authority = other.did.clone();
        let changed_access = sign_v2_catalog(changed_access, &owner);
        let (status, value) =
            send(&app.router, put_v2_catalog_request(&changed_access, &owner)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "backup_access_authority_mismatch");

        let mut changed_recovery = catalog1.clone();
        changed_recovery.recovery_authority = other.did.clone();
        let changed_recovery = sign_v2_catalog(changed_recovery, &owner);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(&changed_recovery, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "recovery_authority_mismatch");

        let mut changed_salt = catalog1.clone();
        changed_salt.catalog_salt = base64url_encode(&[0x33; CATALOG_SALT_BYTES]);
        let changed_salt = sign_v2_catalog(changed_salt, &owner);
        let (status, value) =
            send(&app.router, put_v2_catalog_request(&changed_salt, &owner)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "catalog_salt_mismatch");
    }

    #[tokio::test]
    async fn v1_routes_are_not_mounted_while_v2_routes_and_health_remain() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-route-guard-owner");
        let backup_set_id = test_backup_set_id();
        let catalog = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let v1_targets = [
            ("GET", format!("/person-backups/{backup_set_id}")),
            ("GET", format!("/person-backups/{backup_set_id}/revisions")),
            ("PUT", format!("/person-backups/{backup_set_id}")),
            ("DELETE", format!("/person-backups/{backup_set_id}")),
            ("POST", format!("/person-backups/{backup_set_id}/retire")),
        ];
        for (method, target) in &v1_targets {
            // A correctly signed request must still get 404: these routes are not mounted.
            let request = signed_request(method, target, &owner, Vec::new(), now_unix(), &nonce());
            let (status, _) = send(&app.router, request).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {target}");
        }

        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                "/person-backups/not-a-valid-handle/catalog",
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"], "invalid_backup_id");

        // The v2 catalog route remains mounted and readable.
        let v2_target = format!("/person-backups/{backup_set_id}/catalog");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &v2_target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["catalog_revision"], 1);

        // Health no longer advertises the v1 envelope profile.
        let (status, value) = send(
            &app.router,
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert!(value.get("api_version").is_none());
        assert_eq!(value["profile"], "aimail.person-backup.catalog");
        assert_eq!(value["object_profile"], "aimail.person-backup.object");
    }

    #[tokio::test]
    async fn backup_v2_unreferenced_orphan_objects_can_be_replaced() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-orphan-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-orphan-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let snapshot_first = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let first_body = serde_json::to_vec(&snapshot_first).unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                first_body.clone(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &identity_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        assert_eq!(value["error"], "identity_snapshot_not_found");

        // Exact retry of an unreferenced object is the existing idempotent path.
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                first_body,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");

        // Different sealed bytes replace the still-unreferenced orphan.
        let snapshot_second = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:30Z",
                empty_store_snapshot(),
            )
            .unwrap();
        assert_ne!(snapshot_first.digest, snapshot_second.digest);
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_second).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &identity_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        assert_eq!(value["error"], "identity_snapshot_not_found");

        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot_second).unwrap(),
            &owner,
        );
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &identity_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&snapshot_second).unwrap());

        // Once a catalog published this path, even owner writes cannot change it.
        let snapshot_after_publish = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:45Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_after_publish).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_conflict");

        // The same orphan-recovery and immutability rules apply to private blocks.
        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let block_first = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "orphan-block-first"}),
            )
            .unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block_first).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let private_target = format!("/person-backups/{backup_set_id}/private/2026-12-30");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &private_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        assert_eq!(value["error"], "private_block_not_found");

        let block_second = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:30Z",
                json!({"mail": "orphan-block-second"}),
            )
            .unwrap();
        assert_ne!(block_first.digest, block_second.digest);
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block_second).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &private_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");

        let catalog3 = sign_v2_catalog(
            catalog2.append_private_block(&block_second).unwrap(),
            &owner,
        );
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog3, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &block_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&block_second).unwrap());

        let block_after_publish = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:45Z",
                json!({"mail": "orphan-block-after-publish"}),
            )
            .unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block_after_publish).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_conflict");
    }

    #[tokio::test]
    async fn backup_v2_published_first_bytes_block_late_orphan_replacement() {
        let app = default_app().await;
        let owner = TestSigner::new("v2-ordered-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-ordered-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_first = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_first).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        // Ordered catalog publish references the first bytes before the replacement attempt.
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot_first).unwrap(),
            &owner,
        );
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_alt = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:03:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot_alt).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_conflict");
        let identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &identity_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&snapshot_first).unwrap());

        let block_first = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "ordered-first-block"}),
            )
            .unwrap();
        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block_first).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let catalog3 =
            sign_v2_catalog(catalog2.append_private_block(&block_first).unwrap(), &owner);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog3, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block_alt = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:04:00Z",
                json!({"mail": "ordered-alt-block"}),
            )
            .unwrap();
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block_alt).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "object_conflict");
    }

    #[tokio::test]
    async fn backup_v2_per_object_byte_caps_boundary_and_reject() {
        let owner = TestSigner::new("v2-cap-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-cap-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let snapshot_body = serde_json::to_vec(&snapshot).unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let block = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "cap-boundary-block"}),
            )
            .unwrap();
        let block_body = serde_json::to_vec(&block).unwrap();
        let catalog3 = sign_v2_catalog(catalog2.append_private_block(&block).unwrap(), &owner);

        let app = test_app(LimitsSection {
            max_v2_identity_object_bytes: snapshot_body.len() as u64,
            max_v2_private_block_bytes: block_body.len() as u64,
            ..LimitsSection::default()
        })
        .await;
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                snapshot_body.clone(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let mut padded_snapshot = vec![b' '];
        padded_snapshot.extend_from_slice(&snapshot_body);
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                padded_snapshot,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{value}");
        assert_eq!(value["error"], "identity_snapshot_too_large");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                block_body.clone(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let mut padded_block = vec![b' '];
        padded_block.extend_from_slice(&block_body);
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                padded_block,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{value}");
        assert_eq!(value["error"], "private_block_too_large");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog3, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &block_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value, serde_json::to_value(&block).unwrap());
    }

    #[tokio::test]
    async fn backup_v2_collection_total_byte_quota_boundary_and_no_partial_state() {
        let owner = TestSigner::new("v2-total-bytes-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-total-bytes-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let block = catalog1
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "total-quota-block"}),
            )
            .unwrap();
        let catalog_block = sign_v2_catalog(catalog1.append_private_block(&block).unwrap(), &owner);
        let catalog1_bytes = serde_json::to_vec(&catalog1).unwrap().len() as u64;
        let snapshot_bytes = serde_json::to_vec(&snapshot).unwrap().len() as u64;
        let app = test_app(LimitsSection {
            max_v2_collection_total_bytes: catalog1_bytes + snapshot_bytes,
            ..LimitsSection::default()
        })
        .await;
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        // Exact stored total boundary: catalog1 + snapshot == quota is accepted.
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        // A second object would exceed the per-collection byte quota.
        let block_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block_target,
                &owner,
                serde_json::to_vec(&block).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "collection_storage_quota_exceeded");

        // The rejected block left no row behind, so a catalog referencing it fails as missing.
        let (status, value) =
            send(&app.router, put_v2_catalog_request(&catalog_block, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_object_missing");

        // Publishing the snapshot would add catalog bytes on top of the exact boundary.
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "collection_storage_quota_exceeded");

        // The failed object/catalog writes left the collection at revision 1.
        let catalog_target = format!("/person-backups/{backup_set_id}/catalog");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["catalog_revision"], 1);
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &snapshot_target[..snapshot_target.rfind('/').unwrap()],
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        assert_eq!(value["error"], "identity_snapshot_not_found");
    }

    #[tokio::test]
    async fn backup_v2_authenticated_rate_limit_is_per_signer_with_retry_after() {
        let app = test_app_with_service(
            LimitsSection::default(),
            ServiceSection {
                enabled: true,
                rate_limit_v2_requests_per_window: 2,
                rate_limit_v2_window_secs: 60,
                rate_limit_v2_max_signers: 2,
                ..ServiceSection::default()
            },
        )
        .await;
        let owner = TestSigner::new("v2-rate-owner");
        let backup_set_id = test_backup_set_id();
        let catalog = new_v2_catalog(&owner, None);
        let catalog_target = format!("/person-backups/{backup_set_id}/catalog");

        // A bad signature is rejected before rate accounting and cannot consume quota.
        let now = now_unix();
        let mut invalid = signed_request("GET", &catalog_target, &owner, Vec::new(), now, &nonce());
        invalid
            .headers_mut()
            .insert(SIGNATURE_HEADER, "00".repeat(64).parse().unwrap());
        let (status, _) = send(&app.router, invalid).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // The two-request per-signer budget allows exactly two valid requests.
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, _) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, headers, value) = send_with_headers(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{value}");
        assert_eq!(value["error"], "rate_limited");
        let retry_after: u64 = headers
            .get("retry-after")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&retry_after), "Retry-After={retry_after}");

        // Health is unauthenticated and unaffected; old v1 paths remain unmounted 404.
        let (status, value) = send(
            &app.router,
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let v1_target = format!("/person-backups/{backup_set_id}");
        let (status, _) = send(
            &app.router,
            signed_request("GET", &v1_target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Another authenticated signer has an independent bucket.
        let access = test_material();
        let (status, _) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // The owner's exhausted bucket remains limited.
        let (status, _, value) = send_with_headers(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{value}");
    }

    #[tokio::test]
    async fn backup_v2_collection_quotas_are_enforced() {
        let app = test_app(LimitsSection {
            max_v2_catalog_revisions: 3,
            max_v2_identity_snapshots: 1,
            max_v2_private_blocks: 1,
            ..LimitsSection::default()
        })
        .await;
        let owner = TestSigner::new("v2-quota-owner");
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("v2-quota-host").did;
        let catalog1 = new_v2_catalog(&owner, None);
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog1, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot1 = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot1).unwrap(),
            &owner,
        );
        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot_target,
                &owner,
                serde_json::to_vec(&snapshot1).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot2 = catalog2
            .seal_identity_snapshot(
                material,
                &host_id,
                2,
                Some(1),
                "2026-12-30T00:05:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let snapshot2_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/2");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &snapshot2_target,
                &owner,
                serde_json::to_vec(&snapshot2).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "identity_snapshot_quota_exceeded");

        let block1 = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:03:00Z",
                json!({"mail": "quota-block-1"}),
            )
            .unwrap();
        let catalog3 = sign_v2_catalog(catalog2.append_private_block(&block1).unwrap(), &owner);
        let block1_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block1_target,
                &owner,
                serde_json::to_vec(&block1).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog3, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block2 = catalog3
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                2,
                "2026-12-30T00:04:00Z",
                json!({"mail": "quota-block-2"}),
            )
            .unwrap();
        let catalog4 = sign_v2_catalog(catalog3.append_private_block(&block2).unwrap(), &owner);
        let block2_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/2");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &block2_target,
                &owner,
                serde_json::to_vec(&block2).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "private_block_quota_exceeded");

        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog4, &owner)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_quota_exceeded");
    }

    #[tokio::test]
    async fn replayed_host_operation_request_is_rejected_by_the_nonce_ledger() {
        let app = default_app().await;
        let owner = TestSigner::new("host-replay-owner");
        let catalog = new_v2_catalog(&owner, None);
        let target = format!("/person-backups/{}/catalog/1", test_backup_set_id());
        let body = serde_json::to_vec(&catalog).unwrap();
        let now = now_unix();
        let n = nonce();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            test_backup_set_id(),
            "PUT",
            &target,
            &body,
            &n,
            now,
        );
        let first = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &n,
            Some(&operation),
        );
        let (status, value) = send(&app.router, first).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert!(nonce_is_used(&app, &owner.did, &n));
        assert_eq!(stored_counts(&app), (1, 1, 0, 0));

        let replay =
            signed_request_with_operation("PUT", &target, &owner, body, now, &n, Some(&operation));
        let (status, value) = send(&app.router, replay).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "request_replay");
        assert_eq!(stored_counts(&app), (1, 1, 0, 0));
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn host_currentness_is_checked_fresh_on_every_write_and_never_on_reads() {
        let app = default_app().await;
        let (owner, recovery) = owner_and_recovery();
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 0);
        let catalog1 = create_collection(&app, &owner, Some(&recovery)).await;
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);

        let catalog_target = format!("/person-backups/{backup_set_id}/catalog");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);

        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &format!("/person-backups/{backup_set_id}/catalog/1"),
                &recovery,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);

        let host_id = TestSigner::new("host-check-identity-host").did;
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &identity_target,
                &owner,
                serde_json::to_vec(&snapshot).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 2);

        let catalog2 = sign_v2_catalog(
            catalog1.append_identity_snapshot(&snapshot).unwrap(),
            &owner,
        );
        let (status, value) = send(&app.router, put_v2_catalog_request(&catalog2, &owner)).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 3);

        let block = catalog2
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "host-check-private"}),
            )
            .unwrap();
        let private_target = format!("/person-backups/{backup_set_id}/private/2026-12-30/1");
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &private_target,
                &owner,
                serde_json::to_vec(&block).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 4);

        let catalog3 = sign_v2_catalog(catalog2.append_private_block(&block).unwrap(), &owner);
        let publish_target = format!("/person-backups/{backup_set_id}/catalog/publish");
        let (status, value) = send(
            &app.router,
            signed_request(
                "POST",
                &publish_target,
                &owner,
                serde_json::to_vec(&catalog3).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 5);

        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                &catalog_target,
                &owner,
                serde_json::to_vec(&catalog3).unwrap(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 6);

        app.mock.shutdown().await;
        let read_targets = [
            catalog_target,
            format!("/person-backups/{backup_set_id}/catalog/3"),
            format!("/person-backups/{backup_set_id}/identity/{host_id}"),
            format!("/person-backups/{backup_set_id}/identity/{host_id}/1"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30/1"),
        ];
        for target in &read_targets {
            let (status, value) = send(
                &app.router,
                signed_request(
                    "GET",
                    target,
                    test_material(),
                    Vec::new(),
                    now_unix(),
                    &nonce(),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "GET {target}: {value}");
        }
    }

    #[tokio::test]
    async fn host_operation_must_bind_the_exact_write_request() {
        let app = default_app().await;
        let owner = TestSigner::new("host-binding-owner");
        let catalog1 = create_collection(&app, &owner, None).await;
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("host-binding-snapshot-host").did;
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let body = serde_json::to_vec(&snapshot).unwrap();
        let target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);

        let n = nonce();
        let request = signed_request_without_host_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now_unix(),
            &n,
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        assert_eq!(value["error"], "missing_host_operation");

        let n = nonce();
        let mut request = signed_request("PUT", &target, &owner, body.clone(), now_unix(), &n);
        request.headers_mut().insert(
            HOST_OPERATION_HEADER,
            HeaderValue::from_str("not!base64url").unwrap(),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(value["error"], "invalid_host_operation");

        let n = nonce();
        let mut request = signed_request("PUT", &target, &owner, body.clone(), now_unix(), &n);
        request.headers_mut().insert(
            HOST_OPERATION_HEADER,
            HeaderValue::from_str(&base64url_encode(b"not-json")).unwrap(),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(value["error"], "invalid_host_operation");

        let n = nonce();
        let mut request = signed_request("PUT", &target, &owner, body.clone(), now_unix(), &n);
        request.headers_mut().insert(
            HOST_OPERATION_HEADER,
            HeaderValue::from_str(&"A".repeat(MAX_HOST_OPERATION_HEADER_LEN + 1)).unwrap(),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert_eq!(value["error"], "invalid_host_operation");

        let n = nonce();
        let now = now_unix();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            backup_set_id,
            "POST",
            &target,
            &body,
            &n,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &n,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");

        let n = nonce();
        let now = now_unix();
        let wrong_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/2");
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            backup_set_id,
            "PUT",
            &wrong_target,
            &body,
            &n,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &n,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");

        let n = nonce();
        let now = now_unix();
        let wrong_collection = other_backup_set_id();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            &wrong_collection,
            "PUT",
            &target,
            &body,
            &n,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &n,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");

        let n = nonce();
        let now = now_unix();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            backup_set_id,
            "PUT",
            &target,
            b"different-body",
            &n,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &n,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");

        let request_nonce = nonce();
        let operation_nonce = nonce();
        let now = now_unix();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            backup_set_id,
            "PUT",
            &target,
            &body,
            &operation_nonce,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &owner,
            body.clone(),
            now,
            &request_nonce,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &request_nonce,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");

        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target_for(backup_set_id),
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["catalog_revision"], 1);
    }

    fn catalog_target_for(backup_set_id: &str) -> String {
        format!("/person-backups/{backup_set_id}/catalog")
    }

    #[tokio::test]
    async fn every_write_route_requires_a_host_operation_header() {
        let app = default_app().await;
        let owner = TestSigner::new("host-header-routes-owner");
        let catalog1 = create_collection(&app, &owner, None).await;
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("host-header-routes-host").did;
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let block = catalog1
            .seal_private_block(
                material,
                "2026-12-30",
                "Asia/Shanghai",
                1,
                "2026-12-30T00:02:00Z",
                json!({"mail": "host-header-required"}),
            )
            .unwrap();
        let catalog_body = serde_json::to_vec(&catalog1).unwrap();
        let routes = [
            (
                "PUT",
                format!("/person-backups/{backup_set_id}/catalog"),
                catalog_body.clone(),
            ),
            (
                "PUT",
                format!("/person-backups/{backup_set_id}/catalog/1"),
                catalog_body.clone(),
            ),
            (
                "POST",
                format!("/person-backups/{backup_set_id}/catalog/publish"),
                catalog_body,
            ),
            (
                "PUT",
                format!("/person-backups/{backup_set_id}/identity/{host_id}/1"),
                serde_json::to_vec(&snapshot).unwrap(),
            ),
            (
                "PUT",
                format!("/person-backups/{backup_set_id}/private/2026-12-30/1"),
                serde_json::to_vec(&block).unwrap(),
            ),
        ];
        for (method, target, body) in routes {
            let n = nonce();
            let request = signed_request_without_host_operation(
                method,
                &target,
                &owner,
                body,
                now_unix(),
                &n,
            );
            let value = assert_rejected_without_side_effects(
                &app,
                request,
                &owner.did,
                &n,
                StatusCode::UNAUTHORIZED,
            )
            .await;
            assert_eq!(
                value["error"], "missing_host_operation",
                "{method} {target}"
            );
        }
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn host_verification_results_fail_closed_on_bad_attestation_or_upstream_error() {
        let cases = [
            (
                MockBehavior::UntrustedSigner,
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                2_000,
            ),
            (
                MockBehavior::StaleProof,
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                2_000,
            ),
            (
                MockBehavior::MismatchedResult,
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                2_000,
            ),
            (
                MockBehavior::Reject401,
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                2_000,
            ),
            (
                MockBehavior::Reject500,
                StatusCode::SERVICE_UNAVAILABLE,
                "host_verification_unavailable",
                2_000,
            ),
            (
                MockBehavior::InvalidJson,
                StatusCode::BAD_GATEWAY,
                "host_verification_invalid",
                2_000,
            ),
            (
                MockBehavior::Timeout,
                StatusCode::SERVICE_UNAVAILABLE,
                "host_verification_unavailable",
                50,
            ),
        ];
        for (behavior, expected_status, expected_code, timeout_ms) in cases {
            let mock =
                mock_chain_owner_with_timeout(default_mock_persons(), behavior, timeout_ms).await;
            let app = test_app_with_mock(mock, LimitsSection::default(), enabled_service()).await;
            let owner = TestSigner::new("host-failure-owner");
            let catalog = new_v2_catalog(&owner, None);
            let target = format!("/person-backups/{}/catalog/1", test_backup_set_id());
            let body = serde_json::to_vec(&catalog).unwrap();
            let n = nonce();
            let now = now_unix();
            let request = signed_request("PUT", &target, &owner, body, now, &n);
            let value = assert_rejected_without_side_effects(
                &app,
                request,
                &owner.did,
                &n,
                expected_status,
            )
            .await;
            assert_eq!(value["error"], expected_code, "{behavior:?}");
            assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1, "{behavior:?}");
        }
    }

    #[tokio::test]
    async fn unreachable_chain_owner_fails_closed_without_state_or_nonce_side_effects() {
        let chain_owner = ChainOwnerSection {
            endpoint: "http://127.0.0.1:1".into(),
            attestation_trust_root: test_trust_signer().did,
            timeout_ms: 500,
        };
        let app = test_app_with_chain_owner(chain_owner, LimitsSection::default()).await;
        let owner = TestSigner::new("unreachable-chain-owner");
        let catalog = new_v2_catalog(&owner, None);
        let target = format!("/person-backups/{}/catalog/1", test_backup_set_id());
        let body = serde_json::to_vec(&catalog).unwrap();
        let n = nonce();
        let now = now_unix();
        let request = signed_request("PUT", &target, &owner, body, now, &n);
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
        assert_eq!(value["error"], "host_verification_unavailable");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn host_operation_person_is_bound_to_collection_and_first_catalog() {
        let other_host = TestSigner::new("person-b-host");
        let other_person = other_person_id();
        let mut persons = default_mock_persons();
        persons.insert(
            other_person.clone(),
            person_control_state(&other_person, &other_host.did),
        );
        let mock = mock_chain_owner(persons, MockBehavior::Valid).await;
        let app =
            test_app_with_mock(mock.clone(), LimitsSection::default(), enabled_service()).await;
        let owner = TestSigner::new("person-binding-owner");
        let catalog1 = create_collection(&app, &owner, None).await;
        let material = test_material();
        let backup_set_id = test_backup_set_id();
        let host_id = TestSigner::new("person-binding-snapshot-host").did;
        let snapshot = catalog1
            .seal_identity_snapshot(
                material,
                &host_id,
                1,
                None,
                "2026-12-30T00:01:00Z",
                empty_store_snapshot(),
            )
            .unwrap();
        let target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let body = serde_json::to_vec(&snapshot).unwrap();
        let now = now_unix();
        let n = nonce();
        let operation = host_operation(
            &other_host,
            &other_person,
            backup_set_id,
            "PUT",
            &target,
            &body,
            &n,
            now,
        );
        let request =
            signed_request_with_operation("PUT", &target, &owner, body, now, &n, Some(&operation));
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 2);
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target_for(backup_set_id),
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["catalog_revision"], 1);

        let app2 = test_app_with_mock(mock, LimitsSection::default(), enabled_service()).await;
        let catalog = new_v2_catalog(&owner, None);
        let target = format!("/person-backups/{backup_set_id}/catalog/1");
        let body = serde_json::to_vec(&catalog).unwrap();
        let now = now_unix();
        let n = nonce();
        let operation = host_operation(
            &other_host,
            &other_person,
            backup_set_id,
            "PUT",
            &target,
            &body,
            &n,
            now,
        );
        let request =
            signed_request_with_operation("PUT", &target, &owner, body, now, &n, Some(&operation));
        let hits_before = app2.mock.hits.load(Ordering::SeqCst);
        let value = assert_rejected_without_side_effects(
            &app2,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");
        assert_eq!(app2.mock.hits.load(Ordering::SeqCst), hits_before + 1);
    }

    #[tokio::test]
    async fn host_operation_signed_by_non_current_host_key_is_rejected() {
        for behavior in [MockBehavior::Valid, MockBehavior::AttestWithoutHostCheck] {
            let mock = mock_chain_owner(default_mock_persons(), behavior).await;
            let app = test_app_with_mock(mock, LimitsSection::default(), enabled_service()).await;
            let owner = TestSigner::new("old-host-owner");
            let catalog = new_v2_catalog(&owner, None);
            let target = format!("/person-backups/{}/catalog/1", test_backup_set_id());
            let body = serde_json::to_vec(&catalog).unwrap();
            let old_host = TestSigner::new("old-host-key");
            let now = now_unix();
            let n = nonce();
            let operation = host_operation(
                &old_host,
                &test_host().person_id,
                test_backup_set_id(),
                "PUT",
                &target,
                &body,
                &n,
                now,
            );
            let request = signed_request_with_operation(
                "PUT",
                &target,
                &owner,
                body,
                now,
                &n,
                Some(&operation),
            );
            let value = assert_rejected_without_side_effects(
                &app,
                request,
                &owner.did,
                &n,
                StatusCode::FORBIDDEN,
            )
            .await;
            assert_eq!(value["error"], "host_operation_rejected", "{behavior:?}");
            assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1, "{behavior:?}");
        }
    }

    #[tokio::test]
    async fn recovery_authority_writes_still_require_current_host_operation() {
        let other_host = TestSigner::new("recovery-check-person-b-host");
        let other_person = other_person_id();
        let mut persons = default_mock_persons();
        persons.insert(
            other_person.clone(),
            person_control_state(&other_person, &other_host.did),
        );
        let mock = mock_chain_owner(persons, MockBehavior::Valid).await;
        let app = test_app_with_mock(mock, LimitsSection::default(), enabled_service()).await;
        let (owner, recovery) = owner_and_recovery();
        let catalog1 = create_collection(&app, &owner, Some(&recovery)).await;
        let backup_set_id = test_backup_set_id();
        let target = format!("/person-backups/{backup_set_id}/catalog/1");
        let body = serde_json::to_vec(&catalog1).unwrap();

        let n = nonce();
        let request = signed_request_without_host_operation(
            "PUT",
            &target,
            &recovery,
            body.clone(),
            now_unix(),
            &n,
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &recovery.did,
            &n,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        assert_eq!(value["error"], "missing_host_operation");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 1);

        let now = now_unix();
        let n = nonce();
        let operation = host_operation(
            &other_host,
            &other_person,
            backup_set_id,
            "PUT",
            &target,
            &body,
            &n,
            now,
        );
        let request = signed_request_with_operation(
            "PUT",
            &target,
            &recovery,
            body,
            now,
            &n,
            Some(&operation),
        );
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &recovery.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn stale_host_operation_is_rejected_before_chain_owner_is_called() {
        let mock =
            mock_chain_owner(default_mock_persons(), MockBehavior::AttestWithoutHostCheck).await;
        let app = test_app_with_mock(mock, LimitsSection::default(), enabled_service()).await;
        let owner = TestSigner::new("stale-host-operation-owner");
        let catalog = new_v2_catalog(&owner, None);
        let target = format!("/person-backups/{}/catalog/1", test_backup_set_id());
        let body = serde_json::to_vec(&catalog).unwrap();
        let now = now_unix();
        let issued_at = now.saturating_sub(HOST_OPERATION_MAX_AGE_SECS + 10);
        let n = nonce();
        let operation = host_operation(
            &test_host().signer,
            &test_host().person_id,
            test_backup_set_id(),
            "PUT",
            &target,
            &body,
            &n,
            issued_at,
        );
        let request =
            signed_request_with_operation("PUT", &target, &owner, body, now, &n, Some(&operation));
        let value = assert_rejected_without_side_effects(
            &app,
            request,
            &owner.did,
            &n,
            StatusCode::FORBIDDEN,
        )
        .await;
        assert_eq!(value["error"], "host_operation_rejected");
        assert_eq!(app.mock.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn legacy_tables_are_removed_and_only_the_target_schema_is_created() {
        let app = test_app(LimitsSection::default()).await;
        let conn = rusqlite::Connection::open(&app.path).unwrap();
        let tables: Vec<String> = {
            let mut statement = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        for expected in [
            "backup_v2_catalogs",
            "backup_v2_collections",
            "backup_v2_identity_snapshots",
            "backup_v2_private_blocks",
            "used_request_nonces",
        ] {
            assert!(
                tables.iter().any(|table| table == expected),
                "missing active table {expected}"
            );
        }
        assert!(!tables.iter().any(|table| table == "backups"));
        assert!(!tables.iter().any(|table| table == "backup_revisions"));
        assert!(
            !tables
                .iter()
                .any(|table| table.contains("head") || table.contains("credential"))
        );

        let columns: Vec<(String, i64)> = {
            let mut statement = conn
                .prepare("PRAGMA table_info(backup_v2_collections)")
                .unwrap();
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(1)?, row.get::<_, i64>(3)?))
                })
                .unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        assert!(columns.iter().any(|(name, _)| name == "catalog_salt"));
        assert!(!columns.iter().any(|(name, _)| name == "kdf_json"));
        assert!(
            columns
                .iter()
                .any(|(name, not_null)| name == "recovery_authority" && *not_null == 1)
        );
    }

    #[test]
    fn request_signature_domain_is_unversioned() {
        assert_eq!(REQUEST_SIGNATURE_DOMAIN, "aimail.person-backup.request");
        assert!(!REQUEST_SIGNATURE_DOMAIN.contains("/v1"));
    }

    #[test]
    fn crate_has_no_chain_owner_state_dependency() {
        let manifest = include_str!("../Cargo.toml");
        assert!(!manifest.contains("chain-owner-sdk"));
        assert!(!manifest.contains("centralized-chain-service"));
        assert!(!manifest.contains("centralized-chain"));
        // `lib.rs` intentionally does not import either chain-owner crate; the
        // manifest assertion above proves the independent dependency boundary.
    }
}
