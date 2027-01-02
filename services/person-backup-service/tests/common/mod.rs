#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_arguments
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use did_sdk::backup_authorization::{
    BackupAuthorization, BackupAuthorizationOperation, BackupCapability, BackupHttpMethod,
    BackupPayloadClass, PERSON_BACKUP_AUTHORIZATION_PROFILE, backup_request_body_digest,
};
use did_sdk::backup_v2::{
    BackupCatalog, catalog_object_ref, identity_snapshot_ref, private_data_block_ref,
};
use did_sdk::host::{
    HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostKeyBinding, host_id_from_key_seed,
};
use did_sdk::host_lifecycle::{
    HOST_LIFECYCLE_STATUS_PROFILE, HOST_LIFECYCLE_STATUS_PROOF_DOMAIN, HOST_RESERVATION_PROFILE,
    HiaState, HostBootstrapAcceptance, HostClaim, HostClaimState, HostCurrentnessBundle,
    HostIdentityAnchorV3, HostLifecycleStatus, HostProof, HostReservation, HostReservationBody,
    PERSON_HOST_CURRENTNESS_PROFILE, PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
    PROVIDER_RESERVATION_AUTHORIZATION_PROFILE, ProviderReservationAuthorization, ReservationKind,
};
use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
use did_sdk::keyvault_core::sd::base64url_encode;
use did_sdk::person_control::{
    BackupHead, InitialRegistrationBody, PersonActiveHost, PersonControlState,
};
use did_sdk::{
    CATALOG_SALT_BYTES, CanonicalNickname, CollectionKeyMaterial, KUnlock, NewProfilePassphrase,
    PassphraseContext, PersonId,
};
use person_backup_service::{PersonBackupConfig, build_router_from_config};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

pub const A_SEED: [u8; 32] = [0x21; 32];
pub const R_SEED: [u8; 32] = [0x22; 32];
pub const HOST_SEED: [u8; 32] = [0x23; 32];
pub const CHAIN_SEED: [u8; 32] = [0x01; 32];
pub const PROVIDER_SEED: [u8; 32] = [0x05; 32];
pub const PERSON_ID: &str = "person:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const CATALOG_CREATED_AT: &str = "2027-01-02T00:00:00Z";
pub const PROVIDER_ID: &str = "test-provider";
pub const PROVIDER_SERVICE_ID: &str = "did:web:provider.example";
pub const PROVIDER_METHOD: &str = "did:web:provider.example#person-issuer";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn fresh_nonce() -> String {
    format!("{:064x}", NONCE_COUNTER.fetch_add(1, Ordering::Relaxed))
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn did(seed: [u8; 32]) -> String {
    host_id_from_key_seed(&seed)
}

pub fn digest(tag: u8) -> String {
    format!("blake2b:{}", format!("{tag:02x}").repeat(32))
}

pub fn host_binding(seed: &[u8; 32]) -> HostKeyBinding {
    let mut binding = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.to_string(),
        host_id: did(*seed),
        issued_at: 100,
        valid_from: Some(100),
        valid_until: None,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: "test.provider".to_string(),
        signature: Vec::new(),
    };
    binding.signature = sign_with_seed(seed, &binding.signing_input());
    binding
}

pub struct ChainFixture {
    pub host_key_binding: HostKeyBinding,
    pub pcs: PersonControlState,
    pub bundle: HostCurrentnessBundle,
}

pub fn chain_fixture() -> ChainFixture {
    chain_fixture_with(HOST_SEED, A_SEED, R_SEED)
}

pub fn chain_fixture_with(host_seed: [u8; 32], a_seed: [u8; 32], r_seed: [u8; 32]) -> ChainFixture {
    let host_binding = host_binding(&host_seed);
    let host_id = did(host_seed);
    let a = did(a_seed);
    let r = did(r_seed);
    let authorization = ProviderReservationAuthorization {
        profile: PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.to_string(),
        provider_id: PROVIDER_ID.to_string(),
        provider_service_id: PROVIDER_SERVICE_ID.to_string(),
        verification_method: PROVIDER_METHOD.to_string(),
        reservation_nonce: "11".repeat(32),
        person_id: PERSON_ID.to_string(),
        person_authority: a.clone(),
        recovery_authority: r.clone(),
        host_id: host_id.clone(),
        host_key_binding_hash: host_binding.binding_hash(),
        issued_at: 1000,
        expires_at: 1600,
        provider_signature: String::new(),
    }
    .sign(&PROVIDER_SEED)
    .unwrap();
    let body = HostReservationBody {
        profile: HOST_RESERVATION_PROFILE.to_string(),
        kind: ReservationKind::Enrollment,
        host_id: host_id.clone(),
        host_key_binding_hash: host_binding.binding_hash(),
        person_id: PERSON_ID.to_string(),
        person_authority: a.clone(),
        recovery_authority: r.clone(),
        reservation_nonce: "11".repeat(32),
        provider_id: Some(PROVIDER_ID.to_string()),
        provider_authorization: Some(authorization.clone()),
        provider_authorization_digest: Some(authorization.provider_authorization_digest().unwrap()),
        previous_epoch: None,
        previous_state_digest: None,
    };
    let reservation = HostReservation::sign_enrollment(
        body.clone(),
        host_binding.clone(),
        &a_seed,
        &r_seed,
        &host_seed,
    )
    .unwrap();
    let bootstrap = reservation
        .build_bootstrap_binding(200, &CHAIN_SEED)
        .unwrap();
    let acceptance = HostBootstrapAcceptance::for_binding(
        &bootstrap,
        PERSON_ID.to_string(),
        a.clone(),
        r.clone(),
        210,
        &host_seed,
    )
    .unwrap();
    let hia = HostIdentityAnchorV3::for_acceptance(&acceptance, &bootstrap, &host_seed).unwrap();
    let initial = InitialRegistrationBody {
        provider_id: PROVIDER_ID.to_string(),
        person_id: PERSON_ID.to_string(),
        canonical_nickname: "alice-backup".to_string(),
        active_host: PersonActiveHost {
            host_id: host_id.clone(),
            host_key_binding_hash: host_binding.binding_hash(),
            hia_id: bootstrap.reserved_hia_id.clone(),
            person_authority: a,
        },
        recovery_authority: r,
    };
    let pcs = PersonControlState::initial(&initial).unwrap();
    let claim = HostClaim {
        profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
        host_id: host_id.clone(),
        host_key_binding_hash: host_binding.binding_hash(),
        person_id: PERSON_ID.to_string(),
        reservation_kind: ReservationKind::Enrollment,
        provider_id: Some(PROVIDER_ID.to_string()),
        provider_authorization_digest: Some(authorization.provider_authorization_digest().unwrap()),
        person_authority: pcs.active_host.person_authority.clone(),
        recovery_authority: pcs.recovery_authority.clone(),
        hia_id: bootstrap.reserved_hia_id.clone(),
        reservation_id: bootstrap.reservation_id.clone(),
        state: HostClaimState::Active,
        reserved_at: bootstrap.issued_at,
        activated_at: Some(300),
        retired_at: None,
        retirement_reason: None,
        retirement_id: None,
    };
    let lifecycle = HostLifecycleStatus {
        profile: HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
        host_id: claim.host_id.clone(),
        host_key_binding_hash: claim.host_key_binding_hash.clone(),
        hia_id: claim.hia_id.clone(),
        host_claim_state: HostClaimState::Active,
        hia_state: Some(HiaState::Active),
        retirement_id: None,
        state_version: 40,
        audit_id: 41,
    };
    let bundle = HostCurrentnessBundle {
        profile: PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
        person_id: PERSON_ID.to_string(),
        state_version: 40,
        audit_id: 41,
        person_control_state: pcs.clone(),
        host_claim: claim,
        host_identity_anchor: hia,
        host_bootstrap_acceptance: acceptance,
        host_lifecycle: lifecycle.clone(),
    };
    ChainFixture {
        host_key_binding: host_binding,
        pcs,
        bundle,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainMode {
    Current,
    HiaRevoked,
    HiaExpired,
    HiaRevokedLifecycleUnavailable,
    HiaRevokedLifecycleInconsistent,
    HostRetired,
    PersonTombstoned,
    PersonTombstonedLifecycleUnavailable,
    PersonTombstonedLifecycleActive,
    Reserved,
    LifecycleRaw410,
    Pending,
    Unavailable,
}

struct MockInner {
    bundle: HostCurrentnessBundle,
    lifecycle: HostLifecycleStatus,
    mode: ChainMode,
    schedule: Option<(u64, ChainMode)>,
}

#[derive(Clone)]
pub struct MockChain {
    inner: Arc<Mutex<MockInner>>,
    pub endpoint: String,
    pub currentness_nonces: Arc<Mutex<Vec<String>>>,
    pub lifecycle_nonces: Arc<Mutex<Vec<String>>>,
    currentness_hits: Arc<AtomicU64>,
    lifecycle_hits: Arc<AtomicU64>,
}

impl MockChain {
    pub async fn start(fixture: ChainFixture) -> Self {
        let lifecycle = fixture.bundle.host_lifecycle.clone();
        let inner = Arc::new(Mutex::new(MockInner {
            bundle: fixture.bundle,
            lifecycle,
            mode: ChainMode::Current,
            schedule: None,
        }));
        let currentness_nonces = Arc::new(Mutex::new(Vec::new()));
        let lifecycle_nonces = Arc::new(Mutex::new(Vec::new()));
        let currentness_hits = Arc::new(AtomicU64::new(0));
        let lifecycle_hits = Arc::new(AtomicU64::new(0));
        let state = Self {
            inner,
            endpoint: String::new(),
            currentness_nonces: currentness_nonces.clone(),
            lifecycle_nonces: lifecycle_nonces.clone(),
            currentness_hits: currentness_hits.clone(),
            lifecycle_hits: lifecycle_hits.clone(),
        };
        let app_state = state.clone();
        let app = Router::new()
            .route(
                "/person-control-states/{person_id}/host-currentness",
                get(mock_currentness),
            )
            .route("/hosts/{host_id}/lifecycle-status", get(mock_lifecycle))
            .with_state(app_state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut result = state;
        result.endpoint = format!("http://{addr}");
        result
    }

    pub fn set_mode(&self, mode: ChainMode) {
        self.inner.lock().unwrap().mode = mode;
    }

    pub fn set_mode_after_currentness_hits(&self, hit: u64, mode: ChainMode) {
        self.inner.lock().unwrap().schedule = Some((hit, mode));
    }

    pub fn currentness_hits(&self) -> u64 {
        self.currentness_hits.load(Ordering::SeqCst)
    }

    pub fn lifecycle_hits(&self) -> u64 {
        self.lifecycle_hits.load(Ordering::SeqCst)
    }

    pub fn set_head(&self, active_backup_set_id: Option<&str>, revision: u64, digest_value: &str) {
        let mut inner = self.inner.lock().unwrap();
        let pcs = &mut inner.bundle.person_control_state;
        match active_backup_set_id {
            Some(id) => {
                pcs.active_backup_set_id = Some(id.to_string());
                pcs.backup_head = Some(BackupHead {
                    revision,
                    digest: digest_value.to_string(),
                    anchored_at: now_unix(),
                });
            }
            None => {
                pcs.active_backup_set_id = None;
                pcs.backup_head = None;
            }
        }
    }

    pub fn pcs(&self) -> PersonControlState {
        self.inner
            .lock()
            .unwrap()
            .bundle
            .person_control_state
            .clone()
    }

    pub fn set_bundle(&self, bundle: HostCurrentnessBundle) {
        let mut inner = self.inner.lock().unwrap();
        inner.bundle = bundle.clone();
        inner.lifecycle = bundle.host_lifecycle;
        inner.mode = ChainMode::Current;
    }

    pub fn set_state_version(&self, version: u64, audit: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.bundle.state_version = version;
        inner.bundle.audit_id = audit;
        inner.bundle.host_lifecycle.state_version = version;
        inner.bundle.host_lifecycle.audit_id = audit;
        inner.lifecycle.state_version = version;
        inner.lifecycle.audit_id = audit;
    }
}

fn nonce_from_query(query: Option<&str>) -> Result<String, (StatusCode, Json<Value>)> {
    let Some(query) = query else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"code":"INVALID_ARGUMENT","message":"nonce missing"})),
        ));
    };
    let nonce = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("nonce="))
        .unwrap_or_default();
    if nonce.len() != 64
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"code":"INVALID_ARGUMENT","message":"nonce malformed"})),
        ));
    }
    Ok(nonce.to_string())
}

fn retired_lifecycle(base: &HostLifecycleStatus) -> HostLifecycleStatus {
    let mut status = base.clone();
    status.host_claim_state = HostClaimState::Retired;
    status.hia_state = Some(HiaState::Retired);
    status.retirement_id = Some(digest_value(0x44));
    status
}

fn digest_value(tag: u8) -> String {
    format!("blake2b:{}", format!("{tag:02x}").repeat(32))
}

async fn mock_currentness(
    State(mock): State<MockChain>,
    Path(_person): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if !mock_auth_present(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code":"UNAUTHORIZED","message":"loopback auth missing"})),
        )
            .into_response();
    }
    let hit = mock.currentness_hits.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut inner = mock.inner.lock().unwrap();
        if let Some((threshold, mode)) = inner.schedule
            && hit >= threshold
        {
            inner.mode = mode;
            inner.schedule = None;
        }
    }
    let Ok(nonce) = nonce_from_query(query.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"code":"INVALID_ARGUMENT","message":"nonce malformed"})),
        )
            .into_response();
    };
    mock.currentness_nonces.lock().unwrap().push(nonce.clone());
    let (mode, bundle) = {
        let inner = mock.inner.lock().unwrap();
        (inner.mode, inner.bundle.clone())
    };
    match mode {
        ChainMode::Current => sign_currentness(bundle, &nonce).into_response(),
        ChainMode::HiaRevoked
        | ChainMode::HiaRevokedLifecycleUnavailable
        | ChainMode::HiaRevokedLifecycleInconsistent => {
            let mut revoked = bundle;
            revoked.host_lifecycle.hia_state = Some(HiaState::Revoked);
            sign_currentness(revoked, &nonce).into_response()
        }
        ChainMode::HiaExpired => {
            let mut expired = bundle;
            expired.host_lifecycle.hia_state = Some(HiaState::Expired);
            sign_currentness(expired, &nonce).into_response()
        }
        ChainMode::HostRetired | ChainMode::Reserved | ChainMode::LifecycleRaw410 => (
            StatusCode::CONFLICT,
            Json(json!({"code":"CURRENTNESS_INVARIANT_VIOLATION","message":"not current"})),
        )
            .into_response(),
        ChainMode::PersonTombstoned
        | ChainMode::PersonTombstonedLifecycleUnavailable
        | ChainMode::PersonTombstonedLifecycleActive => (
            StatusCode::GONE,
            Json(json!({"code":"PERSON_TOMBSTONED","message":"tombstoned"})),
        )
            .into_response(),
        ChainMode::Pending => (
            StatusCode::NOT_FOUND,
            Json(json!({"code":"PERSON_CONTROL_STATE_NOT_FOUND","message":"pending"})),
        )
            .into_response(),
        ChainMode::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"code":"ATTESTATION_UNAVAILABLE","message":"unavailable"})),
        )
            .into_response(),
    }
}

fn sign_currentness(bundle: HostCurrentnessBundle, nonce: &str) -> Json<HostProof> {
    let proof = HostProof::sign(
        serde_json::to_value(bundle).unwrap(),
        PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
        nonce,
        now_unix(),
        &CHAIN_SEED,
    )
    .unwrap();
    Json(proof)
}

async fn mock_lifecycle(
    State(mock): State<MockChain>,
    Path(_host): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if !mock_auth_present(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"code":"UNAUTHORIZED","message":"loopback auth missing"})),
        )
            .into_response();
    }
    mock.lifecycle_hits.fetch_add(1, Ordering::SeqCst);
    let Ok(nonce) = nonce_from_query(query.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"code":"INVALID_ARGUMENT","message":"nonce malformed"})),
        )
            .into_response();
    };
    mock.lifecycle_nonces.lock().unwrap().push(nonce.clone());
    let (mode, lifecycle) = {
        let inner = mock.inner.lock().unwrap();
        (inner.mode, inner.lifecycle.clone())
    };
    let status = match mode {
        ChainMode::Pending => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"code":"HOST_CLAIM_NOT_FOUND","message":"pending"})),
            )
                .into_response();
        }
        ChainMode::HostRetired | ChainMode::PersonTombstoned => retired_lifecycle(&lifecycle),
        ChainMode::HiaRevoked => {
            let mut status = lifecycle;
            status.hia_state = Some(HiaState::Revoked);
            status
        }
        ChainMode::HiaExpired => {
            let mut status = lifecycle;
            status.hia_state = Some(HiaState::Expired);
            status
        }
        ChainMode::HiaRevokedLifecycleUnavailable
        | ChainMode::PersonTombstonedLifecycleUnavailable
        | ChainMode::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"code":"ATTESTATION_UNAVAILABLE","message":"unavailable"})),
            )
                .into_response();
        }
        ChainMode::LifecycleRaw410 => {
            return (
                StatusCode::GONE,
                Json(json!({"code":"HOST_CLAIM_RETIRED","message":"retired"})),
            )
                .into_response();
        }
        ChainMode::Reserved => {
            let mut status = lifecycle;
            status.host_claim_state = HostClaimState::Reserved;
            status.hia_state = None;
            status.retirement_id = None;
            status
        }
        _ => lifecycle,
    };
    let proof = HostProof::sign(
        serde_json::to_value(status).unwrap(),
        HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
        &nonce,
        now_unix(),
        &CHAIN_SEED,
    )
    .unwrap();
    Json(proof).into_response()
}

fn mock_auth_present(headers: &HeaderMap) -> bool {
    headers
        .get("x-chain-owner-test")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == "test-loopback-secret")
}

pub struct TestApp {
    pub app: Router,
    pub _temp: TempDir,
    pub chain: MockChain,
    pub material: CollectionKeyMaterial,
    pub binding: BackupAuthorization,
    pub binding_digest: String,
    pub initial_catalog: BackupCatalog,
    pub pcs: PersonControlState,
    pub config: PersonBackupConfig,
}

#[derive(Debug)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: Value,
}

impl TestApp {
    pub async fn new() -> Self {
        let fixture = chain_fixture();
        let pcs = fixture.pcs.clone();
        let chain = MockChain::start(fixture).await;
        let nickname = CanonicalNickname::parse("alice-backup").unwrap();
        let context = PassphraseContext::new(nickname.clone());
        let passphrase = NewProfilePassphrase::new("wN4@qT8#xR2!vK7$", &context).unwrap();
        let unlock = KUnlock::generate().unwrap();
        let salt = [0x5Au8; CATALOG_SALT_BYTES];
        let material =
            CollectionKeyMaterial::derive(&nickname, &passphrase, &unlock, &salt).unwrap();
        let person_id = PersonId::parse(PERSON_ID).unwrap();
        let writer = material.writer_authority();
        let initial_catalog = {
            let mut catalog = BackupCatalog::build(
                &material,
                salt,
                person_id.clone(),
                writer.clone(),
                did(R_SEED),
                CATALOG_CREATED_AT,
            )
            .unwrap();
            let signature = material.sign_writer_request(&catalog.owner_signing_input().unwrap());
            catalog.seal(&writer, &signature).unwrap();
            catalog
        };
        let initial_digest = initial_catalog.catalog_digest().unwrap();
        let binding = BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation: BackupAuthorizationOperation::CollectionBinding,
            backup_set_id: material.backup_set_id().to_string(),
            nonce: fresh_nonce(),
            issued_at: now_unix(),
            person_id: Some(person_id),
            person_authority: Some(did(A_SEED)),
            recovery_authority: Some(did(R_SEED)),
            host_id: Some(did(HOST_SEED)),
            host_key_binding_hash: Some(pcs.active_host.host_key_binding_hash.clone()),
            hia_id: Some(pcs.active_host.hia_id.clone()),
            pcs_epoch: Some(pcs.epoch),
            pcs_state_digest: Some(pcs.state_digest.clone()),
            owner_authority: Some(writer),
            backup_access_authority: Some(material.access_authority().to_string()),
            catalog_salt: Some(base64url_encode(&salt)),
            catalog_created_at: Some(CATALOG_CREATED_AT.to_string()),
            initial_catalog_digest: Some(initial_digest),
            collection_binding_digest: None,
            capability: None,
            method: None,
            target: None,
            body_digest: None,
            payload_class: None,
            object_ref: None,
            person_authority_signature: None,
            host_key_signature: None,
            capability_signature: None,
        }
        .sign_person_authority(&A_SEED)
        .unwrap()
        .sign_host_key(&HOST_SEED)
        .unwrap();
        let binding_digest = binding.collection_binding_digest().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let config = PersonBackupConfig::from_toml(&format!(
            "[service]\nenabled = true\nlisten = \"127.0.0.1:0\"\nrate_limit_v2_requests_per_window = 10000\n[storage]\npath = \"{}\"\n[chain_owner]\nendpoint = \"{}\"\nattestation_signer_dids = [\"{}\"]\ntimeout_ms = 2000\nloopback_auth_header = \"x-chain-owner-test\"\nloopback_auth_secret = \"test-loopback-secret\"\n",
            temp.path().join("backup.sqlite").display(),
            chain.endpoint,
            did(CHAIN_SEED)
        ))
        .unwrap();
        let app = build_router_from_config(config.clone()).unwrap();
        Self {
            app,
            _temp: temp,
            chain,
            material,
            binding,
            binding_digest,
            initial_catalog,
            pcs,
            config,
        }
    }

    pub fn binding_body(&self) -> Vec<u8> {
        serde_json::to_vec(&self.binding).unwrap()
    }

    /// Build a second independently-keyed collection binding for the same Person/Host generation.
    pub fn extra_binding(&self) -> BackupAuthorization {
        let nickname = CanonicalNickname::parse("bob-backup").unwrap();
        let context = PassphraseContext::new(nickname.clone());
        let passphrase = NewProfilePassphrase::new("wN4@qT8#xR2!vK7$", &context).unwrap();
        let unlock = KUnlock::generate().unwrap();
        let salt = [0x5Bu8; CATALOG_SALT_BYTES];
        let material =
            CollectionKeyMaterial::derive(&nickname, &passphrase, &unlock, &salt).unwrap();
        let writer = material.writer_authority();
        let mut catalog = BackupCatalog::build(
            &material,
            salt,
            PersonId::parse(PERSON_ID).unwrap(),
            writer.clone(),
            did(R_SEED),
            CATALOG_CREATED_AT,
        )
        .unwrap();
        let signature = material.sign_writer_request(&catalog.owner_signing_input().unwrap());
        catalog.seal(&writer, &signature).unwrap();
        let initial_digest = catalog.catalog_digest().unwrap();
        let mut binding = self.binding.clone();
        binding.nonce = fresh_nonce();
        binding.issued_at = now_unix();
        binding.backup_set_id = material.backup_set_id().to_string();
        binding.owner_authority = Some(writer);
        binding.backup_access_authority = Some(material.access_authority().to_string());
        binding.catalog_salt = Some(base64url_encode(&salt));
        binding.initial_catalog_digest = Some(initial_digest);
        binding.person_authority_signature = None;
        binding.host_key_signature = None;
        binding
            .sign_person_authority(&A_SEED)
            .unwrap()
            .sign_host_key(&HOST_SEED)
            .unwrap()
    }

    pub fn rebuild_with_total_limit(&mut self, limit: u64) {
        self.config.limits.max_v2_collection_total_bytes = limit;
        self.app = build_router_from_config(self.config.clone()).unwrap();
    }

    pub fn rebuild_with_identity_object_limit(&mut self, limit: u64) {
        self.config.limits.max_v2_identity_object_bytes = limit;
        self.app = build_router_from_config(self.config.clone()).unwrap();
    }

    pub fn rebuild_with_rate_limit(&mut self, requests_per_window: u64) {
        self.config.service.rate_limit_v2_requests_per_window = requests_per_window;
        self.app = build_router_from_config(self.config.clone()).unwrap();
    }

    pub fn binding_target(&self) -> String {
        format!("/person-backups/{}/binding", self.binding.backup_set_id)
    }

    pub async fn send(&self, request: Request<Body>) -> TestResponse {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        TestResponse {
            status,
            headers,
            body,
        }
    }

    pub async fn post_binding(&self) -> TestResponse {
        let request = Request::builder()
            .method("POST")
            .uri(self.binding_target())
            .header("content-type", "application/json")
            .body(Body::from(self.binding_body()))
            .unwrap();
        self.send(request).await
    }

    pub fn sign_request(
        &self,
        authorization: &BackupAuthorization,
        method: &str,
        target: &str,
        body: Option<&Value>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(target).header(
            "x-person-backup-authorization",
            base64url_encode(&serde_json::to_vec(authorization).unwrap()),
        );
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        builder
            .body(body.map_or_else(Body::empty, |value| {
                Body::from(serde_json::to_vec(value).unwrap())
            }))
            .unwrap()
    }

    pub fn request_authorization(
        &self,
        method: BackupHttpMethod,
        target: &str,
        payload_class: Option<BackupPayloadClass>,
        object_ref: Option<&str>,
        body: Option<&Value>,
        capability: BackupCapability,
        sign_host: bool,
        sign_person: bool,
    ) -> BackupAuthorization {
        let binding = &self.binding;
        let mut authorization = BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation: BackupAuthorizationOperation::Request,
            backup_set_id: binding.backup_set_id.clone(),
            nonce: fresh_nonce(),
            issued_at: now_unix(),
            person_id: binding.person_id.clone(),
            person_authority: binding.person_authority.clone(),
            recovery_authority: binding.recovery_authority.clone(),
            host_id: binding.host_id.clone(),
            host_key_binding_hash: binding.host_key_binding_hash.clone(),
            hia_id: binding.hia_id.clone(),
            pcs_epoch: binding.pcs_epoch,
            pcs_state_digest: binding.pcs_state_digest.clone(),
            owner_authority: None,
            backup_access_authority: None,
            catalog_salt: None,
            catalog_created_at: None,
            initial_catalog_digest: None,
            collection_binding_digest: Some(self.binding_digest.clone()),
            capability: Some(capability),
            method: Some(method),
            target: Some(target.to_string()),
            body_digest: body.map(|value| backup_request_body_digest(value).unwrap()),
            payload_class,
            object_ref: object_ref.map(str::to_string),
            person_authority_signature: None,
            host_key_signature: None,
            capability_signature: None,
        };
        if sign_host {
            authorization = authorization.sign_host_key(&HOST_SEED).unwrap();
        }
        if sign_person {
            authorization = authorization.sign_person_authority(&A_SEED).unwrap();
        }
        authorization
            .sign_capability_with_material(&self.material)
            .unwrap()
    }

    pub fn read_authorization(
        &self,
        target: &str,
        capability: BackupCapability,
    ) -> BackupAuthorization {
        self.request_authorization(
            BackupHttpMethod::Get,
            target,
            None,
            None,
            None,
            capability,
            false,
            false,
        )
    }

    pub fn probe_authorization(&self, capability: BackupCapability) -> BackupAuthorization {
        let target = self.binding_target();
        let binding = &self.binding;
        let authorization = BackupAuthorization {
            profile: PERSON_BACKUP_AUTHORIZATION_PROFILE.to_string(),
            operation: BackupAuthorizationOperation::BindingProbe,
            backup_set_id: binding.backup_set_id.clone(),
            nonce: fresh_nonce(),
            issued_at: now_unix(),
            person_id: None,
            person_authority: None,
            recovery_authority: None,
            host_id: None,
            host_key_binding_hash: None,
            hia_id: None,
            pcs_epoch: None,
            pcs_state_digest: None,
            owner_authority: None,
            backup_access_authority: None,
            catalog_salt: None,
            catalog_created_at: None,
            initial_catalog_digest: None,
            collection_binding_digest: None,
            capability: Some(capability),
            method: Some(BackupHttpMethod::Get),
            target: Some(target),
            body_digest: None,
            payload_class: None,
            object_ref: None,
            person_authority_signature: None,
            host_key_signature: None,
            capability_signature: None,
        };
        authorization
            .sign_capability_with_material(&self.material)
            .unwrap()
    }

    pub async fn bind(&self) -> TestResponse {
        self.post_binding().await
    }

    pub async fn put_catalog(
        &self,
        catalog: &BackupCatalog,
        path: &str,
        method: &str,
    ) -> TestResponse {
        let value = serde_json::to_value(catalog).unwrap();
        let target = if path.is_empty() {
            format!(
                "/person-backups/{}/catalog/{}",
                self.binding.backup_set_id, catalog.catalog_revision
            )
        } else {
            format!("/person-backups/{}{path}", self.binding.backup_set_id)
        };
        let object_ref = catalog_object_ref(&self.binding.backup_set_id, catalog.catalog_revision);
        let method_enum = if method == "POST" {
            BackupHttpMethod::Post
        } else {
            BackupHttpMethod::Put
        };
        let authorization = self.request_authorization(
            method_enum,
            &target,
            Some(BackupPayloadClass::Catalog),
            Some(&object_ref),
            Some(&value),
            BackupCapability::Writer,
            true,
            false,
        );
        self.send(self.sign_request(&authorization, method, &target, Some(&value)))
            .await
    }

    pub async fn publish_catalog(&self, catalog: &BackupCatalog) -> TestResponse {
        self.put_catalog(catalog, "/catalog/publish", "POST").await
    }

    pub async fn put_identity(
        &self,
        snapshot: &did_sdk::backup_v2::IdentitySnapshot,
    ) -> TestResponse {
        let value = serde_json::to_value(snapshot).unwrap();
        let target = format!(
            "/person-backups/{}/identity/{}/{}",
            self.binding.backup_set_id, snapshot.host_id, snapshot.identity_version
        );
        let object_ref = identity_snapshot_ref(
            &self.binding.backup_set_id,
            &snapshot.host_id,
            snapshot.identity_version,
        );
        let authorization = self.request_authorization(
            BackupHttpMethod::Put,
            &target,
            Some(BackupPayloadClass::IdentityPayloadV2),
            Some(&object_ref),
            Some(&value),
            BackupCapability::Writer,
            true,
            true,
        );
        self.send(self.sign_request(&authorization, "PUT", &target, Some(&value)))
            .await
    }

    pub async fn put_private(&self, block: &did_sdk::backup_v2::PrivateDataBlock) -> TestResponse {
        let value = serde_json::to_value(block).unwrap();
        let target = format!(
            "/person-backups/{}/private/{}/{}",
            self.binding.backup_set_id, block.date, block.sequence
        );
        let object_ref =
            private_data_block_ref(&self.binding.backup_set_id, &block.date, block.sequence);
        let authorization = self.request_authorization(
            BackupHttpMethod::Put,
            &target,
            Some(BackupPayloadClass::PrivateBlock),
            Some(&object_ref),
            Some(&value),
            BackupCapability::Writer,
            true,
            false,
        );
        self.send(self.sign_request(&authorization, "PUT", &target, Some(&value)))
            .await
    }

    pub async fn get_private(&self, date: &str, sequence: u64) -> TestResponse {
        let target = format!(
            "/person-backups/{}/private/{date}/{sequence}",
            self.binding.backup_set_id
        );
        let authorization = self.read_authorization(&target, BackupCapability::Reader);
        self.send(self.sign_request(&authorization, "GET", &target, None))
            .await
    }

    pub async fn get_catalog(&self, revision: Option<u64>) -> TestResponse {
        let target = match revision {
            Some(revision) => format!(
                "/person-backups/{}/catalog/{revision}",
                self.binding.backup_set_id
            ),
            None => format!("/person-backups/{}/catalog", self.binding.backup_set_id),
        };
        let authorization = self.read_authorization(&target, BackupCapability::Reader);
        self.send(self.sign_request(&authorization, "GET", &target, None))
            .await
    }
}

pub fn response_json(response: TestResponse) -> Value {
    response.body
}
