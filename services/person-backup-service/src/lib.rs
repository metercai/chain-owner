//! Independent Person Backup Service — backup v2 only.
//!
//! This opaque-ciphertext storage service exposes the did-sdk `backup_v2`
//! collection/catalog/object API: signed catalogs, per-host identity
//! snapshots, and dated private blocks. It has its own binary, TOML config
//! and SQLite store; it never reads chain-owner State/anchors and never
//! decrypts backup content. The legacy v1 single-envelope routes are not
//! mounted; existing v1 tables are retained inert for operator disposition.

mod backup_v2;
mod config;
mod error;
mod rate_limit;
mod request_auth;

pub use config::{LimitsSection, PersonBackupConfig, ServiceSection, StorageSection};
pub use error::BackupError;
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

// Legacy v1 payload schema, retained so already-stored rows (and the shared request-nonce
// table) remain structurally intact. No v1 route is mounted and v2 never reads these
// v1 payload tables; operators retain them inert per the service contract.
const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS backups (
    backup_id TEXT PRIMARY KEY,
    owner_authority TEXT NOT NULL,
    recovery_authority TEXT,
    backup_access_authority TEXT,
    scope TEXT NOT NULL,
    latest_revision INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    retired_at INTEGER
);
CREATE TABLE IF NOT EXISTS backup_revisions (
    backup_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    scope TEXT NOT NULL,
    digest TEXT NOT NULL,
    ciphertext_len INTEGER NOT NULL,
    envelope_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    envelope_json TEXT NOT NULL,
    PRIMARY KEY (backup_id, revision),
    FOREIGN KEY (backup_id) REFERENCES backups(backup_id) ON DELETE CASCADE
);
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

/// Validate an opaque v2 backup_set_id (one URL path segment; no control characters or slashes).
fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
    if backup_id.is_empty()
        || backup_id.len() > 512
        || backup_id
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\'))
    {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_id",
            "backup_id must be a non-empty did-sdk backup identifier of at most 512 bytes, usable as one URL path segment (no control characters or slashes)",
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
    migrate_schema(&conn).map_err(db_error)?;
    backup_v2::initialize_schema(&conn)?;
    let v2_rate_limiter = V2RateLimiter::new(config.service.rate_limit_v2_max_signers);
    Ok(Arc::new(BackupState {
        config,
        db: Mutex::new(conn),
        v2_rate_limiter,
    }))
}

/// Additive legacy-schema migration retained for structurally intact old v1 files.
/// v1 payload data is never served or deleted by this service.
fn migrate_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    let has_backup_access_authority = {
        let mut statement = conn.prepare("PRAGMA table_info(backups)")?;
        let mut rows = statement.query([])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            let column_name: String = row.get(1)?;
            if column_name == "backup_access_authority" {
                found = true;
            }
        }
        found
    };
    if !has_backup_access_authority {
        conn.execute_batch("ALTER TABLE backups ADD COLUMN backup_access_authority TEXT")?;
    }
    Ok(())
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
        "api_version": "v2",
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
    use crate::config::{LimitsSection, ServiceSection, StorageSection};
    use crate::request_auth::{
        NONCE_HEADER, SIGNATURE_HEADER, SIGNER_HEADER, TIMESTAMP_HEADER, body_sha256_hex,
        request_signing_text,
    };
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use did_sdk::backup::{BackupStoreSnapshot, PERSON_BACKUP_STORE_SNAPSHOT_PROFILE};
    use did_sdk::backup_v2::BackupCatalog;
    use did_sdk::{BackupAccessAuthority, RecoveryPassphrase};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tempfile::{TempDir, tempdir};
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

    impl RequestSigner for BackupAccessAuthority {
        fn signer_did(&self) -> &str {
            self.did()
        }

        fn signer_signature(&self, message: &[u8]) -> Vec<u8> {
            self.sign(message).to_vec()
        }
    }

    struct TestApp {
        router: Router,
        _dir: TempDir,
    }

    fn test_app(limits: LimitsSection) -> TestApp {
        test_app_with_service(
            limits,
            ServiceSection {
                enabled: true,
                ..ServiceSection::default()
            },
        )
    }

    fn test_app_with_service(limits: LimitsSection, service: ServiceSection) -> TestApp {
        let dir = tempdir().unwrap();
        let config = PersonBackupConfig {
            service,
            storage: StorageSection {
                path: dir
                    .path()
                    .join("person-backups.sqlite")
                    .to_string_lossy()
                    .to_string(),
            },
            limits,
        };
        TestApp {
            router: build_router_from_config(config).unwrap(),
            _dir: dir,
        }
    }

    fn default_app() -> TestApp {
        test_app(LimitsSection {
            max_identity_bytes: 65_536,
            max_full_bytes: 65_536,
            ..LimitsSection::default()
        })
    }

    fn nonce() -> String {
        let serial = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let digest = Sha256::digest(format!("person-backup-nonce-{serial}").as_bytes());
        hex::encode(&digest[..16])
    }

    fn signed_request<S: RequestSigner + ?Sized>(
        method: &str,
        target: &str,
        signer: &S,
        body: Vec<u8>,
        timestamp: u64,
        nonce: &str,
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
        Request::builder()
            .method(method)
            .uri(target)
            .header(SIGNER_HEADER, signer_did)
            .header(TIMESTAMP_HEADER, timestamp.to_string())
            .header(NONCE_HEADER, nonce)
            .header(SIGNATURE_HEADER, signature)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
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

    const TEST_PASSPHRASE: &str = "person-backup-service-test-passphrase";

    fn test_passphrase() -> RecoveryPassphrase {
        RecoveryPassphrase::new(TEST_PASSPHRASE).unwrap()
    }

    fn access_authority_for(backup_id: &str) -> BackupAccessAuthority {
        BackupAccessAuthority::derive(&test_passphrase(), backup_id).unwrap()
    }

    fn owner_and_recovery() -> (TestSigner, TestSigner) {
        (TestSigner::new("owner"), TestSigner::new("recovery"))
    }

    const V2_CREATED_AT: &str = "2026-12-30T00:00:00Z";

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

    fn new_v2_catalog(
        backup_set_id: &str,
        owner: &TestSigner,
        recovery: Option<&TestSigner>,
    ) -> BackupCatalog {
        let unsigned = BackupCatalog::build(
            &test_passphrase(),
            backup_set_id,
            v2_person_id(),
            owner.did.clone(),
            recovery.map(|signer| signer.did.clone()),
            V2_CREATED_AT,
        )
        .unwrap();
        sign_v2_catalog(unsigned, owner)
    }

    fn put_v2_catalog_request(
        backup_set_id: &str,
        catalog: &BackupCatalog,
        signer: &TestSigner,
    ) -> Request<Body> {
        let target = format!(
            "/person-backups/{backup_set_id}/catalog/{}",
            catalog.catalog_revision
        );
        let body = serde_json::to_vec(catalog).unwrap();
        signed_request("PUT", &target, signer, body, now_unix(), &nonce())
    }

    #[tokio::test]
    async fn backup_v2_catalog_create_and_fetch_latest_or_specific() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let backup_set_id = "backup-set-v2-catalog";
        let catalog = new_v2_catalog(backup_set_id, &owner, Some(&recovery));
        let digest = catalog.catalog_digest().unwrap();

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog, &owner),
        )
        .await;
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
        let app = default_app();
        let owner = TestSigner::new("v2-object-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-objects";
        let host_id = TestSigner::new("v2-host-a").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let access = access_authority_for(backup_set_id);
        let latest_identity_target = format!("/person-backups/{backup_set_id}/identity/{host_id}");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &latest_identity_target,
                &access,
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
                &access,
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
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog3, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        for target in [
            format!("/person-backups/{backup_set_id}/private/2026-12-30?sequence=1"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30"),
            format!("/person-backups/{backup_set_id}/private/2026-12-30/1"),
        ] {
            let (status, value) = send(
                &app.router,
                signed_request("GET", &target, &access, Vec::new(), now_unix(), &nonce()),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{value}");
            assert_eq!(value, serde_json::to_value(&block).unwrap());
        }
    }

    #[tokio::test]
    async fn backup_v2_access_authority_can_read_but_cannot_write() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-access";
        let host_id = TestSigner::new("v2-access-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, Some(&recovery));
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let access = access_authority_for(backup_set_id);
        let catalog_target = format!("/person-backups/{backup_set_id}/catalog");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["backup_access_authority"], access.did());

        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
                &access,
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
                    &access,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block = catalog2
            .seal_private_block(
                &passphrase,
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
                &access,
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
                &access,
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
        let app = default_app();
        let owner = TestSigner::new("v2-tamper-owner");
        let backup_set_id = "backup-set-v2-tamper";
        let catalog = new_v2_catalog(backup_set_id, &owner, None);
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog, &owner),
        )
        .await;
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
        let app = default_app();
        let owner = TestSigner::new("v2-digest-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-digest-binding";
        let host_id = TestSigner::new("v2-digest-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_reference_mismatch");
    }

    #[tokio::test]
    async fn backup_v2_catalog_reference_size_metadata_is_consistent() {
        let app = default_app();
        let owner = TestSigner::new("v2-size-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-size-binding";
        let host_id = TestSigner::new("v2-size-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_reference_mismatch");
    }

    #[tokio::test]
    async fn backup_v2_rejects_rollback_wrong_ids_and_pinned_authority_changes() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let other = TestSigner::new("v2-other");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-rollback";
        let host_a = TestSigner::new("v2-host-a-rollback").did;
        let host_b = TestSigner::new("v2-host-b-rollback").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, Some(&recovery));

        let wrong_set_target = "/person-backups/wrong-v2-set/catalog/1";
        let (status, value) = send(
            &app.router,
            signed_request(
                "PUT",
                wrong_set_target,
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_a = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_rollback");

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");

        let snapshot_b = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &alt_catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_conflict");

        let mut skipped = catalog2.clone();
        skipped.catalog_revision = 4;
        skipped.previous_catalog_digest = Some(catalog2.catalog_digest().unwrap());
        let skipped = sign_v2_catalog(skipped, &owner);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &skipped, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_gap");

        let attacker_catalog = new_v2_catalog(backup_set_id, &other, Some(&recovery));
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &attacker_catalog, &other),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "owner_authority_mismatch");

        let mut changed_access = catalog1.clone();
        changed_access.backup_access_authority = other.did.clone();
        let changed_access = sign_v2_catalog(changed_access, &owner);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &changed_access, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "backup_access_authority_mismatch");
    }

    #[tokio::test]
    async fn v1_routes_are_not_mounted_while_v2_routes_and_health_remain() {
        let app = default_app();
        let owner = TestSigner::new("v2-route-guard-owner");
        let backup_set_id = "backup-set-v2-route-guard";
        let catalog = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog, &owner),
        )
        .await;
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
        assert_eq!(value["api_version"], "v2");
        assert_eq!(value["profile"], "did-ddk.person-backup-catalog/v2");
        assert_eq!(value["object_profile"], "did-ddk.person-backup-object/v2");
        assert_ne!(value["profile"], "did-ddk.person-backup-envelope/v1");
    }

    #[tokio::test]
    async fn backup_v2_unreferenced_orphan_objects_can_be_replaced() {
        let app = default_app();
        let owner = TestSigner::new("v2-orphan-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-orphan";
        let host_id = TestSigner::new("v2-orphan-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_target = format!("/person-backups/{backup_set_id}/identity/{host_id}/1");
        let snapshot_first = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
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
                &passphrase,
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
                &passphrase,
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
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog3, &owner),
        )
        .await;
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
                &passphrase,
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
        let app = default_app();
        let owner = TestSigner::new("v2-ordered-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-ordered-reference";
        let host_id = TestSigner::new("v2-ordered-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_first = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot_alt = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog3, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block_alt = catalog2
            .seal_private_block(
                &passphrase,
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
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-object-caps";
        let host_id = TestSigner::new("v2-cap-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
                &passphrase,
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
        });
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog3, &owner),
        )
        .await;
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
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-total-bytes";
        let host_id = TestSigner::new("v2-total-bytes-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let snapshot = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
                &passphrase,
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
        });
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog_block, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_object_missing");

        // Publishing the snapshot would add catalog bytes on top of the exact boundary.
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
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
        );
        let owner = TestSigner::new("v2-rate-owner");
        let backup_set_id = "backup-set-v2-rate";
        let catalog = new_v2_catalog(backup_set_id, &owner, None);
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog, &owner),
        )
        .await;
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
        assert_eq!(value["api_version"], "v2");
        let v1_target = format!("/person-backups/{backup_set_id}");
        let (status, _) = send(
            &app.router,
            signed_request("GET", &v1_target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Another authenticated signer has an independent bucket.
        let access = access_authority_for(backup_set_id);
        let (status, _) = send(
            &app.router,
            signed_request(
                "GET",
                &catalog_target,
                &access,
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
        });
        let owner = TestSigner::new("v2-quota-owner");
        let passphrase = test_passphrase();
        let backup_set_id = "backup-set-v2-quota";
        let host_id = TestSigner::new("v2-quota-host").did;
        let catalog1 = new_v2_catalog(backup_set_id, &owner, None);
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog1, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot1 = catalog1
            .seal_identity_snapshot(
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog2, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let snapshot2 = catalog2
            .seal_identity_snapshot(
                &passphrase,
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
                &passphrase,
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
        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog3, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let block2 = catalog3
            .seal_private_block(
                &passphrase,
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

        let (status, value) = send(
            &app.router,
            put_v2_catalog_request(backup_set_id, &catalog4, &owner),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "catalog_revision_quota_exceeded");
    }

    #[test]
    fn legacy_backup_schema_is_migrated_additively() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.sqlite");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE backups (
                 backup_id TEXT PRIMARY KEY,
                 owner_authority TEXT NOT NULL,
                 recovery_authority TEXT,
                 scope TEXT NOT NULL,
                 latest_revision INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 retired_at INTEGER
                 );
                 INSERT INTO backups VALUES ('legacy', 'did:key:legacy-record', NULL, 'identity', 1, 1, 1, NULL);
",
            )
            .unwrap();
        }
        let config = PersonBackupConfig {
            service: ServiceSection {
                enabled: true,
                ..ServiceSection::default()
            },
            storage: StorageSection {
                path: path.to_string_lossy().to_string(),
            },
            limits: LimitsSection {
                max_identity_bytes: 100_000,
                max_full_bytes: 100_000,
                ..LimitsSection::default()
            },
        };
        let router = build_router_from_config(config).unwrap();
        drop(router);

        let conn = rusqlite::Connection::open(&path).unwrap();
        let columns: Vec<String> = {
            let mut statement = conn.prepare("PRAGMA table_info(backups)").unwrap();
            let rows = statement
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        assert!(
            columns
                .iter()
                .any(|column| column == "backup_access_authority")
        );
        let (owner, access): (String, Option<String>) = conn
            .query_row(
                "SELECT owner_authority, backup_access_authority FROM backups WHERE backup_id = 'legacy'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(owner, "did:key:legacy-record");
        assert!(access.is_none());
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM backups", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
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
