//! Independent Person Backup Service.
//!
//! This is an opaque-ciphertext storage service. It deliberately does not
//! depend on `chain-owner-sdk`, the centralized chain service, chain-owner
//! `State`, anchors, snapshots, or any state hash. It has its own binary,
//! TOML configuration and SQLite data store. It never decrypts an envelope and
//! never asks for or stores a recovery passphrase.
//!
//! Envelope validation is the did-sdk `PersonBackupEnvelope` contract: its
//! Blake2b digest and `PersonBackupEnvelope-v1-owner` owner/recovery signature
//! input. P3 defines only its separate HTTP request-auth domain.

mod backup_v2;
mod config;
mod envelope;
mod error;
mod request_auth;

pub use config::{LimitsSection, PersonBackupConfig, ServiceSection, StorageSection};
pub use envelope::{ENVELOPE_PROFILE, ENVELOPE_SIGNATURE_DOMAIN};
pub use error::BackupError;
pub use request_auth::REQUEST_SIGNATURE_DOMAIN;

use std::path::Path as FilePath;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};

use envelope::{BackupScope, ValidatedEnvelope, validate_backup_id, validate_envelope};
use request_auth::{RequestAuth, authenticate_request};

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
}

#[derive(Debug, Clone)]
struct BackupRecord {
    backup_id: String,
    owner_authority: String,
    recovery_authority: Option<String>,
    backup_access_authority: Option<String>,
    scope: String,
    latest_revision: u64,
    created_at: u64,
    updated_at: u64,
    retired_at: Option<u64>,
}

#[derive(Debug, Clone)]
struct RevisionRecord {
    backup_id: String,
    revision: u64,
    scope: String,
    digest: String,
    ciphertext_len: u64,
    envelope_bytes: u64,
    created_at: String,
    received_at: u64,
    envelope_json: String,
}

#[derive(Debug, Deserialize, Default)]
struct RevisionQuery {
    #[serde(default)]
    revision: Option<u64>,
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
    Ok(Arc::new(BackupState {
        config,
        db: Mutex::new(conn),
    }))
}

/// Additive schema migration for databases created by the pre-access-authority service.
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
        .route(
            "/person-backups/{backup_id}",
            get(get_backup).put(put_backup).delete(delete_backup),
        )
        .route("/person-backups/{backup_id}/revisions", get(list_revisions))
        .route(
            "/person-backups/{backup_id}/retire",
            post(retire_backup_post),
        )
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
        "profile": ENVELOPE_PROFILE,
    }))
}

fn load_backup(conn: &Connection, backup_id: &str) -> Result<Option<BackupRecord>, BackupError> {
    conn.query_row(
        "SELECT backup_id, owner_authority, recovery_authority, backup_access_authority, \
         scope, latest_revision, created_at, updated_at, retired_at FROM backups \
         WHERE backup_id = ?1",
        params![backup_id],
        |row| {
            Ok(BackupRecord {
                backup_id: row.get(0)?,
                owner_authority: row.get(1)?,
                recovery_authority: row.get(2)?,
                backup_access_authority: row.get(3)?,
                scope: row.get(4)?,
                latest_revision: row.get::<_, i64>(5)? as u64,
                created_at: row.get::<_, i64>(6)? as u64,
                updated_at: row.get::<_, i64>(7)? as u64,
                retired_at: row.get::<_, Option<i64>>(8)?.map(|value| value as u64),
            })
        },
    )
    .optional()
    .map_err(db_error)
}

fn load_revision(
    conn: &Connection,
    backup_id: &str,
    revision: u64,
) -> Result<Option<RevisionRecord>, BackupError> {
    conn.query_row(
        "SELECT backup_id, revision, scope, digest, ciphertext_len, envelope_bytes, created_at, \
         received_at, envelope_json FROM backup_revisions WHERE backup_id = ?1 AND revision = ?2",
        params![backup_id, revision as i64],
        |row| {
            Ok(RevisionRecord {
                backup_id: row.get(0)?,
                revision: row.get::<_, i64>(1)? as u64,
                scope: row.get(2)?,
                digest: row.get(3)?,
                ciphertext_len: row.get::<_, i64>(4)? as u64,
                envelope_bytes: row.get::<_, i64>(5)? as u64,
                created_at: row.get(6)?,
                received_at: row.get::<_, i64>(7)? as u64,
                envelope_json: row.get(8)?,
            })
        },
    )
    .optional()
    .map_err(db_error)
}

fn load_revisions(conn: &Connection, backup_id: &str) -> Result<Vec<RevisionRecord>, BackupError> {
    let mut statement = conn
        .prepare(
            "SELECT backup_id, revision, scope, digest, ciphertext_len, envelope_bytes, created_at, \
             received_at, envelope_json FROM backup_revisions WHERE backup_id = ?1 \
             ORDER BY revision ASC",
        )
        .map_err(db_error)?;
    let rows = statement
        .query_map(params![backup_id], |row| {
            Ok(RevisionRecord {
                backup_id: row.get(0)?,
                revision: row.get::<_, i64>(1)? as u64,
                scope: row.get(2)?,
                digest: row.get(3)?,
                ciphertext_len: row.get::<_, i64>(4)? as u64,
                envelope_bytes: row.get::<_, i64>(5)? as u64,
                created_at: row.get(6)?,
                received_at: row.get::<_, i64>(7)? as u64,
                envelope_json: row.get(8)?,
            })
        })
        .map_err(db_error)?;
    let mut revisions = Vec::new();
    for row in rows {
        revisions.push(row.map_err(db_error)?);
    }
    Ok(revisions)
}

fn revision_metadata(revision: &RevisionRecord) -> Value {
    json!({
        "backup_id": revision.backup_id,
        "revision": revision.revision,
        "scope": revision.scope,
        "digest": revision.digest,
        "ciphertext_len": revision.ciphertext_len,
        "envelope_bytes": revision.envelope_bytes,
        "created_at": revision.created_at,
        "received_at": revision.received_at,
    })
}

fn check_write_authority(signer: &str, backup: &BackupRecord) -> Result<(), BackupError> {
    if signer == backup.owner_authority || backup.recovery_authority.as_deref() == Some(signer) {
        Ok(())
    } else {
        Err(BackupError::new(
            StatusCode::FORBIDDEN,
            "not_authorized_for_backup",
            "request signer is not this backup's owner or recovery authority",
        ))
    }
}

fn check_read_authority(signer: &str, backup: &BackupRecord) -> Result<(), BackupError> {
    if signer == backup.owner_authority
        || backup.recovery_authority.as_deref() == Some(signer)
        || backup.backup_access_authority.as_deref() == Some(signer)
    {
        Ok(())
    } else {
        Err(BackupError::new(
            StatusCode::FORBIDDEN,
            "not_authorized_for_backup",
            "request signer is not this backup's owner, recovery, or backup access authority",
        ))
    }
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

fn envelope_signature_is_authorized(
    envelope: &ValidatedEnvelope,
    owner_authority: &str,
    recovery_authority: Option<&str>,
) -> bool {
    envelope.signature_valid_for(owner_authority)
        || recovery_authority.is_some_and(|authority| envelope.signature_valid_for(authority))
}

fn revision_size_limit(config: &PersonBackupConfig, scope: BackupScope) -> u64 {
    match scope {
        BackupScope::Identity => config.limits.max_identity_bytes,
        BackupScope::Full => config.limits.max_full_bytes,
    }
}

fn payload_too_large(message: impl Into<String>) -> BackupError {
    BackupError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
}

async fn put_backup(
    State(state): State<Arc<BackupState>>,
    Path(backup_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let now = now_unix();
    let target = request_target(&uri);
    let auth = authenticate_request(
        &headers,
        "PUT",
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_id)?;
    let envelope = validate_envelope(&body, &backup_id)?;
    let limit = revision_size_limit(&state.config, envelope.scope);
    if envelope.envelope_bytes > limit {
        return Err(payload_too_large(format!(
            "envelope body is {} bytes; max for scope {} is {limit}",
            envelope.envelope_bytes,
            envelope.scope.as_str()
        )));
    }
    if envelope.revision > state.config.limits.max_revisions_per_backup {
        return Err(BackupError::new(
            StatusCode::CONFLICT,
            "max_revisions_reached",
            "maximum revisions per backup reached",
        ));
    }
    let envelope_json = std::str::from_utf8(&body)
        .map_err(|_| BackupError::invalid("envelope is not UTF-8 JSON"))?
        .to_string();

    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let existing = load_backup(&tx, &backup_id)?;
    if let Some(backup) = &existing {
        if backup.retired_at.is_some() {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "backup_retired",
                "this backup is retired; create a new backup_id instead",
            ));
        }
        if backup.owner_authority != envelope.owner_authority {
            return Err(BackupError::new(
                StatusCode::FORBIDDEN,
                "owner_authority_mismatch",
                "owner_authority cannot change after the first upload",
            ));
        }
        if backup.recovery_authority != envelope.recovery_authority {
            return Err(BackupError::new(
                StatusCode::FORBIDDEN,
                "recovery_authority_mismatch",
                "recovery_authority cannot change after the first upload",
            ));
        }
        if backup.backup_access_authority != envelope.backup_access_authority {
            return Err(BackupError::new(
                StatusCode::FORBIDDEN,
                "backup_access_authority_mismatch",
                "backup_access_authority cannot change after the first upload",
            ));
        }
        if backup.scope != envelope.scope.as_str() {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "scope_mismatch",
                "a backup revision cannot change the identity/full scope",
            ));
        }
        if !envelope_signature_is_authorized(
            &envelope,
            &backup.owner_authority,
            backup.recovery_authority.as_deref(),
        ) {
            return Err(BackupError::new(
                StatusCode::UNAUTHORIZED,
                "envelope_signature_invalid",
                "owner_signature is not valid for the pinned owner or recovery authority",
            ));
        }
        check_write_authority(&auth.signer, backup)?;
        if envelope.revision <= backup.latest_revision {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "revision_conflict",
                "revision already exists; revisions are immutable",
            ));
        }
        if envelope.revision != backup.latest_revision + 1 {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "revision_sequence_mismatch",
                "new revision must equal latest_revision + 1",
            ));
        }
        consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
        tx.execute(
            "INSERT INTO backup_revisions (backup_id, revision, scope, digest, ciphertext_len, \
             envelope_bytes, created_at, received_at, envelope_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &backup_id,
                envelope.revision as i64,
                envelope.scope.as_str(),
                &envelope.digest,
                envelope.ciphertext_len as i64,
                envelope.envelope_bytes as i64,
                &envelope.created_at,
                now as i64,
                &envelope_json
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "UPDATE backups SET latest_revision = ?1, updated_at = ?2 WHERE backup_id = ?3",
            params![envelope.revision as i64, now as i64, &backup_id],
        )
        .map_err(db_error)?;
        prune_retained_revisions(&tx, &backup_id, state.config.limits.revision_retention)?;
        tx.commit().map_err(db_error)?;
    } else {
        if envelope.revision != 1 {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "revision_sequence_mismatch",
                "first upload must have revision 1",
            ));
        }
        if auth.signer != envelope.owner_authority {
            return Err(BackupError::new(
                StatusCode::FORBIDDEN,
                "not_authorized_for_backup",
                "first upload request must be signed by envelope.owner_authority",
            ));
        }
        if !envelope.signature_valid_for(&envelope.owner_authority) {
            return Err(BackupError::new(
                StatusCode::UNAUTHORIZED,
                "envelope_signature_invalid",
                "first upload owner_signature is not valid for envelope.owner_authority",
            ));
        }
        consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
        tx.execute(
            "INSERT INTO backups (backup_id, owner_authority, recovery_authority, \
             backup_access_authority, scope, latest_revision, created_at, updated_at, retired_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6, NULL)",
            params![
                &backup_id,
                &envelope.owner_authority,
                envelope.recovery_authority.as_deref(),
                envelope.backup_access_authority.as_deref(),
                envelope.scope.as_str(),
                now as i64
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "INSERT INTO backup_revisions (backup_id, revision, scope, digest, ciphertext_len, \
             envelope_bytes, created_at, received_at, envelope_json) \
             VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &backup_id,
                envelope.scope.as_str(),
                &envelope.digest,
                envelope.ciphertext_len as i64,
                envelope.envelope_bytes as i64,
                &envelope.created_at,
                now as i64,
                &envelope_json
            ],
        )
        .map_err(db_error)?;
        prune_retained_revisions(&tx, &backup_id, state.config.limits.revision_retention)?;
        tx.commit().map_err(db_error)?;
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "backup_id": backup_id,
            "revision": envelope.revision,
            "latest_revision": envelope.revision,
            "scope": envelope.scope.as_str(),
            "digest": envelope.digest,
            "ciphertext_len": envelope.ciphertext_len,
            "envelope_bytes": envelope.envelope_bytes,
            "created_at": envelope.created_at,
            "received_at": now,
            "owner_authority": envelope.owner_authority,
            "recovery_authority": envelope.recovery_authority,
            "backup_access_authority": envelope.backup_access_authority,
        })),
    ))
}

fn prune_retained_revisions(
    tx: &Transaction<'_>,
    backup_id: &str,
    retention: u64,
) -> Result<(), BackupError> {
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM backup_revisions WHERE backup_id = ?1",
            params![backup_id],
            |row| row.get(0),
        )
        .map_err(db_error)?;
    let retention = retention as i64;
    if count <= retention {
        return Ok(());
    }
    let excess = count - retention;
    let revisions: Vec<i64> = {
        let mut statement = tx
            .prepare(
                "SELECT revision FROM backup_revisions WHERE backup_id = ?1 \
                 ORDER BY revision ASC LIMIT ?2",
            )
            .map_err(db_error)?;
        let mapped = statement
            .query_map(params![backup_id, excess], |row| row.get(0))
            .map_err(db_error)?;
        let mut revisions = Vec::new();
        for revision in mapped {
            revisions.push(revision.map_err(db_error)?);
        }
        revisions
    };
    for revision in revisions {
        tx.execute(
            "DELETE FROM backup_revisions WHERE backup_id = ?1 AND revision = ?2",
            params![backup_id, revision],
        )
        .map_err(db_error)?;
    }
    Ok(())
}

fn get_response(backup: &BackupRecord, revision: &RevisionRecord) -> Result<Value, BackupError> {
    let envelope: Value = serde_json::from_str(&revision.envelope_json)
        .map_err(|error| BackupError::internal(format!("stored envelope JSON: {error}")))?;
    Ok(json!({
        "backup_id": backup.backup_id,
        "revision": revision.revision,
        "latest_revision": backup.latest_revision,
        "scope": revision.scope,
        "digest": revision.digest,
        "ciphertext_len": revision.ciphertext_len,
        "envelope_bytes": revision.envelope_bytes,
        "created_at": revision.created_at,
        "received_at": revision.received_at,
        "owner_authority": backup.owner_authority,
        "recovery_authority": backup.recovery_authority,
        "backup_access_authority": backup.backup_access_authority,
        "envelope": envelope,
    }))
}

async fn get_backup(
    State(state): State<Arc<BackupState>>,
    Path(backup_id): Path<String>,
    Query(query): Query<RevisionQuery>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let target = request_target(&uri);
    let auth = authenticate_request(
        &headers,
        "GET",
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let backup = load_backup(&tx, &backup_id)?.ok_or_else(|| {
        BackupError::new(
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "no backup has this backup_id",
        )
    })?;
    check_read_authority(&auth.signer, &backup)?;
    if backup.retired_at.is_some() {
        return Err(BackupError::new(
            StatusCode::GONE,
            "backup_retired",
            "this backup is retired",
        ));
    }
    let revision = query.revision.unwrap_or(backup.latest_revision);
    let revision_record = load_revision(&tx, &backup_id, revision)?.ok_or_else(|| {
        BackupError::new(
            StatusCode::NOT_FOUND,
            "revision_not_found",
            "no retained revision has this number",
        )
    })?;
    let response = get_response(&backup, &revision_record)?;
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    tx.commit().map_err(db_error)?;
    Ok(Json(response))
}

async fn list_revisions(
    State(state): State<Arc<BackupState>>,
    Path(backup_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let target = request_target(&uri);
    let auth = authenticate_request(
        &headers,
        "GET",
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let backup = load_backup(&tx, &backup_id)?.ok_or_else(|| {
        BackupError::new(
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "no backup has this backup_id",
        )
    })?;
    check_read_authority(&auth.signer, &backup)?;
    if backup.retired_at.is_some() {
        return Err(BackupError::new(
            StatusCode::GONE,
            "backup_retired",
            "this backup is retired",
        ));
    }
    let revisions = load_revisions(&tx, &backup_id)?
        .iter()
        .map(revision_metadata)
        .collect::<Vec<_>>();
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    tx.commit().map_err(db_error)?;
    Ok(Json(json!({
        "backup_id": backup.backup_id,
        "owner_authority": backup.owner_authority,
        "recovery_authority": backup.recovery_authority,
        "backup_access_authority": backup.backup_access_authority,
        "latest_revision": backup.latest_revision,
        "created_at": backup.created_at,
        "updated_at": backup.updated_at,
        "revisions": revisions,
    })))
}

async fn retire_backup_inner(
    state: Arc<BackupState>,
    backup_id: String,
    headers: HeaderMap,
    uri: OriginalUri,
    body: Bytes,
    method: &str,
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let target = request_target(&uri.0);
    let auth = authenticate_request(
        &headers,
        method,
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let backup = load_backup(&tx, &backup_id)?.ok_or_else(|| {
        BackupError::new(
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "no backup has this backup_id",
        )
    })?;
    check_write_authority(&auth.signer, &backup)?;
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    let retired_at = match backup.retired_at {
        Some(retired_at) => retired_at,
        None => {
            tx.execute(
                "UPDATE backups SET retired_at = ?1, updated_at = ?1 WHERE backup_id = ?2",
                params![now as i64, &backup_id],
            )
            .map_err(db_error)?;
            now
        }
    };
    tx.commit().map_err(db_error)?;
    Ok(Json(json!({
        "backup_id": backup.backup_id,
        "retired_at": retired_at,
        "latest_revision": backup.latest_revision,
        "owner_authority": backup.owner_authority,
        "recovery_authority": backup.recovery_authority,
        "backup_access_authority": backup.backup_access_authority,
    })))
}

async fn delete_backup(
    State(state): State<Arc<BackupState>>,
    Path(backup_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    retire_backup_inner(state, backup_id, headers, OriginalUri(uri), body, "DELETE").await
}

async fn retire_backup_post(
    State(state): State<Arc<BackupState>>,
    Path(backup_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    retire_backup_inner(state, backup_id, headers, OriginalUri(uri), body, "POST").await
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
    use did_sdk::{BackupAccessAuthority, BackupScope, PersonBackupEnvelope, RecoveryPassphrase};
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
        let dir = tempdir().unwrap();
        let config = PersonBackupConfig {
            service: ServiceSection {
                enabled: true,
                ..ServiceSection::default()
            },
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
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    fn make_envelope(
        backup_id: &str,
        revision: u64,
        scope: &str,
        owner_did: &str,
        recovery_did: Option<&str>,
        signer: &TestSigner,
        plaintext: &str,
    ) -> Value {
        let scope = match scope {
            "identity" => BackupScope::Identity,
            "full" => BackupScope::Full,
            other => panic!("unknown test scope: {other}"),
        };
        let passphrase = test_passphrase();
        let mut envelope = PersonBackupEnvelope::seal(
            scope,
            backup_id,
            revision,
            "2026-12-29T00:00:00Z",
            plaintext.as_bytes(),
            &passphrase,
        )
        .unwrap();
        envelope.recovery_authority = recovery_did.map(str::to_string);
        sign_owner_envelope(envelope, owner_did, signer)
    }

    fn put_request<S: RequestSigner + ?Sized>(
        backup_id: &str,
        envelope: &Value,
        signer: &S,
        timestamp: u64,
        nonce: &str,
    ) -> Request<Body> {
        let target = format!("/person-backups/{backup_id}");
        let body = serde_json::to_vec(envelope).unwrap();
        signed_request("PUT", &target, signer, body, timestamp, nonce)
    }

    const TEST_PASSPHRASE: &str = "person-backup-service-test-passphrase";

    fn test_passphrase() -> RecoveryPassphrase {
        RecoveryPassphrase::new(TEST_PASSPHRASE).unwrap()
    }

    fn access_authority_for(backup_id: &str) -> BackupAccessAuthority {
        BackupAccessAuthority::derive(&test_passphrase(), backup_id).unwrap()
    }

    fn sign_owner_envelope(
        mut envelope: PersonBackupEnvelope,
        owner_did: &str,
        signer: &TestSigner,
    ) -> Value {
        let input = envelope.owner_signing_input(owner_did).unwrap();
        envelope
            .set_owner_signature(owner_did, &signer.sign(&input))
            .unwrap();
        serde_json::to_value(envelope).unwrap()
    }

    fn with_access_authority(
        value: Value,
        access_did: Option<&str>,
        owner_did: &str,
        signer: &TestSigner,
    ) -> Value {
        let mut envelope: PersonBackupEnvelope = serde_json::from_value(value).unwrap();
        envelope.backup_access_authority = access_did.map(str::to_string);
        sign_owner_envelope(envelope, owner_did, signer)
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

        // Identical object retry is idempotent; different content at same path conflicts.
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
    async fn first_upload_valid_owner_signature_pins_owner_and_reads_require_auth() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-first";
        let envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "opaque-ciphertext-1",
        );
        let now = now_unix();
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now, &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["owner_authority"], owner.did);
        assert_eq!(value["revision"], 1);

        let target = format!("/person-backups/{backup_id}");
        let (status, _) = send(
            &app.router,
            Request::builder()
                .method("GET")
                .uri(&target)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let request = signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce());
        let (status, value) = send(&app.router, request).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["revision"], 1);
        assert_eq!(value["envelope"], envelope);
        assert_eq!(value["owner_authority"], owner.did);
    }

    #[tokio::test]
    async fn first_upload_rejects_invalid_signature_and_does_not_pin() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let other = TestSigner::new("other");
        let backup_id = "backup-invalid-signature";
        let mut bad = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &other,
            "opaque-ciphertext",
        );
        // `other` produced the envelope signature while owner_authority names the owner.
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &bad, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "envelope_signature_invalid");

        // Replace only the signature with another valid-shape but wrong signature.
        bad["owner_signature"] = json!("00".repeat(64));
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &bad, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "envelope_signature_invalid");

        // Failed first uploads must not pin the id; a valid revision 1 still works.
        let valid = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "valid-after-failures",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &valid, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
    }

    #[tokio::test]
    async fn owner_and_registered_recovery_can_revise_but_other_signers_cannot() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let other = TestSigner::new("other");
        let backup_id = "backup-revisions";
        let revision1 = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "rev-1",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision1, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let revision2 = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "rev-2",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision2, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let revision3 = make_envelope(
            backup_id,
            3,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &recovery,
            "rev-3",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision3, &recovery, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let changed_recovery = make_envelope(
            backup_id,
            4,
            "identity",
            &owner.did,
            Some(&other.did),
            &owner,
            "rev-4-recovery-change",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &changed_recovery, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "recovery_authority_mismatch");

        let unauthorized_revision = make_envelope(
            backup_id,
            4,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &other,
            "rev-4",
        );
        let (status, value) = send(
            &app.router,
            put_request(
                backup_id,
                &unauthorized_revision,
                &other,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "envelope_signature_invalid");

        let target = format!("/person-backups/{backup_id}");
        let (status, _) = send(
            &app.router,
            signed_request("GET", &target, &other, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let changed_owner = make_envelope(
            backup_id,
            4,
            "identity",
            &other.did,
            Some(&recovery.did),
            &other,
            "rev-4-owner-change",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &changed_owner, &other, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "owner_authority_mismatch");
    }

    #[tokio::test]
    async fn revisions_are_immutable_conflict_checked_and_old_revisions_readable() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let backup_id = "backup-immutable";
        let revision1 = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "immutable-1",
        );
        let revision2 = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "immutable-2",
        );
        for revision in [&revision1, &revision2] {
            let (status, value) = send(
                &app.router,
                put_request(backup_id, revision, &owner, now_unix(), &nonce()),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{value}");
        }

        let changed_scope = make_envelope(
            backup_id,
            3,
            "full",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "immutable-scope-change",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &changed_scope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "scope_mismatch");

        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision2, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "revision_conflict");

        let skipped = make_envelope(
            backup_id,
            4,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "immutable-4",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &skipped, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "revision_sequence_mismatch");

        let target = format!("/person-backups/{backup_id}?revision=1");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["revision"], 1);
        assert_eq!(value["envelope"], revision1);

        let list_target = format!("/person-backups/{backup_id}/revisions");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &list_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["latest_revision"], 2);
        assert_eq!(value["revisions"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn full_chunked_envelope_is_stored_opaque_and_returned_unchanged() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-full";
        let envelope = make_envelope(
            backup_id,
            1,
            "full",
            &owner.did,
            None,
            &owner,
            "full-scope-opaque-payload",
        );
        assert!(envelope.get("ciphertext").is_none());
        assert!(!envelope["chunks"].as_array().unwrap().is_empty());
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["scope"], "full");
        let target = format!("/person-backups/{backup_id}");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["envelope"], envelope);
    }

    #[tokio::test]
    async fn tampered_digest_ciphertext_and_signature_are_rejected() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-tamper";
        let mut envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "original-ciphertext",
        );
        let original_ciphertext = envelope["ciphertext"].as_str().unwrap().to_string();
        let mut mutated_ciphertext = original_ciphertext.into_bytes();
        mutated_ciphertext[0] = if mutated_ciphertext[0] == b'A' {
            b'B'
        } else {
            b'A'
        };
        envelope["ciphertext"] = json!(String::from_utf8(mutated_ciphertext).unwrap());
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{value}");
        assert_eq!(value["error"], "envelope_digest_mismatch");

        let mut envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "valid-ciphertext",
        );
        let signature = envelope["owner_signature"].as_str().unwrap().to_string();
        let mut changed = signature.into_bytes();
        changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
        envelope["owner_signature"] = json!(String::from_utf8(changed).unwrap());
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "envelope_signature_invalid");
    }

    #[tokio::test]
    async fn owner_signature_is_required_even_though_did_sdk_marks_it_optional() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-missing-signature";
        let mut envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "missing-signature",
        );
        envelope
            .as_object_mut()
            .unwrap()
            .remove("owner_signature")
            .unwrap();
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{value}");
        assert_eq!(value["error"], "owner_signature_required");
    }

    #[tokio::test]
    async fn anonymous_read_list_delete_and_retire_are_rejected() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-anonymous";
        let envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "anonymous-test",
        );
        let (status, _) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        for (method, path) in [
            ("GET", format!("/person-backups/{backup_id}")),
            ("GET", format!("/person-backups/{backup_id}/revisions")),
            ("DELETE", format!("/person-backups/{backup_id}")),
            ("POST", format!("/person-backups/{backup_id}/retire")),
        ] {
            let (status, _) = send(
                &app.router,
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        // The backup remains readable by its owner.
        let target = format!("/person-backups/{backup_id}");
        let (status, _) = send(
            &app.router,
            signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn signed_request_is_bound_to_target_nonce_time_and_body() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-request-auth";
        let envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "request-auth",
        );
        let (status, _) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let target = format!("/person-backups/{backup_id}");
        let now = now_unix();
        let n = nonce();
        let request = signed_request("GET", &target, &owner, Vec::new(), now, &n);
        let (status, _) = send(&app.router, request).await;
        assert_eq!(status, StatusCode::OK);

        // Exact nonce replay.
        let replay = signed_request("GET", &target, &owner, Vec::new(), now, &n);
        let (status, value) = send(&app.router, replay).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "request_replay");

        // Old timestamp.
        let old = signed_request(
            "GET",
            &target,
            &owner,
            Vec::new(),
            now.saturating_sub(1000),
            &nonce(),
        );
        let (status, value) = send(&app.router, old).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "request_expired");

        // Signature for a different target must not authenticate this target.
        let other_target = format!("/person-backups/{backup_id}/revisions");
        let mut mismatched =
            signed_request("GET", &other_target, &owner, Vec::new(), now, &nonce());
        *mismatched.uri_mut() = target.parse().unwrap();
        let (status, value) = send(&app.router, mismatched).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "invalid_request_signature");

        // A body substituted after signing must not authenticate.
        let mut tampered_body =
            signed_request("PUT", &target, &owner, b"{}".to_vec(), now, &nonce());
        *tampered_body.body_mut() = Body::from(b"{\"tampered\":true}".to_vec());
        let (status, value) = send(&app.router, tampered_body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "invalid_request_signature");
    }

    #[tokio::test]
    async fn retire_is_soft_fail_closed_and_rejects_new_revisions() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-retire";
        let revision1 = make_envelope(
            backup_id, 1, "identity", &owner.did, None, &owner, "retire-1",
        );
        let (status, _) = send(
            &app.router,
            put_request(backup_id, &revision1, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let target = format!("/person-backups/{backup_id}");
        let (status, value) = send(
            &app.router,
            signed_request("DELETE", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert!(value["retired_at"].as_u64().is_some());

        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{value}");
        assert_eq!(value["error"], "backup_retired");

        let revision2 = make_envelope(
            backup_id, 2, "identity", &owner.did, None, &owner, "retire-2",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision2, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "backup_retired");
    }

    #[tokio::test]
    async fn size_revision_and_retention_limits_are_enforced() {
        let (owner, _) = owner_and_recovery();
        let scope_test = "backup-size";
        let envelope = make_envelope(
            scope_test,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "size-limit-test",
        );
        let body_length = serde_json::to_vec(&envelope).unwrap().len() as u64;
        let app = test_app(LimitsSection {
            max_identity_bytes: body_length - 1,
            max_full_bytes: body_length + 1024,
            ..LimitsSection::default()
        });
        let (status, value) = send(
            &app.router,
            put_request(scope_test, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{value}");
        assert_eq!(value["error"], "payload_too_large");

        let full_envelope = make_envelope(
            "backup-size-full",
            1,
            "full",
            &owner.did,
            None,
            &owner,
            "full-size-limit-test",
        );
        let full_body_length = serde_json::to_vec(&full_envelope).unwrap().len() as u64;
        let full_app = test_app(LimitsSection {
            max_identity_bytes: 1,
            max_full_bytes: full_body_length - 1,
            ..LimitsSection::default()
        });
        let (status, _) = send(
            &full_app.router,
            put_request(
                "backup-size-full",
                &full_envelope,
                &owner,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        // The router-wide body limit is exactly max(max_identity_bytes, max_full_bytes),
        // so an over-full-scope body is rejected by the HTTP body limit before the handler.
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        let app = test_app(LimitsSection {
            max_identity_bytes: 100_000,
            max_full_bytes: 100_000,
            max_revisions_per_backup: 2,
            revision_retention: 2,
        });
        for revision in 1..=2 {
            let envelope = make_envelope(
                "backup-revision-cap",
                revision,
                "identity",
                &owner.did,
                None,
                &owner,
                &format!("rev-{revision}"),
            );
            let (status, value) = send(
                &app.router,
                put_request(
                    "backup-revision-cap",
                    &envelope,
                    &owner,
                    now_unix(),
                    &nonce(),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{value}");
        }
        let revision3 = make_envelope(
            "backup-revision-cap",
            3,
            "identity",
            &owner.did,
            None,
            &owner,
            "rev-3",
        );
        let (status, value) = send(
            &app.router,
            put_request(
                "backup-revision-cap",
                &revision3,
                &owner,
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"], "max_revisions_reached");

        let app = test_app(LimitsSection {
            max_identity_bytes: 100_000,
            max_full_bytes: 100_000,
            max_revisions_per_backup: 4,
            revision_retention: 2,
        });
        let backup_id = "backup-retention";
        for revision in 1..=3 {
            let envelope = make_envelope(
                backup_id,
                revision,
                "identity",
                &owner.did,
                None,
                &owner,
                &format!("retention-{revision}"),
            );
            let (status, value) = send(
                &app.router,
                put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{value}");
        }
        let list_target = format!("/person-backups/{backup_id}/revisions");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &list_target,
                &owner,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let revisions: Vec<u64> = value["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["revision"].as_u64().unwrap())
            .collect();
        assert_eq!(revisions, vec![2, 3]);
        let old_target = format!("/person-backups/{backup_id}?revision=1");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &old_target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        assert_eq!(value["error"], "revision_not_found");
    }

    #[tokio::test]
    async fn backup_access_authority_can_read_and_list_but_not_write() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let backup_id = "backup-access-read-only";
        let access = access_authority_for(backup_id);
        let envelope = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-read-only-1",
        );
        assert_eq!(envelope["backup_access_authority"], access.did());
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &envelope, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["backup_access_authority"], access.did());

        let target = format!("/person-backups/{backup_id}");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &access, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["revision"], 1);

        let list_target = format!("/person-backups/{backup_id}/revisions");
        let (status, value) = send(
            &app.router,
            signed_request(
                "GET",
                &list_target,
                &access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["latest_revision"], 1);
        assert_eq!(value["backup_access_authority"], access.did());

        let revision2 = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-read-only-2",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &revision2, &access, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "not_authorized_for_backup");

        let (status, value) = send(
            &app.router,
            signed_request("DELETE", &target, &access, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "not_authorized_for_backup");

        let retire_target = format!("/person-backups/{backup_id}/retire");
        let (status, value) = send(
            &app.router,
            signed_request(
                "POST",
                &retire_target,
                &access,
                Vec::new(),
                now_unix(),
                &nonce(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "not_authorized_for_backup");

        // Denied writes leave the backup readable and unretired at revision 1.
        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &owner, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["latest_revision"], 1);
    }

    #[tokio::test]
    async fn backup_access_authority_is_pinned_and_owner_signature_covers_it() {
        let app = default_app();
        let (owner, recovery) = owner_and_recovery();
        let other = TestSigner::new("other");
        let backup_id = "backup-access-pin";
        let first = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-pin-1",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &first, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let changed_access = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-pin-2",
        );
        let changed_access =
            with_access_authority(changed_access, Some(&other.did), &owner.did, &owner);
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &changed_access, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "backup_access_authority_mismatch");

        let removed_access = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-pin-2-removed",
        );
        let removed_access = with_access_authority(removed_access, None, &owner.did, &owner);
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &removed_access, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "backup_access_authority_mismatch");

        let valid_second = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            Some(&recovery.did),
            &owner,
            "access-pin-2-valid",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &valid_second, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");

        let tamper_id = "backup-access-tamper";
        let valid = make_envelope(
            tamper_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "access-tamper-1",
        );
        let mut tampered = valid.clone();
        tampered["backup_access_authority"] = json!(other.did);
        let (status, value) = send(
            &app.router,
            put_request(tamper_id, &tampered, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(value["error"], "envelope_signature_invalid");
        let (status, value) = send(
            &app.router,
            put_request(tamper_id, &valid, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
    }

    #[tokio::test]
    async fn optional_backup_access_authority_stays_absent_and_does_not_authorize_reads() {
        let app = default_app();
        let (owner, _) = owner_and_recovery();
        let backup_id = "backup-access-absent";
        let sealed = make_envelope(
            backup_id,
            1,
            "identity",
            &owner.did,
            None,
            &owner,
            "access-absent-1",
        );
        let without_access = with_access_authority(sealed, None, &owner.did, &owner);
        assert!(without_access.get("backup_access_authority").is_none());
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &without_access, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert!(value["backup_access_authority"].is_null());

        let access = access_authority_for(backup_id);
        let target = format!("/person-backups/{backup_id}");
        let (status, value) = send(
            &app.router,
            signed_request("GET", &target, &access, Vec::new(), now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "not_authorized_for_backup");

        let adding_access = make_envelope(
            backup_id,
            2,
            "identity",
            &owner.did,
            None,
            &owner,
            "access-absent-2",
        );
        let (status, value) = send(
            &app.router,
            put_request(backup_id, &adding_access, &owner, now_unix(), &nonce()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        assert_eq!(value["error"], "backup_access_authority_mismatch");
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
