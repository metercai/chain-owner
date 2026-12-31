//! Collection/catalog HTTP API: catalogs, identity snapshots and private blocks.
//!
//! The store is immutable and append-only. Catalog JSON is the did-sdk
//! `BackupCatalog` itself (signed owner/recovery canonical bytes), so the
//! service verifies structure and signature with `BackupCatalog::open`.
//! Objects have no separate signature in the did-sdk model; they are
//! validated structurally, pinned to their catalog reference and immutable by
//! path. The service never decrypts object ciphertext.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use did_sdk::backup_v2::{BackupCatalog, BackupV2Error, IdentitySnapshot, PrivateDataBlock};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::host_check::{
    bind_host_operation, parse_host_operation_header, require_verified_operation,
    verify_host_operation,
};
use crate::request_auth::{RequestAuth, authenticate_request};
use crate::{
    BackupError, BackupState, consume_nonce, db_error, now_unix, request_target, validate_backup_id,
};

const V2_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS backup_v2_collections (
    backup_set_id TEXT PRIMARY KEY,
    person_id TEXT NOT NULL,
    owner_authority TEXT NOT NULL,
    recovery_authority TEXT NOT NULL,
    backup_access_authority TEXT NOT NULL,
    catalog_salt TEXT NOT NULL,
    created_at TEXT NOT NULL,
    latest_revision INTEGER NOT NULL,
    latest_catalog_digest TEXT NOT NULL,
    latest_catalog_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_v2_catalogs (
    backup_set_id TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL,
    catalog_digest TEXT NOT NULL,
    catalog_json TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, catalog_revision),
    FOREIGN KEY (backup_set_id) REFERENCES backup_v2_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_v2_identity_snapshots (
    backup_set_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    identity_version INTEGER NOT NULL,
    parent_version INTEGER,
    catalog_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    object_json TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, host_id, identity_version),
    FOREIGN KEY (backup_set_id) REFERENCES backup_v2_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_v2_private_blocks (
    backup_set_id TEXT NOT NULL,
    date TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    timezone TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    object_json TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, date, sequence),
    FOREIGN KEY (backup_set_id) REFERENCES backup_v2_collections(backup_set_id)
);
"#;

/// Install the collection/catalog tables.
pub(crate) fn initialize_schema(conn: &Connection) -> Result<(), BackupError> {
    conn.execute_batch(V2_SCHEMA).map_err(db_error)
}

/// The collection routes to merge into the service router.
pub(crate) fn router() -> Router<Arc<BackupState>> {
    Router::new()
        .route(
            "/person-backups/{backup_set_id}/catalog",
            get(get_catalog_query).put(put_catalog_body),
        )
        .route(
            "/person-backups/{backup_set_id}/catalog/publish",
            post(publish_catalog),
        )
        .route(
            "/person-backups/{backup_set_id}/catalog/{catalog_revision}",
            get(get_catalog_path).put(put_catalog_path),
        )
        .route(
            "/person-backups/{backup_set_id}/identity/{host_id}",
            get(get_identity_query),
        )
        .route(
            "/person-backups/{backup_set_id}/identity/{host_id}/{identity_version}",
            get(get_identity_path).put(put_identity_snapshot),
        )
        .route(
            "/person-backups/{backup_set_id}/private/{date}",
            get(get_private_query),
        )
        .route(
            "/person-backups/{backup_set_id}/private/{date}/{sequence}",
            get(get_private_path).put(put_private_block),
        )
}

#[derive(Debug, Default, Deserialize)]
struct CatalogQuery {
    revision: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct IdentityQuery {
    version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PrivateQuery {
    sequence: Option<String>,
}

#[derive(Debug, Clone)]
struct CollectionRecord {
    person_id: String,
    owner_authority: String,
    recovery_authority: String,
    backup_access_authority: String,
    catalog_salt: String,
    created_at: String,
    latest_revision: u64,
    latest_catalog_digest: String,
    latest_catalog_json: String,
}

fn v2_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> BackupError {
    BackupError::new(status, code, message)
}

fn conflict(code: &'static str, message: impl Into<String>) -> BackupError {
    v2_error(StatusCode::CONFLICT, code, message)
}

/// Verify the P3 request signature, then charge one request to the authenticated
/// signer's fixed-window rate-limit bucket. Failed signature verification never
/// reaches the limiter; health has no authentication and is never limited.
fn authenticate_v2(
    state: &BackupState,
    headers: &HeaderMap,
    method: &str,
    target: &str,
    body: &[u8],
    now: u64,
    skew_secs: u64,
) -> Result<RequestAuth, BackupError> {
    let auth = authenticate_request(headers, method, target, body, now, skew_secs)?;
    if let Err(retry_after_secs) = state.v2_rate_limiter.check(
        &auth.signer,
        now,
        state.config.service.rate_limit_v2_requests_per_window,
        state.config.service.rate_limit_v2_window_secs,
    ) {
        return Err(v2_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "authenticated request rate limit exceeded for this signer",
        )
        .with_retry_after(retry_after_secs));
    }
    Ok(auth)
}

fn invalid_catalog(error: BackupV2Error) -> BackupError {
    let message = error.to_string();
    match error {
        BackupV2Error::CatalogSignature(_) => v2_error(
            StatusCode::UNAUTHORIZED,
            "catalog_signature_invalid",
            message,
        ),
        _ => v2_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_catalog", message),
    }
}

fn invalid_identity(message: impl Into<String>) -> BackupError {
    v2_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_identity_snapshot",
        message,
    )
}

fn invalid_private(message: impl Into<String>) -> BackupError {
    v2_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_private_block",
        message,
    )
}

fn load_collection(
    conn: &Connection,
    backup_set_id: &str,
) -> Result<Option<CollectionRecord>, BackupError> {
    conn.query_row(
        "SELECT person_id, owner_authority, recovery_authority, \
         backup_access_authority, catalog_salt, created_at, latest_revision, \
         latest_catalog_digest, latest_catalog_json FROM backup_v2_collections \
         WHERE backup_set_id = ?1",
        params![backup_set_id],
        |row| {
            Ok(CollectionRecord {
                person_id: row.get(0)?,
                owner_authority: row.get(1)?,
                recovery_authority: row.get(2)?,
                backup_access_authority: row.get(3)?,
                catalog_salt: row.get(4)?,
                created_at: row.get(5)?,
                latest_revision: row.get::<_, i64>(6)? as u64,
                latest_catalog_digest: row.get(7)?,
                latest_catalog_json: row.get(8)?,
            })
        },
    )
    .optional()
    .map_err(db_error)
}

fn latest_catalog(collection: &CollectionRecord) -> Result<BackupCatalog, BackupError> {
    serde_json::from_str(&collection.latest_catalog_json)
        .map_err(|error| BackupError::internal(format!("stored backup catalog: {error}")))
}

fn load_catalog_json(
    conn: &Connection,
    backup_set_id: &str,
    revision: u64,
) -> Result<Option<String>, BackupError> {
    conn.query_row(
        "SELECT catalog_json FROM backup_v2_catalogs \
         WHERE backup_set_id = ?1 AND catalog_revision = ?2",
        params![backup_set_id, revision as i64],
        |row| row.get(0),
    )
    .optional()
    .map_err(db_error)
}

fn load_identity_snapshot(
    conn: &Connection,
    backup_set_id: &str,
    host_id: &str,
    identity_version: u64,
) -> Result<Option<IdentitySnapshot>, BackupError> {
    let object_json: Option<String> = conn
        .query_row(
            "SELECT object_json FROM backup_v2_identity_snapshots \
             WHERE backup_set_id = ?1 AND host_id = ?2 AND identity_version = ?3",
            params![backup_set_id, host_id, identity_version as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    object_json
        .map(|json| {
            serde_json::from_str(&json).map_err(|error| {
                BackupError::internal(format!("stored identity snapshot: {error}"))
            })
        })
        .transpose()
}

fn load_private_block(
    conn: &Connection,
    backup_set_id: &str,
    date: &str,
    sequence: u64,
) -> Result<Option<PrivateDataBlock>, BackupError> {
    let object_json: Option<String> = conn
        .query_row(
            "SELECT object_json FROM backup_v2_private_blocks \
             WHERE backup_set_id = ?1 AND date = ?2 AND sequence = ?3",
            params![backup_set_id, date, sequence as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    object_json
        .map(|json| {
            serde_json::from_str(&json)
                .map_err(|error| BackupError::internal(format!("stored private block: {error}")))
        })
        .transpose()
}

/// Sum of stored catalog-history JSON bytes and identity/private object JSON bytes
/// for one backup_set_id. The duplicate latest catalog cache on the collection row is
/// excluded. These are service-computed UTF-8 byte lengths, never client `size` metadata.
fn collection_stored_bytes(tx: &Transaction<'_>, backup_set_id: &str) -> Result<u64, BackupError> {
    let total: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM ( \
             SELECT LENGTH(CAST(catalog_json AS BLOB)) AS bytes \
             FROM backup_v2_catalogs WHERE backup_set_id = ?1 \
             UNION ALL \
             SELECT LENGTH(CAST(object_json AS BLOB)) AS bytes \
             FROM backup_v2_identity_snapshots WHERE backup_set_id = ?1 \
             UNION ALL \
             SELECT LENGTH(CAST(object_json AS BLOB)) AS bytes \
             FROM backup_v2_private_blocks WHERE backup_set_id = ?1 \
             )",
            params![backup_set_id],
            |row| row.get(0),
        )
        .map_err(db_error)?;
    Ok(total.max(0) as u64)
}

fn quota_conflict(code: &'static str, message: impl Into<String>) -> BackupError {
    conflict(code, message)
}

fn authorize_write(collection: &CollectionRecord, signer: &str) -> Result<(), BackupError> {
    if signer == collection.owner_authority || signer == collection.recovery_authority {
        Ok(())
    } else {
        Err(v2_error(
            StatusCode::FORBIDDEN,
            "not_authorized_for_backup_set",
            "request signer is not this collection's owner or recovery authority",
        ))
    }
}

fn authorize_read(collection: &CollectionRecord, signer: &str) -> Result<(), BackupError> {
    if signer == collection.owner_authority
        || signer == collection.recovery_authority
        || signer == collection.backup_access_authority
    {
        Ok(())
    } else {
        Err(v2_error(
            StatusCode::FORBIDDEN,
            "not_authorized_for_backup_set",
            "request signer is not this collection's owner, recovery, or backup access authority",
        ))
    }
}

fn parse_revision_arg(value: &str, what: &str) -> Result<u64, BackupError> {
    value.parse::<u64>().map_err(|_| {
        v2_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("{what} must be an integer"),
        )
    })
}

fn resolve_optional_number(
    value: Option<&str>,
    latest: u64,
    what: &str,
) -> Result<u64, BackupError> {
    match value {
        None | Some("latest") => Ok(latest),
        Some(value) => parse_revision_arg(value, what),
    }
}

fn catalog_summary(catalog: &BackupCatalog, digest: &str) -> Value {
    json!({
        "backup_set_id": catalog.backup_set_id,
        "catalog_revision": catalog.catalog_revision,
        "catalog_digest": digest,
        "owner_authority": catalog.owner_authority,
        "recovery_authority": catalog.recovery_authority,
        "backup_access_authority": catalog.backup_access_authority,
        "identity_count": catalog.identity.len(),
        "private_block_count": catalog.private_blocks.len(),
    })
}

fn identity_summary(snapshot: &IdentitySnapshot) -> Value {
    json!({
        "backup_set_id": snapshot.backup_set_id,
        "object_type": "identity_snapshot",
        "object_ref": snapshot.object_ref(),
        "host_id": snapshot.host_id,
        "identity_version": snapshot.identity_version,
        "parent_version": snapshot.parent_version,
        "catalog_revision": snapshot.catalog_revision,
        "created_at": snapshot.created_at,
        "digest": snapshot.digest,
        "size": snapshot.size,
    })
}

fn private_summary(block: &PrivateDataBlock) -> Value {
    json!({
        "backup_set_id": block.backup_set_id,
        "object_type": "private_data_block",
        "object_ref": block.object_ref(),
        "block_id": block.block_id(),
        "date": block.date,
        "timezone": block.timezone,
        "sequence": block.sequence,
        "catalog_revision": block.catalog_revision,
        "created_at": block.created_at,
        "digest": block.digest,
        "size": block.size,
    })
}

fn parse_identity(body: &[u8]) -> Result<IdentitySnapshot, BackupError> {
    let snapshot: IdentitySnapshot = serde_json::from_slice(body).map_err(|error| {
        v2_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            format!("identity snapshot JSON: {error}"),
        )
    })?;
    snapshot.validate_structure().map_err(|error| {
        invalid_identity(format!(
            "identity snapshot structural validation failed: {error}"
        ))
    })?;
    Ok(snapshot)
}

fn parse_private(body: &[u8]) -> Result<PrivateDataBlock, BackupError> {
    let block: PrivateDataBlock = serde_json::from_slice(body).map_err(|error| {
        v2_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            format!("private block JSON: {error}"),
        )
    })?;
    block.validate_structure().map_err(|error| {
        invalid_private(format!(
            "private block structural validation failed: {error}"
        ))
    })?;
    Ok(block)
}

fn verify_new_identity_ref(
    tx: &Transaction<'_>,
    catalog: &BackupCatalog,
    entry: &did_sdk::backup_v2::IdentitySnapshotRef,
) -> Result<(), BackupError> {
    if entry.catalog_revision != catalog.catalog_revision {
        return Err(conflict(
            "catalog_reference_mismatch",
            "new identity reference must have the new catalog_revision",
        ));
    }
    let snapshot = load_identity_snapshot(
        tx,
        &catalog.backup_set_id,
        &entry.host_id,
        entry.identity_version,
    )?
    .ok_or_else(|| {
        conflict(
            "catalog_object_missing",
            "catalog references an identity snapshot that has not been uploaded",
        )
    })?;
    if snapshot.backup_set_id != catalog.backup_set_id
        || snapshot.person_id != catalog.person_id
        || snapshot.host_id != entry.host_id
        || snapshot.identity_version != entry.identity_version
        || snapshot.parent_version != entry.parent_version
        || snapshot.created_at != entry.created_at
        || snapshot.digest != entry.digest
        || snapshot.size != entry.size
        || snapshot.catalog_revision != entry.catalog_revision
        || snapshot.object_ref() != entry.snapshot_ref
    {
        return Err(conflict(
            "catalog_reference_mismatch",
            "catalog identity reference does not match the stored snapshot",
        ));
    }
    Ok(())
}

fn verify_new_private_ref(
    tx: &Transaction<'_>,
    catalog: &BackupCatalog,
    previous: &BackupCatalog,
    entry: &did_sdk::backup_v2::PrivateDataBlockRef,
) -> Result<(), BackupError> {
    if entry.catalog_revision != catalog.catalog_revision {
        return Err(conflict(
            "catalog_reference_mismatch",
            "new private block reference must have the new catalog_revision",
        ));
    }
    let max_previous_sequence = previous
        .private_blocks
        .iter()
        .filter(|old| old.date == entry.date)
        .map(|old| old.sequence)
        .max()
        .unwrap_or(0);
    if entry.sequence <= max_previous_sequence {
        return Err(conflict(
            "private_sequence_conflict",
            "private block sequence must increase monotonically for its date",
        ));
    }
    if let Some(old) = previous
        .private_blocks
        .iter()
        .find(|old| old.date == entry.date && old.timezone != entry.timezone)
    {
        return Err(conflict(
            "private_timezone_mismatch",
            format!(
                "private block timezone {} does not match existing date timezone {}",
                entry.timezone, old.timezone
            ),
        ));
    }
    let block = load_private_block(tx, &catalog.backup_set_id, &entry.date, entry.sequence)?
        .ok_or_else(|| {
            conflict(
                "catalog_object_missing",
                "catalog references a private block that has not been uploaded",
            )
        })?;
    if block.backup_set_id != catalog.backup_set_id
        || block.person_id != catalog.person_id
        || block.date != entry.date
        || block.timezone != entry.timezone
        || block.sequence != entry.sequence
        || block.created_at != entry.created_at
        || block.digest != entry.digest
        || block.size != entry.size
        || block.catalog_revision != entry.catalog_revision
        || block.block_id() != entry.block_id
        || block.object_ref() != entry.block_ref
    {
        return Err(conflict(
            "catalog_reference_mismatch",
            "catalog private block reference does not match the stored block",
        ));
    }
    Ok(())
}

fn verify_catalog_append(
    tx: &Transaction<'_>,
    previous: &BackupCatalog,
    catalog: &BackupCatalog,
) -> Result<(), BackupError> {
    if catalog.identity.len() < previous.identity.len()
        || catalog.identity[..previous.identity.len()] != previous.identity[..]
    {
        return Err(conflict(
            "catalog_append_only_violation",
            "catalog identity references must retain the complete previous list",
        ));
    }
    if catalog.private_blocks.len() < previous.private_blocks.len()
        || catalog.private_blocks[..previous.private_blocks.len()] != previous.private_blocks[..]
    {
        return Err(conflict(
            "catalog_append_only_violation",
            "catalog private references must retain the complete previous list",
        ));
    }
    let added_identity = &catalog.identity[previous.identity.len()..];
    let added_private = &catalog.private_blocks[previous.private_blocks.len()..];
    if added_identity.len() + added_private.len() != 1 {
        return Err(conflict(
            "catalog_append_object_count_invalid",
            "one catalog revision must append exactly one identity snapshot or private block",
        ));
    }
    if let Some(entry) = added_identity.first() {
        verify_new_identity_ref(tx, catalog, entry)?;
    }
    if let Some(entry) = added_private.first() {
        verify_new_private_ref(tx, catalog, previous, entry)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn put_catalog_inner(
    state: &BackupState,
    backup_set_id: String,
    expected_revision: Option<u64>,
    method: &str,
    target: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let now = now_unix();
    let auth = authenticate_v2(
        state,
        headers,
        method,
        target,
        body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let operation = parse_host_operation_header(headers)?;
    let request_digest = bind_host_operation(
        &operation,
        method,
        target,
        &backup_set_id,
        &auth.nonce,
        body,
        now,
    )?;
    let catalog = BackupCatalog::open(body).map_err(invalid_catalog)?;
    if catalog.backup_set_id != backup_set_id {
        return Err(conflict(
            "catalog_backup_set_mismatch",
            "catalog.backup_set_id must equal the path backup_set_id",
        ));
    }
    if let Some(expected) = expected_revision
        && catalog.catalog_revision != expected
    {
        return Err(conflict(
            "catalog_revision_mismatch",
            "path catalog_revision must equal catalog.catalog_revision",
        ));
    }
    if catalog.catalog_revision > state.config.limits.max_v2_catalog_revisions {
        return Err(conflict(
            "catalog_revision_quota_exceeded",
            "catalog revision exceeds max_v2_catalog_revisions for this collection",
        ));
    }
    let catalog_digest = catalog
        .catalog_digest()
        .map_err(|error| BackupError::internal(error.to_string()))?;
    let catalog_json = serde_json::to_string(&catalog)
        .map_err(|error| BackupError::internal(error.to_string()))?;
    let revision_i64 = i64::try_from(catalog.catalog_revision).map_err(|_| {
        invalid_catalog(BackupV2Error::InvalidCatalog(
            "catalog_revision exceeds storage range".into(),
        ))
    })?;

    let verification = verify_host_operation(state, &operation, now).await?;
    require_verified_operation(
        &verification,
        &operation,
        method,
        target,
        &backup_set_id,
        &request_digest,
        &auth.nonce,
    )?;

    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let existing = load_collection(&tx, &backup_set_id)?;

    let (status, summary) = if let Some(collection) = existing {
        if operation.body.person_id != collection.person_id {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                "HostOperation person_id does not match the collection",
            ));
        }
        if catalog.owner_authority != collection.owner_authority {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "owner_authority_mismatch",
                "owner_authority cannot change after collection creation",
            ));
        }
        if catalog.recovery_authority != collection.recovery_authority {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "recovery_authority_mismatch",
                "recovery_authority cannot change after collection creation",
            ));
        }
        if catalog.backup_access_authority != collection.backup_access_authority {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "backup_access_authority_mismatch",
                "backup_access_authority cannot change after collection creation",
            ));
        }
        if catalog.person_id.as_str() != collection.person_id {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "person_id_mismatch",
                "person_id cannot change after collection creation",
            ));
        }
        if catalog.created_at != collection.created_at {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "collection_created_at_mismatch",
                "created_at cannot change after collection creation",
            ));
        }
        if catalog.catalog_salt != collection.catalog_salt {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "catalog_salt_mismatch",
                "collection catalog_salt cannot change",
            ));
        }
        authorize_write(&collection, &auth.signer)?;

        if catalog.catalog_revision < collection.latest_revision {
            return Err(conflict(
                "catalog_rollback",
                format!(
                    "catalog revision {} is older than accepted revision {}",
                    catalog.catalog_revision, collection.latest_revision
                ),
            ));
        }
        if catalog.catalog_revision == collection.latest_revision {
            if catalog_digest != collection.latest_catalog_digest {
                return Err(conflict(
                    "catalog_revision_conflict",
                    "same catalog revision has a different digest",
                ));
            }
            consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
            tx.commit().map_err(db_error)?;
            (StatusCode::OK, catalog_summary(&catalog, &catalog_digest))
        } else {
            if catalog.catalog_revision != collection.latest_revision + 1 {
                return Err(conflict(
                    "catalog_revision_gap",
                    "catalog_revision must equal latest_revision + 1",
                ));
            }
            if catalog.previous_catalog_digest.as_deref()
                != Some(collection.latest_catalog_digest.as_str())
            {
                return Err(conflict(
                    "catalog_previous_digest_mismatch",
                    "previous_catalog_digest must equal the last accepted catalog digest",
                ));
            }
            let previous = latest_catalog(&collection)?;
            verify_catalog_append(&tx, &previous, &catalog)?;
            let projected_total_bytes = collection_stored_bytes(&tx, &backup_set_id)?
                .saturating_add(catalog_json.len() as u64);
            if projected_total_bytes > state.config.limits.max_v2_collection_total_bytes {
                return Err(quota_conflict(
                    "collection_storage_quota_exceeded",
                    "stored bytes would exceed max_v2_collection_total_bytes for this collection",
                ));
            }
            consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
            tx.execute(
                "INSERT INTO backup_v2_catalogs (backup_set_id, catalog_revision, \
                 catalog_digest, catalog_json, received_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &backup_set_id,
                    revision_i64,
                    &catalog_digest,
                    &catalog_json,
                    now as i64
                ],
            )
            .map_err(db_error)?;
            tx.execute(
                "UPDATE backup_v2_collections SET latest_revision = ?1, \
                 latest_catalog_digest = ?2, latest_catalog_json = ?3 WHERE backup_set_id = ?4",
                params![revision_i64, &catalog_digest, &catalog_json, &backup_set_id],
            )
            .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            (
                StatusCode::CREATED,
                catalog_summary(&catalog, &catalog_digest),
            )
        }
    } else {
        if operation.body.person_id != catalog.person_id.as_str() {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "host_operation_rejected",
                "HostOperation person_id does not match the first catalog's Person",
            ));
        }
        if catalog.catalog_revision != 1 {
            return Err(conflict(
                "catalog_revision_gap",
                "the first catalog revision must be 1",
            ));
        }
        if !catalog.identity.is_empty() || !catalog.private_blocks.is_empty() {
            return Err(v2_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_initial_catalog",
                "the initial catalog revision must be empty",
            ));
        }
        if auth.signer != catalog.owner_authority {
            return Err(v2_error(
                StatusCode::FORBIDDEN,
                "not_authorized_for_backup_set",
                "the first catalog must be created by its owner_authority",
            ));
        }
        catalog.verify_owner_signature().map_err(|_| {
            v2_error(
                StatusCode::UNAUTHORIZED,
                "catalog_signature_invalid",
                "the first catalog must carry a valid owner signature",
            )
        })?;
        if catalog_json.len() as u64 > state.config.limits.max_v2_collection_total_bytes {
            return Err(quota_conflict(
                "collection_storage_quota_exceeded",
                "stored bytes would exceed max_v2_collection_total_bytes for this collection",
            ));
        }
        consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
        tx.execute(
            "INSERT INTO backup_v2_collections (backup_set_id, person_id, owner_authority, \
             recovery_authority, backup_access_authority, catalog_salt, created_at, latest_revision, \
             latest_catalog_digest, latest_catalog_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
            params![
                &backup_set_id,
                catalog.person_id.as_str(),
                &catalog.owner_authority,
                &catalog.recovery_authority,
                &catalog.backup_access_authority,
                &catalog.catalog_salt,
                &catalog.created_at,
                &catalog_digest,
                &catalog_json
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "INSERT INTO backup_v2_catalogs (backup_set_id, catalog_revision, catalog_digest, \
             catalog_json, received_at) VALUES (?1, 1, ?2, ?3, ?4)",
            params![&backup_set_id, &catalog_digest, &catalog_json, now as i64],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        (
            StatusCode::CREATED,
            catalog_summary(&catalog, &catalog_digest),
        )
    };

    Ok((status, Json(summary)))
}

async fn put_catalog_body(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let target = request_target(&uri);
    put_catalog_inner(&state, backup_set_id, None, "PUT", &target, &headers, &body).await
}

async fn put_catalog_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, catalog_revision)): Path<(String, String)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let expected = parse_revision_arg(&catalog_revision, "catalog_revision")?;
    let target = request_target(&uri);
    put_catalog_inner(
        &state,
        backup_set_id,
        Some(expected),
        "PUT",
        &target,
        &headers,
        &body,
    )
    .await
}

async fn publish_catalog(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let target = request_target(&uri);
    put_catalog_inner(
        &state,
        backup_set_id,
        None,
        "POST",
        &target,
        &headers,
        &body,
    )
    .await
}

fn get_catalog_inner(
    state: &BackupState,
    backup_set_id: String,
    revision: Option<&str>,
    target: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let auth = authenticate_v2(
        state,
        headers,
        "GET",
        target,
        body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let collection = load_collection(&tx, &backup_set_id)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "backup_set_not_found",
            "no backup collection has this backup_set_id",
        )
    })?;
    authorize_read(&collection, &auth.signer)?;
    let revision = resolve_optional_number(revision, collection.latest_revision, "revision")?;
    let catalog_json = load_catalog_json(&tx, &backup_set_id, revision)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "catalog_revision_not_found",
            "no catalog exists at this revision",
        )
    })?;
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    tx.commit().map_err(db_error)?;
    serde_json::from_str(&catalog_json)
        .map(Json)
        .map_err(|error| BackupError::internal(format!("stored catalog JSON: {error}")))
}

async fn get_catalog_query(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    Query(query): Query<CatalogQuery>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    get_catalog_inner(
        &state,
        backup_set_id,
        query.revision.as_deref(),
        &target,
        &headers,
        &body,
    )
}

async fn get_catalog_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, catalog_revision)): Path<(String, String)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    get_catalog_inner(
        &state,
        backup_set_id,
        Some(catalog_revision.as_str()),
        &target,
        &headers,
        &body,
    )
}

fn get_identity_inner(
    state: &BackupState,
    backup_set_id: String,
    host_id: String,
    requested_version: Option<&str>,
    target: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let auth = authenticate_v2(
        state,
        headers,
        "GET",
        target,
        body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let collection = load_collection(&tx, &backup_set_id)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "backup_set_not_found",
            "no backup collection has this backup_set_id",
        )
    })?;
    authorize_read(&collection, &auth.signer)?;
    let catalog = latest_catalog(&collection)?;
    let version = match requested_version {
        None | Some("latest") => {
            catalog
                .identity_latest
                .get(&host_id)
                .copied()
                .ok_or_else(|| {
                    v2_error(
                        StatusCode::NOT_FOUND,
                        "identity_snapshot_not_found",
                        "no identity snapshot exists for this host",
                    )
                })?
        }
        Some(value) => parse_revision_arg(value, "version")?,
    };
    if catalog.identity_ref(&host_id, version).is_none() {
        return Err(v2_error(
            StatusCode::NOT_FOUND,
            "identity_snapshot_not_found",
            "no identity snapshot exists for this host/version",
        ));
    }
    let snapshot =
        load_identity_snapshot(&tx, &backup_set_id, &host_id, version)?.ok_or_else(|| {
            v2_error(
                StatusCode::NOT_FOUND,
                "identity_snapshot_not_found",
                "the catalog-referenced identity snapshot is missing",
            )
        })?;
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    tx.commit().map_err(db_error)?;
    serde_json::to_value(snapshot)
        .map(Json)
        .map_err(|error| BackupError::internal(error.to_string()))
}

async fn get_identity_query(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id)): Path<(String, String)>,
    Query(query): Query<IdentityQuery>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    get_identity_inner(
        &state,
        backup_set_id,
        host_id,
        query.version.as_deref(),
        &target,
        &headers,
        &body,
    )
}

async fn get_identity_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id, identity_version)): Path<(String, String, u64)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    let version = identity_version.to_string();
    get_identity_inner(
        &state,
        backup_set_id,
        host_id,
        Some(version.as_str()),
        &target,
        &headers,
        &body,
    )
}

async fn put_identity_snapshot(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id, identity_version)): Path<(String, String, u64)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let now = now_unix();
    let target = request_target(&uri);
    let auth = authenticate_v2(
        &state,
        &headers,
        "PUT",
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let operation = parse_host_operation_header(&headers)?;
    let request_digest = bind_host_operation(
        &operation,
        "PUT",
        &target,
        &backup_set_id,
        &auth.nonce,
        &body,
        now,
    )?;
    if body.len() as u64 > state.config.limits.max_v2_identity_object_bytes {
        return Err(v2_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "identity_snapshot_too_large",
            "identity snapshot raw body exceeds max_v2_identity_object_bytes",
        ));
    }
    let snapshot = parse_identity(&body)?;
    if snapshot.backup_set_id != backup_set_id {
        return Err(conflict(
            "object_backup_set_mismatch",
            "identity snapshot backup_set_id must equal the path backup_set_id",
        ));
    }
    if snapshot.host_id != host_id || snapshot.identity_version != identity_version {
        return Err(conflict(
            "object_path_mismatch",
            "identity snapshot host_id/identity_version must equal the path",
        ));
    }
    let verification = verify_host_operation(&state, &operation, now).await?;
    require_verified_operation(
        &verification,
        &operation,
        "PUT",
        &target,
        &backup_set_id,
        &request_digest,
        &auth.nonce,
    )?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let collection = load_collection(&tx, &backup_set_id)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "backup_set_not_found",
            "no backup collection has this backup_set_id",
        )
    })?;
    if operation.body.person_id != collection.person_id {
        return Err(v2_error(
            StatusCode::FORBIDDEN,
            "host_operation_rejected",
            "HostOperation person_id does not match the collection",
        ));
    }
    authorize_write(&collection, &auth.signer)?;
    if snapshot.person_id.as_str() != collection.person_id {
        return Err(conflict(
            "person_id_mismatch",
            "identity snapshot person_id must match the collection",
        ));
    }
    let mut replace_orphan = false;
    if let Some(existing) = load_identity_snapshot(&tx, &backup_set_id, &host_id, identity_version)?
    {
        if existing == snapshot {
            consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
            tx.commit().map_err(db_error)?;
            return Ok((StatusCode::OK, Json(identity_summary(&snapshot))));
        }
        // Published catalogs are append-only, so the latest catalog contains every
        // reference ever published. A path absent from it is an orphan from a failed
        // catalog publication and may be overwritten; a referenced path is immutable.
        let published_catalog = latest_catalog(&collection)?;
        if published_catalog
            .identity_ref(&host_id, identity_version)
            .is_some()
        {
            return Err(conflict(
                "object_conflict",
                "identity snapshot is immutable once referenced by a published catalog",
            ));
        }
        replace_orphan = true;
    }
    if !replace_orphan {
        let identity_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM backup_v2_identity_snapshots WHERE backup_set_id = ?1",
                params![&backup_set_id],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        if identity_count as u64 >= state.config.limits.max_v2_identity_snapshots {
            return Err(conflict(
                "identity_snapshot_quota_exceeded",
                "identity snapshot count exceeds max_v2_identity_snapshots for this collection",
            ));
        }
    }
    let expected_revision = collection.latest_revision.checked_add(1).ok_or_else(|| {
        conflict(
            "object_catalog_revision_conflict",
            "catalog revision overflow",
        )
    })?;
    if snapshot.catalog_revision != expected_revision {
        return Err(conflict(
            "object_catalog_revision_conflict",
            "identity snapshot catalog_revision must equal latest_revision + 1",
        ));
    }
    let catalog = latest_catalog(&collection)?;
    let latest_version = catalog.identity_latest.get(&host_id).copied().unwrap_or(0);
    if snapshot.identity_version != latest_version + 1 {
        return Err(conflict(
            "identity_version_conflict",
            "identity_version must equal the host's current latest + 1",
        ));
    }
    let expected_parent = if latest_version == 0 {
        None
    } else {
        Some(latest_version)
    };
    if snapshot.parent_version != expected_parent {
        return Err(conflict(
            "identity_parent_mismatch",
            "parent_version must name the host's current latest (or be absent for version 1)",
        ));
    }
    let snapshot_json = serde_json::to_string(&snapshot)
        .map_err(|error| BackupError::internal(error.to_string()))?;
    let old_object_bytes = if replace_orphan {
        tx.query_row(
            "SELECT LENGTH(CAST(object_json AS BLOB)) FROM backup_v2_identity_snapshots \
             WHERE backup_set_id = ?1 AND host_id = ?2 AND identity_version = ?3",
            params![&backup_set_id, &host_id, snapshot.identity_version as i64],
            |row| row.get::<_, i64>(0),
        )
        .map_err(db_error)? as u64
    } else {
        0
    };
    let projected_total_bytes = collection_stored_bytes(&tx, &backup_set_id)?
        .saturating_sub(old_object_bytes)
        .saturating_add(snapshot_json.len() as u64);
    if projected_total_bytes > state.config.limits.max_v2_collection_total_bytes {
        return Err(quota_conflict(
            "collection_storage_quota_exceeded",
            "stored bytes would exceed max_v2_collection_total_bytes for this collection",
        ));
    }
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    let parent_i64 = snapshot
        .parent_version
        .map(i64::try_from)
        .transpose()
        .map_err(|_| invalid_identity("parent_version exceeds storage range"))?;
    let version_i64 = i64::try_from(snapshot.identity_version)
        .map_err(|_| invalid_identity("identity_version exceeds storage range"))?;
    let revision_i64 = i64::try_from(snapshot.catalog_revision)
        .map_err(|_| invalid_identity("catalog_revision exceeds storage range"))?;
    let size_i64 =
        i64::try_from(snapshot.size).map_err(|_| invalid_identity("size exceeds storage range"))?;
    if replace_orphan {
        tx.execute(
            "UPDATE backup_v2_identity_snapshots SET parent_version = ?1, \
             catalog_revision = ?2, created_at = ?3, digest = ?4, size = ?5, \
             object_json = ?6, received_at = ?7 \
             WHERE backup_set_id = ?8 AND host_id = ?9 AND identity_version = ?10",
            params![
                parent_i64,
                revision_i64,
                &snapshot.created_at,
                &snapshot.digest,
                size_i64,
                &snapshot_json,
                now as i64,
                &backup_set_id,
                &snapshot.host_id,
                version_i64
            ],
        )
        .map_err(db_error)?;
    } else {
        tx.execute(
            "INSERT INTO backup_v2_identity_snapshots (backup_set_id, host_id, identity_version, \
             parent_version, catalog_revision, created_at, digest, size, object_json, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &backup_set_id,
                &snapshot.host_id,
                version_i64,
                parent_i64,
                revision_i64,
                &snapshot.created_at,
                &snapshot.digest,
                size_i64,
                &snapshot_json,
                now as i64
            ],
        )
        .map_err(db_error)?;
    }
    tx.commit().map_err(db_error)?;
    Ok((
        if replace_orphan {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(identity_summary(&snapshot)),
    ))
}

fn get_private_inner(
    state: &BackupState,
    backup_set_id: String,
    date: String,
    requested_sequence: Option<&str>,
    target: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Json<Value>, BackupError> {
    let now = now_unix();
    let auth = authenticate_v2(
        state,
        headers,
        "GET",
        target,
        body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let collection = load_collection(&tx, &backup_set_id)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "backup_set_not_found",
            "no backup collection has this backup_set_id",
        )
    })?;
    authorize_read(&collection, &auth.signer)?;
    let catalog = latest_catalog(&collection)?;
    let sequence = match requested_sequence {
        None | Some("latest") => catalog
            .private_blocks
            .iter()
            .filter(|entry| entry.date == date)
            .map(|entry| entry.sequence)
            .max()
            .ok_or_else(|| {
                v2_error(
                    StatusCode::NOT_FOUND,
                    "private_block_not_found",
                    "no private block exists for this date",
                )
            })?,
        Some(value) => parse_revision_arg(value, "sequence")?,
    };
    if catalog.private_block_ref(&date, sequence).is_none() {
        return Err(v2_error(
            StatusCode::NOT_FOUND,
            "private_block_not_found",
            "no private block exists for this date/sequence",
        ));
    }
    let block = load_private_block(&tx, &backup_set_id, &date, sequence)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "private_block_not_found",
            "the catalog-referenced private block is missing",
        )
    })?;
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    tx.commit().map_err(db_error)?;
    serde_json::to_value(block)
        .map(Json)
        .map_err(|error| BackupError::internal(error.to_string()))
}

async fn get_private_query(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date)): Path<(String, String)>,
    Query(query): Query<PrivateQuery>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    get_private_inner(
        &state,
        backup_set_id,
        date,
        query.sequence.as_deref(),
        &target,
        &headers,
        &body,
    )
}

async fn get_private_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date, sequence)): Path<(String, String, u64)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, BackupError> {
    let target = request_target(&uri);
    let sequence = sequence.to_string();
    get_private_inner(
        &state,
        backup_set_id,
        date,
        Some(sequence.as_str()),
        &target,
        &headers,
        &body,
    )
}

async fn put_private_block(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date, sequence)): Path<(String, String, u64)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), BackupError> {
    let now = now_unix();
    let target = request_target(&uri);
    let auth = authenticate_v2(
        &state,
        &headers,
        "PUT",
        &target,
        &body,
        now,
        state.config.service.request_skew_secs,
    )?;
    validate_backup_id(&backup_set_id)?;
    let operation = parse_host_operation_header(&headers)?;
    let request_digest = bind_host_operation(
        &operation,
        "PUT",
        &target,
        &backup_set_id,
        &auth.nonce,
        &body,
        now,
    )?;
    if body.len() as u64 > state.config.limits.max_v2_private_block_bytes {
        return Err(v2_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "private_block_too_large",
            "private block raw body exceeds max_v2_private_block_bytes",
        ));
    }
    let block = parse_private(&body)?;
    if block.backup_set_id != backup_set_id {
        return Err(conflict(
            "object_backup_set_mismatch",
            "private block backup_set_id must equal the path backup_set_id",
        ));
    }
    if block.date != date || block.sequence != sequence {
        return Err(conflict(
            "object_path_mismatch",
            "private block date/sequence must equal the path",
        ));
    }
    let verification = verify_host_operation(&state, &operation, now).await?;
    require_verified_operation(
        &verification,
        &operation,
        "PUT",
        &target,
        &backup_set_id,
        &request_digest,
        &auth.nonce,
    )?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn.transaction().map_err(db_error)?;
    let collection = load_collection(&tx, &backup_set_id)?.ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "backup_set_not_found",
            "no backup collection has this backup_set_id",
        )
    })?;
    if operation.body.person_id != collection.person_id {
        return Err(v2_error(
            StatusCode::FORBIDDEN,
            "host_operation_rejected",
            "HostOperation person_id does not match the collection",
        ));
    }
    authorize_write(&collection, &auth.signer)?;
    if block.person_id.as_str() != collection.person_id {
        return Err(conflict(
            "person_id_mismatch",
            "private block person_id must match the collection",
        ));
    }
    let mut replace_orphan = false;
    if let Some(existing) = load_private_block(&tx, &backup_set_id, &date, sequence)? {
        if existing == block {
            consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
            tx.commit().map_err(db_error)?;
            return Ok((StatusCode::OK, Json(private_summary(&block))));
        }
        // Published catalogs are append-only, so the latest catalog contains every
        // reference ever published. A path absent from it is an orphan from a failed
        // catalog publication and may be overwritten; a referenced path is immutable.
        let published_catalog = latest_catalog(&collection)?;
        if published_catalog
            .private_block_ref(&date, sequence)
            .is_some()
        {
            return Err(conflict(
                "object_conflict",
                "private block is immutable once referenced by a published catalog",
            ));
        }
        replace_orphan = true;
    }
    if !replace_orphan {
        let private_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM backup_v2_private_blocks WHERE backup_set_id = ?1",
                params![&backup_set_id],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        if private_count as u64 >= state.config.limits.max_v2_private_blocks {
            return Err(conflict(
                "private_block_quota_exceeded",
                "private block count exceeds max_v2_private_blocks for this collection",
            ));
        }
    }
    let expected_revision = collection.latest_revision.checked_add(1).ok_or_else(|| {
        conflict(
            "object_catalog_revision_conflict",
            "catalog revision overflow",
        )
    })?;
    if block.catalog_revision != expected_revision {
        return Err(conflict(
            "object_catalog_revision_conflict",
            "private block catalog_revision must equal latest_revision + 1",
        ));
    }
    let catalog = latest_catalog(&collection)?;
    let max_sequence = catalog
        .private_blocks
        .iter()
        .filter(|entry| entry.date == date)
        .map(|entry| entry.sequence)
        .max()
        .unwrap_or(0);
    if block.sequence <= max_sequence {
        return Err(conflict(
            "private_sequence_conflict",
            "private block sequence must increase monotonically for its date",
        ));
    }
    if let Some(existing) = catalog
        .private_blocks
        .iter()
        .find(|entry| entry.date == date && entry.timezone != block.timezone)
    {
        return Err(conflict(
            "private_timezone_mismatch",
            format!(
                "private block timezone {} does not match existing date timezone {}",
                block.timezone, existing.timezone
            ),
        ));
    }
    let block_json =
        serde_json::to_string(&block).map_err(|error| BackupError::internal(error.to_string()))?;
    let old_object_bytes = if replace_orphan {
        tx.query_row(
            "SELECT LENGTH(CAST(object_json AS BLOB)) FROM backup_v2_private_blocks \
             WHERE backup_set_id = ?1 AND date = ?2 AND sequence = ?3",
            params![&backup_set_id, &date, block.sequence as i64],
            |row| row.get::<_, i64>(0),
        )
        .map_err(db_error)? as u64
    } else {
        0
    };
    let projected_total_bytes = collection_stored_bytes(&tx, &backup_set_id)?
        .saturating_sub(old_object_bytes)
        .saturating_add(block_json.len() as u64);
    if projected_total_bytes > state.config.limits.max_v2_collection_total_bytes {
        return Err(quota_conflict(
            "collection_storage_quota_exceeded",
            "stored bytes would exceed max_v2_collection_total_bytes for this collection",
        ));
    }
    consume_nonce(&tx, &auth, now, state.config.service.request_skew_secs)?;
    let sequence_i64 = i64::try_from(block.sequence)
        .map_err(|_| invalid_private("sequence exceeds storage range"))?;
    let revision_i64 = i64::try_from(block.catalog_revision)
        .map_err(|_| invalid_private("catalog_revision exceeds storage range"))?;
    let size_i64 =
        i64::try_from(block.size).map_err(|_| invalid_private("size exceeds storage range"))?;
    if replace_orphan {
        tx.execute(
            "UPDATE backup_v2_private_blocks SET timezone = ?1, catalog_revision = ?2, \
             created_at = ?3, digest = ?4, size = ?5, object_json = ?6, received_at = ?7 \
             WHERE backup_set_id = ?8 AND date = ?9 AND sequence = ?10",
            params![
                &block.timezone,
                revision_i64,
                &block.created_at,
                &block.digest,
                size_i64,
                &block_json,
                now as i64,
                &backup_set_id,
                &block.date,
                sequence_i64
            ],
        )
        .map_err(db_error)?;
    } else {
        tx.execute(
            "INSERT INTO backup_v2_private_blocks (backup_set_id, date, sequence, timezone, \
             catalog_revision, created_at, digest, size, object_json, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &backup_set_id,
                &block.date,
                sequence_i64,
                &block.timezone,
                revision_i64,
                &block.created_at,
                &block.digest,
                size_i64,
                &block_json,
                now as i64
            ],
        )
        .map_err(db_error)?;
    }
    tx.commit().map_err(db_error)?;
    Ok((
        if replace_orphan {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(private_summary(&block)),
    ))
}
