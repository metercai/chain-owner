//! Durable backup store. Binding fields are immutable; only status/head/evidence columns move.

use did_sdk::backup_authorization::BackupAuthorization;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::Value;

use crate::error::BackupError;
use crate::now_unix;

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS backup_service_schema (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_collections (
    backup_set_id TEXT PRIMARY KEY,
    binding_json TEXT NOT NULL,
    binding_digest TEXT NOT NULL,
    person_id TEXT NOT NULL,
    person_authority TEXT NOT NULL,
    recovery_authority TEXT NOT NULL,
    host_id TEXT NOT NULL,
    host_key_binding_hash TEXT NOT NULL,
    hia_id TEXT NOT NULL,
    pcs_epoch INTEGER NOT NULL,
    pcs_state_digest TEXT NOT NULL,
    owner_authority TEXT NOT NULL,
    backup_access_authority TEXT NOT NULL,
    catalog_salt TEXT NOT NULL,
    catalog_created_at TEXT NOT NULL,
    initial_catalog_digest TEXT NOT NULL,
    collection_state TEXT NOT NULL CHECK (collection_state IN
        ('provisional','current','inactive','historical')),
    latest_catalog_revision INTEGER NOT NULL DEFAULT 0 CHECK (latest_catalog_revision >= 0),
    latest_catalog_digest TEXT,
    last_verified_state_version INTEGER NOT NULL DEFAULT 0,
    last_verified_audit_id INTEGER NOT NULL DEFAULT 0,
    historical_reason TEXT,
    last_observed_at INTEGER,
    CHECK ((latest_catalog_revision = 0 AND latest_catalog_digest IS NULL)
        OR (latest_catalog_revision > 0 AND latest_catalog_digest IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS backup_catalogs (
    backup_set_id TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL,
    catalog_digest TEXT NOT NULL,
    catalog_json TEXT NOT NULL,
    primary_write_authorization_digest TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, catalog_revision),
    FOREIGN KEY (backup_set_id) REFERENCES backup_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_identity_snapshots (
    backup_set_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    identity_version INTEGER NOT NULL,
    parent_version INTEGER,
    catalog_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    object_json TEXT NOT NULL,
    primary_write_authorization_digest TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, host_id, identity_version),
    FOREIGN KEY (backup_set_id) REFERENCES backup_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_private_blocks (
    backup_set_id TEXT NOT NULL,
    date TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    timezone TEXT NOT NULL,
    catalog_revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    object_json TEXT NOT NULL,
    primary_write_authorization_digest TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, date, sequence),
    FOREIGN KEY (backup_set_id) REFERENCES backup_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_write_authorizations (
    backup_set_id TEXT NOT NULL,
    authorization_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    capability TEXT NOT NULL,
    method TEXT NOT NULL,
    target TEXT NOT NULL,
    payload_class TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    body_digest TEXT NOT NULL,
    authorization_json TEXT NOT NULL,
    result_status INTEGER NOT NULL,
    result_body_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, authorization_digest),
    UNIQUE (backup_set_id, nonce),
    FOREIGN KEY (backup_set_id) REFERENCES backup_collections(backup_set_id)
);
CREATE TABLE IF NOT EXISTS backup_authorization_nonces (
    backup_set_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    authorization_digest TEXT NOT NULL,
    operation TEXT NOT NULL,
    result TEXT NOT NULL,
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY (backup_set_id, nonce),
    FOREIGN KEY (backup_set_id) REFERENCES backup_collections(backup_set_id)
);
CREATE INDEX IF NOT EXISTS idx_backup_collections_host ON backup_collections(host_id);
CREATE INDEX IF NOT EXISTS idx_backup_collections_person ON backup_collections(person_id);
"#;

/// A stored collection binding plus mutable classification/high-water state.
#[derive(Debug, Clone)]
pub struct Collection {
    /// Parsed exact stored collection_binding.
    pub authorization: BackupAuthorization,
    /// Canonical JSON of the complete signed binding.
    pub binding_json: String,
    /// Digest of the complete binding.
    pub binding_digest: String,
    /// Persistent local classification.
    pub state: String,
    /// Latest accepted catalog revision (immutable high-water).
    pub latest_revision: u64,
    /// Latest accepted catalog digest, absent at revision zero.
    pub latest_digest: Option<String>,
    /// Last accepted final currentness state version.
    pub last_verified_state_version: u64,
    /// Last accepted final currentness audit id.
    pub last_verified_audit_id: u64,
}

/// One recorded request authorization (also the manifest for a write).
#[derive(Debug, Clone)]
pub struct WriteAuthorization {
    /// Exact canonical signed authorization.
    pub authorization_json: String,
    /// Original success summary JSON.
    pub result_body_json: String,
    /// False once an accepted orphan object was superseded.
    pub active: bool,
}

/// A nonce ledger entry.
#[derive(Debug, Clone)]
pub struct NonceRecord {
    /// Exact signed authorization digest accepted under this nonce.
    pub authorization_digest: String,
}

fn store_error(_error: rusqlite::Error) -> BackupError {
    BackupError::internal("backup store error")
}

/// Create the WP4B schema or verify its marker. Legacy tables are left untouched and never read
/// as authoritative collections.
pub fn initialize_schema(conn: &Connection) -> Result<(), BackupError> {
    conn.execute_batch(SCHEMA).map_err(store_error)?;
    conn.execute(
        "INSERT OR IGNORE INTO backup_service_schema (id, schema_version) VALUES (1, ?1)",
        params![SCHEMA_VERSION],
    )
    .map_err(store_error)?;
    let version: i64 = conn
        .query_row(
            "SELECT schema_version FROM backup_service_schema WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    if version != SCHEMA_VERSION {
        return Err(BackupError::internal(
            "unsupported backup store schema version",
        ));
    }
    Ok(())
}

/// Detect a pre-binding collection row for the legacy refusal code.
pub fn legacy_collection_exists(
    conn: &Connection,
    backup_set_id: &str,
) -> Result<bool, BackupError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='backup_v2_collections'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    if exists.is_none() {
        return Ok(false);
    }
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM backup_v2_collections WHERE backup_set_id = ?1",
            params![backup_set_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    Ok(found.is_some())
}

/// Load one collection binding and its status.
pub fn load_collection(
    conn: &Connection,
    backup_set_id: &str,
) -> Result<Option<Collection>, BackupError> {
    let row = conn
        .query_row(
            "SELECT binding_json, binding_digest, collection_state, latest_catalog_revision, \
             latest_catalog_digest, last_verified_state_version, last_verified_audit_id \
             FROM backup_collections WHERE backup_set_id = ?1",
            params![backup_set_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()
        .map_err(store_error)?;
    match row {
        None => Ok(None),
        Some((binding_json, binding_digest, state, revision, digest, version, audit)) => {
            let authorization: BackupAuthorization = serde_json::from_str(&binding_json)
                .map_err(|_| BackupError::internal("stored binding JSON cannot be decoded"))?;
            Ok(Some(Collection {
                authorization,
                binding_json,
                binding_digest,
                state,
                latest_revision: u64::try_from(revision).map_err(|_| {
                    BackupError::internal("stored catalog revision is outside range")
                })?,
                latest_digest: digest,
                last_verified_state_version: u64::try_from(version)
                    .map_err(|_| BackupError::internal("stored state version is outside range"))?,
                last_verified_audit_id: u64::try_from(audit)
                    .map_err(|_| BackupError::internal("stored audit id is outside range"))?,
            }))
        }
    }
}

/// Return the exact binding JSON for a stored collection.
pub fn binding_value(collection: &Collection) -> Result<Value, BackupError> {
    serde_json::from_str(&collection.binding_json)
        .map_err(|_| BackupError::internal("stored binding JSON cannot be decoded"))
}

/// Insert an immutable first binding, its provisional status and its nonce atomically.
#[allow(clippy::too_many_arguments)]
pub fn insert_binding(
    tx: &Transaction<'_>,
    authorization: &BackupAuthorization,
    binding_json: &str,
    binding_digest: &str,
    state_version: u64,
    audit_id: u64,
    operation: &str,
) -> Result<(), BackupError> {
    let person_id = authorization
        .person_id
        .as_ref()
        .map(|id| id.as_str())
        .ok_or_else(|| BackupError::internal("validated binding lacks person_id"))?;
    fn field(value: &Option<String>) -> Result<&str, BackupError> {
        value
            .as_deref()
            .ok_or_else(|| BackupError::internal("validated binding lacks a required field"))
    }
    let now = now_unix();
    tx.execute(
        "INSERT INTO backup_collections (backup_set_id, binding_json, binding_digest, person_id, \
         person_authority, recovery_authority, host_id, host_key_binding_hash, hia_id, pcs_epoch, \
         pcs_state_digest, owner_authority, backup_access_authority, catalog_salt, \
         catalog_created_at, initial_catalog_digest, collection_state, latest_catalog_revision, \
         latest_catalog_digest, last_verified_state_version, last_verified_audit_id, \
         last_observed_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
         'provisional', 0, NULL, ?17, ?18, ?19)",
        params![
            &authorization.backup_set_id,
            binding_json,
            binding_digest,
            person_id,
            field(&authorization.person_authority)?,
            field(&authorization.recovery_authority)?,
            field(&authorization.host_id)?,
            field(&authorization.host_key_binding_hash)?,
            field(&authorization.hia_id)?,
            i64::try_from(authorization.pcs_epoch.unwrap_or(0))
                .map_err(|_| BackupError::internal("PCS epoch is outside storage range"))?,
            field(&authorization.pcs_state_digest)?,
            field(&authorization.owner_authority)?,
            field(&authorization.backup_access_authority)?,
            field(&authorization.catalog_salt)?,
            field(&authorization.catalog_created_at)?,
            field(&authorization.initial_catalog_digest)?,
            i64::try_from(state_version)
                .map_err(|_| BackupError::internal("state version range"))?,
            i64::try_from(audit_id).map_err(|_| BackupError::internal("audit id range"))?,
            i64::try_from(now).map_err(|_| BackupError::internal("time range"))?,
        ],
    )
    .map_err(store_error)?;
    insert_nonce(
        tx,
        &authorization.backup_set_id,
        &authorization.nonce,
        binding_digest,
        operation,
        "accepted_binding",
    )
}

/// Insert a permanent accepted nonce.
pub fn insert_nonce(
    conn: &Connection,
    backup_set_id: &str,
    nonce: &str,
    authorization_digest: &str,
    operation: &str,
    result: &str,
) -> Result<(), BackupError> {
    conn.execute(
        "INSERT INTO backup_authorization_nonces \
         (backup_set_id, nonce, authorization_digest, operation, result, accepted_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            backup_set_id,
            nonce,
            authorization_digest,
            operation,
            result,
            i64::try_from(now_unix()).map_err(|_| BackupError::internal("time range"))?,
        ],
    )
    .map_err(store_error)?;
    Ok(())
}

/// Load one accepted nonce scoped to a collection. Entries are never expired or deleted.
pub fn load_nonce(
    conn: &Connection,
    backup_set_id: &str,
    nonce: &str,
) -> Result<Option<NonceRecord>, BackupError> {
    conn.query_row(
        "SELECT authorization_digest FROM backup_authorization_nonces \
         WHERE backup_set_id = ?1 AND nonce = ?2",
        params![backup_set_id, nonce],
        |row| {
            Ok(NonceRecord {
                authorization_digest: row.get(0)?,
            })
        },
    )
    .optional()
    .map_err(store_error)
}

/// Update the monotonic local classification and state-version/audit fence.
pub fn set_classification(
    conn: &Connection,
    backup_set_id: &str,
    state: &str,
    version: Option<u64>,
    audit: Option<u64>,
    reason: Option<&str>,
) -> Result<(), BackupError> {
    if state != "historical" && state != "current" && state != "inactive" && state != "provisional"
    {
        return Err(BackupError::internal("invalid collection classification"));
    }
    let version = version
        .map(i64::try_from)
        .transpose()
        .map_err(|_| BackupError::internal("state version is outside storage range"))?;
    let audit = audit
        .map(i64::try_from)
        .transpose()
        .map_err(|_| BackupError::internal("audit id is outside storage range"))?;
    conn.execute(
        "UPDATE backup_collections SET collection_state = ?2, \
         last_verified_state_version = CASE \
             WHEN ?3 IS NULL THEN last_verified_state_version \
             WHEN last_verified_state_version = 0 OR ?3 > last_verified_state_version THEN ?3 \
             ELSE last_verified_state_version END, \
         last_verified_audit_id = CASE \
             WHEN ?4 IS NULL THEN last_verified_audit_id \
             WHEN ?3 IS NOT NULL AND ?3 >= last_verified_state_version THEN ?4 \
             ELSE last_verified_audit_id END, \
         historical_reason = CASE WHEN ?2 = 'historical' THEN COALESCE(?5, historical_reason) \
                                  ELSE historical_reason END, \
         last_observed_at = ?6 \
         WHERE backup_set_id = ?1 \
           AND (collection_state <> 'historical' OR ?2 = 'historical')",
        params![
            backup_set_id,
            state,
            version,
            audit,
            reason,
            i64::try_from(now_unix()).map_err(|_| BackupError::internal("time range"))?,
        ],
    )
    .map_err(store_error)?;
    Ok(())
}

/// Update latest accepted catalog head (never lower) and post-commit classification atomically.
pub fn advance_catalog(
    conn: &Connection,
    backup_set_id: &str,
    revision: u64,
    digest: &str,
    state: &str,
    version: u64,
    audit: u64,
) -> Result<(), BackupError> {
    let revision = i64::try_from(revision)
        .map_err(|_| BackupError::internal("catalog revision is outside storage range"))?;
    let version = i64::try_from(version)
        .map_err(|_| BackupError::internal("state version is outside storage range"))?;
    let audit = i64::try_from(audit)
        .map_err(|_| BackupError::internal("audit id is outside storage range"))?;
    let changed = conn
        .execute(
            "UPDATE backup_collections SET latest_catalog_revision = ?2, \
             latest_catalog_digest = ?3, collection_state = ?4, \
             last_verified_state_version = ?5, last_verified_audit_id = ?6, \
             last_observed_at = ?7 \
             WHERE backup_set_id = ?1 AND collection_state <> 'historical' \
               AND (latest_catalog_revision < ?2 \
                 OR (latest_catalog_revision = ?2 AND latest_catalog_digest = ?3))",
            params![
                backup_set_id,
                revision,
                digest,
                state,
                version,
                audit,
                i64::try_from(now_unix()).map_err(|_| BackupError::internal("time range"))?,
            ],
        )
        .map_err(store_error)?;
    if changed != 1 {
        return Err(BackupError::internal(
            "catalog high-water update did not update exactly one collection",
        ));
    }
    Ok(())
}

/// Store a write authorization result. `active=false` marks a superseded orphan authorization.
#[allow(clippy::too_many_arguments)]
pub fn insert_write_authorization(
    conn: &Connection,
    backup_set_id: &str,
    authorization_digest: &str,
    nonce: &str,
    capability: &str,
    method: &str,
    target: &str,
    payload_class: &str,
    object_ref: &str,
    body_digest: &str,
    authorization_json: &str,
    result_status: u16,
    result_body_json: &str,
    nonce_result: &str,
    active: bool,
) -> Result<(), BackupError> {
    conn.execute(
        "INSERT INTO backup_write_authorizations \
         (backup_set_id, authorization_digest, nonce, capability, method, target, payload_class, \
          object_ref, body_digest, authorization_json, result_status, result_body_json, active, \
          accepted_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            backup_set_id,
            authorization_digest,
            nonce,
            capability,
            method,
            target,
            payload_class,
            object_ref,
            body_digest,
            authorization_json,
            i64::from(result_status),
            result_body_json,
            i64::from(active),
            i64::try_from(now_unix()).map_err(|_| BackupError::internal("time range"))?,
        ],
    )
    .map_err(store_error)?;
    insert_nonce(
        conn,
        backup_set_id,
        nonce,
        authorization_digest,
        "request",
        nonce_result,
    )
}

/// Load a write authorization by its complete authorization digest.
pub fn load_write_authorization(
    conn: &Connection,
    backup_set_id: &str,
    authorization_digest: &str,
) -> Result<Option<WriteAuthorization>, BackupError> {
    conn.query_row(
        "SELECT authorization_json, result_body_json, active \
         FROM backup_write_authorizations \
         WHERE backup_set_id = ?1 AND authorization_digest = ?2",
        params![backup_set_id, authorization_digest],
        |row| {
            Ok(WriteAuthorization {
                authorization_json: row.get(0)?,
                result_body_json: row.get(1)?,
                active: row.get::<_, i64>(2)? == 1,
            })
        },
    )
    .optional()
    .map_err(store_error)
}

/// Mark all prior authorizations for a replaced orphan object as superseded.
pub fn supersede_object_authorizations(
    conn: &Connection,
    backup_set_id: &str,
    object_ref: &str,
) -> Result<(), BackupError> {
    conn.execute(
        "UPDATE backup_write_authorizations SET active = 0 \
         WHERE backup_set_id = ?1 AND object_ref = ?2 AND active = 1",
        params![backup_set_id, object_ref],
    )
    .map_err(store_error)?;
    Ok(())
}

/// Total durable per-collection JSON bytes.
///
/// The documented/config-example quota rule is **catalog + object JSON only**. Authorization
/// manifests, result bodies, nonces and binding metadata are retained protocol/audit metadata and
/// are deliberately not counted. The same rule is used for new objects, replacements,
/// idempotent confirmations and catalog writes; idempotent mutations add no object bytes.
pub fn stored_bytes(tx: &Transaction<'_>, backup_set_id: &str) -> Result<u64, BackupError> {
    let total: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM ( \
             SELECT LENGTH(CAST(catalog_json AS BLOB)) AS bytes FROM backup_catalogs \
               WHERE backup_set_id = ?1 \
             UNION ALL \
             SELECT LENGTH(CAST(object_json AS BLOB)) FROM backup_identity_snapshots \
               WHERE backup_set_id = ?1 \
             UNION ALL \
             SELECT LENGTH(CAST(object_json AS BLOB)) FROM backup_private_blocks \
               WHERE backup_set_id = ?1 \
             )",
            params![backup_set_id],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    Ok(total.max(0) as u64)
}

/// Distinct stored HostIDs that still have a non-historical collection.
pub fn host_ids_needing_classification(conn: &Connection) -> Result<Vec<String>, BackupError> {
    let mut statement = conn
        .prepare(
            "SELECT DISTINCT host_id FROM backup_collections \
             WHERE collection_state <> 'historical' ORDER BY host_id",
        )
        .map_err(store_error)?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(store_error)?;
    let mut hosts = Vec::new();
    for row in rows {
        hosts.push(row.map_err(store_error)?);
    }
    Ok(hosts)
}

/// Mark every collection bound to one HostID historical in one SQLite transaction. This is used
/// only after fresh signed HostLifecycleStatus (or signed currentness) evidence proves the Host
/// generation non-current/terminal. The monotonic `set_classification` guard remains authoritative.
pub fn mark_host_collections_historical(
    conn: &Connection,
    host_id: &str,
    state_version: Option<u64>,
    audit_id: Option<u64>,
    reason: &str,
) -> Result<usize, BackupError> {
    let tx = conn.unchecked_transaction().map_err(store_error)?;
    let ids: Vec<String> = {
        let mut statement = tx
            .prepare(
                "SELECT backup_set_id FROM backup_collections \
                 WHERE host_id = ?1 AND collection_state <> 'historical' \
                 ORDER BY backup_set_id",
            )
            .map_err(store_error)?;
        let rows = statement
            .query_map(params![host_id], |row| row.get::<_, String>(0))
            .map_err(store_error)?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row.map_err(store_error)?);
        }
        ids
    };
    for backup_set_id in &ids {
        set_classification(
            &tx,
            backup_set_id,
            "historical",
            state_version,
            audit_id,
            Some(reason),
        )?;
    }
    tx.commit().map_err(store_error)?;
    Ok(ids.len())
}

/// Load one catalog JSON at an exact revision.
pub fn load_catalog_json(
    conn: &Connection,
    backup_set_id: &str,
    revision: u64,
) -> Result<Option<(String, String)>, BackupError> {
    conn.query_row(
        "SELECT catalog_json, primary_write_authorization_digest FROM backup_catalogs \
         WHERE backup_set_id = ?1 AND catalog_revision = ?2",
        params![
            backup_set_id,
            i64::try_from(revision).map_err(|_| BackupError::internal("catalog revision range"))?
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(store_error)
}

/// Load one identity envelope and its primary manifest digest.
pub fn load_identity(
    conn: &Connection,
    backup_set_id: &str,
    host_id: &str,
    version: u64,
) -> Result<Option<(String, String)>, BackupError> {
    conn.query_row(
        "SELECT object_json, primary_write_authorization_digest \
         FROM backup_identity_snapshots \
         WHERE backup_set_id = ?1 AND host_id = ?2 AND identity_version = ?3",
        params![
            backup_set_id,
            host_id,
            i64::try_from(version).map_err(|_| BackupError::internal("identity version range"))?
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(store_error)
}

/// Load one private block and its primary manifest digest.
pub fn load_private(
    conn: &Connection,
    backup_set_id: &str,
    date: &str,
    sequence: u64,
) -> Result<Option<(String, String)>, BackupError> {
    conn.query_row(
        "SELECT object_json, primary_write_authorization_digest \
         FROM backup_private_blocks \
         WHERE backup_set_id = ?1 AND date = ?2 AND sequence = ?3",
        params![
            backup_set_id,
            date,
            i64::try_from(sequence).map_err(|_| BackupError::internal("private sequence range"))?
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(store_error)
}

/// Count rows in one of the three object tables for a collection.
pub fn object_count(
    tx: &Transaction<'_>,
    table: &str,
    backup_set_id: &str,
) -> Result<u64, BackupError> {
    if !matches!(
        table,
        "backup_identity_snapshots" | "backup_private_blocks" | "backup_catalogs"
    ) {
        return Err(BackupError::internal("invalid quota table"));
    }
    let count: i64 = tx
        .query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE backup_set_id = ?1"),
            params![backup_set_id],
            |row| row.get(0),
        )
        .map_err(store_error)?;
    Ok(count.max(0) as u64)
}
