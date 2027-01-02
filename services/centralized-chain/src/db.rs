//! SQLite persistence: one canonical state document plus the audit hash chain.
//!
//! v0.1 keeps the state as a JSON document in SQLite (single-writer POC). The
//! in-memory [`State`](crate::state::State) remains the request-path source of
//! truth; every write persists state + audit in one transaction.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::audit::{AuditEntry, AuditResult};
use crate::error::ApiError;
use crate::profile_host_state::AuthorityFloor;
use crate::state::State;

/// A committed state document, its authoritative floor, and successful-commit metadata.
#[derive(Debug, Clone)]
pub struct LoadedCommit {
    /// Canonical replaceable state.
    pub state: State,
    /// Cached internal state hash.
    pub state_hash: String,
    /// Authoritative permanent authority floor.
    pub floor: AuthorityFloor,
    /// Live state version.
    pub state_version: u64,
    /// Successful state-producing audit id.
    pub audit_id: u64,
}

/// SQLite-backed store.
pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    /// Open and migrate the SQLite database.
    pub fn open(url: &str, busy_timeout_ms: u64) -> Result<Self, ApiError> {
        let path = sqlite_path(url);
        if path != ":memory:"
            && let Some(parent) = Path::new(&path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                ApiError::config(format!("create database dir {}: {error}", parent.display()))
            })?;
        }
        let conn = Connection::open(&path)
            .map_err(|error| ApiError::config(format!("open {path}: {error}")))?;
        conn.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms))
            .map_err(|error| ApiError::config(format!("busy_timeout: {error}")))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ApiError> {
        self.conn
            .lock()
            .map_err(|_| ApiError::internal("database lock poisoned"))
    }

    /// Load state, authoritative floor and successful-commit metadata.
    pub fn load_commit(&self) -> Result<Option<LoadedCommit>, ApiError> {
        let conn = self.lock()?;
        let state_row: Option<(String, String)> = conn
            .query_row(
                "SELECT json, state_hash FROM state WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let floor_row: Option<(String, String, Option<String>, i64, i64)> = conn
            .query_row(
                "SELECT json, digest, state_json, state_version, audit_id FROM authority_floor WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()?;
        match (state_row, floor_row) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(ApiError::config(
                "persisted state exists without a v4 authority floor; clearing and reinitializing is required",
            )),
            (None, Some(_)) => Err(ApiError::config(
                "persisted authority floor exists without canonical state",
            )),
            (
                Some((json, state_hash)),
                Some((floor_json, digest, state_json, state_version, audit_id)),
            ) => {
                let state: State = serde_json::from_str(&json)?;
                let floor: AuthorityFloor = serde_json::from_str(&floor_json)?;
                let computed = floor_digest(&floor)?;
                if computed != digest {
                    return Err(ApiError::config(
                        "persisted authority floor digest does not match its facts",
                    ));
                }
                if state.schema_version != 4 || state.authority_floor_version != floor.version {
                    return Err(ApiError::config(
                        "persisted state and authority floor versions are inconsistent",
                    ));
                }
                if state_json.as_deref() != Some(json.as_str()) {
                    return Err(ApiError::config(
                        "persisted authority floor state correlation is inconsistent",
                    ));
                }
                if state_version < 0 || audit_id < 0 {
                    return Err(ApiError::config("negative commit metadata"));
                }
                Ok(Some(LoadedCommit {
                    state,
                    state_hash,
                    floor,
                    state_version: state_version as u64,
                    audit_id: audit_id as u64,
                }))
            }
        }
    }

    /// Load the persisted state, if any.
    pub fn load_state(&self) -> Result<Option<(State, String)>, ApiError> {
        let conn = self.lock()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT json, state_hash FROM state WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((json, hash)) => {
                let state: State = serde_json::from_str(&json)?;
                Ok(Some((state, hash)))
            }
            None => Ok(None),
        }
    }

    /// Current audit head, or the genesis hash.
    pub fn audit_head(&self) -> Result<String, ApiError> {
        let conn = self.lock()?;
        let head: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'audit_head'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(head.unwrap_or_else(|| crate::audit::GENESIS_PREV_HASH.to_string()))
    }

    /// Next audit id.
    pub fn next_audit_id(&self) -> Result<i64, ApiError> {
        let conn = self.lock()?;
        let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM audit", [], |row| {
            row.get(0)
        })?;
        Ok(id)
    }

    /// Latest durable audit id (0 when the audit log is empty).
    pub fn latest_audit_id(&self) -> Result<u64, ApiError> {
        let conn = self.lock()?;
        let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM audit", [], |row| {
            row.get(0)
        })?;
        Ok(id.max(0) as u64)
    }

    /// Highest snapshot audit head ever issued or restored.
    pub fn snapshot_floor(&self) -> Result<u64, ApiError> {
        let conn = self.lock()?;
        let value: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'snapshot_floor'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match value {
            Some(value) => value
                .parse::<u64>()
                .map_err(|error| ApiError::internal(format!("snapshot_floor: {error}"))),
            None => Ok(0),
        }
    }

    /// Raise (never lower) the snapshot head floor.
    pub fn raise_snapshot_floor(&self, audit_id: u64) -> Result<(), ApiError> {
        let conn = self.lock()?;
        let current: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'snapshot_floor'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let current = current
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        if audit_id <= current {
            return Ok(());
        }
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('snapshot_floor', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![audit_id.to_string()],
        )?;
        Ok(())
    }

    /// Persist state, authoritative floor, versions and optional audit/snapshot-floor update atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn save_commit(
        &self,
        state: &State,
        state_hash: &str,
        floor: &AuthorityFloor,
        state_version: u64,
        audit_id: u64,
        audit: Option<&AuditEntry>,
        snapshot_floor: Option<u64>,
    ) -> Result<(), ApiError> {
        let projected = AuthorityFloor::from_state(state);
        if &projected != floor {
            return Err(ApiError::internal(
                "authority floor does not equal the canonical state projection",
            ));
        }
        let digest = floor_digest(floor)?;
        let floor_json = serde_json::to_string(floor)?;
        let state_json = serde_json::to_string(state)?;
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        transaction.execute(
            "INSERT INTO state (id, json, state_hash, updated_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json, state_hash = excluded.state_hash,
             updated_at = excluded.updated_at",
            params![state_json, state_hash, now_unix() as i64],
        )?;
        transaction.execute(
            "INSERT INTO authority_floor
             (id, json, digest, state_json, state_version, audit_id, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json, digest = excluded.digest,
             state_json = excluded.state_json, state_version = excluded.state_version,
             audit_id = excluded.audit_id, updated_at = excluded.updated_at",
            params![
                floor_json,
                digest,
                state_json,
                state_version as i64,
                audit_id as i64,
                now_unix() as i64
            ],
        )?;
        if let Some(entry) = audit {
            transaction.execute(
                "INSERT INTO audit
                 (id, timestamp, operation, operator, operator_did, params, result,
                  state_hash_before, state_hash_after, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    entry.id,
                    entry.timestamp as i64,
                    entry.operation,
                    entry.operator,
                    entry.operator_did,
                    serde_json::to_string(&entry.params)?,
                    serde_json::to_string(&entry.result)?,
                    entry.state_hash_before,
                    entry.state_hash_after,
                    entry.prev_hash,
                    entry.hash
                ],
            )?;
            transaction.execute(
                "INSERT INTO meta (key, value) VALUES ('audit_head', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![entry.hash],
            )?;
        }
        if let Some(snapshot_audit_id) = snapshot_floor {
            let current: Option<String> = transaction
                .query_row(
                    "SELECT value FROM meta WHERE key = 'snapshot_floor'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            let current = current
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            if snapshot_audit_id > current {
                transaction.execute(
                    "INSERT INTO meta(key, value) VALUES('snapshot_floor', ?1)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![snapshot_audit_id.to_string()],
                )?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Atomically replace canonical state during restore without touching the live floor.
    #[allow(clippy::too_many_arguments)]
    pub fn save_restore(
        &self,
        state: &State,
        state_hash: &str,
        floor: &AuthorityFloor,
        state_version: u64,
        audit_id: u64,
        audit: &AuditEntry,
        snapshot_floor: u64,
    ) -> Result<(), ApiError> {
        let projected = AuthorityFloor::from_state(state);
        if &projected != floor {
            return Err(ApiError::internal(
                "restored state does not project to the live authority floor",
            ));
        }
        let state_json = serde_json::to_string(state)?;
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        transaction.execute(
            "UPDATE state SET json = ?1, state_hash = ?2, updated_at = ?3 WHERE id = 1",
            params![state_json, state_hash, now_unix() as i64],
        )?;
        transaction.execute(
            "UPDATE authority_floor SET state_json = ?1, state_version = ?2, audit_id = ?3, updated_at = ?4 WHERE id = 1",
            params![state_json, state_version as i64, audit_id as i64, now_unix() as i64],
        )?;
        transaction.execute(
            "INSERT INTO audit
             (id, timestamp, operation, operator, operator_did, params, result,
              state_hash_before, state_hash_after, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                audit.id,
                audit.timestamp as i64,
                audit.operation,
                audit.operator,
                audit.operator_did,
                serde_json::to_string(&audit.params)?,
                serde_json::to_string(&audit.result)?,
                audit.state_hash_before,
                audit.state_hash_after,
                audit.prev_hash,
                audit.hash
            ],
        )?;
        transaction.execute(
            "INSERT INTO meta (key, value) VALUES ('audit_head', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![audit.hash],
        )?;
        let current: Option<String> = transaction
            .query_row(
                "SELECT value FROM meta WHERE key = 'snapshot_floor'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let current = current
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        if snapshot_floor > current {
            transaction.execute(
                "INSERT INTO meta(key, value) VALUES('snapshot_floor', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![snapshot_floor.to_string()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Append a failed-request audit entry without replacing state or floor rows.
    pub fn save_audit_only(&self, entry: &AuditEntry) -> Result<(), ApiError> {
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        transaction.execute(
            "INSERT INTO audit
             (id, timestamp, operation, operator, operator_did, params, result,
              state_hash_before, state_hash_after, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                entry.id,
                entry.timestamp as i64,
                entry.operation,
                entry.operator,
                entry.operator_did,
                serde_json::to_string(&entry.params)?,
                serde_json::to_string(&entry.result)?,
                entry.state_hash_before,
                entry.state_hash_after,
                entry.prev_hash,
                entry.hash
            ],
        )?;
        transaction.execute(
            "INSERT INTO meta (key, value) VALUES ('audit_head', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![entry.hash],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Persist state and optionally append one audit entry in a transaction.
    pub fn save(
        &self,
        state: &State,
        state_hash: &str,
        audit: Option<&AuditEntry>,
    ) -> Result<(), ApiError> {
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        let json = serde_json::to_string(state)?;
        transaction.execute(
            "INSERT INTO state (id, json, state_hash, updated_at) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json, state_hash = excluded.state_hash,
             updated_at = excluded.updated_at",
            params![json, state_hash, now_unix() as i64],
        )?;
        if let Some(entry) = audit {
            transaction.execute(
                "INSERT INTO audit
                 (id, timestamp, operation, operator, operator_did, params, result,
                  state_hash_before, state_hash_after, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    entry.id,
                    entry.timestamp as i64,
                    entry.operation,
                    entry.operator,
                    entry.operator_did,
                    serde_json::to_string(&entry.params)?,
                    serde_json::to_string(&entry.result)?,
                    entry.state_hash_before,
                    entry.state_hash_after,
                    entry.prev_hash,
                    entry.hash
                ],
            )?;
            transaction.execute(
                "INSERT INTO meta (key, value) VALUES ('audit_head', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![entry.hash],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Persist state without an audit entry (restore bootstrap).
    pub fn save_state_only(&self, state: &State, state_hash: &str) -> Result<(), ApiError> {
        self.save(state, state_hash, None)
    }

    /// Query audit entries.
    pub fn list_audit(
        &self,
        from: Option<u64>,
        to: Option<u64>,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, ApiError> {
        let conn = self.lock()?;
        let mut statement = conn.prepare(
            "SELECT id, timestamp, operation, operator, operator_did, params, result,
                    state_hash_before, state_hash_after, prev_hash, hash
             FROM audit
             WHERE (?1 IS NULL OR timestamp >= ?1)
               AND (?2 IS NULL OR timestamp <= ?2)
               AND (?3 IS NULL OR id > ?3)
             ORDER BY id ASC LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                from.map(|value| value as i64),
                to.map(|value| value as i64),
                after_id,
                limit as i64
            ],
            |row| {
                let params: String = row.get(5)?;
                let result: String = row.get(6)?;
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    params,
                    result,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                ))
            },
        )?;
        let mut entries = Vec::new();
        for row in rows {
            let (
                id,
                timestamp,
                operation,
                operator,
                operator_did,
                params,
                result,
                state_hash_before,
                state_hash_after,
                prev_hash,
                hash,
            ) = row?;
            let params: Value = serde_json::from_str(&params)?;
            let result: AuditResult = serde_json::from_str(&result)?;
            entries.push(AuditEntry {
                id,
                timestamp: timestamp as u64,
                operation,
                operator,
                operator_did,
                params,
                result,
                state_hash_before,
                state_hash_after,
                prev_hash,
                hash,
            });
        }
        Ok(entries)
    }

    /// Load the complete audit chain (used by full snapshot export).
    pub fn list_all_audit(&self) -> Result<Vec<AuditEntry>, ApiError> {
        self.list_audit(None, None, None, i64::MAX as usize)
    }
}

fn migrate(conn: &Connection) -> Result<(), ApiError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            json TEXT NOT NULL,
            state_hash TEXT NOT NULL,
            updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY,
            timestamp INTEGER NOT NULL,
            operation TEXT NOT NULL,
            operator TEXT NOT NULL,
            operator_did TEXT NOT NULL,
            params TEXT NOT NULL,
            result TEXT NOT NULL,
            state_hash_before TEXT NOT NULL,
            state_hash_after TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS authority_floor (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            json TEXT NOT NULL,
            digest TEXT NOT NULL,
            state_json TEXT,
            state_version INTEGER NOT NULL,
            audit_id INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
         );
         ",
    )
    .map_err(|error| ApiError::config(format!("migrate: {error}")))
}

pub(crate) fn sqlite_path(url: &str) -> String {
    let trimmed = url.strip_prefix("sqlite://").unwrap_or(url);
    let trimmed = trimmed.split('?').next().unwrap_or(trimmed);
    if trimmed.is_empty() {
        ":memory:".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Compute the exact AuthorityFloor v2 digest.
pub fn floor_digest(floor: &AuthorityFloor) -> Result<String, ApiError> {
    let value = serde_json::to_value(floor)?;
    let canonical = chain_sdk::canonical_json(&value)
        .map_err(|error| ApiError::internal(format!("floor canonicalization: {error}")))?;
    use chain_sdk::did_sdk::keyvault_core::crypto::blake2::blake2b256;
    let mut input = b"aimail.host.authority-floor/v2\0".to_vec();
    input.extend_from_slice(&canonical);
    Ok(format!("blake2b:{}", hex::encode(blake2b256(&input))))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use crate::audit::{AuditEntry, AuditResult, GENESIS_PREV_HASH};
    use crate::profile_host_state::AuthorityFloor;

    #[test]
    fn commit_transaction_rolls_back_state_floor_versions_and_snapshot_floor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("floor.db");
        let db = Db::open(&format!("sqlite://{}", path.display()), 1000).unwrap();
        let initial = State {
            schema_version: 4,
            ..State::default()
        };
        let initial_hash = initial.hash();
        let initial_floor = AuthorityFloor::from_state(&initial);
        let first_audit = AuditEntry::new(
            1,
            "seed".into(),
            "system".into(),
            "service:system".into(),
            serde_json::json!({}),
            AuditResult::Success,
            initial_hash.clone(),
            initial_hash.clone(),
            GENESIS_PREV_HASH.into(),
        );
        db.save_commit(
            &initial,
            &initial_hash,
            &initial_floor,
            0,
            1,
            Some(&first_audit),
            None,
        )
        .unwrap();

        let mut candidate = initial.clone();
        candidate.next_participant_id = 9;
        let candidate_hash = candidate.hash();
        let candidate_floor = AuthorityFloor::from_state(&candidate);
        // Reusing audit id 1 violates the audit primary key after state and floor writes.
        assert!(
            db.save_commit(
                &candidate,
                &candidate_hash,
                &candidate_floor,
                7,
                1,
                Some(&first_audit),
                Some(1),
            )
            .is_err()
        );
        let loaded = db.load_commit().unwrap().unwrap();
        assert_eq!(
            loaded.state.next_participant_id,
            initial.next_participant_id
        );
        assert_eq!(loaded.state_version, 0);
        assert_eq!(loaded.audit_id, 1);
        assert_eq!(loaded.floor, initial_floor);
        assert_eq!(db.snapshot_floor().unwrap(), 0);
    }
}
