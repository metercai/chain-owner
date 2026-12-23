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
use crate::state::State;

/// Keep consumed proof identities longer than a proof can remain time-valid
/// (the governance proofs use a ±300 s clock-skew window).
const CONSUMED_PROOF_RETENTION_SECS: u64 = 600;
/// Consumed request nonces must outlive the ±300 s request acceptance window.
const CONSUMED_REQUEST_NONCE_RETENTION_SECS: u64 = 600;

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

    /// Consume an authenticated request nonce for `signer`.
    pub fn consume_request_nonce(
        &self,
        signer: &str,
        nonce: &str,
        request_timestamp: u64,
    ) -> Result<(), ApiError> {
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        let now = now_unix();
        transaction.execute(
            "DELETE FROM consumed_request_nonces WHERE expires_at < ?1",
            params![now as i64],
        )?;
        let inserted = transaction.execute(
            "INSERT OR IGNORE INTO consumed_request_nonces
             (signer, nonce, expires_at) VALUES (?1, ?2, ?3)",
            params![
                signer,
                nonce,
                request_timestamp.saturating_add(CONSUMED_REQUEST_NONCE_RETENTION_SECS) as i64
            ],
        )?;
        if inserted == 0 {
            return Err(ApiError::conflict(
                "REQUEST_REPLAY",
                "request nonce was already consumed",
            ));
        }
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
        self.save_with_consumed_proof(state, state_hash, audit, None)
    }

    /// Persist state, audit and an optional consumed governance-proof hash in
    /// one transaction. A duplicate proof identity fails with `PROOF_REPLAY`.
    pub fn save_with_consumed_proof(
        &self,
        state: &State,
        state_hash: &str,
        audit: Option<&AuditEntry>,
        consumed_proof: Option<&str>,
    ) -> Result<(), ApiError> {
        self.save_with_consumptions(state, state_hash, audit, consumed_proof, None)
    }

    /// Persist state/audit together with optional proof and service-binding
    /// identity consumption. Consumed identities are outside `state_hash` and
    /// snapshots so a restore cannot replay them.
    pub fn save_with_consumptions(
        &self,
        state: &State,
        state_hash: &str,
        audit: Option<&AuditEntry>,
        consumed_proof: Option<&str>,
        consumed_binding_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut conn = self.lock()?;
        let transaction = conn.transaction()?;
        let now = now_unix();
        if let Some(proof_hash) = consumed_proof {
            transaction.execute(
                "DELETE FROM consumed_governance_proofs WHERE consumed_at < ?1",
                params![now.saturating_sub(CONSUMED_PROOF_RETENTION_SECS) as i64],
            )?;
            let inserted = transaction.execute(
                "INSERT OR IGNORE INTO consumed_governance_proofs
                 (proof_hash, consumed_at) VALUES (?1, ?2)",
                params![proof_hash, now as i64],
            )?;
            if inserted == 0 {
                return Err(ApiError::unprocessable(
                    "PROOF_REPLAY",
                    "governance proof was already consumed",
                ));
            }
        }
        if let Some(binding_id) = consumed_binding_id {
            let inserted = transaction.execute(
                "INSERT OR IGNORE INTO consumed_service_binding_ids
                 (binding_id, consumed_at) VALUES (?1, ?2)",
                params![binding_id, now as i64],
            )?;
            if inserted == 0 {
                return Err(ApiError::conflict(
                    "BINDING_ID_REPLAY",
                    "service binding credential was already consumed",
                ));
            }
        }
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
         CREATE TABLE IF NOT EXISTS consumed_governance_proofs (
            proof_hash TEXT PRIMARY KEY,
            consumed_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS consumed_request_nonces (
            signer TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY (signer, nonce)
         );
         CREATE TABLE IF NOT EXISTS consumed_service_binding_ids (
            binding_id TEXT PRIMARY KEY,
            consumed_at INTEGER NOT NULL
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

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
