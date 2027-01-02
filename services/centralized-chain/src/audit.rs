//! Audit log entries and hash-chain computation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Audit result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AuditResult {
    /// Write succeeded.
    Success,
    /// Write failed.
    Error {
        /// Stable error code.
        code: String,
        /// Human-readable message.
        message: String,
    },
}

/// One audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Monotonic id.
    pub id: i64,
    /// Unix seconds.
    pub timestamp: u64,
    /// Operation name.
    pub operation: String,
    /// Operator SS58.
    pub operator: String,
    /// Operator controller DID.
    pub operator_did: String,
    /// Redacted parameters.
    pub params: serde_json::Value,
    /// Result.
    pub result: AuditResult,
    /// State hash before the write.
    pub state_hash_before: String,
    /// State hash after the write.
    pub state_hash_after: String,
    /// Previous entry hash (or the zero hash).
    pub prev_hash: String,
    /// This entry hash.
    pub hash: String,
}

/// Hash of the genesis/empty audit chain.
pub const GENESIS_PREV_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

impl AuditEntry {
    /// Compute the canonical hash for an entry.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        id: i64,
        timestamp: u64,
        operation: &str,
        operator: &str,
        operator_did: &str,
        params: &serde_json::Value,
        result: &AuditResult,
        state_hash_before: &str,
        state_hash_after: &str,
        prev_hash: &str,
    ) -> String {
        let content = serde_json::json!({
            "id": id,
            "timestamp": timestamp,
            "operation": operation,
            "operator": operator,
            "operator_did": operator_did,
            "params": params,
            "result": result,
            "state_hash_before": state_hash_before,
            "state_hash_after": state_hash_after,
            "prev_hash": prev_hash,
        });
        let bytes = chain_sdk::canonical_json(&content).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        format!("sha256:{}", hex::encode(digest))
    }

    /// Build a new entry with a computed hash.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: i64,
        operation: String,
        operator: String,
        operator_did: String,
        params: serde_json::Value,
        result: AuditResult,
        state_hash_before: String,
        state_hash_after: String,
        prev_hash: String,
    ) -> Self {
        let timestamp = now_unix();
        let hash = Self::compute_hash(
            id,
            timestamp,
            &operation,
            &operator,
            &operator_did,
            &params,
            &result,
            &state_hash_before,
            &state_hash_after,
            &prev_hash,
        );
        Self {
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
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

/// Verify an audit entry list and its head hash.
pub fn verify_chain(entries: &[AuditEntry], expected_head: &str) -> Result<(), String> {
    let mut prev = GENESIS_PREV_HASH.to_string();
    for entry in entries {
        if entry.prev_hash != prev {
            return Err(format!("audit {} prev_hash mismatch", entry.id));
        }
        let hash = AuditEntry::compute_hash(
            entry.id,
            entry.timestamp,
            &entry.operation,
            &entry.operator,
            &entry.operator_did,
            &entry.params,
            &entry.result,
            &entry.state_hash_before,
            &entry.state_hash_after,
            &entry.prev_hash,
        );
        if hash != entry.hash {
            return Err(format!("audit {} hash mismatch", entry.id));
        }
        prev = entry.hash.clone();
    }
    if prev != expected_head {
        return Err("audit head mismatch".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn empty_chain_requires_the_genesis_head() {
        verify_chain(&[], GENESIS_PREV_HASH).unwrap();
        assert!(verify_chain(&[], "sha256:deadbeef").is_err());
    }

    #[test]
    fn detached_head_is_rejected() {
        let entry = AuditEntry::new(
            1,
            "test".into(),
            "operator".into(),
            "did:web:test".into(),
            serde_json::json!({}),
            AuditResult::Success,
            "sha256:before".into(),
            "sha256:after".into(),
            GENESIS_PREV_HASH.into(),
        );
        let mut tampered = entry.clone();
        tampered.hash = "sha256:tampered".into();
        assert!(verify_chain(&[tampered], &entry.hash).is_err());
    }
}
