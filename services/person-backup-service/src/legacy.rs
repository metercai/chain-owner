//! Legacy backup authorization headers are refused, never interpreted.

use axum::http::{HeaderMap, StatusCode};

use crate::error::BackupError;

/// Old HostOperation header (including the former current-Host route proof).
pub const HOST_OPERATION_HEADER: &str = "x-person-backup-host-operation";
/// Old P3 request-auth headers.
pub const LEGACY_P3_HEADERS: [&str; 4] = [
    "x-person-backup-signer",
    "x-person-backup-timestamp",
    "x-person-backup-nonce",
    "x-person-backup-signature",
];

/// Reject any legacy header before looking for or interpreting a new authorization.
pub fn reject_legacy_headers(headers: &HeaderMap) -> Result<(), BackupError> {
    if headers.contains_key(HOST_OPERATION_HEADER) {
        return Err(BackupError::new(
            StatusCode::GONE,
            "legacy_host_operation_retired",
            "HostOperation backup authorization is retired",
        ));
    }
    if LEGACY_P3_HEADERS
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return Err(BackupError::new(
            StatusCode::GONE,
            "legacy_backup_authorization_retired",
            "legacy P3 backup authorization headers are retired",
        ));
    }
    Ok(())
}
