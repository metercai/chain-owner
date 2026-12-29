//! did-sdk `PersonBackupEnvelope` wire validation.
//!
//! The service does not use a private envelope digest or a private signature
//! input. It deserializes the exact did-sdk envelope type, calls did-sdk's
//! structural validator and Blake2b digest verifier, and verifies the owner
//! signature using the did-sdk `PersonBackupEnvelope-v1-owner` canonical input.
//! No KDF is derived and no ciphertext is decrypted or parsed as plaintext.

use axum::http::StatusCode;
pub use did_sdk::BackupScope;
use did_sdk::{PERSON_BACKUP_ENVELOPE_PROFILE, PersonBackupEnvelope};
use serde_json::Value;

use crate::error::BackupError;

/// Frozen did-sdk envelope profile accepted by this service.
pub const ENVELOPE_PROFILE: &str = PERSON_BACKUP_ENVELOPE_PROFILE;
/// did-sdk domain line for the owner/recovery-authority envelope signature.
pub const ENVELOPE_SIGNATURE_DOMAIN: &str = "PersonBackupEnvelope-v1-owner";

/// Parsed, integrity-checked envelope metadata needed by the storage layer.
#[derive(Debug, Clone)]
pub struct ValidatedEnvelope {
    /// Exact did-sdk envelope, already validated for structure and digest.
    pub envelope: PersonBackupEnvelope,
    /// Monotonic revision declared by the envelope.
    pub revision: u64,
    /// Identity/full scope.
    pub scope: BackupScope,
    /// did-sdk `blake2b:` digest, already verified.
    pub digest: String,
    /// Length of the encoded ciphertext string(s) (not including chunk metadata).
    pub ciphertext_len: u64,
    /// Raw PUT body length in bytes.
    pub envelope_bytes: u64,
    /// Envelope creation timestamp string (validated RFC 3339 by did-sdk).
    pub created_at: String,
    /// Person authority did:key; pinned by the first upload.
    pub owner_authority: String,
    /// Optional recovery authority did:key; pinned by the first upload.
    pub recovery_authority: Option<String>,
    /// Optional passphrase-derived read-only backup access authority did:key;
    /// pinned by the first upload.
    pub backup_access_authority: Option<String>,
}

fn invalid_envelope(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_envelope",
        message,
    )
}

fn missing_owner_signature(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "owner_signature_required",
        message,
    )
}

/// Validate the path's opaque backup identifier.
pub fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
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

/// Parse and validate one did-sdk `PersonBackupEnvelope` from the raw PUT body.
///
/// The service always requires `owner_authority` and `owner_signature`, even
/// though they are optional in the did-sdk wire type. It calls the same did-sdk
/// validation, digest and signature-input code as clients rather than defining
/// a service-specific digest or signature domain.
pub fn validate_envelope(
    body: &[u8],
    path_backup_id: &str,
) -> Result<ValidatedEnvelope, BackupError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "PUT body must be a did-ddk.PersonBackupEnvelope JSON object",
        )
    })?;
    let envelope: PersonBackupEnvelope = serde_json::from_value(value).map_err(|error| {
        invalid_envelope(format!(
            "PUT body must match the exact did-sdk PersonBackupEnvelope fields: {error}"
        ))
    })?;
    if envelope.profile != ENVELOPE_PROFILE {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_envelope_profile",
            "only did-ddk.person-backup-envelope/v1 is accepted",
        ));
    }
    if envelope.backup_id != path_backup_id {
        return Err(invalid_envelope(
            "envelope.backup_id must equal the path backup_id",
        ));
    }
    validate_backup_id(&envelope.backup_id)?;
    let Some(owner_authority) = envelope.owner_authority.clone() else {
        return Err(missing_owner_signature(
            "envelope.owner_authority is required by the Person Backup Service",
        ));
    };
    if envelope.owner_signature.is_none() {
        return Err(missing_owner_signature(
            "envelope.owner_signature is required by the Person Backup Service",
        ));
    }
    envelope.validate_structure().map_err(|error| {
        invalid_envelope(format!(
            "PersonBackupEnvelope structural validation failed: {error}"
        ))
    })?;
    envelope.verify_digest().map_err(|_| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "envelope_digest_mismatch",
            "envelope.digest does not match the did-sdk blake2b digest",
        )
    })?;
    let ciphertext_len = match envelope.scope {
        BackupScope::Identity => envelope
            .ciphertext
            .as_deref()
            .map_or(0, |ciphertext| ciphertext.len() as u64),
        BackupScope::Full => envelope
            .chunks
            .iter()
            .map(|chunk| chunk.ciphertext.len() as u64)
            .sum(),
    };
    Ok(ValidatedEnvelope {
        revision: envelope.revision,
        scope: envelope.scope,
        digest: envelope.digest.clone(),
        ciphertext_len,
        envelope_bytes: body.len() as u64,
        created_at: envelope.created_at.clone(),
        recovery_authority: envelope.recovery_authority.clone(),
        backup_access_authority: envelope.backup_access_authority.clone(),
        envelope,
        owner_authority,
    })
}

impl ValidatedEnvelope {
    /// Whether the did-sdk `owner_signature` verifies for a supplied authority
    /// over the shared `owner_signing_input(owner_authority)` bytes.
    ///
    /// The supplied authority may be the pinned owner or the registered
    /// recovery authority; the envelope's `owner_authority` field is never
    /// replaced by a recovery signer.
    #[must_use]
    pub fn signature_valid_for(&self, authority: &str) -> bool {
        self.envelope.verify_owner_signature_with(authority).is_ok()
    }
}
