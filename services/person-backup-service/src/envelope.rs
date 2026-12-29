//! PersonBackupEnvelope transport validation and canonical signature inputs.
//!
//! The service never decrypts or inspects backup plaintext. It checks the
//! envelope's non-secret transport fields, a SHA-256 envelope digest, and the
//! owner/recovery-authority Ed25519 signature before storing anything.

use axum::http::StatusCode;
use chain_sdk::did_sdk::crypto::{decode_did_key_pubkey, ed25519};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::BackupError;

/// Frozen envelope profile accepted by this service.
pub const ENVELOPE_PROFILE: &str = "did-ddk.person-backup-envelope/v1";
/// Domain separator for the envelope authority signature.
pub const ENVELOPE_SIGNATURE_DOMAIN: &str = "aimail.person-backup.envelope/v1";

/// Supported backup scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupScope {
    /// Person root and identity store only (single AEAD).
    Identity,
    /// Identity plus Person other private data (chunked AEAD).
    Full,
}

impl BackupScope {
    /// Wire scope string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Full => "full",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "identity" => Some(Self::Identity),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Parsed, integrity-checked envelope metadata needed by the storage layer.
#[derive(Debug, Clone)]
pub struct ValidatedEnvelope {
    /// Exact parsed envelope object.
    pub envelope: Value,
    /// Monotonic revision declared by the envelope.
    pub revision: u64,
    /// Identity/full scope.
    pub scope: BackupScope,
    /// Declared digest, equal to the computed digest.
    pub digest: String,
    /// Length in bytes of the serialized `ciphertext` value.
    pub ciphertext_len: u64,
    /// Raw PUT body length in bytes.
    pub envelope_bytes: u64,
    /// Envelope creation timestamp string (RFC 3339 expected, opaque here).
    pub created_at: String,
    /// Owner authority did:key pinned by the first upload.
    pub owner_authority: String,
    /// Optional recovery authority did:key registered at the first upload.
    pub recovery_authority: Option<String>,
    /// Decoded 64-byte owner_signature.
    pub signature: Vec<u8>,
}

fn invalid_envelope(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_envelope",
        message,
    )
}

fn canonical(value: &Value) -> Result<Vec<u8>, BackupError> {
    chain_sdk::canonical_json(value).map_err(|error| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_envelope",
            format!("envelope cannot be canonicalized: {error}"),
        )
    })
}

fn require_string<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a str, BackupError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .ok_or_else(|| invalid_envelope(format!("envelope.{field} must be a non-empty string")))
}

/// The object covered by the envelope digest: every envelope field except
/// `digest` and `owner_signature`.
fn digest_covered_value(envelope: &Value) -> Result<Value, BackupError> {
    let Some(object) = envelope.as_object() else {
        return Err(invalid_envelope("envelope must be a JSON object"));
    };
    let mut covered = object.clone();
    covered.remove("digest");
    covered.remove("owner_signature");
    Ok(Value::Object(covered))
}

/// The object covered by the envelope authority signature: every envelope
/// field except `owner_signature` (including `digest`).
fn signature_covered_value(envelope: &Value) -> Result<Value, BackupError> {
    let Some(object) = envelope.as_object() else {
        return Err(invalid_envelope("envelope must be a JSON object"));
    };
    let mut covered = object.clone();
    covered.remove("owner_signature");
    Ok(Value::Object(covered))
}

/// Compute `sha256:<64 lowercase hex>` over the canonical JSON of the
/// digest-covered envelope value.
pub fn envelope_digest(envelope: &Value) -> Result<String, BackupError> {
    let covered = digest_covered_value(envelope)?;
    let bytes = canonical(&covered)?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
}

/// Exact UTF-8 text signed by the owner/recovery authority:
/// domain line, newline, canonical JSON of the envelope without owner_signature.
/// There is no trailing newline.
pub fn envelope_signing_input(envelope: &Value) -> Result<Vec<u8>, BackupError> {
    let covered = signature_covered_value(envelope)?;
    let bytes = canonical(&covered)?;
    let mut input = format!("{ENVELOPE_SIGNATURE_DOMAIN}\n").into_bytes();
    input.extend_from_slice(&bytes);
    Ok(input)
}

fn validate_did_key(field: &str, value: &str) -> Result<String, BackupError> {
    decode_did_key_pubkey(value).map_err(|_| {
        invalid_envelope(format!(
            "envelope.{field} must be an Ed25519 did:key public key"
        ))
    })?;
    Ok(value.to_string())
}

/// Validate the path's opaque backup identifier.
pub fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
    if backup_id.is_empty()
        || backup_id.len() > 256
        || backup_id.starts_with('.')
        || !backup_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_id",
            "backup_id must be 1..=256 opaque ASCII characters (letters, digits, '-', '_', '.') and not start with '.'",
        ));
    }
    Ok(())
}

/// Parse and validate one `PersonBackupEnvelope` from the raw PUT body.
///
/// This validates envelope fields, scope, backup_id linkage, digest and
/// authority signature encoding; the caller checks the signature against the
/// allowed authority for the backup's revision.
pub fn validate_envelope(
    body: &[u8],
    path_backup_id: &str,
) -> Result<ValidatedEnvelope, BackupError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "PUT body must be a PersonBackupEnvelope JSON object",
        )
    })?;
    let Some(object) = value.as_object() else {
        return Err(invalid_envelope("envelope must be a JSON object"));
    };
    if require_string(object, "profile")? != ENVELOPE_PROFILE {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_envelope_profile",
            "only did-ddk.person-backup-envelope/v1 is accepted",
        ));
    }
    let backup_id = require_string(object, "backup_id")?.to_string();
    if backup_id != path_backup_id {
        return Err(invalid_envelope(
            "envelope.backup_id must equal the path backup_id",
        ));
    }
    validate_backup_id(&backup_id)?;
    let revision = object
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|revision| *revision > 0)
        .ok_or_else(|| invalid_envelope("envelope.revision must be an integer >= 1"))?;
    let scope_text = require_string(object, "scope")?;
    let scope = BackupScope::parse(scope_text).ok_or_else(|| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_scope",
            "envelope.scope must be identity or full",
        )
    })?;
    let created_at = require_string(object, "created_at")?.to_string();
    if !object.get("kdf").is_some_and(Value::is_object) {
        return Err(invalid_envelope("envelope.kdf must be an object"));
    }
    if !object.get("aead").is_some_and(Value::is_object) {
        return Err(invalid_envelope("envelope.aead must be an object"));
    }
    let Some(ciphertext) = object.get("ciphertext") else {
        return Err(invalid_envelope("envelope.ciphertext is required"));
    };
    let ciphertext_len = serde_json::to_vec(ciphertext)
        .map_err(|error| invalid_envelope(error.to_string()))?
        .len() as u64;
    let owner_authority = validate_did_key(
        "owner_authority",
        require_string(object, "owner_authority")?,
    )?;
    let recovery_authority = match object.get("recovery_authority") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(validate_did_key("recovery_authority", value)?),
        Some(_) => {
            return Err(invalid_envelope(
                "envelope.recovery_authority must be a did:key string or null",
            ));
        }
    };
    let declared_digest = require_string(object, "digest")?;
    let computed_digest = envelope_digest(&value)?;
    if declared_digest != computed_digest {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "envelope_digest_mismatch",
            "envelope.digest does not match the canonical envelope body",
        ));
    }
    let signature_hex = require_string(object, "owner_signature")?;
    if signature_hex.len() != 128
        || !signature_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid_envelope(
            "envelope.owner_signature must be 128 lowercase hex characters",
        ));
    }
    let signature = hex::decode(signature_hex)
        .map_err(|_| invalid_envelope("envelope.owner_signature is not valid hex"))?;
    Ok(ValidatedEnvelope {
        envelope: value.clone(),
        revision,
        scope,
        digest: computed_digest,
        ciphertext_len,
        envelope_bytes: body.len() as u64,
        created_at,
        owner_authority,
        recovery_authority,
        signature,
    })
}

impl ValidatedEnvelope {
    /// Whether `owner_signature` verifies for the given did:key authority.
    #[must_use]
    pub fn signature_valid_for(&self, authority: &str) -> bool {
        let Ok(public) = decode_did_key_pubkey(authority) else {
            return false;
        };
        let Ok(input) = envelope_signing_input(&self.envelope) else {
            return false;
        };
        ed25519::verify(&public, &input, &self.signature)
    }
}
