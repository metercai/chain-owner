//! Signed request authentication for every Person Backup Service endpoint.
//!
//! There is no anonymous access. A caller signs a canonical line-oriented text
//! with the Ed25519 did:key named in the signer header. The request signature
//! binds the HTTP method, exact request target (path + query), signer, unix
//! timestamp, nonce, and SHA-256 of the raw request body. Reads need only this
//! capability authentication; writes additionally require the HostOperation
//! header parsed and checked by `host_check`.

use axum::http::{HeaderMap, StatusCode};
use did_sdk::crypto::ed25519;
use sha2::{Digest, Sha256};

use crate::error::BackupError;

/// Domain separator for signed HTTP requests.
pub const REQUEST_SIGNATURE_DOMAIN: &str = "aimail.person-backup.request";
/// Header carrying the did:key of the signer.
pub const SIGNER_HEADER: &str = "x-person-backup-signer";
/// Header carrying the request unix timestamp.
pub const TIMESTAMP_HEADER: &str = "x-person-backup-timestamp";
/// Header carrying the 16-byte random request nonce as 32 lowercase hex chars.
pub const NONCE_HEADER: &str = "x-person-backup-nonce";
/// Header carrying the lowercase-hex 64-byte Ed25519 signature.
pub const SIGNATURE_HEADER: &str = "x-person-backup-signature";

/// Verified request-auth metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuth {
    /// The did:key that signed this request.
    pub signer: String,
    /// Caller-provided unix timestamp.
    pub timestamp: u64,
    /// Caller-provided 16-byte nonce as lowercase hex.
    pub nonce: String,
}

/// SHA-256 hex of the raw request body (lowercase, no prefix).
#[must_use]
pub fn body_sha256_hex(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    hex::encode(digest)
}

/// Exact canonical text signed by a Person Backup Service request.
///
/// The six fields after the domain line are:
/// `METHOD`, `target`, `signer`, `timestamp`, `nonce`, `body_sha256_hex`.
/// There is no trailing newline.
#[must_use]
pub fn request_signing_text(
    method: &str,
    target: &str,
    signer: &str,
    timestamp: u64,
    nonce: &str,
    body_sha256_hex: &str,
) -> String {
    format!(
        "{REQUEST_SIGNATURE_DOMAIN}\n{method}\n{target}\n{signer}\n{timestamp}\n{nonce}\n{body_sha256_hex}"
    )
}

fn required_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, BackupError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            BackupError::new(
                StatusCode::UNAUTHORIZED,
                "missing_request_auth",
                format!("missing {name} header"),
            )
        })
}

fn is_lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Verify all request-auth headers. The caller must still verify that the
/// authenticated signer is the owner or registered recovery authority for the
/// target backup after loading its record.
pub fn authenticate_request(
    headers: &HeaderMap,
    method: &str,
    target: &str,
    body: &[u8],
    now: u64,
    skew_secs: u64,
) -> Result<RequestAuth, BackupError> {
    let signer = required_header(headers, SIGNER_HEADER)?.to_string();
    let timestamp_text = required_header(headers, TIMESTAMP_HEADER)?;
    let nonce = required_header(headers, NONCE_HEADER)?.to_string();
    let signature_hex = required_header(headers, SIGNATURE_HEADER)?;

    if nonce.len() != 32 || !is_lowercase_hex(&nonce) {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_nonce",
            "x-person-backup-nonce must be 32 lowercase hex characters",
        ));
    }
    let timestamp = timestamp_text.parse::<u64>().map_err(|_| {
        BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_timestamp",
            "x-person-backup-timestamp must be a unix timestamp",
        )
    })?;
    if now.abs_diff(timestamp) > skew_secs {
        return Err(BackupError::new(
            StatusCode::UNAUTHORIZED,
            "request_expired",
            "request timestamp is outside the allowed clock skew",
        ));
    }
    if signature_hex.len() != 128 || !is_lowercase_hex(signature_hex) {
        return Err(BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_signature",
            "x-person-backup-signature must be 128 lowercase hex characters",
        ));
    }
    let public = did_sdk::crypto::decode_did_key_pubkey(&signer).map_err(|_| {
        BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_signer",
            "x-person-backup-signer must be an Ed25519 did:key",
        )
    })?;
    let signature = hex::decode(signature_hex).map_err(|_| {
        BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_signature",
            "request signature is not valid hex",
        )
    })?;
    let body_hash = body_sha256_hex(body);
    let text = request_signing_text(method, target, &signer, timestamp, &nonce, &body_hash);
    if !ed25519::verify(&public, text.as_bytes(), &signature) {
        return Err(BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_signature",
            "request signature verification failed",
        ));
    }
    Ok(RequestAuth {
        signer,
        timestamp,
        nonce,
    })
}
