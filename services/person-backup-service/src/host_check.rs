//! Online current-Host verification for every backup write.
//!
//! Each write must carry a HostKey-signed [`HostOperation`] bound to the exact
//! HTTP method, request target, collection handle, request body digest, and
//! request-auth nonce. The service forwards that operation to the configured
//! chain-owner and verifies its signed result against a trust root pinned in
//! configuration. Verification is online and per-request: results are never
//! cached or reused. Reads do not use this module.

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use did_sdk::keyvault_core::sd::canonical_base64url_decode;
use did_sdk::person_control::{
    AttestedHostOperationVerification, HOST_OPERATION_MAX_AGE_SECS, HostOperation,
    HostOperationVerification, host_operation_request_digest,
    verify_attested_host_operation_verification,
};

use crate::config::ChainOwnerSection;
use crate::error::BackupError;

/// Header carrying the canonical unpadded base64url JSON of the HostOperation.
pub const HOST_OPERATION_HEADER: &str = "x-person-backup-host-operation";
/// Maximum accepted length of the encoded HostOperation header value.
pub const MAX_HOST_OPERATION_HEADER_LEN: usize = 4096;
/// Maximum accepted chain-owner verification response size.
const MAX_VERIFICATION_RESPONSE_BYTES: usize = 64 * 1024;

fn rejected(message: impl Into<String>) -> BackupError {
    BackupError::new(StatusCode::FORBIDDEN, "host_operation_rejected", message)
}

fn unavailable(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "host_verification_unavailable",
        message,
    )
}

fn invalid_response(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::BAD_GATEWAY,
        "host_verification_invalid",
        message,
    )
}

/// Parse and shape-check the write-only HostOperation header.
///
/// Missing, duplicated, oversized, non-canonical, or malformed values are
/// rejected. This performs no network or storage access.
pub(crate) fn parse_host_operation_header(
    headers: &HeaderMap,
) -> Result<HostOperation, BackupError> {
    let mut values = headers.get_all(HOST_OPERATION_HEADER).iter();
    let raw = values.next().ok_or_else(|| {
        BackupError::new(
            StatusCode::UNAUTHORIZED,
            "missing_host_operation",
            format!("missing {HOST_OPERATION_HEADER} header"),
        )
    })?;
    if values.next().is_some() {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!("{HOST_OPERATION_HEADER} must appear exactly once"),
        ));
    }
    let raw = raw.to_str().map_err(|_| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!("{HOST_OPERATION_HEADER} must be ASCII base64url"),
        )
    })?;
    if raw.is_empty() || raw.len() > MAX_HOST_OPERATION_HEADER_LEN {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!(
                "{HOST_OPERATION_HEADER} must be 1..={MAX_HOST_OPERATION_HEADER_LEN} characters"
            ),
        ));
    }
    let bytes = canonical_base64url_decode(raw).map_err(|error| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!("{HOST_OPERATION_HEADER} must be canonical unpadded base64url: {error}"),
        )
    })?;
    let operation: HostOperation = serde_json::from_slice(&bytes).map_err(|error| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!("{HOST_OPERATION_HEADER} does not contain a valid HostOperation: {error}"),
        )
    })?;
    operation.body.validate().map_err(|error| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_host_operation",
            format!("HostOperation fields are invalid: {error}"),
        )
    })?;
    Ok(operation)
}

/// Bind the HostOperation to the exact HTTP request and return the recomputed
/// request digest. This is separate from the Person/collection binding checked
/// by the route against the stored collection or the first catalog.
pub(crate) fn bind_host_operation(
    operation: &HostOperation,
    method: &str,
    target: &str,
    backup_set_id: &str,
    nonce: &str,
    body: &[u8],
    now: u64,
) -> Result<String, BackupError> {
    if operation.body.method != method {
        return Err(rejected(
            "HostOperation method does not match the HTTP method",
        ));
    }
    if operation.body.target != target {
        return Err(rejected(
            "HostOperation target does not match the request target",
        ));
    }
    if operation.body.backup_set_id != backup_set_id {
        return Err(rejected(
            "HostOperation backup_set_id does not match the collection path",
        ));
    }
    if operation.body.nonce != nonce {
        return Err(rejected(
            "HostOperation nonce does not match the request-auth nonce",
        ));
    }
    let request_digest = host_operation_request_digest(method, target, body).map_err(|error| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("cannot compute the HostOperation request digest: {error}"),
        )
    })?;
    if operation.body.request_digest != request_digest {
        return Err(rejected(
            "HostOperation request_digest does not match the raw request",
        ));
    }
    if operation.body.issued_at.abs_diff(now) > HOST_OPERATION_MAX_AGE_SECS {
        return Err(rejected(
            "HostOperation issued_at is stale or in the future",
        ));
    }
    Ok(request_digest)
}

/// Check that a verified result binds the same request fields, independently
/// of the operation body it was matched against.
pub(crate) fn require_verified_operation(
    verification: &HostOperationVerification,
    operation: &HostOperation,
    method: &str,
    target: &str,
    backup_set_id: &str,
    request_digest: &str,
    nonce: &str,
) -> Result<(), BackupError> {
    if !verification.matches_operation(&operation.body)
        || verification.person_id != operation.body.person_id
        || verification.backup_set_id != backup_set_id
        || verification.method != method
        || verification.target != target
        || verification.request_digest != request_digest
        || verification.nonce != nonce
    {
        return Err(rejected(
            "chain-owner verification result is not bound to this request",
        ));
    }
    Ok(())
}

/// HTTP client and pinned trust root for online chain-owner verification.
pub(crate) struct HostVerifier {
    client: reqwest::Client,
    verify_url: String,
    trust_root: String,
}

impl HostVerifier {
    /// Build a verifier when the chain-owner section is configured. An absent
    /// endpoint leaves the verifier unset and every write fails closed.
    pub(crate) fn from_config(section: &ChainOwnerSection) -> Result<Option<Self>, BackupError> {
        let endpoint = section.endpoint.trim();
        if endpoint.is_empty() {
            return Ok(None);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(section.timeout_ms))
            .build()
            .map_err(|error| {
                BackupError::internal(format!("build chain-owner HTTP client: {error}"))
            })?;
        let verify_url = format!("{}/host-operations/verify", endpoint.trim_end_matches('/'));
        Ok(Some(Self {
            client,
            verify_url,
            trust_root: section.attestation_trust_root.trim().to_string(),
        }))
    }

    /// Verify one operation online against chain-owner. No participant-auth
    /// headers are sent, redirects are not followed, and the request is bounded
    /// by the configured timeout.
    async fn verify(
        &self,
        operation: &HostOperation,
        now: u64,
    ) -> Result<HostOperationVerification, BackupError> {
        let body = serde_json::to_vec(operation)
            .map_err(|error| BackupError::internal(format!("serialize HostOperation: {error}")))?;
        let response = self
            .client
            .post(&self.verify_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    unavailable("chain-owner Host verification timed out")
                } else {
                    unavailable("chain-owner Host verification is unavailable")
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            if matches!(
                status,
                StatusCode::UNAUTHORIZED
                    | StatusCode::FORBIDDEN
                    | StatusCode::NOT_FOUND
                    | StatusCode::UNPROCESSABLE_ENTITY
            ) {
                return Err(rejected(format!(
                    "chain-owner rejected the HostOperation with status {}",
                    status.as_u16()
                )));
            }
            return Err(unavailable(format!(
                "chain-owner Host verification failed with status {}",
                status.as_u16()
            )));
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_VERIFICATION_RESPONSE_BYTES as u64)
        {
            return Err(invalid_response(
                "chain-owner Host verification response is too large",
            ));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|_| unavailable("chain-owner Host verification response could not be read"))?;
        if bytes.len() > MAX_VERIFICATION_RESPONSE_BYTES {
            return Err(invalid_response(
                "chain-owner Host verification response is too large",
            ));
        }
        let attested: AttestedHostOperationVerification =
            serde_json::from_slice(&bytes).map_err(|error| {
                invalid_response(format!(
                    "chain-owner Host verification response is malformed: {error}"
                ))
            })?;
        verify_attested_host_operation_verification(&attested, &self.trust_root, operation, now)
            .map_err(|error| rejected(format!("HostOperation verification failed: {error}")))
    }
}

/// Perform the online current-Host verification for one write. Fails closed if
/// chain-owner verification is not configured.
pub(crate) async fn verify_host_operation(
    state: &crate::BackupState,
    operation: &HostOperation,
    now: u64,
) -> Result<HostOperationVerification, BackupError> {
    let verifier = state
        .host_operation_verifier
        .as_ref()
        .ok_or_else(|| unavailable("chain-owner Host verification is not configured"))?;
    verifier.verify(operation, now).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn header_bounds_are_documented() {
        assert_eq!(HOST_OPERATION_HEADER, "x-person-backup-host-operation");
        assert_eq!(MAX_HOST_OPERATION_HEADER_LEN, 4096);
    }
}
