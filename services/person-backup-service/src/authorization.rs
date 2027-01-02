//! Strict HTTP decoding and route-level checks for the did-sdk authorization envelope.

use axum::http::{HeaderMap, StatusCode};
use did_sdk::backup_authorization::{
    BackupAuthorization, BackupAuthorizationError, BackupAuthorizationOperation, BackupCapability,
    BackupHttpMethod, BackupPayloadClass, PERSON_BACKUP_AUTHORIZATION_PROFILE,
    backup_request_body_digest,
};
use did_sdk::keyvault_core::sd::canonical_base64url_decode;
use serde_json::Value;

use crate::error::BackupError;
use crate::http::AUTHORIZATION_HEADER;
use crate::strict_json::ensure_no_duplicate_keys;

/// Maximum accepted encoded authorization header length.
pub const MAX_AUTHORIZATION_HEADER_LEN: usize = 16_384;

fn invalid_authorization(message: impl Into<String>) -> BackupError {
    BackupError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_authorization",
        message,
    )
}

/// Map did-sdk wire errors onto the stable Backup Service error classes.
pub fn authorization_error(
    error: BackupAuthorizationError,
    invalid_code: &'static str,
    invalid_status: StatusCode,
) -> BackupError {
    match error {
        BackupAuthorizationError::InvalidSignature(_) => BackupError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_authorization_signature",
            "authorization signature or key role verification failed",
        ),
        BackupAuthorizationError::CapabilityNotAllowed(_) => BackupError::new(
            StatusCode::FORBIDDEN,
            "capability_not_allowed",
            "the selected capability is not allowed for this operation",
        ),
        BackupAuthorizationError::InvalidField { .. }
        | BackupAuthorizationError::Serialization(_) => BackupError::new(
            invalid_status,
            invalid_code,
            "authorization shape is invalid",
        ),
        _ => BackupError::new(
            invalid_status,
            invalid_code,
            "authorization shape is invalid",
        ),
    }
}

fn map_request_error(error: BackupAuthorizationError) -> BackupError {
    authorization_error(
        error,
        "invalid_authorization",
        StatusCode::UNPROCESSABLE_ENTITY,
    )
}

/// Parse canonical base64url JSON into the closed did-sdk envelope.
pub fn parse_authorization_header(headers: &HeaderMap) -> Result<BackupAuthorization, BackupError> {
    let mut values = headers.get_all(AUTHORIZATION_HEADER).iter();
    let raw = values.next().ok_or_else(|| {
        BackupError::new(
            StatusCode::UNAUTHORIZED,
            "missing_authorization",
            "missing x-person-backup-authorization header",
        )
    })?;
    if values.next().is_some() {
        return Err(BackupError::invalid(
            "x-person-backup-authorization must appear exactly once",
        ));
    }
    if raw.len() > MAX_AUTHORIZATION_HEADER_LEN {
        return Err(BackupError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "authorization_too_large",
            "authorization header exceeds 16384 characters",
        ));
    }
    let raw = raw.as_bytes();
    if raw.is_empty() || !raw.is_ascii() {
        return Err(BackupError::invalid(
            "authorization header must be non-empty ASCII base64url",
        ));
    }
    let raw = std::str::from_utf8(raw)
        .map_err(|_| BackupError::invalid("authorization header must be ASCII base64url"))?;
    let bytes = canonical_base64url_decode(raw).map_err(|_| {
        BackupError::invalid("authorization header must be canonical unpadded base64url")
    })?;
    ensure_no_duplicate_keys(&bytes).map_err(|_| {
        BackupError::invalid("authorization JSON is malformed or has duplicate keys")
    })?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| BackupError::invalid("authorization decodes to an invalid closed object"))?;
    if let Some(class) = value.get("payload_class").and_then(Value::as_str)
        && !matches!(
            class,
            "aimail.person-backup.catalog"
                | "aimail.person-backup.identity-payload/v2"
                | "aimail.person-backup.private-block"
        )
    {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_payload_class",
            "authorization payload_class is not an accepted class",
        ));
    }
    let authorization: BackupAuthorization = serde_json::from_value(value)
        .map_err(|_| BackupError::invalid("authorization decodes to an invalid closed object"))?;
    Ok(authorization)
}

/// Parse a strict JSON body and then the closed JSON body type.
pub fn parse_strict_value(body: &[u8]) -> Result<Value, BackupError> {
    ensure_no_duplicate_keys(body).map_err(|_| {
        BackupError::invalid("JSON body is malformed or contains duplicate object keys")
    })?;
    serde_json::from_slice(body).map_err(|_| BackupError::invalid("JSON body is malformed"))
}

/// Parse a collection-binding body. Syntax errors are 400; closed-shape errors are 422.
pub fn parse_binding_body(body: &[u8]) -> Result<BackupAuthorization, BackupError> {
    ensure_no_duplicate_keys(body).map_err(|_| {
        BackupError::invalid("JSON body is malformed or contains duplicate object keys")
    })?;
    let value: Value =
        serde_json::from_slice(body).map_err(|_| BackupError::invalid("JSON body is malformed"))?;
    if !value.is_object() {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_collection_binding",
            "binding body must be a JSON object",
        ));
    }
    serde_json::from_value(value).map_err(|_| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_collection_binding",
            "binding body is not the closed collection_binding authorization",
        )
    })
}

/// Validate operation-specific shape and the self-contained Person/Host signatures.
pub fn validate_authorization(
    authorization: &BackupAuthorization,
    binding_body: bool,
) -> Result<(), BackupError> {
    if authorization.profile != PERSON_BACKUP_AUTHORIZATION_PROFILE {
        return Err(if binding_body {
            BackupError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_collection_binding",
                "binding profile is not aimail.person-backup.authorization/v1",
            )
        } else {
            invalid_authorization("authorization profile is not exact")
        });
    }
    authorization.validate().map_err(|error| {
        if binding_body {
            authorization_error(
                error,
                "invalid_collection_binding",
                StatusCode::UNPROCESSABLE_ENTITY,
            )
        } else {
            map_request_error(error)
        }
    })
}

/// Require a collection_binding and validate it.
pub fn validate_binding(authorization: &BackupAuthorization) -> Result<(), BackupError> {
    if authorization.operation != BackupAuthorizationOperation::CollectionBinding {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_collection_binding",
            "binding body operation must be collection_binding",
        ));
    }
    validate_authorization(authorization, true)
}

/// Verify a request or binding_probe capability against the stored binding.
pub fn verify_with_binding(
    authorization: &BackupAuthorization,
    binding: &BackupAuthorization,
) -> Result<(), BackupError> {
    authorization.verify_with_binding(binding).map_err(|error| {
        authorization_error(error, "collection_binding_mismatch", StatusCode::CONFLICT)
    })
}

/// Confirm the request operation/method/target before inspecting payload fields.
pub fn require_request(
    authorization: &BackupAuthorization,
    method: BackupHttpMethod,
    target: &str,
) -> Result<(), BackupError> {
    if authorization.operation != BackupAuthorizationOperation::Request {
        return Err(invalid_authorization("operation must be request"));
    }
    if authorization.method != Some(method) {
        return Err(invalid_authorization(
            "authorization method does not equal the HTTP method",
        ));
    }
    if authorization.target.as_deref() != Some(target) {
        return Err(invalid_authorization(
            "authorization target does not equal the request target",
        ));
    }
    Ok(())
}

/// Confirm a binding_probe targets a binding GET.
pub fn require_binding_probe(
    authorization: &BackupAuthorization,
    target: &str,
) -> Result<(), BackupError> {
    if authorization.operation != BackupAuthorizationOperation::BindingProbe
        || authorization.method != Some(BackupHttpMethod::Get)
        || authorization.target.as_deref() != Some(target)
    {
        return Err(invalid_authorization(
            "GET binding requires an exact binding_probe operation",
        ));
    }
    Ok(())
}

/// Confirm the write payload class/object, recomputed body digest, method and target.
pub fn verify_write(
    authorization: &BackupAuthorization,
    method: BackupHttpMethod,
    target: &str,
    expected_class: BackupPayloadClass,
    expected_object_ref: &str,
    body: &Value,
) -> Result<(), BackupError> {
    require_request(authorization, method, target)?;
    if authorization.capability != Some(BackupCapability::Writer) {
        return Err(BackupError::new(
            StatusCode::FORBIDDEN,
            "capability_not_allowed",
            "reader capability cannot authorize a write",
        ));
    }
    if authorization.payload_class != Some(expected_class) {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_payload_class",
            "payload class is not the class required by this route",
        ));
    }
    if authorization.object_ref.as_deref() != Some(expected_object_ref) {
        return Err(invalid_authorization(
            "authorization object_ref does not equal the canonical request object",
        ));
    }
    let expected_digest = backup_request_body_digest(body).map_err(|_| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "cannot compute request body digest",
        )
    })?;
    if authorization.body_digest.as_deref() != Some(expected_digest.as_str()) {
        return Err(invalid_authorization(
            "authorization body_digest does not equal the parsed request body",
        ));
    }
    Ok(())
}

/// The principal charged by the request rate limiter for a collection capability.
pub fn capability_signer(
    authorization: &BackupAuthorization,
    capability: BackupCapability,
) -> Result<&str, BackupError> {
    let field = match capability {
        BackupCapability::Writer => authorization.owner_authority.as_deref(),
        BackupCapability::Reader => authorization.backup_access_authority.as_deref(),
    };
    field.ok_or_else(|| {
        invalid_authorization("collection binding has no required capability authority")
    })
}

/// Validate the first-acceptance authorization clock window.
pub fn check_first_acceptance(
    authorization: &BackupAuthorization,
    now: u64,
) -> Result<(), BackupError> {
    if now.abs_diff(authorization.issued_at) > 300 {
        return Err(BackupError::new(
            StatusCode::UNAUTHORIZED,
            "authorization_stale",
            "authorization issued_at is outside the 300-second window",
        ));
    }
    Ok(())
}
