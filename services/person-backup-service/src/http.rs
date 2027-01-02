//! HTTP conventions shared by the backup routes.

use axum::Json;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::response::Response;
use serde_json::Value;

use crate::error::BackupError;

/// Canonical new backup authorization header.
pub const AUTHORIZATION_HEADER: &str = "x-person-backup-authorization";
/// Response header carrying the exact accepted write authorization digest.
pub const AUTHORIZATION_DIGEST_HEADER: &str = "x-person-backup-authorization-digest";
/// Response header carrying the write payload class.
pub const PAYLOAD_CLASS_HEADER: &str = "x-person-backup-payload-class";
/// Response header carrying the last-known local collection classification.
pub const COLLECTION_STATE_HEADER: &str = "x-person-backup-collection-state";
/// Header marking an exact committed-write replay.
pub const REPLAY_HEADER: &str = "x-person-backup-replay";

/// Require `application/json` for body-bearing writes.
pub fn require_json_content_type(headers: &HeaderMap) -> Result<(), BackupError> {
    let value = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            BackupError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Content-Type: application/json is required",
            )
        })?;
    let essence = value.split(';').next().unwrap_or_default().trim();
    if !essence.eq_ignore_ascii_case("application/json") {
        return Err(BackupError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type: application/json is required",
        ));
    }
    Ok(())
}

/// Parse a single optional query key with a simple `latest` or decimal value.
pub fn single_query(raw: Option<&str>, key: &str) -> Result<Option<String>, BackupError> {
    let Some(raw) = raw.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let mut found = None;
    for pair in raw.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            return Err(BackupError::invalid("query parameter is malformed"));
        };
        if name != key || value.is_empty() || found.is_some() {
            return Err(BackupError::invalid(
                "query contains an unknown, duplicate or empty parameter",
            ));
        }
        if value != "latest" && !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(BackupError::invalid("query value is malformed"));
        }
        found = Some(value.to_string());
    }
    Ok(found)
}

/// Reject any query string on a route that accepts none.
pub fn no_query(raw: Option<&str>) -> Result<(), BackupError> {
    if raw.is_some_and(|value| !value.is_empty()) {
        return Err(BackupError::invalid(
            "this route accepts no query parameters",
        ));
    }
    Ok(())
}

/// JSON response with no-store and an optional small set of protocol headers.
pub fn json_response(
    status: StatusCode,
    value: Value,
    extra: &[(&'static str, String)],
) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for (name, value) in extra {
        if let Ok(value) = HeaderValue::from_str(value) {
            response
                .headers_mut()
                .insert(axum::http::HeaderName::from_static(name), value);
        }
    }
    response
}

/// Middleware setting `Cache-Control: no-store` on every response.
pub async fn no_store(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"));
        if !is_json {
            let (mut parts, _) = response.into_parts();
            parts
                .headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            response = Response::from_parts(
                parts,
                axum::body::Body::from(
                    br#"{"error":"payload_too_large","message":"request body exceeds the service body limit"}"#.to_vec(),
                ),
            );
        }
    }
    response
}

/// Router fallback for unmounted old/v1/unknown routes.
pub async fn not_found() -> Response {
    BackupError::new(StatusCode::NOT_FOUND, "not_found", "route not found").into_response()
}

/// Router fallback for a defined path with the wrong HTTP method.
pub async fn method_not_allowed() -> Response {
    BackupError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed for this route",
    )
    .into_response()
}

/// Shared success headers for a catalog/object/meta response.
#[must_use]
pub fn object_headers(
    collection_state: &str,
    authorization_digest: Option<&str>,
    payload_class: Option<&str>,
    replay: bool,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![(COLLECTION_STATE_HEADER, collection_state.to_string())];
    if let Some(value) = authorization_digest {
        headers.push((AUTHORIZATION_DIGEST_HEADER, value.to_string()));
    }
    if let Some(value) = payload_class {
        headers.push((PAYLOAD_CLASS_HEADER, value.to_string()));
    }
    if replay {
        headers.push((REPLAY_HEADER, "true".to_string()));
    }
    headers
}
