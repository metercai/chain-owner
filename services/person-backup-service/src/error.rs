//! HTTP error mapping for the Person Backup Service.

use axum::Json;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// A stable error code, HTTP status and message. No secret or plaintext is included.
#[derive(Debug, Clone)]
pub struct BackupError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Stable snake_case error code.
    pub code: &'static str,
    /// Bounded human-readable message.
    pub message: String,
    /// Optional Retry-After seconds for a 429 response.
    pub retry_after_secs: Option<u64>,
}

impl BackupError {
    /// Construct an error from explicit parts.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    /// Attach a Retry-After header value.
    #[must_use]
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_secs = Some(seconds);
        self
    }

    /// Durable storage or invariant failure. The raw database error is not returned.
    pub fn internal(_message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage_error",
            "durable backup storage operation failed",
        )
    }

    /// Invalid caller input.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_argument", message)
    }
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BackupError {}

impl IntoResponse for BackupError {
    fn into_response(self) -> Response {
        let retry_after = self.retry_after_secs;
        let mut response = (
            self.status,
            Json(json!({
                "error": self.code,
                "message": self.message,
            })),
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(seconds) = retry_after
            && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
        {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }
}
