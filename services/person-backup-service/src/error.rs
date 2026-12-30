//! HTTP error mapping for the Person Backup Service.

use axum::Json;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::RETRY_AFTER;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// A stable error code, HTTP status and message. No envelope content or key
/// material is ever included in an error response.
#[derive(Debug, Clone)]
pub struct BackupError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Stable snake_case error code.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
    /// Optional Retry-After seconds for a 429 rate-limit response.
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

    /// Attach a Retry-After header value (seconds) to a rate-limited response.
    #[must_use]
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_secs = Some(seconds);
        self
    }

    /// Internal storage/configuration failure.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", message)
    }

    /// Invalid caller input.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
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
        if let Some(seconds) = retry_after {
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, value);
            }
        }
        response
    }
}
