//! Centralized simulation chain service (library entry).
//!
//! M0 exposes only `/health`. The full HTTP/WS surface, SQLite state and the
//! embedded governance engine are implemented in M4/M5 per
//! `docs/00-initialization-plan-v1.md`.
//!
//! The service is an independent process; SDK `Centralized` clients talk to a
//! single endpoint. The embedded `chain-owner-sdk` governance engine is called
//! in-process and never through an HTTP loopback.

use axum::{Json, Router, routing::get};
use serde::Serialize;

/// Build the service router.
///
/// M0 only registers `GET /health`; later milestones add anchors, participants,
/// DIDs, governance, admin and WebSocket routes.
pub fn router() -> Router {
    Router::new().route("/health", get(health))
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    healthy: bool,
    mode: &'static str,
    detail: &'static str,
    block_number: u64,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        healthy: true,
        mode: "centralized",
        detail: "m0-skeleton",
        block_number: 0,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::router;

    #[tokio::test]
    async fn health_returns_ok_and_json() {
        let response = router()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["healthy"], true);
        assert_eq!(value["mode"], "centralized");
    }
}
