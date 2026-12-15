//! Centralized simulation chain service.
//!
//! M4 adds anchors, participants, DIDs, governance, audit and snapshot routes;
//! M5 adds the embedded governance engine.

#[allow(dead_code)]
mod api;
#[allow(dead_code)]
mod app;
mod attestation;
#[allow(dead_code)]
mod audit;
#[allow(dead_code)]
mod auth;
#[allow(dead_code)]
mod config;
#[allow(dead_code)]
mod db;
#[allow(dead_code)]
mod error;
#[allow(dead_code)]
mod events;
#[allow(dead_code)]
mod state;

use std::sync::Arc;

use axum::Router;

pub use app::AppState;
pub use config::{GenesisParticipant, GenesisSection, ServiceConfig};
pub use error::ApiError;

/// Build the service router.
pub fn router(state: Arc<AppState>) -> Router {
    api::router(state)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::config::{GenesisParticipant, GenesisSection};
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use chain_sdk::ChainRole;
    use tower::ServiceExt as _;

    fn test_config() -> ServiceConfig {
        let mut config = ServiceConfig::default();
        config.service.listen = "127.0.0.1:0".into();
        config.storage.url = "sqlite://:memory:".into();
        config.genesis = GenesisSection {
            root_controller: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
            mode: "if-empty".into(),
            participants: vec![GenesisParticipant {
                participant_id: 0,
                controller_did: "did:web:identity.example.com:chain-owner".into(),
                operator: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
                chain_role: ChainRole::ChainOwner,
                business_types: vec![],
                authorized_domains: vec![],
                active: true,
            }],
            anchor_types: Vec::new(),
        };
        config
    }

    #[tokio::test]
    async fn health_returns_ok_and_json() {
        let state = AppState::new(test_config()).unwrap();
        let response = router(state)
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
        assert_eq!(value["next_participant_id"], 1);
    }
}
