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
mod host_authority;
#[allow(dead_code)]
mod host_identity;
mod issuance_policy;
#[allow(dead_code)]
mod key_registry;
pub mod profile_host;
pub mod profile_host_state;
#[allow(dead_code)]
mod state;
#[allow(dead_code)]
mod transition;

use std::sync::Arc;

use axum::Router;

pub use api::ensure_own_service_host;
pub use app::{AppState, StateSnapshot};
pub use config::{
    GenesisParticipant, GenesisSection, HostBindingsSection, HostMode, HostSection, ServiceConfig,
};
pub use error::ApiError;
pub use host_authority::HostAuthority;
pub use state::HostBindingRecord;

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

    #[tokio::test]
    async fn host_authority_is_unavailable_without_a_configured_host() {
        let state = AppState::new(test_config()).unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/host-authority")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["code"], "HOST_AUTHORITY_UNAVAILABLE");
    }

    #[test]
    fn host_config_requires_explicit_home_and_parses_mode() {
        let mut config = test_config();
        config.host.enabled = true;
        assert!(config.validate().is_err());
        config.host.home = std::path::PathBuf::from("/tmp/chain-owner-host");
        config.host.mode = HostMode::Initialize;
        config.validate().expect("host config with explicit home");

        let parsed: ServiceConfig = toml::from_str(
            r#"
[host]
enabled = true
home = "/tmp/chain-owner-host"
mode = "open"
store_root = "/tmp/chain-owner-host-store"
store_password_env = "CHAIN_OWNER_TEST_STORE_PASSWORD"
trust_roots_file = "/tmp/chain-owner-trust-roots.json"
"#,
        )
        .expect("parse [host]");
        assert!(parsed.host.enabled);
        assert_eq!(parsed.host.mode, HostMode::Open);
        assert_eq!(
            parsed.host.store_root,
            std::path::PathBuf::from("/tmp/chain-owner-host-store")
        );
        assert_eq!(
            parsed.host.store_password_env,
            "CHAIN_OWNER_TEST_STORE_PASSWORD"
        );
        assert_eq!(
            parsed.host.trust_roots_file,
            std::path::PathBuf::from("/tmp/chain-owner-trust-roots.json")
        );
    }

    #[test]
    fn host_bindings_config_requires_a_host_identity() {
        let mut config = test_config();
        config.host_bindings.enabled = true;
        assert!(config.validate().is_err());
        config.host.enabled = true;
        config.host.home = std::path::PathBuf::from("/tmp/chain-owner-host");
        config.validate().expect("host bindings with host config");
    }

    #[test]
    fn host_bindings_startup_requires_a_loaded_host_identity() {
        let mut config = test_config();
        config.host.enabled = true;
        config.host.home = std::path::PathBuf::from("/tmp/chain-owner-host");
        config.host_bindings.enabled = true;
        config.attestation.seed_hex = "11".repeat(32);
        let result = AppState::new(config);
        assert!(result.is_err());
        let error = result.err().unwrap();
        assert_eq!(error.code, "CONFIG");
        assert!(error.message.contains("Host identity"), "{}", error.message);
    }

    #[tokio::test]
    async fn host_authority_config_is_opt_in_and_requires_home() {
        let disabled = HostSection::default();
        assert!(
            HostAuthority::from_config(&disabled)
                .await
                .unwrap()
                .is_none()
        );
        let enabled = HostSection {
            enabled: true,
            home: std::path::PathBuf::new(),
            mode: HostMode::Open,
            ..HostSection::default()
        };
        assert!(HostAuthority::from_config(&enabled).await.is_err());

        let directory = tempfile::tempdir().unwrap();
        let missing_home = directory.path().join("missing-host");
        let enabled = HostSection {
            enabled: true,
            home: missing_home.clone(),
            ..HostSection::default()
        };
        assert!(HostAuthority::from_config(&enabled).await.is_err());
        assert!(!missing_home.exists(), "Host open must not create the home");
    }

    #[tokio::test]
    async fn host_initialize_missing_trust_roots_file_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let config = HostSection {
            enabled: true,
            home: directory.path().to_path_buf(),
            mode: HostMode::Initialize,
            trust_roots_file: directory.path().join("missing-trust-roots.json"),
            ..HostSection::default()
        };
        let error = HostAuthority::from_config(&config).await.err().unwrap();
        assert!(error.message.contains("trust-roots"), "{}", error.message);

        let store_config = chain_sdk::did_sdk::DidSdkConfig {
            store_root: directory.path().join("store"),
            store_scope: chain_sdk::did_sdk::StoreScope::for_host_home(directory.path()).unwrap(),
            password_file: directory.path().join("store.password"),
            ..chain_sdk::did_sdk::DidSdkConfig::default()
        };
        let store = store_config.open_store().unwrap();
        assert!(
            !chain_sdk::did_sdk::host_initialized(directory.path(), &store)
                .await
                .unwrap()
        );
    }

    #[cfg(feature = "test-host-provider")]
    #[tokio::test]
    async fn host_authority_endpoint_reports_the_chain_owner_host_ref() {
        use chain_sdk::did_sdk::host::HostFingerprintProvider;

        struct FixedProvider;

        impl HostFingerprintProvider for FixedProvider {
            fn provider_id(&self) -> &str {
                "test.provider"
            }

            fn read(&self) -> Result<String, chain_sdk::did_sdk::DidSdkError> {
                Ok("chain-owner-test-fingerprint".into())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let store_config = chain_sdk::did_sdk::DidSdkConfig {
            store_root: directory.path().join("store"),
            store_scope: chain_sdk::did_sdk::StoreScope::for_host_home(directory.path()).unwrap(),
            password_file: directory.path().join("store.password"),
            ..chain_sdk::did_sdk::DidSdkConfig::default()
        };
        let store = store_config.open_store().unwrap();
        let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![Arc::new(FixedProvider)];
        let trust_roots_path = directory.path().join("trust-roots.json");
        std::fs::write(
            &trust_roots_path,
            r#"["did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP"]"#,
        )
        .unwrap();
        let runtime = chain_sdk::HostRuntime::initialize_main_with_providers_and_trust_roots(
            directory.path(),
            providers,
            &store,
            chain_sdk::did_sdk::TrustRootSource::File(trust_roots_path),
        )
        .await
        .unwrap();
        let authority = Arc::new(HostAuthority::new(runtime.context()));
        let expected = authority.host_ref();
        let state = AppState::new_with_host_authority(test_config(), Some(authority)).unwrap();
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri("/host-authority")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["host_ref"], serde_json::to_value(expected).unwrap());
    }
}
