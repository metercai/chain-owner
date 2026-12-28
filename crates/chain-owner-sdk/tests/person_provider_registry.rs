//! Mock chain-owner Person Provider Registry governance tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chain_owner_sdk::{
    ChainOwnerConfig, ChainOwnerError, ChainOwnerSdk, IssuerPolicy, OwnerIdentity,
    PersonProviderInput, PersonProviderState, build_mock_chain_owner_sdk_with_state,
};
use chain_sdk::MockState;
use chain_sdk::config::ChainSdkMode;
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore};

const PROVIDER_A: &str = "did:web:provider-a.example.com";
const PROVIDER_B: &str = "did:web:provider-b.example.com";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_vc_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "chain-owner-person-provider-{}-{}",
        std::process::id(),
        now_unix()
    ))
}

fn provider_input(display_name: &str) -> PersonProviderInput {
    PersonProviderInput {
        display_name: display_name.into(),
        service_id: "did:web:provider.example.com".into(),
        verification_method: "did:web:provider.example.com#person-issuer".into(),
        assurance: vec!["phase1-simple".into()],
        auth_endpoint: "https://provider.example.com/person/enroll".into(),
        auth_metadata: Some(serde_json::json!({"protocol": "simple-enrollment-v1"})),
        valid_from: 1,
        valid_until: None,
    }
}

async fn mock_sdk() -> Arc<dyn ChainOwnerSdk> {
    let vault = Arc::new(MemoryKeystore::new());
    let chain = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let operator = chain.0.strip_prefix("chain-account/").unwrap().to_string();
    let mut config = ChainOwnerConfig::default();
    config.mode = ChainSdkMode::Mock;
    config.owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator,
    };
    config.key_vault.scheme = "memory-keystore".into();
    config.key_vault.keys.operator = chain.0.clone();
    config.key_vault.keys.participant_did = did.0.clone();
    config.did_vc_storage_path = temp_vc_path();
    config.policy = IssuerPolicy::default();
    build_mock_chain_owner_sdk_with_state(&config, vault, MockState::default()).unwrap()
}

fn assert_provider_code(error: ChainOwnerError, code: &str) {
    match error {
        ChainOwnerError::PersonProvider { code: actual, .. } => assert_eq!(actual, code),
        other => panic!("expected person provider error {code}, got {other:?}"),
    }
}

#[tokio::test]
async fn mock_person_provider_registry_governance_flow() {
    let sdk = mock_sdk().await;
    assert!(sdk.person_providers().await.unwrap().is_empty());
    assert!(sdk.default_person_provider().await.unwrap().is_none());

    // Provider metadata is validated before any state is written.
    let mut invalid = provider_input("Invalid Provider");
    invalid.verification_method = "did:web:other.example.com#person-issuer".into();
    assert_provider_code(
        sdk.register_person_provider(PROVIDER_A, &invalid)
            .await
            .unwrap_err(),
        "INVALID_PERSON_PROVIDER",
    );
    let mut invalid = provider_input("Invalid Provider");
    invalid.auth_endpoint = "ftp://provider.example.com/enroll".into();
    assert_provider_code(
        sdk.register_person_provider(PROVIDER_A, &invalid)
            .await
            .unwrap_err(),
        "INVALID_PERSON_PROVIDER",
    );
    let mut invalid = provider_input("Invalid Provider");
    invalid.valid_until = Some(1);
    assert_provider_code(
        sdk.register_person_provider(PROVIDER_A, &invalid)
            .await
            .unwrap_err(),
        "INVALID_PERSON_PROVIDER",
    );
    let mut duplicate_assurance = provider_input("Deduped Provider");
    duplicate_assurance.assurance = vec!["phase1-simple".into(), "phase1-simple".into()];
    assert!(sdk.person_providers().await.unwrap().is_empty());

    // Reserved route segments and malformed opaque identifiers are rejected.
    assert_provider_code(
        sdk.register_person_provider("default", &provider_input("Reserved"))
            .await
            .unwrap_err(),
        "INVALID_PERSON_PROVIDER",
    );
    assert_provider_code(
        sdk.register_person_provider("../escape", &provider_input("Bad id"))
            .await
            .unwrap_err(),
        "INVALID_PERSON_PROVIDER",
    );

    let first = sdk
        .register_person_provider(PROVIDER_A, &provider_input("Provider A"))
        .await
        .unwrap();
    assert_eq!(first.provider_id, PROVIDER_A);
    assert_eq!(first.state, PersonProviderState::Active);
    assert!(!first.is_default);
    assert_eq!(first.revision, 1);
    assert_eq!(first.created_at, first.updated_at);

    let deduped = sdk
        .register_person_provider("provider-b", &duplicate_assurance)
        .await
        .unwrap();
    assert_eq!(deduped.assurance, vec!["phase1-simple".to_string()]);
    assert_eq!(deduped.provider_id, "provider-b");

    // Duplicate registration (active or revoked) is a conflict, not an update.
    assert_provider_code(
        sdk.register_person_provider(PROVIDER_A, &provider_input("Provider A"))
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_ALREADY_EXISTS",
    );

    let listed = sdk.person_providers().await.unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].provider_id, PROVIDER_A);
    assert_eq!(listed[1].provider_id, "provider-b");
    assert!(!listed[0].is_default);
    assert_provider_code(
        sdk.set_default_person_provider(PROVIDER_A, Some(9))
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_REVISION_CONFLICT",
    );

    let default = sdk
        .set_default_person_provider(PROVIDER_A, Some(1))
        .await
        .unwrap();
    assert!(default.is_default);
    assert_eq!(default.revision, 2);
    assert_eq!(
        sdk.default_person_provider()
            .await
            .unwrap()
            .unwrap()
            .provider_id,
        PROVIDER_A
    );
    // Repeating the desired state is an unchanged no-op (even with the old revision).
    let unchanged = sdk
        .set_default_person_provider(PROVIDER_A, Some(1))
        .await
        .unwrap();
    assert_eq!(unchanged.revision, 2);

    let second = sdk
        .set_default_person_provider("provider-b", Some(1))
        .await
        .unwrap();
    assert!(second.is_default);
    assert_eq!(second.revision, 2);
    let first_after = sdk.person_provider(PROVIDER_A).await.unwrap();
    assert!(!first_after.is_default);
    assert_eq!(first_after.revision, 3);
    assert_eq!(
        sdk.person_providers()
            .await
            .unwrap()
            .iter()
            .filter(|provider| provider.is_default)
            .count(),
        1
    );

    let mut renamed = provider_input("Provider A renamed");
    renamed.assurance = vec!["phase1-simple".into(), "phase1-simple".into()];
    assert_provider_code(
        sdk.update_person_provider(PROVIDER_A, &renamed, Some(1))
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_REVISION_CONFLICT",
    );
    let updated = sdk
        .update_person_provider(PROVIDER_A, &renamed, Some(3))
        .await
        .unwrap();
    assert_eq!(updated.display_name, "Provider A renamed");
    assert_eq!(updated.revision, 4);
    let noop = sdk
        .update_person_provider(PROVIDER_A, &renamed, Some(999))
        .await
        .unwrap();
    assert_eq!(noop.revision, 4);

    // Suspending the default clears the default flag in the same revision bump.
    let suspended = sdk
        .suspend_person_provider("provider-b", Some(2))
        .await
        .unwrap();
    assert_eq!(suspended.state, PersonProviderState::Suspended);
    assert!(!suspended.is_default);
    assert_eq!(suspended.revision, 3);
    assert!(sdk.default_person_provider().await.unwrap().is_none());
    assert_provider_code(
        sdk.set_default_person_provider("provider-b", None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_NOT_ACTIVE",
    );
    let suspended_noop = sdk
        .suspend_person_provider("provider-b", Some(999))
        .await
        .unwrap();
    assert_eq!(suspended_noop.revision, 3);

    let reactivated = sdk
        .activate_person_provider("provider-b", Some(3))
        .await
        .unwrap();
    assert_eq!(reactivated.state, PersonProviderState::Active);
    assert_eq!(reactivated.revision, 4);
    let default_b = sdk
        .set_default_person_provider("provider-b", Some(4))
        .await
        .unwrap();
    assert!(default_b.is_default);
    assert_eq!(default_b.revision, 5);

    let revoked = sdk
        .revoke_person_provider(PROVIDER_A, Some(4))
        .await
        .unwrap();
    assert_eq!(revoked.state, PersonProviderState::Revoked);
    assert_eq!(revoked.revision, 5);
    let revoked_noop = sdk.revoke_person_provider(PROVIDER_A, None).await.unwrap();
    assert_eq!(revoked_noop.revision, 5);
    assert_provider_code(
        sdk.activate_person_provider(PROVIDER_A, None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_REVOKED",
    );
    assert_provider_code(
        sdk.update_person_provider(PROVIDER_A, &renamed, None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_REVOKED",
    );
    assert_provider_code(
        sdk.suspend_person_provider(PROVIDER_A, None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_REVOKED",
    );
    assert_provider_code(
        sdk.register_person_provider(PROVIDER_A, &provider_input("Again"))
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_ALREADY_EXISTS",
    );

    let listed = sdk.person_providers().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].provider_id, "provider-b");
    assert_eq!(
        sdk.person_provider(PROVIDER_A).await.unwrap().state,
        PersonProviderState::Revoked
    );
    assert_provider_code(
        sdk.person_provider("missing").await.unwrap_err(),
        "PERSON_PROVIDER_NOT_FOUND",
    );
}

#[tokio::test]
async fn mock_person_provider_validity_and_default_semantics() {
    let sdk = mock_sdk().await;
    let now = now_unix();

    let mut future = provider_input("Future Provider");
    future.valid_from = now + 3_600;
    let future = sdk
        .register_person_provider(PROVIDER_A, &future)
        .await
        .unwrap();
    assert_eq!(future.state, PersonProviderState::Active);
    assert!(sdk.person_providers().await.unwrap().is_empty());
    assert_eq!(sdk.person_provider(PROVIDER_A).await.unwrap().revision, 1);
    assert_provider_code(
        sdk.set_default_person_provider(PROVIDER_A, None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_NOT_ACTIVE",
    );

    let mut current = provider_input("Current Provider");
    current.valid_from = 1;
    current.valid_until = Some(now + 3_600);
    let updated = sdk
        .update_person_provider(PROVIDER_A, &current, Some(1))
        .await
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(sdk.person_providers().await.unwrap().len(), 1);
    let default = sdk
        .set_default_person_provider(PROVIDER_A, Some(2))
        .await
        .unwrap();
    assert!(default.is_default);

    // Updating the default's validity window into the future clears the default atomically.
    let mut future_again = current.clone();
    future_again.valid_from = now + 3_600;
    future_again.valid_until = Some(now + 7_200);
    let cleared = sdk
        .update_person_provider(PROVIDER_A, &future_again, Some(3))
        .await
        .unwrap();
    assert_eq!(cleared.state, PersonProviderState::Active);
    assert!(!cleared.is_default);
    assert_eq!(cleared.revision, 4);
    assert!(sdk.default_person_provider().await.unwrap().is_none());

    // A record whose valid_until is already in the past is retained but not listed/active.
    let mut expired = provider_input("Expired Provider");
    expired.valid_from = 1;
    expired.valid_until = Some(now.saturating_sub(1).max(2));
    let expired = sdk
        .register_person_provider(PROVIDER_B, &expired)
        .await
        .unwrap();
    assert_eq!(expired.revision, 1);
    assert!(sdk.person_providers().await.unwrap().is_empty());
    assert_eq!(
        sdk.person_provider(PROVIDER_B).await.unwrap().state,
        PersonProviderState::Active
    );
    assert_provider_code(
        sdk.set_default_person_provider(PROVIDER_B, None)
            .await
            .unwrap_err(),
        "PERSON_PROVIDER_NOT_ACTIVE",
    );
}
