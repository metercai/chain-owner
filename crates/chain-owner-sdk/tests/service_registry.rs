//! Mock chain-owner service registry admin tests (D7/D11/D15).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use chain_owner_sdk::authority::PlatformAuthorityDelegation;
use chain_owner_sdk::{
    ChainOwnerConfig, ChainOwnerError, IssuerPolicy, OwnerIdentity, ServiceAuthorityRecord,
    ServiceRegistryRecord, build_mock_chain_owner_sdk_with_state,
};
use chain_sdk::config::ChainSdkMode;
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore};
use chain_sdk::{MockState, SelfIdentityBinding, ServiceDidRole, ServiceKind};

fn temp_vc_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "chain-owner-service-registry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ))
}

#[tokio::test]
async fn mock_service_registry_admin_flow() {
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
        operator: operator.clone(),
    };
    config.key_vault.scheme = "memory-keystore".into();
    config.key_vault.keys.operator = chain.0.clone();
    config.key_vault.keys.participant_did = did.0.clone();
    config.did_vc_storage_path = temp_vc_path();
    config.policy = IssuerPolicy::default();

    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();

    assert!(matches!(
        sdk.approve_platform_authority(&operator, ServiceKind::BaseGateway, "service:base", &[])
            .await,
        Err(ChainOwnerError::InvalidPlatformAuthorityDelegation(_))
    ));

    let delegation = PlatformAuthorityDelegation::new(
        operator.clone(),
        operator.clone(),
        ServiceKind::BaseGateway,
        "service:base",
        "",
    );
    let signature = vault
        .sign_checked(
            &chain,
            &delegation.signing_input().unwrap(),
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap();
    let authority: ServiceAuthorityRecord = sdk
        .approve_platform_authority(
            &operator,
            ServiceKind::BaseGateway,
            "service:base",
            &signature.0,
        )
        .await
        .unwrap();
    assert!(authority.active);
    assert_eq!(authority.platform_authority_delegation.authority, operator);
    let service: ServiceRegistryRecord = sdk
        .register_service("service:base", ServiceKind::BaseGateway)
        .await
        .unwrap();
    assert_eq!(service.service_id, "service:base");

    let mut credential = SelfIdentityBinding {
        version: 1,
        binding_id: "binding-1".into(),
        service_id: "service:base".into(),
        subject_did: "did:web:identity.example.com:chain-owner".into(),
        subject_kind: "issuer_did".into(),
        roles: vec!["issuer".into()],
        scope_kind: "system".into(),
        scope_id: "service:base".into(),
        authority_kind: "chain_account".into(),
        authority: operator,
        issued_at: 1,
        valid_from: 0,
        valid_until: None,
        epoch: 1,
        signature: String::new(),
    };
    let signature = vault
        .sign_checked(
            &chain,
            credential.canonical_preimage().as_bytes(),
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap();
    credential.signature = hex::encode(signature.0);

    sdk.register_service_did(
        "service:base",
        "did:web:identity.example.com:chain-owner",
        ServiceDidRole::Issuer,
        &credential,
    )
    .await
    .unwrap();
    let identity = sdk.service_identity("service:base").await.unwrap();
    assert_eq!(
        identity.issuer_did.as_ref().unwrap().did,
        "did:web:identity.example.com:chain-owner"
    );
    let replay = sdk
        .register_service_did(
            "service:base",
            "did:web:identity.example.com:chain-owner",
            ServiceDidRole::Issuer,
            &credential,
        )
        .await
        .unwrap_err();
    assert!(matches!(replay, ChainOwnerError::BindingIdReplay));

    sdk.revoke_service_did("service:base", "did:web:identity.example.com:chain-owner")
        .await
        .unwrap();
    let identity = sdk.service_identity("service:base").await.unwrap();
    assert_eq!(
        identity.issuer_did.as_ref().unwrap().state,
        chain_sdk::ServiceDidState::Revoked
    );
    let unsupported = sdk
        .offer_service_host_binding(
            "service:base",
            &format!("host_{}", "0".repeat(64)),
            &format!("blake2b:{}", "1".repeat(64)),
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(unsupported, ChainOwnerError::Unsupported(_)));
    let unsupported_participant = sdk
        .offer_participant_host_binding(
            1,
            &format!("host_{}", "0".repeat(64)),
            &format!("blake2b:{}", "1".repeat(64)),
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        unsupported_participant,
        ChainOwnerError::Unsupported(_)
    ));
}
