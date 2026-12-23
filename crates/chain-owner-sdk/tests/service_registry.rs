//! Mock chain-owner service registry admin tests (D7/D11/D15).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::sync::Arc;

use async_trait::async_trait;

use chain_owner_sdk::{
    ChainOwnerConfig, ChainOwnerError, IssuerPolicy, OwnerIdentity, ServiceAuthorityRecord,
    ServiceRegistryRecord, build_mock_chain_owner_sdk_with_state,
};
use chain_sdk::config::ChainSdkMode;
use chain_sdk::did_sdk::host::{HostFingerprintProvider, MemoryHostSeedStore};
use chain_sdk::did_sdk::{
    AuthorityDelegationAuthoritySigner, AuthorityDelegationClaims, AuthorityDelegationMode,
    DidSdkError, ServiceIdentityBindingAuthoritySigner, ServiceIdentityBindingClaims,
    issue_authority_delegation, issue_service_identity_binding,
};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};
use chain_sdk::{HostRuntime, MockState, ServiceDidRole, ServiceKind};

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

struct FixedProvider;

impl HostFingerprintProvider for FixedProvider {
    fn provider_id(&self) -> &str {
        "test.provider"
    }

    fn read(&self) -> Result<String, DidSdkError> {
        Ok("chain-owner-sdk-service-registry-test-fingerprint".into())
    }
}

struct RootSigner {
    vault: Arc<MemoryKeystore>,
    key: KeyId,
    issuer: String,
}

#[async_trait]
impl AuthorityDelegationAuthoritySigner for RootSigner {
    fn issuer(&self) -> &str {
        &self.issuer
    }

    async fn sign_authority_delegation_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        self.vault
            .sign(&self.key, signing_input)
            .await
            .map(|signature| signature.0)
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
    }
}

#[async_trait]
impl ServiceIdentityBindingAuthoritySigner for RootSigner {
    fn authority(&self) -> &str {
        &self.issuer
    }

    async fn sign_service_identity_binding_claims(
        &self,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, DidSdkError> {
        self.vault
            .sign(&self.key, signing_input)
            .await
            .map(|signature| signature.0)
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
    }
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

    let host_home = temp_vc_path().with_extension("host");
    std::fs::create_dir_all(&host_home).unwrap();
    let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![Arc::new(FixedProvider)];
    let host = HostRuntime::initialize_main_with_providers(
        &host_home,
        providers,
        Arc::new(MemoryHostSeedStore::new()),
    )
    .await
    .unwrap();
    let root_signer = RootSigner {
        vault: vault.clone(),
        key: chain.clone(),
        issuer: operator.clone(),
    };
    let host_context = host.context();
    let credential = issue_authority_delegation(
        &host_context,
        &root_signer,
        AuthorityDelegationClaims {
            issuer: operator.clone(),
            delegate: operator.clone(),
            delegate_participant_id: 0,
            delegation_mode: AuthorityDelegationMode::PlatformRecord,
            service_kind: Some("base_gateway".into()),
            scope_id: Some("service:base".into()),
            delegation_id: None,
            service_id: None,
            valid_from: None,
            valid_until: None,
            epoch: None,
            issuer_host: host_context.host_ref(),
        },
    )
    .await
    .unwrap();

    let mut invalid = credential.clone();
    invalid.claims.scope_id = Some("service:other".into());
    assert!(matches!(
        sdk.approve_platform_authority(&invalid).await,
        Err(ChainOwnerError::InvalidAuthorityDelegation(_))
    ));

    let authority: ServiceAuthorityRecord =
        sdk.approve_platform_authority(&credential).await.unwrap();
    assert!(authority.active);
    assert_eq!(authority.authority_delegation.claims.issuer, operator);
    assert_eq!(authority.authority_delegation.claims.delegate, operator);
    assert_eq!(
        authority.authority_delegation.claims.delegation_mode,
        AuthorityDelegationMode::PlatformRecord
    );
    let service: ServiceRegistryRecord = sdk
        .register_service("service:base", ServiceKind::BaseGateway)
        .await
        .unwrap();
    assert_eq!(service.service_id, "service:base");

    let credential = issue_service_identity_binding(
        &host_context,
        &root_signer,
        ServiceIdentityBindingClaims {
            binding_id: "binding-1".into(),
            service_id: "service:base".into(),
            subject_did: "did:web:identity.example.com:chain-owner".into(),
            binding_target: "issuer_did".into(),
            roles: vec!["issuer".into()],
            scope_kind: "system".into(),
            scope_id: "service:base".into(),
            authority_kind: "chain_account".into(),
            authority: operator,
            issued_at: 1,
            valid_from: 1,
            valid_until: None,
            epoch: 1,
            issuer_host: host_context.host_ref(),
        },
    )
    .await
    .unwrap();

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
