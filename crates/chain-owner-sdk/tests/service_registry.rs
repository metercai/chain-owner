//! Mock chain-owner service registry admin tests (did:web ServiceID role bindings).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_owner_sdk::{
    ChainOwnerConfig, ChainOwnerError, IssuerPolicy, OwnerIdentity, ServiceAuthorityRecord,
    ServiceRegistryRecord, build_mock_chain_owner_sdk_with_state_and_controller_resolver,
};
use chain_sdk::config::ChainSdkMode;
use chain_sdk::did_sdk::host::HostFingerprintProvider;
use chain_sdk::did_sdk::{
    AuthorityDelegationAuthoritySigner, AuthorityDelegationClaims, AuthorityDelegationMode,
    DidSdkConfig, DidSdkError, ServiceIdentityBinding, ServiceIdentityBindingAuthoritySigner,
    ServiceIdentityBindingClaims, StoreScope, TrustRootSource, issue_authority_delegation,
    issue_service_identity_binding,
};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore};
use chain_sdk::{
    DidDocument, HostRuntime, MockState, ServiceKind, ServiceRole, ServiceRoleBindingState,
    VerificationMethod,
};

const SERVICE_ID: &str = "did:web:service.example.com";
const SERVICE_METHOD: &str = "did:web:service.example.com#service";
const ISSUER_MAIL: &str = "did:web:service.example.com#issuer-mail";
const ISSUER_MAIL_2: &str = "did:web:service.example.com#issuer-mail-2";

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

#[derive(Default)]
struct StaticDidWeb {
    documents: Mutex<BTreeMap<String, DidDocument>>,
}

impl StaticDidWeb {
    fn insert(&self, document: DidDocument) {
        self.documents
            .lock()
            .unwrap()
            .insert(document.id.clone(), document);
    }
}

#[async_trait]
impl ControllerDidResolver for StaticDidWeb {
    async fn resolve_document(&self, did: &str) -> Result<DidDocument, ChainOwnerError> {
        self.documents
            .lock()
            .unwrap()
            .get(did)
            .cloned()
            .ok_or_else(|| ChainOwnerError::DidWebResolution(format!("no document for {did}")))
    }
}

/// Build a did:web document; `true` means assertionMethod, `false` authentication.
fn service_document(methods: &[(&str, bool)]) -> DidDocument {
    let mut document = DidDocument {
        id: SERVICE_ID.into(),
        verification_methods: Vec::new(),
        authentication: Vec::new(),
        assertion_method: Vec::new(),
    };
    for (fragment, assertion) in methods {
        let id = format!("{SERVICE_ID}#{fragment}");
        document.verification_methods.push(VerificationMethod {
            id: id.clone(),
            controller: SERVICE_ID.into(),
            public_key_bytes: vec![7u8; 32],
        });
        if *assertion {
            document.assertion_method.push(id);
        } else {
            document.authentication.push(id);
        }
    }
    document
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

#[allow(clippy::too_many_arguments)]
async fn issue_binding(
    host_context: &chain_sdk::HostContext,
    signer: &RootSigner,
    binding_id: &str,
    verification_method: &str,
    role: &str,
    scope: Option<&str>,
    epoch: u64,
    authority: &str,
) -> ServiceIdentityBinding {
    issue_service_identity_binding(
        host_context,
        signer,
        ServiceIdentityBindingClaims {
            binding_id: binding_id.into(),
            service_id: SERVICE_ID.into(),
            verification_method: verification_method.into(),
            role: role.into(),
            scope: scope.map(str::to_string),
            authority_kind: "chain_account".into(),
            authority: authority.into(),
            issued_at: 1,
            valid_from: 1,
            valid_until: None,
            epoch,
            issuer_host: host_context.host_ref(),
        },
    )
    .await
    .unwrap()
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

    let resolver = Arc::new(StaticDidWeb::default());
    resolver.insert(service_document(&[
        ("service", false),
        ("issuer-mail", true),
        ("issuer-mail-2", true),
    ]));
    let sdk = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault.clone(),
        MockState::default(),
        resolver.clone(),
    )
    .unwrap();

    let host_home = temp_vc_path().with_extension("host");
    std::fs::create_dir_all(&host_home).unwrap();
    let host_store_config = DidSdkConfig {
        store_root: host_home.join("store"),
        store_scope: StoreScope::for_host_home(&host_home).unwrap(),
        password_file: host_home.join("store.password"),
        ..DidSdkConfig::default()
    };
    let host_store = host_store_config.open_store().unwrap();
    let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![Arc::new(FixedProvider)];
    let trust_roots_path = host_home.join("trust-roots.json");
    std::fs::write(
        &trust_roots_path,
        r#"["did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP"]"#,
    )
    .unwrap();
    let host = HostRuntime::initialize_main_with_providers_and_trust_roots(
        &host_home,
        providers,
        &host_store,
        TrustRootSource::File(trust_roots_path),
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
            scope_id: Some(SERVICE_ID.into()),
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
    invalid.claims.scope_id = Some("did:web:other.example.com".into());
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

    // Only a canonical bare did:web ServiceID can be registered.
    assert!(
        sdk.register_service("service:base", None, ServiceKind::BaseGateway)
            .await
            .is_err()
    );
    assert!(
        sdk.register_service(&format!("{SERVICE_ID}#x"), None, ServiceKind::BaseGateway)
            .await
            .is_err()
    );

    let service: ServiceRegistryRecord = sdk
        .register_service(SERVICE_ID, None, ServiceKind::BaseGateway)
        .await
        .unwrap();
    assert_eq!(service.service_id, SERVICE_ID);
    assert!(service.role_bindings.is_empty());

    // Initial identity exists with zero bindings and cannot sign until a binding is registered.
    let identity = sdk.service_identity(SERVICE_ID).await.unwrap();
    assert!(identity.role_bindings.is_empty());

    // Wrong role/relationship: the method is in authentication, not assertionMethod.
    let wrong_relationship = issue_binding(
        &host_context,
        &root_signer,
        "binding-wrong-relationship",
        SERVICE_METHOD,
        "issuer",
        Some("mail"),
        1,
        &operator,
    )
    .await;
    let error = sdk
        .register_service_role_binding(&wrong_relationship)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ChainOwnerError::InvalidServiceRoleBinding(_)),
        "{error:?}"
    );
    assert!(
        sdk.service_identity(SERVICE_ID)
            .await
            .unwrap()
            .role_bindings
            .is_empty()
    );

    // Missing document fails closed without storing a binding.
    let missing_resolver = Arc::new(StaticDidWeb::default());
    let missing_sdk = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault.clone(),
        MockState::default(),
        missing_resolver,
    )
    .unwrap();
    missing_sdk
        .register_service(SERVICE_ID, None, ServiceKind::BaseGateway)
        .await
        .unwrap();
    let credential = issue_binding(
        &host_context,
        &root_signer,
        "binding-1",
        ISSUER_MAIL,
        "issuer",
        Some("mail"),
        1,
        &operator,
    )
    .await;
    let error = missing_sdk
        .register_service_role_binding(&credential)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ChainOwnerError::DidWebResolution(_)),
        "{error:?}"
    );
    assert!(
        missing_sdk
            .service_identity(SERVICE_ID)
            .await
            .unwrap()
            .role_bindings
            .is_empty()
    );

    let credential = issue_binding(
        &host_context,
        &root_signer,
        "binding-1",
        ISSUER_MAIL,
        "issuer",
        Some("mail"),
        1,
        &operator,
    )
    .await;
    let registered = sdk
        .register_service_role_binding(&credential)
        .await
        .unwrap();
    assert_eq!(registered.verification_method, ISSUER_MAIL);
    assert_eq!(registered.role, ServiceRole::Issuer);
    assert_eq!(registered.scope.as_deref(), Some("mail"));
    assert_eq!(registered.state, ServiceRoleBindingState::Active);

    let identity = sdk.service_identity(SERVICE_ID).await.unwrap();
    assert_eq!(identity.role_bindings.len(), 1);
    assert_eq!(identity.role_bindings[0].verification_method, ISSUER_MAIL);

    // Key rotation overlap: a second active binding for the same role/scope with a new method.
    let rotated = issue_binding(
        &host_context,
        &root_signer,
        "binding-2",
        ISSUER_MAIL_2,
        "issuer",
        Some("mail"),
        1,
        &operator,
    )
    .await;
    sdk.register_service_role_binding(&rotated).await.unwrap();
    let identity = sdk.service_identity(SERVICE_ID).await.unwrap();
    assert_eq!(
        identity
            .role_bindings
            .iter()
            .filter(|binding| binding.role == ServiceRole::Issuer
                && binding.scope.as_deref() == Some("mail")
                && binding.state == ServiceRoleBindingState::Active)
            .count(),
        2
    );

    // Re-registering the same method while it is active is rejected.
    let duplicate_method = issue_binding(
        &host_context,
        &root_signer,
        "binding-3",
        ISSUER_MAIL,
        "issuer",
        Some("mail"),
        2,
        &operator,
    )
    .await;
    assert!(
        sdk.register_service_role_binding(&duplicate_method)
            .await
            .is_err()
    );

    // Replay of a consumed binding id is rejected.
    let replay = sdk
        .register_service_role_binding(&credential)
        .await
        .unwrap_err();
    assert!(matches!(replay, ChainOwnerError::BindingIdReplay));

    // Revoke the first method; the rotated method stays active.
    sdk.revoke_service_role_binding(SERVICE_ID, ISSUER_MAIL)
        .await
        .unwrap();
    let identity = sdk.service_identity(SERVICE_ID).await.unwrap();
    assert_eq!(
        identity
            .role_bindings
            .iter()
            .find(|binding| binding.verification_method == ISSUER_MAIL)
            .unwrap()
            .state,
        ServiceRoleBindingState::Revoked
    );
    assert_eq!(
        identity
            .role_bindings
            .iter()
            .find(|binding| binding.verification_method == ISSUER_MAIL_2)
            .unwrap()
            .state,
        ServiceRoleBindingState::Active
    );

    // Service role bindings are scope-less and live in authentication.
    let service_binding = issue_binding(
        &host_context,
        &root_signer,
        "binding-service",
        SERVICE_METHOD,
        "service",
        None,
        1,
        &operator,
    )
    .await;
    sdk.register_service_role_binding(&service_binding)
        .await
        .unwrap();

    let unsupported = sdk
        .offer_service_host_binding(
            SERVICE_ID,
            "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP",
            &format!("blake2b:{}", "1".repeat(64)),
        )
        .await
        .unwrap_err();
    assert!(matches!(unsupported, ChainOwnerError::Unsupported(_)));
    let unsupported_participant = sdk
        .offer_participant_host_binding(
            1,
            "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP",
            &format!("blake2b:{}", "1".repeat(64)),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        unsupported_participant,
        ChainOwnerError::Unsupported(_)
    ));
}
