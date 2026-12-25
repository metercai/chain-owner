//! End-to-end Mock governance tests: owner bootstrap, registration, rotation,
//! delegated anchoring and policy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_owner_sdk::{
    AnchorType, BusinessType, ChainOwnerConfig, ChainOwnerError, ChainRole, IssuerPolicy,
    OwnerIdentity, RegistrationFields, build_mock_chain_owner_sdk_with_state,
    build_mock_chain_owner_sdk_with_state_and_controller_resolver,
    governance::{
        delegated_anchor_payload_hash, normalize_registration_fields,
        operator_rotation_signing_input, registration_signing_input,
    },
    proof::{build_controller_did_proof, build_operator_rotation_proof, build_registration_proof},
};
use chain_sdk::did_sdk::DelegationAuthorization;
use chain_sdk::keyvault_core::{
    KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    signing_input::{controller_did_rotation_v1, delegation_authorization_v1},
};
use chain_sdk::{DidDocument, MockState, VerificationMethod};

const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const VC_HASH: &str = "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_vc_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "chain-owner-mock-vc-{}-{}",
        std::process::id(),
        now_unix()
    ))
}

async fn owner_keys() -> (Arc<MemoryKeystore>, KeyId, KeyId) {
    let vault = Arc::new(MemoryKeystore::new());
    let chain = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    (vault, chain, did)
}

fn config(vault: &MemoryKeystore, chain: &KeyId, did: &KeyId) -> ChainOwnerConfig {
    let mut config = ChainOwnerConfig::default();
    config.mode = chain_sdk::config::ChainSdkMode::Mock;
    config.owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: ALICE.into(),
    };
    config.key_vault.scheme = "memory-keystore".into();
    config.key_vault.keys.operator = chain.0.clone();
    config.key_vault.keys.participant_did = did.0.clone();
    config.did_vc_storage_path = temp_vc_path();
    config.policy = IssuerPolicy::default();
    let _ = vault;
    config
}

async fn ed_identity(vault: &MemoryKeystore) -> (KeyId, String) {
    let key = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let public = vault.public_key(&key).await.unwrap();
    let PublicKey::Ed25519(bytes) = public else {
        panic!("expected ed25519");
    };
    (
        key,
        chain_sdk::keyvault_core::crypto::encode_did_key(&bytes),
    )
}

async fn sr_identity(vault: &MemoryKeystore) -> (KeyId, String) {
    let key = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let ss58 = key.0.strip_prefix("chain-account/").unwrap().to_string();
    (key, ss58)
}

async fn sign_ed(vault: &MemoryKeystore, key: &KeyId, payload: &[u8]) -> Vec<u8> {
    vault
        .sign_checked(
            key,
            payload,
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0
}

#[derive(Default)]
struct TestControllerResolver {
    allowed: Mutex<BTreeMap<String, Vec<String>>>,
}

impl TestControllerResolver {
    fn allow(&self, controller_did: &str, signer_did: &str) {
        self.allowed
            .lock()
            .unwrap()
            .entry(controller_did.to_string())
            .or_default()
            .push(signer_did.to_string());
    }
}

#[async_trait]
impl ControllerDidResolver for TestControllerResolver {
    async fn resolve_document(&self, controller_did: &str) -> Result<DidDocument, ChainOwnerError> {
        let signers = self
            .allowed
            .lock()
            .unwrap()
            .get(controller_did)
            .cloned()
            .unwrap_or_default();
        let mut document = DidDocument {
            id: controller_did.to_string(),
            verification_methods: Vec::new(),
            authentication: Vec::new(),
            assertion_method: Vec::new(),
        };
        for (index, signer) in signers.iter().enumerate() {
            let public = chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(signer)
                .map_err(|error| ChainOwnerError::DidWebResolution(error.to_string()))?;
            let id = format!("{controller_did}#key-{index}");
            document.verification_methods.push(VerificationMethod {
                id: id.clone(),
                controller: controller_did.to_string(),
                public_key_bytes: public.to_vec(),
            });
            document.authentication.push(id);
        }
        Ok(document)
    }
}

async fn sign_sr(vault: &MemoryKeystore, key: &KeyId, payload: &[u8]) -> Vec<u8> {
    vault
        .sign_checked(
            key,
            payload,
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn owner_is_seeded_and_identity_exposed() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();
    assert_eq!(sdk.owner_participant_id(), 0);
    assert_eq!(sdk.owner_operator(), ALICE);
    assert_eq!(sdk.next_participant_id().await.unwrap(), 1);
    let owner = sdk.chain_sdk().get_participant(0).await.unwrap();
    assert_eq!(owner.chain_role, ChainRole::ChainOwner);
    assert!(owner.active);
}

#[tokio::test]
async fn registration_and_duplicate_rejection() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let resolver = Arc::new(TestControllerResolver::default());
    let sdk = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault.clone(),
        MockState::default(),
        resolver.clone(),
    )
    .unwrap();

    let participant = MemoryKeystore::new();
    let (participant_key, participant_did) = ed_identity(&participant).await;
    let (_, participant_operator) = sr_identity(&participant).await;
    let participant_config_did = "did:web:issuer.example.com";
    resolver.allow(participant_config_did, &participant_did);

    let challenge = sdk
        .prepare_registration(
            participant_config_did,
            &participant_operator,
            ChainRole::Issuer,
            vec![BusinessType::EmailBinding, BusinessType::DomainControl],
            vec!["mail.example.com".into()],
        )
        .await
        .unwrap();
    let fields = RegistrationFields {
        participant_id: challenge.participant_id,
        controller_did: participant_config_did.into(),
        operator: participant_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: challenge.business_types.clone(),
        authorized_domains: challenge.authorized_domains.clone(),
    };
    let signature = sign_ed(
        &participant,
        &participant_key,
        &registration_signing_input(&fields).unwrap(),
    )
    .await;
    let proof = build_registration_proof(
        &normalize_registration_fields(&fields),
        &participant_did,
        now_unix(),
        signature,
        None,
    )
    .unwrap();

    let id = sdk
        .register_participant(
            participant_config_did,
            &participant_operator,
            ChainRole::Issuer,
            challenge.business_types.clone(),
            challenge.authorized_domains.clone(),
            &proof,
        )
        .await
        .unwrap();
    assert_eq!(id, 1);

    let record = sdk.chain_sdk().get_participant(1).await.unwrap();
    assert_eq!(record.controller_did, participant_config_did);
    assert_eq!(record.operator, participant_operator);
    assert_eq!(
        sdk.chain_sdk()
            .get_participant_by_did(participant_config_did)
            .await
            .unwrap()
            .unwrap()
            .participant_id,
        1
    );

    let duplicate = sdk
        .register_participant(
            participant_config_did,
            &participant_operator,
            ChainRole::Issuer,
            vec![],
            vec![],
            &proof,
        )
        .await;
    assert!(duplicate.is_err());
}

#[tokio::test]
async fn did_web_controller_requires_authorized_resolver() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let no_resolver =
        build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
            .unwrap();

    let participant = MemoryKeystore::new();
    let (participant_key, participant_did) = ed_identity(&participant).await;
    let (_, participant_operator) = sr_identity(&participant).await;
    let fields = RegistrationFields {
        participant_id: 1,
        controller_did: "did:web:issuer.example.com".into(),
        operator: participant_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: vec![],
        authorized_domains: vec![],
    };
    let signature = sign_ed(
        &participant,
        &participant_key,
        &registration_signing_input(&fields).unwrap(),
    )
    .await;
    let proof =
        build_registration_proof(&fields, &participant_did, now_unix(), signature, None).unwrap();

    let result = no_resolver
        .register_participant(
            &fields.controller_did,
            &fields.operator,
            fields.chain_role,
            fields.business_types.clone(),
            fields.authorized_domains.clone(),
            &proof,
        )
        .await;
    assert!(matches!(result, Err(ChainOwnerError::DidWebResolution(_))));

    let resolver = Arc::new(TestControllerResolver::default());
    let mismatch = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault,
        MockState::default(),
        resolver,
    )
    .unwrap();
    let result = mismatch
        .register_participant(
            &fields.controller_did,
            &fields.operator,
            fields.chain_role,
            fields.business_types,
            fields.authorized_domains,
            &proof,
        )
        .await;
    assert!(matches!(
        result,
        Err(ChainOwnerError::InvalidDidSignature(_))
    ));
}

#[tokio::test]
async fn operator_and_controller_rotation() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let resolver = Arc::new(TestControllerResolver::default());
    let sdk = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault.clone(),
        MockState::default(),
        resolver.clone(),
    )
    .unwrap();

    // Register participant 1.
    let participant = MemoryKeystore::new();
    let (participant_key, participant_did) = ed_identity(&participant).await;
    let (_, participant_operator) = sr_identity(&participant).await;
    resolver.allow("did:web:issuer.example.com", &participant_did);
    let fields = RegistrationFields {
        participant_id: 1,
        controller_did: "did:web:issuer.example.com".into(),
        operator: participant_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: vec![BusinessType::EmailBinding],
        authorized_domains: vec!["mail.example.com".into()],
    };
    let signature = sign_ed(
        &participant,
        &participant_key,
        &registration_signing_input(&fields).unwrap(),
    )
    .await;
    let proof =
        build_registration_proof(&fields, &participant_did, now_unix(), signature, None).unwrap();
    sdk.register_participant(
        &fields.controller_did,
        &fields.operator,
        fields.chain_role,
        fields.business_types.clone(),
        fields.authorized_domains.clone(),
        &proof,
    )
    .await
    .unwrap();

    // Operator rotation: new operator signs.
    let new_operator_vault = MemoryKeystore::new();
    let (new_operator_key, new_operator) = sr_identity(&new_operator_vault).await;
    let signature = sign_sr(
        &new_operator_vault,
        &new_operator_key,
        &operator_rotation_signing_input(1, &new_operator, now_unix()),
    )
    .await;
    let proof = build_operator_rotation_proof(1, &new_operator, now_unix(), signature).unwrap();
    sdk.update_operator(1, &new_operator, &proof).await.unwrap();
    let record = sdk.chain_sdk().get_participant(1).await.unwrap();
    assert_eq!(record.operator, new_operator);

    // Controller DID rotation: new DID signs.
    let new_did_vault = MemoryKeystore::new();
    let (new_did_key, new_did) = ed_identity(&new_did_vault).await;
    let new_controller_did = "did:web:new.example.com";
    resolver.allow(new_controller_did, &new_did);
    let signature = sign_ed(
        &new_did_vault,
        &new_did_key,
        &controller_did_rotation_v1(1, new_controller_did, now_unix()),
    )
    .await;
    let proof =
        build_controller_did_proof(1, new_controller_did, &new_did, now_unix(), signature).unwrap();
    sdk.force_update_controller_did(1, new_controller_did, &proof)
        .await
        .unwrap();
    let record = sdk.chain_sdk().get_participant(1).await.unwrap();
    assert_eq!(record.controller_did, new_controller_did);
    assert!(matches!(
        sdk.force_update_controller_did(1, new_controller_did, &proof)
            .await,
        Err(ChainOwnerError::ProofReplay)
    ));
}

#[tokio::test]
async fn root_updates_authorized_domains() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();

    sdk.update_authorized_domains(0, vec!["example.com".into()])
        .await
        .unwrap();
    assert_eq!(
        sdk.chain_sdk()
            .get_participant(0)
            .await
            .unwrap()
            .authorized_domains,
        vec!["example.com"]
    );
    assert!(sdk.update_authorized_domains(999, vec![]).await.is_err());
}

#[tokio::test]
async fn delegated_anchor_fields_and_policy() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();
    sdk.register_anchor_type(AnchorType::IssuedVc)
        .await
        .unwrap();

    let user_vault = MemoryKeystore::new();
    let (user_key, user_did) = ed_identity(&user_vault).await;
    let signature = sign_ed(
        &user_vault,
        &user_key,
        &delegation_authorization_v1(VC_HASH, &config.owner.controller_did, ALICE, now_unix()),
    )
    .await;
    let authorization = DelegationAuthorization {
        version: DelegationAuthorization::VERSION,
        vc_hash: VC_HASH.into(),
        delegate_did: config.owner.controller_did.clone(),
        delegate_operator: ALICE.into(),
        timestamp: now_unix(),
        signer_did: user_did.clone(),
        signature,
    };
    let bytes = authorization.to_bytes().unwrap();
    let anchor_id = sdk
        .submit_delegated_anchor(
            &user_did,
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
            &bytes,
            0,
        )
        .await
        .unwrap();
    let anchor = sdk.chain_sdk().get_anchor(&anchor_id).await.unwrap();
    assert_eq!(anchor.submitter_id, 0);
    assert_eq!(anchor.issuer_did, user_did);
    assert_eq!(
        anchor.delegated_by_did.as_deref(),
        Some(config.owner.controller_did.as_str())
    );
    assert_eq!(
        anchor.payload_hash,
        delegated_anchor_payload_hash(&user_did, "did:key:z6MkSubject", "EmailBindingVC", VC_HASH)
            .unwrap()
    );
}

#[tokio::test]
async fn delegated_anchor_rejected_without_registered_type() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();
    let user_vault = MemoryKeystore::new();
    let (user_key, user_did) = ed_identity(&user_vault).await;
    let signature = sign_ed(
        &user_vault,
        &user_key,
        &delegation_authorization_v1(VC_HASH, &config.owner.controller_did, ALICE, now_unix()),
    )
    .await;
    let authorization = DelegationAuthorization {
        version: DelegationAuthorization::VERSION,
        vc_hash: VC_HASH.into(),
        delegate_did: config.owner.controller_did.clone(),
        delegate_operator: ALICE.into(),
        timestamp: now_unix(),
        signer_did: user_did.clone(),
        signature,
    };
    let result = sdk
        .submit_delegated_anchor(
            &user_did,
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
            &authorization.to_bytes().unwrap(),
            0,
        )
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn deactivate_and_owner_assertion() {
    let (vault, chain, did) = owner_keys().await;
    let config = config(&vault, &chain, &did);
    let resolver = Arc::new(TestControllerResolver::default());
    let sdk = build_mock_chain_owner_sdk_with_state_and_controller_resolver(
        &config,
        vault.clone(),
        MockState::default(),
        resolver.clone(),
    )
    .unwrap();

    let participant = MemoryKeystore::new();
    let (participant_key, participant_did) = ed_identity(&participant).await;
    let (_, participant_operator) = sr_identity(&participant).await;
    resolver.allow("did:web:issuer.example.com", &participant_did);
    let fields = RegistrationFields {
        participant_id: 1,
        controller_did: "did:web:issuer.example.com".into(),
        operator: participant_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: vec![],
        authorized_domains: vec![],
    };
    let signature = sign_ed(
        &participant,
        &participant_key,
        &registration_signing_input(&fields).unwrap(),
    )
    .await;
    let proof =
        build_registration_proof(&fields, &participant_did, now_unix(), signature, None).unwrap();
    sdk.register_participant(
        &fields.controller_did,
        &fields.operator,
        fields.chain_role,
        fields.business_types,
        fields.authorized_domains,
        &proof,
    )
    .await
    .unwrap();
    sdk.deactivate_participant(1).await.unwrap();
    assert!(!sdk.chain_sdk().get_participant(1).await.unwrap().active);
    assert!(sdk.deactivate_participant(0).await.is_err());

    let assertion = sdk
        .sign_owner_assertion(
            b"governance",
            chain_sdk::AssertionPurpose::ParticipantRegistration,
        )
        .await
        .unwrap();
    assert_eq!(assertion.0.len(), 64);
}

#[tokio::test]
async fn delegated_anchor_policy_denies_unlisted_vc_type() {
    let (vault, chain, did) = owner_keys().await;
    let mut config = config(&vault, &chain, &did);
    config.policy = IssuerPolicy {
        allow_all_issuers: false,
        allowed_vc_types: vec!["AllowedVC".into()],
    };
    let sdk = build_mock_chain_owner_sdk_with_state(&config, vault.clone(), MockState::default())
        .unwrap();
    sdk.register_anchor_type(AnchorType::IssuedVc)
        .await
        .unwrap();

    let user_vault = MemoryKeystore::new();
    let (user_key, user_did) = ed_identity(&user_vault).await;
    let timestamp = now_unix();
    let signature = sign_ed(
        &user_vault,
        &user_key,
        &delegation_authorization_v1(VC_HASH, &config.owner.controller_did, ALICE, timestamp),
    )
    .await;
    let authorization = DelegationAuthorization {
        version: DelegationAuthorization::VERSION,
        vc_hash: VC_HASH.into(),
        delegate_did: config.owner.controller_did.clone(),
        delegate_operator: ALICE.into(),
        timestamp,
        signer_did: user_did.clone(),
        signature,
    };
    let result = sdk
        .submit_delegated_anchor(
            &user_did,
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
            &authorization.to_bytes().unwrap(),
            0,
        )
        .await;
    assert!(matches!(
        result,
        Err(chain_owner_sdk::ChainOwnerError::IssuerNotAuthorizedForVcType(_))
    ));
}
