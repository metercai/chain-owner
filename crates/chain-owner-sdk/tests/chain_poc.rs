//! Chain-mode POC: identity/keys/health gate; governance writes Unsupported.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use chain_owner_sdk::{
    AnchorType, ChainOwnerConfig, ChainOwnerError, ChainRole, OwnerIdentity,
    build_chain_mode_chain_owner_sdk_with_vault,
};
use keyvault_core::{KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore};

const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

#[tokio::test]
async fn chain_poc_has_identity_but_writes_are_unsupported() {
    let vault = Arc::new(MemoryKeystore::new());
    let chain = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let did = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let mut config = ChainOwnerConfig::default();
    config.mode = chain_sdk::config::ChainSdkMode::Chain;
    config.owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: ALICE.into(),
    };
    config.key_vault.scheme = "memory-keystore".into();
    config.key_vault.keys.operator = chain.0;
    config.key_vault.keys.participant_did = did.0;
    config.chain_endpoint = "ws://127.0.0.1:9".into();
    config.did_vc_storage_path = std::env::temp_dir().join("chain-owner-chain-poc-vc");

    let sdk = build_chain_mode_chain_owner_sdk_with_vault(&config, vault).unwrap();
    assert_eq!(sdk.owner_participant_id(), 0);
    assert_eq!(sdk.owner_controller_did(), config.owner.controller_did);
    assert!(matches!(
        sdk.next_participant_id().await,
        Err(ChainOwnerError::Unsupported(_))
    ));
    assert!(matches!(
        sdk.register_participant(
            "did:web:issuer.example.com",
            ALICE,
            ChainRole::Issuer,
            vec![],
            vec![],
            &[],
        )
        .await,
        Err(ChainOwnerError::Unsupported(_))
    ));
    assert!(matches!(
        sdk.register_anchor_type(AnchorType::IssuedVc).await,
        Err(ChainOwnerError::Unsupported(_))
    ));
    // Owner did:web assertions still work (keys are local).
    let signature = sdk
        .sign_owner_assertion(
            b"chain-poc",
            chain_sdk::AssertionPurpose::ParticipantRegistration,
        )
        .await
        .unwrap();
    assert_eq!(signature.0.len(), 64);
}
