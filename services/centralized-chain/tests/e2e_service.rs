//! End-to-end: real HTTP service + ChainOwnerSdk Centralized + ChainSdk client.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use centralized_chain_service::{AppState, ServiceConfig, router};
use chain_owner_sdk::config::ChainOwnerConfig;
use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_owner_sdk::governance::{
    controller_did_rotation_signing_input, operator_rotation_signing_input,
    registration_signing_input,
};
use chain_owner_sdk::{
    AnchorType, BusinessType, ChainOwnerError, ChainRole, OwnerIdentity,
    build_centralized_chain_owner_sdk_with_vault,
};
use chain_sdk::AnchorCreateOptions;
use chain_sdk::keyvault_core::{
    KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    signing_input::delegation_authorization_v1,
};
use futures_util::StreamExt;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const VC_HASH: &str = "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Default)]
struct TestDidWebResolver {
    signers: RwLock<HashMap<String, Vec<String>>>,
}

impl TestDidWebResolver {
    fn insert(&self, controller_did: &str, signer_did: &str) {
        self.signers
            .write()
            .unwrap()
            .insert(controller_did.to_string(), vec![signer_did.to_string()]);
    }
}

#[async_trait::async_trait]
impl ControllerDidResolver for TestDidWebResolver {
    async fn resolve_document(
        &self,
        controller_did: &str,
    ) -> Result<chain_sdk::DidDocument, ChainOwnerError> {
        let signers = self
            .signers
            .read()
            .unwrap()
            .get(controller_did)
            .cloned()
            .ok_or_else(|| {
                ChainOwnerError::DidWebResolution("not found in test resolver".into())
            })?;
        let mut document = chain_sdk::DidDocument {
            id: controller_did.to_string(),
            verification_methods: Vec::new(),
            authentication: Vec::new(),
            assertion_method: Vec::new(),
        };
        for (index, signer) in signers.iter().enumerate() {
            let public = chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(signer)
                .map_err(|error| ChainOwnerError::DidWebResolution(error.to_string()))?;
            let id = format!("{controller_did}#key-{index}");
            document
                .verification_methods
                .push(chain_sdk::VerificationMethod {
                    id: id.clone(),
                    controller: controller_did.to_string(),
                    public_key_bytes: public.to_vec(),
                });
            document.authentication.push(id);
        }
        Ok(document)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "chain-owner-e2e-{name}-{}-{}",
        std::process::id(),
        now_unix()
    ))
}

async fn ed_identity(vault: &MemoryKeystore) -> (chain_sdk::keyvault_core::KeyId, String) {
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

#[tokio::test]
async fn full_centralized_governance_and_anchor_flow() {
    // Owner keys.
    let owner_vault = Arc::new(MemoryKeystore::new());
    let owner_chain = owner_vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let owner_did_key = owner_vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let owner_operator = owner_chain
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let owner_did = "did:web:identity.example.com:chain-owner";

    // Service config rooted at the generated operator.
    let mut service_config = ServiceConfig::default();
    service_config.service.listen = "127.0.0.1:0".into();
    service_config.service.root_controller = owner_operator.clone();
    service_config.storage.url = "sqlite://:memory:".into();
    service_config.genesis.root_controller = owner_operator.clone();
    service_config.genesis.mode = "if-empty".into();
    service_config.genesis.participants = vec![centralized_chain_service::GenesisParticipant {
        participant_id: 0,
        controller_did: owner_did.into(),
        operator: owner_operator.clone(),
        chain_role: ChainRole::ChainOwner,
        business_types: vec![BusinessType::ChainOwner],
        authorized_domains: vec!["example.com".into()],
        active: true,
    }];
    service_config.admin_token = Some("test-admin".into());
    service_config.attestation.seed_hex = "22".repeat(32);
    let service_signer =
        chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
    let service_signer_did = chain_sdk::keyvault_core::crypto::encode_did_key(
        &service_signer.verifying_key().to_bytes(),
    );
    let resolver = Arc::new(TestDidWebResolver::default());
    let state = AppState::new_with_controller_resolver(service_config, resolver.clone()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let (mut events, _) = tokio_tungstenite::connect_async(format!("ws://{address}/events"))
        .await
        .unwrap();

    // ChainOwnerSdk Centralized against the live service.
    let mut owner_config = ChainOwnerConfig::default();
    owner_config.mode = chain_sdk::config::ChainSdkMode::Centralized;
    owner_config.owner = OwnerIdentity {
        participant_id: 0,
        controller_did: owner_did.into(),
        operator: owner_operator.clone(),
    };
    owner_config.key_vault.scheme = "memory-keystore".into();
    owner_config.key_vault.keys.operator = owner_chain.0.clone();
    owner_config.key_vault.keys.participant_did = owner_did_key.0.clone();
    owner_config.centralized_endpoint = format!("http://{address}");
    owner_config.did_vc_storage_path = temp_dir("owner-vc");
    let owner = build_centralized_chain_owner_sdk_with_vault(&owner_config, owner_vault.clone())
        .await
        .unwrap();

    owner
        .register_anchor_type(AnchorType::IssuedVc)
        .await
        .unwrap();
    owner
        .register_anchor_type(AnchorType::EmailBinding)
        .await
        .unwrap();

    // Ordinary anchor through chain-sdk.
    let anchor_id = owner
        .chain_sdk()
        .create_anchor_with_options(
            AnchorType::IssuedVc,
            "blake2b:deadbeef",
            0,
            AnchorCreateOptions {
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();
    let anchor = owner.chain_sdk().get_anchor(&anchor_id).await.unwrap();
    assert_eq!(anchor.submitter_id, 0);
    assert_eq!(anchor.issuer_did, owner_did);

    let attested = owner
        .chain_sdk()
        .get_anchor_attested(&anchor_id, "bm9uY2U")
        .await
        .unwrap();
    assert_eq!(attested.proof.nonce, "bm9uY2U");
    assert!(!attested.proof.signature.is_empty());
    assert!(attested.anchor_json.contains(&anchor_id));

    let frame = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let message = events.next().await.unwrap().unwrap();
            if let Message::Text(text) = message {
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                if value["event_name"] == "AnchorCreated" {
                    return value;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(frame["event"], "AnchorCreated");

    // Finite anchor: renew then revoke; permanent anchor cannot renew.
    let finite_id = owner
        .chain_sdk()
        .create_anchor_with_options(
            AnchorType::IssuedVc,
            "blake2b:finite",
            now_unix() + 3_600,
            AnchorCreateOptions {
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();
    assert!(
        owner
            .chain_sdk()
            .renew_anchor(&finite_id, now_unix() + 7_200)
            .await
            .is_err(),
        "anchor renewal is permanently retired"
    );
    owner.chain_sdk().revoke_anchor(&finite_id).await.unwrap();
    assert!(
        owner
            .chain_sdk()
            .get_anchor(&finite_id)
            .await
            .unwrap()
            .revoked
    );

    let permanent_id = owner
        .chain_sdk()
        .create_anchor_with_options(
            AnchorType::IssuedVc,
            "blake2b:permanent",
            0,
            AnchorCreateOptions {
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();
    let renew_error = owner
        .chain_sdk()
        .renew_anchor(&permanent_id, now_unix() + 3_600)
        .await
        .unwrap_err();
    assert!(matches!(
        renew_error,
        chain_sdk::ChainSdkError::NetworkError(_)
    ));

    // Register participant 1.
    let participant_vault = MemoryKeystore::new();
    let (participant_key, participant_did) = ed_identity(&participant_vault).await;
    resolver.insert("did:web:issuer.example.com", &participant_did);
    let participant_chain = participant_vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let participant_operator = participant_chain
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let challenge = owner
        .prepare_registration(
            "did:web:issuer.example.com",
            &participant_operator,
            ChainRole::Issuer,
            vec![BusinessType::EmailBinding],
            vec!["mail.example.com".into()],
        )
        .await
        .unwrap();
    let fields = chain_owner_sdk::RegistrationFields {
        participant_id: challenge.participant_id,
        controller_did: "did:web:issuer.example.com".into(),
        operator: participant_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: challenge.business_types.clone(),
        authorized_domains: challenge.authorized_domains.clone(),
    };
    let signature = participant_vault
        .sign_checked(
            &participant_key,
            &registration_signing_input(&fields).unwrap(),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let proof = chain_owner_sdk::proof::build_registration_proof(
        &fields,
        &participant_did,
        now_unix(),
        signature,
        None,
    )
    .unwrap();
    let participant_id = owner
        .register_participant(
            &fields.controller_did,
            &participant_operator,
            fields.chain_role,
            fields.business_types.clone(),
            fields.authorized_domains.clone(),
            &proof,
        )
        .await
        .unwrap();
    assert_eq!(participant_id, 1);
    assert_eq!(
        owner
            .chain_sdk()
            .get_participant_by_did("did:web:issuer.example.com")
            .await
            .unwrap()
            .unwrap()
            .participant_id,
        1
    );

    // A did:web proof signer must be an authorized authentication key of the
    // target document, not merely any did:key.
    let bad_operator_vault = MemoryKeystore::new();
    let bad_operator_key = bad_operator_vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let bad_operator = bad_operator_key
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let bad_controller_did = "did:web:bad.example.com";
    let bad_challenge = owner
        .prepare_registration(
            bad_controller_did,
            &bad_operator,
            ChainRole::Issuer,
            vec![BusinessType::EmailBinding],
            vec!["mail.example.com".into()],
        )
        .await
        .unwrap();
    let bad_fields = chain_owner_sdk::RegistrationFields {
        participant_id: bad_challenge.participant_id,
        controller_did: bad_controller_did.into(),
        operator: bad_operator.clone(),
        chain_role: ChainRole::Issuer,
        business_types: bad_challenge.business_types.clone(),
        authorized_domains: bad_challenge.authorized_domains.clone(),
    };
    let bad_signature = participant_vault
        .sign_checked(
            &participant_key,
            &registration_signing_input(&bad_fields).unwrap(),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let bad_proof = chain_owner_sdk::proof::build_registration_proof(
        &bad_fields,
        &participant_did,
        now_unix(),
        bad_signature,
        None,
    )
    .unwrap();
    let (_, unrelated_signer) = ed_identity(&MemoryKeystore::new()).await;
    resolver.insert(bad_controller_did, &unrelated_signer);
    let error = owner
        .register_participant(
            bad_controller_did,
            &bad_operator,
            ChainRole::Issuer,
            bad_fields.business_types.clone(),
            bad_fields.authorized_domains.clone(),
            &bad_proof,
        )
        .await
        .unwrap_err();
    match error {
        ChainOwnerError::InvalidDidSignature(_) => {}
        other => panic!("unexpected did:web binding error: {other:?}"),
    }

    // Operator rotation.
    let new_operator_vault = MemoryKeystore::new();
    let new_operator_key = new_operator_vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await
        .unwrap();
    let new_operator = new_operator_key
        .0
        .strip_prefix("chain-account/")
        .unwrap()
        .to_string();
    let timestamp = now_unix();
    let signature = new_operator_vault
        .sign_checked(
            &new_operator_key,
            &operator_rotation_signing_input(1, &new_operator, timestamp),
            KeyNamespace::ChainAccount,
            KeyAlgorithm::Sr25519,
        )
        .await
        .unwrap()
        .0;
    let proof = chain_owner_sdk::proof::build_operator_rotation_proof(
        1,
        &new_operator,
        timestamp,
        signature,
    )
    .unwrap();
    owner
        .update_operator(1, &new_operator, &proof)
        .await
        .unwrap();
    assert_eq!(
        owner.chain_sdk().get_participant(1).await.unwrap().operator,
        new_operator
    );

    // Force controller DID rotation.
    let new_did_vault = MemoryKeystore::new();
    let (new_did_key, new_did) = ed_identity(&new_did_vault).await;
    let new_controller_did = "did:web:new.example.com";
    resolver.insert(new_controller_did, &new_did);
    let timestamp = now_unix();
    let signature = new_did_vault
        .sign_checked(
            &new_did_key,
            &controller_did_rotation_signing_input(1, new_controller_did, timestamp),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let proof = chain_owner_sdk::proof::build_controller_did_proof(
        1,
        new_controller_did,
        &new_did,
        timestamp,
        signature,
    )
    .unwrap();
    owner
        .force_update_controller_did(1, new_controller_did, &proof)
        .await
        .unwrap();
    assert_eq!(
        owner
            .chain_sdk()
            .get_participant(1)
            .await
            .unwrap()
            .controller_did,
        new_controller_did
    );

    // Delegated anchor from user A (did:key).
    let user_vault = MemoryKeystore::new();
    let (user_key, user_did) = ed_identity(&user_vault).await;
    let timestamp = now_unix();
    let signature = user_vault
        .sign_checked(
            &user_key,
            &delegation_authorization_v1(VC_HASH, owner_did, &owner_operator, timestamp),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let authorization = chain_owner_sdk::chain_sdk::did_sdk::DelegationAuthorization {
        version: chain_owner_sdk::chain_sdk::did_sdk::DelegationAuthorization::VERSION,
        vc_hash: VC_HASH.into(),
        delegate_did: owner_did.into(),
        delegate_operator: owner_operator.clone(),
        timestamp,
        signer_did: user_did.clone(),
        signature,
    };
    let delegated_id = owner
        .submit_delegated_anchor(
            &user_did,
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
            &authorization.to_bytes().unwrap(),
            0,
        )
        .await
        .unwrap();
    let delegated = owner.chain_sdk().get_anchor(&delegated_id).await.unwrap();
    assert_eq!(delegated.submitter_id, 0);
    assert_eq!(delegated.issuer_did, user_did);
    assert_eq!(delegated.delegated_by_did.as_deref(), Some(owner_did));

    // Audit + snapshot.
    let client = reqwest::Client::new();
    let audit: serde_json::Value = client
        .get(format!("http://{address}/audit-log?limit=100"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(audit["entries"].as_array().unwrap().len() >= 4);
    assert!(audit["head"].as_str().unwrap().starts_with("sha256:"));

    let snapshot: serde_json::Value = client
        .post(format!("http://{address}/snapshot"))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snapshot["manifest"]["version"], "chain-owner-snapshot/4");
    assert_eq!(snapshot["signer"], service_signer_did);
    assert!(snapshot["state"]["anchors"].as_object().unwrap().len() >= 2);

    // Restore removes an anchor created after the snapshot and appends a restore audit.
    let after_snapshot = owner
        .chain_sdk()
        .create_anchor_with_options(
            AnchorType::IssuedVc,
            "blake2b:after-snapshot",
            0,
            AnchorCreateOptions {
                subject: None,
                public_payload: None,
                service_id: None,
                idempotency_key: None,
                profile: None,
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        )
        .await
        .unwrap();
    let restore = client
        .post(format!("http://{address}/restore"))
        .bearer_auth("test-admin")
        .json(&snapshot)
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status(), reqwest::StatusCode::CONFLICT);
    let error: serde_json::Value = restore.json().await.unwrap();
    assert_eq!(error["code"], "ANCHOR_AUTHORITY_REGRESSION");
    // The permanent anchor created after the snapshot cannot be rolled back.
    assert!(owner.chain_sdk().get_anchor(&after_snapshot).await.is_ok());
    let current_snapshot: serde_json::Value = client
        .post(format!("http://{address}/snapshot"))
        .bearer_auth("test-admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let accepted_restore = client
        .post(format!("http://{address}/restore"))
        .bearer_auth("test-admin")
        .json(&current_snapshot)
        .send()
        .await
        .unwrap();
    assert!(accepted_restore.status().is_success());

    let audit_after: serde_json::Value = client
        .get(format!("http://{address}/audit-log?limit=200"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        audit_after["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["operation"] == "restore")
    );

    let metrics = client
        .get(format!("http://{address}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("chain_owner_anchors_total"));

    let genesis: serde_json::Value = client
        .get(format!("http://{address}/genesis"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(genesis["next_participant_id"], 2);
    assert!(!genesis["participants"].as_array().unwrap().is_empty());
}
