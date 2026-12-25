//! Embedded split: GovernanceRules stays pure; AuthorizedEmbedded checks root.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_owner_sdk::governance::controller_did_rotation_signing_input;
use chain_owner_sdk::keyvault_core::crypto::encode_did_key;
use chain_owner_sdk::keyvault_core::{
    KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
};
use chain_owner_sdk::proof::build_controller_did_proof;
use chain_owner_sdk::{
    AnchorRecord, AnchorType, AuthorizedEmbedded, ChainOwnerError, ChainRole, GovernanceActor,
    GovernanceActorProvider, GovernanceRules, GovernanceState, IssuerPolicy, OwnerIdentity,
    ParticipantRecord,
};
use chain_sdk::{DidDocument, VerificationMethod};

const OWNER_OPERATOR: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
const ISSUER_OPERATOR: &str = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";

struct MemoryState {
    inner: Mutex<Inner>,
}

struct Inner {
    participants: BTreeMap<u32, ParticipantRecord>,
    anchor_types: Vec<AnchorType>,
    anchors: Vec<AnchorRecord>,
    next_participant_id: u32,
    consumed_proofs: BTreeSet<String>,
}

impl MemoryState {
    fn new() -> Self {
        let mut participants = BTreeMap::new();
        participants.insert(
            0,
            ParticipantRecord {
                participant_id: 0,
                controller_did: "did:web:identity.example.com:chain-owner".into(),
                operator: OWNER_OPERATOR.into(),
                chain_role: ChainRole::ChainOwner,
                business_types: vec![],
                authorized_domains: vec![],
                active: true,
            },
        );
        participants.insert(
            1,
            ParticipantRecord {
                participant_id: 1,
                controller_did: "did:web:issuer.example.com".into(),
                operator: ISSUER_OPERATOR.into(),
                chain_role: ChainRole::Issuer,
                business_types: vec![],
                authorized_domains: vec![],
                active: true,
            },
        );
        Self {
            inner: Mutex::new(Inner {
                participants,
                anchor_types: vec![],
                anchors: vec![],
                next_participant_id: 2,
                consumed_proofs: BTreeSet::new(),
            }),
        }
    }

    fn has_anchor_type(&self, anchor_type: AnchorType) -> bool {
        self.inner
            .lock()
            .unwrap()
            .anchor_types
            .contains(&anchor_type)
    }
}

#[async_trait]
impl GovernanceState for MemoryState {
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        Ok(self.inner.lock().unwrap().next_participant_id)
    }

    async fn participant(&self, id: u32) -> Result<Option<ParticipantRecord>, ChainOwnerError> {
        Ok(self.inner.lock().unwrap().participants.get(&id).cloned())
    }

    async fn participant_by_operator(
        &self,
        operator: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .participants
            .values()
            .find(|record| record.operator == operator)
            .cloned())
    }

    async fn participant_by_did(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .participants
            .values()
            .find(|record| record.controller_did == did)
            .cloned())
    }

    async fn insert_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError> {
        self.inner
            .lock()
            .unwrap()
            .participants
            .insert(record.participant_id, record);
        Ok(())
    }

    async fn update_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError> {
        self.insert_participant(record).await
    }

    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.anchor_types.contains(&anchor_type) {
            inner.anchor_types.push(anchor_type);
        }
        Ok(())
    }

    async fn insert_anchor(&self, record: AnchorRecord) -> Result<String, ChainOwnerError> {
        let mut inner = self.inner.lock().unwrap();
        inner.anchors.push(record);
        Ok(format!("anchor:{}", inner.anchors.len()))
    }

    async fn consume_proof(&self, proof_hash: &str) -> Result<(), ChainOwnerError> {
        let mut inner = self.inner.lock().unwrap();
        if !inner.consumed_proofs.insert(proof_hash.to_string()) {
            return Err(ChainOwnerError::ProofReplay);
        }
        Ok(())
    }
}

struct StaticResolver {
    controller_did: String,
    signer_did: String,
}

#[async_trait]
impl ControllerDidResolver for StaticResolver {
    async fn resolve_document(&self, controller_did: &str) -> Result<DidDocument, ChainOwnerError> {
        let mut document = DidDocument {
            id: controller_did.to_string(),
            verification_methods: Vec::new(),
            authentication: Vec::new(),
            assertion_method: Vec::new(),
        };
        if controller_did == self.controller_did {
            let public = chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(&self.signer_did)
                .map_err(|error| ChainOwnerError::DidWebResolution(error.to_string()))?;
            let id = format!("{controller_did}#key-0");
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

struct FixedActor(u32);

#[async_trait]
impl GovernanceActorProvider for FixedActor {
    async fn actor(&self) -> Result<GovernanceActor, ChainOwnerError> {
        Ok(GovernanceActor {
            participant_id: self.0,
        })
    }
}

#[tokio::test]
async fn authorized_embedded_enforces_root_while_rules_stay_low_level() {
    let state = Arc::new(MemoryState::new());
    let owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: OWNER_OPERATOR.into(),
    };
    let policy = IssuerPolicy::default();

    let rules = GovernanceRules::new(state.clone(), owner.clone(), policy.clone());
    rules
        .register_anchor_type(AnchorType::EmailBinding)
        .await
        .unwrap();
    assert!(state.has_anchor_type(AnchorType::EmailBinding));

    let root = AuthorizedEmbedded::new(
        state.clone(),
        owner.clone(),
        policy.clone(),
        Arc::new(FixedActor(0)),
    );
    root.register_anchor_type(AnchorType::HostIdentityAnchor)
        .await
        .unwrap();
    assert!(state.has_anchor_type(AnchorType::HostIdentityAnchor));

    let non_root = AuthorizedEmbedded::new(state.clone(), owner, policy, Arc::new(FixedActor(1)));
    assert!(matches!(
        non_root
            .register_anchor_type(AnchorType::DomainControl)
            .await,
        Err(ChainOwnerError::NotChainOwner)
    ));
    assert!(!state.has_anchor_type(AnchorType::DomainControl));
}

#[tokio::test]
async fn authorized_embedded_consumes_governance_proofs_once() {
    let state = Arc::new(MemoryState::new());
    let owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: OWNER_OPERATOR.into(),
    };
    let auth = AuthorizedEmbedded::new(
        state.clone(),
        owner,
        IssuerPolicy::default(),
        Arc::new(FixedActor(0)),
    );
    let signer_vault = MemoryKeystore::new();
    let signer_key = signer_vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(bytes) = signer_vault.public_key(&signer_key).await.unwrap() else {
        panic!("expected ed25519");
    };
    let new_did = encode_did_key(&bytes);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = signer_vault
        .sign_checked(
            &signer_key,
            &controller_did_rotation_signing_input(1, &new_did, timestamp),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let proof = build_controller_did_proof(1, &new_did, &new_did, timestamp, signature).unwrap();

    auth.force_update_controller_did(1, &new_did, &proof)
        .await
        .unwrap();
    assert!(matches!(
        auth.force_update_controller_did(1, &new_did, &proof).await,
        Err(ChainOwnerError::ProofReplay)
    ));
}

#[tokio::test]
async fn embedded_did_web_controller_rotation_requires_a_resolver() {
    let state = Arc::new(MemoryState::new());
    let owner = OwnerIdentity {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: OWNER_OPERATOR.into(),
    };
    let signer_vault = MemoryKeystore::new();
    let signer_key = signer_vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await
        .unwrap();
    let PublicKey::Ed25519(bytes) = signer_vault.public_key(&signer_key).await.unwrap() else {
        panic!("expected ed25519");
    };
    let signer_did = encode_did_key(&bytes);
    let new_controller_did = "did:web:new.example.com";
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = signer_vault
        .sign_checked(
            &signer_key,
            &controller_did_rotation_signing_input(1, new_controller_did, timestamp),
            KeyNamespace::ParticipantDid,
            KeyAlgorithm::Ed25519,
        )
        .await
        .unwrap()
        .0;
    let proof =
        build_controller_did_proof(1, new_controller_did, &signer_did, timestamp, signature)
            .unwrap();

    let without_resolver = AuthorizedEmbedded::new(
        state.clone(),
        owner.clone(),
        IssuerPolicy::default(),
        Arc::new(FixedActor(0)),
    );
    assert!(matches!(
        without_resolver
            .force_update_controller_did(1, new_controller_did, &proof)
            .await,
        Err(ChainOwnerError::DidWebResolution(_))
    ));

    let resolver = Arc::new(StaticResolver {
        controller_did: new_controller_did.to_string(),
        signer_did: signer_did.clone(),
    });
    let with_resolver = AuthorizedEmbedded::new(
        state,
        owner,
        IssuerPolicy::default(),
        Arc::new(FixedActor(0)),
    )
    .with_controller_resolver(resolver);
    with_resolver
        .force_update_controller_did(1, new_controller_did, &proof)
        .await
        .unwrap();
}
