//! Embedded split: GovernanceRules stays pure; AuthorizedEmbedded checks root.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chain_owner_sdk::{
    AnchorRecord, AnchorType, AuthorizedEmbedded, ChainOwnerError, ChainRole, GovernanceActor,
    GovernanceActorProvider, GovernanceRules, GovernanceState, IssuerPolicy, OwnerIdentity,
    ParticipantRecord,
};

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
    root.register_anchor_type(AnchorType::KeyEncryption)
        .await
        .unwrap();
    assert!(state.has_anchor_type(AnchorType::KeyEncryption));

    let non_root = AuthorizedEmbedded::new(state.clone(), owner, policy, Arc::new(FixedActor(1)));
    assert!(matches!(
        non_root
            .register_anchor_type(AnchorType::DomainControl)
            .await,
        Err(ChainOwnerError::NotChainOwner)
    ));
    assert!(!state.has_anchor_type(AnchorType::DomainControl));
}
