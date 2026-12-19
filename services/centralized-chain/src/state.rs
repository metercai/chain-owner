//! In-memory state mirroring the chain storage.

use std::collections::{BTreeMap, HashSet};

use chain_owner_sdk::governance::business_type_str;
use chain_owner_sdk::types::ServiceAuthorityRecord;
use chain_sdk::{
    AnchorRecord, AnchorType, BusinessType, ChainRole, DidRecord, ParticipantRecord,
    ServiceDidBinding, ServiceIdentity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::GenesisSection;

/// Persisted create-anchor idempotency mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorIdempotencyRecord {
    /// Anchor created by the first request for this scope/key.
    pub anchor_id: String,
    /// Hash of the canonical effective create request.
    pub request_fingerprint: String,
}

/// Chain-shaped service state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// participants by id.
    pub participants: BTreeMap<u32, ParticipantRecord>,
    /// anchors by id.
    pub anchors: BTreeMap<String, AnchorRecord>,
    /// operator -> participant id.
    pub account_participant: BTreeMap<String, u32>,
    /// controller DID -> participant id.
    pub did_participant: BTreeMap<String, u32>,
    /// DID records (no `method`; the HTTP DTO adds it).
    pub dids: BTreeMap<String, DidRecord>,
    /// registered anchor types.
    pub anchor_types: HashSet<AnchorType>,
    /// registered business types.
    pub business_types: HashSet<BusinessType>,
    /// next participant id.
    pub next_participant_id: u32,
    /// next anchor sequence.
    pub next_anchor_seq: u64,
    /// Idempotency map: participant id -> idempotency key -> original result.
    #[serde(default)]
    pub anchor_idempotency: BTreeMap<u32, BTreeMap<String, AnchorIdempotencyRecord>>,
    /// service authorities (M3 Self Identity supplement).
    #[serde(default)]
    pub service_authorities: BTreeMap<String, ServiceAuthorityRecord>,
    /// service identities (M3 Self Identity supplement).
    #[serde(default)]
    pub service_identities: BTreeMap<String, ServiceIdentity>,
    /// historical service DID bindings (M3 Self Identity supplement).
    #[serde(default)]
    pub service_binding_history: BTreeMap<String, Vec<ServiceDidBinding>>,
}

impl State {
    /// Build state from genesis participants.
    pub fn from_genesis(genesis: &GenesisSection) -> Self {
        let mut state = Self::default();
        for participant in &genesis.participants {
            let record = ParticipantRecord {
                participant_id: participant.participant_id,
                controller_did: participant.controller_did.clone(),
                operator: participant.operator.clone(),
                chain_role: participant.chain_role,
                business_types: participant.business_types.clone(),
                authorized_domains: participant.authorized_domains.clone(),
                active: participant.active,
            };
            state
                .did_participant
                .insert(record.controller_did.clone(), record.participant_id);
            state
                .account_participant
                .insert(record.operator.clone(), record.participant_id);
            state.participants.insert(record.participant_id, record);
            for business_type in &participant.business_types {
                state.business_types.insert(*business_type);
            }
        }
        for anchor_type in &genesis.anchor_types {
            state.anchor_types.insert(anchor_type.clone());
        }
        state.next_participant_id = state
            .participants
            .keys()
            .max()
            .copied()
            .map_or(0, |id| id.saturating_add(1));
        state
    }

    /// Next participant id (monotonic, never reused).
    pub fn next_participant_id(&self) -> u32 {
        self.next_participant_id
    }

    /// Whether a controller DID is bound.
    pub fn did_bound(&self, did: &str) -> Option<u32> {
        self.did_participant.get(did).copied()
    }

    /// Whether an operator is bound.
    pub fn operator_bound(&self, operator: &str) -> Option<u32> {
        self.account_participant.get(operator).copied()
    }

    /// Canonical, order-stable projection used for state hashes.
    pub fn canonical_value(&self) -> serde_json::Value {
        let participants: Vec<&ParticipantRecord> = self.participants.values().collect();
        let anchors: Vec<&AnchorRecord> = self.anchors.values().collect();
        let dids: Vec<&DidRecord> = self.dids.values().collect();

        let mut anchor_types: Vec<&str> =
            self.anchor_types.iter().map(AnchorType::as_str).collect();
        anchor_types.sort_unstable();
        let mut business_types: Vec<&str> = self
            .business_types
            .iter()
            .map(|value| business_type_str(*value))
            .collect();
        business_types.sort_unstable();

        serde_json::json!({
            "participants": participants,
            "anchors": anchors,
            "account_participant": self.account_participant,
            "did_participant": self.did_participant,
            "dids": dids,
            "anchor_types": anchor_types,
            "business_types": business_types,
            "next_participant_id": self.next_participant_id,
            "next_anchor_seq": self.next_anchor_seq,
            "anchor_idempotency": self.anchor_idempotency,
            "service_authorities": self.service_authorities,
            "service_identities": self.service_identities,
            "service_binding_history": self.service_binding_history,
        })
    }

    /// `sha256:<hex>` over canonical JSON.
    pub fn hash(&self) -> String {
        let value = self.canonical_value();
        let bytes = chain_sdk::canonical_json(&value).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        format!("sha256:{}", hex::encode(digest))
    }

    /// Root participant id matching `root_controller`, if any.
    pub fn root_participant_id(&self, root_controller: &str) -> Option<u32> {
        self.account_participant.get(root_controller).copied()
    }

    /// Validate that the configured root is an active `ChainOwner`.
    pub fn validate_root(&self, root_controller: &str) -> Result<u32, String> {
        let Some(id) = self.root_participant_id(root_controller) else {
            return Err("root_controller is not a registered participant".into());
        };
        let Some(record) = self.participants.get(&id) else {
            return Err("root participant record missing".into());
        };
        if record.chain_role != ChainRole::ChainOwner {
            return Err("root_controller is not ChainOwner".into());
        }
        if !record.active {
            return Err("root_controller is inactive".into());
        }
        Ok(id)
    }
}
