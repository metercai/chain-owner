//! In-memory state mirroring the chain storage.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chain_owner_sdk::governance::business_type_str;
use chain_owner_sdk::types::{PersonProviderRecord, PersonProviderState, ServiceAuthorityRecord};
use chain_sdk::did_sdk::person_control::{
    PersonControlState, PersonDeletion, PersonDeletionReceipt, RecoveryTransitionReceipt,
};
use chain_sdk::{
    AnchorRecord, AnchorSubject, AnchorType, BusinessType, ChainRole, DidRecord, ParticipantRecord,
    ServiceIdentity, ServiceRoleBinding,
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

/// Durable proof that one Person was permanently deleted and its Host freed.
///
/// The tombstone is part of the canonical state and snapshots. It stores the exact accepted
/// signed deletion, the previous recovery authority needed to re-verify its signatures and the
/// durable deletion receipt. An exact replay returns the receipt; any other deletion conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonDeletionTombstone {
    /// PersonID permanently deleted.
    pub person_id: String,
    /// Exact accepted signed deletion.
    pub deletion: PersonDeletion,
    /// Previous recovery authority (R0/Rn) that co-signed the deletion.
    pub previous_recovery_authority: String,
    /// Durable chain-owner receipt returned on acceptance and exact replay.
    pub receipt: PersonDeletionReceipt,
}

impl PersonDeletionTombstone {
    /// Validate tombstone shape, exact receipt binding and both stored signatures.
    pub fn validate(&self) -> Result<(), String> {
        self.receipt
            .validate()
            .map_err(|error| format!("deletion receipt: {error}"))?;
        self.deletion
            .body
            .validate()
            .map_err(|error| format!("deletion body: {error}"))?;
        if self.person_id != self.deletion.body.person_id
            || self.person_id != self.receipt.person_id
        {
            return Err("tombstone person_id does not match its deletion and receipt".into());
        }
        if self.deletion.body.previous_epoch != self.receipt.previous_epoch
            || self.deletion.body.previous_state_digest != self.receipt.previous_state_digest
        {
            return Err(
                "tombstone deletion does not match its receipt epoch or state digest".into(),
            );
        }
        let digest = self
            .deletion
            .deletion_digest()
            .map_err(|error| format!("deletion digest: {error}"))?;
        if digest != self.receipt.deletion_digest {
            return Err("tombstone deletion digest does not match its receipt".into());
        }
        self.deletion
            .verify_signatures(&self.receipt.host_id, &self.previous_recovery_authority)
            .map_err(|error| format!("deletion signatures: {error}"))?;
        Ok(())
    }
}

/// Chain-owner issued HostBinding authority record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBindingRecord {
    /// Binding hash (`blake2b:<64 lowercase hex>`).
    pub binding_hash: String,
    /// `service` for Service HostBindings.
    pub subject_kind: String,
    /// ServiceID of the subject.
    pub subject_id: String,
    /// Bound HostID.
    pub host_id: String,
    /// HostBinding authority issuer DID.
    pub issuer_did: String,
    /// Serialized signed claims.
    pub claims_json: String,
    /// Optional validity end (Unix seconds).
    pub valid_until: Option<u64>,
    /// `active` or `revoked`.
    pub state: String,
    /// Creation time.
    pub created_at: u64,
    /// Last update time.
    pub updated_at: u64,
    /// Revocation time, if revoked.
    pub revoked_at: Option<u64>,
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
    /// historical ServiceID role bindings.
    #[serde(default)]
    pub service_binding_history: BTreeMap<String, Vec<ServiceRoleBinding>>,
    /// chain-owner issued Service HostBinding authority records (S1 dev/test storage).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub host_bindings: BTreeMap<String, HostBindingRecord>,
    /// Person Provider Registry records (v0.9 Provider metadata only, never Person data).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub person_providers: BTreeMap<String, PersonProviderRecord>,
    /// PersonControlState records keyed by PersonID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub person_control_states: BTreeMap<String, PersonControlState>,
    /// Latest accepted recovery receipt per Person (for exact replay responses only).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub last_recovery_receipts: BTreeMap<String, RecoveryTransitionReceipt>,
    /// Permanent Person tombstones keyed by PersonID.
    ///
    /// A tombstoned PersonID has no `PersonControlState`; its previous Host is free. The map is
    /// part of the canonical state so snapshots, restores and the state hash preserve deletion
    /// proof and prevent resurrection.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub person_deletion_tombstones: BTreeMap<String, PersonDeletionTombstone>,
    /// Optional versioned issuance-policy registry plus per-anchor-type active
    /// bindings. `None` comes from pre-policy state and means the built-in v1
    /// defaults. The field is deliberately omitted from the canonical state
    /// projection while `None`, so old snapshots keep their existing state hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuance_policies: Option<crate::issuance_policy::IssuancePolicyState>,
    /// Consumed request nonces: signer -> nonce -> expiry (Unix seconds).
    ///
    /// The ledger is part of the canonical state so the state hash and snapshots
    /// cover replay protection.
    #[serde(default)]
    pub consumed_request_nonces: BTreeMap<String, BTreeMap<String, u64>>,
    /// Consumed governance-proof fingerprints -> expiry (Unix seconds).
    #[serde(default)]
    pub consumed_governance_proofs: BTreeMap<String, u64>,
    /// Consumed service-binding credential ids -> consumption time (Unix seconds).
    #[serde(default)]
    pub consumed_service_binding_ids: BTreeMap<String, u64>,
    /// Derived subject -> anchor ids index. Rebuilt on load; excluded from wire/hash.
    #[serde(skip, default)]
    pub anchor_subject_index: BTreeMap<String, BTreeSet<String>>,
}

impl State {
    /// Lowercase subject key used by the derived anchor lookup index.
    fn anchor_subject_index_key(subject: &AnchorSubject) -> String {
        match subject {
            AnchorSubject::Email(value) | AnchorSubject::Domain(value) => {
                value.trim().to_ascii_lowercase()
            }
            AnchorSubject::Host(value) => value.trim().to_ascii_lowercase(),
        }
    }

    /// Rebuild the derived subject -> anchor ids index from the anchor map.
    pub fn rebuild_anchor_subject_index(&mut self) {
        self.anchor_subject_index.clear();
        for (anchor_id, anchor) in &self.anchors {
            if let Some(subject) = anchor.subject.as_ref() {
                self.anchor_subject_index
                    .entry(Self::anchor_subject_index_key(subject))
                    .or_default()
                    .insert(anchor_id.clone());
            }
        }
    }

    /// Candidate anchor ids for a normalized subject string.
    pub fn anchor_ids_for_subject(&self, subject: &str) -> Option<&BTreeSet<String>> {
        self.anchor_subject_index
            .get(&subject.trim().to_ascii_lowercase())
    }

    /// Insert an anchor while maintaining the derived subject index.
    pub fn insert_anchor(&mut self, anchor: AnchorRecord) {
        if let Some(subject) = anchor.subject.as_ref() {
            self.anchor_subject_index
                .entry(Self::anchor_subject_index_key(subject))
                .or_default()
                .insert(anchor.anchor_id.clone());
        }
        self.anchors.insert(anchor.anchor_id.clone(), anchor);
    }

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

    /// PersonID of the non-deleted Person currently occupying `host_id`, if any.
    ///
    /// Deleted Persons have no `PersonControlState`; their tombstones deliberately do not occupy
    /// a Host. Callers must treat `Some(other_person)` as a conflict before assigning `host_id`.
    #[must_use]
    pub fn active_host_occupant(&self, host_id: &str) -> Option<&str> {
        self.person_control_states
            .values()
            .find(|state| state.active_host.host_id == host_id)
            .map(|state| state.person_id.as_str())
    }

    /// Whether an operator is bound.
    pub fn operator_bound(&self, operator: &str) -> Option<u32> {
        self.account_participant.get(operator).copied()
    }

    /// Effective issuance-policy registry: persisted state when present,
    /// otherwise the built-in v1 defaults (compatible with pre-policy snapshots).
    #[must_use]
    pub fn issuance_policy_state(&self) -> crate::issuance_policy::IssuancePolicyState {
        self.issuance_policies.clone().unwrap_or_default()
    }

    /// Mutable effective policy registry, materializing the built-in defaults
    /// on the first governance write.
    pub fn issuance_policy_state_mut(
        &mut self,
    ) -> &mut crate::issuance_policy::IssuancePolicyState {
        self.issuance_policies
            .get_or_insert_with(crate::issuance_policy::IssuancePolicyState::default)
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

        let mut value = serde_json::json!({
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
            "consumed_request_nonces": self.consumed_request_nonces,
            "consumed_governance_proofs": self.consumed_governance_proofs,
            "consumed_service_binding_ids": self.consumed_service_binding_ids,
        });
        if !self.host_bindings.is_empty() {
            value["host_bindings"] =
                serde_json::to_value(&self.host_bindings).unwrap_or(serde_json::Value::Null);
        }
        if !self.person_providers.is_empty() {
            value["person_providers"] =
                serde_json::to_value(&self.person_providers).unwrap_or(serde_json::Value::Null);
        }
        if !self.person_control_states.is_empty() {
            value["person_control_states"] = serde_json::to_value(&self.person_control_states)
                .unwrap_or(serde_json::Value::Null);
        }
        if !self.last_recovery_receipts.is_empty() {
            value["last_recovery_receipts"] = serde_json::to_value(&self.last_recovery_receipts)
                .unwrap_or(serde_json::Value::Null);
        }
        if !self.person_deletion_tombstones.is_empty() {
            value["person_deletion_tombstones"] =
                serde_json::to_value(&self.person_deletion_tombstones)
                    .unwrap_or(serde_json::Value::Null);
        }
        if let Some(issuance_policies) = &self.issuance_policies {
            value["issuance_policies"] =
                serde_json::to_value(issuance_policies).unwrap_or(serde_json::Value::Null);
        }
        value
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

    /// Validate persisted-state indexes, id links and sequence invariants.
    pub fn validate_invariants(&self, root_controller: &str) -> Result<(), String> {
        self.validate_root(root_controller)?;
        for (person_id, state) in &self.person_control_states {
            if state.person_id != *person_id {
                return Err(format!(
                    "PersonControlState map key {person_id} does not match record person_id"
                ));
            }
            state
                .validate()
                .map_err(|error| format!("PersonControlState {person_id}: {error}"))?;
        }
        for (person_id, receipt) in &self.last_recovery_receipts {
            let state = self.person_control_states.get(person_id).ok_or_else(|| {
                format!("recovery receipt for {person_id} has no PersonControlState")
            })?;
            receipt
                .validate()
                .map_err(|error| format!("recovery receipt for {person_id}: {error}"))?;
            if !receipt.matches_state(state) {
                return Err(format!(
                    "recovery receipt for {person_id} does not match the current PersonControlState"
                ));
            }
        }
        // One Host can host at most one non-deleted Person at a time. This is derived from the
        // active states (and therefore already covered by the canonical state hash).
        let mut host_occupants: BTreeMap<&str, &str> = BTreeMap::new();
        for (person_id, state) in &self.person_control_states {
            if let Some(previous) =
                host_occupants.insert(&state.active_host.host_id, person_id.as_str())
            {
                return Err(format!(
                    "Host {} is occupied by both {previous} and {person_id}",
                    state.active_host.host_id
                ));
            }
        }
        for (person_id, tombstone) in &self.person_deletion_tombstones {
            if tombstone.person_id != *person_id {
                return Err(format!(
                    "Person deletion tombstone map key {person_id} does not match record person_id {}",
                    tombstone.person_id
                ));
            }
            if self.person_control_states.contains_key(person_id) {
                return Err(format!(
                    "Person {person_id} is both tombstoned and has an active PersonControlState"
                ));
            }
            tombstone
                .validate()
                .map_err(|error| format!("Person deletion tombstone for {person_id}: {error}"))?;
        }
        if let Some(policies) = &self.issuance_policies {
            crate::issuance_policy::validate_issuance_policy_state(policies)
                .map_err(|error| format!("issuance policies: {error}"))?;
        }
        for (id, participant) in &self.participants {
            if participant.participant_id != *id {
                return Err(format!(
                    "participant map key {id} does not match record id {}",
                    participant.participant_id
                ));
            }
            if self.account_participant.get(&participant.operator) != Some(id) {
                return Err(format!(
                    "operator index for participant {id} is missing or stale"
                ));
            }
            if self.did_participant.get(&participant.controller_did) != Some(id) {
                return Err(format!(
                    "controller DID index for participant {id} is missing or stale"
                ));
            }
        }
        for (operator, id) in &self.account_participant {
            match self.participants.get(id) {
                Some(participant) if participant.operator == *operator => {}
                _ => {
                    return Err(format!(
                        "operator index entry {operator} does not reference a matching participant"
                    ));
                }
            }
        }
        for (did, id) in &self.did_participant {
            match self.participants.get(id) {
                Some(participant) if participant.controller_did == *did => {}
                _ => {
                    return Err(format!(
                        "controller DID index entry {did} does not reference a matching participant"
                    ));
                }
            }
        }
        if let Some(max_id) = self.participants.keys().next_back()
            && self.next_participant_id <= *max_id
        {
            return Err(format!(
                "next_participant_id {} is not greater than max participant id {max_id}",
                self.next_participant_id
            ));
        }
        let mut max_anchor_seq = 0u64;
        for (anchor_id, anchor) in &self.anchors {
            if anchor.anchor_id != *anchor_id {
                return Err(format!(
                    "anchor map key {anchor_id} does not match record id {}",
                    anchor.anchor_id
                ));
            }
            let digits = anchor_id
                .strip_prefix("0x")
                .ok_or_else(|| format!("anchor id {anchor_id} is not 0x-prefixed"))?;
            if digits.len() != 64 {
                return Err(format!("anchor id {anchor_id} must have 64 hex digits"));
            }
            let sequence = u64::from_str_radix(digits, 16)
                .map_err(|error| format!("anchor id {anchor_id}: {error}"))?;
            max_anchor_seq = max_anchor_seq.max(sequence);
            if !self.participants.contains_key(&anchor.submitter_id) {
                return Err(format!(
                    "anchor {anchor_id} references missing submitter {}",
                    anchor.submitter_id
                ));
            }
        }
        if self.next_anchor_seq != max_anchor_seq {
            return Err(format!(
                "next_anchor_seq {} does not match max anchor sequence {max_anchor_seq}",
                self.next_anchor_seq
            ));
        }
        for (binding_hash, binding) in &self.host_bindings {
            if binding.binding_hash != *binding_hash {
                return Err(format!(
                    "host binding map key {binding_hash} does not match record hash {}",
                    binding.binding_hash
                ));
            }
            if binding.subject_kind.is_empty() || binding.subject_id.is_empty() {
                return Err(format!("host binding {binding_hash} has an empty subject"));
            }
            if binding.state != "active" && binding.state != "revoked" {
                return Err(format!(
                    "host binding {binding_hash} has invalid state {}",
                    binding.state
                ));
            }
            if binding.state == "revoked" && binding.revoked_at.is_none() {
                return Err(format!(
                    "revoked host binding {binding_hash} has no revocation time"
                ));
            }
            if binding.state == "active" && binding.revoked_at.is_some() {
                return Err(format!(
                    "active host binding {binding_hash} has a revocation time"
                ));
            }
        }
        let mut default_provider: Option<&String> = None;
        for (provider_id, provider) in &self.person_providers {
            if provider.provider_id != *provider_id {
                return Err(format!(
                    "person provider map key {provider_id} does not match record id {}",
                    provider.provider_id
                ));
            }
            if provider.revision == 0 {
                return Err(format!(
                    "person provider {provider_id} revision must be at least 1"
                ));
            }
            if provider
                .valid_until
                .is_some_and(|valid_until| valid_until <= provider.valid_from)
            {
                return Err(format!(
                    "person provider {provider_id} valid_until must be after valid_from"
                ));
            }
            if provider.is_default {
                if let Some(previous) = default_provider {
                    return Err(format!(
                        "person providers {previous} and {provider_id} are both default"
                    ));
                }
                if provider.state != PersonProviderState::Active {
                    return Err(format!(
                        "default person provider {provider_id} is not active"
                    ));
                }
                default_provider = Some(provider_id);
            }
        }
        Ok(())
    }
}
