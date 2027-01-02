//! In-memory state mirroring the chain storage.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chain_owner_sdk::governance::business_type_str;
use chain_owner_sdk::types::{PersonProviderRecord, PersonProviderState, ServiceAuthorityRecord};
use chain_sdk::did_sdk::host_lifecycle::{
    AuthorityKeyBinding, AuthorityKeyRole, HostClaim, HostClaimState, PersonTombstone,
    ReservationKind,
};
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
#[serde(deny_unknown_fields)]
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
    /// v4 authority-floor version carried in canonical state.
    #[serde(default)]
    pub authority_floor_version: u64,
    /// Permanent HostClaims keyed by HostID.
    #[serde(default)]
    pub host_claims: BTreeMap<String, HostClaim>,
    /// Append-only HostClaim event histories keyed by HostID.
    #[serde(default)]
    pub host_claim_history: BTreeMap<String, Vec<crate::profile_host_state::HostClaimEvent>>,
    /// Permanent Person tombstones for Profile Persons.
    #[serde(default)]
    pub person_tombstones: BTreeMap<String, PersonTombstone>,
    /// Activated HIA lifecycle records keyed by HIA id.
    #[serde(default)]
    pub hia_lifecycle: BTreeMap<String, crate::profile_host_state::HiaLifecycleRecord>,
    /// Permanent five-role authority-key registry.
    #[serde(default)]
    pub authority_key_bindings: BTreeMap<String, AuthorityKeyBinding>,
    /// Permanent accepted reservation index.
    #[serde(default)]
    pub host_reservations: BTreeMap<String, crate::profile_host_state::HostReservationIndexRecord>,
    /// Deterministic HIA id -> reservation id allocation.
    #[serde(default)]
    pub reserved_hia_ids: BTreeMap<String, String>,
    /// Consumed reservation nonces.
    #[serde(default)]
    pub consumed_reservation_nonces: BTreeMap<String, String>,
    /// Permanent accepted operation nonce records.
    #[serde(default)]
    pub consumed_operation_nonces:
        BTreeMap<String, crate::profile_host_state::ConsumedOperationNonce>,
    /// Anchor revocation timestamps keyed by anchor id.
    #[serde(default)]
    pub anchor_revocation_times: BTreeMap<String, u64>,
    /// Complete per-Provider revision history (prior records only).
    #[serde(default)]
    pub person_provider_history: BTreeMap<String, Vec<PersonProviderRecord>>,
    /// Permanent Service binding history with resolved keys.
    #[serde(default)]
    pub service_binding_records:
        BTreeMap<String, Vec<crate::profile_host_state::ServiceRoleBindingHistoryRecord>>,
    /// Permanent per-collection backup high-water marks.
    #[serde(default)]
    pub backup_collection_heads:
        BTreeMap<String, BTreeMap<String, crate::profile_host_state::BackupCollectionHighWater>>,
    /// Accepted profile Person deletion evidence (also present in operation ledger).
    #[serde(default)]
    pub profile_deletion_evidence:
        BTreeMap<String, crate::profile_host_state::ConsumedOperationNonce>,
    /// Identifies a state written with the v4 Profile Host schema.
    #[serde(default)]
    pub schema_version: u32,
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
            "authority_floor_version": self.authority_floor_version,
            "authority_floor_digest": self.authority_floor_digest().unwrap_or_default(),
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

    /// Exact AuthorityFloor v2 digest.
    pub fn authority_floor_digest(&self) -> Result<String, String> {
        let floor = crate::profile_host_state::AuthorityFloor::from_state(self);
        let value = serde_json::to_value(&floor)
            .map_err(|error| format!("authority floor serialization: {error}"))?;
        let canonical = chain_sdk::canonical_json(&value)
            .map_err(|error| format!("authority floor canonicalization: {error}"))?;
        use chain_sdk::did_sdk::keyvault_core::crypto::blake2::blake2b256;
        let mut input = b"aimail.host.authority-floor/v2\0".to_vec();
        input.extend_from_slice(&canonical);
        Ok(format!("blake2b:{}", hex::encode(blake2b256(&input))))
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
            if anchor.profile.as_deref() != Some("host.identity-anchor/v3") {
                let sequence = u64::from_str_radix(digits, 16)
                    .map_err(|error| format!("anchor id {anchor_id}: {error}"))?;
                max_anchor_seq = max_anchor_seq.max(sequence);
            }
            if anchor.revoked && !self.anchor_revocation_times.contains_key(anchor_id) {
                return Err(format!(
                    "revoked anchor {anchor_id} has no permanent revocation time"
                ));
            }
            if !anchor.revoked && self.anchor_revocation_times.contains_key(anchor_id) {
                return Err(format!("active anchor {anchor_id} has a revocation time"));
            }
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

        self.validate_profile_host_invariants()?;
        Ok(())
    }

    fn validate_hia_v3_evidence(&self, claim: &HostClaim, hia_id: &str) -> Result<(), String> {
        let anchor = self
            .anchors
            .get(hia_id)
            .ok_or_else(|| format!("HIA {hia_id} has no anchor"))?;
        if anchor.anchor_type != AnchorType::HostIdentityAnchor
            || anchor.profile.as_deref() != Some("host.identity-anchor/v3")
            || anchor.valid_until != 0
            || anchor.issuer_did != claim.host_id
            || anchor.service_id.is_some()
            || anchor.issuer_host.is_some()
            || anchor.issuer_host_proof.is_some()
            || anchor.subject_host.is_some()
            || !matches!(anchor.subject.as_ref(), Some(AnchorSubject::Host(host)) if host == &claim.host_id)
        {
            return Err(format!(
                "HIA {hia_id} anchor is not an exact Host-level HIA v3 record"
            ));
        }
        let payload = anchor
            .public_payload
            .as_ref()
            .ok_or_else(|| format!("HIA {hia_id} anchor has no public payload"))?;
        let hia: chain_sdk::did_sdk::host_lifecycle::HostIdentityAnchorV3 =
            serde_json::from_value(payload.clone())
                .map_err(|error| format!("HIA {hia_id} public payload: {error}"))?;
        hia.validate()
            .map_err(|error| format!("HIA {hia_id} validation: {error}"))?;
        hia.verify_host_signature()
            .map_err(|error| format!("HIA {hia_id} Host signature: {error}"))?;
        if hia.anchor_id != claim.hia_id
            || hia.host_id != claim.host_id
            || hia.host_key_binding_hash != claim.host_key_binding_hash
            || hia.reservation_id != claim.reservation_id
            || hia.reservation_kind != claim.reservation_kind
        {
            return Err(format!("HIA {hia_id} does not match its HostClaim"));
        }
        if hia
            .host_identity_anchor_hash()
            .map_err(|error| format!("HIA {hia_id} digest: {error}"))?
            != anchor.payload_hash
        {
            return Err(format!(
                "HIA {hia_id} anchor payload_hash does not match the signed HIA"
            ));
        }
        let record = self
            .host_reservations
            .get(&claim.reservation_id)
            .ok_or_else(|| format!("HIA {hia_id} HostClaim has no reservation evidence"))?;
        if record.host_bootstrap_binding != hia.host_bootstrap_binding {
            return Err(format!(
                "HIA {hia_id} embedded bootstrap binding differs from stored binding"
            ));
        }
        let signer = record.host_bootstrap_binding.signer.clone();
        record
            .host_bootstrap_binding
            .verify_signature(&[signer])
            .map_err(|error| format!("HIA {hia_id} bootstrap binding signature: {error}"))?;
        let (stored_hia, acceptance) =
            match claim.reservation_kind {
                ReservationKind::Enrollment => {
                    let activation = record.provider_host_activation.as_ref().ok_or_else(|| {
                        format!("HIA {hia_id} has no enrollment activation evidence")
                    })?;
                    (
                        &activation.host_identity_anchor,
                        &activation.host_bootstrap_acceptance,
                    )
                }
                ReservationKind::Migration => {
                    let transition = record.recovery_transition.as_ref().ok_or_else(|| {
                        format!("HIA {hia_id} has no migration activation evidence")
                    })?;
                    (
                        &transition.host_identity_anchor,
                        &transition.host_bootstrap_acceptance,
                    )
                }
            };
        if stored_hia != &hia {
            return Err(format!(
                "HIA {hia_id} differs from its accepted activation evidence"
            ));
        }
        acceptance
            .validate()
            .map_err(|error| format!("HIA {hia_id} acceptance validation: {error}"))?;
        acceptance
            .verify_host_signature()
            .map_err(|error| format!("HIA {hia_id} acceptance Host signature: {error}"))?;
        acceptance
            .validate_against_binding(&record.host_bootstrap_binding)
            .map_err(|error| format!("HIA {hia_id} acceptance/bootstrap linkage: {error}"))?;
        hia.verify_against_acceptance(acceptance)
            .map_err(|error| format!("HIA {hia_id} HIA/acceptance linkage: {error}"))?;
        Ok(())
    }

    fn validate_profile_host_invariants(&self) -> Result<(), String> {
        // HostClaims and their append-only event histories.
        for (host_id, claim) in &self.host_claims {
            if claim.host_id != *host_id {
                return Err(format!("HostClaim map key {host_id} does not match record"));
            }
            claim
                .validate()
                .map_err(|error| format!("HostClaim {host_id}: {error}"))?;
            let events = self
                .host_claim_history
                .get(host_id)
                .ok_or_else(|| format!("HostClaim {host_id} has no event history"))?;
            if events.is_empty() {
                return Err(format!("HostClaim {host_id} has empty event history"));
            }
            let mut expected_state = HostClaimState::Reserved;
            for (index, event) in events.iter().enumerate() {
                if event.sequence != index as u64 + 1 || event.host_id != *host_id {
                    return Err(format!(
                        "HostClaim {host_id} event history is non-contiguous"
                    ));
                }
                match event.event.as_str() {
                    "reserved" if index == 0 => expected_state = HostClaimState::Reserved,
                    "activated" if expected_state == HostClaimState::Reserved => {
                        expected_state = HostClaimState::Active
                    }
                    "retired" if expected_state != HostClaimState::Retired => {
                        expected_state = HostClaimState::Retired
                    }
                    _ => {
                        return Err(format!(
                            "HostClaim {host_id} has an illegal lifecycle event"
                        ));
                    }
                }
            }
            if claim.state != expected_state {
                return Err(format!(
                    "HostClaim {host_id} state disagrees with its event history"
                ));
            }
            if self
                .authority_key_bindings
                .get(host_id)
                .is_none_or(|binding| {
                    binding.role != AuthorityKeyRole::Host
                        || binding.principal_id != *host_id
                        || (claim.state == HostClaimState::Retired) != binding.retired_at.is_some()
                })
            {
                return Err(format!(
                    "HostClaim {host_id} does not have a matching permanent Host-role lifetime"
                ));
            }
        }
        for host_id in self.host_claim_history.keys() {
            if !self.host_claims.contains_key(host_id) {
                return Err(format!(
                    "HostClaim history for {host_id} has no current claim"
                ));
            }
        }
        // One active Host per Person and one PCS per Active Host.
        let mut active_by_person: BTreeMap<&str, &str> = BTreeMap::new();
        for claim in self
            .host_claims
            .values()
            .filter(|claim| claim.state == HostClaimState::Active)
        {
            if let Some(previous) = active_by_person.insert(&claim.person_id, &claim.host_id) {
                return Err(format!(
                    "Person {} has two Active HostClaims {previous} and {}",
                    claim.person_id, claim.host_id
                ));
            }
            let pcs = self
                .person_control_states
                .get(&claim.person_id)
                .ok_or_else(|| format!("Active HostClaim {} has no active PCS", claim.host_id))?;
            if pcs.active_host.host_id != claim.host_id
                || pcs.active_host.host_key_binding_hash != claim.host_key_binding_hash
                || pcs.active_host.hia_id != claim.hia_id
                || pcs.active_host.person_authority != claim.person_authority
                || pcs.recovery_authority != claim.recovery_authority
            {
                return Err(format!(
                    "Active HostClaim {} disagrees with its PCS",
                    claim.host_id
                ));
            }
        }
        for (person_id, pcs) in &self.person_control_states {
            let claim = self
                .host_claims
                .get(&pcs.active_host.host_id)
                .ok_or_else(|| format!("PCS {person_id} active Host has no HostClaim"))?;
            if claim.person_id != *person_id
                || claim.state != HostClaimState::Active
                || claim.host_key_binding_hash != pcs.active_host.host_key_binding_hash
                || claim.hia_id != pcs.active_host.hia_id
                || claim.person_authority != pcs.active_host.person_authority
                || claim.recovery_authority != pcs.recovery_authority
            {
                return Err(format!(
                    "PCS {person_id} does not point to an Active matching HostClaim/HIA"
                ));
            }
        }
        // One unresolved reservation per Person and no enrollment/migration coexistence.
        let people: BTreeSet<&str> = self
            .person_control_states
            .keys()
            .chain(self.host_claims.values().map(|claim| &claim.person_id))
            .chain(self.person_tombstones.keys())
            .map(String::as_str)
            .collect();
        for person_id in people {
            let claims: Vec<&HostClaim> = self
                .host_claims
                .values()
                .filter(|claim| claim.person_id == person_id)
                .collect();
            let active = claims
                .iter()
                .filter(|claim| claim.state == HostClaimState::Active)
                .count();
            let reserved: Vec<&&HostClaim> = claims
                .iter()
                .filter(|claim| claim.state == HostClaimState::Reserved)
                .collect();
            let reserved_enrollment = reserved
                .iter()
                .filter(|claim| claim.reservation_kind == ReservationKind::Enrollment)
                .count();
            let reserved_migration = reserved
                .iter()
                .filter(|claim| claim.reservation_kind == ReservationKind::Migration)
                .count();
            let pcs = self.person_control_states.get(person_id);
            let tombstoned = self.person_tombstones.contains_key(person_id);
            if tombstoned {
                if pcs.is_some() || active > 0 || !reserved.is_empty() {
                    return Err(format!(
                        "tombstoned Person {person_id} retains a PCS or non-terminal reservation"
                    ));
                }
                continue;
            }
            if reserved_enrollment > 0 && reserved_migration > 0 {
                return Err(format!(
                    "Person {person_id} has coexisting enrollment and migration reservations"
                ));
            }
            if pcs.is_some() {
                if active != 1 {
                    return Err(format!(
                        "Person {person_id} with active PCS does not have exactly one Active HostClaim"
                    ));
                }
                if reserved_enrollment > 0 {
                    return Err(format!(
                        "Person {person_id} has an enrollment reservation coexisting with an active PCS"
                    ));
                }
                if reserved_migration > 1 {
                    return Err(format!(
                        "Person {person_id} has more than one unresolved migration reservation"
                    ));
                }
            } else {
                if active > 0 || reserved_migration > 0 {
                    return Err(format!(
                        "Person {person_id} has an Active/migration claim without a current PCS"
                    ));
                }
                if reserved_enrollment > 1 {
                    return Err(format!(
                        "Person {person_id} has more than one unresolved enrollment reservation"
                    ));
                }
                if active == 0 && reserved.is_empty() && !claims.is_empty() {
                    return Err(format!(
                        "Person {person_id} has only retired HostClaims and no PCS/tombstone"
                    ));
                }
            }
        }
        // Person tombstones and claim/hia state.
        for (person_id, tombstone) in &self.person_tombstones {
            if tombstone.person_id != *person_id {
                return Err(format!("PersonTombstone map key {person_id} mismatch"));
            }
            tombstone
                .validate()
                .map_err(|error| format!("PersonTombstone {person_id}: {error}"))?;
            if self.person_control_states.contains_key(person_id)
                || self.host_claims.values().any(|claim| {
                    claim.person_id == *person_id && claim.state != HostClaimState::Retired
                })
            {
                return Err(format!(
                    "tombstoned Person {person_id} retains PCS or non-terminal HostClaim"
                ));
            }
            for host_id in &tombstone.retired_host_ids {
                let claim = self.host_claims.get(host_id).ok_or_else(|| {
                    format!(
                        "PersonTombstone {person_id} references missing retired HostClaim {host_id}"
                    )
                })?;
                if claim.person_id != *person_id || claim.state != HostClaimState::Retired {
                    return Err(format!(
                        "PersonTombstone {person_id} has a mismatched retired HostClaim {host_id}"
                    ));
                }
            }
        }
        // HIA lifecycle.
        for (hia_id, lifecycle) in &self.hia_lifecycle {
            if lifecycle.hia_id != *hia_id {
                return Err(format!("HIA lifecycle key {hia_id} mismatch"));
            }
            let claim = self
                .host_claims
                .get(&lifecycle.host_id)
                .ok_or_else(|| format!("HIA lifecycle {hia_id} references missing HostClaim"))?;
            if claim.person_id != lifecycle.person_id || claim.hia_id != *hia_id {
                return Err(format!("HIA lifecycle {hia_id} does not match HostClaim"));
            }
            let anchor = self
                .anchors
                .get(hia_id)
                .ok_or_else(|| format!("HIA lifecycle {hia_id} has no anchor record"))?;
            if anchor.profile.as_deref() != Some("host.identity-anchor/v3")
                || anchor.issuer_did != lifecycle.host_id
            {
                return Err(format!(
                    "HIA lifecycle {hia_id} anchor is not matching HIA v3"
                ));
            }
            self.validate_hia_v3_evidence(claim, hia_id)?;
            if lifecycle.state == chain_sdk::did_sdk::host_lifecycle::HiaState::Active
                && (anchor.revoked || claim.state != HostClaimState::Active)
            {
                return Err(format!(
                    "active HIA {hia_id} is not backed by an active claim/anchor"
                ));
            }
            if lifecycle.state == chain_sdk::did_sdk::host_lifecycle::HiaState::Retired
                && (claim.state != HostClaimState::Retired || !anchor.revoked)
            {
                return Err(format!(
                    "retired HIA {hia_id} disagrees with claim/anchor state"
                ));
            }
        }
        for claim in self.host_claims.values() {
            if claim.activated_at.is_some() && !self.hia_lifecycle.contains_key(&claim.hia_id) {
                return Err(format!(
                    "activated HostClaim {} has no HIA lifecycle",
                    claim.host_id
                ));
            }
        }
        for anchor in self.anchors.values() {
            if anchor.profile.as_deref() == Some("host.identity-anchor/v3")
                && !self.hia_lifecycle.contains_key(&anchor.anchor_id)
            {
                return Err(format!(
                    "HIA v3 anchor {} has no permanent lifecycle record",
                    anchor.anchor_id
                ));
            }
        }
        for binding in self.host_bindings.values() {
            if self
                .authority_key_bindings
                .get(&binding.host_id)
                .is_none_or(|key| key.role != AuthorityKeyRole::Host)
            {
                return Err(format!(
                    "HostBinding {} has no permanent Host role",
                    binding.binding_hash
                ));
            }
        }
        for anchor in self.anchors.values() {
            let mut host_uses = BTreeSet::new();
            if anchor.anchor_type == AnchorType::HostIdentityAnchor {
                if let Some(AnchorSubject::Host(host_id)) = anchor.subject.as_ref() {
                    host_uses.insert(host_id.clone());
                }
                if anchor.profile.as_deref() == Some("host.identity-anchor/v3") {
                    host_uses.insert(anchor.issuer_did.clone());
                }
            }
            if let Some(host) = anchor.issuer_host.as_ref() {
                host_uses.insert(host.host_id.clone());
            }
            if let Some(host) = anchor.subject_host.as_deref() {
                host_uses.insert(host.to_string());
            }
            for host in host_uses {
                if self
                    .authority_key_bindings
                    .get(&host)
                    .is_none_or(|key| key.role != AuthorityKeyRole::Host)
                {
                    return Err(format!(
                        "anchor {} host use has no permanent Host role",
                        anchor.anchor_id
                    ));
                }
            }
        }
        // Reservation indexes and operation nonces.
        for (reservation_id, record) in &self.host_reservations {
            if record.reservation_id != *reservation_id {
                return Err(format!(
                    "HostReservationIndexRecord key {reservation_id} mismatch"
                ));
            }
            if self.reserved_hia_ids.get(&record.reserved_hia_id) != Some(reservation_id)
                || self
                    .consumed_reservation_nonces
                    .get(&record.reservation_nonce)
                    != Some(reservation_id)
            {
                return Err(format!(
                    "reservation {reservation_id} indexes are inconsistent"
                ));
            }
            let claim = self
                .host_claims
                .get(&record.host_id)
                .ok_or_else(|| format!("reservation {reservation_id} has no HostClaim"))?;
            if claim.reservation_id != *reservation_id
                || claim.hia_id != record.reserved_hia_id
                || claim.person_id != record.person_id
            {
                return Err(format!(
                    "reservation {reservation_id} disagrees with HostClaim"
                ));
            }
        }
        for (nonce, operation) in &self.consumed_operation_nonces {
            let valid = match operation {
                crate::profile_host_state::ConsumedOperationNonce::BackupHeadAnchor { .. } => true,
                crate::profile_host_state::ConsumedOperationNonce::ReservationCancel {
                    reservation_id,
                    ..
                } => self
                    .host_reservations
                    .get(reservation_id)
                    .is_some_and(|record| {
                        record
                            .cancellation
                            .as_ref()
                            .is_some_and(|cancel| cancel.nonce == *nonce)
                    }),
                crate::profile_host_state::ConsumedOperationNonce::RecoveryTransition {
                    reservation_id,
                    ..
                } => self
                    .host_reservations
                    .get(reservation_id)
                    .is_some_and(|record| {
                        record
                            .recovery_transition
                            .as_ref()
                            .is_some_and(|transition| transition.body.nonce == *nonce)
                    }),
                crate::profile_host_state::ConsumedOperationNonce::PersonDeletion {
                    deletion,
                    ..
                } => deletion.body.nonce == *nonce,
            };
            if !valid {
                return Err(format!(
                    "operation nonce {nonce} does not match its accepted evidence"
                ));
            }
        }
        // Provider revision continuity.
        for (provider_id, current) in &self.person_providers {
            let history = self
                .person_provider_history
                .get(provider_id)
                .cloned()
                .unwrap_or_default();
            if history.len() as u64 + 1 != current.revision {
                return Err(format!("Provider {provider_id} revision history has a gap"));
            }
            let mut previous: u64 = 0;
            for record in &history {
                if record.revision != previous.saturating_add(1) {
                    return Err(format!(
                        "Provider {provider_id} revisions are not contiguous"
                    ));
                }
                previous = record.revision;
            }
        }
        // Service role history projection.
        for (service_id, identity) in &self.service_identities {
            let records = self
                .service_binding_records
                .get(service_id)
                .cloned()
                .unwrap_or_default();
            let mut sequence = 0;
            for record in &records {
                if record.binding_sequence != sequence + 1 {
                    return Err(format!(
                        "Service {service_id} binding sequence is non-contiguous"
                    ));
                }
                if !self.authority_key_bindings.contains_key(&record.key_did) {
                    return Err(format!(
                        "Service {service_id} role binding key has no registry entry"
                    ));
                }
                sequence = record.binding_sequence;
            }
            if !records.is_empty() {
                let projection: Vec<_> = records
                    .iter()
                    .map(|record| record.binding.clone())
                    .collect();
                if identity.role_bindings != projection {
                    return Err(format!(
                        "Service {service_id} role_bindings is not the complete history projection"
                    ));
                }
            }
        }
        // High-water consistency with PCS active heads.
        for (person_id, pcs) in &self.person_control_states {
            if !self.host_claims.contains_key(&pcs.active_host.host_id) {
                continue;
            }
            if let (Some(set), Some(head)) = (&pcs.active_backup_set_id, &pcs.backup_head) {
                let high = self
                    .backup_collection_heads
                    .get(person_id)
                    .and_then(|collections| collections.get(set));
                if high
                    .is_none_or(|high| high.revision != head.revision || high.digest != head.digest)
                {
                    return Err(format!(
                        "PCS {person_id} active backup head disagrees with its high-water"
                    ));
                }
                for (collection, high) in self
                    .backup_collection_heads
                    .get(person_id)
                    .into_iter()
                    .flatten()
                {
                    if high.revision == 0 || high.last_anchored_at == 0 {
                        return Err(format!(
                            "backup high-water {person_id}/{collection} is malformed"
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use crate::profile_host::test_support::valid_profile_state;

    #[test]
    fn profile_invariants_require_pcs_host_claim_and_hia_v3_linkage() {
        let valid = valid_profile_state("root");
        valid.validate_invariants("root").unwrap();

        let mut missing_claim = valid.clone();
        let claim = missing_claim
            .host_claims
            .values()
            .find(|claim| claim.state == HostClaimState::Active)
            .cloned()
            .unwrap();
        missing_claim.host_claims.remove(&claim.host_id);
        missing_claim.host_claim_history.remove(&claim.host_id);
        let error = missing_claim.validate_invariants("root").unwrap_err();
        assert!(error.contains("active Host has no HostClaim"), "{error}");

        let mut altered_anchor = valid.clone();
        let anchor = altered_anchor
            .anchors
            .values_mut()
            .find(|anchor| anchor.profile.as_deref() == Some("host.identity-anchor/v3"))
            .unwrap();
        anchor.payload_hash = format!("blake2b:{}", "00".repeat(32));
        let error = altered_anchor.validate_invariants("root").unwrap_err();
        assert!(error.contains("payload_hash"), "{error}");
    }

    #[test]
    fn profile_invariants_reject_second_unresolved_reservation() {
        let mut state = valid_profile_state("root");
        let active = state
            .host_claims
            .values()
            .find(|claim| claim.state == HostClaimState::Active)
            .cloned()
            .unwrap();
        let new_host = chain_sdk::did_sdk::keyvault_core::crypto::encode_did_key(&[0x71; 32]);
        let extra = HostClaim {
            host_id: new_host.clone(),
            hia_id: format!("0x{}", "71".repeat(32)),
            reservation_id: format!("reservation:{}", "71".repeat(32)),
            state: HostClaimState::Reserved,
            activated_at: None,
            retired_at: None,
            retirement_reason: None,
            retirement_id: None,
            ..active
        };
        state.host_claims.insert(new_host.clone(), extra.clone());
        state.host_claim_history.insert(
            new_host.clone(),
            vec![crate::profile_host_state::HostClaimEvent {
                host_id: new_host.clone(),
                sequence: 1,
                event: "reserved".into(),
                at: 1_700_000_001,
                state_version: 3,
                audit_id: 3,
                reservation_id: extra.reservation_id.clone(),
                retirement_reason: None,
                retirement_id: None,
            }],
        );
        state.authority_key_bindings.insert(
            new_host.clone(),
            AuthorityKeyBinding {
                key_did: new_host.clone(),
                role: AuthorityKeyRole::Host,
                principal_kind: chain_sdk::did_sdk::host_lifecycle::AuthorityPrincipalKind::Host,
                principal_id: new_host,
                verification_method: None,
                bound_at: 1_700_000_001,
                retired_at: None,
            },
        );
        let error = state.validate_invariants("root").unwrap_err();
        assert!(error.contains("coexisting"), "{error}");
    }
}
