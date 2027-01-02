//! Internal permanent records introduced by the Profile Host v4 specification.
//!
//! These are chain-owner state records, not wire objects. Wire objects are imported
//! from did-sdk and chain-sdk and are never redefined here.

use std::collections::BTreeMap;

use chain_owner_sdk::types::{PersonProviderRecord, ServiceAuthorityRecord};
use chain_sdk::did_sdk::host_lifecycle::{
    AuthorityKeyBinding, HiaState, HostBootstrapBinding, HostClaim, HostClaimState,
    HostReservation, HostReservationCancel, HostRetirementAttestation, PersonTombstone,
    ProviderHostActivation, RecoveryTransitionV2, ReservationKind,
};
use chain_sdk::did_sdk::person_control::{PersonDeletion, PersonDeletionReceipt};
use chain_sdk::{AnchorRecord, ServiceIdentity, ServiceRoleBinding};
use serde::{Deserialize, Serialize};

use crate::state::{AnchorIdempotencyRecord, HostBindingRecord, State};

/// One append-only event in a Host's claim history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostClaimEvent {
    /// HostID.
    pub host_id: String,
    /// Per-Host sequence starting at 1.
    pub sequence: u64,
    /// `reserved`, `activated`, or `retired`.
    pub event: String,
    /// Chain-owner transaction time.
    pub at: u64,
    /// State version produced by this event's transaction.
    pub state_version: u64,
    /// Audit id of that transaction.
    pub audit_id: u64,
    /// Reservation that created the claim.
    pub reservation_id: String,
    /// Retirement reason for a `retired` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_reason: Option<String>,
    /// Deterministic retirement id for a `retired` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_id: Option<String>,
}

/// Permanent lifecycle record for an activated HIA v3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiaLifecycleRecord {
    /// HIA anchor id.
    pub hia_id: String,
    /// HostID.
    pub host_id: String,
    /// PersonID.
    pub person_id: String,
    /// Active or terminal state.
    pub state: HiaState,
    /// Activation time.
    pub activated_at: u64,
    /// Terminal time, when terminal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_at: Option<u64>,
    /// Retirement id, when retired with its HostClaim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_id: Option<String>,
    /// Independent revocation id, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_id: Option<String>,
}

/// Permanent index entry and accepted evidence for one HostReservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostReservationIndexRecord {
    /// Deterministic reservation id.
    pub reservation_id: String,
    /// Deterministic HIA id.
    pub reserved_hia_id: String,
    /// Reservation nonce.
    pub reservation_nonce: String,
    /// Target HostID.
    pub host_id: String,
    /// PersonID.
    pub person_id: String,
    /// Enrollment or migration.
    pub reservation_kind: ReservationKind,
    /// Digest of the complete signed reservation.
    pub reservation_digest: String,
    /// Full accepted signed reservation.
    pub host_reservation: HostReservation,
    /// Exact chain-owner bootstrap binding.
    pub host_bootstrap_binding: HostBootstrapBinding,
    /// Provider public key used for the accepted reservation authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_authorization_key: Option<[u8; 32]>,
    /// Accepted enrollment activation evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_host_activation: Option<ProviderHostActivation>,
    /// Provider public key used for the accepted enrollment activation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_provider_key: Option<[u8; 32]>,
    /// Accepted migration activation evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_transition: Option<RecoveryTransitionV2>,
    /// Recovery authority that signed the accepted migration transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_previous_recovery_authority: Option<String>,
    /// Source reservation retired by an accepted migration transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_source_reservation_id: Option<String>,
    /// Accepted reservation cancellation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation: Option<HostReservationCancel>,
    /// Recovery authority that signed the accepted cancellation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_recovery_authority: Option<String>,
    /// Retirement leaf generated when this claim was retired from Active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_attestation: Option<HostRetirementAttestation>,
}

/// Accepted operation record in the permanent operation-nonce ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConsumedOperationNonce {
    /// Profile Host backup-head presentation (exact frozen shape).
    BackupHeadAnchor {
        /// Digest of the complete signed BackupHeadAnchor.
        signed_anchor_digest: String,
        /// PersonID.
        person_id: String,
        /// Current HostID.
        host_id: String,
        /// Collection handle.
        backup_set_id: String,
        /// Requested revision.
        revision: u64,
        /// Requested digest.
        digest: String,
        /// `anchored` or `idempotent`.
        outcome: String,
        /// Transaction state version.
        state_version: u64,
        /// Transaction audit id.
        audit_id: u64,
    },
    /// Accepted cancellation of a reservation.
    ReservationCancel {
        /// Reservation id.
        reservation_id: String,
        /// Full signed cancellation digest.
        signed_digest: String,
        /// Recovery authority that signed it.
        recovery_authority: String,
        /// Transaction state version.
        state_version: u64,
        /// Transaction audit id.
        audit_id: u64,
    },
    /// Accepted migration transition.
    RecoveryTransition {
        /// Reservation id.
        reservation_id: String,
        /// Transition digest.
        transition_digest: String,
        /// Previous recovery authority that signed.
        previous_recovery_authority: String,
        /// Transaction state version.
        state_version: u64,
        /// Transaction audit id.
        audit_id: u64,
    },
    /// Accepted active Person deletion and all evidence needed for exact replay.
    PersonDeletion {
        /// PersonID.
        person_id: String,
        /// PersonDeletion body digest.
        deletion_digest: String,
        /// Previous recovery authority.
        previous_recovery_authority: String,
        /// Accepted signed deletion.
        deletion: PersonDeletion,
        /// Existing durable receipt.
        receipt: PersonDeletionReceipt,
        /// All claims retired by the deletion.
        retired_host_claims: Vec<HostClaim>,
        /// All generated active-Host retirement leaves.
        host_retirement_attestations: Vec<HostRetirementAttestation>,
        /// Transaction state version.
        state_version: u64,
        /// Transaction audit id.
        audit_id: u64,
    },
}

/// One binding lifetime in the permanent Service role-binding history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRoleBindingHistoryRecord {
    /// Per-Service sequence starting at 1.
    pub binding_sequence: u64,
    /// Exact existing ServiceRoleBinding value.
    pub binding: ServiceRoleBinding,
    /// Resolved Ed25519 key behind `verification_method`.
    pub key_did: String,
}

/// Flat permanent anchor authority record: exact AnchorRecord plus revocation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorAuthorityRecord {
    /// Exact existing anchor fields.
    #[serde(flatten)]
    pub anchor: AnchorRecord,
    /// Present iff the anchor has been revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

/// Permanent per-collection backup high-water.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCollectionHighWater {
    /// Highest accepted revision.
    pub revision: u64,
    /// Digiest accepted at that revision.
    pub digest: String,
    /// Time of the last accepted first-presentation anchor.
    pub last_anchored_at: u64,
}

/// Exact AuthorityFloor v2 serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityFloor {
    /// Monotonic floor version.
    pub version: u64,
    /// Current HostClaim per Host.
    pub host_claims: BTreeMap<String, HostClaim>,
    /// Append-only HostClaim event history.
    pub host_claim_history: BTreeMap<String, Vec<HostClaimEvent>>,
    /// Permanent Person tombstones.
    pub person_tombstones: BTreeMap<String, PersonTombstone>,
    /// Activated HIA lifecycle facts.
    pub hia_lifecycle: BTreeMap<String, HiaLifecycleRecord>,
    /// Five-role permanent authority-key registry.
    pub authority_key_bindings: BTreeMap<String, AuthorityKeyBinding>,
    /// Accepted reservations and their permanent evidence.
    pub reservations: BTreeMap<String, HostReservationIndexRecord>,
    /// Deterministic HIA allocation index.
    pub reserved_hia_ids: BTreeMap<String, String>,
    /// Consumed reservation nonces.
    pub consumed_reservation_nonces: BTreeMap<String, String>,
    /// Accepted operation nonces.
    pub consumed_operation_nonces: BTreeMap<String, ConsumedOperationNonce>,
    /// Every anchor ever accepted.
    pub anchors: BTreeMap<String, AnchorAuthorityRecord>,
    /// Existing anchor idempotency mapping.
    pub anchor_idempotency: BTreeMap<u32, BTreeMap<String, AnchorIdempotencyRecord>>,
    /// Current Provider records.
    pub person_providers: BTreeMap<String, PersonProviderRecord>,
    /// All prior Provider revisions.
    pub person_provider_history: BTreeMap<String, Vec<PersonProviderRecord>>,
    /// Permanent Service authority records.
    pub service_authorities: BTreeMap<String, ServiceAuthorityRecord>,
    /// Permanent Service identities.
    pub service_identities: BTreeMap<String, ServiceIdentity>,
    /// Permanent Service role-binding histories.
    pub service_binding_history: BTreeMap<String, Vec<ServiceRoleBindingHistoryRecord>>,
    /// Chain-owner-issued HostBindings.
    pub host_bindings: BTreeMap<String, HostBindingRecord>,
    /// Existing request-nonce ledger.
    pub consumed_request_nonces: BTreeMap<String, BTreeMap<String, u64>>,
    /// Existing governance-proof ledger.
    pub consumed_governance_proofs: BTreeMap<String, u64>,
    /// Existing Service binding credential ledger.
    pub consumed_service_binding_ids: BTreeMap<String, u64>,
    /// Next sequential legacy anchor number.
    pub next_anchor_seq: u64,
    /// Next participant id.
    pub next_participant_id: u32,
    /// Permanent per-collection backup high-waters.
    pub backup_collection_heads: BTreeMap<String, BTreeMap<String, BackupCollectionHighWater>>,
}

impl AuthorityFloor {
    /// Build the exact live floor projection from canonical state.
    pub fn from_state(state: &State) -> Self {
        let anchors = state
            .anchors
            .iter()
            .map(|(id, anchor)| {
                (
                    id.clone(),
                    AnchorAuthorityRecord {
                        anchor: anchor.clone(),
                        revoked_at: state.anchor_revocation_times.get(id).copied(),
                    },
                )
            })
            .collect();
        Self {
            version: state.authority_floor_version,
            host_claims: state.host_claims.clone(),
            host_claim_history: state.host_claim_history.clone(),
            person_tombstones: state.person_tombstones.clone(),
            hia_lifecycle: state.hia_lifecycle.clone(),
            authority_key_bindings: state.authority_key_bindings.clone(),
            reservations: state.host_reservations.clone(),
            reserved_hia_ids: state.reserved_hia_ids.clone(),
            consumed_reservation_nonces: state.consumed_reservation_nonces.clone(),
            consumed_operation_nonces: state.consumed_operation_nonces.clone(),
            anchors,
            anchor_idempotency: state.anchor_idempotency.clone(),
            person_providers: state.person_providers.clone(),
            person_provider_history: state.person_provider_history.clone(),
            service_authorities: state.service_authorities.clone(),
            service_identities: state.service_identities.clone(),
            service_binding_history: state.service_binding_records.clone(),
            host_bindings: state.host_bindings.clone(),
            consumed_request_nonces: state.consumed_request_nonces.clone(),
            consumed_governance_proofs: state.consumed_governance_proofs.clone(),
            consumed_service_binding_ids: state.consumed_service_binding_ids.clone(),
            next_anchor_seq: state.next_anchor_seq,
            next_participant_id: state.next_participant_id,
            backup_collection_heads: state.backup_collection_heads.clone(),
        }
    }

    /// Compare permanent facts while ignoring the version wrapper.
    #[must_use]
    pub fn same_facts(&self, other: &Self) -> bool {
        self.host_claims == other.host_claims
            && self.host_claim_history == other.host_claim_history
            && self.person_tombstones == other.person_tombstones
            && self.hia_lifecycle == other.hia_lifecycle
            && self.authority_key_bindings == other.authority_key_bindings
            && self.reservations == other.reservations
            && self.reserved_hia_ids == other.reserved_hia_ids
            && self.consumed_reservation_nonces == other.consumed_reservation_nonces
            && self.consumed_operation_nonces == other.consumed_operation_nonces
            && self.anchors == other.anchors
            && self.anchor_idempotency == other.anchor_idempotency
            && self.person_providers == other.person_providers
            && self.person_provider_history == other.person_provider_history
            && self.service_authorities == other.service_authorities
            && self.service_identities == other.service_identities
            && self.service_binding_history == other.service_binding_history
            && self.host_bindings == other.host_bindings
            && self.consumed_request_nonces == other.consumed_request_nonces
            && self.consumed_governance_proofs == other.consumed_governance_proofs
            && self.consumed_service_binding_ids == other.consumed_service_binding_ids
            && self.next_anchor_seq == other.next_anchor_seq
            && self.next_participant_id == other.next_participant_id
            && self.backup_collection_heads == other.backup_collection_heads
    }
}

fn claim_identity_equal(left: &HostClaim, right: &HostClaim) -> bool {
    left.profile == right.profile
        && left.host_id == right.host_id
        && left.host_key_binding_hash == right.host_key_binding_hash
        && left.person_id == right.person_id
        && left.reservation_kind == right.reservation_kind
        && left.provider_id == right.provider_id
        && left.provider_authorization_digest == right.provider_authorization_digest
        && left.person_authority == right.person_authority
        && left.recovery_authority == right.recovery_authority
        && left.hia_id == right.hia_id
        && left.reservation_id == right.reservation_id
        && left.reserved_at == right.reserved_at
}

fn claim_transition_ok(left: &HostClaim, right: &HostClaim) -> bool {
    if !claim_identity_equal(left, right) {
        return false;
    }
    match left.state {
        HostClaimState::Reserved => {
            right.state == HostClaimState::Reserved
                || right.state == HostClaimState::Active
                || right.state == HostClaimState::Retired
        }
        HostClaimState::Active => {
            right.state == HostClaimState::Active && left.activated_at == right.activated_at
                || (right.state == HostClaimState::Retired
                    && left.activated_at == right.activated_at
                    && right.retired_at.is_some()
                    && right.retirement_reason.is_some()
                    && right.retirement_id.is_some())
        }
        HostClaimState::Retired => left == right,
    }
}

fn anchor_transition_ok(left: &AnchorAuthorityRecord, right: &AnchorAuthorityRecord) -> bool {
    if left.anchor.revoked {
        return left == right;
    }
    let mut expected = left.anchor.clone();
    if right.anchor.revoked {
        expected.revoked = true;
    }
    expected == right.anchor
        && match (left.anchor.revoked, right.anchor.revoked) {
            (false, false) => left.revoked_at.is_none() && right.revoked_at.is_none(),
            (false, true) => left.revoked_at.is_none() && right.revoked_at.is_some(),
            _ => left.revoked_at == right.revoked_at,
        }
}

fn key_transition_ok(left: &AuthorityKeyBinding, right: &AuthorityKeyBinding) -> bool {
    left.key_did == right.key_did
        && left.role == right.role
        && left.principal_kind == right.principal_kind
        && left.principal_id == right.principal_id
        && left.verification_method == right.verification_method
        && left.bound_at == right.bound_at
        && match (left.retired_at, right.retired_at) {
            (None, _) => true,
            (Some(value), Some(next)) => value == next,
            (Some(_), None) => false,
        }
}

fn service_binding_transition_ok(
    left: &ServiceRoleBindingHistoryRecord,
    right: &ServiceRoleBindingHistoryRecord,
) -> bool {
    left.binding_sequence == right.binding_sequence
        && left.key_did == right.key_did
        && left.binding.verification_method == right.binding.verification_method
        && left.binding.role == right.binding.role
        && left.binding.scope == right.binding.scope
        && left.binding.authority == right.binding.authority
        && left.binding.epoch == right.binding.epoch
        && left.binding.valid_from == right.binding.valid_from
        && left.binding.valid_until == right.binding.valid_until
        && match (left.binding.state, right.binding.state) {
            (a, b) if a == b => true,
            (chain_sdk::ServiceRoleBindingState::Active, _) => true,
            _ => false,
        }
}

impl AuthorityFloor {
    /// Reject normal API transitions that remove or rewind permanent authority facts.
    pub fn validate_transition(&self, next: &Self, block_time: u64) -> Result<(), String> {
        for (host, claim) in &self.host_claims {
            let Some(next_claim) = next.host_claims.get(host) else {
                return Err(format!("HostClaim for {host} was deleted"));
            };
            if !claim_transition_ok(claim, next_claim) {
                return Err(format!("HostClaim for {host} changed illegally"));
            }
        }
        for (host, history) in &self.host_claim_history {
            let Some(next_history) = next.host_claim_history.get(host) else {
                return Err(format!("HostClaim history for {host} was deleted"));
            };
            if next_history.len() < history.len() || next_history[..history.len()] != history[..] {
                return Err(format!(
                    "HostClaim history for {host} was truncated or rewritten"
                ));
            }
        }
        for (authority_id, authority) in &self.service_authorities {
            if next.service_authorities.get(authority_id) != Some(authority) {
                return Err(format!(
                    "Service authority {authority_id} was removed or changed"
                ));
            }
        }
        for (person, tombstone) in &self.person_tombstones {
            if next.person_tombstones.get(person) != Some(tombstone) {
                return Err(format!(
                    "Person tombstone for {person} was removed or changed"
                ));
            }
        }
        for (hia, lifecycle) in &self.hia_lifecycle {
            let Some(next_lifecycle) = next.hia_lifecycle.get(hia) else {
                return Err(format!("HIA lifecycle for {hia} was deleted"));
            };
            if lifecycle.state != HiaState::Active && lifecycle != next_lifecycle {
                return Err(format!("terminal HIA lifecycle for {hia} changed"));
            }
            if lifecycle.state == HiaState::Active
                && next_lifecycle.state != HiaState::Active
                && next_lifecycle.terminal_at.is_none()
            {
                return Err(format!(
                    "terminal HIA lifecycle for {hia} has no terminal time"
                ));
            }
        }
        for (key, binding) in &self.authority_key_bindings {
            let Some(next_binding) = next.authority_key_bindings.get(key) else {
                return Err(format!("authority-key binding for {key} was deleted"));
            };
            if !key_transition_ok(binding, next_binding) {
                return Err(format!("authority-key binding for {key} changed illegally"));
            }
        }
        for (reservation, record) in &self.reservations {
            let Some(next_record) = next.reservations.get(reservation) else {
                return Err(format!("reservation {reservation} was deleted"));
            };
            if record.host_reservation != next_record.host_reservation
                || record.host_bootstrap_binding != next_record.host_bootstrap_binding
                || record.reserved_hia_id != next_record.reserved_hia_id
                || record.host_id != next_record.host_id
                || record.person_id != next_record.person_id
            {
                return Err(format!("reservation {reservation} identity changed"));
            }
        }
        for (id, reservation) in &self.reserved_hia_ids {
            if next.reserved_hia_ids.get(id) != Some(reservation) {
                return Err(format!("reserved HIA allocation {id} was deleted"));
            }
        }
        for (nonce, reservation) in &self.consumed_reservation_nonces {
            if next.consumed_reservation_nonces.get(nonce) != Some(reservation) {
                return Err(format!("reservation nonce {nonce} was removed"));
            }
        }
        for (nonce, operation) in &self.consumed_operation_nonces {
            if next.consumed_operation_nonces.get(nonce) != Some(operation) {
                return Err(format!("operation nonce {nonce} was removed or changed"));
            }
        }
        for (id, anchor) in &self.anchors {
            let Some(next_anchor) = next.anchors.get(id) else {
                return Err(format!("anchor {id} was deleted"));
            };
            if !anchor_transition_ok(anchor, next_anchor) {
                return Err(format!("anchor {id} identity/revocation changed illegally"));
            }
        }
        for (participant, records) in &self.anchor_idempotency {
            let Some(next_records) = next.anchor_idempotency.get(participant) else {
                return Err(format!(
                    "anchor idempotency for participant {participant} was removed"
                ));
            };
            for (key, value) in records {
                if next_records.get(key) != Some(value) {
                    return Err(format!("anchor idempotency {participant}/{key} changed"));
                }
            }
        }
        for (provider_id, record) in &self.person_providers {
            let Some(next_record) = next.person_providers.get(provider_id) else {
                return Err(format!("Provider {provider_id} was deleted"));
            };
            let old_history = self
                .person_provider_history
                .get(provider_id)
                .cloned()
                .unwrap_or_default();
            let new_history = next
                .person_provider_history
                .get(provider_id)
                .cloned()
                .unwrap_or_default();
            if new_history.len() < old_history.len()
                || new_history[..old_history.len()] != old_history[..]
            {
                return Err(format!(
                    "Provider {provider_id} history was truncated or changed"
                ));
            }
            if record != next_record
                && (next_record.revision != record.revision.saturating_add(1)
                    || new_history.len() != old_history.len() + 1
                    || new_history.last() != Some(record))
            {
                return Err(format!(
                    "Provider {provider_id} revision history is discontinuous"
                ));
            }
        }
        for (service_id, identity) in &self.service_identities {
            let Some(next_identity) = next.service_identities.get(service_id) else {
                return Err(format!("Service {service_id} was deleted"));
            };
            if identity.service_id != next_identity.service_id
                || identity.service_kind != next_identity.service_kind
            {
                return Err(format!("Service {service_id} identity changed"));
            }
            let old_records = self
                .service_binding_history
                .get(service_id)
                .cloned()
                .unwrap_or_default();
            let new_records = next
                .service_binding_history
                .get(service_id)
                .cloned()
                .unwrap_or_default();
            if new_records.len() < old_records.len() {
                return Err(format!("Service {service_id} role history was truncated"));
            }
            for (old, new) in old_records.iter().zip(new_records.iter()) {
                if !service_binding_transition_ok(old, new) {
                    return Err(format!(
                        "Service {service_id} role history changed illegally"
                    ));
                }
            }
            let projection: Vec<_> = new_records
                .iter()
                .map(|record| record.binding.clone())
                .collect();
            if !new_records.is_empty() && projection != next_identity.role_bindings {
                return Err(format!(
                    "Service {service_id} role_bindings is not the complete history projection"
                ));
            }
        }
        for (hash, binding) in &self.host_bindings {
            let Some(next_binding) = next.host_bindings.get(hash) else {
                return Err(format!("HostBinding {hash} was deleted"));
            };
            if binding.binding_hash != next_binding.binding_hash
                || binding.subject_kind != next_binding.subject_kind
                || binding.subject_id != next_binding.subject_id
                || binding.host_id != next_binding.host_id
                || binding.issuer_did != next_binding.issuer_did
                || binding.claims_json != next_binding.claims_json
                || binding.valid_until != next_binding.valid_until
                || binding.created_at != next_binding.created_at
            {
                return Err(format!("HostBinding {hash} identity changed"));
            }
            if binding.state == "revoked" && binding != next_binding {
                return Err(format!("revoked HostBinding {hash} changed"));
            }
        }
        if next.next_anchor_seq < self.next_anchor_seq
            || next.next_participant_id < self.next_participant_id
        {
            return Err("sequence counter regressed".into());
        }
        for (person, collections) in &self.backup_collection_heads {
            let Some(next_collections) = next.backup_collection_heads.get(person) else {
                return Err(format!("backup high-waters for {person} were removed"));
            };
            for (set, high_water) in collections {
                let Some(next_high) = next_collections.get(set) else {
                    return Err(format!("backup collection {set} high-water was removed"));
                };
                if next_high.revision < high_water.revision
                    || (next_high.revision == high_water.revision
                        && next_high.digest != high_water.digest)
                    || next_high.last_anchored_at < high_water.last_anchored_at
                {
                    return Err(format!("backup collection {set} high-water regressed"));
                }
            }
        }
        let _ = (next, block_time);
        Ok(())
    }
}

impl AuthorityFloor {
    /// Classify the first permanent-fact mismatch between live and snapshot floors.
    pub fn restore_regression(&self, snapshot: &Self) -> Option<&'static str> {
        let live = self;
        if snapshot.anchors != live.anchors {
            Some("ANCHOR_AUTHORITY_REGRESSION")
        } else if snapshot.person_providers != live.person_providers
            || snapshot.person_provider_history != live.person_provider_history
        {
            Some("PROVIDER_AUTHORITY_REGRESSION")
        } else if snapshot.service_authorities != live.service_authorities
            || snapshot.service_identities != live.service_identities
            || snapshot.service_binding_history != live.service_binding_history
        {
            Some("SERVICE_ROLE_AUTHORITY_REGRESSION")
        } else if snapshot.host_bindings != live.host_bindings {
            Some("HOST_ROLE_AUTHORITY_REGRESSION")
        } else if snapshot.authority_key_bindings != live.authority_key_bindings {
            let host_roles = live
                .authority_key_bindings
                .iter()
                .filter(|(_, binding)| {
                    binding.role == chain_sdk::did_sdk::host_lifecycle::AuthorityKeyRole::Host
                })
                .all(|(key, binding)| snapshot.authority_key_bindings.get(key) == Some(binding));
            if !host_roles {
                Some("HOST_ROLE_AUTHORITY_REGRESSION")
            } else {
                Some("KEY_ROLE_AUTHORITY_REGRESSION")
            }
        } else if snapshot.anchor_idempotency != live.anchor_idempotency
            || snapshot.consumed_request_nonces != live.consumed_request_nonces
            || snapshot.consumed_governance_proofs != live.consumed_governance_proofs
            || snapshot.consumed_service_binding_ids != live.consumed_service_binding_ids
            || snapshot.consumed_reservation_nonces != live.consumed_reservation_nonces
            || snapshot.consumed_operation_nonces != live.consumed_operation_nonces
            || snapshot.next_anchor_seq != live.next_anchor_seq
            || snapshot.next_participant_id != live.next_participant_id
        {
            Some("REPLAY_LEDGER_AUTHORITY_REGRESSION")
        } else if snapshot.backup_collection_heads != live.backup_collection_heads {
            Some("BACKUP_COLLECTION_HIGH_WATER_REGRESSION")
        } else if snapshot.version < live.version {
            Some("AUTHORITY_FLOOR_ROLLBACK")
        } else if snapshot.version != live.version
            || snapshot.host_claims != live.host_claims
            || snapshot.host_claim_history != live.host_claim_history
            || snapshot.person_tombstones != live.person_tombstones
            || snapshot.hia_lifecycle != live.hia_lifecycle
            || snapshot.reservations != live.reservations
            || snapshot.reserved_hia_ids != live.reserved_hia_ids
        {
            Some("AUTHORITY_FLOOR_MISMATCH")
        } else if !snapshot.same_facts(live) {
            Some("AUTHORITY_FLOOR_INCOMPLETE")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_nonce_difference_is_a_replay_ledger_regression() {
        let live = AuthorityFloor::from_state(&State::default());
        let mut snapshot = live.clone();
        snapshot.consumed_operation_nonces.insert(
            "aa".repeat(32),
            ConsumedOperationNonce::BackupHeadAnchor {
                signed_anchor_digest: format!("blake2b:{}", "11".repeat(32)),
                person_id: format!("person:{}", "22".repeat(16)),
                host_id: "did:key:z6MkmFTQAcaCqUyvehNZtzRetuhE7Q1UBfGRRymhgNwSNUtP".into(),
                backup_set_id: "A".repeat(43),
                revision: 1,
                digest: format!("blake2b:{}", "33".repeat(32)),
                outcome: "anchored".into(),
                state_version: 1,
                audit_id: 1,
            },
        );
        assert_eq!(snapshot.version, live.version);
        assert_eq!(
            live.restore_regression(&snapshot),
            Some("REPLAY_LEDGER_AUTHORITY_REGRESSION")
        );
    }
}
