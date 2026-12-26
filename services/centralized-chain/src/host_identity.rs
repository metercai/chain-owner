//! HostIdentityAnchor currentness and authority policy for chain-owner.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chain_sdk::did_sdk::host::{
    HOST_IDENTITY_STATUS_PROFILE, HostBindingAuthorityVerifier, HostBindingError,
    HostIdentityAnchor, HostIdentityStatus, HostIdentityStatusKind, HostKeyBinding,
    PrincipalHostBinding,
};
use chain_sdk::{AnchorRecord, AnchorSubject, AnchorType, ServiceKind};

use crate::state::State;

/// Active authority issuer DIDs exported by chain-owner's service registry.
#[derive(Debug, Clone, Default)]
pub struct HostAuthorityIssuers {
    address: BTreeSet<String>,
    service: BTreeSet<String>,
    active_services: BTreeSet<String>,
    active_participants: BTreeSet<u32>,
}

impl HostAuthorityIssuers {
    /// Build the authority sets from active service issuer bindings at `now`.
    pub fn from_state(state: &State, _now: u64) -> Self {
        let mut issuers = Self::default();
        for identity in state.service_identities.values() {
            if identity.state != chain_sdk::ServiceIdentityState::Active {
                continue;
            }
            issuers.active_services.insert(identity.service_id.clone());
        }
        for (participant_id, participant) in &state.participants {
            if participant.active {
                issuers.active_participants.insert(*participant_id);
            }
        }
        issuers
    }

    /// Add the chain-owner service's own HostBinding authority key for Service subjects.
    pub fn allow_service_authority(&mut self, issuer_did: impl Into<String>) {
        self.service.insert(issuer_did.into());
    }

    /// Allow a did:key derived from an active ServiceID issuer verification method.
    ///
    /// BaseGateway/AdvancedPlatform issuer methods authorize address HostBindings; a ChainOwner
    /// issuer method authorizes Service subjects.
    pub fn allow_issuer_did_key(
        &mut self,
        service_kind: ServiceKind,
        issuer_did_key: impl Into<String>,
    ) {
        let issuer_did_key = issuer_did_key.into();
        match service_kind {
            ServiceKind::BaseGateway | ServiceKind::AdvancedPlatform => {
                self.address.insert(issuer_did_key);
            }
            ServiceKind::ChainOwner => {
                self.service.insert(issuer_did_key);
            }
        }
    }

    /// Whether the binding's issuer may sign for its subject kind and current subject state.
    pub fn allows_binding(&self, binding: &PrincipalHostBinding) -> bool {
        match binding.claims.subject_kind.to_ascii_lowercase().as_str() {
            "address" => self.address.contains(&binding.claims.issuer),
            "service" => {
                self.service.contains(&binding.claims.issuer)
                    && self.active_services.contains(&binding.claims.subject_id)
            }
            "participant" => {
                self.service.contains(&binding.claims.issuer)
                    && binding
                        .claims
                        .subject_id
                        .parse::<u32>()
                        .ok()
                        .filter(|participant_id| {
                            participant_id.to_string() == binding.claims.subject_id
                        })
                        .is_some_and(|participant_id| {
                            self.active_participants.contains(&participant_id)
                        })
            }
            _ => false,
        }
    }
}

/// HostBinding authority verifier used for initial HostIdentityAnchor registration.
pub struct ChainOwnerHostBindingAuthority {
    allowed: HostAuthorityIssuers,
}

impl ChainOwnerHostBindingAuthority {
    /// Construct a verifier from a locked authority set.
    pub fn new(allowed: HostAuthorityIssuers) -> Self {
        Self { allowed }
    }
}

#[async_trait]
impl HostBindingAuthorityVerifier for ChainOwnerHostBindingAuthority {
    async fn verify(
        &self,
        binding: &PrincipalHostBinding,
        claims_input: &[u8],
    ) -> Result<(), HostBindingError> {
        binding.verify_did_key_authority_signature(claims_input)?;
        if !self.allowed.allows_binding(binding) {
            return Err(HostBindingError::AuthorityRejected(
                "issuer is not an active authority for this HostBinding subject kind".into(),
            ));
        }
        Ok(())
    }
}

/// Parsed current HostIdentityAnchor record and its Host-signed body.
#[derive(Debug, Clone)]
pub struct CurrentHostAnchor {
    /// Anchor id of the current record.
    pub anchor_id: String,
    /// Stored Anchor record.
    pub record: AnchorRecord,
    /// Parsed HostIdentityAnchor public payload.
    pub body: HostIdentityAnchor,
}

/// Find the current HostIdentityAnchor for `host_id`.
///
/// Currentness is derived from the Anchor registry itself: the highest anchor sequence for the
/// HostID is the current record. Historical anchors remain retrievable by id.
pub fn current_host_anchor(
    state: &State,
    host_id: &str,
) -> Result<Option<CurrentHostAnchor>, String> {
    let Some(candidate_ids) = state.anchor_ids_for_subject(host_id) else {
        return Ok(None);
    };
    let Some(record) = candidate_ids
        .iter()
        .filter_map(|anchor_id| state.anchors.get(anchor_id))
        .filter(|anchor| {
            anchor.anchor_type == AnchorType::HostIdentityAnchor
                && matches!(
                    anchor.subject.as_ref(),
                    Some(AnchorSubject::Host(host)) if host == host_id
                )
        })
        .max_by(|left, right| left.anchor_id.cmp(&right.anchor_id))
        .cloned()
    else {
        return Ok(None);
    };
    let public_payload = record
        .public_payload
        .clone()
        .ok_or_else(|| "HostIdentityAnchor record has no public payload".to_string())?;
    let body: HostIdentityAnchor = serde_json::from_value(public_payload)
        .map_err(|error| format!("invalid HostIdentityAnchor public payload: {error}"))?;
    if body.claim.host_key_binding.host_id != host_id {
        return Err("HostIdentityAnchor HostID does not match its subject".into());
    }
    Ok(Some(CurrentHostAnchor {
        anchor_id: record.anchor_id.clone(),
        record,
        body,
    }))
}

/// Build the currentness status for the current HostIdentityAnchor.
pub fn currentness_status(
    current: &CurrentHostAnchor,
    now: u64,
) -> Result<HostIdentityStatus, String> {
    let binding = &current.body.claim.host_key_binding;
    let expiry = effective_expiry(current.record.valid_until, binding);
    let status = if current.record.revoked {
        HostIdentityStatusKind::Revoked
    } else if !binding.is_valid_at(now) || expiry.is_some_and(|end| now >= end) {
        HostIdentityStatusKind::Expired
    } else {
        HostIdentityStatusKind::Active
    };
    let status = HostIdentityStatus {
        profile: HOST_IDENTITY_STATUS_PROFILE.into(),
        host_id: binding.host_id.clone(),
        host_key_binding_hash: binding.binding_hash(),
        current_anchor_id: current.anchor_id.clone(),
        status,
        issued_at: now,
        valid_until: expiry.filter(|end| *end > now),
    };
    status.validate().map_err(|error| error.to_string())?;
    Ok(status)
}

fn effective_expiry(record_valid_until: u64, binding: &HostKeyBinding) -> Option<u64> {
    let record_expiry = (record_valid_until != 0).then_some(record_valid_until);
    match (record_expiry, binding.valid_until) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}
