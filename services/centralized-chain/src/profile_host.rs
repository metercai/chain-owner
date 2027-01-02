//! Profile Host v4 state machine, permanent authority records and signed read models.
//!
//! Wire objects and their signature/digest algorithms come from did-sdk. This module owns only
//! chain-owner state transitions and the composition of receipts/currentness values.

use chain_sdk::did_sdk::host_lifecycle::{
    self as hl, AuthorityKeyRole, AuthorityPrincipalKind, HiaState, HostClaim, HostClaimState,
    HostReservation, HostReservationCancel, HostRetirementAttestation, HostRetirementReason,
    ProviderHostActivation, RecoveryTransitionV2, ReservationKind, RetirementClaimState,
    RetirementIdInput,
};
use chain_sdk::did_sdk::person_control::{
    BACKUP_HEAD_ANCHOR_DOMAIN, BackupHead, PersonControlState, PersonDeletion,
    PersonDeletionReceipt, verify_object_signature,
};
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::{AnchorRecord, AnchorSubject, AnchorType};

use crate::key_registry;
use crate::profile_host_state::{
    BackupCollectionHighWater, ConsumedOperationNonce, HiaLifecycleRecord, HostClaimEvent,
    HostReservationIndexRecord,
};
use crate::state::State;
use crate::transition::{TransitionContext, TransitionError, TransitionOutcome};

fn conflict(code: &'static str, message: impl Into<String>) -> TransitionError {
    TransitionError::conflict(code, message)
}

fn gone(code: &'static str, message: impl Into<String>) -> TransitionError {
    TransitionError::new(410, code, message)
}

fn invalid(code: &'static str, message: impl Into<String>) -> TransitionError {
    TransitionError::unprocessable(code, message)
}

fn map_reservation_shape(error: hl::HostLifecycleError) -> TransitionError {
    match error {
        hl::HostLifecycleError::InvalidSignature(_) => {
            invalid("INVALID_HOST_RESERVATION_SIGNATURE", error.to_string())
        }
        hl::HostLifecycleError::InvalidHostKeyBinding(message)
            if message.to_ascii_lowercase().contains("valid_until") =>
        {
            invalid("HOST_KEY_BINDING_EXPIRED", message)
        }
        hl::HostLifecycleError::InvalidHostKeyBinding(message) => {
            invalid("INVALID_HOST_KEY_BINDING", message)
        }
        other => invalid("INVALID_HOST_RESERVATION", other.to_string()),
    }
}

fn map_activation_shape(error: hl::HostLifecycleError) -> TransitionError {
    match error {
        hl::HostLifecycleError::InvalidSignature(_) => {
            invalid("INVALID_PROVIDER_HOST_ACTIVATION", error.to_string())
        }
        other => invalid("INVALID_PROVIDER_HOST_ACTIVATION", other.to_string()),
    }
}

fn map_migration_shape(error: hl::HostLifecycleError) -> TransitionError {
    match error {
        hl::HostLifecycleError::InvalidSignature(_) => {
            invalid("INVALID_RECOVERY_TRANSITION", error.to_string())
        }
        other => invalid("INVALID_RECOVERY_TRANSITION", other.to_string()),
    }
}

fn map_cancel_shape(error: hl::HostLifecycleError) -> TransitionError {
    match error {
        hl::HostLifecycleError::InvalidSignature(_) => {
            invalid("INVALID_CANCEL_RESERVATION", error.to_string())
        }
        other => invalid("INVALID_CANCEL_RESERVATION", other.to_string()),
    }
}

/// Outcome of a reservation-create call before the chain-owner signature is filled.
#[allow(clippy::large_enum_variant)]
pub enum ReservationCreateOutcome {
    /// Exact replay of an already accepted reservation.
    Replay(hl::HostReservationReceiptPayload),
    /// Newly inserted reservation. The caller must sign its bootstrap binding and finalize.
    Pending {
        /// Reservation id to finalize.
        reservation_id: String,
        /// Exact bytes to sign.
        signing_input: Vec<u8>,
    },
}

/// Outcome of a migration activation before its retirement leaf is signed.
#[allow(clippy::large_enum_variant)]
pub enum MigrationActivationOutcome {
    /// Exact replay of the still-current transition.
    Replay(hl::HostMigrationActivationReceiptPayload),
    /// Newly applied transition. The caller must sign the leaf and finalize.
    Pending {
        /// Reservation id holding the unsigned retirement leaf.
        reservation_id: String,
        /// Exact bytes to sign with the chain-owner attestation signer.
        signing_input: Vec<u8>,
    },
}

/// Outcome of Profile Person deletion before its retirement leaf is signed.
#[allow(clippy::large_enum_variant)]
pub enum PersonDeletionOutcome {
    /// Exact replay of the stored deletion.
    Replay(hl::HostDeletionResultPayload),
    /// Newly applied deletion. The caller must sign the leaf and finalize.
    Pending {
        /// PersonDeletion body nonce identifying the pending operation.
        nonce: String,
        /// Exact bytes to sign with the chain-owner attestation signer.
        signing_input: Vec<u8>,
    },
}

fn signer_did(ctx: &TransitionContext) -> String {
    ctx.trusted_signer_dids.first().cloned().unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn event_for(
    claim: &HostClaim,
    event: &str,
    seq: u64,
    at: u64,
    state_version: u64,
    audit_id: u64,
    reason: Option<HostRetirementReason>,
    retirement_id: Option<&str>,
) -> HostClaimEvent {
    HostClaimEvent {
        host_id: claim.host_id.clone(),
        sequence: seq,
        event: event.to_string(),
        at,
        state_version,
        audit_id,
        reservation_id: claim.reservation_id.clone(),
        retirement_reason: reason.map(|value| {
            match value {
                HostRetirementReason::ProfileAbandoned => "profile_abandoned",
                HostRetirementReason::CancelledReservation => "cancelled_reservation",
                HostRetirementReason::Migration => "migration",
                HostRetirementReason::PersonDeletion => "person_deletion",
            }
            .to_string()
        }),
        retirement_id: retirement_id.map(str::to_string),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_event(
    state: &mut State,
    claim: &HostClaim,
    event: &str,
    at: u64,
    state_version: u64,
    audit_id: u64,
    reason: Option<HostRetirementReason>,
    retirement_id: Option<&str>,
) {
    let sequence = state
        .host_claim_history
        .get(&claim.host_id)
        .map_or(1, |events| events.len() as u64 + 1);
    state
        .host_claim_history
        .entry(claim.host_id.clone())
        .or_default()
        .push(event_for(
            claim,
            event,
            sequence,
            at,
            state_version,
            audit_id,
            reason,
            retirement_id,
        ));
}

fn retirement_id(
    claim: &HostClaim,
    previous: RetirementClaimState,
    reason: HostRetirementReason,
    nonce: &str,
) -> Result<String, TransitionError> {
    RetirementIdInput {
        host_id: claim.host_id.clone(),
        host_key_binding_hash: claim.host_key_binding_hash.clone(),
        hia_id: claim.hia_id.clone(),
        person_id: claim.person_id.clone(),
        reservation_id: claim.reservation_id.clone(),
        reservation_kind: claim.reservation_kind,
        previous_claim_state: previous,
        retirement_reason: reason,
        trigger_nonce: nonce.to_string(),
    }
    .retirement_id()
    .map_err(|error| invalid("INVALID_RECOVERY_TRANSITION", error.to_string()))
}

fn retire_claim(
    state: &mut State,
    host_id: &str,
    at: u64,
    reason: HostRetirementReason,
    retirement_id: &str,
    state_version: u64,
    audit_id: u64,
) -> Result<HostClaim, TransitionError> {
    let claim = state
        .host_claims
        .get_mut(host_id)
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "retiring HostClaim does not exist"))?;
    claim.state = HostClaimState::Retired;
    claim.retired_at = Some(at);
    claim.retirement_reason = Some(reason);
    claim.retirement_id = Some(retirement_id.to_string());
    let retirement = claim.clone();
    let sequence = state
        .host_claim_history
        .get(host_id)
        .map_or(1, |events| events.len() as u64 + 1);
    state
        .host_claim_history
        .entry(host_id.to_string())
        .or_default()
        .push(event_for(
            &retirement,
            "retired",
            sequence,
            at,
            state_version,
            audit_id,
            Some(reason),
            Some(retirement_id),
        ));
    key_registry::retire_key(state, host_id, at);
    Ok(retirement)
}

fn retire_person_authority_keys(state: &mut State, person_id: &str, at: u64) {
    let keys: Vec<String> = state
        .authority_key_bindings
        .values()
        .filter(|binding| {
            binding.principal_kind == AuthorityPrincipalKind::Person
                && binding.principal_id == person_id
                && matches!(
                    binding.role,
                    AuthorityKeyRole::PersonAuthority | AuthorityKeyRole::PersonRecovery
                )
                && binding.retired_at.is_none()
        })
        .map(|binding| binding.key_did.clone())
        .collect();
    for key in keys {
        key_registry::retire_key(state, &key, at);
    }
}

fn ensure_key_unbound(
    state: &State,
    key: &str,
    host_role_error: bool,
) -> Result<(), TransitionError> {
    if let Some(binding) = state.authority_key_bindings.get(key) {
        if host_role_error && binding.role == AuthorityKeyRole::Host {
            return Err(conflict(
                "HOST_ROLE_HISTORY_FORBIDDEN",
                "HostID already has permanent Host role history",
            ));
        }
        return Err(conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "Ed25519 key already has a permanent authority-role binding",
        ));
    }
    Ok(())
}

fn ensure_target_host_unused(state: &State, host_id: &str) -> Result<(), TransitionError> {
    if let Some(binding) = state.authority_key_bindings.get(host_id) {
        if binding.role == AuthorityKeyRole::Host {
            return Err(conflict(
                "HOST_ROLE_HISTORY_FORBIDDEN",
                "HostID has prior Host role history",
            ));
        }
        return Err(conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "HostID is already another authority-role key",
        ));
    }
    if state.host_claims.contains_key(host_id)
        || state
            .person_control_states
            .values()
            .any(|pcs| pcs.active_host.host_id == host_id)
    {
        return Err(conflict(
            "HOST_ID_ALREADY_CLAIMED",
            "HostID already has a HostClaim or active PCS",
        ));
    }
    if state.anchors.values().any(|anchor| {
        anchor.anchor_type == AnchorType::HostIdentityAnchor
            && anchor.issuer_did == host_id
            && anchor.profile.as_deref() != Some("host.identity-anchor/v3")
    }) || state.anchors.values().any(|anchor| {
        anchor.profile.as_deref() == Some("host.identity-anchor/v3")
            && (anchor.issuer_did == host_id
                || matches!(anchor.subject.as_ref(), Some(AnchorSubject::Host(value)) if value == host_id))
    }) {
        return Err(conflict("HOST_IDENTITY_ALREADY_REGISTERED", "HostID already has a HostIdentityAnchor"));
    }
    if state
        .host_bindings
        .values()
        .any(|binding| binding.host_id == host_id)
    {
        return Err(conflict(
            "HOST_HAS_SERVICE_ROLE",
            "HostID has prior Service/Participant HostBinding history",
        ));
    }
    if state.anchors.values().any(|anchor| {
        anchor
            .issuer_host
            .as_ref()
            .is_some_and(|host| host.host_id == host_id)
            || anchor.subject_host.as_deref() == Some(host_id)
    }) {
        return Err(conflict(
            "HOST_HAS_SERVICE_ROLE",
            "HostID has prior anchor host-use history",
        ));
    }
    Ok(())
}

fn ensure_provider(
    state: &State,
    provider_id: &str,
    now: u64,
    public_key: Option<[u8; 32]>,
) -> Result<([u8; 32], String), TransitionError> {
    let provider = state
        .person_providers
        .get(provider_id)
        .ok_or_else(|| conflict("PERSON_PROVIDER_NOT_ACTIVE", "Provider is not registered"))?;
    if !provider.is_active_at(now) {
        return Err(conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "Provider is not active and current",
        ));
    }
    let key = public_key.ok_or_else(|| {
        conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "Provider issuer key could not be resolved",
        )
    })?;
    let key_did = encode_did_key(&key);
    let binding = state.authority_key_bindings.get(&key_did).ok_or_else(|| {
        conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "Provider issuer key has no registered lifetime",
        )
    })?;
    if binding.role != AuthorityKeyRole::ProviderIssuer
        || binding.principal_kind != AuthorityPrincipalKind::Provider
        || binding.principal_id != provider_id
        || binding.verification_method.as_deref() != Some(provider.verification_method.as_str())
        || binding.retired_at.is_some()
    {
        return Err(conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "Provider record does not name its current active issuer-key lifetime",
        ));
    }
    if provider.valid_until.is_some_and(|until| now > until) {
        return Err(conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "Provider validity has elapsed",
        ));
    }
    Ok((key, key_did))
}

fn unresolved_claims_for_person(state: &State, person_id: &str) -> usize {
    state
        .host_claims
        .values()
        .filter(|claim| claim.person_id == person_id && claim.state == HostClaimState::Reserved)
        .count()
}

fn nonce_is_used(state: &State, nonce: &str) -> bool {
    state.consumed_reservation_nonces.contains_key(nonce)
        || state.consumed_operation_nonces.contains_key(nonce)
}

/// Create a HostReservation or return its exact replay.
#[allow(clippy::too_many_arguments)]
pub fn create_reservation(
    state: &mut State,
    ctx: &TransitionContext,
    reservation: HostReservation,
    provider_public_key: Option<[u8; 32]>,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<ReservationCreateOutcome>, TransitionError> {
    reservation
        .validate_at(ctx.block_time)
        .map_err(map_reservation_shape)?;
    reservation
        .verify_role_signatures_without_current_recovery_authority()
        .map_err(|error| invalid("INVALID_HOST_RESERVATION_SIGNATURE", error.to_string()))?;
    let reservation_id = reservation
        .reservation_id()
        .map_err(map_reservation_shape)?;
    let hia_id = reservation
        .reserved_hia_id()
        .map_err(map_reservation_shape)?;
    let digest = reservation
        .reservation_digest()
        .map_err(map_reservation_shape)?;
    let nonce = reservation.body.reservation_nonce.clone();

    if let Some(existing) = state.host_reservations.get(&reservation_id) {
        if existing.reservation_digest != digest || existing.host_reservation != reservation {
            return Err(conflict(
                "RESERVATION_ID_CONFLICT",
                "reservation id already names a different signed reservation",
            ));
        }
        let claim = state
            .host_claims
            .get(&existing.host_id)
            .cloned()
            .ok_or_else(|| {
                conflict(
                    "HOST_CLAIM_NOT_FOUND",
                    "stored reservation has no HostClaim",
                )
            })?;
        return match claim.state {
            HostClaimState::Reserved => Ok(TransitionOutcome::unchanged(
                ReservationCreateOutcome::Replay(hl::HostReservationReceiptPayload {
                    host_reservation: existing.host_reservation.clone(),
                    host_bootstrap_binding: existing.host_bootstrap_binding.clone(),
                    host_claim: claim,
                }),
            )),
            HostClaimState::Active => Err(conflict(
                "RESERVATION_ALREADY_ACTIVATED",
                "reservation is already active",
            )),
            HostClaimState::Retired => Err(gone(
                "HOST_CLAIM_RETIRED",
                "reservation HostClaim is retired",
            )),
        };
    }
    if nonce_is_used(state, &nonce) {
        return Err(conflict(
            "RESERVATION_NONCE_REUSED",
            "reservation nonce was already consumed",
        ));
    }
    if state.reserved_hia_ids.contains_key(&hia_id) || state.anchors.contains_key(&hia_id) {
        return Err(conflict(
            "HIA_ID_COLLISION",
            "derived HIA id already exists or is reserved",
        ));
    }
    if state.host_claims.contains_key(&reservation.body.host_id)
        || state
            .person_control_states
            .values()
            .any(|pcs| pcs.active_host.host_id == reservation.body.host_id)
    {
        return Err(conflict(
            "HOST_ID_ALREADY_CLAIMED",
            "target Host is already claimed",
        ));
    }
    if state
        .person_tombstones
        .contains_key(&reservation.body.person_id)
        || state
            .person_deletion_tombstones
            .contains_key(&reservation.body.person_id)
    {
        return Err(gone(
            "PERSON_TOMBSTONED",
            "PersonID is permanently tombstoned",
        ));
    }
    ensure_target_host_unused(state, &reservation.body.host_id)?;
    ensure_key_unbound(state, &reservation.body.person_authority, false)?;
    ensure_key_unbound(state, &reservation.body.recovery_authority, false)?;
    match reservation.body.kind {
        ReservationKind::Enrollment => {
            if state
                .host_claims
                .values()
                .any(|claim| claim.person_id == reservation.body.person_id)
            {
                return Err(conflict(
                    "PERSON_ALREADY_HAS_ACTIVE_HOST",
                    "PersonID already has or had a HostClaim",
                ));
            }
            if state
                .person_control_states
                .contains_key(&reservation.body.person_id)
            {
                return Err(conflict(
                    "PERSON_CONTROL_STATE_ALREADY_EXISTS",
                    "PersonControlState already exists",
                ));
            }
            if unresolved_claims_for_person(state, &reservation.body.person_id) > 0 {
                return Err(conflict(
                    "PERSON_RESERVATION_LIMIT",
                    "Person already has an unresolved reservation",
                ));
            }
            let provider_id = reservation
                .body
                .provider_id
                .as_deref()
                .ok_or_else(|| invalid("INVALID_HOST_RESERVATION", "missing provider_id"))?;
            let auth = reservation
                .body
                .provider_authorization
                .as_ref()
                .ok_or_else(|| {
                    invalid(
                        "INVALID_PROVIDER_AUTHORIZATION",
                        "missing provider authorization",
                    )
                })?;
            if auth.issued_at > ctx.block_time.saturating_add(300) {
                return Err(invalid(
                    "INVALID_PROVIDER_AUTHORIZATION",
                    "provider authorization is too far in the future",
                ));
            }
            let (key, _) =
                ensure_provider(state, provider_id, ctx.block_time, provider_public_key)?;
            let provider = state.person_providers.get(provider_id).ok_or_else(|| {
                invalid(
                    "INVALID_PROVIDER_AUTHORIZATION",
                    "Provider disappeared during authorization validation",
                )
            })?;
            if auth.provider_service_id != provider.service_id
                || auth.verification_method != provider.verification_method
            {
                return Err(invalid(
                    "INVALID_PROVIDER_AUTHORIZATION",
                    "Provider authorization service identity or verification method does not match the active Provider record",
                ));
            }
            auth.validate_at(ctx.block_time)
                .map_err(|error| invalid("INVALID_PROVIDER_AUTHORIZATION", error.to_string()))?;
            auth.verify_provider_signature(&key)
                .map_err(|error| invalid("INVALID_PROVIDER_AUTHORIZATION", error.to_string()))?;
            auth.verify_matches_reservation_body(&reservation.body)
                .map_err(|error| invalid("INVALID_PROVIDER_AUTHORIZATION", error.to_string()))?;
            auth.provider_authorization_digest()
                .map_err(|error| invalid("INVALID_PROVIDER_AUTHORIZATION", error.to_string()))?;
        }
        ReservationKind::Migration => {
            let current = state
                .person_control_states
                .get(&reservation.body.person_id)
                .cloned()
                .ok_or_else(|| {
                    conflict(
                        "PCS_EPOCH_STALE",
                        "migration requires a current PersonControlState",
                    )
                })?;
            if current.epoch != reservation.body.previous_epoch.unwrap_or_default() {
                return Err(conflict("PCS_EPOCH_STALE", "previous_epoch is not current"));
            }
            if current.state_digest
                != reservation
                    .body
                    .previous_state_digest
                    .clone()
                    .unwrap_or_default()
            {
                return Err(conflict(
                    "PCS_STATE_DIGEST_MISMATCH",
                    "previous_state_digest is not current",
                ));
            }
            if unresolved_claims_for_person(state, &reservation.body.person_id) > 0 {
                return Err(conflict(
                    "PERSON_RESERVATION_LIMIT",
                    "Person already has an unresolved reservation",
                ));
            }
            let source = state
                .host_claims
                .get(&current.active_host.host_id)
                .cloned()
                .ok_or_else(|| conflict("PCS_EPOCH_STALE", "current PCS Host has no HostClaim"))?;
            if source.state != HostClaimState::Active
                || source.hia_id != current.active_host.hia_id
                || source.host_key_binding_hash != current.active_host.host_key_binding_hash
                || source.person_id != current.person_id
            {
                return Err(conflict(
                    "PCS_EPOCH_STALE",
                    "source HostClaim does not match current PCS",
                ));
            }
            match state.hia_lifecycle.get(&current.active_host.hia_id) {
                Some(record) if record.state == HiaState::Retired => {
                    return Err(conflict("PCS_EPOCH_STALE", "source HIA is retired"));
                }
                Some(_) => {}
                None => {
                    return Err(conflict(
                        "PCS_EPOCH_STALE",
                        "source HIA lifecycle is missing",
                    ));
                }
            }
            reservation
                .verify_migration_for_state(&current)
                .map_err(|error| {
                    invalid("INVALID_HOST_RESERVATION_SIGNATURE", error.to_string())
                })?;
        }
    }

    let binding = hl::HostBootstrapBinding {
        profile: hl::HOST_BOOTSTRAP_BINDING_PROFILE.to_string(),
        reservation_id: reservation_id.clone(),
        reserved_hia_id: hia_id.clone(),
        reservation_kind: reservation.body.kind,
        reservation_digest: digest.clone(),
        host_id: reservation.body.host_id.clone(),
        host_key_binding_hash: reservation.body.host_key_binding_hash.clone(),
        issued_at: ctx.block_time,
        signer: signer_did(ctx),
        signature: String::new(),
    };
    let signing_input = binding.signing_input().map_err(map_reservation_shape)?;
    let claim = HostClaim {
        profile: hl::HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
        host_id: reservation.body.host_id.clone(),
        host_key_binding_hash: reservation.body.host_key_binding_hash.clone(),
        person_id: reservation.body.person_id.clone(),
        reservation_kind: reservation.body.kind,
        provider_id: reservation.body.provider_id.clone(),
        provider_authorization_digest: reservation.body.provider_authorization_digest.clone(),
        person_authority: reservation.body.person_authority.clone(),
        recovery_authority: reservation.body.recovery_authority.clone(),
        hia_id: hia_id.clone(),
        reservation_id: reservation_id.clone(),
        state: HostClaimState::Reserved,
        reserved_at: ctx.block_time,
        activated_at: None,
        retired_at: None,
        retirement_reason: None,
        retirement_id: None,
    };
    claim.validate().map_err(map_reservation_shape)?;
    key_registry::bind_key(
        state,
        &reservation.body.host_id,
        AuthorityKeyRole::Host,
        AuthorityPrincipalKind::Host,
        &reservation.body.host_id,
        None,
        ctx.block_time,
        &ctx.trusted_signer_dids,
    )?;
    key_registry::bind_key(
        state,
        &reservation.body.person_authority,
        AuthorityKeyRole::PersonAuthority,
        AuthorityPrincipalKind::Person,
        &reservation.body.person_id,
        None,
        ctx.block_time,
        &ctx.trusted_signer_dids,
    )?;
    key_registry::bind_key(
        state,
        &reservation.body.recovery_authority,
        AuthorityKeyRole::PersonRecovery,
        AuthorityPrincipalKind::Person,
        &reservation.body.person_id,
        None,
        ctx.block_time,
        &ctx.trusted_signer_dids,
    )?;
    state
        .host_claims
        .insert(claim.host_id.clone(), claim.clone());
    append_event(
        state,
        &claim,
        "reserved",
        ctx.block_time,
        state_version,
        audit_id,
        None,
        None,
    );
    state
        .reserved_hia_ids
        .insert(hia_id.clone(), reservation_id.clone());
    state
        .consumed_reservation_nonces
        .insert(nonce, reservation_id.clone());
    state.host_reservations.insert(
        reservation_id.clone(),
        HostReservationIndexRecord {
            reservation_id: reservation_id.clone(),
            reserved_hia_id: hia_id,
            reservation_nonce: reservation.body.reservation_nonce.clone(),
            host_id: reservation.body.host_id.clone(),
            person_id: reservation.body.person_id.clone(),
            reservation_kind: reservation.body.kind,
            reservation_digest: digest,
            host_reservation: reservation.clone(),
            host_bootstrap_binding: binding.clone(),
            provider_authorization_key: provider_public_key,
            provider_host_activation: None,
            activation_provider_key: None,
            recovery_transition: None,
            activation_previous_recovery_authority: None,
            migration_source_reservation_id: None,
            cancellation: None,
            cancellation_recovery_authority: None,
            retirement_attestation: None,
        },
    );
    Ok(TransitionOutcome::changed(
        ReservationCreateOutcome::Pending {
            reservation_id,
            signing_input,
        },
    ))
}

/// Insert the chain-owner signature into the pending bootstrap binding.
pub fn finish_bootstrap(
    state: &mut State,
    reservation_id: &str,
    signature: &str,
) -> Result<hl::HostReservationReceiptPayload, TransitionError> {
    let record = state
        .host_reservations
        .get_mut(reservation_id)
        .ok_or_else(|| {
            conflict(
                "HOST_RESERVATION_NOT_FOUND",
                "pending reservation disappeared",
            )
        })?;
    record.host_bootstrap_binding.signature = signature.to_string();
    record
        .host_bootstrap_binding
        .validate()
        .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_BINDING", error.to_string()))?;
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "reservation has no HostClaim"))?;
    Ok(hl::HostReservationReceiptPayload {
        host_reservation: record.host_reservation.clone(),
        host_bootstrap_binding: record.host_bootstrap_binding.clone(),
        host_claim: claim,
    })
}

fn claim_matches_reservation(
    claim: &HostClaim,
    reservation: &HostReservation,
) -> Result<(), TransitionError> {
    let reserved_hia = reservation
        .reserved_hia_id()
        .map_err(map_reservation_shape)?;
    if claim.state != HostClaimState::Reserved
        || claim.reservation_id
            != reservation
                .reservation_id()
                .map_err(map_reservation_shape)?
        || claim.host_id != reservation.body.host_id
        || claim.host_key_binding_hash != reservation.body.host_key_binding_hash
        || claim.person_id != reservation.body.person_id
        || claim.reservation_kind != reservation.body.kind
        || claim.provider_id != reservation.body.provider_id
        || claim.provider_authorization_digest != reservation.body.provider_authorization_digest
        || claim.person_authority != reservation.body.person_authority
        || claim.recovery_authority != reservation.body.recovery_authority
        || claim.hia_id != reserved_hia
    {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "HostClaim does not match the reservation",
        ));
    }
    Ok(())
}

fn hia_anchor_for(
    hia: &hl::HostIdentityAnchorV3,
    binding: &hl::HostBootstrapBinding,
    now: u64,
) -> Result<AnchorRecord, TransitionError> {
    let payload_hash = hia
        .host_identity_anchor_hash()
        .map_err(|error| invalid("INVALID_HOST_IDENTITY_ANCHOR", error.to_string()))?;
    let public_payload =
        serde_json::to_value(hia).map_err(|error| TransitionError::internal(error.to_string()))?;
    if hia.host_bootstrap_binding != *binding {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_BINDING",
            "HIA does not embed the exact stored bootstrap binding",
        ));
    }
    hia.verify_host_signature()
        .map_err(|error| invalid("INVALID_HOST_IDENTITY_ANCHOR", error.to_string()))?;
    Ok(AnchorRecord {
        anchor_id: hia.anchor_id.clone(),
        anchor_type: AnchorType::HostIdentityAnchor,
        submitter_id: 0,
        issuer_did: hia.host_id.clone(),
        delegated_by_did: None,
        payload_hash,
        revoked: false,
        created_at: now,
        valid_until: 0,
        subject: Some(AnchorSubject::Host(hia.host_id.clone())),
        public_payload: Some(public_payload),
        service_id: None,
        profile: Some(hl::HOST_IDENTITY_ANCHOR_V3_PROFILE.to_string()),
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    })
}

fn ensure_hia_acceptance(
    hia: &hl::HostIdentityAnchorV3,
    acceptance: &hl::HostBootstrapAcceptance,
    claim: &HostClaim,
    binding: &hl::HostBootstrapBinding,
) -> Result<(), TransitionError> {
    acceptance
        .validate()
        .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_ACCEPTANCE", error.to_string()))?;
    acceptance
        .validate_against_binding(binding)
        .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_ACCEPTANCE", error.to_string()))?;
    if acceptance.host_bootstrap_binding_hash
        != binding
            .host_bootstrap_binding_hash()
            .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_BINDING", error.to_string()))?
    {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_ACCEPTANCE",
            "acceptance does not bind the stored binding",
        ));
    }
    if acceptance.person_id != claim.person_id
        || acceptance.person_authority != claim.person_authority
        || acceptance.recovery_authority != claim.recovery_authority
    {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_ACCEPTANCE",
            "acceptance Person/authority fields do not match HostClaim",
        ));
    }
    if hia.host_bootstrap_acceptance_hash
        != acceptance
            .host_bootstrap_acceptance_hash()
            .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_ACCEPTANCE", error.to_string()))?
    {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_ACCEPTANCE",
            "acceptance hash does not match the HIA",
        ));
    }
    acceptance
        .verify_host_signature()
        .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_ACCEPTANCE", error.to_string()))
        .and_then(|_| {
            hia.verify_against_acceptance(acceptance)
                .map_err(|error| invalid("INVALID_HOST_IDENTITY_ANCHOR", error.to_string()))
        })
}

fn system_submitter_id(state: &State) -> u32 {
    state
        .participants
        .values()
        .filter(|participant| {
            participant.active && participant.chain_role == chain_sdk::ChainRole::ChainOwner
        })
        .map(|participant| participant.participant_id)
        .min()
        .unwrap_or(0)
}

fn activation_replay(
    state: &State,
    record: &HostReservationIndexRecord,
    activation: &ProviderHostActivation,
) -> Result<Option<hl::HostEnrollmentActivationReceiptPayload>, TransitionError> {
    let Some(stored) = record.provider_host_activation.as_ref() else {
        return Ok(None);
    };
    if stored != activation {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "a different enrollment activation was already accepted",
        ));
    }
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::internal("original enrollment activation HostClaim is unavailable")
        })?;
    match claim.state {
        HostClaimState::Retired => Err(gone("HOST_CLAIM_RETIRED", "HostClaim is retired")),
        HostClaimState::Reserved => Err(TransitionError::internal(
            "original enrollment activation HostClaim is still reserved",
        )),
        HostClaimState::Active => {
            let activated = state
                .host_claim_history
                .get(&record.host_id)
                .into_iter()
                .flatten()
                .filter(|event| {
                    event.event == "activated"
                        && event.host_id == record.host_id
                        && event.reservation_id == record.reservation_id
                })
                .collect::<Vec<_>>();
            let [activated] = activated.as_slice() else {
                return Err(TransitionError::internal(
                    "original enrollment activation event metadata is unavailable",
                ));
            };
            if activated.sequence != 2 {
                return Err(TransitionError::internal(
                    "original enrollment activation event sequence is invalid",
                ));
            }
            let pcs = PersonControlState::initial(&activation.initial_registration.body).map_err(
                |error| {
                    TransitionError::internal(format!(
                        "original enrollment activation PCS is unavailable: {error}"
                    ))
                },
            )?;
            let reservation = &record.host_reservation;
            let hia_id = reservation.reserved_hia_id().map_err(|error| {
                TransitionError::internal(format!(
                    "original enrollment reservation HIA ID is unavailable: {error}"
                ))
            })?;
            let original_claim = HostClaim {
                profile: hl::HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
                host_id: reservation.body.host_id.clone(),
                host_key_binding_hash: reservation.body.host_key_binding_hash.clone(),
                person_id: reservation.body.person_id.clone(),
                reservation_kind: reservation.body.kind,
                provider_id: reservation.body.provider_id.clone(),
                provider_authorization_digest: reservation
                    .body
                    .provider_authorization_digest
                    .clone(),
                person_authority: reservation.body.person_authority.clone(),
                recovery_authority: reservation.body.recovery_authority.clone(),
                hia_id,
                reservation_id: record.reservation_id.clone(),
                state: HostClaimState::Active,
                reserved_at: record.host_bootstrap_binding.issued_at,
                activated_at: Some(activated.at),
                retired_at: None,
                retirement_reason: None,
                retirement_id: None,
            };
            original_claim.validate().map_err(|error| {
                TransitionError::internal(format!(
                    "original enrollment activation HostClaim is invalid: {error}"
                ))
            })?;
            if claim != original_claim {
                return Err(TransitionError::internal(
                    "current HostClaim does not match the original enrollment activation",
                ));
            }
            let payload = hl::HostEnrollmentActivationReceiptPayload {
                person_control_state: pcs,
                host_claim: original_claim,
                host_identity_anchor: activation.host_identity_anchor.clone(),
                state_version: activated.state_version,
                audit_id: activated.audit_id,
            };
            payload.validate().map_err(|error| {
                TransitionError::internal(format!(
                    "original enrollment activation receipt is invalid: {error}"
                ))
            })?;
            Ok(Some(payload))
        }
    }
}

/// Apply Provider-signed enrollment activation.
#[allow(clippy::too_many_arguments)]
pub fn apply_enrollment_activation(
    state: &mut State,
    ctx: &TransitionContext,
    reservation_id: &str,
    activation: ProviderHostActivation,
    provider_public_key: Option<[u8; 32]>,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<hl::HostEnrollmentActivationReceiptPayload>, TransitionError> {
    let record = state
        .host_reservations
        .get(reservation_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("HOST_RESERVATION_NOT_FOUND", "reservation does not exist")
        })?;
    if record.reservation_kind != ReservationKind::Enrollment {
        return Err(invalid(
            "INVALID_PROVIDER_HOST_ACTIVATION",
            "reservation is not an enrollment reservation",
        ));
    }
    if let Some(payload) = activation_replay(state, &record, &activation)? {
        return Ok(TransitionOutcome::unchanged(payload));
    }
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "reservation has no HostClaim"))?;
    match claim.state {
        HostClaimState::Retired => return Err(gone("HOST_CLAIM_RETIRED", "HostClaim is retired")),
        HostClaimState::Active => {
            return Err(conflict(
                "ACTIVATION_CONFLICT",
                "reservation was already activated",
            ));
        }
        HostClaimState::Reserved => {}
    }
    activation.validate().map_err(map_activation_shape)?;
    claim_matches_reservation(&claim, &record.host_reservation)?;
    if activation.reservation_id != reservation_id
        || activation.reserved_hia_id != record.reserved_hia_id
        || activation.host_id != record.host_id
        || activation.host_key_binding_hash != record.host_reservation.body.host_key_binding_hash
    {
        return Err(invalid(
            "INVALID_PROVIDER_HOST_ACTIVATION",
            "activation identity does not match the reservation",
        ));
    }
    let provider_id = record
        .host_reservation
        .body
        .provider_id
        .as_deref()
        .ok_or_else(|| {
            invalid(
                "INVALID_PROVIDER_HOST_ACTIVATION",
                "reservation has no provider",
            )
        })?;
    if activation.provider_id != provider_id {
        return Err(invalid(
            "INVALID_PROVIDER_HOST_ACTIVATION",
            "activation Provider does not match reservation Provider",
        ));
    }
    let (provider_key, _) =
        ensure_provider(state, provider_id, ctx.block_time, provider_public_key)?;
    let provider = state
        .person_providers
        .get(provider_id)
        .ok_or_else(|| conflict("PERSON_PROVIDER_NOT_ACTIVE", "Provider disappeared"))?;
    if activation.provider_service_id != provider.service_id
        || activation.verification_method != provider.verification_method
    {
        return Err(conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "activation Provider method is not the current active method",
        ));
    }
    activation
        .verify_host_signatures()
        .map_err(map_activation_shape)?;
    activation
        .verify_provider_signature(&provider_key)
        .map_err(|error| invalid("INVALID_PROVIDER_HOST_ACTIVATION", error.to_string()))?;
    activation
        .verify_bootstrap_binding_signature(&ctx.trusted_signer_dids)
        .map_err(|error| invalid("INVALID_HOST_BOOTSTRAP_BINDING", error.to_string()))?;
    if activation.host_identity_anchor.host_bootstrap_binding != record.host_bootstrap_binding {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_BINDING",
            "HIA binding does not equal the stored binding",
        ));
    }
    ensure_hia_acceptance(
        &activation.host_identity_anchor,
        &activation.host_bootstrap_acceptance,
        &claim,
        &record.host_bootstrap_binding,
    )?;
    let body = &activation.initial_registration.body;
    if body.provider_id != provider_id
        || body.person_id != claim.person_id
        || body.active_host.host_id != claim.host_id
        || body.active_host.host_key_binding_hash != claim.host_key_binding_hash
        || body.active_host.hia_id != claim.hia_id
        || body.active_host.person_authority != claim.person_authority
        || body.recovery_authority != claim.recovery_authority
    {
        return Err(invalid(
            "INVALID_PROVIDER_HOST_ACTIVATION",
            "initial PCS registration does not match HostClaim",
        ));
    }
    if state.person_control_states.contains_key(&claim.person_id)
        || unresolved_claims_for_person(state, &claim.person_id) != 1
    {
        return Err(conflict(
            "PERSON_RESERVATION_LIMIT",
            "Person occupancy changed during enrollment activation",
        ));
    }
    if !key_registry::active_key_matches(state, &claim.host_id, AuthorityKeyRole::Host)
        || !key_registry::active_key_matches(
            state,
            &claim.person_authority,
            AuthorityKeyRole::PersonAuthority,
        )
        || !key_registry::active_key_matches(
            state,
            &claim.recovery_authority,
            AuthorityKeyRole::PersonRecovery,
        )
    {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "target authority-key lifetimes are not current candidates",
        ));
    }
    let mut anchor = hia_anchor_for(
        &activation.host_identity_anchor,
        &record.host_bootstrap_binding,
        ctx.block_time,
    )?;
    anchor.submitter_id = system_submitter_id(state);
    let pcs = PersonControlState::initial(&activation.initial_registration.body)
        .map_err(|error| invalid("INVALID_PROVIDER_HOST_ACTIVATION", error.to_string()))?;
    let activated_claim = {
        let claim = state
            .host_claims
            .get_mut(&claim.host_id)
            .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "HostClaim disappeared"))?;
        claim.state = HostClaimState::Active;
        claim.activated_at = Some(ctx.block_time);
        claim.clone()
    };
    state.insert_anchor(anchor.clone());
    state.hia_lifecycle.insert(
        anchor.anchor_id.clone(),
        HiaLifecycleRecord {
            hia_id: anchor.anchor_id.clone(),
            host_id: claim.host_id.clone(),
            person_id: claim.person_id.clone(),
            state: HiaState::Active,
            activated_at: ctx.block_time,
            terminal_at: None,
            retirement_id: None,
            revocation_id: None,
        },
    );
    state
        .person_control_states
        .insert(pcs.person_id.clone(), pcs.clone());
    let activation_digest = activation
        .activation_digest()
        .map_err(map_activation_shape)?;
    if let Some(record) = state.host_reservations.get_mut(reservation_id) {
        record.provider_host_activation = Some(activation.clone());
        record.activation_provider_key = Some(provider_key);
    }
    append_event(
        state,
        &activated_claim,
        "activated",
        ctx.block_time,
        state_version,
        audit_id,
        None,
        None,
    );
    let _ = activation_digest;
    let payload = hl::HostEnrollmentActivationReceiptPayload {
        person_control_state: pcs,
        host_claim: activated_claim,
        host_identity_anchor: activation.host_identity_anchor,
        state_version,
        audit_id,
    };
    payload.validate().map_err(map_activation_shape)?;
    Ok(TransitionOutcome::changed(payload))
}

fn migration_replay(
    state: &State,
    record: &HostReservationIndexRecord,
    transition: &RecoveryTransitionV2,
) -> Result<Option<hl::HostMigrationActivationReceiptPayload>, TransitionError> {
    let Some(stored) = record.recovery_transition.as_ref() else {
        return Ok(None);
    };
    if state.person_tombstones.contains_key(&record.person_id) {
        return Err(gone(
            "PERSON_TOMBSTONED",
            "PersonID was permanently tombstoned",
        ));
    }
    if stored != transition {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "a different migration activation was already accepted",
        ));
    }
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "reservation has no HostClaim"))?;
    match claim.state {
        HostClaimState::Retired => Err(gone("HOST_CLAIM_RETIRED", "HostClaim is retired")),
        HostClaimState::Reserved => Err(conflict(
            "ACTIVATION_CONFLICT",
            "activation evidence exists but HostClaim is reserved",
        )),
        HostClaimState::Active => {
            let pcs = state
                .person_control_states
                .get(&record.person_id)
                .cloned()
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "current PersonControlState is gone",
                    )
                })?;
            if pcs.active_host.host_id != record.host_id
                || pcs.active_host.hia_id != record.reserved_hia_id
                || pcs.active_host.host_key_binding_hash
                    != record.host_reservation.body.host_key_binding_hash
            {
                return Err(conflict(
                    "RECOVERY_TRANSITION_HISTORICAL",
                    "transition is no longer current",
                ));
            }
            let source_reservation = record
                .migration_source_reservation_id
                .as_deref()
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "source reservation reference is missing",
                    )
                })?;
            let source_claim_id = state
                .host_reservations
                .get(source_reservation)
                .map(|source| source.host_id.clone())
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "source reservation is missing",
                    )
                })?;
            let source = state
                .host_claims
                .get(&source_claim_id)
                .cloned()
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "previous HostClaim is missing",
                    )
                })?;
            let attestation = state
                .host_reservations
                .get(&source.reservation_id)
                .and_then(|record| record.retirement_attestation.clone())
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "retirement attestation is missing",
                    )
                })?;
            Ok(Some(hl::HostMigrationActivationReceiptPayload {
                person_control_state: pcs,
                host_claim: claim,
                host_identity_anchor: stored.host_identity_anchor.clone(),
                previous_host_claim: source,
                host_retirement_attestation: attestation,
            }))
        }
    }
}

/// Begin a migration activation. On success with a new transition, the caller must sign the
/// returned retirement leaf and call [`finish_migration_leaf`].
#[allow(clippy::too_many_arguments)]
pub fn begin_migration_activation(
    state: &mut State,
    ctx: &TransitionContext,
    reservation_id: &str,
    transition: RecoveryTransitionV2,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<MigrationActivationOutcome>, TransitionError> {
    let record = state
        .host_reservations
        .get(reservation_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("HOST_RESERVATION_NOT_FOUND", "reservation does not exist")
        })?;
    if record.reservation_kind != ReservationKind::Migration {
        return Err(invalid(
            "INVALID_RECOVERY_TRANSITION",
            "reservation is not a migration reservation",
        ));
    }
    if let Some(payload) = migration_replay(state, &record, &transition)? {
        return Ok(TransitionOutcome::unchanged(
            MigrationActivationOutcome::Replay(payload),
        ));
    }
    if state.person_tombstones.contains_key(&record.person_id) {
        return Err(gone(
            "PERSON_TOMBSTONED",
            "PersonID was permanently tombstoned",
        ));
    }
    let target_claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "reservation has no HostClaim"))?;
    if target_claim.state == HostClaimState::Retired {
        return Err(gone(
            "HOST_CLAIM_RETIRED",
            "migration target HostClaim is retired",
        ));
    }
    if target_claim.state != HostClaimState::Reserved {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "migration target reservation is not reserved",
        ));
    }
    transition.validate().map_err(map_migration_shape)?;
    if ctx.block_time.abs_diff(transition.body.issued_at) > 300 {
        return Err(invalid(
            "RECOVERY_TRANSITION_STALE",
            "migration transition is outside the 300-second freshness window",
        ));
    }
    let current = state
        .person_control_states
        .get(&record.person_id)
        .cloned()
        .ok_or_else(|| conflict("PCS_EPOCH_STALE", "current PersonControlState is missing"))?;
    if transition.body.person_id != record.person_id
        || current.epoch != transition.body.previous_epoch
        || current.state_digest != transition.body.previous_state_digest
    {
        return Err(conflict(
            "RECOVERY_TRANSITION_HISTORICAL",
            "migration transition is not current",
        ));
    }
    transition
        .verify_for_state_with_trusted_roots(&current, &ctx.trusted_signer_dids)
        .map_err(map_migration_shape)?;
    if transition.body.reservation_id != reservation_id
        || transition.body.new_active_host.host_id != record.host_id
        || transition.body.new_active_host.host_key_binding_hash
            != record.host_reservation.body.host_key_binding_hash
        || transition.body.new_active_host.hia_id != record.reserved_hia_id
        || transition.body.new_active_host.person_authority
            != record.host_reservation.body.person_authority
        || transition.body.new_recovery_authority != record.host_reservation.body.recovery_authority
    {
        return Err(invalid(
            "INVALID_RECOVERY_TRANSITION",
            "transition does not match the selected reservation",
        ));
    }
    claim_matches_reservation(&target_claim, &record.host_reservation)?;
    if !key_registry::active_key_matches(
        state,
        &current.active_host.host_id,
        AuthorityKeyRole::Host,
    ) {
        return Err(conflict(
            "PCS_EPOCH_STALE",
            "source Host role is not current",
        ));
    }
    if transition.host_identity_anchor.host_bootstrap_binding != record.host_bootstrap_binding {
        return Err(invalid(
            "INVALID_HOST_BOOTSTRAP_BINDING",
            "HIA binding does not equal stored binding",
        ));
    }
    ensure_hia_acceptance(
        &transition.host_identity_anchor,
        &transition.host_bootstrap_acceptance,
        &target_claim,
        &record.host_bootstrap_binding,
    )?;
    let source = state
        .host_claims
        .get(&current.active_host.host_id)
        .cloned()
        .ok_or_else(|| conflict("PCS_EPOCH_STALE", "source HostClaim is missing"))?;
    if source.state != HostClaimState::Active
        || source.person_id != current.person_id
        || source.hia_id != current.active_host.hia_id
        || source.host_key_binding_hash != current.active_host.host_key_binding_hash
    {
        return Err(conflict(
            "PCS_EPOCH_STALE",
            "source HostClaim does not match current PCS",
        ));
    }
    if state
        .hia_lifecycle
        .get(&source.hia_id)
        .is_none_or(|record| record.state == HiaState::Retired)
    {
        return Err(conflict(
            "PCS_EPOCH_STALE",
            "source HIA is retired or missing",
        ));
    }
    if !key_registry::active_key_matches(state, &record.host_id, AuthorityKeyRole::Host)
        || !key_registry::active_key_matches(
            state,
            &record.host_reservation.body.person_authority,
            AuthorityKeyRole::PersonAuthority,
        )
        || !key_registry::active_key_matches(
            state,
            &record.host_reservation.body.recovery_authority,
            AuthorityKeyRole::PersonRecovery,
        )
        || !key_registry::active_key_matches(
            state,
            &current.recovery_authority,
            AuthorityKeyRole::PersonRecovery,
        )
    {
        return Err(conflict(
            "ACTIVATION_CONFLICT",
            "authority-key lifetimes are not current candidates",
        ));
    }
    let trigger_nonce = transition.body.nonce.clone();
    if nonce_is_used(state, &trigger_nonce) {
        return Err(conflict(
            "RECOVERY_TRANSITION_HISTORICAL",
            "transition nonce was already consumed",
        ));
    }
    let source_retirement_id = retirement_id(
        &source,
        RetirementClaimState::Active,
        HostRetirementReason::Migration,
        &trigger_nonce,
    )?;
    let mut anchor = hia_anchor_for(
        &transition.host_identity_anchor,
        &record.host_bootstrap_binding,
        ctx.block_time,
    )?;
    anchor.submitter_id = system_submitter_id(state);
    if state.anchors.contains_key(&anchor.anchor_id) {
        return Err(conflict("HIA_ID_COLLISION", "target HIA already exists"));
    }
    let mut next_pcs = current.clone();
    next_pcs.epoch = current
        .epoch
        .checked_add(1)
        .ok_or_else(|| invalid("INVALID_RECOVERY_TRANSITION", "PCS epoch overflow"))?;
    next_pcs.previous_state_digest = Some(current.state_digest.clone());
    next_pcs.active_host = transition.body.new_active_host.clone();
    next_pcs.recovery_authority = transition.body.new_recovery_authority.clone();
    next_pcs.state_digest = String::new();
    next_pcs.state_digest = next_pcs
        .compute_state_digest()
        .map_err(|error| invalid("INVALID_RECOVERY_TRANSITION", error.to_string()))?;
    next_pcs
        .validate()
        .map_err(|error| invalid("INVALID_RECOVERY_TRANSITION", error.to_string()))?;

    let retired_source = retire_claim(
        state,
        &source.host_id,
        ctx.block_time,
        HostRetirementReason::Migration,
        &source_retirement_id,
        state_version,
        audit_id,
    )?;
    if let Some(record) = state.hia_lifecycle.get_mut(&source.hia_id)
        && record.state == HiaState::Active
    {
        record.state = HiaState::Retired;
        record.terminal_at = Some(ctx.block_time);
        record.retirement_id = Some(source_retirement_id.clone());
    }
    if let Some(anchor_record) = state.anchors.get_mut(&source.hia_id)
        && !anchor_record.revoked
    {
        anchor_record.revoked = true;
        state
            .anchor_revocation_times
            .insert(source.hia_id.clone(), ctx.block_time);
    }
    let activated_target = {
        let claim = state
            .host_claims
            .get_mut(&record.host_id)
            .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "target HostClaim disappeared"))?;
        claim.state = HostClaimState::Active;
        claim.activated_at = Some(ctx.block_time);
        claim.clone()
    };
    state.insert_anchor(anchor.clone());
    state.hia_lifecycle.insert(
        anchor.anchor_id.clone(),
        HiaLifecycleRecord {
            hia_id: anchor.anchor_id.clone(),
            host_id: activated_target.host_id.clone(),
            person_id: activated_target.person_id.clone(),
            state: HiaState::Active,
            activated_at: ctx.block_time,
            terminal_at: None,
            retirement_id: None,
            revocation_id: None,
        },
    );
    append_event(
        state,
        &activated_target,
        "activated",
        ctx.block_time,
        state_version,
        audit_id,
        None,
        None,
    );
    state
        .person_control_states
        .insert(next_pcs.person_id.clone(), next_pcs.clone());
    key_registry::retire_key(state, &current.active_host.person_authority, ctx.block_time);
    key_registry::retire_key(state, &current.recovery_authority, ctx.block_time);
    key_registry::retire_key(state, &current.active_host.host_id, ctx.block_time);
    let leaf = HostRetirementAttestation {
        profile: hl::HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
        host_id: source.host_id.clone(),
        host_key_binding_hash: source.host_key_binding_hash.clone(),
        hia_id: source.hia_id.clone(),
        retired_at: ctx.block_time,
        retirement_id: source_retirement_id.clone(),
        state_version,
        audit_id,
        signer: signer_did(ctx),
        signature: String::new(),
    };
    let signing_input = leaf
        .signing_input()
        .map_err(|error| invalid("INVALID_RECOVERY_TRANSITION", error.to_string()))?;
    state.consumed_operation_nonces.insert(
        trigger_nonce.clone(),
        ConsumedOperationNonce::RecoveryTransition {
            reservation_id: reservation_id.to_string(),
            transition_digest: transition.transition_digest().unwrap_or_default(),
            previous_recovery_authority: current.recovery_authority.clone(),
            state_version,
            audit_id,
        },
    );
    if let Some(source_record) = state.host_reservations.get_mut(&source.reservation_id) {
        source_record.retirement_attestation = Some(leaf);
    }
    if let Some(target_record) = state.host_reservations.get_mut(reservation_id) {
        target_record.recovery_transition = Some(transition.clone());
        target_record.activation_previous_recovery_authority =
            Some(current.recovery_authority.clone());
        target_record.migration_source_reservation_id = Some(source.reservation_id.clone());
    }
    let _ = retired_source;
    Ok(TransitionOutcome::changed(
        MigrationActivationOutcome::Pending {
            reservation_id: reservation_id.to_string(),
            signing_input,
        },
    ))
}

/// Insert the attestation signature into the pending migration leaf.
pub fn finish_migration_leaf(
    state: &mut State,
    target_reservation_id: &str,
    signature: &str,
) -> Result<hl::HostMigrationActivationReceiptPayload, TransitionError> {
    let (source_reservation_id, target_host, source_host) = {
        let record = state
            .host_reservations
            .get(target_reservation_id)
            .ok_or_else(|| {
                conflict(
                    "HOST_RESERVATION_NOT_FOUND",
                    "target reservation disappeared",
                )
            })?;
        let source_reservation_id =
            record
                .migration_source_reservation_id
                .clone()
                .ok_or_else(|| {
                    conflict(
                        "RECOVERY_TRANSITION_HISTORICAL",
                        "source reservation reference is missing",
                    )
                })?;
        let source_host = state
            .host_reservations
            .get(&source_reservation_id)
            .map(|source| source.host_id.clone())
            .ok_or_else(|| {
                conflict(
                    "RECOVERY_TRANSITION_HISTORICAL",
                    "source reservation is missing",
                )
            })?;
        (source_reservation_id, record.host_id.clone(), source_host)
    };
    let leaf = {
        let source = state
            .host_reservations
            .get_mut(&source_reservation_id)
            .ok_or_else(|| {
                conflict(
                    "RECOVERY_TRANSITION_HISTORICAL",
                    "source reservation is missing",
                )
            })?;
        let leaf = source.retirement_attestation.as_mut().ok_or_else(|| {
            conflict(
                "RECOVERY_TRANSITION_HISTORICAL",
                "retirement leaf is missing",
            )
        })?;
        leaf.signature = signature.to_string();
        leaf.validate()
            .map_err(|error| invalid("INVALID_RECOVERY_TRANSITION", error.to_string()))?;
        leaf.clone()
    };
    let target_record = state
        .host_reservations
        .get(target_reservation_id)
        .cloned()
        .ok_or_else(|| {
            conflict(
                "HOST_RESERVATION_NOT_FOUND",
                "target reservation disappeared",
            )
        })?;
    let pcs = state
        .person_control_states
        .get(&target_record.person_id)
        .cloned()
        .ok_or_else(|| conflict("RECOVERY_TRANSITION_HISTORICAL", "current PCS is missing"))?;
    let claim = state
        .host_claims
        .get(&target_host)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "target HostClaim disappeared"))?;
    let previous = state
        .host_claims
        .get(&source_host)
        .cloned()
        .ok_or_else(|| {
            conflict(
                "RECOVERY_TRANSITION_HISTORICAL",
                "previous HostClaim is missing",
            )
        })?;
    let payload = hl::HostMigrationActivationReceiptPayload {
        person_control_state: pcs,
        host_claim: claim,
        host_identity_anchor: target_record
            .recovery_transition
            .as_ref()
            .ok_or_else(|| {
                conflict(
                    "RECOVERY_TRANSITION_HISTORICAL",
                    "transition evidence is missing",
                )
            })?
            .host_identity_anchor
            .clone(),
        previous_host_claim: previous,
        host_retirement_attestation: leaf,
    };
    payload.validate().map_err(map_migration_shape)?;
    Ok(payload)
}

fn cancel_payload(
    state: &State,
    record: &HostReservationIndexRecord,
) -> Result<hl::HostReservationCancelReceiptPayload, TransitionError> {
    let cancel = record.cancellation.clone().ok_or_else(|| {
        conflict(
            "INVALID_CANCEL_RESERVATION",
            "cancellation evidence is missing",
        )
    })?;
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "HostClaim missing"))?;
    let tombstone = if record.reservation_kind == ReservationKind::Enrollment {
        Some(
            state
                .person_tombstones
                .get(&record.person_id)
                .cloned()
                .ok_or_else(|| conflict("PERSON_TOMBSTONED", "enrollment tombstone is missing"))?,
        )
    } else {
        None
    };
    Ok(hl::HostReservationCancelReceiptPayload {
        cancel_reservation: cancel,
        host_claim: claim,
        person_tombstone: tombstone,
    })
}

/// Apply an R0-only HostReservation cancellation.
#[allow(clippy::too_many_arguments)]
pub fn apply_cancel_reservation(
    state: &mut State,
    ctx: &TransitionContext,
    reservation_id: &str,
    cancel: HostReservationCancel,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<hl::HostReservationCancelReceiptPayload>, TransitionError> {
    cancel.validate().map_err(map_cancel_shape)?;
    if cancel.reservation_id != reservation_id {
        return Err(invalid(
            "INVALID_CANCEL_RESERVATION",
            "cancel reservation_id does not match the path",
        ));
    }
    let record = state
        .host_reservations
        .get(reservation_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("HOST_RESERVATION_NOT_FOUND", "reservation does not exist")
        })?;
    if cancel.reserved_hia_id != record.reserved_hia_id
        || cancel.reservation_kind != record.reservation_kind
        || cancel.host_id != record.host_id
        || cancel.host_key_binding_hash != record.host_reservation.body.host_key_binding_hash
        || cancel.person_id != record.person_id
    {
        return Err(invalid(
            "INVALID_CANCEL_RESERVATION",
            "cancel does not match the stored reservation",
        ));
    }
    if let Some(stored) = record.cancellation.as_ref() {
        if stored == &cancel {
            let verifier = record
                .cancellation_recovery_authority
                .as_deref()
                .ok_or_else(|| {
                    conflict(
                        "INVALID_CANCEL_RESERVATION",
                        "cancellation signer is missing",
                    )
                })?;
            cancel
                .verify_signature(verifier)
                .map_err(map_cancel_shape)?;
            return Ok(TransitionOutcome::unchanged(cancel_payload(
                state, &record,
            )?));
        }
        let claim = state
            .host_claims
            .get(&record.host_id)
            .cloned()
            .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "HostClaim missing"))?;
        return if claim.state == HostClaimState::Retired {
            Err(gone("HOST_CLAIM_RETIRED", "reservation is already retired"))
        } else {
            Err(conflict(
                "RESERVATION_ALREADY_ACTIVATED",
                "reservation is already active",
            ))
        };
    }
    let claim = state
        .host_claims
        .get(&record.host_id)
        .cloned()
        .ok_or_else(|| conflict("HOST_CLAIM_NOT_FOUND", "reservation has no HostClaim"))?;
    if claim.state == HostClaimState::Active {
        return Err(conflict(
            "RESERVATION_ALREADY_ACTIVATED",
            "active reservations cannot be canceled",
        ));
    }
    if claim.state == HostClaimState::Retired {
        return Err(gone("HOST_CLAIM_RETIRED", "reservation is already retired"));
    }
    if cancel.validate_at(ctx.block_time).is_err() {
        return Err(invalid(
            "CANCEL_RESERVATION_STALE",
            "cancellation is outside the 300-second freshness window",
        ));
    }
    let recovery_authority = if cancel.reservation_kind == ReservationKind::Enrollment {
        claim.recovery_authority.clone()
    } else {
        let pcs = state
            .person_control_states
            .get(&record.person_id)
            .cloned()
            .ok_or_else(|| conflict("PCS_EPOCH_STALE", "current PCS is missing"))?;
        if cancel.previous_epoch != Some(pcs.epoch)
            || cancel.previous_state_digest.as_deref() != Some(pcs.state_digest.as_str())
        {
            return Err(conflict(
                "PCS_STATE_DIGEST_MISMATCH",
                "cancel PCS reference is not current",
            ));
        }
        pcs.recovery_authority
    };
    cancel
        .verify_signature(&recovery_authority)
        .map_err(map_cancel_shape)?;
    if nonce_is_used(state, &cancel.nonce) {
        return Err(conflict(
            "RESERVATION_NONCE_REUSED",
            "cancellation nonce was already consumed",
        ));
    }
    let reason = if cancel.reservation_kind == ReservationKind::Enrollment {
        HostRetirementReason::ProfileAbandoned
    } else {
        HostRetirementReason::CancelledReservation
    };
    let trigger_digest = cancel
        .cancel_reservation_digest()
        .map_err(map_cancel_shape)?;
    let retirement_id = retirement_id(
        &claim,
        RetirementClaimState::Reserved,
        reason,
        &cancel.nonce,
    )?;
    let retired_claim = retire_claim(
        state,
        &claim.host_id,
        ctx.block_time,
        reason,
        &retirement_id,
        state_version,
        audit_id,
    )?;
    if cancel.reservation_kind == ReservationKind::Enrollment {
        retire_person_authority_keys(state, &claim.person_id, ctx.block_time);
        key_registry::retire_key(state, &claim.person_authority, ctx.block_time);
        key_registry::retire_key(state, &claim.recovery_authority, ctx.block_time);
        let tombstone = hl::PersonTombstone {
            person_id: claim.person_id.clone(),
            cause: hl::PersonTombstoneCause::EnrollmentCancelled,
            tombstoned_at: ctx.block_time,
            trigger_nonce: cancel.nonce.clone(),
            trigger_digest: trigger_digest.clone(),
            retired_host_ids: vec![claim.host_id.clone()],
            previous_epoch: None,
            previous_state_digest: None,
            person_deletion_receipt: None,
            person_deletion_digest: None,
        };
        tombstone
            .validate()
            .map_err(|error| invalid("INVALID_CANCEL_RESERVATION", error.to_string()))?;
        tombstone
            .validate_against_cancel(&cancel)
            .map_err(|error| invalid("INVALID_CANCEL_RESERVATION", error.to_string()))?;
        state
            .person_tombstones
            .insert(claim.person_id.clone(), tombstone);
        state.person_control_states.remove(&claim.person_id);
    } else {
        key_registry::retire_key(state, &claim.host_id, ctx.block_time);
        key_registry::retire_key(state, &claim.person_authority, ctx.block_time);
        key_registry::retire_key(state, &claim.recovery_authority, ctx.block_time);
    }
    state.consumed_operation_nonces.insert(
        cancel.nonce.clone(),
        ConsumedOperationNonce::ReservationCancel {
            reservation_id: reservation_id.to_string(),
            signed_digest: trigger_digest,
            recovery_authority: recovery_authority.clone(),
            state_version,
            audit_id,
        },
    );
    if let Some(record) = state.host_reservations.get_mut(reservation_id) {
        record.cancellation = Some(cancel);
        record.cancellation_recovery_authority = Some(recovery_authority);
    }
    let _ = retired_claim;
    let record = state
        .host_reservations
        .get(reservation_id)
        .ok_or_else(|| conflict("HOST_RESERVATION_NOT_FOUND", "reservation missing"))?;
    let payload = cancel_payload(state, record)?;
    payload.validate().map_err(map_cancel_shape)?;
    Ok(TransitionOutcome::changed(payload))
}

fn deletion_payload(
    operation: &ConsumedOperationNonce,
) -> Result<hl::HostDeletionResultPayload, TransitionError> {
    let ConsumedOperationNonce::PersonDeletion {
        deletion,
        receipt,
        retired_host_claims,
        host_retirement_attestations,
        ..
    } = operation
    else {
        return Err(conflict("PERSON_DELETED", "deletion evidence is missing"));
    };
    Ok(hl::HostDeletionResultPayload {
        person_deletion: deletion.clone(),
        person_deletion_receipt: receipt.clone(),
        retired_host_claims: retired_host_claims.clone(),
        host_retirement_attestations: host_retirement_attestations.clone(),
    })
}

/// Begin Profile Person deletion. The caller must sign a returned retirement leaf before
/// finalization.
#[allow(clippy::too_many_arguments)]
pub fn begin_profile_person_deletion(
    state: &mut State,
    ctx: &TransitionContext,
    deletion: PersonDeletion,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<PersonDeletionOutcome>, TransitionError> {
    deletion
        .body
        .validate()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    let person_id = deletion.body.person_id.clone();
    if state.person_tombstones.contains_key(&person_id) {
        if let Some(operation) = state
            .consumed_operation_nonces
            .get(&deletion.body.nonce)
            .cloned()
            && matches!(
                &operation,
                ConsumedOperationNonce::PersonDeletion { deletion: stored, person_id: stored_person, .. }
                    if stored == &deletion && stored_person == &person_id
            )
        {
            if let ConsumedOperationNonce::PersonDeletion {
                previous_recovery_authority,
                receipt,
                ..
            } = &operation
            {
                deletion
                    .verify_signatures(&receipt.host_id, previous_recovery_authority)
                    .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
            }
            let payload = deletion_payload(&operation)?;
            payload
                .validate()
                .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
            return Ok(TransitionOutcome::unchanged(PersonDeletionOutcome::Replay(
                payload,
            )));
        }
        return Err(conflict(
            "PERSON_CONTROL_STATE_DELETED",
            "a different deletion already tombstoned this PersonID",
        ));
    }
    if nonce_is_used(state, &deletion.body.nonce) {
        return Err(conflict(
            "PERSON_CONTROL_STATE_DELETED",
            "deletion nonce was already consumed by another operation",
        ));
    }
    let current = state
        .person_control_states
        .get(&person_id)
        .cloned()
        .ok_or_else(|| {
            if unresolved_claims_for_person(state, &person_id) > 0 {
                conflict(
                    "PERSON_DELETION_REQUIRES_CANCELLATION",
                    "a reserved-only Person must be removed through R0 CancelReservation",
                )
            } else {
                TransitionError::not_found(
                    "PERSON_CONTROL_STATE_NOT_FOUND",
                    "no PersonControlState exists for this Person",
                )
            }
        })?;
    deletion
        .verify_for_state(&current)
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    if deletion.validate_freshness(ctx.block_time).is_err() {
        return Err(invalid(
            "PERSON_DELETION_STALE",
            "PersonDeletion is outside the freshness window",
        ));
    }
    let current_claim = state
        .host_claims
        .get(&current.active_host.host_id)
        .cloned()
        .ok_or_else(|| conflict("INVALID_PERSON_DELETION", "current HostClaim is missing"))?;
    if current_claim.state != HostClaimState::Active
        || current_claim.person_id != person_id
        || current_claim.hia_id != current.active_host.hia_id
    {
        return Err(conflict(
            "INVALID_PERSON_DELETION",
            "current HostClaim is not active and matching PCS",
        ));
    }
    if state
        .hia_lifecycle
        .get(&current_claim.hia_id)
        .is_none_or(|record| record.state == HiaState::Retired)
    {
        return Err(conflict(
            "INVALID_PERSON_DELETION",
            "current HIA is retired or missing",
        ));
    }
    let deletion_digest = deletion
        .deletion_digest()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    let receipt = PersonDeletionReceipt {
        person_id: person_id.clone(),
        previous_epoch: current.epoch,
        previous_state_digest: current.state_digest.clone(),
        host_id: current_claim.host_id.clone(),
        retired_at: ctx.block_time,
        deletion_digest: deletion_digest.clone(),
    };
    let mut all_claims: Vec<HostClaim> = state
        .host_claims
        .values()
        .filter(|claim| claim.person_id == person_id)
        .cloned()
        .collect();
    all_claims.sort_by(|left, right| left.host_id.cmp(&right.host_id));
    let current_retirement_id = retirement_id(
        &current_claim,
        RetirementClaimState::Active,
        HostRetirementReason::PersonDeletion,
        &deletion.body.nonce,
    )?;
    let mut retired_claims = Vec::new();
    let mut new_leaves = Vec::new();
    let mut all_leaves = Vec::new();
    let mut reservation_updates: Vec<(String, Option<HostRetirementAttestation>)> = Vec::new();
    for claim in all_claims {
        if claim.state == HostClaimState::Retired {
            if claim.activated_at.is_some() {
                let previous_leaf = state
                    .host_reservations
                    .get(&claim.reservation_id)
                    .and_then(|record| record.retirement_attestation.clone())
                    .ok_or_else(|| {
                        invariant("an already-retired active Host has no retirement leaf")
                    })?;
                all_leaves.push(previous_leaf);
            }
            retired_claims.push(claim);
            continue;
        }
        let was_active = claim.state == HostClaimState::Active;
        let id = if was_active {
            current_retirement_id.clone()
        } else {
            retirement_id(
                &claim,
                RetirementClaimState::Reserved,
                HostRetirementReason::PersonDeletion,
                &deletion.body.nonce,
            )?
        };
        let retired = retire_claim(
            state,
            &claim.host_id,
            ctx.block_time,
            HostRetirementReason::PersonDeletion,
            if was_active {
                &current_retirement_id
            } else {
                &id
            },
            state_version,
            audit_id,
        )?;
        if was_active {
            let leaf = HostRetirementAttestation {
                profile: hl::HOST_RETIREMENT_ATTESTATION_PROFILE.to_string(),
                host_id: claim.host_id.clone(),
                host_key_binding_hash: claim.host_key_binding_hash.clone(),
                hia_id: claim.hia_id.clone(),
                retired_at: ctx.block_time,
                retirement_id: current_retirement_id.clone(),
                state_version,
                audit_id,
                signer: signer_did(ctx),
                signature: String::new(),
            };
            new_leaves.push(leaf.clone());
            all_leaves.push(leaf.clone());
            reservation_updates.push((claim.reservation_id.clone(), Some(leaf)));
        } else {
            reservation_updates.push((claim.reservation_id.clone(), None));
        }
        retired_claims.push(retired);
    }
    if let Some(lifecycle) = state.hia_lifecycle.get_mut(&current_claim.hia_id)
        && lifecycle.state == HiaState::Active
    {
        lifecycle.state = HiaState::Retired;
        lifecycle.terminal_at = Some(ctx.block_time);
        lifecycle.retirement_id = Some(current_retirement_id.clone());
    }
    if let Some(anchor) = state.anchors.get_mut(&current_claim.hia_id)
        && !anchor.revoked
    {
        anchor.revoked = true;
        state
            .anchor_revocation_times
            .insert(current_claim.hia_id.clone(), ctx.block_time);
    }
    retire_person_authority_keys(state, &person_id, ctx.block_time);
    state.person_control_states.remove(&person_id);
    state.last_recovery_receipts.remove(&person_id);
    let tombstone = hl::PersonTombstone {
        person_id: person_id.clone(),
        cause: hl::PersonTombstoneCause::PersonDeleted,
        tombstoned_at: ctx.block_time,
        trigger_nonce: deletion.body.nonce.clone(),
        trigger_digest: deletion_digest.clone(),
        retired_host_ids: retired_claims
            .iter()
            .map(|claim| claim.host_id.clone())
            .collect(),
        previous_epoch: Some(current.epoch),
        previous_state_digest: Some(current.state_digest.clone()),
        person_deletion_receipt: Some(receipt.clone()),
        person_deletion_digest: Some(deletion_digest.clone()),
    };
    tombstone
        .validate()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    state.person_tombstones.insert(person_id.clone(), tombstone);
    for (reservation_id, leaf) in reservation_updates {
        if let Some(record) = state.host_reservations.get_mut(&reservation_id) {
            record.retirement_attestation = leaf;
        }
    }
    let signing_input = new_leaves
        .first()
        .map(|leaf| leaf.signing_input())
        .transpose()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?
        .unwrap_or_default();
    let operation = ConsumedOperationNonce::PersonDeletion {
        person_id: person_id.clone(),
        deletion_digest,
        previous_recovery_authority: current.recovery_authority.clone(),
        deletion: deletion.clone(),
        receipt,
        retired_host_claims: retired_claims,
        host_retirement_attestations: all_leaves,
        state_version,
        audit_id,
    };
    state
        .consumed_operation_nonces
        .insert(deletion.body.nonce.clone(), operation);
    Ok(TransitionOutcome::changed(PersonDeletionOutcome::Pending {
        nonce: deletion.body.nonce,
        signing_input,
    }))
}

/// Insert the retirement-attestation signature into the accepted Profile Person deletion.
pub fn finish_person_deletion(
    state: &mut State,
    nonce: &str,
    signature: &str,
) -> Result<hl::HostDeletionResultPayload, TransitionError> {
    let mut operation = state
        .consumed_operation_nonces
        .get(nonce)
        .cloned()
        .ok_or_else(|| {
            conflict(
                "INVALID_PERSON_DELETION",
                "pending deletion evidence is missing",
            )
        })?;
    let ConsumedOperationNonce::PersonDeletion {
        previous_recovery_authority,
        deletion,
        receipt,
        host_retirement_attestations,
        retired_host_claims,
        ..
    } = &mut operation
    else {
        return Err(conflict(
            "INVALID_PERSON_DELETION",
            "pending evidence is not a Person deletion",
        ));
    };
    let active_host = retired_host_claims
        .iter()
        .find(|claim| {
            claim.activated_at.is_some()
                && claim.retirement_reason == Some(HostRetirementReason::PersonDeletion)
        })
        .map(|claim| claim.host_id.clone())
        .ok_or_else(|| {
            conflict(
                "INVALID_PERSON_DELETION",
                "active retirement claim is missing",
            )
        })?;
    let leaf = host_retirement_attestations
        .iter_mut()
        .find(|leaf| leaf.host_id == active_host)
        .ok_or_else(|| {
            conflict(
                "INVALID_PERSON_DELETION",
                "active retirement leaf is missing",
            )
        })?;
    leaf.signature = signature.to_string();
    leaf.validate()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    leaf.verify_signature(&[leaf.signer.clone()])
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    deletion
        .verify_signatures(&receipt.host_id, previous_recovery_authority)
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    let maybe_leaf = leaf.clone();
    let reservation_id = retired_host_claims
        .iter()
        .find(|claim| {
            claim.activated_at.is_some()
                && claim.retirement_reason == Some(HostRetirementReason::PersonDeletion)
        })
        .map(|claim| claim.reservation_id.clone());
    let payload = deletion_payload(&operation)?;
    payload
        .validate()
        .map_err(|error| invalid("INVALID_PERSON_DELETION", error.to_string()))?;
    if let Some(reservation_id) = reservation_id
        && let Some(record) = state.host_reservations.get_mut(&reservation_id)
    {
        record.retirement_attestation = Some(maybe_leaf);
    }
    state
        .consumed_operation_nonces
        .insert(nonce.to_string(), operation);
    Ok(payload)
}

fn invariant(message: impl Into<String>) -> TransitionError {
    conflict("CURRENTNESS_INVARIANT_VIOLATION", message)
}

fn hia_state_for(state: &State, claim: &HostClaim) -> Result<Option<HiaState>, TransitionError> {
    let lifecycle = state.hia_lifecycle.get(&claim.hia_id);
    match claim.state {
        HostClaimState::Reserved => {
            if lifecycle.is_some() || claim.activated_at.is_some() {
                return Err(invariant(
                    "Reserved HostClaim unexpectedly has an activated HIA lifecycle",
                ));
            }
            Ok(None)
        }
        HostClaimState::Active => {
            let Some(lifecycle) = lifecycle else {
                return Err(invariant("Active HostClaim has no HIA lifecycle"));
            };
            if lifecycle.state == HiaState::Retired {
                return Err(invariant("Active HostClaim has a retired HIA"));
            }
            Ok(Some(lifecycle.state))
        }
        HostClaimState::Retired => {
            if claim.activated_at.is_none() {
                if lifecycle.is_some() {
                    return Err(invariant(
                        "never-active retired HostClaim has an HIA lifecycle",
                    ));
                }
                return Ok(None);
            }
            let Some(lifecycle) = lifecycle else {
                return Err(invariant(
                    "retired formerly-active HostClaim has no HIA lifecycle",
                ));
            };
            if lifecycle.state == HiaState::Active {
                return Err(invariant("retired HostClaim still has an active HIA"));
            }
            Ok(Some(lifecycle.state))
        }
    }
}

/// Build the exact Host-only lifecycle payload.
pub fn lifecycle_status(
    state: &State,
    host_id: &str,
    state_version: u64,
    audit_id: u64,
) -> Result<hl::HostLifecycleStatus, TransitionError> {
    let claim = state.host_claims.get(host_id).cloned().ok_or_else(|| {
        TransitionError::not_found("HOST_CLAIM_NOT_FOUND", "HostClaim does not exist")
    })?;
    let status = hl::HostLifecycleStatus {
        profile: hl::HOST_LIFECYCLE_STATUS_PROFILE.to_string(),
        host_id: claim.host_id.clone(),
        host_key_binding_hash: claim.host_key_binding_hash.clone(),
        hia_id: claim.hia_id.clone(),
        host_claim_state: claim.state,
        hia_state: hia_state_for(state, &claim)?,
        retirement_id: claim.retirement_id.clone(),
        state_version,
        audit_id,
    };
    status
        .validate()
        .map_err(|error| invariant(error.to_string()))?;
    Ok(status)
}

/// Build the exact Person-aware same-version bundle payload.
pub fn host_currentness_bundle(
    state: &State,
    person_id: &str,
    state_version: u64,
    audit_id: u64,
) -> Result<hl::HostCurrentnessBundle, TransitionError> {
    if state.person_tombstones.contains_key(person_id) {
        return Err(gone(
            "PERSON_TOMBSTONED",
            "PersonID is permanently tombstoned",
        ));
    }
    let pcs = state
        .person_control_states
        .get(person_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                "PersonControlState does not exist",
            )
        })?;
    let claim = state
        .host_claims
        .get(&pcs.active_host.host_id)
        .cloned()
        .ok_or_else(|| invariant("PCS active Host has no HostClaim"))?;
    if claim.state != HostClaimState::Active
        || claim.person_id != pcs.person_id
        || claim.host_id != pcs.active_host.host_id
        || claim.host_key_binding_hash != pcs.active_host.host_key_binding_hash
        || claim.hia_id != pcs.active_host.hia_id
        || claim.person_authority != pcs.active_host.person_authority
        || claim.recovery_authority != pcs.recovery_authority
    {
        return Err(invariant("PCS and HostClaim authority fields disagree"));
    }
    let record = state
        .host_reservations
        .get(&claim.reservation_id)
        .ok_or_else(|| invariant("HostClaim has no reservation evidence"))?;
    let (hia, acceptance) = match (
        &record.provider_host_activation,
        &record.recovery_transition,
    ) {
        (Some(activation), None) => (
            activation.host_identity_anchor.clone(),
            activation.host_bootstrap_acceptance.clone(),
        ),
        (None, Some(transition)) => (
            transition.host_identity_anchor.clone(),
            transition.host_bootstrap_acceptance.clone(),
        ),
        _ => return Err(invariant("HostClaim has no unique activation evidence")),
    };
    if hia.anchor_id != claim.hia_id
        || hia.host_id != claim.host_id
        || hia.host_key_binding_hash != claim.host_key_binding_hash
        || hia.host_bootstrap_binding != record.host_bootstrap_binding
    {
        return Err(invariant("activation evidence does not match HostClaim"));
    }
    let Some(anchor) = state.anchors.get(&claim.hia_id) else {
        return Err(invariant("HIA anchor is missing"));
    };
    if anchor.profile.as_deref() != Some(hl::HOST_IDENTITY_ANCHOR_V3_PROFILE) {
        return Err(invariant("HostClaim HIA is not v3"));
    }
    let lifecycle = lifecycle_status(state, &claim.host_id, state_version, audit_id)
        .map_err(|error| invariant(error.message))?;
    let bundle = hl::HostCurrentnessBundle {
        profile: hl::PERSON_HOST_CURRENTNESS_PROFILE.to_string(),
        person_id: person_id.to_string(),
        state_version,
        audit_id,
        person_control_state: pcs,
        host_claim: claim,
        host_identity_anchor: hia,
        host_bootstrap_acceptance: acceptance,
        host_lifecycle: lifecycle,
    };
    bundle
        .validate_lifecycle()
        .map_err(|error| invariant(error.to_string()))?;
    Ok(bundle)
}

/// Return the immutable retirement leaf for an active-retired Host.
pub fn retirement_attestation(
    state: &State,
    host_id: &str,
) -> Result<HostRetirementAttestation, TransitionError> {
    let claim = state.host_claims.get(host_id).cloned().ok_or_else(|| {
        TransitionError::not_found("HOST_CLAIM_NOT_FOUND", "HostClaim does not exist")
    })?;
    if claim.state != HostClaimState::Retired || claim.activated_at.is_none() {
        return Err(TransitionError::not_found(
            "NO_HOST_RETIREMENT_ATTESTATION",
            "the Host has no Active-Host retirement attestation",
        ));
    }
    let leaf = state
        .host_reservations
        .get(&claim.reservation_id)
        .and_then(|record| record.retirement_attestation.clone())
        .ok_or_else(|| invariant("retired formerly-active Host has no retirement leaf"))?;
    if leaf.host_id != claim.host_id
        || leaf.host_key_binding_hash != claim.host_key_binding_hash
        || leaf.hia_id != claim.hia_id
        || Some(leaf.retired_at) != claim.retired_at
        || claim.retirement_id.as_deref() != Some(leaf.retirement_id.as_str())
    {
        return Err(invariant("retirement leaf does not match its HostClaim"));
    }
    leaf.verify_signature(&[leaf.signer.clone()])
        .map_err(|error| invariant(error.to_string()))?;
    Ok(leaf)
}

fn backup_digest(
    anchor: &chain_sdk::did_sdk::person_control::BackupHeadAnchor,
) -> Result<String, TransitionError> {
    let value = serde_json::to_value(anchor)
        .map_err(|error| TransitionError::internal(error.to_string()))?;
    let canonical = chain_sdk::canonical_json(&value)
        .map_err(|error| invalid("INVALID_BACKUP_HEAD_ANCHOR", error.to_string()))?;
    use chain_sdk::did_sdk::keyvault_core::crypto::blake2::blake2b256;
    let mut input = BACKUP_HEAD_ANCHOR_DOMAIN.as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(&canonical);
    Ok(format!("blake2b:{}", hex::encode(blake2b256(&input))))
}

fn validate_backup_shape(
    anchor: &chain_sdk::did_sdk::person_control::BackupHeadAnchor,
) -> Result<(), TransitionError> {
    // Reuse did-sdk field validation with a legacy-shaped placeholder nonce, then enforce the
    // tightened Profile Host nonce/issued_at rules locally.
    let mut probe = anchor.clone();
    probe.body.nonce = "00".repeat(16);
    probe
        .body
        .validate()
        .map_err(|error| invalid("INVALID_BACKUP_HEAD_ANCHOR", error.to_string()))?;
    if anchor.body.nonce.len() != 64
        || !anchor
            .body
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "INVALID_BACKUP_HEAD_ANCHOR",
            "nonce must be 64 lowercase hex characters",
        ));
    }
    if anchor.body.issued_at == 0 {
        return Err(invalid(
            "INVALID_BACKUP_HEAD_ANCHOR",
            "issued_at must be non-zero",
        ));
    }
    Ok(())
}

fn backup_anchor_receipt(
    state: &State,
    person_id: &str,
    state_version: u64,
    audit_id: u64,
) -> Result<PersonControlState, TransitionError> {
    let pcs = state
        .person_control_states
        .get(person_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                "PersonControlState does not exist",
            )
        })?;
    let _ = (state_version, audit_id);
    Ok(pcs)
}

/// Apply Profile Host backup-head anchoring.
#[allow(clippy::too_many_arguments)]
pub fn apply_backup_head(
    state: &mut State,
    ctx: &TransitionContext,
    backup_set_id: &str,
    anchor: chain_sdk::did_sdk::person_control::BackupHeadAnchor,
    state_version: u64,
    audit_id: u64,
) -> Result<TransitionOutcome<PersonControlState>, TransitionError> {
    validate_backup_shape(&anchor)?;
    let body = &anchor.body;
    if body.backup_set_id != backup_set_id {
        return Err(TransitionError::invalid(
            "backup head body backup_set_id does not match the path",
        ));
    }
    if state.person_tombstones.contains_key(&body.person_id) {
        return Err(gone(
            "PERSON_TOMBSTONED",
            "PersonID is permanently tombstoned",
        ));
    }
    let pcs = state
        .person_control_states
        .get(&body.person_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                "PersonControlState does not exist",
            )
        })?;
    let claim = state
        .host_claims
        .get(&pcs.active_host.host_id)
        .cloned()
        .ok_or_else(|| {
            conflict(
                "BACKUP_HEAD_HOST_NOT_CURRENT",
                "PCS active Host has no HostClaim",
            )
        })?;
    if claim.state == HostClaimState::Retired {
        return Err(gone(
            "HOST_CLAIM_RETIRED",
            "current PCS Host has a retired HostClaim",
        ));
    }
    if claim.state != HostClaimState::Active {
        return Err(conflict(
            "BACKUP_HEAD_HOST_NOT_CURRENT",
            "Reserved or inactive HostClaim",
        ));
    }
    let bundle =
        host_currentness_bundle(state, &body.person_id, state_version, audit_id).map_err(|_| {
            conflict(
                "BACKUP_HEAD_HOST_NOT_CURRENT",
                "Host, HIA, HostClaim and PCS are not current and consistent",
            )
        })?;
    if bundle.host_lifecycle.hia_state != Some(HiaState::Active) {
        return Err(conflict(
            "BACKUP_HEAD_HOST_NOT_CURRENT",
            "Host HIA is not active",
        ));
    }
    if !crate::key_registry::active_key_matches(state, &claim.host_id, AuthorityKeyRole::Host) {
        return Err(conflict(
            "BACKUP_HEAD_HOST_NOT_CURRENT",
            "Host authority-key lifetime is not current",
        ));
    }
    let public_key =
        chain_sdk::did_sdk::keyvault_core::crypto::decode_did_key_pubkey(&pcs.active_host.host_id)
            .map_err(|_| {
                invalid(
                    "INVALID_PERSON_CONTROL_SIGNATURE",
                    "HostID is not an Ed25519 did:key",
                )
            })?;
    verify_object_signature(
        BACKUP_HEAD_ANCHOR_DOMAIN,
        &anchor.body,
        &public_key,
        &anchor.host_signature,
        "backup_head_anchor_host_key",
    )
    .map_err(|error| {
        TransitionError::new(401, "INVALID_PERSON_CONTROL_SIGNATURE", error.to_string())
    })?;

    if pcs.active_backup_set_id.is_some() != pcs.backup_head.is_some() {
        return Err(conflict(
            "BACKUP_HEAD_PCS_INCONSISTENT",
            "active_backup_set_id and backup_head must both be present or absent",
        ));
    }
    let signed_digest = backup_digest(&anchor)?;
    if let Some(operation) = state.consumed_operation_nonces.get(&body.nonce).cloned() {
        let ConsumedOperationNonce::BackupHeadAnchor {
            signed_anchor_digest,
            person_id,
            host_id,
            backup_set_id: stored_set,
            revision,
            digest,
            ..
        } = operation
        else {
            return Err(conflict(
                "BACKUP_HEAD_NONCE_REUSED",
                "nonce was consumed by another operation",
            ));
        };
        if signed_anchor_digest != signed_digest
            || person_id != body.person_id
            || host_id != pcs.active_host.host_id
            || stored_set != backup_set_id
            || revision != body.revision
            || digest != body.digest
        {
            return Err(conflict(
                "BACKUP_HEAD_NONCE_REUSED",
                "nonce was consumed by a different signed anchor",
            ));
        }
        let is_current_active_head = pcs.active_backup_set_id.as_deref() == Some(backup_set_id)
            && pcs
                .backup_head
                .as_ref()
                .is_some_and(|head| head.revision == revision && head.digest == digest);
        if is_current_active_head {
            return Ok(TransitionOutcome::unchanged(pcs));
        }
        return Err(conflict(
            "BACKUP_HEAD_REPLAY_HISTORICAL",
            "recorded anchor is not the current active head",
        ));
    }
    if state.consumed_reservation_nonces.contains_key(&body.nonce) {
        return Err(conflict(
            "BACKUP_HEAD_NONCE_REUSED",
            "nonce was consumed by a reservation",
        ));
    }
    let active_target = pcs.active_backup_set_id.as_deref() == Some(backup_set_id);
    let high_water_before = state
        .backup_collection_heads
        .get(&body.person_id)
        .and_then(|collections| collections.get(backup_set_id))
        .cloned();
    let mut next = pcs.clone();
    let mut changed_head = false;
    let mut outcome = "idempotent";
    if active_target {
        let head = pcs.backup_head.as_ref().ok_or_else(|| {
            conflict(
                "BACKUP_HEAD_PCS_INCONSISTENT",
                "active collection has no PCS head",
            )
        })?;
        let stored = high_water_before.as_ref().ok_or_else(|| {
            conflict(
                "BACKUP_HEAD_PCS_INCONSISTENT",
                "active PCS head has no permanent high-water",
            )
        })?;
        if stored.revision != head.revision || stored.digest != head.digest {
            return Err(conflict(
                "BACKUP_HEAD_PCS_INCONSISTENT",
                "active PCS head disagrees with its high-water",
            ));
        }
        if body.revision < head.revision {
            return Err(conflict(
                "BACKUP_HEAD_REVISION_ROLLBACK",
                "revision is below the active PCS head",
            ));
        }
        if body.revision == head.revision {
            if body.digest != head.digest {
                return Err(conflict(
                    "BACKUP_HEAD_REVISION_CONFLICT",
                    "same revision with a different digest",
                ));
            }
        } else {
            if body.issued_at == 0 || ctx.block_time.abs_diff(body.issued_at) > 300 {
                return Err(TransitionError::new(
                    401,
                    "BACKUP_HEAD_STALE",
                    "issued_at is outside the 300-second freshness window",
                ));
            }
            next.backup_head = Some(BackupHead {
                revision: body.revision,
                digest: body.digest.clone(),
                anchored_at: ctx.block_time,
            });
            changed_head = true;
            outcome = "anchored";
        }
    } else {
        if let Some(high_water) = high_water_before.as_ref() {
            if body.revision < high_water.revision {
                return Err(conflict(
                    "BACKUP_COLLECTION_HIGH_WATER_ROLLBACK",
                    "revision is below the collection high-water",
                ));
            }
            if body.revision == high_water.revision && body.digest != high_water.digest {
                return Err(conflict(
                    "BACKUP_COLLECTION_HIGH_WATER_CONFLICT",
                    "same revision with a different digest",
                ));
            }
        } else if body.revision != 1 {
            return Err(conflict(
                "BACKUP_HEAD_NEW_COLLECTION_REVISION",
                "a never-anchored collection must start at revision 1",
            ));
        }
        if ctx.block_time.abs_diff(body.issued_at) > 300 {
            return Err(TransitionError::new(
                401,
                "BACKUP_HEAD_STALE",
                "issued_at is outside the 300-second freshness window",
            ));
        }
        next.active_backup_set_id = Some(backup_set_id.to_string());
        next.backup_head = Some(BackupHead {
            revision: body.revision,
            digest: body.digest.clone(),
            anchored_at: ctx.block_time,
        });
        changed_head = true;
        outcome = "anchored";
    }
    if changed_head {
        next.validate()
            .map_err(|error| internal_pcs(error.to_string()))?;
    }
    let high_water = BackupCollectionHighWater {
        revision: body.revision,
        digest: body.digest.clone(),
        last_anchored_at: ctx.block_time,
    };
    state
        .backup_collection_heads
        .entry(body.person_id.clone())
        .or_default()
        .insert(backup_set_id.to_string(), high_water);
    state.consumed_operation_nonces.insert(
        body.nonce.clone(),
        ConsumedOperationNonce::BackupHeadAnchor {
            signed_anchor_digest: signed_digest,
            person_id: body.person_id.clone(),
            host_id: pcs.active_host.host_id.clone(),
            backup_set_id: backup_set_id.to_string(),
            revision: body.revision,
            digest: body.digest.clone(),
            outcome: outcome.to_string(),
            state_version,
            audit_id,
        },
    );
    if changed_head {
        state
            .person_control_states
            .insert(body.person_id.clone(), next.clone());
    } else {
        // A fresh no-op still consumes the permanent nonce below; the PCS head is unchanged.
    }
    Ok(TransitionOutcome::changed(backup_anchor_receipt(
        state,
        &body.person_id,
        state_version,
        audit_id,
    )?))
}

fn internal_pcs(message: String) -> TransitionError {
    TransitionError::internal(message)
}

#[cfg(test)]
pub(crate) mod test_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use chain_owner_sdk::types::{PersonProviderRecord, PersonProviderState};
    use chain_sdk::did_sdk::host::{HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostKeyBinding};
    use chain_sdk::did_sdk::person_control::{InitialRegistrationBody, PersonActiveHost};
    use chain_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
    use chain_sdk::keyvault_core::crypto::encode_did_key;
    use chain_sdk::{ChainRole, ParticipantRecord};

    const TIME: u64 = 1_700_000_000;

    fn seed_key(seed: &[u8; 32]) -> [u8; 32] {
        chain_sdk::did_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .to_bytes()
    }

    fn did(seed: &[u8; 32]) -> String {
        encode_did_key(&seed_key(seed))
    }

    fn hkb(seed: &[u8; 32]) -> HostKeyBinding {
        let mut binding = HostKeyBinding {
            profile: HOST_KEY_BINDING_PROFILE.into(),
            host_id: did(seed),
            issued_at: TIME - 60,
            valid_from: Some(TIME - 60),
            valid_until: None,
            host_root_scheme: HOST_ROOT_SCHEME,
            host_fingerprint_provider: "test.provider".into(),
            signature: Vec::new(),
        };
        binding.signature = sign_with_seed(seed, &binding.signing_input());
        binding
    }

    /// Build a fully activated enrollment Profile state using only state transitions.
    pub(crate) fn valid_profile_state(root: &str) -> State {
        let signer_seed = [0x11u8; 32];
        let signer_did = did(&signer_seed);
        let provider_seed = [0x61u8; 32];
        let provider_service = "did:web:provider.example.com";
        let provider_id = "provider-a";
        let a0_seed = [0xa0u8; 32];
        let r0_seed = [0xb0u8; 32];
        let host_seed = [0x32u8; 32];
        let person_id = format!("person:{}", "11".repeat(16));
        let reserve_nonce = "77".repeat(32);
        let host_key = did(&host_seed);
        let hkb = hkb(&host_seed);

        let mut state = State {
            schema_version: 4,
            ..State::default()
        };
        state.participants.insert(
            0,
            ParticipantRecord {
                participant_id: 0,
                controller_did: "did:web:root.example.com".into(),
                operator: root.to_string(),
                chain_role: ChainRole::ChainOwner,
                business_types: vec![],
                authorized_domains: vec![],
                active: true,
            },
        );
        state.account_participant.insert(root.to_string(), 0);
        state
            .did_participant
            .insert("did:web:root.example.com".into(), 0);
        state.next_participant_id = 1;
        state.person_providers.insert(
            provider_id.to_string(),
            PersonProviderRecord {
                provider_id: provider_id.to_string(),
                display_name: "Profile Provider".into(),
                service_id: provider_service.to_string(),
                verification_method: format!("{provider_service}#issuer"),
                assurance: vec!["phase1-simple".into()],
                auth_endpoint: "https://provider.example.com/enroll".into(),
                auth_metadata: None,
                state: PersonProviderState::Active,
                is_default: false,
                revision: 1,
                valid_from: 1,
                valid_until: None,
                created_at: 1,
                updated_at: 1,
            },
        );
        let context = TransitionContext {
            block_time: TIME,
            root_controller: root.to_string(),
            host_bindings_enabled: false,
            issuer_policy: Default::default(),
            trusted_signer_dids: vec![signer_did.clone()],
        };
        let provider_public = seed_key(&provider_seed);
        key_registry::bind_key(
            &mut state,
            &encode_did_key(&provider_public),
            AuthorityKeyRole::ProviderIssuer,
            AuthorityPrincipalKind::Provider,
            provider_id,
            Some(&format!("{provider_service}#issuer")),
            TIME,
            &[signer_did.clone()],
        )
        .unwrap();
        let authorization = hl::ProviderReservationAuthorization {
            profile: hl::PROVIDER_RESERVATION_AUTHORIZATION_PROFILE.into(),
            provider_id: provider_id.into(),
            provider_service_id: provider_service.into(),
            verification_method: format!("{provider_service}#issuer"),
            reservation_nonce: reserve_nonce.clone(),
            person_id: person_id.clone(),
            person_authority: did(&a0_seed),
            recovery_authority: did(&r0_seed),
            host_id: host_key.clone(),
            host_key_binding_hash: hkb.binding_hash(),
            issued_at: TIME,
            expires_at: TIME + 600,
            provider_signature: String::new(),
        }
        .sign(&provider_seed)
        .unwrap();
        let body = hl::HostReservationBody {
            profile: hl::HOST_RESERVATION_PROFILE.into(),
            kind: hl::ReservationKind::Enrollment,
            host_id: host_key.clone(),
            host_key_binding_hash: hkb.binding_hash(),
            person_id: person_id.clone(),
            person_authority: did(&a0_seed),
            recovery_authority: did(&r0_seed),
            reservation_nonce: reserve_nonce.clone(),
            provider_id: Some(provider_id.into()),
            provider_authorization_digest: Some(
                authorization.provider_authorization_digest().unwrap(),
            ),
            provider_authorization: Some(authorization),
            previous_epoch: None,
            previous_state_digest: None,
        };
        let reservation =
            hl::HostReservation::sign_enrollment(body, hkb, &a0_seed, &r0_seed, &host_seed)
                .unwrap();
        let reservation_id = reservation.reservation_id().unwrap();
        let outcome = create_reservation(
            &mut state,
            &context,
            reservation,
            Some(provider_public),
            1,
            1,
        )
        .unwrap();
        let signing_input = match outcome.value {
            ReservationCreateOutcome::Pending {
                reservation_id: pending,
                signing_input,
            } => {
                assert_eq!(pending, reservation_id);
                signing_input
            }
            ReservationCreateOutcome::Replay(_) => panic!("unexpected reservation replay"),
        };
        let signature = hex::encode(sign_with_seed(&signer_seed, &signing_input));
        finish_bootstrap(&mut state, &reservation_id, &signature).unwrap();
        let record = state
            .host_reservations
            .get(&reservation_id)
            .unwrap()
            .clone();
        let bootstrap = record.host_bootstrap_binding;
        let claim = state.host_claims.get(&host_key).unwrap().clone();
        let acceptance = hl::HostBootstrapAcceptance::for_binding(
            &bootstrap,
            person_id.clone(),
            did(&a0_seed),
            did(&r0_seed),
            TIME,
            &host_seed,
        )
        .unwrap();
        let hia =
            hl::HostIdentityAnchorV3::for_acceptance(&acceptance, &bootstrap, &host_seed).unwrap();
        let initial = hl::HostInitialRegistration::sign(
            InitialRegistrationBody {
                provider_id: provider_id.into(),
                person_id,
                canonical_nickname: "profile person".into(),
                active_host: PersonActiveHost {
                    host_id: host_key.clone(),
                    host_key_binding_hash: claim.host_key_binding_hash.clone(),
                    hia_id: claim.hia_id.clone(),
                    person_authority: did(&a0_seed),
                },
                recovery_authority: did(&r0_seed),
            },
            &host_seed,
        )
        .unwrap();
        let activation = hl::ProviderHostActivation {
            profile: hl::PROVIDER_HOST_ACTIVATION_PROFILE.into(),
            provider_id: provider_id.into(),
            provider_service_id: provider_service.into(),
            verification_method: format!("{provider_service}#issuer"),
            reservation_id: reservation_id.clone(),
            reserved_hia_id: record.reserved_hia_id.clone(),
            host_id: host_key,
            host_key_binding_hash: claim.host_key_binding_hash.clone(),
            host_identity_anchor: hia,
            host_bootstrap_acceptance: acceptance,
            initial_registration: initial,
            provider_signature: String::new(),
        }
        .sign(&provider_seed)
        .unwrap();
        apply_enrollment_activation(
            &mut state,
            &context,
            &reservation_id,
            activation,
            Some(provider_public),
            2,
            2,
        )
        .unwrap();
        state
    }
}
