//! Pure chain-owner transitions for PersonControlState, recovery and backup heads.

use chain_sdk::did_sdk::person_control::{
    BackupHeadAnchor, InitialRegistration, PersonControlError, PersonControlState,
    RecoveryTransition, RecoveryTransitionReceipt,
};

use crate::host_identity::validate_active_host_evidence;
use crate::state::State;

use super::{TransitionContext, TransitionError, TransitionOutcome};

/// Map a shared Person-control validation error to the HTTP-neutral transition error.
pub fn map_person_control_error(error: PersonControlError) -> TransitionError {
    use PersonControlError as E;
    match error {
        E::InvalidField { field, reason } => {
            TransitionError::unprocessable("INVALID_PERSON_CONTROL", format!("{field}: {reason}"))
        }
        E::InvalidNickname(reason) => {
            TransitionError::unprocessable("INVALID_PERSON_CONTROL_NICKNAME", reason)
        }
        E::InvalidSignature(_) => TransitionError::unauthorized("INVALID_PERSON_CONTROL_SIGNATURE"),
        E::StateDigestMismatch => TransitionError::conflict(
            "PERSON_CONTROL_STATE_DIGEST_MISMATCH",
            "PersonControlState state_digest does not match its authority fields",
        ),
        E::TransitionMismatch(reason) => {
            TransitionError::conflict("PERSON_CONTROL_TRANSITION_CONFLICT", reason)
        }
        E::HeadConflict(reason) => {
            TransitionError::conflict("PERSON_CONTROL_HEAD_CONFLICT", reason)
        }
        E::CredentialNotValid => TransitionError::unauthorized("HOST_CREDENTIAL_NOT_VALID"),
        E::OperationStale => TransitionError::unauthorized("HOST_OPERATION_STALE"),
        other => TransitionError::unprocessable("PERSON_CONTROL_INVALID", other.to_string()),
    }
}

/// Typed command for `POST /person-control-states`.
pub struct RegisterPersonControlStateCommand {
    /// Provider-submitted registration, including H0 acceptance and provider signature.
    pub registration: InitialRegistration,
    /// Provider issuer key resolved from the active Provider record's did:web document.
    pub provider_public_key: [u8; 32],
}

/// Apply an initial PersonControlState registration.
///
/// Exact replay at epoch 1 is idempotent and leaves the active collection/head untouched. Any
/// difference in the recorded authority fields is a conflict; existing states can only change
/// through [`apply_recovery_transition`].
pub fn apply_register_person_control_state(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterPersonControlStateCommand,
) -> Result<TransitionOutcome<PersonControlState>, TransitionError> {
    let registration = command.registration;
    registration
        .verify_provider_signature(&command.provider_public_key)
        .map_err(map_person_control_error)?;
    registration
        .verify_host_acceptance()
        .map_err(map_person_control_error)?;
    registration
        .body
        .validate()
        .map_err(map_person_control_error)?;
    if !state
        .person_providers
        .get(&registration.body.provider_id)
        .is_some_and(|provider| provider.is_active_at(context.block_time))
    {
        return Err(TransitionError::conflict(
            "PERSON_PROVIDER_NOT_ACTIVE",
            "registration Provider is not active at this time",
        ));
    }
    validate_active_host_evidence(state, &registration.body.active_host, context.block_time)
        .map_err(|reason| TransitionError::unprocessable("PERSON_HOST_EVIDENCE_INVALID", reason))?;

    let candidate =
        PersonControlState::initial(&registration.body).map_err(map_person_control_error)?;
    if let Some(existing) = state
        .person_control_states
        .get(&registration.body.person_id)
    {
        let same_authority = existing.epoch == 1
            && existing.person_id == candidate.person_id
            && existing.canonical_nickname == candidate.canonical_nickname
            && existing.active_host == candidate.active_host
            && existing.recovery_authority == candidate.recovery_authority;
        if !same_authority {
            return Err(TransitionError::conflict(
                "PERSON_CONTROL_STATE_ALREADY_EXISTS",
                "PersonID already has a PersonControlState; use RecoveryTransition to change authority",
            ));
        }
        return Ok(TransitionOutcome {
            value: existing.clone(),
            changed: false,
        });
    }
    state
        .person_control_states
        .insert(candidate.person_id.clone(), candidate.clone());
    Ok(TransitionOutcome::changed(candidate))
}

/// Typed command for `POST /person-control-states/{person_id}/recovery-transitions`.
pub struct RecoveryTransitionCommand {
    /// Signed R0/H1/R1 transition.
    pub transition: RecoveryTransition,
}

/// Apply a recovery transition atomically.
///
/// The previously accepted transition remains retrievable by an exact body replay. Every other
/// request is evaluated against the current state, so a different transition for the same epoch
/// conflicts once the epoch advanced. The receipt store is one current receipt per Person, not a
/// history archive.
pub fn apply_recovery_transition(
    state: &mut State,
    context: &TransitionContext,
    command: RecoveryTransitionCommand,
) -> Result<TransitionOutcome<(PersonControlState, RecoveryTransitionReceipt)>, TransitionError> {
    let transition = command.transition;
    transition
        .body
        .validate()
        .map_err(map_person_control_error)?;
    let current = state
        .person_control_states
        .get(&transition.body.person_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                format!("no PersonControlState for {}", transition.body.person_id),
            )
        })?;
    let digest = transition
        .transition_digest()
        .map_err(map_person_control_error)?;

    if let Some(receipt) = state.last_recovery_receipts.get(&transition.body.person_id) {
        if receipt.transition_digest == digest && receipt.matches_state(&current) {
            transition
                .verify_signatures(&receipt.previous_recovery_authority)
                .map_err(map_person_control_error)?;
            return Ok(TransitionOutcome {
                value: (current, receipt.clone()),
                changed: false,
            });
        }
    }

    let next = transition
        .advance(&current)
        .map_err(map_person_control_error)?;
    validate_active_host_evidence(state, &next.active_host, context.block_time)
        .map_err(|reason| TransitionError::unprocessable("PERSON_HOST_EVIDENCE_INVALID", reason))?;
    let receipt = transition
        .receipt(&current)
        .map_err(map_person_control_error)?;
    state
        .person_control_states
        .insert(next.person_id.clone(), next.clone());
    state
        .last_recovery_receipts
        .insert(next.person_id.clone(), receipt.clone());
    Ok(TransitionOutcome::changed((next, receipt)))
}

/// Typed command for `PUT /backup-heads/{backup_set_id}`.
pub struct BackupHeadAnchorCommand {
    /// Signed head anchor. The HTTP adapter checks the path matches `body.backup_set_id`.
    pub anchor: BackupHeadAnchor,
}

/// Apply a backup head anchor signed by the current HostKey.
///
/// One active collection/head is kept. Same-revision/same-digest replay is a no-op; lower
/// revisions, conflicting same-revision digests and new collections that do not start at
/// revision 1 are rejected. Authority fields and their state digest do not change.
pub fn apply_backup_head_anchor(
    state: &mut State,
    context: &TransitionContext,
    command: BackupHeadAnchorCommand,
) -> Result<TransitionOutcome<PersonControlState>, TransitionError> {
    let anchor = command.anchor;
    anchor.body.validate().map_err(map_person_control_error)?;
    let current = state
        .person_control_states
        .get(&anchor.body.person_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                format!("no PersonControlState for {}", anchor.body.person_id),
            )
        })?;
    anchor
        .verify_for_state(&current)
        .map_err(map_person_control_error)?;
    validate_active_host_evidence(state, &current.active_host, context.block_time)
        .map_err(|reason| TransitionError::unprocessable("PERSON_HOST_EVIDENCE_INVALID", reason))?;
    let (next, changed) = current
        .apply_backup_head(&anchor.body, context.block_time)
        .map_err(map_person_control_error)?;
    if changed {
        state
            .person_control_states
            .insert(next.person_id.clone(), next.clone());
    }
    Ok(TransitionOutcome {
        value: next,
        changed,
    })
}
