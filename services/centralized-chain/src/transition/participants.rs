//! Participant state transitions: registration, deactivation, domains, controller DID and operator.

use chain_sdk::ParticipantRecord;

use super::{
    TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root,
    ensure_self_or_root,
};
use crate::state::State;

/// Typed command for `POST /participants`.
#[derive(Debug, Clone)]
pub struct RegisterParticipantCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Participant record built from the verified registration fields.
    pub record: ParticipantRecord,
    /// `next_participant_id` observed when the registration proof was verified.
    pub expected_participant_id: u32,
}

/// Apply a participant registration command.
pub fn apply_register_participant(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterParticipantCommand,
) -> Result<TransitionOutcome<u32>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let expected = command.expected_participant_id;
    if state.next_participant_id != expected {
        return Err(TransitionError::conflict(
            "PARTICIPANT_ID_MISMATCH",
            format!(
                "expected participant {expected}, next is {}",
                state.next_participant_id
            ),
        ));
    }
    if state
        .did_participant
        .contains_key(&command.record.controller_did)
    {
        return Err(TransitionError::conflict(
            "DID_ALREADY_BOUND",
            "controller_did already bound",
        ));
    }
    if state
        .account_participant
        .contains_key(&command.record.operator)
    {
        return Err(TransitionError::conflict(
            "OPERATOR_ALREADY_BOUND",
            "operator already bound",
        ));
    }
    let record = command.record;
    state
        .did_participant
        .insert(record.controller_did.clone(), record.participant_id);
    state
        .account_participant
        .insert(record.operator.clone(), record.participant_id);
    state.participants.insert(record.participant_id, record);
    state.next_participant_id = state.next_participant_id.saturating_add(1);
    Ok(TransitionOutcome::changed(expected))
}

/// Typed command for `POST /participants/{participant_id}/deactivate`.
#[derive(Debug, Clone)]
pub struct DeactivateParticipantCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Participant to deactivate.
    pub participant_id: u32,
}

/// Apply a participant deactivation command.
pub fn apply_deactivate_participant(
    state: &mut State,
    context: &TransitionContext,
    command: DeactivateParticipantCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    if command.participant_id == command.actor.id() {
        return Err(TransitionError::invalid(
            "cannot deactivate the root chain owner",
        ));
    }
    let record = state
        .participants
        .get_mut(&command.participant_id)
        .ok_or_else(|| {
            TransitionError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {} not found", command.participant_id),
            )
        })?;
    record.active = false;
    let now = context.block_time;
    let subject_id = command.participant_id.to_string();
    let affected_hosts: Vec<String> = state
        .host_bindings
        .values()
        .filter(|binding| binding.subject_kind == "participant" && binding.subject_id == subject_id)
        .map(|binding| binding.host_id.clone())
        .collect();
    for binding in state.host_bindings.values_mut() {
        if binding.subject_kind == "participant"
            && binding.subject_id == subject_id
            && binding.state != "revoked"
        {
            binding.state = "revoked".into();
            binding.revoked_at = Some(now);
            binding.updated_at = now;
        }
    }
    for host_id in affected_hosts {
        crate::key_registry::finalize_nonprofile_host_role(state, &host_id, now);
    }
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /participants/{participant_id}/domains`.
#[derive(Debug, Clone)]
pub struct UpdateDomainsCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Target participant.
    pub participant_id: u32,
    /// Replacement authorized domains.
    pub domains: Vec<String>,
}

/// Apply an authorized-domains update command.
pub fn apply_update_domains(
    state: &mut State,
    context: &TransitionContext,
    command: UpdateDomainsCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let record = state
        .participants
        .get_mut(&command.participant_id)
        .ok_or_else(|| {
            TransitionError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {} not found", command.participant_id),
            )
        })?;
    record.authorized_domains = command.domains;
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /participants/{participant_id}/controller-did`.
#[derive(Debug, Clone)]
pub struct UpdateControllerDidCommand {
    /// Authenticated signer (self or root).
    pub actor: TransitionActor,
    /// Target participant.
    pub participant_id: u32,
    /// New controller DID (already verified against its governance proof).
    pub new_controller_did: String,
}

/// Apply a controller-DID update command.
pub fn apply_update_controller_did(
    state: &mut State,
    context: &TransitionContext,
    command: UpdateControllerDidCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_self_or_root(&command.actor, context, command.participant_id)?;
    update_did_index(state, command.participant_id, &command.new_controller_did)?;
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /participants/{participant_id}/force-controller-did`.
#[derive(Debug, Clone)]
pub struct ForceControllerDidCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Target participant.
    pub participant_id: u32,
    /// New controller DID (already verified against its governance proof).
    pub new_controller_did: String,
}

/// Apply a force controller-DID update command.
pub fn apply_force_controller_did(
    state: &mut State,
    context: &TransitionContext,
    command: ForceControllerDidCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    update_did_index(state, command.participant_id, &command.new_controller_did)?;
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /participants/{participant_id}/operator`.
#[derive(Debug, Clone)]
pub struct UpdateOperatorCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Target participant.
    pub participant_id: u32,
    /// New operator SS58 (already verified against its governance proof).
    pub new_operator: String,
}

/// Apply an operator update command.
pub fn apply_update_operator(
    state: &mut State,
    context: &TransitionContext,
    command: UpdateOperatorCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    if let Some(record) = state.participants.get(&command.participant_id)
        && record.operator == context.root_controller
    {
        return Err(TransitionError::conflict(
            "ROOT_OPERATOR_ROTATION_FORBIDDEN",
            "rotating the configured root_controller requires an out-of-band identity/config change",
        ));
    }
    update_operator_index(state, command.participant_id, &command.new_operator)?;
    Ok(TransitionOutcome::changed(()))
}

fn update_did_index(
    state: &mut State,
    participant_id: u32,
    new_did: &str,
) -> Result<(), TransitionError> {
    if let Some(existing) = state.did_participant.get(new_did)
        && *existing != participant_id
    {
        return Err(TransitionError::conflict(
            "DID_ALREADY_BOUND",
            "controller_did already bound",
        ));
    }
    let old_did = {
        let record = state.participants.get(&participant_id).ok_or_else(|| {
            TransitionError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {participant_id} not found"),
            )
        })?;
        if !record.active {
            return Err(TransitionError::conflict(
                "PARTICIPANT_INACTIVE",
                "participant inactive",
            ));
        }
        record.controller_did.clone()
    };
    state.did_participant.remove(&old_did);
    if let Some(record) = state.participants.get_mut(&participant_id) {
        record.controller_did = new_did.to_string();
    }
    state
        .did_participant
        .insert(new_did.to_string(), participant_id);
    Ok(())
}

fn update_operator_index(
    state: &mut State,
    participant_id: u32,
    new_operator: &str,
) -> Result<(), TransitionError> {
    if let Some(existing) = state.account_participant.get(new_operator)
        && *existing != participant_id
    {
        return Err(TransitionError::conflict(
            "OPERATOR_ALREADY_BOUND",
            "operator already bound",
        ));
    }
    let old_operator = {
        let record = state.participants.get(&participant_id).ok_or_else(|| {
            TransitionError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {participant_id} not found"),
            )
        })?;
        if !record.active {
            return Err(TransitionError::conflict(
                "PARTICIPANT_INACTIVE",
                "participant inactive",
            ));
        }
        record.operator.clone()
    };
    state.account_participant.remove(&old_operator);
    if let Some(record) = state.participants.get_mut(&participant_id) {
        record.operator = new_operator.to_string();
    }
    state
        .account_participant
        .insert(new_operator.to_string(), participant_id);
    Ok(())
}
