//! Person Provider Registry state transitions (v0.9).
//!
//! These transitions share their pure validation/lifecycle rules with the
//! chain-owner-sdk Mock backend. Only root/ChainOwner governance may mutate the
//! registry. The records hold Provider metadata only, never Person data.

use chain_owner_sdk::person_provider::{self, PersonProviderError};
use chain_owner_sdk::types::{PersonProviderInput, PersonProviderRecord};

use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::state::State;

fn map_rule_error(error: PersonProviderError) -> TransitionError {
    TransitionError::new(error.status, error.code, error.message)
}

/// Typed command for `POST /person-providers`.
#[derive(Debug, Clone)]
pub struct RegisterPersonProviderCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Stable provider identifier.
    pub provider_id: String,
    /// Provider governance metadata.
    pub input: PersonProviderInput,
}

/// Apply a Person Provider registration command.
pub fn apply_register_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterPersonProviderCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let record = person_provider::register(
        &mut state.person_providers,
        &command.provider_id,
        &command.input,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome::changed(record))
}

/// Typed command for `POST /person-providers/{provider_id}/update`.
#[derive(Debug, Clone)]
pub struct UpdatePersonProviderCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Target provider identifier.
    pub provider_id: String,
    /// Replacement governance metadata.
    pub input: PersonProviderInput,
    /// Optional compare-and-set revision.
    pub expected_revision: Option<u64>,
}

/// Apply a Person Provider metadata update command.
pub fn apply_update_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: UpdatePersonProviderCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let (record, changed) = person_provider::update(
        &mut state.person_providers,
        &command.provider_id,
        &command.input,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}

/// Typed command for Person Provider lifecycle and default-selection routes.
#[derive(Debug, Clone)]
pub struct PersonProviderStateCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Target provider identifier.
    pub provider_id: String,
    /// Optional compare-and-set revision.
    pub expected_revision: Option<u64>,
}

/// Apply a Person Provider suspension command.
pub fn apply_suspend_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: PersonProviderStateCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let (record, changed) = person_provider::suspend(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}

/// Apply a Person Provider activation command.
pub fn apply_activate_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: PersonProviderStateCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let (record, changed) = person_provider::activate(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}

/// Apply a Person Provider revocation command.
pub fn apply_revoke_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: PersonProviderStateCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let (record, changed) = person_provider::revoke(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}

/// Apply a Person Provider default-selection command.
pub fn apply_set_default_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: PersonProviderStateCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let (record, changed) = person_provider::set_default(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}
