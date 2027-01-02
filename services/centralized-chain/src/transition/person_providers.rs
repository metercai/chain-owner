//! Person Provider Registry state transitions (v0.9).
//!
//! These transitions share their pure validation/lifecycle rules with the
//! chain-owner-sdk Mock backend. Only root/ChainOwner governance may mutate the
//! registry. The records hold Provider metadata only, never Person data.

use chain_owner_sdk::person_provider::{self, PersonProviderError};
use chain_owner_sdk::types::PersonProviderState;
use chain_owner_sdk::types::{PersonProviderInput, PersonProviderRecord};
use chain_sdk::did_sdk::host_lifecycle::{AuthorityKeyRole, AuthorityPrincipalKind};
use chain_sdk::keyvault_core::crypto::encode_did_key;

use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::state::State;

fn map_rule_error(error: PersonProviderError) -> TransitionError {
    TransitionError::new(error.status, error.code, error.message)
}

fn provider_issuer_binding<'a>(
    state: &'a State,
    record: &PersonProviderRecord,
) -> Option<&'a chain_sdk::did_sdk::host_lifecycle::AuthorityKeyBinding> {
    state
        .authority_key_bindings
        .values()
        .filter(|binding| {
            binding.role == AuthorityKeyRole::ProviderIssuer
                && binding.principal_id == record.provider_id
                && binding.verification_method.as_deref()
                    == Some(record.verification_method.as_str())
        })
        .max_by_key(|binding| (binding.retired_at.is_none(), binding.bound_at))
}

fn record_provider_history(
    state: &mut State,
    before: &std::collections::BTreeMap<String, PersonProviderRecord>,
) {
    for (provider_id, current) in state.person_providers.clone() {
        if let Some(previous) = before.get(&provider_id)
            && previous != &current
        {
            state
                .person_provider_history
                .entry(provider_id)
                .or_default()
                .push(previous.clone());
        }
    }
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
    /// Resolved current Provider issuer public key.
    pub provider_public_key: [u8; 32],
}

/// Apply a Person Provider registration command.
pub fn apply_register_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterPersonProviderCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let key_did = encode_did_key(&command.provider_public_key);
    let record = person_provider::register(
        &mut state.person_providers,
        &command.provider_id,
        &command.input,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    crate::key_registry::bind_key(
        state,
        &key_did,
        AuthorityKeyRole::ProviderIssuer,
        AuthorityPrincipalKind::Provider,
        &record.provider_id,
        Some(&record.verification_method),
        context.block_time,
        &context.trusted_signer_dids,
    )?;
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
    /// Resolved Provider issuer public key for the requested verification method.
    pub provider_public_key: [u8; 32],
}

/// Apply a Person Provider metadata update command.
pub fn apply_update_person_provider(
    state: &mut State,
    context: &TransitionContext,
    command: UpdatePersonProviderCommand,
) -> Result<TransitionOutcome<PersonProviderRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let before = state.person_providers.clone();
    let old_record = state
        .person_providers
        .get(&command.provider_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("PERSON_PROVIDER_NOT_FOUND", "provider missing")
        })?;
    let new_key_did = encode_did_key(&command.provider_public_key);
    let old_binding = provider_issuer_binding(state, &old_record).cloned();
    let method_changed = old_record.verification_method != command.input.verification_method;
    let key_changed =
        old_binding.as_ref().map(|binding| binding.key_did.as_str()) != Some(new_key_did.as_str());
    let principal_changed = old_record.service_id != command.input.service_id;
    let lapsed = old_record
        .valid_until
        .is_some_and(|until| context.block_time > until);
    if principal_changed && !method_changed && !key_changed && old_binding.is_some() {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "changing Provider service identity requires a fresh issuer key lifetime",
        ));
    }
    if old_record.state == PersonProviderState::Active && lapsed && !key_changed {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "an expired Provider issuer lifetime cannot be extended or reused; a fresh key is required",
        ));
    }
    let (mut record, mut changed) = person_provider::update(
        &mut state.person_providers,
        &command.provider_id,
        &command.input,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    if !changed && (method_changed || key_changed || principal_changed) {
        let stored = state
            .person_providers
            .get_mut(&command.provider_id)
            .ok_or_else(|| {
                TransitionError::not_found("PERSON_PROVIDER_NOT_FOUND", "provider missing")
            })?;
        stored.revision = stored.revision.checked_add(1).ok_or_else(|| {
            TransitionError::conflict("PERSON_PROVIDER_REVISION_CONFLICT", "revision overflow")
        })?;
        stored.updated_at = context.block_time;
        record = stored.clone();
        changed = true;
    }
    if changed {
        record_provider_history(state, &before);
        let old_active_now = old_record.state == PersonProviderState::Active
            && old_record.is_active_at(context.block_time);
        let new_expired = record
            .valid_until
            .is_some_and(|until| context.block_time > until);
        let key_rotated = method_changed || key_changed || principal_changed;
        if key_rotated {
            if let Some(old) = old_binding.as_ref() {
                crate::key_registry::retire_key(state, &old.key_did, context.block_time);
            }
            crate::key_registry::bind_key(
                state,
                &new_key_did,
                AuthorityKeyRole::ProviderIssuer,
                AuthorityPrincipalKind::Provider,
                &record.provider_id,
                Some(&record.verification_method),
                context.block_time,
                &context.trusted_signer_dids,
            )?;
            if new_expired {
                crate::key_registry::retire_key(state, &new_key_did, context.block_time);
            }
        } else if old_active_now && !record.is_active_at(context.block_time) {
            if let Some(old) = old_binding.as_ref() {
                crate::key_registry::retire_key(state, &old.key_did, context.block_time);
            }
        }
    }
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
    let before = state.person_providers.clone();
    let (record, changed) = person_provider::suspend(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    if changed {
        record_provider_history(state, &before);
        crate::key_registry::retire_provider_keys(state, &command.provider_id, context.block_time);
    }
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
    let before = state.person_providers.clone();
    let current = state
        .person_providers
        .get(&command.provider_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("PERSON_PROVIDER_NOT_FOUND", "provider missing")
        })?;
    if current.state == PersonProviderState::Suspended {
        if current
            .valid_until
            .is_some_and(|until| context.block_time > until)
        {
            return Err(TransitionError::conflict(
                "PERSON_PROVIDER_NOT_ACTIVE",
                "a suspended Provider whose validity window elapsed cannot be reactivated",
            ));
        }
        let current_key = provider_issuer_binding(state, &current)
            .filter(|binding| binding.retired_at.is_none())
            .ok_or_else(|| {
                TransitionError::conflict(
                    "AUTHORITY_KEY_ALREADY_OWNED",
                    "Provider reactivation requires a fresh, unretired issuer-key lifetime",
                )
            })?;
        if current_key.role != AuthorityKeyRole::ProviderIssuer
            || current_key.principal_id != command.provider_id
            || current_key.verification_method.as_deref()
                != Some(current.verification_method.as_str())
        {
            return Err(TransitionError::conflict(
                "AUTHORITY_KEY_ALREADY_OWNED",
                "Provider reactivation requires a current fresh Provider issuer binding",
            ));
        }
    }
    let (record, changed) = person_provider::activate(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    if changed {
        record_provider_history(state, &before);
    }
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
    let before = state.person_providers.clone();
    let (record, changed) = person_provider::revoke(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    if changed {
        record_provider_history(state, &before);
        crate::key_registry::retire_provider_keys(state, &command.provider_id, context.block_time);
    }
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
    let before = state.person_providers.clone();
    let (record, changed) = person_provider::set_default(
        &mut state.person_providers,
        &command.provider_id,
        command.expected_revision,
        context.block_time,
    )
    .map_err(map_rule_error)?;
    if changed {
        record_provider_history(state, &before);
    }
    Ok(TransitionOutcome {
        value: record,
        changed,
    })
}
