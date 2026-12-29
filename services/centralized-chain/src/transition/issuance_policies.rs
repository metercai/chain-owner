//! Root-governed issuance policy registration and activation transitions.

use crate::issuance_policy::{
    IssuancePolicyBinding, IssuancePolicyDefinition, issuance_policy_definition_key,
    validate_issuance_policy_definition,
};
use crate::state::State;
use chain_sdk::AnchorType;

use super::anchors::ensure_anchor_type_issuable;
use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};

/// Typed command for `POST /issuance-policies`.
#[derive(Debug, Clone)]
pub struct RegisterIssuancePolicyCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Immutable definition to add.
    pub definition: IssuancePolicyDefinition,
}

/// Apply a new policy definition. A `(policy_id, version)` pair is immutable.
pub fn apply_register_issuance_policy(
    state: &mut State,
    context: &TransitionContext,
    mut command: RegisterIssuancePolicyCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    ensure_anchor_type_issuable(&command.definition.anchor_type)?;
    command.definition.created_at = context.block_time;
    validate_issuance_policy_definition(&command.definition).map_err(TransitionError::invalid)?;
    let key =
        issuance_policy_definition_key(&command.definition.policy_id, command.definition.version);
    let mut policies = state.issuance_policy_state();
    if policies.definitions.contains_key(&key) {
        return Err(TransitionError::conflict(
            "ISSUANCE_POLICY_ALREADY_EXISTS",
            format!("issuance policy {key} already exists and is immutable"),
        ));
    }
    if policies.definitions.values().any(|existing| {
        existing.policy_id == command.definition.policy_id
            && existing.anchor_type != command.definition.anchor_type
    }) {
        return Err(TransitionError::invalid(
            "all versions of one policy_id must be scoped to the same anchor type",
        ));
    }
    policies.definitions.insert(key.clone(), command.definition);
    state.issuance_policies = Some(policies);
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /issuance-policies/activate`.
#[derive(Debug, Clone)]
pub struct ActivateIssuancePolicyCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Anchor type whose active policy is selected.
    pub anchor_type: AnchorType,
    /// Policy family to activate.
    pub policy_id: String,
    /// Policy version to activate.
    pub version: u64,
}

/// Select one existing immutable definition as the active policy for its anchor type.
pub fn apply_activate_issuance_policy(
    state: &mut State,
    context: &TransitionContext,
    command: ActivateIssuancePolicyCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let key = issuance_policy_definition_key(&command.policy_id, command.version);
    let mut policies = state.issuance_policy_state();
    let Some(definition) = policies.definitions.get(&key) else {
        return Err(TransitionError::not_found(
            "ISSUANCE_POLICY_NOT_FOUND",
            format!("issuance policy {key} does not exist"),
        ));
    };
    if definition.anchor_type != command.anchor_type {
        return Err(TransitionError::invalid(format!(
            "issuance policy {key} is scoped to {:?}, not {:?}",
            definition.anchor_type, command.anchor_type
        )));
    }
    policies.active.insert(
        command.anchor_type.as_str().to_string(),
        IssuancePolicyBinding {
            policy_id: command.policy_id,
            version: command.version,
            enabled: true,
        },
    );
    state.issuance_policies = Some(policies);
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /issuance-policies/disable`.
#[derive(Debug, Clone)]
pub struct DisableIssuancePolicyCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Anchor type whose active policy is disabled (fail-closed).
    pub anchor_type: AnchorType,
}

/// Disable the active policy binding for one anchor type while retaining its
/// definition and policy reference. Disabled issuance fails closed.
pub fn apply_disable_issuance_policy(
    state: &mut State,
    context: &TransitionContext,
    command: DisableIssuancePolicyCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let mut policies = state.issuance_policy_state();
    let binding = policies
        .active
        .get_mut(command.anchor_type.as_str())
        .ok_or_else(|| {
            TransitionError::not_found(
                "ISSUANCE_POLICY_NOT_FOUND",
                format!(
                    "no active issuance policy exists for {:?}",
                    command.anchor_type
                ),
            )
        })?;
    if !binding.enabled {
        return Ok(TransitionOutcome::unchanged(()));
    }
    binding.enabled = false;
    state.issuance_policies = Some(policies);
    Ok(TransitionOutcome::changed(()))
}
