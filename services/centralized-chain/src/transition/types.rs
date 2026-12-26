//! Anchor-type and business-type registry transitions.

use chain_sdk::{AnchorType, BusinessType};

use super::anchors::ensure_anchor_type_issuable;
use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::state::State;

/// Typed command for `POST /anchor-types`.
#[derive(Debug, Clone)]
pub struct RegisterAnchorTypeCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Anchor type to register.
    pub anchor_type: AnchorType,
}

/// Apply an anchor-type registration command.
pub fn apply_register_anchor_type(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterAnchorTypeCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    ensure_anchor_type_issuable(&command.anchor_type)?;
    state.anchor_types.insert(command.anchor_type);
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /business-types`.
#[derive(Debug, Clone)]
pub struct RegisterBusinessTypeCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Business type to register.
    pub business_type: BusinessType,
}

/// Apply a business-type registration command.
pub fn apply_register_business_type(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterBusinessTypeCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    state.business_types.insert(command.business_type);
    Ok(TransitionOutcome::changed(()))
}
