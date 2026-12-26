//! DID record state transitions.

use chain_sdk::DidRecord;

use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::state::State;

/// Typed command for `POST /dids`.
#[derive(Debug, Clone)]
pub struct CreateDidCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// DID to create.
    pub did: String,
    /// Optional DID document hash.
    pub doc_hash: Option<String>,
    /// Optional owner (defaults to the signer DID).
    pub owner: Option<String>,
}

/// Apply a DID create command.
pub fn apply_create_did(
    state: &mut State,
    context: &TransitionContext,
    command: CreateDidCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    if command.actor.did() != command.did {
        ensure_root(&command.actor, context)?;
    }
    let owner = command
        .owner
        .unwrap_or_else(|| command.actor.did().to_string());
    if state.dids.contains_key(&command.did) {
        return Err(TransitionError::conflict(
            "DID_ALREADY_EXISTS",
            "DID record exists",
        ));
    }
    state.dids.insert(
        command.did.clone(),
        DidRecord {
            did: command.did,
            doc_hash: command.doc_hash,
            owner: Some(owner),
            block_number: None,
        },
    );
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /dids/{did}/update`.
#[derive(Debug, Clone)]
pub struct UpdateDidCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// DID to update.
    pub did: String,
    /// Replacement document hash.
    pub new_hash: String,
}

/// Apply a DID update command.
pub fn apply_update_did(
    state: &mut State,
    context: &TransitionContext,
    command: UpdateDidCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    if command.actor.did() != command.did {
        ensure_root(&command.actor, context)?;
    }
    let record = state
        .dids
        .get_mut(&command.did)
        .ok_or_else(|| TransitionError::not_found("DID_NOT_FOUND", "DID record not found"))?;
    record.doc_hash = Some(command.new_hash);
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /dids/{did}/delete`.
#[derive(Debug, Clone)]
pub struct DeleteDidCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// DID to delete.
    pub did: String,
}

/// Apply a DID delete command.
pub fn apply_delete_did(
    state: &mut State,
    context: &TransitionContext,
    command: DeleteDidCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    if command.actor.did() != command.did {
        ensure_root(&command.actor, context)?;
    }
    state
        .dids
        .remove(&command.did)
        .ok_or_else(|| TransitionError::not_found("DID_NOT_FOUND", "DID record not found"))?;
    Ok(TransitionOutcome::changed(()))
}
