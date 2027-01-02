//! Pure deterministic state-transition boundary for chain-owner writes.
//!
//! Handlers in `api.rs` authenticate the caller, parse the request, collect any
//! external observations (for example a resolved did:web document) and then call
//! one of the `apply_*` functions in this module with a [`TransitionContext`].
//! These functions only read and mutate [`State`](crate::state::State); they never
//! read a clock, open a database, resolve a DID document or serve HTTP.
//!
//! The adapter keeps the surrounding mechanics (audit, persistence, events and
//! response mapping). A transition only reports its typed result and whether the
//! candidate state actually changed.

mod anchors;
mod dids;
mod host_bindings;
mod issuance_policies;
mod participants;
mod person_control;
mod person_providers;
mod replay;
mod services;
mod types;

#[cfg(test)]
mod tests;

pub use anchors::*;
pub use dids::*;
pub use host_bindings::*;
pub use issuance_policies::*;
pub use participants::*;
pub use person_control::*;
pub use person_providers::*;
pub use replay::*;
pub use services::*;
pub use types::*;

use chain_sdk::ChainRole;
use serde_json::{Value, json};

/// Deterministic execution context for one transition.
///
/// `block_time` is supplied by the adapter today (and by a block context in a
/// future execution environment). The policy fields are the chain-owner
/// configuration values that are part of the transition rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionContext {
    /// Unix timestamp in seconds used for every time-dependent check.
    pub block_time: u64,
    /// Configured root controller (operator) of the chain-owner service.
    pub root_controller: String,
    /// Whether chain-owner Service HostBinding authority checks are enabled.
    pub host_bindings_enabled: bool,
    /// Delegated-anchor issuer allow policy.
    pub issuer_policy: IssuerPolicy,
    /// Configured chain-owner attestation/HostBinding-authority trust signer DIDs.
    pub trusted_signer_dids: Vec<String>,
}

impl TransitionContext {
    /// Whether `actor` is the configured root chain owner.
    #[must_use]
    pub fn is_root(&self, actor: &TransitionActor) -> bool {
        actor.chain_role == ChainRole::ChainOwner && actor.operator == self.root_controller
    }
}

/// Snapshot of the delegated-anchor issuer policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssuerPolicy {
    /// Allow any synthetic `did:key` issuer.
    pub allow_all_issuers: bool,
    /// Explicit VC types accepted when `allow_all_issuers` is false.
    pub allowed_vc_types: Vec<String>,
}

impl IssuerPolicy {
    /// Whether an issuer may authorise `vc_type`.
    #[must_use]
    pub fn allows(&self, vc_type: &str) -> bool {
        self.allow_all_issuers || self.allowed_vc_types.iter().any(|value| value == vc_type)
    }
}

/// Authenticated participant facts needed by a state transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionActor {
    /// Participant id.
    pub participant_id: u32,
    /// Controller DID.
    pub controller_did: String,
    /// Operator SS58 address.
    pub operator: String,
    /// Chain role.
    pub chain_role: ChainRole,
}

impl TransitionActor {
    /// Participant id.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.participant_id
    }

    /// Controller DID.
    #[must_use]
    pub fn did(&self) -> &str {
        &self.controller_did
    }

    /// Operator SS58 address.
    #[must_use]
    pub fn operator(&self) -> &str {
        &self.operator
    }

    /// Chain role.
    #[must_use]
    pub fn role(&self) -> ChainRole {
        self.chain_role
    }
}

/// Result of applying one command to a candidate state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionOutcome<T> {
    /// Value returned to the HTTP adapter.
    pub value: T,
    /// Whether the candidate state actually changed.
    ///
    /// `false` preserves the existing idempotent/bypassed outcomes (for example
    /// an idempotent create-anchor replay) where the commit layer must skip
    /// persistence, audit and event emission.
    pub changed: bool,
}

impl<T> TransitionOutcome<T> {
    /// A transition that mutated the candidate state.
    #[must_use]
    pub fn changed(value: T) -> Self {
        Self {
            value,
            changed: true,
        }
    }

    /// A transition that left the candidate state unchanged.
    #[must_use]
    pub fn unchanged(value: T) -> Self {
        Self {
            value,
            changed: false,
        }
    }
}

/// HTTP-agnostic transition failure that keeps the API error code/message semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionError {
    /// HTTP status hint used by the adapter to map this error.
    pub status: u16,
    /// Stable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional structured details.
    pub details: Option<Value>,
}

impl TransitionError {
    /// Construct an error with an explicit status, code and message.
    #[must_use]
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    /// Attach structured details.
    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Invalid argument (400).
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "INVALID_ARGUMENT", message)
    }

    /// Missing/invalid signature or identity (401).
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, "UNAUTHORIZED", message)
    }

    /// Role/root failure (403, code `UNAUTHORIZED`).
    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "UNAUTHORIZED", message)
    }

    /// Not found (404).
    #[must_use]
    pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(404, code, message)
    }

    /// State conflict (409).
    #[must_use]
    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(409, code, message)
    }

    /// Proof/semantic validation failure (422).
    #[must_use]
    pub fn unprocessable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(422, code, message)
    }

    /// Internal error (500).
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "INTERNAL", message)
    }
}

/// Require the configured root `ChainOwner`.
pub fn ensure_root(
    actor: &TransitionActor,
    context: &TransitionContext,
) -> Result<(), TransitionError> {
    if actor.chain_role != ChainRole::ChainOwner {
        return Err(TransitionError::forbidden("caller is not ChainOwner")
            .with_details(json!({"required_role": "chain_owner"})));
    }
    if actor.operator != context.root_controller {
        return Err(TransitionError::forbidden("caller is not root_controller")
            .with_details(json!({"required_role": "root_controller"})));
    }
    Ok(())
}

/// Require Issuer or ChainOwner.
pub fn ensure_issuer(actor: &TransitionActor) -> Result<(), TransitionError> {
    match actor.chain_role {
        ChainRole::Issuer | ChainRole::ChainOwner => Ok(()),
        ChainRole::Verifier => Err(TransitionError::forbidden("Verifier cannot write anchors")
            .with_details(json!({"required_roles": ["issuer", "chain_owner"]}))),
    }
}

/// Require the actor to be `participant_id` or the configured root.
pub fn ensure_self_or_root(
    actor: &TransitionActor,
    context: &TransitionContext,
    participant_id: u32,
) -> Result<(), TransitionError> {
    if actor.participant_id == participant_id {
        Ok(())
    } else {
        ensure_root(actor, context)
    }
}
