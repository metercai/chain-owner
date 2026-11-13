//! `chain-owner-sdk`: chain-owner governance on top of `chain-sdk`.
//!
//! The crate is a **library** embedded by the centralized chain service and by a
//! future chain-owner node. It does not start a runtime and does not assume a
//! process shape.
//!
//! # Status
//!
//! M1 freezes the shared domain: canonical JSON, governance proofs, pure
//! governance rules and the did-sdk delegation authorization integration.
//! Mock/Centralized/Chain backends and the embedded engine are implemented in
//! M2–M5 per `docs/00-initialization-plan-v1.md`.
//!
//! # Boundaries
//!
//! - Governance methods stay in this crate; they are never added to
//!   [`chain_sdk::ChainSdk`].
//! - VC storage stays in `did-sdk`; this crate does not store VCs.
//! - Private keys are managed through `keyvault-core` and never exported.

/// Crate version from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod canonical;
pub mod error;
pub mod governance;
pub mod proof;
pub mod types;

pub use error::ChainOwnerError;
pub use types::{
    AnchorRecord, AnchorType, BusinessType, ChainRole, DelegatedAnchorRequest,
    ForceUpdateControllerDidRequest, GovernanceProof, OwnerIdentity, ParticipantRecord,
    ProofPurpose, RegisterParticipantRequest, RegistrationChallenge, RegistrationFields,
    UpdateOperatorRequest,
};

// Re-export the exact dependency surface so downstream crates can use a single
// `chain-owner-sdk` dependency without guessing versions.
pub use chain_sdk;
pub use did_sdk;
pub use keyvault_core;
