//! `chain-owner-sdk`: chain-owner governance on top of `chain-sdk`.
//!
//! The crate is a **library** embedded by the centralized chain service and by a
//! future chain-owner node. It does not start a runtime and does not assume a
//! process shape.
//!
//! # Status
//!
//! The shared domain is canonical JSON, governance proofs, pure governance
//! rules and the did-sdk delegation authorization integration. Mock,
//! Centralized and Chain-POC backends are implemented; the contract lives in
//! `docs/ChainOwnerSdk-Interface-Contract.md`.
//!
//! # Boundaries
//!
//! - Governance methods stay in this crate; they are never added to
//!   [`chain_sdk::ChainSdk`].
//! - VC storage stays in `did-sdk`; this crate does not store VCs.
//! - Private keys are managed through `keyvault-core` and never exported.

/// Crate version from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod authority;
mod backend;
pub mod canonical;
pub mod config;
pub mod credential_kind;
pub mod did_web;
pub mod embedded;
pub mod error;
pub mod governance;
pub mod keys;
pub mod person_provider;
pub mod proof;
pub mod sdk;
pub mod types;
pub mod wire;

pub use backend::{
    build_centralized_chain_owner_sdk_with_vault, build_chain_owner_sdk,
    build_mock_chain_owner_sdk, build_mock_chain_owner_sdk_with_controller_resolver,
    build_mock_chain_owner_sdk_with_state,
    build_mock_chain_owner_sdk_with_state_and_controller_resolver,
};
pub use config::{ChainOwnerConfig, IssuerPolicy};
pub use credential_kind::{CredentialKind, VcKind};
pub use embedded::{
    AuthorizedEmbedded, GovernanceActor, GovernanceActorProvider, GovernanceRules, GovernanceState,
};
pub use error::ChainOwnerError;
pub use keys::OwnerKeys;
pub use person_provider::PersonProviderError;
pub use sdk::{ChainOwnerSdk, PersonProviderRegistryAdmin, ServiceRegistryAdmin};
pub use types::{
    AnchorRecord, AnchorType, AuthorityDelegation, BusinessType, ChainRole, DelegatedAnchorRequest,
    ForceUpdateControllerDidRequest, GovernanceProof, HostBindingStatus, OwnerIdentity,
    ParticipantRecord, PersonProviderInput, PersonProviderRecord, PersonProviderState,
    ProofPurpose, RegisterParticipantRequest, RegistrationChallenge, RegistrationFields,
    ServiceAuthorityRecord, ServiceHostBindingStatus, ServiceIdentityBinding,
    ServiceRegistryRecord, UpdateOperatorRequest,
};

// Re-export the exact dependency surface so downstream crates can use a single
// `chain-owner-sdk` dependency without guessing versions.
pub use chain_sdk;
pub use chain_sdk::{did_sdk, keyvault_core};
