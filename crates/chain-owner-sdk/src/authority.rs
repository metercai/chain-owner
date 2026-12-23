//! AuthorityDelegation v2 credentials used by platform-authority approval.
//!
//! The wire format and proof verification are owned by did-sdk's
//! `credential.authority-delegation/v2` Provider profile. Chain-owner stores the full credential in
//! its `ServiceAuthorityRecord`; B-upgrade participant/HostBinding currentness is enforced by the
//! centralized service against its own participant and HostBinding state.

pub use chain_sdk::did_sdk::AuthorityDelegation;
