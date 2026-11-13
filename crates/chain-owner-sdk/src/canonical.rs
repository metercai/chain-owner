//! Canonical JSON shared with `chain-sdk`.
//!
//! This module is a **re-export**, not a second implementation: the server and
//! the SDK must reproduce the exact bytes used for `Centralized` write signing.

pub use chain_sdk::canonical_json;
