//! Credential/type taxonomy used by the Phase 1 architectural language.
//!
//! There are exactly two top-level `CredentialKind` values:
//!
//! - [`CredentialKind::Anchor`] — a chain-owner anchor fact/record (for example
//!   an EmailBinding or IssuedVc anchor). An anchor is not a Verifiable
//!   Credential.
//! - [`CredentialKind::Vc`] — a credential. A Vc is further classified by
//!   [`VcKind`] as a W3C Verifiable Credential or a non-W3C/native credential
//!   shape.
//!
//! Pure proofs and references (`AnchorProof`, `HostExecutionProof`, a VC hash,
//! an anchor id, a reference field) are evidence attached to these two kinds;
//! they are NOT a third `CredentialKind`. Do not add `ProofCredential` or
//! `ReferenceCredential` variants.

use serde::{Deserialize, Serialize};

/// Top-level kind of an issuance artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// A chain-owner anchor fact/record (not a VC).
    Anchor,
    /// A credential; see [`VcKind`] for the W3C/native distinction.
    Vc,
}

/// The two allowed credential representations for [`CredentialKind::Vc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VcKind {
    /// A W3C Verifiable Credential JSON document (`VerifiableCredential`).
    W3cVc,
    /// A non-W3C / native credential shape issued by an application protocol.
    NativeVc,
}

impl CredentialKind {
    /// Whether this kind is a credential (as opposed to an anchor fact).
    #[must_use]
    pub const fn is_vc(self) -> bool {
        matches!(self, Self::Vc)
    }

    /// Whether this kind is an anchor fact/record.
    #[must_use]
    pub const fn is_anchor(self) -> bool {
        matches!(self, Self::Anchor)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn taxonomy_has_exactly_two_top_level_kinds_and_two_vc_forms() {
        assert_eq!(
            serde_json::to_string(&CredentialKind::Anchor).unwrap(),
            "\"anchor\""
        );
        assert_eq!(
            serde_json::to_string(&CredentialKind::Vc).unwrap(),
            "\"vc\""
        );
        assert_eq!(serde_json::to_string(&VcKind::W3cVc).unwrap(), "\"w3c_vc\"");
        assert_eq!(
            serde_json::to_string(&VcKind::NativeVc).unwrap(),
            "\"native_vc\""
        );
        assert!(CredentialKind::Anchor.is_anchor());
        assert!(CredentialKind::Vc.is_vc());
    }
}
