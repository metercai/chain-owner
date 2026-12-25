//! Chain-owner two-key management.
//!
//! - `chain-account/` (sr25519) signs governance HTTP / extrinsic payloads;
//! - `participant-did/` or `issuer-did/` (ed25519) signs chain-owner `did:web` assertions.
//!
//! Both entry points delegate to `chain-sdk`'s namespace-checked primitives;
//! this module only validates the configured `KeyId` prefixes.

use std::sync::Arc;

use chain_sdk::keys::{
    CHAIN_ACCOUNT_PREFIX, PARTICIPANT_DID_PREFIX, sign_extrinsic as chain_sign_extrinsic,
    sign_participant_assertion_inner,
};
use chain_sdk::keyvault_core::{KeyId, KeyNamespace, KeyVault};
use chain_sdk::{AssertionPurpose, Ed25519Signature, Sr25519Signature};

use crate::error::ChainOwnerError;

/// Loaded chain-owner keys (validated prefixes; keys are loaded lazily by the vault).
#[derive(Clone)]
pub struct OwnerKeys {
    /// The single shared vault.
    pub vault: Arc<dyn KeyVault>,
    /// `chain-account/<SS58>`.
    pub chain_account: KeyId,
    /// `participant-did/<...>` or `issuer-did/<...>`.
    pub participant_did: KeyId,
}

impl std::fmt::Debug for OwnerKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnerKeys")
            .field("chain_account", &self.chain_account.0)
            .field("participant_did", &self.participant_did.0)
            .finish_non_exhaustive()
    }
}

impl OwnerKeys {
    /// Validate the two configured KeyIds without touching key material.
    pub fn new(
        vault: Arc<dyn KeyVault>,
        operator_key_id: &str,
        participant_did_key_id: &str,
    ) -> Result<Self, ChainOwnerError> {
        let chain_account = validate_key(operator_key_id, KeyNamespace::ChainAccount)?;
        let participant_did = validate_participant_key(participant_did_key_id)?;
        Ok(Self {
            vault,
            chain_account,
            participant_did,
        })
    }

    /// Sign a governance HTTP request or extrinsic payload with the chain account key.
    pub async fn sign_extrinsic(
        &self,
        payload: &[u8],
    ) -> Result<Sr25519Signature, ChainOwnerError> {
        chain_sign_extrinsic(self.vault.as_ref(), &self.chain_account, payload)
            .await
            .map_err(ChainOwnerError::from)
    }

    /// Sign a chain-owner `did:web` assertion (ed25519).
    pub async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError> {
        sign_participant_assertion_inner(
            self.vault.as_ref(),
            &self.participant_did,
            payload,
            purpose,
        )
        .await
        .map_err(ChainOwnerError::from)
    }
}

fn validate_participant_key(value: &str) -> Result<KeyId, ChainOwnerError> {
    let key = KeyId(value.to_string());
    if !matches!(
        key.namespace(),
        Some(KeyNamespace::ParticipantDid | KeyNamespace::IssuerDid)
    ) {
        return Err(ChainOwnerError::KeyNamespaceViolation(format!(
            "key {value} must start with participant-did/ or issuer-did/"
        )));
    }
    Ok(key)
}

fn validate_key(value: &str, expected: KeyNamespace) -> Result<KeyId, ChainOwnerError> {
    let key = KeyId(value.to_string());
    if key.namespace() != Some(expected) {
        return Err(ChainOwnerError::KeyNamespaceViolation(format!(
            "key {value} must start with {}",
            expected.prefix()
        )));
    }
    let expected_prefix = match expected {
        KeyNamespace::ChainAccount => CHAIN_ACCOUNT_PREFIX,
        KeyNamespace::ParticipantDid => PARTICIPANT_DID_PREFIX,
        KeyNamespace::ClientDid => "client-did/",
        KeyNamespace::HostDid => "host-did/",
        KeyNamespace::ServiceDid => "service-did/",
        KeyNamespace::IssuerDid => "issuer-did/",
        KeyNamespace::Attestation => "attestation/",
        KeyNamespace::HostRoot => "host-root/",
        KeyNamespace::AddressKeyAgreement => "address-key-agreement/",
    };
    debug_assert!(value.starts_with(expected_prefix));
    Ok(key)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::keyvault_core::{
        KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    };

    use super::*;

    #[test]
    fn rejects_wrong_prefix() {
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        assert!(matches!(
            OwnerKeys::new(vault.clone(), "participant-did/x", "participant-did/y"),
            Err(ChainOwnerError::KeyNamespaceViolation(_))
        ));
        assert!(matches!(
            OwnerKeys::new(vault, "chain-account/x", "chain-account/y"),
            Err(ChainOwnerError::KeyNamespaceViolation(_))
        ));
    }

    #[test]
    fn accepts_issuer_did_participant_namespace() {
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        assert!(OwnerKeys::new(vault, "chain-account/x", "issuer-did/issuer-key").is_ok());
    }

    #[tokio::test]
    async fn signs_both_namespaces() {
        let vault = MemoryKeystore::new();
        let chain = vault
            .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
            .await
            .unwrap();
        let did = vault
            .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let public = vault.public_key(&chain).await.unwrap();
        assert!(matches!(public, PublicKey::Sr25519(_)));

        let keys = OwnerKeys::new(Arc::new(vault), &chain.0, &did.0).unwrap();
        assert_eq!(keys.sign_extrinsic(b"call").await.unwrap().0.len(), 64);
        assert_eq!(
            keys.sign_owner_assertion(b"assert", AssertionPurpose::ParticipantRegistration)
                .await
                .unwrap()
                .0
                .len(),
            64
        );
    }
}
