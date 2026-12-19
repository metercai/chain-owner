//! did:web controller-key resolution at the host/service boundary.
//!
//! Proof validation itself stays pure and offline. This module turns a resolved
//! did:web document into the set of did:key signers authorized by that
//! document's `authentication` relationship. Callers must compare the proof
//! signer against that set (the authoritative service also does so).

use async_trait::async_trait;
use chain_sdk::did_sdk::DidDocument;
use chain_sdk::did_sdk::did::selected_public_key;
use chain_sdk::keyvault_core::crypto::encode_did_key;

use crate::error::ChainOwnerError;

/// Resolve a controller DID to the did:key signers authorized by its document.
#[async_trait]
pub trait ControllerDidResolver: Send + Sync {
    /// Resolve `controller_did` and return its authorized did:key signers.
    ///
    /// A resolution/network failure is reported as
    /// [`ChainOwnerError::DidWebResolution`]; an invalid document or a document
    /// without an authenticated Ed25519 method is reported as
    /// [`ChainOwnerError::InvalidDidSignature`].
    async fn authorized_signer_dids(
        &self,
        controller_did: &str,
    ) -> Result<Vec<String>, ChainOwnerError>;
}

/// Extract authorized did:key signers from a resolved did:web document.
pub fn authorized_did_web_signer_dids(
    document: &DidDocument,
    controller_did: &str,
) -> Result<Vec<String>, ChainOwnerError> {
    if !controller_did.starts_with("did:web:") {
        return Err(ChainOwnerError::InvalidDidSignature(
            "controller DID is not did:web".into(),
        ));
    }
    if document.id != controller_did {
        return Err(ChainOwnerError::InvalidDidSignature(
            "resolved DID document id does not match controller DID".into(),
        ));
    }
    let mut signers = Vec::new();
    for method_id in &document.authentication {
        let Ok(public_key) = selected_public_key(document, method_id, "authentication") else {
            continue;
        };
        let signer = encode_did_key(&public_key);
        if !signers.contains(&signer) {
            signers.push(signer);
        }
    }
    if signers.is_empty() {
        return Err(ChainOwnerError::InvalidDidSignature(
            "did:web document has no usable authentication verification method".into(),
        ));
    }
    Ok(signers)
}

#[async_trait]
impl ControllerDidResolver for chain_sdk::ChainDidWebResolver {
    async fn authorized_signer_dids(
        &self,
        controller_did: &str,
    ) -> Result<Vec<String>, ChainOwnerError> {
        let document = self
            .resolve_document(controller_did)
            .await
            .map_err(|error| ChainOwnerError::DidWebResolution(error.to_string()))?;
        authorized_did_web_signer_dids(&document, controller_did)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::did_sdk::{DidDocument, VerificationMethod};
    use chain_sdk::keyvault_core::crypto::encode_did_key;

    use super::*;

    fn document(controller: &str, key: [u8; 32]) -> DidDocument {
        let did_key = encode_did_key(&key);
        let multibase = did_key.strip_prefix("did:key:").unwrap().to_string();
        DidDocument {
            id: controller.to_string(),
            also_known_as: vec![],
            verification_method: vec![VerificationMethod {
                id: format!("{controller}#key-1"),
                type_: "Ed25519VerificationKey2020".into(),
                controller: controller.to_string(),
                public_key_multibase: Some(multibase),
                public_key_jwk: None,
            }],
            authentication: vec![format!("{controller}#key-1")],
            assertion_method: vec![],
            service: vec![],
        }
    }

    #[test]
    fn extracts_authenticated_signer_did() {
        let controller = "did:web:controller.example";
        let key = [7u8; 32];
        let doc = document(controller, key);
        let signers = authorized_did_web_signer_dids(&doc, controller).unwrap();
        assert_eq!(signers, vec![encode_did_key(&key)]);
    }

    #[test]
    fn rejects_document_id_mismatch_and_missing_authentication() {
        let controller = "did:web:controller.example";
        let mut doc = document(controller, [8u8; 32]);
        doc.authentication.clear();
        assert!(matches!(
            authorized_did_web_signer_dids(&doc, controller),
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
        let doc = document(controller, [9u8; 32]);
        assert!(matches!(
            authorized_did_web_signer_dids(&doc, "did:web:other.example"),
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
    }
}
