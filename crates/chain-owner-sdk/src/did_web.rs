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

/// Verify a governance proof signer against its target controller.
///
/// `did:key` controllers are already bound by the pure proof verifiers. A
/// `did:web` controller requires a resolver and a proof signer listed in the
/// resolved document's `authentication` methods. Other DID methods are
/// rejected. A resolver failure or an absent resolver is reported as
/// [`ChainOwnerError::DidWebResolution`].
pub async fn verify_controller_signer_binding(
    resolver: Option<&dyn ControllerDidResolver>,
    controller_did: &str,
    signer_did: Option<&str>,
) -> Result<(), ChainOwnerError> {
    if controller_did.starts_with("did:key:") {
        return Ok(());
    }
    if !controller_did.starts_with("did:web:") {
        return Err(ChainOwnerError::InvalidDidSignature(
            "controller DID must be did:web or did:key".into(),
        ));
    }
    let signer_did = signer_did.ok_or_else(|| {
        ChainOwnerError::InvalidDidSignature("proof is missing signer_did".into())
    })?;
    let resolver = resolver.ok_or_else(|| {
        ChainOwnerError::DidWebResolution(format!(
            "no did:web controller resolver is configured for {controller_did}"
        ))
    })?;
    let signers = resolver.authorized_signer_dids(controller_did).await?;
    if signers.iter().any(|signer| signer == signer_did) {
        Ok(())
    } else {
        Err(ChainOwnerError::InvalidDidSignature(
            "proof signer is not an authorized did:web authentication key".into(),
        ))
    }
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

    #[tokio::test]
    async fn local_binding_requires_a_resolver_for_did_web() {
        assert!(
            verify_controller_signer_binding(None, "did:key:z6MkAny", Some("did:key:z6MkAny"))
                .await
                .is_ok()
        );
        assert!(matches!(
            verify_controller_signer_binding(
                None,
                "did:web:controller.example",
                Some("did:key:z6MkAny")
            )
            .await,
            Err(ChainOwnerError::DidWebResolution(_))
        ));
        assert!(matches!(
            verify_controller_signer_binding(None, "did:example:other", Some("did:key:z6MkAny"))
                .await,
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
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
