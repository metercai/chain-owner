//! did:web controller-key resolution at the host/service boundary.
//!
//! Proof validation itself stays pure and offline. This module turns a resolved
//! did:web document into the set of did:key signers authorized by that
//! document's `authentication` relationship, and validates ServiceID role-binding
//! methods against the document's `authentication` / `assertionMethod` relationships.

use async_trait::async_trait;
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::{DidDocument, ServiceRole};

use crate::error::ChainOwnerError;

/// Resolve a did:web DID to its DID document using the hardened resolver policy.
#[async_trait]
pub trait ControllerDidResolver: Send + Sync {
    /// Resolve `controller_did` and return its DID document.
    ///
    /// A resolution/network failure is reported as
    /// [`ChainOwnerError::DidWebResolution`].
    async fn resolve_document(&self, did: &str) -> Result<DidDocument, ChainOwnerError>;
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
    let document = resolver.resolve_document(controller_did).await?;
    let signers = authorized_did_web_signer_dids(&document, controller_did)?;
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
        let Some(method) = document
            .verification_methods
            .iter()
            .find(|method| &method.id == method_id)
        else {
            continue;
        };
        if method.controller != controller_did || method.public_key_bytes.len() != 32 {
            continue;
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&method.public_key_bytes);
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

/// Validate that a ServiceID DID document publishes `verification_method` with controller
/// `service_id` in the relationship required by `role` (`authentication` for service,
/// `assertionMethod` for issuer).
pub fn validate_service_role_document(
    document: &DidDocument,
    service_id: &str,
    verification_method: &str,
    role: ServiceRole,
) -> Result<(), ChainOwnerError> {
    chain_sdk::verify_service_did_web_method(document, service_id, verification_method, role)
        .map(|_| ())
        .map_err(|error| ChainOwnerError::InvalidServiceRoleBinding(error.to_string()))
}

#[async_trait]
impl ControllerDidResolver for chain_sdk::ChainDidWebResolver {
    async fn resolve_document(&self, did: &str) -> Result<DidDocument, ChainOwnerError> {
        self.resolve_chain_document(did)
            .await
            .map_err(|error| ChainOwnerError::DidWebResolution(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::VerificationMethod;
    use chain_sdk::keyvault_core::crypto::encode_did_key;

    use super::*;

    fn document(controller: &str, key: [u8; 32]) -> chain_sdk::DidDocument {
        chain_sdk::DidDocument {
            id: controller.to_string(),
            verification_methods: vec![VerificationMethod {
                id: format!("{controller}#key-1"),
                controller: controller.to_string(),
                public_key_bytes: key.to_vec(),
            }],
            authentication: vec![format!("{controller}#key-1")],
            assertion_method: vec![],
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
