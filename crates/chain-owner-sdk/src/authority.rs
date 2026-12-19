//! Root-signed `PlatformAuthorityDelegation-v1` credentials.
//!
//! The credential proves that a root/governance chain-account key (`authority`)
//! authorizes an SS58 operator to manage a particular service kind and scope.
//! Version 1 is intentionally time-less: the service authority record's
//! `active` state remains the online revocation/overwrite mechanism.

use chain_sdk::ServiceKind;
use chain_sdk::keyvault_core::crypto::{sr25519, ss58_to_account_id};
use serde::{Deserialize, Serialize};

use crate::canonical::canonical_json;
use crate::error::ChainOwnerError;

/// Version of the platform-authority delegation format.
pub const PLATFORM_AUTHORITY_DELEGATION_VERSION: u8 = 1;

/// Signed root delegation for a platform authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAuthorityDelegation {
    /// Credential format version (currently 1).
    pub version: u8,
    /// Root/governance SS58 that issued the delegation.
    pub authority: String,
    /// Approved platform-authority SS58 operator.
    pub operator: String,
    /// Service kind the operator may manage.
    pub service_kind: ServiceKind,
    /// ServiceID/platform scope the operator may manage.
    pub scope_id: String,
    /// Lowercase hex sr25519 signature by `authority`.
    pub signature: String,
}

#[derive(Serialize)]
struct Unsigned<'a> {
    version: u8,
    authority: &'a str,
    operator: &'a str,
    service_kind: &'a ServiceKind,
    scope_id: &'a str,
}

impl PlatformAuthorityDelegation {
    /// Construct a credential envelope without checking its signature.
    pub fn new(
        authority: impl Into<String>,
        operator: impl Into<String>,
        service_kind: ServiceKind,
        scope_id: impl Into<String>,
        signature: impl Into<String>,
    ) -> Self {
        Self {
            version: PLATFORM_AUTHORITY_DELEGATION_VERSION,
            authority: authority.into(),
            operator: operator.into(),
            service_kind,
            scope_id: scope_id.into(),
            signature: signature.into(),
        }
    }

    /// Exact bytes signed by the root/governance authority.
    pub fn signing_input(&self) -> Result<Vec<u8>, ChainOwnerError> {
        if self.version != PLATFORM_AUTHORITY_DELEGATION_VERSION {
            return Err(ChainOwnerError::InvalidPlatformAuthorityDelegation(
                format!("unsupported version: {}", self.version),
            ));
        }
        let unsigned = Unsigned {
            version: self.version,
            authority: &self.authority,
            operator: &self.operator,
            service_kind: &self.service_kind,
            scope_id: &self.scope_id,
        };
        let canonical = canonical_json(&unsigned)?;
        let mut input = b"PlatformAuthorityDelegation-v1\n".to_vec();
        input.extend_from_slice(&canonical);
        Ok(input)
    }

    /// Verify the root/governance sr25519 signature.
    pub fn verify_signature(&self) -> Result<(), ChainOwnerError> {
        let input = self.signing_input()?;
        let public = ss58_to_account_id(&self.authority).map_err(|error| {
            ChainOwnerError::InvalidPlatformAuthorityDelegation(format!(
                "invalid authority SS58: {error}"
            ))
        })?;
        let signature = hex::decode(&self.signature).map_err(|error| {
            ChainOwnerError::InvalidPlatformAuthorityDelegation(format!(
                "invalid delegation signature hex: {error}"
            ))
        })?;
        if signature.len() != 64 || !sr25519::verify(&public, &input, &signature) {
            return Err(ChainOwnerError::InvalidPlatformAuthorityDelegation(
                "signature mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::keyvault_core::{
        KeyAlgorithm, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    };

    use super::*;

    #[tokio::test]
    async fn signature_covers_all_delegation_fields() {
        let vault = MemoryKeystore::new();
        let key = vault
            .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
            .await
            .unwrap();
        let PublicKey::Sr25519(_) = vault.public_key(&key).await.unwrap() else {
            panic!("expected sr25519");
        };
        let authority = key.0.strip_prefix("chain-account/").unwrap().to_string();
        let mut delegation = PlatformAuthorityDelegation::new(
            authority.clone(),
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
            ServiceKind::BaseGateway,
            "service:base",
            "",
        );
        let input = delegation.signing_input().unwrap();
        let signature = vault
            .sign_checked(
                &key,
                &input,
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .unwrap();
        delegation.signature = hex::encode(signature.0);
        delegation.verify_signature().unwrap();

        delegation.scope_id = "service:other".into();
        assert!(matches!(
            delegation.verify_signature(),
            Err(ChainOwnerError::InvalidPlatformAuthorityDelegation(_))
        ));
    }
}
