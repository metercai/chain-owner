//! Chain-mode POC: real node connection/health/role gates, but governance
//! writes are `Unsupported` until pallet metadata is available (v0.2).

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AnchorType, AssertionPurpose, BusinessType, ChainRole, ChainSdk, ChainSdkError,
    Ed25519Signature,
};
use keyvault_core::KeyVault;

use crate::config::ChainOwnerConfig;
use crate::error::ChainOwnerError;
use crate::keys::OwnerKeys;
use crate::sdk::ChainOwnerSdk;
use crate::types::{OwnerIdentity, RegistrationChallenge};

/// Chain-mode POC SDK.
pub struct ChainChainOwnerSdk {
    owner: OwnerIdentity,
    keys: OwnerKeys,
    inner: Arc<dyn ChainSdk>,
}

pub(crate) fn build_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    let chain_config = config.to_chain_sdk_config();
    let inner = chain_sdk::build_chain_mode_sdk_with_vault(&chain_config, vault.clone())?;
    let keys = OwnerKeys::new(
        vault,
        &config.key_vault.keys.operator,
        &config.key_vault.keys.participant_did,
    )?;
    Ok(Arc::new(ChainChainOwnerSdk {
        owner: config.owner.clone(),
        keys,
        inner,
    }))
}

fn unsupported<T>() -> Result<T, ChainOwnerError> {
    Err(ChainOwnerError::Unsupported(
        "chain extrinsic not implemented: missing pallet metadata".into(),
    ))
}

#[async_trait]
impl ChainOwnerSdk for ChainChainOwnerSdk {
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk> {
        &self.inner
    }

    fn owner_participant_id(&self) -> u32 {
        self.owner.participant_id
    }

    fn owner_controller_did(&self) -> &str {
        &self.owner.controller_did
    }

    fn owner_operator(&self) -> &str {
        &self.owner.operator
    }

    async fn register_participant(
        &self,
        _controller_did: &str,
        _operator: &str,
        _chain_role: ChainRole,
        _business_types: Vec<BusinessType>,
        _authorized_domains: Vec<String>,
        _did_signature: &[u8],
    ) -> Result<u32, ChainOwnerError> {
        unsupported()
    }

    async fn deactivate_participant(&self, _participant_id: u32) -> Result<(), ChainOwnerError> {
        unsupported()
    }

    async fn register_anchor_type(&self, _anchor_type: AnchorType) -> Result<(), ChainOwnerError> {
        unsupported()
    }

    async fn update_operator(
        &self,
        _participant_id: u32,
        _new_operator: &str,
        _new_operator_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        unsupported()
    }

    async fn force_update_controller_did(
        &self,
        _participant_id: u32,
        _new_controller_did: &str,
        _new_did_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        unsupported()
    }

    async fn submit_delegated_anchor(
        &self,
        _issuer_did: &str,
        _subject_did: &str,
        _vc_type: &str,
        _vc_hash: &str,
        _authorization_signature: &[u8],
        _valid_until: u64,
    ) -> Result<String, ChainOwnerError> {
        unsupported()
    }

    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "chain storage query not implemented in v0.1".into(),
        ))
    }

    async fn prepare_registration(
        &self,
        _controller_did: &str,
        _operator: &str,
        _chain_role: ChainRole,
        _business_types: Vec<BusinessType>,
        _authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError> {
        unsupported()
    }

    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError> {
        self.keys.sign_owner_assertion(payload, purpose).await
    }
}

// Keep the error type reachable for chain-mode tests that assert Unsupported.
#[allow(dead_code)]
fn _error(_: ChainSdkError) {}
