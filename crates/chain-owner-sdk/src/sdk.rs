//! Public `ChainOwnerSdk` contract.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AnchorType, AssertionPurpose, BusinessType, ChainRole, ChainSdk, Ed25519Signature,
};

use crate::error::ChainOwnerError;
use crate::types::{RegistrationChallenge, ServiceAuthorityRecord, ServiceRegistryRecord};

/// Service registry governance interface (D7).
#[async_trait]
pub trait ServiceRegistryAdmin: Send + Sync {
    /// Approve a platform authority under root/governance.
    ///
    /// `authority_signature` is the root sr25519 signature over the
    /// `PlatformAuthorityDelegation-v1` credential for these fields.
    async fn approve_platform_authority(
        &self,
        operator: &str,
        service_kind: chain_sdk::ServiceKind,
        scope_id: &str,
        authority_signature: &[u8],
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError>;

    /// Register a ServiceID.
    async fn register_service(
        &self,
        service_id: &str,
        service_kind: chain_sdk::ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError>;

    /// Register a ServiceDID/IssuerDID binding with an authority credential.
    async fn register_service_did(
        &self,
        service_id: &str,
        did: &str,
        role: chain_sdk::ServiceDidRole,
        credential: &chain_sdk::SelfIdentityBinding,
    ) -> Result<(), ChainOwnerError>;

    /// Revoke one service/issuer DID binding.
    async fn revoke_service_did(&self, service_id: &str, did: &str) -> Result<(), ChainOwnerError>;

    /// Revoke a service identity.
    async fn revoke_service(&self, service_id: &str) -> Result<(), ChainOwnerError>;

    /// Read a service identity.
    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainOwnerError>;
}

/// Chain-owner governance SDK.
///
/// The inner [`ChainSdk`] is fixed to `Issuer`; governance methods are **not**
/// part of `chain-sdk`.
#[async_trait]
pub trait ChainOwnerSdk: ServiceRegistryAdmin + Send + Sync {
    /// The wrapped `chain-sdk` instance (reads and self anchor writes).
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk>;

    /// Chain-owner participant id.
    fn owner_participant_id(&self) -> u32;
    /// Chain-owner `did:web`.
    fn owner_controller_did(&self) -> &str;
    /// Chain-owner SS58 operator.
    fn owner_operator(&self) -> &str;

    /// Register a new participant. `did_signature` is a `GovernanceProof` envelope.
    async fn register_participant(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
        did_signature: &[u8],
    ) -> Result<u32, ChainOwnerError>;

    /// Deactivate a participant (root only; self-deactivation is rejected).
    async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError>;

    /// Replace a participant's authorized-domain list (root only).
    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError>;

    /// Register an anchor type (root only).
    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError>;

    /// Rotate an operator. `new_operator_signature` is a `GovernanceProof`.
    async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        new_operator_signature: &[u8],
    ) -> Result<(), ChainOwnerError>;

    /// Emergency controller-DID rotation. `new_did_signature` is a `GovernanceProof`.
    async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainOwnerError>;

    /// Submit an anchor on behalf of user A.
    ///
    /// `authorization_signature` is `chain_sdk::did_sdk::DelegationAuthorization::to_bytes()`.
    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError>;

    /// Next participant id, used to build a registration challenge.
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;

    /// Build a normalized registration challenge.
    async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError>;

    /// Sign an assertion with the chain-owner `did:web` key.
    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError>;
}
