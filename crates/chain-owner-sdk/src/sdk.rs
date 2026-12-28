//! Public `ChainOwnerSdk` contract.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof, PrincipalHostBinding};
use chain_sdk::did_sdk::{AuthorityDelegation, ServiceIdentityBinding};
use chain_sdk::{
    AnchorType, AssertionPurpose, BusinessType, ChainRole, ChainSdk, Ed25519Signature,
};

use crate::error::ChainOwnerError;
use crate::types::{
    HostBindingStatus, PersonProviderInput, PersonProviderRecord, RegistrationChallenge,
    ServiceAuthorityRecord, ServiceRegistryRecord,
};

/// Service registry governance interface (D7).
#[async_trait]
pub trait ServiceRegistryAdmin: Send + Sync {
    /// Approve a platform authority under root/governance using an
    /// AuthorityDelegation v2 `platform_record` credential.
    ///
    /// Centralized backends verify the credential proofs, root issuer, participant mapping,
    /// active participant HostBinding and mode/currentness inputs. Mock backends verify the
    /// credential proofs and root issuer only.
    async fn approve_platform_authority(
        &self,
        credential: &AuthorityDelegation,
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError>;

    /// Register a stable, canonical `did:web` ServiceID.
    async fn register_service(
        &self,
        service_id: &str,
        service_name: Option<&str>,
        service_kind: chain_sdk::ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError>;

    /// Register one ServiceID role binding from a `ServiceIdentityBinding` credential.
    ///
    /// The credential carries `service_id`, the full `verification_method` DID URL, `role`,
    /// `scope`, authority and validity window. chain-owner verifies the authority credential and
    /// the live did:web document (id, method, controller, relationship) before storing the
    /// binding. Registration fails without storing anything when the document is invalid.
    async fn register_service_role_binding(
        &self,
        credential: &ServiceIdentityBinding,
    ) -> Result<chain_sdk::ServiceRoleBinding, ChainOwnerError>;

    /// Revoke one role binding by its full verification method DID URL.
    async fn revoke_service_role_binding(
        &self,
        service_id: &str,
        verification_method: &str,
    ) -> Result<(), ChainOwnerError>;

    /// Revoke a service identity.
    async fn revoke_service(&self, service_id: &str) -> Result<(), ChainOwnerError>;

    /// Read a service identity.
    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<chain_sdk::ServiceIdentity, ChainOwnerError>;

    /// Ask chain-owner for proposed Service HostBinding claims.
    ///
    /// The caller must be root or an approved platform authority for the service. The target Host
    /// signs the returned claims separately; this SDK method never signs Host acceptances.
    async fn offer_service_host_binding(
        &self,
        _service_id: &str,
        _host_id: &str,
        _initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "offer_service_host_binding".into(),
        ))
    }

    /// Submit Host-accepted Service HostBinding claims to chain-owner for authority signing.
    async fn issue_service_host_binding(
        &self,
        _claims: &HostBindingClaims,
        _host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "issue_service_host_binding".into(),
        ))
    }

    /// Read the public chain-owner Service HostBinding authority status.
    async fn service_host_binding_status(
        &self,
        _binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "service_host_binding_status".into(),
        ))
    }

    /// Revoke a Service HostBinding as root or the service's approved platform authority.
    async fn revoke_service_host_binding(
        &self,
        _binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "revoke_service_host_binding".into(),
        ))
    }

    /// Ask chain-owner for proposed Participant HostBinding claims.
    ///
    /// Only root governance may request participant bindings. The target Host signs the returned
    /// claims separately; this SDK method never signs Host acceptances.
    async fn offer_participant_host_binding(
        &self,
        _participant_id: u32,
        _host_id: &str,
        _initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "offer_participant_host_binding".into(),
        ))
    }

    /// Submit Host-accepted Participant HostBinding claims to chain-owner for authority signing.
    async fn issue_participant_host_binding(
        &self,
        _claims: &HostBindingClaims,
        _host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "issue_participant_host_binding".into(),
        ))
    }

    /// Read the public chain-owner Participant HostBinding authority status.
    async fn participant_host_binding_status(
        &self,
        _binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "participant_host_binding_status".into(),
        ))
    }

    /// Revoke a Participant HostBinding as root governance.
    async fn revoke_participant_host_binding(
        &self,
        _binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "revoke_participant_host_binding".into(),
        ))
    }
}

/// Person Provider Registry governance and read interface (v0.9).
///
/// The registry lists available/default identity providers and their signing and
/// authentication metadata. It does not store PersonID, addresses, credentials
/// or person profile data. Provider trust remains a Service policy decision.
#[async_trait]
pub trait PersonProviderRegistryAdmin: Send + Sync {
    /// Register a new active provider (root/ChainOwner governance only).
    ///
    /// A duplicate `provider_id` is rejected; the initial revision is `1`.
    async fn register_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Replace a provider's governance metadata.
    ///
    /// Only root/ChainOwner may update. An identical update is an unchanged
    /// no-op. Otherwise `expected_revision` must match the current revision.
    async fn update_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Suspend an active provider and clear its default flag.
    async fn suspend_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Activate a suspended provider again.
    async fn activate_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Permanently revoke a provider and clear its default flag.
    async fn revoke_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Set the unique default provider; the previous default is cleared.
    ///
    /// Only a provider that is active at the current time can become default.
    async fn set_default_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// List providers that are active and currently within their validity window.
    async fn person_providers(&self) -> Result<Vec<PersonProviderRecord>, ChainOwnerError>;

    /// Read one provider record by id, including inactive/revoked records.
    async fn person_provider(
        &self,
        provider_id: &str,
    ) -> Result<PersonProviderRecord, ChainOwnerError>;

    /// Read the currently available default provider, if one is set.
    async fn default_person_provider(
        &self,
    ) -> Result<Option<PersonProviderRecord>, ChainOwnerError>;
}

/// Chain-owner governance SDK.
///
/// The inner [`ChainSdk`] is fixed to `Issuer`; governance methods are **not**
/// part of `chain-sdk`.
#[async_trait]
pub trait ChainOwnerSdk: ServiceRegistryAdmin + PersonProviderRegistryAdmin + Send + Sync {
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
