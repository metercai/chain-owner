//! HTTP wire DTOs shared by the client and the centralized service.

use chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof};
use chain_sdk::did_sdk::{AuthorityDelegation, ServiceIdentityBinding};
use chain_sdk::{AnchorProof, AnchorType, BusinessType, ChainRole, ServiceKind};
use serde::{Deserialize, Serialize};

use crate::types::PersonProviderInput;

/// `POST /participants` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterParticipantBody {
    /// New participant `did:web`.
    pub controller_did: String,
    /// New participant SS58 operator.
    pub operator: String,
    /// On-chain role.
    pub chain_role: ChainRole,
    /// Business types.
    pub business_types: Vec<BusinessType>,
    /// Authorized domains.
    pub authorized_domains: Vec<String>,
    /// Hex-encoded `GovernanceProof` bytes.
    pub did_signature: String,
}

/// `POST /participants/{id}/deactivate` body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeactivateParticipantBody {}

/// `POST /anchor-types` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterAnchorTypeBody {
    /// Anchor type to register.
    pub anchor_type: AnchorType,
}

/// `POST /business-types` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterBusinessTypeBody {
    /// Business type to register.
    pub business_type: BusinessType,
}

/// `POST /participants/{id}/operator` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateOperatorBody {
    /// New operator SS58.
    pub new_operator: String,
    /// Hex-encoded `GovernanceProof` bytes.
    pub new_operator_signature: String,
}

/// `POST /participants/{id}/force-controller-did` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForceUpdateControllerDidBody {
    /// New `did:web`.
    pub new_controller_did: String,
    /// Hex-encoded `GovernanceProof` bytes.
    pub new_did_signature: String,
}

/// `POST /delegated-anchors` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegatedAnchorBody {
    /// Semantic issuer (user A), `did:key`.
    pub issuer_did: String,
    /// VC subject.
    pub subject_did: String,
    /// VC type.
    pub vc_type: String,
    /// VC hash (`blake2b:<hex>`).
    pub vc_hash: String,
    /// Hex-encoded `DelegationAuthorization` bytes.
    pub authorization_signature: String,
    /// `0` = permanent.
    pub valid_until: u64,
}

/// `GET /participants/next-id` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NextParticipantIdResponse {
    /// Next monotonic participant id.
    pub participant_id: u32,
}

/// `POST /participants` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipantIdResponse {
    /// Assigned participant id.
    pub participant_id: u32,
}

/// `POST /anchors` / `POST /delegated-anchors` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorIdResponse {
    /// Assigned anchor id.
    pub anchor_id: String,
}

/// Structured service error body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceErrorBody {
    /// Stable error code.
    pub code: String,
    /// Human-readable message.
    #[serde(default)]
    pub message: String,
    /// Request id for tracing.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Optional structured details.
    #[serde(default)]
    pub details: Option<serde_json::Value>,
}

/// `POST /service-authorities` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterServiceAuthorityBody {
    /// Root-signed AuthorityDelegation v2 platform_record credential.
    pub credential: AuthorityDelegation,
}

/// `POST /services` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterServiceBody {
    /// Stable ServiceID.
    pub service_id: String,
    /// Optional human-readable display name (not an authorization input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Service kind.
    pub service_kind: ServiceKind,
}

/// `POST /services/{id}/role-bindings` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterServiceRoleBindingBody {
    /// Host-grounded `ServiceIdentityBinding` credential (v2 claim shape).
    pub credential: ServiceIdentityBinding,
}

/// `POST /person-providers` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterPersonProviderBody {
    /// Stable provider identifier (canonical did:web ServiceID recommended).
    pub provider_id: String,
    /// Provider governance metadata.
    #[serde(flatten)]
    pub provider: PersonProviderInput,
}

/// `POST /person-providers/{provider_id}/update` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePersonProviderBody {
    /// Replacement provider governance metadata.
    #[serde(flatten)]
    pub provider: PersonProviderInput,
    /// Optional compare-and-set revision. Required to match when the update changes state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Body for Person Provider state changes and default selection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersonProviderRevisionBody {
    /// Optional compare-and-set revision. Required to match when the command changes state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// `GET /person-providers/{provider_id}/attested?nonce=` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestedPersonProvider {
    /// Exact serialized `PersonProviderRecord` covered by `proof`.
    pub provider_json: String,
    /// Chain-owner record attestation over `provider_json`.
    pub proof: AnchorProof,
}

/// `GET /person-providers/attested?nonce=` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestedPersonProviderList {
    /// Exact serialized JSON array of active `PersonProviderRecord` values covered by `proof`.
    pub providers_json: String,
    /// Chain-owner record attestation over `providers_json`.
    pub proof: AnchorProof,
}

/// `POST /service-host-bindings/offer` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceHostBindingOfferBody {
    /// Target ServiceID.
    pub service_id: String,
    /// Target HostID.
    pub host_id: String,
    /// Initial HostKeyBinding hash pinned by the authority binding.
    pub initial_host_key_binding_hash: String,
}

/// `POST /participant-host-bindings/offer` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParticipantHostBindingOfferBody {
    /// Target participant id.
    pub participant_id: u32,
    /// Target HostID.
    pub host_id: String,
    /// Initial HostKeyBinding hash pinned by the authority binding.
    pub initial_host_key_binding_hash: String,
}

/// `POST /service-host-bindings|participant-host-bindings/offer` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostBindingOfferResponse {
    /// Unsigned claims proposed by the authority.
    pub claims: HostBindingClaims,
}

/// Backward-compatible alias for [`HostBindingOfferResponse`].
pub type ServiceHostBindingOfferResponse = HostBindingOfferResponse;

/// `POST /service-host-bindings|participant-host-bindings` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostBindingIssueBody {
    /// Authority-proposed claims.
    pub claims: HostBindingClaims,
    /// Host acceptance proof over the canonical claims input.
    pub host_acceptance: HostExecutionProof,
}

/// Backward-compatible alias for [`HostBindingIssueBody`].
pub type ServiceHostBindingIssueBody = HostBindingIssueBody;
