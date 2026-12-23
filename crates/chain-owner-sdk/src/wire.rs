//! HTTP wire DTOs shared by the client and the centralized service.

use chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof};
use chain_sdk::{
    AnchorType, BusinessType, ChainRole, SelfIdentityBinding, ServiceDidRole, ServiceKind,
};
use serde::{Deserialize, Serialize};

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
    /// Approved SS58 chain-account operator.
    pub operator: String,
    /// Service kind.
    pub service_kind: ServiceKind,
    /// Scope ID.
    pub scope_id: String,
    /// Hex-encoded root signature over PlatformAuthorityDelegation-v1.
    pub authority_signature: String,
}

/// `POST /services` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterServiceBody {
    /// Stable ServiceID.
    pub service_id: String,
    /// Service kind.
    pub service_kind: ServiceKind,
}

/// `POST /services/{id}/dids` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterServiceDidBody {
    /// Service/issuer DID.
    pub did: String,
    /// Binding role.
    pub role: ServiceDidRole,
    /// Unified `SelfIdentityBinding-v1` credential.
    pub credential: SelfIdentityBinding,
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
    /// Initial HostKeyBinding generation pinned by the authority binding.
    pub initial_hkb_generation: u64,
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
    /// Initial HostKeyBinding generation pinned by the authority binding.
    pub initial_hkb_generation: u64,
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
