//! Public data types shared by the SDK, the embedded engine and the service.
//!
//! Chain-side records (`ParticipantRecord`, `AnchorRecord`, `ChainRole`,
//! `BusinessType`, `AnchorType`) are **re-exported from `chain-sdk`**; this
//! module only adds chain-owner-specific envelopes and requests.

use serde::{Deserialize, Serialize};

pub use crate::authority::AuthorityDelegation;
pub use chain_sdk::did_sdk::ServiceIdentityBinding;
pub use chain_sdk::{
    AnchorRecord, AnchorType, BusinessType, ChainRole, ParticipantRecord, ServiceIdentity,
    ServiceKind, ServiceRole, ServiceRoleBinding, ServiceRoleBindingState,
};

/// Chain-owner identity: `controller_did` (identity) + `operator` (executor).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerIdentity {
    /// On-chain `participant_id` (genesis: `0`).
    pub participant_id: u32,
    /// Chain-owner `did:web`.
    pub controller_did: String,
    /// Chain-owner SS58 operator address.
    pub operator: String,
}

/// Purpose of a [`GovernanceProof`].
///
/// Delegated anchoring does **not** use `GovernanceProof`; it uses
/// `chain_sdk::did_sdk::DelegationAuthorization` (see [`crate::proof`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofPurpose {
    /// New participant registration.
    ParticipantRegistration,
    /// Operator rotation for an existing participant.
    OperatorRotation,
    /// Controller DID rotation for an existing participant.
    ControllerDidRotation,
}

impl ProofPurpose {
    /// Stable string used in audit logs and error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ParticipantRegistration => "participant_registration",
            Self::OperatorRotation => "operator_rotation",
            Self::ControllerDidRotation => "controller_did_rotation",
        }
    }
}

/// Envelope carrying a governance signature plus the fields needed to verify it.
///
/// The existing `ChainOwnerSdk` methods only accept `&[u8]`; this envelope lets
/// the caller carry the signer DID, target participant id and signed timestamp
/// without changing those signatures.
///
/// - registration: `signer_did` = new participant's `did:key`,
///   `controller_did` = target `did:web`;
/// - operator rotation: `signer_did` = `None` (the new operator signs),
///   `new_operator` = new SS58;
/// - controller DID rotation: `signer_did` = new `did:key`,
///   `new_controller_did` = new `did:web`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceProof {
    /// Envelope version; currently `1`.
    pub version: u8,
    /// What the signature authorises.
    pub purpose: ProofPurpose,
    /// `did:key` of the signer, when the signer is a DID (registration / DID rotation).
    pub signer_did: Option<String>,
    /// Target participant id (the expected next id for registration).
    pub participant_id: u32,
    /// Unix seconds; must be fresh at verification time.
    pub timestamp: u64,
    /// Target `did:web` for registration / DID rotation.
    pub controller_did: Option<String>,
    /// New operator SS58 for operator rotation.
    pub new_operator: Option<String>,
    /// New controller DID for DID rotation.
    pub new_controller_did: Option<String>,
    /// Optional `did:web` document hash (POC governance evidence; audit only).
    pub did_web_doc_hash: Option<String>,
    /// Raw signature over the corresponding `keyvault-core::signing_input` bytes.
    pub signature: Vec<u8>,
}

impl GovernanceProof {
    /// Current envelope version.
    pub const VERSION: u8 = 1;
}

/// Fields needed to register a participant, without a signature.
///
/// `participant_id` is assigned by the chain/service and is part of the signed
/// registration statement, so it is included here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationFields {
    /// Expected on-chain `participant_id` (`next_participant_id`).
    pub participant_id: u32,
    /// New participant's `did:web`.
    pub controller_did: String,
    /// New participant's SS58 operator.
    pub operator: String,
    /// On-chain role.
    pub chain_role: ChainRole,
    /// Business types (semantic only; never authorization).
    pub business_types: Vec<BusinessType>,
    /// Authorized domains (Issuer-only semantics).
    pub authorized_domains: Vec<String>,
}

/// Challenge returned by `prepare_registration`.
///
/// The caller signs `signing_input` with the new participant's `did:key` and
/// submits the resulting signature in a [`GovernanceProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationChallenge {
    /// Expected `participant_id`.
    pub participant_id: u32,
    /// Exact bytes to sign (`participant_registration_v1`).
    pub signing_input: Vec<u8>,
    /// Normalized business types (sorted + deduplicated).
    pub business_types: Vec<BusinessType>,
    /// Normalized authorized domains (sorted + deduplicated).
    pub authorized_domains: Vec<String>,
    /// Unix seconds after which the challenge should be regenerated.
    pub expires_at: u64,
}

/// Registration request accepted by a backend (signature included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterParticipantRequest {
    /// New participant's `did:web`.
    pub controller_did: String,
    /// New participant's SS58 operator.
    pub operator: String,
    /// On-chain role.
    pub chain_role: ChainRole,
    /// Business types.
    pub business_types: Vec<BusinessType>,
    /// Authorized domains.
    pub authorized_domains: Vec<String>,
    /// `GovernanceProof` bytes (`participant_registration`).
    pub did_signature: Vec<u8>,
}

/// Operator rotation request accepted by a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOperatorRequest {
    /// Target participant id.
    pub participant_id: u32,
    /// New operator SS58.
    pub new_operator: String,
    /// `GovernanceProof` bytes (`operator_rotation`).
    pub new_operator_signature: Vec<u8>,
}

/// Controller DID rotation request (emergency path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceUpdateControllerDidRequest {
    /// Target participant id.
    pub participant_id: u32,
    /// New `did:web`.
    pub new_controller_did: String,
    /// `GovernanceProof` bytes (`controller_did_rotation`).
    pub new_did_signature: Vec<u8>,
}

/// Delegated anchoring request accepted by a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedAnchorRequest {
    /// Semantic issuer (user A), `did:key`.
    pub issuer_did: String,
    /// VC subject DID.
    pub subject_did: String,
    /// VC type.
    pub vc_type: String,
    /// VC anchor payload hash (`blake2b:<hex>`).
    pub vc_hash: String,
    /// `chain_sdk::did_sdk::DelegationAuthorization::to_bytes()` bytes.
    pub authorization_signature: Vec<u8>,
    /// `0` = permanent.
    pub valid_until: u64,
}

/// Platform authority approved by root/governance (SS58 operator identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAuthorityRecord {
    /// Authority identifier (operator SS58 in the current implementation).
    pub authority_id: String,
    /// Approved SS58 chain-account operator.
    pub operator: String,
    /// Service kind this authority may manage.
    pub service_kind: ServiceKind,
    /// Scope (ServiceID/platform/system ID) this authority may manage.
    pub scope_id: String,
    /// Whether this authority is active.
    pub active: bool,
    /// Root/governance-signed AuthorityDelegation v2 credential.
    pub authority_delegation: AuthorityDelegation,
}

/// Service registry summary record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRegistryRecord {
    /// Stable service ID.
    pub service_id: String,
    /// Optional human-readable display name (not an authorization input).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Service kind.
    pub service_kind: ServiceKind,
    /// Service state.
    pub state: chain_sdk::ServiceIdentityState,
    /// Current role/scope bindings keyed by full verification method DID URL.
    pub role_bindings: Vec<ServiceRoleBinding>,
}

/// Person Provider Registry lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonProviderState {
    /// The provider is available when its validity window also contains `now`.
    Active,
    /// The provider is temporarily unavailable and can be activated again.
    Suspended,
    /// The provider is permanently revoked and cannot be activated again.
    Revoked,
}

/// Governance-supplied metadata for one Person Provider Registry record.
///
/// The input deliberately has no Person fields: the registry stores Provider
/// discovery/verification metadata only, never PersonID, addresses or person
/// profile data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonProviderInput {
    /// Human-readable provider display name (governance metadata only).
    pub display_name: String,
    /// ServiceID of the provider service identity.
    pub service_id: String,
    /// Full DID URL verification method that identifies the provider signing key.
    pub verification_method: String,
    /// Assurance values this provider can issue (for example `phase1-simple`).
    pub assurance: Vec<String>,
    /// Authentication/enrollment endpoint (absolute http(s) URL).
    pub auth_endpoint: String,
    /// Optional Provider-level authentication discovery metadata (JSON object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_metadata: Option<serde_json::Value>,
    /// Unix seconds from which the provider metadata is valid.
    pub valid_from: u64,
    /// Unix seconds after which the provider metadata is no longer valid;
    /// `None` means no expiry.
    pub valid_until: Option<u64>,
}

/// Chain-owner Person Provider Registry record.
///
/// This is a registry of available/default identity providers. It is **not** a
/// Person ledger: it never stores PersonID, addresses or person profile data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonProviderRecord {
    /// Stable provider identifier (a canonical did:web ServiceID is recommended).
    pub provider_id: String,
    /// Human-readable provider display name.
    pub display_name: String,
    /// ServiceID of the provider service identity.
    pub service_id: String,
    /// Full DID URL verification method that identifies the provider signing key.
    pub verification_method: String,
    /// Assurance values this provider supports.
    pub assurance: Vec<String>,
    /// Authentication/enrollment endpoint.
    pub auth_endpoint: String,
    /// Optional Provider-level authentication discovery metadata (JSON object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_metadata: Option<serde_json::Value>,
    /// Current lifecycle state.
    pub state: PersonProviderState,
    /// Whether this provider is the registry default (at most one record).
    #[serde(rename = "default")]
    pub is_default: bool,
    /// Monotonic record revision, starting at 1.
    pub revision: u64,
    /// Unix seconds from which the record metadata is valid.
    pub valid_from: u64,
    /// Unix seconds after which the record metadata is no longer valid;
    /// `None` means no expiry.
    pub valid_until: Option<u64>,
    /// Creation time (Unix seconds).
    pub created_at: u64,
    /// Last state-changing update time (Unix seconds).
    pub updated_at: u64,
}

impl PersonProviderRecord {
    /// Whether this provider is available at `now`.
    ///
    /// Availability requires `state == active` and a validity window containing
    /// `now`. Consumers still decide provider trust separately: registry
    /// availability is not a Service trust policy.
    #[must_use]
    pub fn is_active_at(&self, now: u64) -> bool {
        self.state == PersonProviderState::Active
            && now >= self.valid_from
            && self.valid_until.is_none_or(|until| now <= until)
    }
}

/// Public status of a chain-owner issued authority HostBinding record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBindingStatus {
    /// Binding hash (`blake2b:<64 lowercase hex>`).
    pub binding_hash: String,
    /// `active`, `revoked` or `expired`.
    pub state: String,
    /// Optional validity end (Unix seconds).
    pub valid_until: Option<u64>,
    /// Revocation time (Unix seconds), if revoked.
    pub revoked_at: Option<u64>,
}

/// Backward-compatible alias for [`HostBindingStatus`].
pub type ServiceHostBindingStatus = HostBindingStatus;
