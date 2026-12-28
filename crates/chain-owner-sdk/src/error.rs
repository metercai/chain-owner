//! `ChainOwnerSdk` error type.

use chain_sdk::ChainSdkError;
use thiserror::Error;

/// Errors returned by chain-owner governance operations.
#[derive(Debug, Error)]
pub enum ChainOwnerError {
    /// Underlying `chain-sdk` error.
    #[error("ChainSdk error: {0}")]
    ChainSdk(#[from] ChainSdkError),

    /// Caller is not a `ChainOwner` participant.
    #[error("Unauthorized: caller is not ChainOwner")]
    NotChainOwner,

    /// Participant DID signature is missing or invalid.
    #[error("Invalid DID signature: {0}")]
    InvalidDidSignature(String),

    /// A did:web document could not be resolved.
    #[error("did:web resolution failed: {0}")]
    DidWebResolution(String),

    /// A root-signed AuthorityDelegation v2 credential is invalid.
    #[error("Invalid authority delegation: {0}")]
    InvalidAuthorityDelegation(String),

    /// New operator signature is missing or invalid.
    #[error("Invalid operator signature: {0}")]
    InvalidOperatorSignature(String),

    /// Delegation authorization signature is missing or invalid.
    #[error("Invalid delegation signature: {0}")]
    InvalidDelegationSignature(String),

    /// The issuer DID is not allowed to sign this VC type.
    #[error("Issuer not authorized for VC type: {0}")]
    IssuerNotAuthorizedForVcType(String),

    /// The controller DID or operator is already bound.
    #[error("Participant already exists: DID {0} or operator {1}")]
    ParticipantAlreadyExists(String, String),

    /// A key was used through the wrong namespace.
    #[error("Key namespace violation: {0}")]
    KeyNamespaceViolation(String),

    /// Invalid argument supplied by the caller.
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    /// Owner identity in configuration does not match the on-chain record.
    #[error("Owner identity mismatch: {0}")]
    OwnerIdentityMismatch(String),

    /// Owner participant is not registered (and no genesis record was found).
    #[error("Owner participant is not registered")]
    OwnerNotRegistered,

    /// Governance proof targets a different participant id.
    #[error("Participant id mismatch: expected {expected}, got {actual}")]
    ParticipantIdMismatch {
        /// Expected id.
        expected: u32,
        /// Actual id from the proof.
        actual: u32,
    },

    /// Governance proof is malformed or has the wrong purpose.
    #[error("Invalid governance proof: {0}")]
    InvalidProof(String),

    /// Governance proof timestamp is outside the accepted window.
    #[error("Governance proof expired or from the future")]
    ProofExpired,

    /// Governance proof was already consumed.
    #[error("Governance proof replay detected")]
    ProofReplay,

    /// Service binding credential identity was already consumed.
    #[error("Service binding credential was already consumed")]
    BindingIdReplay,

    /// A ServiceID role binding or its did:web document validation failed.
    #[error("Invalid service role binding: {0}")]
    InvalidServiceRoleBinding(String),

    /// Person Provider Registry validation or state transition failed.
    #[error("Person provider error {status} {code}: {message}")]
    PersonProvider {
        /// HTTP-style status hint (`404`, `409` or `422`).
        status: u16,
        /// Stable error code.
        code: String,
        /// Human-readable message.
        message: String,
    },

    /// The centralized service returned a structured error.
    #[error("Service error {status} {code}: {message}")]
    Service {
        /// HTTP status.
        status: u16,
        /// Stable service error code.
        code: String,
        /// Human-readable message.
        message: String,
    },

    /// Current backend or phase does not support the operation.
    #[error("Operation not supported: {0}")]
    Unsupported(String),

    /// Configuration is invalid.
    #[error("Configuration error: {0}")]
    ConfigError(String),

    /// KeyVault / signature operation failed.
    #[error("Signing failed: {0}")]
    SigningFailed(String),

    /// User rejected a signature request.
    #[error("User rejected signing")]
    UserRejected,
}

impl From<chain_sdk::keyvault_core::KeyVaultError> for ChainOwnerError {
    fn from(error: chain_sdk::keyvault_core::KeyVaultError) -> Self {
        use chain_sdk::keyvault_core::KeyVaultError as KeyError;
        match error {
            KeyError::NamespaceViolation {
                key,
                actual,
                expected,
            } => Self::KeyNamespaceViolation(format!(
                "key {key} is {actual:?}, expected {expected:?}"
            )),
            KeyError::UserRejected => Self::UserRejected,
            KeyError::KeyNotFound(message) => {
                Self::SigningFailed(format!("key not found: {message}"))
            }
            KeyError::InvalidPassword | KeyError::Locked | KeyError::DecryptionFailed => {
                Self::SigningFailed("keystore locked or invalid password".into())
            }
            other => Self::SigningFailed(other.to_string()),
        }
    }
}

impl From<crate::person_provider::PersonProviderError> for ChainOwnerError {
    fn from(error: crate::person_provider::PersonProviderError) -> Self {
        Self::PersonProvider {
            status: error.status,
            code: error.code.to_string(),
            message: error.message,
        }
    }
}
