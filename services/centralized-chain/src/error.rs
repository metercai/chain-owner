//! HTTP error type shared by all handlers.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// API error with a stable code and HTTP status.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status.
    pub status: StatusCode,
    /// Stable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Optional structured details.
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    /// Construct an error.
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    /// Add structured details.
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// 400 invalid argument.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID_ARGUMENT", message)
    }

    /// 401 missing/invalid signature.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
    }

    /// 403 role/root failure.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "UNAUTHORIZED", message)
    }

    /// 404 not found.
    pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    /// 409 state conflict.
    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    /// 422 proof invalid/expired.
    pub fn unprocessable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
    }

    /// 500 internal error.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", message)
    }

    /// 503 unavailable/admin disabled.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", message)
    }

    /// 500 configuration error.
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "CONFIG", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "code": self.code,
            "message": self.message,
            "details": self.details,
        });
        (self.status, Json(body)).into_response()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> Self {
        Self::internal(format!("sqlite: {error}"))
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        Self::invalid(format!("JSON: {error}"))
    }
}

impl From<chain_owner_sdk::ChainOwnerError> for ApiError {
    fn from(error: chain_owner_sdk::ChainOwnerError) -> Self {
        use chain_owner_sdk::ChainOwnerError as E;
        match error {
            E::NotChainOwner => Self::forbidden("caller is not ChainOwner"),
            E::InvalidDidSignature(message) => {
                Self::unprocessable("INVALID_DID_SIGNATURE", message)
            }
            E::DidWebResolution(message) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "DID_WEB_RESOLUTION_FAILED",
                message,
            ),
            E::InvalidAuthorityDelegation(message) => {
                Self::unprocessable("INVALID_AUTHORITY_DELEGATION", message)
            }
            E::InvalidOperatorSignature(message) => {
                Self::unprocessable("INVALID_OPERATOR_SIGNATURE", message)
            }
            E::InvalidDelegationSignature(message) => {
                Self::unprocessable("INVALID_DELEGATION_SIGNATURE", message)
            }
            E::IssuerNotAuthorizedForVcType(message) => {
                Self::forbidden("issuer is not authorized for this VC type")
                    .with_details(json!({"vc_type": message}))
            }
            E::ParticipantAlreadyExists(did, operator) => Self::conflict(
                "PARTICIPANT_ALREADY_EXISTS",
                format!("participant already exists: DID {did} or operator {operator}"),
            ),
            E::ProofExpired => Self::unprocessable("PROOF_EXPIRED", "proof expired"),
            E::ProofReplay => Self::unprocessable("PROOF_REPLAY", "proof replay"),
            E::BindingIdReplay => Self::conflict(
                "BINDING_ID_REPLAY",
                "service binding credential was already consumed",
            ),
            E::InvalidServiceRoleBinding(message) => {
                Self::unprocessable("INVALID_SERVICE_ROLE_BINDING", message)
            }
            E::PersonProvider {
                status,
                code,
                message,
            } => Self::new(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                code,
                message,
            ),
            E::InvalidProof(message) => Self::unprocessable("INVALID_PROOF", message),
            E::ParticipantIdMismatch { expected, actual } => Self::conflict(
                "PARTICIPANT_ID_MISMATCH",
                format!("expected participant {expected}, got {actual}"),
            ),
            E::InvalidArgument(message) => Self::invalid(message),
            E::KeyNamespaceViolation(message) => Self::forbidden(message),
            E::OwnerIdentityMismatch(message) => Self::internal(message),
            E::OwnerNotRegistered => Self::internal("owner participant is not registered"),
            E::Unsupported(message) => Self::unavailable(message),
            E::ConfigError(message) => Self::config(message),
            E::SigningFailed(message) => Self::internal(message),
            E::UserRejected => Self::forbidden("user rejected signing"),
            E::Service {
                status,
                code,
                message,
            } => Self::new(
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                code,
                message,
            ),
            E::ChainSdk(error) => Self::from_chain_sdk(error),
        }
    }
}

impl From<crate::transition::TransitionError> for ApiError {
    fn from(error: crate::transition::TransitionError) -> Self {
        let status =
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self {
            status,
            code: error.code,
            message: error.message,
            details: error.details,
        }
    }
}

impl ApiError {
    fn from_chain_sdk(error: chain_sdk::ChainSdkError) -> Self {
        use chain_sdk::ChainSdkError as E;
        match error {
            E::AnchorNotFound(id) => Self::not_found("ANCHOR_NOT_FOUND", format!("anchor {id}")),
            E::AnchorPermanent(id) => {
                Self::conflict("ANCHOR_PERMANENT", format!("anchor {id} is permanent"))
            }
            E::AnchorRevoked(id) => {
                Self::conflict("ANCHOR_REVOKED", format!("anchor {id} already revoked"))
            }
            E::AnchorExpired(id) => {
                Self::conflict("ANCHOR_EXPIRED", format!("anchor {id} expired"))
            }
            E::AnchorTypeNotRegistered(anchor_type) => Self::conflict(
                "ANCHOR_TYPE_NOT_REGISTERED",
                format!("anchor type not registered: {anchor_type:?}"),
            )
            .with_details(json!({"anchor_type": anchor_type})),
            E::ParticipantNotFound(id) => Self::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {id} not found"),
            ),
            E::ParticipantDidNotFound(did) => Self::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant DID {did} not found"),
            ),
            E::ParticipantInactive(id) => Self::conflict(
                "PARTICIPANT_INACTIVE",
                format!("participant {id} is inactive"),
            ),
            E::Unauthorized(message) => Self::forbidden(message),
            other => Self::internal(other.to_string()),
        }
    }
}
