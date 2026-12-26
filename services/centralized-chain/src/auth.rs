//! Request authentication and role checks.

use axum::http::{HeaderMap, StatusCode};
use chain_sdk::keyvault_core::crypto::sr25519;
use chain_sdk::{ChainRole, ParticipantRecord};

use crate::app::AppState;
use crate::error::ApiError;
use crate::transition::RequestNonce;
use serde_json::json;

/// Authenticated participant.
#[derive(Debug, Clone)]
pub struct Actor {
    /// Participant record.
    pub participant: ParticipantRecord,
    /// Request-envelope identity to consume in the successful state commit.
    ///
    /// `None` for synthetic actors built by internal startup/bootstrap flows.
    pub request: Option<RequestNonce>,
}

impl Actor {
    /// Participant id.
    pub fn id(&self) -> u32 {
        self.participant.participant_id
    }

    /// Controller DID.
    pub fn did(&self) -> &str {
        &self.participant.controller_did
    }

    /// Operator SS58.
    pub fn operator(&self) -> &str {
        &self.participant.operator
    }

    /// Chain role.
    pub fn role(&self) -> ChainRole {
        self.participant.chain_role
    }
}

/// Verify a v2 `x-chain-*` request signature and return the active participant.
pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    op: &str,
    body: &[u8],
) -> Result<Actor, ApiError> {
    let body_value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| ApiError::invalid(format!("invalid JSON body: {error}")))?;

    let version = header(headers, chain_sdk::request_auth::HEADER_VERSION)?;
    if version != chain_sdk::request_auth::REQUEST_AUTH_VERSION {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "REQUEST_AUTH_VERSION_UNSUPPORTED",
            format!("unsupported request authentication version: {version}"),
        )
        .with_details(json!({
            "header": chain_sdk::request_auth::HEADER_VERSION,
            "expected": chain_sdk::request_auth::REQUEST_AUTH_VERSION,
            "received": version
        })));
    }
    let signer = header(headers, "x-chain-signer")?;
    let signature = header(headers, "x-chain-signature")?;
    let op_header = header(headers, "x-chain-op")?;
    if op_header != op {
        return Err(ApiError::unauthorized(format!(
            "x-chain-op mismatch: expected {op}, got {op_header}"
        ))
        .with_details(json!({"expected_op": op, "actual_op": op_header})));
    }
    let timestamp = header(headers, chain_sdk::request_auth::HEADER_TIMESTAMP)?
        .parse::<u64>()
        .map_err(|error| {
            ApiError::unauthorized(format!("invalid request timestamp: {error}"))
                .with_details(json!({"header": chain_sdk::request_auth::HEADER_TIMESTAMP}))
        })?;
    if now_unix().abs_diff(timestamp) > chain_sdk::request_auth::REQUEST_AUTH_MAX_SKEW_SECS {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "REQUEST_EXPIRED",
            "request timestamp is outside the allowed clock-skew window",
        )
        .with_details(json!({
            "timestamp": timestamp,
            "max_skew_secs": chain_sdk::request_auth::REQUEST_AUTH_MAX_SKEW_SECS
        })));
    }
    let nonce = header(headers, chain_sdk::request_auth::HEADER_NONCE)?;
    if !chain_sdk::request_auth::is_valid_request_nonce(nonce) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_REQUEST_NONCE",
            "request nonce must be 32 ASCII hex characters",
        )
        .with_details(json!({"header": chain_sdk::request_auth::HEADER_NONCE})));
    }
    let signature = hex::decode(signature).map_err(|error| {
        ApiError::unauthorized(format!("invalid signature hex: {error}"))
            .with_details(json!({"header": "x-chain-signature"}))
    })?;
    let canonical = chain_sdk::canonical_json(&body_value)
        .map_err(|error| ApiError::invalid(error.to_string()))?;
    let payload = chain_sdk::request_auth::request_signing_input(
        method,
        path_and_query,
        op_header,
        timestamp,
        nonce,
        &canonical,
    );

    let ss58 = signer.strip_prefix("chain-account/").ok_or_else(|| {
        ApiError::unauthorized("x-chain-signer must be chain-account/<SS58>")
            .with_details(json!({"header": "x-chain-signer", "expected_prefix": "chain-account/"}))
    })?;
    let public = chain_sdk::keyvault_core::crypto::ss58_to_account_id(ss58).map_err(|error| {
        ApiError::unauthorized(format!("invalid signer SS58: {error}"))
            .with_details(json!({"header": "x-chain-signer"}))
    })?;
    if !sr25519::verify(&public, &payload, &signature) {
        return Err(ApiError::unauthorized("request signature mismatch")
            .with_details(json!({"reason": "signature_mismatch"})));
    }
    let snapshot = state.state.read().await;
    let participant_id = snapshot
        .account_participant
        .get(ss58)
        .copied()
        .ok_or_else(|| {
            ApiError::unauthorized("signer is not a registered participant")
                .with_details(json!({"signer": ss58}))
        })?;
    let participant = snapshot
        .participants
        .get(&participant_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::unauthorized("participant record missing")
                .with_details(json!({"participant_id": participant_id}))
        })?;
    if !participant.active {
        return Err(ApiError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    Ok(Actor {
        participant,
        request: Some(RequestNonce {
            signer: signer.to_string(),
            nonce: nonce.to_string(),
            timestamp,
        }),
    })
}

/// Require the configured root `ChainOwner`.
pub fn ensure_root(state: &AppState, actor: &Actor) -> Result<(), ApiError> {
    if actor.role() != ChainRole::ChainOwner {
        return Err(ApiError::forbidden("caller is not ChainOwner")
            .with_details(json!({"required_role": "chain_owner"})));
    }
    if actor.operator() != state.config.service.root_controller {
        return Err(ApiError::forbidden("caller is not root_controller")
            .with_details(json!({"required_role": "root_controller"})));
    }
    Ok(())
}

/// Require Issuer or ChainOwner.
pub fn ensure_issuer(actor: &Actor) -> Result<(), ApiError> {
    match actor.role() {
        ChainRole::Issuer | ChainRole::ChainOwner => Ok(()),
        ChainRole::Verifier => Err(ApiError::forbidden("Verifier cannot write anchors")
            .with_details(json!({"required_roles": ["issuer", "chain_owner"]}))),
    }
}

/// Require self or root.
pub fn ensure_self_or_root(
    state: &AppState,
    actor: &Actor,
    participant_id: u32,
) -> Result<(), ApiError> {
    if actor.id() == participant_id {
        return Ok(());
    }
    ensure_root(state, actor)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, ApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized(format!("missing header {name}"))
                .with_details(json!({"header": name}))
        })
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
