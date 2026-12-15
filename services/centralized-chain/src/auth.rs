//! Request authentication and role checks.

use axum::http::HeaderMap;
use chain_sdk::keyvault_core::crypto::sr25519;
use chain_sdk::{ChainRole, ParticipantRecord};

use crate::app::AppState;
use crate::error::ApiError;

/// Authenticated participant.
#[derive(Debug, Clone)]
pub struct Actor {
    /// Participant record.
    pub participant: ParticipantRecord,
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

/// Verify the `x-chain-*` signature and return the active participant.
///
/// Falls back to a body `signature` field only when no `x-chain-*` headers are
/// present (spec compatibility); headers take precedence.
pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    op: &str,
    body: &[u8],
) -> Result<Actor, ApiError> {
    let body_value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| ApiError::invalid(format!("invalid JSON body: {error}")))?;

    let (signer, signature, op_value, canonical_body) = if headers.contains_key("x-chain-signer") {
        let signer = header(headers, "x-chain-signer")?;
        let signature = header(headers, "x-chain-signature")?;
        let op_header = header(headers, "x-chain-op")?;
        if op_header != op {
            return Err(ApiError::unauthorized(format!(
                "x-chain-op mismatch: expected {op}, got {op_header}"
            )));
        }
        let signature = hex::decode(signature)
            .map_err(|error| ApiError::unauthorized(format!("invalid signature hex: {error}")))?;
        let canonical = chain_sdk::canonical_json(&body_value)
            .map_err(|error| ApiError::invalid(error.to_string()))?;
        (signer.to_string(), signature, op.to_string(), canonical)
    } else if let Some(signature) = body_value.get("signature").and_then(|value| value.as_str()) {
        let signer = body_value
            .get("signer")
            .and_then(|value| value.as_str())
            .ok_or_else(|| ApiError::unauthorized("missing signer"))?
            .to_string();
        let signature = hex::decode(signature)
            .map_err(|error| ApiError::unauthorized(format!("invalid signature hex: {error}")))?;
        let mut unsigned = body_value.clone();
        if let Some(object) = unsigned.as_object_mut() {
            object.remove("signature");
        }
        let canonical = chain_sdk::canonical_json(&unsigned)
            .map_err(|error| ApiError::invalid(error.to_string()))?;
        (signer, signature, op.to_string(), canonical)
    } else {
        return Err(ApiError::unauthorized(
            "missing x-chain-* signature headers",
        ));
    };

    let ss58 = signer
        .strip_prefix("chain-account/")
        .ok_or_else(|| ApiError::unauthorized("x-chain-signer must be chain-account/<SS58>"))?;
    let public = chain_sdk::keyvault_core::crypto::ss58_to_account_id(ss58)
        .map_err(|error| ApiError::unauthorized(format!("invalid signer SS58: {error}")))?;
    let mut payload = Vec::with_capacity(op_value.len() + 1 + canonical_body.len());
    payload.extend_from_slice(op_value.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(&canonical_body);
    if !sr25519::verify(&public, &payload, &signature) {
        return Err(ApiError::unauthorized("request signature mismatch"));
    }

    let snapshot = state.state.read().await;
    let participant_id = snapshot
        .account_participant
        .get(ss58)
        .copied()
        .ok_or_else(|| ApiError::unauthorized("signer is not a registered participant"))?;
    let participant = snapshot
        .participants
        .get(&participant_id)
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("participant record missing"))?;
    if !participant.active {
        return Err(ApiError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    Ok(Actor { participant })
}

/// Require the configured root `ChainOwner`.
pub fn ensure_root(state: &AppState, actor: &Actor) -> Result<(), ApiError> {
    if actor.role() != ChainRole::ChainOwner {
        return Err(ApiError::forbidden("caller is not ChainOwner"));
    }
    if actor.operator() != state.config.service.root_controller {
        return Err(ApiError::forbidden("caller is not root_controller"));
    }
    Ok(())
}

/// Require Issuer or ChainOwner.
pub fn ensure_issuer(actor: &Actor) -> Result<(), ApiError> {
    match actor.role() {
        ChainRole::Issuer | ChainRole::ChainOwner => Ok(()),
        ChainRole::Verifier => Err(ApiError::forbidden("Verifier cannot write anchors")),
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
        .ok_or_else(|| ApiError::unauthorized(format!("missing header {name}")))
}
