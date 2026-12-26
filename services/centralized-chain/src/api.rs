//! HTTP handlers for anchors, participants, governance and administration.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chain_owner_sdk::governance::{
    build_delegated_anchor_record, build_participant_record, delegated_anchor_payload_hash,
    validate_delegated_anchor,
};
use chain_owner_sdk::proof::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, decode_signature_hex, verify_controller_did_proof,
    verify_delegation_authorization, verify_operator_rotation_proof, verify_registration_proof,
};
use chain_owner_sdk::types::{ServiceAuthorityRecord, ServiceRegistryRecord};
use chain_owner_sdk::wire::{
    AnchorIdResponse, DelegatedAnchorBody, ForceUpdateControllerDidBody, NextParticipantIdResponse,
    ParticipantIdResponse, RegisterAnchorTypeBody, RegisterParticipantBody,
    RegisterServiceAuthorityBody, RegisterServiceBody, RegisterServiceRoleBindingBody,
    UpdateOperatorBody,
};
use chain_owner_sdk::{BusinessType, ChainOwnerError, ChainRole, RegistrationFields};
use chain_sdk::did_sdk::host::{
    AttestedHostIdentityStatus, HOST_IDENTITY_ANCHOR_PROFILE, HostBindingAuthoritySigner,
    HostBindingClaims, HostBindingError, HostBindingState, HostExecutionProof, HostIdentityAnchor,
    HostIdentityAnchorError, HostIdentityStatusKind, HostIdentityStatusProof, HostRef,
    PrincipalHostBinding, accept_principal_host_binding, issue_principal_host_binding,
};
use chain_sdk::did_sdk::{
    AuthorityDelegationMode, AuthorityDelegationVerificationContext, DidSdkError,
    ProviderAuthorityProof, SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
    SERVICE_IDENTITY_BINDING_PROFILE, ServiceIdentityBinding, ServiceIdentityBindingClaims,
};
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::keyvault_core::signing_input::host_identity_status_v1;
use chain_sdk::{
    AnchorProfileClass, AnchorProof, AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor,
    AttestedServiceHostBinding, DidRecord, EventData, ParticipantRecord,
    ServiceHostBindingEvidence, ServiceIdentity, ServiceIdentityState, ServiceKind, ServiceRole,
    ServiceRoleBinding, ServiceRoleBindingState, verify_did_key_signature,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::attestation::AttestationSigner;
use crate::audit::{AuditEntry, AuditResult};
use crate::auth::{Actor, authenticate, ensure_issuer, ensure_root, ensure_self_or_root};
use crate::error::ApiError;
use crate::host_authority::HostAuthority;
use crate::host_identity::{
    ChainOwnerHostBindingAuthority, HostAuthorityIssuers, current_host_anchor, currentness_status,
};
use crate::state::{AnchorIdempotencyRecord, HostBindingRecord, State as ServiceState};

type ApiState = State<Arc<AppState>>;

/// Build the service router.
pub fn router(state: Arc<AppState>) -> Router {
    let max_body_bytes = state.config.service.max_body_bytes;
    Router::new()
        .route("/health", get(health))
        .route("/host-authority", get(get_host_authority))
        .route(
            "/service-host-bindings/offer",
            post(offer_service_host_binding),
        )
        .route("/service-host-bindings", post(issue_service_host_binding))
        .route(
            "/service-host-bindings/{binding_hash}/status",
            get(get_host_binding_status),
        )
        .route(
            "/service-host-bindings/{binding_hash}/revoke",
            post(revoke_service_host_binding),
        )
        .route(
            "/participant-host-bindings/offer",
            post(offer_participant_host_binding),
        )
        .route(
            "/participant-host-bindings",
            post(issue_participant_host_binding),
        )
        .route(
            "/participant-host-bindings/{binding_hash}/status",
            get(get_host_binding_status),
        )
        .route(
            "/participants/{participant_id}/active-host-binding",
            get(get_active_participant_host_binding),
        )
        .route(
            "/participant-host-bindings/{binding_hash}/revoke",
            post(revoke_participant_host_binding),
        )
        .route("/anchors", get(list_anchors).post(create_anchor))
        .route("/anchors/{anchor_id}", get(get_anchor))
        .route("/anchors/{anchor_id}/attested", get(get_anchor_attested))
        .route("/anchors/{anchor_id}/revoke", post(revoke_anchor))
        .route("/anchors/{anchor_id}/renew", post(renew_anchor))
        .route(
            "/host-identity-anchors",
            post(register_host_identity_anchor),
        )
        .route(
            "/hosts/{host_id}/identity-status",
            get(get_host_identity_status),
        )
        .route(
            "/participants",
            get(list_participants).post(register_participant),
        )
        .route("/participants/next-id", get(next_participant_id))
        .route("/participants/by-did/{did}", get(get_participant_by_did))
        .route(
            "/participants/by-did/{did}/attested",
            get(get_participant_by_did_attested),
        )
        .route(
            "/participants/by-operator/{operator}",
            get(get_participant_by_operator),
        )
        .route("/participants/{participant_id}", get(get_participant))
        .route(
            "/participants/{participant_id}/attested",
            get(get_participant_attested),
        )
        .route(
            "/participants/{participant_id}/deactivate",
            post(deactivate_participant),
        )
        .route(
            "/participants/{participant_id}/domains",
            post(update_domains),
        )
        .route(
            "/participants/{participant_id}/controller-did",
            post(update_controller_did),
        )
        .route(
            "/participants/{participant_id}/operator",
            post(update_operator),
        )
        .route(
            "/participants/{participant_id}/force-controller-did",
            post(force_controller_did),
        )
        .route("/anchor-types", post(register_anchor_type))
        .route("/business-types", post(register_business_type))
        .route("/delegated-anchors", post(submit_delegated_anchor))
        .route("/service-authorities", post(approve_platform_authority))
        .route(
            "/service-authorities/{operator}",
            get(get_service_authority),
        )
        .route("/services", post(register_service))
        .route("/services/{service_id}", get(get_service))
        .route("/services/{service_id}/attested", get(get_service_attested))
        .route(
            "/services/{service_id}/host-bindings/{host_id}/attested",
            get(get_service_host_binding_attested),
        )
        .route(
            "/services/{service_id}/role-bindings",
            post(register_service_role_binding),
        )
        .route(
            "/platform/service-role-bindings",
            post(issue_platform_service_role_binding),
        )
        .route(
            "/services/{service_id}/role-bindings/{verification_method}/revoke",
            post(revoke_service_role_binding),
        )
        .route("/services/{service_id}/revoke", post(revoke_service))
        .route("/services/{service_id}/history", get(get_service_history))
        .route("/dids/{did}", get(get_did))
        .route("/dids", post(create_did))
        .route("/dids/{did}/update", post(update_did))
        .route("/dids/{did}/delete", post(delete_did))
        .route("/audit-log", get(list_audit))
        .route("/genesis", get(genesis))
        .route("/audit-log/head", get(audit_head))
        .route("/snapshot", post(snapshot))
        .route("/restore", post(restore))
        .route("/events", get(crate::events::events))
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn request_target(uri: &axum::http::Uri) -> &str {
    uri.path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| uri.path())
}

/// Bind a governance proof signer to the target did:web controller document.
async fn verify_controller_did_binding(
    state: &AppState,
    target_did: &str,
    signer_did: Option<&str>,
) -> Result<(), ApiError> {
    match chain_owner_sdk::did_web::verify_controller_signer_binding(
        Some(state.controller_resolver.as_ref()),
        target_did,
        signer_did,
    )
    .await
    {
        Ok(()) => Ok(()),
        Err(ChainOwnerError::DidWebResolution(message)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "DID_WEB_RESOLUTION_FAILED",
            format!("could not resolve {target_did}: {message}"),
        )),
        Err(error) => Err(ApiError::unprocessable(
            "INVALID_DID_SIGNATURE",
            error.to_string(),
        )),
    }
}

fn parse_body<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|error| ApiError::invalid(format!("invalid body: {error}")))
}

const ANCHOR_ATTESTATION_DOMAIN: &str = "AnchorProof-v1";
const PARTICIPANT_ATTESTATION_DOMAIN: &str = "ParticipantAttestation-v1";
const SERVICE_ATTESTATION_DOMAIN: &str = "ServiceAttestation-v1";
const MAX_ATTESTATION_NONCE_BYTES: usize = 256;

#[derive(Debug, Serialize)]
struct AttestedParticipant {
    participant_json: String,
    proof: AnchorProof,
}

#[derive(Debug, Serialize)]
struct AttestedService {
    service_json: String,
    proof: AnchorProof,
}

fn attestation_nonce(query: &HashMap<String, String>) -> Result<String, ApiError> {
    let nonce = query
        .get("nonce")
        .ok_or_else(|| ApiError::invalid("nonce is required"))?;
    if nonce.is_empty() {
        return Err(ApiError::invalid("nonce must not be empty"));
    }
    if nonce.len() > MAX_ATTESTATION_NONCE_BYTES {
        return Err(ApiError::invalid(format!(
            "nonce must be at most {MAX_ATTESTATION_NONCE_BYTES} bytes"
        )));
    }
    if nonce.chars().any(char::is_control) {
        return Err(ApiError::invalid(
            "nonce must not contain control characters",
        ));
    }
    Ok(nonce.clone())
}

fn require_attestation(state: &AppState) -> Result<&AttestationSigner, ApiError> {
    state.attestation.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ATTESTATION_UNAVAILABLE",
            "attestation signer is not configured",
        )
    })
}

async fn sign_attestation(
    signer: &AttestationSigner,
    domain: &str,
    nonce: &str,
    record_json: &str,
) -> Result<AnchorProof, ApiError> {
    let attested_at = now_unix();
    let message = format!("{domain}\n{nonce}\n{attested_at}\n{record_json}");
    let signature = signer.sign(message.as_bytes()).await?;
    Ok(AnchorProof {
        version: 1,
        nonce: nonce.to_string(),
        attested_at,
        signer: signer.signer_did().to_string(),
        signature: hex::encode(signature),
    })
}

async fn attest_record<T: Serialize>(
    signer: &AttestationSigner,
    domain: &str,
    nonce: &str,
    record: &T,
) -> Result<(String, AnchorProof), ApiError> {
    let record_json = serde_json::to_string(record)
        .map_err(|error| ApiError::internal(format!("serialize attestation record: {error}")))?;
    let proof = sign_attestation(signer, domain, nonce, &record_json).await?;
    Ok((record_json, proof))
}

fn validate_idempotency_key(key: &str) -> Result<(), ApiError> {
    if key.is_empty() || key.len() > 128 || key.bytes().any(|byte| !(0x20..=0x7e).contains(&byte)) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_IDEMPOTENCY_KEY",
            "idempotency_key must be 1..=128 printable ASCII characters",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn anchor_create_fingerprint(
    effective_issuer_did: &str,
    anchor_type: &AnchorType,
    payload_hash: &str,
    valid_until: u64,
    subject: Option<&AnchorSubject>,
    public_payload: Option<&Value>,
    service_id: Option<&str>,
    profile: Option<&str>,
    issuer_host: Option<&HostRef>,
    issuer_host_proof: Option<&HostExecutionProof>,
    subject_host: Option<&str>,
) -> Result<String, ApiError> {
    let fields = json!({
        "issuer_did": effective_issuer_did,
        "anchor_type": anchor_type,
        "payload_hash": payload_hash,
        "valid_until": valid_until,
        "subject": subject,
        "public_payload": public_payload,
        "service_id": service_id,
        "profile": profile,
        "issuer_host": issuer_host,
        "issuer_host_proof": issuer_host_proof,
        "subject_host": subject_host,
    });
    let canonical = chain_sdk::canonical_json(&fields)
        .map_err(|error| ApiError::internal(format!("canonical create request: {error}")))?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(canonical))))
}

fn proof_fingerprint(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

async fn commit<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<T, ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<T, ApiError>,
{
    commit_with_optional_proof(state, actor, operation, params, None, mutate).await
}

async fn commit_with_optional_proof<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    operation: &str,
    params: Value,
    consumed_proof: Option<&str>,
    mutate: F,
) -> Result<T, ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<T, ApiError>,
{
    commit_inner(
        state,
        actor,
        operation,
        params,
        consumed_proof,
        None,
        move |state| mutate(state).map(|value| (value, true)),
    )
    .await
    .map(|(value, _)| value)
}

/// Commit a mutation and report whether it changed state.
///
/// An unchanged outcome (for example an idempotent create-anchor replay)
/// deliberately skips persistence, audit, and event emission. A persistence
/// failure rolls the in-memory state back to its pre-request value.
async fn commit_outcome<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<(T, bool), ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<(T, bool), ApiError>,
{
    commit_inner(state, actor, operation, params, None, None, mutate).await
}

async fn commit_with_binding_id<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    operation: &str,
    params: Value,
    consumed_binding_id: &str,
    mutate: F,
) -> Result<T, ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<T, ApiError>,
{
    commit_inner(
        state,
        actor,
        operation,
        params,
        None,
        Some(consumed_binding_id),
        move |state| mutate(state).map(|value| (value, true)),
    )
    .await
    .map(|(value, _)| value)
}

async fn commit_inner<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    operation: &str,
    params: Value,
    consumed_proof: Option<&str>,
    consumed_binding_id: Option<&str>,
    mutate: F,
) -> Result<(T, bool), ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<(T, bool), ApiError>,
{
    let mut guard = state.state.write().await;
    let before_state = guard.clone();
    let before_hash = guard.hash();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    match mutate(&mut guard) {
        Ok((value, false)) => Ok((value, false)),
        Ok((value, true)) => {
            let after_hash = guard.hash();
            let entry = AuditEntry::new(
                id,
                operation.to_string(),
                actor.operator().to_string(),
                actor.did().to_string(),
                params,
                AuditResult::Success,
                before_hash,
                after_hash.clone(),
                head,
            );
            if let Err(error) = state.db.save_with_consumptions(
                &guard,
                &after_hash,
                Some(&entry),
                consumed_proof,
                consumed_binding_id,
            ) {
                *guard = before_state;
                return Err(error);
            }
            *state.audit_head.write().await = entry.hash.clone();
            Ok((value, true))
        }
        Err(error) => {
            *guard = before_state;
            if state.config.audit.log_failures {
                let entry = AuditEntry::new(
                    id,
                    operation.to_string(),
                    actor.operator().to_string(),
                    actor.did().to_string(),
                    params,
                    AuditResult::Error {
                        code: error.code.clone(),
                        message: error.message.clone(),
                    },
                    before_hash.clone(),
                    before_hash.clone(),
                    head,
                );
                if state.db.save(&guard, &before_hash, Some(&entry)).is_ok() {
                    *state.audit_head.write().await = entry.hash;
                }
            }
            Err(error)
        }
    }
}

fn event(
    name: &str,
    anchor_id: Option<String>,
    participant_id: Option<u32>,
    payload: Value,
) -> EventData {
    EventData {
        event_name: name.to_string(),
        anchor_id,
        participant_id,
        block_number: Some(0),
        payload,
    }
}

// ===== health =====

async fn health(State(state): ApiState) -> Result<Json<Value>, ApiError> {
    let snapshot = state.snapshot().await;
    let audit_head = state.audit_head().await;
    Ok(Json(json!({
        "healthy": true,
        "mode": "centralized",
        "detail": format!("chain-owner {}", env!("CARGO_PKG_VERSION")),
        "block_number": state.db.next_audit_id()?.saturating_sub(1),
        "version": env!("CARGO_PKG_VERSION"),
        "next_participant_id": snapshot.next_participant_id(),
        "audit_head": audit_head,
        "state_hash": snapshot.hash(),
        "attestation_signer": state.attestation.as_ref().map(|signer| signer.signer_did()),
    })))
}

/// `GET /host-authority` — public HostRef of the chain-owner service Host, when configured.
async fn get_host_authority(State(state): ApiState) -> Result<Json<Value>, ApiError> {
    let authority = state.host_authority.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_AUTHORITY_UNAVAILABLE",
            "chain-owner Host identity is not configured",
        )
    })?;
    Ok(Json(json!({"host_ref": authority.host_ref()})))
}

// ===== chain-owner Service HostBindings =====

const HOST_BINDING_OFFER_MAX_AGE_SECS: u64 = 600;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceHostBindingOfferRequest {
    service_id: String,
    host_id: String,
    initial_host_key_binding_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceHostBindingIssueRequest {
    claims: HostBindingClaims,
    host_acceptance: HostExecutionProof,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParticipantHostBindingOfferRequest {
    participant_id: u32,
    host_id: String,
    initial_host_key_binding_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParticipantHostBindingIssueRequest {
    claims: HostBindingClaims,
    host_acceptance: HostExecutionProof,
}

#[derive(Debug, Serialize)]
struct ChainOwnerHostBindingStatusResponse {
    binding_hash: String,
    state: String,
    valid_until: Option<u64>,
    revoked_at: Option<u64>,
}

struct AttestationHostBindingSigner {
    signer: AttestationSigner,
}

#[async_trait]
impl HostBindingAuthoritySigner for AttestationHostBindingSigner {
    fn issuer_did(&self) -> &str {
        self.signer.signer_did()
    }

    async fn sign_host_binding_claims(&self, claims_input: &[u8]) -> Result<Vec<u8>, DidSdkError> {
        self.signer
            .sign(claims_input)
            .await
            .map_err(|error| DidSdkError::SigningFailed(error.to_string()))
    }
}

fn map_host_binding_error(error: HostBindingError) -> ApiError {
    let (status, code) = match &error {
        HostBindingError::SigningFailed(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "HOST_BINDING_SIGNING_FAILED",
        ),
        _ => (StatusCode::UNPROCESSABLE_ENTITY, "INVALID_HOST_BINDING"),
    };
    ApiError::new(status, code, error.to_string())
}

fn valid_host_binding_hash(value: &str) -> bool {
    value.strip_prefix("blake2b:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn require_host_binding_authority(
    state: &AppState,
) -> Result<(&HostAuthority, &AttestationSigner), ApiError> {
    if !state.config.host_bindings.enabled {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_BINDING_AUTHORITY_DISABLED",
            "HostBinding authority is disabled",
        ));
    }
    let host = state.host_authority.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_AUTHORITY_UNAVAILABLE",
            "chain-owner Host identity is not configured",
        )
    })?;
    let signer = require_attestation(state)?;
    Ok((host, signer))
}

fn active_service<'a>(
    snapshot: &'a ServiceState,
    service_id: &str,
) -> Result<&'a ServiceIdentity, ApiError> {
    let identity = snapshot
        .service_identities
        .get(service_id)
        .ok_or_else(|| ApiError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
    if identity.state != ServiceIdentityState::Active {
        return Err(ApiError::conflict(
            "SERVICE_NOT_ACTIVE",
            "service is not active",
        ));
    }
    Ok(identity)
}

fn active_participant(snapshot: &ServiceState, participant_id: u32) -> Result<(), ApiError> {
    let participant = snapshot.participants.get(&participant_id).ok_or_else(|| {
        ApiError::not_found(
            "PARTICIPANT_NOT_FOUND",
            format!("participant {participant_id} not found"),
        )
    })?;
    if !participant.active {
        return Err(ApiError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    Ok(())
}

fn participant_id_from_subject_id(subject_id: &str) -> Result<u32, ApiError> {
    let participant_id = subject_id.parse::<u32>().map_err(|_| {
        ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "participant HostBinding subject_id must be a decimal participant id",
        )
    })?;
    if participant_id.to_string() != subject_id {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "participant HostBinding subject_id must use canonical decimal form",
        ));
    }
    Ok(participant_id)
}

fn authorize_service_host_binding(
    state: &AppState,
    actor: &Actor,
    snapshot: &ServiceState,
    service_id: &str,
) -> Result<(), ApiError> {
    let identity = active_service(snapshot, service_id)?;
    if !is_root_actor(state, actor)
        && !platform_authority_allowed(snapshot, actor, identity.service_kind, service_id)
    {
        return Err(ApiError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    Ok(())
}

fn authorize_service_host_binding_revoke(
    state: &AppState,
    actor: &Actor,
    snapshot: &ServiceState,
    service_id: &str,
) -> Result<(), ApiError> {
    if is_root_actor(state, actor) {
        return Ok(());
    }
    let Some(identity) = snapshot.service_identities.get(service_id) else {
        return Err(ApiError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    };
    if platform_authority_allowed(snapshot, actor, identity.service_kind, service_id) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ))
    }
}

fn validate_authority_host_binding_claims(
    claims: &HostBindingClaims,
    expected_subject_kind: &str,
    authority_issuer: &str,
    issuer_host: &HostRef,
    now: u64,
) -> Result<(), ApiError> {
    if claims.subject_kind != expected_subject_kind {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            format!(
                "{expected_subject_kind} HostBindings require subject_kind = {expected_subject_kind}"
            ),
        ));
    }
    if claims.issuer != authority_issuer {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "issuer does not match the current chain-owner HostBinding authority",
        ));
    }
    if &claims.issuer_host != issuer_host {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "issuer_host does not match the current chain-owner Host",
        ));
    }
    if claims.binding_state != HostBindingState::Active {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "issued HostBinding must be active",
        ));
    }
    if claims.role.is_some() || claims.scope.is_some() || claims.workspace.is_some() {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            format!(
                "{expected_subject_kind} HostBindings do not carry role/scope/workspace constraints"
            ),
        ));
    }
    if claims.valid_until.is_some() {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            format!("{expected_subject_kind} HostBindings do not carry an expiry in this build"),
        ));
    }
    if claims.valid_from > now
        || now.saturating_sub(claims.valid_from) > HOST_BINDING_OFFER_MAX_AGE_SECS
    {
        return Err(ApiError::unprocessable(
            "HOST_BINDING_OFFER_STALE",
            "HostBinding offer is from the future or older than the offer window",
        ));
    }
    claims.validate().map_err(map_host_binding_error)
}

/// `POST /service-host-bindings/offer` — propose Service HostBinding claims.
async fn offer_service_host_binding(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "offer_service_host_binding",
        &body,
    )
    .await?;
    let request: ServiceHostBindingOfferRequest = parse_body(&body)?;
    let (host, signer) = require_host_binding_authority(&state)?;
    let snapshot = state.snapshot().await;
    authorize_service_host_binding(&state, &actor, &snapshot, &request.service_id)?;
    let claims = HostBindingClaims {
        issuer: signer.signer_did().to_string(),
        subject_kind: "service".into(),
        subject_id: request.service_id,
        host_id: request.host_id,
        role: None,
        scope: None,
        workspace: None,
        valid_from: now_unix().max(1),
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: request.initial_host_key_binding_hash,
        issuer_host: host.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    Ok(Json(json!({"claims": claims})))
}

/// `POST /service-host-bindings` — sign a Service HostBinding after Host acceptance.
async fn issue_service_host_binding(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PrincipalHostBinding>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "issue_service_host_binding",
        &body,
    )
    .await?;
    let request: ServiceHostBindingIssueRequest = parse_body(&body)?;
    let (host, signer) = require_host_binding_authority(&state)?;
    let now = now_unix();
    validate_authority_host_binding_claims(
        &request.claims,
        "service",
        signer.signer_did(),
        &host.host_ref(),
        now,
    )?;
    let service_id = request.claims.subject_id.clone();
    let snapshot = state.snapshot().await;
    authorize_service_host_binding(&state, &actor, &snapshot, &service_id)?;
    drop(snapshot);
    let authority_signer = AttestationHostBindingSigner {
        signer: signer.clone(),
    };
    let binding = issue_principal_host_binding(
        host.context(),
        &authority_signer,
        request.claims,
        request.host_acceptance,
    )
    .await
    .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims)
        .map_err(|error| ApiError::internal(format!("serialize HostBinding claims: {error}")))?;
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_kind": &binding.claims.subject_kind,
        "subject_id": &binding.claims.subject_id,
        "host_id": &binding.claims.host_id,
        "issuer": &binding.claims.issuer,
        "initial_host_key_binding_hash": &binding.claims.initial_host_key_binding_hash,
    });
    let app_state = state.clone();
    let live_actor = actor.clone();
    let binding_for_commit = binding.clone();
    let binding_hash_for_commit = binding_hash.clone();
    let claims_json_for_commit = claims_json.clone();
    let _ = commit_outcome(
        &state,
        &actor,
        "issue_service_host_binding",
        audit_params,
        move |live_state| {
            authorize_service_host_binding(
                &app_state,
                &live_actor,
                live_state,
                &binding_for_commit.claims.subject_id,
            )?;
            if let Some(existing) = live_state.host_bindings.get(&binding_hash_for_commit) {
                if existing.state == "revoked" {
                    return Err(ApiError::conflict(
                        "HOST_BINDING_REVOKED",
                        "revoked HostBinding hash cannot be revived",
                    ));
                }
                if existing.claims_json != claims_json_for_commit {
                    return Err(ApiError::conflict(
                        "HOST_BINDING_HASH_CONFLICT",
                        "binding hash exists with different claims",
                    ));
                }
                return Ok(((), false));
            }
            let now = now_unix();
            live_state.host_bindings.insert(
                binding_hash_for_commit.clone(),
                HostBindingRecord {
                    binding_hash: binding_hash_for_commit,
                    subject_kind: binding_for_commit.claims.subject_kind,
                    subject_id: binding_for_commit.claims.subject_id,
                    host_id: binding_for_commit.claims.host_id,
                    issuer_did: binding_for_commit.claims.issuer,
                    claims_json: claims_json_for_commit,
                    valid_until: binding_for_commit.claims.valid_until,
                    state: "active".into(),
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                },
            );
            Ok(((), true))
        },
    )
    .await?;
    Ok(Json(binding))
}

/// `GET /service-host-bindings|participant-host-bindings/{binding_hash}/status` — public status.
async fn get_host_binding_status(
    State(state): ApiState,
    Path(binding_hash): Path<String>,
) -> Result<Json<ChainOwnerHostBindingStatusResponse>, ApiError> {
    if !valid_host_binding_hash(&binding_hash) {
        return Err(ApiError::invalid(
            "binding hash must be blake2b: followed by 64 lowercase hex characters",
        ));
    }
    let snapshot = state.snapshot().await;
    let record = snapshot
        .host_bindings
        .get(&binding_hash)
        .cloned()
        .ok_or_else(|| ApiError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing"))?;
    let now = now_unix();
    let subject_active = match record.subject_kind.as_str() {
        "service" => snapshot
            .service_identities
            .get(&record.subject_id)
            .is_some_and(|identity| identity.state == ServiceIdentityState::Active),
        "participant" => record
            .subject_id
            .parse::<u32>()
            .ok()
            .and_then(|participant_id| snapshot.participants.get(&participant_id))
            .is_some_and(|participant| participant.active),
        _ => true,
    };
    let status = if record.state == "revoked" || !subject_active {
        "revoked"
    } else if record
        .valid_until
        .is_some_and(|valid_until| valid_until <= now)
    {
        "expired"
    } else {
        "active"
    };
    Ok(Json(ChainOwnerHostBindingStatusResponse {
        binding_hash,
        state: status.to_string(),
        valid_until: record.valid_until,
        revoked_at: record.revoked_at,
    }))
}

/// `POST /service-host-bindings/{binding_hash}/revoke` — authority revocation.
async fn revoke_service_host_binding(
    State(state): ApiState,
    Path(binding_hash): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<ChainOwnerHostBindingStatusResponse>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_service_host_binding",
        &body,
    )
    .await?;
    if !valid_host_binding_hash(&binding_hash) {
        return Err(ApiError::invalid(
            "binding hash must be blake2b: followed by 64 lowercase hex characters",
        ));
    }
    let snapshot = state.snapshot().await;
    let existing = snapshot
        .host_bindings
        .get(&binding_hash)
        .cloned()
        .ok_or_else(|| ApiError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing"))?;
    if existing.subject_kind != "service" {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Service HostBindings can be revoked by this endpoint",
        ));
    }
    authorize_service_host_binding_revoke(&state, &actor, &snapshot, &existing.subject_id)?;
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_id": &existing.subject_id,
        "subject_kind": &existing.subject_kind,
        "host_id": &existing.host_id,
    });
    let app_state = state.clone();
    let live_actor = actor.clone();
    let binding_hash_for_commit = binding_hash.clone();
    let subject_id_for_commit = existing.subject_id;
    let (revoked, _) = commit_outcome(
        &state,
        &actor,
        "revoke_service_host_binding",
        audit_params,
        move |live_state| {
            authorize_service_host_binding_revoke(
                &app_state,
                &live_actor,
                live_state,
                &subject_id_for_commit,
            )?;
            let record = live_state
                .host_bindings
                .get_mut(&binding_hash_for_commit)
                .ok_or_else(|| {
                    ApiError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
                })?;
            if record.subject_kind != "service" {
                return Err(ApiError::unprocessable(
                    "INVALID_HOST_BINDING",
                    "only Service HostBindings can be revoked by this endpoint",
                ));
            }
            if record.state == "revoked" {
                return Ok((record.clone(), false));
            }
            let now = now_unix();
            record.state = "revoked".into();
            record.revoked_at = Some(now);
            record.updated_at = now;
            Ok((record.clone(), true))
        },
    )
    .await?;
    let valid_until = revoked.valid_until;
    Ok(Json(ChainOwnerHostBindingStatusResponse {
        binding_hash,
        state: "revoked".into(),
        valid_until,
        revoked_at: revoked.revoked_at,
    }))
}

/// `POST /participant-host-bindings/offer` — propose Participant HostBinding claims.
async fn offer_participant_host_binding(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "offer_participant_host_binding",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: ParticipantHostBindingOfferRequest = parse_body(&body)?;
    let (host, signer) = require_host_binding_authority(&state)?;
    let snapshot = state.snapshot().await;
    active_participant(&snapshot, request.participant_id)?;
    let claims = HostBindingClaims {
        issuer: signer.signer_did().to_string(),
        subject_kind: "participant".into(),
        subject_id: request.participant_id.to_string(),
        host_id: request.host_id,
        role: None,
        scope: None,
        workspace: None,
        valid_from: now_unix().max(1),
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: request.initial_host_key_binding_hash,
        issuer_host: host.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    Ok(Json(json!({"claims": claims})))
}

/// `POST /participant-host-bindings` — sign a Participant HostBinding after Host acceptance.
async fn issue_participant_host_binding(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PrincipalHostBinding>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "issue_participant_host_binding",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: ParticipantHostBindingIssueRequest = parse_body(&body)?;
    let (host, signer) = require_host_binding_authority(&state)?;
    let now = now_unix();
    validate_authority_host_binding_claims(
        &request.claims,
        "participant",
        signer.signer_did(),
        &host.host_ref(),
        now,
    )?;
    let participant_id = participant_id_from_subject_id(&request.claims.subject_id)?;
    let snapshot = state.snapshot().await;
    active_participant(&snapshot, participant_id)?;
    drop(snapshot);
    let authority_signer = AttestationHostBindingSigner {
        signer: signer.clone(),
    };
    let binding = issue_principal_host_binding(
        host.context(),
        &authority_signer,
        request.claims,
        request.host_acceptance,
    )
    .await
    .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims)
        .map_err(|error| ApiError::internal(format!("serialize HostBinding claims: {error}")))?;
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_kind": &binding.claims.subject_kind,
        "subject_id": &binding.claims.subject_id,
        "host_id": &binding.claims.host_id,
        "issuer": &binding.claims.issuer,
        "initial_host_key_binding_hash": &binding.claims.initial_host_key_binding_hash,
    });
    let app_state = state.clone();
    let live_actor = actor.clone();
    let binding_for_commit = binding.clone();
    let binding_hash_for_commit = binding_hash.clone();
    let claims_json_for_commit = claims_json.clone();
    let _ = commit_outcome(
        &state,
        &actor,
        "issue_participant_host_binding",
        audit_params,
        move |live_state| {
            ensure_root(&app_state, &live_actor)?;
            active_participant(live_state, participant_id)?;
            if let Some(existing) = live_state.host_bindings.get(&binding_hash_for_commit) {
                if existing.state == "revoked" {
                    return Err(ApiError::conflict(
                        "HOST_BINDING_REVOKED",
                        "revoked HostBinding hash cannot be revived",
                    ));
                }
                if existing.claims_json != claims_json_for_commit {
                    return Err(ApiError::conflict(
                        "HOST_BINDING_HASH_CONFLICT",
                        "binding hash exists with different claims",
                    ));
                }
                return Ok(((), false));
            }
            let now = now_unix();
            live_state.host_bindings.insert(
                binding_hash_for_commit.clone(),
                HostBindingRecord {
                    binding_hash: binding_hash_for_commit,
                    subject_kind: binding_for_commit.claims.subject_kind,
                    subject_id: binding_for_commit.claims.subject_id,
                    host_id: binding_for_commit.claims.host_id,
                    issuer_did: binding_for_commit.claims.issuer,
                    claims_json: claims_json_for_commit,
                    valid_until: binding_for_commit.claims.valid_until,
                    state: "active".into(),
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                },
            );
            Ok(((), true))
        },
    )
    .await?;
    Ok(Json(binding))
}

/// `POST /participant-host-bindings/{binding_hash}/revoke` — root-only participant revocation.
async fn revoke_participant_host_binding(
    State(state): ApiState,
    Path(binding_hash): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<ChainOwnerHostBindingStatusResponse>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_participant_host_binding",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    if !valid_host_binding_hash(&binding_hash) {
        return Err(ApiError::invalid(
            "binding hash must be blake2b: followed by 64 lowercase hex characters",
        ));
    }
    let snapshot = state.snapshot().await;
    let existing = snapshot
        .host_bindings
        .get(&binding_hash)
        .cloned()
        .ok_or_else(|| ApiError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing"))?;
    if existing.subject_kind != "participant" {
        return Err(ApiError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Participant HostBindings can be revoked by this endpoint",
        ));
    }
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_id": &existing.subject_id,
        "subject_kind": &existing.subject_kind,
        "host_id": &existing.host_id,
    });
    let app_state = state.clone();
    let live_actor = actor.clone();
    let binding_hash_for_commit = binding_hash.clone();
    let (revoked, _) = commit_outcome(
        &state,
        &actor,
        "revoke_participant_host_binding",
        audit_params,
        move |live_state| {
            ensure_root(&app_state, &live_actor)?;
            let record = live_state
                .host_bindings
                .get_mut(&binding_hash_for_commit)
                .ok_or_else(|| {
                    ApiError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
                })?;
            if record.subject_kind != "participant" {
                return Err(ApiError::unprocessable(
                    "INVALID_HOST_BINDING",
                    "only Participant HostBindings can be revoked by this endpoint",
                ));
            }
            if record.state == "revoked" {
                return Ok((record.clone(), false));
            }
            let now = now_unix();
            record.state = "revoked".into();
            record.revoked_at = Some(now);
            record.updated_at = now;
            Ok((record.clone(), true))
        },
    )
    .await?;
    let valid_until = revoked.valid_until;
    Ok(Json(ChainOwnerHostBindingStatusResponse {
        binding_hash,
        state: "revoked".into(),
        valid_until,
        revoked_at: revoked.revoked_at,
    }))
}

// ===== anchors =====

#[derive(Debug, Deserialize)]
struct CreateAnchorBody {
    anchor_type: AnchorType,
    payload_hash: String,
    valid_until: u64,
    issuer_did: Option<String>,
    #[serde(default)]
    subject: Option<AnchorSubject>,
    #[serde(default)]
    public_payload: Option<Value>,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    issuer_host: Option<HostRef>,
    #[serde(default)]
    issuer_host_proof: Option<HostExecutionProof>,
    #[serde(default)]
    subject_host: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RenewAnchorBody {
    valid_until: Option<u64>,
    new_valid_until: Option<u64>,
}

async fn get_anchor(
    State(state): ApiState,
    Path(anchor_id): Path<String>,
) -> Result<Json<AnchorRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .anchors
        .get(&anchor_id)
        .cloned()
        .map(Json)
        .ok_or_else(|| {
            ApiError::not_found("ANCHOR_NOT_FOUND", format!("anchor {anchor_id} not found"))
        })
}

async fn get_anchor_attested(
    State(state): ApiState,
    Path(anchor_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedAnchor>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let anchor = snapshot.anchors.get(&anchor_id).ok_or_else(|| {
        ApiError::not_found("ANCHOR_NOT_FOUND", format!("anchor not found: {anchor_id}"))
    })?;
    let (anchor_json, proof) =
        attest_record(signer, ANCHOR_ATTESTATION_DOMAIN, &nonce, anchor).await?;
    Ok(Json(AttestedAnchor { anchor_json, proof }))
}

async fn list_anchors(
    State(state): ApiState,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let snapshot = state.snapshot().await;
    let anchor_type = query.get("anchor_type").or_else(|| query.get("type"));
    let submitter_id = query
        .get("submitter_id")
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(|error| ApiError::invalid(format!("submitter_id: {error}")))?;
    let issuer_did = query.get("issuer_did");
    // Public listing is subject-scoped so it cannot be used to enumerate every anchor/subject.
    // Historical/revoked records remain reachable by anchor id, not through this list.
    let subject = query
        .get("subject")
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::invalid("subject is required for anchor listing"))?;
    let now = now_unix();
    let anchors = snapshot
        .anchors
        .values()
        .filter(|anchor| anchor_type.is_none_or(|value| anchor.anchor_type.as_str() == value))
        .filter(|anchor| submitter_id.is_none_or(|value| anchor.submitter_id == value))
        .filter(|anchor| issuer_did.is_none_or(|value| &anchor.issuer_did == value))
        .filter(|anchor| {
            matches!(
                anchor.subject.as_ref(),
                Some(AnchorSubject::Email(email)) if email.eq_ignore_ascii_case(&subject)
            ) || matches!(
                anchor.subject.as_ref(),
                Some(AnchorSubject::Domain(domain)) if domain.eq_ignore_ascii_case(&subject)
            ) || matches!(
                anchor.subject.as_ref(),
                Some(AnchorSubject::Host(host_id)) if host_id.eq_ignore_ascii_case(&subject)
            )
        })
        .filter(|anchor| !anchor.revoked && (anchor.valid_until == 0 || anchor.valid_until > now))
        .map(|anchor| {
            json!({
                "anchor_id": anchor.anchor_id,
                "anchor_type": anchor.anchor_type,
                "issuer_did": anchor.issuer_did,
                "payload_hash": anchor.payload_hash,
                "revoked": anchor.revoked,
                "created_at": anchor.created_at,
                "valid_until": anchor.valid_until,
                "subject": anchor.subject,
                "public_payload": anchor.public_payload,
            })
        })
        .collect();
    Ok(Json(anchors))
}

fn subject_email_domain(subject: &AnchorSubject) -> Option<&str> {
    match subject {
        AnchorSubject::Email(email) => email.rsplit_once('@').map(|(_, domain)| domain),
        AnchorSubject::Domain(_) => None,
        AnchorSubject::Host(_) => None,
    }
}

fn subject_domain(subject: &AnchorSubject) -> Option<&str> {
    match subject {
        AnchorSubject::Email(email) => email.rsplit_once('@').map(|(_, domain)| domain),
        AnchorSubject::Domain(domain) => Some(domain),
        AnchorSubject::Host(_) => None,
    }
}

fn validate_subject(
    participant: &ParticipantRecord,
    anchor_type: &AnchorType,
    subject: Option<&AnchorSubject>,
) -> Result<(), ApiError> {
    let required_kind = match anchor_type {
        AnchorType::EmailBinding => Some("Email"),
        AnchorType::DomainControl => Some("Domain"),
        _ => None,
    };
    let Some(expected) = required_kind else {
        return Ok(());
    };
    let Some(subject) = subject else {
        return Err(ApiError::invalid(format!(
            "subject is required for {anchor_type:?}"
        )));
    };
    match (expected, subject) {
        ("Email", AnchorSubject::Email(_)) | ("Domain", AnchorSubject::Domain(_)) => {}
        _ => {
            return Err(ApiError::invalid(format!(
                "subject kind does not match {anchor_type:?}"
            )));
        }
    }
    let Some(domain) = subject_domain(subject) else {
        return Err(ApiError::invalid("subject has no domain"));
    };
    if domain.is_empty()
        || subject_email_domain(subject).is_some_and(str::is_empty)
        || participant
            .authorized_domains
            .iter()
            .all(|authorized| !authorized.eq_ignore_ascii_case(domain))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "DOMAIN_NOT_AUTHORIZED",
            format!("domain {domain} is not authorized for issuer"),
        )
        .with_details(json!({
            "domain": domain,
            "authorized_domains": participant.authorized_domains,
        })));
    }
    Ok(())
}

fn requires_service_id(anchor_type: &AnchorType) -> bool {
    matches!(
        anchor_type,
        AnchorType::EmailBinding | AnchorType::DomainControl
    )
}

fn ensure_anchor_type_issuable(anchor_type: &AnchorType) -> Result<(), ApiError> {
    if anchor_type.profile_class() == AnchorProfileClass::Removed {
        return Err(ApiError::unprocessable(
            "ANCHOR_TYPE_UNSUPPORTED",
            format!(
                "anchor type {} is retired and cannot be issued",
                anchor_type.as_str()
            ),
        ));
    }
    Ok(())
}

/// Active EmailBinding anchors for one canonical email must all be owned by the
/// same logical service.
///
/// The check is performed inside the state commit lock so two services cannot
/// race an address onto the chain. Revoked and expired anchors never block a
/// new owner; `renew_anchor` runs the same check so an expired old anchor cannot
/// be revived under a different service after a new owner has been established.
fn ensure_unique_address_owner(
    anchors: &BTreeMap<String, AnchorRecord>,
    anchor_type: &AnchorType,
    subject: Option<&AnchorSubject>,
    requested_service_id: Option<&str>,
    exclude_anchor_id: Option<&str>,
    now: u64,
) -> Result<(), ApiError> {
    if !matches!(anchor_type, AnchorType::EmailBinding) {
        return Ok(());
    }
    let Some(AnchorSubject::Email(email)) = subject else {
        return Ok(());
    };
    let email = email.trim().to_ascii_lowercase();
    if email.is_empty() {
        return Ok(());
    }
    for existing in anchors.values() {
        if exclude_anchor_id == Some(existing.anchor_id.as_str()) {
            continue;
        }
        if !matches!(existing.anchor_type, AnchorType::EmailBinding) {
            continue;
        }
        if existing.revoked || (existing.valid_until != 0 && existing.valid_until <= now) {
            continue;
        }
        let Some(AnchorSubject::Email(existing_email)) = existing.subject.as_ref() else {
            continue;
        };
        if existing_email.trim().to_ascii_lowercase() != email {
            continue;
        }
        if existing.service_id.as_deref() != requested_service_id {
            return Err(ApiError::conflict(
                "ADDRESS_ISSUER_CONFLICT",
                format!(
                    "address {email} already has an active fact anchor owned by another service"
                ),
            )
            .with_details(json!({
                "anchor_type": anchor_type,
                "subject": {"kind": "Email", "value": email},
                "existing_anchor_id": &existing.anchor_id,
                "existing_service_id": &existing.service_id,
                "requested_service_id": requested_service_id,
            })));
        }
    }
    Ok(())
}

async fn create_anchor(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "create_anchor",
        &body,
    )
    .await?;
    ensure_issuer(&actor)?;
    let request: CreateAnchorBody = parse_body(&body)?;
    ensure_anchor_type_issuable(&request.anchor_type)?;
    if request.anchor_type == AnchorType::HostIdentityAnchor {
        return Err(ApiError::invalid(
            "HostIdentityAnchor must use the dedicated Host identity registration endpoint",
        ));
    }
    if let Some(issuer_did) = request.issuer_did.as_deref()
        && issuer_did != actor.did()
    {
        return Err(ApiError::forbidden(
            "issuer_did must equal the signer controller_did; use /delegated-anchors",
        ));
    }
    if request.payload_hash.trim().is_empty() {
        return Err(ApiError::invalid("payload_hash must not be empty"));
    }
    if let Some(key) = request.idempotency_key.as_deref() {
        validate_idempotency_key(key)?;
    }
    if requires_service_id(&request.anchor_type)
        && request
            .service_id
            .as_deref()
            .is_none_or(|service_id| service_id.trim().is_empty())
    {
        return Err(ApiError::invalid(format!(
            "service_id is required for {:?}",
            request.anchor_type
        )));
    }
    let actor_clone = actor.clone();
    let actor_id = actor.id();
    let actor_did = actor.did().to_string();
    let anchor_type = request.anchor_type.clone();
    let event_anchor_type = anchor_type.clone();
    let payload_hash = request.payload_hash.clone();
    let valid_until = request.valid_until;
    let subject = request.subject.clone();
    let public_payload = request.public_payload.clone();
    let service_id = request.service_id.clone();
    let event_service_id = service_id.clone();
    let idempotency_key = request.idempotency_key.clone();
    let profile = request.profile.clone();
    let issuer_host = request.issuer_host.clone();
    let issuer_host_proof = request.issuer_host_proof.clone();
    let subject_host = request.subject_host.clone();
    let fingerprint = anchor_create_fingerprint(
        &actor_did,
        &anchor_type,
        &payload_hash,
        valid_until,
        subject.as_ref(),
        public_payload.as_ref(),
        service_id.as_deref(),
        profile.as_deref(),
        issuer_host.as_ref(),
        issuer_host_proof.as_ref(),
        subject_host.as_deref(),
    )?;
    let audit_params = json!({
        "anchor_type": &anchor_type,
        "payload_hash": &payload_hash,
        "valid_until": valid_until,
        "subject": &subject,
        "public_payload": &public_payload,
        "service_id": &service_id,
        "issuer_did": &actor_did,
        "idempotency_key": &idempotency_key,
        "profile": &profile,
        "issuer_host": &issuer_host,
        "issuer_host_proof": &issuer_host_proof,
        "subject_host": &subject_host
    });
    let (anchor_id, created) = commit_outcome(
        &state,
        &actor,
        "create_anchor",
        audit_params,
        move |state| {
            let live_actor = state
                .participants
                .get(&actor_id)
                .cloned()
                .ok_or_else(|| ApiError::unauthorized("signer participant no longer exists"))?;
            if !live_actor.active {
                return Err(ApiError::conflict(
                    "PARTICIPANT_INACTIVE",
                    "participant is inactive",
                ));
            }
            if !matches!(
                live_actor.chain_role,
                ChainRole::Issuer | ChainRole::ChainOwner
            ) {
                return Err(ApiError::forbidden("participant cannot create anchors"));
            }
            if live_actor.operator != actor_clone.operator()
                || live_actor.controller_did != actor_clone.did()
            {
                return Err(ApiError::unauthorized(
                    "participant identity changed; retry the signed request",
                ));
            }
            if let Some(key) = idempotency_key.as_deref()
                && let Some(record) = state
                    .anchor_idempotency
                    .get(&actor_id)
                    .and_then(|records| records.get(key))
            {
                if record.request_fingerprint == fingerprint {
                    return Ok((record.anchor_id.clone(), false));
                }
                return Err(ApiError::conflict(
                    "IDEMPOTENCY_KEY_CONFLICT",
                    "idempotency_key was already used for a different anchor request",
                ));
            }
            validate_subject(&live_actor, &anchor_type, subject.as_ref())?;
            if let Some(service_id) = service_id.as_deref() {
                let identity = state.service_identities.get(service_id).ok_or_else(|| {
                    ApiError::forbidden(format!("service {service_id} is not registered"))
                })?;
                if identity.state != ServiceIdentityState::Active {
                    return Err(ApiError::forbidden(format!(
                        "service {service_id} is not active"
                    )));
                }
                if !identity
                    .active_role_bindings(now_unix())
                    .iter()
                    .any(|binding| binding.role == ServiceRole::Issuer && binding.scope.is_some())
                {
                    return Err(ApiError::forbidden(format!(
                        "service {service_id} has no active issuer role binding"
                    )));
                }
            }
            if !state.anchor_types.contains(&anchor_type) {
                return Err(ApiError::conflict(
                    "ANCHOR_TYPE_NOT_REGISTERED",
                    format!("anchor type not registered: {anchor_type:?}"),
                )
                .with_details(json!({"anchor_type": &anchor_type})));
            }
            let now = now_unix();
            ensure_unique_address_owner(
                &state.anchors,
                &anchor_type,
                subject.as_ref(),
                service_id.as_deref(),
                None,
                now,
            )?;
            state.next_anchor_seq = state.next_anchor_seq.saturating_add(1);
            let anchor_id = format!("0x{:064x}", state.next_anchor_seq);
            let record = AnchorRecord {
                anchor_id: anchor_id.clone(),
                anchor_type,
                submitter_id: actor_id,
                issuer_did: live_actor.controller_did.clone(),
                delegated_by_did: None,
                payload_hash,
                revoked: false,
                created_at: now,
                valid_until,
                subject: subject.clone(),
                public_payload: public_payload.clone(),
                service_id: service_id.clone(),
                profile,
                issuer_host,
                issuer_host_proof,
                subject_host,
            };
            state.anchors.insert(anchor_id.clone(), record);
            if let Some(key) = idempotency_key {
                state
                    .anchor_idempotency
                    .entry(actor_id)
                    .or_default()
                    .insert(
                        key,
                        AnchorIdempotencyRecord {
                            anchor_id: anchor_id.clone(),
                            request_fingerprint: fingerprint,
                        },
                    );
            }
            Ok((anchor_id, true))
        },
    )
    .await?;
    if created {
        state.emit(event(
            "AnchorCreated",
            Some(anchor_id.clone()),
            Some(actor.id()),
            json!({"anchor_type": event_anchor_type, "service_id": event_service_id}),
        ));
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(json!({ "anchor_id": anchor_id }))))
}

/// Self-issue the chain-owner's own Service HostBinding + initial HostIdentityAnchor.
///
/// The chain-owner process exclusively owns its `[host]` home (the did-sdk Host main lock), so
/// its own Host proof can only be produced here. Runs after the process Host is loaded and before
/// serving; idempotent through the current HostIdentityAnchor.
pub async fn ensure_own_service_host(state: &Arc<AppState>) -> Result<(), ApiError> {
    if !state.config.host_bindings.enabled {
        return Ok(());
    }
    let own_service_id = state.config.host_bindings.own_service_id.trim().to_string();
    if own_service_id.is_empty() {
        return Ok(());
    }
    let (host, signer) = require_host_binding_authority(state)?;
    let snapshot = state.snapshot().await;
    let root = snapshot
        .participants
        .values()
        .find(|participant| {
            participant.active
                && participant.chain_role == ChainRole::ChainOwner
                && participant.operator == state.config.service.root_controller
        })
        .cloned()
        .ok_or_else(|| ApiError::config("chain-owner root participant is missing"))?;
    let actor = Actor { participant: root };

    if !snapshot.service_identities.contains_key(&own_service_id) {
        let service_id = own_service_id.clone();
        commit(
            state,
            &actor,
            "register_service",
            json!({"service_id": &service_id, "service_kind": "chain_owner"}),
            move |live| {
                if live.service_identities.contains_key(&service_id) {
                    return Ok(());
                }
                live.service_identities.insert(
                    service_id.clone(),
                    ServiceIdentity {
                        service_id: service_id.clone(),
                        service_name: Some("chain-owner".into()),
                        service_kind: ServiceKind::ChainOwner,
                        role_bindings: Vec::new(),
                        state: ServiceIdentityState::Active,
                    },
                );
                Ok(())
            },
        )
        .await?;
    }

    let hkb = host.context().current_host_key_binding();
    let host_id = hkb.host_id.clone();
    let snapshot = state.snapshot().await;
    if current_host_anchor(&snapshot, &host_id)
        .map_err(ApiError::internal)?
        .is_some()
    {
        return Ok(());
    }
    let claims = HostBindingClaims {
        issuer: signer.signer_did().to_string(),
        subject_kind: "service".into(),
        subject_id: own_service_id.clone(),
        host_id: host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: now_unix().max(1),
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: hkb.binding_hash(),
        issuer_host: host.host_ref(),
    };
    claims.validate().map_err(map_host_binding_error)?;
    let acceptance =
        accept_principal_host_binding(host.context(), &claims).map_err(map_host_binding_error)?;
    let authority_signer = AttestationHostBindingSigner {
        signer: signer.clone(),
    };
    let binding =
        issue_principal_host_binding(host.context(), &authority_signer, claims, acceptance)
            .await
            .map_err(map_host_binding_error)?;
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims)
        .map_err(|error| ApiError::internal(format!("serialize HostBinding claims: {error}")))?;
    let anchor = host
        .context()
        .sign_initial_host_identity_anchor(vec![binding.clone()])
        .map_err(map_host_identity_anchor_error)?;
    let now = now_unix();
    let mut authority = HostAuthorityIssuers::from_state(&snapshot, now);
    authority.allow_service_authority(signer.signer_did());
    let authority = ChainOwnerHostBindingAuthority::new(authority);
    anchor
        .verify_initial(&authority)
        .await
        .map_err(map_host_identity_anchor_error)?;
    let payload_hash = anchor
        .claim
        .claim_hash()
        .map_err(map_host_identity_anchor_error)?;
    let public_payload = serde_json::to_value(&anchor)
        .map_err(|error| ApiError::internal(format!("serialize HostIdentityAnchor: {error}")))?;
    let valid_until = anchor.claim.host_key_binding.valid_until.unwrap_or(0);
    let actor_id = actor.id();
    let service_id_for_commit = own_service_id;
    commit(
        state,
        &actor,
        "ensure_own_service_host",
        json!({
            "service_id": &service_id_for_commit,
            "host_id": &host_id,
            "binding_hash": &binding_hash,
        }),
        move |live| {
            if !live
                .service_identities
                .get(&service_id_for_commit)
                .is_some_and(|identity| identity.state == ServiceIdentityState::Active)
            {
                return Err(ApiError::conflict(
                    "SERVICE_NOT_ACTIVE",
                    "chain-owner own service is not active",
                ));
            }
            if current_host_anchor(live, &host_id)
                .map_err(ApiError::internal)?
                .is_some()
            {
                return Ok(());
            }
            live.host_bindings.insert(
                binding_hash.clone(),
                HostBindingRecord {
                    binding_hash: binding_hash.clone(),
                    subject_kind: "service".into(),
                    subject_id: service_id_for_commit.clone(),
                    host_id: host_id.clone(),
                    issuer_did: binding.claims.issuer.clone(),
                    claims_json: claims_json.clone(),
                    valid_until: binding.claims.valid_until,
                    state: "active".into(),
                    created_at: now,
                    updated_at: now,
                    revoked_at: None,
                },
            );
            live.next_anchor_seq = live.next_anchor_seq.saturating_add(1);
            let anchor_id = format!("0x{:064x}", live.next_anchor_seq);
            live.anchors.insert(
                anchor_id,
                AnchorRecord {
                    anchor_id: format!("0x{:064x}", live.next_anchor_seq),
                    anchor_type: AnchorType::HostIdentityAnchor,
                    submitter_id: actor_id,
                    issuer_did: host_id.clone(),
                    delegated_by_did: None,
                    payload_hash: payload_hash.clone(),
                    revoked: false,
                    created_at: now,
                    valid_until,
                    subject: Some(AnchorSubject::Host(host_id.clone())),
                    public_payload: Some(public_payload.clone()),
                    service_id: None,
                    profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
                    issuer_host: None,
                    issuer_host_proof: None,
                    subject_host: None,
                },
            );
            Ok(())
        },
    )
    .await?;
    Ok(())
}

fn map_host_identity_anchor_error(error: HostIdentityAnchorError) -> ApiError {
    ApiError::unprocessable("INVALID_HOST_IDENTITY_ANCHOR", error.to_string())
}

/// Derive did:key HostBinding authorities from active ServiceID issuer role bindings.
///
/// The did:web document is resolved through the same hardened resolver used for registration.
/// Missing documents/methods contribute no authority (fail closed).
async fn service_issuer_authorities(
    state: &AppState,
    snapshot: &ServiceState,
    now: u64,
) -> Vec<(ServiceKind, String)> {
    let mut authorities = Vec::new();
    for identity in snapshot.service_identities.values() {
        if identity.state != ServiceIdentityState::Active {
            continue;
        }
        let active: Vec<_> = identity
            .role_bindings
            .iter()
            .filter(|binding| binding.role == ServiceRole::Issuer && binding.is_active_at(now))
            .collect();
        if active.is_empty() {
            continue;
        }
        let Ok(document) = state
            .controller_resolver
            .resolve_document(&identity.service_id)
            .await
        else {
            continue;
        };
        if document.id != identity.service_id {
            continue;
        }
        for binding in active {
            let Some(method) = document.verification_methods.iter().find(|method| {
                method.id == binding.verification_method
                    && method.controller == identity.service_id
                    && document
                        .assertion_method
                        .contains(&binding.verification_method)
            }) else {
                continue;
            };
            if method.public_key_bytes.len() != 32 {
                continue;
            }
            let mut public = [0u8; 32];
            public.copy_from_slice(&method.public_key_bytes);
            authorities.push((identity.service_kind, encode_did_key(&public)));
        }
    }
    authorities
}

async fn register_host_identity_anchor(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_host_identity_anchor",
        &body,
    )
    .await?;
    ensure_issuer(&actor)?;
    let request_nonce = headers
        .get(chain_sdk::request_auth::HEADER_NONCE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| ApiError::unauthorized("request nonce is missing"))?;
    let signer = require_attestation(&state)?.clone();
    let service_host_binding_authority = state
        .config
        .host_bindings
        .enabled
        .then(|| signer.signer_did().to_string());
    let anchor: HostIdentityAnchor = parse_body(&body)?;
    let now = now_unix();
    let host_id = anchor.claim.host_key_binding.host_id.clone();
    let snapshot = state.snapshot().await;
    let current = current_host_anchor(&snapshot, &host_id).map_err(ApiError::internal)?;
    let mut authority = HostAuthorityIssuers::from_state(&snapshot, now);
    if let Some(issuer) = service_host_binding_authority.as_deref() {
        authority.allow_service_authority(issuer);
    }
    let issuer_authorities = service_issuer_authorities(&state, &snapshot, now).await;
    for (service_kind, issuer_did) in &issuer_authorities {
        authority.allow_issuer_did_key(*service_kind, issuer_did.clone());
    }
    let authority = ChainOwnerHostBindingAuthority::new(authority);
    if current.is_some() {
        return Err(ApiError::conflict(
            "HOST_IDENTITY_ALREADY_REGISTERED",
            "HostID already has a HostIdentityAnchor; v8 HostID is its key and cannot rotate",
        ));
    }
    anchor
        .verify_initial(&authority)
        .await
        .map_err(map_host_identity_anchor_error)?;
    for binding in &anchor.claim.initial_authority_host_bindings {
        if !binding.claims.is_active_at(now) {
            return Err(ApiError::unprocessable(
                "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                "initial authority HostBinding is not active at the request time",
            ));
        }
    }
    if !anchor.claim.host_key_binding.is_valid_at(now) {
        return Err(ApiError::unprocessable(
            "HOST_IDENTITY_KEY_NOT_ACTIVE",
            "HostKeyBinding is not active at the request time",
        ));
    }
    let payload_hash = anchor
        .claim
        .claim_hash()
        .map_err(map_host_identity_anchor_error)?;
    let public_payload = serde_json::to_value(&anchor)
        .map_err(|error| ApiError::internal(format!("serialize HostIdentityAnchor: {error}")))?;
    let valid_until = anchor.claim.host_key_binding.valid_until.unwrap_or(0);
    let host_key_binding_hash = anchor.claim.host_key_binding.binding_hash();
    let anchor_for_commit = anchor.clone();
    let host_id_for_commit = host_id.clone();
    let actor_clone = actor.clone();
    let actor_id = actor.id();
    let audit_params = json!({
        "anchor_type": &AnchorType::HostIdentityAnchor,
        "host_id": &host_id,
        "host_key_binding_hash": &host_key_binding_hash,
        "payload_hash": &payload_hash,
    });
    let anchor_id = commit(
        &state,
        &actor,
        "register_host_identity_anchor",
        audit_params,
        move |live_state| {
            let live_actor = live_state
                .participants
                .get(&actor_id)
                .cloned()
                .ok_or_else(|| ApiError::unauthorized("signer participant no longer exists"))?;
            if !live_actor.active {
                return Err(ApiError::conflict(
                    "PARTICIPANT_INACTIVE",
                    "participant is inactive",
                ));
            }
            if !matches!(
                live_actor.chain_role,
                ChainRole::Issuer | ChainRole::ChainOwner
            ) {
                return Err(ApiError::forbidden(
                    "participant cannot register HostIdentityAnchor",
                ));
            }
            if live_actor.operator != actor_clone.operator()
                || live_actor.controller_did != actor_clone.did()
            {
                return Err(ApiError::unauthorized(
                    "participant identity changed; retry the signed request",
                ));
            }
            if !live_state
                .anchor_types
                .contains(&AnchorType::HostIdentityAnchor)
            {
                return Err(ApiError::conflict(
                    "ANCHOR_TYPE_NOT_REGISTERED",
                    "anchor type not registered: HostIdentityAnchor",
                )
                .with_details(json!({"anchor_type": &AnchorType::HostIdentityAnchor})));
            }
            if current_host_anchor(live_state, &host_id_for_commit)
                .map_err(ApiError::internal)?
                .is_some()
            {
                return Err(ApiError::conflict(
                    "HOST_IDENTITY_ALREADY_REGISTERED",
                    "HostID already has a HostIdentityAnchor; v8 HostID is its key and cannot rotate",
                ));
            }
            let live_now = now_unix();
            {
                let mut live_authority = HostAuthorityIssuers::from_state(live_state, live_now);
                if let Some(issuer) = service_host_binding_authority.as_deref() {
                    live_authority.allow_service_authority(issuer);
                }
                for (service_kind, issuer_did) in &issuer_authorities {
                    live_authority.allow_issuer_did_key(*service_kind, issuer_did.clone());
                }
                for binding in &anchor_for_commit.claim.initial_authority_host_bindings {
                    if !live_authority.allows_binding(binding) {
                        return Err(ApiError::conflict(
                            "HOST_IDENTITY_AUTHORITY_CHANGED",
                            "initial HostBinding authority is no longer active",
                        ));
                    }
                    if let Some(issuer) = service_host_binding_authority.as_deref()
                        && matches!(
                            binding.claims.subject_kind.as_str(),
                            "service" | "participant"
                        )
                        && binding.claims.issuer == issuer
                    {
                        let binding_hash =
                            binding.binding_hash().map_err(map_host_binding_error)?;
                        let record = live_state
                            .host_bindings
                            .get(&binding_hash)
                            .cloned()
                            .ok_or_else(|| {
                                ApiError::unprocessable(
                                    "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                                    "chain-owner issued Service HostBinding record is missing",
                                )
                            })?;
                        let expired = record
                            .valid_until
                            .is_some_and(|valid_until| valid_until <= live_now);
                        if record.state != "active" || expired {
                            return Err(ApiError::unprocessable(
                                "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                                "chain-owner issued HostBinding authority record is not active",
                            ));
                        }
                    }
                    if !binding.claims.is_active_at(live_now) {
                        return Err(ApiError::unprocessable(
                            "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                            "initial authority HostBinding is not active",
                        ));
                    }
                }
            }
            if !anchor_for_commit
                .claim
                .host_key_binding
                .is_valid_at(live_now)
            {
                return Err(ApiError::unprocessable(
                    "HOST_IDENTITY_KEY_NOT_ACTIVE",
                    "HostKeyBinding is not active",
                ));
            }
            live_state.next_anchor_seq = live_state.next_anchor_seq.saturating_add(1);
            let anchor_id = format!("0x{:064x}", live_state.next_anchor_seq);
            let record = AnchorRecord {
                anchor_id: anchor_id.clone(),
                anchor_type: AnchorType::HostIdentityAnchor,
                submitter_id: actor_id,
                issuer_did: host_id_for_commit.clone(),
                delegated_by_did: None,
                payload_hash: payload_hash.clone(),
                revoked: false,
                created_at: live_now,
                valid_until,
                subject: Some(AnchorSubject::Host(host_id_for_commit.clone())),
                public_payload: Some(public_payload.clone()),
                service_id: None,
                profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            };
            live_state.anchors.insert(anchor_id.clone(), record);
            Ok(anchor_id)
        },
    )
    .await?;
    state.emit(event(
        "AnchorCreated",
        Some(anchor_id.clone()),
        Some(actor.id()),
        json!({
            "anchor_type": AnchorType::HostIdentityAnchor,
            "host_id": host_id,
        }),
    ));
    let record = state
        .state
        .read()
        .await
        .anchors
        .get(&anchor_id)
        .cloned()
        .ok_or_else(|| ApiError::internal("created HostIdentityAnchor record is missing"))?;
    let (anchor_json, proof) =
        attest_record(&signer, ANCHOR_ATTESTATION_DOMAIN, &request_nonce, &record).await?;
    let attested = AttestedAnchor { anchor_json, proof };
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "anchor_id": anchor_id,
            "attested_anchor": attested,
        })),
    ))
}

/// `GET /participants/{participant_id}/active-host-binding` — public claims of the participant's
/// active Participant PrincipalHostBinding, used by authority/profile verifiers that need the
/// verified HostBinding claims (for example did-sdk AuthorityDelegation currentness).
async fn get_active_participant_host_binding(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
) -> Result<Json<Value>, ApiError> {
    let snapshot = state.snapshot().await;
    let now = now_unix();
    let claims = active_participant_host_binding_claims(&snapshot, participant_id, now)
        .ok_or_else(|| {
            ApiError::not_found(
                "PARTICIPANT_HOST_BINDING_NOT_FOUND",
                "participant has no active PrincipalHostBinding",
            )
        })?;
    Ok(Json(json!({"claims": claims})))
}

async fn get_host_identity_status(
    State(state): ApiState,
    Path(host_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedHostIdentityStatus>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let current = {
        let snapshot = state.state.read().await;
        current_host_anchor(&snapshot, &host_id).map_err(ApiError::internal)?
    };
    let Some(current) = current else {
        return Err(ApiError::not_found(
            "HOST_IDENTITY_NOT_FOUND",
            format!("no HostIdentityAnchor for {host_id}"),
        ));
    };
    let now = now_unix();
    let status = currentness_status(&current, now).map_err(ApiError::internal)?;
    let status_json = serde_json::to_string(&status)
        .map_err(|error| ApiError::internal(format!("serialize HostIdentityStatus: {error}")))?;
    let message = host_identity_status_v1(&nonce, now, &status_json);
    let signature = signer.sign(&message).await?;
    let proof = HostIdentityStatusProof {
        version: 1,
        nonce,
        attested_at: now,
        signer: signer.signer_did().to_string(),
        signature: hex::encode(signature),
    };
    Ok(Json(AttestedHostIdentityStatus { status_json, proof }))
}

async fn revoke_anchor(
    State(state): ApiState,
    Path(anchor_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_anchor",
        &body,
    )
    .await?;
    ensure_issuer(&actor)?;
    let actor_id = actor.id();
    let is_root = actor.role() == ChainRole::ChainOwner;
    commit(
        &state,
        &actor,
        "revoke_anchor",
        json!({"anchor_id": anchor_id}),
        {
            let anchor_id = anchor_id.clone();
            move |state| {
                let anchor = state.anchors.get_mut(&anchor_id).ok_or_else(|| {
                    ApiError::not_found("ANCHOR_NOT_FOUND", format!("anchor {anchor_id} not found"))
                })?;
                if anchor.revoked {
                    return Err(ApiError::conflict(
                        "ANCHOR_REVOKED",
                        format!("anchor {anchor_id} already revoked"),
                    ));
                }
                if anchor.submitter_id != actor_id && !is_root {
                    return Err(ApiError::forbidden(
                        "only submitter or ChainOwner can revoke",
                    ));
                }
                anchor.revoked = true;
                Ok(())
            }
        },
    )
    .await?;
    state.emit(event(
        "AnchorRevoked",
        Some(anchor_id),
        Some(actor_id),
        json!({}),
    ));
    Ok(StatusCode::OK)
}

async fn renew_anchor(
    State(state): ApiState,
    Path(anchor_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "renew_anchor",
        &body,
    )
    .await?;
    ensure_issuer(&actor)?;
    let actor_id = actor.id();
    let is_root = actor.role() == ChainRole::ChainOwner;
    let request: RenewAnchorBody = parse_body(&body)?;
    let valid_until = request
        .new_valid_until
        .or(request.valid_until)
        .ok_or_else(|| ApiError::invalid("valid_until or new_valid_until is required"))?;
    commit(
        &state,
        &actor,
        "renew_anchor",
        json!({"anchor_id": anchor_id, "valid_until": valid_until}),
        {
            let anchor_id = anchor_id.clone();
            move |state| {
                let anchor = state.anchors.get(&anchor_id).ok_or_else(|| {
                    ApiError::not_found("ANCHOR_NOT_FOUND", format!("anchor {anchor_id} not found"))
                })?;
                if anchor.revoked {
                    return Err(ApiError::conflict("ANCHOR_REVOKED", "anchor is revoked"));
                }
                ensure_anchor_type_issuable(&anchor.anchor_type)?;
                if anchor.valid_until == 0 {
                    return Err(ApiError::conflict(
                        "ANCHOR_PERMANENT",
                        "anchor is permanent",
                    ));
                }
                if anchor.submitter_id != actor_id && !is_root {
                    return Err(ApiError::forbidden(
                        "only submitter or ChainOwner can renew",
                    ));
                }
                if valid_until == 0 {
                    return Err(ApiError::invalid("new valid_until must be > 0"));
                }
                ensure_unique_address_owner(
                    &state.anchors,
                    &anchor.anchor_type,
                    anchor.subject.as_ref(),
                    anchor.service_id.as_deref(),
                    Some(&anchor_id),
                    now_unix(),
                )?;
                let Some(anchor) = state.anchors.get_mut(&anchor_id) else {
                    return Err(ApiError::not_found(
                        "ANCHOR_NOT_FOUND",
                        format!("anchor {anchor_id} not found"),
                    ));
                };
                anchor.valid_until = valid_until;
                Ok(())
            }
        },
    )
    .await?;
    state.emit(event(
        "AnchorRenewed",
        Some(anchor_id),
        Some(actor_id),
        json!({"valid_until": valid_until}),
    ));
    Ok(StatusCode::OK)
}

// ===== participants =====

async fn list_participants(State(state): ApiState) -> Json<Vec<ParticipantRecord>> {
    let snapshot = state.snapshot().await;
    Json(snapshot.participants.values().cloned().collect())
}

async fn get_participant(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
) -> Result<Json<ParticipantRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .participants
        .get(&participant_id)
        .cloned()
        .map(Json)
        .ok_or_else(|| {
            ApiError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {participant_id} not found"),
            )
        })
}

async fn get_participant_by_did(
    State(state): ApiState,
    Path(did): Path<String>,
) -> Result<Json<ParticipantRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    let id = snapshot
        .did_participant
        .get(&did)
        .copied()
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "DID not bound"))?;
    snapshot
        .participants
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "participant missing"))
}

async fn get_participant_attested(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedParticipant>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let participant = snapshot.participants.get(&participant_id).ok_or_else(|| {
        ApiError::not_found(
            "PARTICIPANT_NOT_FOUND",
            format!("participant {participant_id} not found"),
        )
    })?;
    let (participant_json, proof) =
        attest_record(signer, PARTICIPANT_ATTESTATION_DOMAIN, &nonce, participant).await?;
    Ok(Json(AttestedParticipant {
        participant_json,
        proof,
    }))
}

async fn get_participant_by_did_attested(
    State(state): ApiState,
    Path(did): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedParticipant>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let participant_id = snapshot
        .did_participant
        .get(&did)
        .copied()
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "DID not bound"))?;
    let participant = snapshot
        .participants
        .get(&participant_id)
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "participant missing"))?;
    let (participant_json, proof) =
        attest_record(signer, PARTICIPANT_ATTESTATION_DOMAIN, &nonce, participant).await?;
    Ok(Json(AttestedParticipant {
        participant_json,
        proof,
    }))
}

async fn get_participant_by_operator(
    State(state): ApiState,
    Path(operator): Path<String>,
) -> Result<Json<ParticipantRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    let id = snapshot
        .account_participant
        .get(&operator)
        .copied()
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "operator not bound"))?;
    snapshot
        .participants
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or_else(|| ApiError::not_found("PARTICIPANT_NOT_FOUND", "participant missing"))
}

async fn next_participant_id(State(state): ApiState) -> Json<NextParticipantIdResponse> {
    let snapshot = state.snapshot().await;
    Json(NextParticipantIdResponse {
        participant_id: snapshot.next_participant_id(),
    })
}

async fn register_participant(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_participant",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: RegisterParticipantBody = parse_body(&body)?;
    let signature = decode_signature_hex(&request.did_signature)?;
    let expected = state.snapshot().await.next_participant_id();
    let fields = RegistrationFields {
        participant_id: expected,
        controller_did: request.controller_did.clone(),
        operator: request.operator.clone(),
        chain_role: request.chain_role,
        business_types: request.business_types.clone(),
        authorized_domains: request.authorized_domains.clone(),
    };
    let proof =
        verify_registration_proof(&signature, &fields, now_unix(), DEFAULT_MAX_CLOCK_SKEW_SECS)?;
    verify_controller_did_binding(&state, &fields.controller_did, proof.signer_did.as_deref())
        .await?;
    let consumed_proof = proof_fingerprint(&signature);
    let record = build_participant_record(&fields)?;
    let id = commit_with_optional_proof(
        &state,
        &actor,
        "register_participant",
        json!({
            "participant_id": expected,
            "controller_did": fields.controller_did,
            "operator": fields.operator,
            "chain_role": fields.chain_role
        }),
        Some(&consumed_proof),
        move |state| {
            if state.next_participant_id != expected {
                return Err(ApiError::conflict(
                    "PARTICIPANT_ID_MISMATCH",
                    format!(
                        "expected participant {expected}, next is {}",
                        state.next_participant_id
                    ),
                ));
            }
            if state.did_participant.contains_key(&record.controller_did) {
                return Err(ApiError::conflict(
                    "DID_ALREADY_BOUND",
                    "controller_did already bound",
                ));
            }
            if state.account_participant.contains_key(&record.operator) {
                return Err(ApiError::conflict(
                    "OPERATOR_ALREADY_BOUND",
                    "operator already bound",
                ));
            }
            state
                .did_participant
                .insert(record.controller_did.clone(), record.participant_id);
            state
                .account_participant
                .insert(record.operator.clone(), record.participant_id);
            state.participants.insert(record.participant_id, record);
            state.next_participant_id = state.next_participant_id.saturating_add(1);
            Ok(expected)
        },
    )
    .await?;
    state.emit(event(
        "ParticipantRegistered",
        None,
        Some(id),
        json!({"controller_did": request.controller_did, "operator": request.operator, "chain_role": request.chain_role}),
    ));
    Ok((
        StatusCode::CREATED,
        Json(ParticipantIdResponse { participant_id: id }),
    ))
}

async fn deactivate_participant(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "deactivate_participant",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    if participant_id == actor.id() {
        return Err(ApiError::invalid("cannot deactivate the root chain owner"));
    }
    commit(
        &state,
        &actor,
        "deactivate_participant",
        json!({"participant_id": participant_id}),
        move |state| {
            let record = state.participants.get_mut(&participant_id).ok_or_else(|| {
                ApiError::not_found(
                    "PARTICIPANT_NOT_FOUND",
                    format!("participant {participant_id} not found"),
                )
            })?;
            record.active = false;
            let now = now_unix();
            let subject_id = participant_id.to_string();
            for binding in state.host_bindings.values_mut() {
                if binding.subject_kind == "participant"
                    && binding.subject_id == subject_id
                    && binding.state != "revoked"
                {
                    binding.state = "revoked".into();
                    binding.revoked_at = Some(now);
                    binding.updated_at = now;
                }
            }
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "ParticipantDeactivated",
        None,
        Some(participant_id),
        json!({}),
    ));
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
struct DomainsBody {
    domains: Vec<String>,
}

async fn update_domains(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "update_authorized_domains",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: DomainsBody = parse_body(&body)?;
    commit(
        &state,
        &actor,
        "update_authorized_domains",
        json!({"participant_id": participant_id, "domains": request.domains}),
        move |state| {
            let record = state.participants.get_mut(&participant_id).ok_or_else(|| {
                ApiError::not_found(
                    "PARTICIPANT_NOT_FOUND",
                    format!("participant {participant_id} not found"),
                )
            })?;
            record.authorized_domains = request.domains;
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "ParticipantUpdated",
        None,
        Some(participant_id),
        json!({"field": "authorized_domains"}),
    ));
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
struct ControllerDidBody {
    controller_did: Option<String>,
    new_controller_did: Option<String>,
    new_did_signature: String,
}

async fn update_controller_did(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "update_controller_did",
        &body,
    )
    .await?;
    ensure_self_or_root(&state, &actor, participant_id)?;
    let request: ControllerDidBody = parse_body(&body)?;
    let new_did = request
        .new_controller_did
        .or(request.controller_did)
        .ok_or_else(|| ApiError::invalid("controller_did or new_controller_did is required"))?;
    let signature = decode_signature_hex(&request.new_did_signature)?;
    let proof = verify_controller_did_proof(
        &signature,
        participant_id,
        now_unix(),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )?;
    if proof.new_controller_did.as_deref() != Some(new_did.as_str()) {
        return Err(ApiError::unprocessable(
            "INVALID_DID_SIGNATURE",
            "proof DID mismatch",
        ));
    }
    verify_controller_did_binding(&state, &new_did, proof.signer_did.as_deref()).await?;
    let consumed_proof = proof_fingerprint(&signature);
    let event_did = new_did.clone();
    commit_with_optional_proof(
        &state,
        &actor,
        "update_controller_did",
        json!({"participant_id": participant_id, "new_controller_did": new_did}),
        Some(&consumed_proof),
        move |state| update_did_index(state, participant_id, &new_did),
    )
    .await?;
    state.emit(event(
        "ControllerDidUpdated",
        None,
        Some(participant_id),
        json!({"controller_did": event_did}),
    ));
    Ok(StatusCode::OK)
}

async fn force_controller_did(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "force_update_controller_did",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: ForceUpdateControllerDidBody = parse_body(&body)?;
    let signature = decode_signature_hex(&request.new_did_signature)?;
    let proof = verify_controller_did_proof(
        &signature,
        participant_id,
        now_unix(),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )?;
    if proof.new_controller_did.as_deref() != Some(request.new_controller_did.as_str()) {
        return Err(ApiError::unprocessable(
            "INVALID_DID_SIGNATURE",
            "proof DID mismatch",
        ));
    }
    verify_controller_did_binding(
        &state,
        &request.new_controller_did,
        proof.signer_did.as_deref(),
    )
    .await?;
    let new_did = request.new_controller_did.clone();
    let event_did = new_did.clone();
    let consumed_proof = proof_fingerprint(&signature);
    commit_with_optional_proof(
        &state,
        &actor,
        "force_update_controller_did",
        json!({"participant_id": participant_id, "new_controller_did": new_did}),
        Some(&consumed_proof),
        move |state| update_did_index(state, participant_id, &new_did),
    )
    .await?;
    state.emit(event(
        "ControllerDidUpdated",
        None,
        Some(participant_id),
        json!({"controller_did": event_did}),
    ));
    Ok(StatusCode::OK)
}

async fn update_operator(
    State(state): ApiState,
    Path(participant_id): Path<u32>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "update_operator",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: UpdateOperatorBody = parse_body(&body)?;
    let signature = decode_signature_hex(&request.new_operator_signature)?;
    let proof = verify_operator_rotation_proof(
        &signature,
        participant_id,
        now_unix(),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )?;
    if proof.new_operator.as_deref() != Some(request.new_operator.as_str()) {
        return Err(ApiError::unprocessable(
            "INVALID_OPERATOR_SIGNATURE",
            "proof operator mismatch",
        ));
    }
    let new_operator = request.new_operator.clone();
    let event_operator = new_operator.clone();
    let root_controller = state.config.service.root_controller.clone();
    let consumed_proof = proof_fingerprint(&signature);
    commit_with_optional_proof(
        &state,
        &actor,
        "update_operator",
        json!({"participant_id": participant_id, "new_operator": new_operator}),
        Some(&consumed_proof),
        move |state| {
            if let Some(record) = state.participants.get(&participant_id)
                && record.operator == root_controller
            {
                return Err(ApiError::conflict(
                    "ROOT_OPERATOR_ROTATION_FORBIDDEN",
                    "rotating the configured root_controller requires an out-of-band identity/config change",
                ));
            }
            update_operator_index(state, participant_id, &new_operator)
        },
    )
    .await?;
    state.emit(event(
        "OperatorUpdated",
        None,
        Some(participant_id),
        json!({"new_operator": event_operator}),
    ));
    Ok(StatusCode::OK)
}

fn update_did_index(
    state: &mut ServiceState,
    participant_id: u32,
    new_did: &str,
) -> Result<(), ApiError> {
    if let Some(existing) = state.did_participant.get(new_did)
        && *existing != participant_id
    {
        return Err(ApiError::conflict(
            "DID_ALREADY_BOUND",
            "controller_did already bound",
        ));
    }
    let old_did = {
        let record = state.participants.get(&participant_id).ok_or_else(|| {
            ApiError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {participant_id} not found"),
            )
        })?;
        if !record.active {
            return Err(ApiError::conflict(
                "PARTICIPANT_INACTIVE",
                "participant inactive",
            ));
        }
        record.controller_did.clone()
    };
    state.did_participant.remove(&old_did);
    if let Some(record) = state.participants.get_mut(&participant_id) {
        record.controller_did = new_did.to_string();
    }
    state
        .did_participant
        .insert(new_did.to_string(), participant_id);
    Ok(())
}

fn update_operator_index(
    state: &mut ServiceState,
    participant_id: u32,
    new_operator: &str,
) -> Result<(), ApiError> {
    if let Some(existing) = state.account_participant.get(new_operator)
        && *existing != participant_id
    {
        return Err(ApiError::conflict(
            "OPERATOR_ALREADY_BOUND",
            "operator already bound",
        ));
    }
    let old_operator = {
        let record = state.participants.get(&participant_id).ok_or_else(|| {
            ApiError::not_found(
                "PARTICIPANT_NOT_FOUND",
                format!("participant {participant_id} not found"),
            )
        })?;
        if !record.active {
            return Err(ApiError::conflict(
                "PARTICIPANT_INACTIVE",
                "participant inactive",
            ));
        }
        record.operator.clone()
    };
    state.account_participant.remove(&old_operator);
    if let Some(record) = state.participants.get_mut(&participant_id) {
        record.operator = new_operator.to_string();
    }
    state
        .account_participant
        .insert(new_operator.to_string(), participant_id);
    Ok(())
}

// ===== types =====

async fn register_anchor_type(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_anchor_type",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: RegisterAnchorTypeBody = parse_body(&body)?;
    ensure_anchor_type_issuable(&request.anchor_type)?;
    let anchor_type = request.anchor_type.clone();
    commit(
        &state,
        &actor,
        "register_anchor_type",
        json!({"anchor_type": anchor_type}),
        move |state| {
            state.anchor_types.insert(anchor_type);
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "AnchorTypeRegistered",
        None,
        None,
        json!({"anchor_type": request.anchor_type}),
    ));
    Ok(StatusCode::OK)
}

async fn register_business_type(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_business_type",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    #[derive(Deserialize)]
    struct Body {
        business_type: BusinessType,
    }
    let request: Body = parse_body(&body)?;
    let business_type = request.business_type;
    commit(
        &state,
        &actor,
        "register_business_type",
        json!({"business_type": business_type}),
        move |state| {
            state.business_types.insert(business_type);
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "BusinessTypeRegistered",
        None,
        None,
        json!({"business_type": business_type}),
    ));
    Ok(StatusCode::OK)
}

// ===== delegated anchor =====

async fn submit_delegated_anchor(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "submit_delegated_anchor",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: DelegatedAnchorBody = parse_body(&body)?;
    let authorization = decode_signature_hex(&request.authorization_signature)?;
    let now = now_unix();
    verify_delegation_authorization(
        &authorization,
        &request.issuer_did,
        &request.vc_hash,
        actor.did(),
        actor.operator(),
        now,
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    )?;
    validate_delegated_anchor(
        &request.issuer_did,
        &request.subject_did,
        &request.vc_type,
        &request.vc_hash,
        request.valid_until,
        now,
    )?;
    if !state.config.issuer_allowed(&request.vc_type) {
        return Err(ApiError::forbidden(
            "issuer is not authorized for this VC type",
        ));
    }
    let payload_hash = delegated_anchor_payload_hash(
        &request.issuer_did,
        &request.subject_did,
        &request.vc_type,
        &request.vc_hash,
    )?;
    let issuer_did = request.issuer_did.clone();
    let subject_did = request.subject_did.clone();
    let vc_type = request.vc_type.clone();
    let vc_hash = request.vc_hash.clone();
    let valid_until = request.valid_until;
    let actor_did = actor.did().to_string();
    let actor_id = actor.id();
    let issuer_did_for_closure = issuer_did.clone();
    let issuer_did_for_event = issuer_did.clone();
    let actor_did_for_closure = actor_did.clone();
    let actor_did_for_event = actor_did.clone();
    let consumed_proof = proof_fingerprint(&authorization);
    let anchor_id = commit_with_optional_proof(
        &state,
        &actor,
        "submit_delegated_anchor",
        json!({
            "issuer_did": issuer_did,
            "subject_did": subject_did,
            "vc_type": vc_type,
            "vc_hash": vc_hash,
            "valid_until": valid_until
        }),
        Some(&consumed_proof),
        move |state| {
            if !state.anchor_types.contains(&AnchorType::IssuedVc) {
                return Err(ApiError::conflict(
                    "ANCHOR_TYPE_NOT_REGISTERED",
                    "IssuedVc is not registered",
                )
                .with_details(json!({"anchor_type": AnchorType::IssuedVc})));
            }
            state.next_anchor_seq = state.next_anchor_seq.saturating_add(1);
            let anchor_id = format!("0x{:064x}", state.next_anchor_seq);
            let record = build_delegated_anchor_record(
                anchor_id.clone(),
                actor_id,
                &issuer_did_for_closure,
                payload_hash,
                valid_until,
                now,
                &actor_did_for_closure,
            );
            state.anchors.insert(anchor_id.clone(), record);
            Ok(anchor_id)
        },
    )
    .await?;
    state.emit(event(
        "AnchorCreated",
        Some(anchor_id.clone()),
        Some(actor_id),
        json!({
            "anchor_type": "IssuedVc",
            "issuer_did": issuer_did_for_event,
            "delegated_by_did": actor_did_for_event
        }),
    ));
    Ok((StatusCode::CREATED, Json(AnchorIdResponse { anchor_id })))
}

// The remaining endpoints are implemented in this module below.

// ===== DIDs =====

#[derive(Debug, Serialize)]
struct DidDto {
    did: String,
    method: &'static str,
    doc_hash: Option<String>,
    owner: Option<String>,
    block_number: Option<u64>,
}

fn did_dto(record: &DidRecord) -> DidDto {
    let method = if record.did.starts_with("did:key:") {
        "key"
    } else if record.did.starts_with("did:peer:") {
        "peer"
    } else {
        "web"
    };
    DidDto {
        did: record.did.clone(),
        method,
        doc_hash: record.doc_hash.clone(),
        owner: record.owner.clone(),
        block_number: record.block_number,
    }
}

async fn get_did(
    State(state): ApiState,
    Path(did): Path<String>,
) -> Result<Json<DidDto>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .dids
        .get(&did)
        .map(|record| Json(did_dto(record)))
        .ok_or_else(|| ApiError::not_found("DID_NOT_FOUND", "DID record not found"))
}

#[derive(Debug, Deserialize)]
struct CreateDidBody {
    did: String,
    doc_hash: Option<String>,
    owner: Option<String>,
}

async fn create_did(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "create_did",
        &body,
    )
    .await?;
    let request: CreateDidBody = parse_body(&body)?;
    if actor.did() != request.did {
        ensure_root(&state, &actor)?;
    }
    let owner = request.owner.unwrap_or_else(|| actor.did().to_string());
    let did = request.did.clone();
    let doc_hash = request.doc_hash.clone();
    commit(
        &state,
        &actor,
        "create_did",
        json!({"did": did, "doc_hash": doc_hash}),
        move |state| {
            if state.dids.contains_key(&did) {
                return Err(ApiError::conflict(
                    "DID_ALREADY_EXISTS",
                    "DID record exists",
                ));
            }
            state.dids.insert(
                did.clone(),
                DidRecord {
                    did,
                    doc_hash,
                    owner: Some(owner),
                    block_number: None,
                },
            );
            Ok(())
        },
    )
    .await?;
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
struct UpdateDidBody {
    doc_hash: Option<String>,
    new_hash: Option<String>,
}

async fn update_did(
    State(state): ApiState,
    Path(did): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "update_did",
        &body,
    )
    .await?;
    if actor.did() != did {
        ensure_root(&state, &actor)?;
    }
    let request: UpdateDidBody = parse_body(&body)?;
    let new_hash = request
        .new_hash
        .or(request.doc_hash)
        .ok_or_else(|| ApiError::invalid("new_hash or doc_hash is required"))?;
    let event_did = did.clone();
    commit(
        &state,
        &actor,
        "update_did",
        json!({"did": did, "doc_hash": new_hash}),
        move |state| {
            let record = state
                .dids
                .get_mut(&did)
                .ok_or_else(|| ApiError::not_found("DID_NOT_FOUND", "DID record not found"))?;
            record.doc_hash = Some(new_hash);
            Ok(())
        },
    )
    .await?;
    state.emit(event("DidUpdated", None, None, json!({"did": event_did})));
    Ok(StatusCode::OK)
}

async fn delete_did(
    State(state): ApiState,
    Path(did): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "delete_did",
        &body,
    )
    .await?;
    if actor.did() != did {
        ensure_root(&state, &actor)?;
    }
    let event_did = did.clone();
    commit(
        &state,
        &actor,
        "delete_did",
        json!({"did": did}),
        move |state| {
            state
                .dids
                .remove(&did)
                .ok_or_else(|| ApiError::not_found("DID_NOT_FOUND", "DID record not found"))?;
            Ok(())
        },
    )
    .await?;
    state.emit(event("DidDeleted", None, None, json!({"did": event_did})));
    Ok(StatusCode::OK)
}

// ===== audit / snapshot / metrics =====

async fn list_audit(
    State(state): ApiState,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let from = parse_query_u64(&query, "from")?;
    let to = parse_query_u64(&query, "to")?;
    let after_id = parse_query_i64(&query, "after_id")?;
    let limit = parse_query_usize(&query, "limit")?
        .unwrap_or(100)
        .min(state.config.audit.max_query_limit)
        .max(1);
    let entries = state.db.list_audit(from, to, after_id, limit)?;
    let next_after_id = entries.last().map(|entry| entry.id);
    Ok(Json(json!({
        "entries": entries,
        "head": state.audit_head().await,
        "next_after_id": next_after_id,
    })))
}

async fn audit_head(State(state): ApiState) -> Json<Value> {
    Json(json!({"head": state.audit_head().await}))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotManifest {
    version: String,
    exported_at: u64,
    state_hash: String,
    audit_head: String,
    audit_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    manifest: SnapshotManifest,
    state: ServiceState,
    audit: Vec<AuditEntry>,
    signer: String,
    signature: String,
}

fn snapshot_signing_input(manifest: &SnapshotManifest) -> Result<Vec<u8>, ApiError> {
    let canonical = chain_sdk::canonical_json(manifest)
        .map_err(|error| ApiError::internal(format!("snapshot manifest: {error}")))?;
    let mut input = b"ChainOwnerSnapshot-v2\n".to_vec();
    input.extend_from_slice(&canonical);
    Ok(input)
}

async fn snapshot(State(state): ApiState, headers: HeaderMap) -> Result<Json<Snapshot>, ApiError> {
    require_admin(&state, &headers)?;
    let signer = require_attestation(&state)?;
    let snapshot_state = state.snapshot().await;
    let audit = if state.config.snapshot.include_audit {
        state.db.list_all_audit()?
    } else {
        Vec::new()
    };
    let state_hash = snapshot_state.hash();
    let audit_head = state.audit_head().await;
    let audit_id = state.db.latest_audit_id()?;
    let manifest = SnapshotManifest {
        version: "chain-owner-snapshot/2".into(),
        exported_at: now_unix(),
        state_hash,
        audit_head,
        audit_id,
    };
    let signature = signer.sign(&snapshot_signing_input(&manifest)?).await?;
    state.db.raise_snapshot_floor(audit_id)?;
    Ok(Json(Snapshot {
        manifest,
        state: snapshot_state,
        audit,
        signer: signer.signer_did().to_string(),
        signature: hex::encode(signature),
    }))
}

async fn restore(
    State(state): ApiState,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    require_admin(&state, &headers)?;
    let snapshot: Snapshot = parse_body(&body)?;
    let signer = require_attestation(&state)?;
    if snapshot.manifest.version != "chain-owner-snapshot/2" {
        return Err(ApiError::invalid("unsupported snapshot version"));
    }
    if snapshot.signer != signer.signer_did() {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_SIGNATURE",
            "snapshot signer does not match the configured attestation signer",
        ));
    }
    let signature = hex::decode(&snapshot.signature).map_err(|error| {
        ApiError::unprocessable(
            "INVALID_SNAPSHOT_SIGNATURE",
            format!("invalid snapshot signature hex: {error}"),
        )
    })?;
    if !verify_did_key_signature(
        &snapshot.signer,
        &snapshot_signing_input(&snapshot.manifest)?,
        &signature,
    ) {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_SIGNATURE",
            "snapshot manifest signature mismatch",
        ));
    }
    let computed = snapshot.state.hash();
    if computed != snapshot.manifest.state_hash {
        return Err(ApiError::invalid("snapshot state_hash mismatch"));
    }
    if !snapshot.audit.is_empty() {
        crate::audit::verify_chain(&snapshot.audit, &snapshot.manifest.audit_head)
            .map_err(ApiError::invalid)?;
        if let Some(last) = snapshot.audit.last() {
            if last.state_hash_after != snapshot.manifest.state_hash {
                return Err(ApiError::invalid(
                    "snapshot state_hash does not match the audit chain head",
                ));
            }
            if last.id as u64 != snapshot.manifest.audit_id {
                return Err(ApiError::invalid(
                    "snapshot audit_id does not match the audit chain head",
                ));
            }
        }
    }
    let floor = state.db.snapshot_floor()?;
    if snapshot.manifest.audit_id < floor {
        return Err(ApiError::conflict(
            "SNAPSHOT_HEAD_REGRESSION",
            format!(
                "snapshot audit_id {} is older than the monotonic floor {floor}",
                snapshot.manifest.audit_id
            ),
        ));
    }
    snapshot
        .state
        .validate_invariants(&state.config.service.root_controller)
        .map_err(ApiError::invalid)?;
    state.db.raise_snapshot_floor(snapshot.manifest.audit_id)?;
    let mut guard = state.state.write().await;
    let before_hash = guard.hash();
    *guard = snapshot.state;
    let after_hash = guard.hash();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    let entry = AuditEntry::new(
        id,
        "restore".into(),
        "admin".into(),
        "service:admin".into(),
        json!({
            "version": snapshot.manifest.version,
            "audit_id": snapshot.manifest.audit_id
        }),
        AuditResult::Success,
        before_hash,
        after_hash.clone(),
        head,
    );
    state.db.save(&guard, &after_hash, Some(&entry))?;
    *state.audit_head.write().await = entry.hash;
    Ok(StatusCode::OK)
}

async fn metrics(State(state): ApiState) -> impl IntoResponse {
    let snapshot = state.snapshot().await;
    let body = format!(
        "# HELP chain_owner_anchors_total Number of anchors.\n\
         # TYPE chain_owner_anchors_total gauge\n\
         chain_owner_anchors_total {}\n\
         # HELP chain_owner_participants_total Number of participants.\n\
         # TYPE chain_owner_participants_total gauge\n\
         chain_owner_participants_total {}\n\
         # HELP chain_owner_audit_head_info Audit head.\n\
         # TYPE chain_owner_audit_head_info gauge\n\
         chain_owner_audit_head_info{{head=\"{}\"}} 1\n",
        snapshot.anchors.len(),
        snapshot.participants.len(),
        state.audit_head().await,
    );
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        body,
    )
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = state
        .config
        .admin_token()
        .ok_or_else(|| ApiError::unavailable("admin token is not configured"))?;
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("missing Authorization header")
                .with_details(json!({"auth": "admin_bearer"}))
        })?;
    let token = header.strip_prefix("Bearer ").ok_or_else(|| {
        ApiError::unauthorized("Authorization must be Bearer <token>")
            .with_details(json!({"auth": "admin_bearer"}))
    })?;
    if token != expected {
        return Err(ApiError::unauthorized("invalid admin token")
            .with_details(json!({"reason": "invalid_admin_token"})));
    }
    Ok(())
}

fn parse_query_u64(query: &HashMap<String, String>, key: &str) -> Result<Option<u64>, ApiError> {
    query
        .get(key)
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|error| ApiError::invalid(format!("{key}: {error}")))
}

fn parse_query_i64(query: &HashMap<String, String>, key: &str) -> Result<Option<i64>, ApiError> {
    query
        .get(key)
        .map(|value| value.parse::<i64>())
        .transpose()
        .map_err(|error| ApiError::invalid(format!("{key}: {error}")))
}

fn parse_query_usize(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<usize>, ApiError> {
    query
        .get(key)
        .map(|value| value.parse::<usize>())
        .transpose()
        .map_err(|error| ApiError::invalid(format!("{key}: {error}")))
}

async fn genesis(State(state): ApiState) -> Json<Value> {
    let snapshot = state.snapshot().await;
    let anchors: Vec<&AnchorRecord> = snapshot.anchors.values().collect();
    let participants: Vec<&ParticipantRecord> = snapshot.participants.values().collect();
    let anchor_types: Vec<&str> = snapshot
        .anchor_types
        .iter()
        .map(AnchorType::as_str)
        .collect();
    Json(json!({
        "participants": participants,
        "account_participant": snapshot.account_participant,
        "did_participant": snapshot.did_participant,
        "next_participant_id": snapshot.next_participant_id,
        "anchors": anchors,
        "anchor_types": anchor_types,
    }))
}

// ===== M3 Self Identity supplement: authoritative service registry =====

fn is_root_actor(state: &AppState, actor: &Actor) -> bool {
    actor.role() == ChainRole::ChainOwner
        && actor.operator() == state.config.service.root_controller
}

fn service_scope_kind(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::BaseGateway => "system",
        ServiceKind::AdvancedPlatform => "platform",
        ServiceKind::ChainOwner => "chain_owner",
    }
}

fn authority_delegation_service_kind(value: &str) -> Option<ServiceKind> {
    match value {
        "base_gateway" => Some(ServiceKind::BaseGateway),
        "advanced_platform" => Some(ServiceKind::AdvancedPlatform),
        "chain_owner" => Some(ServiceKind::ChainOwner),
        _ => None,
    }
}

fn active_participant_host_binding_claims(
    state: &ServiceState,
    participant_id: u32,
    now: u64,
) -> Option<HostBindingClaims> {
    state.host_bindings.values().find_map(|record| {
        if record.state != "active"
            || record.subject_kind != "participant"
            || record.subject_id != participant_id.to_string()
        {
            return None;
        }
        if record
            .valid_until
            .is_some_and(|valid_until| valid_until < now)
        {
            return None;
        }
        let claims: HostBindingClaims = serde_json::from_str(&record.claims_json).ok()?;
        if claims.is_active_at(now)
            && claims.subject_kind == "participant"
            && claims.subject_id == participant_id.to_string()
        {
            Some(claims)
        } else {
            None
        }
    })
}

fn active_service_host_binding_exists(
    state: &ServiceState,
    service_id: &str,
    host: &HostRef,
    now: u64,
) -> bool {
    state.host_bindings.values().any(|record| {
        if record.state != "active"
            || record.subject_kind != "service"
            || record.subject_id != service_id
            || record.host_id != host.host_id
            || record
                .valid_until
                .is_some_and(|valid_until| valid_until < now)
        {
            return false;
        }
        serde_json::from_str::<HostBindingClaims>(&record.claims_json).is_ok_and(|claims| {
            claims.is_active_at(now)
                && claims.subject_kind == "service"
                && claims.subject_id == service_id
                && claims.host_id == host.host_id
                && claims.initial_host_key_binding_hash == host.host_key_binding_hash
        })
    })
}

fn platform_authority_record_allowed(
    state: &ServiceState,
    authority: &ServiceAuthorityRecord,
    service_kind: ServiceKind,
    service_id: &str,
    now: u64,
) -> bool {
    let claims = &authority.authority_delegation.claims;
    authority.active
        && authority.service_kind == service_kind
        && authority.scope_id == service_id
        && claims.delegate == authority.operator
        && state.account_participant.get(&authority.operator)
            == Some(&claims.delegate_participant_id)
        && active_participant_host_binding_claims(state, claims.delegate_participant_id, now)
            .is_some()
}

fn platform_authority_allowed(
    state: &ServiceState,
    actor: &Actor,
    service_kind: ServiceKind,
    service_id: &str,
) -> bool {
    let now = now_unix();
    state
        .service_authorities
        .get(actor.operator())
        .is_some_and(|authority| {
            platform_authority_record_allowed(state, authority, service_kind, service_id, now)
        })
}

fn registry_record(identity: &ServiceIdentity) -> ServiceRegistryRecord {
    ServiceRegistryRecord {
        service_id: identity.service_id.clone(),
        service_name: identity.service_name.clone(),
        service_kind: identity.service_kind,
        state: identity.state,
        role_bindings: identity.role_bindings.clone(),
    }
}

async fn approve_platform_authority(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "approve_platform_authority",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: RegisterServiceAuthorityBody = parse_body(&body)?;
    let credential = request.credential;
    credential.verify_proofs().map_err(|error| {
        ApiError::unprocessable("INVALID_AUTHORITY_DELEGATION", error.to_string())
    })?;
    if credential.claims.delegation_mode != AuthorityDelegationMode::PlatformRecord {
        return Err(ApiError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "platform authority approval requires platform_record mode",
        ));
    }
    if credential.claims.issuer != state.config.service.root_controller {
        return Err(ApiError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "credential issuer is not the configured root authority",
        ));
    }
    let service_kind = credential
        .claims
        .service_kind
        .as_deref()
        .and_then(authority_delegation_service_kind)
        .ok_or_else(|| {
            ApiError::unprocessable(
                "INVALID_AUTHORITY_DELEGATION",
                "platform_record credential service_kind is invalid",
            )
        })?;
    let scope_id = credential.claims.scope_id.clone().ok_or_else(|| {
        ApiError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "platform_record credential is missing scope_id",
        )
    })?;
    let operator = credential.claims.delegate.clone();
    let snapshot = state.snapshot().await;
    let participant_id = snapshot
        .account_participant
        .get(&operator)
        .copied()
        .ok_or_else(|| {
            ApiError::not_found("PARTICIPANT_NOT_FOUND", "authority operator not registered")
        })?;
    if participant_id != credential.claims.delegate_participant_id {
        return Err(ApiError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "delegate_participant_id does not match the delegate participant mapping",
        ));
    }
    if !snapshot
        .participants
        .get(&participant_id)
        .is_some_and(|record| record.active)
    {
        return Err(ApiError::conflict(
            "PARTICIPANT_INACTIVE",
            "authority operator is inactive",
        ));
    }
    let now = now_unix();
    let host_binding = active_participant_host_binding_claims(&snapshot, participant_id, now)
        .ok_or_else(|| {
            ApiError::conflict(
                "PARTICIPANT_HOST_BINDING_REQUIRED",
                "delegate participant has no active PrincipalHostBinding",
            )
        })?;
    credential
        .verify_with_context(&AuthorityDelegationVerificationContext {
            now,
            authority_record_active: true,
            delegate_operator: &operator,
            active_host_binding: Some(&host_binding),
        })
        .map_err(|error| {
            ApiError::unprocessable("INVALID_AUTHORITY_DELEGATION", error.to_string())
        })?;
    let record = commit(
        &state,
        &actor,
        "approve_platform_authority",
        json!({"operator": operator, "service_kind": service_kind, "scope_id": scope_id}),
        move |state| {
            let record = ServiceAuthorityRecord {
                authority_id: operator.clone(),
                operator: operator.clone(),
                service_kind,
                scope_id: scope_id.clone(),
                active: true,
                authority_delegation: credential,
            };
            state
                .service_authorities
                .insert(operator.clone(), record.clone());
            Ok(record)
        },
    )
    .await?;
    state.emit(event(
        "ServiceAuthorityApproved",
        None,
        Some(participant_id),
        json!({"operator": record.operator, "service_kind": record.service_kind, "scope_id": record.scope_id}),
    ));
    Ok((StatusCode::CREATED, Json(record)))
}

async fn get_service_authority(
    State(state): ApiState,
    Path(operator): Path<String>,
) -> Result<Json<ServiceAuthorityRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .service_authorities
        .get(&operator)
        .cloned()
        .map(Json)
        .ok_or_else(|| ApiError::not_found("SERVICE_AUTHORITY_NOT_FOUND", "authority not found"))
}

async fn register_service(
    State(state): ApiState,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_service",
        &body,
    )
    .await?;
    let request: RegisterServiceBody = parse_body(&body)?;
    chain_sdk::validate_service_id(&request.service_id)
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_ID", error.to_string()))?;
    if let Some(name) = request.service_name.as_deref() {
        chain_sdk::validate_service_name(name)
            .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_NAME", error.to_string()))?;
    }
    let root = is_root_actor(&state, &actor);
    let snapshot = state.snapshot().await;
    if !root
        && !platform_authority_allowed(&snapshot, &actor, request.service_kind, &request.service_id)
    {
        return Err(ApiError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    let service_id = request.service_id.clone();
    let event_service_id = service_id.clone();
    let service_kind = request.service_kind;
    let record = commit(
        &state,
        &actor,
        "register_service",
        json!({"service_id": event_service_id, "service_kind": service_kind}),
        move |state| {
            if state.service_identities.contains_key(&service_id) {
                return Err(ApiError::conflict(
                    "SERVICE_ALREADY_EXISTS",
                    format!("service {service_id} already exists"),
                ));
            }
            let identity = ServiceIdentity {
                service_id: service_id.clone(),
                service_name: request.service_name.clone(),
                service_kind,
                role_bindings: Vec::new(),
                state: ServiceIdentityState::Active,
            };
            state
                .service_identities
                .insert(service_id.clone(), identity.clone());
            Ok(registry_record(&identity))
        },
    )
    .await?;
    state.emit(event(
        "ServiceRegistered",
        None,
        Some(actor.id()),
        json!({"service_id": event_service_id, "service_kind": service_kind}),
    ));
    Ok((StatusCode::CREATED, Json(record)))
}

async fn register_service_role_binding(
    State(state): ApiState,
    Path(service_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "register_service_role_binding",
        &body,
    )
    .await?;
    let request: RegisterServiceRoleBindingBody = parse_body(&body)?;
    let binding =
        register_service_role_binding_with_actor(&state, &actor, &service_id, request).await?;
    Ok((StatusCode::CREATED, Json(binding)))
}

async fn register_service_role_binding_with_actor(
    state: &Arc<AppState>,
    actor: &Actor,
    service_id: &str,
    request: RegisterServiceRoleBindingBody,
) -> Result<ServiceRoleBinding, ApiError> {
    let credential = request.credential;
    credential
        .verify_proofs()
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    let now = now_unix();
    if !credential.is_active_at(now) {
        return Err(ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential is expired or not yet valid",
        ));
    }
    let claims = &credential.claims;
    if claims.binding_id.trim().is_empty() {
        return Err(ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential binding_id must not be empty",
        ));
    }
    if claims.authority_kind != "chain_account" {
        return Err(ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential authority_kind must be chain_account",
        ));
    }
    if claims.service_id != service_id {
        return Err(ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential service_id does not match the request service_id",
        ));
    }
    chain_sdk::validate_service_id(&claims.service_id)
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    let role = ServiceRole::parse(&claims.role).ok_or_else(|| {
        ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            format!("unsupported service role: {}", claims.role),
        )
    })?;
    chain_sdk::validate_verification_method(&claims.service_id, &claims.verification_method)
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    chain_sdk::validate_service_role_scope(role, claims.scope.as_deref())
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;

    let snapshot = state.snapshot().await;
    let identity = snapshot
        .service_identities
        .get(service_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "SERVICE_NOT_FOUND",
                format!("service {service_id} not found"),
            )
        })?;
    if identity.state != ServiceIdentityState::Active {
        return Err(ApiError::conflict(
            "SERVICE_NOT_ACTIVE",
            format!("service {service_id} is not active"),
        ));
    }
    let root = is_root_actor(state, actor);
    let credential_authority_allowed = if root {
        claims.authority == actor.operator()
            || snapshot
                .service_authorities
                .get(&claims.authority)
                .is_some_and(|authority| {
                    platform_authority_record_allowed(
                        &snapshot,
                        authority,
                        identity.service_kind,
                        service_id,
                        now,
                    )
                })
    } else {
        claims.authority == actor.operator()
            && platform_authority_allowed(&snapshot, actor, identity.service_kind, service_id)
    };
    if !credential_authority_allowed {
        return Err(ApiError::forbidden(
            "credential authority is not root or an approved platform authority for this service",
        ));
    }
    if state.config.host_bindings.enabled {
        if !active_service_host_binding_exists(&snapshot, service_id, &claims.issuer_host, now) {
            return Err(ApiError::conflict(
                "SERVICE_HOST_BINDING_REQUIRED",
                "issuer Host has no active Service HostBinding for this service and HostKeyBinding hash",
            ));
        }
        let current = current_host_anchor(&snapshot, &claims.issuer_host.host_id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| {
                ApiError::conflict(
                    "HOST_IDENTITY_REQUIRED",
                    "credential issuer_host has no HostIdentityAnchor",
                )
            })?;
        let host_status = currentness_status(&current, now).map_err(ApiError::internal)?;
        if host_status.status != HostIdentityStatusKind::Active
            || host_status.host_key_binding_hash != claims.issuer_host.host_key_binding_hash
        {
            return Err(ApiError::conflict(
                "HOST_IDENTITY_NOT_CURRENT",
                "credential issuer_host Host keys are not current",
            ));
        }
    }

    // The live did:web document must publish this method with controller == service_id and in
    // the relationship required by the role. On any resolution/validation failure no binding is
    // stored.
    let document = state
        .controller_resolver
        .resolve_document(service_id)
        .await
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    chain_owner_sdk::did_web::validate_service_role_document(
        &document,
        service_id,
        &claims.verification_method,
        role,
    )
    .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;

    let binding = ServiceRoleBinding {
        verification_method: claims.verification_method.clone(),
        role,
        scope: claims.scope.clone(),
        state: ServiceRoleBindingState::Active,
        authority: claims.authority.clone(),
        epoch: claims.epoch,
        valid_from: claims.valid_from,
        valid_until: claims.valid_until,
    };
    let binding_id = claims.binding_id.clone();
    let event_service_id = service_id.to_string();
    let event_verification_method = binding.verification_method.clone();
    let event_role = binding.role;
    let binding_for_commit = binding.clone();
    let committed = commit_with_binding_id(
        state,
        actor,
        "register_service_role_binding",
        json!({
            "service_id": service_id,
            "verification_method": binding.verification_method,
            "role": binding.role,
            "scope": binding.scope,
            "binding_id": binding_id,
        }),
        &binding_id,
        move |state| {
            let identity = state
                .service_identities
                .get_mut(service_id)
                .ok_or_else(|| ApiError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
            if identity.state != ServiceIdentityState::Active {
                return Err(ApiError::conflict(
                    "SERVICE_NOT_ACTIVE",
                    "service is not active",
                ));
            }
            if identity.role_bindings.iter().any(|existing| {
                existing.verification_method == binding_for_commit.verification_method
                    && existing.state == ServiceRoleBindingState::Active
            }) {
                return Err(ApiError::conflict(
                    "ROLE_BINDING_ALREADY_ACTIVE",
                    "verification_method is already an active service role binding",
                ));
            }
            identity.role_bindings.push(binding_for_commit.clone());
            state
                .service_binding_history
                .entry(service_id.to_string())
                .or_default()
                .push(binding_for_commit.clone());
            Ok(binding_for_commit)
        },
    )
    .await?;
    state.emit(event(
        "ServiceRoleBindingRegistered",
        None,
        Some(actor.id()),
        json!({
            "service_id": event_service_id,
            "verification_method": event_verification_method,
            "role": event_role,
        }),
    ));
    Ok(committed)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformServiceRoleBindingIssueRequest {
    claims: ServiceIdentityBindingClaims,
    authority_proof: ProviderAuthorityProof,
}

/// Platform-admin ServiceIdentityBinding bootstrap: the chain-owner process signs the issuer
/// Host proof with its own Host (which no external helper can open) and registers the role
/// binding as the root participant. The caller supplies the root-authority proof over the
/// claims and must set `claims.issuer_host` to this chain-owner HostRef.
async fn issue_platform_service_role_binding(
    State(state): ApiState,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    require_admin(&state, &headers)?;
    let request: PlatformServiceRoleBindingIssueRequest = parse_body(&body)?;
    let host = state.host_authority.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "HOST_AUTHORITY_UNAVAILABLE",
            "chain-owner Host identity is not configured",
        )
    })?;
    if request.claims.issuer_host != host.host_ref() {
        return Err(ApiError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential issuer_host must be the chain-owner HostRef",
        ));
    }
    let signing_input = request
        .claims
        .signing_input()
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    let issuer_host_proof = host
        .context()
        .sign_execution(SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE, &signing_input)
        .map_err(|error| ApiError::unprocessable("INVALID_SERVICE_BINDING", error.to_string()))?;
    let service_id = request.claims.service_id.clone();
    let credential = ServiceIdentityBinding {
        profile: SERVICE_IDENTITY_BINDING_PROFILE.to_string(),
        claims: request.claims,
        authority_proof: request.authority_proof,
        issuer_host_proof,
    };
    let snapshot = state.snapshot().await;
    let root = snapshot
        .participants
        .values()
        .find(|participant| {
            participant.active
                && participant.chain_role == ChainRole::ChainOwner
                && participant.operator == state.config.service.root_controller
        })
        .cloned()
        .ok_or_else(|| ApiError::config("chain-owner root participant is missing"))?;
    let actor = Actor { participant: root };
    let binding = register_service_role_binding_with_actor(
        &state,
        &actor,
        &service_id,
        RegisterServiceRoleBindingBody { credential },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(binding)))
}

async fn revoke_service_role_binding(
    State(state): ApiState,
    Path((service_id, verification_method)): Path<(String, String)>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_service_role_binding",
        &body,
    )
    .await?;
    let snapshot = state.snapshot().await;
    let identity = snapshot
        .service_identities
        .get(&service_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "SERVICE_NOT_FOUND",
                format!("service {service_id} not found"),
            )
        })?;
    if !is_root_actor(&state, &actor)
        && !platform_authority_allowed(&snapshot, &actor, identity.service_kind, &service_id)
    {
        return Err(ApiError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    let event_service_id = service_id.clone();
    let event_verification_method = verification_method.clone();
    commit(
        &state,
        &actor,
        "revoke_service_role_binding",
        json!({"service_id": event_service_id, "verification_method": event_verification_method}),
        move |state| {
            let identity = state
                .service_identities
                .get_mut(&service_id)
                .ok_or_else(|| ApiError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
            let Some(binding) = identity.role_bindings.iter_mut().find(|binding| {
                binding.verification_method == verification_method
                    && binding.state == ServiceRoleBindingState::Active
            }) else {
                return Err(ApiError::not_found(
                    "SERVICE_ROLE_BINDING_NOT_FOUND",
                    "active service role binding not found",
                ));
            };
            binding.state = ServiceRoleBindingState::Revoked;
            let revoked = binding.clone();
            state
                .service_binding_history
                .entry(service_id.clone())
                .or_default()
                .push(revoked);
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "ServiceRoleBindingRevoked",
        None,
        Some(actor.id()),
        json!({"service_id": event_service_id, "verification_method": event_verification_method}),
    ));
    Ok(StatusCode::OK)
}

async fn revoke_service(
    State(state): ApiState,
    Path(service_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_service",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let path_service_id = service_id.clone();
    commit(
        &state,
        &actor,
        "revoke_service",
        json!({"service_id": service_id}),
        move |state| {
            let identity = state
                .service_identities
                .get_mut(&path_service_id)
                .ok_or_else(|| ApiError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
            identity.state = ServiceIdentityState::Revoked;
            for binding in &mut identity.role_bindings {
                binding.state = ServiceRoleBindingState::Revoked;
            }
            let now = now_unix();
            for binding in state.host_bindings.values_mut() {
                if binding.subject_kind == "service"
                    && binding.subject_id == path_service_id
                    && binding.state != "revoked"
                {
                    binding.state = "revoked".into();
                    binding.revoked_at = Some(now);
                    binding.updated_at = now;
                }
            }
            Ok(())
        },
    )
    .await?;
    state.emit(event(
        "ServiceRevoked",
        None,
        Some(actor.id()),
        json!({"service_id": service_id}),
    ));
    Ok(StatusCode::OK)
}

async fn get_service(
    State(state): ApiState,
    Path(service_id): Path<String>,
) -> Result<Json<ServiceIdentity>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .service_identities
        .get(&service_id)
        .cloned()
        .map(Json)
        .ok_or_else(|| ApiError::not_found("SERVICE_NOT_FOUND", "service not found"))
}

async fn get_service_attested(
    State(state): ApiState,
    Path(service_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedService>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let service = snapshot
        .service_identities
        .get(&service_id)
        .ok_or_else(|| {
            ApiError::not_found(
                "SERVICE_NOT_FOUND",
                format!("service {service_id} not found"),
            )
        })?;
    let (service_json, proof) =
        attest_record(signer, SERVICE_ATTESTATION_DOMAIN, &nonce, service).await?;
    Ok(Json(AttestedService {
        service_json,
        proof,
    }))
}

/// `GET /services/{service_id}/host-bindings/{host_id}/attested` — signed active HostBinding
/// evidence for the exact current HostRef. The query never returns an unchecked boolean; the
/// chain-sdk consumer verifies this proof against its Host trust roots.
async fn get_service_host_binding_attested(
    State(state): ApiState,
    Path((service_id, host_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedServiceHostBinding>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let now = now_unix();
    let current = current_host_anchor(&snapshot, &host_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::not_found("HOST_IDENTITY_REQUIRED", "host identity is not anchored")
        })?;
    let host_status = currentness_status(&current, now).map_err(ApiError::internal)?;
    if host_status.status != HostIdentityStatusKind::Active {
        return Err(ApiError::not_found(
            "HOST_IDENTITY_NOT_CURRENT",
            "host identity is not active",
        ));
    }
    let evidence = snapshot
        .host_bindings
        .values()
        .filter(|record| {
            record.state == "active"
                && record.subject_kind == "service"
                && record.subject_id == service_id
                && record.host_id == host_id
        })
        .find_map(|record| {
            let claims: HostBindingClaims = serde_json::from_str(&record.claims_json).ok()?;
            if claims.host_id != host_id
                || claims.subject_kind != "service"
                || claims.subject_id != service_id
                || claims.initial_host_key_binding_hash != host_status.host_key_binding_hash
                || !claims.is_active_at(now)
            {
                return None;
            }
            Some(ServiceHostBindingEvidence {
                service_id: service_id.clone(),
                host_id: host_id.clone(),
                host_key_binding_hash: host_status.host_key_binding_hash.clone(),
                binding_hash: record.binding_hash.clone(),
                valid_until: record.valid_until,
            })
        })
        .ok_or_else(|| {
            ApiError::not_found(
                "SERVICE_HOST_BINDING_NOT_ACTIVE",
                "no active Service HostBinding for this service and current HostRef",
            )
        })?;
    let (binding_json, proof) = attest_record(
        signer,
        "ServiceHostBindingAttestation-v1",
        &nonce,
        &evidence,
    )
    .await?;
    Ok(Json(AttestedServiceHostBinding {
        binding_json,
        proof,
    }))
}

async fn get_service_history(
    State(state): ApiState,
    Path(service_id): Path<String>,
) -> Json<Vec<ServiceRoleBinding>> {
    let snapshot = state.snapshot().await;
    Json(
        snapshot
            .service_binding_history
            .get(&service_id)
            .cloned()
            .unwrap_or_default(),
    )
}
