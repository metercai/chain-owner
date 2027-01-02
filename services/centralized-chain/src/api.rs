//! HTTP handlers for anchors, participants, governance and administration.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chain_owner_sdk::governance::{build_participant_record, validate_delegated_anchor};
use chain_owner_sdk::person_provider;
use chain_owner_sdk::proof::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, decode_signature_hex, verify_controller_did_proof,
    verify_delegation_authorization, verify_operator_rotation_proof, verify_registration_proof,
};
use chain_owner_sdk::types::{PersonProviderRecord, ServiceAuthorityRecord};
use chain_owner_sdk::wire::{
    AnchorIdResponse, AttestedPersonProvider, AttestedPersonProviderList, DelegatedAnchorBody,
    ForceUpdateControllerDidBody, NextParticipantIdResponse, ParticipantIdResponse,
    PersonProviderRevisionBody, RegisterAnchorTypeBody, RegisterParticipantBody,
    RegisterPersonProviderBody, RegisterServiceAuthorityBody, RegisterServiceBody,
    RegisterServiceRoleBindingBody, UpdateOperatorBody, UpdatePersonProviderBody,
};
use chain_owner_sdk::{BusinessType, ChainOwnerError, ChainRole, RegistrationFields};
use chain_sdk::did_sdk::host::{
    AttestedHostIdentityStatus, HostBindingAuthoritySigner, HostBindingClaims, HostBindingState,
    HostExecutionProof, HostIdentityAnchor, HostIdentityStatusKind, HostIdentityStatusProof,
    HostRef, PrincipalHostBinding, accept_principal_host_binding, issue_principal_host_binding,
};
use chain_sdk::did_sdk::host_lifecycle::{
    AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN, AuthorityKeyBindingStatus,
    AuthorityKeyBindingStatusKind, HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
    HOST_LIFECYCLE_STATUS_PROOF_DOMAIN, HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
    HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN, HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
    HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN, HostProof, HostReservation,
    HostReservationCancel, PERSON_DELETION_RESULT_PROOF_DOMAIN,
    PERSON_HOST_CURRENTNESS_PROOF_DOMAIN, ProviderHostActivation, RecoveryTransitionV2,
};
use chain_sdk::did_sdk::person_control::{
    AttestedHostCurrentCredential, AttestedHostOperationVerification, AttestedPersonControlState,
    AttestedPersonDeletionReceipt, AttestedRecoveryTransitionReceipt, BackupHeadAnchor,
    HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN, HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN,
    HostCurrentCredential, HostCurrentCredentialRequest, HostOperation, HostOperationVerification,
    InitialRegistration, PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
    PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN, PersonDeletion,
    RECOVERY_TRANSITION_RECEIPT_ATTESTATION_DOMAIN, RecoveryTransition,
};
use chain_sdk::did_sdk::{
    DidSdkError, ProviderAuthorityProof, SERVICE_IDENTITY_BINDING_ISSUE_PURPOSE,
    SERVICE_IDENTITY_BINDING_PROFILE, ServiceIdentityBinding, ServiceIdentityBindingClaims,
};
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::keyvault_core::signing_input::host_identity_status_v1;
use chain_sdk::{
    AnchorProof, AnchorRecord, AnchorSubject, AnchorType, AttestedAnchor,
    AttestedServiceHostBinding, DidRecord, EventData, ParticipantRecord,
    ServiceHostBindingEvidence, ServiceIdentity, ServiceIdentityState, ServiceKind, ServiceRole,
    ServiceRoleBinding, verify_did_key_signature, verify_service_did_web_method,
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
use crate::issuance_policy::{IssuancePolicyDefinition, IssuancePolicyRule};
use crate::state::State as ServiceState;
use crate::transition::{
    self, IssuerPolicy, TransitionActor, TransitionContext, active_participant_host_binding_claims,
    map_host_binding_error, map_host_identity_anchor_error, validate_authority_host_binding_claims,
};

type ApiState = State<Arc<AppState>>;

/// Build the service router.
pub fn router(state: Arc<AppState>) -> Router {
    let max_body_bytes = state.config.service.max_body_bytes;
    Router::new()
        .route("/health", get(health))
        .route("/host-reservations", post(create_host_reservation))
        .route(
            "/host-reservations/{reservation_id}/enrollment-activation",
            post(activate_host_reservation_enrollment),
        )
        .route(
            "/host-reservations/{reservation_id}/migration-activation",
            post(activate_host_reservation_migration),
        )
        .route(
            "/host-reservations/{reservation_id}/cancel",
            post(cancel_host_reservation),
        )
        .route(
            "/hosts/{host_id}/lifecycle-status",
            get(get_host_lifecycle_status),
        )
        .route(
            "/hosts/{host_id}/retirement-attestation",
            get(get_host_retirement_attestation),
        )
        .route(
            "/person-control-states/{person_id}/host-currentness",
            get(get_person_host_currentness),
        )
        .route(
            "/authority-key-bindings/{key_did}",
            get(get_authority_key_binding_status),
        )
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
        .route(
            "/issuance-policies",
            get(list_issuance_policies).post(register_issuance_policy),
        )
        .route(
            "/issuance-policies/activate",
            post(activate_issuance_policy),
        )
        .route("/issuance-policies/disable", post(disable_issuance_policy))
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
        .route(
            "/person-providers",
            get(list_person_providers).post(register_person_provider),
        )
        .route(
            "/person-providers/default",
            get(get_default_person_provider),
        )
        .route(
            "/person-providers/attested",
            get(list_person_providers_attested),
        )
        .route(
            "/person-providers/default/attested",
            get(get_default_person_provider_attested),
        )
        .route("/person-providers/{provider_id}", get(get_person_provider))
        .route(
            "/person-providers/{provider_id}/attested",
            get(get_person_provider_attested),
        )
        .route(
            "/person-providers/{provider_id}/update",
            post(update_person_provider),
        )
        .route(
            "/person-providers/{provider_id}/suspend",
            post(suspend_person_provider),
        )
        .route(
            "/person-providers/{provider_id}/activate",
            post(activate_person_provider),
        )
        .route(
            "/person-providers/{provider_id}/revoke",
            post(revoke_person_provider),
        )
        .route(
            "/person-providers/{provider_id}/default",
            post(set_default_person_provider),
        )
        .route(
            "/person-control-states",
            post(legacy_pcs_registration_retired),
        )
        .route(
            "/person-control-states/{person_id}",
            get(legacy_pcs_read_retired),
        )
        .route(
            "/person-control-states/{person_id}/recovery-transitions",
            post(legacy_recovery_transition_retired),
        )
        .route(
            "/person-control-states/{person_id}/deletions",
            post(delete_person_control_state),
        )
        .route("/backup-heads/{backup_set_id}", put(anchor_backup_head))
        .route(
            "/host-current-credentials",
            post(legacy_host_credential_retired),
        )
        .route(
            "/host-operations/verify",
            post(legacy_host_operation_retired),
        )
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

fn transition_actor(actor: &Actor) -> TransitionActor {
    TransitionActor {
        participant_id: actor.id(),
        controller_did: actor.did().to_string(),
        operator: actor.operator().to_string(),
        chain_role: actor.role(),
    }
}

fn transition_context(state: &AppState, block_time: u64) -> TransitionContext {
    TransitionContext {
        block_time,
        root_controller: state.config.service.root_controller.clone(),
        host_bindings_enabled: state.config.host_bindings.enabled,
        issuer_policy: IssuerPolicy {
            allow_all_issuers: state.config.policy.allow_all_issuers,
            allowed_vc_types: state.config.policy.allowed_vc_types.clone(),
        },
        trusted_signer_dids: state
            .attestation
            .as_ref()
            .map(|signer| vec![signer.signer_did().to_string()])
            .unwrap_or_default(),
    }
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
const PERSON_PROVIDER_ATTESTATION_DOMAIN: &str = "PersonProviderAttestation-v1";
const PERSON_PROVIDER_LIST_ATTESTATION_DOMAIN: &str = "PersonProviderListAttestation-v1";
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

fn strict_nonce_query(uri: &axum::http::Uri) -> Result<String, ApiError> {
    let Some(query) = uri.query() else {
        return Err(ApiError::invalid("nonce query parameter is required"));
    };
    let mut parts = query.split('&');
    let first = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return Err(ApiError::invalid(
            "only one nonce query parameter is allowed",
        ));
    }
    let Some(value) = first.strip_prefix("nonce=") else {
        return Err(ApiError::invalid(
            "query must contain exactly one nonce parameter",
        ));
    };
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::invalid(
            "nonce must be 64 lowercase hex characters",
        ));
    }
    Ok(value.to_string())
}

fn reject_query(uri: &axum::http::Uri) -> Result<(), ApiError> {
    if uri.query().is_some() {
        return Err(ApiError::invalid("this route accepts no query parameters"));
    }
    Ok(())
}

fn require_json_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let value = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return Err(ApiError::invalid("Content-Type must be application/json"));
    }
    Ok(())
}

fn proof_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers
}

fn proof_response(
    status: StatusCode,
    proof: HostProof,
) -> (StatusCode, HeaderMap, Json<HostProof>) {
    (status, proof_headers(), Json(proof))
}

fn profile_record(
    state: &ServiceState,
    reservation_id: &str,
) -> Result<crate::profile_host_state::HostReservationIndexRecord, ApiError> {
    state
        .host_reservations
        .get(reservation_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "HOST_RESERVATION_NOT_FOUND",
                "Host reservation does not exist",
            )
        })
}

fn map_profile_error(error: transition::TransitionError) -> ApiError {
    ApiError::from(error)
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

fn proof_fingerprint(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

// `block_time` is always the request-scoped `TransitionContext.block_time`. The commit
// layer uses it for deterministic replay-ledger expiry, never the wall clock.
async fn commit<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<T, ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<T, ApiError>,
{
    commit_with_optional_proof(state, actor, block_time, operation, params, None, mutate).await
}

async fn commit_with_optional_proof<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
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
        block_time,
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
    block_time: u64,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<(T, bool), ApiError>
where
    F: FnOnce(&mut ServiceState) -> Result<(T, bool), ApiError>,
{
    commit_inner(
        state, actor, block_time, operation, params, None, None, mutate,
    )
    .await
}

async fn commit_with_binding_id<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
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
        block_time,
        operation,
        params,
        None,
        Some(consumed_binding_id),
        move |state| mutate(state).map(|value| (value, true)),
    )
    .await
    .map(|(value, _)| value)
}

#[allow(clippy::too_many_arguments)]
async fn commit_inner<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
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
    let before_hash = before_state.hash().to_string();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    let mut candidate = before_state.state().clone();
    let result = mutate(&mut candidate);
    finish_commit(
        state,
        &mut guard,
        &before_state,
        before_hash,
        head,
        id,
        actor,
        block_time,
        operation,
        params,
        consumed_proof,
        consumed_binding_id,
        candidate,
        result,
    )
    .await
}

/// Commit a mutation whose transition is asynchronous.
///
/// HostIdentityAnchor authority proof verification is a pure async trait call in the
/// did-sdk, so its transition keeps that one `await`. Every other aspect matches
/// [`commit_inner`]: same lock scope, candidate clone, audit and persistence behavior.
async fn commit_outcome_async<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<(T, bool), ApiError>
where
    F: std::ops::AsyncFnOnce(&mut ServiceState) -> Result<(T, bool), ApiError>,
{
    let mut guard = state.state.write().await;
    let before_state = guard.clone();
    let before_hash = before_state.hash().to_string();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    let mut candidate = before_state.state().clone();
    let result = mutate(&mut candidate).await;
    finish_commit(
        state,
        &mut guard,
        &before_state,
        before_hash,
        head,
        id,
        actor,
        block_time,
        operation,
        params,
        None,
        None,
        candidate,
        result,
    )
    .await
}

/// Commit a Profile Host mutation and expose the next version/audit metadata to signing code.
async fn commit_host_state<F, T>(
    state: &Arc<AppState>,
    actor: &Actor,
    block_time: u64,
    operation: &str,
    params: Value,
    mutate: F,
) -> Result<(T, bool), ApiError>
where
    F: std::ops::AsyncFnOnce(
            &mut ServiceState,
            &TransitionContext,
            u64,
            u64,
        ) -> Result<(T, bool), ApiError>,
{
    let mut guard = state.state.write().await;
    let before_state = guard.clone();
    let before_hash = before_state.hash().to_string();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    let next_state_version = before_state
        .state_version()
        .checked_add(1)
        .ok_or_else(|| ApiError::internal("state version overflow"))?;
    let context = transition_context(state, block_time);
    let mut candidate = before_state.state().clone();
    let result = mutate(&mut candidate, &context, next_state_version, id as u64).await;
    finish_commit(
        state,
        &mut guard,
        &before_state,
        before_hash,
        head,
        id,
        actor,
        block_time,
        operation,
        params,
        None,
        None,
        candidate,
        result,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_commit<T>(
    state: &Arc<AppState>,
    guard: &mut Arc<crate::app::StateSnapshot>,
    before_state: &Arc<crate::app::StateSnapshot>,
    before_hash: String,
    head: String,
    id: i64,
    actor: &Actor,
    block_time: u64,
    operation: &str,
    params: Value,
    consumed_proof: Option<&str>,
    consumed_binding_id: Option<&str>,
    mut candidate: ServiceState,
    result: Result<(T, bool), ApiError>,
) -> Result<(T, bool), ApiError> {
    match result {
        Ok((value, changed)) => {
            // A request nonce consumed by an earlier successful commit rejects a replay
            // even when this attempt would be an idempotent no-op.
            if let Some(request) = actor.request.as_ref() {
                transition::ensure_request_nonce_available(&candidate, block_time, request)
                    .map_err(ApiError::from)?;
            }
            if !changed {
                return Ok((value, false));
            }
            crate::key_registry::sweep_expired_host_roles(&mut candidate, block_time);
            transition::consume_replay_ledgers(
                &mut candidate,
                block_time,
                actor.request.as_ref(),
                consumed_proof,
                consumed_binding_id,
            )
            .map_err(ApiError::from)?;
            candidate
                .validate_invariants(&state.config.service.root_controller)
                .map_err(|error| ApiError::conflict("AUTHORITY_FLOOR_MISMATCH", error))?;
            let prior_floor =
                crate::profile_host_state::AuthorityFloor::from_state(before_state.state());
            let mut candidate_floor =
                crate::profile_host_state::AuthorityFloor::from_state(&candidate);
            prior_floor
                .validate_transition(&candidate_floor, block_time)
                .map_err(|error| ApiError::conflict("AUTHORITY_FLOOR_ROLLBACK", error))?;
            if !candidate_floor.same_facts(&prior_floor) {
                candidate.authority_floor_version = before_state
                    .state()
                    .authority_floor_version
                    .checked_add(1)
                    .ok_or_else(|| ApiError::internal("authority floor version overflow"))?;
                candidate_floor.version = candidate.authority_floor_version;
            } else {
                candidate.authority_floor_version = before_state.state().authority_floor_version;
                candidate_floor.version = candidate.authority_floor_version;
            }
            candidate.schema_version = 4;
            let after_hash = candidate.hash();
            let new_state_version = before_state
                .state_version()
                .checked_add(1)
                .ok_or_else(|| ApiError::internal("state version overflow"))?;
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
            state.db.save_commit(
                &candidate,
                &after_hash,
                &candidate_floor,
                new_state_version,
                id as u64,
                Some(&entry),
                None,
            )?;
            *guard = Arc::new(crate::app::StateSnapshot::with_metadata(
                candidate,
                after_hash,
                new_state_version,
                id as u64,
            ));
            *state.audit_head.write().await = entry.hash.clone();
            Ok((value, true))
        }
        Err(error) => {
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
                if state.db.save_audit_only(&entry).is_ok() {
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

// ===== PersonControlState, recovery, heads and current-host checks =====

fn deleted_person_error(person_id: &str) -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "PERSON_CONTROL_STATE_DELETED",
        format!("Person {person_id} was permanently deleted"),
    )
}

async fn synthetic_chain_owner_actor(state: &Arc<AppState>) -> Result<Actor, ApiError> {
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
        .ok_or_else(|| ApiError::internal("chain-owner root participant is missing"))?;
    Ok(Actor {
        participant: root,
        request: None,
    })
}

async fn resolve_provider_method_public_key(
    state: &Arc<AppState>,
    service_id: &str,
    verification_method: &str,
) -> Result<[u8; 32], ApiError> {
    let document = state
        .controller_resolver
        .resolve_document(service_id)
        .await
        .map_err(|error| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "DID_WEB_RESOLUTION_FAILED",
                format!("could not resolve provider signing identity: {error}"),
            )
        })?;
    let method = verify_service_did_web_method(
        &document,
        service_id,
        verification_method,
        ServiceRole::Issuer,
    )
    .map_err(|error| {
        ApiError::unprocessable("INVALID_PERSON_PROVIDER_SIGNING_KEY", error.to_string())
    })?;
    method.public_key_bytes.as_slice().try_into().map_err(|_| {
        ApiError::unprocessable(
            "INVALID_PERSON_PROVIDER_SIGNING_KEY",
            "provider verification method is not a 32-byte Ed25519 key",
        )
    })
}

async fn resolve_active_provider_public_key(
    state: &Arc<AppState>,
    provider_id: &str,
    now: u64,
) -> Result<[u8; 32], ApiError> {
    let provider = {
        let snapshot = state.snapshot().await;
        let provider = snapshot
            .person_providers
            .get(provider_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::not_found(
                    "PERSON_PROVIDER_NOT_FOUND",
                    format!("person provider {provider_id} not found"),
                )
            })?;
        if !provider.is_active_at(now) {
            return Err(ApiError::conflict(
                "PERSON_PROVIDER_NOT_ACTIVE",
                format!("person provider {provider_id} is not active"),
            ));
        }
        provider
    };
    resolve_provider_method_public_key(state, &provider.service_id, &provider.verification_method)
        .await
}

async fn legacy_pcs_registration_retired() -> ApiError {
    legacy_profile_registration_retired()
}

async fn legacy_pcs_read_retired() -> ApiError {
    legacy_profile_currentness_retired()
}

async fn legacy_recovery_transition_retired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "LEGACY_RECOVERY_TRANSITION_RETIRED",
        "legacy recovery transitions are retired for Profile Hosts",
    )
}

async fn legacy_host_credential_retired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "LEGACY_HOST_CREDENTIAL_RETIRED",
        "HostCurrentCredential is retired for Profile Hosts",
    )
}

async fn legacy_host_operation_retired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "LEGACY_HOST_CREDENTIAL_RETIRED",
        "HostOperation verification is retired for Profile Hosts",
    )
}

async fn provider_key_for_new_lifecycle(
    state: &Arc<AppState>,
    provider_id: &str,
    now: u64,
) -> Result<[u8; 32], ApiError> {
    resolve_active_provider_public_key(state, provider_id, now)
        .await
        .map_err(|error| {
            if error.status == StatusCode::NOT_FOUND {
                ApiError::conflict(
                    "PERSON_PROVIDER_NOT_ACTIVE",
                    "Provider is not active and current",
                )
            } else {
                error
            }
        })
}

async fn create_host_reservation(
    State(state): ApiState,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    reject_query(&uri)?;
    require_json_content_type(&headers)?;
    let reservation: HostReservation = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let snapshot = state.snapshot().await;
    let reservation_id = reservation.reservation_id().map_err(|error| {
        map_profile_error(transition::TransitionError::unprocessable(
            "INVALID_HOST_RESERVATION",
            error.to_string(),
        ))
    })?;
    let replay_exists = snapshot.host_reservations.contains_key(&reservation_id);
    let provider_key = if reservation.body.kind
        == chain_sdk::did_sdk::host_lifecycle::ReservationKind::Enrollment
        && !replay_exists
    {
        let provider_id = reservation.body.provider_id.clone().ok_or_else(|| {
            ApiError::unprocessable("INVALID_PROVIDER_AUTHORIZATION", "missing provider_id")
        })?;
        Some(provider_key_for_new_lifecycle(&state, &provider_id, context.block_time).await?)
    } else {
        None
    };
    drop(snapshot);
    let reservation_nonce = reservation.body.reservation_nonce.clone();
    let signing_signer = signer.clone();
    let (payload, changed) = commit_host_state(
        &state,
        &actor,
        context.block_time,
        "create_host_reservation",
        json!({"reservation_id": reservation_id, "kind": reservation.body.kind}),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::create_reservation(
                candidate,
                context,
                reservation,
                provider_key,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            match outcome.value {
                crate::profile_host::ReservationCreateOutcome::Replay(payload) => {
                    Ok((payload, false))
                }
                crate::profile_host::ReservationCreateOutcome::Pending {
                    reservation_id,
                    signing_input,
                } => {
                    let signature = signing_signer.sign(&signing_input).await?;
                    let payload = crate::profile_host::finish_bootstrap(
                        candidate,
                        &reservation_id,
                        &hex::encode(signature),
                    )
                    .map_err(map_profile_error)?;
                    Ok((payload, true))
                }
            }
        },
    )
    .await?;
    let value = serde_json::to_value(&payload).map_err(|error| {
        ApiError::internal(format!("reservation receipt serialization: {error}"))
    })?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_RESERVATION_RECEIPT_PROOF_DOMAIN,
            &reservation_nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(
        if changed {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        proof,
    ))
}

async fn activate_host_reservation_enrollment(
    State(state): ApiState,
    Path(reservation_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    reject_query(&uri)?;
    require_json_content_type(&headers)?;
    let activation: ProviderHostActivation = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let snapshot = state.snapshot().await;
    let record = profile_record(&snapshot, &reservation_id)?;
    let replay = record
        .provider_host_activation
        .as_ref()
        .is_some_and(|stored| stored == &activation)
        && snapshot
            .host_claims
            .get(&record.host_id)
            .is_some_and(|claim| {
                claim.state == chain_sdk::did_sdk::host_lifecycle::HostClaimState::Active
            });
    let provider_key = if replay {
        None
    } else {
        let provider_id = record
            .host_reservation
            .body
            .provider_id
            .clone()
            .ok_or_else(|| {
                ApiError::unprocessable(
                    "INVALID_PROVIDER_HOST_ACTIVATION",
                    "reservation has no Provider",
                )
            })?;
        Some(provider_key_for_new_lifecycle(&state, &provider_id, context.block_time).await?)
    };
    let nonce = record.host_reservation.body.reservation_nonce.clone();
    drop(snapshot);
    let command = activation.clone();
    let (payload, changed) = commit_host_state(
        &state,
        &actor,
        context.block_time,
        "activate_host_reservation_enrollment",
        json!({"reservation_id": reservation_id, "host_id": activation.host_id}),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::apply_enrollment_activation(
                candidate,
                context,
                &reservation_id,
                command,
                provider_key,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    let value = serde_json::to_value(&payload).map_err(|error| {
        ApiError::internal(format!("enrollment receipt serialization: {error}"))
    })?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_ENROLLMENT_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(
        if changed {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        proof,
    ))
}

async fn activate_host_reservation_migration(
    State(state): ApiState,
    Path(reservation_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    reject_query(&uri)?;
    require_json_content_type(&headers)?;
    let transition: RecoveryTransitionV2 = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let nonce = transition.body.nonce.clone();
    let host_id = transition.body.new_active_host.host_id.clone();
    let signing_signer = signer.clone();
    let (payload, changed) = commit_host_state(
        &state,
        &actor,
        context.block_time,
        "activate_host_reservation_migration",
        json!({"reservation_id": reservation_id, "host_id": host_id}),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::begin_migration_activation(
                candidate,
                context,
                &reservation_id,
                transition,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            match outcome.value {
                crate::profile_host::MigrationActivationOutcome::Replay(payload) => {
                    Ok((payload, false))
                }
                crate::profile_host::MigrationActivationOutcome::Pending {
                    reservation_id,
                    signing_input,
                } => {
                    let signature = signing_signer.sign(&signing_input).await?;
                    let payload = crate::profile_host::finish_migration_leaf(
                        candidate,
                        &reservation_id,
                        &hex::encode(signature),
                    )
                    .map_err(map_profile_error)?;
                    Ok((payload, true))
                }
            }
        },
    )
    .await?;
    let value = serde_json::to_value(&payload)
        .map_err(|error| ApiError::internal(format!("migration receipt serialization: {error}")))?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_MIGRATION_ACTIVATION_RECEIPT_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(
        if changed {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        proof,
    ))
}

async fn cancel_host_reservation(
    State(state): ApiState,
    Path(reservation_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    reject_query(&uri)?;
    require_json_content_type(&headers)?;
    let cancel: HostReservationCancel = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let nonce = cancel.nonce.clone();
    let (payload, changed) = commit_host_state(
        &state,
        &actor,
        context.block_time,
        "cancel_host_reservation",
        json!({"reservation_id": reservation_id}),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::apply_cancel_reservation(
                candidate,
                context,
                &reservation_id,
                cancel,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    let _ = changed;
    let value = serde_json::to_value(&payload)
        .map_err(|error| ApiError::internal(format!("cancel receipt serialization: {error}")))?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_RESERVATION_CANCEL_RECEIPT_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof))
}

async fn get_host_lifecycle_status(
    State(state): ApiState,
    Path(host_id): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<impl IntoResponse, ApiError> {
    let nonce = strict_nonce_query(&uri)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let status = crate::profile_host::lifecycle_status(
        &snapshot,
        &host_id,
        snapshot.state_version(),
        snapshot.audit_id(),
    )
    .map_err(map_profile_error)?;
    status.validate().map_err(|error| {
        ApiError::conflict("CURRENTNESS_INVARIANT_VIOLATION", error.to_string())
    })?;
    let value = serde_json::to_value(&status)
        .map_err(|error| ApiError::internal(format!("lifecycle serialization: {error}")))?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_LIFECYCLE_STATUS_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof))
}

async fn get_person_host_currentness(
    State(state): ApiState,
    Path(person_id): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<impl IntoResponse, ApiError> {
    let nonce = strict_nonce_query(&uri)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let bundle = crate::profile_host::host_currentness_bundle(
        &snapshot,
        &person_id,
        snapshot.state_version(),
        snapshot.audit_id(),
    )
    .map_err(map_profile_error)?;
    let value = serde_json::to_value(&bundle)
        .map_err(|error| ApiError::internal(format!("bundle serialization: {error}")))?;
    let proof = signer
        .sign_host_proof(
            value,
            PERSON_HOST_CURRENTNESS_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof))
}

async fn get_host_retirement_attestation(
    State(state): ApiState,
    Path(host_id): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<impl IntoResponse, ApiError> {
    let nonce = strict_nonce_query(&uri)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let leaf = crate::profile_host::retirement_attestation(&snapshot, &host_id)
        .map_err(map_profile_error)?;
    let value = serde_json::to_value(&leaf).map_err(|error| {
        ApiError::internal(format!("retirement attestation serialization: {error}"))
    })?;
    let proof = signer
        .sign_host_proof(
            value,
            HOST_RETIREMENT_ATTESTATION_READ_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof))
}

async fn get_authority_key_binding_status(
    State(state): ApiState,
    Path(key_did): Path<String>,
    OriginalUri(uri): OriginalUri,
) -> Result<impl IntoResponse, ApiError> {
    let nonce = strict_nonce_query(&uri)?;
    if chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(&key_did).is_err() {
        return Err(ApiError::invalid("key_did must be an Ed25519 did:key"));
    }
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let binding = snapshot.authority_key_bindings.get(&key_did).cloned();
    let status = AuthorityKeyBindingStatus {
        key_did: key_did.clone(),
        status: if binding.is_some() {
            AuthorityKeyBindingStatusKind::Bound
        } else {
            AuthorityKeyBindingStatusKind::Unbound
        },
        binding,
        state_version: snapshot.state_version(),
        audit_id: snapshot.audit_id(),
    };
    status.validate().map_err(|error| {
        ApiError::conflict("CURRENTNESS_INVARIANT_VIOLATION", error.to_string())
    })?;
    let value = serde_json::to_value(&status).map_err(|error| {
        ApiError::internal(format!("authority-key status serialization: {error}"))
    })?;
    let proof = signer
        .sign_host_proof(
            value,
            AUTHORITY_KEY_BINDING_STATUS_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof))
}

fn legacy_profile_currentness_retired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "LEGACY_CURRENTNESS_READ_RETIRED",
        "legacy Person/current-Host currentness is retired for Profile Hosts",
    )
}

fn legacy_profile_registration_retired() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "LEGACY_PCS_REGISTRATION_RETIRED",
        "standalone PCS registration is retired for Profile Hosts",
    )
}

/// `GET /person-control-states/{person_id}?nonce=...` — attested authority/head read.
async fn get_person_control_state(
    State(state): ApiState,
    Path(person_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedPersonControlState>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    if is_profile_person(&snapshot, &person_id) {
        return Err(legacy_profile_currentness_retired());
    }
    if snapshot.person_deletion_tombstones.contains_key(&person_id) {
        return Err(deleted_person_error(&person_id));
    }
    let state_record = snapshot
        .person_control_states
        .get(&person_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                format!("no PersonControlState for {person_id}"),
            )
        })?;
    let (state_json, proof) = attest_record(
        signer,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        &nonce,
        &state_record,
    )
    .await?;
    Ok(Json(AttestedPersonControlState { state_json, proof }))
}

/// `POST /person-control-states?nonce=...` — Provider-signed epoch-1 registration.
async fn register_person_control_state(
    State(state): ApiState,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?.clone();
    let raw_value: Value = parse_body(&body)?;
    if raw_value.get("profile").and_then(Value::as_str)
        == Some("aimail.provider-host-activation/v1")
    {
        return Err(legacy_profile_registration_retired());
    }
    let registration: InitialRegistration = serde_json::from_value(raw_value)
        .map_err(|error| ApiError::invalid(format!("invalid body: {error}")))?;
    {
        let snapshot = state.snapshot().await;
        if snapshot
            .host_claims
            .contains_key(&registration.body.active_host.host_id)
            || is_profile_person(&snapshot, &registration.body.person_id)
        {
            return Err(legacy_profile_registration_retired());
        }
    }
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let provider_public_key = resolve_active_provider_public_key(
        &state,
        &registration.body.provider_id,
        context.block_time,
    )
    .await?;
    let person_id = registration.body.person_id.clone();
    let provider_id = registration.body.provider_id.clone();
    let command = transition::RegisterPersonControlStateCommand {
        registration,
        provider_public_key,
    };
    let commit_context = context.clone();
    let (record, changed) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "register_person_control_state",
        json!({"person_id": person_id, "provider_id": provider_id}),
        move |state| {
            let outcome =
                transition::apply_register_person_control_state(state, &commit_context, command)
                    .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            "PersonControlStateRegistered",
            None,
            None,
            json!({"person_id": record.person_id, "epoch": record.epoch}),
        ));
    }
    let (state_json, proof) = attest_record(
        &signer,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        &nonce,
        &record,
    )
    .await?;
    let status = if changed {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(AttestedPersonControlState { state_json, proof }),
    ))
}

/// `POST /person-control-states/{person_id}/recovery-transitions`.
async fn submit_recovery_transition(
    State(state): ApiState,
    Path(person_id): Path<String>,
    body: Bytes,
) -> Result<Json<AttestedRecoveryTransitionReceipt>, ApiError> {
    {
        let snapshot = state.snapshot().await;
        if is_profile_person(&snapshot, &person_id) {
            return Err(ApiError::new(
                StatusCode::GONE,
                "LEGACY_RECOVERY_TRANSITION_RETIRED",
                "legacy recovery transitions are retired for Profile Hosts",
            ));
        }
    }
    let transition: RecoveryTransition = parse_body(&body)?;
    if transition.body.person_id != person_id {
        return Err(ApiError::invalid(
            "recovery transition body person_id does not match the path",
        ));
    }
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let nonce = transition.body.nonce.clone();
    let audit_person_id = person_id.clone();
    let command = transition::RecoveryTransitionCommand { transition };
    let commit_context = context.clone();
    let (outcome, changed) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "recovery_transition",
        json!({"person_id": audit_person_id}),
        move |state| {
            let outcome = transition::apply_recovery_transition(state, &commit_context, command)
                .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    let (_record, receipt) = outcome;
    if changed {
        state.emit(event(
            "RecoveryTransitionAccepted",
            None,
            None,
            json!({
                "person_id": receipt.person_id,
                "epoch": receipt.current_epoch,
                "transition_digest": receipt.transition_digest,
            }),
        ));
    }
    let (receipt_json, proof) = attest_record(
        &signer,
        RECOVERY_TRANSITION_RECEIPT_ATTESTATION_DOMAIN,
        &nonce,
        &receipt,
    )
    .await?;
    Ok(Json(AttestedRecoveryTransitionReceipt {
        receipt_json,
        proof,
    }))
}

/// `POST /person-control-states/{person_id}/deletions?nonce=...` — permanent Person deletion.
///
/// The current HostKey and current recovery authority must both sign the exact current state.
/// The response receipt is attested under the query nonce. An exact replay of the accepted signed
/// deletion returns the stored receipt and is not subject to the first-acceptance freshness
/// window; a different deletion for the same Person conflicts.
async fn delete_person_control_state_legacy(
    State(state): ApiState,
    Path(person_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<AttestedPersonDeletionReceipt>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let deletion: PersonDeletion = parse_body(&body)?;
    if deletion.body.person_id != person_id {
        return Err(ApiError::invalid(
            "deletion body person_id does not match the path",
        ));
    }
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let audit_person_id = person_id.clone();
    let deletion_digest = deletion
        .deletion_digest()
        .map_err(|error| ApiError::from(transition::map_person_control_error(error)))?;
    let command = transition::PersonDeletionCommand { deletion };
    let commit_context = context.clone();
    let (receipt, changed) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "delete_person_control_state",
        json!({
            "person_id": audit_person_id,
            "deletion_digest": deletion_digest,
        }),
        move |state| {
            let outcome = transition::apply_person_deletion(state, &commit_context, command)
                .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            "PersonControlStateDeleted",
            None,
            None,
            json!({
                "person_id": receipt.person_id,
                "host_id": receipt.host_id,
                "previous_epoch": receipt.previous_epoch,
                "retired_at": receipt.retired_at,
                "deletion_digest": receipt.deletion_digest,
            }),
        ));
    }
    let (receipt_json, proof) = attest_record(
        &signer,
        PERSON_DELETION_RECEIPT_ATTESTATION_DOMAIN,
        &nonce,
        &receipt,
    )
    .await?;
    Ok(Json(AttestedPersonDeletionReceipt {
        receipt_json,
        proof,
    }))
}

fn is_profile_person(state: &ServiceState, person_id: &str) -> bool {
    state.person_tombstones.contains_key(person_id)
        || state
            .host_claims
            .values()
            .any(|claim| claim.person_id == person_id)
        || state
            .person_control_states
            .get(person_id)
            .is_some_and(|pcs| state.host_claims.contains_key(&pcs.active_host.host_id))
}

/// `POST /person-control-states/{person_id}/deletions` — Profile Host Person deletion.
async fn delete_profile_person_control_state(
    state: &Arc<AppState>,
    person_id: &str,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Response, ApiError> {
    if !query.is_empty() {
        return Err(ApiError::invalid(
            "Profile Person deletion accepts no query parameters",
        ));
    }
    require_json_content_type(headers)?;
    let deletion: PersonDeletion = parse_body(body)?;
    if deletion.body.person_id != person_id {
        return Err(ApiError::invalid(
            "deletion body person_id does not match the path",
        ));
    }
    let signer = require_attestation(state)?.clone();
    let actor = synthetic_chain_owner_actor(state).await?;
    let context = transition_context(state, now_unix());
    let nonce = deletion.body.nonce.clone();
    let signing_signer = signer.clone();
    let deletion_command = deletion.clone();
    let (payload, changed) = commit_host_state(
        state,
        &actor,
        context.block_time,
        "delete_profile_person_control_state",
        json!({"person_id": person_id}),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::begin_profile_person_deletion(
                candidate,
                context,
                deletion_command,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            match outcome.value {
                crate::profile_host::PersonDeletionOutcome::Replay(payload) => Ok((payload, false)),
                crate::profile_host::PersonDeletionOutcome::Pending {
                    nonce,
                    signing_input,
                } => {
                    let signature = signing_signer.sign(&signing_input).await?;
                    let payload = crate::profile_host::finish_person_deletion(
                        candidate,
                        &nonce,
                        &hex::encode(signature),
                    )
                    .map_err(map_profile_error)?;
                    Ok((payload, true))
                }
            }
        },
    )
    .await?;
    let _ = changed;
    let value = serde_json::to_value(&payload)
        .map_err(|error| ApiError::internal(format!("deletion result serialization: {error}")))?;
    let proof = signer
        .sign_host_proof(
            value,
            PERSON_DELETION_RESULT_PROOF_DOMAIN,
            &nonce,
            now_unix(),
        )
        .await?;
    Ok(proof_response(StatusCode::OK, proof).into_response())
}

async fn delete_person_control_state(
    State(state): ApiState,
    Path(person_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    delete_profile_person_control_state(&state, &person_id, &query, &headers, &body).await
}

async fn anchor_profile_backup_head(
    state: &Arc<AppState>,
    backup_set_id: &str,
    anchor: BackupHeadAnchor,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    reject_query(uri)?;
    require_json_content_type(headers)?;
    let signer = require_attestation(state)?.clone();
    let actor = synthetic_chain_owner_actor(state).await?;
    let context = transition_context(state, now_unix());
    let nonce = anchor.body.nonce.clone();
    let person_id = anchor.body.person_id.clone();
    let revision = anchor.body.revision;
    let backup_set = backup_set_id.to_string();
    let (record, changed) = commit_host_state(
        state,
        &actor,
        context.block_time,
        "anchor_backup_head",
        json!({
            "person_id": person_id,
            "backup_set_id": backup_set_id,
            "revision": revision,
        }),
        async move |candidate, context, state_version, audit_id| {
            let outcome = crate::profile_host::apply_backup_head(
                candidate,
                context,
                &backup_set,
                anchor,
                state_version,
                audit_id,
            )
            .map_err(map_profile_error)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            "BackupHeadAnchored",
            None,
            None,
            json!({
                "person_id": record.person_id,
                "backup_set_id": backup_set_id,
                "revision": revision,
            }),
        ));
    }
    let (state_json, proof) = attest_record(
        &signer,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        &nonce,
        &record,
    )
    .await?;
    Ok((
        proof_headers(),
        Json(AttestedPersonControlState { state_json, proof }),
    )
        .into_response())
}

/// `PUT /backup-heads/{backup_set_id}` — current-Host-signed catalog head anchor.
async fn anchor_backup_head(
    State(state): ApiState,
    Path(backup_set_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let anchor: BackupHeadAnchor = parse_body(&body)?;
    if anchor.body.backup_set_id != backup_set_id {
        return Err(ApiError::invalid(
            "backup head body backup_set_id does not match the path",
        ));
    }
    anchor_profile_backup_head(&state, &backup_set_id, anchor, &uri, &headers).await
}

async fn anchor_backup_head_legacy(
    State(state): ApiState,
    Path(backup_set_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let anchor: BackupHeadAnchor = parse_body(&body)?;
    if anchor.body.backup_set_id != backup_set_id {
        return Err(ApiError::invalid(
            "backup head body backup_set_id does not match the path",
        ));
    }
    {
        let snapshot = state.snapshot().await;
        if is_profile_person(&snapshot, &anchor.body.person_id)
            || snapshot
                .person_control_states
                .get(&anchor.body.person_id)
                .is_some_and(|pcs| snapshot.host_claims.contains_key(&pcs.active_host.host_id))
        {
            drop(snapshot);
            return anchor_profile_backup_head(&state, &backup_set_id, anchor, &uri, &headers)
                .await;
        }
    }
    let signer = require_attestation(&state)?.clone();
    let actor = synthetic_chain_owner_actor(&state).await?;
    let context = transition_context(&state, now_unix());
    let nonce = anchor.body.nonce.clone();
    let person_id = anchor.body.person_id.clone();
    let revision = anchor.body.revision;
    let command = transition::BackupHeadAnchorCommand { anchor };
    let commit_context = context.clone();
    let (record, changed) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "anchor_backup_head",
        json!({
            "person_id": person_id,
            "backup_set_id": backup_set_id,
            "revision": revision,
        }),
        move |state| {
            let outcome = transition::apply_backup_head_anchor(state, &commit_context, command)
                .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            "BackupHeadAnchored",
            None,
            None,
            json!({
                "person_id": record.person_id,
                "backup_set_id": record.active_backup_set_id,
                "revision": revision,
            }),
        ));
    }
    let (state_json, proof) = attest_record(
        &signer,
        PERSON_CONTROL_STATE_ATTESTATION_DOMAIN,
        &nonce,
        &record,
    )
    .await?;
    Ok(Json(AttestedPersonControlState { state_json, proof }).into_response())
}

/// `POST /host-current-credentials` — short-lived credential for ordinary Person operations only.
async fn issue_host_current_credential(
    State(state): ApiState,
    body: Bytes,
) -> Result<Json<AttestedHostCurrentCredential>, ApiError> {
    let request: HostCurrentCredentialRequest = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let now = now_unix();
    let snapshot = state.snapshot().await;
    if is_profile_person(&snapshot, &request.body.person_id) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "LEGACY_HOST_CREDENTIAL_RETIRED",
            "HostCurrentCredential is retired for Profile Hosts",
        ));
    }
    if snapshot
        .person_deletion_tombstones
        .contains_key(&request.body.person_id)
    {
        return Err(deleted_person_error(&request.body.person_id));
    }
    let record = snapshot
        .person_control_states
        .get(&request.body.person_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                format!("no PersonControlState for {}", request.body.person_id),
            )
        })?;
    request
        .verify_for_state(&record)
        .map_err(|error| ApiError::from(transition::map_person_control_error(error)))?;
    crate::host_identity::validate_active_host_evidence(&snapshot, &record.active_host, now)
        .map_err(|reason| ApiError::unprocessable("PERSON_HOST_EVIDENCE_INVALID", reason))?;
    let credential = HostCurrentCredential::issue(&record, now)
        .map_err(|error| ApiError::from(transition::map_person_control_error(error)))?;
    let (credential_json, proof) = attest_record(
        &signer,
        HOST_CURRENT_CREDENTIAL_ATTESTATION_DOMAIN,
        &request.body.nonce,
        &credential,
    )
    .await?;
    Ok(Json(AttestedHostCurrentCredential {
        credential_json,
        proof,
    }))
}

/// `POST /host-operations/verify` — online current-Host check for a high-risk operation.
async fn verify_host_operation(
    State(state): ApiState,
    body: Bytes,
) -> Result<Json<AttestedHostOperationVerification>, ApiError> {
    let operation: HostOperation = parse_body(&body)?;
    let signer = require_attestation(&state)?.clone();
    let now = now_unix();
    let snapshot = state.snapshot().await;
    if is_profile_person(&snapshot, &operation.body.person_id) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "LEGACY_HOST_CREDENTIAL_RETIRED",
            "HostOperation verification is retired for Profile Hosts",
        ));
    }
    if snapshot
        .person_deletion_tombstones
        .contains_key(&operation.body.person_id)
    {
        return Err(deleted_person_error(&operation.body.person_id));
    }
    let record = snapshot
        .person_control_states
        .get(&operation.body.person_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "PERSON_CONTROL_STATE_NOT_FOUND",
                format!("no PersonControlState for {}", operation.body.person_id),
            )
        })?;
    operation
        .verify_for_state(&record, now)
        .map_err(|error| ApiError::from(transition::map_person_control_error(error)))?;
    crate::host_identity::validate_active_host_evidence(&snapshot, &record.active_host, now)
        .map_err(|reason| ApiError::unprocessable("PERSON_HOST_EVIDENCE_INVALID", reason))?;
    let verification = HostOperationVerification::issue(&operation.body, &record)
        .map_err(|error| ApiError::from(transition::map_person_control_error(error)))?;
    let (verification_json, proof) = attest_record(
        &signer,
        HOST_OPERATION_VERIFICATION_ATTESTATION_DOMAIN,
        &operation.body.nonce,
        &verification,
    )
    .await?;
    Ok(Json(AttestedHostOperationVerification {
        verification_json,
        proof,
    }))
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
    let context = transition_context(&state, now_unix());
    transition::authorize_service_host_binding(
        &snapshot,
        &transition_actor(&actor),
        &context,
        &request.service_id,
    )?;
    let claims = HostBindingClaims {
        issuer: signer.signer_did().to_string(),
        subject_kind: "service".into(),
        subject_id: request.service_id,
        host_id: request.host_id,
        role: None,
        scope: None,
        workspace: None,
        valid_from: context.block_time.max(1),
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
    let context = transition_context(&state, now_unix());
    validate_authority_host_binding_claims(
        &request.claims,
        "service",
        signer.signer_did(),
        &host.host_ref(),
        context.block_time,
    )?;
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
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_kind": &binding.claims.subject_kind,
        "subject_id": &binding.claims.subject_id,
        "host_id": &binding.claims.host_id,
        "issuer": &binding.claims.issuer,
        "initial_host_key_binding_hash": &binding.claims.initial_host_key_binding_hash,
    });
    let command = transition::IssueServiceHostBindingCommand {
        actor: transition_actor(&actor),
        binding: binding.clone(),
    };
    let _ = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "issue_service_host_binding",
        audit_params,
        move |live_state| {
            let outcome =
                transition::apply_issue_service_host_binding(live_state, &context, command)
                    .map_err(ApiError::from)?;
            Ok(((), outcome.changed))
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
    let audit_params = match snapshot.host_bindings.get(&binding_hash) {
        Some(existing) => json!({
            "binding_hash": &binding_hash,
            "subject_id": &existing.subject_id,
            "subject_kind": &existing.subject_kind,
            "host_id": &existing.host_id,
        }),
        None => json!({"binding_hash": &binding_hash}),
    };
    drop(snapshot);
    let context = transition_context(&state, now_unix());
    let command = transition::RevokeServiceHostBindingCommand {
        actor: transition_actor(&actor),
        binding_hash: binding_hash.clone(),
    };
    let (revoked, _) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "revoke_service_host_binding",
        audit_params,
        move |live_state| {
            let outcome =
                transition::apply_revoke_service_host_binding(live_state, &context, command)
                    .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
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
    transition::active_participant(&snapshot, request.participant_id)?;
    let context = transition_context(&state, now_unix());
    let claims = HostBindingClaims {
        issuer: signer.signer_did().to_string(),
        subject_kind: "participant".into(),
        subject_id: request.participant_id.to_string(),
        host_id: request.host_id,
        role: None,
        scope: None,
        workspace: None,
        valid_from: context.block_time.max(1),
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
    let context = transition_context(&state, now_unix());
    validate_authority_host_binding_claims(
        &request.claims,
        "participant",
        signer.signer_did(),
        &host.host_ref(),
        context.block_time,
    )?;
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
    let audit_params = json!({
        "binding_hash": &binding_hash,
        "subject_kind": &binding.claims.subject_kind,
        "subject_id": &binding.claims.subject_id,
        "host_id": &binding.claims.host_id,
        "issuer": &binding.claims.issuer,
        "initial_host_key_binding_hash": &binding.claims.initial_host_key_binding_hash,
    });
    let command = transition::IssueParticipantHostBindingCommand {
        actor: transition_actor(&actor),
        binding: binding.clone(),
    };
    let _ = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "issue_participant_host_binding",
        audit_params,
        move |live_state| {
            let outcome =
                transition::apply_issue_participant_host_binding(live_state, &context, command)
                    .map_err(ApiError::from)?;
            Ok(((), outcome.changed))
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
    let audit_params = match snapshot.host_bindings.get(&binding_hash) {
        Some(existing) => json!({
            "binding_hash": &binding_hash,
            "subject_id": &existing.subject_id,
            "subject_kind": &existing.subject_kind,
            "host_id": &existing.host_id,
        }),
        None => json!({"binding_hash": &binding_hash}),
    };
    drop(snapshot);
    let context = transition_context(&state, now_unix());
    let command = transition::RevokeParticipantHostBindingCommand {
        actor: transition_actor(&actor),
        binding_hash: binding_hash.clone(),
    };
    let (revoked, _) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "revoke_participant_host_binding",
        audit_params,
        move |live_state| {
            let outcome =
                transition::apply_revoke_participant_host_binding(live_state, &context, command)
                    .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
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
    if anchor.profile.as_deref() == Some("host.identity-anchor/v3")
        || (anchor.anchor_type == AnchorType::HostIdentityAnchor
            && snapshot.host_claims.contains_key(&anchor.issuer_did))
    {
        return Err(ApiError::conflict(
            "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
            "legacy anchor attestation is closed for Profile Host HIA v3",
        ));
    }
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
    let candidates = snapshot.anchor_ids_for_subject(&subject);
    let anchors = candidates
        .into_iter()
        .flat_map(|ids| ids.iter())
        .filter_map(|anchor_id| snapshot.anchors.get(anchor_id))
        .filter(|anchor| anchor_type.is_none_or(|value| anchor.anchor_type.as_str() == value))
        .filter(|anchor| submitter_id.is_none_or(|value| anchor.submitter_id == value))
        .filter(|anchor| issuer_did.is_none_or(|value| &anchor.issuer_did == value))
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

fn requires_service_id(anchor_type: &AnchorType) -> bool {
    matches!(
        anchor_type,
        AnchorType::EmailBinding | AnchorType::DomainControl
    )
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
    let raw: Value = parse_body(&body)?;
    let mut candidate_host_ids = Vec::new();
    if let Some(host_id) = raw.get("host_id").and_then(Value::as_str) {
        candidate_host_ids.push(host_id.to_string());
    }
    if let Some(host_id) = raw
        .pointer("/claim/host_key_binding/host_id")
        .and_then(Value::as_str)
    {
        candidate_host_ids.push(host_id.to_string());
    }
    for pointer in ["/subject/value", "/issuer_host/host_id", "/subject_host"] {
        if let Some(host_id) = raw.pointer(pointer).and_then(Value::as_str) {
            candidate_host_ids.push(host_id.to_string());
        }
    }
    let candidate_profile = raw.get("profile").and_then(Value::as_str);
    let hia_candidate = candidate_profile
        .is_some_and(|profile| profile.starts_with("host.identity-anchor/"))
        || raw.get("claim").is_some_and(Value::is_object)
        || raw.pointer("/anchor_type/kind").and_then(Value::as_str) == Some("HostIdentityAnchor");
    if hia_candidate {
        let snapshot = state.snapshot().await;
        transition::ensure_generic_hia_management_allowed(
            &snapshot,
            candidate_profile,
            &candidate_host_ids,
        )?;
    }
    let request: CreateAnchorBody = serde_json::from_value(raw)
        .map_err(|error| ApiError::invalid(format!("invalid body: {error}")))?;
    transition::ensure_anchor_type_issuable(&request.anchor_type)?;
    if request.anchor_type == AnchorType::HostIdentityAnchor {
        let mut host_ids = candidate_host_ids;
        if let Some(AnchorSubject::Host(host_id)) = request.subject.as_ref() {
            host_ids.push(host_id.clone());
        }
        if let Some(host) = request.issuer_host.as_ref() {
            host_ids.push(host.host_id.clone());
        }
        if let Some(host_id) = request.subject_host.as_deref() {
            host_ids.push(host_id.to_string());
        }
        let snapshot = state.snapshot().await;
        transition::ensure_generic_hia_management_allowed(
            &snapshot,
            request.profile.as_deref(),
            &host_ids,
        )?;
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
    let event_anchor_type = request.anchor_type.clone();
    let event_service_id = request.service_id.clone();
    let audit_params = json!({
        "anchor_type": &request.anchor_type,
        "payload_hash": &request.payload_hash,
        "valid_until": request.valid_until,
        "subject": &request.subject,
        "public_payload": &request.public_payload,
        "service_id": &request.service_id,
        "issuer_did": actor.did(),
        "idempotency_key": &request.idempotency_key,
        "profile": &request.profile,
        "issuer_host": &request.issuer_host,
        "issuer_host_proof": &request.issuer_host_proof,
        "subject_host": &request.subject_host
    });
    let command = transition::CreateAnchorCommand {
        actor: transition_actor(&actor),
        anchor_type: request.anchor_type,
        payload_hash: request.payload_hash,
        valid_until: request.valid_until,
        subject: request.subject,
        public_payload: request.public_payload,
        service_id: request.service_id,
        idempotency_key: request.idempotency_key,
        profile: request.profile,
        issuer_host: request.issuer_host,
        issuer_host_proof: request.issuer_host_proof,
        subject_host: request.subject_host,
    };
    let context = transition_context(&state, now_unix());
    let (anchor_id, created) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "create_anchor",
        audit_params,
        move |state| {
            let outcome = transition::apply_create_anchor(state, &context, command)
                .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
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
    let actor = Actor {
        participant: root,
        request: None,
    };

    if !snapshot.service_identities.contains_key(&own_service_id) {
        let service_id = own_service_id.clone();
        let command = transition::EnsureOwnServiceIdentityCommand {
            actor: transition_actor(&actor),
            service_id: service_id.clone(),
        };
        let context = transition_context(state, now_unix());
        commit(
            state,
            &actor,
            context.block_time,
            "register_service",
            json!({"service_id": &service_id, "service_kind": "chain_owner"}),
            move |live| {
                transition::apply_ensure_own_service_identity(live, &context, command)
                    .map_err(ApiError::from)?;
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
    let service_id_for_commit = own_service_id;
    let command = transition::EnsureOwnHostAnchorCommand {
        actor: transition_actor(&actor),
        service_id: service_id_for_commit.clone(),
        host_id: host_id.clone(),
        binding,
        payload_hash,
        public_payload,
        valid_until,
    };
    let context = transition_context(state, now);
    commit(
        state,
        &actor,
        context.block_time,
        "ensure_own_service_host",
        json!({
            "service_id": &service_id_for_commit,
            "host_id": &host_id,
            "binding_hash": &binding_hash,
        }),
        move |live| {
            transition::apply_ensure_own_host_anchor(live, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
    )
    .await?;
    Ok(())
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
    {
        let raw: Value = parse_body(&body)?;
        if raw.get("profile").and_then(Value::as_str) == Some("host.identity-anchor/v3") {
            return Err(ApiError::conflict(
                "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
                "HIA v3 is accepted only by Profile Host activation",
            ));
        }
        let host_id = raw
            .pointer("/claim/host_key_binding/host_id")
            .and_then(Value::as_str);
        let snapshot = state.snapshot().await;
        if host_id.is_some_and(|host_id| {
            snapshot.host_claims.contains_key(host_id)
                || snapshot.anchors.values().any(|anchor| {
                    anchor.profile.as_deref() == Some("host.identity-anchor/v3")
                        && anchor.issuer_did == host_id
                })
        }) {
            return Err(ApiError::conflict(
                "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
                "legacy HIA registration is closed for Profile Hosts",
            ));
        }
    }
    let anchor: HostIdentityAnchor = parse_body(&body)?;
    let now = now_unix();
    let host_id = anchor.claim.host_key_binding.host_id.clone();
    let snapshot = state.snapshot().await;
    let issuer_authorities = service_issuer_authorities(&state, &snapshot, now).await;
    drop(snapshot);
    let observation = transition::HostIdentityAuthorityObservation {
        service_host_binding_authority,
        service_issuer_did_keys: issuer_authorities,
    };
    let payload_hash = anchor
        .claim
        .claim_hash()
        .map_err(map_host_identity_anchor_error)?;
    let host_key_binding_hash = anchor.claim.host_key_binding.binding_hash();
    let audit_params = json!({
        "anchor_type": &AnchorType::HostIdentityAnchor,
        "host_id": &host_id,
        "host_key_binding_hash": &host_key_binding_hash,
        "payload_hash": &payload_hash,
    });
    let command = transition::RegisterHostIdentityAnchorCommand {
        actor: transition_actor(&actor),
        anchor: anchor.clone(),
    };
    let context = transition_context(&state, now);
    let anchor_id = commit_outcome_async(
        &state,
        &actor,
        context.block_time,
        "register_host_identity_anchor",
        audit_params,
        async move |live_state| {
            let outcome = transition::apply_register_host_identity_anchor(
                live_state,
                &context,
                command,
                &observation,
            )
            .await
            .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?
    .0;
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
        if snapshot.host_claims.contains_key(&host_id)
            || snapshot.anchors.values().any(|anchor| {
                anchor.profile.as_deref() == Some("host.identity-anchor/v3")
                    && (anchor.issuer_did == host_id
                        || matches!(anchor.subject.as_ref(), Some(AnchorSubject::Host(value)) if value == &host_id))
            })
        {
            return Err(legacy_profile_currentness_retired());
        }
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
    let command = transition::RevokeAnchorCommand {
        actor: transition_actor(&actor),
        anchor_id: anchor_id.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "revoke_anchor",
        json!({"anchor_id": anchor_id}),
        move |state| {
            transition::apply_revoke_anchor(state, &context, command).map_err(ApiError::from)?;
            Ok(())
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
    let request: RenewAnchorBody = parse_body(&body)?;
    let valid_until = request
        .new_valid_until
        .or(request.valid_until)
        .ok_or_else(|| ApiError::invalid("valid_until or new_valid_until is required"))?;
    let command = transition::RenewAnchorCommand {
        actor: transition_actor(&actor),
        anchor_id: anchor_id.clone(),
        valid_until,
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "renew_anchor",
        json!({"anchor_id": anchor_id, "valid_until": valid_until}),
        move |state| {
            transition::apply_renew_anchor(state, &context, command).map_err(ApiError::from)?;
            Ok(())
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
    let now = now_unix();
    let fields = RegistrationFields {
        participant_id: expected,
        controller_did: request.controller_did.clone(),
        operator: request.operator.clone(),
        chain_role: request.chain_role,
        business_types: request.business_types.clone(),
        authorized_domains: request.authorized_domains.clone(),
    };
    let proof = verify_registration_proof(&signature, &fields, now, DEFAULT_MAX_CLOCK_SKEW_SECS)?;
    verify_controller_did_binding(&state, &fields.controller_did, proof.signer_did.as_deref())
        .await?;
    let consumed_proof = proof_fingerprint(&signature);
    let record = build_participant_record(&fields)?;
    let command = transition::RegisterParticipantCommand {
        actor: transition_actor(&actor),
        record,
        expected_participant_id: expected,
    };
    let context = transition_context(&state, now);
    let id = commit_with_optional_proof(
        &state,
        &actor,
        context.block_time,
        "register_participant",
        json!({
            "participant_id": expected,
            "controller_did": fields.controller_did,
            "operator": fields.operator,
            "chain_role": fields.chain_role
        }),
        Some(&consumed_proof),
        move |state| {
            let outcome = transition::apply_register_participant(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(outcome.value)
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
    let command = transition::DeactivateParticipantCommand {
        actor: transition_actor(&actor),
        participant_id,
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "deactivate_participant",
        json!({"participant_id": participant_id}),
        move |state| {
            transition::apply_deactivate_participant(state, &context, command)
                .map_err(ApiError::from)?;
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
    let command = transition::UpdateDomainsCommand {
        actor: transition_actor(&actor),
        participant_id,
        domains: request.domains.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "update_authorized_domains",
        json!({"participant_id": participant_id, "domains": request.domains}),
        move |state| {
            transition::apply_update_domains(state, &context, command).map_err(ApiError::from)?;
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
    let now = now_unix();
    let signature = decode_signature_hex(&request.new_did_signature)?;
    let proof =
        verify_controller_did_proof(&signature, participant_id, now, DEFAULT_MAX_CLOCK_SKEW_SECS)?;
    if proof.new_controller_did.as_deref() != Some(new_did.as_str()) {
        return Err(ApiError::unprocessable(
            "INVALID_DID_SIGNATURE",
            "proof DID mismatch",
        ));
    }
    verify_controller_did_binding(&state, &new_did, proof.signer_did.as_deref()).await?;
    let consumed_proof = proof_fingerprint(&signature);
    let event_did = new_did.clone();
    let command = transition::UpdateControllerDidCommand {
        actor: transition_actor(&actor),
        participant_id,
        new_controller_did: new_did.clone(),
    };
    let context = transition_context(&state, now);
    commit_with_optional_proof(
        &state,
        &actor,
        context.block_time,
        "update_controller_did",
        json!({"participant_id": participant_id, "new_controller_did": new_did}),
        Some(&consumed_proof),
        move |state| {
            transition::apply_update_controller_did(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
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
    let now = now_unix();
    let signature = decode_signature_hex(&request.new_did_signature)?;
    let proof =
        verify_controller_did_proof(&signature, participant_id, now, DEFAULT_MAX_CLOCK_SKEW_SECS)?;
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
    let command = transition::ForceControllerDidCommand {
        actor: transition_actor(&actor),
        participant_id,
        new_controller_did: new_did.clone(),
    };
    let context = transition_context(&state, now);
    commit_with_optional_proof(
        &state,
        &actor,
        context.block_time,
        "force_update_controller_did",
        json!({"participant_id": participant_id, "new_controller_did": new_did}),
        Some(&consumed_proof),
        move |state| {
            transition::apply_force_controller_did(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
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
    let now = now_unix();
    let signature = decode_signature_hex(&request.new_operator_signature)?;
    let proof = verify_operator_rotation_proof(
        &signature,
        participant_id,
        now,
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
    let consumed_proof = proof_fingerprint(&signature);
    let command = transition::UpdateOperatorCommand {
        actor: transition_actor(&actor),
        participant_id,
        new_operator: new_operator.clone(),
    };
    let context = transition_context(&state, now);
    commit_with_optional_proof(
        &state,
        &actor,
        context.block_time,
        "update_operator",
        json!({"participant_id": participant_id, "new_operator": new_operator}),
        Some(&consumed_proof),
        move |state| {
            transition::apply_update_operator(state, &context, command).map_err(ApiError::from)?;
            Ok(())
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
    transition::ensure_anchor_type_issuable(&request.anchor_type)?;
    let anchor_type = request.anchor_type.clone();
    let command = transition::RegisterAnchorTypeCommand {
        actor: transition_actor(&actor),
        anchor_type: anchor_type.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "register_anchor_type",
        json!({"anchor_type": anchor_type}),
        move |state| {
            transition::apply_register_anchor_type(state, &context, command)
                .map_err(ApiError::from)?;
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
    let command = transition::RegisterBusinessTypeCommand {
        actor: transition_actor(&actor),
        business_type,
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "register_business_type",
        json!({"business_type": business_type}),
        move |state| {
            transition::apply_register_business_type(state, &context, command)
                .map_err(ApiError::from)?;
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
    let issuer_did = request.issuer_did.clone();
    let subject_did = request.subject_did.clone();
    let vc_type = request.vc_type.clone();
    let vc_hash = request.vc_hash.clone();
    let valid_until = request.valid_until;
    let actor_did = actor.did().to_string();
    let actor_id = actor.id();
    let issuer_did_for_event = issuer_did.clone();
    let actor_did_for_event = actor_did.clone();
    let consumed_proof = proof_fingerprint(&authorization);
    let command = transition::SubmitDelegatedAnchorCommand {
        actor: transition_actor(&actor),
        issuer_did: issuer_did.clone(),
        subject_did: subject_did.clone(),
        vc_type: vc_type.clone(),
        vc_hash: vc_hash.clone(),
        valid_until,
    };
    let context = transition_context(&state, now);
    let anchor_id = commit_with_optional_proof(
        &state,
        &actor,
        context.block_time,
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
            let outcome = transition::apply_submit_delegated_anchor(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(outcome.value)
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
    let did = request.did.clone();
    let doc_hash = request.doc_hash.clone();
    let command = transition::CreateDidCommand {
        actor: transition_actor(&actor),
        did: did.clone(),
        doc_hash: doc_hash.clone(),
        owner: request.owner,
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "create_did",
        json!({"did": did, "doc_hash": doc_hash}),
        move |state| {
            transition::apply_create_did(state, &context, command).map_err(ApiError::from)?;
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
    let command = transition::UpdateDidCommand {
        actor: transition_actor(&actor),
        did: did.clone(),
        new_hash: new_hash.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "update_did",
        json!({"did": did, "doc_hash": new_hash}),
        move |state| {
            transition::apply_update_did(state, &context, command).map_err(ApiError::from)?;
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
    let command = transition::DeleteDidCommand {
        actor: transition_actor(&actor),
        did: did.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "delete_did",
        json!({"did": did}),
        move |state| {
            transition::apply_delete_did(state, &context, command).map_err(ApiError::from)?;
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
#[serde(deny_unknown_fields)]
struct SnapshotManifest {
    version: String,
    exported_at: u64,
    state_hash: String,
    state_version: u64,
    audit_head: String,
    audit_id: u64,
    authority_floor_version: u64,
    authority_floor_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    manifest: SnapshotManifest,
    state: ServiceState,
    authority_floor: crate::profile_host_state::AuthorityFloor,
    audit: Vec<AuditEntry>,
    signer: String,
    signature: String,
}

fn snapshot_signing_input(manifest: &SnapshotManifest) -> Result<Vec<u8>, ApiError> {
    let canonical = chain_sdk::canonical_json(manifest)
        .map_err(|error| ApiError::internal(format!("snapshot manifest: {error}")))?;
    let mut input = b"chain-owner-snapshot/v4".to_vec();
    input.push(0);
    input.extend_from_slice(&canonical);
    Ok(input)
}

async fn snapshot(State(state): ApiState, headers: HeaderMap) -> Result<Json<Snapshot>, ApiError> {
    require_admin(&state, &headers)?;
    let signer = require_attestation(&state)?;
    let (snapshot_state, floor, audit, audit_head) = {
        let guard = state.state.read().await;
        let snapshot_state = guard.clone();
        let floor = crate::profile_host_state::AuthorityFloor::from_state(snapshot_state.state());
        let audit = if state.config.snapshot.include_audit {
            state.db.list_all_audit()?
        } else {
            Vec::new()
        };
        let audit_head = state.audit_head().await;
        (snapshot_state, floor, audit, audit_head)
    };
    let state_hash = snapshot_state.hash().to_string();
    let floor_digest = crate::db::floor_digest(&floor)?;
    let manifest = SnapshotManifest {
        version: "chain-owner-snapshot/4".into(),
        exported_at: now_unix(),
        state_hash,
        state_version: snapshot_state.state_version(),
        audit_head,
        audit_id: snapshot_state.audit_id(),
        authority_floor_version: floor.version,
        authority_floor_digest: floor_digest,
    };
    let signature = signer.sign(&snapshot_signing_input(&manifest)?).await?;
    state.db.raise_snapshot_floor(manifest.audit_id)?;
    Ok(Json(Snapshot {
        manifest,
        state: snapshot_state.state().clone(),
        authority_floor: floor,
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
    // Inspect the outer envelope before typed v4 parsing so old/incomplete snapshots get the
    // protocol's stable version/floor codes instead of a generic malformed-body error.
    let outer: Value = parse_body(&body)?;
    let version = outer
        .get("manifest")
        .and_then(Value::as_object)
        .and_then(|manifest| manifest.get("version"))
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::invalid("snapshot manifest.version is required"))?;
    if version != "chain-owner-snapshot/4" {
        return Err(ApiError::unprocessable(
            "UNSUPPORTED_SNAPSHOT_VERSION",
            "only chain-owner-snapshot/4 is accepted",
        ));
    }
    let floor_value = outer
        .get("authority_floor")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            ApiError::conflict(
                "AUTHORITY_FLOOR_INCOMPLETE",
                "snapshot authority_floor is missing or incomplete",
            )
        })?;
    serde_json::from_value::<crate::profile_host_state::AuthorityFloor>(floor_value.clone())
        .map_err(|_| {
            ApiError::conflict(
                "AUTHORITY_FLOOR_INCOMPLETE",
                "snapshot authority_floor is missing required v2 facts",
            )
        })?;
    let snapshot: Snapshot = serde_json::from_value(outer)
        .map_err(|error| ApiError::invalid(format!("invalid snapshot body: {error}")))?;
    let signer = require_attestation(&state)?;
    if snapshot.signer != signer.signer_did() {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_SIGNATURE",
            "snapshot signer does not match the configured attestation signer",
        ));
    }
    let signature_bytes = snapshot.signature.as_bytes();
    if signature_bytes.len() != 128
        || !signature_bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_SIGNATURE",
            "snapshot signature must be 128 lowercase hex characters",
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
    let mut guard = state.state.write().await;
    let live_floor = crate::profile_host_state::AuthorityFloor::from_state(guard.state());
    if snapshot.manifest.authority_floor_version != snapshot.authority_floor.version
        || snapshot.manifest.authority_floor_digest
            != crate::db::floor_digest(&snapshot.authority_floor)?
    {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_STATE",
            "snapshot authority-floor metadata is inconsistent",
        ));
    }
    if snapshot.state.schema_version != 4
        || snapshot.state.authority_floor_version != snapshot.authority_floor.version
        || crate::profile_host_state::AuthorityFloor::from_state(&snapshot.state)
            != snapshot.authority_floor
    {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_STATE",
            "snapshot state projection does not equal its authority floor",
        ));
    }
    let computed = snapshot.state.hash();
    if computed != snapshot.manifest.state_hash {
        return Err(ApiError::unprocessable(
            "INVALID_SNAPSHOT_STATE",
            "snapshot state_hash mismatch",
        ));
    }
    if snapshot.audit.is_empty() {
        // `snapshot.include_audit=false` is the only configured format that omits the audit
        // array. With audit inclusion enabled a silent omission is never accepted.
        if state.config.snapshot.include_audit {
            return Err(ApiError::unprocessable(
                "INVALID_SNAPSHOT_STATE",
                "snapshot audit array is required when snapshot.include_audit is enabled",
            ));
        }
    } else {
        crate::audit::verify_chain(&snapshot.audit, &snapshot.manifest.audit_head)
            .map_err(|error| ApiError::unprocessable("INVALID_SNAPSHOT_STATE", error))?;
        let head_entry = snapshot
            .audit
            .iter()
            .find(|entry| entry.hash == snapshot.manifest.audit_head)
            .ok_or_else(|| {
                ApiError::unprocessable(
                    "INVALID_SNAPSHOT_STATE",
                    "snapshot audit_head does not identify an audit entry",
                )
            })?;
        if snapshot.manifest.audit_id > 0 {
            let entry = snapshot
                .audit
                .iter()
                .find(|entry| entry.id as u64 == snapshot.manifest.audit_id)
                .ok_or_else(|| {
                    ApiError::unprocessable(
                        "INVALID_SNAPSHOT_STATE",
                        "snapshot audit_id is absent from the audit chain",
                    )
                })?;
            if entry.state_hash_after != snapshot.manifest.state_hash {
                return Err(ApiError::unprocessable(
                    "INVALID_SNAPSHOT_STATE",
                    "snapshot state_hash does not match the state-producing audit entry",
                ));
            }
            if head_entry.id < entry.id {
                return Err(ApiError::unprocessable(
                    "INVALID_SNAPSHOT_STATE",
                    "snapshot audit_head precedes the state-producing audit entry",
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
    if snapshot.authority_floor.version < live_floor.version {
        if let Some(code) = live_floor.restore_regression(&snapshot.authority_floor)
            && code != "AUTHORITY_FLOOR_ROLLBACK"
        {
            return Err(ApiError::conflict(
                code,
                "snapshot authority floor differs from the live floor",
            ));
        }
        return Err(ApiError::conflict(
            "AUTHORITY_FLOOR_ROLLBACK",
            "snapshot authority floor version is older than live",
        ));
    }
    if snapshot.authority_floor.version != live_floor.version {
        if let Some(code) = live_floor.restore_regression(&snapshot.authority_floor)
            && code != "AUTHORITY_FLOOR_MISMATCH"
        {
            return Err(ApiError::conflict(
                code,
                "snapshot authority floor differs from the live floor",
            ));
        }
        return Err(ApiError::conflict(
            "AUTHORITY_FLOOR_MISMATCH",
            "snapshot authority floor version differs from live",
        ));
    }
    if let Some(code) = live_floor.restore_regression(&snapshot.authority_floor) {
        return Err(ApiError::conflict(
            code,
            "snapshot authority floor differs from the live floor",
        ));
    }
    snapshot
        .state
        .validate_invariants(&state.config.service.root_controller)
        .map_err(|error| ApiError::unprocessable("INVALID_SNAPSHOT_INVARIANT", error))?;
    let mut restored = snapshot.state;
    restored.schema_version = 4;
    restored.rebuild_anchor_subject_index();
    let after_hash = restored.hash();
    let head = state.audit_head.read().await.clone();
    let id = state.db.next_audit_id()?;
    let new_state_version = guard
        .state_version()
        .checked_add(1)
        .ok_or_else(|| ApiError::internal("state version overflow"))?;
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
        guard.hash().to_string(),
        after_hash.clone(),
        head,
    );
    state.db.save_restore(
        &restored,
        &after_hash,
        &live_floor,
        new_state_version,
        id as u64,
        &entry,
        snapshot.manifest.audit_id,
    )?;
    *guard = Arc::new(crate::app::StateSnapshot::with_metadata(
        restored,
        after_hash,
        new_state_version,
        id as u64,
    ));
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
    let audit_params = json!({
        "operator": &request.credential.claims.delegate,
        "service_kind": &request.credential.claims.service_kind,
        "scope_id": &request.credential.claims.scope_id,
    });
    let command = transition::ApprovePlatformAuthorityCommand {
        actor: transition_actor(&actor),
        credential: request.credential,
    };
    let context = transition_context(&state, now_unix());
    let record = commit(
        &state,
        &actor,
        context.block_time,
        "approve_platform_authority",
        audit_params,
        move |state| {
            let outcome = transition::apply_approve_platform_authority(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(outcome.value)
        },
    )
    .await?;
    let participant_id = record.authority_delegation.claims.delegate_participant_id;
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
    let service_id = request.service_id.clone();
    let event_service_id = service_id.clone();
    let service_kind = request.service_kind;
    let command = transition::RegisterServiceCommand {
        actor: transition_actor(&actor),
        service_id: service_id.clone(),
        service_name: request.service_name,
        service_kind,
    };
    let context = transition_context(&state, now_unix());
    let record = commit(
        &state,
        &actor,
        context.block_time,
        "register_service",
        json!({"service_id": event_service_id, "service_kind": service_kind}),
        move |state| {
            let outcome = transition::apply_register_service(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(outcome.value)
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
    let binding_id = credential.claims.binding_id.clone();
    let verification_method = credential.claims.verification_method.clone();
    let role = credential.claims.role.clone();
    let scope = credential.claims.scope.clone();
    let service_id = service_id.to_string();
    let context = transition_context(state, now_unix());
    let observation = transition::ServiceRoleDocumentObservation {
        document: state
            .controller_resolver
            .resolve_document(&service_id)
            .await
            .map_err(|error| error.to_string()),
    };
    let command = transition::RegisterServiceRoleBindingCommand {
        actor: transition_actor(actor),
        service_id: service_id.clone(),
        credential,
    };
    let committed = commit_with_binding_id(
        state,
        actor,
        context.block_time,
        "register_service_role_binding",
        json!({
            "service_id": service_id,
            "verification_method": verification_method,
            "role": role,
            "scope": scope,
            "binding_id": binding_id,
        }),
        &binding_id,
        move |state| {
            let outcome = transition::apply_register_service_role_binding(
                state,
                &context,
                command,
                &observation,
            )
            .map_err(ApiError::from)?;
            Ok(outcome.value)
        },
    )
    .await?;
    state.emit(event(
        "ServiceRoleBindingRegistered",
        None,
        Some(actor.id()),
        json!({
            "service_id": service_id,
            "verification_method": committed.verification_method,
            "role": committed.role,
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
    let actor = Actor {
        participant: root,
        request: None,
    };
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
    let command = transition::RevokeServiceRoleBindingCommand {
        actor: transition_actor(&actor),
        service_id: service_id.clone(),
        verification_method: verification_method.clone(),
    };
    let context = transition_context(&state, now_unix());
    let event_service_id = service_id.clone();
    let event_verification_method = verification_method.clone();
    commit(
        &state,
        &actor,
        context.block_time,
        "revoke_service_role_binding",
        json!({"service_id": event_service_id, "verification_method": event_verification_method}),
        move |state| {
            transition::apply_revoke_service_role_binding(state, &context, command)
                .map_err(ApiError::from)?;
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
    let command = transition::RevokeServiceCommand {
        actor: transition_actor(&actor),
        service_id: service_id.clone(),
    };
    let context = transition_context(&state, now_unix());
    commit(
        &state,
        &actor,
        context.block_time,
        "revoke_service",
        json!({"service_id": service_id}),
        move |state| {
            transition::apply_revoke_service(state, &context, command).map_err(ApiError::from)?;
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

// ===== v0.9 Person Provider Registry =====

fn default_person_provider_not_found() -> ApiError {
    ApiError::not_found(
        "PERSON_PROVIDER_DEFAULT_NOT_FOUND",
        "no active default person provider is set",
    )
}

async fn list_person_providers(State(state): ApiState) -> Json<Vec<PersonProviderRecord>> {
    let snapshot = state.snapshot().await;
    Json(person_provider::active_at(
        &snapshot.person_providers,
        now_unix(),
    ))
}

async fn get_default_person_provider(
    State(state): ApiState,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    person_provider::default_at(&snapshot.person_providers, now_unix())
        .map(Json)
        .ok_or_else(default_person_provider_not_found)
}

async fn get_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let snapshot = state.snapshot().await;
    snapshot
        .person_providers
        .get(&provider_id)
        .cloned()
        .map(Json)
        .ok_or_else(|| {
            ApiError::not_found(
                "PERSON_PROVIDER_NOT_FOUND",
                format!("person provider {provider_id} not found"),
            )
        })
}

async fn list_person_providers_attested(
    State(state): ApiState,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedPersonProviderList>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let providers = person_provider::active_at(&snapshot.person_providers, now_unix());
    let (providers_json, proof) = attest_record(
        signer,
        PERSON_PROVIDER_LIST_ATTESTATION_DOMAIN,
        &nonce,
        &providers,
    )
    .await?;
    Ok(Json(AttestedPersonProviderList {
        providers_json,
        proof,
    }))
}

async fn get_person_provider_attested(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedPersonProvider>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let provider = snapshot.person_providers.get(&provider_id).ok_or_else(|| {
        ApiError::not_found(
            "PERSON_PROVIDER_NOT_FOUND",
            format!("person provider {provider_id} not found"),
        )
    })?;
    let (provider_json, proof) =
        attest_record(signer, PERSON_PROVIDER_ATTESTATION_DOMAIN, &nonce, provider).await?;
    Ok(Json(AttestedPersonProvider {
        provider_json,
        proof,
    }))
}

async fn get_default_person_provider_attested(
    State(state): ApiState,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<AttestedPersonProvider>, ApiError> {
    let nonce = attestation_nonce(&query)?;
    let signer = require_attestation(&state)?;
    let snapshot = state.snapshot().await;
    let provider = person_provider::default_at(&snapshot.person_providers, now_unix())
        .ok_or_else(default_person_provider_not_found)?;
    let (provider_json, proof) = attest_record(
        signer,
        PERSON_PROVIDER_ATTESTATION_DOMAIN,
        &nonce,
        &provider,
    )
    .await?;
    Ok(Json(AttestedPersonProvider {
        provider_json,
        proof,
    }))
}

async fn register_person_provider(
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
        "register_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: RegisterPersonProviderBody = parse_body(&body)?;
    let provider_id = request.provider_id;
    let event_provider_id = provider_id.clone();
    let context = transition_context(&state, now_unix());
    chain_owner_sdk::person_provider::normalize_input(&request.provider).map_err(|error| {
        ApiError::new(
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
            error.code,
            error.message,
        )
    })?;
    let provider_public_key = resolve_provider_method_public_key(
        &state,
        &request.provider.service_id,
        &request.provider.verification_method,
    )
    .await?;
    let command = transition::RegisterPersonProviderCommand {
        actor: transition_actor(&actor),
        provider_id: provider_id.clone(),
        input: request.provider,
        provider_public_key,
    };
    let record = commit(
        &state,
        &actor,
        context.block_time,
        "register_person_provider",
        json!({"provider_id": event_provider_id.clone()}),
        move |state| {
            let outcome = transition::apply_register_person_provider(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(outcome.value)
        },
    )
    .await?;
    state.emit(event(
        "PersonProviderRegistered",
        None,
        Some(actor.id()),
        json!({"provider_id": event_provider_id, "revision": record.revision}),
    ));
    Ok((StatusCode::CREATED, Json(record)))
}

async fn update_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "update_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: UpdatePersonProviderBody = parse_body(&body)?;
    let expected_revision = request.expected_revision;
    let event_provider_id = provider_id.clone();
    let context = transition_context(&state, now_unix());
    chain_owner_sdk::person_provider::normalize_input(&request.provider).map_err(|error| {
        ApiError::new(
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
            error.code,
            error.message,
        )
    })?;
    let provider_public_key = resolve_provider_method_public_key(
        &state,
        &request.provider.service_id,
        &request.provider.verification_method,
    )
    .await?;
    let command = transition::UpdatePersonProviderCommand {
        actor: transition_actor(&actor),
        provider_id: provider_id.clone(),
        input: request.provider,
        expected_revision,
        provider_public_key,
    };
    let (record, changed) = commit_outcome(
        &state,
        &actor,
        context.block_time,
        "update_person_provider",
        json!({"provider_id": event_provider_id.clone(), "expected_revision": expected_revision}),
        move |state| {
            let outcome = transition::apply_update_person_provider(state, &context, command)
                .map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            "PersonProviderUpdated",
            None,
            Some(actor.id()),
            json!({"provider_id": event_provider_id, "revision": record.revision}),
        ));
    }
    Ok(Json(record))
}

type PersonProviderStateTransition =
    fn(
        &mut ServiceState,
        &TransitionContext,
        transition::PersonProviderStateCommand,
    )
        -> Result<transition::TransitionOutcome<PersonProviderRecord>, transition::TransitionError>;

#[allow(clippy::too_many_arguments)]
async fn commit_person_provider_state_change(
    state: &Arc<AppState>,
    actor: &Actor,
    provider_id: String,
    expected_revision: Option<u64>,
    operation: &'static str,
    event_name: &'static str,
    apply: PersonProviderStateTransition,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let event_provider_id = provider_id.clone();
    let context = transition_context(state, now_unix());
    let command = transition::PersonProviderStateCommand {
        actor: transition_actor(actor),
        provider_id: provider_id.clone(),
        expected_revision,
    };
    let (record, changed) = commit_outcome(
        state,
        actor,
        context.block_time,
        operation,
        json!({"provider_id": event_provider_id.clone(), "expected_revision": expected_revision}),
        move |state| {
            let outcome = apply(state, &context, command).map_err(ApiError::from)?;
            Ok((outcome.value, outcome.changed))
        },
    )
    .await?;
    if changed {
        state.emit(event(
            event_name,
            None,
            Some(actor.id()),
            json!({"provider_id": event_provider_id, "revision": record.revision}),
        ));
    }
    Ok(Json(record))
}

async fn suspend_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "suspend_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: PersonProviderRevisionBody = parse_body(&body)?;
    commit_person_provider_state_change(
        &state,
        &actor,
        provider_id,
        request.expected_revision,
        "suspend_person_provider",
        "PersonProviderSuspended",
        transition::apply_suspend_person_provider,
    )
    .await
}

async fn activate_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "activate_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: PersonProviderRevisionBody = parse_body(&body)?;
    commit_person_provider_state_change(
        &state,
        &actor,
        provider_id,
        request.expected_revision,
        "activate_person_provider",
        "PersonProviderActivated",
        transition::apply_activate_person_provider,
    )
    .await
}

async fn revoke_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "revoke_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: PersonProviderRevisionBody = parse_body(&body)?;
    commit_person_provider_state_change(
        &state,
        &actor,
        provider_id,
        request.expected_revision,
        "revoke_person_provider",
        "PersonProviderRevoked",
        transition::apply_revoke_person_provider,
    )
    .await
}

async fn set_default_person_provider(
    State(state): ApiState,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Json<PersonProviderRecord>, ApiError> {
    let actor = authenticate(
        &state,
        &headers,
        "POST",
        request_target(&uri),
        "set_default_person_provider",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: PersonProviderRevisionBody = parse_body(&body)?;
    commit_person_provider_state_change(
        &state,
        &actor,
        provider_id,
        request.expected_revision,
        "set_default_person_provider",
        "PersonProviderDefaultSet",
        transition::apply_set_default_person_provider,
    )
    .await
}

// ===== versioned issuance policies (root governance) =====

#[derive(Debug, Deserialize)]
struct RegisterIssuancePolicyBody {
    policy_id: String,
    version: u64,
    anchor_type: AnchorType,
    #[serde(default)]
    description: String,
    rule: IssuancePolicyRule,
    #[serde(default)]
    required_issuer_roles: Vec<ChainRole>,
    #[serde(default)]
    required_issuer_business_types: Vec<BusinessType>,
    #[serde(default)]
    required_attributes: BTreeMap<String, String>,
    #[serde(default)]
    max_valid_until: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ActivateIssuancePolicyBody {
    anchor_type: AnchorType,
    policy_id: String,
    version: u64,
}

#[derive(Debug, Deserialize)]
struct DisableIssuancePolicyBody {
    anchor_type: AnchorType,
}

/// Public read of the effective (persisted or built-in v1) policy registry.
async fn list_issuance_policies(State(state): ApiState) -> Json<Value> {
    let snapshot = state.snapshot().await;
    let policies = snapshot.issuance_policy_state();
    let mut definitions: Vec<IssuancePolicyDefinition> =
        policies.definitions.values().cloned().collect();
    definitions.sort_by(|left, right| {
        left.policy_id
            .cmp(&right.policy_id)
            .then(left.version.cmp(&right.version))
    });
    Json(json!({
        "definitions": definitions,
        "active": policies.active,
    }))
}

/// Root governance: add an immutable policy definition.
async fn register_issuance_policy(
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
        "register_issuance_policy",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: RegisterIssuancePolicyBody = parse_body(&body)?;
    let definition = IssuancePolicyDefinition {
        policy_id: request.policy_id.clone(),
        version: request.version,
        anchor_type: request.anchor_type.clone(),
        description: request.description,
        rule: request.rule,
        required_issuer_roles: request.required_issuer_roles,
        required_issuer_business_types: request.required_issuer_business_types,
        required_attributes: request.required_attributes,
        max_valid_until: request.max_valid_until,
        created_at: 0,
    };
    let response_definition = definition.clone();
    let context = transition_context(&state, now_unix());
    let command = transition::RegisterIssuancePolicyCommand {
        actor: transition_actor(&actor),
        definition,
    };
    let created_at = context.block_time;
    commit(
        &state,
        &actor,
        created_at,
        "register_issuance_policy",
        json!({
            "policy_id": request.policy_id,
            "version": request.version,
            "anchor_type": request.anchor_type,
        }),
        move |state| {
            transition::apply_register_issuance_policy(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
    )
    .await?;
    // The definition transition stamps created_at. Read it back through the
    // effective registry for a deterministic response.
    let snapshot = state.snapshot().await;
    let mut response = snapshot
        .issuance_policy_state()
        .definition(&response_definition.policy_id, response_definition.version)
        .cloned()
        .unwrap_or(response_definition);
    response.created_at = created_at;
    Ok((StatusCode::CREATED, Json(response)))
}

/// Root governance: select an existing immutable definition for its anchor type.
async fn activate_issuance_policy(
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
        "activate_issuance_policy",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: ActivateIssuancePolicyBody = parse_body(&body)?;
    let anchor_type = request.anchor_type.clone();
    let policy_id = request.policy_id.clone();
    let version = request.version;
    let context = transition_context(&state, now_unix());
    let command = transition::ActivateIssuancePolicyCommand {
        actor: transition_actor(&actor),
        anchor_type: request.anchor_type,
        policy_id: request.policy_id,
        version: request.version,
    };
    commit(
        &state,
        &actor,
        context.block_time,
        "activate_issuance_policy",
        json!({
            "anchor_type": anchor_type,
            "policy_id": policy_id,
            "version": version,
        }),
        move |state| {
            transition::apply_activate_issuance_policy(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
    )
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "anchor_type": anchor_type,
            "policy_id": policy_id,
            "version": version,
            "enabled": true,
        })),
    ))
}

/// Root governance: disable the active policy for one anchor type (fail closed).
async fn disable_issuance_policy(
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
        "disable_issuance_policy",
        &body,
    )
    .await?;
    ensure_root(&state, &actor)?;
    let request: DisableIssuancePolicyBody = parse_body(&body)?;
    let anchor_type = request.anchor_type.clone();
    let context = transition_context(&state, now_unix());
    let command = transition::DisableIssuancePolicyCommand {
        actor: transition_actor(&actor),
        anchor_type: request.anchor_type,
    };
    commit(
        &state,
        &actor,
        context.block_time,
        "disable_issuance_policy",
        json!({"anchor_type": anchor_type}),
        move |state| {
            transition::apply_disable_issuance_policy(state, &context, command)
                .map_err(ApiError::from)?;
            Ok(())
        },
    )
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({"anchor_type": anchor_type, "enabled": false})),
    ))
}

#[cfg(test)]
mod review_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use crate::app::StateSnapshot;
    use crate::config::GenesisParticipant;
    use crate::config::ServiceConfig;
    use crate::profile_host::test_support::valid_profile_state;
    use crate::profile_host_state::AuthorityFloor;
    use chain_sdk::keyvault_core::crypto::account_id_to_ss58;

    fn review_config(root: &str) -> ServiceConfig {
        let mut config = ServiceConfig::default();
        config.service.listen = "127.0.0.1:0".into();
        config.service.root_controller = root.to_string();
        config.storage.url = "sqlite://:memory:".into();
        config.genesis.root_controller = root.to_string();
        config.genesis.mode = "if-empty".into();
        config.genesis.participants = vec![GenesisParticipant {
            participant_id: 0,
            controller_did: "did:web:root.example.com".into(),
            operator: root.to_string(),
            chain_role: ChainRole::ChainOwner,
            business_types: vec![],
            authorized_domains: vec![],
            active: true,
        }];
        config.admin_token = Some("test-admin".into());
        config.attestation.seed_hex = "11".repeat(32);
        config.snapshot.include_audit = false;
        config
    }

    #[tokio::test]
    async fn restore_rejects_invalid_profile_invariants_without_mutating_state() {
        let root = account_id_to_ss58(&[8u8; 32], 42);
        let config = review_config(&root);
        let state = AppState::new(config).unwrap();
        let valid = valid_profile_state(&root);
        valid.validate_invariants(&root).unwrap();
        let mut invalid = valid;
        let anchor = invalid
            .anchors
            .values_mut()
            .find(|anchor| anchor.profile.as_deref() == Some("host.identity-anchor/v3"))
            .unwrap();
        anchor.payload_hash = format!("blake2b:{}", "00".repeat(32));
        let floor = AuthorityFloor::from_state(&invalid);
        let invalid_hash = invalid.hash();
        let signer = state.attestation.as_ref().unwrap().clone();
        let manifest = SnapshotManifest {
            version: "chain-owner-snapshot/4".into(),
            exported_at: now_unix(),
            state_hash: invalid_hash.clone(),
            state_version: 1,
            audit_head: crate::audit::GENESIS_PREV_HASH.into(),
            audit_id: 1,
            authority_floor_version: floor.version,
            authority_floor_digest: crate::db::floor_digest(&floor).unwrap(),
        };
        let signature = signer
            .sign(&snapshot_signing_input(&manifest).unwrap())
            .await
            .unwrap();
        let snapshot = Snapshot {
            manifest,
            state: invalid.clone(),
            authority_floor: floor,
            audit: Vec::new(),
            signer: signer.signer_did().to_string(),
            signature: hex::encode(signature),
        };
        {
            let mut guard = state.state.write().await;
            *guard = Arc::new(StateSnapshot::with_metadata(
                invalid,
                invalid_hash.clone(),
                1,
                1,
            ));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer test-admin"),
        );
        let error = restore(
            axum::extract::State(state.clone()),
            headers,
            Bytes::from(serde_json::to_vec(&snapshot).unwrap()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error.code, "INVALID_SNAPSHOT_INVARIANT");
        let guard = state.state.read().await;
        assert_eq!(guard.state().person_control_states.len(), 1);
        assert_eq!(guard.state().hash(), invalid_hash);
    }
}
