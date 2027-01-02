//! Service registry, authority and role-binding state transitions.

use chain_owner_sdk::types::{ServiceAuthorityRecord, ServiceRegistryRecord};
use chain_sdk::did_sdk::host::HostIdentityStatusKind;
use chain_sdk::did_sdk::host_lifecycle::{AuthorityKeyRole, AuthorityPrincipalKind};
use chain_sdk::did_sdk::{
    AuthorityDelegation, AuthorityDelegationMode, AuthorityDelegationVerificationContext,
    ServiceIdentityBinding,
};
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::{
    DidDocument, ServiceIdentity, ServiceIdentityState, ServiceKind, ServiceRole,
    ServiceRoleBinding, ServiceRoleBindingState,
};

use super::host_bindings::{
    active_participant_host_binding_claims, active_service_host_binding_exists,
    platform_authority_allowed, platform_authority_record_allowed,
};
use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::host_identity::{current_host_anchor, currentness_status};
use crate::state::State;

fn authority_delegation_service_kind(value: &str) -> Option<ServiceKind> {
    match value {
        "base_gateway" => Some(ServiceKind::BaseGateway),
        "advanced_platform" => Some(ServiceKind::AdvancedPlatform),
        "chain_owner" => Some(ServiceKind::ChainOwner),
        _ => None,
    }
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

/// Typed command for `POST /service-authorities`.
#[derive(Debug, Clone)]
pub struct ApprovePlatformAuthorityCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Root-signed AuthorityDelegation v2 platform_record credential.
    pub credential: AuthorityDelegation,
}

/// Apply a platform-authority approval command.
pub fn apply_approve_platform_authority(
    state: &mut State,
    context: &TransitionContext,
    command: ApprovePlatformAuthorityCommand,
) -> Result<TransitionOutcome<ServiceAuthorityRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let credential = command.credential;
    credential.verify_proofs().map_err(|error| {
        TransitionError::unprocessable("INVALID_AUTHORITY_DELEGATION", error.to_string())
    })?;
    if credential.claims.delegation_mode != AuthorityDelegationMode::PlatformRecord {
        return Err(TransitionError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "platform authority approval requires platform_record mode",
        ));
    }
    if credential.claims.issuer != context.root_controller {
        return Err(TransitionError::unprocessable(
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
            TransitionError::unprocessable(
                "INVALID_AUTHORITY_DELEGATION",
                "platform_record credential service_kind is invalid",
            )
        })?;
    let scope_id = credential.claims.scope_id.clone().ok_or_else(|| {
        TransitionError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "platform_record credential is missing scope_id",
        )
    })?;
    let operator = credential.claims.delegate.clone();
    let participant_id = state
        .account_participant
        .get(&operator)
        .copied()
        .ok_or_else(|| {
            TransitionError::not_found("PARTICIPANT_NOT_FOUND", "authority operator not registered")
        })?;
    if participant_id != credential.claims.delegate_participant_id {
        return Err(TransitionError::unprocessable(
            "INVALID_AUTHORITY_DELEGATION",
            "delegate_participant_id does not match the delegate participant mapping",
        ));
    }
    if !state
        .participants
        .get(&participant_id)
        .is_some_and(|record| record.active)
    {
        return Err(TransitionError::conflict(
            "PARTICIPANT_INACTIVE",
            "authority operator is inactive",
        ));
    }
    let now = context.block_time;
    let host_binding = active_participant_host_binding_claims(state, participant_id, now)
        .ok_or_else(|| {
            TransitionError::conflict(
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
            TransitionError::unprocessable("INVALID_AUTHORITY_DELEGATION", error.to_string())
        })?;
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
    Ok(TransitionOutcome::changed(record))
}

fn expire_service_bindings(state: &mut State, service_id: &str, now: u64) {
    let mut expired_keys = Vec::new();
    if let Some(records) = state.service_binding_records.get_mut(service_id) {
        for record in records {
            if record.binding.state == ServiceRoleBindingState::Active
                && !record.binding.is_valid_at(now)
            {
                record.binding.state = ServiceRoleBindingState::Expired;
                expired_keys.push(record.key_did.clone());
            }
        }
    }
    for key in expired_keys {
        crate::key_registry::retire_key(state, &key, now);
    }
    let projection: Vec<ServiceRoleBinding> = state
        .service_binding_records
        .get(service_id)
        .into_iter()
        .flatten()
        .map(|record| record.binding.clone())
        .collect();
    if let Some(identity) = state.service_identities.get_mut(service_id)
        && !projection.is_empty()
    {
        identity.role_bindings = projection;
    }
}

/// Typed command for `POST /services`.
#[derive(Debug, Clone)]
pub struct RegisterServiceCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Stable ServiceID.
    pub service_id: String,
    /// Optional display name.
    pub service_name: Option<String>,
    /// Service kind.
    pub service_kind: ServiceKind,
}

/// Apply a service registration command.
pub fn apply_register_service(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterServiceCommand,
) -> Result<TransitionOutcome<ServiceRegistryRecord>, TransitionError> {
    chain_sdk::validate_service_id(&command.service_id)
        .map_err(|error| TransitionError::unprocessable("INVALID_SERVICE_ID", error.to_string()))?;
    if let Some(name) = command.service_name.as_deref() {
        chain_sdk::validate_service_name(name).map_err(|error| {
            TransitionError::unprocessable("INVALID_SERVICE_NAME", error.to_string())
        })?;
    }
    if !context.is_root(&command.actor)
        && !platform_authority_allowed(
            state,
            &command.actor,
            command.service_kind,
            &command.service_id,
            context.block_time,
        )
    {
        return Err(TransitionError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    if state.service_identities.contains_key(&command.service_id) {
        return Err(TransitionError::conflict(
            "SERVICE_ALREADY_EXISTS",
            format!("service {} already exists", command.service_id),
        ));
    }
    let identity = ServiceIdentity {
        service_id: command.service_id.clone(),
        service_name: command.service_name,
        service_kind: command.service_kind,
        role_bindings: Vec::new(),
        state: ServiceIdentityState::Active,
    };
    state
        .service_identities
        .insert(command.service_id.clone(), identity.clone());
    Ok(TransitionOutcome::changed(registry_record(&identity)))
}

/// Typed command for the chain-owner's own ServiceID bootstrap.
#[derive(Debug, Clone)]
pub struct EnsureOwnServiceIdentityCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Configured chain-owner ServiceID.
    pub service_id: String,
}

/// Apply the chain-owner own-service bootstrap command.
pub fn apply_ensure_own_service_identity(
    state: &mut State,
    _context: &TransitionContext,
    command: EnsureOwnServiceIdentityCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    if state.service_identities.contains_key(&command.service_id) {
        return Ok(TransitionOutcome::unchanged(()));
    }
    state.service_identities.insert(
        command.service_id.clone(),
        ServiceIdentity {
            service_id: command.service_id,
            service_name: Some("chain-owner".into()),
            service_kind: ServiceKind::ChainOwner,
            role_bindings: Vec::new(),
            state: ServiceIdentityState::Active,
        },
    );
    Ok(TransitionOutcome::changed(()))
}

/// Immutable did:web document observation supplied by the HTTP adapter.
///
/// The resolved document (or its resolution error text) is fetched once before the
/// transition and only inspected here. The transition reports a resolution error
/// only after the state-dependent checks, mirroring the old handler ordering.
#[derive(Debug, Clone)]
pub struct ServiceRoleDocumentObservation {
    /// Resolved DID document for the request service, or the resolver error text.
    pub document: Result<DidDocument, String>,
}

/// Typed command for `POST /services/{service_id}/role-bindings`.
#[derive(Debug, Clone)]
pub struct RegisterServiceRoleBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Request service id (path parameter).
    pub service_id: String,
    /// Host-grounded ServiceIdentityBinding credential.
    pub credential: ServiceIdentityBinding,
}

/// Apply a service role-binding registration command.
pub fn apply_register_service_role_binding(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterServiceRoleBindingCommand,
    observation: &ServiceRoleDocumentObservation,
) -> Result<TransitionOutcome<ServiceRoleBinding>, TransitionError> {
    let credential = command.credential;
    credential.verify_proofs().map_err(|error| {
        TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
    })?;
    let now = context.block_time;
    if !credential.is_active_at(now) {
        return Err(TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential is expired or not yet valid",
        ));
    }
    let claims = &credential.claims;
    if claims.binding_id.trim().is_empty() {
        return Err(TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential binding_id must not be empty",
        ));
    }
    if claims.authority_kind != "chain_account" {
        return Err(TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential authority_kind must be chain_account",
        ));
    }
    if claims.service_id != command.service_id {
        return Err(TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "credential service_id does not match the request service_id",
        ));
    }
    chain_sdk::validate_service_id(&claims.service_id).map_err(|error| {
        TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
    })?;
    let role = ServiceRole::parse(&claims.role).ok_or_else(|| {
        TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            format!("unsupported service role: {}", claims.role),
        )
    })?;
    chain_sdk::validate_verification_method(&claims.service_id, &claims.verification_method)
        .map_err(|error| {
            TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
        })?;
    chain_sdk::validate_service_role_scope(role, claims.scope.as_deref()).map_err(|error| {
        TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
    })?;

    let identity = state
        .service_identities
        .get(&command.service_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "SERVICE_NOT_FOUND",
                format!("service {} not found", command.service_id),
            )
        })?;
    if identity.state != ServiceIdentityState::Active {
        return Err(TransitionError::conflict(
            "SERVICE_NOT_ACTIVE",
            format!("service {} is not active", command.service_id),
        ));
    }
    let root = context.is_root(&command.actor);
    let credential_authority_allowed = if root {
        claims.authority == command.actor.operator()
            || state
                .service_authorities
                .get(&claims.authority)
                .is_some_and(|authority| {
                    platform_authority_record_allowed(
                        state,
                        authority,
                        identity.service_kind,
                        &command.service_id,
                        now,
                    )
                })
    } else {
        claims.authority == command.actor.operator()
            && platform_authority_allowed(
                state,
                &command.actor,
                identity.service_kind,
                &command.service_id,
                now,
            )
    };
    if !credential_authority_allowed {
        return Err(TransitionError::forbidden(
            "credential authority is not root or an approved platform authority for this service",
        ));
    }
    if context.host_bindings_enabled {
        if !active_service_host_binding_exists(state, &command.service_id, &claims.issuer_host, now)
        {
            return Err(TransitionError::conflict(
                "SERVICE_HOST_BINDING_REQUIRED",
                "issuer Host has no active Service HostBinding for this service and HostKeyBinding hash",
            ));
        }
        let current = current_host_anchor(state, &claims.issuer_host.host_id)
            .map_err(TransitionError::internal)?
            .ok_or_else(|| {
                TransitionError::conflict(
                    "HOST_IDENTITY_REQUIRED",
                    "credential issuer_host has no HostIdentityAnchor",
                )
            })?;
        let host_status = currentness_status(&current, now).map_err(TransitionError::internal)?;
        if host_status.status != HostIdentityStatusKind::Active
            || host_status.host_key_binding_hash != claims.issuer_host.host_key_binding_hash
        {
            return Err(TransitionError::conflict(
                "HOST_IDENTITY_NOT_CURRENT",
                "credential issuer_host Host keys are not current",
            ));
        }
    }

    let document = match &observation.document {
        Ok(document) => document,
        Err(message) => {
            return Err(TransitionError::unprocessable(
                "INVALID_SERVICE_BINDING",
                message.clone(),
            ));
        }
    };
    chain_owner_sdk::did_web::validate_service_role_document(
        document,
        &command.service_id,
        &claims.verification_method,
        role,
    )
    .map_err(|error| {
        TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
    })?;

    let method = chain_sdk::verify_service_did_web_method(
        document,
        &command.service_id,
        &claims.verification_method,
        role,
    )
    .map_err(|error| {
        TransitionError::unprocessable("INVALID_SERVICE_BINDING", error.to_string())
    })?;
    let key_bytes: [u8; 32] = method.public_key_bytes.as_slice().try_into().map_err(|_| {
        TransitionError::unprocessable(
            "INVALID_SERVICE_BINDING",
            "service verification method is not a 32-byte Ed25519 key",
        )
    })?;
    let key_did = encode_did_key(&key_bytes);
    expire_service_bindings(state, &command.service_id, now);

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
    let identity = state
        .service_identities
        .get_mut(&command.service_id)
        .ok_or_else(|| TransitionError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
    if identity.state != ServiceIdentityState::Active {
        return Err(TransitionError::conflict(
            "SERVICE_NOT_ACTIVE",
            "service is not active",
        ));
    }
    if identity.role_bindings.iter().any(|existing| {
        existing.verification_method == binding.verification_method
            && existing.state == ServiceRoleBindingState::Active
    }) {
        return Err(TransitionError::conflict(
            "ROLE_BINDING_ALREADY_ACTIVE",
            "verification_method is already an active service role binding",
        ));
    }
    identity.role_bindings.push(binding.clone());
    let sequence = state
        .service_binding_records
        .get(&command.service_id)
        .map_or(1, |records| records.len() as u64 + 1);
    state
        .service_binding_records
        .entry(command.service_id.clone())
        .or_default()
        .push(crate::profile_host_state::ServiceRoleBindingHistoryRecord {
            binding_sequence: sequence,
            binding: binding.clone(),
            key_did: key_did.clone(),
        });
    crate::key_registry::bind_key(
        state,
        &key_did,
        AuthorityKeyRole::ServiceIssuer,
        AuthorityPrincipalKind::Service,
        &command.service_id,
        Some(&claims.verification_method),
        now,
        &context.trusted_signer_dids,
    )?;
    state
        .service_binding_history
        .entry(command.service_id.clone())
        .or_default()
        .push(binding.clone());
    Ok(TransitionOutcome::changed(binding))
}

/// Typed command for `POST /services/{service_id}/role-bindings/{verification_method}/revoke`.
#[derive(Debug, Clone)]
pub struct RevokeServiceRoleBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Target service.
    pub service_id: String,
    /// Verification method of the active binding.
    pub verification_method: String,
}

/// Apply a service role-binding revocation command.
pub fn apply_revoke_service_role_binding(
    state: &mut State,
    context: &TransitionContext,
    command: RevokeServiceRoleBindingCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    let identity = state
        .service_identities
        .get(&command.service_id)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found(
                "SERVICE_NOT_FOUND",
                format!("service {} not found", command.service_id),
            )
        })?;
    if !context.is_root(&command.actor)
        && !platform_authority_allowed(
            state,
            &command.actor,
            identity.service_kind,
            &command.service_id,
            context.block_time,
        )
    {
        return Err(TransitionError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    let identity = state
        .service_identities
        .get_mut(&command.service_id)
        .ok_or_else(|| TransitionError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
    let Some(binding) = identity.role_bindings.iter_mut().find(|binding| {
        binding.verification_method == command.verification_method
            && binding.state == ServiceRoleBindingState::Active
    }) else {
        return Err(TransitionError::not_found(
            "SERVICE_ROLE_BINDING_NOT_FOUND",
            "active service role binding not found",
        ));
    };
    binding.state = ServiceRoleBindingState::Revoked;
    let revoked = binding.clone();
    let mut retired_key = None;
    if let Some(records) = state.service_binding_records.get_mut(&command.service_id)
        && let Some(record) = records.iter_mut().rev().find(|record| {
            record.binding.verification_method == command.verification_method
                && record.binding.state == ServiceRoleBindingState::Active
        })
    {
        record.binding.state = ServiceRoleBindingState::Revoked;
        retired_key = Some(record.key_did.clone());
    }
    if let Some(key) = retired_key {
        crate::key_registry::retire_key(state, &key, context.block_time);
    }
    state
        .service_binding_history
        .entry(command.service_id.clone())
        .or_default()
        .push(revoked);
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /services/{service_id}/revoke`.
#[derive(Debug, Clone)]
pub struct RevokeServiceCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Service to revoke.
    pub service_id: String,
}

/// Apply a service revocation command.
pub fn apply_revoke_service(
    state: &mut State,
    context: &TransitionContext,
    command: RevokeServiceCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let now = context.block_time;
    let affected_hosts: Vec<String> = state
        .host_bindings
        .values()
        .filter(|binding| {
            binding.subject_kind == "service" && binding.subject_id == command.service_id
        })
        .map(|binding| binding.host_id.clone())
        .collect();
    let identity = state
        .service_identities
        .get_mut(&command.service_id)
        .ok_or_else(|| TransitionError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
    identity.state = ServiceIdentityState::Revoked;
    for binding in &mut identity.role_bindings {
        binding.state = ServiceRoleBindingState::Revoked;
    }
    let mut revoked_keys = Vec::new();
    if let Some(records) = state.service_binding_records.get_mut(&command.service_id) {
        for record in records {
            if record.binding.state == ServiceRoleBindingState::Active {
                record.binding.state = ServiceRoleBindingState::Revoked;
                revoked_keys.push(record.key_did.clone());
            }
        }
    }
    for key in revoked_keys {
        crate::key_registry::retire_key(state, &key, now);
    }
    let projection: Vec<ServiceRoleBinding> = state
        .service_binding_records
        .get(&command.service_id)
        .into_iter()
        .flatten()
        .map(|record| record.binding.clone())
        .collect();
    if let Some(identity) = state.service_identities.get_mut(&command.service_id)
        && !projection.is_empty()
    {
        identity.role_bindings = projection;
    }
    for binding in state.host_bindings.values_mut() {
        if binding.subject_kind == "service"
            && binding.subject_id == command.service_id
            && binding.state != "revoked"
        {
            binding.state = "revoked".into();
            binding.revoked_at = Some(now);
            binding.updated_at = now;
        }
    }
    for host_id in affected_hosts {
        crate::key_registry::finalize_nonprofile_host_role(state, &host_id, now);
    }
    Ok(TransitionOutcome::changed(()))
}
