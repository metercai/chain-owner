//! HostBinding state transitions and the authority/validation helpers used by the adapter.

use chain_owner_sdk::types::ServiceAuthorityRecord;
use chain_sdk::did_sdk::host::{
    HostBindingClaims, HostBindingError, HostBindingState, HostRef, PrincipalHostBinding,
};
use chain_sdk::{ServiceIdentity, ServiceIdentityState, ServiceKind};

use super::{TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_root};
use crate::state::{HostBindingRecord, State};

const HOST_BINDING_OFFER_MAX_AGE_SECS: u64 = 600;

/// Map a HostBinding verification/signing error to the existing API semantics.
pub fn map_host_binding_error(error: HostBindingError) -> TransitionError {
    let (status, code) = match &error {
        HostBindingError::SigningFailed(_) => (500, "HOST_BINDING_SIGNING_FAILED"),
        _ => (422, "INVALID_HOST_BINDING"),
    };
    TransitionError::new(status, code, error.to_string())
}

/// Fetch an active service identity or return the existing not-found/not-active error.
pub fn active_service<'a>(
    state: &'a State,
    service_id: &str,
) -> Result<&'a ServiceIdentity, TransitionError> {
    let identity = state
        .service_identities
        .get(service_id)
        .ok_or_else(|| TransitionError::not_found("SERVICE_NOT_FOUND", "service missing"))?;
    if identity.state != ServiceIdentityState::Active {
        return Err(TransitionError::conflict(
            "SERVICE_NOT_ACTIVE",
            "service is not active",
        ));
    }
    Ok(identity)
}

/// Fetch an active participant or return the existing not-found/not-active error.
pub fn active_participant(state: &State, participant_id: u32) -> Result<(), TransitionError> {
    let participant = state.participants.get(&participant_id).ok_or_else(|| {
        TransitionError::not_found(
            "PARTICIPANT_NOT_FOUND",
            format!("participant {participant_id} not found"),
        )
    })?;
    if !participant.active {
        return Err(TransitionError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    Ok(())
}

/// Parse a canonical decimal participant id from a HostBinding `subject_id`.
pub fn participant_id_from_subject_id(subject_id: &str) -> Result<u32, TransitionError> {
    let participant_id = subject_id.parse::<u32>().map_err(|_| {
        TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "participant HostBinding subject_id must be a decimal participant id",
        )
    })?;
    if participant_id.to_string() != subject_id {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "participant HostBinding subject_id must use canonical decimal form",
        ));
    }
    Ok(participant_id)
}

/// Allowed participant HostBindings active at `now`.
pub fn active_participant_host_binding_claims(
    state: &State,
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

/// Whether `service_id` has an active Service HostBinding for the exact HostRef at `now`.
pub fn active_service_host_binding_exists(
    state: &State,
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

/// Whether an authority record still authorizes its operator at `now`.
pub fn platform_authority_record_allowed(
    state: &State,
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

/// Whether `actor` is an approved platform authority for `service_kind`/`service_id` at `now`.
pub fn platform_authority_allowed(
    state: &State,
    actor: &TransitionActor,
    service_kind: ServiceKind,
    service_id: &str,
    now: u64,
) -> bool {
    state
        .service_authorities
        .get(actor.operator())
        .is_some_and(|authority| {
            platform_authority_record_allowed(state, authority, service_kind, service_id, now)
        })
}

/// Authorize service HostBinding issuance/offers (root or an approved platform authority).
pub fn authorize_service_host_binding(
    state: &State,
    actor: &TransitionActor,
    context: &TransitionContext,
    service_id: &str,
) -> Result<(), TransitionError> {
    let identity = active_service(state, service_id)?;
    if !context.is_root(actor)
        && !platform_authority_allowed(
            state,
            actor,
            identity.service_kind,
            service_id,
            context.block_time,
        )
    {
        return Err(TransitionError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    }
    Ok(())
}

/// Authorize service HostBinding revocation (root or an approved platform authority).
pub fn authorize_service_host_binding_revoke(
    state: &State,
    actor: &TransitionActor,
    context: &TransitionContext,
    service_id: &str,
) -> Result<(), TransitionError> {
    if context.is_root(actor) {
        return Ok(());
    }
    let Some(identity) = state.service_identities.get(service_id) else {
        return Err(TransitionError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ));
    };
    if platform_authority_allowed(
        state,
        actor,
        identity.service_kind,
        service_id,
        context.block_time,
    ) {
        Ok(())
    } else {
        Err(TransitionError::forbidden(
            "caller is not root or an approved platform authority for this service",
        ))
    }
}

/// Validate the authority-issued HostBinding claim shape and freshness at `now`.
pub fn validate_authority_host_binding_claims(
    claims: &HostBindingClaims,
    expected_subject_kind: &str,
    authority_issuer: &str,
    issuer_host: &HostRef,
    now: u64,
) -> Result<(), TransitionError> {
    if claims.subject_kind != expected_subject_kind {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            format!(
                "{expected_subject_kind} HostBindings require subject_kind = {expected_subject_kind}"
            ),
        ));
    }
    if claims.issuer != authority_issuer {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "issuer does not match the current chain-owner HostBinding authority",
        ));
    }
    if &claims.issuer_host != issuer_host {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "issuer_host does not match the current chain-owner Host",
        ));
    }
    if claims.binding_state != HostBindingState::Active {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "issued HostBinding must be active",
        ));
    }
    if claims.role.is_some() || claims.scope.is_some() || claims.workspace.is_some() {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            format!(
                "{expected_subject_kind} HostBindings do not carry role/scope/workspace constraints"
            ),
        ));
    }
    if claims.valid_until.is_some() {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            format!("{expected_subject_kind} HostBindings do not carry an expiry in this build"),
        ));
    }
    if claims.valid_from > now
        || now.saturating_sub(claims.valid_from) > HOST_BINDING_OFFER_MAX_AGE_SECS
    {
        return Err(TransitionError::unprocessable(
            "HOST_BINDING_OFFER_STALE",
            "HostBinding offer is from the future or older than the offer window",
        ));
    }
    claims.validate().map_err(map_host_binding_error)
}

/// Typed command for `POST /service-host-bindings`.
#[derive(Debug, Clone)]
pub struct IssueServiceHostBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Signed HostBinding after Host acceptance.
    pub binding: PrincipalHostBinding,
}

/// Typed command for `POST /participant-host-bindings`.
#[derive(Debug, Clone)]
pub struct IssueParticipantHostBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Signed HostBinding after Host acceptance.
    pub binding: PrincipalHostBinding,
}

fn store_issued_host_binding(
    state: &mut State,
    context: &TransitionContext,
    binding: PrincipalHostBinding,
) -> Result<TransitionOutcome<()>, TransitionError> {
    let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&binding.claims).map_err(|error| {
        TransitionError::internal(format!("serialize HostBinding claims: {error}"))
    })?;
    if let Some(existing) = state.host_bindings.get(&binding_hash) {
        if existing.state == "revoked" {
            return Err(TransitionError::conflict(
                "HOST_BINDING_REVOKED",
                "revoked HostBinding hash cannot be revived",
            ));
        }
        if existing.claims_json != claims_json {
            return Err(TransitionError::conflict(
                "HOST_BINDING_HASH_CONFLICT",
                "binding hash exists with different claims",
            ));
        }
        return Ok(TransitionOutcome::unchanged(()));
    }
    let now = context.block_time;
    crate::key_registry::register_host_use(
        state,
        &binding.claims.host_id,
        now,
        &context.trusted_signer_dids,
    )?;
    state.host_bindings.insert(
        binding_hash.clone(),
        HostBindingRecord {
            binding_hash,
            subject_kind: binding.claims.subject_kind,
            subject_id: binding.claims.subject_id,
            host_id: binding.claims.host_id,
            issuer_did: binding.claims.issuer,
            claims_json,
            valid_until: binding.claims.valid_until,
            state: "active".into(),
            created_at: now,
            updated_at: now,
            revoked_at: None,
        },
    );
    Ok(TransitionOutcome::changed(()))
}

/// Apply a Service HostBinding issue command.
pub fn apply_issue_service_host_binding(
    state: &mut State,
    context: &TransitionContext,
    command: IssueServiceHostBindingCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    authorize_service_host_binding(
        state,
        &command.actor,
        context,
        &command.binding.claims.subject_id,
    )?;
    store_issued_host_binding(state, context, command.binding)
}

/// Apply a Participant HostBinding issue command.
pub fn apply_issue_participant_host_binding(
    state: &mut State,
    context: &TransitionContext,
    command: IssueParticipantHostBindingCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let participant_id = participant_id_from_subject_id(&command.binding.claims.subject_id)?;
    active_participant(state, participant_id)?;
    store_issued_host_binding(state, context, command.binding)
}

/// Typed command for `POST /service-host-bindings/{binding_hash}/revoke`.
#[derive(Debug, Clone)]
pub struct RevokeServiceHostBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Binding hash to revoke.
    pub binding_hash: String,
}

/// Typed command for `POST /participant-host-bindings/{binding_hash}/revoke`.
#[derive(Debug, Clone)]
pub struct RevokeParticipantHostBindingCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Binding hash to revoke.
    pub binding_hash: String,
}

/// Apply a Service HostBinding revoke command.
pub fn apply_revoke_service_host_binding(
    state: &mut State,
    context: &TransitionContext,
    command: RevokeServiceHostBindingCommand,
) -> Result<TransitionOutcome<HostBindingRecord>, TransitionError> {
    let existing = state
        .host_bindings
        .get(&command.binding_hash)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
        })?;
    if existing.subject_kind != "service" {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Service HostBindings can be revoked by this endpoint",
        ));
    }
    authorize_service_host_binding_revoke(state, &command.actor, context, &existing.subject_id)?;
    let record = state
        .host_bindings
        .get_mut(&command.binding_hash)
        .ok_or_else(|| {
            TransitionError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
        })?;
    if record.subject_kind != "service" {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Service HostBindings can be revoked by this endpoint",
        ));
    }
    if record.state == "revoked" {
        return Ok(TransitionOutcome::unchanged(record.clone()));
    }
    let now = context.block_time;
    let host_id = record.host_id.clone();
    record.state = "revoked".into();
    record.revoked_at = Some(now);
    record.updated_at = now;
    let revoked = record.clone();
    crate::key_registry::finalize_nonprofile_host_role(state, &host_id, now);
    Ok(TransitionOutcome::changed(revoked))
}

/// Apply a Participant HostBinding revoke command.
pub fn apply_revoke_participant_host_binding(
    state: &mut State,
    context: &TransitionContext,
    command: RevokeParticipantHostBindingCommand,
) -> Result<TransitionOutcome<HostBindingRecord>, TransitionError> {
    ensure_root(&command.actor, context)?;
    let existing = state
        .host_bindings
        .get(&command.binding_hash)
        .cloned()
        .ok_or_else(|| {
            TransitionError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
        })?;
    if existing.subject_kind != "participant" {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Participant HostBindings can be revoked by this endpoint",
        ));
    }
    let record = state
        .host_bindings
        .get_mut(&command.binding_hash)
        .ok_or_else(|| {
            TransitionError::not_found("HOST_BINDING_NOT_FOUND", "HostBinding missing")
        })?;
    if record.subject_kind != "participant" {
        return Err(TransitionError::unprocessable(
            "INVALID_HOST_BINDING",
            "only Participant HostBindings can be revoked by this endpoint",
        ));
    }
    if record.state == "revoked" {
        return Ok(TransitionOutcome::unchanged(record.clone()));
    }
    let now = context.block_time;
    let host_id = record.host_id.clone();
    record.state = "revoked".into();
    record.revoked_at = Some(now);
    record.updated_at = now;
    let revoked = record.clone();
    crate::key_registry::finalize_nonprofile_host_role(state, &host_id, now);
    Ok(TransitionOutcome::changed(revoked))
}
