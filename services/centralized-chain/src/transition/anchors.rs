//! Anchor state transitions: create, revoke, renew, HostIdentityAnchor and delegated anchors.

use std::collections::BTreeMap;

use chain_owner_sdk::governance::{build_delegated_anchor_record, delegated_anchor_payload_hash};
use chain_sdk::did_sdk::host::{
    HOST_IDENTITY_ANCHOR_PROFILE, HostExecutionProof, HostIdentityAnchor, HostIdentityAnchorError,
    HostRef, PrincipalHostBinding,
};
use chain_sdk::{
    AnchorProfileClass, AnchorRecord, AnchorSubject, AnchorType, ChainRole, ServiceIdentityState,
    ServiceKind, ServiceRole,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::host_bindings::map_host_binding_error;
use super::{
    TransitionActor, TransitionContext, TransitionError, TransitionOutcome, ensure_issuer,
    ensure_root,
};
use crate::host_identity::{
    ChainOwnerHostBindingAuthority, HostAuthorityIssuers, current_host_anchor,
};
use crate::state::{AnchorIdempotencyRecord, HostBindingRecord, State};

/// Whether `anchor_type` may still be issued under the current anchor profile.
pub fn ensure_anchor_type_issuable(anchor_type: &AnchorType) -> Result<(), TransitionError> {
    if anchor_type.profile_class() == AnchorProfileClass::Removed {
        return Err(TransitionError::unprocessable(
            "ANCHOR_TYPE_UNSUPPORTED",
            format!(
                "anchor type {} is retired and cannot be issued",
                anchor_type.as_str()
            ),
        ));
    }
    Ok(())
}

fn validate_subject(
    anchor_type: &AnchorType,
    subject: Option<&AnchorSubject>,
) -> Result<(), TransitionError> {
    let required_kind = match anchor_type {
        AnchorType::EmailBinding => Some("Email"),
        AnchorType::DomainControl => Some("Domain"),
        _ => None,
    };
    let Some(expected) = required_kind else {
        return Ok(());
    };
    let Some(subject) = subject else {
        return Err(TransitionError::invalid(format!(
            "subject is required for {anchor_type:?}"
        )));
    };
    match (expected, subject) {
        ("Email", AnchorSubject::Email(_)) | ("Domain", AnchorSubject::Domain(_)) => {}
        _ => {
            return Err(TransitionError::invalid(format!(
                "subject kind does not match {anchor_type:?}"
            )));
        }
    }
    // Core structural checks only. Domain authorization belongs to the
    // versioned issuance policy (EmailBinding v1 is structural-only; DomainControl
    // keeps authorized_domains in its v1 policy).
    match subject {
        AnchorSubject::Email(email) => {
            let Some((local, domain)) = email.rsplit_once('@') else {
                return Err(TransitionError::invalid("subject has no domain"));
            };
            if local.is_empty() || domain.is_empty() {
                return Err(TransitionError::invalid(
                    "Email subject must have a non-empty local part and domain",
                ));
            }
        }
        AnchorSubject::Domain(domain) => {
            if domain.is_empty() {
                return Err(TransitionError::invalid("Domain subject must not be empty"));
            }
        }
        AnchorSubject::Host(_) => {}
    }
    Ok(())
}

fn policy_denial_to_transition(
    denial: crate::issuance_policy::IssuancePolicyDenial,
) -> TransitionError {
    let error = TransitionError::new(denial.status, denial.code, denial.message);
    match denial.details {
        Some(details) => error.with_details(details),
        None => error,
    }
}

/// Reject a second active EmailBinding for the same canonical email owned by another service.
fn ensure_unique_address_owner(
    anchors: &BTreeMap<String, AnchorRecord>,
    anchor_type: &AnchorType,
    subject: Option<&AnchorSubject>,
    requested_service_id: Option<&str>,
    exclude_anchor_id: Option<&str>,
    now: u64,
) -> Result<(), TransitionError> {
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
            return Err(TransitionError::conflict(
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

/// Classify legacy generic HIA management against the Profile Host closure rules.
pub fn ensure_generic_hia_management_allowed(
    state: &State,
    profile: Option<&str>,
    host_ids: &[String],
) -> Result<(), TransitionError> {
    if profile == Some("host.identity-anchor/v3")
        || host_ids
            .iter()
            .any(|host_id| state.host_claims.contains_key(host_id))
    {
        return Err(TransitionError::conflict(
            "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
            "generic HIA management is closed for Profile Hosts",
        ));
    }
    Ok(())
}

fn allocate_sequential_anchor_id(state: &mut State) -> Result<String, TransitionError> {
    let next = state
        .next_anchor_seq
        .checked_add(1)
        .ok_or_else(|| TransitionError::internal("anchor sequence overflow"))?;
    let anchor_id = format!("0x{next:064x}");
    if state.anchors.contains_key(&anchor_id) || state.reserved_hia_ids.contains_key(&anchor_id) {
        return Err(TransitionError::conflict(
            "HIA_ID_COLLISION",
            "sequential anchor namespace collides with an existing or reserved HIA id",
        ));
    }
    state.next_anchor_seq = next;
    Ok(anchor_id)
}

/// Typed command for `POST /anchors`.
#[derive(Debug, Clone)]
pub struct CreateAnchorCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Anchor type to create.
    pub anchor_type: AnchorType,
    /// Payload hash covered by the anchor.
    pub payload_hash: String,
    /// Expiry (0 = permanent).
    pub valid_until: u64,
    /// Optional subject.
    pub subject: Option<AnchorSubject>,
    /// Optional public payload.
    pub public_payload: Option<Value>,
    /// Service scope.
    pub service_id: Option<String>,
    /// Optional idempotency key.
    pub idempotency_key: Option<String>,
    /// Optional anchor profile.
    pub profile: Option<String>,
    /// Issuer HostRef.
    pub issuer_host: Option<HostRef>,
    /// Issuer Host execution proof.
    pub issuer_host_proof: Option<HostExecutionProof>,
    /// Subject HostID.
    pub subject_host: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn anchor_create_fingerprint(command: &CreateAnchorCommand) -> Result<String, TransitionError> {
    let fields = json!({
        "issuer_did": command.actor.did(),
        "anchor_type": command.anchor_type,
        "payload_hash": command.payload_hash,
        "valid_until": command.valid_until,
        "subject": command.subject,
        "public_payload": command.public_payload,
        "service_id": command.service_id,
        "profile": command.profile,
        "issuer_host": command.issuer_host,
        "issuer_host_proof": command.issuer_host_proof,
        "subject_host": command.subject_host,
    });
    let canonical = chain_sdk::canonical_json(&fields)
        .map_err(|error| TransitionError::internal(format!("canonical create request: {error}")))?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(canonical))))
}

/// Apply a create-anchor command.
pub fn apply_create_anchor(
    state: &mut State,
    context: &TransitionContext,
    mut command: CreateAnchorCommand,
) -> Result<TransitionOutcome<String>, TransitionError> {
    if command.profile.as_deref() == Some("host.identity-anchor/v3")
        || (command.anchor_type == AnchorType::HostIdentityAnchor
            && command
                .public_payload
                .as_ref()
                .and_then(|payload| payload.get("profile"))
                .and_then(Value::as_str)
                == Some("host.identity-anchor/v3"))
    {
        return Err(TransitionError::conflict(
            "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
            "HIA v3 is created only by Profile Host activation",
        ));
    }
    ensure_issuer(&command.actor)?;
    let actor_id = command.actor.id();
    let live_actor = state
        .participants
        .get(&actor_id)
        .cloned()
        .ok_or_else(|| TransitionError::unauthorized("signer participant no longer exists"))?;
    if !live_actor.active {
        return Err(TransitionError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    if !matches!(
        live_actor.chain_role,
        ChainRole::Issuer | ChainRole::ChainOwner
    ) {
        return Err(TransitionError::forbidden(
            "participant cannot create anchors",
        ));
    }
    if live_actor.operator != command.actor.operator()
        || live_actor.controller_did != command.actor.did()
    {
        return Err(TransitionError::unauthorized(
            "participant identity changed; retry the signed request",
        ));
    }
    let fingerprint = anchor_create_fingerprint(&command)?;
    if let Some(key) = command.idempotency_key.as_deref()
        && let Some(record) = state
            .anchor_idempotency
            .get(&actor_id)
            .and_then(|records| records.get(key))
    {
        if record.request_fingerprint == fingerprint {
            return Ok(TransitionOutcome::unchanged(record.anchor_id.clone()));
        }
        return Err(TransitionError::conflict(
            "IDEMPOTENCY_KEY_CONFLICT",
            "idempotency_key was already used for a different anchor request",
        ));
    }
    validate_subject(&command.anchor_type, command.subject.as_ref())?;
    if let Some(service_id) = command.service_id.as_deref() {
        let identity = state.service_identities.get(service_id).ok_or_else(|| {
            TransitionError::forbidden(format!("service {service_id} is not registered"))
        })?;
        if identity.state != ServiceIdentityState::Active {
            return Err(TransitionError::forbidden(format!(
                "service {service_id} is not active"
            )));
        }
        if !identity
            .active_role_bindings(context.block_time)
            .iter()
            .any(|binding| binding.role == ServiceRole::Issuer && binding.scope.is_some())
        {
            return Err(TransitionError::forbidden(format!(
                "service {service_id} has no active issuer role binding"
            )));
        }
    }
    if !state.anchor_types.contains(&command.anchor_type) {
        return Err(TransitionError::conflict(
            "ANCHOR_TYPE_NOT_REGISTERED",
            format!("anchor type not registered: {:?}", command.anchor_type),
        )
        .with_details(json!({"anchor_type": &command.anchor_type})));
    }
    let now = context.block_time;
    let policy_context = crate::issuance_policy::IssuancePolicyContext {
        anchor_type: &command.anchor_type,
        issuer: &live_actor,
        subject: command.subject.as_ref(),
        service_id: command.service_id.as_deref(),
        valid_until: command.valid_until,
        profile: command.profile.as_deref(),
        subject_host: command.subject_host.as_deref(),
        public_payload: command.public_payload.as_ref(),
    };
    let decision = crate::issuance_policy::evaluate_issuance_policy(
        &state.issuance_policy_state(),
        &policy_context,
    )
    .map_err(policy_denial_to_transition)?;
    if let Some(max_valid_until) = decision.max_valid_until {
        if max_valid_until <= now {
            return Err(TransitionError::new(
                403,
                "ISSUANCE_POLICY_DENIED",
                "active issuance policy allows no live validity window",
            )
            .with_details(json!({"max_valid_until": max_valid_until, "block_time": now})));
        }
        // 0 means permanent; a capped policy turns it into the allowed end.
        if command.valid_until == 0 || command.valid_until > max_valid_until {
            command.valid_until = max_valid_until;
        }
    }
    let mut host_uses = std::collections::BTreeSet::new();
    if let Some(host) = command.issuer_host.as_ref() {
        host_uses.insert(host.host_id.clone());
    }
    if let Some(host_id) = command.subject_host.as_deref() {
        host_uses.insert(host_id.to_string());
    }
    if command.anchor_type == AnchorType::HostIdentityAnchor
        && let Some(AnchorSubject::Host(host_id)) = command.subject.as_ref()
    {
        host_uses.insert(host_id.clone());
    }
    for host_id in host_uses {
        if command.anchor_type == AnchorType::HostIdentityAnchor
            && state.host_claims.contains_key(&host_id)
        {
            return Err(TransitionError::conflict(
                "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
                "generic HIA management is closed for Profile Hosts",
            ));
        }
        crate::key_registry::register_anchor_host_use(
            state,
            &host_id,
            now,
            &context.trusted_signer_dids,
        )?;
    }
    ensure_unique_address_owner(
        &state.anchors,
        &command.anchor_type,
        command.subject.as_ref(),
        command.service_id.as_deref(),
        None,
        now,
    )?;
    let anchor_id = allocate_sequential_anchor_id(state)?;
    let record = AnchorRecord {
        anchor_id: anchor_id.clone(),
        anchor_type: command.anchor_type,
        submitter_id: actor_id,
        issuer_did: live_actor.controller_did,
        delegated_by_did: None,
        payload_hash: command.payload_hash,
        revoked: false,
        created_at: now,
        valid_until: command.valid_until,
        subject: command.subject,
        public_payload: command.public_payload,
        service_id: command.service_id,
        profile: command.profile,
        issuer_host: command.issuer_host,
        issuer_host_proof: command.issuer_host_proof,
        subject_host: command.subject_host,
    };
    state.insert_anchor(record);
    if let Some(key) = command.idempotency_key {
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
    Ok(TransitionOutcome::changed(anchor_id))
}

/// Typed command for `POST /anchors/{anchor_id}/revoke`.
#[derive(Debug, Clone)]
pub struct RevokeAnchorCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Target anchor id.
    pub anchor_id: String,
}

/// Apply a revoke-anchor command.
pub fn apply_revoke_anchor(
    state: &mut State,
    context: &TransitionContext,
    command: RevokeAnchorCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    ensure_issuer(&command.actor)?;
    let is_root = command.actor.role() == ChainRole::ChainOwner;
    let now = context.block_time;
    let anchor = state.anchors.get(&command.anchor_id).ok_or_else(|| {
        TransitionError::not_found(
            "ANCHOR_NOT_FOUND",
            format!("anchor {} not found", command.anchor_id),
        )
    })?;
    if anchor.revoked {
        return Err(TransitionError::conflict(
            "ANCHOR_REVOKED",
            format!("anchor {} already revoked", command.anchor_id),
        ));
    }
    let profile_hia = anchor.profile.as_deref() == Some("host.identity-anchor/v3")
        || (anchor.anchor_type == AnchorType::HostIdentityAnchor
            && state.host_claims.contains_key(&anchor.issuer_did));
    if profile_hia {
        return Err(TransitionError::conflict(
            "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
            "Profile Host HIA anchors are managed only by Host lifecycle transitions",
        ));
    }
    if anchor.submitter_id != command.actor.id() && !is_root {
        return Err(TransitionError::forbidden(
            "only submitter or ChainOwner can revoke",
        ));
    }
    let affected_hosts = {
        let anchor = state
            .anchors
            .get(&command.anchor_id)
            .cloned()
            .ok_or_else(|| TransitionError::not_found("ANCHOR_NOT_FOUND", "anchor missing"))?;
        let mut hosts = std::collections::BTreeSet::new();
        if let Some(host) = anchor.issuer_host.as_ref() {
            hosts.insert(host.host_id.clone());
        }
        if let Some(host) = anchor.subject_host.as_deref() {
            hosts.insert(host.to_string());
        }
        if anchor.anchor_type == AnchorType::HostIdentityAnchor
            && let Some(AnchorSubject::Host(host)) = anchor.subject.as_ref()
        {
            hosts.insert(host.clone());
        }
        hosts
    };
    if let Some(anchor) = state.anchors.get_mut(&command.anchor_id) {
        anchor.revoked = true;
    }
    state
        .anchor_revocation_times
        .insert(command.anchor_id.clone(), now);
    for host_id in affected_hosts {
        crate::key_registry::finalize_nonprofile_host_role(state, &host_id, now);
    }
    Ok(TransitionOutcome::changed(()))
}

/// Typed command for `POST /anchors/{anchor_id}/renew`.
#[derive(Debug, Clone)]
pub struct RenewAnchorCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Target anchor id.
    pub anchor_id: String,
    /// New validity end (must be > 0).
    pub valid_until: u64,
}

/// Apply a renew-anchor command.
pub fn apply_renew_anchor(
    _state: &mut State,
    _context: &TransitionContext,
    _command: RenewAnchorCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    Err(TransitionError::new(
        410,
        "ANCHOR_RENEWAL_RETIRED",
        "anchors are immutable; renewal requires a new anchor",
    ))
}

/// Observed did:web-derived authority facts for HostIdentityAnchor registration.
///
/// The adapter resolves did:web documents and derives this allow-list before the
/// transition; the transition itself never performs network I/O.
#[derive(Debug, Clone, Default)]
pub struct HostIdentityAuthorityObservation {
    /// Chain-owner service HostBinding authority DID, when HostBindings are enabled.
    pub service_host_binding_authority: Option<String>,
    /// Active ServiceID issuer did:key authorities derived from did:web documents.
    pub service_issuer_did_keys: Vec<(ServiceKind, String)>,
}

/// Typed command for `POST /host-identity-anchors`.
#[derive(Debug, Clone)]
pub struct RegisterHostIdentityAnchorCommand {
    /// Authenticated signer.
    pub actor: TransitionActor,
    /// Signed HostIdentityAnchor body.
    pub anchor: HostIdentityAnchor,
}

/// Map a HostIdentityAnchor verification error to the existing API semantics.
pub fn map_host_identity_anchor_error(error: HostIdentityAnchorError) -> TransitionError {
    TransitionError::unprocessable("INVALID_HOST_IDENTITY_ANCHOR", error.to_string())
}

/// Apply a HostIdentityAnchor registration command.
pub async fn apply_register_host_identity_anchor(
    state: &mut State,
    context: &TransitionContext,
    command: RegisterHostIdentityAnchorCommand,
    observation: &HostIdentityAuthorityObservation,
) -> Result<TransitionOutcome<String>, TransitionError> {
    ensure_issuer(&command.actor)?;
    let actor_id = command.actor.id();
    let live_actor = state
        .participants
        .get(&actor_id)
        .cloned()
        .ok_or_else(|| TransitionError::unauthorized("signer participant no longer exists"))?;
    if !live_actor.active {
        return Err(TransitionError::conflict(
            "PARTICIPANT_INACTIVE",
            "participant is inactive",
        ));
    }
    if !matches!(
        live_actor.chain_role,
        ChainRole::Issuer | ChainRole::ChainOwner
    ) {
        return Err(TransitionError::forbidden(
            "participant cannot register HostIdentityAnchor",
        ));
    }
    if live_actor.operator != command.actor.operator()
        || live_actor.controller_did != command.actor.did()
    {
        return Err(TransitionError::unauthorized(
            "participant identity changed; retry the signed request",
        ));
    }
    if !state.anchor_types.contains(&AnchorType::HostIdentityAnchor) {
        return Err(TransitionError::conflict(
            "ANCHOR_TYPE_NOT_REGISTERED",
            "anchor type not registered: HostIdentityAnchor",
        )
        .with_details(json!({"anchor_type": &AnchorType::HostIdentityAnchor})));
    }
    let host_id = command.anchor.claim.host_key_binding.host_id.clone();
    if state.host_claims.contains_key(&host_id)
        || state.anchors.values().any(|anchor| {
            anchor.profile.as_deref() == Some("host.identity-anchor/v3")
                && (anchor.issuer_did == host_id
                    || matches!(anchor.subject.as_ref(), Some(AnchorSubject::Host(value)) if value == &host_id))
        })
    {
        return Err(TransitionError::conflict(
            "PROFILE_HOST_ANCHOR_MANAGEMENT_FORBIDDEN",
            "a Profile Host cannot use the legacy HostIdentityAnchor route",
        ));
    }
    crate::key_registry::register_host_use(
        state,
        &host_id,
        context.block_time,
        &context.trusted_signer_dids,
    )?;
    if current_host_anchor(state, &host_id)
        .map_err(TransitionError::internal)?
        .is_some()
    {
        return Err(TransitionError::conflict(
            "HOST_IDENTITY_ALREADY_REGISTERED",
            "HostID already has a HostIdentityAnchor; v8 HostID is its key and cannot rotate",
        ));
    }
    let now = context.block_time;
    let mut authority = HostAuthorityIssuers::from_state(state, now);
    if let Some(issuer) = observation.service_host_binding_authority.as_deref() {
        authority.allow_service_authority(issuer);
    }
    for (service_kind, issuer_did) in &observation.service_issuer_did_keys {
        authority.allow_issuer_did_key(*service_kind, issuer_did.clone());
    }
    let authority = ChainOwnerHostBindingAuthority::new(authority);
    command
        .anchor
        .verify_initial(&authority)
        .await
        .map_err(map_host_identity_anchor_error)?;
    for binding in &command.anchor.claim.initial_authority_host_bindings {
        if !binding.claims.is_active_at(now) {
            return Err(TransitionError::unprocessable(
                "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                "initial authority HostBinding is not active at the request time",
            ));
        }
    }
    if !command.anchor.claim.host_key_binding.is_valid_at(now) {
        return Err(TransitionError::unprocessable(
            "HOST_IDENTITY_KEY_NOT_ACTIVE",
            "HostKeyBinding is not active at the request time",
        ));
    }
    {
        let mut live_authority = HostAuthorityIssuers::from_state(state, now);
        if let Some(issuer) = observation.service_host_binding_authority.as_deref() {
            live_authority.allow_service_authority(issuer);
        }
        for (service_kind, issuer_did) in &observation.service_issuer_did_keys {
            live_authority.allow_issuer_did_key(*service_kind, issuer_did.clone());
        }
        for binding in &command.anchor.claim.initial_authority_host_bindings {
            if !live_authority.allows_binding(binding) {
                return Err(TransitionError::conflict(
                    "HOST_IDENTITY_AUTHORITY_CHANGED",
                    "initial HostBinding authority is no longer active",
                ));
            }
            if let Some(issuer) = observation.service_host_binding_authority.as_deref()
                && matches!(
                    binding.claims.subject_kind.as_str(),
                    "service" | "participant"
                )
                && binding.claims.issuer == issuer
            {
                let binding_hash = binding.binding_hash().map_err(map_host_binding_error)?;
                let record = state
                    .host_bindings
                    .get(&binding_hash)
                    .cloned()
                    .ok_or_else(|| {
                        TransitionError::unprocessable(
                            "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                            "chain-owner issued Service HostBinding record is missing",
                        )
                    })?;
                let expired = record
                    .valid_until
                    .is_some_and(|valid_until| valid_until <= now);
                if record.state != "active" || expired {
                    return Err(TransitionError::unprocessable(
                        "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                        "chain-owner issued HostBinding authority record is not active",
                    ));
                }
            }
            if !binding.claims.is_active_at(now) {
                return Err(TransitionError::unprocessable(
                    "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE",
                    "initial authority HostBinding is not active",
                ));
            }
        }
    }
    if !command.anchor.claim.host_key_binding.is_valid_at(now) {
        return Err(TransitionError::unprocessable(
            "HOST_IDENTITY_KEY_NOT_ACTIVE",
            "HostKeyBinding is not active",
        ));
    }
    let payload_hash = command
        .anchor
        .claim
        .claim_hash()
        .map_err(map_host_identity_anchor_error)?;
    let public_payload = serde_json::to_value(&command.anchor).map_err(|error| {
        TransitionError::internal(format!("serialize HostIdentityAnchor: {error}"))
    })?;
    let valid_until = command
        .anchor
        .claim
        .host_key_binding
        .valid_until
        .unwrap_or(0);
    let anchor_id = allocate_sequential_anchor_id(state)?;
    state.insert_anchor(AnchorRecord {
        anchor_id: anchor_id.clone(),
        anchor_type: AnchorType::HostIdentityAnchor,
        submitter_id: actor_id,
        issuer_did: host_id.clone(),
        delegated_by_did: None,
        payload_hash,
        revoked: false,
        created_at: now,
        valid_until,
        subject: Some(AnchorSubject::Host(host_id)),
        public_payload: Some(public_payload),
        service_id: None,
        profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    });
    Ok(TransitionOutcome::changed(anchor_id))
}

/// Typed command for `POST /delegated-anchors`.
#[derive(Debug, Clone)]
pub struct SubmitDelegatedAnchorCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Semantic issuer DID (`did:key`).
    pub issuer_did: String,
    /// VC subject DID.
    pub subject_did: String,
    /// VC type.
    pub vc_type: String,
    /// VC hash (`blake2b:<hex>`).
    pub vc_hash: String,
    /// Expiry (0 = permanent).
    pub valid_until: u64,
}

/// Apply a delegated-anchor command.
pub fn apply_submit_delegated_anchor(
    state: &mut State,
    context: &TransitionContext,
    command: SubmitDelegatedAnchorCommand,
) -> Result<TransitionOutcome<String>, TransitionError> {
    ensure_root(&command.actor, context)?;
    if !context.issuer_policy.allows(&command.vc_type) {
        return Err(TransitionError::forbidden(
            "issuer is not authorized for this VC type",
        ));
    }
    if !state.anchor_types.contains(&AnchorType::IssuedVc) {
        return Err(TransitionError::conflict(
            "ANCHOR_TYPE_NOT_REGISTERED",
            "IssuedVc is not registered",
        )
        .with_details(json!({"anchor_type": AnchorType::IssuedVc})));
    }
    let payload_hash = delegated_anchor_payload_hash(
        &command.issuer_did,
        &command.subject_did,
        &command.vc_type,
        &command.vc_hash,
    )
    .map_err(|error| match error {
        chain_owner_sdk::ChainOwnerError::InvalidArgument(message) => {
            TransitionError::invalid(message)
        }
        other => TransitionError::invalid(other.to_string()),
    })?;
    let actor_id = command.actor.id();
    let anchor_id = allocate_sequential_anchor_id(state)?;
    let record = build_delegated_anchor_record(
        anchor_id.clone(),
        actor_id,
        &command.issuer_did,
        payload_hash,
        command.valid_until,
        context.block_time,
        command.actor.did(),
    );
    state.insert_anchor(record);
    Ok(TransitionOutcome::changed(anchor_id))
}

/// Typed command for the chain-owner's own HostIdentityAnchor bootstrap.
#[derive(Debug, Clone)]
pub struct EnsureOwnHostAnchorCommand {
    /// Authenticated root signer.
    pub actor: TransitionActor,
    /// Configured chain-owner ServiceID.
    pub service_id: String,
    /// Chain-owner HostID.
    pub host_id: String,
    /// Chain-owner's self-issued Service HostBinding.
    pub binding: PrincipalHostBinding,
    /// HostIdentityAnchor claim hash.
    pub payload_hash: String,
    /// Serialized HostIdentityAnchor public payload.
    pub public_payload: Value,
    /// HostIdentityAnchor expiry (0 = permanent).
    pub valid_until: u64,
}

/// Apply the chain-owner own-Host bootstrap command.
pub fn apply_ensure_own_host_anchor(
    state: &mut State,
    context: &TransitionContext,
    command: EnsureOwnHostAnchorCommand,
) -> Result<TransitionOutcome<()>, TransitionError> {
    if !state
        .service_identities
        .get(&command.service_id)
        .is_some_and(|identity| identity.state == ServiceIdentityState::Active)
    {
        return Err(TransitionError::conflict(
            "SERVICE_NOT_ACTIVE",
            "chain-owner own service is not active",
        ));
    }
    if current_host_anchor(state, &command.host_id)
        .map_err(TransitionError::internal)?
        .is_some()
    {
        return Ok(TransitionOutcome::unchanged(()));
    }
    crate::key_registry::register_host_use(
        state,
        &command.host_id,
        context.block_time,
        &context.trusted_signer_dids,
    )?;
    let binding_hash = command
        .binding
        .binding_hash()
        .map_err(map_host_binding_error)?;
    let claims_json = serde_json::to_string(&command.binding.claims).map_err(|error| {
        TransitionError::internal(format!("serialize HostBinding claims: {error}"))
    })?;
    let now = context.block_time;
    state.host_bindings.insert(
        binding_hash.clone(),
        HostBindingRecord {
            binding_hash,
            subject_kind: "service".into(),
            subject_id: command.service_id.clone(),
            host_id: command.host_id.clone(),
            issuer_did: command.binding.claims.issuer.clone(),
            claims_json,
            valid_until: command.binding.claims.valid_until,
            state: "active".into(),
            created_at: now,
            updated_at: now,
            revoked_at: None,
        },
    );
    let actor_id = command.actor.id();
    let anchor_id = allocate_sequential_anchor_id(state)?;
    state.insert_anchor(AnchorRecord {
        anchor_id,
        anchor_type: AnchorType::HostIdentityAnchor,
        submitter_id: actor_id,
        issuer_did: command.host_id.clone(),
        delegated_by_did: None,
        payload_hash: command.payload_hash,
        revoked: false,
        created_at: now,
        valid_until: command.valid_until,
        subject: Some(AnchorSubject::Host(command.host_id)),
        public_payload: Some(command.public_payload),
        service_id: None,
        profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    });
    Ok(TransitionOutcome::changed(()))
}
