//! Person Provider Registry governance rules.
//!
//! The registry records Provider identity/verification metadata and availability.
//! It is deliberately **not** a Person ledger: no function in this module accepts
//! or stores PersonID, addresses, credentials or person profile data.
//!
//! These pure rules are shared by the Mock backend and the centralized service's
//! deterministic transition layer so the two backends agree on validation,
//! revisioning, default handling and lifecycle transitions.

use std::collections::BTreeMap;

use crate::types::{PersonProviderInput, PersonProviderRecord, PersonProviderState};

/// Maximum display-name length in characters.
pub const MAX_DISPLAY_NAME_CHARS: usize = 128;
/// Maximum number of distinct assurance values.
pub const MAX_ASSURANCE_VALUES: usize = 16;
/// Maximum assurance value length in characters.
pub const MAX_ASSURANCE_CHARS: usize = 64;
/// Maximum authentication endpoint length in bytes.
pub const MAX_AUTH_ENDPOINT_BYTES: usize = 2048;
/// Maximum serialized authentication metadata size in bytes.
pub const MAX_AUTH_METADATA_BYTES: usize = 4096;
/// Maximum opaque `provider_id` length in bytes when it is not a did:web ServiceID.
pub const MAX_OPAQUE_PROVIDER_ID_BYTES: usize = 128;

/// Person Provider Registry rule failure with a stable HTTP-style status and code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct PersonProviderError {
    /// HTTP status hint (`404`, `409` or `422`).
    pub status: u16,
    /// Stable error code.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

fn rule(status: u16, code: &'static str, message: impl Into<String>) -> PersonProviderError {
    PersonProviderError {
        status,
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> PersonProviderError {
    rule(422, "INVALID_PERSON_PROVIDER", message)
}

fn not_found(provider_id: &str) -> PersonProviderError {
    rule(
        404,
        "PERSON_PROVIDER_NOT_FOUND",
        format!("person provider {provider_id} not found"),
    )
}

fn revision_conflict(expected: u64, actual: u64) -> PersonProviderError {
    rule(
        409,
        "PERSON_PROVIDER_REVISION_CONFLICT",
        format!("expected revision {expected}, current revision {actual}"),
    )
}

fn revoked(provider_id: &str) -> PersonProviderError {
    rule(
        409,
        "PERSON_PROVIDER_REVOKED",
        format!("person provider {provider_id} is revoked"),
    )
}

fn check_revision(
    record: &PersonProviderRecord,
    expected_revision: Option<u64>,
) -> Result<(), PersonProviderError> {
    if let Some(expected) = expected_revision
        && expected != record.revision
    {
        return Err(revision_conflict(expected, record.revision));
    }
    Ok(())
}

/// Validate a stable provider identifier.
///
/// A canonical bare did:web ServiceID is recommended. Other identifiers are
/// accepted as 1..=128 ASCII alphanumerics with internal `.`, `_` or `-`. The
/// static API segments `default` and `attested` are reserved.
pub fn validate_provider_id(provider_id: &str) -> Result<(), PersonProviderError> {
    if provider_id == "default" || provider_id == "attested" {
        return Err(invalid("provider_id is reserved"));
    }
    if provider_id.starts_with("did:") {
        return chain_sdk::validate_service_id(provider_id)
            .map_err(|error| invalid(format!("invalid provider_id: {error}")));
    }
    let bytes = provider_id.as_bytes();
    let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    let valid_chars = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if bytes.is_empty()
        || bytes.len() > MAX_OPAQUE_PROVIDER_ID_BYTES
        || !valid_edges
        || !valid_chars
    {
        return Err(invalid(
            "provider_id must be a canonical did:web ServiceID or 1..=128 ASCII letters, digits, '.', '_' and '-' (not starting or ending with a separator)",
        ));
    }
    Ok(())
}

fn validate_display_name(display_name: &str) -> Result<(), PersonProviderError> {
    if display_name.is_empty()
        || display_name.trim() != display_name
        || display_name.chars().count() > MAX_DISPLAY_NAME_CHARS
        || display_name.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "display_name must be 1..={MAX_DISPLAY_NAME_CHARS} trimmed characters without control characters"
        )));
    }
    Ok(())
}

fn validate_auth_endpoint(auth_endpoint: &str) -> Result<(), PersonProviderError> {
    if auth_endpoint.is_empty()
        || auth_endpoint.len() > MAX_AUTH_ENDPOINT_BYTES
        || auth_endpoint.trim() != auth_endpoint
        || auth_endpoint
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid(
            "auth_endpoint must be a non-empty absolute http(s) URL without whitespace",
        ));
    }
    let rest = auth_endpoint
        .strip_prefix("https://")
        .or_else(|| auth_endpoint.strip_prefix("http://"))
        .ok_or_else(|| invalid("auth_endpoint must use the http or https scheme"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(invalid("auth_endpoint must include a host"));
    }
    Ok(())
}

fn validate_auth_metadata(metadata: &serde_json::Value) -> Result<(), PersonProviderError> {
    if !metadata.is_object() {
        return Err(invalid(
            "auth_metadata must be a Provider-level JSON object",
        ));
    }
    let serialized = serde_json::to_vec(metadata)
        .map_err(|error| invalid(format!("auth_metadata could not be serialized: {error}")))?;
    if serialized.len() > MAX_AUTH_METADATA_BYTES {
        return Err(invalid(format!(
            "auth_metadata must be at most {MAX_AUTH_METADATA_BYTES} serialized bytes"
        )));
    }
    Ok(())
}

/// Validate and normalize governance-supplied provider metadata.
///
/// Normalization sorts and deduplicates assurance values. Validation covers the
/// identifier, ServiceID, verification method, display name, assurance list,
/// authentication endpoint/metadata and validity window. JSON objects with extra
/// keys are rejected by the caller's `deny_unknown_fields` wire DTOs; this
/// function never accepts or interprets Person fields.
pub fn normalize_input(
    input: &PersonProviderInput,
) -> Result<PersonProviderInput, PersonProviderError> {
    validate_display_name(&input.display_name)?;
    chain_sdk::validate_service_id(&input.service_id)
        .map_err(|error| invalid(format!("invalid service_id: {error}")))?;
    chain_sdk::validate_verification_method(&input.service_id, &input.verification_method)
        .map_err(|error| invalid(format!("invalid verification_method: {error}")))?;
    if input.assurance.is_empty() || input.assurance.len() > MAX_ASSURANCE_VALUES {
        return Err(invalid(format!(
            "assurance must contain 1..={MAX_ASSURANCE_VALUES} values"
        )));
    }
    let mut assurance = Vec::with_capacity(input.assurance.len());
    for value in &input.assurance {
        if value.is_empty()
            || value.trim() != value
            || value.chars().count() > MAX_ASSURANCE_CHARS
            || value.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "assurance values must be 1..={MAX_ASSURANCE_CHARS} trimmed characters without control characters"
            )));
        }
        if !assurance.contains(value) {
            assurance.push(value.clone());
        }
    }
    assurance.sort();
    validate_auth_endpoint(&input.auth_endpoint)?;
    if let Some(metadata) = input.auth_metadata.as_ref() {
        validate_auth_metadata(metadata)?;
    }
    if let Some(valid_until) = input.valid_until
        && valid_until <= input.valid_from
    {
        return Err(invalid(
            "valid_until must be greater than valid_from when present",
        ));
    }
    Ok(PersonProviderInput {
        display_name: input.display_name.clone(),
        service_id: input.service_id.clone(),
        verification_method: input.verification_method.clone(),
        assurance,
        auth_endpoint: input.auth_endpoint.clone(),
        auth_metadata: input.auth_metadata.clone(),
        valid_from: input.valid_from,
        valid_until: input.valid_until,
    })
}

fn record_matches_input(record: &PersonProviderRecord, input: &PersonProviderInput) -> bool {
    record.display_name == input.display_name
        && record.service_id == input.service_id
        && record.verification_method == input.verification_method
        && record.assurance == input.assurance
        && record.auth_endpoint == input.auth_endpoint
        && record.auth_metadata == input.auth_metadata
        && record.valid_from == input.valid_from
        && record.valid_until == input.valid_until
}

fn apply_input(record: &mut PersonProviderRecord, input: &PersonProviderInput) {
    record.display_name.clone_from(&input.display_name);
    record.service_id.clone_from(&input.service_id);
    record
        .verification_method
        .clone_from(&input.verification_method);
    record.assurance.clone_from(&input.assurance);
    record.auth_endpoint.clone_from(&input.auth_endpoint);
    record.auth_metadata.clone_from(&input.auth_metadata);
    record.valid_from = input.valid_from;
    record.valid_until = input.valid_until;
}

fn bump(record: &mut PersonProviderRecord, now: u64) {
    record.revision = record.revision.saturating_add(1);
    record.updated_at = now;
}

/// Register a new active provider record with revision `1`.
///
/// A duplicate `provider_id` is a conflict, including one whose record was
/// revoked earlier; provider identifiers are not reused.
pub fn register(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    input: &PersonProviderInput,
    now: u64,
) -> Result<PersonProviderRecord, PersonProviderError> {
    validate_provider_id(provider_id)?;
    let input = normalize_input(input)?;
    if providers.contains_key(provider_id) {
        return Err(rule(
            409,
            "PERSON_PROVIDER_ALREADY_EXISTS",
            format!("person provider {provider_id} already exists"),
        ));
    }
    let record = PersonProviderRecord {
        provider_id: provider_id.to_string(),
        display_name: input.display_name.clone(),
        service_id: input.service_id.clone(),
        verification_method: input.verification_method.clone(),
        assurance: input.assurance.clone(),
        auth_endpoint: input.auth_endpoint.clone(),
        auth_metadata: input.auth_metadata.clone(),
        state: PersonProviderState::Active,
        is_default: false,
        revision: 1,
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        created_at: now,
        updated_at: now,
    };
    providers.insert(provider_id.to_string(), record.clone());
    Ok(record)
}

/// Replace a provider's governance metadata.
///
/// An update identical to the current metadata is an unchanged no-op. Otherwise
/// `expected_revision` must match the current revision. If the updated validity
/// window makes a default provider inactive at `now`, its default flag is
/// cleared atomically. Revoked providers cannot be updated.
pub fn update(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    input: &PersonProviderInput,
    expected_revision: Option<u64>,
    now: u64,
) -> Result<(PersonProviderRecord, bool), PersonProviderError> {
    let input = normalize_input(input)?;
    let current = providers
        .get(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    if current.state == PersonProviderState::Revoked {
        return Err(revoked(provider_id));
    }
    if record_matches_input(current, &input) {
        return Ok((current.clone(), false));
    }
    check_revision(current, expected_revision)?;
    let record = providers
        .get_mut(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    apply_input(record, &input);
    if record.is_default && !record.is_active_at(now) {
        record.is_default = false;
    }
    bump(record, now);
    Ok((record.clone(), true))
}

/// Suspend an active provider. Suspending a suspended provider is a no-op; a
/// revoked provider cannot be suspended. Suspend clears the default flag.
pub fn suspend(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    expected_revision: Option<u64>,
    now: u64,
) -> Result<(PersonProviderRecord, bool), PersonProviderError> {
    let current = providers
        .get(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    match current.state {
        PersonProviderState::Suspended => return Ok((current.clone(), false)),
        PersonProviderState::Revoked => return Err(revoked(provider_id)),
        PersonProviderState::Active => {}
    }
    check_revision(current, expected_revision)?;
    let record = providers
        .get_mut(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    record.state = PersonProviderState::Suspended;
    record.is_default = false;
    bump(record, now);
    Ok((record.clone(), true))
}

/// Activate a suspended provider. Activating an active provider is a no-op; a
/// revoked provider cannot be activated.
pub fn activate(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    expected_revision: Option<u64>,
    now: u64,
) -> Result<(PersonProviderRecord, bool), PersonProviderError> {
    let current = providers
        .get(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    match current.state {
        PersonProviderState::Active => return Ok((current.clone(), false)),
        PersonProviderState::Revoked => return Err(revoked(provider_id)),
        PersonProviderState::Suspended => {}
    }
    check_revision(current, expected_revision)?;
    let record = providers
        .get_mut(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    record.state = PersonProviderState::Active;
    bump(record, now);
    Ok((record.clone(), true))
}

/// Permanently revoke a provider. Revoking an already revoked provider is an
/// unchanged no-op. Revocation clears the default flag and is terminal.
pub fn revoke(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    expected_revision: Option<u64>,
    now: u64,
) -> Result<(PersonProviderRecord, bool), PersonProviderError> {
    let current = providers
        .get(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    if current.state == PersonProviderState::Revoked {
        return Ok((current.clone(), false));
    }
    check_revision(current, expected_revision)?;
    let record = providers
        .get_mut(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    record.state = PersonProviderState::Revoked;
    record.is_default = false;
    bump(record, now);
    Ok((record.clone(), true))
}

/// Make one active provider the registry default.
///
/// At most one record has the default flag after this operation: any previous
/// default is cleared and its revision incremented in the same transition.
/// Setting the already-active default is an unchanged no-op. Inactive providers
/// (suspended, revoked, or outside their validity window) cannot become default.
pub fn set_default(
    providers: &mut BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
    expected_revision: Option<u64>,
    now: u64,
) -> Result<(PersonProviderRecord, bool), PersonProviderError> {
    let target = providers
        .get(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    if !target.is_active_at(now) {
        return Err(rule(
            409,
            "PERSON_PROVIDER_NOT_ACTIVE",
            format!("person provider {provider_id} is not active at the current time"),
        ));
    }
    if target.is_default {
        return Ok((target.clone(), false));
    }
    check_revision(target, expected_revision)?;
    let previous_defaults: Vec<String> = providers
        .iter()
        .filter(|(id, record)| id.as_str() != provider_id && record.is_default)
        .map(|(id, _)| id.clone())
        .collect();
    for previous in previous_defaults {
        if let Some(record) = providers.get_mut(&previous) {
            record.is_default = false;
            bump(record, now);
        }
    }
    let record = providers
        .get_mut(provider_id)
        .ok_or_else(|| not_found(provider_id))?;
    record.is_default = true;
    bump(record, now);
    Ok((record.clone(), true))
}

/// Read a provider by id regardless of lifecycle state.
pub fn get(
    providers: &BTreeMap<String, PersonProviderRecord>,
    provider_id: &str,
) -> Result<PersonProviderRecord, PersonProviderError> {
    providers
        .get(provider_id)
        .cloned()
        .ok_or_else(|| not_found(provider_id))
}

/// Active, currently valid providers in stable `provider_id` order.
pub fn active_at(
    providers: &BTreeMap<String, PersonProviderRecord>,
    now: u64,
) -> Vec<PersonProviderRecord> {
    providers
        .values()
        .filter(|record| record.is_active_at(now))
        .cloned()
        .collect()
}

/// The currently available default provider, if any.
///
/// A default whose validity window has passed (or whose state was changed) is
/// not returned. At most one record can carry the flag.
pub fn default_at(
    providers: &BTreeMap<String, PersonProviderRecord>,
    now: u64,
) -> Option<PersonProviderRecord> {
    providers
        .values()
        .find(|record| record.is_default && record.is_active_at(now))
        .cloned()
}
