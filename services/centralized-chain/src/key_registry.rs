//! Permanent five-role authority-key registry and derived Host-role lifetime rules.

use std::collections::BTreeSet;

use chain_sdk::did_sdk::host_lifecycle::{
    AuthorityKeyBinding, AuthorityKeyRole, AuthorityPrincipalKind,
};
use chain_sdk::keyvault_core::crypto::decode_did_key_pubkey;

use crate::state::State;
use crate::transition::TransitionError;

/// Validate that `key_did` is one Ed25519 `did:key` value.
pub fn validate_key_did(key_did: &str) -> Result<(), TransitionError> {
    decode_did_key_pubkey(key_did).map(|_| ()).map_err(|_| {
        TransitionError::unprocessable("INVALID_AUTHORITY_KEY", "key must be an Ed25519 did:key")
    })
}

/// Bind one key to exactly one role/principal/lifetime forever.
#[allow(clippy::too_many_arguments)]
pub fn bind_key(
    state: &mut State,
    key_did: &str,
    role: AuthorityKeyRole,
    principal_kind: AuthorityPrincipalKind,
    principal_id: &str,
    verification_method: Option<&str>,
    now: u64,
    reserved_trust_keys: &[String],
) -> Result<AuthorityKeyBinding, TransitionError> {
    validate_key_did(key_did)?;
    if reserved_trust_keys.iter().any(|value| value == key_did) {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "a chain-owner root or HostBinding-authority key cannot become an authority role key",
        ));
    }
    if state.authority_key_bindings.contains_key(key_did) {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "the Ed25519 key already has a permanent authority-role lifetime",
        ));
    }
    let verification_method = match role {
        AuthorityKeyRole::Host
        | AuthorityKeyRole::PersonAuthority
        | AuthorityKeyRole::PersonRecovery => {
            if verification_method.is_some() {
                return Err(TransitionError::unprocessable(
                    "INVALID_AUTHORITY_KEY",
                    "verification_method must be omitted for this role",
                ));
            }
            None
        }
        AuthorityKeyRole::ProviderIssuer | AuthorityKeyRole::ServiceIssuer => {
            let Some(method) = verification_method else {
                return Err(TransitionError::unprocessable(
                    "INVALID_AUTHORITY_KEY",
                    "verification_method is required for issuer roles",
                ));
            };
            Some(method.to_string())
        }
    };
    let binding = AuthorityKeyBinding {
        key_did: key_did.to_string(),
        role,
        principal_kind,
        principal_id: principal_id.to_string(),
        verification_method,
        bound_at: now,
        retired_at: None,
    };
    binding.validate().map_err(|error| {
        TransitionError::unprocessable("INVALID_AUTHORITY_KEY", error.to_string())
    })?;
    state
        .authority_key_bindings
        .insert(key_did.to_string(), binding.clone());
    Ok(binding)
}

/// Persist one-way retirement of an authority key.
pub fn retire_key(state: &mut State, key_did: &str, now: u64) -> bool {
    let Some(binding) = state.authority_key_bindings.get_mut(key_did) else {
        return false;
    };
    if binding.retired_at.is_some() {
        return false;
    }
    binding.retired_at = Some(now);
    true
}

/// Whether a Host use authority is current at `now` for a non-Profile Host.
pub fn nonprofile_host_use_current(state: &State, host_id: &str, now: u64) -> bool {
    let host_binding_current = state.host_bindings.values().any(|binding| {
        binding.host_id == host_id
            && binding.state == "active"
            && binding.valid_until.is_none_or(|until| now <= until)
    });
    if host_binding_current {
        return true;
    }
    let hia_current = state.anchors.values().any(|anchor| {
        anchor.anchor_type == chain_sdk::AnchorType::HostIdentityAnchor
            && anchor
                .subject
                .as_ref()
                .is_some_and(|subject| matches!(subject, chain_sdk::AnchorSubject::Host(value) if value == host_id))
            && !anchor.revoked
            && (anchor.valid_until == 0 || now < anchor.valid_until)
            && anchor.profile.as_deref() != Some("host.identity-anchor/v3")
    });
    if hia_current {
        return true;
    }
    state.anchors.values().any(|anchor| {
        !anchor.revoked
            && (anchor.valid_until == 0 || now < anchor.valid_until)
            && (anchor
                .issuer_host
                .as_ref()
                .is_some_and(|host| host.host_id == host_id)
                || anchor.subject_host.as_deref() == Some(host_id))
            && anchor.profile.as_deref() != Some("host.identity-anchor/v3")
    })
}

fn host_role<'a>(state: &'a State, host_id: &str) -> Option<&'a AuthorityKeyBinding> {
    state
        .authority_key_bindings
        .get(host_id)
        .filter(|binding| binding.role == AuthorityKeyRole::Host)
}

/// Ensure a non-Profile Host may acquire another host-use authority.
///
/// A HostClaim Host is never eligible for legacy Service/Participant host uses.
pub fn ensure_new_host_use_allowed(
    state: &State,
    host_id: &str,
    now: u64,
    trust_keys: &[String],
) -> Result<(), TransitionError> {
    if state.host_claims.contains_key(host_id) {
        return Err(TransitionError::conflict(
            "HOST_OPERATION_FORBIDDEN",
            "a claimed Profile Host cannot be assigned to a Service/Participant or legacy host use",
        ));
    }
    if let Some(existing) = host_role(state, host_id) {
        if existing.retired_at.is_some() || !nonprofile_host_use_current(state, host_id, now) {
            return Err(TransitionError::conflict(
                "HOST_ROLE_HISTORY_FORBIDDEN",
                "the Host role lifetime has ended and cannot be reopened",
            ));
        }
        return Ok(());
    }
    if state.authority_key_bindings.contains_key(host_id) {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "HostID already has a non-host authority-role binding",
        ));
    }
    if trust_keys.iter().any(|value| value == host_id) {
        return Err(TransitionError::conflict(
            "AUTHORITY_KEY_ALREADY_OWNED",
            "chain-owner trust keys cannot become Host authority keys",
        ));
    }
    Ok(())
}

/// Insert the permanent host-role entry for a legacy host use when absent.
pub fn register_host_use(
    state: &mut State,
    host_id: &str,
    now: u64,
    trust_keys: &[String],
) -> Result<(), TransitionError> {
    ensure_new_host_use_allowed(state, host_id, now, trust_keys)?;
    if state.authority_key_bindings.contains_key(host_id) {
        return Ok(());
    }
    bind_key(
        state,
        host_id,
        AuthorityKeyRole::Host,
        AuthorityPrincipalKind::Host,
        host_id,
        None,
        now,
        trust_keys,
    )?;
    Ok(())
}

/// Key DIDs of the configured chain-owner trust signers known to a transition.
pub fn default_reserved_trust_keys() -> Vec<String> {
    Vec::new()
}

/// Service-role keys currently active in a Service identity's historical projection.
pub fn active_service_binding_keys(state: &State, service_id: &str, now: u64) -> BTreeSet<String> {
    state
        .service_binding_records
        .get(service_id)
        .into_iter()
        .flatten()
        .filter(|record| record.binding.is_active_at(now))
        .map(|record| record.key_did.clone())
        .collect()
}

/// Retire all still-active service-role keys for one Service record.
pub fn retire_service_keys(state: &mut State, service_id: &str, now: u64) {
    let keys: Vec<String> = state
        .service_binding_records
        .get(service_id)
        .into_iter()
        .flatten()
        .filter(|record| record.binding.state == chain_sdk::ServiceRoleBindingState::Active)
        .map(|record| record.key_did.clone())
        .collect();
    for key in keys {
        retire_key(state, &key, now);
    }
}

/// Retire all still-active Provider-role keys for one Provider record.
pub fn retire_provider_keys(state: &mut State, provider_id: &str, now: u64) {
    let keys: Vec<String> = state
        .authority_key_bindings
        .values()
        .filter(|binding| {
            binding.role == AuthorityKeyRole::ProviderIssuer
                && binding.principal_id == provider_id
                && binding.retired_at.is_none()
        })
        .map(|binding| binding.key_did.clone())
        .collect();
    for key in keys {
        retire_key(state, &key, now);
    }
}

/// Whether a key has a matching, unretired authority-role binding.
pub fn active_key_matches(state: &State, key_did: &str, role: AuthorityKeyRole) -> bool {
    state
        .authority_key_bindings
        .get(key_did)
        .is_some_and(|binding| binding.role == role && binding.retired_at.is_none())
}

/// Register a non-HIA anchor's host reference. An Active HostClaim Host may receive ordinary
/// address/credential anchor references; it may not receive legacy HIA or Service/Participant
/// HostBinding role uses through this helper.
pub fn register_anchor_host_use(
    state: &mut State,
    host_id: &str,
    now: u64,
    trust_keys: &[String],
) -> Result<(), TransitionError> {
    if let Some(claim) = state.host_claims.get(host_id) {
        if claim.state != chain_sdk::did_sdk::host_lifecycle::HostClaimState::Active
            || !active_key_matches(state, host_id, AuthorityKeyRole::Host)
        {
            return Err(TransitionError::conflict(
                "HOST_OPERATION_FORBIDDEN",
                "a Reserved or Retired Profile Host cannot receive another host-use authority",
            ));
        }
        return Ok(());
    }
    register_host_use(state, host_id, now, trust_keys)
}

/// Persist the end of a non-Profile Host-role lifetime once no current host-use authority
/// remains. HostClaim Hosts are governed by their claim transition, not this cleanup.
pub fn finalize_nonprofile_host_role(state: &mut State, host_id: &str, now: u64) -> bool {
    if state.host_claims.contains_key(host_id) {
        return false;
    }
    let Some(binding) = state.authority_key_bindings.get(host_id) else {
        return false;
    };
    if binding.role != AuthorityKeyRole::Host || binding.retired_at.is_some() {
        return false;
    }
    if nonprofile_host_use_current(state, host_id, now) {
        return false;
    }
    retire_key(state, host_id, now)
}

/// Lazy cleanup for Host roles whose final host-use authority expired by time. Persisting the
/// retirement is cleanup only: currentness already ended at the validity boundary.
pub fn sweep_expired_host_roles(state: &mut State, now: u64) {
    let candidates: Vec<String> = state
        .authority_key_bindings
        .values()
        .filter(|binding| {
            binding.role == AuthorityKeyRole::Host
                && binding.retired_at.is_none()
                && !state.host_claims.contains_key(&binding.key_did)
        })
        .map(|binding| binding.key_did.clone())
        .collect();
    for host_id in candidates {
        finalize_nonprofile_host_role(state, &host_id, now);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use chain_sdk::keyvault_core::crypto::encode_did_key;

    fn key(byte: u8) -> String {
        encode_did_key(&[byte; 32])
    }

    #[test]
    fn one_key_can_never_rebind_or_reopen_after_retirement() {
        let mut state = State::default();
        let provider_key = key(0x51);
        bind_key(
            &mut state,
            &provider_key,
            AuthorityKeyRole::ProviderIssuer,
            AuthorityPrincipalKind::Provider,
            "provider-a",
            Some("did:web:provider-a.example.com#issuer"),
            10,
            &[],
        )
        .unwrap();
        let error = bind_key(
            &mut state,
            &provider_key,
            AuthorityKeyRole::Host,
            AuthorityPrincipalKind::Host,
            &provider_key,
            None,
            11,
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, "AUTHORITY_KEY_ALREADY_OWNED");
        assert!(retire_key(&mut state, &provider_key, 12));
        let error = bind_key(
            &mut state,
            &provider_key,
            AuthorityKeyRole::ProviderIssuer,
            AuthorityPrincipalKind::Provider,
            "provider-a",
            Some("did:web:provider-a.example.com#issuer-2"),
            13,
            &[],
        )
        .unwrap_err();
        assert_eq!(error.code, "AUTHORITY_KEY_ALREADY_OWNED");
    }

    #[test]
    fn host_role_with_no_current_use_cannot_be_reopened() {
        let mut state = State::default();
        let host_key = key(0x52);
        bind_key(
            &mut state,
            &host_key,
            AuthorityKeyRole::Host,
            AuthorityPrincipalKind::Host,
            &host_key,
            None,
            10,
            &[],
        )
        .unwrap();
        let error = ensure_new_host_use_allowed(&state, &host_key, 20, &[]).unwrap_err();
        assert_eq!(error.code, "HOST_ROLE_HISTORY_FORBIDDEN");
    }

    #[test]
    fn configured_trust_signer_cannot_become_authority_role() {
        let mut state = State::default();
        let signer = key(0x53);
        let error = bind_key(
            &mut state,
            &signer,
            AuthorityKeyRole::PersonAuthority,
            AuthorityPrincipalKind::Person,
            "person:00000000000000000000000000000001",
            None,
            10,
            &[signer.clone()],
        )
        .unwrap_err();
        assert_eq!(error.code, "AUTHORITY_KEY_ALREADY_OWNED");
    }
}
