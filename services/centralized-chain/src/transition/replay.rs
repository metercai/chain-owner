//! Deterministic replay-ledger transitions.
//!
//! The consumed request-nonce, governance-proof and service-binding-id ledgers are
//! part of canonical `State`. Their expiry is computed from the block time supplied
//! by the adapter (never from a wall clock), so replay protection is covered by the
//! state hash and by snapshots.

use super::TransitionError;
use crate::state::State;

/// Request nonces must outlive the ±300 s request acceptance window.
pub const REQUEST_NONCE_RETENTION_SECS: u64 = 600;
/// Governance proof fingerprints must outlive the ±300 s proof acceptance window.
pub const GOVERNANCE_PROOF_RETENTION_SECS: u64 = 600;

/// Request-envelope identity captured by the adapter during authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestNonce {
    /// `x-chain-signer` header value.
    pub signer: String,
    /// `x-chain-nonce` header value.
    pub nonce: String,
    /// `x-chain-timestamp` header value.
    pub timestamp: u64,
}

/// Whether `request` is still recorded as consumed at `block_time`.
#[must_use]
pub fn request_nonce_consumed(state: &State, block_time: u64, request: &RequestNonce) -> bool {
    state
        .consumed_request_nonces
        .get(&request.signer)
        .and_then(|nonces| nonces.get(&request.nonce))
        .is_some_and(|expires_at| *expires_at >= block_time)
}

/// Reject a request nonce already consumed by an earlier successful commit.
pub fn ensure_request_nonce_available(
    state: &State,
    block_time: u64,
    request: &RequestNonce,
) -> Result<(), TransitionError> {
    if request_nonce_consumed(state, block_time, request) {
        return Err(TransitionError::conflict(
            "REQUEST_REPLAY",
            "request nonce was already consumed",
        ));
    }
    Ok(())
}

/// Remove replay-ledger entries whose expiry is before `block_time`.
pub fn prune_expired_replay_ledgers(state: &mut State, block_time: u64) {
    for nonces in state.consumed_request_nonces.values_mut() {
        nonces.retain(|_, expires_at| *expires_at >= block_time);
    }
    state
        .consumed_request_nonces
        .retain(|_, nonces| !nonces.is_empty());
    state
        .consumed_governance_proofs
        .retain(|_, expires_at| *expires_at >= block_time);
}

/// Consume all replay identifiers for one successful state mutation.
///
/// Cleanup, replay checks and inserts all use the same `block_time` taken from the
/// request's [`TransitionContext`](super::TransitionContext).
pub fn consume_replay_ledgers(
    state: &mut State,
    block_time: u64,
    request_nonce: Option<&RequestNonce>,
    consumed_proof: Option<&str>,
    consumed_binding_id: Option<&str>,
) -> Result<(), TransitionError> {
    prune_expired_replay_ledgers(state, block_time);
    if let Some(request) = request_nonce {
        ensure_request_nonce_available(state, block_time, request)?;
    }
    if let Some(proof_hash) = consumed_proof
        && state.consumed_governance_proofs.contains_key(proof_hash)
    {
        return Err(TransitionError::unprocessable(
            "PROOF_REPLAY",
            "governance proof was already consumed",
        ));
    }
    if let Some(binding_id) = consumed_binding_id
        && state.consumed_service_binding_ids.contains_key(binding_id)
    {
        return Err(TransitionError::conflict(
            "BINDING_ID_REPLAY",
            "service binding credential was already consumed",
        ));
    }
    if let Some(request) = request_nonce {
        state
            .consumed_request_nonces
            .entry(request.signer.clone())
            .or_default()
            .insert(
                request.nonce.clone(),
                request
                    .timestamp
                    .saturating_add(REQUEST_NONCE_RETENTION_SECS),
            );
    }
    if let Some(proof_hash) = consumed_proof {
        state.consumed_governance_proofs.insert(
            proof_hash.to_string(),
            block_time.saturating_add(GOVERNANCE_PROOF_RETENTION_SECS),
        );
    }
    if let Some(binding_id) = consumed_binding_id {
        state
            .consumed_service_binding_ids
            .insert(binding_id.to_string(), block_time);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::transition::TransitionContext;

    fn context(block_time: u64) -> TransitionContext {
        TransitionContext {
            block_time,
            root_controller: "root".into(),
            host_bindings_enabled: false,
            issuer_policy: super::super::IssuerPolicy::default(),
            trusted_signer_dids: Vec::new(),
        }
    }

    fn request() -> RequestNonce {
        RequestNonce {
            signer: "chain-account:test".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            timestamp: 1_000,
        }
    }

    #[test]
    fn replay_ledgers_use_block_time_for_consumption_and_expiry() {
        let mut state = State::default();
        let request = request();
        let context = context(1_000);
        consume_replay_ledgers(
            &mut state,
            context.block_time,
            Some(&request),
            Some("sha256:proof"),
            Some("binding-1"),
        )
        .unwrap();
        assert!(request_nonce_consumed(&state, context.block_time, &request));
        assert!(
            state
                .consumed_governance_proofs
                .contains_key("sha256:proof")
        );
        assert!(state.consumed_service_binding_ids.contains_key("binding-1"));

        let replay =
            consume_replay_ledgers(&mut state, context.block_time, Some(&request), None, None)
                .unwrap_err();
        assert_eq!(replay.code, "REQUEST_REPLAY");
        let replay = consume_replay_ledgers(
            &mut state,
            context.block_time,
            None,
            Some("sha256:proof"),
            None,
        )
        .unwrap_err();
        assert_eq!(replay.code, "PROOF_REPLAY");
        let replay = consume_replay_ledgers(
            &mut state,
            context.block_time,
            None,
            None,
            Some("binding-1"),
        )
        .unwrap_err();
        assert_eq!(replay.code, "BINDING_ID_REPLAY");

        // Expiry is driven exclusively by block_time.
        let after_expiry = context.block_time + REQUEST_NONCE_RETENTION_SECS + 1;
        assert!(!request_nonce_consumed(&state, after_expiry, &request));
        consume_replay_ledgers(
            &mut state,
            after_expiry,
            Some(&request),
            Some("sha256:proof"),
            None,
        )
        .unwrap();
        assert!(state.consumed_service_binding_ids.contains_key("binding-1"));
        assert_eq!(
            state.consumed_request_nonces[&request.signer][&request.nonce],
            request.timestamp + REQUEST_NONCE_RETENTION_SECS
        );
    }
}
