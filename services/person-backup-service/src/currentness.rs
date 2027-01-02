//! Fresh chain-owner currentness reads and fail-closed classification.

use std::time::Duration;

use chain_sdk::ChainSdkError;
use chain_sdk::profile_host::ProfileHostClient;
use did_sdk::backup_authorization::BackupAuthorization;
use did_sdk::host_lifecycle::{
    HiaState, HostClaimState, HostCurrentnessBundle, HostLifecycleStatus,
};

use crate::error::BackupError;

/// Result of one service-owned fresh currentness observation.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Currentness {
    /// Strict HostProof bundle verified for a current active HostClaim/HIA v3/PCS.
    Current(HostCurrentnessBundle),
    /// Positive terminal evidence. `state_version`/`audit_id` may be absent for a direct
    /// chain-owner 410 code.
    Terminal {
        /// Stable reason for internal classification evidence.
        reason: &'static str,
        /// Signed state version when a signed lifecycle/envelope supplied the evidence.
        state_version: Option<u64>,
        /// Signed audit id when available.
        audit_id: Option<u64>,
    },
    /// Unknown HostClaim/current PCS, Reserved or not-yet-current Host. Binding creation maps
    /// this to `409 host_not_current`; an existing collection fails closed.
    Pending,
    /// Malformed, unsigned, tampered, wrong-signer or internally inconsistent evidence.
    Invalid,
    /// Transport/timeout/5xx/attestation unavailable.
    Unavailable,
    /// No configured currentness endpoint/root set.
    RootsUnavailable,
}

/// A fresh gate failure with the stable HTTP error to return.
pub struct GateFailure {
    /// Stable error.
    pub error: BackupError,
    /// Whether this is positive terminal evidence for an existing collection.
    pub terminal: bool,
    /// Signed evidence version if available.
    pub state_version: Option<u64>,
    /// Signed evidence audit id if available.
    pub audit_id: Option<u64>,
    /// Reason for historical classification.
    pub reason: &'static str,
}

impl GateFailure {
    fn new(
        error: BackupError,
        terminal: bool,
        state_version: Option<u64>,
        audit_id: Option<u64>,
        reason: &'static str,
    ) -> Self {
        Self {
            error,
            terminal,
            state_version,
            audit_id,
            reason,
        }
    }
}

/// Build a nonce from the OS CSPRNG, never from time or authorization material.
pub fn fresh_nonce() -> Result<String, BackupError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| BackupError::internal("service currentness nonce generation failed"))?;
    Ok(hex::encode(bytes))
}

/// Build the pinned Profile Host client with the configured timeout.
pub fn client(
    endpoint: &str,
    roots: &[String],
    timeout_ms: u64,
) -> Result<Option<ProfileHostClient>, BackupError> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() && roots.is_empty() {
        return Ok(None);
    }
    ProfileHostClient::with_trust_roots_and_timeout(
        endpoint,
        roots.iter().cloned(),
        Duration::from_millis(timeout_ms),
    )
    .map(Some)
    .map_err(|error| BackupError::internal(format!("build chain-owner client: {error}")))
}

fn network_or_unavailable(error: &ChainSdkError) -> bool {
    matches!(
        error,
        ChainSdkError::NetworkError(_)
            | ChainSdkError::ChainUnavailable(_)
            | ChainSdkError::ConfigError(_)
    )
}

fn rejected_status(error: &ChainSdkError) -> Option<(u16, &str)> {
    match error {
        ChainSdkError::ProfileHostRejected { status, code, .. } => Some((*status, code.as_str())),
        _ => None,
    }
}

/// Observe one currentness state with a fresh service-owned nonce. The first call is strict;
/// terminal/lifecycle fallback uses a second fresh nonce and never authorizes currentness.
pub async fn observe(
    chain: Option<&ProfileHostClient>,
    person_id: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    hia_id: &str,
) -> Currentness {
    let Some(chain) = chain else {
        return Currentness::RootsUnavailable;
    };
    let first_nonce = match fresh_nonce() {
        Ok(nonce) => nonce,
        Err(_) => return Currentness::Invalid,
    };
    let current = chain
        .person_host_currentness_envelope(person_id, &first_nonce)
        .await;

    let fallback = match current {
        Ok(verified) => return Currentness::Current(verified.payload),
        Err(error) => {
            if let Some((410, code)) = rejected_status(&error) {
                match code {
                    "PERSON_TOMBSTONED" => {
                        return Currentness::Terminal {
                            reason: "person_tombstoned",
                            state_version: None,
                            audit_id: None,
                        };
                    }
                    "HOST_CLAIM_RETIRED" => {
                        return Currentness::Terminal {
                            reason: "host_claim_retired",
                            state_version: None,
                            audit_id: None,
                        };
                    }
                    _ => {}
                }
            }
            if network_or_unavailable(&error) {
                return match error {
                    ChainSdkError::ConfigError(_) => Currentness::RootsUnavailable,
                    _ => Currentness::Unavailable,
                };
            }
            if matches!(
                rejected_status(&error),
                Some((status, _)) if status >= 500 || status == 429
            ) {
                return Currentness::Unavailable;
            }
            // Valid signed bundles with independently revoked/expired HIA, retired/missing HIA or
            // retired HostClaim are rejected by strict did-sdk verification. Resolve those with a
            // fresh Host-only signed lifecycle read rather than collapsing them to 502.
            true
        }
    };
    if !fallback {
        return Currentness::Invalid;
    }
    let lifecycle_nonce = match fresh_nonce() {
        Ok(nonce) => nonce,
        Err(_) => return Currentness::Invalid,
    };
    let lifecycle = chain
        .host_lifecycle_status_envelope(host_id, &lifecycle_nonce)
        .await;
    match lifecycle {
        Ok(verified) => {
            lifecycle_observation(&verified.payload, host_id, host_key_binding_hash, hia_id)
        }
        Err(error) => match rejected_status(&error) {
            Some((404, _)) => Currentness::Pending,
            Some((410, _)) => Currentness::Terminal {
                reason: "host_retired",
                state_version: None,
                audit_id: None,
            },
            Some((503, code))
                if code == "ATTESTATION_UNAVAILABLE" || code == "CURRENTNESS_UNAVAILABLE" =>
            {
                Currentness::Unavailable
            }
            Some((status, _)) if status >= 500 || status == 429 => Currentness::Unavailable,
            _ if network_or_unavailable(&error) => Currentness::Unavailable,
            _ => Currentness::Invalid,
        },
    }
}

fn lifecycle_observation(
    lifecycle: &HostLifecycleStatus,
    host_id: &str,
    host_key_binding_hash: &str,
    hia_id: &str,
) -> Currentness {
    if lifecycle.host_id != host_id
        || lifecycle.host_key_binding_hash != host_key_binding_hash
        || lifecycle.hia_id != hia_id
    {
        return Currentness::Invalid;
    }
    if lifecycle.host_claim_state != HostClaimState::Active
        || lifecycle.hia_state != Some(HiaState::Active)
    {
        return Currentness::Terminal {
            reason: if lifecycle.host_claim_state != HostClaimState::Active {
                "host_claim_not_active"
            } else {
                "hia_not_active"
            },
            state_version: Some(lifecycle.state_version),
            audit_id: Some(lifecycle.audit_id),
        };
    }
    Currentness::Invalid
}

/// Map an observation that should predicate currentness for an existing or new collection.
pub fn current_gate(
    observation: Currentness,
    existing_collection: bool,
) -> Result<HostCurrentnessBundle, GateFailure> {
    match observation {
        Currentness::Current(bundle) => Ok(bundle),
        Currentness::Terminal {
            reason,
            state_version,
            audit_id,
        } => Err(GateFailure::new(
            BackupError::new(
                axum::http::StatusCode::GONE,
                if existing_collection {
                    "collection_archived"
                } else if reason == "person_tombstoned" {
                    "person_tombstoned"
                } else {
                    "host_historical"
                },
                if existing_collection {
                    "collection is historical/archived for writes"
                } else {
                    "Host or Person generation is terminal"
                },
            ),
            existing_collection,
            state_version,
            audit_id,
            reason,
        )),
        Currentness::Pending => Err(GateFailure::new(
            if existing_collection {
                BackupError::new(
                    axum::http::StatusCode::BAD_GATEWAY,
                    "chain_owner_verification_failed",
                    "current PCS/HostClaim is missing for the existing collection",
                )
            } else {
                BackupError::new(
                    axum::http::StatusCode::CONFLICT,
                    "host_not_current",
                    "Host is not yet current or has no active HostClaim/PCS",
                )
            },
            false,
            None,
            None,
            "not_current",
        )),
        Currentness::Invalid => Err(GateFailure::new(
            BackupError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "chain_owner_verification_failed",
                "chain-owner currentness proof failed verification",
            ),
            false,
            None,
            None,
            "verification_failed",
        )),
        Currentness::Unavailable => Err(GateFailure::new(
            BackupError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "chain_owner_unavailable",
                "chain-owner currentness is unavailable",
            ),
            false,
            None,
            None,
            "unavailable",
        )),
        Currentness::RootsUnavailable => Err(GateFailure::new(
            BackupError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "chain_owner_attestation_roots_unavailable",
                "chain-owner attestation trust configuration is unavailable",
            ),
            false,
            None,
            None,
            "roots_unavailable",
        )),
    }
}

/// Compare a verified bundle's current authority fields with a binding/request authorization.
pub fn compare_binding(
    authorization: &BackupAuthorization,
    bundle: &HostCurrentnessBundle,
) -> Result<(), &'static str> {
    let pcs = &bundle.person_control_state;
    if authorization.person_id.as_ref().map(|id| id.as_str()) != Some(bundle.person_id.as_str()) {
        return Err("person_id");
    }
    if authorization.host_id.as_deref() != Some(pcs.active_host.host_id.as_str())
        || authorization.host_key_binding_hash.as_deref()
            != Some(pcs.active_host.host_key_binding_hash.as_str())
        || authorization.hia_id.as_deref() != Some(pcs.active_host.hia_id.as_str())
        || authorization.person_authority.as_deref()
            != Some(pcs.active_host.person_authority.as_str())
        || authorization.recovery_authority.as_deref() != Some(pcs.recovery_authority.as_str())
    {
        return Err("host_binding");
    }
    if authorization.pcs_epoch != Some(pcs.epoch) {
        return Err("pcs_epoch");
    }
    if authorization.pcs_state_digest.as_deref() != Some(pcs.state_digest.as_str()) {
        return Err("pcs_state_digest");
    }
    if bundle.host_lifecycle.hia_state != Some(HiaState::Active)
        || bundle.host_lifecycle.host_claim_state != HostClaimState::Active
    {
        return Err("host_binding");
    }
    Ok(())
}

/// Exact PCS active collection/head relation to the service's latest accepted L/D.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadGate {
    /// L=0 and PCS names another/no collection: first empty catalog may be written.
    FirstAllowed,
    /// PCS names this collection at exactly L/D.
    Exact,
    /// Same generation; PCS names another/no collection and L>0.
    NotCurrent,
    /// PCS names this collection below L.
    NotAnchored,
    /// PCS names this collection above L or same revision with another digest.
    Mismatch,
}

/// Evaluate the frozen exact-head rule without ever lowering the local L/D high-water.
#[must_use]
pub fn head_gate(
    bundle: &HostCurrentnessBundle,
    backup_set_id: &str,
    latest_revision: u64,
    latest_digest: Option<&str>,
) -> HeadGate {
    let pcs = &bundle.person_control_state;
    if pcs.active_backup_set_id.as_deref() == Some(backup_set_id) {
        let Some(head) = pcs.backup_head.as_ref() else {
            return HeadGate::Mismatch;
        };
        if latest_revision == 0 || head.revision > latest_revision {
            return HeadGate::Mismatch;
        }
        if head.revision < latest_revision {
            return HeadGate::NotAnchored;
        }
        if latest_digest == Some(head.digest.as_str()) {
            HeadGate::Exact
        } else {
            HeadGate::Mismatch
        }
    } else if latest_revision == 0 {
        HeadGate::FirstAllowed
    } else {
        HeadGate::NotCurrent
    }
}

/// Error/state mapping for a head gate that does not authorize the current write.
pub fn head_failure(gate: HeadGate) -> Option<(BackupError, &'static str)> {
    match gate {
        HeadGate::FirstAllowed | HeadGate::Exact => None,
        HeadGate::NotCurrent => Some((
            BackupError::new(
                axum::http::StatusCode::CONFLICT,
                "collection_not_current",
                "PCS does not name this collection as the active collection",
            ),
            "inactive",
        )),
        HeadGate::NotAnchored => Some((
            BackupError::new(
                axum::http::StatusCode::CONFLICT,
                "backup_head_not_anchored",
                "PCS backup head is below the service's latest accepted catalog",
            ),
            "inactive",
        )),
        HeadGate::Mismatch => Some((
            BackupError::new(
                axum::http::StatusCode::CONFLICT,
                "backup_head_mismatch",
                "PCS backup head does not exactly match the latest accepted catalog",
            ),
            "inactive",
        )),
    }
}

/// The service's observed state-version/audit fence. A lower version is a regression; an equal
/// version with a different audit id is internally inconsistent proof evidence.
pub fn enforce_fence(
    stored_version: u64,
    stored_audit: u64,
    observed_version: u64,
    observed_audit: u64,
) -> Result<(), BackupError> {
    if observed_version < stored_version {
        return Err(BackupError::new(
            axum::http::StatusCode::CONFLICT,
            "state_version_regression",
            "later currentness read has a lower state_version than the stored fence",
        ));
    }
    if observed_version == stored_version && stored_version != 0 && observed_audit != stored_audit {
        return Err(BackupError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "chain_owner_verification_failed",
            "equal state_version has a different audit_id than the stored fence",
        ));
    }
    Ok(())
}
