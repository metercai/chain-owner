//! Fresh chain-owner currentness reads and fail-closed classification.

use chain_sdk::ChainSdkError;
use chain_sdk::profile_host::ProfileHostClient;
use did_sdk::backup_authorization::BackupAuthorization;
use did_sdk::host_lifecycle::{
    HiaState, HostClaimState, HostCurrentnessBundle, HostLifecycleStatus,
};

use crate::config::ChainOwnerSection;
use crate::error::BackupError;

/// Result of one service-owned fresh currentness observation.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Currentness {
    /// A cryptographically valid currentness bundle for an active HostClaim/HIA/PCS.
    Current(HostCurrentnessBundle),
    /// Signed terminal evidence. Both values come from the verified signed proof; raw HTTP errors
    /// are never terminal evidence.
    Terminal {
        /// Stable reason for internal classification evidence.
        reason: &'static str,
        /// Signed state version.
        state_version: Option<u64>,
        /// Signed audit id.
        audit_id: Option<u64>,
    },
    /// A signed HostLifecycleStatus proves the HostClaim exists but is still Reserved/not active.
    /// This is pending for first binding and terminal for an already-bound collection.
    Reserved {
        /// Signed state version.
        state_version: u64,
        /// Signed audit id.
        audit_id: u64,
    },
    /// No signed claim state was available for a first binding; it may become current later.
    Pending,
    /// Malformed, unsigned, tampered, wrong-signer or internally inconsistent evidence.
    Invalid,
    /// Transport/timeout/5xx/attestation unavailable or raw terminal code without signed evidence.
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

/// Classification of one failed currentness read. The raw HTTP code is only a hint; no failure
/// class below is itself terminal evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrimaryFailure {
    Raw410,
    Unavailable,
    NotFound,
    Invalid,
}

/// Build a nonce from the OS CSPRNG, never from time or authorization material.
pub fn fresh_nonce() -> Result<String, BackupError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| BackupError::internal("service currentness nonce generation failed"))?;
    Ok(hex::encode(bytes))
}

/// Build the pinned Profile Host client with the configured timeout.
pub fn client(section: &ChainOwnerSection) -> Result<Option<ProfileHostClient>, BackupError> {
    let endpoint = section.endpoint.trim();
    if endpoint.is_empty() && section.attestation_signer_dids.is_empty() {
        return Ok(None);
    }
    let transport = section.transport_config().map_err(|_| {
        BackupError::internal("chain_owner strict transport configuration is invalid")
    })?;
    ProfileHostClient::with_pinned_transport(
        endpoint,
        section.attestation_signer_dids.iter().cloned(),
        transport,
    )
    .map(Some)
    .map_err(|_| BackupError::internal("build chain-owner strict transport client"))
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

fn classify_primary(error: &ChainSdkError) -> PrimaryFailure {
    if let Some((410, _)) = rejected_status(error) {
        return PrimaryFailure::Raw410;
    }
    if network_or_unavailable(error) {
        return PrimaryFailure::Unavailable;
    }
    match rejected_status(error) {
        Some((status, _)) if status >= 500 || status == 429 => PrimaryFailure::Unavailable,
        Some((404 | 409, _)) => PrimaryFailure::NotFound,
        _ => PrimaryFailure::Invalid,
    }
}

fn primary_is_unavailable(failure: PrimaryFailure) -> bool {
    matches!(
        failure,
        PrimaryFailure::Raw410 | PrimaryFailure::Unavailable
    )
}

fn lifecycle_error_is_unavailable(error: &ChainSdkError) -> bool {
    network_or_unavailable(error)
        || matches!(
            rejected_status(error),
            Some((status, _)) if status >= 500 || status == 429
        )
}

/// Observe one currentness state with a fresh service-owned nonce.
///
/// The first request uses the did-sdk lifecycle-only HostProof verifier so that a valid signed
/// bundle carrying an independently revoked/expired HIA is not discarded as a verification
/// failure. For an Active HIA that verification is the full currentness policy. Terminal codes
/// and proof/transport failures from that first read are only hints: the service must obtain a
/// fresh signed HostLifecycleStatus (second fresh nonce) before returning terminal evidence.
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
    let first = chain
        .person_host_currentness_lifecycle_only_envelope(person_id, &first_nonce)
        .await;
    let (failure, signed_terminal) = match first {
        Ok(verified) => match verified.payload.host_lifecycle.hia_state {
            Some(HiaState::Active) => return Currentness::Current(verified.payload),
            Some(HiaState::Revoked) => (
                PrimaryFailure::Invalid,
                Some((
                    "hia_revoked",
                    verified.payload.state_version,
                    verified.payload.audit_id,
                )),
            ),
            Some(HiaState::Expired) => (
                PrimaryFailure::Invalid,
                Some((
                    "hia_expired",
                    verified.payload.state_version,
                    verified.payload.audit_id,
                )),
            ),
            // validate_lifecycle rejects retired/absent HIA, so reaching here is malformed.
            Some(HiaState::Retired) | None => (PrimaryFailure::Invalid, None),
        },
        Err(error) => (classify_primary(&error), None),
    };
    if let Some((reason, state_version, audit_id)) = signed_terminal {
        return Currentness::Terminal {
            reason,
            state_version: Some(state_version),
            audit_id: Some(audit_id),
        };
    }
    // A raw 410 or a proof/transport failure is only a hint. Obtain fresh signed Host-only
    // evidence; never persist terminal state from the first failure object itself.
    let lifecycle_nonce = match fresh_nonce() {
        Ok(nonce) => nonce,
        Err(_) => return Currentness::Invalid,
    };
    let lifecycle = chain
        .host_lifecycle_status_envelope(host_id, &lifecycle_nonce)
        .await;
    match lifecycle {
        Ok(verified) => lifecycle_observation(
            &verified.payload,
            host_id,
            host_key_binding_hash,
            hia_id,
            failure,
        ),
        Err(error) => {
            if failure == PrimaryFailure::Raw410
                || primary_is_unavailable(failure)
                || lifecycle_error_is_unavailable(&error)
            {
                return Currentness::Unavailable;
            }
            if rejection_is_not_found(&error) && failure == PrimaryFailure::NotFound {
                Currentness::Pending
            } else {
                Currentness::Invalid
            }
        }
    }
}

fn rejection_is_not_found(error: &ChainSdkError) -> bool {
    matches!(rejected_status(error), Some((404, _)))
}

fn lifecycle_observation(
    lifecycle: &HostLifecycleStatus,
    host_id: &str,
    host_key_binding_hash: &str,
    hia_id: &str,
    primary: PrimaryFailure,
) -> Currentness {
    if lifecycle.host_id != host_id
        || lifecycle.host_key_binding_hash != host_key_binding_hash
        || lifecycle.hia_id != hia_id
    {
        return if primary_is_unavailable(primary) {
            Currentness::Unavailable
        } else {
            Currentness::Invalid
        };
    }
    match lifecycle.host_claim_state {
        HostClaimState::Reserved => {
            if primary == PrimaryFailure::Raw410 {
                // Raw 410 is only a hint and conflicts with signed Reserved evidence. Do not
                // produce a terminal result and do not silently ignore the raw code.
                Currentness::Unavailable
            } else {
                Currentness::Reserved {
                    state_version: lifecycle.state_version,
                    audit_id: lifecycle.audit_id,
                }
            }
        }
        HostClaimState::Retired => Currentness::Terminal {
            reason: "host_claim_retired",
            state_version: Some(lifecycle.state_version),
            audit_id: Some(lifecycle.audit_id),
        },
        HostClaimState::Active => {
            if lifecycle.hia_state != Some(HiaState::Active) {
                Currentness::Terminal {
                    reason: match lifecycle.hia_state {
                        Some(HiaState::Revoked) => "hia_revoked",
                        Some(HiaState::Expired) => "hia_expired",
                        _ => "hia_not_active",
                    },
                    state_version: Some(lifecycle.state_version),
                    audit_id: Some(lifecycle.audit_id),
                }
            } else if primary_is_unavailable(primary) {
                // Currentness could not be proven and the signed lifecycle is still only Host
                // evidence. Retry rather than treating a raw code as terminal.
                Currentness::Unavailable
            } else {
                Currentness::Invalid
            }
        }
    }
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
            true,
            state_version,
            audit_id,
            reason,
        )),
        Currentness::Reserved {
            state_version,
            audit_id,
        } => {
            if existing_collection {
                Err(GateFailure::new(
                    BackupError::new(
                        axum::http::StatusCode::GONE,
                        "collection_archived",
                        "collection is historical/archived for writes",
                    ),
                    true,
                    Some(state_version),
                    Some(audit_id),
                    "host_claim_reserved",
                ))
            } else {
                Err(GateFailure::new(
                    BackupError::new(
                        axum::http::StatusCode::CONFLICT,
                        "host_not_current",
                        "Host is Reserved and may become current later",
                    ),
                    false,
                    Some(state_version),
                    Some(audit_id),
                    "host_claim_reserved",
                ))
            }
        }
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
                "chain-owner currentness is unavailable or lacks signed terminal evidence",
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

/// Host-only classification evidence for the background/startup sweeper. It never reads a PCS or
/// currentness bundle and is only used to mark already-bound collections historical.
#[derive(Debug)]
pub enum HostLifecycleObservation {
    /// Signed lifecycle is still active.
    Active,
    /// Signed lifecycle proves a non-active claim or non-active/missing HIA.
    Terminal {
        /// Signed state version.
        state_version: u64,
        /// Signed audit id.
        audit_id: u64,
        /// Stable classification reason.
        reason: &'static str,
    },
    /// No usable signed lifecycle was obtained; state must not change.
    UnavailableOrInvalid,
}

/// Read and verify a fresh Host-only signed lifecycle with no Person/PCS read.
pub async fn observe_host_lifecycle(
    chain: Option<&ProfileHostClient>,
    host_id: &str,
) -> HostLifecycleObservation {
    let Some(chain) = chain else {
        return HostLifecycleObservation::UnavailableOrInvalid;
    };
    let Ok(nonce) = fresh_nonce() else {
        return HostLifecycleObservation::UnavailableOrInvalid;
    };
    match chain.host_lifecycle_status_envelope(host_id, &nonce).await {
        Ok(verified) => {
            let lifecycle = verified.payload;
            if lifecycle.host_claim_state == HostClaimState::Active
                && lifecycle.hia_state == Some(HiaState::Active)
            {
                HostLifecycleObservation::Active
            } else {
                HostLifecycleObservation::Terminal {
                    state_version: lifecycle.state_version,
                    audit_id: lifecycle.audit_id,
                    reason: if lifecycle.host_claim_state != HostClaimState::Active {
                        "host_claim_not_active"
                    } else {
                        "hia_not_active"
                    },
                }
            }
        }
        Err(_) => HostLifecycleObservation::UnavailableOrInvalid,
    }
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
