//! Host-embeddable governance engine.
//!
//! The centralized service and a future chain-owner node implement
//! [`GovernanceState`] (SQLite / pallet adapter); this engine owns the shared
//! validation rules and proof checks. It performs no I/O, no key access and no
//! audit; the host wraps each operation in its own transaction/audit.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AnchorRecord, AnchorType, AssertionPurpose, BusinessType, ChainRole, ParticipantRecord,
};

use crate::config::IssuerPolicy;
use crate::error::ChainOwnerError;
use crate::governance::{
    build_delegated_anchor_record, build_participant_record, delegated_anchor_payload_hash,
    prepare_registration as build_challenge, validate_delegated_anchor,
};
use crate::proof::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, verify_controller_did_proof, verify_delegation_authorization,
    verify_operator_rotation_proof, verify_registration_proof,
};
use crate::types::{OwnerIdentity, RegistrationChallenge, RegistrationFields};

/// State adapter supplied by the host.
#[async_trait]
pub trait GovernanceState: Send + Sync {
    /// Next monotonic participant id.
    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError>;
    /// Participant by id.
    async fn participant(&self, id: u32) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    /// Participant by operator.
    async fn participant_by_operator(
        &self,
        operator: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    /// Participant by controller DID.
    async fn participant_by_did(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainOwnerError>;
    /// Insert a new participant and its indexes.
    async fn insert_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError>;
    /// Update an existing participant and its indexes.
    async fn update_participant(&self, record: ParticipantRecord) -> Result<(), ChainOwnerError>;
    /// Register an anchor type.
    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError>;
    /// Insert an anchor; returns the host-assigned anchor id.
    async fn insert_anchor(&self, record: AnchorRecord) -> Result<String, ChainOwnerError>;
}

/// Embedded governance engine.
pub struct EmbeddedChainOwner<S: GovernanceState> {
    state: Arc<S>,
    owner: OwnerIdentity,
    policy: IssuerPolicy,
}

impl<S: GovernanceState> EmbeddedChainOwner<S> {
    /// Create an engine for a host state.
    pub fn new(state: Arc<S>, owner: OwnerIdentity, policy: IssuerPolicy) -> Self {
        Self {
            state,
            owner,
            policy,
        }
    }

    /// Owner identity.
    pub fn owner(&self) -> &OwnerIdentity {
        &self.owner
    }

    /// Next participant id.
    pub async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        self.state.next_participant_id().await
    }

    /// Build a registration challenge.
    pub async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError> {
        let participant_id = self.state.next_participant_id().await?;
        let fields = RegistrationFields {
            participant_id,
            controller_did: controller_did.to_string(),
            operator: operator.to_string(),
            chain_role,
            business_types,
            authorized_domains,
        };
        build_challenge(&fields, now_unix(), DEFAULT_MAX_CLOCK_SKEW_SECS)
    }

    /// Verify and register a participant.
    pub async fn register_participant(
        &self,
        fields: RegistrationFields,
        proof: &[u8],
    ) -> Result<u32, ChainOwnerError> {
        let expected = self.state.next_participant_id().await?;
        if fields.participant_id != expected {
            return Err(ChainOwnerError::ParticipantIdMismatch {
                expected,
                actual: fields.participant_id,
            });
        }
        verify_registration_proof(proof, &fields, now_unix(), DEFAULT_MAX_CLOCK_SKEW_SECS)?;
        if self
            .state
            .participant_by_did(&fields.controller_did)
            .await?
            .is_some()
        {
            return Err(ChainOwnerError::ParticipantAlreadyExists(
                fields.controller_did.clone(),
                fields.operator.clone(),
            ));
        }
        if self
            .state
            .participant_by_operator(&fields.operator)
            .await?
            .is_some()
        {
            return Err(ChainOwnerError::ParticipantAlreadyExists(
                fields.controller_did.clone(),
                fields.operator.clone(),
            ));
        }
        let record = build_participant_record(&fields)?;
        self.state.insert_participant(record).await?;
        Ok(expected)
    }

    /// Deactivate a participant.
    pub async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError> {
        if participant_id == self.owner.participant_id {
            return Err(ChainOwnerError::InvalidArgument(
                "cannot deactivate the root chain owner".into(),
            ));
        }
        let mut record =
            self.state
                .participant(participant_id)
                .await?
                .ok_or(ChainOwnerError::ChainSdk(
                    chain_sdk::ChainSdkError::ParticipantNotFound(participant_id),
                ))?;
        record.active = false;
        self.state.update_participant(record).await
    }

    /// Register an anchor type.
    pub async fn register_anchor_type(
        &self,
        anchor_type: AnchorType,
    ) -> Result<(), ChainOwnerError> {
        self.state.register_anchor_type(anchor_type).await
    }

    /// Replace a participant's authorized-domain list (root only).
    pub async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError> {
        let mut record =
            self.state
                .participant(participant_id)
                .await?
                .ok_or(ChainOwnerError::ChainSdk(
                    chain_sdk::ChainSdkError::ParticipantNotFound(participant_id),
                ))?;
        record.authorized_domains = domains;
        self.state.update_participant(record).await
    }

    /// Rotate an operator using a new-operator proof.
    pub async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        proof: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let proof = verify_operator_rotation_proof(
            proof,
            participant_id,
            now_unix(),
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        if proof.new_operator.as_deref() != Some(new_operator) {
            return Err(ChainOwnerError::InvalidOperatorSignature(
                "proof new_operator mismatch".into(),
            ));
        }
        if let Some(existing) = self.state.participant_by_operator(new_operator).await? {
            if existing.participant_id != participant_id {
                return Err(ChainOwnerError::ParticipantAlreadyExists(
                    existing.controller_did,
                    new_operator.to_string(),
                ));
            }
        }
        let mut record =
            self.state
                .participant(participant_id)
                .await?
                .ok_or(ChainOwnerError::ChainSdk(
                    chain_sdk::ChainSdkError::ParticipantNotFound(participant_id),
                ))?;
        record.operator = new_operator.to_string();
        self.state.update_participant(record).await
    }

    /// Emergency controller DID rotation.
    pub async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        proof: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let proof = verify_controller_did_proof(
            proof,
            participant_id,
            now_unix(),
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        if proof.new_controller_did.as_deref() != Some(new_controller_did) {
            return Err(ChainOwnerError::InvalidDidSignature(
                "proof new_controller_did mismatch".into(),
            ));
        }
        if let Some(existing) = self.state.participant_by_did(new_controller_did).await? {
            if existing.participant_id != participant_id {
                return Err(ChainOwnerError::ParticipantAlreadyExists(
                    new_controller_did.to_string(),
                    existing.operator,
                ));
            }
        }
        let mut record =
            self.state
                .participant(participant_id)
                .await?
                .ok_or(ChainOwnerError::ChainSdk(
                    chain_sdk::ChainSdkError::ParticipantNotFound(participant_id),
                ))?;
        record.controller_did = new_controller_did.to_string();
        self.state.update_participant(record).await
    }

    /// Verify and submit a delegated anchor.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError> {
        let now = now_unix();
        verify_delegation_authorization(
            authorization_signature,
            issuer_did,
            vc_hash,
            &self.owner.controller_did,
            &self.owner.operator,
            now,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        validate_delegated_anchor(issuer_did, subject_did, vc_type, vc_hash, valid_until, now)?;
        if !self.policy.allows(issuer_did, vc_type) {
            return Err(ChainOwnerError::IssuerNotAuthorizedForVcType(
                vc_type.to_string(),
            ));
        }
        let payload_hash =
            delegated_anchor_payload_hash(issuer_did, subject_did, vc_type, vc_hash)?;
        let record = build_delegated_anchor_record(
            String::new(),
            self.owner.participant_id,
            issuer_did,
            payload_hash,
            valid_until,
            now,
            &self.owner.controller_did,
        );
        self.state.insert_anchor(record).await
    }

    /// Chain-owner `did:web` assertions are signed by the host key manager.
    pub async fn sign_owner_assertion(
        &self,
        _payload: &[u8],
        _purpose: AssertionPurpose,
    ) -> Result<chain_sdk::Ed25519Signature, ChainOwnerError> {
        Err(ChainOwnerError::Unsupported(
            "host must sign owner assertions with its KeyVault".into(),
        ))
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
