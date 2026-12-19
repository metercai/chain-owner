//! Host-embeddable governance engine.
//!
//! [`GovernanceRules`] is the low-level rule engine: by default it performs no
//! I/O, key access or audit, and does **not** authenticate callers. A host may
//! inject a [`ControllerDidResolver`] for did:web controller proof binding; with
//! no resolver, did:web registration/rotation fails closed. Hosts that need the
//! default safe API use [`AuthorizedEmbedded`], which requires a
//! [`GovernanceActorProvider`] and verifies an active `ChainOwner` root before
//! every governed write.
//!
//! The centralized service and a future chain-owner node implement
//! [`GovernanceState`] (SQLite / pallet adapter); the host owns transactions,
//! audit and caller authentication.

use std::sync::Arc;

use async_trait::async_trait;
use chain_sdk::{
    AnchorRecord, AnchorType, AssertionPurpose, BusinessType, ChainRole, ParticipantRecord,
};

use crate::config::IssuerPolicy;
use crate::did_web::{ControllerDidResolver, verify_controller_signer_binding};
use crate::error::ChainOwnerError;
use crate::governance::{
    authorize_root, build_delegated_anchor_record, build_participant_record,
    delegated_anchor_payload_hash, prepare_registration as build_challenge,
    validate_delegated_anchor,
};
use crate::proof::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, proof_fingerprint, verify_controller_did_proof,
    verify_delegation_authorization, verify_operator_rotation_proof, verify_registration_proof,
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
    /// Consume a governance proof fingerprint (`sha256:<hex>`).
    ///
    /// A duplicate must return [`ChainOwnerError::ProofReplay`]. The host must
    /// make consumption durable and atomic with the corresponding state mutation
    /// (for example in one SQLite transaction). The engine calls this after
    /// proof/authorization checks and before applying the mutation.
    async fn consume_proof(&self, proof_hash: &str) -> Result<(), ChainOwnerError>;
}

/// Low-level governance rules over a host-supplied state adapter.
///
/// Callers must perform authentication/authorization before invoking write
/// methods; prefer [`AuthorizedEmbedded`] for the safe embedded API.
pub struct GovernanceRules<S: GovernanceState> {
    state: Arc<S>,
    owner: OwnerIdentity,
    policy: IssuerPolicy,
    controller_resolver: Option<Arc<dyn ControllerDidResolver>>,
}

impl<S: GovernanceState> GovernanceRules<S> {
    /// Create a rules engine for a host state.
    pub fn new(state: Arc<S>, owner: OwnerIdentity, policy: IssuerPolicy) -> Self {
        Self {
            state,
            owner,
            policy,
            controller_resolver: None,
        }
    }

    /// Inject the did:web controller resolver used for proof signer binding.
    ///
    /// A did:web controller proof fails closed unless a resolver is supplied.
    #[must_use]
    pub fn with_controller_resolver(mut self, resolver: Arc<dyn ControllerDidResolver>) -> Self {
        self.controller_resolver = Some(resolver);
        self
    }

    async fn verify_controller_binding(
        &self,
        controller_did: &str,
        signer_did: Option<&str>,
    ) -> Result<(), ChainOwnerError> {
        verify_controller_signer_binding(
            self.controller_resolver.as_deref(),
            controller_did,
            signer_did,
        )
        .await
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
        let governance_proof =
            verify_registration_proof(proof, &fields, now_unix(), DEFAULT_MAX_CLOCK_SKEW_SECS)?;
        self.verify_controller_binding(
            &fields.controller_did,
            governance_proof.signer_did.as_deref(),
        )
        .await?;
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
        self.state.consume_proof(&proof_fingerprint(proof)).await?;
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
        let proof_bytes = proof;
        let proof = verify_operator_rotation_proof(
            proof_bytes,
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
        self.state
            .consume_proof(&proof_fingerprint(proof_bytes))
            .await?;
        self.state.update_participant(record).await
    }

    /// Emergency controller DID rotation.
    pub async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        proof: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let proof_bytes = proof;
        let proof = verify_controller_did_proof(
            proof_bytes,
            participant_id,
            now_unix(),
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        if proof.new_controller_did.as_deref() != Some(new_controller_did) {
            return Err(ChainOwnerError::InvalidDidSignature(
                "proof new_controller_did mismatch".into(),
            ));
        }
        self.verify_controller_binding(new_controller_did, proof.signer_did.as_deref())
            .await?;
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
        self.state
            .consume_proof(&proof_fingerprint(proof_bytes))
            .await?;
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
        self.state
            .consume_proof(&proof_fingerprint(authorization_signature))
            .await?;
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

/// Authenticated actor identity presented by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernanceActor {
    /// Participant id derived from the host's authenticated caller.
    pub participant_id: u32,
}

/// Host-side provider for the currently authenticated governance actor.
#[async_trait]
pub trait GovernanceActorProvider: Send + Sync {
    /// Return the actor authenticated for the current operation.
    async fn actor(&self) -> Result<GovernanceActor, ChainOwnerError>;
}

/// Embedded governance API with default root authorization.
///
/// Every governed write obtains the current actor from the provider and checks
/// it against the host state as an active `ChainOwner` using the configured
/// root operator. The host must implement the provider from its authenticated
/// transport context; self-reported caller data must not be trusted.
pub struct AuthorizedEmbedded<S: GovernanceState> {
    rules: GovernanceRules<S>,
    actor_provider: Arc<dyn GovernanceActorProvider>,
}

impl<S: GovernanceState> AuthorizedEmbedded<S> {
    /// Create an authorized embedded API.
    pub fn new(
        state: Arc<S>,
        owner: OwnerIdentity,
        policy: IssuerPolicy,
        actor_provider: Arc<dyn GovernanceActorProvider>,
    ) -> Self {
        Self {
            rules: GovernanceRules::new(state, owner, policy),
            actor_provider,
        }
    }

    /// Inject the did:web controller resolver used for proof signer binding.
    #[must_use]
    pub fn with_controller_resolver(mut self, resolver: Arc<dyn ControllerDidResolver>) -> Self {
        self.rules = self.rules.with_controller_resolver(resolver);
        self
    }

    /// Owner identity.
    pub fn owner(&self) -> &OwnerIdentity {
        self.rules.owner()
    }

    async fn require_root(&self) -> Result<(), ChainOwnerError> {
        let actor = self.actor_provider.actor().await?;
        let record = self
            .rules
            .state
            .participant(actor.participant_id)
            .await?
            .ok_or(ChainOwnerError::ChainSdk(
                chain_sdk::ChainSdkError::ParticipantNotFound(actor.participant_id),
            ))?;
        authorize_root(&record, &self.rules.owner.operator)
    }

    /// Next participant id.
    pub async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        self.rules.next_participant_id().await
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
        self.rules
            .prepare_registration(
                controller_did,
                operator,
                chain_role,
                business_types,
                authorized_domains,
            )
            .await
    }

    /// Verify and register a participant (root only).
    pub async fn register_participant(
        &self,
        fields: RegistrationFields,
        proof: &[u8],
    ) -> Result<u32, ChainOwnerError> {
        self.require_root().await?;
        self.rules.register_participant(fields, proof).await
    }

    /// Deactivate a participant (root only).
    pub async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError> {
        self.require_root().await?;
        self.rules.deactivate_participant(participant_id).await
    }

    /// Register an anchor type (root only).
    pub async fn register_anchor_type(
        &self,
        anchor_type: AnchorType,
    ) -> Result<(), ChainOwnerError> {
        self.require_root().await?;
        self.rules.register_anchor_type(anchor_type).await
    }

    /// Replace a participant's authorized-domain list (root only).
    pub async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError> {
        self.require_root().await?;
        self.rules
            .update_authorized_domains(participant_id, domains)
            .await
    }

    /// Rotate an operator using a new-operator proof (root only).
    pub async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        proof: &[u8],
    ) -> Result<(), ChainOwnerError> {
        self.require_root().await?;
        self.rules
            .update_operator(participant_id, new_operator, proof)
            .await
    }

    /// Emergency controller DID rotation (root only).
    pub async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        proof: &[u8],
    ) -> Result<(), ChainOwnerError> {
        self.require_root().await?;
        self.rules
            .force_update_controller_did(participant_id, new_controller_did, proof)
            .await
    }

    /// Verify and submit a delegated anchor (root only).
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
        self.require_root().await?;
        self.rules
            .submit_delegated_anchor(
                issuer_did,
                subject_did,
                vc_type,
                vc_hash,
                authorization_signature,
                valid_until,
            )
            .await
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
