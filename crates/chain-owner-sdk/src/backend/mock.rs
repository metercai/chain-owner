//! In-process Mock backend built on `chain-sdk`'s shared `MockStateHandle`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chain_sdk::did_sdk::{AuthorityDelegation, AuthorityDelegationMode, ServiceIdentityBinding};
use chain_sdk::keyvault_core::KeyVault;
use chain_sdk::{
    AnchorType, AssertionPurpose, BusinessType, ChainRole, ChainSdk, ChainSdkError,
    Ed25519Signature, MockChainSdk, MockState, MockStateHandle, ParticipantRecord, ServiceIdentity,
    ServiceIdentityState, ServiceKind, ServiceRole, ServiceRoleBinding, ServiceRoleBindingState,
};

use crate::config::{ChainOwnerConfig, IssuerPolicy};
use crate::did_web::{
    ControllerDidResolver, validate_service_role_document, verify_controller_signer_binding,
};
use crate::error::ChainOwnerError;
use crate::governance::{
    build_delegated_anchor_record, build_participant_record, delegated_anchor_payload_hash,
    prepare_registration as build_challenge, validate_delegated_anchor, validate_owner_identity,
};
use crate::keys::OwnerKeys;
use crate::person_provider;
use crate::proof::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, proof_fingerprint, verify_controller_did_proof,
    verify_delegation_authorization, verify_operator_rotation_proof, verify_registration_proof,
};
use crate::sdk::{ChainOwnerSdk, PersonProviderRegistryAdmin, ServiceRegistryAdmin};
use crate::types::{
    ForceUpdateControllerDidRequest, OwnerIdentity, PersonProviderInput, PersonProviderRecord,
    RegistrationChallenge, RegistrationFields, ServiceAuthorityRecord, ServiceRegistryRecord,
    UpdateOperatorRequest,
};

/// Mock chain-owner SDK for tests and local development.
///
/// The embedded service registry is process-local and is not a production
/// authority; use the centralized backend for durable registry state.
pub struct MockChainOwnerSdk {
    owner: OwnerIdentity,
    keys: OwnerKeys,
    inner: Arc<dyn ChainSdk>,
    mock: Arc<MockChainSdk>,
    state: MockStateHandle,
    policy: IssuerPolicy,
    service_registry: Arc<Mutex<MockServiceRegistry>>,
    consumed_proofs: Arc<Mutex<BTreeSet<String>>>,
    controller_resolver: Option<Arc<dyn ControllerDidResolver>>,
}

#[derive(Default)]
/// Process-local service registry used only by the Mock backend.
struct MockServiceRegistry {
    authorities: BTreeMap<String, ServiceAuthorityRecord>,
    identities: BTreeMap<String, ServiceIdentity>,
    used_binding_ids: BTreeSet<String>,
    person_providers: BTreeMap<String, PersonProviderRecord>,
}

pub(crate) fn build_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
    state: Option<MockState>,
    controller_resolver: Option<Arc<dyn ControllerDidResolver>>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    let mut state = state.unwrap_or_default();
    seed_owner(&mut state, &config.owner);
    if state.current_time == 0 {
        state.current_time = now_unix();
    }
    validate_owner_state(&state, &config.owner)?;
    let handle = MockStateHandle::new(state);
    let chain_config = config.to_chain_sdk_config();
    let mock = chain_sdk::build_mock_chain_sdk_with_state_handle_and_vault(
        &chain_config,
        handle.clone(),
        vault.clone(),
    )?;
    let inner: Arc<dyn ChainSdk> = mock.clone();
    let keys = OwnerKeys::new(
        vault,
        &config.key_vault.keys.operator,
        &config.key_vault.keys.participant_did,
    )?;
    Ok(Arc::new(MockChainOwnerSdk {
        owner: config.owner.clone(),
        keys,
        inner,
        mock,
        state: handle,
        policy: config.policy.clone(),
        service_registry: Arc::new(Mutex::new(MockServiceRegistry::default())),
        consumed_proofs: Arc::new(Mutex::new(BTreeSet::new())),
        controller_resolver,
    }))
}

fn seed_owner(state: &mut MockState, owner: &OwnerIdentity) {
    if !state.participants.is_empty() {
        return;
    }
    let record = ParticipantRecord {
        participant_id: owner.participant_id,
        controller_did: owner.controller_did.clone(),
        operator: owner.operator.clone(),
        chain_role: ChainRole::ChainOwner,
        business_types: vec![BusinessType::ChainOwner],
        authorized_domains: Vec::new(),
        active: true,
    };
    state.participants.insert(owner.participant_id, record);
    state
        .did_participant
        .insert(owner.controller_did.clone(), owner.participant_id);
    state
        .account_participant
        .insert(owner.operator.clone(), owner.participant_id);
}

fn validate_owner_state(state: &MockState, owner: &OwnerIdentity) -> Result<(), ChainOwnerError> {
    let record = state
        .participants
        .get(&owner.participant_id)
        .ok_or(ChainOwnerError::OwnerNotRegistered)?;
    validate_owner_identity(record, owner)
}

fn participant_not_found(id: u32) -> ChainOwnerError {
    ChainOwnerError::ChainSdk(ChainSdkError::ParticipantNotFound(id))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn consume_proof_once(
    consumed: &Arc<Mutex<BTreeSet<String>>>,
    fingerprint: &str,
) -> Result<(), ChainOwnerError> {
    let mut consumed = consumed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !consumed.insert(fingerprint.to_string()) {
        return Err(ChainOwnerError::ProofReplay);
    }
    Ok(())
}

impl MockChainOwnerSdk {
    fn max_skew(&self) -> u64 {
        DEFAULT_MAX_CLOCK_SKEW_SECS
    }

    async fn persist(&self) -> Result<(), ChainOwnerError> {
        self.mock.persist().await.map_err(ChainOwnerError::from)
    }
}

impl MockChainOwnerSdk {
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
}

#[async_trait]
impl ChainOwnerSdk for MockChainOwnerSdk {
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk> {
        &self.inner
    }

    fn owner_participant_id(&self) -> u32 {
        self.owner.participant_id
    }

    fn owner_controller_did(&self) -> &str {
        &self.owner.controller_did
    }

    fn owner_operator(&self) -> &str {
        &self.owner.operator
    }

    async fn register_participant(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
        did_signature: &[u8],
    ) -> Result<u32, ChainOwnerError> {
        let expected = self.next_participant_id().await?;
        let fields = RegistrationFields {
            participant_id: expected,
            controller_did: controller_did.to_string(),
            operator: operator.to_string(),
            chain_role,
            business_types,
            authorized_domains,
        };
        let governance_proof =
            verify_registration_proof(did_signature, &fields, now_unix(), self.max_skew())?;
        self.verify_controller_binding(
            &fields.controller_did,
            governance_proof.signer_did.as_deref(),
        )
        .await?;
        let record = build_participant_record(&fields)?;
        let proof_fp = proof_fingerprint(did_signature);
        let consumed_proofs = Arc::clone(&self.consumed_proofs);
        let id = self
            .state
            .update(|state| {
                if state.did_participant.contains_key(controller_did) {
                    return Err(ChainOwnerError::ParticipantAlreadyExists(
                        controller_did.to_string(),
                        operator.to_string(),
                    ));
                }
                if state.account_participant.contains_key(operator) {
                    return Err(ChainOwnerError::ParticipantAlreadyExists(
                        controller_did.to_string(),
                        operator.to_string(),
                    ));
                }
                if state.participants.contains_key(&expected) {
                    return Err(ChainOwnerError::ParticipantIdMismatch {
                        expected,
                        actual: expected,
                    });
                }
                consume_proof_once(&consumed_proofs, &proof_fp)?;
                state
                    .did_participant
                    .insert(controller_did.to_string(), expected);
                state
                    .account_participant
                    .insert(operator.to_string(), expected);
                state.participants.insert(expected, record);
                Ok(expected)
            })
            .await?;
        self.persist().await?;
        Ok(id)
    }

    async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError> {
        if participant_id == self.owner.participant_id {
            return Err(ChainOwnerError::InvalidArgument(
                "cannot deactivate the root chain owner".into(),
            ));
        }
        self.state
            .update(|state| {
                let record = state
                    .participants
                    .get_mut(&participant_id)
                    .ok_or_else(|| participant_not_found(participant_id))?;
                record.active = false;
                Ok::<(), ChainOwnerError>(())
            })
            .await?;
        self.persist().await
    }

    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError> {
        self.state
            .update(|state| {
                let record = state
                    .participants
                    .get_mut(&participant_id)
                    .ok_or_else(|| participant_not_found(participant_id))?;
                record.authorized_domains = domains;
                Ok::<(), ChainOwnerError>(())
            })
            .await?;
        self.persist().await
    }

    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError> {
        self.state
            .update(|state| {
                state.registered_anchor_types.insert(anchor_type);
            })
            .await;
        self.persist().await
    }

    async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        new_operator_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let request = UpdateOperatorRequest {
            participant_id,
            new_operator: new_operator.to_string(),
            new_operator_signature: new_operator_signature.to_vec(),
        };
        let proof = verify_operator_rotation_proof(
            &request.new_operator_signature,
            participant_id,
            now_unix(),
            self.max_skew(),
        )?;
        if proof.new_operator.as_deref() != Some(new_operator) {
            return Err(ChainOwnerError::InvalidOperatorSignature(
                "proof new_operator does not match request".into(),
            ));
        }
        let proof_fp = proof_fingerprint(&request.new_operator_signature);
        let consumed_proofs = Arc::clone(&self.consumed_proofs);
        self.state
            .update(|state| {
                let old_operator = {
                    let record = state
                        .participants
                        .get(&participant_id)
                        .ok_or_else(|| participant_not_found(participant_id))?;
                    if !record.active {
                        return Err(ChainOwnerError::ChainSdk(
                            ChainSdkError::ParticipantInactive(participant_id),
                        ));
                    }
                    record.operator.clone()
                };
                if let Some(existing) = state.account_participant.get(new_operator) {
                    if *existing != participant_id {
                        return Err(ChainOwnerError::ParticipantAlreadyExists(
                            state
                                .participants
                                .get(&participant_id)
                                .map(|record| record.controller_did.clone())
                                .unwrap_or_default(),
                            new_operator.to_string(),
                        ));
                    }
                }
                consume_proof_once(&consumed_proofs, &proof_fp)?;
                state.account_participant.remove(&old_operator);
                if let Some(record) = state.participants.get_mut(&participant_id) {
                    record.operator = new_operator.to_string();
                }
                state
                    .account_participant
                    .insert(new_operator.to_string(), participant_id);
                Ok(())
            })
            .await?;
        self.persist().await
    }

    async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let request = ForceUpdateControllerDidRequest {
            participant_id,
            new_controller_did: new_controller_did.to_string(),
            new_did_signature: new_did_signature.to_vec(),
        };
        let proof = verify_controller_did_proof(
            &request.new_did_signature,
            participant_id,
            now_unix(),
            self.max_skew(),
        )?;
        if proof.new_controller_did.as_deref() != Some(new_controller_did) {
            return Err(ChainOwnerError::InvalidDidSignature(
                "proof new_controller_did does not match request".into(),
            ));
        }
        self.verify_controller_binding(new_controller_did, proof.signer_did.as_deref())
            .await?;
        let proof_fp = proof_fingerprint(&request.new_did_signature);
        let consumed_proofs = Arc::clone(&self.consumed_proofs);
        self.state
            .update(|state| {
                let old_did = {
                    let record = state
                        .participants
                        .get(&participant_id)
                        .ok_or_else(|| participant_not_found(participant_id))?;
                    if !record.active {
                        return Err(ChainOwnerError::ChainSdk(
                            ChainSdkError::ParticipantInactive(participant_id),
                        ));
                    }
                    record.controller_did.clone()
                };
                if let Some(existing) = state.did_participant.get(new_controller_did) {
                    if *existing != participant_id {
                        return Err(ChainOwnerError::ParticipantAlreadyExists(
                            new_controller_did.to_string(),
                            state
                                .participants
                                .get(&participant_id)
                                .map(|record| record.operator.clone())
                                .unwrap_or_default(),
                        ));
                    }
                }
                consume_proof_once(&consumed_proofs, &proof_fp)?;
                state.did_participant.remove(&old_did);
                if let Some(record) = state.participants.get_mut(&participant_id) {
                    record.controller_did = new_controller_did.to_string();
                }
                state
                    .did_participant
                    .insert(new_controller_did.to_string(), participant_id);
                Ok(())
            })
            .await?;
        self.persist().await
    }

    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError> {
        let now = now_unix();
        let _authorization = verify_delegation_authorization(
            authorization_signature,
            issuer_did,
            vc_hash,
            &self.owner.controller_did,
            &self.owner.operator,
            now,
            self.max_skew(),
        )?;
        validate_delegated_anchor(issuer_did, subject_did, vc_type, vc_hash, valid_until, now)?;
        if !self.policy.allows(issuer_did, vc_type) {
            return Err(ChainOwnerError::IssuerNotAuthorizedForVcType(
                vc_type.to_string(),
            ));
        }
        let payload_hash =
            delegated_anchor_payload_hash(issuer_did, subject_did, vc_type, vc_hash)?;
        let proof_fp = proof_fingerprint(authorization_signature);
        let consumed_proofs = Arc::clone(&self.consumed_proofs);
        let anchor_id = self
            .state
            .update(|state| {
                if !state
                    .registered_anchor_types
                    .contains(&AnchorType::IssuedVc)
                {
                    return Err(ChainOwnerError::ChainSdk(
                        ChainSdkError::AnchorTypeNotRegistered(AnchorType::IssuedVc),
                    ));
                }
                consume_proof_once(&consumed_proofs, &proof_fp)?;
                state.next_anchor_seq = state.next_anchor_seq.saturating_add(1);
                let anchor_id = format!("anchor:{}", state.next_anchor_seq);
                let created_at = if state.current_time == 0 {
                    now
                } else {
                    state.current_time
                };
                let record = build_delegated_anchor_record(
                    anchor_id.clone(),
                    self.owner.participant_id,
                    issuer_did,
                    payload_hash,
                    valid_until,
                    created_at,
                    &self.owner.controller_did,
                );
                state.anchors.insert(anchor_id.clone(), record);
                Ok(anchor_id)
            })
            .await?;
        self.persist().await?;
        Ok(anchor_id)
    }

    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        let state = self.state.snapshot().await;
        Ok(state
            .participants
            .keys()
            .max()
            .copied()
            .map_or(0, |id| id.saturating_add(1)))
    }

    async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError> {
        let participant_id = self.next_participant_id().await?;
        let fields = RegistrationFields {
            participant_id,
            controller_did: controller_did.to_string(),
            operator: operator.to_string(),
            chain_role,
            business_types,
            authorized_domains,
        };
        build_challenge(&fields, now_unix(), self.max_skew())
    }

    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError> {
        self.keys.sign_owner_assertion(payload, purpose).await
    }
}

// Compile-time guard: the mock must remain object-safe.
const _: fn() = || {
    fn assert_object_safe<T: ChainOwnerSdk + ?Sized>() {}
    assert_object_safe::<dyn ChainOwnerSdk>();
};

#[async_trait]
impl ServiceRegistryAdmin for MockChainOwnerSdk {
    async fn approve_platform_authority(
        &self,
        credential: &AuthorityDelegation,
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError> {
        credential
            .verify_proofs()
            .map_err(|error| ChainOwnerError::InvalidAuthorityDelegation(error.to_string()))?;
        if credential.claims.issuer != self.owner.operator {
            return Err(ChainOwnerError::InvalidAuthorityDelegation(
                "credential issuer is not the configured root authority".into(),
            ));
        }
        if credential.claims.delegation_mode != AuthorityDelegationMode::PlatformRecord {
            return Err(ChainOwnerError::InvalidAuthorityDelegation(
                "platform authority approval requires platform_record mode".into(),
            ));
        }
        let service_kind = credential.claims.service_kind.as_deref().ok_or_else(|| {
            ChainOwnerError::InvalidAuthorityDelegation(
                "platform_record credential is missing service_kind".into(),
            )
        })?;
        let service_kind: ServiceKind = serde_json::from_value(serde_json::Value::String(
            service_kind.to_string(),
        ))
        .map_err(|error| {
            ChainOwnerError::InvalidAuthorityDelegation(format!(
                "invalid service_kind in credential: {error}"
            ))
        })?;
        let scope_id = credential.claims.scope_id.clone().ok_or_else(|| {
            ChainOwnerError::InvalidAuthorityDelegation(
                "platform_record credential is missing scope_id".into(),
            )
        })?;
        let operator = credential.claims.delegate.clone();
        let record = ServiceAuthorityRecord {
            authority_id: operator.clone(),
            operator: operator.clone(),
            service_kind,
            scope_id,
            active: true,
            authority_delegation: credential.clone(),
        };
        self.service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .authorities
            .insert(operator, record.clone());
        Ok(record)
    }

    async fn register_service(
        &self,
        service_id: &str,
        service_name: Option<&str>,
        service_kind: ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError> {
        chain_sdk::validate_service_id(service_id)
            .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))?;
        if let Some(name) = service_name {
            chain_sdk::validate_service_name(name)
                .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))?;
        }
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if registry.identities.contains_key(service_id) {
            return Err(ChainOwnerError::InvalidArgument(format!(
                "service {service_id} already exists"
            )));
        }
        let identity = ServiceIdentity {
            service_id: service_id.to_string(),
            service_name: service_name.map(str::to_string),
            service_kind,
            role_bindings: Vec::new(),
            state: ServiceIdentityState::Active,
        };
        registry
            .identities
            .insert(service_id.to_string(), identity.clone());
        Ok(ServiceRegistryRecord {
            service_id: identity.service_id,
            service_name: identity.service_name,
            service_kind: identity.service_kind,
            state: identity.state,
            role_bindings: identity.role_bindings,
        })
    }

    async fn register_service_role_binding(
        &self,
        credential: &ServiceIdentityBinding,
    ) -> Result<ServiceRoleBinding, ChainOwnerError> {
        credential.verify_proofs().map_err(|error| {
            ChainOwnerError::InvalidArgument(format!("service credential: {error}"))
        })?;
        if !credential.is_active_at(now_unix()) {
            return Err(ChainOwnerError::InvalidArgument(
                "service credential expired".into(),
            ));
        }
        let claims = &credential.claims;
        if claims.binding_id.trim().is_empty() {
            return Err(ChainOwnerError::InvalidArgument(
                "service binding credential binding_id must not be empty".into(),
            ));
        }
        if claims.authority_kind != "chain_account" {
            return Err(ChainOwnerError::InvalidArgument(
                "service binding authority_kind must be chain_account".into(),
            ));
        }
        chain_sdk::validate_service_id(&claims.service_id)
            .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))?;
        chain_sdk::validate_verification_method(&claims.service_id, &claims.verification_method)
            .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))?;
        let role = ServiceRole::parse(&claims.role).ok_or_else(|| {
            ChainOwnerError::InvalidArgument(format!("unsupported service role: {}", claims.role))
        })?;
        chain_sdk::validate_service_role_scope(role, claims.scope.as_deref())
            .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))?;

        // Role binding registration requires the live did:web document to publish the
        // method/controller/relationship pair. Fail closed when no resolver is configured.
        let resolver = self.controller_resolver.as_deref().ok_or_else(|| {
            ChainOwnerError::DidWebResolution(
                "no did:web resolver is configured for service role binding registration".into(),
            )
        })?;
        let document = resolver.resolve_document(&claims.service_id).await?;
        validate_service_role_document(
            &document,
            &claims.service_id,
            &claims.verification_method,
            role,
        )?;

        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if registry.used_binding_ids.contains(&claims.binding_id) {
            return Err(ChainOwnerError::BindingIdReplay);
        }
        let identity = registry.identities.get(&claims.service_id).ok_or_else(|| {
            ChainOwnerError::InvalidArgument(format!("service {} not found", claims.service_id))
        })?;
        if identity.state != ServiceIdentityState::Active {
            return Err(ChainOwnerError::InvalidArgument(
                "service not active".into(),
            ));
        }
        let authority_allowed = claims.authority == self.owner.operator
            || registry
                .authorities
                .get(&claims.authority)
                .is_some_and(|authority| {
                    authority.active
                        && authority.operator == claims.authority
                        && authority.service_kind == identity.service_kind
                        && authority.scope_id == claims.service_id
                });
        if !authority_allowed {
            return Err(ChainOwnerError::InvalidArgument(
                "credential authority is not root or an approved platform authority for this service"
                    .into(),
            ));
        }
        if identity.role_bindings.iter().any(|binding| {
            binding.verification_method == claims.verification_method
                && binding.state == ServiceRoleBindingState::Active
        }) {
            return Err(ChainOwnerError::InvalidArgument(
                "verification_method is already an active service role binding".into(),
            ));
        }
        registry.used_binding_ids.insert(claims.binding_id.clone());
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
        let identity = registry
            .identities
            .get_mut(&claims.service_id)
            .ok_or_else(|| ChainOwnerError::InvalidArgument("service not found".into()))?;
        identity.role_bindings.push(binding.clone());
        Ok(binding)
    }

    async fn revoke_service_role_binding(
        &self,
        service_id: &str,
        verification_method: &str,
    ) -> Result<(), ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let identity = registry.identities.get_mut(service_id).ok_or_else(|| {
            ChainOwnerError::InvalidArgument(format!("service {service_id} not found"))
        })?;
        let Some(binding) = identity.role_bindings.iter_mut().find(|binding| {
            binding.verification_method == verification_method
                && binding.state == ServiceRoleBindingState::Active
        }) else {
            return Err(ChainOwnerError::InvalidArgument(
                "active service role binding not found".into(),
            ));
        };
        binding.state = ServiceRoleBindingState::Revoked;
        Ok(())
    }

    async fn revoke_service(&self, service_id: &str) -> Result<(), ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let identity = registry.identities.get_mut(service_id).ok_or_else(|| {
            ChainOwnerError::InvalidArgument(format!("service {service_id} not found"))
        })?;
        identity.state = ServiceIdentityState::Revoked;
        for binding in &mut identity.role_bindings {
            binding.state = ServiceRoleBindingState::Revoked;
        }
        Ok(())
    }

    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainOwnerError> {
        self.service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .identities
            .get(service_id)
            .cloned()
            .ok_or_else(|| {
                ChainOwnerError::InvalidArgument(format!("service {service_id} not found"))
            })
    }
}

#[async_trait]
impl PersonProviderRegistryAdmin for MockChainOwnerSdk {
    async fn register_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(person_provider::register(
            &mut registry.person_providers,
            provider_id,
            provider,
            now_unix(),
        )?)
    }

    async fn update_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (record, _) = person_provider::update(
            &mut registry.person_providers,
            provider_id,
            provider,
            expected_revision,
            now_unix(),
        )?;
        Ok(record)
    }

    async fn suspend_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (record, _) = person_provider::suspend(
            &mut registry.person_providers,
            provider_id,
            expected_revision,
            now_unix(),
        )?;
        Ok(record)
    }

    async fn activate_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (record, _) = person_provider::activate(
            &mut registry.person_providers,
            provider_id,
            expected_revision,
            now_unix(),
        )?;
        Ok(record)
    }

    async fn revoke_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (record, _) = person_provider::revoke(
            &mut registry.person_providers,
            provider_id,
            expected_revision,
            now_unix(),
        )?;
        Ok(record)
    }

    async fn set_default_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let mut registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (record, _) = person_provider::set_default(
            &mut registry.person_providers,
            provider_id,
            expected_revision,
            now_unix(),
        )?;
        Ok(record)
    }

    async fn person_providers(&self) -> Result<Vec<PersonProviderRecord>, ChainOwnerError> {
        let registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(person_provider::active_at(
            &registry.person_providers,
            now_unix(),
        ))
    }

    async fn person_provider(
        &self,
        provider_id: &str,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(person_provider::get(
            &registry.person_providers,
            provider_id,
        )?)
    }

    async fn default_person_provider(
        &self,
    ) -> Result<Option<PersonProviderRecord>, ChainOwnerError> {
        let registry = self
            .service_registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(person_provider::default_at(
            &registry.person_providers,
            now_unix(),
        ))
    }
}
