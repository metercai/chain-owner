#![allow(clippy::unwrap_used, clippy::expect_used)]

use chain_sdk::{
    AnchorType, ChainRole, ParticipantRecord, ServiceIdentity, ServiceIdentityState, ServiceKind,
    ServiceRole, ServiceRoleBinding, ServiceRoleBindingState,
};

use super::*;
use crate::state::{HostBindingRecord, State};

const ROOT: &str = "root-operator";
const ROOT_DID: &str = "did:web:root.example";
const BLOCK_TIME: u64 = 1_700_000_000;

fn context() -> TransitionContext {
    TransitionContext {
        block_time: BLOCK_TIME,
        root_controller: ROOT.to_string(),
        host_bindings_enabled: false,
        issuer_policy: IssuerPolicy {
            allow_all_issuers: true,
            allowed_vc_types: Vec::new(),
        },
        trusted_signer_dids: Vec::new(),
    }
}

fn root_actor() -> TransitionActor {
    TransitionActor {
        participant_id: 0,
        controller_did: ROOT_DID.into(),
        operator: ROOT.into(),
        chain_role: ChainRole::ChainOwner,
    }
}

fn base_state() -> State {
    let mut state = State::default();
    let root = ParticipantRecord {
        participant_id: 0,
        controller_did: ROOT_DID.into(),
        operator: ROOT.into(),
        chain_role: ChainRole::ChainOwner,
        business_types: Vec::new(),
        authorized_domains: vec!["example.com".into()],
        active: true,
    };
    state.next_participant_id = 1;
    state.did_participant.insert(root.controller_did.clone(), 0);
    state.account_participant.insert(root.operator.clone(), 0);
    state.participants.insert(0, root);
    state.anchor_types.insert(AnchorType::IssuedVc);
    state
}

fn create_command() -> CreateAnchorCommand {
    CreateAnchorCommand {
        actor: root_actor(),
        anchor_type: AnchorType::IssuedVc,
        payload_hash: "blake2b:abc".into(),
        valid_until: BLOCK_TIME + 1_000,
        subject: None,
        public_payload: None,
        service_id: None,
        idempotency_key: Some("idem-1".into()),
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

#[test]
fn create_anchor_depends_only_on_state_context_and_command() {
    let command = create_command();
    let mut first_state = base_state();
    let mut second_state = base_state();
    let first = apply_create_anchor(&mut first_state, &context(), command.clone()).unwrap();
    let second = apply_create_anchor(&mut second_state, &context(), command).unwrap();
    assert!(first.changed);
    assert_eq!(first, second);
    assert_eq!(first_state.hash(), second_state.hash());
    assert_eq!(
        first_state.canonical_value(),
        second_state.canonical_value()
    );
    let record = first_state.anchors.get(&first.value).unwrap();
    assert_eq!(record.created_at, BLOCK_TIME);
    assert_eq!(record.submitter_id, 0);
    assert_eq!(record.valid_until, BLOCK_TIME + 1_000);
    assert_eq!(first_state.next_anchor_seq, 1);
}

#[test]
fn create_anchor_idempotent_replay_is_unchanged_and_conflict_keeps_state() {
    let mut state = base_state();
    let command = create_command();
    let first = apply_create_anchor(&mut state, &context(), command.clone()).unwrap();
    let after_first = state.hash();
    let replay = apply_create_anchor(&mut state, &context(), command.clone()).unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.value, first.value);
    assert_eq!(state.hash(), after_first);
    let mut conflicting = command;
    conflicting.payload_hash = "blake2b:other".into();
    let error = apply_create_anchor(&mut state, &context(), conflicting).unwrap_err();
    assert_eq!(error.code, "IDEMPOTENCY_KEY_CONFLICT");
    assert_eq!(state.hash(), after_first);
}

#[test]
fn revoke_anchor_error_paths_leave_state_unchanged() {
    let mut state = base_state();
    let issuer = ParticipantRecord {
        participant_id: 1,
        controller_did: "did:web:issuer.example".into(),
        operator: "issuer-operator".into(),
        chain_role: ChainRole::Issuer,
        business_types: Vec::new(),
        authorized_domains: Vec::new(),
        active: true,
    };
    state
        .did_participant
        .insert(issuer.controller_did.clone(), 1);
    state.account_participant.insert(issuer.operator.clone(), 1);
    state.participants.insert(1, issuer);
    state.next_participant_id = 2;
    let anchor_id = apply_create_anchor(&mut state, &context(), create_command())
        .unwrap()
        .value;
    let before = state.hash();
    let other_actor = TransitionActor {
        participant_id: 1,
        controller_did: "did:web:issuer.example".into(),
        operator: "issuer-operator".into(),
        chain_role: ChainRole::Issuer,
    };
    let error = apply_revoke_anchor(
        &mut state,
        &context(),
        RevokeAnchorCommand {
            actor: other_actor,
            anchor_id: anchor_id.clone(),
        },
    )
    .unwrap_err();
    assert_eq!(error.code, "UNAUTHORIZED");
    assert_eq!(error.message, "only submitter or ChainOwner can revoke");
    assert_eq!(state.hash(), before);
    let revoked = apply_revoke_anchor(
        &mut state,
        &context(),
        RevokeAnchorCommand {
            actor: root_actor(),
            anchor_id: anchor_id.clone(),
        },
    )
    .unwrap();
    assert!(revoked.changed);
    let after_revoke = state.hash();
    let error = apply_revoke_anchor(
        &mut state,
        &context(),
        RevokeAnchorCommand {
            actor: root_actor(),
            anchor_id,
        },
    )
    .unwrap_err();
    assert_eq!(error.code, "ANCHOR_REVOKED");
    assert_eq!(state.hash(), after_revoke);
}

#[test]
fn renew_anchor_is_permanently_retired() {
    let mut state = base_state();
    let anchor_id = apply_create_anchor(&mut state, &context(), create_command())
        .unwrap()
        .value;
    let before = state.hash();
    let error = apply_renew_anchor(
        &mut state,
        &context(),
        RenewAnchorCommand {
            actor: root_actor(),
            anchor_id,
            valid_until: BLOCK_TIME + 5_000,
        },
    )
    .unwrap_err();
    assert_eq!(error.status, 410);
    assert_eq!(error.code, "ANCHOR_RENEWAL_RETIRED");
    assert_eq!(state.hash(), before);
}

#[test]
fn register_participant_is_deterministic_and_rejects_mismatch() {
    let mut first_state = base_state();
    let mut second_state = base_state();
    let record = ParticipantRecord {
        participant_id: 1,
        controller_did: "did:web:new.example".into(),
        operator: "new-operator".into(),
        chain_role: ChainRole::Issuer,
        business_types: Vec::new(),
        authorized_domains: vec!["new.example".into()],
        active: true,
    };
    let command = RegisterParticipantCommand {
        actor: root_actor(),
        record,
        expected_participant_id: 1,
    };
    let first = apply_register_participant(&mut first_state, &context(), command.clone()).unwrap();
    let second =
        apply_register_participant(&mut second_state, &context(), command.clone()).unwrap();
    assert_eq!(first.value, 1);
    assert_eq!(first, second);
    assert_eq!(first_state.hash(), second_state.hash());
    assert_eq!(first_state.next_participant_id, 2);
    let before = first_state.hash();
    let error = apply_register_participant(&mut first_state, &context(), command).unwrap_err();
    assert_eq!(error.code, "PARTICIPANT_ID_MISMATCH");
    assert_eq!(first_state.hash(), before);
}

#[test]
fn revoke_service_host_binding_records_block_time_and_is_idempotent() {
    let mut state = base_state();
    let binding_hash = format!("blake2b:{}", "a".repeat(64));
    state.host_bindings.insert(
        binding_hash.clone(),
        HostBindingRecord {
            binding_hash: binding_hash.clone(),
            subject_kind: "service".into(),
            subject_id: "did:web:svc.example".into(),
            host_id: "host-1".into(),
            issuer_did: "did:key:zExample".into(),
            claims_json: "{}".into(),
            valid_until: None,
            state: "active".into(),
            created_at: 1,
            updated_at: 1,
            revoked_at: None,
        },
    );
    let command = RevokeServiceHostBindingCommand {
        actor: root_actor(),
        binding_hash: binding_hash.clone(),
    };
    let revoked =
        apply_revoke_service_host_binding(&mut state, &context(), command.clone()).unwrap();
    assert!(revoked.changed);
    assert_eq!(revoked.value.revoked_at, Some(BLOCK_TIME));
    assert_eq!(state.host_bindings[&binding_hash].state, "revoked");
    let after_revoke = state.hash();
    let replay = apply_revoke_service_host_binding(&mut state, &context(), command).unwrap();
    assert!(!replay.changed);
    assert_eq!(state.hash(), after_revoke);
}

#[test]
fn revoke_service_role_binding_moves_binding_to_history() {
    let mut state = base_state();
    let service_id = "did:web:svc.example";
    let verification_method = format!("{service_id}#issuer");
    state.service_identities.insert(
        service_id.into(),
        ServiceIdentity {
            service_id: service_id.into(),
            service_name: None,
            service_kind: ServiceKind::ChainOwner,
            role_bindings: vec![ServiceRoleBinding {
                verification_method: verification_method.clone(),
                role: ServiceRole::Issuer,
                scope: Some("mail".into()),
                state: ServiceRoleBindingState::Active,
                authority: ROOT.into(),
                epoch: 1,
                valid_from: 0,
                valid_until: None,
            }],
            state: ServiceIdentityState::Active,
        },
    );
    let command = RevokeServiceRoleBindingCommand {
        actor: root_actor(),
        service_id: service_id.into(),
        verification_method,
    };
    let revoked =
        apply_revoke_service_role_binding(&mut state, &context(), command.clone()).unwrap();
    assert!(revoked.changed);
    assert_eq!(
        state.service_identities[service_id].role_bindings[0].state,
        ServiceRoleBindingState::Revoked
    );
    assert_eq!(state.service_binding_history[service_id].len(), 1);
    let before = state.hash();
    let error = apply_revoke_service_role_binding(&mut state, &context(), command).unwrap_err();
    assert_eq!(error.code, "SERVICE_ROLE_BINDING_NOT_FOUND");
    assert_eq!(state.hash(), before);
}

#[test]
fn legacy_anchor_allocation_rejects_reserved_hia_collision() {
    let mut state = base_state();
    let colliding = format!("0x{:064x}", state.next_anchor_seq.saturating_add(1));
    state.reserved_hia_ids.insert(
        colliding,
        "reservation:0000000000000000000000000000000000000000000000000000000000000001".into(),
    );
    let before = state.hash();
    let error = apply_create_anchor(&mut state, &context(), create_command()).unwrap_err();
    assert_eq!(error.code, "HIA_ID_COLLISION");
    assert_eq!(state.hash(), before);
}

#[test]
fn state_hash_and_round_trip_cover_replay_ledgers() {
    let base = base_state();
    let base_hash = base.hash();

    let mut nonce_state = base.clone();
    nonce_state
        .consumed_request_nonces
        .entry("chain-account:test".into())
        .or_default()
        .insert("nonce-1".into(), BLOCK_TIME + 600);
    assert_ne!(nonce_state.hash(), base_hash);

    let mut proof_state = base.clone();
    proof_state
        .consumed_governance_proofs
        .insert("sha256:proof".into(), BLOCK_TIME + 600);
    assert_ne!(proof_state.hash(), base_hash);

    let mut binding_state = base.clone();
    binding_state
        .consumed_service_binding_ids
        .insert("binding-1".into(), BLOCK_TIME);
    assert_ne!(binding_state.hash(), base_hash);

    let serialized = serde_json::to_string(&nonce_state).unwrap();
    let restored: State = serde_json::from_str(&serialized).unwrap();
    assert_eq!(restored.hash(), nonce_state.hash());
}

#[test]
fn state_hash_fixed_vectors_include_the_replay_ledger_projection() {
    // The canonical projection always includes the replay-ledger fields, even when empty.
    assert_eq!(
        State::default().hash(),
        "sha256:c0aea2362c5ef51261e11c9a6cc758e2b9e0843c9bbbb6604e6646e920112079"
    );
    assert_eq!(
        base_state().hash(),
        "sha256:ec07d53d329e4bbe080613d181751e61539066b3b14006ba21833c4a935b3ce7"
    );
}

fn state_with_service_host_binding() -> (State, String) {
    let mut state = base_state();
    let host = chain_sdk::keyvault_core::crypto::encode_did_key(&[0x55u8; 32]);
    let service_id = "did:web:service.example.com";
    state.service_identities.insert(
        service_id.into(),
        ServiceIdentity {
            service_id: service_id.into(),
            service_name: None,
            service_kind: ServiceKind::BaseGateway,
            role_bindings: Vec::new(),
            state: ServiceIdentityState::Active,
        },
    );
    crate::key_registry::bind_key(
        &mut state,
        &host,
        chain_sdk::did_sdk::host_lifecycle::AuthorityKeyRole::Host,
        chain_sdk::did_sdk::host_lifecycle::AuthorityPrincipalKind::Host,
        &host,
        None,
        BLOCK_TIME - 10,
        &[],
    )
    .unwrap();
    state.host_bindings.insert(
        "binding".into(),
        HostBindingRecord {
            binding_hash: "binding".into(),
            subject_kind: "service".into(),
            subject_id: service_id.into(),
            host_id: host.clone(),
            issuer_did: "issuer".into(),
            claims_json: "{}".into(),
            valid_until: Some(BLOCK_TIME + 100),
            state: "active".into(),
            created_at: BLOCK_TIME - 10,
            updated_at: BLOCK_TIME - 10,
            revoked_at: None,
        },
    );
    (state, host)
}

#[test]
fn revoking_final_host_binding_persists_host_role_retirement() {
    let (mut state, host) = state_with_service_host_binding();
    apply_revoke_service_host_binding(
        &mut state,
        &context(),
        RevokeServiceHostBindingCommand {
            actor: root_actor(),
            binding_hash: "binding".into(),
        },
    )
    .unwrap();
    assert!(state.authority_key_bindings[&host].retired_at.is_some());
}

#[test]
fn revoking_service_persists_retirement_of_its_hosts() {
    let (mut state, host) = state_with_service_host_binding();
    apply_revoke_service(
        &mut state,
        &context(),
        RevokeServiceCommand {
            actor: root_actor(),
            service_id: "did:web:service.example.com".into(),
        },
    )
    .unwrap();
    assert!(state.authority_key_bindings[&host].retired_at.is_some());
}
