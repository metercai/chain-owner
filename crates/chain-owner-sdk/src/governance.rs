//! Pure governance rules: validation, canonical signing inputs and record
//! construction. No I/O, no keys, no backend calls.
//!
//! Both `chain-owner-sdk` and the centralized service use these functions so
//! they cannot drift on field order, hash formulas or authorization rules.

use chain_sdk::keyvault_core::crypto::{blake2::blake2b256, ss58_to_account_id};
use chain_sdk::keyvault_core::signing_input::{
    controller_did_rotation_v1, delegation_authorization_v1, issued_vc_v1, operator_rotation_v1,
    participant_registration_v1,
};
use chain_sdk::{AnchorRecord, AnchorType, BusinessType, ChainRole, ParticipantRecord};

use crate::error::ChainOwnerError;
use crate::types::{OwnerIdentity, RegistrationChallenge, RegistrationFields};

/// Stable string for a [`ChainRole`] (matches `chain-sdk` / chain enum names).
pub fn chain_role_str(role: ChainRole) -> &'static str {
    match role {
        ChainRole::Verifier => "Verifier",
        ChainRole::Issuer => "Issuer",
        ChainRole::ChainOwner => "ChainOwner",
    }
}

/// Stable string for a [`BusinessType`] (matches the chain enum names).
pub fn business_type_str(business_type: BusinessType) -> &'static str {
    match business_type {
        BusinessType::ChainOwner => "ChainOwner",
        BusinessType::LegalAnchor => "LegalAnchor",
        BusinessType::CarrierWitness => "CarrierWitness",
        BusinessType::AppMembership => "AppMembership",
        BusinessType::EmailBinding => "EmailBinding",
        BusinessType::DomainControl => "DomainControl",
        BusinessType::EmailGateway => "EmailGateway",
        BusinessType::RelyingParty => "RelyingParty",
        BusinessType::Warrant => "Warrant",
        BusinessType::Delegation => "Delegation",
    }
}

/// Sort and deduplicate registration fields deterministically.
///
/// The returned vectors are exactly what `prepare_registration` signs; callers
/// must submit the same order. `register_participant` itself never reorders.
pub fn normalize_registration_fields(fields: &RegistrationFields) -> RegistrationFields {
    let mut normalized = fields.clone();
    normalized
        .business_types
        .sort_by(|left, right| business_type_str(*left).cmp(business_type_str(*right)));
    normalized.business_types.dedup();
    normalized.authorized_domains.sort();
    normalized.authorized_domains.dedup();
    normalized
}

/// Validate registration fields before signing or writing.
pub fn validate_registration_fields(fields: &RegistrationFields) -> Result<(), ChainOwnerError> {
    validate_controller_did(&fields.controller_did)?;
    validate_operator(&fields.operator)?;
    if fields.business_types.len() > 32 {
        return Err(ChainOwnerError::InvalidArgument(
            "too many business_types (max 32)".into(),
        ));
    }
    if fields.authorized_domains.len() > 64 {
        return Err(ChainOwnerError::InvalidArgument(
            "too many authorized_domains (max 64)".into(),
        ));
    }
    if fields
        .authorized_domains
        .iter()
        .any(|domain| domain.trim().is_empty())
    {
        return Err(ChainOwnerError::InvalidArgument(
            "authorized_domains must not contain empty values".into(),
        ));
    }
    let mut dedup = fields.business_types.clone();
    dedup.sort_by(|left, right| business_type_str(*left).cmp(business_type_str(*right)));
    let before = dedup.len();
    dedup.dedup();
    if dedup.len() != before {
        return Err(ChainOwnerError::InvalidArgument(
            "business_types must not contain duplicates".into(),
        ));
    }
    let mut domains = fields.authorized_domains.clone();
    domains.sort();
    let before = domains.len();
    domains.dedup();
    if domains.len() != before {
        return Err(ChainOwnerError::InvalidArgument(
            "authorized_domains must not contain duplicates".into(),
        ));
    }
    Ok(())
}

/// Build a registration challenge with normalized fields and exact signing bytes.
pub fn prepare_registration(
    fields: &RegistrationFields,
    now: u64,
    ttl_secs: u64,
) -> Result<RegistrationChallenge, ChainOwnerError> {
    let normalized = normalize_registration_fields(fields);
    validate_registration_fields(&normalized)?;
    let signing_input = registration_signing_input(&normalized)?;
    Ok(RegistrationChallenge {
        participant_id: normalized.participant_id,
        signing_input,
        business_types: normalized.business_types,
        authorized_domains: normalized.authorized_domains,
        expires_at: now.saturating_add(ttl_secs),
    })
}

/// Exact `ParticipantRegistration-v1` bytes for the supplied fields.
pub fn registration_signing_input(fields: &RegistrationFields) -> Result<Vec<u8>, ChainOwnerError> {
    let business_types = fields
        .business_types
        .iter()
        .map(|business_type| business_type_str(*business_type).to_string())
        .collect::<Vec<_>>();
    Ok(participant_registration_v1(
        fields.participant_id,
        &fields.controller_did,
        &fields.operator,
        chain_role_str(fields.chain_role),
        &business_types,
        &fields.authorized_domains,
    ))
}

/// Build the chain-side participant record for a registration.
pub fn build_participant_record(
    fields: &RegistrationFields,
) -> Result<ParticipantRecord, ChainOwnerError> {
    validate_registration_fields(fields)?;
    Ok(ParticipantRecord {
        participant_id: fields.participant_id,
        controller_did: fields.controller_did.clone(),
        operator: fields.operator.clone(),
        chain_role: fields.chain_role,
        business_types: fields.business_types.clone(),
        authorized_domains: fields.authorized_domains.clone(),
        active: true,
    })
}

/// Exact `OperatorRotation-v1` bytes.
pub fn operator_rotation_signing_input(
    participant_id: u32,
    new_operator: &str,
    timestamp: u64,
) -> Vec<u8> {
    operator_rotation_v1(participant_id, new_operator, timestamp)
}

/// Exact `ControllerDidRotation-v1` bytes.
pub fn controller_did_rotation_signing_input(
    participant_id: u32,
    new_controller_did: &str,
    timestamp: u64,
) -> Vec<u8> {
    controller_did_rotation_v1(participant_id, new_controller_did, timestamp)
}

/// Exact `DelegationAuthorization-v1` bytes (did-sdk also exposes this through
/// `DelegationAuthorization::signing_input`).
pub fn delegation_authorization_signing_input(
    vc_hash: &str,
    delegate_did: &str,
    delegate_operator: &str,
    timestamp: u64,
) -> Vec<u8> {
    delegation_authorization_v1(vc_hash, delegate_did, delegate_operator, timestamp)
}

/// D4: delegated anchor `payload_hash`.
///
/// `"blake2b:" + BLAKE2b-256(IssuedVc-v1(issuer_did, subject_did, vc_type, vc_hash))`.
pub fn delegated_anchor_payload_hash(
    issuer_did: &str,
    subject_did: &str,
    vc_type: &str,
    vc_hash: &str,
) -> Result<String, ChainOwnerError> {
    validate_delegated_anchor(issuer_did, subject_did, vc_type, vc_hash, 0, 0)?;
    let input = issued_vc_v1(issuer_did, subject_did, vc_type, vc_hash);
    Ok(format!("blake2b:{}", hex::encode(blake2b256(&input))))
}

/// Validate the semantic fields of a delegated anchor.
///
/// `now == 0` disables the "valid_until in the past" check (used by pure hash
/// computation); the write path passes the current time.
pub fn validate_delegated_anchor(
    issuer_did: &str,
    subject_did: &str,
    vc_type: &str,
    vc_hash: &str,
    valid_until: u64,
    now: u64,
) -> Result<(), ChainOwnerError> {
    if !issuer_did.starts_with("did:key:") {
        return Err(ChainOwnerError::InvalidArgument(
            "delegated anchor issuer_did must be did:key".into(),
        ));
    }
    if subject_did.trim().is_empty() {
        return Err(ChainOwnerError::InvalidArgument("empty subject_did".into()));
    }
    if vc_type.trim().is_empty() {
        return Err(ChainOwnerError::InvalidArgument("empty vc_type".into()));
    }
    if !is_blake2b_hash(vc_hash) {
        return Err(ChainOwnerError::InvalidArgument(
            "vc_hash must be blake2b:<64 lowercase hex>".into(),
        ));
    }
    if valid_until != 0 && now != 0 && valid_until <= now {
        return Err(ChainOwnerError::InvalidArgument(
            "valid_until must be 0 or in the future".into(),
        ));
    }
    Ok(())
}

/// Build the delegated anchor record with separated submitter / issuer / delegate.
pub fn build_delegated_anchor_record(
    anchor_id: String,
    submitter_id: u32,
    issuer_did: &str,
    payload_hash: String,
    valid_until: u64,
    created_at: u64,
    delegated_by_did: &str,
) -> AnchorRecord {
    AnchorRecord {
        anchor_id,
        anchor_type: AnchorType::IssuedVc,
        submitter_id,
        issuer_did: issuer_did.to_string(),
        delegated_by_did: Some(delegated_by_did.to_string()),
        payload_hash,
        revoked: false,
        created_at,
        valid_until,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    }
}

/// Verify that the configured chain-owner identity matches the on-chain record.
pub fn validate_owner_identity(
    record: &ParticipantRecord,
    owner: &OwnerIdentity,
) -> Result<(), ChainOwnerError> {
    if record.participant_id != owner.participant_id {
        return Err(ChainOwnerError::OwnerIdentityMismatch(format!(
            "participant_id: expected {}, got {}",
            owner.participant_id, record.participant_id
        )));
    }
    if record.controller_did != owner.controller_did {
        return Err(ChainOwnerError::OwnerIdentityMismatch(format!(
            "controller_did: expected {}, got {}",
            owner.controller_did, record.controller_did
        )));
    }
    if record.operator != owner.operator {
        return Err(ChainOwnerError::OwnerIdentityMismatch(format!(
            "operator: expected {}, got {}",
            owner.operator, record.operator
        )));
    }
    if record.chain_role != ChainRole::ChainOwner {
        return Err(ChainOwnerError::NotChainOwner);
    }
    if !record.active {
        return Err(ChainOwnerError::OwnerIdentityMismatch(
            "owner participant is inactive".into(),
        ));
    }
    Ok(())
}

/// Check that `actor` may execute governance: active, `ChainOwner`, and the
/// configured `root_controller` operator.
///
/// `business_types` is intentionally not read.
pub fn authorize_root(
    actor: &ParticipantRecord,
    root_operator: &str,
) -> Result<(), ChainOwnerError> {
    if !actor.active {
        return Err(ChainOwnerError::InvalidArgument(format!(
            "participant {} is inactive",
            actor.participant_id
        )));
    }
    if actor.chain_role != ChainRole::ChainOwner {
        return Err(ChainOwnerError::NotChainOwner);
    }
    if actor.operator != root_operator {
        return Err(ChainOwnerError::NotChainOwner);
    }
    Ok(())
}

/// Validate an operator SS58 address.
pub fn validate_operator(operator: &str) -> Result<[u8; 32], ChainOwnerError> {
    if operator.trim().is_empty() {
        return Err(ChainOwnerError::InvalidArgument("empty operator".into()));
    }
    ss58_to_account_id(operator)
        .map_err(|error| ChainOwnerError::InvalidArgument(format!("invalid operator: {error}")))
}

/// Validate a new controller DID.
///
/// AIMail service participants use `did:key`/IssuerDID (M3 Self Identity supplement, D5).
/// Generic non-AIMail participants may still use `did:web`; AIMail provides no old
/// `did:web` compatibility path (D10).
pub fn validate_controller_did(did: &str) -> Result<(), ChainOwnerError> {
    if did.starts_with("did:web:") {
        return Ok(());
    }
    if did.starts_with("did:key:") {
        chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(did).map_err(|error| {
            ChainOwnerError::InvalidArgument(format!("invalid did:key: {error}"))
        })?;
        return Ok(());
    }
    Err(ChainOwnerError::InvalidArgument(
        "controller_did must be did:web or did:key".into(),
    ))
}

fn is_blake2b_hash(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("blake2b:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::{BusinessType, ChainRole, ParticipantRecord};

    use super::*;
    use crate::types::OwnerIdentity;

    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
    const BOB: &str = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
    const VC_HASH: &str =
        "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

    fn fields() -> RegistrationFields {
        RegistrationFields {
            participant_id: 7,
            controller_did: "did:web:issuer.example.com".into(),
            operator: BOB.into(),
            chain_role: ChainRole::Issuer,
            business_types: vec![BusinessType::Warrant, BusinessType::EmailGateway],
            authorized_domains: vec!["b.example.com".into(), "a.example.com".into()],
        }
    }

    fn record() -> ParticipantRecord {
        ParticipantRecord {
            participant_id: 0,
            controller_did: "did:web:identity.example.com:chain-owner".into(),
            operator: ALICE.into(),
            chain_role: ChainRole::ChainOwner,
            business_types: vec![BusinessType::ChainOwner],
            authorized_domains: vec![],
            active: true,
        }
    }

    fn owner() -> OwnerIdentity {
        OwnerIdentity {
            participant_id: 0,
            controller_did: "did:web:identity.example.com:chain-owner".into(),
            operator: ALICE.into(),
        }
    }

    #[test]
    fn role_strings_match_chain_enum() {
        assert_eq!(chain_role_str(ChainRole::Verifier), "Verifier");
        assert_eq!(chain_role_str(ChainRole::Issuer), "Issuer");
        assert_eq!(chain_role_str(ChainRole::ChainOwner), "ChainOwner");
        assert_eq!(
            business_type_str(BusinessType::EmailBinding),
            "EmailBinding"
        );
        assert_eq!(business_type_str(BusinessType::ChainOwner), "ChainOwner");
    }

    #[test]
    fn normalize_sorts_and_deduplicates() {
        let mut input = fields();
        input.business_types.push(BusinessType::Warrant);
        input.authorized_domains.push("a.example.com".into());
        let normalized = normalize_registration_fields(&input);
        assert_eq!(
            normalized.business_types,
            vec![BusinessType::EmailGateway, BusinessType::Warrant]
        );
        assert_eq!(
            normalized.authorized_domains,
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );
    }

    #[test]
    fn prepare_registration_returns_signing_input() {
        let challenge = prepare_registration(&fields(), 1_000, 300).unwrap();
        assert_eq!(challenge.participant_id, 7);
        assert_eq!(challenge.expires_at, 1_300);
        let expected = participant_registration_v1(
            7,
            "did:web:issuer.example.com",
            BOB,
            "Issuer",
            &["EmailGateway".into(), "Warrant".into()],
            &["a.example.com".into(), "b.example.com".into()],
        );
        assert_eq!(challenge.signing_input, expected);
    }

    #[test]
    fn registration_accepts_did_key_controller() {
        let mut input = fields();
        input.controller_did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into();
        assert!(validate_registration_fields(&input).is_ok());
    }

    #[test]
    fn registration_rejects_invalid_controller_did() {
        let mut input = fields();
        input.controller_did = "did:unknown:issuer".into();
        assert!(matches!(
            validate_registration_fields(&input),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn registration_rejects_invalid_operator() {
        let mut input = fields();
        input.operator = "not-an-ss58".into();
        assert!(matches!(
            validate_registration_fields(&input),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn registration_rejects_duplicates() {
        let mut input = fields();
        input.authorized_domains.push("a.example.com".into());
        assert!(matches!(
            validate_registration_fields(&input),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn build_participant_record_sets_active() {
        let record = build_participant_record(&fields()).unwrap();
        assert_eq!(record.participant_id, 7);
        assert_eq!(record.controller_did, "did:web:issuer.example.com");
        assert_eq!(record.operator, BOB);
        assert_eq!(record.chain_role, ChainRole::Issuer);
        assert!(record.active);
    }

    #[test]
    fn operator_and_controller_signing_inputs() {
        assert_eq!(
            String::from_utf8(operator_rotation_signing_input(7, BOB, 9)).unwrap(),
            format!("OperatorRotation-v1\n7\n{BOB}\n9")
        );
        assert_eq!(
            String::from_utf8(controller_did_rotation_signing_input(
                7,
                "did:web:new.example.com",
                9
            ))
            .unwrap(),
            "ControllerDidRotation-v1\n7\ndid:web:new.example.com\n9"
        );
    }

    #[test]
    fn delegated_payload_hash_is_deterministic() {
        let hash = delegated_anchor_payload_hash(
            "did:key:z6MkIssuer",
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
        )
        .unwrap();
        let expected_input = issued_vc_v1(
            "did:key:z6MkIssuer",
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
        );
        assert_eq!(
            hash,
            format!("blake2b:{}", hex::encode(blake2b256(&expected_input)))
        );
    }

    #[test]
    fn delegated_anchor_rejects_non_key_issuer() {
        assert!(matches!(
            validate_delegated_anchor(
                "did:web:issuer.example.com",
                "did:key:z6MkSubject",
                "EmailBindingVC",
                VC_HASH,
                0,
                0
            ),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn delegated_anchor_accepts_valid_fields() {
        assert!(
            validate_delegated_anchor(
                "did:key:z6MkIssuer",
                "did:key:z6MkSubject",
                "EmailBindingVC",
                VC_HASH,
                0,
                0
            )
            .is_ok()
        );
    }

    #[test]
    fn delegated_anchor_rejects_bad_hash() {
        assert!(matches!(
            validate_delegated_anchor(
                "did:key:z6MkIssuer",
                "did:key:z6MkSubject",
                "EmailBindingVC",
                "sha256:deadbeef",
                0,
                0
            ),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn delegated_anchor_record_separates_fields() {
        let record = build_delegated_anchor_record(
            "0x01".into(),
            0,
            "did:key:z6MkIssuer",
            "blake2b:aa".into(),
            0,
            100,
            "did:web:identity.example.com:chain-owner",
        );
        assert_eq!(record.anchor_type, AnchorType::IssuedVc);
        assert_eq!(record.submitter_id, 0);
        assert_eq!(record.issuer_did, "did:key:z6MkIssuer");
        assert_eq!(
            record.delegated_by_did.as_deref(),
            Some("did:web:identity.example.com:chain-owner")
        );
        assert!(!record.revoked);
    }

    #[test]
    fn owner_identity_matches() {
        assert!(validate_owner_identity(&record(), &owner()).is_ok());
        let mut wrong = record();
        wrong.operator = BOB.into();
        assert!(matches!(
            validate_owner_identity(&wrong, &owner()),
            Err(ChainOwnerError::OwnerIdentityMismatch(_))
        ));
    }

    #[test]
    fn owner_identity_rejects_non_chain_owner() {
        let mut wrong = record();
        wrong.chain_role = ChainRole::Issuer;
        assert!(matches!(
            validate_owner_identity(&wrong, &owner()),
            Err(ChainOwnerError::NotChainOwner)
        ));
    }

    #[test]
    fn root_authorization_ignores_business_types() {
        let mut actor = record();
        actor.business_types = vec![BusinessType::EmailGateway, BusinessType::Warrant];
        assert!(authorize_root(&actor, ALICE).is_ok());

        actor.operator = BOB.into();
        assert!(matches!(
            authorize_root(&actor, ALICE),
            Err(ChainOwnerError::NotChainOwner)
        ));
    }

    #[test]
    fn validate_operator_roundtrip() {
        assert!(validate_operator(ALICE).is_ok());
        assert!(validate_operator("").is_err());
        assert!(validate_operator("5Invalid").is_err());
    }
}
