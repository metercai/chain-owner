//! Governance proof envelopes and delegation authorization verification.
//!
//! Registration / operator rotation / controller rotation use the chain-owner
//! [`GovernanceProof`] envelope. Delegated anchoring uses the neutral
//! `chain_sdk::did_sdk::DelegationAuthorization` produced by the holder's did-sdk.

use chain_sdk::did_sdk::DelegationAuthorization;
use chain_sdk::keyvault_core::crypto::{
    decode_did_key_pubkey, ed25519, sr25519, ss58_to_account_id,
};
use chain_sdk::keyvault_core::signing_input::delegation_authorization_v1;
use sha2::{Digest, Sha256};

use crate::canonical::canonical_json;
use crate::error::ChainOwnerError;
use crate::governance::{
    controller_did_rotation_signing_input, operator_rotation_signing_input,
    registration_signing_input, validate_controller_did, validate_operator,
};
use crate::types::{GovernanceProof, ProofPurpose, RegistrationFields};

/// Default accepted clock skew for proof timestamps (seconds).
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 300;

impl GovernanceProof {
    /// Encode this envelope as canonical JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ChainOwnerError> {
        if self.version != Self::VERSION {
            return Err(ChainOwnerError::InvalidProof(format!(
                "unsupported governance proof version: {}",
                self.version
            )));
        }
        Ok(canonical_json(self)?)
    }

    /// Decode a canonical JSON envelope and check its version.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChainOwnerError> {
        let proof: Self = serde_json::from_slice(bytes)
            .map_err(|error| ChainOwnerError::InvalidProof(format!("parse: {error}")))?;
        if proof.version != Self::VERSION {
            return Err(ChainOwnerError::InvalidProof(format!(
                "unsupported governance proof version: {}",
                proof.version
            )));
        }
        Ok(proof)
    }
}

/// Build a participant-registration proof.
pub fn build_registration_proof(
    fields: &RegistrationFields,
    signer_did: &str,
    timestamp: u64,
    signature: Vec<u8>,
    did_web_doc_hash: Option<String>,
) -> Result<Vec<u8>, ChainOwnerError> {
    if !signer_did.starts_with("did:key:") {
        return Err(ChainOwnerError::InvalidDidSignature(
            "signer_did must be did:key".into(),
        ));
    }
    crate::governance::validate_registration_fields(fields)?;
    let proof = GovernanceProof {
        version: GovernanceProof::VERSION,
        purpose: ProofPurpose::ParticipantRegistration,
        signer_did: Some(signer_did.to_string()),
        participant_id: fields.participant_id,
        timestamp,
        controller_did: Some(fields.controller_did.clone()),
        new_operator: None,
        new_controller_did: None,
        did_web_doc_hash,
        signature,
    };
    proof.to_bytes()
}

/// Verify a participant-registration proof against the exact fields to register.
pub fn verify_registration_proof(
    proof_bytes: &[u8],
    fields: &RegistrationFields,
    now: u64,
    max_skew: u64,
) -> Result<GovernanceProof, ChainOwnerError> {
    let proof = GovernanceProof::from_bytes(proof_bytes)?;
    crate::governance::validate_registration_fields(fields)?;
    validate_proof_header(
        &proof,
        ProofPurpose::ParticipantRegistration,
        fields.participant_id,
        now,
        max_skew,
    )?;
    let signer_did = proof
        .signer_did
        .as_deref()
        .ok_or_else(|| ChainOwnerError::InvalidDidSignature("missing signer_did".into()))?;
    if proof.controller_did.as_deref() != Some(fields.controller_did.as_str()) {
        return Err(ChainOwnerError::InvalidDidSignature(
            "proof controller_did does not match registration fields".into(),
        ));
    }
    if fields.controller_did.starts_with("did:key:") && signer_did != fields.controller_did.as_str()
    {
        return Err(ChainOwnerError::InvalidDidSignature(
            "did:key controller proof must be signed by the controller DID".into(),
        ));
    }
    let public_key = decode_did_key_pubkey(signer_did)
        .map_err(|error| ChainOwnerError::InvalidDidSignature(error.to_string()))?;
    let signing_input = registration_signing_input(fields)?;
    if !ed25519::verify(&public_key, &signing_input, &proof.signature) {
        return Err(ChainOwnerError::InvalidDidSignature(
            "registration signature mismatch".into(),
        ));
    }
    Ok(proof)
}

/// Build an operator-rotation proof (signed by the new operator).
pub fn build_operator_rotation_proof(
    participant_id: u32,
    new_operator: &str,
    timestamp: u64,
    signature: Vec<u8>,
) -> Result<Vec<u8>, ChainOwnerError> {
    validate_operator(new_operator)?;
    let proof = GovernanceProof {
        version: GovernanceProof::VERSION,
        purpose: ProofPurpose::OperatorRotation,
        signer_did: None,
        participant_id,
        timestamp,
        controller_did: None,
        new_operator: Some(new_operator.to_string()),
        new_controller_did: None,
        did_web_doc_hash: None,
        signature,
    };
    proof.to_bytes()
}

/// Verify an operator-rotation proof.
pub fn verify_operator_rotation_proof(
    proof_bytes: &[u8],
    expected_participant_id: u32,
    now: u64,
    max_skew: u64,
) -> Result<GovernanceProof, ChainOwnerError> {
    let proof = GovernanceProof::from_bytes(proof_bytes)?;
    validate_proof_header(
        &proof,
        ProofPurpose::OperatorRotation,
        expected_participant_id,
        now,
        max_skew,
    )?;
    let new_operator = proof
        .new_operator
        .as_deref()
        .ok_or_else(|| ChainOwnerError::InvalidOperatorSignature("missing new_operator".into()))?;
    let public_key = validate_operator(new_operator)
        .map_err(|error| ChainOwnerError::InvalidOperatorSignature(error.to_string()))?;
    let signing_input =
        operator_rotation_signing_input(expected_participant_id, new_operator, proof.timestamp);
    if !sr25519::verify(&public_key, &signing_input, &proof.signature) {
        return Err(ChainOwnerError::InvalidOperatorSignature(
            "operator rotation signature mismatch".into(),
        ));
    }
    Ok(proof)
}

/// Build a controller-DID rotation proof (signed by the new DID's `did:key`).
pub fn build_controller_did_proof(
    participant_id: u32,
    new_controller_did: &str,
    signer_did: &str,
    timestamp: u64,
    signature: Vec<u8>,
) -> Result<Vec<u8>, ChainOwnerError> {
    validate_controller_did(new_controller_did)?;
    if !signer_did.starts_with("did:key:") {
        return Err(ChainOwnerError::InvalidDidSignature(
            "signer_did must be did:key".into(),
        ));
    }
    let proof = GovernanceProof {
        version: GovernanceProof::VERSION,
        purpose: ProofPurpose::ControllerDidRotation,
        signer_did: Some(signer_did.to_string()),
        participant_id,
        timestamp,
        controller_did: None,
        new_operator: None,
        new_controller_did: Some(new_controller_did.to_string()),
        did_web_doc_hash: None,
        signature,
    };
    proof.to_bytes()
}

/// Verify a controller-DID rotation proof.
pub fn verify_controller_did_proof(
    proof_bytes: &[u8],
    expected_participant_id: u32,
    now: u64,
    max_skew: u64,
) -> Result<GovernanceProof, ChainOwnerError> {
    let proof = GovernanceProof::from_bytes(proof_bytes)?;
    validate_proof_header(
        &proof,
        ProofPurpose::ControllerDidRotation,
        expected_participant_id,
        now,
        max_skew,
    )?;
    let signer_did = proof
        .signer_did
        .as_deref()
        .ok_or_else(|| ChainOwnerError::InvalidDidSignature("missing signer_did".into()))?;
    let new_controller_did = proof
        .new_controller_did
        .as_deref()
        .ok_or_else(|| ChainOwnerError::InvalidDidSignature("missing new_controller_did".into()))?;
    if new_controller_did.starts_with("did:key:") && signer_did != new_controller_did {
        return Err(ChainOwnerError::InvalidDidSignature(
            "did:key controller rotation proof must be signed by the new controller DID".into(),
        ));
    }
    let public_key = decode_did_key_pubkey(signer_did)
        .map_err(|error| ChainOwnerError::InvalidDidSignature(error.to_string()))?;
    let signing_input = controller_did_rotation_signing_input(
        expected_participant_id,
        new_controller_did,
        proof.timestamp,
    );
    if !ed25519::verify(&public_key, &signing_input, &proof.signature) {
        return Err(ChainOwnerError::InvalidDidSignature(
            "controller DID rotation signature mismatch".into(),
        ));
    }
    Ok(proof)
}

/// Verify a `chain_sdk::did_sdk::DelegationAuthorization` envelope.
///
/// The chain owner independently verifies the signature; `did_sdk`'s
/// `DelegationAuthorization::verify` is not trusted as the authorization
/// decision.
pub fn verify_delegation_authorization(
    authorization_bytes: &[u8],
    expected_issuer_did: &str,
    expected_vc_hash: &str,
    expected_delegate_did: &str,
    expected_delegate_operator: &str,
    now: u64,
    max_skew: u64,
) -> Result<DelegationAuthorization, ChainOwnerError> {
    if !expected_issuer_did.starts_with("did:key:") {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "issuer_did must be did:key".into(),
        ));
    }
    if !expected_vc_hash.starts_with("blake2b:") || expected_vc_hash.len() != "blake2b:".len() + 64
    {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "vc_hash must be blake2b:<64 hex>".into(),
        ));
    }
    let authorization = DelegationAuthorization::from_bytes(authorization_bytes)
        .map_err(|error| ChainOwnerError::InvalidDelegationSignature(error.to_string()))?;
    if authorization.signer_did != expected_issuer_did {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "signer_did does not match issuer_did".into(),
        ));
    }
    if authorization.vc_hash != expected_vc_hash {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "vc_hash does not match".into(),
        ));
    }
    if authorization.delegate_did != expected_delegate_did {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "delegate_did does not match chain owner".into(),
        ));
    }
    if authorization.delegate_operator != expected_delegate_operator {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "delegate_operator does not match chain owner".into(),
        ));
    }
    validate_timestamp(authorization.timestamp, now, max_skew)?;
    let public_key = decode_did_key_pubkey(&authorization.signer_did)
        .map_err(|error| ChainOwnerError::InvalidDelegationSignature(error.to_string()))?;
    if !ed25519::verify(
        &public_key,
        &delegation_authorization_v1(
            &authorization.vc_hash,
            &authorization.delegate_did,
            &authorization.delegate_operator,
            authorization.timestamp,
        ),
        &authorization.signature,
    ) {
        return Err(ChainOwnerError::InvalidDelegationSignature(
            "delegation signature mismatch".into(),
        ));
    }
    Ok(authorization)
}

/// Encode a raw signature/envelope for an HTTP JSON field (lowercase hex).
pub fn encode_signature_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Stable fingerprint of exact governance proof/authorization bytes.
pub fn proof_fingerprint(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Decode a lowercase/uppercase hex string from an HTTP JSON field.
pub fn decode_signature_hex(value: &str) -> Result<Vec<u8>, ChainOwnerError> {
    if value.trim().is_empty() {
        return Err(ChainOwnerError::InvalidArgument("empty signature".into()));
    }
    hex::decode(value).map_err(|error| {
        ChainOwnerError::InvalidArgument(format!("invalid signature hex: {error}"))
    })
}

fn validate_proof_header(
    proof: &GovernanceProof,
    expected_purpose: ProofPurpose,
    expected_participant_id: u32,
    now: u64,
    max_skew: u64,
) -> Result<(), ChainOwnerError> {
    if proof.purpose != expected_purpose {
        return Err(ChainOwnerError::InvalidProof(format!(
            "purpose mismatch: expected {}, got {}",
            expected_purpose.as_str(),
            proof.purpose.as_str()
        )));
    }
    if proof.participant_id != expected_participant_id {
        return Err(ChainOwnerError::ParticipantIdMismatch {
            expected: expected_participant_id,
            actual: proof.participant_id,
        });
    }
    validate_timestamp(proof.timestamp, now, max_skew)
}

fn validate_timestamp(timestamp: u64, now: u64, max_skew: u64) -> Result<(), ChainOwnerError> {
    if timestamp <= now {
        if now - timestamp > max_skew {
            return Err(ChainOwnerError::ProofExpired);
        }
    } else if timestamp - now > max_skew {
        return Err(ChainOwnerError::ProofExpired);
    }
    Ok(())
}

/// Check an SS58 address without exposing the account id.
pub fn validate_ss58(value: &str) -> Result<(), ChainOwnerError> {
    ss58_to_account_id(value)
        .map(|_| ())
        .map_err(|error| ChainOwnerError::InvalidArgument(error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::did_sdk::DelegationAuthorization;
    use chain_sdk::keyvault_core::crypto::{encode_did_key, ss58_to_account_id};
    use chain_sdk::keyvault_core::{
        KeyAlgorithm, KeyId, KeyNamespace, KeyVault, MemoryKeystore, PublicKey,
    };
    use chain_sdk::{BusinessType, ChainRole};

    use super::*;
    use crate::governance::{
        delegated_anchor_payload_hash, normalize_registration_fields,
        operator_rotation_signing_input, registration_signing_input,
    };
    use crate::types::RegistrationFields;

    const NOW: u64 = 1_700_000_000;
    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
    const BOB: &str = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty";
    const VC_HASH: &str =
        "blake2b:0000000000000000000000000000000000000000000000000000000000000000";

    async fn ed_key() -> (MemoryKeystore, KeyId, String) {
        let vault = MemoryKeystore::new();
        let key = vault
            .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
            .await
            .unwrap();
        let public = vault.public_key(&key).await.unwrap();
        let PublicKey::Ed25519(bytes) = public else {
            panic!("expected ed25519");
        };
        (vault, key, encode_did_key(&bytes))
    }

    async fn sr_key() -> (MemoryKeystore, KeyId, String) {
        let vault = MemoryKeystore::new();
        let key = vault
            .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
            .await
            .unwrap();
        let ss58 = key.0.strip_prefix("chain-account/").unwrap().to_string();
        (vault, key, ss58)
    }

    async fn sign_ed(vault: &MemoryKeystore, key: &KeyId, payload: &[u8]) -> Vec<u8> {
        vault
            .sign_checked(
                key,
                payload,
                KeyNamespace::ParticipantDid,
                KeyAlgorithm::Ed25519,
            )
            .await
            .unwrap()
            .0
    }

    async fn sign_sr(vault: &MemoryKeystore, key: &KeyId, payload: &[u8]) -> Vec<u8> {
        vault
            .sign_checked(
                key,
                payload,
                KeyNamespace::ChainAccount,
                KeyAlgorithm::Sr25519,
            )
            .await
            .unwrap()
            .0
    }

    fn fields() -> RegistrationFields {
        normalize_registration_fields(&RegistrationFields {
            participant_id: 7,
            controller_did: "did:web:issuer.example.com".into(),
            operator: BOB.into(),
            chain_role: ChainRole::Issuer,
            business_types: vec![BusinessType::Warrant, BusinessType::EmailGateway],
            authorized_domains: vec!["b.example.com".into(), "a.example.com".into()],
        })
    }

    #[tokio::test]
    async fn registration_proof_roundtrip() {
        let fields = fields();
        let (vault, key, did) = ed_key().await;
        let signature = sign_ed(&vault, &key, &registration_signing_input(&fields).unwrap()).await;
        let bytes = build_registration_proof(&fields, &did, NOW, signature, None).unwrap();
        let proof = verify_registration_proof(&bytes, &fields, NOW + 5, 300).unwrap();
        assert_eq!(proof.participant_id, 7);
        assert_eq!(proof.purpose, ProofPurpose::ParticipantRegistration);
    }

    #[tokio::test]
    async fn registration_did_key_controller_binds_the_proof_signer() {
        let (vault, key, did) = ed_key().await;
        let mut fields = fields();
        fields.controller_did = did.clone();
        let signature = sign_ed(&vault, &key, &registration_signing_input(&fields).unwrap()).await;
        let bytes = build_registration_proof(&fields, &did, NOW, signature, None).unwrap();
        verify_registration_proof(&bytes, &fields, NOW, 300).unwrap();

        let (other_vault, other_key, other_did) = ed_key().await;
        let signature = sign_ed(
            &other_vault,
            &other_key,
            &registration_signing_input(&fields).unwrap(),
        )
        .await;
        let bytes = build_registration_proof(&fields, &other_did, NOW, signature, None).unwrap();
        assert!(matches!(
            verify_registration_proof(&bytes, &fields, NOW, 300),
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
    }

    #[tokio::test]
    async fn registration_proof_rejects_tamper() {
        let fields = fields();
        let (vault, key, did) = ed_key().await;
        let mut signature =
            sign_ed(&vault, &key, &registration_signing_input(&fields).unwrap()).await;
        signature[0] ^= 0x01;
        let bytes = build_registration_proof(&fields, &did, NOW, signature, None).unwrap();
        assert!(matches!(
            verify_registration_proof(&bytes, &fields, NOW, 300),
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
    }

    #[tokio::test]
    async fn registration_proof_rejects_wrong_id() {
        let fields = fields();
        let (vault, key, did) = ed_key().await;
        let signature = sign_ed(&vault, &key, &registration_signing_input(&fields).unwrap()).await;
        let bytes = build_registration_proof(&fields, &did, NOW, signature, None).unwrap();
        let mut wrong = fields.clone();
        wrong.participant_id = 8;
        assert!(matches!(
            verify_registration_proof(&bytes, &wrong, NOW, 300),
            Err(ChainOwnerError::ParticipantIdMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn registration_proof_rejects_expired() {
        let fields = fields();
        let (vault, key, did) = ed_key().await;
        let signature = sign_ed(&vault, &key, &registration_signing_input(&fields).unwrap()).await;
        let bytes = build_registration_proof(&fields, &did, NOW, signature, None).unwrap();
        assert!(matches!(
            verify_registration_proof(&bytes, &fields, NOW + 301, 300),
            Err(ChainOwnerError::ProofExpired)
        ));
    }

    #[tokio::test]
    async fn operator_rotation_proof_roundtrip() {
        let (vault, key, ss58) = sr_key().await;
        let signature = sign_sr(
            &vault,
            &key,
            &operator_rotation_signing_input(7, &ss58, NOW),
        )
        .await;
        let bytes = build_operator_rotation_proof(7, &ss58, NOW, signature).unwrap();
        let proof = verify_operator_rotation_proof(&bytes, 7, NOW + 1, 300).unwrap();
        assert_eq!(proof.new_operator.as_deref(), Some(ss58.as_str()));
    }

    #[tokio::test]
    async fn operator_rotation_proof_rejects_tamper() {
        let (vault, key, ss58) = sr_key().await;
        let mut signature = sign_sr(
            &vault,
            &key,
            &operator_rotation_signing_input(7, &ss58, NOW),
        )
        .await;
        signature[0] ^= 0x01;
        let bytes = build_operator_rotation_proof(7, &ss58, NOW, signature).unwrap();
        assert!(matches!(
            verify_operator_rotation_proof(&bytes, 7, NOW, 300),
            Err(ChainOwnerError::InvalidOperatorSignature(_))
        ));
    }

    #[tokio::test]
    async fn controller_did_proof_roundtrip() {
        let (vault, key, did) = ed_key().await;
        let new_did = "did:web:new.example.com";
        let signature = sign_ed(
            &vault,
            &key,
            &controller_did_rotation_signing_input(7, new_did, NOW),
        )
        .await;
        let bytes = build_controller_did_proof(7, new_did, &did, NOW, signature).unwrap();
        let proof = verify_controller_did_proof(&bytes, 7, NOW, 300).unwrap();
        assert_eq!(proof.new_controller_did.as_deref(), Some(new_did));
    }

    #[tokio::test]
    async fn controller_did_key_rotation_binds_the_proof_signer() {
        let (vault, key, did) = ed_key().await;
        let signature = sign_ed(
            &vault,
            &key,
            &controller_did_rotation_signing_input(7, &did, NOW),
        )
        .await;
        let bytes = build_controller_did_proof(7, &did, &did, NOW, signature).unwrap();
        verify_controller_did_proof(&bytes, 7, NOW, 300).unwrap();

        let (other_vault, other_key, other_did) = ed_key().await;
        let signature = sign_ed(
            &other_vault,
            &other_key,
            &controller_did_rotation_signing_input(7, &did, NOW),
        )
        .await;
        let bytes = build_controller_did_proof(7, &did, &other_did, NOW, signature).unwrap();
        assert!(matches!(
            verify_controller_did_proof(&bytes, 7, NOW, 300),
            Err(ChainOwnerError::InvalidDidSignature(_))
        ));
    }

    #[tokio::test]
    async fn delegation_authorization_roundtrip() {
        let (vault, key, did) = ed_key().await;
        let delegate_did = "did:web:identity.example.com:chain-owner";
        let signature = sign_ed(
            &vault,
            &key,
            &delegation_authorization_v1(VC_HASH, delegate_did, ALICE, NOW),
        )
        .await;
        let authorization = DelegationAuthorization {
            version: DelegationAuthorization::VERSION,
            vc_hash: VC_HASH.to_string(),
            delegate_did: delegate_did.to_string(),
            delegate_operator: ALICE.to_string(),
            timestamp: NOW,
            signer_did: did,
            signature,
        };
        let bytes = authorization.to_bytes().unwrap();
        let verified = verify_delegation_authorization(
            &bytes,
            &authorization.signer_did,
            VC_HASH,
            delegate_did,
            ALICE,
            NOW + 1,
            300,
        )
        .unwrap();
        assert_eq!(verified.vc_hash, VC_HASH);
    }

    #[tokio::test]
    async fn delegation_authorization_rejects_tampered_hash() {
        let (vault, key, did) = ed_key().await;
        let delegate_did = "did:web:identity.example.com:chain-owner";
        let signature = sign_ed(
            &vault,
            &key,
            &delegation_authorization_v1(VC_HASH, delegate_did, ALICE, NOW),
        )
        .await;
        let authorization = DelegationAuthorization {
            version: DelegationAuthorization::VERSION,
            vc_hash: VC_HASH.to_string(),
            delegate_did: delegate_did.to_string(),
            delegate_operator: ALICE.to_string(),
            timestamp: NOW,
            signer_did: did,
            signature,
        };
        let mut bytes = authorization.to_bytes().unwrap();
        // Flip one byte inside the JSON string (not the signature).
        let position = bytes
            .windows(VC_HASH.len())
            .position(|window| window == VC_HASH.as_bytes())
            .unwrap();
        bytes[position + VC_HASH.len() - 1] = b'1';
        assert!(matches!(
            verify_delegation_authorization(
                &bytes,
                &authorization.signer_did,
                VC_HASH,
                delegate_did,
                ALICE,
                NOW,
                300
            ),
            Err(ChainOwnerError::InvalidDelegationSignature(_))
        ));
    }

    #[test]
    fn signature_hex_roundtrip() {
        let bytes = vec![0u8, 1, 2, 254, 255];
        let encoded = encode_signature_hex(&bytes);
        assert_eq!(encoded, "000102feff");
        assert_eq!(decode_signature_hex(&encoded).unwrap(), bytes);
        assert!(decode_signature_hex("").is_err());
        assert!(decode_signature_hex("zz").is_err());
    }

    #[test]
    fn delegation_payload_hash_uses_d4() {
        let hash = delegated_anchor_payload_hash(
            "did:key:z6MkIssuer",
            "did:key:z6MkSubject",
            "EmailBindingVC",
            VC_HASH,
        )
        .unwrap();
        assert!(hash.starts_with("blake2b:"));
        assert_eq!(hash.len(), "blake2b:".len() + 64);
    }

    #[test]
    fn ss58_validation_helper() {
        assert!(validate_ss58(ALICE).is_ok());
        assert!(ss58_to_account_id(ALICE).is_ok());
        assert!(validate_ss58("bad").is_err());
    }
}
