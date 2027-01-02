//! chain-owner service attestation signer (Ed25519; seed or KeyVault-backed).

use std::sync::Arc;

use chain_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::keyvault_core::{
    FileKeystore, KeyAlgorithm, KeyId, KeyNamespace, KeyVault, PasswordSource, PublicKey,
    resolve_password,
};
use secrecy::SecretString;

use crate::config::AttestationSection;
use crate::error::ApiError;
use chain_sdk::did_sdk::host_lifecycle::{HostProof, HostProofMetadata};

#[derive(Clone)]
enum SigningKeyBackend {
    Seed([u8; 32]),
    Vault {
        vault: Arc<FileKeystore>,
        key_id: KeyId,
    },
}

/// Signing key used for `AnchorProof-v1` proofs.
#[derive(Clone)]
pub struct AttestationSigner {
    key: SigningKeyBackend,
    signer_did: String,
}

impl AttestationSigner {
    /// Parse the configured attestation key; an empty config means disabled.
    ///
    /// Production requires an explicit seed or an explicit KeyVault key id and
    /// never auto-selects/auto-generates a key.
    pub fn from_section(
        section: &AttestationSection,
        require_explicit: bool,
    ) -> Result<Option<Self>, ApiError> {
        if !section.key_vault_path.as_os_str().is_empty() {
            return Self::from_vault(section, require_explicit).map(Some);
        }
        if !section.key_id.trim().is_empty() {
            return Err(ApiError::config(
                "attestation.key_id requires attestation.key_vault_path",
            ));
        }
        let seed_hex = if !section.seed_env.trim().is_empty() {
            std::env::var(&section.seed_env).map_err(|_| {
                ApiError::config(format!(
                    "attestation seed environment variable {} is not set",
                    section.seed_env
                ))
            })?
        } else {
            section.seed_hex.clone()
        };
        if seed_hex.trim().is_empty() {
            if require_explicit {
                return Err(ApiError::config(
                    "production requires a configured attestation signer",
                ));
            }
            return Ok(None);
        }
        let bytes = hex::decode(seed_hex.trim())
            .map_err(|error| ApiError::config(format!("attestation seed hex: {error}")))?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| {
            ApiError::config("attestation seed must be exactly 32 bytes (64 hex chars)")
        })?;
        let signing_key = SigningKey::from_bytes(&seed);
        let public = signing_key.verifying_key().to_bytes();
        Ok(Some(Self {
            key: SigningKeyBackend::Seed(seed),
            signer_did: encode_did_key(&public),
        }))
    }

    fn from_vault(section: &AttestationSection, require_explicit: bool) -> Result<Self, ApiError> {
        if require_explicit && section.allow_auto_generate_password {
            return Err(ApiError::config(
                "production forbids auto-generated attestation keystore passwords",
            ));
        }
        let password = resolve_attestation_password(section)?;
        let vault = Arc::new(
            FileKeystore::new(section.key_vault_path.clone(), password)
                .map_err(|error| ApiError::config(format!("attestation keyvault: {error}")))?,
        );
        let key_id = if !section.key_id.trim().is_empty() {
            if KeyNamespace::from_key_id(section.key_id.trim()) != Some(KeyNamespace::Attestation) {
                return Err(ApiError::config(
                    "attestation.key_id must use the attestation/ namespace",
                ));
            }
            KeyId(section.key_id.trim().to_string())
        } else if require_explicit {
            return Err(ApiError::config(
                "production attestation FileKeystore requires an explicit attestation.key_id",
            ));
        } else {
            futures_executor::block_on(async {
                let mut keys = vault
                    .list_keys(Some(KeyNamespace::Attestation))
                    .await
                    .map_err(|error| ApiError::config(format!("attestation keys: {error}")))?;
                keys.sort_by(|left, right| left.0.cmp(&right.0));
                match keys.into_iter().next() {
                    Some(key) => Ok(key),
                    None => vault
                        .generate(KeyNamespace::Attestation, KeyAlgorithm::Ed25519)
                        .await
                        .map_err(|error| ApiError::config(format!("attestation keygen: {error}"))),
                }
            })?
        };
        let public = futures_executor::block_on(vault.public_key(&key_id))
            .map_err(|error| ApiError::config(format!("attestation public key: {error}")))?;
        let public = match public {
            PublicKey::Ed25519(bytes) => bytes,
            PublicKey::Sr25519(_) => {
                return Err(ApiError::config("attestation key must be Ed25519"));
            }
            PublicKey::X25519(_) => {
                return Err(ApiError::config("attestation key must be Ed25519"));
            }
        };
        Ok(Self {
            key: SigningKeyBackend::Vault { vault, key_id },
            signer_did: encode_did_key(&public),
        })
    }

    /// Signer DID (`did:key`) embedded in proofs.
    pub fn signer_did(&self) -> &str {
        &self.signer_did
    }

    /// Sign a Profile Host proof over the parsed payload using the configured signer.
    pub async fn sign_host_proof(
        &self,
        payload: serde_json::Value,
        domain: &str,
        nonce: &str,
        attested_at: u64,
    ) -> Result<HostProof, ApiError> {
        let mut proof = HostProof {
            payload,
            proof: HostProofMetadata {
                version: 1,
                domain: domain.to_string(),
                nonce: nonce.to_string(),
                attested_at,
                signer: self.signer_did.to_string(),
                signature: String::new(),
            },
        };
        let input = proof
            .signing_input()
            .map_err(|error| ApiError::internal(format!("HostProof signing input: {error}")))?;
        let signature = self.sign(&input).await?;
        proof.proof.signature = hex::encode(signature);
        proof
            .validate()
            .map_err(|error| ApiError::internal(format!("HostProof validation: {error}")))?;
        Ok(proof)
    }

    /// Sign an anchor attestation input.
    pub async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ApiError> {
        match &self.key {
            SigningKeyBackend::Seed(seed) => Ok(sign_with_seed(seed, message)),
            SigningKeyBackend::Vault { vault, key_id } => {
                let signature = vault
                    .sign_checked(
                        key_id,
                        message,
                        KeyNamespace::Attestation,
                        KeyAlgorithm::Ed25519,
                    )
                    .await
                    .map_err(|error| ApiError::internal(format!("attestation sign: {error}")))?;
                Ok(signature.0)
            }
        }
    }
}

fn resolve_attestation_password(section: &AttestationSection) -> Result<SecretString, ApiError> {
    if !section.password_env.trim().is_empty()
        && let Ok(password) = std::env::var(&section.password_env)
        && !password.is_empty()
    {
        return Ok(SecretString::from(password));
    }
    let source = if !section.password_file.as_os_str().is_empty() && section.password_file.exists()
    {
        PasswordSource::File(section.password_file.clone())
    } else if section.allow_auto_generate_password {
        PasswordSource::AutoGenerate {
            target_file: section.password_file.clone(),
        }
    } else {
        return Err(ApiError::config(
            "attestation keyvault password unavailable",
        ));
    };
    resolve_password(&source).map_err(|error| ApiError::config(error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
    use super::*;
    use chain_sdk::keyvault_core::crypto::{decode_did_key_pubkey, ed25519::verify};

    #[test]
    fn keyvault_signer_generates_reuses_and_signs() {
        let dir = tempfile::tempdir().unwrap();
        let password_file = dir.path().join("password");
        std::fs::write(&password_file, "test-password").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let section = AttestationSection {
            key_vault_path: dir.path().join("attestation-keys"),
            password_file,
            allow_auto_generate_password: false,
            ..Default::default()
        };
        let signer = AttestationSigner::from_section(&section, false)
            .unwrap()
            .expect("keyvault signer");
        let did = signer.signer_did().to_string();
        let signature = futures_executor::block_on(signer.sign(b"attestation-test")).unwrap();
        let public = decode_did_key_pubkey(&did).unwrap();
        assert!(verify(&public, b"attestation-test", &signature));

        let reopened = AttestationSigner::from_section(&section, false)
            .unwrap()
            .expect("reused keyvault signer");
        assert_eq!(reopened.signer_did(), did);
        let signature = futures_executor::block_on(reopened.sign(b"attestation-test")).unwrap();
        assert!(verify(&public, b"attestation-test", &signature));
    }

    #[test]
    fn production_requires_explicit_signer_and_key_id() {
        let dir = tempfile::tempdir().unwrap();
        let password_file = dir.path().join("password");
        std::fs::write(&password_file, "test-password").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let mut section = AttestationSection {
            key_vault_path: dir.path().join("attestation-keys"),
            password_file,
            allow_auto_generate_password: false,
            ..Default::default()
        };
        assert!(AttestationSigner::from_section(&section, true).is_err());

        let generated = AttestationSigner::from_section(&section, false)
            .unwrap()
            .expect("development generated signer");
        let vault = FileKeystore::new(
            section.key_vault_path.clone(),
            SecretString::from("test-password".to_owned()),
        )
        .unwrap();
        let keys =
            futures_executor::block_on(vault.list_keys(Some(KeyNamespace::Attestation))).unwrap();
        assert_eq!(keys.len(), 1);
        section.key_id = keys[0].0.clone();
        let explicit = AttestationSigner::from_section(&section, true)
            .unwrap()
            .expect("explicit production signer");
        assert_eq!(explicit.signer_did(), generated.signer_did());

        let seed_section = AttestationSection {
            seed_hex: "22".repeat(32),
            ..Default::default()
        };
        assert!(
            AttestationSigner::from_section(&seed_section, true)
                .unwrap()
                .is_some()
        );
    }
}
