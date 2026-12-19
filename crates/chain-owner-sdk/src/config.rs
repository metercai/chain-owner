//! Chain-owner SDK configuration.
//!
//! Priority: explicit values > `CHAIN_OWNER_*` environment variables > TOML >
//! defaults. Passwords are resolved only for `file-keystore`: env →
//! `password_file` → auto-generate (disabled by default) → error.

use std::path::{Path, PathBuf};

use chain_sdk::KeyVaultConfig;
use chain_sdk::config::{
    Capabilities, ChainSdkConfig, ChainSdkMode, DidConfig, MockConfig, ParticipantConfig, SdkRole,
};
use chain_sdk::keyvault_core::{PasswordSource, resolve_password};
use secrecy::SecretString;
use serde::Deserialize;

use crate::error::ChainOwnerError;
use crate::governance::{validate_controller_did, validate_operator};
use crate::types::OwnerIdentity;

/// Issuer policy for delegated anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerPolicy {
    /// If true, any `did:key` issuer is allowed (POC default).
    pub allow_all_issuers: bool,
    /// If `allow_all_issuers` is false, only these VC types are allowed.
    pub allowed_vc_types: Vec<String>,
}

impl Default for IssuerPolicy {
    fn default() -> Self {
        Self {
            allow_all_issuers: true,
            allowed_vc_types: Vec::new(),
        }
    }
}

impl IssuerPolicy {
    /// Decide whether `issuer_did` may authorise an anchor of `vc_type`.
    ///
    /// `issuer_did` is checked by the caller; this policy only covers VC types.
    pub fn allows(&self, _issuer_did: &str, vc_type: &str) -> bool {
        self.allow_all_issuers || self.allowed_vc_types.iter().any(|value| value == vc_type)
    }
}

/// Resolved chain-owner SDK configuration.
#[derive(Debug, Clone)]
pub struct ChainOwnerConfig {
    /// Backend mode.
    pub mode: ChainSdkMode,
    /// Chain-owner identity.
    pub owner: OwnerIdentity,
    /// Two-key vault configuration.
    pub key_vault: KeyVaultConfig,
    /// `did-sdk<Server>` VC storage directory (managed by did-sdk).
    pub did_vc_storage_path: PathBuf,
    /// Optional Mock state persistence path.
    pub mock_state_path: Option<PathBuf>,
    /// Centralized endpoint.
    pub centralized_endpoint: String,
    /// Chain RPC endpoint (POC health only).
    pub chain_endpoint: String,
    /// Require a finalized node for Chain mode.
    pub require_finalized_node: bool,
    /// `get_anchor` TTL cache.
    pub cache_ttl_secs: u64,
    /// Pinned G8 attestation signer (`did:key`) for verified chain-sdk reads.
    ///
    /// The root is used by the wrapped chain-sdk for anchor attestation
    /// verification. It must be configured out-of-band; `/health` is discovery
    /// only and must never be used to learn a trust root.
    pub attestation_trust_root: Option<String>,
    /// Delegated-anchor issuer policy.
    pub policy: IssuerPolicy,
    /// Resolved keystore password (never serialized/logged).
    pub resolved_password: Option<SecretString>,
}

impl Default for ChainOwnerConfig {
    fn default() -> Self {
        let key_vault = KeyVaultConfig {
            password_env: "CHAIN_OWNER_KEYSTORE_PASSWORD".into(),
            ..Default::default()
        };
        Self {
            mode: ChainSdkMode::Mock,
            owner: OwnerIdentity {
                participant_id: 0,
                controller_did: "did:web:identity.example.com:chain-owner".into(),
                operator: String::new(),
            },
            key_vault,
            did_vc_storage_path: PathBuf::from("./chain-owner-vc-store"),
            mock_state_path: None,
            centralized_endpoint: "http://127.0.0.1:8080".into(),
            chain_endpoint: "ws://127.0.0.1:9944".into(),
            require_finalized_node: true,
            cache_ttl_secs: 300,
            attestation_trust_root: None,
            policy: IssuerPolicy::default(),
            resolved_password: None,
        }
    }
}

impl ChainOwnerConfig {
    /// Parse configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ChainOwnerError> {
        let file: FileConfig = toml::from_str(raw)
            .map_err(|error| ChainOwnerError::ConfigError(format!("parse TOML: {error}")))?;
        let mut config = Self::default();
        if let Some(section) = file.chain_owner_sdk {
            config.apply_file(section)?;
        }
        config.apply_env()?;
        config.validate()?;
        config.resolve_password()?;
        Ok(config)
    }

    /// Load configuration from a file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ChainOwnerError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|error| {
            ChainOwnerError::ConfigError(format!("read {}: {error}", path.display()))
        })?;
        Self::from_toml_str(&raw)
    }

    /// Load the file named by `CHAIN_OWNER_CONFIG_FILE`, or the default path.
    pub fn load_default() -> Result<Self, ChainOwnerError> {
        let path = std::env::var("CHAIN_OWNER_CONFIG_FILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./chain-owner-sdk.toml"));
        Self::load(path)
    }

    /// Convert to the inner `chain-sdk` configuration (role fixed to Issuer).
    pub fn to_chain_sdk_config(&self) -> ChainSdkConfig {
        ChainSdkConfig {
            mode: self.mode,
            role: SdkRole::Issuer,
            participant_id: self.owner.participant_id,
            key_vault: self.key_vault.clone(),
            participant: ParticipantConfig {
                controller_did: self.owner.controller_did.clone(),
            },
            did: DidConfig {
                vc_storage_path: self.did_vc_storage_path.clone(),
            },
            mock: MockConfig {
                state_path: self.mock_state_path.clone(),
            },
            capabilities: Capabilities {
                did_resolution: true,
                vc_wallet: false,
                issuer_signing: true,
            },
            centralized_endpoint: self.centralized_endpoint.clone(),
            chain_endpoint: self.chain_endpoint.clone(),
            require_finalized_node: self.require_finalized_node,
            cache_ttl_secs: self.cache_ttl_secs,
            attestation_trust_root: self.attestation_trust_root.clone(),
            resolved_password: self.resolved_password.clone(),
            ..Default::default()
        }
    }

    fn apply_file(&mut self, section: FileSection) -> Result<(), ChainOwnerError> {
        if let Some(mode) = section.mode {
            self.mode = parse_mode(&mode)?;
        }
        if let Some(owner) = section.owner {
            if let Some(value) = owner.participant_id {
                self.owner.participant_id = value;
            }
            if let Some(value) = owner.controller_did {
                self.owner.controller_did = value;
            }
            if let Some(value) = owner.operator {
                self.owner.operator = value;
            }
        }
        if let Some(kv) = section.key_vault {
            if let Some(value) = kv.scheme {
                self.key_vault.scheme = value;
            }
            if let Some(value) = kv.path {
                self.key_vault.path = value;
            }
            if let Some(value) = kv.password_env {
                self.key_vault.password_env = value;
            }
            if let Some(value) = kv.password_file {
                self.key_vault.password_file = value;
            }
            if let Some(value) = kv.allow_auto_generate_password {
                self.key_vault.allow_auto_generate_password = value;
            }
            if let Some(keys) = kv.keys {
                if let Some(value) = keys.operator {
                    self.key_vault.keys.operator = value;
                }
                if let Some(value) = keys.participant_did {
                    self.key_vault.keys.participant_did = value;
                }
            }
        }
        if let Some(chain_sdk) = section.chain_sdk {
            if let Some(value) = chain_sdk.cache_ttl_secs {
                self.cache_ttl_secs = value;
            }
            if let Some(value) = chain_sdk.attestation_trust_root {
                self.attestation_trust_root = Some(value);
            }
            if let Some(did) = chain_sdk.did {
                if let Some(value) = did.vc_storage_path {
                    self.did_vc_storage_path = value;
                }
            }
            if let Some(mock) = chain_sdk.mock {
                if let Some(value) = mock.state_path {
                    self.mock_state_path = Some(value);
                }
            }
        }
        if let Some(value) = section.centralized.and_then(|value| value.endpoint) {
            self.centralized_endpoint = value;
        }
        if let Some(chain) = section.chain {
            if let Some(value) = chain.endpoint {
                self.chain_endpoint = value;
            }
            if let Some(value) = chain.require_finalized_node {
                self.require_finalized_node = value;
            }
        }
        if let Some(policy) = section.policy {
            self.policy = IssuerPolicy {
                allow_all_issuers: policy.allow_all_issuers.unwrap_or(true),
                allowed_vc_types: policy.allowed_vc_types.unwrap_or_default(),
            };
        }
        Ok(())
    }

    fn apply_env(&mut self) -> Result<(), ChainOwnerError> {
        if let Some(value) = env_string("CHAIN_OWNER_MODE") {
            self.mode = parse_mode(&value)?;
        }
        if let Some(value) = env_parse::<u32>("CHAIN_OWNER_PARTICIPANT_ID")? {
            self.owner.participant_id = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_CONTROLLER_DID") {
            self.owner.controller_did = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_OPERATOR") {
            self.owner.operator = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_KEYVAULT_SCHEME") {
            self.key_vault.scheme = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_KEYVAULT_PATH") {
            self.key_vault.path = PathBuf::from(value);
        }
        if let Some(value) = env_string("CHAIN_OWNER_KEYVAULT_PASSWORD_FILE") {
            self.key_vault.password_file = PathBuf::from(value);
        }
        if let Some(value) = env_string("CHAIN_OWNER_OPERATOR_KEY_ID") {
            self.key_vault.keys.operator = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_PARTICIPANT_DID_KEY_ID") {
            self.key_vault.keys.participant_did = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_DID_VC_STORAGE_PATH") {
            self.did_vc_storage_path = PathBuf::from(value);
        }
        if let Some(value) = env_string("CHAIN_OWNER_MOCK_STATE_PATH") {
            self.mock_state_path = Some(PathBuf::from(value));
        }
        if let Some(value) = env_string("CHAIN_OWNER_CENTRALIZED_ENDPOINT") {
            self.centralized_endpoint = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_CHAIN_ENDPOINT") {
            self.chain_endpoint = value;
        }
        if let Some(value) = env_bool("CHAIN_OWNER_REQUIRE_FINALIZED")? {
            self.require_finalized_node = value;
        }
        if let Some(value) = env_parse::<u64>("CHAIN_OWNER_CACHE_TTL_SECS")? {
            self.cache_ttl_secs = value;
        }
        if let Some(value) = env_string("CHAIN_OWNER_ATTESTATION_TRUST_ROOT") {
            self.attestation_trust_root = Some(value);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ChainOwnerError> {
        validate_controller_did(&self.owner.controller_did)?;
        validate_operator(&self.owner.operator)?;
        if self.key_vault.scheme.trim().is_empty() {
            return Err(ChainOwnerError::ConfigError(
                "key_vault.scheme must not be empty".into(),
            ));
        }
        if self.key_vault.keys.operator.trim().is_empty()
            || self.key_vault.keys.participant_did.trim().is_empty()
        {
            return Err(ChainOwnerError::ConfigError(
                "key_vault.keys.operator and participant_did are required".into(),
            ));
        }
        if let Some(root) = self.attestation_trust_root.as_deref() {
            if root.trim().is_empty() {
                return Err(ChainOwnerError::ConfigError(
                    "attestation_trust_root must not be empty".into(),
                ));
            }
            chain_sdk::keyvault_core::crypto::decode_did_key_pubkey(root).map_err(|error| {
                ChainOwnerError::ConfigError(format!(
                    "invalid attestation_trust_root {root}: {error}"
                ))
            })?;
        }
        match self.mode {
            ChainSdkMode::Centralized if self.centralized_endpoint.trim().is_empty() => Err(
                ChainOwnerError::ConfigError("centralized mode requires an endpoint".into()),
            ),
            _ => Ok(()),
        }
    }

    fn resolve_password(&mut self) -> Result<(), ChainOwnerError> {
        if self.key_vault.scheme != "file-keystore" {
            self.resolved_password = None;
            return Ok(());
        }
        if let Ok(value) = std::env::var(&self.key_vault.password_env) {
            if !value.is_empty() {
                self.resolved_password = Some(SecretString::from(value));
                return Ok(());
            }
        }
        if self.key_vault.password_file.exists() {
            self.resolved_password = Some(
                resolve_password(&PasswordSource::File(self.key_vault.password_file.clone()))
                    .map_err(|error| ChainOwnerError::ConfigError(error.to_string()))?,
            );
            return Ok(());
        }
        if self.key_vault.allow_auto_generate_password {
            if let Some(parent) = self.key_vault.password_file.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    ChainOwnerError::ConfigError(format!("create password dir: {error}"))
                })?;
            }
            self.resolved_password = Some(
                resolve_password(&PasswordSource::AutoGenerate {
                    target_file: self.key_vault.password_file.clone(),
                })
                .map_err(|error| ChainOwnerError::ConfigError(error.to_string()))?,
            );
            return Ok(());
        }
        Err(ChainOwnerError::ConfigError(format!(
            "keystore password unavailable: set {} or create {}",
            self.key_vault.password_env,
            self.key_vault.password_file.display()
        )))
    }
}

fn parse_mode(value: &str) -> Result<ChainSdkMode, ChainOwnerError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(ChainSdkMode::Mock),
        "centralized" => Ok(ChainSdkMode::Centralized),
        other => Err(ChainOwnerError::ConfigError(format!(
            "mode expects mock|centralized, got {other}"
        ))),
    }
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn env_parse<T>(name: &str) -> Result<Option<T>, ChainOwnerError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env_string(name) {
        Some(value) => value
            .parse::<T>()
            .map(Some)
            .map_err(|error| ChainOwnerError::ConfigError(format!("{name}: {error}"))),
        None => Ok(None),
    }
}

fn env_bool(name: &str) -> Result<Option<bool>, ChainOwnerError> {
    let Some(value) = env_string(name) else {
        return Ok(None);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        other => Err(ChainOwnerError::ConfigError(format!(
            "{name} expects bool, got {other}"
        ))),
    }
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    chain_owner_sdk: Option<FileSection>,
}

#[derive(Debug, Default, Deserialize)]
struct FileSection {
    mode: Option<String>,
    owner: Option<FileOwner>,
    key_vault: Option<FileKeyVault>,
    chain_sdk: Option<FileChainSdk>,
    centralized: Option<FileEndpoint>,
    chain: Option<FileChain>,
    policy: Option<FilePolicy>,
}

#[derive(Debug, Default, Deserialize)]
struct FileOwner {
    participant_id: Option<u32>,
    controller_did: Option<String>,
    operator: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FileKeyVault {
    scheme: Option<String>,
    path: Option<PathBuf>,
    password_env: Option<String>,
    password_file: Option<PathBuf>,
    allow_auto_generate_password: Option<bool>,
    keys: Option<FileKeys>,
}

#[derive(Debug, Default, Deserialize)]
struct FileKeys {
    operator: Option<String>,
    participant_did: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FileChainSdk {
    cache_ttl_secs: Option<u64>,
    attestation_trust_root: Option<String>,
    did: Option<FileDid>,
    mock: Option<FileMock>,
}

#[derive(Debug, Default, Deserialize)]
struct FileDid {
    vc_storage_path: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct FileMock {
    state_path: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct FileEndpoint {
    endpoint: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FileChain {
    endpoint: Option<String>,
    require_finalized_node: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct FilePolicy {
    allow_all_issuers: Option<bool>,
    allowed_vc_types: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use chain_sdk::config::SdkRole;

    use super::*;

    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

    fn sample() -> String {
        format!(
            r#"
[chain_owner_sdk]
mode = "centralized"

[chain_owner_sdk.owner]
participant_id = 0
controller_did = "did:web:identity.example.com:chain-owner"
operator = "{ALICE}"

[chain_owner_sdk.key_vault]
scheme = "memory-keystore"
password_env = "CHAIN_OWNER_KEYSTORE_PASSWORD"

[chain_owner_sdk.key_vault.keys]
operator = "chain-account/{ALICE}"
participant_did = "participant-did/did_key_z6Mk"

[chain_owner_sdk.chain_sdk]
cache_ttl_secs = 120
[chain_owner_sdk.chain_sdk.did]
vc_storage_path = "./vc"
[chain_owner_sdk.chain_sdk.mock]
state_path = "./mock.json"

[chain_owner_sdk.centralized]
endpoint = "http://127.0.0.1:8080"

[chain_owner_sdk.chain]
endpoint = "ws://127.0.0.1:9944"
require_finalized_node = false

[chain_owner_sdk.policy]
allow_all_issuers = false
allowed_vc_types = ["EmailBindingVC"]
"#
        )
    }

    #[test]
    fn parses_full_config() {
        let config = ChainOwnerConfig::from_toml_str(&sample()).unwrap();
        assert_eq!(config.mode, ChainSdkMode::Centralized);
        assert_eq!(config.owner.participant_id, 0);
        assert_eq!(config.owner.operator, ALICE);
        assert_eq!(config.key_vault.scheme, "memory-keystore");
        assert_eq!(config.cache_ttl_secs, 120);
        assert_eq!(config.did_vc_storage_path, PathBuf::from("./vc"));
        assert_eq!(config.mock_state_path, Some(PathBuf::from("./mock.json")));
        assert_eq!(config.centralized_endpoint, "http://127.0.0.1:8080");
        assert!(!config.require_finalized_node);
        assert!(!config.policy.allow_all_issuers);
        assert!(config.policy.allows("did:key:z", "EmailBindingVC"));
        assert!(!config.policy.allows("did:key:z", "IDCardVC"));
    }

    #[test]
    fn to_chain_sdk_config_is_issuer() {
        let config = ChainOwnerConfig::from_toml_str(&sample()).unwrap();
        let chain = config.to_chain_sdk_config();
        assert_eq!(chain.role, SdkRole::Issuer);
        assert_eq!(chain.participant_id, 0);
        assert_eq!(
            chain.participant.controller_did,
            config.owner.controller_did
        );
        assert!(chain.capabilities.issuer_signing);
        assert_eq!(chain.centralized_endpoint, config.centralized_endpoint);
    }

    #[test]
    fn memory_keystore_needs_no_password() {
        let config = ChainOwnerConfig::from_toml_str(&sample()).unwrap();
        assert!(config.resolved_password.is_none());
    }

    #[test]
    fn rejects_invalid_mode() {
        let raw = sample().replace("mode = \"centralized\"", "mode = \"bogus\"");
        assert!(matches!(
            ChainOwnerConfig::from_toml_str(&raw),
            Err(ChainOwnerError::ConfigError(_))
        ));
    }

    #[test]
    fn rejects_non_web_owner_did() {
        let raw = sample().replace(
            "did:web:identity.example.com:chain-owner",
            "did:key:z6MkOwner",
        );
        assert!(matches!(
            ChainOwnerConfig::from_toml_str(&raw),
            Err(ChainOwnerError::InvalidArgument(_))
        ));
    }

    #[test]
    fn default_policy_allows_all() {
        let policy = IssuerPolicy::default();
        assert!(policy.allows("did:key:z", "AnyVC"));
    }

    #[test]
    fn parses_attestation_trust_root_and_passes_it_through() {
        let signer =
            chain_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
        let root =
            chain_sdk::keyvault_core::crypto::encode_did_key(&signer.verifying_key().to_bytes());
        let raw = sample().replace(
            "[chain_owner_sdk.chain_sdk]\ncache_ttl_secs = 120",
            &format!(
                "[chain_owner_sdk.chain_sdk]\ncache_ttl_secs = 120\nattestation_trust_root = \"{root}\""
            ),
        );
        let config = ChainOwnerConfig::from_toml_str(&raw).unwrap();
        assert_eq!(
            config.attestation_trust_root.as_deref(),
            Some(root.as_str())
        );
        assert_eq!(
            config
                .to_chain_sdk_config()
                .attestation_trust_root
                .as_deref(),
            Some(root.as_str())
        );
    }

    #[test]
    fn rejects_invalid_attestation_trust_root() {
        let raw = sample().replace(
            "[chain_owner_sdk.chain_sdk]\ncache_ttl_secs = 120",
            "[chain_owner_sdk.chain_sdk]\ncache_ttl_secs = 120\nattestation_trust_root = \"did:key:not-a-key\"",
        );
        assert!(matches!(
            ChainOwnerConfig::from_toml_str(&raw),
            Err(ChainOwnerError::ConfigError(_))
        ));
    }
}
