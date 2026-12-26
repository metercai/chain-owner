//! Service configuration.
//!
//! Secrets/tokens are read from the environment; the TOML file only names the
//! environment variable.

use std::path::PathBuf;

use chain_sdk::{BusinessType, ChainRole};
use serde::Deserialize;

/// Public Substrate dev-account operators that must never be a production root.
const KNOWN_DEV_ROOTS: &[&str] = &[
    "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", // //Alice
    "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty", // //Bob
    "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeYum3PTXFy", // //Charlie
    "5HGjWAeFDfFCWPsjFQdVV2Msvz2XtMktvgocEZcCj68kUMaw", // //Dave
    "5CiPPseXPECbkjWCa6MnjNokrgYjMqmKndv2rSnekmSK2DjL", // //Eve
    "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y", // //Ferdie
];

/// Root service configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// HTTP/WS listener and root identity.
    pub service: ServiceSection,
    /// Persistence.
    pub storage: StorageSection,
    /// Audit options.
    pub audit: AuditSection,
    /// Event bus options.
    pub events: EventSection,
    /// Snapshot options.
    pub snapshot: SnapshotSection,
    /// Genesis participants.
    pub genesis: GenesisSection,
    /// Resolved admin token (not serialized).
    #[serde(skip)]
    pub admin_token: Option<String>,
    /// Delegated-anchor issuer policy.
    pub policy: PolicySection,
    /// chain-owner service attestation signer.
    pub attestation: AttestationSection,
    /// Chain-owner service's own process Host identity.
    pub host: HostSection,
    /// Chain-owner service HostBinding authority issuance (Service HostBindings).
    pub host_bindings: HostBindingsSection,
}

/// `[service]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServiceSection {
    /// Listen address.
    pub listen: String,
    /// Runtime profile: `development` or `production`.
    pub profile: String,
    /// Chain-owner operator.
    pub root_controller: String,
    /// Environment variable holding the admin token.
    pub admin_token_env: String,
    /// Maximum request body size.
    pub max_body_bytes: usize,
}

/// How the chain-owner service Host main obtains its runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    /// Open an already-initialized Host home. Missing/corrupt state fails closed.
    #[default]
    Open,
    /// Explicit one-time initialization of an empty Host home. Fails if state/seed exists.
    Initialize,
}

/// `[host]` — chain-owner service Host main/home.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HostSection {
    /// Whether this process runs a Host main/context.
    pub enabled: bool,
    /// Explicit existing host home. Never inferred or auto-created.
    pub home: PathBuf,
    /// Explicit open/initialize mode.
    pub mode: HostMode,
    /// Optional unified did-sdk Host store root. Defaults to `<home>/store`.
    pub store_root: PathBuf,
    /// Optional environment variable holding the Host store password. Defaults to
    /// did-sdk's `DID_SDK_STORE_PASSWORD`.
    pub store_password_env: String,
    /// Optional dedicated JSON file of AnchorProof trust-root did:keys used only when
    /// `mode = "initialize"`. Empty uses did-sdk's compiled bundle; `mode = "open"`
    /// reads the Host trust-roots document from the store only.
    pub trust_roots_file: PathBuf,
}

/// `[host_bindings]` — chain-owner service-issued HostBinding authority.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HostBindingsSection {
    /// Enable Service HostBinding offer/issue/status handling by this service.
    pub enabled: bool,
    /// The chain-owner's own ServiceID. When set, the process self-issues its own
    /// Service HostBinding and initial HostIdentityAnchor at startup (its Host home is
    /// exclusive to this process, so the Host proof can only be produced here).
    pub own_service_id: String,
}

/// `[storage]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageSection {
    /// Only `sqlite` is supported in v0.1.
    pub backend: String,
    /// SQLite URL (`sqlite://path`).
    pub url: String,
    /// SQLite busy timeout.
    pub busy_timeout_ms: u64,
}

/// `[audit]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuditSection {
    /// Enable audit.
    pub enabled: bool,
    /// Enable hash chaining.
    pub hash_chain: bool,
    /// Record failures as well as successes.
    pub log_failures: bool,
    /// Maximum query limit.
    pub max_query_limit: usize,
}

/// `[events]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EventSection {
    /// Broadcast buffer size.
    pub buffer: usize,
}

/// `[snapshot]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SnapshotSection {
    /// Include the audit log in snapshots.
    pub include_audit: bool,
}

/// `[genesis]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct GenesisSection {
    /// Chain-owner operator.
    pub root_controller: String,
    /// `if-empty` / `always` / `never`.
    pub mode: String,
    /// Pre-registered participants.
    pub participants: Vec<GenesisParticipant>,
    /// Anchor types seeded into the service state (M3 onboarding convenience).
    #[serde(default)]
    pub anchor_types: Vec<chain_sdk::AnchorType>,
}

/// One genesis participant.
#[derive(Debug, Clone, Deserialize)]
pub struct GenesisParticipant {
    /// Participant id.
    pub participant_id: u32,
    /// `did:web`.
    pub controller_did: String,
    /// SS58 operator.
    pub operator: String,
    /// Chain role.
    pub chain_role: ChainRole,
    /// Business types.
    #[serde(default)]
    pub business_types: Vec<BusinessType>,
    /// Authorized domains.
    #[serde(default)]
    pub authorized_domains: Vec<String>,
    /// Active flag.
    #[serde(default = "default_true")]
    pub active: bool,
}

/// `[attestation]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AttestationSection {
    /// 32-byte Ed25519 seed as 64 hex chars (development/config-file use).
    pub seed_hex: String,
    /// Environment variable holding the seed; takes precedence when set.
    pub seed_env: String,
    /// Optional FileKeystore directory; when set, attestation uses a KeyVault key.
    pub key_vault_path: PathBuf,
    /// Explicit attestation KeyId (required for FileKeystore in production).
    pub key_id: String,
    /// Environment variable holding the KeyVault password.
    pub password_env: String,
    /// KeyVault password file.
    pub password_file: PathBuf,
    /// Allow automatic POC password generation.
    pub allow_auto_generate_password: bool,
}

/// `[policy]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicySection {
    /// Allow any `did:key` issuer.
    pub allow_all_issuers: bool,
    /// Allowed VC types when `allow_all_issuers` is false.
    pub allowed_vc_types: Vec<String>,
}

impl Default for ServiceSection {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
            profile: "development".into(),
            root_controller: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
            admin_token_env: "CENTRALIZED_ADMIN_TOKEN".into(),
            max_body_bytes: 64 * 1024,
        }
    }
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            backend: "sqlite".into(),
            url: "sqlite://./data/centralized.db?mode=rwc".into(),
            busy_timeout_ms: 5_000,
        }
    }
}

impl Default for AuditSection {
    fn default() -> Self {
        Self {
            enabled: true,
            hash_chain: true,
            log_failures: true,
            max_query_limit: 1_000,
        }
    }
}

impl Default for EventSection {
    fn default() -> Self {
        Self { buffer: 1_024 }
    }
}

impl Default for SnapshotSection {
    fn default() -> Self {
        Self {
            include_audit: true,
        }
    }
}

impl Default for GenesisSection {
    fn default() -> Self {
        Self {
            root_controller: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into(),
            mode: "if-empty".into(),
            participants: Vec::new(),
            anchor_types: Vec::new(),
        }
    }
}

impl Default for PolicySection {
    fn default() -> Self {
        Self {
            allow_all_issuers: true,
            allowed_vc_types: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

impl ServiceConfig {
    /// Parse from TOML, resolve the admin token and validate.
    pub fn from_toml_str(raw: &str) -> Result<Self, crate::error::ApiError> {
        let mut config: Self = toml::from_str(raw)
            .map_err(|error| crate::error::ApiError::config(format!("parse TOML: {error}")))?;
        config.admin_token = std::env::var(&config.service.admin_token_env)
            .ok()
            .filter(|value| !value.is_empty());
        config.validate()?;
        Ok(config)
    }

    /// Load a configuration file.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, crate::error::ApiError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|error| {
            crate::error::ApiError::config(format!("read {}: {error}", path.display()))
        })?;
        Self::from_toml_str(&raw)
    }

    /// Load `CENTRALIZED_CONFIG` or `./centralized-chain.toml`.
    pub fn load_default() -> Result<Self, crate::error::ApiError> {
        let path = std::env::var("CENTRALIZED_CONFIG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "./centralized-chain.toml".to_string());
        Self::load(path)
    }

    /// Validate invariant configuration.
    pub fn validate(&self) -> Result<(), crate::error::ApiError> {
        if self.service.listen.trim().is_empty() {
            return Err(crate::error::ApiError::config("service.listen is required"));
        }
        if self.service.max_body_bytes == 0 {
            return Err(crate::error::ApiError::config(
                "service.max_body_bytes must be greater than zero",
            ));
        }
        if self.host.enabled && self.host.home.as_os_str().is_empty() {
            return Err(crate::error::ApiError::config(
                "host.home is required when [host].enabled = true",
            ));
        }
        if self.host_bindings.enabled && !self.host.enabled {
            return Err(crate::error::ApiError::config(
                "host_bindings.enabled requires host.enabled = true",
            ));
        }
        if self.storage.backend != "sqlite" {
            return Err(crate::error::ApiError::config(
                "v0.1 supports storage.backend = sqlite only",
            ));
        }
        if self.genesis.root_controller != self.service.root_controller {
            return Err(crate::error::ApiError::config(
                "service.root_controller and genesis.root_controller must match",
            ));
        }
        if !self.audit.enabled || !self.audit.hash_chain {
            return Err(crate::error::ApiError::config(
                "audit.enabled and audit.hash_chain must both be true in this release",
            ));
        }
        if self.service.profile != "development" && self.service.profile != "production" {
            return Err(crate::error::ApiError::config(
                "service.profile expects development|production",
            ));
        }
        if self.service.profile == "production" {
            if !self.host.enabled {
                return Err(crate::error::ApiError::config(
                    "production profile requires host.enabled = true",
                ));
            }
            if !self.host_bindings.enabled {
                return Err(crate::error::ApiError::config(
                    "production profile requires host_bindings.enabled = true",
                ));
            }
            if KNOWN_DEV_ROOTS.contains(&self.service.root_controller.as_str()) {
                return Err(crate::error::ApiError::config(
                    "production profile rejects known development root_controller keys",
                ));
            }
            let has_seed = !self.attestation.seed_hex.trim().is_empty()
                || !self.attestation.seed_env.trim().is_empty();
            let has_vault = !self.attestation.key_vault_path.as_os_str().is_empty();
            if !has_seed && !has_vault {
                return Err(crate::error::ApiError::config(
                    "production profile requires a configured attestation signer",
                ));
            }
            if has_vault && self.attestation.key_id.trim().is_empty() {
                return Err(crate::error::ApiError::config(
                    "production attestation FileKeystore requires an explicit attestation.key_id",
                ));
            }
            if self.attestation.allow_auto_generate_password {
                return Err(crate::error::ApiError::config(
                    "production profile forbids auto-generated attestation keystore passwords",
                ));
            }
        }
        if !self.attestation.key_id.trim().is_empty()
            && self.attestation.key_vault_path.as_os_str().is_empty()
        {
            return Err(crate::error::ApiError::config(
                "attestation.key_id requires attestation.key_vault_path",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        let mut dids = std::collections::HashSet::new();
        let mut operators = std::collections::HashSet::new();
        for participant in &self.genesis.participants {
            if !ids.insert(participant.participant_id) {
                return Err(crate::error::ApiError::config(format!(
                    "duplicate genesis participant_id {}",
                    participant.participant_id
                )));
            }
            if !dids.insert(participant.controller_did.clone()) {
                return Err(crate::error::ApiError::config(format!(
                    "duplicate genesis controller_did {}",
                    participant.controller_did
                )));
            }
            if !operators.insert(participant.operator.clone()) {
                return Err(crate::error::ApiError::config(format!(
                    "duplicate genesis operator {}",
                    participant.operator
                )));
            }
        }
        let root = self
            .genesis
            .participants
            .iter()
            .find(|participant| participant.operator == self.service.root_controller);
        let Some(root) = root else {
            return Err(crate::error::ApiError::config(
                "root_controller must be a genesis participant",
            ));
        };
        if root.chain_role != ChainRole::ChainOwner || !root.active {
            return Err(crate::error::ApiError::config(
                "root_controller must be an active ChainOwner participant",
            ));
        }
        if self.genesis.mode != "if-empty"
            && self.genesis.mode != "always"
            && self.genesis.mode != "never"
        {
            return Err(crate::error::ApiError::config(
                "genesis.mode expects if-empty|always|never",
            ));
        }
        Ok(())
    }

    /// Resolve whether an issuer may authorise `vc_type`.
    pub fn issuer_allowed(&self, vc_type: &str) -> bool {
        self.policy.allow_all_issuers
            || self
                .policy
                .allowed_vc_types
                .iter()
                .any(|value| value == vc_type)
    }

    /// Admin token, if configured.
    pub fn admin_token(&self) -> Option<&str> {
        self.admin_token.as_deref()
    }

    /// Whether the production profile is active.
    pub fn is_production(&self) -> bool {
        self.service.profile == "production"
    }
}
