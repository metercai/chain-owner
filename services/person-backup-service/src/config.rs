//! Configuration for the independent Person Backup Service.
//!
//! The service is disabled by default. Enabling it is an operator decision via
//! `[service] enabled = true`; limits are service configuration, not a trust
//! root and never change the encryption scheme. Every write additionally
//! requires an online current-Host check against the configured chain-owner,
//! whose attestation trust root is pinned here and never taken from a request,
//! response, or header.

use did_sdk::crypto::decode_did_key_pubkey;
use serde::Deserialize;

/// Complete configuration for the Person Backup Service.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PersonBackupConfig {
    /// Process and feature-flag settings.
    pub service: ServiceSection,
    /// Dedicated service-owned SQLite data store.
    pub storage: StorageSection,
    /// Quota and retention limits.
    pub limits: LimitsSection,
    /// Online current-Host verification configuration.
    pub chain_owner: ChainOwnerSection,
}

/// Service process settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceSection {
    /// Feature flag: the service refuses to start unless this is true.
    pub enabled: bool,
    /// Loopback listen address.
    pub listen: String,
    /// Maximum accepted clock skew for signed requests, in seconds.
    pub request_skew_secs: u64,
    /// Maximum authenticated requests per signer per fixed window.
    pub rate_limit_v2_requests_per_window: u64,
    /// Fixed window length for per-signer rate limiting, in seconds.
    pub rate_limit_v2_window_secs: u64,
    /// Maximum number of per-signer rate-limit buckets retained in memory.
    pub rate_limit_v2_max_signers: usize,
}

impl Default for ServiceSection {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:18092".to_string(),
            request_skew_secs: 300,
            rate_limit_v2_requests_per_window: 120,
            rate_limit_v2_window_secs: 60,
            rate_limit_v2_max_signers: 4096,
        }
    }
}

/// Dedicated data store settings (never the chain-owner database).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageSection {
    /// SQLite database path owned by this service.
    pub path: String,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            path: "person-backups.sqlite".to_string(),
        }
    }
}

/// Request-body and per-collection quota limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    /// Upper bound for the service-wide HTTP body limit
    /// (the router uses max(max_identity_bytes, max_full_bytes)).
    pub max_identity_bytes: u64,
    /// Upper bound for the service-wide HTTP body limit
    /// (the router uses max(max_identity_bytes, max_full_bytes)).
    pub max_full_bytes: u64,
    /// Maximum accepted catalog_revision per backup_set_id.
    pub max_v2_catalog_revisions: u64,
    /// Maximum retained identity snapshots per backup_set_id.
    pub max_v2_identity_snapshots: u64,
    /// Maximum retained private blocks per backup_set_id.
    pub max_v2_private_blocks: u64,
    /// Maximum raw HTTP body bytes for one identity snapshot PUT.
    pub max_v2_identity_object_bytes: u64,
    /// Maximum raw HTTP body bytes for one private block PUT.
    pub max_v2_private_block_bytes: u64,
    /// Maximum total stored bytes (catalog and object JSON) per backup_set_id.
    pub max_v2_collection_total_bytes: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_identity_bytes: 1_048_576,
            max_full_bytes: 67_108_864,
            max_v2_catalog_revisions: 4096,
            max_v2_identity_snapshots: 1024,
            max_v2_private_blocks: 16_384,
            max_v2_identity_object_bytes: 1_048_576,
            max_v2_private_block_bytes: 16_777_216,
            max_v2_collection_total_bytes: 268_435_456,
        }
    }
}

/// Online current-Host verification configuration.
///
/// `endpoint` and `attestation_trust_root` are required when the service is
/// enabled. The trust root is an Ed25519 did:key pinned from this configuration
/// only; it is never accepted from a request, response, or header.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChainOwnerSection {
    /// Base URL of the chain-owner HTTP API. Writes call
    /// `POST {endpoint}/host-operations/verify`.
    pub endpoint: String,
    /// Pinned Ed25519 did:key trust root for chain-owner attestations.
    pub attestation_trust_root: String,
    /// Per-write verification timeout in milliseconds.
    pub timeout_ms: u64,
}

impl Default for ChainOwnerSection {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            attestation_trust_root: String::new(),
            timeout_ms: 5_000,
        }
    }
}

fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(endpoint)
        .map_err(|error| format!("chain_owner.endpoint is not a valid URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("chain_owner.endpoint must use http or https".into());
    }
    if url.host_str().is_none() {
        return Err("chain_owner.endpoint must include a host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("chain_owner.endpoint must not embed credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("chain_owner.endpoint must not contain a query or fragment".into());
    }
    Ok(())
}

impl PersonBackupConfig {
    /// Parse a TOML configuration. Missing fields take documented defaults.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text)
            .map_err(|error| format!("invalid Person Backup Service config: {error}"))
    }

    /// Validate configuration invariants before binding a listener.
    pub fn validate(&self) -> Result<(), String> {
        if self.service.listen.trim().is_empty() {
            return Err("service.listen must not be empty".into());
        }
        if self.service.request_skew_secs == 0 || self.service.request_skew_secs > 3_600 {
            return Err("service.request_skew_secs must be 1..=3600".into());
        }
        if self.storage.path.trim().is_empty() {
            return Err("storage.path must not be empty".into());
        }
        if self.limits.max_identity_bytes == 0 || self.limits.max_full_bytes == 0 {
            return Err("max_identity_bytes and max_full_bytes must be > 0".into());
        }
        if self.limits.max_full_bytes < self.limits.max_identity_bytes {
            return Err("max_full_bytes must be >= max_identity_bytes".into());
        }
        if self.limits.max_v2_catalog_revisions == 0
            || self.limits.max_v2_identity_snapshots == 0
            || self.limits.max_v2_private_blocks == 0
            || self.limits.max_v2_identity_object_bytes == 0
            || self.limits.max_v2_private_block_bytes == 0
            || self.limits.max_v2_collection_total_bytes == 0
        {
            return Err("max_v2_* quotas must be > 0".into());
        }
        if self.service.rate_limit_v2_requests_per_window == 0
            || self.service.rate_limit_v2_window_secs == 0
            || self.service.rate_limit_v2_max_signers == 0
        {
            return Err("rate_limit_v2_* settings must be > 0".into());
        }
        if self.chain_owner.timeout_ms == 0 || self.chain_owner.timeout_ms > 60_000 {
            return Err("chain_owner.timeout_ms must be 1..=60000".into());
        }
        let endpoint = self.chain_owner.endpoint.trim();
        let trust_root = self.chain_owner.attestation_trust_root.trim();
        let endpoint_present = !endpoint.is_empty();
        let trust_root_present = !trust_root.is_empty();
        if self.service.enabled && (!endpoint_present || !trust_root_present) {
            return Err(
                "chain_owner.endpoint and chain_owner.attestation_trust_root are required when service.enabled=true"
                    .into(),
            );
        }
        if endpoint_present != trust_root_present {
            return Err(
                "chain_owner.endpoint and chain_owner.attestation_trust_root must be configured together"
                    .into(),
            );
        }
        if endpoint_present {
            validate_endpoint(endpoint)?;
        }
        if trust_root_present {
            decode_did_key_pubkey(trust_root).map_err(|error| {
                format!("chain_owner.attestation_trust_root must be an Ed25519 did:key: {error}")
            })?;
        }
        Ok(())
    }

    /// Maximum raw HTTP envelope body the router will admit.
    #[must_use]
    pub fn body_limit(&self) -> u64 {
        self.limits
            .max_identity_bytes
            .max(self.limits.max_full_bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const TEST_TRUST_ROOT: &str = "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S";

    fn enabled_toml(chain_owner: &str) -> String {
        format!(
            "[service]\nenabled = true\nlisten = \"127.0.0.1:18092\"\n[chain_owner]\n{chain_owner}\n"
        )
    }

    #[test]
    fn defaults_are_disabled_and_have_documented_limits() {
        let config = PersonBackupConfig::default();
        assert!(!config.service.enabled);
        assert_eq!(config.service.listen, "127.0.0.1:18092");
        assert_eq!(config.service.request_skew_secs, 300);
        assert_eq!(config.limits.max_identity_bytes, 1_048_576);
        assert_eq!(config.limits.max_full_bytes, 67_108_864);
        assert_eq!(config.limits.max_v2_catalog_revisions, 4096);
        assert_eq!(config.limits.max_v2_identity_snapshots, 1024);
        assert_eq!(config.limits.max_v2_private_blocks, 16_384);
        assert_eq!(config.limits.max_v2_identity_object_bytes, 1_048_576);
        assert_eq!(config.limits.max_v2_private_block_bytes, 16_777_216);
        assert_eq!(config.limits.max_v2_collection_total_bytes, 268_435_456);
        assert_eq!(config.service.rate_limit_v2_requests_per_window, 120);
        assert_eq!(config.service.rate_limit_v2_window_secs, 60);
        assert_eq!(config.service.rate_limit_v2_max_signers, 4096);
        assert_eq!(config.chain_owner.timeout_ms, 5_000);
        assert!(config.chain_owner.endpoint.is_empty());
        assert!(config.chain_owner.attestation_trust_root.is_empty());
        config.validate().unwrap();
    }

    #[test]
    fn checked_in_example_config_is_disabled_by_default_and_valid() {
        let text = include_str!("../../../configs/person-backup-service.toml.example");
        let config = PersonBackupConfig::from_toml(text).unwrap();
        assert!(!config.service.enabled);
        assert_eq!(config.limits.max_identity_bytes, 1_048_576);
        assert_eq!(config.limits.max_full_bytes, 67_108_864);
        assert_eq!(config.limits.max_v2_catalog_revisions, 4096);
        assert_eq!(config.limits.max_v2_identity_snapshots, 1024);
        assert_eq!(config.limits.max_v2_private_blocks, 16_384);
        assert_eq!(config.limits.max_v2_identity_object_bytes, 1_048_576);
        assert_eq!(config.limits.max_v2_private_block_bytes, 16_777_216);
        assert_eq!(config.limits.max_v2_collection_total_bytes, 268_435_456);
        assert_eq!(config.service.rate_limit_v2_requests_per_window, 120);
        assert_eq!(config.service.rate_limit_v2_window_secs, 60);
        assert_eq!(config.service.rate_limit_v2_max_signers, 4096);
        config.validate().unwrap();
    }

    #[test]
    fn partial_toml_uses_defaults_and_rejects_impossible_limits() {
        let config = PersonBackupConfig::from_toml(
            "[service]\nenabled = false\nlisten = \"127.0.0.1:18092\"\n[limits]\nmax_identity_bytes = 10\nmax_full_bytes = 5\n",
        )
        .unwrap();
        assert_eq!(config.limits.max_v2_catalog_revisions, 4096);
        assert!(config.validate().is_err());
    }

    #[test]
    fn legacy_v1_config_fields_are_rejected() {
        for legacy in ["max_revisions_per_backup = 16", "revision_retention = 8"] {
            let text =
                format!("[limits]\nmax_identity_bytes = 1024\nmax_full_bytes = 1024\n{legacy}\n");
            assert!(
                PersonBackupConfig::from_toml(&text).is_err(),
                "legacy field {legacy} must not be accepted"
            );
        }
    }

    #[test]
    fn enabled_service_requires_valid_pinned_chain_owner_configuration() {
        let missing = PersonBackupConfig::from_toml(&enabled_toml("")).unwrap();
        assert!(missing.validate().is_err());

        let endpoint_only =
            PersonBackupConfig::from_toml(&enabled_toml("endpoint = \"http://127.0.0.1:18091\""))
                .unwrap();
        assert!(endpoint_only.validate().is_err());

        let malformed_endpoint = PersonBackupConfig::from_toml(&enabled_toml(&format!(
            "endpoint = \"ftp://127.0.0.1:18091\"\nattestation_trust_root = \"{TEST_TRUST_ROOT}\""
        )))
        .unwrap();
        assert!(malformed_endpoint.validate().is_err());

        let malformed_root = PersonBackupConfig::from_toml(&enabled_toml(
            "endpoint = \"http://127.0.0.1:18091\"\nattestation_trust_root = \"not-a-did-key\"",
        ))
        .unwrap();
        assert!(malformed_root.validate().is_err());

        let valid = PersonBackupConfig::from_toml(&enabled_toml(&format!(
            "endpoint = \"http://127.0.0.1:18091\"\nattestation_trust_root = \"{TEST_TRUST_ROOT}\"\ntimeout_ms = 2500"
        )))
        .unwrap();
        valid.validate().unwrap();
    }
}
