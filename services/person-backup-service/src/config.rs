//! Configuration for the independent backup v2 Person Backup Service.
//!
//! The service is disabled by default. Enabling it is an operator decision via
//! `[service] enabled = true`; limits are service configuration, not a trust
//! root and never change the encryption scheme.

use serde::Deserialize;

/// Complete configuration for the Person Backup Service.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PersonBackupConfig {
    /// Process and feature-flag settings.
    pub service: ServiceSection,
    /// Dedicated service-owned SQLite data store.
    pub storage: StorageSection,
    /// Quota and retention limits.
    pub limits: LimitsSection,
}

/// Service process settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServiceSection {
    /// Feature flag: the service refuses to start unless this is true.
    pub enabled: bool,
    /// Loopback listen address.
    pub listen: String,
    /// Maximum accepted clock skew for signed requests, in seconds.
    pub request_skew_secs: u64,
    /// Maximum authenticated v2 requests per signer per fixed window.
    pub rate_limit_v2_requests_per_window: u64,
    /// Fixed window length for v2 per-signer rate limiting, in seconds.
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
#[serde(default)]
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

/// Request-body, v2 collection quota, and legacy configuration-compatibility limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LimitsSection {
    /// Legacy-named upper bound for the service-wide HTTP body limit
    /// (the router uses max(max_identity_bytes, max_full_bytes)).
    pub max_identity_bytes: u64,
    /// Legacy-named upper bound for the service-wide HTTP body limit
    /// (the router uses max(max_identity_bytes, max_full_bytes)).
    pub max_full_bytes: u64,
    /// Legacy v1 setting retained for config compatibility; v2 does not use it.
    pub max_revisions_per_backup: u64,
    /// Legacy v1 setting retained for config compatibility; v2 does not use it.
    pub revision_retention: u64,
    /// Maximum accepted catalog_revision per backup_set_id in backup v2.
    pub max_v2_catalog_revisions: u64,
    /// Maximum retained identity snapshots per backup_set_id in backup v2.
    pub max_v2_identity_snapshots: u64,
    /// Maximum retained private blocks per backup_set_id in backup v2.
    pub max_v2_private_blocks: u64,
    /// Maximum raw HTTP body bytes for one v2 identity snapshot PUT.
    pub max_v2_identity_object_bytes: u64,
    /// Maximum raw HTTP body bytes for one v2 private block PUT.
    pub max_v2_private_block_bytes: u64,
    /// Maximum total stored v2 bytes (catalog and object JSON) per backup_set_id.
    pub max_v2_collection_total_bytes: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_identity_bytes: 1_048_576,
            max_full_bytes: 67_108_864,
            max_revisions_per_backup: 16,
            revision_retention: 8,
            max_v2_catalog_revisions: 4096,
            max_v2_identity_snapshots: 1024,
            max_v2_private_blocks: 16_384,
            max_v2_identity_object_bytes: 1_048_576,
            max_v2_private_block_bytes: 16_777_216,
            max_v2_collection_total_bytes: 268_435_456,
        }
    }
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
        if self.limits.max_revisions_per_backup == 0 || self.limits.revision_retention == 0 {
            return Err("max_revisions_per_backup and revision_retention must be > 0".into());
        }
        if self.limits.revision_retention > self.limits.max_revisions_per_backup {
            return Err("revision_retention must be <= max_revisions_per_backup".into());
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

    #[test]
    fn defaults_are_disabled_and_have_documented_limits() {
        let config = PersonBackupConfig::default();
        assert!(!config.service.enabled);
        assert_eq!(config.service.listen, "127.0.0.1:18092");
        assert_eq!(config.service.request_skew_secs, 300);
        assert_eq!(config.limits.max_identity_bytes, 1_048_576);
        assert_eq!(config.limits.max_full_bytes, 67_108_864);
        assert_eq!(config.limits.max_revisions_per_backup, 16);
        assert_eq!(config.limits.revision_retention, 8);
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
    fn checked_in_example_config_is_disabled_by_default_and_valid() {
        let text = include_str!("../../../configs/person-backup-service.toml.example");
        let config = PersonBackupConfig::from_toml(text).unwrap();
        assert!(!config.service.enabled);
        assert_eq!(config.limits.max_identity_bytes, 1_048_576);
        assert_eq!(config.limits.max_full_bytes, 67_108_864);
        assert_eq!(config.limits.max_revisions_per_backup, 16);
        assert_eq!(config.limits.revision_retention, 8);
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
            "[service]\nenabled = true\nlisten = \"127.0.0.1:18092\"\n[limits]\nmax_identity_bytes = 10\nmax_full_bytes = 5\n",
        )
        .unwrap();
        assert_eq!(config.limits.max_revisions_per_backup, 16);
        assert!(config.validate().is_err());
    }
}
