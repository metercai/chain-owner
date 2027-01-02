//! Configuration for the independent Person Backup Service.
//!
//! The service is disabled by default. The chain-owner trust set and endpoint are pinned
//! configuration only; no request, response, database row or anchor root can supply them.

use std::net::IpAddr;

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
    /// Quota limits.
    pub limits: LimitsSection,
    /// Fresh currentness reads and pinned chain-owner attestation signers.
    pub chain_owner: ChainOwnerSection,
}

/// Service process settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceSection {
    /// Feature flag; the binary refuses to start unless this is true.
    pub enabled: bool,
    /// Listen address.
    pub listen: String,
    /// Fixed first-acceptance authorization clock window. Must be exactly 300.
    pub request_skew_secs: u64,
    /// Maximum authenticated requests per principal per fixed window.
    pub rate_limit_v2_requests_per_window: u64,
    /// Fixed window length in seconds.
    pub rate_limit_v2_window_secs: u64,
    /// Maximum retained rate-limit buckets.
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

/// Dedicated data store settings.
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

/// Request-body, per-object and per-collection limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    /// Upper bound used in the service-wide HTTP body limit.
    pub max_identity_bytes: u64,
    /// Upper bound used in the service-wide HTTP body limit.
    pub max_full_bytes: u64,
    /// Maximum accepted catalog revision.
    pub max_v2_catalog_revisions: u64,
    /// Maximum retained identity snapshots per collection.
    pub max_v2_identity_snapshots: u64,
    /// Maximum retained private blocks per collection.
    pub max_v2_private_blocks: u64,
    /// Maximum raw HTTP body for one identity snapshot.
    pub max_v2_identity_object_bytes: u64,
    /// Maximum raw HTTP body for one private block.
    pub max_v2_private_block_bytes: u64,
    /// Maximum total stored bytes for one collection.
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

/// Chain-owner reads and pinned attestation signer set.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChainOwnerSection {
    /// Base URL of the chain-owner HTTP API.
    pub endpoint: String,
    /// Pinned Ed25519 `did:key` chain-owner attestation signer set (old and current allowed).
    pub attestation_signer_dids: Vec<String>,
    /// Bound for each outbound chain read, in milliseconds.
    pub timeout_ms: u64,
}

impl Default for ChainOwnerSection {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            attestation_signer_dids: Vec::new(),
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
    if url.scheme() == "http" {
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if !loopback {
            return Err("chain_owner.endpoint must use https unless it is loopback".into());
        }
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
        if self.service.request_skew_secs != 300 {
            return Err("service.request_skew_secs must be exactly 300".into());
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
            return Err("max_v2_* limits must be > 0".into());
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
        let endpoint_present = !endpoint.is_empty();
        let roots_present = !self.chain_owner.attestation_signer_dids.is_empty();
        if self.service.enabled && (!endpoint_present || !roots_present) {
            return Err(
                "chain_owner.endpoint and chain_owner.attestation_signer_dids are required when service.enabled=true"
                    .into(),
            );
        }
        if endpoint_present != roots_present {
            return Err(
                "chain_owner.endpoint and chain_owner.attestation_signer_dids must be configured together"
                    .into(),
            );
        }
        if endpoint_present {
            validate_endpoint(endpoint)?;
        }
        for root in &self.chain_owner.attestation_signer_dids {
            decode_did_key_pubkey(root).map_err(|error| {
                format!(
                    "every chain_owner.attestation_signer_dids member must be an Ed25519 did:key: {error}"
                )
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
    fn defaults_are_disabled_and_fixed_skew() {
        let config = PersonBackupConfig::default();
        assert!(!config.service.enabled);
        assert_eq!(config.service.request_skew_secs, 300);
        assert_eq!(config.limits.max_v2_collection_total_bytes, 268_435_456);
        assert!(config.chain_owner.attestation_signer_dids.is_empty());
        config.validate().unwrap();
    }

    #[test]
    fn legacy_singular_trust_root_is_rejected() {
        let text = format!(
            "[chain_owner]\nendpoint = \"http://127.0.0.1:18091\"\nattestation_trust_root = \"{TEST_TRUST_ROOT}\"\n"
        );
        assert!(PersonBackupConfig::from_toml(&text).is_err());
    }

    #[test]
    fn skew_must_be_exactly_300() {
        for skew in [0, 299, 301, 3600] {
            let config =
                PersonBackupConfig::from_toml(&format!("[service]\nrequest_skew_secs = {skew}\n"))
                    .unwrap();
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn enabled_service_requires_valid_roots_and_transport() {
        assert!(
            PersonBackupConfig::from_toml(&enabled_toml(""))
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            PersonBackupConfig::from_toml(&enabled_toml(
                "endpoint = \"http://127.0.0.1:18091\"\nattestation_signer_dids = [\"not-a-key\"]"
            ))
            .unwrap()
            .validate()
            .is_err()
        );
        assert!(
            PersonBackupConfig::from_toml(&enabled_toml(&format!(
                "endpoint = \"http://192.168.9.241:18091\"\nattestation_signer_dids = [\"{TEST_TRUST_ROOT}\"]"
            )))
            .unwrap()
            .validate()
            .is_err()
        );
        PersonBackupConfig::from_toml(&enabled_toml(&format!(
            "endpoint = \"http://127.0.0.1:18091\"\nattestation_signer_dids = [\"{TEST_TRUST_ROOT}\"]\ntimeout_ms = 2500"
        )))
        .unwrap()
        .validate()
        .unwrap();
    }
}
