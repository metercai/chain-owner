//! Configuration parsing for the shipped example.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use centralized_chain_service::{AppState, ServiceConfig};
use chain_sdk::keyvault_core::crypto::account_id_to_ss58;

fn production_config() -> ServiceConfig {
    let root = account_id_to_ss58(&[7u8; 32], 42);
    let raw = include_str!("../../../configs/centralized-chain.toml.example")
        .replace("profile = \"development\"", "profile = \"production\"")
        .replace("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", &root)
        .replace(
            "# enabled = false\n# home = \"/var/lib/chain-owner/host\"\n# mode = \"open\"",
            "enabled = true\nhome = \"/var/lib/chain-owner/host\"\nmode = \"open\"",
        )
        .replace(
            "# Default off for development/test.\nenabled = false",
            "# Default off for development/test.\nenabled = true",
        );
    ServiceConfig::from_toml_str(&raw).unwrap()
}
#[test]
fn example_config_parses_and_validates() {
    let raw = include_str!("../../../configs/centralized-chain.toml.example");
    let config = ServiceConfig::from_toml_str(raw).unwrap();
    assert_eq!(config.service.listen, "127.0.0.1:8080");
    assert_eq!(config.storage.backend, "sqlite");
    assert_eq!(config.genesis.participants.len(), 1);
    assert_eq!(config.genesis.participants[0].participant_id, 0);
    assert!(config.policy.allow_all_issuers);
}

#[test]
fn mismatched_root_is_rejected() {
    let raw = include_str!("../../../configs/centralized-chain.toml.example");
    let raw = raw.replacen(
        "root_controller = \"5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY\"",
        "root_controller = \"5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty\"",
        1,
    );
    assert!(ServiceConfig::from_toml_str(&raw).is_err());
}

#[test]
fn audit_must_stay_enabled_and_hash_chained() {
    let raw = include_str!("../../../configs/centralized-chain.toml.example");
    let disabled = raw.replacen("enabled = true", "enabled = false", 1);
    assert!(ServiceConfig::from_toml_str(&disabled).is_err());
    let unchained = raw.replacen("hash_chain = true", "hash_chain = false", 1);
    assert!(ServiceConfig::from_toml_str(&unchained).is_err());
}

#[test]
fn zero_max_body_bytes_is_rejected() {
    let raw = include_str!("../../../configs/centralized-chain.toml.example");
    let raw = raw.replacen("max_body_bytes = 65536", "max_body_bytes = 0", 1);
    assert!(ServiceConfig::from_toml_str(&raw).is_err());
}

#[test]
fn genesis_never_requires_existing_state() {
    let raw = include_str!("../../../configs/centralized-chain.toml.example")
        .replacen("mode = \"if-empty\"", "mode = \"never\"", 1)
        .replacen(
            "sqlite://./data/centralized.db?mode=rwc",
            "sqlite://:memory:",
            1,
        );
    let mut config = ServiceConfig::from_toml_str(&raw).unwrap();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex = "11".repeat(32);
    assert!(AppState::new(config).is_err());
}

#[test]
fn startup_rejects_a_tampered_state_hash() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("service.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let raw = include_str!("../../../configs/centralized-chain.toml.example").replacen(
        "sqlite://./data/centralized.db?mode=rwc",
        &url,
        1,
    );
    let mut config = ServiceConfig::from_toml_str(&raw).unwrap();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex = "11".repeat(32);
    let state = AppState::new(config.clone()).unwrap();
    drop(state);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE state SET state_hash = 'sha256:deadbeef' WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(AppState::new(config).is_err());
}

#[test]
fn genesis_always_records_a_reset_audit_entry() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("service.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let raw = include_str!("../../../configs/centralized-chain.toml.example").replacen(
        "sqlite://./data/centralized.db?mode=rwc",
        &url,
        1,
    );
    let mut config = ServiceConfig::from_toml_str(&raw).unwrap();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex = "11".repeat(32);
    let state = AppState::new(config.clone()).unwrap();
    drop(state);
    config.genesis.mode = "always".into();
    let state = AppState::new(config).unwrap();
    drop(state);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let resets: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit WHERE operation = 'genesis_reset'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(resets, 1);
}

#[test]
fn production_rejects_known_dev_root() {
    let mut config = production_config();
    config.service.root_controller = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".into();
    assert!(config.validate().is_err());
}

#[test]
fn production_requires_explicit_attestation_signer() {
    let mut config = production_config();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex.clear();
    assert!(config.validate().is_err());

    config.attestation.key_vault_path = std::path::PathBuf::from("/tmp/attestation-vault");
    assert!(config.validate().is_err());
}

#[test]
fn production_config_validates_with_non_dev_root_and_seed() {
    let mut config = production_config();
    config.storage.url = "sqlite://:memory:".into();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex = "22".repeat(32);
    config.validate().unwrap();
}

#[test]
fn production_requires_host_and_host_bindings() {
    let mut without_host = production_config();
    without_host.host.enabled = false;
    assert!(without_host.validate().is_err());

    let mut without_bindings = production_config();
    without_bindings.host_bindings.enabled = false;
    assert!(without_bindings.validate().is_err());
}

#[cfg(unix)]
#[test]
fn single_instance_lock_blocks_a_second_state() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("service.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let raw = include_str!("../../../configs/centralized-chain.toml.example")
        .replace("sqlite://./data/centralized.db?mode=rwc", &url);
    let mut config = ServiceConfig::from_toml_str(&raw).unwrap();
    config.attestation.seed_env.clear();
    config.attestation.seed_hex = "11".repeat(32);
    let first = AppState::new(config.clone()).unwrap();
    assert!(AppState::new(config.clone()).is_err());
    drop(first);
    let reopened = AppState::new(config).unwrap();
    drop(reopened);
}
