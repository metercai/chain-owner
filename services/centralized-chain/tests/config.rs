//! Configuration parsing for the shipped example.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use centralized_chain_service::ServiceConfig;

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
