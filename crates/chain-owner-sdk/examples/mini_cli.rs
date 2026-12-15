//! Minimal operations CLI.
//!
//! ```text
//! cargo run -p chain-owner-sdk --example mini_cli -- init-keys ./configs/chain-owner-sdk.toml
//! cargo run -p chain-owner-sdk --example mini_cli -- check ./configs/chain-owner-sdk.toml
//! ```
//!
//! `init-keys` prints the generated KeyIds; copy them into
//! `[chain_owner_sdk.key_vault.keys]`. KeyVault has no import API and derives
//! KeyIds from public keys, so they cannot be chosen in advance.

use std::error::Error;

use chain_owner_sdk::{ChainOwnerConfig, build_chain_owner_sdk};
use chain_sdk::keyvault_core::{KeyAlgorithm, KeyNamespace};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let command = std::env::args().nth(1).unwrap_or_default();
    let path = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "./configs/chain-owner-sdk.toml".to_string());
    match command.as_str() {
        "init-keys" => init_keys(&path).await,
        "check" => check(&path).await,
        other => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: mini_cli <init-keys|check> <config>");
            std::process::exit(2);
        }
    }
}

async fn init_keys(path: &str) -> Result<(), Box<dyn Error>> {
    let config = ChainOwnerConfig::load(path)?;
    if config.key_vault.scheme != "file-keystore" {
        eprintln!(
            "warning: scheme is {:?}; generated keys may be ephemeral",
            config.key_vault.scheme
        );
    }
    let vault = chain_sdk::build_key_vault(&config.to_chain_sdk_config())?;
    let chain = vault
        .generate(KeyNamespace::ChainAccount, KeyAlgorithm::Sr25519)
        .await?;
    let did = vault
        .generate(KeyNamespace::ParticipantDid, KeyAlgorithm::Ed25519)
        .await?;
    println!("operator        = {}", chain.0);
    println!("participant_did = {}", did.0);
    println!("vault        = {}", config.key_vault.path.display());
    Ok(())
}

async fn check(path: &str) -> Result<(), Box<dyn Error>> {
    let config = ChainOwnerConfig::load(path)?;
    let sdk = build_chain_owner_sdk(&config).await?;
    println!("owner_participant_id = {}", sdk.owner_participant_id());
    println!("owner_controller_did = {}", sdk.owner_controller_did());
    println!("owner_operator       = {}", sdk.owner_operator());
    println!(
        "next_participant_id  = {}",
        sdk.next_participant_id().await?
    );
    Ok(())
}
