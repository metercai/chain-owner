//! Backend constructors.
//!
//! M3 runs Mock/Centralized only; the chain backend is M4.

pub(crate) mod centralized;
pub(crate) mod mock;

use std::sync::Arc;

use chain_sdk::config::ChainSdkMode;
use chain_sdk::keyvault_core::KeyVault;

use crate::config::ChainOwnerConfig;
use crate::did_web::ControllerDidResolver;
use crate::error::ChainOwnerError;
use crate::sdk::ChainOwnerSdk;

/// Build a chain-owner SDK from configuration.
pub async fn build_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    match config.mode {
        ChainSdkMode::Mock => build_mock_chain_owner_sdk(config),
        ChainSdkMode::Centralized => {
            let vault = chain_sdk::build_key_vault(&config.to_chain_sdk_config())?;
            centralized::build_with_vault(config, vault).await
        }
    }
}

/// Build the Mock backend, opening the configured vault.
pub fn build_mock_chain_owner_sdk(
    config: &ChainOwnerConfig,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    let vault = chain_sdk::build_key_vault(&config.to_chain_sdk_config())?;
    mock::build_with_vault(config, vault, None, None)
}

/// Build the Mock backend with an injected did:web controller resolver.
pub fn build_mock_chain_owner_sdk_with_controller_resolver(
    config: &ChainOwnerConfig,
    controller_resolver: Arc<dyn ControllerDidResolver>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    let vault = chain_sdk::build_key_vault(&config.to_chain_sdk_config())?;
    mock::build_with_vault(config, vault, None, Some(controller_resolver))
}

/// Build the Centralized backend with a caller-provided vault (tests/embedding).
pub async fn build_centralized_chain_owner_sdk_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    centralized::build_with_vault(config, vault).await
}

/// Build the Mock backend with a caller-provided vault and state (tests/embedding).
pub fn build_mock_chain_owner_sdk_with_state(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
    state: chain_sdk::MockState,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    mock::build_with_vault(config, vault, Some(state), None)
}

/// Build the Mock backend with a caller-provided vault, state and controller resolver.
pub fn build_mock_chain_owner_sdk_with_state_and_controller_resolver(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
    state: chain_sdk::MockState,
    controller_resolver: Arc<dyn ControllerDidResolver>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    mock::build_with_vault(config, vault, Some(state), Some(controller_resolver))
}
