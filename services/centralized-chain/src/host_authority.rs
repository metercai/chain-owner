//! Chain-owner service process Host identity.

use std::sync::Arc;

use chain_sdk::did_sdk::host::HostRef;
use chain_sdk::did_sdk::{DidSdkConfig, StoreScope, TrustRootSource};
use chain_sdk::{HostContext, HostRuntime};

use crate::config::{HostMode, HostSection};
use crate::error::ApiError;

/// Chain-owner service Host signing capability.
#[derive(Clone)]
pub struct HostAuthority {
    context: HostContext,
}

impl HostAuthority {
    /// Build from an existing HostContext (tests/adapters).
    #[must_use]
    pub fn new(context: HostContext) -> Self {
        Self { context }
    }

    /// Open or explicitly initialize the chain-owner service Host from `[host]`.
    ///
    /// A missing/corrupt Host home never triggers implicit creation. The first boot must
    /// explicitly use `mode = "initialize"`; subsequent boots use `mode = "open"`.
    pub async fn from_config(config: &HostSection) -> Result<Option<Arc<Self>>, ApiError> {
        if !config.enabled {
            return Ok(None);
        }
        if config.home.as_os_str().is_empty() {
            return Err(ApiError::config(
                "host.home is required when [host].enabled = true",
            ));
        }
        let defaults = DidSdkConfig::default();
        let store_config = DidSdkConfig {
            store_root: if config.store_root.as_os_str().is_empty() {
                config.home.join("store")
            } else {
                config.store_root.clone()
            },
            store_scope: StoreScope::for_host_home(&config.home).map_err(|error| {
                ApiError::config(format!(
                    "derive chain-owner Host store scope from {}: {error}",
                    config.home.display()
                ))
            })?,
            password_env: if config.store_password_env.trim().is_empty() {
                defaults.password_env.clone()
            } else {
                config.store_password_env.trim().to_string()
            },
            password_file: config.home.join("store.password"),
            ..defaults
        };
        let store = store_config.open_store().map_err(|error| {
            ApiError::config(format!(
                "open chain-owner Host store at {}: {error}",
                store_config.store_root.display()
            ))
        })?;
        let runtime = match config.mode {
            HostMode::Open => HostRuntime::open_main_with_store(&config.home, &store)
                .await
                .map_err(|error| {
                    ApiError::config(format!(
                        "open chain-owner Host identity at {}: {error}",
                        config.home.display()
                    ))
                })?,
            HostMode::Initialize => {
                let trust_roots = if config.trust_roots_file.as_os_str().is_empty() {
                    TrustRootSource::Compiled
                } else {
                    TrustRootSource::File(config.trust_roots_file.clone())
                };
                HostRuntime::initialize_main_with_store_and_trust_roots(
                    &config.home,
                    &store,
                    trust_roots,
                )
                .await
                .map_err(|error| {
                    ApiError::config(format!(
                        "initialize chain-owner Host identity at {}: {error}",
                        config.home.display()
                    ))
                })?
            }
        };
        Ok(Some(Arc::new(Self::new(runtime.context()))))
    }

    /// Process Host context used for Host proofs and future authority HostBindings.
    #[must_use]
    pub fn context(&self) -> &HostContext {
        &self.context
    }

    /// Current compact Host reference.
    #[must_use]
    pub fn host_ref(&self) -> HostRef {
        self.context.host_ref()
    }
}
