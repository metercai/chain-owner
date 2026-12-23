//! Chain-owner service process Host identity.

use std::sync::Arc;

use chain_sdk::did_sdk::host::HostRef;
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
        let runtime = match config.mode {
            HostMode::Open => HostRuntime::open_main(&config.home)
                .await
                .map_err(|error| {
                    ApiError::config(format!(
                        "open chain-owner Host identity at {}: {error}",
                        config.home.display()
                    ))
                })?,
            HostMode::Initialize => {
                HostRuntime::initialize_main(&config.home)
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
