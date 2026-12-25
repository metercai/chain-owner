//! `centralized-state-service` binary entry point.

use std::error::Error;

use centralized_chain_service::{
    AppState, HostAuthority, ServiceConfig, ensure_own_service_host, router,
};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("centralized_chain_service=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = load_config()?;
    let listen = config.service.listen.clone();
    let host_authority = HostAuthority::from_config(&config.host).await?;
    if let Some(authority) = &host_authority {
        tracing::info!(
            operation = "host_identity_loaded",
            host_id = %authority.context().host_id(),
            host_key_binding_hash = %authority.context().current_host_key_binding().binding_hash(),
            mode = ?config.host.mode,
            "chain-owner Host identity loaded"
        );
    }
    let state = AppState::new_with_host_authority(config, host_authority)?;
    ensure_own_service_host(&state).await?;
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "centralized-state-service listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

fn load_config() -> Result<ServiceConfig, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            let path = args.next().ok_or("--config requires a path")?;
            return Ok(ServiceConfig::load(path)?);
        }
    }
    Ok(ServiceConfig::load_default()?)
}
