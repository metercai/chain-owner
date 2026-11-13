//! `centralized-state-service` binary entry point.

use std::error::Error;

use centralized_chain_service::{AppState, ServiceConfig, router};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("centralized_chain_service=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = load_config()?;
    let listen = config.service.listen.clone();
    let state = AppState::new(config)?;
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
