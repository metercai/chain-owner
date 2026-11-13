//! `centralized-state-service` binary entry point.
//!
//! M0 starts an HTTP server with `GET /health`. Configuration, SQLite,
//! governance and admin routes are added in M4/M5.

use std::error::Error;

use centralized_chain_service::router;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("centralized_chain_service=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let listen =
        std::env::var("CENTRALIZED_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "centralized-state-service listening");

    axum::serve(listener, router()).await?;
    Ok(())
}
