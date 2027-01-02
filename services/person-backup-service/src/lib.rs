//! Independent opaque-ciphertext storage for bound Person backup collections.

mod authorization;
mod backup_v2;
mod bindings;
mod config;
mod currentness;
mod error;
mod http;
mod legacy;
mod rate_limit;
mod store;
mod strict_json;

pub use config::{
    ChainOwnerSection, LimitsSection, PersonBackupConfig, ServiceSection, StorageSection,
};
pub use error::BackupError;
pub use legacy::HOST_OPERATION_HEADER;

use std::collections::HashMap;
use std::path::Path as FilePath;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{StatusCode, Uri};
use axum::middleware;
use axum::response::Response;
use axum::routing::get;
use chain_sdk::profile_host::ProfileHostClient;
use rusqlite::Connection;
use serde_json::json;
use tokio::sync::Mutex as AsyncMutex;

use rate_limit::V2RateLimiter;

/// Host-only retirement reconciliation period. The first sweep runs immediately on startup and
/// then every 60 seconds. Sweeps never read PCS/currentness bundles and never change state from
/// an unavailable, unsigned or invalid lifecycle read.
const HOST_CLASSIFICATION_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) struct BackupState {
    pub(crate) config: PersonBackupConfig,
    pub(crate) db: Mutex<Connection>,
    pub(crate) v2_rate_limiter: V2RateLimiter,
    pub(crate) chain: Option<ProfileHostClient>,
    pub(crate) collection_locks: AsyncMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn db_error(_error: rusqlite::Error) -> BackupError {
    BackupError::internal("durable backup store operation failed")
}

pub(crate) fn request_target(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| uri.path().to_string())
}

/// Validate the 43-character unpadded base64url collection handle.
pub(crate) fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
    let valid = backup_id.len() == 43
        && did_sdk::keyvault_core::sd::canonical_base64url_decode(backup_id)
            .is_ok_and(|bytes| bytes.len() == 32);
    if !valid {
        return Err(BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_backup_id",
            "backup_set_id must be the 43-character unpadded base64url collection handle",
        ));
    }
    Ok(())
}

fn build_state(config: PersonBackupConfig) -> Result<Arc<BackupState>, BackupError> {
    config.validate().map_err(|message| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_configuration",
            message,
        )
    })?;
    let path = config.storage.path.clone();
    if path != ":memory:" {
        if let Some(parent) = FilePath::new(&path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|_| {
                BackupError::internal("cannot create the service-owned backup data directory")
            })?;
        }
    }
    let conn = Connection::open(&path).map_err(db_error)?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(db_error)?;
    store::initialize_schema(&conn)?;
    let chain = currentness::client(
        &config.chain_owner.endpoint,
        &config.chain_owner.attestation_signer_dids,
        config.chain_owner.timeout_ms,
    )?;
    Ok(Arc::new(BackupState {
        config: config.clone(),
        db: Mutex::new(conn),
        v2_rate_limiter: V2RateLimiter::new(config.service.rate_limit_v2_max_signers),
        chain,
        collection_locks: AsyncMutex::new(HashMap::new()),
    }))
}

fn build_router_with_state(
    config: PersonBackupConfig,
) -> Result<(Router, Arc<BackupState>), BackupError> {
    let state = build_state(config)?;
    let body_limit = usize::try_from(state.config.body_limit()).unwrap_or(usize::MAX);
    let router = Router::new()
        .route("/health", get(health))
        .merge(bindings::router())
        .merge(backup_v2::router())
        .fallback(http::not_found)
        .method_not_allowed_fallback(http::method_not_allowed)
        .layer(middleware::from_fn(http::no_store))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state.clone());
    Ok((router, state))
}

/// Build the HTTP router for tests or the binary. `service.enabled` is checked by `serve`.
pub fn build_router_from_config(config: PersonBackupConfig) -> Result<Router, BackupError> {
    build_router_with_state(config).map(|(router, _)| router)
}

/// Perform one Host-only reconciliation sweep over all distinct stored HostIDs.
///
/// Each Host is read with a fresh signed `HostLifecycleStatus`; no PCS or currentness bundle is
/// requested. All non-historical collections bound to a Host proven non-active are marked
/// historical atomically under the service's monotonic classification guard. A transient or
/// invalid read changes nothing. `serve` runs this once at startup and then every 60 seconds.
pub async fn classify_stored_hosts_once(config: PersonBackupConfig) -> Result<usize, BackupError> {
    let state = build_state(config)?;
    sweep_stored_hosts_once(&state).await
}

async fn sweep_stored_hosts_once(state: &Arc<BackupState>) -> Result<usize, BackupError> {
    let hosts = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        store::host_ids_needing_classification(&conn)?
    };
    let mut marked = 0usize;
    for host_id in hosts {
        if let currentness::HostLifecycleObservation::Terminal {
            state_version,
            audit_id,
            reason,
        } = currentness::observe_host_lifecycle(state.chain.as_ref(), &host_id).await
        {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            marked += store::mark_host_collections_historical(
                &conn,
                &host_id,
                Some(state_version),
                Some(audit_id),
                reason,
            )?;
        }
    }
    Ok(marked)
}

async fn host_classification_loop(state: Arc<BackupState>) {
    loop {
        let _ = sweep_stored_hosts_once(&state).await;
        tokio::time::sleep(HOST_CLASSIFICATION_INTERVAL).await;
    }
}

/// Run the independent service until cancelled.
pub async fn serve(config: PersonBackupConfig) -> Result<(), BackupError> {
    if !config.service.enabled {
        return Err(BackupError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_disabled",
            "person backup service is disabled; set service.enabled=true",
        ));
    }
    config.validate().map_err(|message| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_configuration",
            message,
        )
    })?;
    let listen = config.service.listen.clone();
    let (app, state) = build_router_with_state(config)?;
    tokio::spawn(host_classification_loop(state));
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|_| BackupError::internal("bind the configured backup listen address"))?;
    eprintln!("person-backup-service listening on http://{listen}");
    axum::serve(listener, app)
        .await
        .map_err(|_| BackupError::internal("backup service terminated"))
}

async fn health() -> Response {
    http::json_response(
        StatusCode::OK,
        json!({"status": "ok", "service": "person-backup-service"}),
        &[],
    )
}

impl BackupState {
    /// Serialize all writes/binding decisions for one collection without holding a DB guard over
    /// a chain-owner await.
    pub(crate) async fn collection_lock(&self, backup_set_id: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.collection_locks.lock().await;
        locks
            .entry(backup_set_id.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Charge one authenticated request to the selected principal's fixed-window bucket.
    pub(crate) fn rate_limit(&self, principal: &str, now: u64) -> Result<(), BackupError> {
        self.v2_rate_limiter
            .check(
                principal,
                now,
                self.config.service.rate_limit_v2_requests_per_window,
                self.config.service.rate_limit_v2_window_secs,
            )
            .map_err(|retry_after| {
                BackupError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "authenticated request rate limit exceeded for this principal",
                )
                .with_retry_after(retry_after)
            })
    }
}
