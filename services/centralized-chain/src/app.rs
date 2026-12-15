//! Application state and router construction.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chain_sdk::EventData;
use tokio::sync::{RwLock, broadcast};

use crate::attestation::AttestationSigner;
use crate::config::ServiceConfig;
use crate::db::Db;
use crate::error::ApiError;
use crate::state::State;

/// Shared service state.
pub struct AppState {
    /// Resolved configuration.
    pub config: Arc<ServiceConfig>,
    /// In-memory chain-shaped state.
    pub state: RwLock<State>,
    /// SQLite persistence.
    pub db: Arc<Db>,
    /// Event bus (`EventData`).
    pub events: broadcast::Sender<EventData>,
    /// Current audit head.
    pub audit_head: RwLock<String>,
    /// Process start time.
    pub started_at: u64,
    /// G8 service attestation signer; `None` when not configured.
    pub attestation: Option<AttestationSigner>,
}

impl AppState {
    /// Open persistence, load/initialize genesis and build the state.
    pub fn new(config: ServiceConfig) -> Result<Arc<Self>, ApiError> {
        config.validate()?;
        let db = Arc::new(Db::open(&config.storage.url)?);
        let loaded = db.load_state()?;
        let (state, existed) = match loaded {
            Some((state, _hash)) => (state, true),
            None => (State::from_genesis(&config.genesis), false),
        };
        let state = if config.genesis.mode == "always" {
            State::from_genesis(&config.genesis)
        } else {
            state
        };
        state
            .validate_root(&config.service.root_controller)
            .map_err(ApiError::config)?;
        let state_hash = state.hash();
        if !existed || config.genesis.mode == "always" {
            db.save_state_only(&state, &state_hash)?;
        }
        let audit_head = db.audit_head()?;
        let attestation = AttestationSigner::from_section(&config.attestation)?;
        let (events, _) = broadcast::channel(config.events.buffer.max(16));
        Ok(Arc::new(Self {
            config: Arc::new(config),
            state: RwLock::new(state),
            db,
            events,
            audit_head: RwLock::new(audit_head),
            started_at: now_unix(),
            attestation,
        }))
    }

    /// Broadcast an event to WebSocket subscribers (best effort).
    pub fn emit(&self, event: EventData) {
        let _ = self.events.send(event);
    }

    /// Snapshot state for reads.
    pub async fn snapshot(&self) -> State {
        self.state.read().await.clone()
    }

    /// Current audit head.
    pub async fn audit_head(&self) -> String {
        self.audit_head.read().await.clone()
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
