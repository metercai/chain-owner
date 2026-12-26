//! Application state and router construction.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chain_owner_sdk::did_web::ControllerDidResolver;
use chain_sdk::EventData;
use serde_json::json;
use tokio::sync::{RwLock, broadcast};

use crate::attestation::AttestationSigner;
use crate::audit::{AuditEntry, AuditResult, verify_chain};
use crate::config::ServiceConfig;
use crate::db::Db;
use crate::error::ApiError;
use crate::host_authority::HostAuthority;
use crate::state::State;

/// An immutable, versioned application-state snapshot.
///
/// Readers clone only the `Arc`; the cached hash is computed once per successful commit.
#[derive(Clone)]
pub struct StateSnapshot {
    state: State,
    hash: String,
}

impl StateSnapshot {
    /// Build a snapshot and compute its state hash once.
    pub fn new(state: State) -> Self {
        let hash = state.hash();
        Self { state, hash }
    }

    /// Build a snapshot with an already-computed hash.
    pub(crate) fn with_hash(state: State, hash: String) -> Self {
        Self { state, hash }
    }

    /// Cached canonical state hash.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Borrow the immutable application state.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Mutable access for tests/setup. Callers must refresh the cached hash if they rely on it.
    pub fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    /// Recompute the cached hash after direct state mutation in test/setup code.
    pub fn refresh_hash(&mut self) {
        self.hash = self.state.hash();
    }
}

impl Deref for StateSnapshot {
    type Target = State;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl DerefMut for StateSnapshot {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.state
    }
}

/// Shared service state.
pub struct AppState {
    /// Resolved configuration.
    pub config: Arc<ServiceConfig>,
    /// In-memory immutable state snapshot mirroring the chain storage.
    pub state: RwLock<Arc<StateSnapshot>>,
    /// SQLite persistence.
    pub db: Arc<Db>,
    /// Event bus (`EventData`).
    pub events: broadcast::Sender<EventData>,
    /// Current audit head.
    pub audit_head: RwLock<String>,
    /// Process start time.
    pub started_at: u64,
    /// chain-owner service attestation signer; `None` when not configured.
    pub attestation: Option<AttestationSigner>,
    /// did:web controller resolver used for governance proof key binding.
    pub controller_resolver: Arc<dyn ControllerDidResolver>,
    /// Chain-owner service process Host identity, when configured.
    pub host_authority: Option<Arc<HostAuthority>>,
    /// Advisory single-instance lock held for the lifetime of this state.
    _single_instance_lock: Option<Mutex<rusqlite::Connection>>,
}

impl AppState {
    /// Open persistence, load/initialize genesis and build the state.
    pub fn new(config: ServiceConfig) -> Result<Arc<Self>, ApiError> {
        let resolver = chain_sdk::ChainDidWebResolver::new()
            .map_err(|error| ApiError::config(format!("did:web resolver: {error}")))?;
        Self::new_with_controller_resolver(config, Arc::new(resolver))
    }

    /// Build the state with an injected controller resolver (tests/hosts).
    pub fn new_with_controller_resolver(
        config: ServiceConfig,
        controller_resolver: Arc<dyn ControllerDidResolver>,
    ) -> Result<Arc<Self>, ApiError> {
        Self::build_with_controller_resolver(config, controller_resolver, None)
    }

    /// Build the state with the configured chain-owner service Host identity.
    pub fn new_with_host_authority(
        config: ServiceConfig,
        host_authority: Option<Arc<HostAuthority>>,
    ) -> Result<Arc<Self>, ApiError> {
        let resolver = chain_sdk::ChainDidWebResolver::new()
            .map_err(|error| ApiError::config(format!("did:web resolver: {error}")))?;
        Self::build_with_controller_resolver(config, Arc::new(resolver), host_authority)
    }

    /// Build the state with an injected did:web resolver and an optional Host identity.
    pub fn new_with_controller_resolver_and_host_authority(
        config: ServiceConfig,
        controller_resolver: Arc<dyn ControllerDidResolver>,
        host_authority: Option<Arc<HostAuthority>>,
    ) -> Result<Arc<Self>, ApiError> {
        Self::build_with_controller_resolver(config, controller_resolver, host_authority)
    }

    fn build_with_controller_resolver(
        config: ServiceConfig,
        controller_resolver: Arc<dyn ControllerDidResolver>,
        host_authority: Option<Arc<HostAuthority>>,
    ) -> Result<Arc<Self>, ApiError> {
        config.validate()?;
        let attestation =
            AttestationSigner::from_section(&config.attestation, config.is_production())?;
        if config.is_production() && attestation.is_none() {
            return Err(ApiError::config(
                "production profile requires a configured attestation signer",
            ));
        }
        if config.host_bindings.enabled && attestation.is_none() {
            return Err(ApiError::config(
                "host_bindings.enabled requires a configured attestation signer (the service HostBinding authority key)",
            ));
        }
        if config.host_bindings.enabled && host_authority.is_none() {
            return Err(ApiError::config(
                "host_bindings.enabled requires a loaded chain-owner Host identity",
            ));
        }
        let single_instance_lock = acquire_single_instance_lock(&config.storage.url)?;
        let db = Arc::new(Db::open(
            &config.storage.url,
            config.storage.busy_timeout_ms,
        )?);
        let loaded = db.load_state()?;
        let mut audit_head = db.audit_head()?;
        let audit_entries = db.list_all_audit()?;
        verify_chain(&audit_entries, &audit_head)
            .map_err(|error| ApiError::config(format!("audit chain: {error}")))?;
        if loaded.is_none() && !audit_entries.is_empty() {
            return Err(ApiError::config(
                "persisted state is missing while audit history exists",
            ));
        }
        let (mut state, existed, stored_hash) = match loaded {
            Some((state, hash)) => (state, true, Some(hash)),
            None => (State::from_genesis(&config.genesis), false, None),
        };
        if let Some(hash) = stored_hash.as_deref() {
            if state.hash() != hash {
                return Err(ApiError::config(
                    "persisted state hash does not match stored state",
                ));
            }
            if let Some(last) = audit_entries.last()
                && last.state_hash_after != hash
            {
                return Err(ApiError::config(
                    "persisted state hash does not match the audit chain head",
                ));
            }
        }
        if config.genesis.mode == "never" && !existed {
            return Err(ApiError::config(
                "genesis.mode=never requires persisted state",
            ));
        }
        if config.genesis.mode == "always" {
            let reset_state = State::from_genesis(&config.genesis);
            reset_state
                .validate_invariants(&config.service.root_controller)
                .map_err(ApiError::config)?;
            let reset_hash = reset_state.hash();
            if existed {
                let before_hash = stored_hash
                    .clone()
                    .ok_or_else(|| ApiError::config("persisted state hash missing"))?;
                let id = db.next_audit_id()?;
                let entry = AuditEntry::new(
                    id,
                    "genesis_reset".into(),
                    "system".into(),
                    "service:system".into(),
                    json!({"mode": "always"}),
                    AuditResult::Success,
                    before_hash,
                    reset_hash.clone(),
                    audit_head.clone(),
                );
                db.save(&reset_state, &reset_hash, Some(&entry))?;
                audit_head = entry.hash;
            } else {
                db.save_state_only(&reset_state, &reset_hash)?;
            }
            state = reset_state;
        } else {
            state
                .validate_invariants(&config.service.root_controller)
                .map_err(ApiError::config)?;
            if !existed {
                let state_hash = state.hash();
                db.save_state_only(&state, &state_hash)?;
            }
        }
        state.rebuild_anchor_subject_index();
        let (events, _) = broadcast::channel(config.events.buffer.max(16));
        Ok(Arc::new(Self {
            config: Arc::new(config),
            state: RwLock::new(Arc::new(StateSnapshot::new(state))),
            db,
            events,
            audit_head: RwLock::new(audit_head),
            started_at: now_unix(),
            attestation,
            controller_resolver,
            host_authority,
            _single_instance_lock: single_instance_lock,
        }))
    }

    /// Broadcast an event to WebSocket subscribers (best effort).
    pub fn emit(&self, event: EventData) {
        let _ = self.events.send(event);
    }

    /// Snapshot state for reads. Cloning the returned `Arc` is O(1).
    pub async fn snapshot(&self) -> Arc<StateSnapshot> {
        self.state.read().await.clone()
    }

    /// Current audit head.
    pub async fn audit_head(&self) -> String {
        self.audit_head.read().await.clone()
    }
}

fn acquire_single_instance_lock(
    sqlite_url: &str,
) -> Result<Option<Mutex<rusqlite::Connection>>, ApiError> {
    let path = crate::db::sqlite_path(sqlite_url);
    if path == ":memory:" {
        return Ok(None);
    }
    let lock_path = format!("{path}.lock");
    if let Some(parent) = std::path::Path::new(&path).parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            ApiError::config(format!("create lock dir {}: {error}", parent.display()))
        })?;
    }
    let connection = rusqlite::Connection::open(&lock_path)
        .map_err(|error| ApiError::config(format!("open lock database {lock_path}: {error}")))?;
    connection
        .busy_timeout(std::time::Duration::ZERO)
        .map_err(|error| ApiError::config(format!("lock busy_timeout: {error}")))?;
    connection
        .execute_batch("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE;")
        .map_err(|error| {
            ApiError::config(format!(
                "another service instance holds the single-instance lock {lock_path}: {error}"
            ))
        })?;
    Ok(Some(Mutex::new(connection)))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
