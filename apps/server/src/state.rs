use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::auth::{self, Suite};
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::store;
use crate::throttle::LoginLimiter;

/// Everything a request handler needs. One instance, managed by
/// Rocket. All mutable maps live behind async mutexes with tiny critical
/// sections - correct under the single-process model.
pub struct AppState {
    pub store: Arc<store::Store>,
    pub storage_kind: &'static str,
    /// The one allowed username (`SYNC_USERNAME`): OPAQUE credential
    /// identifier and client identity bound into every handshake.
    pub username: String,
    /// Server identity bound into the handshake.
    pub server_id: String,
    /// OPAQUE long-term key material, generated/loaded once at boot.
    pub server_setup: opaque_ke::ServerSetup<Suite>,
    /// Login handshakes: handle -> (KE2 state, created).
    /// One-shot, TTL'd.
    pub handshakes: Mutex<HashMap<String, (opaque_ke::ServerLogin<Suite>, Instant)>>,
    /// Transient session cache: SHA-256(token) hex -> expiry.
    /// Formalized later into session.rs with persistence, sliding
    /// renewal, revocation, and the bearer guard.
    pub sessions: Mutex<HashMap<String, Instant>>,
    /// Login rate limiting: every KE1 reserves a token from
    /// one global GCRA bucket (governor); no failure bookkeeping.
    pub limiter: LoginLimiter,
    pub handle_ttl: Duration,
    pub session_ttl: Duration,
    /// Bootstrap secret for the registration routes (constant-time checked).
    pub registration_token: String,
}

impl AppState {
    pub async fn init(cfg: &Config) -> ApiResult<AppState> {
        let store = store::Store::init(&cfg.storage)?;
        store.verify_conditional_create().await.map_err(|e| {
            ApiError::internal(&format!(
                "storage failed the conditional-create self-test: {e}"
            ))
        })?;

        if cfg.server_setup_b64.is_none() {
            eprintln!(
                "note: OPAQUE server setup loaded/generated in storage; for production prefer SYNC_OPAQUE_SERVER_SETUP from a secret manager"
            );
        }

        let server_setup =
            auth::ensure_server_setup(&store, cfg.server_setup_b64.as_deref()).await?;

        Ok(AppState {
            store: Arc::new(store),
            storage_kind: cfg.storage.kind_label(),
            username: cfg.username.clone(),
            server_id: cfg.server_id.clone(),
            server_setup,
            handshakes: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            limiter: LoginLimiter::new(),
            handle_ttl: cfg.handle_ttl,
            session_ttl: Duration::from_secs(cfg.session_ttl_days * 24 * 3600),
            registration_token: cfg.registration_token.clone(),
        })
    }
}

/// Max concurrent pending login handshakes (bounded size).
pub const HANDLE_MAP_CAP: usize = 256;
