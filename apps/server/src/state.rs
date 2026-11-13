use std::collections::HashMap;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::auth::{self, Suite};
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::session::Sessions;
use crate::store;
use crate::throttle::LoginLimiter;

/// Everything a request handler needs. One instance, managed by
/// Rocket. All mutable maps live behind async mutexes with tiny critical
/// sections - correct under the single-process model.
pub struct AppState {
    pub store: std::sync::Arc<store::Store>,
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
    /// Session tokens: mint/verify/slide/revoke with `sessions.json`
    /// persistence (whoami/logout use this via the bearer guard).
    pub sessions: Sessions,
    /// Login rate limiting: every KE1 reserves a token from
    /// one global GCRA bucket (governor); no failure bookkeeping.
    pub limiter: LoginLimiter,
    pub handle_ttl: Duration,
    /// Bootstrap secret for the registration routes (constant-time checked).
    pub registration_token: String,
    /// Raw-body cap on the authenticated PUT routes (plan §3/§7).
    pub max_file_bytes: usize,
    /// Fleet quota: total of `blobs/` + manifest bytes (plan §6).
    pub quota_bytes: usize,
}

impl AppState {
    pub async fn init(cfg: &Config) -> ApiResult<AppState> {
        let store = std::sync::Arc::new(store::Store::init(&cfg.storage)?);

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

        let session_ttl = Duration::from_secs(cfg.session_ttl_days * 24 * 3600);

        let sessions = Sessions::load(store.clone(), session_ttl).await?;

        Ok(AppState {
            store,
            storage_kind: cfg.storage.kind_label(),
            username: cfg.username.clone(),
            server_id: cfg.server_id.clone(),
            server_setup,
            handshakes: Mutex::new(HashMap::new()),
            sessions,
            limiter: LoginLimiter::new(),
            handle_ttl: cfg.handle_ttl,
            registration_token: cfg.registration_token.clone(),
            max_file_bytes: cfg.max_file_bytes,
            quota_bytes: cfg.quota_bytes,
        })
    }
}

/// Max concurrent pending login handshakes (bounded size).
pub const HANDLE_MAP_CAP: usize = 256;
