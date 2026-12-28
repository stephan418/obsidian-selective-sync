use std::collections::HashMap;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use object_store::Error as StoreError;
use rocket::http::Status;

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
    /// Login rate limiting: every KE1 reserves a token from one
    /// persistent global GCRA bucket; no failure bookkeeping.
    pub limiter: LoginLimiter,
    pub handle_ttl: Duration,
    /// Bootstrap secret for the registration routes (constant-time checked).
    pub registration_token: String,
    /// Raw-body cap on the authenticated PUT routes (plan §3/§7).
    pub max_file_bytes: usize,
    /// Fleet quota: total of `blobs/` + manifest bytes (plan §6).
    pub quota_bytes: usize,
}

const STARTUP_MAX_ATTEMPTS: u32 = 7;
const STARTUP_RETRY_BASE_MS: u64 = 1_000;
const STARTUP_RETRY_MAX_MS: u64 = 30_000;
/// Hard bound over every attempt and wait together. The storage client
/// retries internally for up to three minutes per call, so the attempt count
/// alone bounds nothing. Must stay below the startup probe's six minutes.
const STARTUP_DEADLINE: Duration = Duration::from_secs(4 * 60);

fn startup_retry_delay(attempt: u32) -> Duration {
    // attempt is one-based: the first retry waits 1s, then 2s, 4s, …,
    // capped at 30s: about a minute of waiting in total, on top of the
    // attempts themselves. STARTUP_DEADLINE bounds the sum.
    let exponent = attempt.saturating_sub(1).min(63);
    let multiplier = 1u64.checked_shl(exponent).unwrap_or(u64::MAX);
    Duration::from_millis(
        STARTUP_RETRY_BASE_MS
            .saturating_mul(multiplier)
            .min(STARTUP_RETRY_MAX_MS),
    )
}

async fn retry_startup<T, F, Fut>(operation: F) -> ApiResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ApiResult<T>>,
{
    with_startup_deadline(
        STARTUP_DEADLINE,
        retry_startup_with_sleep(operation, |delay| tokio::time::sleep(delay)),
    )
    .await
}

async fn with_startup_deadline<T>(
    deadline: Duration,
    startup: impl std::future::Future<Output = ApiResult<T>>,
) -> ApiResult<T> {
    tokio::time::timeout(deadline, startup)
        .await
        .unwrap_or_else(|_| {
            Err(ApiError::internal(&format!(
                "startup did not finish within {}s",
                deadline.as_secs()
            )))
        })
}

async fn retry_startup_with_sleep<T, F, Fut, S, SleepFut>(
    mut operation: F,
    mut sleep: S,
) -> ApiResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ApiResult<T>>,
    S: FnMut(Duration) -> SleepFut,
    SleepFut: std::future::Future<Output = ()>,
{
    for attempt in 1..=STARTUP_MAX_ATTEMPTS {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error)
                if error.status == Status::InternalServerError
                    && error.code != "misconfigured"
                    && attempt < STARTUP_MAX_ATTEMPTS =>
            {
                let delay = startup_retry_delay(attempt);
                eprintln!(
                    "startup attempt {attempt} failed; retrying after {}ms: {}",
                    delay.as_millis(),
                    error.code
                );
                sleep(delay).await;
            }
            Err(error) => return Err(error),
        }
    }

    unreachable!("the startup loop always returns")
}

impl AppState {
    /// Retry transient initialization failures a bounded number of times.
    /// With scale-to-zero, initialization happens on the first request after
    /// idle, so an immediate panic would otherwise become a crash loop.
    pub async fn init(cfg: &Config) -> ApiResult<AppState> {
        retry_startup(|| Self::init_once(cfg)).await
    }

    async fn init_once(cfg: &Config) -> ApiResult<AppState> {
        let store = std::sync::Arc::new(store::Store::init(&cfg.storage)?);

        store.verify_conditional_create().await.map_err(|e| {
            let detail = format!("storage failed the conditional-create self-test: {e}");
            match e {
                // Rejected credentials or a missing bucket: retrying is futile.
                StoreError::PermissionDenied { .. }
                | StoreError::Unauthenticated { .. }
                | StoreError::NotFound { .. } => ApiError::misconfigured(&detail),
                _ => ApiError::internal(&detail),
            }
        })?;

        if cfg.server_setup_b64.is_none() {
            eprintln!(
                "note: OPAQUE server setup loaded/generated in storage; for production prefer SYNC_OPAQUE_SERVER_SETUP from a secret manager"
            );
        }

        let server_setup =
            auth::ensure_server_setup(&store, cfg.server_setup_b64.as_deref()).await?;

        let session_ttl = cfg.session_ttl();

        let sessions = Sessions::load(store.clone(), session_ttl).await?;
        let limiter = LoginLimiter::new(store.clone());

        Ok(AppState {
            store,
            storage_kind: cfg.storage.kind_label(),
            username: cfg.username.clone(),
            server_id: cfg.server_id.clone(),
            server_setup,
            handshakes: Mutex::new(HashMap::new()),
            sessions,
            limiter,
            handle_ttl: cfg.handle_ttl,
            registration_token: cfg.registration_token.clone(),
            max_file_bytes: cfg.max_file_bytes,
            quota_bytes: cfg.quota_bytes,
        })
    }
}

/// Max concurrent pending login handshakes (bounded size).
pub const HANDLE_MAP_CAP: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn startup_retries_transient_internal_failures() {
        let attempts = std::sync::Arc::new(AtomicU32::new(0));
        let mut delays = Vec::new();
        let result = retry_startup_with_sleep(
            || {
                let attempts = attempts.clone();
                async move {
                    let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt < 3 {
                        Err(ApiError::internal("transient test failure"))
                    } else {
                        Ok(42)
                    }
                }
            },
            |delay| {
                delays.push(delay);
                std::future::ready(())
            },
        )
        .await;

        assert_eq!(result.expect("startup recovers"), 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(delays, vec![Duration::from_secs(1), Duration::from_secs(2)]);
    }

    #[test]
    fn startup_backoff_is_exponential_and_capped() {
        assert_eq!(startup_retry_delay(1), Duration::from_secs(1));
        assert_eq!(startup_retry_delay(2), Duration::from_secs(2));
        assert_eq!(startup_retry_delay(5), Duration::from_secs(16));
        assert_eq!(startup_retry_delay(6), Duration::from_secs(30));
        assert_eq!(startup_retry_delay(7), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn startup_does_not_retry_permanent_api_errors() {
        let attempts = AtomicU32::new(0);
        let result = retry_startup(|| {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(ApiError::bad_handle()) }
        })
        .await;

        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn startup_does_not_retry_misconfiguration() {
        let attempts = AtomicU32::new(0);
        let result = retry_startup(|| {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(ApiError::misconfigured("bad credentials")) }
        })
        .await;

        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn startup_deadline_bounds_a_hanging_attempt() {
        let hang = std::future::pending::<ApiResult<()>>();
        let error = with_startup_deadline(Duration::from_millis(20), hang)
            .await
            .expect_err("a hanging startup must fail");
        assert_eq!(error.code, "internal");
    }
}
