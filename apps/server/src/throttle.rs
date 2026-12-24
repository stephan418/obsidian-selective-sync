use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use object_store::Error as StoreError;
use serde::{Deserialize, Serialize};

use crate::store::{self, Store};

const REPLENISH_1_PER: Duration = Duration::from_secs(30);
const BURST_SIZE: u32 = 5;
const MAX_LIMITER_CAS_ATTEMPTS: usize = 16;
const LIMITER_STATE_VERSION: u32 = 1;

/// The login limiter is a persistent GCRA bucket. Every accepted KE1
/// reserves one cell before any password work happens; rejected attempts do
/// not change the stored theoretical arrival time (TAT).
///
/// The state lives in the same store as the other server state so a cold
/// start cannot hand an attacker a fresh burst. Native S3 conditionals (or
/// the local interprocess lock) protect read/check/write. The absolute TAT
/// also assumes synchronized wall clocks; rollout remains single-writer so
/// clock skew between overlapping instances cannot reset or extend budget.
pub struct LoginLimiter {
    store: Arc<Store>,
    local_lock: tokio::sync::Mutex<()>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

#[derive(Debug)]
pub enum LoginLimitError {
    Throttled(Duration),
    Store(StoreError),
    Corrupt(String),
    Contended,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedLimiter {
    version: u32,
    /// Wall-clock nanoseconds since the Unix epoch, encoded as a string so
    /// the full u64 range survives JSON round-trips without precision loss.
    tat_nanos: String,
}

struct LimiterSnapshot {
    tat: Option<u64>,
    meta: Option<object_store::ObjectMeta>,
}

impl LoginLimiter {
    pub fn new(store: Arc<Store>) -> LoginLimiter {
        Self::with_clock(store, now_nanos)
    }

    fn with_clock<F>(store: Arc<Store>, clock: F) -> LoginLimiter
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        LoginLimiter {
            store,
            local_lock: tokio::sync::Mutex::new(()),
            clock: Arc::new(clock),
        }
    }

    /// Reserve one login attempt, or return the time until the next cell is
    /// available. Storage corruption and exhaustion fail closed.
    pub async fn begin(&self) -> Result<(), LoginLimitError> {
        let _guard = self.local_lock.lock().await;
        let increment = duration_nanos(REPLENISH_1_PER);
        let tolerance = increment.saturating_mul(u64::from(BURST_SIZE.saturating_sub(1)));

        for _ in 0..MAX_LIMITER_CAS_ATTEMPTS {
            let now = (self.clock)();
            let snapshot = self.read_snapshot().await?;
            let tat = snapshot.tat.unwrap_or(now);
            let earliest = tat.saturating_sub(tolerance);

            if now < earliest {
                return Err(LoginLimitError::Throttled(Duration::from_nanos(
                    earliest - now,
                )));
            }

            let next = tat.max(now).saturating_add(increment);
            let payload = serde_json::to_vec(&PersistedLimiter {
                version: LIMITER_STATE_VERSION,
                tat_nanos: next.to_string(),
            })
            .map_err(|e| LoginLimitError::Corrupt(format!("serialize limiter: {e}")))?;

            let result = match &snapshot.meta {
                Some(meta) => {
                    self.store
                        .put_update(store::KEY_LOGIN_LIMITER, meta, payload)
                        .await
                }
                None => {
                    self.store
                        .put_create(store::KEY_LOGIN_LIMITER, payload)
                        .await
                }
            };

            match result {
                Ok(()) => return Ok(()),
                Err(StoreError::Precondition { .. } | StoreError::AlreadyExists { .. }) => {
                    // Another instance reserved a cell first. Re-read its TAT
                    // and make the decision against that newer state.
                }
                Err(other) => return Err(LoginLimitError::Store(other)),
            }
        }

        Err(LoginLimitError::Contended)
    }

    async fn read_snapshot(&self) -> Result<LimiterSnapshot, LoginLimitError> {
        match self.store.get_with_meta(store::KEY_LOGIN_LIMITER).await {
            Ok((bytes, meta)) => {
                let parsed: PersistedLimiter = serde_json::from_slice(&bytes).map_err(|e| {
                    LoginLimitError::Corrupt(format!("invalid login limiter state: {e}"))
                })?;
                if parsed.version != LIMITER_STATE_VERSION {
                    return Err(LoginLimitError::Corrupt(format!(
                        "unsupported login limiter state version {}",
                        parsed.version
                    )));
                }
                let tat = parsed.tat_nanos.parse::<u64>().map_err(|e| {
                    LoginLimitError::Corrupt(format!("invalid login limiter TAT: {e}"))
                })?;
                Ok(LimiterSnapshot {
                    tat: Some(tat),
                    meta: Some(meta),
                })
            }
            Err(StoreError::NotFound { .. }) => Ok(LimiterSnapshot {
                tat: None,
                meta: None,
            }),
            Err(other) => Err(LoginLimitError::Store(other)),
        }
    }
}

fn duration_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn now_nanos() -> u64 {
    duration_nanos(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_store(label: &str) -> Arc<Store> {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-limiter-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Arc::new(
            Store::init(&crate::config::StorageConfig::Local { data_dir: dir })
                .expect("store init"),
        )
    }

    fn limiter_at(store: Arc<Store>, now: Arc<AtomicU64>) -> LoginLimiter {
        LoginLimiter::with_clock(store, move || now.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn burst_then_refusal_with_bounded_retry() {
        let now = Arc::new(AtomicU64::new(1_000_000_000));
        let limiter = limiter_at(test_store("burst"), now);

        for _ in 0..BURST_SIZE {
            assert!(limiter.begin().await.is_ok(), "burst must pass");
        }
        match limiter.begin().await {
            Err(LoginLimitError::Throttled(wait)) => {
                assert!(wait > Duration::ZERO);
                assert!(wait <= REPLENISH_1_PER);
            }
            other => panic!("expected throttling, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn budget_survives_a_restart() {
        let store = test_store("restart");
        let now = Arc::new(AtomicU64::new(1_000_000_000));
        let first = limiter_at(store.clone(), now.clone());
        for _ in 0..BURST_SIZE {
            first.begin().await.expect("initial burst");
        }

        let restarted = limiter_at(store, now.clone());
        assert!(matches!(
            restarted.begin().await,
            Err(LoginLimitError::Throttled(_))
        ));

        now.fetch_add(duration_nanos(REPLENISH_1_PER), Ordering::SeqCst);
        restarted.begin().await.expect("replenished cell");
    }

    #[tokio::test]
    async fn concurrent_instances_share_one_budget() {
        let store = test_store("concurrent");
        let now = Arc::new(AtomicU64::new(1_000_000_000));
        let first = limiter_at(store.clone(), now.clone());
        let second = limiter_at(store, now);
        let mut results = Vec::new();

        for _ in 0..3 {
            let (a, b) = tokio::join!(first.begin(), second.begin());
            results.push(a);
            results.push(b);
        }

        let allowed = results
            .iter()
            .filter(|result| matches!(result, Ok(())))
            .count();
        assert_eq!(allowed, BURST_SIZE as usize);
    }

    #[tokio::test]
    async fn corrupt_state_fails_closed() {
        let store = test_store("corrupt");
        store
            .put(store::KEY_LOGIN_LIMITER, b"not json".as_slice())
            .await
            .expect("write corrupt fixture");
        let limiter = LoginLimiter::new(store);

        assert!(matches!(
            limiter.begin().await,
            Err(LoginLimitError::Corrupt(_))
        ));
    }
}
