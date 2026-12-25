use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

use rocket::State;
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::store::{self, Store};

const TOKEN_BYTES: usize = 32;

pub fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn b64_decode(raw: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(raw).ok()
}

fn decode_token(token: &str) -> Option<[u8; TOKEN_BYTES]> {
    b64_decode(token)?.try_into().ok()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Session tokens: random 256-bit values, presented base64-encoded.
/// At rest only `SHA-256(token)` appears, as hex keys mapping to an expiry.
/// Expired entries are garbage-collected on boot and on every mutation.
///
/// `sessions.json` is derived state: a lost or corrupt file costs a
/// re-login, not security, so corruption is wiped with a logged warning
/// instead of aborting the boot - unlike `server_setup.bin` and
/// `credential.bin`, which are irreplaceable.
///
/// Every operation re-reads the object and writes it with an `ETag`
/// precondition. S3 supplies native conditionals; the local backend adds an
/// OS file lock around compare-and-write. Optimistic CAS retries protect
/// session transactions without holding a process-wide mutex across storage
/// I/O. A semaphore bounds concurrent store calls; it is not a request-rate
/// limiter. Expiries stay absolute Unix seconds end to end, exactly as stored,
/// so rewriting the map never alters an entry it did not mean to touch.
pub struct Sessions {
    io: tokio::sync::Semaphore,
    ttl: Duration,
    store: Arc<Store>,
}

struct SessionSnapshot {
    entries: HashMap<String, u64>,
    meta: Option<object_store::ObjectMeta>,
    /// Expired or corrupt entries were filtered while reading. Even an
    /// operation that otherwise changes nothing must CAS-write this cleanup
    /// so a paused writer cannot reuse the old `ETag` and resurrect an entry.
    needs_write: bool,
}

const MAX_SESSION_CAS_ATTEMPTS: usize = 16;
const MAX_CONCURRENT_SESSION_STORE_CALLS: usize = 32;

impl Sessions {
    /// Boot reads the object once to surface storage errors and apply the
    /// same corrupt-file policy as before. Operations always refresh it.
    pub async fn load(store: Arc<Store>, ttl: Duration) -> ApiResult<Sessions> {
        if ttl.as_secs() == 0 || expiry_after(unix_now(), ttl).is_none() {
            return Err(ApiError::internal(
                "session TTL must be positive and representable",
            ));
        }
        let sessions = Sessions {
            io: tokio::sync::Semaphore::new(MAX_CONCURRENT_SESSION_STORE_CALLS),
            ttl,
            store,
        };
        let _ = sessions.read_snapshot().await?;
        Ok(sessions)
    }

    /// Mint a fresh token: insert its hash with the full TTL, persist, and
    /// return the base64 form to hand to the client.
    pub async fn mint(&self) -> ApiResult<String> {
        let mut raw = [0u8; TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut raw);

        let token = b64_encode(&raw);
        let hash = hex_encode(&Sha256::digest(raw));

        self.mutate(|entries| {
            let expiry = expiry_after(unix_now(), self.ttl)
                .ok_or_else(|| ApiError::internal("session expiry exceeds the clock range"))?;
            entries.insert(hash.clone(), expiry);
            Ok(true)
        })
        .await?;

        Ok(token)
    }

    /// Verify a presented token against the latest stored map. On success,
    /// apply the sliding-renewal rule with the same CAS transaction. `Ok(false)`
    /// means an invalid/expired/revoked token; storage failures stay distinct
    /// so a transient S3 error is not reported as a logged-out session.
    pub async fn verify(&self, token: &str) -> ApiResult<bool> {
        let Some(raw) = decode_token(token) else {
            return Ok(false);
        };

        let hash = hex_encode(&Sha256::digest(raw));
        let mut valid = false;

        self.mutate(|entries| {
            // A CAS retry recomputes both time and validity from the newest
            // snapshot; a stale paused renewal must never set valid=true.
            let now = unix_now();
            valid = false;
            let Some(&expiry) = entries.get(&hash) else {
                return Ok(false);
            };

            if expiry <= now {
                entries.remove(&hash);
                return Ok(true);
            }

            valid = true;
            if should_slide(now, expiry, self.ttl) {
                let renewed = expiry_after(now, self.ttl)
                    .ok_or_else(|| ApiError::internal("session expiry exceeds the clock range"))?;
                entries.insert(hash.clone(), renewed);
                return Ok(true);
            }
            Ok(false)
        })
        .await?;

        Ok(valid)
    }

    /// Revoke the presented token. The removal is persisted with CAS, so a
    /// stale instance cannot resurrect it by writing an older map afterwards.
    pub async fn revoke(&self, token: &str) -> ApiResult<()> {
        let Some(raw) = decode_token(token) else {
            return Err(ApiError::unauthorized());
        };

        let hash = hex_encode(&Sha256::digest(raw));
        self.mutate(|entries| {
            entries.remove(&hash);
            // Always advance the ETag, even when this snapshot already
            // filtered the entry as expired. A paused renewal holding the
            // old ETag must fail its CAS and re-read the revocation.
            Ok(true)
        })
        .await
    }

    /// Bound concurrent storage calls without serializing their round trips.
    /// The permit covers only the individual read or write, not parsing,
    /// the CAS retry loop, or the whole request transaction. Saturation fails
    /// fast instead of building an unbounded backlog of billed store calls.
    async fn with_io_permit<T>(
        &self,
        operation: impl std::future::Future<Output = T>,
    ) -> ApiResult<T> {
        let _permit = self.io.try_acquire().map_err(|_| ApiError::throttled(1))?;
        Ok(operation.await)
    }

    /// Run one read/modify/write transaction, retrying when another writer
    /// changes the object between our read and conditional write.
    async fn mutate<F>(&self, mut operation: F) -> ApiResult<()>
    where
        F: FnMut(&mut HashMap<String, u64>) -> ApiResult<bool>,
    {
        for _ in 0..MAX_SESSION_CAS_ATTEMPTS {
            let snapshot = self.read_snapshot().await?;
            let mut entries = snapshot.entries.clone();
            let changed = operation(&mut entries)?;
            if !changed && !snapshot.needs_write {
                return Ok(());
            }
            if self.write_snapshot(&snapshot, &entries).await? {
                return Ok(());
            }
        }

        Err(ApiError::internal(
            "session store changed too frequently; retry the request",
        ))
    }

    async fn read_snapshot(&self) -> ApiResult<SessionSnapshot> {
        let now = unix_now();

        let result = self
            .with_io_permit(self.store.get_with_meta(store::KEY_SESSIONS))
            .await?;
        match result {
            Ok((bytes, meta)) => {
                let warn_corrupt = || {
                    eprintln!(
                        "warning: sessions.json is corrupt; \
                         starting with no sessions (a re-login is required)"
                    );
                };
                let parsed: HashMap<String, u64> =
                    if let Ok(parsed) = serde_json::from_slice(&bytes) {
                        parsed
                    } else {
                        warn_corrupt();
                        return Ok(SessionSnapshot {
                            entries: HashMap::new(),
                            meta: Some(meta),
                            needs_write: true,
                        });
                    };
                let mut entries = HashMap::new();
                let mut needs_write = false;
                for (hash, secs) in parsed {
                    if secs > MAX_EXPIRY_UNIX_SECS {
                        warn_corrupt();
                        return Ok(SessionSnapshot {
                            entries: HashMap::new(),
                            meta: Some(meta),
                            needs_write: true,
                        });
                    }
                    if secs > now {
                        entries.insert(hash, secs);
                    } else {
                        needs_write = true;
                    }
                }
                Ok(SessionSnapshot {
                    entries,
                    meta: Some(meta),
                    needs_write,
                })
            }
            Err(object_store::Error::NotFound { .. }) => Ok(SessionSnapshot {
                entries: HashMap::new(),
                meta: None,
                needs_write: false,
            }),
            Err(other) => Err(ApiError::from(other)),
        }
    }

    /// Returns `Ok(false)` when the conditional write lost a race and the
    /// caller should re-read and retry.
    async fn write_snapshot(
        &self,
        snapshot: &SessionSnapshot,
        entries: &HashMap<String, u64>,
    ) -> ApiResult<bool> {
        let payload = jsonify(entries, unix_now())?;
        let result = self
            .with_io_permit(async move {
                match &snapshot.meta {
                    Some(meta) => {
                        self.store
                            .put_update(store::KEY_SESSIONS, meta, payload)
                            .await
                    }
                    None => self.store.put_create(store::KEY_SESSIONS, payload).await,
                }
            })
            .await?;

        match result {
            Ok(()) => Ok(true),
            Err(
                object_store::Error::Precondition { .. }
                | object_store::Error::AlreadyExists { .. },
            ) => Ok(false),
            Err(other) => Err(ApiError::from(other)),
        }
    }
}

/// Any stored expiry beyond this (the signed 64-bit time range) cannot have
/// been written by this server: the file is corrupt.
const MAX_EXPIRY_UNIX_SECS: u64 = i64::MAX.unsigned_abs();

/// `now + ttl` in Unix seconds, or `None` when out of range.
fn expiry_after(now: u64, ttl: Duration) -> Option<u64> {
    now.checked_add(ttl.as_secs())
        .filter(|expiry| *expiry <= MAX_EXPIRY_UNIX_SECS)
}

/// The sliding-renewal rule: renew once less than half the TTL remains.
fn should_slide(now: u64, expiry: u64, ttl: Duration) -> bool {
    expiry.saturating_sub(now) < ttl.as_secs() / 2
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Serialize the live entries verbatim; expired ones are dropped.
fn jsonify(map: &HashMap<String, u64>, now: u64) -> ApiResult<Vec<u8>> {
    let live: HashMap<&String, u64> = map
        .iter()
        .filter(|(_, expiry)| **expiry > now)
        .map(|(hash, expiry)| (hash, *expiry))
        .collect();

    serde_json::to_vec(&live)
        .map_err(|e| ApiError::internal(&format!("session serialization failed: {e}")))
}

/// Request guard: the `Authorization: Bearer <token>` presented is valid
/// (verified against the session cache, with sliding renewal applied).
/// A rejecting guard: on failure, routing aborts and the 401 catcher
/// answers - before any route's data guard reads the request body, so
/// an unauthenticated call buffers nothing.
pub struct Authenticated(pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Authenticated {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let unauthorized = || Outcome::Error((Status::Unauthorized, ApiError::unauthorized()));

        let Some(app) = req.rocket().state::<AppState>() else {
            return Outcome::Error((
                Status::InternalServerError,
                ApiError::internal("no managed AppState"),
            ));
        };

        let Some(header) = req.headers().get_one("Authorization") else {
            crate::logging::auth_failure(req, "missing Authorization header");
            return unauthorized();
        };

        let Some(token) = header.strip_prefix("Bearer ") else {
            crate::logging::auth_failure(req, "Authorization header is not 'Bearer <token>'");
            return unauthorized();
        };

        match app.sessions.verify(token).await {
            Ok(true) => Outcome::Success(Authenticated(token.to_string())),
            Ok(false) => {
                crate::logging::auth_failure(
                    req,
                    "bearer token rejected (unknown, expired, or revoked)",
                );
                unauthorized()
            }
            Err(error) if error.status == Status::TooManyRequests => {
                Outcome::Error((Status::TooManyRequests, error))
            }
            Err(error) => Outcome::Error((Status::InternalServerError, error)),
        }
    }
}

// --- routes -------------------------------------------------------------------------

#[derive(rocket::serde::Serialize)]
pub struct WhoamiBody {
    pub username: String,
}

/// Cheap session check: `200 {"username"}` when the bearer token is valid.
/// The guard is the only failure path, so the handler itself is infallible.
#[rocket::get("/whoami")]
pub fn whoami(state: &State<AppState>, _auth: Authenticated) -> Json<WhoamiBody> {
    Json(WhoamiBody {
        username: state.username.clone(),
    })
}

/// Revoke the presented token; `204`. Only a valid token reaches this
/// route (the guard rejects everything else), so revocation always
/// targets a live session.
#[rocket::post("/logout")]
pub async fn logout(
    state: &State<AppState>,
    auth: Authenticated,
) -> ApiResult<rocket::response::status::NoContent> {
    state.sessions.revoke(&auth.0).await?;

    Ok(rocket::response::status::NoContent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_decoder_requires_exactly_32_bytes() {
        for size in [0, 1, 31, 33, 64] {
            let raw = vec![7u8; size];
            assert!(decode_token(&b64_encode(&raw)).is_none());
        }
        assert!(decode_token("not base64").is_none());

        let raw = [7u8; TOKEN_BYTES];
        assert_eq!(decode_token(&b64_encode(&raw)), Some(raw));
    }

    #[test]
    fn slide_only_below_half_ttl() {
        let now = 1_000;
        let ttl = Duration::from_secs(100);

        assert!(should_slide(now, now + 49, ttl));
        assert!(!should_slide(now, now + 50, ttl));
        assert!(!should_slide(now, now + 51, ttl));
    }

    fn test_store(label: &str) -> Arc<Store> {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-sessions-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Arc::new(
            Store::init(&crate::config::StorageConfig::Local { data_dir: dir })
                .expect("store init"),
        )
    }

    #[tokio::test]
    async fn mint_verify_revoke_roundtrip() {
        let store = test_store("roundtrip");
        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("load");

        let token = sessions.mint().await.expect("mint");
        assert!(
            sessions.verify(&token).await.expect("verify"),
            "token verifies"
        );

        sessions.revoke(&token).await.expect("revoke");
        assert!(
            !sessions.verify(&token).await.expect("verify"),
            "revoked token refused"
        );
    }

    #[tokio::test]
    async fn only_the_hash_is_stored_on_disk() {
        let store = test_store("hash-at-rest");
        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("load");

        let token = sessions.mint().await.expect("mint");

        let raw = String::from_utf8(store.get(store::KEY_SESSIONS).await.expect("read").to_vec())
            .expect("utf8");
        let parsed: HashMap<String, u64> = serde_json::from_str(&raw).expect("json");
        assert_eq!(parsed.len(), 1, "one session on disk");
        assert!(
            !raw.contains(&token),
            "the token itself never appears on disk"
        );
        assert!(parsed.keys().all(|k| k.len() == 64), "keys are sha256 hex");
    }

    #[tokio::test]
    async fn persistence_survives_a_restart() {
        let store = test_store("restart");
        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("load");

        let token = sessions.mint().await.expect("mint");

        // A second Sessions over the same store simulates a boot reload.
        let reborn = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("reload");

        assert!(
            reborn.verify(&token).await.expect("verify"),
            "token survives a restart"
        );
    }

    #[tokio::test]
    async fn expired_entries_are_dropped_at_boot() {
        let store = test_store("expired-at-boot");

        let mut live_raw = [1u8; TOKEN_BYTES];
        let mut dead_raw = [2u8; TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut live_raw);
        rand::rngs::OsRng.fill_bytes(&mut dead_raw);

        let live_hash = hex_encode(&Sha256::digest(live_raw));
        let dead_hash = hex_encode(&Sha256::digest(dead_raw));

        let file = serde_json::json!({
            live_hash.clone(): unix_now() + 3600,
            dead_hash.clone(): unix_now().saturating_sub(10),
        });
        store
            .put(store::KEY_SESSIONS, serde_json::to_vec(&file).unwrap())
            .await
            .expect("write fixture");

        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("load");

        assert!(
            sessions
                .verify(&b64_encode(&live_raw))
                .await
                .expect("verify"),
            "live entry survives the boot purge"
        );

        assert!(
            !sessions
                .verify(&b64_encode(&dead_raw))
                .await
                .expect("verify"),
            "expired entry dropped at boot"
        );

        let raw = store.get(store::KEY_SESSIONS).await.expect("read sessions");
        let persisted: HashMap<String, u64> = serde_json::from_slice(&raw).expect("session json");
        assert!(persisted.contains_key(&live_hash));
        assert!(
            !persisted.contains_key(&dead_hash),
            "expiry cleanup is persisted"
        );
    }

    #[tokio::test]
    async fn corrupt_sessions_json_is_wiped_not_fatal() {
        let store = test_store("corrupt");
        store
            .put(store::KEY_SESSIONS, b"definitely not json".as_slice())
            .await
            .expect("write garbage");

        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("corrupt file must not abort the boot");

        let token = sessions.mint().await.expect("mint works after wipe");
        assert!(
            sessions.verify(&token).await.expect("verify"),
            "new session verifies"
        );
    }

    #[tokio::test]
    async fn concurrent_mints_from_two_instances_are_preserved() {
        let store = test_store("concurrent-mints");
        let first = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("first load");
        let second = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("second load");

        let (first_token, second_token) = tokio::join!(first.mint(), second.mint());
        let first_token = first_token.expect("first mint");
        let second_token = second_token.expect("second mint");

        let reborn = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("reload");
        assert!(reborn.verify(&first_token).await.expect("verify first"));
        assert!(reborn.verify(&second_token).await.expect("verify second"));

        let raw = store.get(store::KEY_SESSIONS).await.expect("read sessions");
        let parsed: HashMap<String, u64> = serde_json::from_slice(&raw).expect("session json");
        assert_eq!(parsed.len(), 2, "neither concurrent mint was lost");
    }

    #[tokio::test]
    async fn stale_instance_cannot_resurrect_a_revoked_token() {
        let store = test_store("revoke-overlap");
        let first = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("first load");
        let stale = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("stale load");
        let token = first.mint().await.expect("mint");

        first.revoke(&token).await.expect("revoke");

        assert!(!stale.verify(&token).await.expect("stale verify"));
        let reborn = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("reload");
        assert!(!reborn.verify(&token).await.expect("reborn verify"));
    }

    #[tokio::test]
    async fn storage_io_is_concurrent_bounded_and_fail_fast() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sessions = Arc::new(
            Sessions::load(test_store("io-concurrency"), Duration::from_secs(3600))
                .await
                .expect("sessions"),
        );
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let mut tasks = Vec::new();

        for _ in 0..MAX_CONCURRENT_SESSION_STORE_CALLS {
            let sessions = sessions.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            let release = release.clone();
            tasks.push(tokio::spawn(async move {
                sessions
                    .with_io_permit(async move {
                        let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                        maximum.fetch_max(now, Ordering::SeqCst);
                        started.add_permits(1);
                        release.acquire().await.expect("release permit").forget();
                        active.fetch_sub(1, Ordering::SeqCst);
                    })
                    .await
            }));
        }

        let started_permit = tokio::time::timeout(
            Duration::from_secs(2),
            started.acquire_many(
                u32::try_from(MAX_CONCURRENT_SESSION_STORE_CALLS)
                    .expect("small concurrency constant"),
            ),
        )
        .await
        .expect("independent storage calls must not serialize behind one mutex")
        .expect("started permits");
        assert_eq!(
            active.load(Ordering::SeqCst),
            MAX_CONCURRENT_SESSION_STORE_CALLS
        );
        assert_eq!(
            maximum.load(Ordering::SeqCst),
            MAX_CONCURRENT_SESSION_STORE_CALLS
        );
        drop(started_permit);

        let saturated =
            tokio::time::timeout(Duration::from_secs(1), sessions.with_io_permit(async {}))
                .await
                .expect("saturation must not queue another storage operation");
        let error = saturated.expect_err("saturation returns throttled");
        assert_eq!(error.status, rocket::http::Status::TooManyRequests);
        assert_eq!(error.code, "throttled");
        assert_eq!(error.retry_after, Some(1));

        release.add_permits(MAX_CONCURRENT_SESSION_STORE_CALLS);
        for task in tasks {
            task.await.expect("task join").expect("I/O operation");
        }
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(
            maximum.load(Ordering::SeqCst),
            MAX_CONCURRENT_SESSION_STORE_CALLS
        );
    }

    #[tokio::test]
    async fn saturated_guard_returns_json_throttled_with_retry_after() {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-sessions-{}-saturated-guard",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = crate::config::Config {
            host: "127.0.0.1".parse().expect("host"),
            port: 0,
            storage: crate::config::StorageConfig::Local { data_dir: dir },
            username: "alice".to_string(),
            server_id: "http://127.0.0.1:8420".to_string(),
            server_setup_b64: None,
            session_ttl_days: 30,
            registration_token: "test-registration-token".to_string(),
            handle_ttl: Duration::from_secs(60),
            max_file_bytes: crate::config::DEFAULT_MAX_FILE_BYTES,
            quota_bytes: crate::config::DEFAULT_QUOTA_BYTES,
        };
        let rocket = crate::build_rocket(cfg).await;
        let app = rocket.state::<AppState>().expect("managed app");
        app.sessions
            .io
            .acquire_many(
                u32::try_from(MAX_CONCURRENT_SESSION_STORE_CALLS).expect("small constant"),
            )
            .await
            .expect("all I/O permits")
            .forget();
        let client = rocket::local::asynchronous::Client::tracked(rocket)
            .await
            .expect("client");
        let token = b64_encode(&[1u8; TOKEN_BYTES]);

        let response = client
            .get("/api/whoami")
            .header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), rocket::http::Status::TooManyRequests);
        assert_eq!(response.headers().get_one("Retry-After"), Some("1"));
        let body = response.into_string().await.expect("response body");
        let json: serde_json::Value = serde_json::from_str(&body).expect("JSON error body");
        assert_eq!(json, serde_json::json!({ "error": "throttled" }));
    }

    #[tokio::test]
    async fn revocation_fences_a_paused_renewal_after_expiry() {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-sessions-{}-paused-renewal",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = crate::config::StorageConfig::Local { data_dir: dir };
        let first_store = Arc::new(Store::init(&cfg).expect("first store"));
        let second_store = Arc::new(Store::init(&cfg).expect("second store"));
        let raw = [42u8; TOKEN_BYTES];
        let token = b64_encode(&raw);
        let hash = hex_encode(&Sha256::digest(raw));
        first_store
            .put(
                store::KEY_SESSIONS,
                serde_json::to_vec(&serde_json::json!({ hash.clone(): unix_now() + 1 }))
                    .expect("fixture json"),
            )
            .await
            .expect("write expiring session");
        let first = Sessions::load(first_store, Duration::from_secs(3600))
            .await
            .expect("first sessions");
        let second = Sessions::load(second_store, Duration::from_secs(3600))
            .await
            .expect("second sessions");

        // This is the snapshot a paused verify/renewal would hold.
        let stale = first.read_snapshot().await.expect("stale snapshot");
        let mut renewed = stale.entries.clone();
        renewed.insert(hash, unix_now() + 3600);

        // Let the original entry expire without changing its object/ETag.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        second.revoke(&token).await.expect("revocation write");

        // The revocation advanced the ETag even though its fresh snapshot
        // had already filtered the expired entry. The paused CAS must lose.
        assert!(
            !first
                .write_snapshot(&stale, &renewed)
                .await
                .expect("stale CAS result"),
            "a paused renewal cannot resurrect a revoked token"
        );
        assert!(!second.verify(&token).await.expect("verify revoked"));
    }

    #[tokio::test]
    async fn unrepresentable_expiry_uses_the_corrupt_file_policy() {
        let store = test_store("extreme-expiry");
        let raw = [9u8; TOKEN_BYTES];
        let token = b64_encode(&raw);
        let hash = hex_encode(&Sha256::digest(raw));
        store
            .put(
                store::KEY_SESSIONS,
                serde_json::to_vec(&serde_json::json!({ hash: u64::MAX })).expect("fixture json"),
            )
            .await
            .expect("write extreme expiry");

        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("corrupt expiry must not panic or abort boot");
        assert!(!sessions.verify(&token).await.expect("verify corrupt"));
        let raw = store
            .get(store::KEY_SESSIONS)
            .await
            .expect("read cleaned file");
        let persisted: HashMap<String, u64> = serde_json::from_slice(&raw).expect("clean json");
        assert!(
            persisted.is_empty(),
            "corrupt entries are wiped on mutation"
        );
    }

    #[tokio::test]
    async fn zero_ttl_is_rejected_by_the_session_layer_too() {
        let result = Sessions::load(test_store("zero-ttl"), Duration::ZERO).await;
        assert!(result.is_err());
    }

    #[test]
    fn unix_expiry_addition_is_checked() {
        let ttl = Duration::from_secs(1);
        assert_eq!(expiry_after(100, ttl), Some(101));
        assert_eq!(expiry_after(MAX_EXPIRY_UNIX_SECS, ttl), None);
        assert_eq!(expiry_after(u64::MAX, ttl), None);
    }

    #[tokio::test]
    async fn unrelated_writes_leave_other_expiries_untouched() {
        let store = test_store("stable-expiry");
        let hash = hex_encode(&Sha256::digest([5u8; TOKEN_BYTES]));
        let expiry = unix_now() + 3000;
        store
            .put(
                store::KEY_SESSIONS,
                serde_json::to_vec(&serde_json::json!({ hash.clone(): expiry }))
                    .expect("fixture json"),
            )
            .await
            .expect("write fixture");
        let sessions = Sessions::load(store.clone(), Duration::from_secs(3600))
            .await
            .expect("load");

        for _ in 0..20 {
            sessions
                .revoke(&b64_encode(&[6u8; TOKEN_BYTES]))
                .await
                .expect("unrelated write");
        }

        let raw = store.get(store::KEY_SESSIONS).await.expect("read sessions");
        let persisted: HashMap<String, u64> = serde_json::from_slice(&raw).expect("session json");
        assert_eq!(persisted.get(&hash), Some(&expiry));
    }
}
