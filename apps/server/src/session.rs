use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
/// OS file lock around compare-and-write. CAS retries therefore protect
/// session transactions during a brief overlap, without making the app's
/// per-process quota accounting multi-writer safe. The format is unchanged.
pub struct Sessions {
    inner: tokio::sync::Mutex<()>,
    ttl: Duration,
    store: Arc<Store>,
}

struct SessionSnapshot {
    entries: HashMap<String, Instant>,
    meta: Option<object_store::ObjectMeta>,
    /// Expired or corrupt entries were filtered while reading. Even an
    /// operation that otherwise changes nothing must CAS-write this cleanup
    /// so a paused writer cannot reuse the old `ETag` and resurrect an entry.
    needs_write: bool,
}

const MAX_SESSION_CAS_ATTEMPTS: usize = 16;

impl Sessions {
    /// Boot reads the object once to surface storage errors and apply the
    /// same corrupt-file policy as before. Operations always refresh it.
    pub async fn load(store: Arc<Store>, ttl: Duration) -> ApiResult<Sessions> {
        if ttl.is_zero() || Instant::now().checked_add(ttl).is_none() {
            return Err(ApiError::internal(
                "session TTL must be positive and representable",
            ));
        }
        let sessions = Sessions {
            inner: tokio::sync::Mutex::new(()),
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
            let expiry = Instant::now().checked_add(self.ttl).ok_or_else(|| {
                ApiError::internal("session expiry exceeds the monotonic clock range")
            })?;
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
        let Some(raw) = b64_decode(token) else {
            return Ok(false);
        };

        let hash = hex_encode(&Sha256::digest(&raw));
        let mut valid = false;

        self.mutate(|entries| {
            // A CAS retry recomputes both time and validity from the newest
            // snapshot; a stale paused renewal must never set valid=true.
            let now = Instant::now();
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
                let renewed = now.checked_add(self.ttl).ok_or_else(|| {
                    ApiError::internal("session expiry exceeds the monotonic clock range")
                })?;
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
        let Some(raw) = b64_decode(token) else {
            return Err(ApiError::unauthorized());
        };

        let hash = hex_encode(&Sha256::digest(&raw));
        self.mutate(|entries| {
            entries.remove(&hash);
            // Always advance the ETag, even when this snapshot already
            // filtered the entry as expired. A paused renewal holding the
            // old ETag must fail its CAS and re-read the revocation.
            Ok(true)
        })
        .await
    }

    /// Run one read/modify/write transaction, retrying when another writer
    /// changes the object between our read and conditional write.
    async fn mutate<F>(&self, mut operation: F) -> ApiResult<()>
    where
        F: FnMut(&mut HashMap<String, Instant>) -> ApiResult<bool>,
    {
        let _guard = self.inner.lock().await;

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
        let now_unix = unix_now();
        let now_instant = Instant::now();

        match self.store.get_with_meta(store::KEY_SESSIONS).await {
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
                    match from_unix_secs(secs, now_unix, now_instant) {
                        StoredExpiry::Live(expiry) => {
                            entries.insert(hash, expiry);
                        }
                        StoredExpiry::Expired => needs_write = true,
                        StoredExpiry::Corrupt => {
                            warn_corrupt();
                            return Ok(SessionSnapshot {
                                entries: HashMap::new(),
                                meta: Some(meta),
                                needs_write: true,
                            });
                        }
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
        entries: &HashMap<String, Instant>,
    ) -> ApiResult<bool> {
        let payload = jsonify(entries, Instant::now(), unix_now())?;
        let result = match &snapshot.meta {
            Some(meta) => {
                self.store
                    .put_update(store::KEY_SESSIONS, meta, payload)
                    .await
            }
            None => self.store.put_create(store::KEY_SESSIONS, payload).await,
        };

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

/// The sliding-renewal rule: renew once less than half the TTL remains.
fn should_slide(now: Instant, expiry: Instant, ttl: Duration) -> bool {
    expiry.duration_since(now) < Duration::from_secs(ttl.as_secs() / 2)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

enum StoredExpiry {
    Live(Instant),
    Expired,
    Corrupt,
}

fn from_unix_secs(secs: u64, now_unix: u64, now_instant: Instant) -> StoredExpiry {
    if secs <= now_unix {
        return StoredExpiry::Expired;
    }
    match now_instant.checked_add(Duration::from_secs(secs - now_unix)) {
        Some(expiry) => StoredExpiry::Live(expiry),
        None => StoredExpiry::Corrupt,
    }
}

fn to_unix_secs(expiry: Instant, now_instant: Instant, now_unix: u64) -> Option<u64> {
    let remaining = expiry.saturating_duration_since(now_instant);
    now_unix.checked_add(remaining.as_secs())
}

fn jsonify(
    map: &HashMap<String, Instant>,
    now_instant: Instant,
    now_unix: u64,
) -> ApiResult<Vec<u8>> {
    let mut on_disk = HashMap::new();
    for (hash, expiry) in map {
        if *expiry <= now_instant {
            continue;
        }
        let secs = to_unix_secs(*expiry, now_instant, now_unix)
            .ok_or_else(|| ApiError::internal("session expiry exceeds the Unix clock range"))?;
        on_disk.insert(hash.clone(), secs);
    }

    serde_json::to_vec(&on_disk)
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
    fn slide_only_below_half_ttl() {
        let now = Instant::now();
        let ttl = Duration::from_secs(100);

        assert!(should_slide(now, now + Duration::from_secs(49), ttl));
        assert!(!should_slide(now, now + Duration::from_secs(50), ttl));
        assert!(!should_slide(now, now + Duration::from_secs(51), ttl));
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
        renewed.insert(hash, Instant::now() + Duration::from_secs(3600));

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
        let now = Instant::now();
        let expiry = now + Duration::from_secs(1);
        assert_eq!(to_unix_secs(expiry, now, u64::MAX), None);
    }
}
