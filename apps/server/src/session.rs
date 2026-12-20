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
/// At rest (in memory and on disk) only `SHA-256(token)` appears, as hex
/// keys mapping to an expiry. Expired entries are garbage-collected on
/// boot and on every persist.
///
/// `sessions.json` is derived state: a lost or corrupt file costs a
/// re-login, not security, so corruption is wiped with a logged warning
/// instead of aborting the boot - unlike `server_setup.bin` and
/// `credential.bin`, which are irreplaceable.
pub struct Sessions {
    inner: tokio::sync::Mutex<HashMap<String, Instant>>,
    ttl: Duration,
    store: Arc<Store>,
}

impl Sessions {
    /// Boot: read `sessions.json` (if it exists), dropping expired entries.
    pub async fn load(store: Arc<Store>, ttl: Duration) -> ApiResult<Sessions> {
        let map = match store.get(store::KEY_SESSIONS).await {
            Ok(bytes) => {
                let now_unix = unix_now();
                let now_instant = Instant::now();

                let parsed: HashMap<String, u64> =
                    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                        eprintln!(
                            "warning: sessions.json is corrupt; \
                             starting with no sessions (a re-login is required)"
                        );
                        HashMap::new()
                    });

                parsed
                    .into_iter()
                    .filter_map(|(hash, secs)| {
                        from_unix_secs(secs, now_unix, now_instant).map(|exp| (hash, exp))
                    })
                    .collect()
            }

            Err(object_store::Error::NotFound { .. }) => HashMap::new(),

            Err(other) => return Err(ApiError::from(other)),
        };

        Ok(Sessions {
            inner: tokio::sync::Mutex::new(map),
            ttl,
            store,
        })
    }

    /// Mint a fresh token: insert its hash with the full TTL, persist, and
    /// return the base64 form to hand to the client.
    pub async fn mint(&self) -> ApiResult<String> {
        let mut raw = [0u8; TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut raw);

        let token = b64_encode(&raw);
        let hash = hex_encode(&Sha256::digest(raw));

        let mut map = self.inner.lock().await;
        map.insert(hash, Instant::now() + self.ttl);
        self.persist(&map).await?;

        Ok(token)
    }

    /// Verify a presented token. On success, apply the sliding-renewal
    /// rule: with less than half the TTL remaining, expiry slides to
    /// `now + TTL`. A persistence failure while sliding is logged but not
    /// fatal - the session's validity lives in memory; the renewal is
    /// bookkeeping.
    pub async fn verify(&self, token: &str) -> Result<(), ()> {
        let Some(raw) = b64_decode(token) else {
            return Err(());
        };

        let hash = hex_encode(&Sha256::digest(&raw));
        let now = Instant::now();

        let mut map = self.inner.lock().await;

        let Some(&expiry) = map.get(&hash) else {
            return Err(());
        };

        if expiry <= now {
            map.remove(&hash);
            let _ = self.persist(&map).await;

            return Err(());
        }

        if should_slide(now, expiry, self.ttl) {
            let new_expiry = now + self.ttl;
            map.insert(hash, new_expiry);

            if let Err(e) = self.persist(&map).await {
                eprintln!("warning: session renewal not persisted (stays valid in memory): {e:?}");
            }
        }

        Ok(())
    }

    /// Revoke the presented token. Removing it from memory is the actual
    /// revocation; persisting the smaller map is required, not best
    /// effort - a restart must not resurrect a revoked token.
    pub async fn revoke(&self, token: &str) -> ApiResult<()> {
        let Some(raw) = b64_decode(token) else {
            return Err(ApiError::unauthorized());
        };

        let hash = hex_encode(&Sha256::digest(&raw));

        let mut map = self.inner.lock().await;
        map.remove(&hash);

        self.persist(&map).await?;

        Ok(())
    }

    /// Write the map (expired dropped) as plain JSON under the session
    /// mutex. Single-writer process, so a plain overwrite is correct.
    async fn persist(&self, map: &HashMap<String, Instant>) -> ApiResult<()> {
        let payload = jsonify(map, Instant::now(), unix_now())?;

        self.store.put(store::KEY_SESSIONS, payload).await?;
        Ok(())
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

fn from_unix_secs(secs: u64, now_unix: u64, now_instant: Instant) -> Option<Instant> {
    if secs > now_unix {
        Some(now_instant + Duration::from_secs(secs - now_unix))
    } else {
        None
    }
}

fn to_unix_secs(expiry: Instant, now_instant: Instant, now_unix: u64) -> u64 {
    let remaining = expiry.saturating_duration_since(now_instant);
    now_unix + remaining.as_secs()
}

fn jsonify(
    map: &HashMap<String, Instant>,
    now_instant: Instant,
    now_unix: u64,
) -> ApiResult<Vec<u8>> {
    let on_disk: HashMap<String, u64> = map
        .iter()
        .filter(|(_, expiry)| **expiry > now_instant)
        .map(|(hash, expiry)| (hash.clone(), to_unix_secs(*expiry, now_instant, now_unix)))
        .collect();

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

        if app.sessions.verify(token).await.is_ok() {
            Outcome::Success(Authenticated(token.to_string()))
        } else {
            crate::logging::auth_failure(
                req,
                "bearer token rejected (unknown, expired, or revoked)",
            );
            unauthorized()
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
        sessions.verify(&token).await.expect("token verifies");

        sessions.revoke(&token).await.expect("revoke");
        sessions
            .verify(&token)
            .await
            .expect_err("revoked token refused");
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

        reborn
            .verify(&token)
            .await
            .expect("token survives a restart");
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

        sessions
            .verify(&b64_encode(&live_raw))
            .await
            .expect("live entry survives the boot purge");

        sessions
            .verify(&b64_encode(&dead_raw))
            .await
            .expect_err("expired entry dropped at boot");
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
        sessions.verify(&token).await.expect("new session verifies");
    }
}
