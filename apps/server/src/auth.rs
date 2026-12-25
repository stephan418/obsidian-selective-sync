use std::time::Instant;

use sha2::{Digest, Sha256, Sha512};

use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::key_exchange::tripledh::TripleDh;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, Identifiers, RegistrationRequest,
    RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration,
};
use rocket::State;

use crate::error::{ApiError, ApiResult};
use crate::session::{b64_decode as b64_decode_opt, b64_encode};
use crate::state::AppState;
use crate::store;
use crate::throttle::LoginLimitError;

/// OPAQUE-ristretto255-SHA-512 suite, Argon2id KSF. The KSF type exists
/// for suite parity only - the server never executes it; password
/// stretching happens client-side, inside the blinded handshake values.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

pub fn b64_decode(raw: &str) -> ApiResult<Vec<u8>> {
    b64_decode_opt(raw).ok_or_else(|| ApiError::bad_request_with("invalid base64"))
}

/// Load OPAQUE long-term server key material: env override if
/// set, else the stored object, else generate once and create-lock it.
/// If another instance won the create race, load the winner's setup.
pub async fn ensure_server_setup(
    store: &store::Store,
    override_b64: Option<&str>,
) -> ApiResult<opaque_ke::ServerSetup<Suite>> {
    if let Some(raw) = override_b64 {
        let bytes = b64_decode(raw)?;
        return opaque_ke::ServerSetup::<Suite>::deserialize(&bytes).map_err(|e| {
            ApiError::misconfigured(&format!("invalid SYNC_OPAQUE_SERVER_SETUP: {e}"))
        });
    }

    match store.get(store::KEY_SERVER_SETUP).await {
        Ok(bytes) => opaque_ke::ServerSetup::<Suite>::deserialize(&bytes).map_err(|e| {
            ApiError::misconfigured(&format!("stored server_setup.bin is corrupt: {e}"))
        }),

        Err(object_store::Error::NotFound { .. }) => {
            let setup = opaque_ke::ServerSetup::<Suite>::new(&mut rand::rngs::OsRng);
            let serialized = setup.serialize();

            match store
                .put_create(store::KEY_SERVER_SETUP, serialized.to_vec())
                .await
            {
                Ok(()) => Ok(setup),

                // A concurrent boot generated first: adopt the winner's
                // key material instead of erroring out.
                Err(object_store::Error::AlreadyExists { .. }) => {
                    let bytes = store.get(store::KEY_SERVER_SETUP).await?;
                    opaque_ke::ServerSetup::<Suite>::deserialize(&bytes).map_err(|e| {
                        ApiError::misconfigured(&format!("stored server_setup.bin is corrupt: {e}"))
                    })
                }

                Err(other) => Err(ApiError::from(other)),
            }
        }

        Err(other) => Err(ApiError::from(other)),
    }
}

// --- wire bodies -------------------------------------------------------------------

#[derive(rocket::serde::Deserialize)]
pub struct RegisterBody {
    pub request: String,
}

#[derive(rocket::serde::Serialize)]
pub struct RegisterResponseBody {
    pub response: String,
}

#[derive(rocket::serde::Deserialize)]
pub struct RegisterFinishBody {
    pub upload: String,
}

#[derive(rocket::serde::Deserialize)]
pub struct LoginBody {
    pub request: String,
}

#[derive(rocket::serde::Serialize)]
pub struct LoginResponseBody {
    pub response: String,
    pub handle: String,
}

#[derive(rocket::serde::Deserialize)]
pub struct LoginFinishBody {
    pub handle: String,
    pub request: String,
}

#[derive(rocket::serde::Serialize)]
pub struct LoginFinishResponseBody {
    pub token: String,
}

// --- handlers ---------------------------------------------------------------------

/// Request guard: the bootstrap secret (X-Registration-Token) presented
/// matches the configured one (constant-time). A rejecting guard: on
/// failure routing aborts and the 403 catcher answers, before the
/// route's data guard reads the request body - so a foreign
/// registration attempt buffers nothing.
pub struct RegistrationToken;

#[rocket::async_trait]
impl<'r> rocket::request::FromRequest<'r> for RegistrationToken {
    type Error = ApiError;

    async fn from_request(
        req: &'r rocket::Request<'_>,
    ) -> rocket::request::Outcome<Self, Self::Error> {
        let forbidden = || {
            rocket::request::Outcome::Error((
                rocket::http::Status::Forbidden,
                ApiError::bad_registration_token(),
            ))
        };

        let Some(app) = req.rocket().state::<AppState>() else {
            return rocket::request::Outcome::Error((
                rocket::http::Status::InternalServerError,
                ApiError::internal("no managed AppState"),
            ));
        };

        let presented = req.headers().get_one("X-Registration-Token");

        if registration_token_ok(presented, &app.registration_token) {
            rocket::request::Outcome::Success(RegistrationToken)
        } else {
            crate::logging::auth_failure(req, "registration token missing or invalid");
            forbidden()
        }
    }
}

/// Constant-time comparison of the bootstrap secret against the presented
/// header value (equal-length SHA-256 digests folded into one diff byte).
fn registration_token_ok(presented: Option<&str>, expected: &str) -> bool {
    let Some(provided) = presented else {
        return false;
    };

    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;

    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }

    diff == 0
}

/// Registration message 1: blinded request -> registration response.
/// Served only while no credential record exists, and only with the
/// bootstrap secret (X-Registration-Token): without it, registration
/// would be first-come-first-served on a fresh deployment. The `RegistrationToken`
/// guard gates at routing time, before the body is read. The OPRF key
/// material derives under the single allowed username (`SYNC_USERNAME`),
/// so the enrollment is bound to that name.
#[rocket::post("/register", data = "<body>")]
pub async fn register(
    state: &State<AppState>,
    _token: RegistrationToken,
    body: rocket::serde::json::Json<RegisterBody>,
) -> ApiResult<rocket::serde::json::Json<RegisterResponseBody>> {
    if state.store.exists(store::KEY_CREDENTIAL).await? {
        return Err(ApiError::registered());
    }

    let msg = RegistrationRequest::<Suite>::deserialize(&b64_decode(&body.request)?)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid registration request: {e}")))?;

    let result =
        ServerRegistration::<Suite>::start(&state.server_setup, msg, state.username.as_bytes())
            .map_err(|e| ApiError::internal(&format!("registration start failed: {e}")))?;

    let response = result.message.serialize();

    Ok(rocket::serde::json::Json(RegisterResponseBody {
        response: b64_encode(&response),
    }))
}

/// Registration message 3: upload the envelope record. The
/// `RegistrationToken` guard gates at routing time, so the body below
/// is only ever buffered for a correctly credentialed request; the
/// uniform raw body rule of §3 applies here first (`MAX_FILE_BYTES`,
/// this route's code `too-large`); the create-only store write decides
/// any registration race; the loser gets 403.
#[rocket::post("/register/finish", data = "<body>")]
pub async fn register_finish(
    state: &State<AppState>,
    _token: RegistrationToken,
    body: rocket::data::Capped<String>,
) -> ApiResult<rocket::response::status::NoContent> {
    if state.store.exists(store::KEY_CREDENTIAL).await? {
        return Err(ApiError::registered());
    }

    if !body.is_complete() || body.len() > state.max_file_bytes {
        return Err(ApiError::too_large());
    }

    let body: RegisterFinishBody = serde_json::from_str(&body.into_inner())
        .map_err(|e| ApiError::bad_request_with(&format!("invalid body: {e}")))?;
    let upload = RegistrationUpload::<Suite>::deserialize(&b64_decode(&body.upload)?)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid registration upload: {e}")))?;

    let record = ServerRegistration::<Suite>::finish(upload);

    match state
        .store
        .put_create(store::KEY_CREDENTIAL, record.serialize().to_vec())
        .await
    {
        Ok(()) => Ok(rocket::response::status::NoContent),
        // Another bootstrap (or a racing instance) owns the credential:
        // explicit, not a blanket From conversion.
        Err(object_store::Error::AlreadyExists { .. }) => Err(ApiError::registered()),
        Err(other) => Err(ApiError::from(other)),
    }
}

/// Login message 1: KE1 -> KE2 plus a one-shot handle for message 3.
///
/// The reserve model: every call reserves a token from one
/// global GCRA bucket before any work happens. In OPAQUE the client tests
/// each password guess locally, right after unblinding the OPRF output and
/// recovering the envelope, so every KE1 -> KE2 exchange is one online
/// guess - charged up front, atomically, with no failure accounting to
/// race or lag behind abuse. The persistent GCRA state uses a conditional
/// write, so the check-and-record remains atomic across overlapping instances.
#[rocket::post("/login", data = "<body>")]
pub async fn login(
    state: &State<AppState>,
    info: crate::logging::RequestInfo,
    body: rocket::serde::json::Json<LoginBody>,
) -> ApiResult<rocket::serde::json::Json<LoginResponseBody>> {
    match state.limiter.begin().await {
        Ok(()) => {}
        Err(LoginLimitError::Throttled(wait)) => {
            info.auth_failure(&format!(
                "login throttled (retry after {}s)",
                wait.as_secs().max(1)
            ));
            return Err(ApiError::throttled(wait.as_secs().max(1)));
        }
        Err(LoginLimitError::Store(error)) => return Err(ApiError::from(error)),
        Err(LoginLimitError::Corrupt(detail)) => return Err(ApiError::internal(&detail)),
        Err(LoginLimitError::Contended) => {
            return Err(ApiError::internal(
                "login limiter changed too frequently; retry the request",
            ));
        }
    }

    let credential = match state.store.get(store::KEY_CREDENTIAL).await {
        Ok(bytes) => bytes,
        Err(object_store::Error::NotFound { .. }) => {
            info.auth_failure("login attempted but no account is registered yet");
            return Err(ApiError::not_registered());
        }
        Err(other) => return Err(ApiError::from(other)),
    };

    let password_file = ServerRegistration::<Suite>::deserialize(&credential)
        .map_err(|e| ApiError::internal(&format!("stored credential.bin is corrupt: {e}")))?;

    let ke1 = CredentialRequest::<Suite>::deserialize(&b64_decode(&body.request)?)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid KE1: {e}")))?;

    let params = ServerLoginParameters {
        context: None,
        identifiers: Identifiers {
            client: Some(state.username.as_bytes()),
            server: Some(state.server_id.as_bytes()),
        },
    };

    let start = ServerLogin::<Suite>::start(
        &mut rand::rngs::OsRng,
        &state.server_setup,
        Some(password_file),
        ke1,
        state.username.as_bytes(),
        params,
    )
    .map_err(|e| ApiError::internal(&format!("login start failed: {e}")))?;

    // One-shot handle; the map stays pruned for age and size on every
    // entry (memory hygiene only - no failure bookkeeping in the reserve
    // model: the token was charged when the KE1 arrived).
    let mut handle_bytes = [0u8; 16];

    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut handle_bytes);

    let handle = b64_encode(&handle_bytes);

    {
        let mut handshakes = state.handshakes.lock().await;
        let now = Instant::now();
        handshakes.retain(|_, (_, created)| now.duration_since(*created) < state.handle_ttl);
        while handshakes.len() >= crate::state::HANDLE_MAP_CAP {
            let victim = handshakes
                .iter()
                .min_by_key(|(_, (_, created))| created)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    handshakes.remove(&k);
                }
                None => break,
            }
        }
        handshakes.insert(handle.clone(), (start.state, now));
    }

    let ke2 = start.message.serialize();

    Ok(rocket::serde::json::Json(LoginResponseBody {
        response: b64_encode(&ke2),
        handle,
    }))
}

/// Login message 3: KE3 key confirmation. Success mints a session token;
/// a failed KE3 answers 401. Neither touches the limiter - the guess was
/// already paid for at KE1 time.
#[rocket::post("/login/finish", data = "<body>")]
pub async fn login_finish(
    state: &State<AppState>,
    info: crate::logging::RequestInfo,
    body: rocket::serde::json::Json<LoginFinishBody>,
) -> ApiResult<rocket::serde::json::Json<LoginFinishResponseBody>> {
    let handshake = {
        let mut handshakes = state.handshakes.lock().await;
        handshakes.remove(&body.handle)
    };

    let Some((login_state, created)) = handshake else {
        info.auth_failure("login finish with an unknown handle");
        return Err(ApiError::bad_handle());
    };

    if Instant::now().duration_since(created) >= state.handle_ttl {
        info.auth_failure("login finish with an expired handle");
        return Err(ApiError::bad_handle());
    }

    let ke3 = CredentialFinalization::<Suite>::deserialize(&b64_decode(&body.request)?)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid KE3: {e}")))?;

    let params = ServerLoginParameters {
        context: None,
        identifiers: Identifiers {
            client: Some(state.username.as_bytes()),
            server: Some(state.server_id.as_bytes()),
        },
    };

    let result =
        login_state
            .finish(ke3, params)
            .map_err(|_: opaque_ke::errors::ProtocolError| {
                // A failed KE3 is a failed online password guess — the one
                // auth failure that happens inside a handler, so it is logged
                // here (guard rejections are logged in the guards).
                info.auth_failure("login failed: key confirmation rejected (wrong credentials)");
                ApiError::forbidden()
            })?;

    let _ = result.session_key;

    // Mint: random 256-bit token; only SHA-256(token) is stored, and the
    // session cache persists it under the same lock.
    let token = state.sessions.mint().await?;

    Ok(rocket::serde::json::Json(LoginFinishResponseBody { token }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES, StorageConfig};

    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };
    use rand::rngs::OsRng;
    use rocket::local::asynchronous::Client;

    const PASSWORD: &[u8] = b"correct horse battery staple";
    const USERNAME: &str = "alice";
    const SERVER_ID: &str = "http://test.server";
    const REG_TOKEN: &str = "bootstrap-secret-token";

    use crate::session::hex_encode;

    fn test_config(label: &str) -> Config {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-auth-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Config {
            host: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 0,
            storage: StorageConfig::Local { data_dir: dir },
            username: USERNAME.to_string(),
            server_id: SERVER_ID.to_string(),
            server_setup_b64: None,
            session_ttl_days: 30,
            registration_token: REG_TOKEN.to_string(),
            handle_ttl: std::time::Duration::from_secs(60),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            quota_bytes: DEFAULT_QUOTA_BYTES,
        }
    }

    async fn test_client(label: &str) -> Client {
        Client::tracked(crate::build_rocket(test_config(label)).await)
            .await
            .expect("valid rocket")
    }

    async fn get_json(client: &Client, uri: &str) -> rocket::serde::json::Value {
        let response = client.get(uri).dispatch().await;
        response.into_json().await.expect("json body")
    }

    async fn post_json(
        client: &Client,
        uri: &str,
        body: &rocket::serde::json::Value,
    ) -> (u16, rocket::serde::json::Value) {
        post_json_token(client, uri, body, Some(REG_TOKEN.to_string())).await
    }

    /// Like `post_json`, but with an explicit (possibly wrong) registration
    /// bootstrap token and response headers captured for assertions.
    async fn post_register_raw(
        client: &Client,
        uri: &str,
        body: &rocket::serde::json::Value,
        token: Option<String>,
    ) -> (u16, rocket::serde::json::Value, Option<String>) {
        let mut request = client
            .post(uri)
            .header(rocket::http::ContentType::JSON)
            .body(serde_json::to_string(body).unwrap());

        if let Some(token) = token {
            request = request.header(rocket::http::Header::new("X-Registration-Token", token));
        }

        let response = request.dispatch().await;
        let status = response.status().code;

        let retry_after = response
            .headers()
            .get_one("Retry-After")
            .map(str::to_string);

        let json = response
            .into_json()
            .await
            .unwrap_or(rocket::serde::json::Value::Null);

        (status, json, retry_after)
    }

    async fn post_json_token(
        client: &Client,
        uri: &str,
        body: &rocket::serde::json::Value,
        token: Option<String>,
    ) -> (u16, rocket::serde::json::Value) {
        let (status, json, _) = post_register_raw(client, uri, body, token).await;
        (status, json)
    }

    /// Complete a client-side registration against the app.
    async fn register_as(
        client: &Client,
        password: &[u8],
        client_identity: Option<&str>,
    ) -> Result<(), (u16, String)> {
        let start = ClientRegistration::<Suite>::start(&mut OsRng, password)
            .expect("client registration start");

        let (status, json) = post_json(
            client,
            "/api/auth/register",
            &serde_json::json!({ "request": b64_encode(&start.message.serialize()) }),
        )
        .await;

        if status != 200 {
            return Err((status, json["error"].as_str().unwrap_or("?").to_string()));
        }

        let response = RegistrationResponse::<Suite>::deserialize(
            &b64_decode(json["response"].as_str().unwrap()).unwrap(),
        )
        .expect("registration response decode");

        let identifiers = Identifiers {
            client: client_identity.map(str::as_bytes),
            server: Some(SERVER_ID.as_bytes()),
        };

        let finish = start
            .state
            .finish(
                &mut OsRng,
                password,
                response,
                ClientRegistrationFinishParameters::new(identifiers, None),
            )
            .expect("client registration finish");

        let (status, json) = post_json(
            client,
            "/api/auth/register/finish",
            &serde_json::json!({ "upload": b64_encode(&finish.message.serialize()) }),
        )
        .await;

        if status != 204 {
            return Err((status, json["error"].as_str().unwrap_or("?").to_string()));
        }
        Ok(())
    }

    /// Drive a client-side login up to (and including) KE3.
    async fn login_transcript(
        client: &Client,
        password: &[u8],
        client_identity: Option<&str>,
    ) -> Result<(String, Vec<u8>), (u16, String)> {
        let start = ClientLogin::<Suite>::start(&mut OsRng, password).expect("client login start");

        let (status, json) = post_json(
            client,
            "/api/auth/login",
            &serde_json::json!({ "request": b64_encode(&start.message.serialize()) }),
        )
        .await;

        if status != 200 {
            return Err((status, json["error"].as_str().unwrap_or("?").to_string()));
        }

        let response = CredentialResponse::<Suite>::deserialize(
            &b64_decode(json["response"].as_str().unwrap()).unwrap(),
        )
        .expect("KE2 decode");

        let identifiers = Identifiers {
            client: client_identity.map(str::as_bytes),
            server: Some(SERVER_ID.as_bytes()),
        };

        let finish = start.state.finish(
            &mut OsRng,
            password,
            response,
            ClientLoginFinishParameters {
                context: None,
                identifiers,
                ksf: None,
            },
        );

        let Ok(finish) = finish else {
            return Err((0, "client-side-finish".to_string()));
        };

        let handle = json["handle"].as_str().unwrap().to_string();
        Ok((handle, finish.message.serialize().to_vec()))
    }

    async fn finish_login(
        client: &Client,
        handle: &str,
        ke3: &[u8],
    ) -> (u16, rocket::serde::json::Value) {
        post_json(
            client,
            "/api/auth/login/finish",
            &serde_json::json!({ "handle": handle, "request": b64_encode(ke3) }),
        )
        .await
    }

    #[tokio::test]
    async fn full_flow_registration_login_token() {
        let client = test_client("full").await;

        // Placeholder route reports the deployment.
        let index = get_json(&client, "/").await;
        assert_eq!(index["service"], "selective-sync-server");
        assert_eq!(index["storage"], "local");

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("registration flow");

        let (handle, ke3) = login_transcript(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("login transcript");

        let (status, json) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 200, "KE3 must verify");

        let token = json["token"].as_str().expect("token");
        let raw = b64_decode(token).expect("token b64");
        assert_eq!(raw.len(), 32, "256-bit token");

        // The session cache stores only SHA-256(token), keyed in hex; the
        // raw token never appears on disk (sessions.json).
        let state = client.rocket().state::<crate::state::AppState>().unwrap();
        let on_disk = String::from_utf8(
            state
                .store
                .get(store::KEY_SESSIONS)
                .await
                .expect("sessions.json on disk")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!on_disk.contains(token), "token never at rest");
        assert!(on_disk.contains(&hex_encode(&Sha256::digest(&raw))));

        // The §9.2 lifecycle leg: a login-minted token drives the file
        // surface end to end, revision-addressed.
        let envelope = format!(r#"{{"iv":"{}","ct":"QQ=="}}"#, b64_encode(&[1u8; 12]));
        let rev = hex_encode(&Sha256::digest(envelope.as_bytes()));
        let file_uri = format!("/api/files/{}/{}", "a".repeat(64), rev);

        let status = authorized_put_raw(&client, &file_uri, Some(token), &envelope).await;
        assert_eq!(status, 204, "upload with a login-minted token");

        let (status, body) = authorized_get(&client, &file_uri, Some(token)).await;
        assert_eq!(status, 200);
        assert_eq!(body["iv"], b64_encode(&[1u8; 12]));

        assert_eq!(
            authorized_delete(&client, &file_uri, Some(token)).await,
            204
        );

        let (status, body) = authorized_get(&client, &file_uri, Some(token)).await;
        assert_eq!(status, 404);
        assert_eq!(body["error"], "not-found");

        // The manifest leg of the lifecycle: the login-minted token
        // bootstraps the manifest object at base 0, and a same-base
        // re-commit is a lost race by definition.
        let manifest_body = format!(
            r#"{{"base_version":0,"envelope":{{"iv":"{}","ct":"QQ=="}}}}"#,
            b64_encode(&[1u8; 12]),
        );

        let status =
            authorized_put_raw(&client, "/api/manifest", Some(token), &manifest_body).await;
        assert_eq!(status, 200, "manifest bootstrap commits at base 0");

        let (status, body) = authorized_get(&client, "/api/manifest", Some(token)).await;
        assert_eq!(status, 200);
        assert_eq!(body["version"], 1);

        let status =
            authorized_put_raw(&client, "/api/manifest", Some(token), &manifest_body).await;
        assert_eq!(status, 409, "a second commit on the same base is stale");
    }

    #[tokio::test]
    async fn login_before_registration_is_rejected() {
        let client = test_client("login-before-register").await;

        let start = ClientLogin::<Suite>::start(&mut OsRng, PASSWORD).unwrap();

        let (status, json) = post_json(
            &client,
            "/api/auth/login",
            &serde_json::json!({ "request": b64_encode(&start.message.serialize()) }),
        )
        .await;

        assert_eq!(status, 403);
        assert_eq!(json["error"], "not-registered");
    }

    #[tokio::test]
    async fn second_registration_is_rejected() {
        let client = test_client("second-registration").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("first registration");

        let err = register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .expect_err("second registration must fail");

        assert_eq!(err.0, 403, "registration is locked after the first");
    }

    #[tokio::test]
    async fn unknown_handle_is_rejected() {
        let client = test_client("unknown-handle").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .unwrap();

        let (status, json) = finish_login(&client, "definitely-not-a-handle", b"garbage").await;
        assert_eq!(status, 400);
        assert_eq!(json["error"], "bad-handle");
    }

    #[tokio::test]
    async fn restart_between_handshake_messages_is_retryable() {
        let cfg = test_config("restart-handshake");
        let first = Client::tracked(crate::build_rocket(cfg.clone()).await)
            .await
            .expect("first rocket");
        register_as(&first, PASSWORD, Some(USERNAME))
            .await
            .expect("registration");

        let (handle, ke3) = login_transcript(&first, PASSWORD, Some(USERNAME))
            .await
            .expect("first login transcript");

        // Boot a replacement against the same store between KE1 and KE3.
        let second = Client::tracked(crate::build_rocket(cfg).await)
            .await
            .expect("replacement rocket");
        let (status, json) = finish_login(&second, &handle, &ke3).await;
        assert_eq!(status, 400);
        assert_eq!(json["error"], "bad-handle");

        // The client-style recovery starts a fresh handshake on the replacement.
        let (handle, ke3) = login_transcript(&second, PASSWORD, Some(USERNAME))
            .await
            .expect("replacement login transcript");
        let (status, json) = finish_login(&second, &handle, &ke3).await;
        assert_eq!(status, 200, "fresh handshake succeeds after restart");
        let token = json["token"].as_str().expect("token").to_string();

        // The session write is visible to the old instance too; it re-reads
        // the shared store rather than relying on its boot-time cache.
        let response = first
            .get("/api/whoami")
            .header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status().code, 200);
    }

    #[tokio::test]
    async fn handle_is_one_shot() {
        let client = test_client("one-shot-handle").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .unwrap();

        let (handle, ke3) = login_transcript(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("login transcript");

        let (status, _) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 200, "first finish verifies");

        let (status, json) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 400, "handle cannot be reused");
        assert_eq!(json["error"], "bad-handle");
    }

    #[tokio::test]
    async fn tampered_ke3_is_rejected_401() {
        let client = test_client("tampered-ke3").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .unwrap();

        let (handle, mut ke3) = login_transcript(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("login transcript");

        let last = ke3.len() - 1;
        ke3[last] ^= 0xff;

        let (status, json) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 401, "key confirmation must fail");
        assert_eq!(json["error"], "forbidden");
    }

    #[tokio::test]
    async fn login_under_a_foreign_username_is_rejected() {
        // Register with a client identity that is not the env-configured
        // username; the server binds SYNC_USERNAME into every login, so the
        // KE3 confirmation must fail - the single-username rule enforced.
        let client = test_client("wrong-username").await;

        register_as(&client, PASSWORD, Some("mallory"))
            .await
            .expect("protocol accepts the enrollment itself");

        let transcript = login_transcript(&client, PASSWORD, Some("mallory")).await;

        // A client-side finish failure (identities are bound into the
        // envelope) already proves it; otherwise the server must reject
        // the KE3.
        let Ok((handle, ke3)) = transcript else {
            return;
        };

        let (status, json) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 401, "login under a foreign username must be denied");
        assert_eq!(json["error"], "forbidden");
    }

    #[tokio::test]
    async fn registration_requires_the_bootstrap_token() {
        let client = test_client("registration-token").await;

        let start = ClientRegistration::<Suite>::start(&mut OsRng, PASSWORD).expect("client start");
        let body = serde_json::json!({ "request": b64_encode(&start.message.serialize()) });

        // No token at all.
        let (status, json, _) = post_register_raw(&client, "/api/auth/register", &body, None).await;
        assert_eq!(status, 403, "registration without the token must be denied");
        assert_eq!(json["error"], "bad-registration-token");

        // Wrong token.
        let (status, json, _) = post_register_raw(
            &client,
            "/api/auth/register",
            &body,
            Some("wrong-token".to_string()),
        )
        .await;

        assert_eq!(status, 403);
        assert_eq!(json["error"], "bad-registration-token");

        // Same gate on the upload route.
        let (status, json, _) = post_register_raw(
            &client,
            "/api/auth/register/finish",
            &serde_json::json!({ "upload": b64_encode(&[0u8; 8]) }),
            None,
        )
        .await;

        assert_eq!(status, 403);
        assert_eq!(json["error"], "bad-registration-token");

        // With the right token the flow proceeds (later steps of the same
        // flow are covered by register_as + the happy-path test).
        let (status, _, _) = post_register_raw(
            &client,
            "/api/auth/register",
            &body,
            Some(REG_TOKEN.to_string()),
        )
        .await;

        assert_eq!(status, 200);
    }

    /// POST raw bytes that need not be valid UTF-8, with an optional
    /// X-Registration-Token header.
    async fn post_body_bytes(
        client: &Client,
        uri: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> (u16, rocket::serde::json::Value) {
        let mut request = client.post(uri).body(body);

        if let Some(token) = token {
            request = request.header(rocket::http::Header::new(
                "X-Registration-Token",
                token.to_string(),
            ));
        }

        let response = request.dispatch().await;
        let status = response.status().code;

        let json = response
            .into_json()
            .await
            .unwrap_or(rocket::serde::json::Value::Null);

        (status, json)
    }

    /// P1 regression, register/finish leg: the bootstrapping-secret check
    /// used to run inside the handler, under the Capped<String> data
    /// guard, so a request with a bad or missing token still had its body
    /// fully buffered before the 403. The rejecting `RegistrationToken`
    /// guard must refuse at routing time, with nothing read. The probe is
    /// the same invalid-UTF-8 body as in the files tests: it can only ever
    /// fail the data guard, so a 400 would prove the bytes were buffered.
    #[tokio::test]
    async fn an_unauthorized_registration_upload_is_never_buffered() {
        let client = test_client("reg-pre-buffer").await;

        let mut poisoned = br#"{"upload":"#.to_vec();
        poisoned.push(0xff);
        poisoned.extend_from_slice(br#""}"#);

        let (status, json) =
            post_body_bytes(&client, "/api/auth/register/finish", None, poisoned.clone()).await;

        assert_eq!(status, 403, "no token: refused before the body is read");
        assert_eq!(json["error"], "bad-registration-token");

        let (status, json) = post_body_bytes(
            &client,
            "/api/auth/register/finish",
            Some("wrong-token"),
            poisoned,
        )
        .await;

        assert_eq!(status, 403, "wrong token: the same refusal");
        assert_eq!(json["error"], "bad-registration-token");

        // Positive control: with the right secret the same bytes reach the
        // data guard and fail exactly there - proving the order.
        let mut poisoned = br#"{"upload":"#.to_vec();
        poisoned.push(0xff);
        poisoned.extend_from_slice(br#""}"#);

        let (status, _) = post_body_bytes(
            &client,
            "/api/auth/register/finish",
            Some(REG_TOKEN),
            poisoned,
        )
        .await;

        assert_eq!(
            status, 400,
            "authenticated: the data guard runs and decodes"
        );
    }

    #[tokio::test]
    async fn oversized_registration_upload_is_refused() {
        let mut cfg = test_config("oversized-upload");
        cfg.max_file_bytes = 64;
        let client = Client::tracked(crate::build_rocket(cfg).await)
            .await
            .expect("rocket");

        // A right-token upload whose raw body dwarfs the cap: this
        // route's coded 413, per the uniform body rule (§3).
        let (status, json, _) = post_register_raw(
            &client,
            "/api/auth/register/finish",
            &serde_json::json!({ "upload": b64_encode(&[9u8; 128]) }),
            Some(REG_TOKEN.to_string()),
        )
        .await;

        assert_eq!(status, 413);
        assert_eq!(json["error"], "too-large");
    }

    #[tokio::test]
    async fn every_login_charges_the_global_bucket() {
        let client = test_client("reserve-model").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .unwrap();

        // The reserve model: five KE1 issues drain the burst, the sixth is
        // refused - regardless of what happens on the finish side.
        let mut last_retry: Option<String> = None;

        for i in 0..6 {
            let fresh = ClientLogin::<Suite>::start(&mut OsRng, PASSWORD).unwrap();

            let (status, json, retry_after) = post_register_raw(
                &client,
                "/api/auth/login",
                &serde_json::json!({ "request": b64_encode(&fresh.message.serialize()) }),
                None,
            )
            .await;
            if i <= 4 {
                assert_eq!(status, 200, "within the burst");
            } else {
                assert_eq!(status, 429, "burst exhausted");
                assert_eq!(json["error"], "throttled");
                last_retry = retry_after;
            }
        }

        let retry = last_retry.expect("Retry-After header present");
        let retry: u64 = retry.parse().expect("Retry-After is seconds");

        assert!((1..=30).contains(&retry), "bounded by the refill period");
    }

    /// GET a bearer-protected route with a given Authorization header.
    async fn authorized_get(
        client: &Client,
        uri: &str,
        bearer: Option<&str>,
    ) -> (u16, rocket::serde::json::Value) {
        let mut request = client.get(uri);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        let status = response.status().code;

        let json = response
            .into_json()
            .await
            .unwrap_or(rocket::serde::json::Value::Null);

        (status, json)
    }

    /// POST a bearer-protected route with a given Authorization header.
    async fn authorized_post(client: &Client, uri: &str, bearer: Option<&str>) -> u16 {
        let mut request = client.post(uri);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        response.status().code
    }

    /// PUT a bearer-protected route with a raw body.
    async fn authorized_put_raw(
        client: &Client,
        uri: &str,
        bearer: Option<&str>,
        body: &str,
    ) -> u16 {
        let mut request = client.put(uri).body(body);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        response.status().code
    }

    /// DELETE a bearer-protected route.
    async fn authorized_delete(client: &Client, uri: &str, bearer: Option<&str>) -> u16 {
        let mut request = client.delete(uri);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        response.status().code
    }

    #[tokio::test]
    async fn whoami_and_logout_manage_the_session_lifecycle() {
        let client = test_client("session-lifecycle").await;

        register_as(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("registration");

        let (handle, ke3) = login_transcript(&client, PASSWORD, Some(USERNAME))
            .await
            .expect("login transcript");

        let (status, json) = finish_login(&client, &handle, &ke3).await;
        assert_eq!(status, 200);

        let token = json["token"].as_str().expect("token").to_string();

        // whoami: bearer guard accepts and reports the single username.
        let (status, body) = authorized_get(&client, "/api/whoami", Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(body["username"], USERNAME);

        // No header, malformed header, and an unknown token all get 401.
        let (status, json) = authorized_get(&client, "/api/whoami", None).await;
        assert_eq!(status, 401);
        assert_eq!(json["error"], "unauthorized");

        let (status, _) = authorized_get(&client, "/api/whoami", Some("definitely-unknown")).await;
        assert_eq!(status, 401);

        // The guard's header parsing is strict: Basic/malformed -> 401.
        let response = client
            .get("/api/whoami")
            .header(rocket::http::Header::new(
                "Authorization",
                "Basic dXNlcjpwYXNz",
            ))
            .dispatch()
            .await;
        assert_eq!(response.status().code, 401);

        // logout revokes; reuse of the token is refused afterwards.
        let status = authorized_post(&client, "/api/auth/logout", Some(&token)).await;
        assert_eq!(status, 204);

        let (status, json) = authorized_get(&client, "/api/whoami", Some(&token)).await;
        assert_eq!(status, 401, "revoked token must not verify");
        assert_eq!(json["error"], "unauthorized");

        let status = authorized_post(&client, "/api/auth/logout", Some(&token)).await;
        assert_eq!(status, 401, "logout with a revoked token is refused");
    }

    #[tokio::test]
    #[should_panic(expected = "SESSION_TTL_DAYS must be greater than zero")]
    async fn zero_session_ttl_is_rejected_at_boot() {
        let mut cfg = test_config("zero-session-ttl");
        cfg.session_ttl_days = 0;

        let _ = crate::build_rocket(cfg).await;
    }
}
