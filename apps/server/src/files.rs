use rocket::State;
use rocket::data::Capped;
use rocket::response::status::NoContent;
use rocket::serde::json::Json;

use crate::error::{ApiError, ApiResult};
use crate::session::{Authenticated, b64_decode};
use crate::state::AppState;
use crate::store;

/// Envelope wire shape (plan §3): `{"iv": <b64 12 bytes>, "ct": <b64>}`.
/// The server checks the field names and the iv size only — it never
/// decrypts or interprets a stored byte.
#[derive(rocket::serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    iv: String,
    ct: String,
}

const IV_BYTES: usize = 12;
const ID_HEX_LEN: usize = 64;

/// `id` path parameter: exactly 64 lowercase hex chars (`sha256` of the
/// vault-relative path, root §6). Purely lexical — and, as the only
/// validation before `blob_key`, the whole path-traversal defense.
fn valid_id(id: &str) -> bool {
    id.len() == ID_HEX_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Shape-validate an uploaded envelope; nothing else. Unknown fields are
/// a shape surprise and refused (the envelope is frozen in §3).
fn parse_envelope(body: &str) -> ApiResult<()> {
    let envelope: Envelope = serde_json::from_str(body)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid envelope: {e}")))?;

    let iv = b64_decode(&envelope.iv)
        .ok_or_else(|| ApiError::bad_request_with("iv is not valid base64"))?;

    if iv.len() != IV_BYTES {
        return Err(ApiError::bad_request_with("iv must decode to 12 bytes"));
    }

    if b64_decode(&envelope.ct).is_none() {
        return Err(ApiError::bad_request_with("ct is not valid base64"));
    }

    Ok(())
}

/// Download the envelope blob: `200` with the stored envelope object.
/// A missing blob is the 404 of the wire contract.
#[rocket::get("/files/<id>")]
pub async fn get_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
) -> ApiResult<Json<rocket::serde::json::Value>> {
    if !valid_id(id) {
        return Err(ApiError::bad_id());
    }

    let bytes = state.store.get(&store::blob_key(id)).await?;
    let envelope: rocket::serde::json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::internal(&format!("stored blob is not valid JSON: {e}")))?;
    Ok(Json(envelope))
}

/// Upload an envelope blob: idempotent plain put. The stored bytes are
/// exactly the bytes uploaded — the server never re-serializes. The raw
/// body cap (uniform rule of §3) and the quota check (§6) precede the
/// write; an incomplete `Capped` body means the request outgrew even the
/// Rocket limit (cap + 8 KiB slack), which is the same 413. The bearer
/// guard is evaluated at routing time, before the data guard below runs
/// - an unauthenticated upload is refused without buffering a byte.
#[rocket::put("/files/<id>", data = "<body>")]
pub async fn put_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
    body: Capped<String>,
) -> ApiResult<NoContent> {
    if !valid_id(id) {
        return Err(ApiError::bad_id());
    }

    if !body.is_complete() || body.len() > state.max_file_bytes {
        return Err(ApiError::file_too_large());
    }

    parse_envelope(&body)?;

    // Quota (§6): fleet = blobs/ + manifest. An overwrite replaces this
    // id's bytes, so its current size is not counted twice — only whether
    // the new write would push the fleet total over the quota decides.
    let key = store::blob_key(id);

    let existing = match state.store.meta(&key).await {
        Ok(meta) => meta.size,
        Err(object_store::Error::NotFound { .. }) => 0,
        Err(e) => return Err(e.into()),
    };

    if state.store.fleet_bytes().await? - existing + body.len() as u64 > state.quota_bytes as u64 {
        return Err(ApiError::quota_exceeded());
    }

    state
        .store
        .put(&key, body.into_inner().into_bytes())
        .await?;
    Ok(NoContent)
}

/// Remove a blob: idempotent — deleting an absent blob is not an error
/// (§3). The local backend's delete reports `NotFound` for a missing
/// object where S3 reports success; normalized here (§11.11).
#[rocket::delete("/files/<id>")]
pub async fn delete_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
) -> ApiResult<NoContent> {
    if !valid_id(id) {
        return Err(ApiError::bad_id());
    }

    match state.store.delete(&store::blob_key(id)).await {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(NoContent),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES, StorageConfig};
    use crate::session::b64_encode;
    use crate::state::AppState;
    use rocket::local::asynchronous::Client;
    use rocket::serde::json::Value;

    fn test_config(label: &str) -> Config {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-files-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Config {
            host: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 0,
            storage: StorageConfig::Local { data_dir: dir },
            username: "alice".to_string(),
            server_id: "http://test.server".to_string(),
            server_setup_b64: None,
            session_ttl_days: 30,
            registration_token: "bootstrap-secret-token".to_string(),
            handle_ttl: std::time::Duration::from_secs(60),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            quota_bytes: DEFAULT_QUOTA_BYTES,
        }
    }

    /// A bearered test app with the caps dialed in. The token is minted
    /// straight into the session cache: the guard cannot tell it from a
    /// login-minted one, and the full OPAQUE flow against these routes is
    /// the auth tests' lifecycle leg.
    async fn test_client(
        label: &str,
        max_file_bytes: usize,
        quota_bytes: usize,
    ) -> (Client, String) {
        let mut cfg = test_config(label);
        cfg.max_file_bytes = max_file_bytes;
        cfg.quota_bytes = quota_bytes;

        let client = Client::tracked(crate::build_rocket(cfg).await)
            .await
            .expect("rocket");

        let token = client
            .rocket()
            .state::<AppState>()
            .unwrap()
            .sessions
            .mint()
            .await
            .expect("mint");

        (client, token)
    }

    fn uri(id: &str) -> String {
        format!("/api/files/{id}")
    }

    /// An envelope with a 12-byte iv and a ct of `ct_len` chars.
    fn envelope(ct: &str) -> String {
        format!(r#"{{"iv":"{}","ct":"{ct}"}}"#, b64_encode(&[3u8; IV_BYTES]))
    }

    async fn put(client: &Client, uri: &str, bearer: Option<&str>, body: &str) -> (u16, Value) {
        let mut request = client.put(uri).body(body);
        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }
        let response = request.dispatch().await;
        let status = response.status().code;
        let json = response.into_json().await.unwrap_or(Value::Null);
        (status, json)
    }

    async fn get(client: &Client, uri: &str, bearer: Option<&str>) -> (u16, Value) {
        let mut request = client.get(uri);
        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }
        let response = request.dispatch().await;
        let status = response.status().code;
        let json = response.into_json().await.unwrap_or(Value::Null);
        (status, json)
    }

    async fn delete(client: &Client, uri: &str, bearer: Option<&str>) -> u16 {
        let mut request = client.delete(uri);
        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }
        request.dispatch().await.status().code
    }

    /// PUT raw bytes that need not be valid UTF-8 (an invalid-UTF-8 body
    /// can only ever fail the data guard, which makes it the ordering
    /// probe).
    async fn put_bytes(
        client: &Client,
        uri: &str,
        bearer: Option<&str>,
        body: Vec<u8>,
    ) -> (u16, Value) {
        let mut request = client.put(uri).body(body);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        let status = response.status().code;
        let json = response.into_json().await.unwrap_or(Value::Null);

        (status, json)
    }

    #[tokio::test]
    async fn put_get_delete_roundtrip_is_idempotent() {
        let (client, token) =
            test_client("roundtrip", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let file = uri(&"a".repeat(64));

        // Missing blob: the wire contract's 404.
        let (status, json) = get(&client, &file, Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");

        // Upload, then read the stored envelope back verbatim.
        let ct = "Q".repeat(100);
        let (status, _) = put(&client, &file, Some(&token), &envelope(&ct)).await;
        assert_eq!(status, 204);

        let (status, json) = get(&client, &file, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["iv"], b64_encode(&[3u8; IV_BYTES]));
        assert_eq!(json["ct"], ct);

        // Idempotent re-upload with a fresh ct replaces the bytes.
        let ct2 = "R".repeat(80);
        let (status, _) = put(&client, &file, Some(&token), &envelope(&ct2)).await;
        assert_eq!(status, 204);

        let (status, json) = get(&client, &file, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["ct"], ct2);

        // Deleting is idempotent — present, absent, absent again.
        assert_eq!(delete(&client, &file, Some(&token)).await, 204);
        assert_eq!(delete(&client, &file, Some(&token)).await, 204);

        let (status, json) = get(&client, &file, Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");
    }

    #[tokio::test]
    async fn every_route_requires_a_bearer() {
        let (client, token) =
            test_client("bearer", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let file = uri(&"a".repeat(64));
        let ct = "Q".repeat(100);

        for bearer in [None, Some("definitely-unknown"), Some("not even b64")] {
            let (status, json) = get(&client, &file, bearer).await;
            assert_eq!(status, 401);
            assert_eq!(json["error"], "unauthorized");

            let (status, _) = put(&client, &file, bearer, &envelope(&ct)).await;
            assert_eq!(status, 401);

            assert_eq!(delete(&client, &file, bearer).await, 401);
        }

        // Sanity: the same requests do pass with the token.
        let (status, _) = put(&client, &file, Some(&token), &envelope(&ct)).await;
        assert_eq!(status, 204);
    }

    /// P1 regression: a bearer-less upload must be refused while routing
    /// is still eligibility-checking - before the Capped<String> data
    /// guard reads (and buffers) the body. The probe is a body with a lone
    /// 0xff byte: it is invalid UTF-8, so it can only ever fail the data
    /// guard. When the bearer check still ran inside the handler, this
    /// request answered 400 and the bytes had already been buffered; the
    /// rejecting guard must answer 401 with nothing read instead.
    #[tokio::test]
    async fn an_unauthenticated_body_is_never_buffered() {
        let (client, token) =
            test_client("pre-buffer", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let file = uri(&"a".repeat(64));

        let mut poisoned = br#"{"iv":""#.to_vec();
        poisoned.push(0xff);
        poisoned.extend_from_slice(br#""}"#);

        let (status, json) = put_bytes(&client, &file, None, poisoned.clone()).await;
        assert_eq!(status, 401, "refusal before any body byte is buffered");
        assert_eq!(json["error"], "unauthorized");

        let (status, _) = put_bytes(&client, &file, Some("definitely-unknown"), poisoned).await;
        assert_eq!(status, 401, "wrong bearer: the same refusal");

        // Positive control: with a valid token the same bytes do reach the
        // data guard and fail exactly there - proving the order.
        let mut poisoned = br#"{"iv":""#.to_vec();
        poisoned.push(0xff);
        poisoned.extend_from_slice(br#""}"#);

        let (status, _) = put_bytes(&client, &file, Some(&token), poisoned).await;
        assert_eq!(
            status, 400,
            "authenticated: the data guard runs and decodes"
        );
    }

    #[tokio::test]
    async fn bad_id_is_rejected_on_every_route() {
        let (client, token) =
            test_client("bad-id", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        // Wrong length, uppercase hex, non-hex, dot segments: every shape
        // that is not exactly 64 lowercase hex chars.
        for id in [
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
            "0".repeat(65),
            "..".to_string(),
        ] {
            let file = uri(&id);

            let (status, json) = get(&client, &file, Some(&token)).await;
            assert_eq!(status, 400, "GET id {id}");
            assert_eq!(json["error"], "bad-id");

            let (status, _) = put(&client, &file, Some(&token), &envelope(&"Q".repeat(100))).await;
            assert_eq!(status, 400, "PUT id {id}");

            assert_eq!(
                delete(&client, &file, Some(&token)).await,
                400,
                "DELETE id {id}"
            );
        }

        // Authentication precedes validation: a bad id without a token
        // is a 401, not a 400.
        let (status, json) = get(&client, &uri(&"A".repeat(64)), None).await;
        assert_eq!(status, 401);
        assert_eq!(json["error"], "unauthorized");
    }

    #[tokio::test]
    async fn envelope_shape_is_validated() {
        let (client, token) =
            test_client("shape", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let file = uri(&"a".repeat(64));

        let too_short_iv = b64_encode(&[3u8; 11]);
        let iv = b64_encode(&[3u8; IV_BYTES]);
        let bodies = [
            "not json".to_string(),
            "{}".to_string(),
            r#"["an","array"]"#.to_string(),
            format!(r#"{{"iv":"{too_short_iv}","ct":"QQ=="}}"#),
            r#"{"iv":"?!","ct":"QQ=="}"#.to_string(),
            format!(r#"{{"iv":"{iv}","ct":"?!"}}"#),
            // Unknown fields are a shape surprise, not accepted noise.
            format!(r#"{{"iv":"{iv}","ct":"QQ==","aad":1}}"#),
            String::new(),
        ];

        for body in bodies {
            let (status, json) = put(&client, &file, Some(&token), &body).await;
            assert_eq!(status, 400, "must refuse: {body}");
            assert_eq!(json["error"], "bad-request");
        }

        // The shape-valid minimal envelope passes and stores.
        let (status, _) = put(&client, &file, Some(&token), &envelope("QQ==")).await;
        assert_eq!(status, 204);
    }

    #[tokio::test]
    async fn oversized_refusals_carry_the_coded_413() {
        // Cap set exactly at a valid envelope's raw size: the boundary is
        // `<= MAX_FILE_BYTES` is accepted.
        let cap = envelope(&"Q".repeat(96)).len();
        let (client, token) = test_client("too-large", cap, DEFAULT_QUOTA_BYTES).await;

        let file = uri(&"a".repeat(64));

        let (status, _) = put(&client, &file, Some(&token), &envelope(&"Q".repeat(96))).await;
        assert_eq!(status, 204, "exactly at the cap is accepted");

        // One step over: the route's own check, not a parse error.
        let (status, json) = put(&client, &file, Some(&token), &envelope(&"Q".repeat(100))).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "file-too-large");

        // Far over — past Rocket's limit (cap + 8 KiB slack): the capped
        // guard truncated, and the route still answers with its code.
        let (status, json) = put(&client, &file, Some(&token), &"q".repeat(cap + 16 * 1024)).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "file-too-large");
    }

    #[tokio::test]
    async fn quota_counts_the_fleet_without_double_counting() {
        // Quota = three small envelopes exactly; the 4th does not fit.
        let unit = envelope(&"Q".repeat(96)).len();
        let (client, token) = test_client("quota", DEFAULT_MAX_FILE_BYTES, unit * 3).await;

        let small = envelope(&"Q".repeat(96));

        for id in ["a", "b", "c"] {
            let (status, _) = put(&client, &uri(&id.repeat(64)), Some(&token), &small).await;
            assert_eq!(status, 204, "fills the quota exactly ({id})");
        }

        let (status, json) = put(&client, &uri(&"e".repeat(64)), Some(&token), &small).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "quota-exceeded");

        // Overwriting this id at the same size changes nothing: no double
        // count (fleet stays at the quota — equality is allowed).
        let (status, _) = put(&client, &uri(&"a".repeat(64)), Some(&token), &small).await;
        assert_eq!(status, 204);

        // Growing an existing id is charged by the growth only.
        let (status, json) = put(
            &client,
            &uri(&"a".repeat(64)),
            Some(&token),
            &envelope(&"Q".repeat(100)),
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "quota-exceeded");

        // Free space by deleting, then the growth fits.
        assert_eq!(
            delete(&client, &uri(&"b".repeat(64)), Some(&token)).await,
            204
        );

        let (status, _) = put(
            &client,
            &uri(&"a".repeat(64)),
            Some(&token),
            &envelope(&"Q".repeat(100)),
        )
        .await;
        assert_eq!(status, 204, "freed space is reusable");
    }
}
