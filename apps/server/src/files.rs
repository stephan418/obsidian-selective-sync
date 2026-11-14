use rocket::State;
use rocket::data::Capped;
use rocket::response::status::NoContent;
use rocket::serde::json::Json;

use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};

use crate::session::{Authenticated, b64_decode, hex_encode};
use crate::state::AppState;
use crate::store;

/// Envelope wire shape (plan §3): `{"iv": <b64 12 bytes>, "ct": <b64>}`.
/// Shared by the blob PUT (the whole body) and the manifest PUT (the
/// nested field). The server checks the field names and the iv size
/// only — it never decrypts or interprets a stored byte.
#[derive(rocket::serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub iv: String,
    pub ct: String,
}

impl Envelope {
    /// Shape checks: `iv` decodes to 12 bytes; `ct` is valid base64.
    pub fn validate(&self) -> ApiResult<()> {
        let iv = b64_decode(&self.iv)
            .ok_or_else(|| ApiError::bad_request_with("iv is not valid base64"))?;

        if iv.len() != IV_BYTES {
            return Err(ApiError::bad_request_with("iv must decode to 12 bytes"));
        }

        if b64_decode(&self.ct).is_none() {
            return Err(ApiError::bad_request_with("ct is not valid base64"));
        }

        Ok(())
    }
}

const IV_BYTES: usize = 12;
const ID_HEX_LEN: usize = 64;

/// `id` and `rev` path parameters: exactly 64 lowercase hex chars. The
/// `id` names the file (sha256 of the vault-relative path, root §6); the
/// `rev` names the immutable revision (sha256 of the stored raw
/// envelope bytes). Purely lexical — and, as the only validation before
/// `revision_key`, the whole path-traversal defense.
fn valid_hex(part: &str) -> bool {
    part.len() == ID_HEX_LEN
        && part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Shape-validate an uploaded envelope; nothing else. Unknown fields are
/// a shape surprise and refused (the envelope is frozen in §3).
fn parse_envelope(body: &str) -> ApiResult<()> {
    let envelope: Envelope = serde_json::from_str(body)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid envelope: {e}")))?;

    envelope.validate()
}

/// Download one immutable revision: `200` with the EXACT stored bytes —
/// content type `application/json`, never parsed or re-serialized here
/// (serde would reorder and re-escape: correct JSON, wrong checksum), so
/// the sha256 of what downloads is the `rev` in the path, and the
/// client verifies exactly that (root §8 verifier rule). A missing
/// revision is the 404 of the wire contract — for a reader holding a
/// brand-new manifest this means "superseded in the meantime; re-fetch
/// the manifest and restart the read" (root §8 reader rule).
#[rocket::get("/files/<id>/<rev>")]
pub async fn get_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
    rev: &str,
) -> ApiResult<(rocket::http::ContentType, Vec<u8>)> {
    if !valid_hex(id) {
        return Err(ApiError::bad_id());
    }

    if !valid_hex(rev) {
        return Err(ApiError::bad_rev());
    }

    let bytes = state.store.get(&store::revision_key(id, rev)).await?;

    Ok((rocket::http::ContentType::JSON, bytes.to_vec()))
}

/// Upload one immutable revision. The stored bytes are exactly the bytes
/// uploaded; the `rev` segment must be their sha256 (hex) — content
/// addressing makes a revision impossible to forge: equal `rev` means
/// equal bytes (§3 `bad-rev` otherwise). The raw-body cap (uniform rule
/// of §3) and the envelope shape check precede the epoch; under the
/// fleet epoch an already-present verified revision is idempotent and
/// free — `204`, no quota charge, no write — and a new revision is
/// quota-checked against the fleet as its predecessors left it, then
/// written create-only (immutability; an identical racing create's
/// `AlreadyExists` is the same free `204`). A revision referenced by a
/// committed manifest therefore survives until something explicitly
/// deletes it — the upload+commit race is closed by construction: the
/// loser's revision coexists, it never overwrites the winner's bytes.
#[rocket::put("/files/<id>/<rev>", data = "<body>")]
pub async fn put_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
    rev: &str,
    body: Capped<String>,
) -> ApiResult<NoContent> {
    if !valid_hex(id) {
        return Err(ApiError::bad_id());
    }

    if !valid_hex(rev) {
        return Err(ApiError::bad_rev());
    }

    if !body.is_complete() || body.len() > state.max_file_bytes {
        return Err(ApiError::file_too_large());
    }

    parse_envelope(&body)?;

    let bytes = body.into_inner().into_bytes();

    let actual = hex_encode(&Sha256::digest(&bytes));

    if actual != rev {
        return Err(ApiError::bad_rev());
    }

    let _fleet = state.store.fleet_guard().await;

    let key = store::revision_key(id, rev);

    if state.store.exists(&key).await? {
        return Ok(NoContent);
    }

    if state.store.fleet_bytes().await? + bytes.len() as u64 > state.quota_bytes as u64 {
        return Err(ApiError::quota_exceeded());
    }

    match state.store.put_create(&key, bytes).await {
        // The create succeeded - or an identical racer created the same
        // revision first: same bytes, same name, no charge for either.
        Ok(()) | Err(object_store::Error::AlreadyExists { .. }) => Ok(NoContent),

        Err(e) => Err(e.into()),
    }
}

/// Remove one explicit revision — the normal-sync cleanup call, issued
/// for revision ids superseded by a successful manifest commit (root
/// §7). Idempotent: deleting an absent revision is not an error; the
/// local backend's `NotFound` is normalized to the same `204` (§11.11).
/// Deletes join the fleet epoch, so every mutation of quota-accounted
/// objects is totally ordered.
#[rocket::delete("/files/<id>/<rev>")]
pub async fn delete_revision(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
    rev: &str,
) -> ApiResult<NoContent> {
    if !valid_hex(id) {
        return Err(ApiError::bad_id());
    }

    if !valid_hex(rev) {
        return Err(ApiError::bad_rev());
    }

    let _fleet = state.store.fleet_guard().await;

    match state.store.delete(&store::revision_key(id, rev)).await {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(NoContent),
        Err(e) => Err(e.into()),
    }
}

/// Administrative removal: delete EVERY stored revision of a file id.
/// Not part of the sync flow — a racing device may still hold manifest
/// or in-flight references to these revisions; normal sync deletes
/// explicit superseded revision ids instead (root §7). Idempotent: an
/// id with no revisions is not an error.
#[rocket::delete("/files/<id>")]
pub async fn delete_file(
    state: &State<AppState>,
    _auth: Authenticated,
    id: &str,
) -> ApiResult<NoContent> {
    if !valid_hex(id) {
        return Err(ApiError::bad_id());
    }

    let _fleet = state.store.fleet_guard().await;

    for meta in state.store.list(&store::id_prefix(id)).await? {
        match state.store.delete(meta.location.as_ref()).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(NoContent)
}

/// Reconciliation inventory: every stored revision with its size and
/// last-modified time (unix seconds) — the read-only basis for the
/// engine's orphan reclamation (root §8): a revision unreferenced by
/// the committed manifest and older than the reclaim window is
/// crashed-uploader garbage; one in-flight or referenced is left alone.
#[rocket::get("/files")]
pub async fn list_files(
    state: &State<AppState>,
    _auth: Authenticated,
) -> ApiResult<Json<Vec<FileEntry>>> {
    let mut entries = Vec::new();

    for meta in state.store.list("blobs").await? {
        let location = meta.location.as_ref();

        let Some((id, rev)) = location
            .strip_prefix("blobs/")
            .and_then(|rest| rest.split_once('/'))
        else {
            return Err(ApiError::internal(&format!(
                "unexpected object under blobs/: {location}"
            )));
        };

        if !valid_hex(id) || !valid_hex(rev) {
            return Err(ApiError::internal(&format!(
                "unexpected object under blobs/: {location}"
            )));
        }

        entries.push(FileEntry {
            id: id.to_string(),
            rev: rev.to_string(),

            size: meta.size,

            modified: u64::try_from(meta.last_modified.timestamp()).unwrap_or_default(),
        });
    }

    Ok(Json(entries))
}

#[derive(rocket::serde::Serialize)]
pub struct FileEntry {
    pub id: String,
    pub rev: String,
    pub size: u64,

    pub modified: u64,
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

    fn uri(id: &str, rev: &str) -> String {
        format!("/api/files/{id}/{rev}")
    }

    /// The revision a client would name for exactly these bytes —
    /// sha256 hex of the raw envelope body.
    fn rev_of(body: &str) -> String {
        hex_encode(&Sha256::digest(body.as_bytes()))
    }

    /// A 64-hex file id from one hex-ish char.
    fn file_id(seed: &str) -> String {
        seed.repeat(64)
    }

    /// An envelope with a 12-byte iv and the given ct.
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

    /// Byte-exact GET: raw body bytes and content type — the probe for
    /// the revision downloader's checksum contract.
    async fn get_raw(
        client: &Client,
        uri: &str,
        bearer: Option<&str>,
    ) -> (u16, Option<rocket::http::ContentType>, Vec<u8>) {
        let mut request = client.get(uri);

        if let Some(token) = bearer {
            request = request.header(rocket::http::Header::new(
                "Authorization",
                format!("Bearer {token}"),
            ));
        }

        let response = request.dispatch().await;
        let status = response.status().code;
        let content_type = response.content_type();
        let bytes = response.into_bytes().await.unwrap_or_default();

        (status, content_type, bytes)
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

    /// Owned-body PUT: each racer gets its own copy of the body bytes.
    async fn put_owned(client: &Client, uri: &str, bearer: &str, body: String) -> (u16, Value) {
        let mut request = client.put(uri).body(body);

        request = request.header(rocket::http::Header::new(
            "Authorization",
            format!("Bearer {bearer}"),
        ));

        let response = request.dispatch().await;
        let status = response.status().code;
        let json = response.into_json().await.unwrap_or(Value::Null);

        (status, json)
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
    async fn revisions_roundtrip_coexist_and_delete_idempotently() {
        let (client, token) =
            test_client("roundtrip", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let id = file_id("a");

        let first = envelope(&"Q".repeat(100));
        let rev_one = rev_of(&first);

        let second = envelope(&"R".repeat(80));
        let rev_two = rev_of(&second);

        // Missing revision: the wire contract's 404.
        let (status, json) = get(&client, &uri(&id, &rev_one), Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");

        // Upload, then download the exact same bytes: the download's
        // checksum is the rev, or the client's verifier rule is broken.
        let (status, _) = put(&client, &uri(&id, &rev_one), Some(&token), &first).await;
        assert_eq!(status, 204);

        let (status, content_type, bytes) =
            get_raw(&client, &uri(&id, &rev_one), Some(&token)).await;

        assert_eq!(status, 200);
        assert_eq!(content_type, Some(rocket::http::ContentType::JSON));
        assert_eq!(
            bytes.as_slice(),
            first.as_bytes(),
            "byte-exact: what was PUT is what downloads"
        );
        assert_eq!(
            hex_encode(&Sha256::digest(&bytes)),
            rev_one,
            "the download's sha256 is the rev it was requested by"
        );

        // The same revision re-uploaded is idempotent — no new object,
        // no new bytes, no quota charge.
        let (status, _) = put(&client, &uri(&id, &rev_one), Some(&token), &first).await;
        assert_eq!(status, 204);

        // A second edit of the same file is a NEW revision: the old one
        // coexists — the heart of the immutability fix.
        let (status, _) = put(&client, &uri(&id, &rev_two), Some(&token), &second).await;
        assert_eq!(status, 204);

        // Both revisions download as their own exact bytes - the coexistence
        // guarantee, checksummed.
        let (status, _, bytes) = get_raw(&client, &uri(&id, &rev_one), Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(bytes.as_slice(), first.as_bytes());

        let (status, _, bytes) = get_raw(&client, &uri(&id, &rev_two), Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(bytes.as_slice(), second.as_bytes());

        // Deleting one revision is idempotent and leaves the other.
        assert_eq!(
            delete(&client, &uri(&id, &rev_one), Some(&token)).await,
            204
        );
        assert_eq!(
            delete(&client, &uri(&id, &rev_one), Some(&token)).await,
            204
        );

        let (status, json) = get(&client, &uri(&id, &rev_one), Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");

        let (status, _) = get(&client, &uri(&id, &rev_two), Some(&token)).await;
        assert_eq!(status, 200, "the undeleted revision survives");

        // The administrative wildcard removes every remaining revision
        // of the id — and is idempotent over an already-empty id.
        assert_eq!(
            delete(&client, &format!("/api/files/{id}"), Some(&token)).await,
            204
        );
        assert_eq!(
            delete(&client, &format!("/api/files/{id}"), Some(&token)).await,
            204,
            "an id with no revisions is not an error"
        );

        let (status, json) = get(&client, &uri(&id, &rev_two), Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");
    }

    #[tokio::test]
    async fn every_route_requires_a_bearer() {
        let (client, token) =
            test_client("bearer", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let body = envelope(&"Q".repeat(100));
        let file = uri(&file_id("a"), &rev_of(&body));

        for bearer in [None, Some("definitely-unknown"), Some("not even b64")] {
            let (status, json) = get(&client, &file, bearer).await;
            assert_eq!(status, 401);
            assert_eq!(json["error"], "unauthorized");

            let (status, _) = put(&client, &file, bearer, &body).await;
            assert_eq!(status, 401);

            assert_eq!(delete(&client, &file, bearer).await, 401);

            // The inventory route is behind the same guard.
            let (status, json) = get(&client, "/api/files", bearer).await;
            assert_eq!(status, 401);
            assert_eq!(json["error"], "unauthorized");
        }

        // Sanity: the same requests do pass with the token.
        let (status, _) = put(&client, &file, Some(&token), &body).await;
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

        let file = uri(&file_id("a"), &file_id("c"));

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
    async fn bad_path_parts_are_rejected_on_every_route() {
        let (client, token) =
            test_client("bad-parts", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let good_body = envelope(&"Q".repeat(100));
        let good_rev = rev_of(&good_body);

        // Wrong length, uppercase hex, non-hex, dot segments: every shape
        // that is not exactly 64 lowercase hex chars.
        let bad_parts = [
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
            "0".repeat(65),
            "..".to_string(),
        ];

        for bad in &bad_parts {
            // id leg (the rev is valid; the id is not).
            let file = uri(bad, &good_rev);

            let (status, json) = get(&client, &file, Some(&token)).await;
            assert_eq!(status, 400, "GET id {bad}");
            assert_eq!(json["error"], "bad-id");

            let (status, _) = put(&client, &file, Some(&token), &good_body).await;
            assert_eq!(status, 400, "PUT id {bad}");

            assert_eq!(
                delete(&client, &file, Some(&token)).await,
                400,
                "DELETE id {bad}"
            );

            assert_eq!(
                delete(&client, &format!("/api/files/{bad}"), Some(&token)).await,
                400,
                "administrative DELETE id {bad}"
            );

            // rev leg (the id is valid; the rev is not).
            let file = uri(&file_id("a"), bad);

            let (status, json) = get(&client, &file, Some(&token)).await;
            assert_eq!(status, 400, "GET rev {bad}");
            assert_eq!(json["error"], "bad-rev");

            let (status, _) = put(&client, &file, Some(&token), &good_body).await;
            assert_eq!(status, 400, "PUT rev {bad}");

            assert_eq!(
                delete(&client, &file, Some(&token)).await,
                400,
                "DELETE rev {bad}"
            );
        }

        // Authentication precedes validation: a bad part without a token
        // is a 401, not a 400.
        let (status, json) = get(&client, &uri(&"A".repeat(64), &good_rev), None).await;
        assert_eq!(status, 401);
        assert_eq!(json["error"], "unauthorized");
    }

    #[tokio::test]
    async fn envelope_shape_is_validated() {
        let (client, token) =
            test_client("shape", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let id = file_id("a");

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

        // Each body is addressed by the revision name it would deserve -
        // the shape fault fires before the rev check either way.
        for body in bodies {
            let (status, json) = put(&client, &uri(&id, &rev_of(&body)), Some(&token), &body).await;

            assert_eq!(status, 400, "must refuse: {body}");
            assert_eq!(json["error"], "bad-request");
        }

        // The shape-valid minimal envelope passes and stores.
        let body = envelope("QQ==");

        let (status, _) = put(&client, &uri(&id, &rev_of(&body)), Some(&token), &body).await;
        assert_eq!(status, 204);
    }

    #[tokio::test]
    async fn oversized_refusals_carry_the_coded_413() {
        // Cap set exactly at a valid envelope's raw size: the boundary is
        // `<= MAX_FILE_BYTES` is accepted.
        let at_cap = envelope(&"Q".repeat(96));
        let cap = at_cap.len();
        let (client, token) = test_client("too-large", cap, DEFAULT_QUOTA_BYTES).await;

        let id = file_id("a");

        let (status, _) = put(&client, &uri(&id, &rev_of(&at_cap)), Some(&token), &at_cap).await;
        assert_eq!(status, 204, "exactly at the cap is accepted");

        // One step over: the route's own check, not a parse error.
        let one_over = envelope(&"Q".repeat(100));

        let (status, json) = put(
            &client,
            &uri(&id, &rev_of(&one_over)),
            Some(&token),
            &one_over,
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "file-too-large");

        // Far over — past Rocket's limit (cap + 8 KiB slack): the capped
        // guard truncated, and the route still answers with its code.
        let (status, json) = put(
            &client,
            &uri(&id, &file_id("c")),
            Some(&token),
            &"q".repeat(cap + 16 * 1024),
        )
        .await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "file-too-large");
    }

    #[tokio::test]
    async fn quota_charges_new_revisions_and_is_free_for_existing_ones() {
        // Quota = three small revisions exactly; a fourth does not fit.
        let unit = envelope(&"Q".repeat(96)).len();
        let (client, token) = test_client("quota", DEFAULT_MAX_FILE_BYTES, unit * 3).await;

        let id = file_id("a");

        // Three distinct revisions of the same file fill the quota.
        for ct in ["Q", "R", "S"] {
            let body = envelope(&ct.repeat(96));

            let (status, _) = put(&client, &uri(&id, &rev_of(&body)), Some(&token), &body).await;
            assert_eq!(status, 204, "fills the quota exactly ({ct})");
        }

        // The fourth distinct revision does not fit.
        let fourth = envelope(&"T".repeat(96));

        let (status, json) = put(&client, &uri(&id, &rev_of(&fourth)), Some(&token), &fourth).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "quota-exceeded");

        // A verified, already-stored revision is idempotent and free:
        // even with the fleet exactly at the quota, re-acknowledging
        // existing bytes charges nothing.
        let first = envelope(&"Q".repeat(96));

        let (status, _) = put(&client, &uri(&id, &rev_of(&first)), Some(&token), &first).await;
        assert_eq!(status, 204, "idempotent at a full quota: no re-charge");

        // Free space by deleting one revision; the fourth now fits.
        let discarded = envelope(&"R".repeat(96));

        assert_eq!(
            delete(&client, &uri(&id, &rev_of(&discarded)), Some(&token)).await,
            204
        );

        let (status, _) = put(&client, &uri(&id, &rev_of(&fourth)), Some(&token), &fourth).await;
        assert_eq!(status, 204, "freed space is reusable");
    }

    /// P2 regression: the quota check must not be a check-then-act race.
    /// Eight blobs, each exactly half the quota, arrive concurrently;
    /// pre-epoch every one of them passed the check against the same
    /// empty fleet and all eight landed. Under the fleet epoch they are
    /// accepted in a serial order and each pays against its
    /// predecessors: exactly two land, and the stored fleet matches.
    #[tokio::test]
    async fn concurrent_uploads_cannot_overcommit_the_quota() {
        let unit = envelope(&"Q".repeat(100)).len();
        let (client, token) = test_client("quota-race", DEFAULT_MAX_FILE_BYTES, unit * 2).await;

        let envelope_body = envelope(&"Q".repeat(100));
        let rev = rev_of(&envelope_body);

        let uris: Vec<String> = ["1", "2", "3", "4", "5", "6", "7", "8"]
            .iter()
            .map(|seed| uri(&file_id(seed), &rev))
            .collect();

        let puts: Vec<_> = uris
            .iter()
            .map(|file| put_owned(&client, file, &token, envelope_body.clone()))
            .collect();

        let results = futures::future::join_all(puts).await;

        let accepted = results.iter().filter(|(status, _)| *status == 204).count();
        let refused = results.iter().filter(|(status, _)| *status == 413).count();

        assert_eq!(accepted, 2, "exactly the quota-allowing number lands");
        assert_eq!(refused, 6, "the rest are refused");

        for (status, json) in &results {
            if *status == 413 {
                assert_eq!(json["error"], "quota-exceeded");
            }
        }

        let state = client.rocket().state::<AppState>().unwrap();

        assert_eq!(
            state.store.fleet_bytes().await.unwrap(),
            2 * unit as u64,
            "both accepted writes are in the fleet, nothing more"
        );
    }

    /// Deletes join the same epoch. A delete racing two quota-boundary
    /// writes may admit one or both depending on its position in the
    /// serial order, but the accounting stays exact: the stored fleet is
    /// always the survivors' bytes, and never a unit over the quota.
    #[tokio::test]
    async fn a_delete_races_writes_without_breaking_accounting() {
        let unit = envelope(&"Q".repeat(100)).len();
        let (client, token) = test_client("delete-race", DEFAULT_MAX_FILE_BYTES, unit * 3).await;

        // Fleet starts at two of three units.
        let unit_body = envelope(&"Q".repeat(100));
        let unit_rev = rev_of(&unit_body);

        for seed in ["a", "b"] {
            let (status, _) = put(
                &client,
                &uri(&file_id(seed), &unit_rev),
                Some(&token),
                &unit_body,
            )
            .await;
            assert_eq!(status, 204);
        }

        // Concurrently: free one unit, and try to fill the budget twice.
        let file_a = uri(&file_id("a"), &unit_rev);
        let file_c = uri(&file_id("c"), &unit_rev);
        let file_d = uri(&file_id("d"), &unit_rev);

        let (deleted, (status_c, json_c), (status_d, json_d)) = tokio::join!(
            delete(&client, &file_a, Some(&token)),
            put(&client, &file_c, Some(&token), &unit_body),
            put(&client, &file_d, Some(&token), &unit_body),
        );

        assert_eq!(deleted, 204, "the delete always lands (idempotent)");

        let accepted = [status_c, status_d].iter().filter(|s| **s == 204).count();
        assert!(accepted >= 1, "the freed budget admits at least one");

        if accepted == 1 {
            let (refused_status, json) = [(status_c, json_c), (status_d, json_d)]
                .into_iter()
                .find(|(status, _)| *status == 413)
                .expect("exactly one of the pair is refused");

            assert_eq!(refused_status, 413);
            assert_eq!(json["error"], "quota-exceeded");
        }

        // Exact arithmetic under any serialization: b survives, a is
        // freed, plus whatever the epoch admitted.
        let state = client.rocket().state::<AppState>().unwrap();

        assert_eq!(
            state.store.fleet_bytes().await.unwrap(),
            unit as u64 * (1 + accepted as u64),
            "the fleet is the survivors, unit-counted"
        );
    }

    /// The P1 this milestone closes, end to end at the storage layer: two
    /// devices edit the same file in the same sync window. Device A
    /// uploads revision one and commits its manifest; device C uploads
    /// revision two of the same id and loses the manifest race with a
    /// 409. The overwrite-by-id API left the winning commit describing
    /// bytes that had been destroyed; immutable revisions keep both -
    /// the winner's commit stays fetchable, the loser's revision is
    /// simply unreferenced (its own to delete after the failed commit).
    #[tokio::test]
    async fn concurrent_edits_of_one_file_coexist_by_revision() {
        let (client, token) =
            test_client("coexist", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let id = file_id("a");

        let one = envelope(&"Q".repeat(100));
        let two = envelope(&"R".repeat(100));

        let uri_one = uri(&id, &rev_of(&one));
        let uri_two = uri(&id, &rev_of(&two));

        let ((put_one, _), (put_two, _)) = tokio::join!(
            put(&client, &uri_one, Some(&token), &one),
            put(&client, &uri_two, Some(&token), &two),
        );

        assert_eq!(put_one, 204, "device A's revision lands");
        assert_eq!(put_two, 204, "device C's revision lands too - not over it");

        // Both revisions are whole and checksummed afterwards: whichever
        // manifest wins its race, its bytes download byte-exactly.
        let (status, _, bytes) = get_raw(&client, &uri(&id, &rev_of(&one)), Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(bytes.as_slice(), one.as_bytes());
        assert_eq!(hex_encode(&Sha256::digest(&bytes)), rev_of(&one));

        let (status, _, bytes) = get_raw(&client, &uri(&id, &rev_of(&two)), Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(bytes.as_slice(), two.as_bytes());
        assert_eq!(hex_encode(&Sha256::digest(&bytes)), rev_of(&two));

        // The fleet holds exactly both.
        let state = client.rocket().state::<AppState>().unwrap();

        assert_eq!(
            state.store.fleet_bytes().await.unwrap(),
            one.len() as u64 + two.len() as u64,
            "both revisions coexist in the fleet"
        );
    }

    /// Content addressing is a lie detector: bytes cannot be stored under
    /// a revision name they do not hash to, so a revision the client
    /// fetched genuinely names the bytes it holds.
    #[tokio::test]
    async fn a_mislabeled_revision_is_refused_storing_nothing() {
        let (client, token) =
            test_client("rev-lie", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let id = file_id("a");

        let honest = envelope(&"Q".repeat(100));
        let lie = envelope(&"R".repeat(100));

        // Addressing the R bytes by the Q revision's name: bad-rev, and
        // nothing lands under either name.
        let (status, json) = put(&client, &uri(&id, &rev_of(&honest)), Some(&token), &lie).await;
        assert_eq!(status, 400);
        assert_eq!(json["error"], "bad-rev");

        let (status, json) = get(&client, &uri(&id, &rev_of(&honest)), Some(&token)).await;
        assert_eq!(status, 404);
        assert_eq!(json["error"], "not-found");

        // The honestly-labeled bytes store fine - and the honest name
        // downloads byte-exactly: the client's verifier rule holds.
        let (status, _) = put(&client, &uri(&id, &rev_of(&lie)), Some(&token), &lie).await;
        assert_eq!(status, 204);

        let (status, _, bytes) = get_raw(&client, &uri(&id, &rev_of(&lie)), Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(bytes.as_slice(), lie.as_bytes());
        assert_eq!(hex_encode(&Sha256::digest(&bytes)), rev_of(&lie));

        let (status, _) = get(&client, &uri(&id, &rev_of(&honest)), Some(&token)).await;
        assert_eq!(status, 404, "the mislabeled upload stored nothing");
    }

    /// The reconciliation inventory: every stored revision with size and
    /// wall-clock echo - the basis for the engine's orphan reclamation.
    #[tokio::test]
    async fn the_inventory_lists_every_revision() {
        let (client, token) =
            test_client("inventory", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        // An empty server inventories nothing.
        let (status, json) = get(&client, "/api/files", Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json.as_array().map(Vec::len), Some(0));

        let id = file_id("a");

        let one = envelope(&"Q".repeat(100));
        let two = envelope(&"R".repeat(80));

        for body in [&one, &two] {
            let (status, _) = put(&client, &uri(&id, &rev_of(body)), Some(&token), body).await;
            assert_eq!(status, 204);
        }

        let (status, json) = get(&client, "/api/files", Some(&token)).await;
        assert_eq!(status, 200);

        let entries = json.as_array().expect("entries");
        assert_eq!(entries.len(), 2);

        for entry in entries {
            assert_eq!(entry["id"], id);
            assert!(entry["rev"].as_str().is_some_and(valid_hex));
            assert!(entry["modified"].as_u64().is_some(), "a wall-clock echo");
        }

        // The inventory's size column accounts for the whole blob fleet.
        let state = client.rocket().state::<AppState>().unwrap();

        let sum: u64 = entries.iter().map(|e| e["size"].as_u64().unwrap()).sum();

        assert_eq!(sum, state.store.fleet_bytes().await.unwrap());
    }
}
