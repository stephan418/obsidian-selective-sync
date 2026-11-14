use rocket::State;

use rocket::data::Capped;
use rocket::serde::json::{Json, Value, json};

use crate::error::{ApiError, ApiResult};
use crate::files::Envelope;
use crate::session::Authenticated;
use crate::state::AppState;
use crate::store;

/// PUT request body: the merge base the client committed against, plus
/// the envelope (shape-checked like a blob: field names + iv size,
/// nothing decrypted).
#[derive(rocket::serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestPutBody {
    base_version: u64,

    envelope: Envelope,
}

/// The stored document the server authors:
/// `{"version": <int>, "envelope": {...}}` (plan §6). The `version` field
/// is the one thing the server reads; the envelope is opaque.
#[derive(rocket::serde::Deserialize)]
struct StoredManifest {
    version: u64,

    envelope: Value,
}

#[derive(rocket::serde::Serialize)]
pub struct VersionBody {
    version: u64,
}

/// The current document plus the storage metadata the commit CAS keys
/// off. `None` = no manifest object (current version is 0 by definition).
type Current = Option<(StoredManifest, object_store::ObjectMeta)>;

/// Read the current document and its metadata. A corrupt stored manifest
/// is an internal error: the server wrote that file itself.
async fn read_current(state: &State<AppState>) -> ApiResult<Current> {
    match state.store.get_with_meta(store::KEY_MANIFEST).await {
        Ok((bytes, meta)) => {
            let stored: StoredManifest = serde_json::from_slice(&bytes).map_err(|e| {
                ApiError::internal(&format!("stored manifest.json is corrupt: {e}"))
            })?;

            Ok(Some((stored, meta)))
        }

        Err(object_store::Error::NotFound { .. }) => Ok(None),

        Err(e) => Err(e.into()),
    }
}

/// Fetch manifest version + envelope; `200` for any valid bearer. Before
/// the first commit: `{"version": 0, "envelope": null}` — the wire shape
/// for "empty server"; the client starts its bootstrap from base 0.
#[rocket::get("/manifest")]
pub async fn get_manifest(state: &State<AppState>, _auth: Authenticated) -> ApiResult<Json<Value>> {
    let doc = match read_current(state).await? {
        Some((stored, _)) => json!({ "version": stored.version, "envelope": stored.envelope }),

        None => json!({ "version": 0, "envelope": null }),
    };

    Ok(Json(doc))
}

/// Commit the merged manifest - optimistic concurrency with exactly one
/// number. Order: raw-body cap and envelope shape, then the fleet epoch
/// (one lock over every quota-accounted mutation): the cheap version
/// pre-check (`base_version` must equal the current version), the quota,
/// and the conditional write that actually decides every race: `Create`
/// for the bootstrap commit (valid only at `base_version = 0`, enforced
/// by the pre-check), `Update(ETag)` for every later one. A lost race - at
/// the pre-check or at the conditional write - is `409 stale-base`; the
/// loser re-pulls, merges again, and retries (client-side, not here).
#[rocket::put("/manifest", data = "<body>")]
pub async fn put_manifest(
    state: &State<AppState>,
    _auth: Authenticated,
    body: Capped<String>,
) -> ApiResult<Json<VersionBody>> {
    if !body.is_complete() || body.len() > state.max_file_bytes {
        return Err(ApiError::file_too_large());
    }

    let request: ManifestPutBody = serde_json::from_str(&body)
        .map_err(|e| ApiError::bad_request_with(&format!("invalid body: {e}")))?;

    request.envelope.validate()?;

    let new_version = request
        .base_version
        .checked_add(1)
        .ok_or_else(|| ApiError::bad_request_with("version space exhausted"))?;

    // The fleet epoch: from here through the conditional write, this
    // commit is totally ordered against every blob put/delete and every
    // other manifest commit - the quota below pays against the bytes
    // they actually left behind, and the CAS decides against the state
    // the pre-check saw.
    let _fleet = state.store.fleet_guard().await;

    let current = read_current(state).await?;

    let current_version = current.as_ref().map_or(0, |(stored, _)| stored.version);

    if request.base_version != current_version {
        return Err(ApiError::stale_base());
    }

    // The stored document the server authors; the envelope rides along
    // verbatim inside it.
    let document = json!({
        "version": new_version,
        "envelope": { "iv": request.envelope.iv, "ct": request.envelope.ct },
    });

    let payload = serde_json::to_vec(&document)
        .map_err(|e| ApiError::internal(&format!("manifest serialization failed: {e}")))?;

    // Quota (plan §6, same rule as the files routes): the fleet total
    // minus the manifest being replaced, plus the new document's size.
    let existing = current.as_ref().map_or(0, |(_, meta)| meta.size);

    if state.store.fleet_bytes().await? - existing + payload.len() as u64 > state.quota_bytes as u64
    {
        return Err(ApiError::quota_exceeded());
    }

    // The conditional write decides every race; the loser below gets the
    // same 409, not a blanket error conversion.
    let result = match &current {
        None => state.store.put_create(store::KEY_MANIFEST, payload).await,

        Some((_, meta)) => {
            state
                .store
                .put_update(store::KEY_MANIFEST, meta, payload)
                .await
        }
    };

    match result {
        Ok(()) => Ok(Json(VersionBody {
            version: new_version,
        })),

        // A bootstrap lost to a concurrent first commit; CAS lost to a
        // concurrent commit - the same 409 stale-base either way.
        Err(
            object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. },
        ) => Err(ApiError::stale_base()),

        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::{Config, DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES, StorageConfig};

    use crate::session::{b64_encode, hex_encode};
    use crate::state::AppState;
    use rocket::local::asynchronous::Client;
    use sha2::{Digest, Sha256};

    fn test_config(label: &str) -> Config {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-manifest-{}-{label}",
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

    /// A manifest PUT body with a 12-byte iv and the given ct.
    fn body(base_version: u64, ct: &str) -> String {
        format!(
            r#"{{"base_version":{base_version},"envelope":{{"iv":"{}","ct":"{ct}"}}}}"#,
            b64_encode(&[3u8; 12]),
        )
    }

    async fn put_raw(client: &Client, bearer: Option<&str>, body: &str) -> (u16, Value) {
        let mut request = client.put("/api/manifest").body(body);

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

    async fn put(
        client: &Client,
        bearer: Option<&str>,
        base_version: u64,
        ct: &str,
    ) -> (u16, Value) {
        put_raw(client, bearer, &body(base_version, ct)).await
    }

    async fn get(client: &Client, bearer: Option<&str>) -> (u16, Value) {
        let mut request = client.get("/api/manifest");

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
    async fn manifest_lifecycle_nulls_bootstrap_commits() {
        let (client, token) =
            test_client("lifecycle", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        // Before the first commit: version 0 and envelope null (§11.7).
        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 0);
        assert!(json["envelope"].is_null());

        // Bootstrap commit at base 0.
        let (status, json) = put(&client, Some(&token), 0, "QQ==").await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 1);

        // The stored document carries the envelope verbatim.
        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 1);
        assert_eq!(json["envelope"]["iv"], b64_encode(&[3u8; 12]));
        assert_eq!(json["envelope"]["ct"], "QQ==");

        // Commit on the fresh base moves the version by exactly one.
        let (status, json) = put(&client, Some(&token), 1, "Qg==").await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 2);

        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 2);
        assert_eq!(json["envelope"]["ct"], "Qg==");

        // The old base is stale now - 409, and it changed nothing.
        let (status, json) = put(&client, Some(&token), 0, "Qw==").await;
        assert_eq!(status, 409);
        assert_eq!(json["error"], "stale-base");

        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 2);
        assert_eq!(json["envelope"]["ct"], "Qg==");
    }

    #[tokio::test]
    async fn same_base_race_admits_exactly_one_commit() {
        let (client, token) =
            test_client("race", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let (status, _) = put(&client, Some(&token), 0, "QQ==").await;
        assert_eq!(status, 200, "bootstrap first");

        // Two concurrent commits on the same fresh base: both may pass
        // the cheap pre-check, but exactly one conditional write wins -
        // the loser gets 409 and merges again (client-side).
        let ((status_one, json_one), (status_two, json_two)) = tokio::join!(
            put(&client, Some(&token), 1, "QQ=="),
            put(&client, Some(&token), 1, "Qg=="),
        );

        let mut statuses = [status_one, status_two];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 409], "exactly one commit wins");

        assert!(
            json_one["error"] == "stale-base" || json_two["error"] == "stale-base",
            "the loser carries the coded 409"
        );

        // The winner advanced the version by one, and its (not both, not
        // neither) envelope is the stored one.
        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 2, "exactly one commit landed");

        let stored_ct = json["envelope"]["ct"].as_str().expect("stored ct");

        assert!(
            stored_ct == "QQ==" || stored_ct == "Qg==",
            "the stored envelope is one of the racers'"
        );
    }

    #[tokio::test]
    async fn bootstrap_rule_is_enforced() {
        let (client, token) =
            test_client("bootstrap", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        // Any nonzero base against a missing manifest is stale: there is
        // nothing to merge onto.
        let (status, json) = put(&client, Some(&token), 3, "QQ==").await;
        assert_eq!(status, 409);
        assert_eq!(json["error"], "stale-base");

        // base 0 is valid only while no manifest object exists.
        let (status, json) = put(&client, Some(&token), 0, "QQ==").await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 1);

        // After the bootstrap it is just another stale base.
        let (status, json) = put(&client, Some(&token), 0, "QQ==").await;
        assert_eq!(status, 409);
        assert_eq!(json["error"], "stale-base");
    }

    #[tokio::test]
    async fn put_shape_is_validated() {
        let (client, token) =
            test_client("shape", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        let iv = b64_encode(&[3u8; 12]);
        let bodies = [
            "not json".to_string(),
            String::new(),
            "{}".to_string(),
            r#"{"base_version":0}"#.to_string(),
            r#"{"base_version":0,"envelope":null}"#.to_string(),
            format!(r#"{{"base_version":0,"envelope":{{"iv":"{iv}","ct":"QQ==","aad":1}}}}"#),
            format!(r#"{{"base_version":0,"envelope":{{"iv":"{iv}","ct":"QQ=="}},"extra":true}}"#),
            format!(r#"{{"base_version":-1,"envelope":{{"iv":"{iv}","ct":"QQ=="}}}}"#),
            format!(
                r#"{{"base_version":0,"envelope":{{"iv":"{}","ct":"QQ=="}}}}"#,
                "?!"
            ),
            format!(
                r#"{{"base_version":0,"envelope":{{"iv":"{}","ct":"QQ=="}}}}"#,
                b64_encode(&[3u8; 11])
            ),
            format!(r#"{{"base_version":0,"envelope":{{"iv":"{iv}","ct":"?!"}}}}"#),
        ];

        for body in bodies {
            let (status, json) = put_raw(&client, Some(&token), &body).await;
            assert_eq!(status, 400, "must refuse: {body}");
            assert_eq!(json["error"], "bad-request");
        }

        // Nothing above stored a manifest object.
        let (status, json) = get(&client, Some(&token)).await;
        assert_eq!(status, 200);
        assert_eq!(json["version"], 0);
        assert!(json["envelope"].is_null());
    }

    #[tokio::test]
    async fn over_cap_bodies_carry_the_coded_413() {
        // Cap set exactly at a valid body's raw size: the boundary is
        // `<= MAX_FILE_BYTES` accepted.
        let cap = body(0, &"Q".repeat(96)).len();
        let (client, token) = test_client("cap", cap, DEFAULT_QUOTA_BYTES).await;

        let (status, _) = put(&client, Some(&token), 0, &"Q".repeat(96)).await;
        assert_eq!(status, 200, "exactly at the cap is accepted");

        // One step over - still valid b64, still complete under the
        // Rocket limit (cap + 8 KiB slack): this route's own check.
        let (status, json) = put(&client, Some(&token), 1, &"Q".repeat(100)).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "file-too-large");
    }

    #[tokio::test]
    async fn quota_counts_the_manifest_like_any_object() {
        // The exact stored-document byte layout (serde_json writes keys
        // sorted; sizes are what matters here, not order): {"envelope":
        // {"ct", "iv"}, "version": 1}.
        let iv = b64_encode(&[3u8; 12]);

        let blob = format!(r#"{{"iv":"{iv}","ct":"{}"}}"#, "Q".repeat(96));
        let blob_len = blob.len();

        let doc = format!(
            r#"{{"envelope":{{"ct":"{}","iv":"{iv}"}},"version":1}}"#,
            "Q".repeat(96)
        );
        let doc_len = doc.len();

        // Quota = one blob envelope + one manifest document, exactly.
        let (client, token) =
            test_client("quota", DEFAULT_MAX_FILE_BYTES, blob_len + doc_len).await;

        // Fill the quota exactly: one blob revision plus the bootstrap
        // commit.
        let uri = format!(
            "/api/files/{}/{}",
            "a".repeat(64),
            hex_encode(&Sha256::digest(blob.as_bytes()))
        );

        let mut request = client.put(&uri).body(blob);
        request = request.header(rocket::http::Header::new(
            "Authorization",
            format!("Bearer {token}"),
        ));
        assert_eq!(request.dispatch().await.status().code, 204);

        let (status, _) = put(&client, Some(&token), 0, &"Q".repeat(96)).await;
        assert_eq!(
            status, 200,
            "blob + bootstrap document exactly fill the quota"
        );

        // The next commit does not fit: the document grows by one ct
        // block and the fleet is at the quota.
        let (status, json) = put(&client, Some(&token), 1, &"Q".repeat(100)).await;
        assert_eq!(status, 413);
        assert_eq!(json["error"], "quota-exceeded");

        // Freed space is reusable: without the blob the commit fits.
        let mut request = client.delete(&uri);
        request = request.header(rocket::http::Header::new(
            "Authorization",
            format!("Bearer {token}"),
        ));
        assert_eq!(request.dispatch().await.status().code, 204);

        let (status, _) = put(&client, Some(&token), 1, &"Q".repeat(100)).await;
        assert_eq!(status, 200, "space freed under the quota");
    }

    #[tokio::test]
    async fn manifest_routes_require_a_bearer() {
        let (client, token) =
            test_client("bearer", DEFAULT_MAX_FILE_BYTES, DEFAULT_QUOTA_BYTES).await;

        for bearer in [None, Some("definitely-unknown")] {
            let (status, json) = get(&client, bearer).await;
            assert_eq!(status, 401);
            assert_eq!(json["error"], "unauthorized");

            let (status, json) = put(&client, bearer, 0, "QQ==").await;
            assert_eq!(status, 401);
            assert_eq!(json["error"], "unauthorized");
        }

        // The P1 invariant, manifest leg: a bearer-less PUT is refused
        // before its body is ever buffered - an invalid-UTF-8 body gets
        // the 401 catcher's answer, not a data-guard 400.
        let mut poisoned = br#"{"base_version":0"#.to_vec();
        poisoned.push(0xff);

        let request = client.put("/api/manifest").body(poisoned.clone());
        let response = request.dispatch().await;
        assert_eq!(response.status().code, 401);

        // Positive control: with the token the same bytes reach the data
        // guard and fail exactly there.
        let mut request = client.put("/api/manifest").body(poisoned);
        request = request.header(rocket::http::Header::new(
            "Authorization",
            format!("Bearer {token}"),
        ));

        let response = request.dispatch().await;
        assert_eq!(
            response.status().code,
            400,
            "the data guard runs, post-auth"
        );

        // Sanity: the token itself commits.
        let (status, _) = put(&client, Some(&token), 0, "QQ==").await;
        assert_eq!(status, 200);
    }

    /// Uniform bearer PUT for the cross-API race: any URI, one response
    /// shape.
    async fn put_any(client: &Client, uri: &str, bearer: &str, body: &str) -> (u16, Value) {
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

    /// P2 regression, cross-API form: blob writes and the manifest
    /// commit share one budget but used to race their checks. One
    /// manifest bootstrap and eight blob uploads, each of which alone
    /// fits, race against a quota that fits one manifest document plus
    /// one blob (or two blobs) exactly: under the fleet epoch exactly
    /// two of the nine land - whichever they are - and the stored fleet
    /// matches the winners' bytes precisely.
    #[tokio::test]
    async fn blobs_and_manifest_share_one_quota_epoch() {
        let blob_unit = format!(
            r#"{{"iv":"{}","ct":"{}"}}"#,
            b64_encode(&[3u8; 12]),
            "Q".repeat(100),
        );

        // The stored document's byte size (serde_json writes keys sorted;
        // the M4 quota test pinned the exact layout).
        let doc = format!(
            r#"{{"envelope":{{"ct":"{}","iv":"{}"}},"version":1}}"#,
            "Q".repeat(96),
            b64_encode(&[3u8; 12]),
        );

        let quota = blob_unit.len() + doc.len();
        let (client, token) = test_client("cross-race", DEFAULT_MAX_FILE_BYTES, quota).await;

        let manifest_body = body(0, &"Q".repeat(96));
        let uris: Vec<String> = ["1", "2", "3", "4", "5", "6", "7", "8"]
            .iter()
            .map(|id| {
                format!(
                    "/api/files/{}/{}",
                    id.repeat(64),
                    hex_encode(&Sha256::digest(blob_unit.as_bytes()))
                )
            })
            .collect();

        let mut requests: Vec<_> = vec![put_any(&client, "/api/manifest", &token, &manifest_body)];

        for file in &uris {
            requests.push(put_any(&client, file, &token, &blob_unit));
        }

        let results = futures::future::join_all(requests).await;

        let accepted = results
            .iter()
            .filter(|(status, _)| *status == 200 || *status == 204)
            .count();

        let refused = results.iter().filter(|(status, _)| *status == 413).count();

        assert_eq!(accepted, 2, "the budget admits exactly two of the nine");
        assert_eq!(refused, 7);

        for (status, json) in &results {
            if *status == 413 {
                assert_eq!(json["error"], "quota-exceeded");
            }
        }

        // Exact winners' arithmetic: document + one blob fills the quota
        // to the byte; two blobs leave a partial fleet. Never a unit over.
        let state = client.rocket().state::<AppState>().unwrap();

        let fleet = state.store.fleet_bytes().await.unwrap();

        assert!(
            fleet == quota as u64 || fleet == 2 * blob_unit.len() as u64,
            "the fleet is one of the two admissible outcomes, was {fleet}"
        );
    }
}
