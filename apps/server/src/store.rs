use std::path::PathBuf;

use bytes::Bytes;
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::local::LocalFileSystem;
use object_store::path::Path;
use object_store::{
    Error, GetResult, ObjectMeta, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload,
    PutResult, UpdateVersion,
};

use crate::config::StorageConfig;

/// The only keys this server owns. Consumed by the contract
/// routes as they land.
#[allow(dead_code)]
pub const KEY_SERVER_SETUP: &str = "server_setup.bin";
#[allow(dead_code)]
pub const KEY_CREDENTIAL: &str = "credential.bin";
#[allow(dead_code)]
pub const KEY_SESSIONS: &str = "sessions.json";
pub const KEY_LOGIN_LIMITER: &str = "login-limiter.json";
pub const KEY_MANIFEST: &str = "manifest.json";

/// Object key of one immutable blob revision: `blobs/<fileId>/<rev>`.
/// The upstream lexical id/rev validation makes this the only place
/// object keys are built — and therefore the path-traversal defense.
pub fn revision_key(id: &str, rev: &str) -> String {
    format!("blobs/{id}/{rev}")
}

/// Prefix of every stored revision of one file id — the object set the
/// administrative wildcard delete removes.
pub fn id_prefix(id: &str) -> String {
    format!("blobs/{id}")
}

/// Hex-encoding makes every object key a flat, traversal-safe lock filename.
fn cas_lock_name(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(key.len() * 2);
    for byte in key.bytes() {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Env-selected backend. Exactly two, forever.
enum Backend {
    Local(LocalFileSystem),
    S3(AmazonS3),
}

/// An OS-backed interprocess lock. The file remains in place, but the lock
/// itself is released by the OS on drop or process crash, so it cannot go
/// stale. Blocking acquisition runs on Tokio's blocking thread pool.
struct LocalCasLock {
    file: std::fs::File,
}

impl LocalCasLock {
    async fn acquire(path: PathBuf) -> Result<Self, Error> {
        let acquired = tokio::task::spawn_blocking(move || {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)?;
            file.lock()?;
            Ok::<Self, std::io::Error>(Self { file })
        })
        .await;

        match acquired {
            Ok(Ok(lock)) => Ok(lock),
            Ok(Err(error)) => Err(Error::Generic {
                store: "local",
                source: Box::new(error),
            }),
            Err(error) => Err(Error::Generic {
                store: "local",
                source: Box::new(error),
            }),
        }
    }
}

impl Drop for LocalCasLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub struct Store {
    backend: Backend,
    /// Local CAS uses this per-process mutex plus an OS file lock per key;
    /// S3 uses native If-Match conditionals instead.
    update_lock: tokio::sync::Mutex<()>,
    local_lock_dir: Option<PathBuf>,
    // One epoch per fleet mutation (`blobs/*` put/delete, manifest
    // create/update): the routes acquire it across their whole
    // size-read -> quota-check -> write sequence, so concurrent accepted
    // writes - blob against blob, blob against manifest - each see the
    // previous ones' bytes and the `QUOTA_BYTES` budget cannot be
    // overdrawn by a check-then-act race. This quota epoch remains
    // per-process: session/limiter CAS has native S3 or interprocess local
    // protection, but a second writer can still race the fleet-size check.
    // The deployment therefore keeps max_scale=1.
    fleet_lock: tokio::sync::Mutex<()>,
}

// Most helpers are consumed by the files and manifest routes;
// until then the dead-code analysis must look the other way.
#[allow(dead_code)]
impl Store {
    pub fn init(cfg: &StorageConfig) -> Result<Store, Error> {
        match cfg {
            StorageConfig::Local { data_dir } => {
                std::fs::create_dir_all(data_dir).map_err(|e| Error::Generic {
                    store: "local",
                    source: Box::new(e),
                })?;
                let local_lock_dir = data_dir.join(".cas-locks");
                std::fs::create_dir_all(&local_lock_dir).map_err(|e| Error::Generic {
                    store: "local",
                    source: Box::new(e),
                })?;
                Ok(Store {
                    backend: Backend::Local(LocalFileSystem::new_with_prefix(data_dir)?),
                    update_lock: tokio::sync::Mutex::default(),
                    local_lock_dir: Some(local_lock_dir),
                    fleet_lock: tokio::sync::Mutex::default(),
                })
            }
            StorageConfig::S3 {
                endpoint,
                bucket,
                access_key_id,
                secret_access_key,
                region,
            } => {
                let mut builder = AmazonS3Builder::new()
                    .with_bucket_name(bucket)
                    .with_endpoint(endpoint)
                    .with_access_key_id(access_key_id)
                    .with_secret_access_key(secret_access_key);
                if let Some(region) = region {
                    builder = builder.with_region(region);
                }
                Ok(Store {
                    backend: Backend::S3(builder.build()?),
                    update_lock: tokio::sync::Mutex::default(),
                    local_lock_dir: None,
                    fleet_lock: tokio::sync::Mutex::default(),
                })
            }
        }
    }

    fn dispatch_ref(&self) -> &dyn std::fmt::Display {
        match &self.backend {
            Backend::Local(s) => s,
            Backend::S3(s) => s,
        }
    }

    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> Result<PutResult, Error> {
        match &self.backend {
            Backend::Local(s) => s.put_opts(location, payload, opts).await,
            Backend::S3(s) => s.put_opts(location, payload, opts).await,
        }
    }

    async fn get_result(&self, location: &Path) -> Result<GetResult, Error> {
        match &self.backend {
            Backend::Local(s) => s.get(location).await,
            Backend::S3(s) => s.get(location).await,
        }
    }

    async fn head(&self, location: &Path) -> Result<ObjectMeta, Error> {
        match &self.backend {
            Backend::Local(s) => s.head(location).await,
            Backend::S3(s) => s.head(location).await,
        }
    }

    /// List every object under a prefix, transparently across backend
    /// pagination (the stream continues pulling pages), with sizes for
    /// the quota sum.
    async fn list_metas(&self, prefix: Option<&Path>) -> Result<Vec<ObjectMeta>, Error> {
        use futures::TryStreamExt;

        match &self.backend {
            Backend::Local(s) => s.list(prefix).try_collect().await,
            Backend::S3(s) => s.list(prefix).try_collect().await,
        }
    }

    async fn delete_object(&self, location: &Path) -> Result<(), Error> {
        match &self.backend {
            Backend::Local(s) => s.delete(location).await,
            Backend::S3(s) => s.delete(location).await,
        }
    }

    fn path(key: &str) -> Path {
        Path::from(key)
    }

    /// The fleet mutation epoch: hold across the complete
    /// size-read -> quota-validation -> write (or delete) sequence of any
    /// change to quota-accounted objects (`blobs/*`, `manifest.json`).
    /// Every such route holds it, so accepted mutations are totally
    /// ordered and each checks the quota against the fleet as left by its
    /// predecessors.
    pub async fn fleet_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.fleet_lock.lock().await
    }

    /// Read an object's bytes.
    pub async fn get(&self, key: &str) -> Result<Bytes, Error> {
        self.get_result(&Self::path(key)).await?.bytes().await
    }

    /// Read bytes plus metadata (incl. the `ETag` used for compare-and-swap).
    pub async fn get_with_meta(&self, key: &str) -> Result<(Bytes, ObjectMeta), Error> {
        let result = self.get_result(&Self::path(key)).await?;
        let meta = result.meta.clone();
        let bytes = result.bytes().await?;
        Ok((bytes, meta))
    }

    /// Stat an object.
    pub async fn meta(&self, key: &str) -> Result<ObjectMeta, Error> {
        self.head(&Self::path(key)).await
    }

    /// List every object under a prefix (recursive string-prefix
    /// matching, transparent over backend pagination), with sizes and
    /// modification times — quota sums and reconciliation bookkeeping.
    pub async fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>, Error> {
        self.list_metas(Some(&Self::path(prefix))).await
    }

    /// True iff the object currently exists.
    pub async fn exists(&self, key: &str) -> Result<bool, Error> {
        match self.head(&Self::path(key)).await {
            Ok(_) => Ok(true),
            Err(Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Overwrite (idempotent) put.
    pub async fn put(&self, key: &str, payload: impl Into<PutPayload>) -> Result<(), Error> {
        self.put_opts(&Self::path(key), payload.into(), PutOptions::default())
            .await
            .map(|_| ())
    }

    /// Create-only put: fails if the object exists (If-None-Match: * on S3).
    pub async fn put_create(&self, key: &str, payload: impl Into<PutPayload>) -> Result<(), Error> {
        let opts = PutOptions::from(PutMode::Create);
        self.put_opts(&Self::path(key), payload.into(), opts)
            .await
            .map(|_| ())
    }

    /// Compare-and-swap put: succeeds only if the stored object still matches
    /// `current`. `S3`: native `If-Match` conditional put. Local: process and
    /// interprocess lock-guarded head-compare-overwrite (`LocalFileSystem`
    /// ships no conditional update).
    pub async fn put_update(
        &self,
        key: &str,
        current: &ObjectMeta,
        payload: impl Into<PutPayload>,
    ) -> Result<(), Error> {
        let location = Self::path(key);
        match &self.backend {
            Backend::S3(s) => {
                let mode = PutMode::Update(UpdateVersion {
                    e_tag: current.e_tag.clone(),
                    version: current.version.clone(),
                });
                s.put_opts(&location, payload.into(), PutOptions::from(mode))
                    .await
                    .map(|_| ())
            }
            Backend::Local(_) => {
                let _guard = self.update_lock.lock().await;
                let Some(lock_dir) = self.local_lock_dir.as_ref() else {
                    return Err(Error::Generic {
                        store: "local",
                        source: Box::new(std::io::Error::other(
                            "local CAS lock directory is missing",
                        )),
                    });
                };
                let _interprocess =
                    LocalCasLock::acquire(lock_dir.join(cas_lock_name(key))).await?;
                let now = self.head(&location).await?;
                if now.e_tag != current.e_tag || now.version != current.version {
                    return Err(Error::Precondition {
                        path: key.to_string(),
                        source: format!(
                            "object changed since read (have etag {:?}, expected {:?})",
                            now.e_tag, current.e_tag
                        )
                        .into(),
                    });
                }
                self.put(key, payload).await
            }
        }
    }

    /// Boot self-test: the registration lock and the setup lock rely on
    /// `put_create` failing on the second create. Verify the backend
    /// actually honors conditional creates before serving anything - S3
    /// implementations that ignore the headers would silently turn the
    /// create-lock into an overwrite.
    pub async fn verify_conditional_create(&self) -> Result<(), Error> {
        const PROBE: &str = ".boot-create-probe";

        match self.put_create(PROBE, b"first".as_slice()).await {
            Ok(()) | Err(Error::AlreadyExists { .. }) => {}
            Err(e) => return Err(e),
        }
        match self.put_create(PROBE, b"second".as_slice()).await {
            Err(Error::AlreadyExists { .. }) => {}
            Ok(()) => {
                let _ = self.delete(PROBE).await;
                return Err(Error::Generic {
                    store: self.label(),
                    source: "backend accepted a second conditional create; \
                             PutMode::Create is not honored, so the registration/idempotency locks would not be atomic"
                        .into(),
                });
            }
            Err(e) => return Err(e),
        }
        // Cleanup: the delete is best-effort; a dangling probe object makes
        // the next boot's first create fail AlreadyExists, which this test
        // tolerates above.
        match self.delete(PROBE).await {
            Ok(()) | Err(Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Delete an object. NOTE: storage-level delete is NOT idempotent:
    /// `LocalFileSystem` reports `NotFound` for a missing object (`S3` does
    /// not). Route-level idempotency (204 regardless) maps that here.
    pub async fn delete(&self, key: &str) -> Result<(), Error> {
        self.delete_object(&Self::path(key)).await
    }

    /// Human label of the active backend, e.g. for boot logs.
    pub fn label(&self) -> &'static str {
        match &self.backend {
            Backend::Local(_) => "local",
            Backend::S3(_) => "s3",
        }
    }

    /// Quota footprint (plan §6): the summed size of every object under
    /// `blobs/` plus the manifest object. O(listing) per accepted write —
    /// the accepted personal-scale trade-off of plan §11.5.
    pub async fn fleet_bytes(&self) -> Result<u64, Error> {
        let prefix = Path::from("blobs");
        let mut total = 0u64;

        for meta in self.list_metas(Some(&prefix)).await? {
            total += meta.size;
        }

        match self.head(&Self::path(KEY_MANIFEST)).await {
            Ok(meta) => total += meta.size,
            Err(Error::NotFound { .. }) => {}
            Err(e) => return Err(e),
        }

        Ok(total)
    }
}

impl std::fmt::Display for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.dispatch_ref().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store(label: &str) -> Store {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-store-{}-{}",
            std::process::id(),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = StorageConfig::Local { data_dir: dir };
        Store::init(&cfg).expect("store init")
    }

    #[tokio::test]
    async fn put_get_delete_roundtrip() {
        let store = test_store("roundtrip");
        let key = revision_key(&"a".repeat(64), &"c".repeat(64));

        assert!(!store.exists(&key).await.unwrap());

        store.put(&key, b"hello".as_slice()).await.unwrap();
        assert!(store.exists(&key).await.unwrap());
        assert_eq!(store.get(&key).await.unwrap(), Bytes::from_static(b"hello"));

        store.delete(&key).await.unwrap();
        assert!(!store.exists(&key).await.unwrap());
        assert!(matches!(store.get(&key).await, Err(Error::NotFound { .. })));
    }

    #[tokio::test]
    async fn fleet_bytes_sums_blobs_and_the_manifest() {
        let store = test_store("fleet");
        assert_eq!(store.fleet_bytes().await.unwrap(), 0, "empty server");

        store
            .put(
                &revision_key(&"a".repeat(64), &"c".repeat(64)),
                b"12345".as_slice(),
            )
            .await
            .unwrap();
        store
            .put(
                &revision_key(&"b".repeat(64), &"d".repeat(64)),
                b"1234567890".as_slice(),
            )
            .await
            .unwrap();
        assert_eq!(store.fleet_bytes().await.unwrap(), 15, "blobs only");

        store
            .put(KEY_MANIFEST, b"1234567890123456789".as_slice())
            .await
            .unwrap();
        assert_eq!(
            store.fleet_bytes().await.unwrap(),
            34,
            "the manifest object counts toward the quota"
        );
    }

    #[tokio::test]
    async fn create_mode_is_a_one_shot_lock() {
        let store = test_store("create-lock");

        store
            .put_create(KEY_CREDENTIAL, b"envelope".as_slice())
            .await
            .unwrap();

        // Second create must lose - the registration race is decided here.
        assert!(matches!(
            store.put_create(KEY_CREDENTIAL, b"second".as_slice()).await,
            Err(Error::AlreadyExists { .. })
        ));
        assert_eq!(
            store.get(KEY_CREDENTIAL).await.unwrap(),
            Bytes::from_static(b"envelope")
        );
    }

    #[tokio::test]
    async fn update_mode_rejects_stale_etag() {
        let store = test_store("cas");

        store.put(KEY_MANIFEST, b"v1".as_slice()).await.unwrap();
        let (_, meta_v1) = store.get_with_meta(KEY_MANIFEST).await.unwrap();

        // Fresh meta commits.
        store
            .put_update(KEY_MANIFEST, &meta_v1, b"v2 payload".as_slice())
            .await
            .unwrap();
        let (_, meta_v2) = store.get_with_meta(KEY_MANIFEST).await.unwrap();
        assert_ne!(meta_v1.e_tag, meta_v2.e_tag);

        // Racing on the stale meta must fail - this becomes the 409.
        assert!(matches!(
            store
                .put_update(KEY_MANIFEST, &meta_v1, b"v3 payload".as_slice())
                .await,
            Err(Error::Precondition { .. })
        ));
        assert_eq!(
            store.get(KEY_MANIFEST).await.unwrap(),
            Bytes::from_static(b"v2 payload")
        );
    }

    #[tokio::test]
    async fn independent_local_stores_cannot_both_cas_the_same_etag() {
        let dir = std::env::temp_dir().join(format!(
            "selective-sync-store-{}-independent-cas",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = StorageConfig::Local { data_dir: dir };
        let first = Store::init(&cfg).expect("first store");
        let second = Store::init(&cfg).expect("second store");
        first.put(KEY_MANIFEST, b"v1".as_slice()).await.unwrap();
        let (_, stale) = first.get_with_meta(KEY_MANIFEST).await.unwrap();

        let (a, b) = tokio::join!(
            first.put_update(KEY_MANIFEST, &stale, b"first".as_slice()),
            second.put_update(KEY_MANIFEST, &stale, b"second".as_slice())
        );
        let winner: &'static [u8] = match (a, b) {
            (Ok(()), Err(Error::Precondition { .. })) => b"first",
            (Err(Error::Precondition { .. }), Ok(())) => b"second",
            (a, b) => panic!("exactly one CAS must win, got {a:?} and {b:?}"),
        };
        assert_eq!(
            first.get(KEY_MANIFEST).await.unwrap(),
            Bytes::from_static(winner)
        );
    }
}
