use std::net::IpAddr;
use std::path::PathBuf;

use rocket::figment::Figment;

const DEFAULT_HOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const DEFAULT_PORT: u16 = 8420;
const DEFAULT_SESSION_TTL_DAYS: u64 = 30;
/// Allow in-flight requests and their S3 writes to finish during a
/// scale-down or replacement. The platform must still honor its own timeout.
pub const SHUTDOWN_GRACE_SECS: u32 = 30;
pub const SHUTDOWN_MERCY_SECS: u32 = 5;

/// Raw-body cap on every authenticated-body PUT (the uniform rule of
/// plan §3: register/finish, manifest, files). One env var for all of
/// them; the per-file cap from root §10/§12.
pub const DEFAULT_MAX_FILE_BYTES: usize = 25 * 1024 * 1024;

/// Fleet quota: total of `blobs/` + manifest bytes an accepted write
/// must not push over (plan §6).
pub const DEFAULT_QUOTA_BYTES: usize = 1024 * 1024 * 1024;

/// Slack above `MAX_FILE_BYTES` handed to Rocket's data limits: in-cap
/// bodies are never truncated by the guard, and the route owns the
/// precise check with its machine-readable error code (plan §7).
pub const BODY_LIMIT_SLACK: usize = 8 * 1024;

/// Storage backend selection: `local` data dir or any
/// S3-compatible endpoint, behind the same object keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageConfig {
    Local {
        data_dir: PathBuf,
    },
    S3 {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        region: Option<String>,
    },
}

impl StorageConfig {
    pub fn kind_label(&self) -> &'static str {
        match self {
            StorageConfig::Local { .. } => "local",
            StorageConfig::S3 { .. } => "s3",
        }
    }
}

/// The whole server configuration, read once at boot. Invalid
/// values abort startup with a clear message; running on guesses is not a
/// supported mode.
#[derive(Debug, Clone)]
pub struct Config {
    pub host: IpAddr,
    pub port: u16,
    pub storage: StorageConfig,
    /// The one allowed username: serves as the OPAQUE
    /// credential identifier at registration and the client identity bound
    /// into every login.
    pub username: String,
    /// Server identity bound into the handshake; changing it forces
    /// re-registration.
    pub server_id: String,
    /// Optional OPAQUE server setup override (base64) for managed setups.
    pub server_setup_b64: Option<String>,
    pub session_ttl_days: u64,
    /// Bootstrap secret required on both registration routes
    /// (X-Registration-Token header, constant-time compared). Registration
    /// is first-come-first-served without it; fail closed at boot.
    pub registration_token: String,
    /// Login handshake (KE2 issued, KE3 pending) lifetime: 60 seconds by
    /// default; a Config field so tests can shrink it.
    pub handle_ttl: std::time::Duration,
    /// Raw request-body cap on the authenticated body-PUT routes
    /// (register/finish, manifest, files), plus the Rocket data limit
    /// derived from it.
    pub max_file_bytes: usize,
    /// Fleet quota: total of `blobs/` + manifest bytes (plan §6).
    pub quota_bytes: usize,
}

impl Config {
    pub fn from_env() -> Config {
        let host = match std::env::var("HOST") {
            Ok(raw) => raw
                .parse()
                .unwrap_or_else(|e| panic!("invalid HOST '{raw}': {e}")),
            Err(_) => DEFAULT_HOST,
        };

        let port = match std::env::var("PORT") {
            Ok(raw) => raw
                .parse()
                .unwrap_or_else(|e| panic!("invalid PORT '{raw}': {e}")),
            Err(_) => DEFAULT_PORT,
        };

        let username = std::env::var("SYNC_USERNAME")
            .unwrap_or_else(|_| panic!("SYNC_USERNAME is required: the single allowed username"));

        let registration_token = std::env::var("SYNC_REGISTRATION_TOKEN").unwrap_or_else(|_| {
            panic!(
                "SYNC_REGISTRATION_TOKEN is required: registration would otherwise be first-come-first-served"
            )
        });

        let server_id = env_or("SYNC_SERVER_ID", &format!("http://{host}:{port}"));

        let session_ttl_days = env_parse_or(
            "SESSION_TTL_DAYS",
            DEFAULT_SESSION_TTL_DAYS,
            "SESSION_TTL_DAYS",
        );
        let _ = session_ttl_duration(session_ttl_days); // validate before serving

        let max_file_bytes =
            env_parse_or("MAX_FILE_BYTES", DEFAULT_MAX_FILE_BYTES, "MAX_FILE_BYTES");

        let quota_bytes = env_parse_or("QUOTA_BYTES", DEFAULT_QUOTA_BYTES, "QUOTA_BYTES");

        Config {
            host,
            port,
            storage: storage_from_env(),
            username,
            server_id,
            server_setup_b64: std::env::var("SYNC_OPAQUE_SERVER_SETUP")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            session_ttl_days,
            registration_token,
            handle_ttl: std::time::Duration::from_secs(60),
            max_file_bytes,
            quota_bytes,
        }
    }

    pub fn session_ttl(&self) -> std::time::Duration {
        session_ttl_duration(self.session_ttl_days)
    }
}

fn session_ttl_duration(days: u64) -> std::time::Duration {
    assert!(days > 0, "SESSION_TTL_DAYS must be greater than zero");
    let seconds = days
        .checked_mul(24 * 60 * 60)
        .unwrap_or_else(|| panic!("invalid SESSION_TTL_DAYS '{days}': seconds overflow"));
    let ttl = std::time::Duration::from_secs(seconds);
    assert!(
        std::time::Instant::now().checked_add(ttl).is_some(),
        "invalid SESSION_TTL_DAYS '{days}': expiry is out of range"
    );
    ttl
}

/// Build the launch figment for Rocket (host/port from `Config`; the
/// data limit for the capped body guards from `MAX_FILE_BYTES`).
pub fn launch_figment(cfg: &Config) -> Figment {
    let limit = cfg.max_file_bytes.saturating_add(BODY_LIMIT_SLACK) as u64;

    rocket::Config::figment()
        .merge(("address", cfg.host))
        .merge(("port", cfg.port))
        .merge(("shutdown.grace", SHUTDOWN_GRACE_SECS))
        .merge(("shutdown.mercy", SHUTDOWN_MERCY_SECS))
        .merge((
            rocket::Config::LIMITS,
            rocket::data::Limits::new().limit("string", rocket::data::ByteUnit::Byte(limit)),
        ))
}

fn storage_from_env() -> StorageConfig {
    match env_or("STORAGE_BACKEND", "local").as_str() {
        "local" => StorageConfig::Local {
            data_dir: PathBuf::from(env_or("DATA_DIR", "./data")),
        },
        "s3" => StorageConfig::S3 {
            endpoint: require_env("S3_ENDPOINT"),
            bucket: require_env("S3_BUCKET"),
            access_key_id: require_env("S3_ACCESS_KEY_ID"),
            secret_access_key: require_env("S3_SECRET_ACCESS_KEY"),
            region: std::env::var("S3_REGION").ok(),
        },
        other => panic!("invalid STORAGE_BACKEND '{other}' (expected 'local' or 's3')"),
    }
}

fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => default.to_string(),
    }
}

fn env_parse_or<T: std::str::FromStr>(key: &str, default: T, label: &str) -> T {
    match std::env::var(key) {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|_| panic!("invalid {label} '{raw}'")),
        Err(_) => default,
    }
}

fn require_env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is required when STORAGE_BACKEND=s3"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_grace_and_mercy_are_explicit() {
        let cfg = Config {
            host: "127.0.0.1".parse().expect("host"),
            port: 8420,
            storage: StorageConfig::Local {
                data_dir: PathBuf::from("/tmp/selective-sync-config-test"),
            },
            username: "test".to_string(),
            server_id: "http://127.0.0.1:8420".to_string(),
            server_setup_b64: None,
            session_ttl_days: DEFAULT_SESSION_TTL_DAYS,
            registration_token: "test".to_string(),
            handle_ttl: std::time::Duration::from_secs(60),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            quota_bytes: DEFAULT_QUOTA_BYTES,
        };

        let figment = launch_figment(&cfg);
        let rocket_config: rocket::Config = figment.extract().expect("rocket config");
        assert_eq!(rocket_config.shutdown.grace, SHUTDOWN_GRACE_SECS);
        assert_eq!(rocket_config.shutdown.mercy, SHUTDOWN_MERCY_SECS);
    }

    #[test]
    fn session_ttl_conversion_is_checked() {
        assert_eq!(
            session_ttl_duration(DEFAULT_SESSION_TTL_DAYS),
            std::time::Duration::from_secs(30 * 24 * 60 * 60)
        );
    }

    #[test]
    #[should_panic(expected = "SESSION_TTL_DAYS must be greater than zero")]
    fn zero_session_ttl_is_rejected() {
        let _ = session_ttl_duration(0);
    }

    #[test]
    #[should_panic(expected = "SESSION_TTL_DAYS")]
    fn overflowing_session_ttl_is_rejected() {
        let _ = session_ttl_duration(u64::MAX);
    }
}
