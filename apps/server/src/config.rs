use std::net::IpAddr;
use std::path::PathBuf;

use rocket::figment::Figment;

const DEFAULT_HOST: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const DEFAULT_PORT: u16 = 8420;

/// Storage backend selection (plan §7): `local` data dir or any
/// S3-compatible endpoint, behind the same object keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageConfig {
    Local { data_dir: PathBuf },
    S3 {
        endpoint: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        region: Option<String>,
    },
}

impl StorageConfig {
    /// Read from environment. Invalid values abort startup with a clear
    /// message rather than binding/configuring somewhere unintended.
    pub fn from_env() -> StorageConfig {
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

    pub fn kind_label(&self) -> &'static str {
        match self {
            StorageConfig::Local { .. } => "local",
            StorageConfig::S3 { .. } => "s3",
        }
    }
}

/// Build the launch figment from environment (plan §7).
pub fn launch_figment() -> Figment {
    let host: IpAddr = match std::env::var("HOST") {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|e| panic!("invalid HOST '{raw}': {e}")),
        Err(_) => DEFAULT_HOST,
    };
    let port: u16 = match std::env::var("PORT") {
        Ok(raw) => raw
            .parse()
            .unwrap_or_else(|e| panic!("invalid PORT '{raw}': {e}")),
        Err(_) => DEFAULT_PORT,
    };

    rocket::Config::figment()
        .merge(("address", host))
        .merge(("port", port))
}

fn env_or(key: &str, default: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => default.to_string(),
    }
}

fn require_env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is required when STORAGE_BACKEND=s3"))
}
