use fwdi_client::{ClientError, mask_secret};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StoredConfig {
    #[serde(default = "default_profile")]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileEntry>,
}

pub fn default_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ProfileEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "grid_base_url"
    )]
    pub grid_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// Organization home data residency region (e.g. `europe-west4` or `us-central1`) for automatic
    /// regional endpoint routing (`eu.api.fwdi.ai` / `us.api.fwdi.ai`; `ENG-11160`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_region: Option<String>,
    /// Optional explicit endpoint preset persisted via `--endpoint-region`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl ProfileEntry {
    pub fn auth_method_label(&self) -> &'static str {
        if self.client_id.is_some() && self.client_secret.is_some() {
            "client_credentials"
        } else if self.client_id.is_some() && self.oidc_provider.is_some() {
            "federated_oidc"
        } else if self.access_token.is_some() {
            "oauth_pkce_browser"
        } else if self.api_key.is_some() {
            "api_key"
        } else {
            "none"
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(custom) = std::env::var("FWDI_CONFIG_PATH")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config/fwdi/config.json")
}

pub fn legacy_python_config_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".forward/config.json")
}

pub fn load_config() -> StoredConfig {
    let path = config_path();
    if path.is_file() {
        return load_config_from(&path);
    }
    let has_custom = std::env::var("FWDI_CONFIG_PATH")
        .ok()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_custom {
        let legacy = legacy_python_config_path();
        if legacy.is_file() {
            return load_config_from(&legacy);
        }
    }
    load_config_from(&path)
}

pub fn load_config_from(path: &Path) -> StoredConfig {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| StoredConfig {
            active_profile: default_profile(),
            profiles: BTreeMap::new(),
        })
}

pub fn save_config(cfg: &StoredConfig) -> Result<PathBuf, ClientError> {
    let path = config_path();
    save_config_to(&path, cfg)?;
    Ok(path)
}

pub fn save_config_to(path: &Path, cfg: &StoredConfig) -> Result<(), ClientError> {
    let json = serde_json::to_string_pretty(cfg)?;
    write_private_file(path, json.as_bytes())
}

/// Atomically write a file with owner-only (`0600`) permissions on Unix, eliminating TOCTOU permission windows.
pub fn write_private_file(path: &Path, content: &[u8]) -> Result<(), ClientError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| ClientError::Config(format!("Failed creating directory: {e}")))?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fwdi.tmp");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(
            ".{file_name}.{}.{nanos}.{seq}.tmp",
            std::process::id()
        ));

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                ClientError::Config(format!(
                    "Failed creating private temp file {}: {e}",
                    tmp_path.display()
                ))
            })?;
        if let Err(e) = file
            .write_all(content)
            .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
            .and_then(|()| file.sync_all())
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ClientError::Config(format!(
                "Failed writing {}: {e}",
                path.display()
            )));
        }
        drop(file);
        std::fs::rename(&tmp_path, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            ClientError::Config(format!("Failed committing {}: {e}", path.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)
            .map_err(|e| ClientError::Config(format!("Failed writing {}: {e}", path.display())))?;
    }
    Ok(())
}

/// Compute lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Parse an inline JSON object/array string OR read a JSON file from disk (`path` or `@path`).
pub fn load_json_arg(raw_or_path: &str) -> Result<serde_json::Value, ClientError> {
    let trimmed = raw_or_path.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(
            "JSON argument cannot be empty".to_string(),
        ));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| ClientError::Config(format!("Invalid inline JSON: {e}")));
    }
    let path = trimmed.strip_prefix('@').unwrap_or(trimmed).trim();
    if path.is_empty() {
        return Err(ClientError::Config(
            "JSON file path cannot be empty".to_string(),
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| ClientError::Config(format!("Failed reading JSON file {path:?}: {e}")))?;
    serde_json::from_str(&text)
        .map_err(|e| ClientError::Config(format!("Invalid JSON in file {path:?}: {e}")))
}

/// Parse `key=value` CLI label arguments.
pub fn parse_labels(raw: &[String]) -> Result<BTreeMap<String, String>, ClientError> {
    let mut map = BTreeMap::new();
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| ClientError::Config(format!("Label must be key=value, got {item:?}")))?;
        map.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(map)
}

/// Recursively mask secret fields in JSON payloads before printing to stdout.
pub fn mask_json_secrets(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lc = k.to_ascii_lowercase();
                let is_secret_key = matches!(
                    lc.as_str(),
                    "secret"
                        | "apikey"
                        | "api_key"
                        | "clientsecret"
                        | "client_secret"
                        | "accesstoken"
                        | "access_token"
                        | "refreshtoken"
                        | "refresh_token"
                );
                if is_secret_key && let Some(s) = v.as_str() {
                    out.insert(k.clone(), serde_json::Value::String(mask_secret(s)));
                } else {
                    out.insert(k.clone(), mask_json_secrets(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(mask_json_secrets).collect())
        }
        other => other.clone(),
    }
}

/// Extract a one-time secret string from a key or service-account creation response, if present.
pub fn extract_one_time_secret(val: &serde_json::Value) -> Option<String> {
    let nested_key = val.get("key").and_then(serde_json::Value::as_object);
    let nested_cred = val.get("credential").and_then(serde_json::Value::as_object);
    val.get("secret")
        .or_else(|| val.get("apiKey"))
        .or_else(|| val.get("client_secret"))
        .or_else(|| val.get("clientSecret"))
        .or_else(|| nested_key.and_then(|o| o.get("secret")))
        .or_else(|| nested_cred.and_then(|o| o.get("client_secret").or_else(|| o.get("secret"))))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}
