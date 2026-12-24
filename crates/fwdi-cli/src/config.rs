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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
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

pub fn load_config() -> StoredConfig {
    let path = config_path();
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

/// Write a file with owner-only (`0600`) permissions on Unix.
pub fn write_private_file(path: &Path, content: &[u8]) -> Result<(), ClientError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| ClientError::Config(format!("Failed creating directory: {e}")))?;
    }
    std::fs::write(path, content)
        .map_err(|e| ClientError::Config(format!("Failed writing {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            ClientError::Config(format!(
                "Failed setting 0600 permissions on {}: {e}",
                path.display()
            ))
        })?;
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

/// Parse an inline JSON object/array string OR read a JSON file from disk.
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
    let text = std::fs::read_to_string(trimmed)
        .map_err(|e| ClientError::Config(format!("Failed reading JSON file {trimmed:?}: {e}")))?;
    serde_json::from_str(&text)
        .map_err(|e| ClientError::Config(format!("Invalid JSON in file {trimmed:?}: {e}")))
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
