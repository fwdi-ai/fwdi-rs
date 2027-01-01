use flate2::{Compression, GzBuilder};
use fwdi_client::{
    BootProfileSpec, BuildSecretSpec, ClientError, CompressionProfile, ExternalWeightModelSpec,
    PrewarmReadinessProbeSpec, PrewarmSpec, WeightPreloadMode,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const FAST_IMAGE_SCHEMA_VERSION_V1: &str = "fwdi-fast-image/v1";
pub const MIN_CHUNK_SIZE_BYTES: u64 = 4_096;
pub const MAX_CHUNK_SIZE_BYTES: u64 = 16_777_216;
pub const DEFAULT_CHUNK_SIZE_BYTES: u64 = 1_048_576;
pub const MAX_BUILD_SECRET_BYTES: u64 = 1_048_576;

/// Declarative `fwdi.image.toml` specification.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastImageTomlSpec {
    pub schema_version: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub build: TomlBuildSection,
    #[serde(default)]
    pub boot_profile: TomlBootProfileSection,
    #[serde(default)]
    pub weights: TomlWeightsSection,
    #[serde(default)]
    pub prewarm: TomlPrewarmSection,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlBuildSection {
    #[serde(default = "default_dockerfile")]
    pub dockerfile: String,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default)]
    pub compression_profile: CompressionProfile,
    #[serde(default = "default_chunk_size_bytes")]
    pub chunk_size_bytes: u64,
    #[serde(default)]
    pub base_cache_hint: Option<String>,
}

impl Default for TomlBuildSection {
    fn default() -> Self {
        Self {
            dockerfile: default_dockerfile(),
            platform: default_platform(),
            compression_profile: CompressionProfile::FastBoot,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            base_cache_hint: None,
        }
    }
}

fn default_dockerfile() -> String {
    "Dockerfile".to_string()
}

fn default_platform() -> String {
    "linux/amd64".to_string()
}

const fn default_chunk_size_bytes() -> u64 {
    DEFAULT_CHUNK_SIZE_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlBootProfileSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
    #[serde(default)]
    pub extra_prefetch_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlWeightsSection {
    #[serde(default)]
    pub models: Vec<TomlWeightModel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlWeightModel {
    pub id: String,
    pub source: String,
    pub mount_path: String,
    #[serde(default)]
    pub preload_mode: WeightPreloadMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlPrewarmSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub target_skus: Vec<String>,
    #[serde(default)]
    pub readiness_probe: Option<TomlReadinessProbe>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlReadinessProbe {
    pub http_get: String,
    pub port: u16,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
}

impl FastImageTomlSpec {
    /// Parse and strictly validate a `fwdi.image.toml` document.
    pub fn parse_str(raw: &str) -> Result<Self, ClientError> {
        let spec: Self = toml::from_str(raw)
            .map_err(|e| ClientError::Config(format!("Invalid fwdi.image.toml: {e}")))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Read, parse, and validate a `fwdi.image.toml` file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, ClientError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            ClientError::Config(format!("Failed reading config {}: {e}", path.display()))
        })?;
        Self::parse_str(&raw)
    }

    /// Validate all structural, chunk-alignment, weight-pinning, and probe invariants fail-closed.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.schema_version.trim() != FAST_IMAGE_SCHEMA_VERSION_V1 {
            return Err(ClientError::Config(format!(
                "Unsupported fwdi.image.toml schema_version {:?}; expected {:?}",
                self.schema_version, FAST_IMAGE_SCHEMA_VERSION_V1
            )));
        }

        if let Some(name) = &self.name {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ClientError::Config(format!(
                    "Invalid image name {name:?} in fwdi.image.toml"
                )));
            }
        }

        let df = self.build.dockerfile.trim();
        if df.is_empty() || df.contains('\0') {
            return Err(ClientError::Config(
                "[build].dockerfile must be a non-empty path".to_string(),
            ));
        }
        if Path::new(df)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(ClientError::Config(format!(
                "[build].dockerfile {df:?} must not contain '..' traversal segments"
            )));
        }

        if !matches!(self.build.platform.trim(), "linux/amd64" | "linux/arm64") {
            return Err(ClientError::Config(format!(
                "Unsupported [build].platform {:?}; expected 'linux/amd64' or 'linux/arm64'",
                self.build.platform
            )));
        }

        let cs = self.build.chunk_size_bytes;
        if !(MIN_CHUNK_SIZE_BYTES..=MAX_CHUNK_SIZE_BYTES).contains(&cs) || !cs.is_power_of_two() {
            return Err(ClientError::Config(format!(
                "Invalid [build].chunk_size_bytes {cs}: must be a power of two between {MIN_CHUNK_SIZE_BYTES} (4 KiB) and {MAX_CHUNK_SIZE_BYTES} (16 MiB)"
            )));
        }

        if let Some(hint) = &self.build.base_cache_hint
            && hint.trim().is_empty()
        {
            return Err(ClientError::Config(
                "[build].base_cache_hint cannot be blank when specified".to_string(),
            ));
        }

        if let Some(timeout) = self.boot_profile.timeout_seconds
            && !(1..=60).contains(&timeout)
        {
            return Err(ClientError::Config(format!(
                "Invalid [boot_profile].timeout_seconds {timeout}: expected 1..=60 seconds"
            )));
        }

        for prefetch in &self.boot_profile.extra_prefetch_paths {
            let trimmed = prefetch.trim();
            if trimmed.is_empty() || trimmed.contains('\0') || trimmed.split('/').any(|s| s == "..")
            {
                return Err(ClientError::Config(format!(
                    "Invalid [boot_profile].extra_prefetch_paths entry {prefetch:?}"
                )));
            }
        }

        let mut seen_weight_ids = BTreeSet::new();
        for model in &self.weights.models {
            let id = model.id.trim();
            if id.is_empty() || id.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(ClientError::Config(format!(
                    "Invalid [[weights.models]].id {:?}",
                    model.id
                )));
            }
            if !seen_weight_ids.insert(id.to_string()) {
                return Err(ClientError::Config(format!(
                    "Duplicate [[weights.models]].id {id:?} in fwdi.image.toml"
                )));
            }

            let src = model.source.trim();
            if src.is_empty()
                || !src.contains("://")
                || src.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ClientError::Config(format!(
                    "Invalid [[weights.models]].source {src:?} for model {id:?}: expected a URI with scheme (e.g. hf://... or fwdi-model://...)"
                )));
            }
            if model.preload_mode == WeightPreloadMode::GpuHbmParallel
                && !is_immutable_weight_source(src)
            {
                return Err(ClientError::Config(format!(
                    "Weight model {id:?} uses preload_mode = \"gpu_hbm_parallel\" with unpinned or mutable source {src:?}; pin to an immutable commit hash (@<40-char-sha>) or digest (@sha256:<64-hex>)"
                )));
            }

            let mp = model.mount_path.trim();
            if !mp.starts_with('/') || mp.contains('\0') || mp.split('/').any(|s| s == "..") {
                return Err(ClientError::Config(format!(
                    "Invalid [[weights.models]].mount_path {mp:?} for model {id:?}: must be an absolute path without '..'"
                )));
            }
            let normalized_mp = format!(
                "/{}",
                mp.split('/')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            if normalized_mp == "/dev/shm" || normalized_mp.starts_with("/dev/shm/") {
                return Err(ClientError::Config(format!(
                    "Invalid [[weights.models]].mount_path {mp:?} for model {id:?}: cannot target reserved '/dev/shm'"
                )));
            }
        }

        if self.prewarm.enabled {
            if self.prewarm.target_skus.is_empty() {
                return Err(ClientError::Config(
                    "[prewarm].target_skus must specify at least one SKU when [prewarm].enabled = true"
                        .to_string(),
                ));
            }
            for sku in &self.prewarm.target_skus {
                if sku.trim().is_empty() {
                    return Err(ClientError::Config(
                        "[prewarm].target_skus cannot contain empty SKU entries".to_string(),
                    ));
                }
            }
        }

        if let Some(probe) = &self.prewarm.readiness_probe {
            if !probe.http_get.starts_with('/') || probe.http_get.contains('\0') {
                return Err(ClientError::Config(format!(
                    "Invalid [prewarm.readiness_probe].http_get {:?}: must start with '/'",
                    probe.http_get
                )));
            }
            if probe.port == 0 {
                return Err(ClientError::Config(
                    "Invalid [prewarm.readiness_probe].port 0: expected 1..=65535".to_string(),
                ));
            }
            if let Some(t) = probe.timeout_seconds
                && !(1..=600).contains(&t)
            {
                return Err(ClientError::Config(format!(
                    "Invalid [prewarm.readiness_probe].timeout_seconds {t}: expected 1..=600 seconds"
                )));
            }
        }

        Ok(())
    }

    pub fn to_boot_profile_spec(&self) -> BootProfileSpec {
        BootProfileSpec {
            enabled: self.boot_profile.enabled,
            command: self.boot_profile.command.clone(),
            timeout_seconds: self.boot_profile.timeout_seconds,
            extra_prefetch_paths: self.boot_profile.extra_prefetch_paths.clone(),
        }
    }

    pub fn to_weight_specs(&self) -> Vec<ExternalWeightModelSpec> {
        self.weights
            .models
            .iter()
            .map(|m| ExternalWeightModelSpec {
                id: m.id.trim().to_string(),
                source: m.source.trim().to_string(),
                mount_path: m.mount_path.trim().to_string(),
                preload_mode: m.preload_mode,
            })
            .collect()
    }

    pub fn to_prewarm_spec(&self) -> Option<PrewarmSpec> {
        if !self.prewarm.enabled && self.prewarm.target_skus.is_empty() {
            return None;
        }
        Some(PrewarmSpec {
            enabled: self.prewarm.enabled,
            target_skus: self
                .prewarm
                .target_skus
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            readiness_probe: self.prewarm.readiness_probe.as_ref().map(|p| {
                PrewarmReadinessProbeSpec {
                    http_get: p.http_get.clone(),
                    port: p.port,
                    timeout_seconds: p.timeout_seconds,
                }
            }),
        })
    }
}

/// Returns `true` strictly when a weight URI is pinned to an immutable digest (`@sha256:<64-hex>`)
/// or immutable Git commit SHA (`@<40-hex>` or `@<64-hex>`). Rejects mutable branches/tags
/// (`@main`, `@latest`, `:latest`, unpinned URIs).
pub fn is_immutable_weight_source(source: &str) -> bool {
    let trimmed = source.trim();
    let Some((prefix, pin)) = trimmed.rsplit_once('@') else {
        return false;
    };
    if prefix.is_empty() || !prefix.contains("://") || pin.is_empty() {
        return false;
    }
    if let Some(hex) = pin.strip_prefix("sha256:") {
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    (pin.len() == 40 || pin.len() == 64) && pin.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse `-t name:tag` (or `-t name`, defaulting tag to `"latest"`).
pub fn parse_image_tag(raw: &str) -> Result<(String, String), ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ClientError::Config(format!(
            "Invalid --tag value {raw:?}: expected 'name:tag' or 'name'"
        )));
    }
    let last_slash = trimmed.rfind('/');
    let last_colon = trimmed.rfind(':');
    let (name, tag) = match (last_slash, last_colon) {
        (Some(s), Some(c)) if c > s => (&trimmed[..c], &trimmed[c + 1..]),
        (None, Some(c)) => (&trimmed[..c], &trimmed[c + 1..]),
        _ => (trimmed, "latest"),
    };
    if name.is_empty() || tag.is_empty() {
        return Err(ClientError::Config(format!(
            "Invalid --tag value {raw:?}: image name and tag must both be non-empty"
        )));
    }
    Ok((name.to_string(), tag.to_string()))
}

/// Parse repeatable `--build-arg KEY=VAL` arguments.
pub fn parse_build_args(raw: &[String]) -> Result<BTreeMap<String, String>, ClientError> {
    let mut map = BTreeMap::new();
    for item in raw {
        let Some((k, v)) = item.split_once('=') else {
            return Err(ClientError::Config(format!(
                "Invalid --build-arg {item:?}: expected KEY=VAL"
            )));
        };
        let key = k.trim();
        if !is_valid_ident(key) {
            return Err(ClientError::Config(format!(
                "Invalid build argument name {key:?}: expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*"
            )));
        }
        map.insert(key.to_string(), v.to_string());
    }
    Ok(map)
}

/// Parse repeatable and/or comma-separated SKU lists (`--prewarm gcp-l4-1g,aws-g6-2xl`).
pub fn parse_sku_list(raw: &[String]) -> Result<Vec<String>, ClientError> {
    let mut out = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err(ClientError::Config(
                    "--prewarm SKU entries cannot be empty".to_string(),
                ));
            }
            if !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    Ok(out)
}

fn is_valid_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_secret_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Parse a BuildKit-style `--secret id=...,src=...` (or `--secret id=...,env=...`) argument
/// without ever echoing raw secret values in error messages.
pub fn parse_build_secret(raw: &str) -> Result<BuildSecretSpec, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(
            "Invalid --secret specification: expected 'id=<name>,src=<path>' or 'id=<name>,env=<VAR>'"
                .to_string(),
        ));
    }

    let mut id: Option<String> = None;
    let mut src: Option<String> = None;
    let mut env_name: Option<String> = None;
    let mut kind: Option<String> = None;

    for part in trimmed.split(',') {
        let piece = part.trim();
        if piece.is_empty() {
            return Err(ClientError::Config(
                "Invalid --secret specification: empty field between commas; expected 'id=<name>,src=<path>' or 'id=<name>,env=<VAR>'"
                    .to_string(),
            ));
        }
        let Some((k, v)) = piece.split_once('=') else {
            return Err(ClientError::Config(
                "Invalid --secret specification: every field must be key=value; expected 'id=<name>,src=<path>' or 'id=<name>,env=<VAR>'"
                    .to_string(),
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            return Err(ClientError::Config(format!(
                "Invalid --secret specification: empty value for key '{key}'"
            )));
        }
        match key {
            "id" => {
                if id.is_some() {
                    return Err(ClientError::Config(
                        "Invalid --secret specification: duplicate 'id' field".to_string(),
                    ));
                }
                if !is_valid_secret_id(val) {
                    return Err(ClientError::Config(
                        "Invalid --secret 'id': expected 1..=128 characters matching [A-Za-z0-9_.-]"
                            .to_string(),
                    ));
                }
                id = Some(val.to_string());
            }
            "src" | "source" => {
                if src.is_some() {
                    return Err(ClientError::Config(
                        "Invalid --secret specification: duplicate 'src' field".to_string(),
                    ));
                }
                src = Some(val.to_string());
            }
            "env" => {
                if env_name.is_some() {
                    return Err(ClientError::Config(
                        "Invalid --secret specification: duplicate 'env' field".to_string(),
                    ));
                }
                if !is_valid_ident(val) {
                    return Err(ClientError::Config(
                        "Invalid --secret 'env': expected a valid environment variable name"
                            .to_string(),
                    ));
                }
                env_name = Some(val.to_string());
            }
            "type" => {
                if kind.is_some() {
                    return Err(ClientError::Config(
                        "Invalid --secret specification: duplicate 'type' field".to_string(),
                    ));
                }
                if !matches!(val, "file" | "env") {
                    return Err(ClientError::Config(
                        "Invalid --secret 'type': expected 'file' or 'env'".to_string(),
                    ));
                }
                kind = Some(val.to_string());
            }
            other => {
                // Intentionally report only a sanitized key name — never echo any value.
                let safe_key: String = other
                    .chars()
                    .take(32)
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    .collect();
                return Err(ClientError::Config(format!(
                    "Invalid --secret key '{safe_key}': supported keys are 'id', 'src', 'env', and 'type'"
                )));
            }
        }
    }

    let secret_id = id.ok_or_else(|| {
        ClientError::Config(
            "Invalid --secret specification: missing required 'id=<name>' field".to_string(),
        )
    })?;

    if src.is_some() && env_name.is_some() {
        return Err(ClientError::Config(format!(
            "Invalid --secret for id '{secret_id}': specify either 'src=<path>' or 'env=<VAR>', not both"
        )));
    }
    if src.is_none() && env_name.is_none() {
        return Err(ClientError::Config(format!(
            "Invalid --secret for id '{secret_id}': missing 'src=<path>' or 'env=<VAR>'"
        )));
    }
    if kind.as_deref() == Some("file") && src.is_none() {
        return Err(ClientError::Config(format!(
            "Invalid --secret for id '{secret_id}': type=file requires 'src=<path>'"
        )));
    }
    if kind.as_deref() == Some("env") && env_name.is_none() {
        return Err(ClientError::Config(format!(
            "Invalid --secret for id '{secret_id}': type=env requires 'env=<VAR>'"
        )));
    }

    let secret_value = if let Some(path_str) = src {
        let p = Path::new(&path_str);
        let meta = fs::metadata(p).map_err(|e| {
            ClientError::Config(format!(
                "Failed reading secret file for id '{secret_id}': {e}"
            ))
        })?;
        if !meta.is_file() {
            return Err(ClientError::Config(format!(
                "Secret source for id '{secret_id}' must be a regular file"
            )));
        }
        if meta.len() > MAX_BUILD_SECRET_BYTES {
            return Err(ClientError::Config(format!(
                "Secret file for id '{secret_id}' exceeds maximum size of {MAX_BUILD_SECRET_BYTES} bytes"
            )));
        }
        let bytes = fs::read(p).map_err(|e| {
            ClientError::Config(format!(
                "Failed reading secret file for id '{secret_id}': {e}"
            ))
        })?;
        String::from_utf8(bytes).map_err(|_| {
            ClientError::Config(format!(
                "Secret file for id '{secret_id}' must contain valid UTF-8 text"
            ))
        })?
    } else {
        let var = env_name.expect("checked above");
        std::env::var(&var).map_err(|_| {
            ClientError::Config(format!(
                "Environment variable '{var}' referenced by --secret id='{secret_id}' is not set"
            ))
        })?
    };

    Ok(BuildSecretSpec {
        id: secret_id,
        value: secret_value,
    })
}

/// Parse a list of `--secret` arguments, rejecting duplicate secret IDs.
pub fn parse_build_secrets(raw: &[String]) -> Result<Vec<BuildSecretSpec>, ClientError> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for item in raw {
        let parsed = parse_build_secret(item)?;
        if !seen.insert(parsed.id.clone()) {
            return Err(ClientError::Config(format!(
                "Duplicate --secret id '{}'",
                parsed.id
            )));
        }
        out.push(parsed);
    }
    Ok(out)
}

// ---- .fwdiignore / .dockerignore glob matcher ----

#[derive(Debug, Clone)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    segments: Vec<String>,
}

/// Compiled ignore rule set honoring `.fwdiignore` (falling back to `.dockerignore`)
/// with fail-safe default exclusions for `.git/` and `.env*` unless explicitly whitelisted.
#[derive(Debug, Clone)]
pub struct ContextIgnoreRules {
    rules: Vec<IgnoreRule>,
    has_negation: bool,
    source_file: Option<String>,
}

impl ContextIgnoreRules {
    /// Load `.fwdiignore` (or fall back to `.dockerignore`) from `context_dir`.
    pub fn load_for_dir(context_dir: &Path) -> Result<Self, ClientError> {
        let fwdi_ignore = context_dir.join(".fwdiignore");
        if fwdi_ignore.is_file() {
            let content = fs::read_to_string(&fwdi_ignore).map_err(|e| {
                ClientError::Config(format!("Failed reading {}: {e}", fwdi_ignore.display()))
            })?;
            return Ok(Self::from_ignore_text(&content, Some(".fwdiignore")));
        }
        let docker_ignore = context_dir.join(".dockerignore");
        if docker_ignore.is_file() {
            let content = fs::read_to_string(&docker_ignore).map_err(|e| {
                ClientError::Config(format!("Failed reading {}: {e}", docker_ignore.display()))
            })?;
            return Ok(Self::from_ignore_text(&content, Some(".dockerignore")));
        }
        Ok(Self::from_ignore_text("", None))
    }

    pub fn from_ignore_text(text: &str, source_file: Option<&str>) -> Self {
        let mut rules = Vec::new();
        // Default security exclusions placed first so later `!` rules can explicitly whitelist.
        if let Some(r) = parse_ignore_line(".git") {
            rules.push(r);
        }
        if let Some(r) = parse_ignore_line(".env") {
            rules.push(r);
        }
        if let Some(r) = parse_ignore_line(".env*") {
            rules.push(r);
        }

        let mut has_negation = false;
        for line in text.lines() {
            if let Some(rule) = parse_ignore_line(line) {
                if rule.negated {
                    has_negation = true;
                }
                rules.push(rule);
            }
        }

        Self {
            rules,
            has_negation,
            source_file: source_file.map(ToString::to_string),
        }
    }

    pub fn source_file(&self) -> Option<&str> {
        self.source_file.as_deref()
    }

    /// Evaluate whether `rel_path` (POSIX forward-slash relative path, e.g. `"src/app.py"`) is ignored.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return false;
        }
        let path_parts: Vec<&str> = clean.split('/').collect();
        let mut ignored = false;
        for rule in &self.rules {
            if rule_matches(rule, &path_parts, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }

    /// Returns `true` if a directory can be safely pruned without walking its descendants.
    pub fn can_prune_dir(&self, rel_dir: &str) -> bool {
        if !self.is_ignored(rel_dir, true) {
            return false;
        }
        // Only prune immediately if no negation rules exist anywhere in the rule set.
        !self.has_negation
    }
}

fn parse_ignore_line(raw: &str) -> Option<IgnoreRule> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (negated, mut pattern) = if let Some(rest) = trimmed.strip_prefix('!') {
        (true, rest.trim())
    } else {
        (false, trimmed)
    };
    if pattern.is_empty() {
        return None;
    }
    let anchored_leading = pattern.starts_with('/');
    pattern = pattern.trim_start_matches('/');
    let dir_only = pattern.ends_with('/');
    pattern = pattern.trim_end_matches('/');
    if pattern.is_empty() {
        return None;
    }

    let segments: Vec<String> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(ToString::to_string)
        .collect();
    if segments.is_empty() {
        return None;
    }
    let anchored = anchored_leading || segments.len() > 1;
    Some(IgnoreRule {
        negated,
        dir_only,
        anchored,
        segments,
    })
}

fn rule_matches(rule: &IgnoreRule, path_parts: &[&str], is_dir: bool) -> bool {
    let pat_refs: Vec<&str> = rule.segments.iter().map(String::as_str).collect();
    if rule.anchored {
        if segments_match_exact(&pat_refs, path_parts) {
            return !rule.dir_only || is_dir;
        }
        // A rule matching a parent directory also matches every descendant inside it.
        if !rule.negated {
            for prefix_len in 1..path_parts.len() {
                if segments_match_exact(&pat_refs, &path_parts[..prefix_len]) {
                    return true;
                }
            }
        }
        false
    } else {
        let single = pat_refs[0];
        if single == "**" {
            return !rule.dir_only || is_dir;
        }
        // Match the final component directly.
        if let Some(last) = path_parts.last()
            && glob_segment_matches(single, last)
            && (!rule.dir_only || is_dir)
        {
            return true;
        }
        // Match any ancestor directory component for exclusion rules (e.g. `.git` or `node_modules`).
        if !rule.negated {
            for parent in &path_parts[..path_parts.len().saturating_sub(1)] {
                if glob_segment_matches(single, parent) {
                    return true;
                }
            }
        }
        false
    }
}

fn segments_match_exact(pat: &[&str], path: &[&str]) -> bool {
    let mut memo = BTreeMap::<(usize, usize), bool>::new();
    segments_match_dp(pat, path, 0, 0, &mut memo)
}

fn segments_match_dp(
    pat: &[&str],
    path: &[&str],
    pi: usize,
    si: usize,
    memo: &mut BTreeMap<(usize, usize), bool>,
) -> bool {
    if let Some(&cached) = memo.get(&(pi, si)) {
        return cached;
    }
    let res = if pi == pat.len() && si == path.len() {
        true
    } else if pi == pat.len() {
        false
    } else if pat[pi] == "**" {
        segments_match_dp(pat, path, pi + 1, si, memo)
            || (si < path.len() && segments_match_dp(pat, path, pi, si + 1, memo))
    } else if si == path.len() {
        false
    } else if glob_segment_matches(pat[pi], path[si]) {
        segments_match_dp(pat, path, pi + 1, si + 1, memo)
    } else {
        false
    };
    memo.insert((pi, si), res);
    res
}

fn glob_segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_chars_match(&p, &t)
}

fn glob_chars_match(p: &[char], t: &[char]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p[pi..], t[ti]) {
                if matched {
                    pi += next_pi;
                    ti += 1;
                    continue;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(slice: &[char], ch: char) -> Option<(bool, usize)> {
    // slice[0] == '['
    let close_idx = slice[1..].iter().position(|&c| c == ']')? + 1;
    let body = &slice[1..close_idx];
    if body.is_empty() {
        return None;
    }
    let (negated, items) = if matches!(body[0], '!' | '^') {
        (true, &body[1..])
    } else {
        (false, body)
    };
    let mut matched = false;
    let mut i = 0usize;
    while i < items.len() {
        if i + 2 < items.len() && items[i + 1] == '-' {
            if items[i] <= ch && ch <= items[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if items[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    Some((if negated { !matched } else { matched }, close_idx + 1))
}

// ---- Deterministic context scanner & streaming .tar.gz packer ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextEntryKind {
    File { size_bytes: u64, executable: bool },
    Symlink { target: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextEntry {
    pub rel_path: String,
    pub disk_path: PathBuf,
    pub kind: ContextEntryKind,
}

#[derive(Debug, Clone)]
pub struct ScannedContext {
    pub dockerfile_rel_path: String,
    pub dockerfile_sha256: String,
    pub context_sha256: String,
    pub entries: Vec<ContextEntry>,
    pub raw_total_bytes: u64,
    pub ignore_source: Option<String>,
}

/// Deterministically scan `context_dir`, apply `.fwdiignore`/`.dockerignore` + `.git`/`.env*` defaults,
/// sort entries, and compute constant-memory `context_sha256` & `dockerfile_sha256`.
pub fn scan_context(
    context_dir: &Path,
    dockerfile_arg: &str,
) -> Result<ScannedContext, ClientError> {
    if !context_dir.is_dir() {
        return Err(ClientError::Config(format!(
            "Build context path {} is not an existing directory",
            context_dir.display()
        )));
    }
    let canon_root = fs::canonicalize(context_dir).map_err(|e| {
        ClientError::Config(format!(
            "Failed resolving build context {}: {e}",
            context_dir.display()
        ))
    })?;

    let (dockerfile_disk, dockerfile_rel, dockerfile_external) =
        resolve_dockerfile(&canon_root, dockerfile_arg)?;
    let dockerfile_sha256 = sha256_file_hex(&dockerfile_disk)?;

    let ignore_rules = ContextIgnoreRules::load_for_dir(&canon_root)?;
    let mut entries = Vec::new();
    walk_context_dir(&canon_root, &canon_root, &ignore_rules, &mut entries)?;

    // Guarantee the resolved Dockerfile is always present in the build context.
    if !entries.iter().any(|e| e.rel_path == dockerfile_rel) {
        let meta = fs::metadata(&dockerfile_disk).map_err(|e| {
            ClientError::Config(format!(
                "Failed inspecting Dockerfile {}: {e}",
                dockerfile_disk.display()
            ))
        })?;
        entries.push(ContextEntry {
            rel_path: dockerfile_rel.clone(),
            disk_path: dockerfile_disk.clone(),
            kind: ContextEntryKind::File {
                size_bytes: meta.len(),
                executable: is_executable(&meta),
            },
        });
    } else if dockerfile_external {
        // Already impossible unless user had a file literally named `.fwdi.Dockerfile`; keep unique.
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut hasher = Sha256::new();
    let mut raw_total_bytes = 0u64;
    let mut buf = [0u8; 65_536];

    for entry in &entries {
        match &entry.kind {
            ContextEntryKind::File {
                size_bytes,
                executable,
            } => {
                raw_total_bytes = raw_total_bytes.saturating_add(*size_bytes);
                let mode: u32 = if *executable { 0o755 } else { 0o644 };
                hasher.update(b"F\0");
                hasher.update(entry.rel_path.as_bytes());
                hasher.update(b"\0");
                hasher.update(mode.to_be_bytes());
                hasher.update(size_bytes.to_be_bytes());
                let mut f = File::open(&entry.disk_path).map_err(|e| {
                    ClientError::Config(format!(
                        "Failed reading context file {}: {e}",
                        entry.disk_path.display()
                    ))
                })?;
                loop {
                    let n = f.read(&mut buf).map_err(|e| {
                        ClientError::Config(format!(
                            "Failed hashing context file {}: {e}",
                            entry.disk_path.display()
                        ))
                    })?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
            ContextEntryKind::Symlink { target } => {
                hasher.update(b"L\0");
                hasher.update(entry.rel_path.as_bytes());
                hasher.update(b"\0");
                hasher.update(0o777u32.to_be_bytes());
                hasher.update(target.as_bytes());
                hasher.update(b"\0");
            }
        }
    }

    let context_sha256 = digest_to_hex(hasher.finalize().as_slice());
    Ok(ScannedContext {
        dockerfile_rel_path: dockerfile_rel,
        dockerfile_sha256,
        context_sha256,
        entries,
        raw_total_bytes,
        ignore_source: ignore_rules.source_file().map(ToString::to_string),
    })
}

fn resolve_dockerfile(
    canon_root: &Path,
    dockerfile_arg: &str,
) -> Result<(PathBuf, String, bool), ClientError> {
    let cleaned = dockerfile_arg.trim();
    if cleaned.is_empty() {
        return Err(ClientError::Config(
            "Dockerfile path cannot be empty".to_string(),
        ));
    }

    let candidate = {
        let p = Path::new(cleaned);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            let in_ctx = canon_root.join(p);
            if in_ctx.is_file() {
                in_ctx
            } else if p.is_file() {
                p.to_path_buf()
            } else {
                in_ctx
            }
        }
    };

    if !candidate.is_file() {
        return Err(ClientError::Config(format!(
            "Dockerfile not found at {}",
            candidate.display()
        )));
    }
    let canon_df = fs::canonicalize(&candidate).map_err(|e| {
        ClientError::Config(format!(
            "Failed resolving Dockerfile {}: {e}",
            candidate.display()
        ))
    })?;
    if let Ok(rel) = canon_df.strip_prefix(canon_root) {
        let rel_str = path_to_posix(rel)?;
        Ok((canon_df, rel_str, false))
    } else {
        Ok((canon_df, ".fwdi.Dockerfile".to_string(), true))
    }
}

fn walk_context_dir(
    root: &Path,
    dir: &Path,
    ignore: &ContextIgnoreRules,
    out: &mut Vec<ContextEntry>,
) -> Result<(), ClientError> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| {
            ClientError::Config(format!("Failed reading directory {}: {e}", dir.display()))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ClientError::Config(format!("Failed reading directory {}: {e}", dir.display()))
        })?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    children.sort();

    for child in children {
        let meta = fs::symlink_metadata(&child).map_err(|e| {
            ClientError::Config(format!("Failed inspecting {}: {e}", child.display()))
        })?;
        let rel = child.strip_prefix(root).map_err(|e| {
            ClientError::Config(format!(
                "Failed computing relative path for {}: {e}",
                child.display()
            ))
        })?;
        let rel_str = path_to_posix(rel)?;
        let ftype = meta.file_type();

        if ftype.is_dir() {
            if ignore.can_prune_dir(&rel_str) {
                continue;
            }
            walk_context_dir(root, &child, ignore, out)?;
        } else if ftype.is_symlink() {
            if ignore.is_ignored(&rel_str, false) {
                continue;
            }
            let target = fs::read_link(&child).map_err(|e| {
                ClientError::Config(format!("Failed reading symlink {}: {e}", child.display()))
            })?;
            let target_str = target.to_string_lossy().replace('\\', "/");
            out.push(ContextEntry {
                rel_path: rel_str,
                disk_path: child,
                kind: ContextEntryKind::Symlink { target: target_str },
            });
        } else if ftype.is_file() {
            if ignore.is_ignored(&rel_str, false) {
                continue;
            }
            out.push(ContextEntry {
                rel_path: rel_str,
                disk_path: child,
                kind: ContextEntryKind::File {
                    size_bytes: meta.len(),
                    executable: is_executable(&meta),
                },
            });
        }
    }
    Ok(())
}

fn path_to_posix(rel: &Path) -> Result<String, ClientError> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    ClientError::Config(format!(
                        "Non-UTF-8 path in build context: {}",
                        rel.display()
                    ))
                })?;
                parts.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(ClientError::Config(format!(
                    "Unsupported relative path component in {}",
                    rel.display()
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}

fn sha256_file_hex(path: &Path) -> Result<String, ClientError> {
    let mut file = BufReader::new(
        File::open(path)
            .map_err(|e| ClientError::Config(format!("Failed opening {}: {e}", path.display())))?,
    );
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ClientError::Config(format!("Failed reading {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(digest_to_hex(hasher.finalize().as_slice()))
}

fn digest_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    fn finish(mut self) -> io::Result<(u64, String)> {
        self.inner.flush()?;
        Ok((
            self.bytes_written,
            digest_to_hex(self.hasher.finalize().as_slice()),
        ))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// RAII temporary file holding a deterministic compressed context archive on disk.
/// Automatically deleted when dropped so presigned upload streams never leak temp files.
pub struct PackedContextArchive {
    path: PathBuf,
    pub size_bytes: u64,
    pub archive_sha256: String,
    pub content_type: &'static str,
    pub content_encoding: &'static str,
}

impl PackedContextArchive {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PackedContextArchive {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Pack a [`ScannedContext`] into a deterministic streaming `.tar.gz` archive on disk
/// with zero-mtime tar & gzip headers and constant memory usage.
pub fn pack_context_tar_gz(scanned: &ScannedContext) -> Result<PackedContextArchive, ClientError> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let archive_path = std::env::temp_dir().join(format!(
        "fwdi-img-ctx-{}-{nanos}-{seq}.tar.gz",
        std::process::id()
    ));

    let write_result = write_deterministic_tar_gz(&archive_path, scanned);
    match write_result {
        Ok((size_bytes, archive_sha256)) => Ok(PackedContextArchive {
            path: archive_path,
            size_bytes,
            archive_sha256,
            content_type: "application/gzip",
            content_encoding: "gzip",
        }),
        Err(err) => {
            let _ = fs::remove_file(&archive_path);
            Err(err)
        }
    }
}

fn write_deterministic_tar_gz(
    dest: &Path,
    scanned: &ScannedContext,
) -> Result<(u64, String), ClientError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(|e| {
                ClientError::Config(format!(
                    "Failed creating temp context archive {}: {e}",
                    dest.display()
                ))
            })?
    };
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| {
            ClientError::Config(format!(
                "Failed creating temp context archive {}: {e}",
                dest.display()
            ))
        })?;

    let hashing = HashingWriter::new(BufWriter::with_capacity(65_536, file));
    let gz = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(hashing, Compression::default());
    let mut tar_builder = tar::Builder::new(gz);
    tar_builder.mode(tar::HeaderMode::Deterministic);

    for entry in &scanned.entries {
        match &entry.kind {
            ContextEntryKind::File {
                size_bytes,
                executable,
            } => {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(*size_bytes);
                header.set_mode(if *executable { 0o755 } else { 0o644 });
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                let _ = header.set_username("");
                let _ = header.set_groupname("");

                let f = File::open(&entry.disk_path).map_err(|e| {
                    ClientError::Config(format!(
                        "Failed opening context file {}: {e}",
                        entry.disk_path.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(65_536, f);
                tar_builder
                    .append_data(&mut header, &entry.rel_path, &mut reader)
                    .map_err(|e| {
                        ClientError::Config(format!(
                            "Failed writing {} to context archive: {e}",
                            entry.rel_path
                        ))
                    })?;
            }
            ContextEntryKind::Symlink { target } => {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                let _ = header.set_username("");
                let _ = header.set_groupname("");

                tar_builder
                    .append_link(&mut header, &entry.rel_path, target)
                    .map_err(|e| {
                        ClientError::Config(format!(
                            "Failed writing symlink {} to context archive: {e}",
                            entry.rel_path
                        ))
                    })?;
            }
        }
    }

    let gz_writer = tar_builder
        .into_inner()
        .map_err(|e| ClientError::Config(format!("Failed finalizing tar context archive: {e}")))?;
    let hashing_writer = gz_writer
        .finish()
        .map_err(|e| ClientError::Config(format!("Failed finalizing gzip context archive: {e}")))?;
    hashing_writer
        .finish()
        .map_err(|e| ClientError::Config(format!("Failed flushing context archive: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;

    fn make_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fwdi-spec-{prefix}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn valid_fwdi_image_toml_parses_and_validates() {
        let toml_text = r#"
schema_version = "fwdi-fast-image/v1"
name = "docling-ocr-worker"

[build]
dockerfile = "Dockerfile"
platform = "linux/amd64"
compression_profile = "fast_boot"
chunk_size_bytes = 1048576
base_cache_hint = "ghcr.io/fwdi-ai/base:cuda12.8-torch2.7"

[boot_profile]
enabled = true
command = ["python3", "-c", "import torch, docling; print('boot-trace-ok')"]
timeout_seconds = 15
extra_prefetch_paths = [
  "/app/src/**/*.py",
  "/usr/local/lib/python3.13/site-packages/torch/lib/*.so",
]

[weights]
[[weights.models]]
id = "primary"
source = "hf://Qwen/Qwen3-8B@9c4a12e8f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
mount_path = "/models/qwen3-8b"
preload_mode = "gpu_hbm_parallel"

[[weights.models]]
id = "secondary"
source = "fwdi-model://org/qwen3-8b@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
mount_path = "/models/qwen3-alt"
preload_mode = "gpu_hbm_parallel"

[prewarm]
enabled = true
target_skus = ["gcp-l4-1g", "aws-g6-2xl"]
readiness_probe = { http_get = "/healthz", port = 8000, timeout_seconds = 90 }
"#;
        let spec = FastImageTomlSpec::parse_str(toml_text).expect("valid fwdi.image.toml");
        assert_eq!(spec.schema_version, "fwdi-fast-image/v1");
        assert_eq!(spec.name.as_deref(), Some("docling-ocr-worker"));
        assert_eq!(spec.build.chunk_size_bytes, 1_048_576);
        assert_eq!(spec.build.compression_profile, CompressionProfile::FastBoot);
        assert!(spec.boot_profile.enabled);
        assert_eq!(spec.weights.models.len(), 2);
        assert!(spec.prewarm.enabled);
        assert_eq!(spec.prewarm.target_skus, vec!["gcp-l4-1g", "aws-g6-2xl"]);
    }

    #[test]
    fn rejects_invalid_schema_version_and_chunk_size_bytes() {
        let bad_schema = r#"schema_version = "fwdi-fast-image/v99""#;
        assert!(FastImageTomlSpec::parse_str(bad_schema).is_err());

        for bad_chunk in [0u64, 2048, 4097, 1_000_000, 33_554_432] {
            let doc = format!(
                "schema_version = \"fwdi-fast-image/v1\"\n[build]\nchunk_size_bytes = {bad_chunk}\n"
            );
            let err = FastImageTomlSpec::parse_str(&doc)
                .expect_err(&format!("chunk_size_bytes={bad_chunk} must fail"));
            assert!(
                err.to_string().contains("chunk_size_bytes"),
                "unexpected err: {err}"
            );
        }

        // Valid boundary powers of two succeed:
        for ok_chunk in [4096u64, 65_536, 1_048_576, 16_777_216] {
            let doc = format!(
                "schema_version = \"fwdi-fast-image/v1\"\n[build]\nchunk_size_bytes = {ok_chunk}\n"
            );
            FastImageTomlSpec::parse_str(&doc)
                .unwrap_or_else(|e| panic!("chunk_size_bytes={ok_chunk} should pass: {e}"));
        }
    }

    #[test]
    fn rejects_unpinned_or_mutable_weight_sources_for_gpu_hbm_parallel() {
        for bad_source in [
            "hf://Qwen/Qwen3-8B",
            "hf://Qwen/Qwen3-8B@main",
            "hf://Qwen/Qwen3-8B@latest",
            "hf://Qwen/Qwen3-8B@v1.0",
            "fwdi-model://org/model:latest",
            "fwdi-model://org/model@sha256:short",
            "s3://my-bucket/weights/model/",
        ] {
            let doc = format!(
                r#"
schema_version = "fwdi-fast-image/v1"
[weights]
[[weights.models]]
id = "primary"
source = "{bad_source}"
mount_path = "/models/qwen"
preload_mode = "gpu_hbm_parallel"
"#
            );
            let err = FastImageTomlSpec::parse_str(&doc)
                .expect_err(&format!("mutable source {bad_source} must be rejected"));
            assert!(
                err.to_string().contains("gpu_hbm_parallel"),
                "unexpected err for {bad_source}: {err}"
            );
        }

        // nvme_cache allows non-HBM-pinned sources as long as URI has a scheme:
        let nvme_doc = r#"
schema_version = "fwdi-fast-image/v1"
[weights]
[[weights.models]]
id = "cache"
source = "hf://Qwen/Qwen3-8B@main"
mount_path = "/models/qwen"
preload_mode = "nvme_cache"
"#;
        FastImageTomlSpec::parse_str(nvme_doc).expect("nvme_cache should allow @main");
    }

    #[test]
    fn build_secret_parser_validates_syntax_and_never_logs_secret_values() {
        let dir = make_temp_dir("secret");
        let sec_file = dir.join("pypi.tok");
        fs::write(&sec_file, "pypi_secret_value_do_not_leak_987654").unwrap();

        let ok = parse_build_secret(&format!("id=pypi_token,src={}", sec_file.display()))
            .expect("valid secret");
        assert_eq!(ok.id, "pypi_token");
        assert_eq!(ok.value, "pypi_secret_value_do_not_leak_987654");
        assert!(!format!("{ok:?}").contains("do_not_leak"));

        // Invalid syntax carrying secret-like text MUST NOT leak any value into error strings:
        let leak_sentinel = "TOP_SECRET_LEAK_SENTINEL_XYZ123";
        for bad in [
            format!("id=tok,val={leak_sentinel}"),
            format!("id=tok,{leak_sentinel}"),
            format!("src={leak_sentinel}"),
            format!("id=tok,src={},env=FOO", sec_file.display()),
            "".to_string(),
            "id=bad/id,src=/tmp/x".to_string(),
        ] {
            let err = parse_build_secret(&bad).expect_err(&format!("expected err for {bad}"));
            let msg = err.to_string();
            assert!(
                !msg.contains(leak_sentinel),
                "error leaked secret value: {msg}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn context_packer_excludes_git_and_env_by_default_and_honors_fwdiignore_over_dockerignore() {
        let dir = make_temp_dir("ignore");
        fs::write(dir.join("Dockerfile"), "FROM python:3.13\nCOPY . /app\n").unwrap();
        fs::create_dir_all(dir.join(".git/objects")).unwrap();
        fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(dir.join(".git/objects/abc"), "git-blob").unwrap();
        fs::write(dir.join(".env"), "API_KEY=secret").unwrap();
        fs::write(dir.join(".env.local"), "LOCAL=1").unwrap();
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/.env.prod"), "PROD=1").unwrap();
        fs::write(dir.join("sub/app.py"), "print('ok')\n").unwrap();
        fs::write(dir.join("sub/debug.log"), "noise").unwrap();
        fs::write(dir.join("keep.txt"), "keep").unwrap();

        // 1. Default exclusions (no ignore files): .git and .env* excluded.
        let scanned_default = scan_context(&dir, "Dockerfile").unwrap();
        let names: Vec<&str> = scanned_default
            .entries
            .iter()
            .map(|e| e.rel_path.as_str())
            .collect();
        assert!(names.contains(&"Dockerfile"));
        assert!(names.contains(&"sub/app.py"));
        assert!(names.contains(&"keep.txt"));
        assert!(!names.iter().any(|p| p.starts_with(".git")));
        assert!(!names.iter().any(|p| p.contains(".env")));

        // 2. Fallback to .dockerignore when .fwdiignore is absent.
        fs::write(dir.join(".dockerignore"), "*.log\n").unwrap();
        let scanned_docker = scan_context(&dir, "Dockerfile").unwrap();
        assert_eq!(
            scanned_docker.ignore_source.as_deref(),
            Some(".dockerignore")
        );
        let docker_names: Vec<&str> = scanned_docker
            .entries
            .iter()
            .map(|e| e.rel_path.as_str())
            .collect();
        assert!(!docker_names.contains(&"sub/debug.log"));
        assert!(docker_names.contains(&"keep.txt"));

        // 3. .fwdiignore takes precedence over .dockerignore and can explicitly whitelist !.env.example
        fs::write(dir.join(".env.example"), "EXAMPLE=1\n").unwrap();
        fs::write(dir.join(".fwdiignore"), "keep.txt\n!.env.example\n").unwrap();
        let scanned_fwdi = scan_context(&dir, "Dockerfile").unwrap();
        assert_eq!(scanned_fwdi.ignore_source.as_deref(), Some(".fwdiignore"));
        let fwdi_names: Vec<&str> = scanned_fwdi
            .entries
            .iter()
            .map(|e| e.rel_path.as_str())
            .collect();
        assert!(!fwdi_names.contains(&"keep.txt"));
        assert!(fwdi_names.contains(&"sub/debug.log")); // .dockerignore was NOT used
        assert!(fwdi_names.contains(&".env.example")); // explicitly whitelisted!
        assert!(!fwdi_names.contains(&".env")); // still excluded by default!
        assert!(!fwdi_names.contains(&".env.local"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn context_sha256_and_tar_gz_are_deterministic_across_identical_trees() {
        let dir_a = make_temp_dir("det-a");
        let dir_b = make_temp_dir("det-b");

        // Write identical files in different order across two directories.
        fs::create_dir_all(dir_a.join("src")).unwrap();
        fs::write(dir_a.join("Dockerfile"), "FROM scratch\nCOPY src /src\n").unwrap();
        fs::write(dir_a.join("src/a.py"), "x = 1\n").unwrap();
        fs::write(dir_a.join("src/b.py"), "y = 2\n").unwrap();

        fs::create_dir_all(dir_b.join("src")).unwrap();
        fs::write(dir_b.join("src/b.py"), "y = 2\n").unwrap();
        fs::write(dir_b.join("Dockerfile"), "FROM scratch\nCOPY src /src\n").unwrap();
        fs::write(dir_b.join("src/a.py"), "x = 1\n").unwrap();

        let scan_a = scan_context(&dir_a, "Dockerfile").unwrap();
        let scan_b = scan_context(&dir_b, "Dockerfile").unwrap();
        assert_eq!(scan_a.context_sha256, scan_b.context_sha256);
        assert_eq!(scan_a.dockerfile_sha256, scan_b.dockerfile_sha256);
        assert_eq!(scan_a.context_sha256.len(), 64);

        let arc_a = pack_context_tar_gz(&scan_a).unwrap();
        let arc_b = pack_context_tar_gz(&scan_b).unwrap();
        assert_eq!(arc_a.archive_sha256, arc_b.archive_sha256);
        assert_eq!(arc_a.size_bytes, arc_b.size_bytes);

        // Verify the archive unpacks cleanly with exact sorted entries.
        let file = File::open(arc_a.path()).unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(file));
        let unpacked: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(unpacked, vec!["Dockerfile", "src/a.py", "src/b.py"]);

        // Dropping PackedContextArchive deletes the temp file cleanly.
        let temp_path = arc_a.path().to_path_buf();
        drop(arc_a);
        assert!(!temp_path.exists());

        // Mutating one byte changes context_sha256 immediately.
        fs::write(dir_b.join("src/b.py"), "y = 3\n").unwrap();
        let scan_b2 = scan_context(&dir_b, "Dockerfile").unwrap();
        assert_ne!(scan_a.context_sha256, scan_b2.context_sha256);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[cfg(unix)]
    #[test]
    fn context_packer_does_not_dereference_symlinks_pointing_outside_context() {
        let outside = make_temp_dir("sym-outside");
        let secret_target = outside.join("host-secret.txt");
        fs::write(&secret_target, "HOST_SECRET_CONTENT_MUST_NOT_BE_ARCHIVED").unwrap();

        let ctx = make_temp_dir("sym-ctx");
        fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY . /\n").unwrap();
        std::os::unix::fs::symlink(&secret_target, ctx.join("link.txt")).unwrap();

        let scanned = scan_context(&ctx, "Dockerfile").unwrap();
        let link_entry = scanned
            .entries
            .iter()
            .find(|e| e.rel_path == "link.txt")
            .expect("symlink entry preserved");
        assert!(matches!(link_entry.kind, ContextEntryKind::Symlink { .. }));

        let packed = pack_context_tar_gz(&scanned).unwrap();
        let archive_bytes = fs::read(packed.path()).unwrap();
        let mut decoder = GzDecoder::new(archive_bytes.as_slice());
        let mut tar_raw = Vec::new();
        decoder.read_to_end(&mut tar_raw).unwrap();
        assert!(
            !String::from_utf8_lossy(&tar_raw).contains("HOST_SECRET_CONTENT_MUST_NOT_BE_ARCHIVED"),
            "tar archive must never dereference and copy external symlink targets"
        );

        let _ = fs::remove_dir_all(&ctx);
        let _ = fs::remove_dir_all(&outside);
    }
}
