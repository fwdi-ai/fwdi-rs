//! Typed Rust SDK resource for Forward Fast Images (`/v1/compute/images/*`):
//! remote builds, streaming presigned context upload, SSE build log streaming,
//! eager OCI conversion, inspection, replication, deletion, and curated base discovery.

use crate::error::{ClientError, ForwardApiError};
use crate::resources::encode_path_segment;
use crate::{ForwardClient, RequestOptions};
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// RAFS v6 compression layout profile for Forward Fast Images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionProfile {
    /// Contiguous `lz4_block` boot-prefetch blob + `zstd` cold chunks (sub-300 ms deploy-#1 mount).
    #[default]
    FastBoot,
    /// Balanced decompression speed and storage footprint.
    Balanced,
    /// Maximum compression ratio for archival or cold workloads.
    Compact,
}

impl CompressionProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastBoot => "fast_boot",
            Self::Balanced => "balanced",
            Self::Compact => "compact",
        }
    }
}

impl fmt::Display for CompressionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompressionProfile {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast_boot" => Ok(Self::FastBoot),
            "balanced" => Ok(Self::Balanced),
            "compact" => Ok(Self::Compact),
            other => Err(ClientError::Config(format!(
                "Unsupported compression profile {other:?}; expected one of: fast_boot, balanced, compact"
            ))),
        }
    }
}

/// Fast Image resolution policy for Compute Pod launches (`POST /v1/compute/pods`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastImagePolicy {
    /// Prefer signed RAFS v6 Fast Image when available, falling back transparently to regional OCI.
    #[default]
    Prefer,
    /// Fail closed if a verified RAFS v6 Fast Image artifact is unavailable in the target region.
    Require,
    /// Bypass RAFS v6 resolution and pull the standard OCI image manifest directly.
    OciOnly,
}

impl FastImagePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::OciOnly => "oci_only",
        }
    }
}

impl fmt::Display for FastImagePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FastImagePolicy {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "oci_only" => Ok(Self::OciOnly),
            other => Err(ClientError::Config(format!(
                "Unsupported fast image policy {other:?}; expected one of: prefer, require, oci_only"
            ))),
        }
    }
}

/// Externalized model weight preload strategy (`weights.models[].preload_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightPreloadMode {
    /// Stage immutable weights to local NVMe cache before container launch.
    #[default]
    NvmeCache,
    /// Stream immutable pinned weights directly into GPU HBM in parallel.
    GpuHbmParallel,
}

impl WeightPreloadMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NvmeCache => "nvme_cache",
            Self::GpuHbmParallel => "gpu_hbm_parallel",
        }
    }
}

impl fmt::Display for WeightPreloadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WeightPreloadMode {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nvme_cache" => Ok(Self::NvmeCache),
            "gpu_hbm_parallel" => Ok(Self::GpuHbmParallel),
            other => Err(ClientError::Config(format!(
                "Unsupported weight preload mode {other:?}; expected one of: gpu_hbm_parallel, nvme_cache"
            ))),
        }
    }
}

/// Sandboxed build-time boot-trace profiling configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootProfileSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_prefetch_paths: Vec<String>,
}

/// Externalized immutable model weight pointer (kept out of OCI layers and RAFS rootfs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalWeightModelSpec {
    pub id: String,
    pub source: String,
    pub mount_path: String,
    #[serde(default)]
    pub preload_mode: WeightPreloadMode,
}

/// HTTP readiness probe for build-time prewarm snapshot capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrewarmReadinessProbeSpec {
    pub http_get: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// Optional build-time GPU/CPU memory snapshot prewarm specification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrewarmSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_skus: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_probe: Option<PrewarmReadinessProbeSpec>,
}

/// Ephemeral BuildKit tmpfs-only build secret (`--secret id=...,src=...`).
///
/// The secret value is intentionally redacted from `Debug` formatting.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildSecretSpec {
    pub id: String,
    pub value: String,
}

impl fmt::Debug for BuildSecretSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildSecretSpec")
            .field("id", &self.id)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Request payload for `POST /v1/compute/images/builds`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateImageBuildRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub dockerfile: String,
    pub dockerfile_sha256: String,
    pub context_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default)]
    pub compression_profile: CompressionProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_cache_hint: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub build_args: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<BuildSecretSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_profile: Option<BootProfileSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weights: Vec<ExternalWeightModelSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prewarm: Option<PrewarmSpec>,
}

/// Optional payload for `POST /v1/compute/images/builds/{buildId}/start`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartImageBuildRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
}

/// Request payload for `POST /v1/compute/images/convert`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertImageRequest {
    pub oci_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_secret_ref: Option<String>,
    #[serde(default)]
    pub profile_boot: bool,
    #[serde(default)]
    pub compression_profile: CompressionProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prewarm: Option<PrewarmSpec>,
}

/// Request payload for `POST /v1/compute/images/{imageId}/replicate`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicateImageRequest {
    pub regions: Vec<String>,
}

/// Query parameters for `GET /v1/compute/images`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListImagesQuery {
    pub limit: Option<u32>,
    pub after: Option<String>,
    pub region: Option<String>,
    pub status: Option<String>,
}

impl ListImagesQuery {
    fn to_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        if let Some(lim) = self.limit {
            pairs.push(("limit".to_string(), lim.to_string()));
        }
        if let Some(cur) = self
            .after
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("after".to_string(), cur.to_string()));
        }
        if let Some(reg) = self
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("region".to_string(), reg.to_string()));
        }
        if let Some(st) = self
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pairs.push(("status".to_string(), st.to_string()));
        }
        pairs
    }
}

/// Regional RAFS v6 / EROFS artifact availability and DSSE verification status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionalRafsStatus {
    #[serde(default)]
    pub cloud: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_image_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsse_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Per-SKU build-time memory/GPU prewarm snapshot state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrewarmSnapshotStatus {
    #[serde(default, alias = "skuId")]
    pub sku: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_major: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Forward Fast Image artifact record (`GET /v1/compute/images/{imageId}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastImageRecord {
    #[serde(default, alias = "id")]
    pub image_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwdi_ref: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_public_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_tenant_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_dedup_ratio: Option<f64>,
    #[serde(
        default,
        alias = "baseDedupRatio",
        skip_serializing_if = "Option::is_none"
    )]
    pub base_inheritance_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefetch_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefetch_ratio: Option<f64>,
    #[serde(default, alias = "regions")]
    pub regional_rafs_status: Vec<RegionalRafsStatus>,
    #[serde(default)]
    pub prewarm_snapshots: Vec<PrewarmSnapshotStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weights: Vec<ExternalWeightModelSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for `POST /v1/compute/images/builds`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateImageBuildResponse {
    #[serde(default, alias = "id")]
    pub build_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_method: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upload_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<FastImageRecord>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for build lifecycle endpoints (`start`, `get`, `cancel`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageBuildRecord {
    #[serde(default, alias = "id")]
    pub build_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<FastImageRecord>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ImageBuildRecord {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "ready" | "succeeded" | "completed" | "failed" | "error" | "cancelled" | "canceled"
        )
    }

    pub fn is_failed(&self) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "failed" | "error" | "cancelled" | "canceled"
        )
    }
}

/// Response payload for `POST /v1/compute/images/convert`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertImageResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<FastImageRecord>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for `GET /v1/compute/images`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastImageListResponse {
    #[serde(default, alias = "items", alias = "data")]
    pub images: Vec<FastImageRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Curated Partition-A public base image (`GET /v1/compute/images/bases`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CuratedBaseImage {
    #[serde(default, alias = "ociRef", alias = "ref")]
    pub image_ref: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(
        default,
        alias = "sourceDigestSha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub partition_a_seeded: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for `GET /v1/compute/images/bases`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CuratedBaseImageListResponse {
    #[serde(default, alias = "images", alias = "items", alias = "data")]
    pub bases: Vec<CuratedBaseImage>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for `POST /v1/compute/images/{imageId}/replicate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicateImageResponse {
    #[serde(default, alias = "id")]
    pub image_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, alias = "regionalRafsStatus")]
    pub regions: Vec<RegionalRafsStatus>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Response payload for `DELETE /v1/compute/images/{imageId}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteImageResponse {
    #[serde(default, alias = "id")]
    pub image_id: String,
    #[serde(default = "default_true")]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn default_true() -> bool {
    true
}

/// Single SSE log or phase event emitted by `GET /v1/compute/images/builds/{buildId}/logs`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildLogEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, alias = "line", alias = "text")]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(default)]
    pub done: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BuildSseFrame {
    Event { name: Option<String>, data: String },
    Done,
}

#[derive(Debug, Default)]
struct BuildSseParser {
    line_buf: Vec<u8>,
    event_name: Option<String>,
    data_lines: Vec<String>,
    saw_first_byte: bool,
    done: bool,
}

impl BuildSseParser {
    fn new() -> Self {
        Self::default()
    }

    fn is_done(&self) -> bool {
        self.done
    }

    fn push_bytes(&mut self, chunk: &[u8]) -> Vec<BuildSseFrame> {
        let mut frames = Vec::new();
        if self.done || chunk.is_empty() {
            return frames;
        }
        let mut slice = chunk;
        if !self.saw_first_byte {
            self.saw_first_byte = true;
            if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                slice = &slice[3..];
            }
        }
        for &b in slice {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                if let Some(frame) = self.process_line(&line) {
                    let is_done = matches!(frame, BuildSseFrame::Done);
                    frames.push(frame);
                    if is_done {
                        self.done = true;
                        break;
                    }
                }
            } else {
                self.line_buf.push(b);
            }
        }
        frames
    }

    fn finish(&mut self) -> Vec<BuildSseFrame> {
        let mut frames = Vec::new();
        if self.done {
            return frames;
        }
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            if let Some(frame) = self.process_line(&line) {
                let is_done = matches!(frame, BuildSseFrame::Done);
                frames.push(frame);
                if is_done {
                    self.done = true;
                    return frames;
                }
            }
        }
        if let Some(frame) = self.dispatch_frame() {
            if matches!(frame, BuildSseFrame::Done) {
                self.done = true;
            }
            frames.push(frame);
        }
        frames
    }

    fn process_line(&mut self, line: &str) -> Option<BuildSseFrame> {
        if line.is_empty() {
            return self.dispatch_frame();
        }
        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            let name = rest.strip_prefix(' ').unwrap_or(rest).trim();
            if !name.is_empty() {
                self.event_name = Some(name.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            self.data_lines.push(value.to_string());
        }
        None
    }

    fn dispatch_frame(&mut self) -> Option<BuildSseFrame> {
        let name = self.event_name.take();
        if self.data_lines.is_empty() {
            return None;
        }
        let payload = self.data_lines.join("\n");
        self.data_lines.clear();
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed == "[DONE]" {
            return Some(BuildSseFrame::Done);
        }
        Some(BuildSseFrame::Event {
            name,
            data: trimmed.to_string(),
        })
    }
}

/// Async Server-Sent Events stream for `GET /v1/compute/images/builds/{buildId}/logs`.
pub struct BuildLogStream {
    response: reqwest::Response,
    parser: BuildSseParser,
    pending: VecDeque<BuildSseFrame>,
    eof: bool,
}

impl BuildLogStream {
    pub(crate) fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            parser: BuildSseParser::new(),
            pending: VecDeque::new(),
            eof: false,
        }
    }

    /// Yield the next [`BuildLogEvent`], or `None` once `[DONE]` or stream EOF is reached.
    pub async fn next(&mut self) -> Option<Result<BuildLogEvent, ClientError>> {
        loop {
            if let Some(frame) = self.pending.pop_front() {
                match frame {
                    BuildSseFrame::Done => {
                        self.eof = true;
                        return None;
                    }
                    BuildSseFrame::Event { name, data } => {
                        let event_lc = name.as_deref().map(str::to_ascii_lowercase);
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) {
                            if event_lc.as_deref() == Some("error")
                                || val.get("error").is_some_and(|e| !e.is_null())
                            {
                                let err_obj = val.get("error").unwrap_or(&val);
                                let msg = err_obj
                                    .as_str()
                                    .map(str::to_string)
                                    .or_else(|| {
                                        err_obj
                                            .get("message")
                                            .and_then(serde_json::Value::as_str)
                                            .map(str::to_string)
                                    })
                                    .or_else(|| {
                                        val.get("message")
                                            .and_then(serde_json::Value::as_str)
                                            .map(str::to_string)
                                    })
                                    .unwrap_or_else(|| "Build log stream error".to_string());
                                let code = err_obj
                                    .get("code")
                                    .or_else(|| val.get("code"))
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("BUILD_STREAM_ERROR")
                                    .to_string();
                                self.eof = true;
                                return Some(Err(ClientError::Api(ForwardApiError {
                                    status_code: 500,
                                    code,
                                    message: msg,
                                    request_id: None,
                                    retryable: false,
                                    retry_after_seconds: None,
                                    missing_scope: None,
                                })));
                            }
                            let mut parsed: BuildLogEvent = match serde_json::from_value(val) {
                                Ok(ev) => ev,
                                Err(err) => return Some(Err(ClientError::Json(err))),
                            };
                            if event_lc.as_deref() == Some("done") {
                                parsed.done = true;
                                self.eof = true;
                            } else if parsed.done {
                                self.eof = true;
                            }
                            return Some(Ok(parsed));
                        }
                        if event_lc.as_deref() == Some("error") {
                            self.eof = true;
                            return Some(Err(ClientError::Api(ForwardApiError {
                                status_code: 500,
                                code: "BUILD_STREAM_ERROR".to_string(),
                                message: data,
                                request_id: None,
                                retryable: false,
                                retry_after_seconds: None,
                                missing_scope: None,
                            })));
                        }
                        let is_done = event_lc.as_deref() == Some("done");
                        if is_done {
                            self.eof = true;
                        }
                        return Some(Ok(BuildLogEvent {
                            phase: name,
                            message: data,
                            done: is_done,
                            ..Default::default()
                        }));
                    }
                }
            }

            if self.eof || self.parser.is_done() {
                return None;
            }

            match self.response.chunk().await {
                Ok(Some(bytes)) => {
                    for frame in self.parser.push_bytes(&bytes) {
                        self.pending.push_back(frame);
                    }
                }
                Ok(None) => {
                    self.eof = true;
                    for frame in self.parser.finish() {
                        self.pending.push_back(frame);
                    }
                }
                Err(err) => {
                    self.eof = true;
                    return Some(Err(ClientError::Transport(err)));
                }
            }
        }
    }

    /// Drain all remaining events into a `Vec`.
    pub async fn collect_events(mut self) -> Result<Vec<BuildLogEvent>, ClientError> {
        let mut events = Vec::new();
        while let Some(item) = self.next().await {
            events.push(item?);
        }
        Ok(events)
    }
}

/// Validate a presigned upload URL fail-closed: require HTTPS except on explicit loopback hosts.
pub(crate) fn validate_presigned_upload_url(raw_url: &str) -> Result<url::Url, ClientError> {
    let parsed = url::Url::parse(raw_url.trim())
        .map_err(|_| ClientError::Config("Invalid presigned uploadUrl".to_string()))?;
    let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
        return Err(ClientError::Config(
            "Presigned uploadUrl is missing a host".to_string(),
        ));
    };
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]" | "::1");
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback => Ok(parsed),
        other => Err(ClientError::Config(format!(
            "Refusing insecure presigned uploadUrl scheme {other:?} for non-loopback host"
        ))),
    }
}

/// Strip query parameters and credentials from a URL before including it in diagnostic messages.
fn sanitize_url_for_log(parsed: &url::Url) -> String {
    let mut clean = parsed.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

/// Typed resource accessor for `/v1/compute/images/*` endpoints on `bff.fwdi.ai`.
#[derive(Clone, Copy)]
pub struct ImagesResource<'a> {
    client: &'a ForwardClient,
}

impl<'a> ImagesResource<'a> {
    pub(crate) fn new(client: &'a ForwardClient) -> Self {
        Self { client }
    }

    /// Create a remote Forward Fast Image build (`POST /v1/compute/images/builds`).
    ///
    /// When the response has `cache_hit == true`, the caller can skip uploading the context archive
    /// and starting the build.
    pub async fn create_build(
        &self,
        req: &CreateImageBuildRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CreateImageBuildResponse, ClientError> {
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .client
            .grid_request(
                Method::POST,
                "/v1/compute/images/builds",
                &[],
                Some(&body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    /// Stream a packed context archive directly from disk to a regional presigned `uploadUrl` via HTTP PUT
    /// without buffering the full archive into memory.
    ///
    /// Forward bearer tokens and control-plane grant envelopes are intentionally omitted on presigned
    /// object-store requests; only `Content-Length`, `Content-Type`, and server-supplied `uploadHeaders`
    /// are attached.
    pub async fn upload_context_presigned(
        &self,
        upload_url: &str,
        archive_path: &Path,
        content_type: &str,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<u64, ClientError> {
        let parsed_url = validate_presigned_upload_url(upload_url)?;
        let safe_target = sanitize_url_for_log(&parsed_url);

        let file = tokio::fs::File::open(archive_path).await.map_err(|e| {
            ClientError::Config(format!(
                "Failed opening context archive {}: {e}",
                archive_path.display()
            ))
        })?;
        let file_len = file
            .metadata()
            .await
            .map_err(|e| {
                ClientError::Config(format!(
                    "Failed inspecting context archive {}: {e}",
                    archive_path.display()
                ))
            })?
            .len();

        let mut headers = HeaderMap::new();
        let mut has_content_type = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if k.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hn, hv);
            }
        }
        if !has_content_type && let Ok(ct) = HeaderValue::from_str(content_type) {
            headers.insert(reqwest::header::CONTENT_TYPE, ct);
        }
        headers.insert(
            reqwest::header::CONTENT_LENGTH,
            HeaderValue::from_str(&file_len.to_string()).map_err(|e| {
                ClientError::Config(format!("Invalid archive content length {file_len}: {e}"))
            })?,
        );

        let resp = self
            .client
            .http_client()
            .put(parsed_url)
            .headers(headers)
            .body(reqwest::Body::from(file))
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    ClientError::Timeout(format!(
                        "Presigned context upload to {safe_target} timed out"
                    ))
                } else {
                    ClientError::Transport(e)
                }
            })?;

        let status = resp.status();
        if status.is_success() {
            return Ok(file_len);
        }
        let resp_headers = resp.headers().clone();
        let raw_body = resp.text().await.unwrap_or_default();
        Err(ForwardApiError::from_http(status.as_u16(), &resp_headers, &raw_body).into())
    }

    /// Start an uploaded image build (`POST /v1/compute/images/builds/{buildId}/start`).
    pub async fn start_build(
        &self,
        build_id: &str,
        req: Option<&StartImageBuildRequest>,
        idempotency_key: Option<&str>,
    ) -> Result<ImageBuildRecord, ClientError> {
        let bid = encode_path_segment(build_id, "build_id")?;
        let body = match req {
            Some(r) => Some(serde_json::to_value(r)?),
            None => None,
        };
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .client
            .grid_request(
                Method::POST,
                &format!("/v1/compute/images/builds/{bid}/start"),
                &[],
                body.as_ref(),
                &opts,
            )
            .await?;
        Ok(data)
    }

    /// Fetch build status and metadata (`GET /v1/compute/images/builds/{buildId}`).
    pub async fn get_build(&self, build_id: &str) -> Result<ImageBuildRecord, ClientError> {
        let bid = encode_path_segment(build_id, "build_id")?;
        let (data, _) = self
            .client
            .grid_request(
                Method::GET,
                &format!("/v1/compute/images/builds/{bid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Stream real-time build logs via SSE (`GET /v1/compute/images/builds/{buildId}/logs`).
    pub async fn stream_build_logs(&self, build_id: &str) -> Result<BuildLogStream, ClientError> {
        let bid = encode_path_segment(build_id, "build_id")?;
        let resp = self
            .client
            .grid_stream(
                Method::GET,
                &format!("/v1/compute/images/builds/{bid}/logs"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(BuildLogStream::new(resp))
    }

    /// Cancel an active image build (`POST /v1/compute/images/builds/{buildId}/cancel`).
    pub async fn cancel_build(
        &self,
        build_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<ImageBuildRecord, ClientError> {
        let bid = encode_path_segment(build_id, "build_id")?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .client
            .grid_request(
                Method::POST,
                &format!("/v1/compute/images/builds/{bid}/cancel"),
                &[],
                None,
                &opts,
            )
            .await?;
        Ok(data)
    }

    /// Convert an external OCI image eagerly into a signed Forward Fast Image (`POST /v1/compute/images/convert`).
    pub async fn convert(
        &self,
        req: &ConvertImageRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ConvertImageResponse, ClientError> {
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .client
            .grid_request(
                Method::POST,
                "/v1/compute/images/convert",
                &[],
                Some(&body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    /// List Forward Fast Images in the active organization (`GET /v1/compute/images`).
    pub async fn list(
        &self,
        query: Option<&ListImagesQuery>,
    ) -> Result<FastImageListResponse, ClientError> {
        let pairs = query.map(ListImagesQuery::to_pairs).unwrap_or_default();
        let (data, _) = self
            .client
            .grid_request(
                Method::GET,
                "/v1/compute/images",
                &pairs,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Inspect a Forward Fast Image by ID (`GET /v1/compute/images/{imageId}`).
    pub async fn get(&self, image_id: &str) -> Result<FastImageRecord, ClientError> {
        let iid = encode_path_segment(image_id, "image_id")?;
        let (data, _) = self
            .client
            .grid_request(
                Method::GET,
                &format!("/v1/compute/images/{iid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Replicate a Forward Fast Image to additional regions within residency policy
    /// (`POST /v1/compute/images/{imageId}/replicate`).
    pub async fn replicate(
        &self,
        image_id: &str,
        req: &ReplicateImageRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ReplicateImageResponse, ClientError> {
        let iid = encode_path_segment(image_id, "image_id")?;
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .client
            .grid_request(
                Method::POST,
                &format!("/v1/compute/images/{iid}/replicate"),
                &[],
                Some(&body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    /// Delete a Forward Fast Image (`DELETE /v1/compute/images/{imageId}`).
    pub async fn delete(&self, image_id: &str) -> Result<DeleteImageResponse, ClientError> {
        let iid = encode_path_segment(image_id, "image_id")?;
        let (raw, _) = self
            .client
            .grid_request_text(
                Method::DELETE,
                &format!("/v1/compute/images/{iid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(DeleteImageResponse {
                image_id: image_id.to_string(),
                deleted: true,
                status: Some("deleted".to_string()),
                extra: BTreeMap::new(),
            });
        }
        let mut parsed: DeleteImageResponse = serde_json::from_str(trimmed)?;
        if parsed.image_id.is_empty() {
            parsed.image_id = image_id.to_string();
        }
        Ok(parsed)
    }

    /// List curated Partition-A public base images (`GET /v1/compute/images/bases`).
    pub async fn list_bases(&self) -> Result<CuratedBaseImageListResponse, ClientError> {
        let (data, _) = self
            .client
            .grid_request(
                Method::GET,
                "/v1/compute/images/bases",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }
}

impl ForwardClient {
    /// Access the typed Forward Fast Images resource (`/v1/compute/images/*`).
    pub fn images(&self) -> ImagesResource<'_> {
        ImagesResource::new(self)
    }

    /// Convenience alias for `self.images().create_build(...)`.
    pub async fn create_image_build(
        &self,
        req: &CreateImageBuildRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CreateImageBuildResponse, ClientError> {
        self.images().create_build(req, idempotency_key).await
    }

    /// Convenience alias for `self.images().upload_context_presigned(...)`.
    pub async fn upload_image_context_presigned(
        &self,
        upload_url: &str,
        archive_path: &Path,
        content_type: &str,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<u64, ClientError> {
        self.images()
            .upload_context_presigned(upload_url, archive_path, content_type, extra_headers)
            .await
    }

    /// Convenience alias for `self.images().start_build(...)`.
    pub async fn start_image_build(
        &self,
        build_id: &str,
        req: Option<&StartImageBuildRequest>,
        idempotency_key: Option<&str>,
    ) -> Result<ImageBuildRecord, ClientError> {
        self.images()
            .start_build(build_id, req, idempotency_key)
            .await
    }

    /// Convenience alias for `self.images().get_build(...)`.
    pub async fn get_image_build(&self, build_id: &str) -> Result<ImageBuildRecord, ClientError> {
        self.images().get_build(build_id).await
    }

    /// Convenience alias for `self.images().stream_build_logs(...)`.
    pub async fn stream_image_build_logs(
        &self,
        build_id: &str,
    ) -> Result<BuildLogStream, ClientError> {
        self.images().stream_build_logs(build_id).await
    }

    /// Convenience alias for `self.images().cancel_build(...)`.
    pub async fn cancel_image_build(
        &self,
        build_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<ImageBuildRecord, ClientError> {
        self.images().cancel_build(build_id, idempotency_key).await
    }

    /// Convenience alias for `self.images().convert(...)`.
    pub async fn convert_image(
        &self,
        req: &ConvertImageRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ConvertImageResponse, ClientError> {
        self.images().convert(req, idempotency_key).await
    }

    /// Convenience alias for `self.images().list(...)`.
    pub async fn list_images(
        &self,
        query: Option<&ListImagesQuery>,
    ) -> Result<FastImageListResponse, ClientError> {
        self.images().list(query).await
    }

    /// Convenience alias for `self.images().get(...)`.
    pub async fn get_image(&self, image_id: &str) -> Result<FastImageRecord, ClientError> {
        self.images().get(image_id).await
    }

    /// Convenience alias for `self.images().replicate(...)`.
    pub async fn replicate_image(
        &self,
        image_id: &str,
        req: &ReplicateImageRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ReplicateImageResponse, ClientError> {
        self.images()
            .replicate(image_id, req, idempotency_key)
            .await
    }

    /// Convenience alias for `self.images().delete(...)`.
    pub async fn delete_image(&self, image_id: &str) -> Result<DeleteImageResponse, ClientError> {
        self.images().delete(image_id).await
    }

    /// Convenience alias for `self.images().list_bases(...)`.
    pub async fn list_image_bases(&self) -> Result<CuratedBaseImageListResponse, ClientError> {
        self.images().list_bases().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_secret_debug_never_exposes_secret_value() {
        let secret = BuildSecretSpec {
            id: "pypi_token".to_string(),
            value: "super_sensitive_token_value_999".to_string(),
        };
        let rendered = format!("{secret:?}");
        assert!(rendered.contains("pypi_token"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("super_sensitive_token_value_999"));
    }

    #[test]
    fn presigned_upload_url_enforces_https_except_loopback() {
        assert!(
            validate_presigned_upload_url("https://storage.googleapis.com/bucket/obj?sig=abc")
                .is_ok()
        );
        assert!(validate_presigned_upload_url("http://127.0.0.1:18080/upload").is_ok());
        assert!(validate_presigned_upload_url("http://localhost:9000/upload").is_ok());
        assert!(validate_presigned_upload_url("http://storage.googleapis.com/bucket/obj").is_err());
        assert!(validate_presigned_upload_url("ftp://example.com/obj").is_err());
    }

    #[test]
    fn build_sse_parser_handles_named_events_split_chunks_and_done() {
        let mut parser = BuildSseParser::new();
        let raw = concat!(
            "\u{feff}: keep-alive\r\n\r\n",
            "event: log\r\ndata: {\"phase\":\"buildkit\",\"message\":\"Step 1/3\"}\r\n\r\n",
            "event: done\ndata: {\"phase\":\"publish\",\"status\":\"ready\",\"message\":\"Published\"}\n\n",
            "data: [DONE]\n\n"
        );
        let mut frames = Vec::new();
        for chunk in raw.as_bytes().chunks(5) {
            frames.extend(parser.push_bytes(chunk));
        }
        frames.extend(parser.finish());
        assert_eq!(frames.len(), 3);
        assert!(matches!(
            &frames[0],
            BuildSseFrame::Event {
                name: Some(n),
                data
            } if n == "log" && data.contains("Step 1/3")
        ));
        assert!(matches!(
            &frames[1],
            BuildSseFrame::Event {
                name: Some(n),
                data
            } if n == "done" && data.contains("Published")
        ));
        assert_eq!(frames[2], BuildSseFrame::Done);
    }

    #[test]
    fn camel_case_serialization_matches_contract() {
        let req = CreateImageBuildRequest {
            name: Some("docling-ocr".to_string()),
            tag: Some("v1".to_string()),
            dockerfile: "Dockerfile".to_string(),
            dockerfile_sha256: "a".repeat(64),
            context_sha256: "b".repeat(64),
            context_size_bytes: Some(2048),
            context_content_type: Some("application/gzip".to_string()),
            platform: Some("linux/amd64".to_string()),
            compression_profile: CompressionProfile::FastBoot,
            chunk_size_bytes: Some(1_048_576),
            base_cache_hint: Some("ghcr.io/fwdi-ai/base:cuda12.8-torch2.7".to_string()),
            boot_profile: Some(BootProfileSpec {
                enabled: true,
                command: vec![
                    "python3".to_string(),
                    "-c".to_string(),
                    "import torch".to_string(),
                ],
                timeout_seconds: Some(15),
                extra_prefetch_paths: vec!["/app/**/*.py".to_string()],
            }),
            weights: vec![ExternalWeightModelSpec {
                id: "primary".to_string(),
                source: "hf://Qwen/Qwen3-8B@9c4a12e8f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6".to_string(),
                mount_path: "/models/qwen3-8b".to_string(),
                preload_mode: WeightPreloadMode::GpuHbmParallel,
            }],
            prewarm: Some(PrewarmSpec {
                enabled: true,
                target_skus: vec!["gcp-l4-1g".to_string()],
                readiness_probe: Some(PrewarmReadinessProbeSpec {
                    http_get: "/healthz".to_string(),
                    port: 8000,
                    timeout_seconds: Some(90),
                }),
            }),
            ..Default::default()
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["dockerfileSha256"], "a".repeat(64));
        assert_eq!(json["contextSha256"], "b".repeat(64));
        assert_eq!(json["compressionProfile"], "fast_boot");
        assert_eq!(json["chunkSizeBytes"], 1_048_576);
        assert_eq!(
            json["baseCacheHint"],
            "ghcr.io/fwdi-ai/base:cuda12.8-torch2.7"
        );
        assert_eq!(json["bootProfile"]["timeoutSeconds"], 15);
        assert_eq!(json["weights"][0]["preloadMode"], "gpu_hbm_parallel");
        assert_eq!(json["prewarm"]["targetSkus"][0], "gcp-l4-1g");
        assert_eq!(json["prewarm"]["readinessProbe"]["httpGet"], "/healthz");
    }
}
