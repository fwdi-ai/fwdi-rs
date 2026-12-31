use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Stable CLI exit codes matching the Forward Intelligence v1 conformance contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    Ok = 0,
    Error = 1,
    Usage = 2,
    Auth = 3,
    Entitlement = 4,
    NotFound = 5,
    Conflict = 6,
    RateLimited = 7,
    Transient = 8,
    Timeout = 9,
    AwaitingOwnerAgreement = 20,
    Incomplete = 22,
}

impl CliExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Mask a secret preserving at most 4 leading and 4 trailing characters.
pub fn mask_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.len() <= 8 {
        return "****".to_string();
    }
    format!("{}...{}", &trimmed[..4], &trimmed[trimmed.len() - 4..])
}

/// Redact Forward API keys (`fwk_*`, `axk_*`), service-account secrets (`fwsa_*`),
/// generic `sk_*` keys, and `Bearer ...` headers from free-form text.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Case-insensitive "Bearer " check
        if i + 7 <= bytes.len() && input[i..i + 7].eq_ignore_ascii_case("bearer ") {
            let mut j = i + 7;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'_' | b'-'))
            {
                j += 1;
            }
            if j - start >= 8 {
                out.push_str("Bearer ****");
                i = j;
                continue;
            }
        }

        let mut matched_prefix: Option<usize> = None;
        for prefix in ["fwsa_", "fwk_", "axk_", "sk_"] {
            if i + prefix.len() <= bytes.len()
                && input[i..i + prefix.len()].eq_ignore_ascii_case(prefix)
            {
                matched_prefix = Some(prefix.len());
                break;
            }
        }
        if let Some(plen) = matched_prefix {
            let mut j = i + plen;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
            {
                j += 1;
            }
            if j - (i + plen) >= 6 {
                out.push_str(&mask_secret(&input[i..j]));
                i = j;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Canonical Forward Intelligence Public API v1 error.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct ForwardApiError {
    pub status_code: u16,
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub retryable: bool,
    pub missing_scope: Option<String>,
    pub retry_after_seconds: Option<f64>,
}

impl ForwardApiError {
    pub fn cli_exit_code(&self) -> CliExitCode {
        match self.status_code {
            401 => CliExitCode::Auth,
            403 | 421 => CliExitCode::Entitlement,
            404 => CliExitCode::NotFound,
            409 | 412 => {
                if matches!(
                    self.code.as_str(),
                    "OWNER_AGREEMENT_REQUIRED" | "ACTION_AGREEMENT_NOT_APPROVED"
                ) {
                    CliExitCode::AwaitingOwnerAgreement
                } else {
                    CliExitCode::Conflict
                }
            }
            429 => CliExitCode::RateLimited,
            500..=599 => CliExitCode::Transient,
            400 | 422 => CliExitCode::Usage,
            _ => CliExitCode::Error,
        }
    }

    pub fn from_http(
        status_code: u16,
        headers: &reqwest::header::HeaderMap,
        raw_body: &str,
    ) -> Self {
        let mut request_id = headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut retry_after_seconds = headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);

        let mut code = String::new();
        let mut message = String::new();
        let mut retryable = matches!(status_code, 429 | 502 | 503 | 504);
        let mut missing_scope: Option<String> = None;

        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(raw_body)
        {
            if let Some(c) = map
                .get("code")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                code = c.to_string();
            }
            if let Some(m) = map
                .get("message")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                message = m.to_string();
            } else if let Some(d) = map
                .get("detail")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                message = d.to_string();
            }
            if let Some(serde_json::Value::Object(nested)) = map.get("detail") {
                if let Some(nc) = nested
                    .get("code")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && (code.is_empty() || code == "CONFLICT")
                {
                    code = nc.to_string();
                }
                if message.is_empty()
                    && let Some(nm) = nested
                        .get("message")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    message = nm.to_string();
                }
            }
            if let Some(rid) = map
                .get("requestId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                request_id = Some(rid.to_string());
            }
            if let Some(r) = map.get("retryable").and_then(|v| v.as_bool()) {
                retryable = r;
            }
            if let Some(ms) = map
                .get("missingScope")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                missing_scope = Some(ms.to_string());
            }
            if retry_after_seconds.is_none() {
                retry_after_seconds = map.get("retryAfterSeconds").and_then(|v| v.as_f64());
            }
        }

        if code.is_empty() {
            code = match status_code {
                400 | 422 => "VALIDATION_ERROR",
                401 => "AUTH_REQUIRED",
                403 => "INSUFFICIENT_ROLE",
                404 => "NOT_FOUND",
                409 => "CONFLICT",
                412 => "PRECONDITION_FAILED",
                421 => "RESIDENCY_MISDIRECTED",
                429 => "RATE_LIMITED",
                503 => "SERVICE_UNAVAILABLE",
                500..=599 => "INTERNAL_ERROR",
                _ => "HTTP_ERROR",
            }
            .to_string();
        }
        if message.is_empty() {
            let trimmed = raw_body.trim();
            message = if status_code == 421 && trimmed.is_empty() {
                "Organization Strict Home-Region Lock rejected cross-region execution. Route to your home regional endpoint (e.g. --endpoint-region eu) or enable cross-region opt-in in organization residency settings.".to_string()
            } else if trimmed.is_empty() {
                format!("HTTP {status_code}")
            } else {
                trimmed.chars().take(300).collect()
            };
        } else if status_code == 421 && !message.to_ascii_lowercase().contains("home") {
            message = format!(
                "{message} (Remediation: target your organization's home region via --endpoint-region / --target-region, or update Organization Residency settings.)"
            );
        }

        Self {
            status_code,
            code,
            message: redact_secrets(&message),
            request_id,
            retryable,
            missing_scope,
            retry_after_seconds,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Api(#[from] ForwardApiError),
    #[error("network error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("invalid response JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("operation timed out: {0}")]
    Timeout(String),
}

impl ClientError {
    pub fn cli_exit_code(&self) -> CliExitCode {
        match self {
            Self::Api(api) => api.cli_exit_code(),
            Self::Transport(e) if e.is_timeout() => CliExitCode::Timeout,
            Self::Transport(_) => CliExitCode::Transient,
            Self::Config(_) => CliExitCode::Usage,
            Self::Timeout(_) => CliExitCode::Timeout,
            Self::Json(_) => CliExitCode::Error,
        }
    }
}

/// Vendor-neutral storage tier for inference model weight caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightCacheTier {
    #[default]
    Auto,
    Standard,
    Performance,
    Extreme,
}

impl WeightCacheTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Standard => "standard",
            Self::Performance => "performance",
            Self::Extreme => "extreme",
        }
    }
}

impl std::fmt::Display for WeightCacheTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vendor-neutral storage tier for inference KV-cache offloading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KvOffloadTier {
    #[default]
    Auto,
    None,
    Extreme,
}

impl KvOffloadTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Extreme => "extreme",
        }
    }
}

impl std::fmt::Display for KvOffloadTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vendor-neutral storage configuration for inference model weight caching,
/// KV-cache offloading, LoRA adapter artifacts, and customer-managed encryption keys.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelStorageSpec {
    #[serde(default)]
    pub weight_cache_tier: WeightCacheTier,
    #[serde(default)]
    pub kv_offload_tier: KvOffloadTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lora_adapter_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmek_key_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentRecord {
    pub id: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub model_id: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub gpu_count: u32,
    #[serde(default)]
    pub tensor_parallel_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_len: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_replicas: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_replicas: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<ModelStorageSpec>,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub desired_generation: i64,
    #[serde(default)]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub desired_state: Option<String>,
    #[serde(default)]
    pub observed_state: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateDeploymentRequest {
    pub name: String,
    pub model_id: String,
    pub tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tensor_parallel_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_model_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_replicas: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_replicas: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placement: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<ModelStorageSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDeploymentRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tensor_parallel_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_model_len: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_replicas: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_replicas: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<ModelStorageSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentListResponse {
    pub deployments: Vec<DeploymentRecord>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

#[cfg(test)]
mod deployment_storage_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_storage_spec_defaults_and_full_round_trip() {
        let default_spec = ModelStorageSpec::default();
        assert_eq!(default_spec.weight_cache_tier, WeightCacheTier::Auto);
        assert_eq!(default_spec.kv_offload_tier, KvOffloadTier::Auto);
        assert_eq!(default_spec.lora_adapter_ref, None);
        assert_eq!(default_spec.cmek_key_uri, None);

        let default_json = serde_json::to_value(&default_spec).unwrap();
        assert_eq!(
            default_json,
            json!({
                "weightCacheTier": "auto",
                "kvOffloadTier": "auto",
            })
        );
        assert!(default_json.get("loraAdapterRef").is_none());
        assert!(default_json.get("cmekKeyUri").is_none());

        let from_empty: ModelStorageSpec = serde_json::from_value(json!({})).unwrap();
        assert_eq!(from_empty, default_spec);

        let long_cmek_uri = "kms://tenants/org-prod-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-v1/cryptoKeyVersions/42";
        assert!(
            long_cmek_uri.len() > 128,
            "test CMEK URI must exceed 128 chars (got {})",
            long_cmek_uri.len()
        );
        let pinned_lora_ref = "registry.example.internal/org/domain-adapter@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let full_spec = ModelStorageSpec {
            weight_cache_tier: WeightCacheTier::Extreme,
            kv_offload_tier: KvOffloadTier::Extreme,
            lora_adapter_ref: Some(pinned_lora_ref.to_string()),
            cmek_key_uri: Some(long_cmek_uri.to_string()),
        };

        let wire = serde_json::to_string(&full_spec).unwrap();
        let value: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(value["weightCacheTier"], "extreme");
        assert_eq!(value["kvOffloadTier"], "extreme");
        assert_eq!(value["loraAdapterRef"], pinned_lora_ref);
        assert_eq!(value["cmekKeyUri"], long_cmek_uri);

        let decoded: ModelStorageSpec = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, full_spec);

        for (raw, expected) in [
            ("auto", WeightCacheTier::Auto),
            ("standard", WeightCacheTier::Standard),
            ("performance", WeightCacheTier::Performance),
            ("extreme", WeightCacheTier::Extreme),
        ] {
            let parsed: WeightCacheTier = serde_json::from_value(json!(raw)).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(raw));
        }

        for (raw, expected) in [
            ("auto", KvOffloadTier::Auto),
            ("none", KvOffloadTier::None),
            ("extreme", KvOffloadTier::Extreme),
        ] {
            let parsed: KvOffloadTier = serde_json::from_value(json!(raw)).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!(raw));
        }

        let explicit_nulls: ModelStorageSpec = serde_json::from_value(json!({
            "weightCacheTier": "performance",
            "kvOffloadTier": "none",
            "loraAdapterRef": null,
            "cmekKeyUri": null,
        }))
        .unwrap();
        assert_eq!(
            explicit_nulls,
            ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Performance,
                kv_offload_tier: KvOffloadTier::None,
                lora_adapter_ref: None,
                cmek_key_uri: None,
            }
        );

        assert!(serde_json::from_value::<WeightCacheTier>(json!("unknown_tier")).is_err());
        assert!(serde_json::from_value::<KvOffloadTier>(json!("performance")).is_err());
    }

    #[test]
    fn create_and_update_deployment_request_storage_round_trip() {
        let minimal_create = CreateDeploymentRequest {
            name: "prod-llm".to_string(),
            model_id: "open/qwen3.8-flash".to_string(),
            tier: "dedicated".to_string(),
            ..Default::default()
        };
        let minimal_json = serde_json::to_value(&minimal_create).unwrap();
        assert!(minimal_json.get("storage").is_none());
        let decoded_min: CreateDeploymentRequest = serde_json::from_value(minimal_json).unwrap();
        assert_eq!(decoded_min, minimal_create);

        let long_cmek_uri = "kms://tenants/org-prod-01/locations/europe-west4/keyRings/inference-weights-keyring-eu/cryptoKeys/deployment-cmek-key-v2/cryptoKeyVersions/7";
        assert!(long_cmek_uri.len() > 128);
        let lora_ref = "org/support-lora@sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        let create_with_storage = CreateDeploymentRequest {
            name: "prod-llm-fast".to_string(),
            model_id: "open/qwen3.8-flash".to_string(),
            tier: "dedicated".to_string(),
            gpu_count: Some(4),
            tensor_parallel_size: Some(4),
            max_model_len: Some(65536),
            min_replicas: Some(1),
            max_replicas: Some(8),
            storage: Some(ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Performance,
                kv_offload_tier: KvOffloadTier::Extreme,
                lora_adapter_ref: Some(lora_ref.to_string()),
                cmek_key_uri: Some(long_cmek_uri.to_string()),
            }),
            ..Default::default()
        };
        let create_json = serde_json::to_value(&create_with_storage).unwrap();
        assert_eq!(create_json["maxModelLen"], 65536);
        assert_eq!(create_json["minReplicas"], 1);
        assert_eq!(create_json["maxReplicas"], 8);
        assert_eq!(create_json["storage"]["weightCacheTier"], "performance");
        assert_eq!(create_json["storage"]["kvOffloadTier"], "extreme");
        assert_eq!(create_json["storage"]["loraAdapterRef"], lora_ref);
        assert_eq!(create_json["storage"]["cmekKeyUri"], long_cmek_uri);
        let decoded_create: CreateDeploymentRequest = serde_json::from_value(create_json).unwrap();
        assert_eq!(decoded_create, create_with_storage);

        let empty_update = UpdateDeploymentRequest::default();
        let empty_update_json = serde_json::to_value(&empty_update).unwrap();
        assert_eq!(empty_update_json, json!({}));
        assert!(empty_update_json.get("storage").is_none());

        let update_with_storage = UpdateDeploymentRequest {
            max_model_len: Some(131072),
            min_replicas: Some(2),
            max_replicas: Some(16),
            storage: Some(ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Standard,
                kv_offload_tier: KvOffloadTier::None,
                lora_adapter_ref: Some(lora_ref.to_string()),
                cmek_key_uri: None,
            }),
            ..Default::default()
        };
        let update_json = serde_json::to_value(&update_with_storage).unwrap();
        assert_eq!(update_json["maxModelLen"], 131072);
        assert_eq!(update_json["minReplicas"], 2);
        assert_eq!(update_json["maxReplicas"], 16);
        assert_eq!(update_json["storage"]["weightCacheTier"], "standard");
        assert_eq!(update_json["storage"]["kvOffloadTier"], "none");
        assert_eq!(update_json["storage"]["loraAdapterRef"], lora_ref);
        assert!(update_json["storage"].get("cmekKeyUri").is_none());
        let decoded_update: UpdateDeploymentRequest = serde_json::from_value(update_json).unwrap();
        assert_eq!(decoded_update, update_with_storage);
    }

    #[test]
    fn deployment_record_round_trips_with_and_without_optional_fields() {
        // Legacy / minimal response without maxModelLen, minReplicas, maxReplicas, or storage
        let minimal_payload = json!({
            "id": "dep_legacy_1",
            "tenantId": "org_1",
            "name": "legacy-endpoint",
            "modelId": "open/qwen3.8-flash",
            "tier": "serverless",
            "status": "running",
            "gpuCount": 1,
            "tensorParallelSize": 1,
            "alias": "legacy-endpoint",
            "desiredGeneration": 1,
            "createdAt": "2026-12-30T00:00:00Z",
            "updatedAt": "2026-12-30T00:01:00Z",
            "futureServerField": "preserved"
        });
        let legacy: DeploymentRecord = serde_json::from_value(minimal_payload).unwrap();
        assert_eq!(legacy.id, "dep_legacy_1");
        assert_eq!(legacy.max_model_len, None);
        assert_eq!(legacy.min_replicas, None);
        assert_eq!(legacy.max_replicas, None);
        assert_eq!(legacy.storage, None);
        assert_eq!(
            legacy.extra.get("futureServerField"),
            Some(&json!("preserved"))
        );

        let legacy_reencoded = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_reencoded.get("maxModelLen").is_none());
        assert!(legacy_reencoded.get("minReplicas").is_none());
        assert!(legacy_reencoded.get("maxReplicas").is_none());
        assert!(legacy_reencoded.get("storage").is_none());
        let legacy_round_trip: DeploymentRecord = serde_json::from_value(legacy_reencoded).unwrap();
        assert_eq!(legacy_round_trip, legacy);

        // Full response with replica metadata and ModelStorageSpec
        let long_cmek_uri = "kms://tenants/org-prod-01/locations/us-central1/keyRings/inference-model-weights-keyring-primary/cryptoKeys/deployment-cmek-key-v1/cryptoKeyVersions/99";
        let lora_ref = "org/custom-adapter@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let full_payload = json!({
            "id": "dep_full_1",
            "tenantId": "org_1",
            "name": "fast-endpoint",
            "modelId": "open/qwen3.8-flash",
            "tier": "dedicated",
            "status": "running",
            "gpuCount": 8,
            "tensorParallelSize": 8,
            "maxModelLen": 131072,
            "minReplicas": 2,
            "maxReplicas": 12,
            "storage": {
                "weightCacheTier": "extreme",
                "kvOffloadTier": "extreme",
                "loraAdapterRef": lora_ref,
                "cmekKeyUri": long_cmek_uri
            },
            "alias": "fast-endpoint",
            "desiredGeneration": 3,
            "observedGeneration": 3,
            "createdAt": "2026-12-30T00:00:00Z",
            "updatedAt": "2026-12-30T00:05:00Z"
        });
        let full: DeploymentRecord = serde_json::from_value(full_payload).unwrap();
        assert_eq!(full.max_model_len, Some(131072));
        assert_eq!(full.min_replicas, Some(2));
        assert_eq!(full.max_replicas, Some(12));
        assert_eq!(
            full.storage,
            Some(ModelStorageSpec {
                weight_cache_tier: WeightCacheTier::Extreme,
                kv_offload_tier: KvOffloadTier::Extreme,
                lora_adapter_ref: Some(lora_ref.to_string()),
                cmek_key_uri: Some(long_cmek_uri.to_string()),
            })
        );
        // Typed fields must not spill into `extra`.
        assert!(!full.extra.contains_key("maxModelLen"));
        assert!(!full.extra.contains_key("minReplicas"));
        assert!(!full.extra.contains_key("maxReplicas"));
        assert!(!full.extra.contains_key("storage"));

        let full_reencoded = serde_json::to_string(&full).unwrap();
        let full_round_trip: DeploymentRecord = serde_json::from_str(&full_reencoded).unwrap();
        assert_eq!(full_round_trip, full);
    }
}
