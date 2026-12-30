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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
