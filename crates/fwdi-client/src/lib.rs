//! Official Rust SDK for Forward Intelligence (`api.fwdi.ai` & `bff.fwdi.ai`).

pub mod auth;
pub mod error;
pub mod generated;
pub mod resources;
pub mod streaming;

pub use auth::{
    AuthMode, DEFAULT_AUTH_URL, DEFAULT_K8S_SA_TOKEN_PATH, DynamicClientRegistrationResponse,
    OAuthTokenResponse, OidcProvider, PkcePair, TokenManager, build_localhost_redirect_uri,
    build_oauth_authorize_url, compute_pkce_s256_challenge, exchange_oauth_authorization_code,
    generate_oauth_state, generate_pkce_s256, refresh_oauth_token, register_oauth_client,
};
pub use error::{
    CliExitCode, ClientError, CreateDeploymentRequest, DeploymentListResponse, DeploymentRecord,
    ForwardApiError, KvOffloadTier, ModelStorageSpec, UpdateDeploymentRequest, WeightCacheTier,
    mask_secret, redact_secrets,
};
pub use generated::catalog::{
    CONTRACT_SHA256, CONTRACT_VERSION, OPERATIONS as CONTRACT_OPERATIONS, OperationMeta,
    find_operation as find_contract_operation, operations_by_area as contract_operations_by_area,
};
pub use generated::types::{HostTarget, SCHEMA_COUNT, TypedEnvelope};
pub use resources::{
    BootProfileSpec, BuildLogEvent, BuildLogStream, BuildSecretSpec, ClusterAuditLogsQuery,
    CompressionProfile, ConvertImageRequest, ConvertImageResponse, CreateBatchRequest,
    CreateFederationRuleRequest, CreateImageBuildRequest, CreateImageBuildResponse,
    CreateKeyRequest, CreateServiceAccountCredentialRequest, CreateServiceAccountRequest,
    CreateVolumeRequest, CuratedBaseImage, CuratedBaseImageListResponse, DelegateAgentRunRequest,
    DeleteImageResponse, EndpointProbeReport, EndpointProbeResult, EstimateAgentRunRequest,
    ExternalWeightModelSpec, FastImageListResponse, FastImagePolicy, FastImageRecord,
    ForkSandboxRequest, ImageBuildRecord, ImagesResource, ListImagesQuery,
    PrewarmReadinessProbeSpec, PrewarmSnapshotStatus, PrewarmSpec, RegionalRafsStatus,
    ReplicateImageRequest, ReplicateImageResponse, RotateKeyResult, StartImageBuildRequest,
    TrainingVolumeRecord, UpdateServiceAccountRequest, VolumeStorageTier, VolumeStorageTierGroup,
    WeightPreloadMode, validate_cidr, validate_cidr_allowlist,
    validate_compute_pod_create_allowlists, validate_compute_pod_tunnel_allowlists,
};
pub use streaming::{
    ByteDownloadStream, ChatCompletionChoiceDelta, ChatCompletionChunk, ChatCompletionStream,
    ChatDeltaMessage, SseEvent, SseParser,
};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_API_BASE_URL: &str = "https://api.fwdi.ai";
pub const DEFAULT_GRID_BASE_URL: &str = "https://bff.fwdi.ai";
pub const EU_API_BASE_URL: &str = "https://eu.api.fwdi.ai";
pub const EU_GRID_BASE_URL: &str = "https://eu.bff.fwdi.ai";
pub const TEST_API_BASE_URL: &str = "https://api.test.fwdi.ai";
pub const TEST_GRID_BASE_URL: &str = "https://bff.test.fwdi.ai";
pub const TEST_AUTH_URL: &str = "https://auth.test.fwdi.ai";
pub const EU_TEST_API_BASE_URL: &str = "https://eu.api.test.fwdi.ai";
pub const EU_TEST_GRID_BASE_URL: &str = "https://eu.bff.test.fwdi.ai";
const MAX_RETRY_AFTER_SECS: f64 = 60.0;

pub const TARGET_REGION_HEADER: &str = "x-fwdi-target-region";
pub const EXECUTION_REGION_HEADER: &str = "x-fwdi-execution-region";
pub const RESIDENCY_MODE_HEADER: &str = "x-fwdi-residency-mode";

/// Identifies whether requests originate from the Rust SDK or the CLI binary (`ENG-10324`).
/// Emits only client name and version in `User-Agent` (zero user or machine identifiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientSurface {
    #[default]
    Sdk,
    Cli,
}

impl ClientSurface {
    pub fn user_agent(self) -> &'static str {
        match self {
            Self::Sdk => concat!("fwdi-sdk-rust/", env!("CARGO_PKG_VERSION")),
            Self::Cli => concat!("fwdi-cli/", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// Audit headers returned by Gateway/Grid on admitted two-axis residency requests (`ENG-11160`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyAuditHeaders {
    pub execution_region: Option<String>,
    pub residency_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalEndpoints {
    pub canonical_region: &'static str,
    pub api_base_url: &'static str,
    pub grid_base_url: &'static str,
    pub auth_url: &'static str,
}

/// Resolve canonical regional `(api_base_url, grid_base_url)` endpoints for a residency/compute region
/// so EU/BR-EU home profiles default to `eu.api.fwdi.ai` / `eu.bff.fwdi.ai` without crossing US ingress.
pub fn resolve_regional_endpoints(
    region: &str,
    is_test_env: bool,
) -> Option<(&'static str, &'static str)> {
    match region.trim().to_ascii_lowercase().as_str() {
        "eu" | "eu-west-1" | "europe-west4" | "euw4" => Some(if is_test_env {
            ("https://eu.api.test.fwdi.ai", "https://eu.bff.test.fwdi.ai")
        } else {
            ("https://eu.api.fwdi.ai", "https://eu.bff.fwdi.ai")
        }),
        "us" | "us-west-2" | "us-central1" | "usc1" => Some(if is_test_env {
            ("https://api.test.fwdi.ai", "https://bff.test.fwdi.ai")
        } else {
            ("https://us.api.fwdi.ai", "https://us.bff.fwdi.ai")
        }),
        "br" | "sa-east-1" | "southamerica-east1" | "sae1" => Some(if is_test_env {
            ("https://br.api.test.fwdi.ai", "https://br.bff.test.fwdi.ai")
        } else {
            ("https://br.api.fwdi.ai", "https://br.bff.fwdi.ai")
        }),
        "apac" | "ap-northeast-1" | "asia-northeast1" | "asne1" => Some(if is_test_env {
            (
                "https://apac.api.test.fwdi.ai",
                "https://apac.bff.test.fwdi.ai",
            )
        } else {
            ("https://apac.api.fwdi.ai", "https://apac.bff.fwdi.ai")
        }),
        _ => None,
    }
}

/// Resolve an explicit residency preset (`us`, `eu`, `br`, `apac`, `us-central1`, `europe-west4`,
/// `us-test`, `eu-test`, `br-test`, `apac-test`) into its authoritative API, control-plane, and auth URLs.
pub fn resolve_endpoint_preset(region: &str) -> Result<RegionalEndpoints, ClientError> {
    match region.trim().to_ascii_lowercase().as_str() {
        "us" | "us-central1" | "usc1" | "us-prod" | "prod" => Ok(RegionalEndpoints {
            canonical_region: "us-central1",
            api_base_url: DEFAULT_API_BASE_URL,
            grid_base_url: DEFAULT_GRID_BASE_URL,
            auth_url: DEFAULT_AUTH_URL,
        }),
        "eu" | "europe-west4" | "euw4" | "eu-prod" => Ok(RegionalEndpoints {
            canonical_region: "europe-west4",
            api_base_url: EU_API_BASE_URL,
            grid_base_url: EU_GRID_BASE_URL,
            auth_url: DEFAULT_AUTH_URL,
        }),
        "br" | "southamerica-east1" | "sae1" | "br-prod" => Ok(RegionalEndpoints {
            canonical_region: "southamerica-east1",
            api_base_url: "https://br.api.fwdi.ai",
            grid_base_url: "https://br.bff.fwdi.ai",
            auth_url: DEFAULT_AUTH_URL,
        }),
        "apac" | "asia-northeast1" | "asne1" | "apac-prod" => Ok(RegionalEndpoints {
            canonical_region: "asia-northeast1",
            api_base_url: "https://apac.api.fwdi.ai",
            grid_base_url: "https://apac.bff.fwdi.ai",
            auth_url: DEFAULT_AUTH_URL,
        }),
        "us-test" | "test" | "usc1-test" | "us-central1-test" => Ok(RegionalEndpoints {
            canonical_region: "us-central1-test",
            api_base_url: TEST_API_BASE_URL,
            grid_base_url: TEST_GRID_BASE_URL,
            auth_url: TEST_AUTH_URL,
        }),
        "eu-test" | "euw4-test" | "europe-west4-test" => Ok(RegionalEndpoints {
            canonical_region: "europe-west4-test",
            api_base_url: EU_TEST_API_BASE_URL,
            grid_base_url: EU_TEST_GRID_BASE_URL,
            auth_url: TEST_AUTH_URL,
        }),
        "br-test" | "sae1-test" | "southamerica-east1-test" => Ok(RegionalEndpoints {
            canonical_region: "southamerica-east1-test",
            api_base_url: "https://br.api.test.fwdi.ai",
            grid_base_url: "https://br.bff.test.fwdi.ai",
            auth_url: TEST_AUTH_URL,
        }),
        "apac-test" | "asne1-test" | "asia-northeast1-test" => Ok(RegionalEndpoints {
            canonical_region: "asia-northeast1-test",
            api_base_url: "https://apac.api.test.fwdi.ai",
            grid_base_url: "https://apac.bff.test.fwdi.ai",
            auth_url: TEST_AUTH_URL,
        }),
        other => Err(ClientError::Config(format!(
            "Unsupported region {other:?}; expected one of: us, eu, br, apac, us-central1, europe-west4, us-test, eu-test"
        ))),
    }
}

pub type SleepHook = Arc<dyn Fn(Duration) + Send + Sync>;

#[derive(Clone, Default)]
pub struct RequestOptions {
    pub idempotency_key: Option<String>,
    pub if_match: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub idempotent: bool,
}

#[derive(Clone)]
pub struct ForwardClientConfig {
    pub api_base_url: String,
    pub grid_base_url: String,
    pub auth_url: String,
    pub api_audience: Option<String>,
    pub grid_audience: Option<String>,
    pub org_id: Option<String>,
    pub act_for_org: Option<String>,
    pub action_request_id: Option<String>,
    /// Optional signed commercial entitlement grant envelope sent as `X-Fwdi-Grant-Envelope`
    /// strictly on control-plane (`bff.fwdi.ai`) requests.
    pub grant_envelope: Option<String>,
    /// Optional explicit customer-chosen execution region or `"global"` sent as `X-Fwdi-Target-Region` (`ENG-11160`).
    pub target_region: Option<String>,
    /// Client surface controlling `User-Agent` (`fwdi-sdk-rust/<ver>` vs `fwdi-cli/<ver>`; `ENG-10324`).
    pub client_surface: ClientSurface,
    pub auth: AuthMode,
    /// Optional separate control-plane credential (`bff.fwdi.ai` / `auth.fwdi.ai`) when both an
    /// inference API key and a human/OAuth session token are configured simultaneously.
    pub control_plane_auth: Option<AuthMode>,
    pub max_attempts: usize,
    pub timeout: Duration,
    pub sleep_hook: Option<SleepHook>,
    pub skip_real_sleep: bool,
}

impl Default for ForwardClientConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            grid_base_url: DEFAULT_GRID_BASE_URL.to_string(),
            auth_url: DEFAULT_AUTH_URL.to_string(),
            api_audience: None,
            grid_audience: None,
            org_id: None,
            act_for_org: None,
            action_request_id: None,
            grant_envelope: None,
            target_region: None,
            client_surface: ClientSurface::Sdk,
            auth: AuthMode::None,
            control_plane_auth: None,
            max_attempts: 3,
            timeout: Duration::from_secs(180),
            sleep_hook: None,
            skip_real_sleep: false,
        }
    }
}

#[derive(Clone)]
pub struct ForwardClient {
    pub(crate) http: Client,
    tokens: TokenManager,
    control_plane_tokens: Option<TokenManager>,
    pub(crate) api_base_url: String,
    pub(crate) grid_base_url: String,
    pub(crate) auth_url: String,
    pub(crate) api_audience: String,
    pub(crate) grid_audience: String,
    pub(crate) org_id: Option<String>,
    pub(crate) act_for_org: Option<String>,
    pub(crate) action_request_id: Option<String>,
    pub(crate) grant_envelope: Option<String>,
    pub(crate) target_region: Option<String>,
    last_residency: Arc<std::sync::Mutex<Option<ResidencyAuditHeaders>>>,
    max_attempts: usize,
    sleep_hook: Option<SleepHook>,
    pub(crate) skip_real_sleep: bool,
}

impl ForwardClient {
    pub fn new(cfg: ForwardClientConfig) -> Result<Self, ClientError> {
        let http = Client::builder()
            .timeout(cfg.timeout)
            .user_agent(cfg.client_surface.user_agent())
            .build()?;
        let api_base_url = cfg.api_base_url.trim_end_matches('/').to_string();
        let grid_base_url = cfg.grid_base_url.trim_end_matches('/').to_string();
        let auth_url = cfg.auth_url.trim_end_matches('/').to_string();
        let api_audience = cfg.api_audience.unwrap_or_else(|| api_base_url.clone());
        let grid_audience = cfg.grid_audience.unwrap_or_else(|| grid_base_url.clone());
        let tokens = TokenManager::new(cfg.auth, http.clone());
        let control_plane_tokens = cfg
            .control_plane_auth
            .map(|cp_auth| TokenManager::new(cp_auth, http.clone()));
        Ok(Self {
            http,
            tokens,
            control_plane_tokens,
            api_base_url,
            grid_base_url,
            auth_url,
            api_audience,
            grid_audience,
            org_id: cfg.org_id,
            act_for_org: cfg
                .act_for_org
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            action_request_id: cfg
                .action_request_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            grant_envelope: cfg
                .grant_envelope
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            target_region: cfg
                .target_region
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            last_residency: Arc::new(std::sync::Mutex::new(None)),
            max_attempts: cfg.max_attempts.max(1),
            sleep_hook: cfg.sleep_hook,
            skip_real_sleep: cfg.skip_real_sleep,
        })
    }

    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    pub fn grid_base_url(&self) -> &str {
        &self.grid_base_url
    }

    pub fn auth_url(&self) -> &str {
        &self.auth_url
    }

    pub fn org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }

    pub fn target_region(&self) -> Option<&str> {
        self.target_region.as_deref()
    }

    /// Return a cloned client configured with explicit `X-Fwdi-Target-Region` (`ENG-11160`).
    pub fn with_target_region(&self, target_region: Option<&str>) -> Self {
        let mut cloned = self.clone();
        cloned.target_region = target_region
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        cloned
    }

    /// Return the last observed `X-Fwdi-Execution-Region` and `X-Fwdi-Residency-Mode` response headers.
    pub fn last_residency_headers(&self) -> Option<ResidencyAuditHeaders> {
        self.last_residency.lock().ok().and_then(|g| g.clone())
    }

    /// Return a cloned client configured with `X-Fwdi-Act-For-Org` and optional `X-Fwdi-Action-Request-Id`.
    pub fn with_acting_for(
        &self,
        owner_org_id: Option<&str>,
        action_request_id: Option<&str>,
    ) -> Self {
        let mut cloned = self.clone();
        cloned.act_for_org = owner_org_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        cloned.action_request_id = action_request_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        cloned
    }

    pub fn http_client(&self) -> &Client {
        &self.http
    }

    pub(crate) async fn sleep_duration(&self, dur: Duration) {
        if let Some(hook) = &self.sleep_hook {
            hook(dur);
        }
        if !self.skip_real_sleep && !dur.is_zero() {
            tokio::time::sleep(dur).await;
        }
    }

    fn build_url(
        base_url: &str,
        path: &str,
        query: &[(String, String)],
    ) -> Result<url::Url, ClientError> {
        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut url = url::Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), clean_path))
            .map_err(|e| ClientError::Config(format!("Invalid request URL: {e}")))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn build_base_headers(&self, accept: &'static str, opts: &RequestOptions) -> HeaderMap {
        let mut base_headers = HeaderMap::new();
        base_headers.insert("accept", HeaderValue::from_static(accept));
        if let Some(org) = &self.org_id
            && let Ok(val) = HeaderValue::from_str(org)
        {
            base_headers.insert("x-organization-id", val);
        }
        if let Some(owner) = &self.act_for_org
            && let Ok(val) = HeaderValue::from_str(owner)
        {
            base_headers.insert("x-fwdi-act-for-org", val);
        }
        if let Some(req_id) = &self.action_request_id
            && let Ok(val) = HeaderValue::from_str(req_id)
        {
            base_headers.insert("x-fwdi-action-request-id", val);
        }
        if let Some(target_region) = &self.target_region
            && let Ok(val) = HeaderValue::from_str(target_region)
        {
            base_headers.insert(TARGET_REGION_HEADER, val);
        }
        if let Some(if_match) = &opts.if_match
            && let Ok(val) = HeaderValue::from_str(if_match)
        {
            base_headers.insert("if-match", val);
        }
        for (k, v) in &opts.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                base_headers.insert(hn, hv);
            }
        }
        if opts.idempotent && !base_headers.contains_key("idempotency-key") {
            let key = opts
                .idempotency_key
                .clone()
                .unwrap_or_else(|| format!("fwdi-{}", Uuid::new_v4().simple()));
            if let Ok(val) = HeaderValue::from_str(&key) {
                base_headers.insert("idempotency-key", val);
            }
        } else if let Some(key) = &opts.idempotency_key
            && let Ok(val) = HeaderValue::from_str(key)
        {
            base_headers.insert("idempotency-key", val);
        }
        base_headers
    }

    fn tokens_for_base(&self, base_url: &str) -> &TokenManager {
        let trimmed = base_url.trim_end_matches('/');
        if trimmed != self.api_base_url
            && let Some(cp) = &self.control_plane_tokens
        {
            return cp;
        }
        &self.tokens
    }

    fn resolve_host(&self, target: HostTarget) -> (&str, &str) {
        match target {
            HostTarget::Grid => (&self.grid_base_url, &self.grid_audience),
            HostTarget::Api => (&self.api_base_url, &self.api_audience),
            HostTarget::Auth => (&self.auth_url, &self.auth_url),
        }
    }

    /// Execute an HTTP request against a specific host/audience returning raw response text,
    /// obeying canonical retry (`Retry-After`), `Idempotency-Key` preservation, and `ForwardApiError`.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_text(
        &self,
        base_url: &str,
        audience: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(String, HeaderMap), ClientError> {
        let can_retry = matches!(
            method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE
        ) || opts.idempotent;
        let url = Self::build_url(base_url, path, query)?;
        let mut base_headers = self.build_base_headers("application/json", opts);
        if base_url.trim_end_matches('/') == self.grid_base_url
            && let Some(env_tok) = &self.grant_envelope
            && let Ok(val) = HeaderValue::from_str(env_tok)
        {
            base_headers.insert("x-fwdi-grant-envelope", val);
        }
        let token_mgr = self.tokens_for_base(base_url);

        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            attempt += 1;
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .headers(base_headers.clone());
            if let Some(token) = token_mgr.get_bearer_token(audience, refreshed).await? {
                req = req.bearer_auth(token);
            }
            if let Some(json_body) = body {
                req = req.json(json_body);
            } else if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
                req = req.header("content-length", "0").body(Vec::<u8>::new());
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let is_transient_transport =
                        e.is_connect() || e.is_timeout() || e.is_request() || e.is_body();
                    if can_retry && is_transient_transport && attempt < self.max_attempts {
                        let base_ms = (500u64 << (attempt - 1)).min(10_000);
                        let jitter_ms = (attempt as u64 * 137) % 250;
                        self.sleep_duration(Duration::from_millis(base_ms + jitter_ms))
                            .await;
                        continue;
                    }
                    return Err(e.into());
                }
            };
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let exec_region = resp_headers
                .get(EXECUTION_REGION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let res_mode = resp_headers
                .get(RESIDENCY_MODE_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            if (exec_region.is_some() || res_mode.is_some())
                && let Ok(mut guard) = self.last_residency.lock()
            {
                *guard = Some(ResidencyAuditHeaders {
                    execution_region: exec_region,
                    residency_mode: res_mode,
                });
            }
            let raw_body = resp.text().await?;

            if status.is_success() {
                return Ok((raw_body, resp_headers));
            }

            if status.as_u16() == 401
                && token_mgr.is_refreshable()
                && !refreshed
                && attempt < self.max_attempts
            {
                refreshed = true;
                continue;
            }

            let err = ForwardApiError::from_http(status.as_u16(), &resp_headers, &raw_body);
            let is_transient = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            if can_retry && err.retryable && is_transient && attempt < self.max_attempts {
                let delay = match err.retry_after_seconds {
                    Some(sec) => Duration::from_secs_f64(sec.clamp(0.0, MAX_RETRY_AFTER_SECS)),
                    None => {
                        let base_ms = (500u64 << (attempt - 1)).min(10_000);
                        let jitter_ms = (attempt as u64 * 137) % 250;
                        Duration::from_millis(base_ms + jitter_ms)
                    }
                };
                self.sleep_duration(delay).await;
                continue;
            }

            return Err(err.into());
        }
    }

    /// Execute an HTTP request against a specific host/audience returning raw response bytes.
    pub async fn execute_bytes(
        &self,
        base_url: &str,
        audience: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        opts: &RequestOptions,
    ) -> Result<(Vec<u8>, HeaderMap), ClientError> {
        let can_retry = matches!(
            method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE
        ) || opts.idempotent;
        let url = Self::build_url(base_url, path, query)?;
        let base_headers = self.build_base_headers("*/*", opts);
        let token_mgr = self.tokens_for_base(base_url);

        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            attempt += 1;
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .headers(base_headers.clone());
            if let Some(token) = token_mgr.get_bearer_token(audience, refreshed).await? {
                req = req.bearer_auth(token);
            }
            if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
                req = req.header("content-length", "0").body(Vec::<u8>::new());
            }

            let resp = req.send().await?;
            let status = resp.status();
            let resp_headers = resp.headers().clone();

            if status.is_success() {
                let bytes = resp.bytes().await?.to_vec();
                return Ok((bytes, resp_headers));
            }

            let raw_body = resp.text().await?;
            if status.as_u16() == 401
                && self.tokens.is_refreshable()
                && !refreshed
                && attempt < self.max_attempts
            {
                refreshed = true;
                continue;
            }

            let err = ForwardApiError::from_http(status.as_u16(), &resp_headers, &raw_body);
            let is_transient = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            if can_retry && err.retryable && is_transient && attempt < self.max_attempts {
                let delay = match err.retry_after_seconds {
                    Some(sec) => Duration::from_secs_f64(sec.max(0.0)),
                    None => Duration::from_millis((500u64 << (attempt - 1)).min(10_000)),
                };
                self.sleep_duration(delay).await;
                continue;
            }

            return Err(err.into());
        }
    }

    /// Execute an HTTP request against a specific host/audience with canonical
    /// retry (`Retry-After`), `Idempotency-Key` preservation, and `ForwardApiError` parsing.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_json<T: DeserializeOwned>(
        &self,
        base_url: &str,
        audience: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(T, HeaderMap), ClientError> {
        let (raw_body, resp_headers) = self
            .execute_text(base_url, audience, method, path, query, body, opts)
            .await?;
        let parsed: T = serde_json::from_str(&raw_body)?;
        Ok((parsed, resp_headers))
    }

    /// Execute a multipart/form-data file upload against the control plane (`bff.fwdi.ai`).
    pub(crate) async fn grid_multipart_upload<T: DeserializeOwned>(
        &self,
        path: &str,
        filename: &str,
        content: Vec<u8>,
        fields: &[(&str, &str)],
        opts: &RequestOptions,
    ) -> Result<(T, HeaderMap), ClientError> {
        let url = Self::build_url(&self.grid_base_url, path, &[])?;
        let base_headers = self.build_base_headers("application/json", opts);
        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            attempt += 1;
            let file_part =
                reqwest::multipart::Part::bytes(content.clone()).file_name(filename.to_string());
            let mut form = reqwest::multipart::Form::new().part("file", file_part);
            for (k, v) in fields {
                form = form.text((*k).to_string(), (*v).to_string());
            }

            let mut req = self
                .http
                .post(url.clone())
                .headers(base_headers.clone())
                .multipart(form);
            if let Some(token) = self
                .tokens
                .get_bearer_token(&self.grid_audience, refreshed)
                .await?
            {
                req = req.bearer_auth(token);
            }

            let resp = req.send().await?;
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let raw_body = resp.text().await?;

            if status.is_success() {
                let parsed: T = serde_json::from_str(&raw_body)?;
                return Ok((parsed, resp_headers));
            }

            if status.as_u16() == 401
                && self.tokens.is_refreshable()
                && !refreshed
                && attempt < self.max_attempts
            {
                refreshed = true;
                continue;
            }

            let err = ForwardApiError::from_http(status.as_u16(), &resp_headers, &raw_body);
            let is_transient = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            if opts.idempotent && err.retryable && is_transient && attempt < self.max_attempts {
                let delay = match err.retry_after_seconds {
                    Some(sec) => Duration::from_secs_f64(sec.max(0.0)),
                    None => Duration::from_millis((500u64 << (attempt - 1)).min(10_000)),
                };
                self.sleep_duration(delay).await;
                continue;
            }
            return Err(err.into());
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_stream(
        &self,
        base_url: &str,
        audience: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<reqwest::Response, ClientError> {
        let url = Self::build_url(base_url, path, query)?;
        let mut base_headers = self.build_base_headers("text/event-stream", opts);
        if base_url.trim_end_matches('/') == self.grid_base_url
            && let Some(env_tok) = &self.grant_envelope
            && let Ok(val) = HeaderValue::from_str(env_tok)
        {
            base_headers.insert("x-fwdi-grant-envelope", val);
        }
        let token_mgr = self.tokens_for_base(base_url);
        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            attempt += 1;
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .headers(base_headers.clone());
            if let Some(token) = token_mgr.get_bearer_token(audience, refreshed).await? {
                req = req.bearer_auth(token);
            }
            if let Some(json_body) = body {
                req = req.json(json_body);
            } else if matches!(method, Method::POST | Method::PUT | Method::PATCH) {
                req = req.header("content-length", "0").body(Vec::<u8>::new());
            }

            let resp = req.send().await?;
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            let exec_region = resp_headers
                .get(EXECUTION_REGION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let res_mode = resp_headers
                .get(RESIDENCY_MODE_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            if (exec_region.is_some() || res_mode.is_some())
                && let Ok(mut guard) = self.last_residency.lock()
            {
                *guard = Some(ResidencyAuditHeaders {
                    execution_region: exec_region,
                    residency_mode: res_mode,
                });
            }
            if status.is_success() {
                return Ok(resp);
            }

            let raw_body = resp.text().await?;
            if status.as_u16() == 401
                && token_mgr.is_refreshable()
                && !refreshed
                && attempt < self.max_attempts
            {
                refreshed = true;
                continue;
            }
            return Err(
                ForwardApiError::from_http(status.as_u16(), &resp_headers, &raw_body).into(),
            );
        }
    }

    pub(crate) async fn grid_stream(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<reqwest::Response, ClientError> {
        self.execute_stream(
            &self.grid_base_url,
            &self.grid_audience,
            method,
            path,
            query,
            body,
            opts,
        )
        .await
    }

    pub async fn grid_request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(T, HeaderMap), ClientError> {
        self.execute_json(
            &self.grid_base_url,
            &self.grid_audience,
            method,
            path,
            query,
            body,
            opts,
        )
        .await
    }

    pub async fn grid_request_text(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(String, HeaderMap), ClientError> {
        self.execute_text(
            &self.grid_base_url,
            &self.grid_audience,
            method,
            path,
            query,
            body,
            opts,
        )
        .await
    }

    pub async fn grid_request_bytes(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        opts: &RequestOptions,
    ) -> Result<(Vec<u8>, HeaderMap), ClientError> {
        self.execute_bytes(
            &self.grid_base_url,
            &self.grid_audience,
            method,
            path,
            query,
            opts,
        )
        .await
    }

    pub async fn api_request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(T, HeaderMap), ClientError> {
        self.execute_json(
            &self.api_base_url,
            &self.api_audience,
            method,
            path,
            query,
            body,
            opts,
        )
        .await
    }

    pub async fn auth_request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<(T, HeaderMap), ClientError> {
        self.execute_json(
            &self.auth_url,
            &self.auth_url,
            method,
            path,
            query,
            body,
            opts,
        )
        .await
    }

    /// Execute a generated contract operation returning a JSON value (or `{}` on 204 / empty body).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_generated_json(
        &self,
        target: HostTarget,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        idempotent: bool,
        opts: Option<&RequestOptions>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut effective = opts.cloned().unwrap_or_default();
        if idempotent {
            effective.idempotent = true;
        }
        let (base, aud) = self.resolve_host(target);
        let (raw, _headers) = self
            .execute_text(base, aud, method, path, query, body, &effective)
            .await?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(serde_json::json!({}));
        }
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(v) => Ok(v),
            Err(_) => Ok(serde_json::Value::String(raw)),
        }
    }

    /// Execute a generated binary download operation returning raw bytes.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_generated_bytes(
        &self,
        target: HostTarget,
        method: Method,
        path: &str,
        query: &[(String, String)],
        idempotent: bool,
        opts: Option<&RequestOptions>,
    ) -> Result<Vec<u8>, ClientError> {
        let mut effective = opts.cloned().unwrap_or_default();
        if idempotent {
            effective.idempotent = true;
        }
        let (base, aud) = self.resolve_host(target);
        let (bytes, _headers) = self
            .execute_bytes(base, aud, method, path, query, &effective)
            .await?;
        Ok(bytes)
    }

    /// Open a streaming binary download without loading the entire response into memory.
    pub async fn download_stream(
        &self,
        target: HostTarget,
        path: &str,
        query: &[(String, String)],
        opts: &RequestOptions,
    ) -> Result<ByteDownloadStream, ClientError> {
        let (base, aud) = self.resolve_host(target);
        let url = Self::build_url(base, path, query)?;
        let base_headers = self.build_base_headers("*/*", opts);
        let token_mgr = self.tokens_for_base(base);
        let mut req = self.http.request(Method::GET, url).headers(base_headers);
        if let Some(token) = token_mgr.get_bearer_token(aud, false).await? {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(ByteDownloadStream::new(resp));
        }
        let hdrs = resp.headers().clone();
        let body = resp.text().await?;
        Err(ForwardApiError::from_http(status.as_u16(), &hdrs, &body).into())
    }

    /// Contract-driven lifecycle poller honoring `X-Poll-After`, terminal states, and awaiting-human states.
    pub async fn wait_for_lifecycle(
        &self,
        target: HostTarget,
        path: &str,
        terminal_states: &[&str],
        awaiting_human_states: &[&str],
        max_polls: usize,
    ) -> Result<(serde_json::Value, usize, bool), ClientError> {
        let (base, aud) = self.resolve_host(target);
        let mut polls = 0usize;
        while polls < max_polls {
            polls += 1;
            let (doc, headers): (serde_json::Value, HeaderMap) = self
                .execute_json(
                    base,
                    aud,
                    Method::GET,
                    path,
                    &[],
                    None,
                    &RequestOptions::default(),
                )
                .await?;
            let status_lc = doc
                .get("status")
                .or_else(|| doc.get("observedState"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if awaiting_human_states
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&status_lc))
            {
                return Ok((doc, polls, true));
            }
            if terminal_states
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&status_lc))
            {
                return Ok((doc, polls, false));
            }
            let poll_sec = headers
                .get("x-poll-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(1.0)
                .max(0.0);
            self.sleep_duration(Duration::from_secs_f64(poll_sec)).await;
        }
        Err(ClientError::Timeout(format!(
            "Resource {path} did not reach terminal state after {max_polls} polls"
        )))
    }

    // ---- Deployments (Control Plane: bff.fwdi.ai) ----

    pub async fn list_deployments(
        &self,
        external_id: Option<&str>,
        labels: &BTreeMap<String, String>,
        limit: Option<u32>,
        after: Option<&str>,
    ) -> Result<DeploymentListResponse, ClientError> {
        let mut query = Vec::new();
        if let Some(ext) = external_id {
            query.push(("externalId".to_string(), ext.to_string()));
        }
        for (k, v) in labels {
            query.push(("label".to_string(), format!("{k}={v}")));
        }
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        if let Some(cur) = after {
            query.push(("after".to_string(), cur.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/deployments",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn paginate_deployments(
        &self,
        external_id: Option<&str>,
        labels: &BTreeMap<String, String>,
        page_size: u32,
    ) -> Result<(Vec<DeploymentRecord>, usize), ClientError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let page = self
                .list_deployments(external_id, labels, Some(page_size), cursor.as_deref())
                .await?;
            pages += 1;
            all.extend(page.deployments);
            if !page.has_more {
                break;
            }
            match page.next_cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok((all, pages))
    }

    pub async fn get_deployment(&self, id: &str) -> Result<DeploymentRecord, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/deployments/{id}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_deployment(
        &self,
        req: &CreateDeploymentRequest,
        idempotency_key: Option<String>,
    ) -> Result<DeploymentRecord, ClientError> {
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/deployments", &[], Some(&body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn update_deployment(
        &self,
        id: &str,
        req: &UpdateDeploymentRequest,
        if_match: Option<String>,
    ) -> Result<DeploymentRecord, ClientError> {
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            if_match,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::PATCH,
                &format!("/v1/deployments/{id}"),
                &[],
                Some(&body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_deployment(
        &self,
        id: &str,
        if_match: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            if_match,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/deployments/{id}"),
                &[],
                None,
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn reconcile_deployment(&self, id: &str) -> Result<DeploymentRecord, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/deployments/{id}/reconcile"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn wait_for_deployment(
        &self,
        id: &str,
        terminal_states: &[&str],
        max_polls: usize,
    ) -> Result<(DeploymentRecord, usize), ClientError> {
        let mut polls = 0usize;
        while polls < max_polls {
            polls += 1;
            let (dep, headers): (DeploymentRecord, HeaderMap) = self
                .grid_request(
                    Method::GET,
                    &format!("/v1/deployments/{id}"),
                    &[],
                    None,
                    &RequestOptions::default(),
                )
                .await?;
            let status_lc = dep.status.trim().to_ascii_lowercase();
            if terminal_states
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&status_lc))
            {
                return Ok((dep, polls));
            }
            let poll_sec = headers
                .get("x-poll-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(1.0)
                .max(0.0);
            self.sleep_duration(Duration::from_secs_f64(poll_sec)).await;
        }
        Err(ClientError::Timeout(format!(
            "Deployment {id} did not reach terminal state after {max_polls} polls"
        )))
    }

    // ---- Inference (Data Plane: api.fwdi.ai) ----

    pub async fn list_models(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .api_request(
                Method::GET,
                "/v1/models",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_models_with_hosting(
        &self,
        hosting_provider: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        if let Some(provider) = hosting_provider.map(str::trim).filter(|s| !s.is_empty()) {
            let query = vec![("hostingProvider".to_string(), provider.to_string())];
            let (data, _) = self
                .grid_request(
                    Method::GET,
                    "/v1/models",
                    &query,
                    None,
                    &RequestOptions::default(),
                )
                .await?;
            return Ok(data);
        }
        self.list_models().await
    }

    pub async fn chat_completions(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .api_request(
                Method::POST,
                "/v1/chat/completions",
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Create a serverless inference message via the Messages API (`POST /v1/messages` on `api.fwdi.ai`).
    pub async fn messages_create(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .api_request(
                Method::POST,
                "/v1/messages",
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Stream chat completion chunks via SSE (`POST /v1/chat/completions` with `"stream": true`).
    pub async fn chat_completions_stream(
        &self,
        body: &serde_json::Value,
    ) -> Result<ChatCompletionStream, ClientError> {
        let mut payload = body.clone();
        match payload.as_object_mut() {
            Some(map) => {
                map.insert("stream".to_string(), serde_json::Value::Bool(true));
            }
            None => {
                return Err(ClientError::Config(
                    "chat_completions_stream request body must be a JSON object".to_string(),
                ));
            }
        }
        let response = self
            .execute_stream(
                &self.api_base_url,
                &self.api_audience,
                Method::POST,
                "/v1/chat/completions",
                &[],
                Some(&payload),
                &RequestOptions::default(),
            )
            .await?;
        Ok(ChatCompletionStream::new(response))
    }
}

/// Fail-closed host allowlist ensuring credentials are only ever transmitted to Forward Intelligence
/// endpoints (`fwdi.ai`, `*.fwdi.ai`, `forwardintelligence.ai`, `*.forwardintelligence.ai`) or explicit
/// loopback addresses (`localhost`, `127.0.0.1`, `[::1]`) for local testing.
pub fn is_allowed_forward_host(raw_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    let scheme = parsed.scheme();
    let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]" | "::1") {
        return scheme == "http" || scheme == "https";
    }
    if scheme != "https" {
        return false;
    }
    host == "fwdi.ai"
        || host.ends_with(".fwdi.ai")
        || host == "forwardintelligence.ai"
        || host.ends_with(".forwardintelligence.ai")
}

#[cfg(test)]
mod region_and_resilience_tests {
    use super::*;

    #[test]
    fn resolves_canonical_international_regions_and_rejects_unknown() {
        let us = resolve_endpoint_preset("us").expect("us");
        assert_eq!(us.canonical_region, "us-central1");
        assert_eq!(us.api_base_url, "https://api.fwdi.ai");
        assert_eq!(us.grid_base_url, "https://bff.fwdi.ai");
        assert_eq!(us.auth_url, "https://auth.fwdi.ai");

        let eu = resolve_endpoint_preset("europe-west4").expect("eu");
        assert_eq!(eu.canonical_region, "europe-west4");
        assert_eq!(eu.api_base_url, "https://eu.api.fwdi.ai");
        assert_eq!(eu.grid_base_url, "https://eu.bff.fwdi.ai");
        assert_eq!(eu.auth_url, "https://auth.fwdi.ai");

        let eu_alias = resolve_endpoint_preset("EU").expect("EU alias");
        assert_eq!(eu_alias, eu);

        let eu_test = resolve_endpoint_preset("eu-test").expect("eu-test");
        assert_eq!(eu_test.api_base_url, "https://eu.api.test.fwdi.ai");
        assert_eq!(eu_test.grid_base_url, "https://eu.bff.test.fwdi.ai");
        assert_eq!(eu_test.auth_url, "https://auth.test.fwdi.ai");

        assert!(resolve_endpoint_preset("mars-west1").is_err());
    }

    #[test]
    fn host_allowlist_enforces_https_on_eu_and_us_and_rejects_plaintext_or_foreign() {
        assert!(is_allowed_forward_host("https://eu.api.fwdi.ai"));
        assert!(is_allowed_forward_host("https://eu.bff.fwdi.ai"));
        assert!(is_allowed_forward_host("https://eu.bff.test.fwdi.ai"));
        assert!(!is_allowed_forward_host("http://eu.api.fwdi.ai"));
        assert!(!is_allowed_forward_host("https://evil.example.com"));
        assert!(is_allowed_forward_host("http://127.0.0.1:8090"));
    }
}
