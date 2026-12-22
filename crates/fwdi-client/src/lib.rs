//! Official Rust SDK for Forward Intelligence (`api.fwdi.ai` & `bff.fwdi.ai`).

pub mod auth;
pub mod error;

pub use auth::{AuthMode, DEFAULT_AUTH_URL, DEFAULT_K8S_SA_TOKEN_PATH, OidcProvider, TokenManager};
pub use error::{
    CliExitCode, ClientError, CreateDeploymentRequest, DeploymentListResponse, DeploymentRecord,
    ForwardApiError, UpdateDeploymentRequest, mask_secret, redact_secrets,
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
    pub auth: AuthMode,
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
            auth: AuthMode::None,
            max_attempts: 3,
            timeout: Duration::from_secs(60),
            sleep_hook: None,
            skip_real_sleep: false,
        }
    }
}

#[derive(Clone)]
pub struct ForwardClient {
    http: Client,
    tokens: TokenManager,
    api_base_url: String,
    grid_base_url: String,
    auth_url: String,
    api_audience: String,
    grid_audience: String,
    org_id: Option<String>,
    max_attempts: usize,
    sleep_hook: Option<SleepHook>,
    skip_real_sleep: bool,
}

impl ForwardClient {
    pub fn new(cfg: ForwardClientConfig) -> Result<Self, ClientError> {
        let http = Client::builder()
            .timeout(cfg.timeout)
            .user_agent(concat!("fwdi-rs/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let api_base_url = cfg.api_base_url.trim_end_matches('/').to_string();
        let grid_base_url = cfg.grid_base_url.trim_end_matches('/').to_string();
        let auth_url = cfg.auth_url.trim_end_matches('/').to_string();
        let api_audience = cfg.api_audience.unwrap_or_else(|| api_base_url.clone());
        let grid_audience = cfg.grid_audience.unwrap_or_else(|| grid_base_url.clone());
        let tokens = TokenManager::new(cfg.auth, http.clone());
        Ok(Self {
            http,
            tokens,
            api_base_url,
            grid_base_url,
            auth_url,
            api_audience,
            grid_audience,
            org_id: cfg.org_id,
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

    async fn sleep_duration(&self, dur: Duration) {
        if let Some(hook) = &self.sleep_hook {
            hook(dur);
        }
        if !self.skip_real_sleep && !dur.is_zero() {
            tokio::time::sleep(dur).await;
        }
    }

    /// Execute an HTTP request against a specific host/audience with canonical Phase B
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
        let can_retry = matches!(
            method,
            Method::GET | Method::HEAD | Method::PUT | Method::DELETE
        ) || opts.idempotent;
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

        let mut base_headers = HeaderMap::new();
        base_headers.insert("accept", HeaderValue::from_static("application/json"));
        if let Some(org) = &self.org_id {
            if let Ok(val) = HeaderValue::from_str(org) {
                base_headers.insert("x-organization-id", val);
            }
        }
        if let Some(if_match) = &opts.if_match {
            if let Ok(val) = HeaderValue::from_str(if_match) {
                base_headers.insert("if-match", val);
            }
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
        } else if let Some(key) = &opts.idempotency_key {
            if let Ok(val) = HeaderValue::from_str(key) {
                base_headers.insert("idempotency-key", val);
            }
        }

        let mut refreshed = false;
        let mut attempt = 0usize;

        loop {
            attempt += 1;
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .headers(base_headers.clone());
            if let Some(token) = self.tokens.get_bearer_token(audience, refreshed).await? {
                req = req.bearer_auth(token);
            }
            if let Some(json_body) = body {
                req = req.json(json_body);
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
}
