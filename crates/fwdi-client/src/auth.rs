use crate::error::{ClientError, ForwardApiError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

pub const DEFAULT_AUTH_URL: &str = "https://auth.fwdi.ai";
pub const OAUTH_TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const JWT_TOKEN_TYPE_URI: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const DEFAULT_K8S_SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

#[derive(Debug, Clone)]
pub enum AuthMode {
    None,
    ApiKey(String),
    ClientCredentials {
        client_id: String,
        client_secret: String,
        auth_url: String,
        scopes: Vec<String>,
    },
    FederatedOidc {
        client_id: String,
        provider: OidcProvider,
        auth_url: String,
        scopes: Vec<String>,
    },
    OAuthTokens {
        access_token: String,
        refresh_token: Option<String>,
        client_id: Option<String>,
        auth_url: String,
    },
}

#[derive(Debug, Clone)]
pub enum OidcProvider {
    GitHubActions,
    Kubernetes { token_path: PathBuf },
    StaticToken(String),
}

/// RFC 7636 PKCE S256 verifier/challenge pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
    pub challenge_method: &'static str,
}

/// RFC 7591 Dynamic Client Registration response returned by `{auth_url}/v1/auth/oauth/register`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// OAuth 2.1 token response returned by `{auth_url}/v1/auth/token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// Compute the RFC 7636 S256 PKCE code challenge for a given verifier string.
pub fn compute_pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generate a cryptographically random RFC 7636 PKCE S256 verifier & challenge pair.
pub fn generate_pkce_s256() -> Result<PkcePair, ClientError> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| ClientError::Config(format!("CSPRNG failed generating PKCE verifier: {e}")))?;
    let verifier = URL_SAFE_NO_PAD.encode(entropy);
    let challenge = compute_pkce_s256_challenge(&verifier);
    Ok(PkcePair {
        verifier,
        challenge,
        challenge_method: "S256",
    })
}

/// Generate an opaque CSPRNG OAuth CSRF `state` token.
pub fn generate_oauth_state() -> Result<String, ClientError> {
    let mut entropy = [0u8; 24];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| ClientError::Config(format!("CSPRNG failed generating OAuth state: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(entropy))
}

/// Construct the loopback OAuth callback URI using `localhost` (never `127.0.0.1`).
pub fn build_localhost_redirect_uri(port: u16) -> String {
    format!("http://localhost:{port}/callback")
}

/// Perform RFC 7591 dynamic client registration against `{auth_url}/v1/auth/oauth/register`.
pub async fn register_oauth_client(
    http: &Client,
    auth_url: &str,
    client_name: &str,
    redirect_uri: &str,
    scope: Option<&str>,
) -> Result<DynamicClientRegistrationResponse, ClientError> {
    let url = format!("{}/v1/auth/oauth/register", auth_url.trim_end_matches('/'));
    let mut payload = serde_json::json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "software_id": "ai.fwdi.cli.rust",
        "software_version": env!("CARGO_PKG_VERSION"),
    });
    if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
        payload["scope"] = serde_json::Value::String(sc.to_string());
    }
    let resp = http
        .post(url)
        .header("Accept", "application/json")
        .json(&payload)
        .send()
        .await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
    }
    let parsed: DynamicClientRegistrationResponse = serde_json::from_str(&body)?;
    if parsed.client_id.trim().is_empty() {
        return Err(ClientError::Config(
            "OAuth dynamic registration returned an empty client_id".to_string(),
        ));
    }
    Ok(parsed)
}

/// Build the OAuth 2.1 PKCE S256 browser authorization URL against `{auth_url}/v1/auth/oauth/authorize`.
pub fn build_oauth_authorize_url(
    auth_url: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkcePair,
    state: &str,
    scope: Option<&str>,
    resource: Option<&str>,
) -> Result<String, ClientError> {
    let mut parsed = url::Url::parse(&format!(
        "{}/v1/auth/oauth/authorize",
        auth_url.trim_end_matches('/')
    ))
    .map_err(|e| ClientError::Config(format!("Invalid auth_url for OAuth authorize: {e}")))?;
    {
        let mut qp = parsed.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", client_id);
        qp.append_pair("redirect_uri", redirect_uri);
        qp.append_pair("code_challenge", &pkce.challenge);
        qp.append_pair("code_challenge_method", pkce.challenge_method);
        qp.append_pair("state", state);
        if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("scope", sc);
        }
        if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("resource", res);
        }
    }
    Ok(parsed.to_string())
}

/// Exchange an OAuth 2.1 authorization code and PKCE S256 verifier at `{auth_url}/v1/auth/token`.
pub async fn exchange_oauth_authorization_code(
    http: &Client,
    auth_url: &str,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    resource: Option<&str>,
) -> Result<OAuthTokenResponse, ClientError> {
    let url = format!("{}/v1/auth/token", auth_url.trim_end_matches('/'));
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];
    if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("resource", res));
    }
    let resp = http
        .post(url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
    }
    let parsed: OAuthTokenResponse = serde_json::from_str(&body)?;
    if parsed.access_token.trim().is_empty() {
        return Err(ClientError::Config(
            "OAuth token endpoint returned an empty access_token".to_string(),
        ));
    }
    Ok(parsed)
}

/// Rotate an OAuth 2.1 refresh token at `{auth_url}/v1/auth/token`, optionally switching
/// active organization (`organization_id`) without re-authenticating (ENG-10308).
pub async fn refresh_oauth_token(
    http: &reqwest::Client,
    auth_url: &str,
    refresh_token: &str,
    client_id: Option<&str>,
    organization_id: Option<&str>,
    resource: Option<&str>,
) -> Result<OAuthTokenResponse, ClientError> {
    let url = format!("{}/v1/auth/token", auth_url.trim_end_matches('/'));
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    if let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("client_id", cid));
    }
    if let Some(org) = organization_id.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("organization_id", org));
    }
    if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("resource", res));
    }
    let resp = http
        .post(url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
    }
    let parsed: OAuthTokenResponse = serde_json::from_str(&body)?;
    if parsed.access_token.trim().is_empty() {
        return Err(ClientError::Config(
            "OAuth token endpoint returned an empty access_token".to_string(),
        ));
    }
    Ok(parsed)
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

#[derive(Clone)]
pub struct TokenManager {
    mode: AuthMode,
    http: Client,
    cache: Arc<RwLock<HashMap<String, CachedToken>>>,
    inflight: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

impl std::fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mode_label = match &self.mode {
            AuthMode::None => "none",
            AuthMode::ApiKey(_) => "api_key",
            AuthMode::ClientCredentials { .. } => "client_credentials",
            AuthMode::FederatedOidc { .. } => "federated_oidc",
            AuthMode::OAuthTokens { .. } => "oauth_tokens",
        };
        f.debug_struct("TokenManager")
            .field("mode", &mode_label)
            .finish()
    }
}

impl TokenManager {
    pub fn new(mode: AuthMode, http: Client) -> Self {
        Self {
            mode,
            http,
            cache: Arc::new(RwLock::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn audience_lock(&self, aud: &str) -> Arc<Mutex<()>> {
        let mut map = self.inflight.lock().await;
        map.entry(aud.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn is_refreshable(&self) -> bool {
        match &self.mode {
            AuthMode::ClientCredentials { .. } | AuthMode::FederatedOidc { .. } => true,
            AuthMode::OAuthTokens { refresh_token, .. } => refresh_token
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty()),
            AuthMode::None | AuthMode::ApiKey(_) => false,
        }
    }

    pub async fn get_bearer_token(
        &self,
        audience: &str,
        force_refresh: bool,
    ) -> Result<Option<String>, ClientError> {
        match &self.mode {
            AuthMode::None => Ok(None),
            AuthMode::ApiKey(k) => {
                let trimmed = k.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed.to_string()))
                }
            }
            AuthMode::OAuthTokens {
                access_token,
                refresh_token,
                client_id,
                auth_url,
            } => {
                let aud = audience.trim().trim_end_matches('/').to_string();
                if !force_refresh {
                    if let Some(hit) = self.read_cached(&aud).await {
                        return Ok(Some(hit));
                    }
                    let trimmed = access_token.trim();
                    if !trimmed.is_empty() {
                        return Ok(Some(trimmed.to_string()));
                    }
                }
                if let Some(rt) = refresh_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let tok = self
                        .refresh_oauth(auth_url, &aud, rt, client_id.as_deref())
                        .await?;
                    return Ok(Some(tok));
                }
                let trimmed = access_token.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed.to_string()))
                }
            }
            AuthMode::ClientCredentials {
                client_id,
                client_secret,
                auth_url,
                scopes,
            } => {
                let aud = audience.trim().trim_end_matches('/').to_string();
                if !force_refresh && let Some(hit) = self.read_cached(&aud).await {
                    return Ok(Some(hit));
                }
                let lock = self.audience_lock(&aud).await;
                let _guard = lock.lock().await;
                if !force_refresh && let Some(hit) = self.read_cached(&aud).await {
                    return Ok(Some(hit));
                }
                let mut payload = serde_json::json!({
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "resource": aud,
                });
                if !scopes.is_empty() {
                    payload["scope"] = serde_json::Value::String(scopes.join(" "));
                }
                let tok = self.exchange(auth_url, &aud, payload).await?;
                Ok(Some(tok))
            }
            AuthMode::FederatedOidc {
                client_id,
                provider,
                auth_url,
                scopes,
            } => {
                let aud = audience.trim().trim_end_matches('/').to_string();
                if !force_refresh && let Some(hit) = self.read_cached(&aud).await {
                    return Ok(Some(hit));
                }
                let lock = self.audience_lock(&aud).await;
                let _guard = lock.lock().await;
                if !force_refresh && let Some(hit) = self.read_cached(&aud).await {
                    return Ok(Some(hit));
                }
                let subject_token = self.resolve_subject_token(provider, auth_url).await?;
                let mut payload = serde_json::json!({
                    "grant_type": OAUTH_TOKEN_EXCHANGE_GRANT,
                    "client_id": client_id,
                    "subject_token": subject_token,
                    "subject_token_type": JWT_TOKEN_TYPE_URI,
                    "resource": aud,
                });
                if !scopes.is_empty() {
                    payload["scope"] = serde_json::Value::String(scopes.join(" "));
                }
                let tok = self.exchange(auth_url, &aud, payload).await?;
                Ok(Some(tok))
            }
        }
    }

    async fn read_cached(&self, aud: &str) -> Option<String> {
        let guard = self.cache.read().await;
        let hit = guard.get(aud)?;
        if hit.expires_at > Instant::now() + Duration::from_secs(30) {
            Some(hit.token.clone())
        } else {
            None
        }
    }

    async fn resolve_subject_token(
        &self,
        provider: &OidcProvider,
        auth_url: &str,
    ) -> Result<String, ClientError> {
        match provider {
            OidcProvider::StaticToken(t) => Ok(t.trim().to_string()),
            OidcProvider::Kubernetes { token_path } => {
                let raw = tokio::fs::read_to_string(token_path).await.map_err(|e| {
                    ClientError::Config(format!(
                        "Failed reading K8s SA token {}: {e}",
                        token_path.display()
                    ))
                })?;
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    return Err(ClientError::Config(
                        "Kubernetes ServiceAccount token file is empty".to_string(),
                    ));
                }
                Ok(trimmed)
            }
            OidcProvider::GitHubActions => {
                let req_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").map_err(|_| {
                    ClientError::Config("Missing ACTIONS_ID_TOKEN_REQUEST_URL".to_string())
                })?;
                let req_token = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").map_err(|_| {
                    ClientError::Config("Missing ACTIONS_ID_TOKEN_REQUEST_TOKEN".to_string())
                })?;
                let mut parsed = url::Url::parse(&req_url).map_err(|e| {
                    ClientError::Config(format!("Invalid ACTIONS_ID_TOKEN_REQUEST_URL: {e}"))
                })?;
                parsed
                    .query_pairs_mut()
                    .append_pair("audience", auth_url.trim_end_matches('/'));
                let resp = self
                    .http
                    .get(parsed)
                    .bearer_auth(req_token.trim())
                    .header("Accept", "application/json")
                    .send()
                    .await?;
                let status = resp.status();
                let headers = resp.headers().clone();
                let body = resp.text().await?;
                if !status.is_success() {
                    return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
                }
                let val: serde_json::Value = serde_json::from_str(&body)?;
                val.get("value")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ClientError::Config("GitHub Actions OIDC returned empty token".to_string())
                    })
            }
        }
    }

    async fn refresh_oauth(
        &self,
        auth_url: &str,
        aud: &str,
        refresh_token: &str,
        client_id: Option<&str>,
    ) -> Result<String, ClientError> {
        let url = format!("{}/v1/auth/token", auth_url.trim_end_matches('/'));
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) {
            form.push(("client_id", cid));
        }
        if !aud.is_empty() {
            form.push(("resource", aud));
        }
        let resp = self
            .http
            .post(url)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
        }
        let parsed: TokenEndpointResponse = serde_json::from_str(&body)?;
        let ttl = parsed.expires_in.unwrap_or(900).max(60);
        let token = parsed.access_token.trim().to_string();
        let mut guard = self.cache.write().await;
        guard.insert(
            aud.to_string(),
            CachedToken {
                token: token.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl),
            },
        );
        Ok(token)
    }

    async fn exchange(
        &self,
        auth_url: &str,
        aud: &str,
        payload: serde_json::Value,
    ) -> Result<String, ClientError> {
        let url = format!("{}/v1/oauth/token", auth_url.trim_end_matches('/'));
        let resp = self.http.post(url).json(&payload).send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(ForwardApiError::from_http(status.as_u16(), &headers, &body).into());
        }
        let parsed: TokenEndpointResponse = serde_json::from_str(&body)?;
        let ttl = parsed.expires_in.unwrap_or(900).max(60);
        let token = parsed.access_token.trim().to_string();
        let mut guard = self.cache.write().await;
        guard.insert(
            aud.to_string(),
            CachedToken {
                token: token.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl),
            },
        );
        Ok(token)
    }
}
