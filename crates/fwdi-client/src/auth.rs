use crate::error::{ClientError, ForwardApiError};
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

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
}

#[derive(Debug, Clone)]
pub enum OidcProvider {
    GitHubActions,
    Kubernetes { token_path: PathBuf },
    StaticToken(String),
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
}

impl std::fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mode_label = match &self.mode {
            AuthMode::None => "none",
            AuthMode::ApiKey(_) => "api_key",
            AuthMode::ClientCredentials { .. } => "client_credentials",
            AuthMode::FederatedOidc { .. } => "federated_oidc",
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
        }
    }

    pub fn is_refreshable(&self) -> bool {
        matches!(
            self.mode,
            AuthMode::ClientCredentials { .. } | AuthMode::FederatedOidc { .. }
        )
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
            AuthMode::ClientCredentials {
                client_id,
                client_secret,
                auth_url,
                scopes,
            } => {
                let aud = audience.trim().trim_end_matches('/').to_string();
                if !force_refresh {
                    if let Some(hit) = self.read_cached(&aud).await {
                        return Ok(Some(hit));
                    }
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
                if !force_refresh {
                    if let Some(hit) = self.read_cached(&aud).await {
                        return Ok(Some(hit));
                    }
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
