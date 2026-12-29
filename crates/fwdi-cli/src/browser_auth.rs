use fwdi_client::{
    ClientError, OAuthTokenResponse, build_localhost_redirect_uri, build_oauth_authorize_url,
    exchange_oauth_authorization_code, generate_oauth_state, generate_pkce_s256,
    register_oauth_client,
};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Output of a completed interactive OAuth 2.1 PKCE S256 browser login.
#[derive(Debug, Clone)]
pub struct BrowserLoginResult {
    pub client_id: String,
    pub redirect_uri: String,
    pub token: OAuthTokenResponse,
}

#[derive(Debug, Clone)]
pub struct CallbackParams {
    pub code: String,
    pub state: String,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// Run RFC 7591 dynamic registration + RFC 7636 PKCE S256 loopback login on `http://localhost:<port>/callback`.
pub async fn run_browser_pkce_login(
    auth_url: &str,
    scope: Option<&str>,
    resource: Option<&str>,
    open_browser: bool,
    timeout_secs: u64,
) -> Result<BrowserLoginResult, ClientError> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("fwdi-cli/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
        ClientError::Config(format!("Failed binding local OAuth callback listener: {e}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| ClientError::Config(format!("Failed reading local callback port: {e}")))?
        .port();
    // Always register `localhost` (never `127.0.0.1`) so WAF / Cloud Armor policies pass cleanly.
    let redirect_uri = build_localhost_redirect_uri(port);

    let registration =
        register_oauth_client(&http, auth_url, "Forward CLI (fwdi)", &redirect_uri, scope).await?;

    let pkce = generate_pkce_s256()?;
    let state = generate_oauth_state()?;
    let authorize_url = build_oauth_authorize_url(
        auth_url,
        &registration.client_id,
        &redirect_uri,
        &pkce,
        &state,
        scope,
        resource,
    )?;

    eprintln!("Open this URL in your browser to authenticate:\n  {authorize_url}");
    if open_browser {
        try_open_browser(&authorize_url);
    }

    let callback =
        await_oauth_callback(&listener, Duration::from_secs(timeout_secs.max(5))).await?;

    if let Some(err) = callback.error {
        let desc = callback
            .error_description
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        return Err(ClientError::Config(format!(
            "OAuth provider returned error '{err}'{desc}"
        )));
    }
    if callback.state != state {
        return Err(ClientError::Config(
            "OAuth state mismatch; aborting login".to_string(),
        ));
    }
    if callback.code.trim().is_empty() {
        return Err(ClientError::Config(
            "OAuth callback did not contain an authorization code".to_string(),
        ));
    }

    let token = exchange_oauth_authorization_code(
        &http,
        auth_url,
        &registration.client_id,
        &callback.code,
        &redirect_uri,
        &pkce.verifier,
        resource,
    )
    .await?;

    Ok(BrowserLoginResult {
        client_id: registration.client_id,
        redirect_uri,
        token,
    })
}

/// Wait for a single `GET /callback?...` request on `listener` within `timeout`.
pub async fn await_oauth_callback(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<CallbackParams, ClientError> {
    tokio::time::timeout(timeout, async {
        loop {
            let (mut socket, _) = listener.accept().await.map_err(|e| {
                ClientError::Config(format!("Local OAuth callback accept failed: {e}"))
            })?;
            let mut buf = vec![0u8; 16_384];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            let req_line = raw.lines().next().unwrap_or("");
            let target = req_line.split_whitespace().nth(1).unwrap_or("/");
            let parsed = url::Url::parse(&format!("http://localhost{target}"));
            let Ok(url_obj) = parsed else {
                let _ = write_http_response(&mut socket, 400, "Bad Request", "Invalid callback URL")
                    .await;
                continue;
            };
            if url_obj.path() != "/callback" {
                let _ = write_http_response(&mut socket, 404, "Not Found", "Not Found").await;
                continue;
            }

            let params: BTreeMap<String, String> = url_obj
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();

            let html = "<!doctype html><html><body><h2>Forward Intelligence CLI authentication complete.</h2><p>You may close this tab and return to your terminal.</p></body></html>";
            let _ = write_http_response(&mut socket, 200, "OK", html).await;

            return Ok(CallbackParams {
                code: params.get("code").cloned().unwrap_or_default(),
                state: params.get("state").cloned().unwrap_or_default(),
                error: params.get("error").cloned().filter(|s| !s.is_empty()),
                error_description: params
                    .get("error_description")
                    .cloned()
                    .filter(|s| !s.is_empty()),
            });
        }
    })
    .await
    .map_err(|_| {
        ClientError::Timeout(format!(
            "Browser OAuth sign-in timed out after {}s waiting for http://localhost callback",
            timeout.as_secs()
        ))
    })?
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(resp.as_bytes()).await?;
    socket.shutdown().await
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

/// Execute RFC 8628 OAuth 2.0 Device Authorization Grant for headless/SSH machines without a local browser.
pub async fn run_device_code_login(
    auth_url: &str,
    scope: Option<&str>,
    resource: Option<&str>,
    timeout_secs: u64,
) -> Result<BrowserLoginResult, ClientError> {
    let base = auth_url.trim_end_matches('/');
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("fwdi-cli/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let discovery_url = format!("{base}/.well-known/openid-configuration");
    let discovery: serde_json::Value = http
        .get(&discovery_url)
        .send()
        .await?
        .json()
        .await
        .map_err(|e| {
            ClientError::Config(format!(
                "Failed reading OIDC discovery at {discovery_url}: {e}"
            ))
        })?;

    let device_endpoint = discovery
        .get("device_authorization_endpoint")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ClientError::Config(format!(
                "Identity server at {base} does not advertise `device_authorization_endpoint` yet. Use `fwdi auth login --browser` locally or service-account credentials (`--client-id` + `--client-secret` / `--oidc-provider`) on remote machines."
            ))
        })?
        .to_string();
    let token_endpoint = discovery
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{base}/v1/oauth/token"));

    let mut form = vec![("client_id", "fwdi-cli".to_string())];
    if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("scope", sc.to_string()));
    }
    if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("resource", res.to_string()));
    }

    let dev_resp: serde_json::Value = http
        .post(&device_endpoint)
        .form(&form)
        .send()
        .await?
        .json()
        .await
        .map_err(|e| ClientError::Config(format!("Invalid device authorization response: {e}")))?;

    let device_code = dev_resp
        .get("device_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ClientError::Config("Device endpoint omitted device_code".to_string()))?
        .to_string();
    let user_code = dev_resp
        .get("user_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let verify_uri = dev_resp
        .get("verification_uri_complete")
        .or_else(|| dev_resp.get("verification_uri"))
        .and_then(|v| v.as_str())
        .unwrap_or(base);
    let mut interval = dev_resp
        .get("interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(5)
        .max(1);

    eprintln!("To authenticate on another device, visit:\n  {verify_uri}\nEnter code: {user_code}");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(15));
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(ClientError::Timeout(format!(
                "Device code sign-in timed out after {timeout_secs}s."
            )));
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
        let poll = http
            .post(&token_endpoint)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device_code.as_str()),
                ("client_id", "fwdi-cli"),
            ])
            .send()
            .await?;
        let status = poll.status();
        let body: serde_json::Value = poll.json().await.unwrap_or_else(|_| serde_json::json!({}));
        if status.is_success() {
            let token: OAuthTokenResponse = serde_json::from_value(body)?;
            return Ok(BrowserLoginResult {
                client_id: "fwdi-cli".to_string(),
                redirect_uri: verify_uri.to_string(),
                token,
            });
        }
        match body.get("error").and_then(|v| v.as_str()).unwrap_or("") {
            "authorization_pending" => continue,
            "slow_down" => {
                interval += 5;
                continue;
            }
            "expired_token" => {
                return Err(ClientError::Timeout(
                    "Device authorization code expired before approval.".to_string(),
                ));
            }
            "access_denied" => {
                return Err(ClientError::Config(
                    "Device authorization request was denied by user.".to_string(),
                ));
            }
            other => {
                return Err(ClientError::Config(format!(
                    "Device authorization failed ({}): {}",
                    status.as_u16(),
                    other
                )));
            }
        }
    }
}
