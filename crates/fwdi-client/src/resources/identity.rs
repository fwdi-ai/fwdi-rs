use crate::auth::AuthMode;
use crate::error::{ClientError, mask_secret, redact_secrets};
use crate::resources::encode_path_segment;
use crate::resources::types::{
    CreateFederationRuleRequest, CreateKeyRequest, CreateServiceAccountCredentialRequest,
    CreateServiceAccountRequest, EndpointProbeReport, EndpointProbeResult, RotateKeyResult,
    UpdateServiceAccountRequest,
};
use crate::{ForwardClient, ForwardClientConfig, RequestOptions};
use reqwest::Method;
use std::time::{Duration, Instant};

const VALID_KEY_PURPOSES: &[&str] = &[
    "inference",
    "agent",
    "agent_run",
    "agent_read",
    "reimaginer_approve",
];

impl ForwardClient {
    fn resolve_org_segment(&self, org_id: Option<&str>) -> Result<String, ClientError> {
        let resolved = org_id
            .or(self.org_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ClientError::Config(
                    "org_id is required for service-account management (pass --org-id or configure profile)"
                        .to_string(),
                )
            })?;
        encode_path_segment(resolved, "org_id")
    }

    // ---- Service Accounts (Identity Host: auth.fwdi.ai) ----

    pub async fn list_service_accounts(
        &self,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let (data, _) = self
            .auth_request(
                Method::GET,
                &format!("/v1/organizations/{org}/service-accounts"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_service_account(
        &self,
        service_account_id: &str,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let (data, _) = self
            .auth_request(
                Method::GET,
                &format!("/v1/organizations/{org}/service-accounts/{sa}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_service_account(
        &self,
        req: &CreateServiceAccountRequest,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let body = serde_json::to_value(req)?;
        let (data, _) = self
            .auth_request(
                Method::POST,
                &format!("/v1/organizations/{org}/service-accounts"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_service_account(
        &self,
        service_account_id: &str,
        req: &UpdateServiceAccountRequest,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let body = serde_json::to_value(req)?;
        let (data, _) = self
            .auth_request(
                Method::PATCH,
                &format!("/v1/organizations/{org}/service-accounts/{sa}"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn set_service_account_status(
        &self,
        service_account_id: &str,
        enabled: bool,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let verb = if enabled { "enable" } else { "disable" };
        let (data, _) = self
            .auth_request(
                Method::POST,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/{verb}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_service_account(
        &self,
        service_account_id: &str,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let (data, _) = self
            .auth_request(
                Method::DELETE,
                &format!("/v1/organizations/{org}/service-accounts/{sa}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_service_account_credential(
        &self,
        service_account_id: &str,
        req: &CreateServiceAccountCredentialRequest,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let body = serde_json::to_value(req)?;
        let (data, _) = self
            .auth_request(
                Method::POST,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/credentials"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn revoke_service_account_credential(
        &self,
        service_account_id: &str,
        credential_id: &str,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let cid = encode_path_segment(credential_id, "credential_id")?;
        let (data, _) = self
            .auth_request(
                Method::DELETE,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/credentials/{cid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_federation_rules(
        &self,
        service_account_id: &str,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let (data, _) = self
            .auth_request(
                Method::GET,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/federation-rules"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_federation_rule(
        &self,
        service_account_id: &str,
        req: &CreateFederationRuleRequest,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let body = serde_json::to_value(req)?;
        let (data, _) = self
            .auth_request(
                Method::POST,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/federation-rules"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_federation_rule(
        &self,
        service_account_id: &str,
        rule_id: &str,
        org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let org = self.resolve_org_segment(org_id)?;
        let sa = encode_path_segment(service_account_id, "service_account_id")?;
        let rid = encode_path_segment(rule_id, "rule_id")?;
        let (data, _) = self
            .auth_request(
                Method::DELETE,
                &format!("/v1/organizations/{org}/service-accounts/{sa}/federation-rules/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Usage & Entitlements (Control Plane: bff.fwdi.ai) ----

    pub async fn get_entitlements_summary(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/access-control/entitlements/summary",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_usage_summary(
        &self,
        from_ts: Option<&str>,
        to_ts: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(from) = from_ts.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("from".to_string(), from.to_string()));
        }
        if let Some(to) = to_ts.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("to".to_string(), to.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/usage",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_usage_alerts(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/usage/alerts",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_usage_quota(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/usage/quota",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn check_usage_authorization(
        &self,
        estimated_acu: f64,
        estimated_credits: Option<i64>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut body = serde_json::json!({ "estimatedAcu": estimated_acu });
        if let Some(credits) = estimated_credits {
            body["estimatedCredits"] = serde_json::json!(credits);
        }
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/usage/authorization-check",
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Scoped Workspace API Keys (Control Plane: bff.fwdi.ai) ----

    pub async fn list_keys(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/keys",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_key(
        &self,
        req: &CreateKeyRequest,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        if let Some(purpose) = req.purpose.as_deref()
            && !VALID_KEY_PURPOSES.contains(&purpose)
        {
            return Err(ClientError::Config(format!(
                "Unsupported key purpose {purpose:?}; valid: {}",
                VALID_KEY_PURPOSES.join(", ")
            )));
        }
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/keys", &[], Some(&body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn revoke_key(&self, key_id: &str) -> Result<serde_json::Value, ClientError> {
        let kid = encode_path_segment(key_id, "key_id")?;
        let (raw, _) = self
            .grid_request_text(
                Method::DELETE,
                &format!("/v1/keys/{kid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        if raw.trim().is_empty() {
            return Ok(serde_json::json!({ "id": key_id, "status": "revoked" }));
        }
        Ok(serde_json::from_str(&raw)?)
    }

    /// Safely rotate an API key: create replacement -> verify replacement against authenticated `GET /v1/models` -> revoke old key.
    pub async fn rotate_key(
        &self,
        old_key_id: &str,
        req: &CreateKeyRequest,
        idempotency_key: Option<String>,
    ) -> Result<RotateKeyResult, ClientError> {
        let created = self.create_key(req, idempotency_key).await?;
        let nested_key = created.get("key").and_then(serde_json::Value::as_object);

        let new_key_id = created
            .get("id")
            .or_else(|| created.get("keyId"))
            .or_else(|| nested_key.and_then(|k| k.get("id").or_else(|| k.get("keyId"))))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ClientError::Config(
                    "KEY_ROTATION_INCOMPLETE: create_key response did not include a key ID; old key was NOT revoked."
                        .to_string(),
                )
            })?
            .to_string();

        let new_secret = created
            .get("secret")
            .or_else(|| created.get("apiKey"))
            .or_else(|| created.get("key").filter(|v| v.is_string()))
            .or_else(|| nested_key.and_then(|k| k.get("secret")))
            .or_else(|| created.get("token"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ClientError::Config(format!(
                    "KEY_ROTATION_SECRET_MISSING: created key '{new_key_id}' returned no one-time secret; old key was NOT revoked."
                ))
            })?
            .to_string();

        let probe_client = ForwardClient::new(ForwardClientConfig {
            api_base_url: self.api_base_url.clone(),
            grid_base_url: self.grid_base_url.clone(),
            auth_url: self.auth_url.clone(),
            api_audience: Some(self.api_audience.clone()),
            grid_audience: Some(self.grid_audience.clone()),
            org_id: self.org_id.clone(),
            act_for_org: None,
            action_request_id: None,
            grant_envelope: None,
            target_region: self.target_region.clone(),
            client_surface: crate::ClientSurface::Sdk,
            auth: AuthMode::ApiKey(new_secret.clone()),
            control_plane_auth: None,
            max_attempts: 1,
            timeout: Duration::from_secs(15),
            sleep_hook: None,
            skip_real_sleep: self.skip_real_sleep,
        })?;

        match probe_client.list_models().await {
            Ok(verification) => {
                let revoke_receipt = self.revoke_key(old_key_id).await?;
                Ok(RotateKeyResult {
                    status: "rotated".to_string(),
                    new_key_id,
                    new_key_masked: mask_secret(&new_secret),
                    new_secret,
                    old_key_id: old_key_id.to_string(),
                    old_key_revoked: true,
                    verification: Some(verification),
                    verification_error: None,
                    revoke_receipt: Some(revoke_receipt),
                })
            }
            Err(err) => Ok(RotateKeyResult {
                status: "verification_failed_old_key_retained".to_string(),
                new_key_id,
                new_key_masked: mask_secret(&new_secret),
                new_secret,
                old_key_id: old_key_id.to_string(),
                old_key_revoked: false,
                verification: None,
                verification_error: Some(redact_secrets(&err.to_string())),
                revoke_receipt: None,
            }),
        }
    }

    // ---- Audit Export (Control Plane: bff.fwdi.ai) ----

    pub async fn export_audit(&self, fmt: &str) -> Result<String, ClientError> {
        if !matches!(fmt, "csv" | "jsonl") {
            return Err(ClientError::Config(format!(
                "Unsupported audit export format {fmt:?}; expected 'csv' or 'jsonl'"
            )));
        }
        let query = vec![("format".to_string(), fmt.to_string())];
        let (text, _) = self
            .grid_request_text(
                Method::GET,
                "/v1/audit/export",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(text)
    }

    // ---- Health & Endpoint Probes ----

    pub async fn health(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .api_request(
                Method::GET,
                "/health",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Probe reachability and round-trip latency across `auth`, `grid`, and `api` hosts in parallel.
    pub async fn probe_endpoints(&self) -> EndpointProbeReport {
        let auth_target = format!(
            "{}/.well-known/openid-configuration",
            self.auth_url.trim_end_matches('/')
        );
        let grid_target = format!("{}/health", self.grid_base_url.trim_end_matches('/'));
        let api_target = format!("{}/health", self.api_base_url.trim_end_matches('/'));

        let (auth_res, grid_res, api_res) = tokio::join!(
            self.probe_single("auth", auth_target),
            self.probe_single("grid", grid_target),
            self.probe_single("api", api_target),
        );

        let probes = vec![auth_res, grid_res, api_res];
        let all_reachable = probes.iter().all(|p| p.reachable);
        EndpointProbeReport {
            all_reachable,
            probes,
        }
    }

    async fn probe_single(&self, name: &str, url: String) -> EndpointProbeResult {
        let started = Instant::now();
        let req = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(10))
            .header("Accept", "application/json");
        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                let latency_ms = started.elapsed().as_millis() as u64;
                let reachable = status.is_success();
                EndpointProbeResult {
                    name: name.to_string(),
                    url,
                    reachable,
                    http_status: Some(status.as_u16()),
                    latency_ms,
                    error: if reachable {
                        None
                    } else {
                        Some(format!("HTTP {}", status.as_u16()))
                    },
                }
            }
            Err(err) => EndpointProbeResult {
                name: name.to_string(),
                url,
                reachable: false,
                http_status: None,
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some(redact_secrets(&err.to_string())),
            },
        }
    }
}
