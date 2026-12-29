use crate::error::{ClientError, redact_secrets};
use crate::resources::types::{ClusterAuditLogsQuery, ForkSandboxRequest};
use crate::resources::{encode_path_segment, validate_ssh_token_allowlists};
use crate::{ForwardClient, RequestOptions};
use reqwest::Method;

impl ForwardClient {
    // ---- Dedicated AI Clusters (Control Plane: bff.fwdi.ai) ----

    pub async fn list_clusters(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster(&self, cluster_id: &str) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_shared_clusters(
        &self,
        assigned_to_me: bool,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if assigned_to_me {
            query.push(("assignedToMe".to_string(), "true".to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters/shared",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_connection_info(
        &self,
        cluster_id: &str,
        owner_org_id: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(owner) = owner_org_id.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("ownerOrgId".to_string(), owner.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/connection-info"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_action_authority(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters/action-authority",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_action_requests(
        &self,
        cluster_id: &str,
        status: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("status".to_string(), st.to_uppercase()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/action-requests"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_action_request(
        &self,
        cluster_id: &str,
        request_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(request_id, "request_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/action-requests/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_action_request(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut opts = RequestOptions {
            idempotent: true,
            ..RequestOptions::default()
        };
        if let Some(owner) = body
            .get("ownerOrgId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            opts.headers
                .insert("x-fwdi-act-for-org".to_string(), owner.to_string());
        }
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/action-requests"),
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn decide_cluster_action_request(
        &self,
        cluster_id: &str,
        request_id: &str,
        decision: &str,
        decision_note: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(request_id, "request_id")?;
        let mut payload = serde_json::json!({ "decision": decision });
        if let Some(note) = decision_note.map(str::trim).filter(|s| !s.is_empty())
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "decisionNote".to_string(),
                serde_json::Value::String(note.to_string()),
            );
        }
        let opts = RequestOptions {
            idempotent: true,
            ..RequestOptions::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/action-requests/{rid}/decide"),
                &[],
                Some(&payload),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_maintenance_windows(
        &self,
        cluster_id: &str,
        include_inactive: bool,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if include_inactive {
            query.push(("includeInactive".to_string(), "true".to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/maintenance-windows"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_maintenance_window(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotent: true,
            ..RequestOptions::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/maintenance-windows"),
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn revoke_cluster_maintenance_window(
        &self,
        cluster_id: &str,
        window_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let wid = encode_path_segment(window_id, "window_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/maintenance-windows/{wid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_kubeconfig(
        &self,
        cluster_id: &str,
        auth_mode: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(mode) = auth_mode.map(str::trim).filter(|s| !s.is_empty()) {
            let api_mode = if mode == "bearer" { "token" } else { mode };
            query.push(("authMode".to_string(), api_mode.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/kubeconfig"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Inspect cluster observability and provisioning status in parallel.
    pub async fn get_cluster_health(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let obs_path = format!("/v1/clusters/{cid}/observability");
        let prov_path = format!("/v1/clusters/{cid}/provisioning-status");
        let opts = RequestOptions::default();
        let (obs_res, prov_res) = tokio::join!(
            self.grid_request::<serde_json::Value>(Method::GET, &obs_path, &[], None, &opts),
            self.grid_request::<serde_json::Value>(Method::GET, &prov_path, &[], None, &opts),
        );

        match (obs_res, prov_res) {
            (Err(obs_err), Err(_)) => Err(obs_err),
            (obs_out, prov_out) => {
                let (observability, obs_warn) = match obs_out {
                    Ok((v, _)) => (Some(v), None),
                    Err(e) => (None, Some(redact_secrets(&e.to_string()))),
                };
                let (provisioning_status, prov_warn) = match prov_out {
                    Ok((v, _)) => (Some(v), None),
                    Err(e) => (None, Some(redact_secrets(&e.to_string()))),
                };
                Ok(serde_json::json!({
                    "clusterId": cluster_id,
                    "observability": observability,
                    "observabilityWarning": obs_warn,
                    "provisioningStatus": provisioning_status,
                    "provisioningWarning": prov_warn,
                }))
            }
        }
    }

    pub async fn list_cluster_events(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/logs"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    /// Inspect cluster contract-delivery snapshot and SLA reconciliation.
    pub async fn get_cluster_sla(
        &self,
        cluster_id: &str,
        environment: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(env) = environment.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("environment".to_string(), env.to_string()));
        }
        let snap_path = format!("/v1/clusters/{cid}/contract-delivery/snapshot");
        let recon_path = format!("/v1/clusters/{cid}/contract-delivery/reconciliation");
        let opts = RequestOptions::default();
        let (snap_res, recon_res) = tokio::join!(
            self.grid_request::<serde_json::Value>(Method::GET, &snap_path, &query, None, &opts),
            self.grid_request::<serde_json::Value>(Method::GET, &recon_path, &query, None, &opts),
        );
        let (snapshot, _) = snap_res?;
        let (reconciliation, _) = recon_res?;
        Ok(serde_json::json!({
            "clusterId": cluster_id,
            "snapshot": snapshot,
            "reconciliation": reconciliation,
        }))
    }

    pub async fn get_cluster_audit_logs(
        &self,
        cluster_id: &str,
        filter: &ClusterAuditLogsQuery,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = vec![
            ("format".to_string(), "json".to_string()),
            ("limit".to_string(), filter.limit.unwrap_or(50).to_string()),
        ];
        if let Some(v) = filter
            .verb
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("verb".to_string(), v.to_string()));
        }
        if let Some(ns) = filter
            .namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("namespace".to_string(), ns.to_string()));
        }
        if let Some(res) = filter
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("resource".to_string(), res.to_string()));
        }
        if let Some(u) = filter
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("user".to_string(), u.to_string()));
        }
        if let Some(code) = filter.min_status_code {
            query.push(("minStatusCode".to_string(), code.to_string()));
        }
        if let Some(since) = filter
            .since
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("since".to_string(), since.to_string()));
        }
        if let Some(until) = filter
            .until
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query.push(("until".to_string(), until.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/audit-logs/events"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Sandboxes (Control Plane: bff.fwdi.ai) ----

    pub async fn list_sandboxes(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/sandboxes",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_sandbox(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/sandboxes", &[], Some(spec), &opts)
            .await?;
        Ok(data)
    }

    pub async fn get_sandbox(&self, sandbox_id: &str) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/sandboxes/{sid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn exec_sandbox(
        &self,
        sandbox_id: &str,
        command: &str,
        workdir: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let body = serde_json::json!({
            "command": command,
            "workdir": workdir.unwrap_or("/workspace"),
        });
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/exec"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn snapshot_sandbox(
        &self,
        sandbox_id: &str,
        name: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let body = name.map(|n| serde_json::json!({ "name": n }));
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/snapshot"),
                &[],
                body.as_ref(),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn fork_sandbox(
        &self,
        sandbox_id: &str,
        req: &ForkSandboxRequest,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let mut body = serde_json::json!({
            "count": req.count,
            "withMemory": req.with_memory,
        });
        if let Some(resolved_name) = req.name.as_deref().or(req.prefix.as_deref()) {
            body["name"] = serde_json::Value::String(resolved_name.to_string());
        }
        if let Some(prefix) = &req.prefix {
            body["prefix"] = serde_json::Value::String(prefix.clone());
        }
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/fork"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_sandbox(&self, sandbox_id: &str) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/sandboxes/{sid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn pause_sandbox(&self, sandbox_id: &str) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/pause"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn resume_sandbox(&self, sandbox_id: &str) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/resume"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn checkpoint_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/checkpoint"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_sandbox_ssh_token(
        &self,
        sandbox_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        validate_ssh_token_allowlists(body)?;
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/ssh-token"),
                &[],
                body,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn upgrade_sandbox_openshell(
        &self,
        sandbox_id: &str,
        target_tier: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        let tier = target_tier.trim();
        if tier.is_empty() {
            return Err(ClientError::Config(
                "target_tier must be a non-empty OpenShell tier".to_string(),
            ));
        }
        let body = serde_json::json!({ "targetTier": tier });
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/sandboxes/{sid}/upgrade-openshell"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_sandbox_networks(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/sandboxes/networks",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_sandbox_network(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/sandboxes/networks",
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    // ---- Volumes (Control Plane: bff.fwdi.ai) ----

    pub async fn list_volumes(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/volumes",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_volume(
        &self,
        spec: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/volumes",
                &[],
                Some(spec),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_volume(&self, volume_id: &str) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(volume_id, "volume_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/volumes/{vid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- On-Demand Compute (Control Plane: bff.fwdi.ai) ----

    pub async fn list_compute_skus(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters/on-demand/skus",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_compute_instances(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters/on-demand",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn launch_compute_instance(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/clusters/on-demand/launch",
                &[],
                Some(spec),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn terminate_compute_instance(
        &self,
        allocation_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let aid = encode_path_segment(allocation_id, "allocation_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/on-demand/{aid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- OmniScheduler Placement Quotes & Availability (`ENG-10626`) ----

    pub async fn scheduler_quote(
        &self,
        spec: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/scheduler/quote",
                &[],
                Some(spec),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn compute_availability(
        &self,
        query: &[(String, String)],
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/compute/availability",
                query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }
}
