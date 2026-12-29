//! Dedicated AI Cluster lifecycle, validation, attestation, self-serve active health checks,
//! hardware benchmarks & contract-driven generic API request support (`fwdi-client`).

use crate::error::ClientError;
use crate::resources::encode_path_segment;
use crate::{ForwardClient, RequestOptions};
use reqwest::Method;

fn is_allowed_forward_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "fwdi.ai" || h.ends_with(".fwdi.ai") || h == "localhost" || h == "127.0.0.1" || h == "::1"
}

impl ForwardClient {
    // ---- Dedicated AI Cluster Validation & Attestation ----

    pub async fn list_cluster_validation_runs(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/validation-runs"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_validation_run(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/validation-runs"),
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_validation_run(
        &self,
        cluster_id: &str,
        run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn export_cluster_validation_run(
        &self,
        cluster_id: &str,
        run_id: &str,
        format: &str,
    ) -> Result<(Vec<u8>, String), ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let query = vec![("format".to_string(), format.to_string())];
        let (bytes, headers) = self
            .execute_bytes(
                &self.grid_base_url,
                &self.grid_audience,
                Method::GET,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/export"),
                &query,
                &RequestOptions::default(),
            )
            .await?;
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok((bytes, ct))
    }

    pub async fn download_cluster_validation_artifact(
        &self,
        cluster_id: &str,
        run_id: &str,
        artifact_id: &str,
    ) -> Result<(Vec<u8>, String), ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let aid = encode_path_segment(artifact_id, "artifact_id")?;
        let (bytes, headers) = self
            .execute_bytes(
                &self.grid_base_url,
                &self.grid_audience,
                Method::GET,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/artifacts/{aid}"),
                &[],
                &RequestOptions::default(),
            )
            .await?;
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok((bytes, ct))
    }

    pub async fn handoff_cluster_validation_run(
        &self,
        cluster_id: &str,
        run_id: &str,
        action: &str,
        package_sha256: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let body = serde_json::json!({
            "action": action,
            "package_sha256": package_sha256,
        });
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/handoff"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn import_cluster_validation_customer_acceptance(
        &self,
        cluster_id: &str,
        run_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/customer-acceptance"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn cancel_cluster_validation_run(
        &self,
        cluster_id: &str,
        run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/cancel"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_validation_attestation(
        &self,
        cluster_id: &str,
        run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/attestation"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_cluster_validation_attestation(
        &self,
        cluster_id: &str,
        run_id: &str,
        envelope: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/validation-runs/{rid}/attestation/verify"),
                &[],
                Some(envelope),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_attestation(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/attestation"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Self-Serve Cluster Active Health Checks ----

    pub async fn get_cluster_health_check_catalog(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/health-checks/catalog"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_health_checks(
        &self,
        cluster_id: &str,
        limit: Option<u32>,
        after: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        if let Some(cur) = after.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("after".to_string(), cur.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/health-checks"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_health_check(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/health-checks"),
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_health_check(
        &self,
        cluster_id: &str,
        check_run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(check_run_id, "check_run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/health-checks/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_health_check_node_output(
        &self,
        cluster_id: &str,
        check_run_id: &str,
        node_alias: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(check_run_id, "check_run_id")?;
        let na = encode_path_segment(node_alias, "node_alias")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/health-checks/{rid}/nodes/{na}/output"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn cancel_cluster_health_check(
        &self,
        cluster_id: &str,
        check_run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(check_run_id, "check_run_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/health-checks/{rid}/cancel"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn export_cluster_health_check(
        &self,
        cluster_id: &str,
        check_run_id: &str,
        format: &str,
    ) -> Result<(Vec<u8>, String), ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let rid = encode_path_segment(check_run_id, "check_run_id")?;
        let query = vec![("format".to_string(), format.to_string())];
        let (bytes, headers) = self
            .execute_bytes(
                &self.grid_base_url,
                &self.grid_audience,
                Method::GET,
                &format!("/v1/clusters/{cid}/health-checks/{rid}/export"),
                &query,
                &RequestOptions::default(),
            )
            .await?;
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok((bytes, ct))
    }

    // ---- Benchmarks, Baselines & Attestation ----

    pub async fn list_benchmark_baselines(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/benchmarks/baselines",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_benchmark_report(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/benchmarks/verify",
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_benchmark_run(
        &self,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/benchmarks/runs", &[], Some(body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn list_benchmark_runs(
        &self,
        cluster_id: Option<&str>,
        limit: Option<u32>,
        after: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(cid) = cluster_id.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("cluster_id".to_string(), cid.to_string()));
        }
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        if let Some(cur) = after.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("after".to_string(), cur.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/benchmarks/runs",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_benchmark_run(&self, run_id: &str) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/benchmarks/runs/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_benchmark_run_attestation(
        &self,
        run_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/benchmarks/runs/{rid}/attestation"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_benchmark_run_attestation(
        &self,
        run_id: &str,
        envelope: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/benchmarks/runs/{rid}/attestation/verify"),
                &[],
                Some(envelope),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Dedicated AI Cluster Lifecycle, Observability, Hardware Faults, Add-ons & Access ----

    pub async fn get_cluster_catalog(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/catalog/clusters",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_storage_availability(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/clusters/storage-availability",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn quote_cluster(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/clusters/quote",
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster(
        &self,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/clusters", &[], Some(body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn delete_cluster(&self, cluster_id: &str) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_logs(
        &self,
        cluster_id: &str,
        limit: Option<u32>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mut query = Vec::new();
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/logs"),
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_provisioning_status(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/provisioning-status"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_observability(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/observability"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_manifests(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/manifests"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_hardware_faults(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/hardware-faults"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn approve_cluster_hardware_fault_drain(
        &self,
        cluster_id: &str,
        incident_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let iid = encode_path_segment(incident_id, "incident_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/hardware-faults/{iid}/approve-drain"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_remediation_policy(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/remediation-policy"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_remediation_policy(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/remediation-policy"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_grafana(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/observability/grafana"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_grafana(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PATCH,
                &format!("/v1/clusters/{cid}/observability/grafana"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_addons(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/addons"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn mutate_cluster_addon(
        &self,
        cluster_id: &str,
        addon_id: &str,
        action: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let aid = encode_path_segment(addon_id, "addon_id")?;
        let act = encode_path_segment(action, "action")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/addons/{aid}:{act}"),
                &[],
                body,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_audit_logs_config(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/audit-logs/config"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_audit_logs_config(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/audit-logs/config"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_audit_logs_oidc_identity(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/audit-logs/oidc-identity"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_audit_log_sinks(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/audit-logs/sinks"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_audit_log_sink(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/audit-logs/sinks"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_cluster_audit_log_sink(
        &self,
        cluster_id: &str,
        sink_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let sid = encode_path_segment(sink_id, "sink_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/audit-logs/sinks/{sid}/verify"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_cluster_audit_log_sink(
        &self,
        cluster_id: &str,
        sink_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let sid = encode_path_segment(sink_id, "sink_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/audit-logs/sinks/{sid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_ssh_info(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/ssh"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_upgrade_paths(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/upgrade-paths"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn trigger_cluster_upgrade(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/upgrade"),
                &[],
                Some(body),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_company_approvals(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/access/approvals"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_delegations(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/access/delegations"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_firewall(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/firewall"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_storage(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PATCH,
                &format!("/v1/clusters/{cid}/storage"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn resize_cluster_lustre(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/lustre/resize"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_s3_mounts(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/storage/s3-mounts"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_s3_mount(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/storage/s3-mounts"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_cluster_s3_mount(
        &self,
        cluster_id: &str,
        mount_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mid = encode_path_segment(mount_id, "mount_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/storage/s3-mounts/{mid}/verify"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_cluster_s3_mount(
        &self,
        cluster_id: &str,
        mount_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let mid = encode_path_segment(mount_id, "mount_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/storage/s3-mounts/{mid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_cluster_private_links(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/private-links"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_private_link(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/private-links"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn verify_cluster_private_link(
        &self,
        cluster_id: &str,
        link_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let lid = encode_path_segment(link_id, "link_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/private-links/{lid}/verify"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn delete_cluster_private_link(
        &self,
        cluster_id: &str,
        link_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let lid = encode_path_segment(link_id, "link_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/private-links/{lid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_ssh_keys(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/ssh/keys"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_node_access(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/node-access"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_cluster_upgrade_operation(
        &self,
        cluster_id: &str,
        operation_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let oid = encode_path_segment(operation_id, "operation_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/clusters/{cid}/upgrade/operations/{oid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn rollback_cluster_upgrade(
        &self,
        cluster_id: &str,
        upgrade_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let uid = encode_path_segment(upgrade_id, "upgrade_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/upgrade/{uid}/rollback"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn update_cluster_maintenance_policy(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::PUT,
                &format!("/v1/clusters/{cid}/maintenance-policy"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_company_approval(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/access/approvals"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn revoke_cluster_company_approval(
        &self,
        cluster_id: &str,
        approval_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let aid = encode_path_segment(approval_id, "approval_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/access/approvals/{aid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_cluster_delegation(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/clusters/{cid}/access/delegations"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn revoke_cluster_delegation(
        &self,
        cluster_id: &str,
        delegation_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let did = encode_path_segment(delegation_id, "delegation_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/clusters/{cid}/access/delegations/{did}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Capacity Reservations (`GET/POST /v1/reservations*`) ----

    pub async fn list_reservations(
        &self,
        status: Option<&str>,
        region: Option<&str>,
        accelerator_type: Option<&str>,
        limit: Option<u32>,
        after: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(s) = status.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("status".to_string(), s.to_string()));
        }
        if let Some(r) = region.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("region".to_string(), r.to_string()));
        }
        if let Some(a) = accelerator_type.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("accelerator_type".to_string(), a.to_string()));
        }
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        if let Some(cur) = after.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("after".to_string(), cur.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/reservations",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_reservation(
        &self,
        reservation_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(reservation_id, "reservation_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/reservations/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn check_reservation_capacity(
        &self,
        reservation_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(reservation_id, "reservation_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/reservations/{rid}/check"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Generic Contract-Driven Request (`fwdi api`) with Forward-Host Credential Guard ----

    pub async fn raw_api_request(
        &self,
        host_kind: &str,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        idempotency_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::Config(
                "API path must start with '/' (absolute URLs to foreign hosts are refused)".into(),
            ));
        }
        let (base_url, audience) = match host_kind.trim().to_ascii_lowercase().as_str() {
            "grid" | "bff" => (&self.grid_base_url, &self.grid_audience),
            "api" | "inference" => (&self.api_base_url, &self.api_audience),
            "auth" | "identity" => (&self.auth_url, &self.auth_url),
            other => {
                return Err(ClientError::Config(format!(
                    "Unknown --host '{other}'; expected one of: grid, api, auth"
                )));
            }
        };
        let parsed = url::Url::parse(base_url)
            .map_err(|e| ClientError::Config(format!("Invalid base URL '{base_url}': {e}")))?;
        let host = parsed.host_str().unwrap_or("");
        if !is_allowed_forward_host(host) {
            return Err(ClientError::Config(format!(
                "Refusing to send Forward credentials to non-Forward host '{host}'"
            )));
        }
        let opts = RequestOptions {
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            idempotent: matches!(method, Method::PUT | Method::DELETE) || idempotency_key.is_some(),
            ..Default::default()
        };
        let (raw, _) = self
            .execute_text(base_url, audience, method, path, query, body, &opts)
            .await?;
        if raw.trim().is_empty() {
            return Ok(serde_json::json!({ "status": "ok" }));
        }
        match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(v) => Ok(v),
            Err(_) => Ok(serde_json::json!({ "raw": raw })),
        }
    }
}
