//! Full Forward Intelligence Platform API coverage for `fwdi-client`:
//! status, capabilities, environments, AWS grants, marketplace, MCP servers, onboarding,
//! routing & governance policies, RL qualification, Architect, Studio, Reimaginer,
//! Reseller, SecOps, Settings, Support, Traces, Tunnels, Vaults, Vector Maps,
//! Webhooks, Elastic Yield / Exchange, Compute Pods, and Evaluators.

use crate::error::ClientError;
use crate::resources::{
    encode_path_segment, validate_compute_pod_create_allowlists,
    validate_compute_pod_tunnel_allowlists, validate_ssh_token_allowlists,
};
use crate::{ForwardClient, RequestOptions};
use reqwest::Method;

impl ForwardClient {
    async fn grid_call(
        &self,
        method: Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotency_key: idem_key.map(ToOwned::to_owned),
            idempotent: matches!(method, Method::PUT | Method::DELETE) || idem_key.is_some(),
            ..Default::default()
        };
        let (data, _) = self.grid_request(method, path, query, body, &opts).await?;
        Ok(data)
    }

    // ---- Status & Capabilities ----

    pub async fn get_status(&self, public: bool) -> Result<serde_json::Value, ClientError> {
        let path = if public {
            "/v1/status/public"
        } else {
            "/v1/status"
        };
        self.grid_call(Method::GET, path, &[], None, None).await
    }

    pub async fn get_sandbox_capabilities(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/sandboxes/capabilities", &[], None, None)
            .await
    }

    pub async fn get_training_capabilities(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/training/primitives/capabilities",
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn get_async_rl_capabilities(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/training/async-rl/capabilities",
            &[],
            None,
            None,
        )
        .await
    }

    // ---- Environments ----

    pub async fn list_environments(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/environments", &[], None, None)
            .await
    }

    pub async fn create_environment(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/environments", &[], Some(body), idem_key)
            .await
    }

    pub async fn get_environment(&self, env_id: &str) -> Result<serde_json::Value, ClientError> {
        let trimmed = env_id.trim().trim_start_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return Err(ClientError::Config("Invalid env_id".into()));
        }
        self.grid_call(
            Method::GET,
            &format!("/v1/environments/{trimmed}"),
            &[],
            None,
            None,
        )
        .await
    }

    // ---- AWS Grants ----

    pub async fn create_aws_grant(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/aws-connections/grants",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn get_aws_grant(
        &self,
        connection_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(connection_id, "connection_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/aws-connections/{cid}/grant"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn get_aws_grant_template(
        &self,
        connection_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(connection_id, "connection_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/aws-connections/{cid}/grant/template"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn register_aws_grant(
        &self,
        connection_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(connection_id, "connection_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/aws-connections/{cid}/grant/register"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Marketplace ----

    pub async fn list_marketplace_servers(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/marketplace/servers", &[], None, None)
            .await
    }

    pub async fn create_marketplace_lease(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/marketplace/servers/leases",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn lease_marketplace_server(
        &self,
        server_unit_id: &str,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(server_unit_id, "server_unit_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/marketplace/servers/{sid}/lease"),
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn update_marketplace_host_pricing(
        &self,
        host_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let hid = encode_path_segment(host_id, "host_id")?;
        self.grid_call(
            Method::PUT,
            &format!("/v1/marketplace/hosts/{hid}/pricing"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn verify_aws_marketplace_entitlement(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/marketplace/aws/entitlement",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- MCP Servers ----

    pub async fn list_mcp_servers(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/agents/mcp-servers", &[], None, None)
            .await
    }

    pub async fn create_mcp_server(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/mcp-servers",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn update_mcp_server(
        &self,
        server_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(server_id, "server_id")?;
        self.grid_call(
            Method::PATCH,
            &format!("/v1/agents/mcp-servers/{sid}"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn delete_mcp_server(
        &self,
        server_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(server_id, "server_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/agents/mcp-servers/{sid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn verify_mcp_server(
        &self,
        server_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(server_id, "server_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/mcp-servers/{sid}:verify"),
            &[],
            None,
            None,
        )
        .await
    }

    // ---- Onboarding ----

    pub async fn get_onboarding_status(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/onboarding/status", &[], None, None)
            .await
    }

    pub async fn complete_onboarding(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/onboarding/complete",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Routing & Governance Policies ----

    pub async fn get_routing_policy(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/policies/routing", &[], None, None)
            .await
    }

    pub async fn update_routing_policy(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::PUT, "/v1/policies/routing", &[], Some(body), None)
            .await
    }

    pub async fn get_governance_policy(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/governance/policy", &[], None, None)
            .await
    }

    pub async fn update_governance_policy(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::PUT, "/v1/governance/policy", &[], Some(body), None)
            .await
    }

    // ---- Qualification (SecOps RL, FDE RL, Partner Node) ----

    pub async fn qualify_secops_rl(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/secops/rl/qualify", &[], Some(body), None)
            .await
    }

    pub async fn qualify_fde_rl(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/fde/rl/qualify", &[], Some(body), None)
            .await
    }

    // ---- Architect ----

    pub async fn get_architect_workspace(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/agents/architect/workspace",
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn architect_plan(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/architect/plan",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn architect_build(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/architect/build",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn architect_compile_sop(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/architect/compile-backoffice-sop",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn get_architect_insights(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/agents/architect/admin/insights",
            &[],
            None,
            None,
        )
        .await
    }

    // ---- Studio ----

    pub async fn get_studio_workspace(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/agents/studio/workspace", &[], None, None)
            .await
    }

    pub async fn list_studio_connectors(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/agents/studio/connectors", &[], None, None)
            .await
    }

    pub async fn connect_studio_connector(
        &self,
        provider_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(provider_id, "provider_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/studio/connectors/{pid}:connect"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn complete_studio_connector(
        &self,
        connection_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(connection_id, "connection_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/studio/connectors/{cid}:complete"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn delete_studio_connector(
        &self,
        connection_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(connection_id, "connection_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/agents/studio/connectors/{cid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn create_studio_flow(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/studio/flows",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn generate_studio_flow(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/studio/flows:generate",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn validate_studio_flow(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/studio/flows:validate",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn publish_studio_flow(
        &self,
        flow_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let fid = encode_path_segment(flow_id, "flow_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/studio/flows/{fid}:publish"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn get_studio_flow_version(
        &self,
        flow_id: &str,
        version: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let fid = encode_path_segment(flow_id, "flow_id")?;
        let ver = encode_path_segment(version, "version")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/agents/studio/flows/{fid}/versions/{ver}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn update_studio_guardrails_policy(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::PUT,
            "/v1/agents/studio/guardrails/policy",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn test_studio_guardrails(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/studio/guardrails:test",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn run_studio_simulation(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/studio/simulations:run",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn harden_studio_simulation(
        &self,
        simulation_run_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(simulation_run_id, "simulation_run_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/studio/simulations/{sid}:harden"),
            &[],
            body,
            None,
        )
        .await
    }

    // ---- Reimaginer ----

    pub async fn get_reimaginer_workspace(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/agents/reimaginer/workspace",
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn create_reimaginer_engagement(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/reimaginer/engagements",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn sign_off_reimaginer_engagement(
        &self,
        engagement_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(engagement_id, "engagement_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/reimaginer/engagements/{eid}:sign-off"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn get_reimaginer_workbench(
        &self,
        engagement_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(engagement_id, "engagement_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/fde/reimaginer/engagements/{eid}/workbench"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn reimaginer_dual_sod_sign_off(
        &self,
        engagement_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(engagement_id, "engagement_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/fde/reimaginer/engagements/{eid}:dual-sod-sign-off"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn reimaginer_shadow_calibration(
        &self,
        engagement_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(engagement_id, "engagement_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/fde/reimaginer/engagements/{eid}/shadow-calibration"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn approve_reimaginer_skill_patch(
        &self,
        engagement_id: &str,
        cluster_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(engagement_id, "engagement_id")?;
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/fde/reimaginer/engagements/{eid}/skill-patches/{cid}:approve"),
            &[],
            body,
            None,
        )
        .await
    }

    // ---- Reseller ----

    pub async fn create_reseller_sub_org(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/reseller/sub-organizations",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn list_reseller_allocations(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/reseller/allocations", &[], None, None)
            .await
    }

    pub async fn create_reseller_allocation(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/reseller/allocations",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn suspend_reseller_sub_org(
        &self,
        child_org_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(child_org_id, "child_org_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/reseller/sub-organizations/{cid}/suspend"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn list_reseller_links(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/reseller/links", &[], None, None)
            .await
    }

    pub async fn create_reseller_link(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/reseller/links", &[], Some(body), None)
            .await
    }

    pub async fn record_reseller_usage(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/reseller/usage", &[], Some(body), None)
            .await
    }

    pub async fn reconcile_reseller_allocations(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/reseller/allocations/reconcile",
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn get_reseller_commissions_statement(
        &self,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::GET,
            "/v1/reseller/commissions/statement",
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn preview_deal_desk_partner_pool(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/deal-desk/partner-pools/preview",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- SecOps ----

    pub async fn secops_ingest(
        &self,
        kind: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let path = match kind {
            "ocsf" => "/v1/secops/ingest/ocsf",
            "bucket-pull" => "/v1/secops/ingest/bucket-pull",
            "ai-fleet" => "/v1/secops/ingest/ai-fleet",
            other => {
                return Err(ClientError::Config(format!(
                    "Unknown secops ingest source '{other}'"
                )));
            }
        };
        self.grid_call(Method::POST, path, &[], Some(body), None)
            .await
    }

    pub async fn secops_list_events(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/lake/events", &[], None, None)
            .await
    }

    pub async fn secops_list_alerts(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/lake/alerts", &[], None, None)
            .await
    }

    pub async fn secops_get_metering(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/lake/metering", &[], None, None)
            .await
    }

    pub async fn secops_purple_team_validate(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/secops/purple-team/validate",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn secops_list_connectors(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/connectors", &[], None, None)
            .await
    }

    pub async fn secops_upsert_connector(
        &self,
        vendor: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let v = encode_path_segment(vendor, "vendor")?;
        self.grid_call(
            Method::PUT,
            &format!("/v1/secops/connectors/{v}"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn secops_delete_connector(
        &self,
        vendor: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let v = encode_path_segment(vendor, "vendor")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/secops/connectors/{v}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn secops_test_connector(
        &self,
        vendor: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let v = encode_path_segment(vendor, "vendor")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/secops/connectors/{v}/test"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn secops_list_alert_routes(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/alerts/routes", &[], None, None)
            .await
    }

    pub async fn secops_create_alert_route(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/secops/alerts/routes",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn secops_delete_alert_route(
        &self,
        route_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(route_id, "route_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/secops/alerts/routes/{rid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn secops_list_alert_dispatches(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/alerts/dispatches", &[], None, None)
            .await
    }

    pub async fn secops_list_rl_dispatches(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/secops/rl/dispatches", &[], None, None)
            .await
    }

    pub async fn secops_dispatch_rl(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/secops/rl/dispatch",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Settings ----

    pub async fn get_org_settings(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/settings/organization", &[], None, None)
            .await
    }

    pub async fn update_org_settings(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::PATCH,
            "/v1/settings/organization",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn get_settings_copy(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/settings/copy", &[], None, None)
            .await
    }

    pub async fn localize_settings_copy(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/settings/copy/localize",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Support ----

    pub async fn list_support_requests(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/support/requests", &[], None, None)
            .await
    }

    pub async fn create_support_request(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/support/requests",
            &[],
            Some(body),
            idem_key,
        )
        .await
    }

    pub async fn get_support_request(
        &self,
        request_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(request_id, "request_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/support/requests/{rid}"),
            &[],
            None,
            None,
        )
        .await
    }

    // ---- Traces ----

    pub async fn list_traces(&self, limit: Option<u32>) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        self.grid_call(Method::GET, "/v1/traces", &query, None, None)
            .await
    }

    pub async fn create_trace(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/traces", &[], Some(body), idem_key)
            .await
    }

    pub async fn get_trace(&self, trace_id: &str) -> Result<serde_json::Value, ClientError> {
        let tid = encode_path_segment(trace_id, "trace_id")?;
        self.grid_call(Method::GET, &format!("/v1/traces/{tid}"), &[], None, None)
            .await
    }

    pub async fn update_trace_consent(
        &self,
        trace_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let tid = encode_path_segment(trace_id, "trace_id")?;
        self.grid_call(
            Method::PATCH,
            &format!("/v1/traces/{tid}/consent"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn delete_trace(&self, trace_id: &str) -> Result<serde_json::Value, ClientError> {
        let tid = encode_path_segment(trace_id, "trace_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/traces/{tid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn purge_expired_traces(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/traces:purge-expired", &[], None, None)
            .await
    }

    pub async fn promote_trace(
        &self,
        trace_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let tid = encode_path_segment(trace_id, "trace_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/traces/{tid}/promote"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn export_trace_rollouts(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/traces:export-rollouts",
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Tunnels (Sandboxes & Compute Pods) ----

    pub async fn list_sandbox_tunnels(
        &self,
        sandbox_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/sandboxes/{sid}/tunnels"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn create_sandbox_tunnel(
        &self,
        sandbox_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let sid = encode_path_segment(sandbox_id, "sandbox_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/sandboxes/{sid}/tunnels"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn list_pod_tunnels(&self, pod_id: &str) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/compute/pods/{pid}/tunnels"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn create_pod_tunnel(
        &self,
        pod_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        validate_compute_pod_tunnel_allowlists(body)?;
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/compute/pods/{pid}/tunnels"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Vaults ----

    pub async fn list_vaults(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/agents/vaults", &[], None, None)
            .await
    }

    pub async fn create_vault(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/agents/vaults", &[], Some(body), idem_key)
            .await
    }

    pub async fn get_vault(&self, vault_id: &str) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/agents/vaults/{vid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn update_vault(
        &self,
        vault_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::PATCH,
            &format!("/v1/agents/vaults/{vid}"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn delete_vault(&self, vault_id: &str) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/agents/vaults/{vid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn list_vault_files(&self, vault_id: &str) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/agents/vaults/{vid}/files"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn delete_vault_file(
        &self,
        vault_id: &str,
        file_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        let fid = encode_path_segment(file_id, "file_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/agents/vaults/{vid}/files/{fid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn presign_vault_upload(
        &self,
        vault_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/vaults/{vid}/presign-upload"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn mint_vault_temp_credentials(
        &self,
        vault_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let vid = encode_path_segment(vault_id, "vault_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/vaults/{vid}:temporary-credentials"),
            &[],
            body,
            None,
        )
        .await
    }

    // ---- Vector Maps ----

    pub async fn create_vector_map_job(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/agents/vector-maps/jobs",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn get_vector_map_job(&self, job_id: &str) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/agents/vector-maps/jobs/{jid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn get_vector_map_points(
        &self,
        map_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let mid = encode_path_segment(map_id, "map_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/agents/vector-maps/{mid}/points"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn query_vector_map_point(
        &self,
        map_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let mid = encode_path_segment(map_id, "map_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/agents/vector-maps/{mid}/query-point"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Webhooks ----

    pub async fn get_quota_webhook(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/webhooks/quota", &[], None, None)
            .await
    }

    pub async fn configure_quota_webhook(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/webhooks/quota", &[], Some(body), None)
            .await
    }

    pub async fn test_quota_webhook(
        &self,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/webhooks/quota/test", &[], body, None)
            .await
    }

    // ---- Elastic Yield & Compute Exchange ----

    pub async fn list_exchange_listings(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/exchange/listings", &[], None, None)
            .await
    }

    pub async fn list_exchange_access_requests(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/exchange/access-requests", &[], None, None)
            .await
    }

    pub async fn create_exchange_access_request(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/exchange/access-requests",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn get_elastic_yield_cluster(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/exchange/elastic-yield/clusters/{cid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn update_elastic_yield_cluster(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        self.grid_call(
            Method::PUT,
            &format!("/v1/exchange/elastic-yield/clusters/{cid}"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn reclaim_elastic_yield_cluster(
        &self,
        cluster_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/exchange/elastic-yield/clusters/{cid}/reclaim"),
            &[],
            body,
            None,
        )
        .await
    }

    /// List Mode 1B scheduled idle lending windows for a cluster (`GET /v1/exchange/elastic-yield/clusters/{cluster_id}/windows`).
    pub async fn list_elastic_yield_scheduled_windows(
        &self,
        cluster_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        self.op_list_elastic_yield_scheduled_windows(&cid, &[], None)
            .await
    }

    /// Create a Mode 1B scheduled idle lending window for a cluster (`POST /v1/exchange/elastic-yield/clusters/{cluster_id}/windows`).
    pub async fn create_elastic_yield_scheduled_window(
        &self,
        cluster_id: &str,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotency_key: idem_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        self.op_create_elastic_yield_scheduled_window(&cid, &[], Some(body), Some(&opts))
            .await
    }

    /// Cancel a Mode 1B scheduled idle lending window (`DELETE /v1/exchange/elastic-yield/clusters/{cluster_id}/windows/{window_id}`).
    pub async fn cancel_elastic_yield_scheduled_window(
        &self,
        cluster_id: &str,
        window_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let wid = encode_path_segment(window_id, "window_id")?;
        self.op_cancel_elastic_yield_scheduled_window(&cid, &wid, &[], None)
            .await
    }

    /// Trigger the immediate owner kill-switch for an Elastic Yield cluster (`POST /v1/exchange/elastic-yield/clusters/{cluster_id}/kill-switch`).
    pub async fn trigger_elastic_yield_cluster_kill_switch(
        &self,
        cluster_id: &str,
        body: Option<&serde_json::Value>,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let cid = encode_path_segment(cluster_id, "cluster_id")?;
        let opts = RequestOptions {
            idempotency_key: idem_key.map(ToOwned::to_owned),
            idempotent: true,
            ..Default::default()
        };
        if let Some(payload) = body {
            self.execute_generated_json(
                crate::HostTarget::Grid,
                Method::POST,
                &format!("/v1/exchange/elastic-yield/clusters/{cid}/kill-switch"),
                &[],
                Some(payload),
                true,
                Some(&opts),
            )
            .await
        } else {
            self.op_trigger_elastic_yield_cluster_kill_switch(&cid, &[], Some(&opts))
                .await
        }
    }

    pub async fn list_partner_nodes(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/exchange/partner-nodes", &[], None, None)
            .await
    }

    pub async fn register_partner_node(
        &self,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(
            Method::POST,
            "/v1/exchange/partner-nodes",
            &[],
            Some(body),
            None,
        )
        .await
    }

    pub async fn certify_partner_node(
        &self,
        node_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let nid = encode_path_segment(node_id, "node_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/exchange/partner-nodes/{nid}/certify"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn heartbeat_partner_node(
        &self,
        node_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let nid = encode_path_segment(node_id, "node_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/exchange/partner-nodes/{nid}/heartbeat"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn delete_partner_node(
        &self,
        node_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let nid = encode_path_segment(node_id, "node_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/exchange/partner-nodes/{nid}"),
            &[],
            None,
            None,
        )
        .await
    }

    // ---- Compute Pods ----

    pub async fn list_compute_pods(&self) -> Result<serde_json::Value, ClientError> {
        self.list_compute_pods_with_query(&[]).await
    }

    pub async fn list_compute_pods_with_query(
        &self,
        query: &[(String, String)],
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/compute/pods", query, None, None)
            .await
    }

    pub async fn create_compute_pod(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        validate_compute_pod_create_allowlists(body)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key: idem_key.map(ToOwned::to_owned),
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/compute/pods", &[], Some(body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn get_compute_pod(&self, pod_id: &str) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/compute/pods/{pid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn delete_compute_pod(&self, pod_id: &str) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::DELETE,
            &format!("/v1/compute/pods/{pid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn get_compute_pod_logs(
        &self,
        pod_id: &str,
        tail_lines: Option<u32>,
        since_seconds: Option<u32>,
        timestamps: bool,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        let mut query = Vec::new();
        if let Some(lines) = tail_lines {
            query.push(("tailLines".to_string(), lines.to_string()));
        }
        if let Some(since) = since_seconds {
            query.push(("sinceSeconds".to_string(), since.to_string()));
        }
        if timestamps {
            query.push(("timestamps".to_string(), "true".to_string()));
        }
        self.grid_call(
            Method::GET,
            &format!("/v1/compute/pods/{pid}/logs"),
            &query,
            None,
            None,
        )
        .await
    }

    pub async fn get_compute_pod_ports(
        &self,
        pod_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/compute/pods/{pid}/ports"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn create_compute_pod_ssh_token(
        &self,
        pod_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        validate_ssh_token_allowlists(body)?;
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/compute/pods/{pid}/ssh-token"),
            &[],
            body,
            None,
        )
        .await
    }

    pub async fn exec_compute_pod(
        &self,
        pod_id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(pod_id, "pod_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/compute/pods/{pid}/exec"),
            &[],
            Some(body),
            None,
        )
        .await
    }

    // ---- Evaluators ----

    pub async fn list_evaluators(&self) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::GET, "/v1/evaluators", &[], None, None)
            .await
    }

    pub async fn create_evaluator(
        &self,
        body: &serde_json::Value,
        idem_key: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        self.grid_call(Method::POST, "/v1/evaluators", &[], Some(body), idem_key)
            .await
    }

    pub async fn get_evaluator(
        &self,
        evaluator_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(evaluator_id, "evaluator_id")?;
        self.grid_call(
            Method::GET,
            &format!("/v1/evaluators/{eid}"),
            &[],
            None,
            None,
        )
        .await
    }

    pub async fn validate_evaluator(
        &self,
        evaluator_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let eid = encode_path_segment(evaluator_id, "evaluator_id")?;
        self.grid_call(
            Method::POST,
            &format!("/v1/evaluators/{eid}:validate"),
            &[],
            body,
            None,
        )
        .await
    }
}
