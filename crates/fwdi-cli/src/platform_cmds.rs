use crate::config::load_json_arg;
use clap::Subcommand;
use fwdi_client::{ClientError, ForwardClient};

#[derive(Debug, Subcommand)]
pub enum CapabilitiesAction {
    /// Inspect all sandbox, training, async-RL, and entitlement capabilities
    All,
    /// Inspect sandbox compute capabilities
    Sandboxes,
    /// Inspect training primitive capabilities
    Training,
    /// Inspect async RL capabilities
    AsyncRl,
    /// Inspect organization entitlement summary
    Entitlements,
}

#[derive(Debug, Subcommand)]
pub enum EnvAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        env_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum GrantsAction {
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        connection_id: String,
    },
    Template {
        connection_id: String,
    },
    Register {
        connection_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum MarketplaceAction {
    Servers,
    CreateLease {
        #[arg(long)]
        spec: String,
    },
    Lease {
        server_unit_id: String,
        #[arg(long)]
        spec: String,
    },
    Pricing {
        host_id: String,
        #[arg(long)]
        spec: String,
    },
    AwsEntitlement {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Update {
        server_id: String,
        #[arg(long)]
        spec: String,
    },
    Delete {
        server_id: String,
    },
    Verify {
        server_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum OnboardingAction {
    Status,
    Complete {
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    RoutingGet,
    RoutingSet {
        #[arg(long)]
        spec: String,
    },
    GovernanceGet,
    GovernanceSet {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum QualifyAction {
    SecopsRl {
        #[arg(long)]
        spec: String,
    },
    FdeRl {
        #[arg(long)]
        spec: String,
    },
    PartnerNode {
        node_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ArchitectAction {
    Workspace,
    Plan {
        #[arg(long)]
        spec: String,
    },
    Build {
        #[arg(long)]
        spec: String,
    },
    CompileSop {
        #[arg(long)]
        spec: String,
    },
    Insights,
}

#[derive(Debug, Subcommand)]
pub enum StudioAction {
    Workspace,
    ConnectorsList,
    ConnectorConnect {
        provider_id: String,
        #[arg(long)]
        spec: String,
    },
    ConnectorComplete {
        connection_id: String,
        #[arg(long)]
        spec: String,
    },
    ConnectorDelete {
        connection_id: String,
    },
    FlowCreate {
        #[arg(long)]
        spec: String,
    },
    FlowGenerate {
        #[arg(long)]
        spec: String,
    },
    FlowValidate {
        #[arg(long)]
        spec: String,
    },
    FlowPublish {
        flow_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    FlowVersion {
        flow_id: String,
        version: String,
    },
    GuardrailsSet {
        #[arg(long)]
        spec: String,
    },
    GuardrailsTest {
        #[arg(long)]
        spec: String,
    },
    Simulate {
        #[arg(long)]
        spec: String,
    },
    Harden {
        simulation_run_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ReimaginerAction {
    Workspace,
    CreateEngagement {
        #[arg(long)]
        spec: String,
    },
    SignOff {
        engagement_id: String,
        #[arg(long)]
        spec: String,
    },
    Workbench {
        engagement_id: String,
    },
    DualSodSignOff {
        engagement_id: String,
        #[arg(long)]
        spec: String,
    },
    ShadowCalibration {
        engagement_id: String,
        #[arg(long)]
        spec: String,
    },
    ApproveSkillPatch {
        engagement_id: String,
        cluster_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ResellerAction {
    CreateSubOrg {
        #[arg(long)]
        spec: String,
    },
    AllocationsList,
    AllocationsCreate {
        #[arg(long)]
        spec: String,
    },
    SuspendSubOrg {
        child_org_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    LinksList,
    LinksCreate {
        #[arg(long)]
        spec: String,
    },
    RecordUsage {
        #[arg(long)]
        spec: String,
    },
    Reconcile,
    Commissions,
    PartnerPoolPreview {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SecopsAction {
    Ingest {
        #[arg(long, value_parser = ["ocsf", "bucket-pull", "ai-fleet"])]
        source: String,
        #[arg(long)]
        spec: String,
    },
    Events,
    Alerts,
    Metering,
    PurpleTeamValidate {
        #[arg(long)]
        spec: String,
    },
    ConnectorsList,
    ConnectorSet {
        vendor: String,
        #[arg(long)]
        spec: String,
    },
    ConnectorDelete {
        vendor: String,
    },
    ConnectorTest {
        vendor: String,
    },
    AlertRoutesList,
    AlertRoutesCreate {
        #[arg(long)]
        spec: String,
    },
    AlertRoutesDelete {
        route_id: String,
    },
    AlertDispatches,
    RlDispatches,
    RlDispatch {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SettingsAction {
    Get,
    Update {
        #[arg(long)]
        spec: String,
    },
    Copy,
    LocalizeCopy {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SupportAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        request_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TracesAction {
    List {
        #[arg(long)]
        limit: Option<u32>,
    },
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        trace_id: String,
    },
    Consent {
        trace_id: String,
        #[arg(long)]
        spec: String,
    },
    Delete {
        trace_id: String,
    },
    PurgeExpired,
    Promote {
        trace_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    ExportRollouts {
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TunnelAction {
    SandboxList {
        sandbox_id: String,
    },
    SandboxCreate {
        sandbox_id: String,
        #[arg(long)]
        spec: String,
    },
    PodList {
        pod_id: String,
    },
    PodCreate {
        pod_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        vault_id: String,
    },
    Update {
        vault_id: String,
        #[arg(long)]
        spec: String,
    },
    Delete {
        vault_id: String,
    },
    Files {
        vault_id: String,
    },
    DeleteFile {
        vault_id: String,
        file_id: String,
    },
    PresignUpload {
        vault_id: String,
        #[arg(long)]
        spec: String,
    },
    TempCredentials {
        vault_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VectorMapsAction {
    CreateJob {
        #[arg(long)]
        spec: String,
    },
    GetJob {
        job_id: String,
    },
    Points {
        map_id: String,
    },
    QueryPoint {
        map_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
#[allow(clippy::enum_variant_names)]
pub enum WebhooksAction {
    QuotaGet,
    QuotaSet {
        #[arg(long)]
        spec: String,
    },
    QuotaTest {
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum YieldAction {
    Listings,
    AccessRequestsList,
    AccessRequestsCreate {
        #[arg(long)]
        spec: String,
    },
    ClusterGet {
        cluster_id: String,
    },
    ClusterSet {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    ClusterReclaim {
        cluster_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    PartnerNodesList,
    PartnerNodesRegister {
        #[arg(long)]
        spec: String,
    },
    PartnerNodesCertify {
        node_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    PartnerNodesHeartbeat {
        node_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    PartnerNodesDelete {
        node_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PodsAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        pod_id: String,
    },
    Delete {
        pod_id: String,
    },
    Ports {
        pod_id: String,
    },
    SshToken {
        pod_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    Exec {
        pod_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum EvaluatorsAction {
    List,
    Create {
        #[arg(long)]
        spec: String,
    },
    Get {
        evaluator_id: String,
    },
    Validate {
        evaluator_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

pub async fn handle_capabilities(
    client: &ForwardClient,
    action: &CapabilitiesAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        CapabilitiesAction::Sandboxes => client.get_sandbox_capabilities().await,
        CapabilitiesAction::Training => client.get_training_capabilities().await,
        CapabilitiesAction::AsyncRl => client.get_async_rl_capabilities().await,
        CapabilitiesAction::Entitlements => client.get_entitlements_summary().await,
        CapabilitiesAction::All => {
            let (sb, tr, arl, ent) = tokio::join!(
                client.get_sandbox_capabilities(),
                client.get_training_capabilities(),
                client.get_async_rl_capabilities(),
                client.get_entitlements_summary(),
            );
            Ok(serde_json::json!({
                "sandboxes": sb.ok(),
                "training": tr.ok(),
                "asyncRl": arl.ok(),
                "entitlements": ent.ok(),
            }))
        }
    }
}

pub async fn handle_env(
    client: &ForwardClient,
    action: &EnvAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        EnvAction::List => client.list_environments().await,
        EnvAction::Create { spec } => {
            client
                .create_environment(&load_json_arg(spec)?, idem_key)
                .await
        }
        EnvAction::Get { env_id } => client.get_environment(env_id).await,
    }
}

pub async fn handle_grants(
    client: &ForwardClient,
    action: &GrantsAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        GrantsAction::Create { spec } => {
            client
                .create_aws_grant(&load_json_arg(spec)?, idem_key)
                .await
        }
        GrantsAction::Get { connection_id } => client.get_aws_grant(connection_id).await,
        GrantsAction::Template { connection_id } => {
            client.get_aws_grant_template(connection_id).await
        }
        GrantsAction::Register {
            connection_id,
            spec,
        } => {
            client
                .register_aws_grant(connection_id, &load_json_arg(spec)?)
                .await
        }
    }
}

pub async fn handle_marketplace(
    client: &ForwardClient,
    action: &MarketplaceAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        MarketplaceAction::Servers => client.list_marketplace_servers().await,
        MarketplaceAction::CreateLease { spec } => {
            client
                .create_marketplace_lease(&load_json_arg(spec)?, idem_key)
                .await
        }
        MarketplaceAction::Lease {
            server_unit_id,
            spec,
        } => {
            client
                .lease_marketplace_server(server_unit_id, &load_json_arg(spec)?, idem_key)
                .await
        }
        MarketplaceAction::Pricing { host_id, spec } => {
            client
                .update_marketplace_host_pricing(host_id, &load_json_arg(spec)?)
                .await
        }
        MarketplaceAction::AwsEntitlement { spec } => {
            client
                .verify_aws_marketplace_entitlement(&load_json_arg(spec)?)
                .await
        }
    }
}

pub async fn handle_mcp(
    client: &ForwardClient,
    action: &McpAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        McpAction::List => client.list_mcp_servers().await,
        McpAction::Create { spec } => {
            client
                .create_mcp_server(&load_json_arg(spec)?, idem_key)
                .await
        }
        McpAction::Update { server_id, spec } => {
            client
                .update_mcp_server(server_id, &load_json_arg(spec)?)
                .await
        }
        McpAction::Delete { server_id } => client.delete_mcp_server(server_id).await,
        McpAction::Verify { server_id } => client.verify_mcp_server(server_id).await,
    }
}

pub async fn handle_onboarding(
    client: &ForwardClient,
    action: &OnboardingAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        OnboardingAction::Status => client.get_onboarding_status().await,
        OnboardingAction::Complete { spec } => {
            let body = match spec {
                Some(raw) => load_json_arg(raw)?,
                None => serde_json::json!({}),
            };
            client.complete_onboarding(&body).await
        }
    }
}

pub async fn handle_policy(
    client: &ForwardClient,
    action: &PolicyAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        PolicyAction::RoutingGet => client.get_routing_policy().await,
        PolicyAction::RoutingSet { spec } => {
            client.update_routing_policy(&load_json_arg(spec)?).await
        }
        PolicyAction::GovernanceGet => client.get_governance_policy().await,
        PolicyAction::GovernanceSet { spec } => {
            client.update_governance_policy(&load_json_arg(spec)?).await
        }
    }
}

pub async fn handle_qualify(
    client: &ForwardClient,
    action: &QualifyAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        QualifyAction::SecopsRl { spec } => client.qualify_secops_rl(&load_json_arg(spec)?).await,
        QualifyAction::FdeRl { spec } => client.qualify_fde_rl(&load_json_arg(spec)?).await,
        QualifyAction::PartnerNode { node_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.certify_partner_node(node_id, body.as_ref()).await
        }
    }
}

pub async fn handle_architect(
    client: &ForwardClient,
    action: &ArchitectAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        ArchitectAction::Workspace => client.get_architect_workspace().await,
        ArchitectAction::Plan { spec } => client.architect_plan(&load_json_arg(spec)?).await,
        ArchitectAction::Build { spec } => client.architect_build(&load_json_arg(spec)?).await,
        ArchitectAction::CompileSop { spec } => {
            client.architect_compile_sop(&load_json_arg(spec)?).await
        }
        ArchitectAction::Insights => client.get_architect_insights().await,
    }
}

pub async fn handle_studio(
    client: &ForwardClient,
    action: &StudioAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        StudioAction::Workspace => client.get_studio_workspace().await,
        StudioAction::ConnectorsList => client.list_studio_connectors().await,
        StudioAction::ConnectorConnect { provider_id, spec } => {
            client
                .connect_studio_connector(provider_id, &load_json_arg(spec)?)
                .await
        }
        StudioAction::ConnectorComplete {
            connection_id,
            spec,
        } => {
            client
                .complete_studio_connector(connection_id, &load_json_arg(spec)?)
                .await
        }
        StudioAction::ConnectorDelete { connection_id } => {
            client.delete_studio_connector(connection_id).await
        }
        StudioAction::FlowCreate { spec } => client.create_studio_flow(&load_json_arg(spec)?).await,
        StudioAction::FlowGenerate { spec } => {
            client.generate_studio_flow(&load_json_arg(spec)?).await
        }
        StudioAction::FlowValidate { spec } => {
            client.validate_studio_flow(&load_json_arg(spec)?).await
        }
        StudioAction::FlowPublish { flow_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.publish_studio_flow(flow_id, body.as_ref()).await
        }
        StudioAction::FlowVersion { flow_id, version } => {
            client.get_studio_flow_version(flow_id, version).await
        }
        StudioAction::GuardrailsSet { spec } => {
            client
                .update_studio_guardrails_policy(&load_json_arg(spec)?)
                .await
        }
        StudioAction::GuardrailsTest { spec } => {
            client.test_studio_guardrails(&load_json_arg(spec)?).await
        }
        StudioAction::Simulate { spec } => {
            client.run_studio_simulation(&load_json_arg(spec)?).await
        }
        StudioAction::Harden {
            simulation_run_id,
            spec,
        } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .harden_studio_simulation(simulation_run_id, body.as_ref())
                .await
        }
    }
}

pub async fn handle_reimaginer(
    client: &ForwardClient,
    action: &ReimaginerAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        ReimaginerAction::Workspace => client.get_reimaginer_workspace().await,
        ReimaginerAction::CreateEngagement { spec } => {
            client
                .create_reimaginer_engagement(&load_json_arg(spec)?, idem_key)
                .await
        }
        ReimaginerAction::SignOff {
            engagement_id,
            spec,
        } => {
            client
                .sign_off_reimaginer_engagement(engagement_id, &load_json_arg(spec)?)
                .await
        }
        ReimaginerAction::Workbench { engagement_id } => {
            client.get_reimaginer_workbench(engagement_id).await
        }
        ReimaginerAction::DualSodSignOff {
            engagement_id,
            spec,
        } => {
            client
                .reimaginer_dual_sod_sign_off(engagement_id, &load_json_arg(spec)?)
                .await
        }
        ReimaginerAction::ShadowCalibration {
            engagement_id,
            spec,
        } => {
            client
                .reimaginer_shadow_calibration(engagement_id, &load_json_arg(spec)?)
                .await
        }
        ReimaginerAction::ApproveSkillPatch {
            engagement_id,
            cluster_id,
            spec,
        } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .approve_reimaginer_skill_patch(engagement_id, cluster_id, body.as_ref())
                .await
        }
    }
}

pub async fn handle_reseller(
    client: &ForwardClient,
    action: &ResellerAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        ResellerAction::CreateSubOrg { spec } => {
            client
                .create_reseller_sub_org(&load_json_arg(spec)?, idem_key)
                .await
        }
        ResellerAction::AllocationsList => client.list_reseller_allocations().await,
        ResellerAction::AllocationsCreate { spec } => {
            client
                .create_reseller_allocation(&load_json_arg(spec)?, idem_key)
                .await
        }
        ResellerAction::SuspendSubOrg { child_org_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .suspend_reseller_sub_org(child_org_id, body.as_ref())
                .await
        }
        ResellerAction::LinksList => client.list_reseller_links().await,
        ResellerAction::LinksCreate { spec } => {
            client.create_reseller_link(&load_json_arg(spec)?).await
        }
        ResellerAction::RecordUsage { spec } => {
            client.record_reseller_usage(&load_json_arg(spec)?).await
        }
        ResellerAction::Reconcile => client.reconcile_reseller_allocations().await,
        ResellerAction::Commissions => client.get_reseller_commissions_statement().await,
        ResellerAction::PartnerPoolPreview { spec } => {
            client
                .preview_deal_desk_partner_pool(&load_json_arg(spec)?)
                .await
        }
    }
}

pub async fn handle_secops(
    client: &ForwardClient,
    action: &SecopsAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        SecopsAction::Ingest { source, spec } => {
            client.secops_ingest(source, &load_json_arg(spec)?).await
        }
        SecopsAction::Events => client.secops_list_events().await,
        SecopsAction::Alerts => client.secops_list_alerts().await,
        SecopsAction::Metering => client.secops_get_metering().await,
        SecopsAction::PurpleTeamValidate { spec } => {
            client
                .secops_purple_team_validate(&load_json_arg(spec)?)
                .await
        }
        SecopsAction::ConnectorsList => client.secops_list_connectors().await,
        SecopsAction::ConnectorSet { vendor, spec } => {
            client
                .secops_upsert_connector(vendor, &load_json_arg(spec)?)
                .await
        }
        SecopsAction::ConnectorDelete { vendor } => client.secops_delete_connector(vendor).await,
        SecopsAction::ConnectorTest { vendor } => client.secops_test_connector(vendor).await,
        SecopsAction::AlertRoutesList => client.secops_list_alert_routes().await,
        SecopsAction::AlertRoutesCreate { spec } => {
            client
                .secops_create_alert_route(&load_json_arg(spec)?)
                .await
        }
        SecopsAction::AlertRoutesDelete { route_id } => {
            client.secops_delete_alert_route(route_id).await
        }
        SecopsAction::AlertDispatches => client.secops_list_alert_dispatches().await,
        SecopsAction::RlDispatches => client.secops_list_rl_dispatches().await,
        SecopsAction::RlDispatch { spec } => client.secops_dispatch_rl(&load_json_arg(spec)?).await,
    }
}

pub async fn handle_settings(
    client: &ForwardClient,
    action: &SettingsAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        SettingsAction::Get => client.get_org_settings().await,
        SettingsAction::Update { spec } => client.update_org_settings(&load_json_arg(spec)?).await,
        SettingsAction::Copy => client.get_settings_copy().await,
        SettingsAction::LocalizeCopy { spec } => {
            client.localize_settings_copy(&load_json_arg(spec)?).await
        }
    }
}

pub async fn handle_support(
    client: &ForwardClient,
    action: &SupportAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        SupportAction::List => client.list_support_requests().await,
        SupportAction::Create { spec } => {
            client
                .create_support_request(&load_json_arg(spec)?, idem_key)
                .await
        }
        SupportAction::Get { request_id } => client.get_support_request(request_id).await,
    }
}

pub async fn handle_traces(
    client: &ForwardClient,
    action: &TracesAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        TracesAction::List { limit } => client.list_traces(*limit).await,
        TracesAction::Create { spec } => client.create_trace(&load_json_arg(spec)?, idem_key).await,
        TracesAction::Get { trace_id } => client.get_trace(trace_id).await,
        TracesAction::Consent { trace_id, spec } => {
            client
                .update_trace_consent(trace_id, &load_json_arg(spec)?)
                .await
        }
        TracesAction::Delete { trace_id } => client.delete_trace(trace_id).await,
        TracesAction::PurgeExpired => client.purge_expired_traces().await,
        TracesAction::Promote { trace_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.promote_trace(trace_id, body.as_ref()).await
        }
        TracesAction::ExportRollouts { spec } => {
            client.export_trace_rollouts(&load_json_arg(spec)?).await
        }
    }
}

pub async fn handle_tunnel(
    client: &ForwardClient,
    action: &TunnelAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        TunnelAction::SandboxList { sandbox_id } => client.list_sandbox_tunnels(sandbox_id).await,
        TunnelAction::SandboxCreate { sandbox_id, spec } => {
            client
                .create_sandbox_tunnel(sandbox_id, &load_json_arg(spec)?)
                .await
        }
        TunnelAction::PodList { pod_id } => client.list_pod_tunnels(pod_id).await,
        TunnelAction::PodCreate { pod_id, spec } => {
            client
                .create_pod_tunnel(pod_id, &load_json_arg(spec)?)
                .await
        }
    }
}

pub async fn handle_vault(
    client: &ForwardClient,
    action: &VaultAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        VaultAction::List => client.list_vaults().await,
        VaultAction::Create { spec } => client.create_vault(&load_json_arg(spec)?, idem_key).await,
        VaultAction::Get { vault_id } => client.get_vault(vault_id).await,
        VaultAction::Update { vault_id, spec } => {
            client.update_vault(vault_id, &load_json_arg(spec)?).await
        }
        VaultAction::Delete { vault_id } => client.delete_vault(vault_id).await,
        VaultAction::Files { vault_id } => client.list_vault_files(vault_id).await,
        VaultAction::DeleteFile { vault_id, file_id } => {
            client.delete_vault_file(vault_id, file_id).await
        }
        VaultAction::PresignUpload { vault_id, spec } => {
            client
                .presign_vault_upload(vault_id, &load_json_arg(spec)?)
                .await
        }
        VaultAction::TempCredentials { vault_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .mint_vault_temp_credentials(vault_id, body.as_ref())
                .await
        }
    }
}

pub async fn handle_vector_maps(
    client: &ForwardClient,
    action: &VectorMapsAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        VectorMapsAction::CreateJob { spec } => {
            client.create_vector_map_job(&load_json_arg(spec)?).await
        }
        VectorMapsAction::GetJob { job_id } => client.get_vector_map_job(job_id).await,
        VectorMapsAction::Points { map_id } => client.get_vector_map_points(map_id).await,
        VectorMapsAction::QueryPoint { map_id, spec } => {
            client
                .query_vector_map_point(map_id, &load_json_arg(spec)?)
                .await
        }
    }
}

pub async fn handle_webhooks(
    client: &ForwardClient,
    action: &WebhooksAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        WebhooksAction::QuotaGet => client.get_quota_webhook().await,
        WebhooksAction::QuotaSet { spec } => {
            client.configure_quota_webhook(&load_json_arg(spec)?).await
        }
        WebhooksAction::QuotaTest { spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.test_quota_webhook(body.as_ref()).await
        }
    }
}

pub async fn handle_yield(
    client: &ForwardClient,
    action: &YieldAction,
) -> Result<serde_json::Value, ClientError> {
    match action {
        YieldAction::Listings => client.list_exchange_listings().await,
        YieldAction::AccessRequestsList => client.list_exchange_access_requests().await,
        YieldAction::AccessRequestsCreate { spec } => {
            client
                .create_exchange_access_request(&load_json_arg(spec)?)
                .await
        }
        YieldAction::ClusterGet { cluster_id } => {
            client.get_elastic_yield_cluster(cluster_id).await
        }
        YieldAction::ClusterSet { cluster_id, spec } => {
            client
                .update_elastic_yield_cluster(cluster_id, &load_json_arg(spec)?)
                .await
        }
        YieldAction::ClusterReclaim { cluster_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .reclaim_elastic_yield_cluster(cluster_id, body.as_ref())
                .await
        }
        YieldAction::PartnerNodesList => client.list_partner_nodes().await,
        YieldAction::PartnerNodesRegister { spec } => {
            client.register_partner_node(&load_json_arg(spec)?).await
        }
        YieldAction::PartnerNodesCertify { node_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.certify_partner_node(node_id, body.as_ref()).await
        }
        YieldAction::PartnerNodesHeartbeat { node_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.heartbeat_partner_node(node_id, body.as_ref()).await
        }
        YieldAction::PartnerNodesDelete { node_id } => client.delete_partner_node(node_id).await,
    }
}

pub async fn handle_pods(
    client: &ForwardClient,
    action: &PodsAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        PodsAction::List => client.list_compute_pods().await,
        PodsAction::Create { spec } => {
            client
                .create_compute_pod(&load_json_arg(spec)?, idem_key)
                .await
        }
        PodsAction::Get { pod_id } => client.get_compute_pod(pod_id).await,
        PodsAction::Delete { pod_id } => client.delete_compute_pod(pod_id).await,
        PodsAction::Ports { pod_id } => client.get_compute_pod_ports(pod_id).await,
        PodsAction::SshToken { pod_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client
                .create_compute_pod_ssh_token(pod_id, body.as_ref())
                .await
        }
        PodsAction::Exec { pod_id, spec } => {
            client.exec_compute_pod(pod_id, &load_json_arg(spec)?).await
        }
    }
}

pub async fn handle_evaluators(
    client: &ForwardClient,
    action: &EvaluatorsAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        EvaluatorsAction::List => client.list_evaluators().await,
        EvaluatorsAction::Create { spec } => {
            client
                .create_evaluator(&load_json_arg(spec)?, idem_key)
                .await
        }
        EvaluatorsAction::Get { evaluator_id } => client.get_evaluator(evaluator_id).await,
        EvaluatorsAction::Validate { evaluator_id, spec } => {
            let body = spec.as_deref().map(load_json_arg).transpose()?;
            client.validate_evaluator(evaluator_id, body.as_ref()).await
        }
    }
}
