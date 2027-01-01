use crate::config::load_json_arg;
use clap::{Args, Subcommand};
use fwdi_client::{
    ClientError, ForwardClient, validate_cidr_allowlist, validate_compute_pod_create_allowlists,
};
use std::path::Path;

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
pub enum YieldWindowsAction {
    /// List Mode 1B scheduled idle lending windows for a cluster
    List { cluster_id: String },
    /// Create a Mode 1B scheduled idle lending window from an inline JSON or `@file` spec
    Create {
        cluster_id: String,
        /// Inline JSON object or path/`@path` to a JSON request spec file
        #[arg(long)]
        spec: String,
    },
    /// Cancel a Mode 1B scheduled idle lending window
    Cancel {
        cluster_id: String,
        window_id: String,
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
    /// Manage Mode 1B scheduled idle lending windows for an Elastic Yield cluster
    Windows {
        #[command(subcommand)]
        action: YieldWindowsAction,
    },
    /// Immediately halt Elastic Yield lending, cancel open windows, and trigger reclaim
    KillSwitch {
        cluster_id: String,
        /// Optional audit reason for triggering the cluster kill-switch
        #[arg(long)]
        reason: Option<String>,
        /// Optional inline JSON object or path/`@path` to a JSON request spec file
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

pub fn parse_memory_gib(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    let numeric = trimmed
        .strip_suffix("GiB")
        .or_else(|| trimmed.strip_suffix("gib"))
        .or_else(|| trimmed.strip_suffix("GB"))
        .or_else(|| trimmed.strip_suffix("gb"))
        .or_else(|| trimmed.strip_suffix('G'))
        .or_else(|| trimmed.strip_suffix('g'))
        .unwrap_or(trimmed);
    let val: u32 = numeric.parse().map_err(|_| {
        format!(
            "Invalid --memory-gib value {raw:?}; expected positive integer GiB (e.g. 16 or 16G)"
        )
    })?;
    if val == 0 {
        return Err("--memory-gib must be >= 1".to_string());
    }
    Ok(val)
}

#[derive(Debug, Subcommand)]
pub enum PodTunnelsAction {
    /// List active HTTPS/TCP tunnels bound to a Compute Pod
    List { pod_id: String },
    /// Publish an HTTPS or IP-allowlisted raw TCP tunnel for a Compute Pod port
    Create {
        pod_id: String,
        /// Target container port (1..=65535)
        #[arg(long)]
        port: u16,
        /// Tunnel protocol: http, https, or tcp
        #[arg(long, default_value = "http", value_parser = ["http", "https", "tcp"])]
        protocol: String,
        /// Access control for HTTP(S) tunnels: org (default) or public
        #[arg(long, default_value = "org", value_parser = ["org", "public"])]
        auth: String,
        /// Allowed client IPv4/IPv6 CIDR (required for --protocol tcp, repeatable)
        #[arg(long = "allow-cidr")]
        allow_cidrs: Vec<String>,
    },
}

#[derive(Debug, Default, Args)]
pub struct CreatePodArgs {
    /// Inline JSON object or path to a JSON spec file (merged with explicit flags)
    #[arg(long)]
    pub spec: Option<String>,
    /// OCI or Forward Fast Image (`fwdi://img_...`) container image reference
    #[arg(long)]
    pub image: Option<String>,
    /// Forward Fast Image (RAFS v6) resolution policy: prefer (default), require, or oci_only
    #[arg(long, value_parser = ["prefer", "require", "oci_only"])]
    pub fast_image_policy: Option<String>,
    /// Optional Compute Pod name
    #[arg(long)]
    pub name: Option<String>,
    /// Private registry image pull secret reference (repeatable)
    #[arg(long = "image-pull-secret")]
    pub image_pull_secrets: Vec<String>,
    /// Compute kind: gpu (default) or cpu
    #[arg(long, value_parser = ["gpu", "cpu"])]
    pub kind: Option<String>,
    /// GPU or CPU SKU ID (for example l4, b200, h100, cpu_arm64)
    #[arg(long)]
    pub sku: Option<String>,
    /// Number of GPUs (for --kind gpu)
    #[arg(long)]
    pub gpu_count: Option<u32>,
    /// Number of vCPUs
    #[arg(long)]
    pub vcpus: Option<u32>,
    /// Memory in GiB (for example 16 or 16G)
    #[arg(long, value_parser = parse_memory_gib)]
    pub memory_gib: Option<u32>,
    /// CPU architecture: amd64 or arm64
    #[arg(long, value_parser = ["amd64", "arm64"])]
    pub arch: Option<String>,
    /// Ephemeral scratch disk size in GiB
    #[arg(long = "ephemeral-disk-gib", alias = "disk-gib")]
    pub ephemeral_disk_gib: Option<u32>,
    /// Capacity type: spot (default), on_demand, flex_start, elastic_yield, or auto_cheapest
    #[arg(long, value_parser = ["spot", "on_demand", "flex_start", "elastic_yield", "auto_cheapest"])]
    pub capacity: Option<String>,
    /// Spot preemption interruption policy (default: terminate)
    #[arg(long, value_parser = ["terminate", "requeue", "checkpoint_and_requeue"])]
    pub interruption_policy: Option<String>,
    /// Maximum hourly USD price bid (maxHourlyPriceUsd)
    #[arg(long)]
    pub max_price: Option<f64>,
    /// Signed dynamic Spot price quote token from `fwdi pods availability`
    #[arg(long)]
    pub price_quote_token: Option<String>,
    /// Allow automatic fallback to On-Demand when Spot capacity is unavailable
    #[arg(long, default_value_t = false)]
    pub allow_fallback_to_on_demand: bool,
    /// Preferred cloud provider: any, gcp, aws, or owned
    #[arg(long, value_parser = ["any", "gcp", "aws", "owned"])]
    pub cloud: Option<String>,
    /// Data residency fence: us_only, eu_gdpr, br_lgpd, apac, or global
    #[arg(long, value_parser = ["us_only", "eu_gdpr", "br_lgpd", "apac", "global"])]
    pub residency: Option<String>,
    /// Target region or `auto`
    #[arg(long)]
    pub region: Option<String>,
    /// Optional entrypoint override (repeatable; omit to honor native OCI ENTRYPOINT/CMD)
    #[arg(long = "command")]
    pub command: Vec<String>,
    /// Container argument passed in `args` (repeatable)
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Environment variable `KEY=VAL` (repeatable)
    #[arg(long = "env")]
    pub env: Vec<String>,
    /// Secret reference `ENV=SECRET` or `ENV=SECRET:KEY` (repeatable)
    #[arg(long = "secret-ref")]
    pub secret_refs: Vec<String>,
    /// Port spec (repeatable): `8000`, `8000:http:org`, `8000:http:public`, or `5432:tcp:203.0.113.7/32`
    #[arg(long = "port")]
    pub ports: Vec<String>,
    /// Persistent volume mount `VOL_ID:/mount[:ro|rw]` (repeatable)
    #[arg(long = "volume")]
    pub volumes: Vec<String>,
    /// Enable dedicated regional SSH access (requires --ssh-allow-cidr unless provided in --spec)
    #[arg(long, default_value_t = false)]
    pub ssh: bool,
    /// SSH public key string or `.pub` file path (implies --ssh)
    #[arg(long = "ssh-key")]
    pub ssh_key: Option<String>,
    /// Allowed client IPv4/IPv6 CIDR for SSH access (repeatable, e.g. 203.0.113.7/32)
    #[arg(long = "ssh-allow-cidr")]
    pub ssh_allow_cidrs: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum PodsAction {
    /// Inspect live worldwide GPU and CPU Spot & On-Demand availability (`GET /v1/compute/availability`)
    Availability {
        /// Filter by compute kind: gpu, cpu, or all
        #[arg(long, value_parser = ["gpu", "cpu", "all"])]
        kind: Option<String>,
        /// Filter by capacity type: spot, on_demand, flex_start, or all
        #[arg(long, value_parser = ["spot", "on_demand", "flex_start", "all"])]
        capacity: Option<String>,
        /// Filter by cloud provider: any, gcp, aws, or owned
        #[arg(long, value_parser = ["any", "gcp", "aws", "owned"])]
        cloud: Option<String>,
        /// Filter by data residency fence: us_only, eu_gdpr, br_lgpd, apac, or global
        #[arg(long, value_parser = ["us_only", "eu_gdpr", "br_lgpd", "apac", "global"])]
        residency: Option<String>,
        /// Filter by GPU or CPU SKU ID (for example l4, h100, b200, cpu_arm64)
        #[arg(long)]
        sku: Option<String>,
        /// Return only currently available offers
        #[arg(long, default_value_t = false)]
        available_only: bool,
    },
    /// List Forward Compute Pods in the active organization
    List {
        /// Filter by pod status
        #[arg(long)]
        status: Option<String>,
        /// Filter by compute kind: gpu or cpu
        #[arg(long, value_parser = ["gpu", "cpu"])]
        kind: Option<String>,
        /// Filter by capacity type
        #[arg(long, value_parser = ["spot", "on_demand", "flex_start", "elastic_yield", "auto_cheapest"])]
        capacity: Option<String>,
        /// Filter by cloud provider: any, gcp, aws, or owned
        #[arg(long, value_parser = ["any", "gcp", "aws", "owned"])]
        cloud: Option<String>,
        /// Filter by region
        #[arg(long)]
        region: Option<String>,
        /// Maximum pods to return
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Launch a GPU or CPU Forward Compute Pod (accepts --spec JSON and/or ergonomic flags)
    Create(Box<CreatePodArgs>),
    /// Get details for a Forward Compute Pod
    Get { pod_id: String },
    /// Terminate and delete a Forward Compute Pod
    Delete { pod_id: String },
    /// Fetch bounded container logs from a Compute Pod (`GET /v1/compute/pods/{pod_id}/logs`)
    Logs {
        pod_id: String,
        /// Maximum number of trailing log lines to return
        #[arg(long)]
        tail_lines: Option<u32>,
        /// Return logs newer than this many seconds
        #[arg(long)]
        since_seconds: Option<u32>,
        /// Include RFC3339 timestamps on each log line
        #[arg(long, default_value_t = false)]
        timestamps: bool,
    },
    /// Inspect exposed HTTP(S) tunnels, raw TCP ports, and SSH endpoint for a pod
    Ports { pod_id: String },
    /// Mint a short-lived SSH certificate and connection command (`POST /v1/compute/pods/{pod_id}/ssh-token`)
    #[command(name = "ssh", alias = "ssh-token")]
    Ssh {
        pod_id: String,
        /// Optional inline JSON or file path request spec
        #[arg(long)]
        spec: Option<String>,
        /// Allowed client IPv4/IPv6 CIDR for SSH access (repeatable, e.g. 203.0.113.7/32)
        #[arg(long = "allow-cidr")]
        allow_cidrs: Vec<String>,
        /// Optional SSH public key string or `.pub` file path
        #[arg(long = "ssh-key")]
        ssh_key: Option<String>,
        /// Short-lived SSH certificate TTL in seconds (60..=3600)
        #[arg(long)]
        ttl: Option<u32>,
        /// Return ready-to-run SSH command metadata
        #[arg(long, default_value_t = false)]
        print_command: bool,
    },
    /// Execute a command inside a running Forward Compute Pod
    Exec {
        pod_id: String,
        /// Optional inline JSON or file path request spec
        #[arg(long)]
        spec: Option<String>,
        /// Working directory inside the container (default: /workspace)
        #[arg(long)]
        workdir: Option<String>,
        /// Command timeout in seconds (default: 60)
        #[arg(long)]
        timeout: Option<u32>,
        /// Command and arguments to execute (separate flags with `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// List or create HTTP(S) and raw TCP tunnels for a Compute Pod
    Tunnels {
        #[command(subcommand)]
        action: PodTunnelsAction,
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
    idem_key: Option<&str>,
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
        YieldAction::Windows { action } => match action {
            YieldWindowsAction::List { cluster_id } => {
                client
                    .list_elastic_yield_scheduled_windows(cluster_id)
                    .await
            }
            YieldWindowsAction::Create { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                if !body.is_object() {
                    return Err(ClientError::Config(
                        "Scheduled window --spec must be a JSON object".to_string(),
                    ));
                }
                client
                    .create_elastic_yield_scheduled_window(cluster_id, &body, idem_key)
                    .await
            }
            YieldWindowsAction::Cancel {
                cluster_id,
                window_id,
            } => {
                client
                    .cancel_elastic_yield_scheduled_window(cluster_id, window_id)
                    .await
            }
        },
        YieldAction::KillSwitch {
            cluster_id,
            reason,
            spec,
        } => {
            let body = match (spec.as_deref(), reason.as_deref()) {
                (None, None) => None,
                (Some(raw_spec), None) => {
                    let loaded = load_json_arg(raw_spec)?;
                    if !loaded.is_object() {
                        return Err(ClientError::Config(
                            "Kill-switch --spec must be a JSON object".to_string(),
                        ));
                    }
                    Some(loaded)
                }
                (None, Some(raw_reason)) => {
                    let trimmed = raw_reason.trim();
                    if trimmed.is_empty() {
                        return Err(ClientError::Config(
                            "--reason must be a non-empty string".to_string(),
                        ));
                    }
                    Some(serde_json::json!({ "reason": trimmed }))
                }
                (Some(raw_spec), Some(raw_reason)) => {
                    let trimmed = raw_reason.trim();
                    if trimmed.is_empty() {
                        return Err(ClientError::Config(
                            "--reason must be a non-empty string".to_string(),
                        ));
                    }
                    let mut loaded = load_json_arg(raw_spec)?;
                    let Some(obj) = loaded.as_object_mut() else {
                        return Err(ClientError::Config(
                            "Kill-switch --spec must be a JSON object".to_string(),
                        ));
                    };
                    obj.insert(
                        "reason".to_string(),
                        serde_json::Value::String(trimmed.to_string()),
                    );
                    Some(loaded)
                }
            };
            client
                .trigger_elastic_yield_cluster_kill_switch(cluster_id, body.as_ref(), idem_key)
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

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn split_cidr_args(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        if item.contains(',') {
            for part in item.split(',') {
                out.push(part.trim().to_string());
            }
        } else {
            out.push(item.trim().to_string());
        }
    }
    out
}

pub fn resolve_ssh_key_arg(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(
            "--ssh-key must be a non-empty OpenSSH public key string or file path".to_string(),
        ));
    }
    let key_text = if Path::new(trimmed).is_file() {
        std::fs::read_to_string(trimmed)
            .map_err(|e| {
                ClientError::Config(format!(
                    "Failed reading SSH public key file {trimmed:?}: {e}"
                ))
            })?
            .trim()
            .to_string()
    } else {
        trimmed.to_string()
    };
    if key_text.is_empty()
        || key_text.len() > 4096
        || key_text.contains('\n')
        || key_text.contains('\r')
        || key_text.contains('\0')
    {
        return Err(ClientError::Config(
            "SSH public key must be a single non-empty line (<= 4096 chars)".to_string(),
        ));
    }
    Ok(key_text)
}

fn parse_pod_env(raw: &str) -> Result<(String, String), ClientError> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(ClientError::Config(format!(
            "Invalid --env {raw:?}: expected KEY=VAL"
        )));
    };
    let key = k.trim();
    if !is_valid_env_name(key) {
        return Err(ClientError::Config(format!(
            "Invalid environment variable name {key:?} in --env"
        )));
    }
    Ok((key.to_string(), v.to_string()))
}

fn parse_pod_secret_ref(raw: &str) -> Result<serde_json::Value, ClientError> {
    let Some((env_raw, secret_raw)) = raw.split_once('=') else {
        return Err(ClientError::Config(format!(
            "Invalid --secret-ref {raw:?}: expected ENV=SECRET or ENV=SECRET:KEY"
        )));
    };
    let env_name = env_raw.trim();
    if !is_valid_env_name(env_name) {
        return Err(ClientError::Config(format!(
            "Invalid environment variable name {env_name:?} in --secret-ref"
        )));
    }
    let secret_spec = secret_raw.trim();
    let (secret_name, secret_key) = match secret_spec.split_once(':') {
        Some((s, k)) => (s.trim(), k.trim()),
        None => (secret_spec, "value"),
    };
    if secret_name.is_empty() || secret_key.is_empty() {
        return Err(ClientError::Config(format!(
            "Invalid --secret-ref {raw:?}: secret name and key must be non-empty"
        )));
    }
    Ok(serde_json::json!({
        "envName": env_name,
        "envVar": env_name,
        "secretName": secret_name,
        "secretKey": secret_key,
    }))
}

pub fn parse_pod_port_spec(raw: &str) -> Result<serde_json::Value, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(
            "Invalid --port: value cannot be empty".to_string(),
        ));
    }
    let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
    let port: u16 = parts[0].trim().parse().map_err(|_| {
        ClientError::Config(format!(
            "Invalid port number {:?} in --port {raw:?} (expected 1..=65535)",
            parts[0]
        ))
    })?;
    if port == 0 {
        return Err(ClientError::Config(format!(
            "Invalid port 0 in --port {raw:?} (expected 1..=65535)"
        )));
    }
    let protocol = parts
        .get(1)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "http".to_string());
    let third = parts.get(2).map(|s| s.trim()).unwrap_or("");

    match protocol.as_str() {
        "http" | "https" => {
            let (require_auth, auth_mode) = match third.to_ascii_lowercase().as_str() {
                "" | "org" | "auth" => (true, "org"),
                "public" | "noauth" | "none" => (false, "public"),
                other => {
                    return Err(ClientError::Config(format!(
                        "Invalid HTTP port auth mode {other:?} in --port {raw:?}; expected 'org' or 'public'"
                    )));
                }
            };
            Ok(serde_json::json!({
                "containerPort": port,
                "port": port,
                "protocol": protocol,
                "exposeTunnel": true,
                "requireAuth": require_auth,
                "auth": auth_mode,
            }))
        }
        "tcp" => {
            if third.is_empty() {
                return Err(ClientError::Config(format!(
                    "Raw TCP port {port} requires at least one valid IPv4/IPv6 CIDR allowlist (for example {port}:tcp:203.0.113.7/32)"
                )));
            }
            let raw_cidrs: Vec<String> = third.split(',').map(|s| s.trim().to_string()).collect();
            let allowed_cidrs =
                validate_cidr_allowlist(&raw_cidrs, &format!("ports[{port}].allowedCidrs"), true)?;
            Ok(serde_json::json!({
                "containerPort": port,
                "port": port,
                "protocol": "tcp",
                "exposeTunnel": false,
                "requireAuth": false,
                "allowedCidrs": allowed_cidrs,
            }))
        }
        other => Err(ClientError::Config(format!(
            "Unsupported port protocol {other:?} in --port {raw:?}; expected 'http', 'https', or 'tcp'"
        ))),
    }
}

pub fn parse_pod_volume_mount(raw: &str) -> Result<serde_json::Value, ClientError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(ClientError::Config(format!(
            "Invalid --volume {raw:?}: expected VOL_ID:/mount[:ro|rw]"
        )));
    }
    let volume_id = parts[0].trim();
    let mount_path = parts[1].trim();
    if volume_id.is_empty() {
        return Err(ClientError::Config(format!(
            "Invalid --volume {raw:?}: volume ID cannot be empty"
        )));
    }
    if !mount_path.starts_with('/') {
        return Err(ClientError::Config(format!(
            "Invalid --volume {raw:?}: mount path must be an absolute path starting with '/'"
        )));
    }
    let segments: Vec<&str> = mount_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.contains(&"..") {
        return Err(ClientError::Config(format!(
            "Invalid --volume {raw:?}: mount path must not contain '..' traversal segments"
        )));
    }
    let normalized = format!("/{}", segments.join("/"));
    if normalized == "/dev/shm" || normalized.starts_with("/dev/shm/") {
        return Err(ClientError::Config(format!(
            "Invalid --volume {raw:?}: mount path targets reserved '/dev/shm'"
        )));
    }
    let read_only = match parts.get(2).map(|s| s.trim().to_ascii_lowercase()) {
        None => false,
        Some(ref m) if m == "rw" || m.is_empty() => false,
        Some(ref m) if m == "ro" => true,
        Some(other) => {
            return Err(ClientError::Config(format!(
                "Invalid --volume mode {other:?} in {raw:?}; expected 'ro' or 'rw'"
            )));
        }
    };
    Ok(serde_json::json!({
        "volumeId": volume_id,
        "mountPath": mount_path,
        "readOnly": read_only,
    }))
}

pub fn parse_sandbox_network_rule(raw: &str) -> Result<serde_json::Value, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::Config(
            "Invalid --rule: value cannot be empty".to_string(),
        ));
    }
    if trimmed.starts_with('{') {
        let mut doc = load_json_arg(trimmed)?;
        let Some(obj) = doc.as_object_mut() else {
            return Err(ClientError::Config(
                "JSON --rule must be an object".to_string(),
            ));
        };
        let has_src = obj
            .get("sourceTag")
            .or_else(|| obj.get("source_tag"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_dst = obj
            .get("targetTag")
            .or_else(|| obj.get("target_tag"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let valid_port = obj
            .get("port")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|p| (1..=65535).contains(&p));
        if !has_src || !has_dst || !valid_port {
            return Err(ClientError::Config(format!(
                "JSON --rule {raw:?} requires non-empty sourceTag, targetTag, and port (1..=65535)"
            )));
        }
        obj.entry("protocol")
            .or_insert_with(|| serde_json::json!("tcp"));
        return Ok(doc);
    }

    let (source_tag, target_tag, port_str, proto_str) = if let Some((src, rest)) =
        trimmed.split_once("->")
    {
        let parts: Vec<&str> = rest.split(':').collect();
        match parts.as_slice() {
            [dst, port_proto] => {
                if let Some((p, proto)) = port_proto.split_once('/') {
                    (src.trim(), dst.trim(), p.trim(), proto.trim())
                } else {
                    (src.trim(), dst.trim(), port_proto.trim(), "tcp")
                }
            }
            [dst, port, proto] => (src.trim(), dst.trim(), port.trim(), proto.trim()),
            _ => {
                return Err(ClientError::Config(format!(
                    "Invalid --rule {raw:?}: expected 'src:dst:port[:tcp|udp]' or 'src->dst:port[/tcp|/udp]'"
                )));
            }
        }
    } else {
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            [src, dst, port] => (src.trim(), dst.trim(), port.trim(), "tcp"),
            [src, dst, port, proto] => (src.trim(), dst.trim(), port.trim(), proto.trim()),
            _ => {
                return Err(ClientError::Config(format!(
                    "Invalid --rule {raw:?}: expected 'src:dst:port[:tcp|udp]' or 'src->dst:port[/tcp|/udp]'"
                )));
            }
        }
    };

    if source_tag.is_empty() || target_tag.is_empty() {
        return Err(ClientError::Config(format!(
            "Invalid --rule {raw:?}: source and target tags must be non-empty"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        ClientError::Config(format!(
            "Invalid port {port_str:?} in --rule {raw:?} (expected 1..=65535)"
        ))
    })?;
    if port == 0 {
        return Err(ClientError::Config(format!(
            "Invalid port 0 in --rule {raw:?} (expected 1..=65535)"
        )));
    }
    let protocol = proto_str.to_ascii_lowercase();
    if protocol != "tcp" && protocol != "udp" {
        return Err(ClientError::Config(format!(
            "Invalid protocol {proto_str:?} in --rule {raw:?}; expected 'tcp' or 'udp'"
        )));
    }

    Ok(serde_json::json!({
        "sourceTag": source_tag,
        "targetTag": target_tag,
        "port": port,
        "protocol": protocol,
    }))
}

pub fn build_ssh_token_payload(
    spec: Option<&str>,
    allow_cidrs: &[String],
    ssh_key: Option<&str>,
    ttl: Option<u32>,
) -> Result<Option<serde_json::Value>, ClientError> {
    let mut map = match spec {
        Some(raw) => match load_json_arg(raw)? {
            serde_json::Value::Object(m) => m,
            _ => {
                return Err(ClientError::Config(
                    "--spec must be a JSON object".to_string(),
                ));
            }
        },
        None => serde_json::Map::new(),
    };

    if !allow_cidrs.is_empty() {
        let flat = split_cidr_args(allow_cidrs);
        let validated = validate_cidr_allowlist(&flat, "allowedCidrs", true)?;
        map.insert("allowedCidrs".to_string(), serde_json::json!(validated));
    }
    if let Some(raw_key) = ssh_key {
        let resolved = resolve_ssh_key_arg(raw_key)?;
        map.insert("publicKey".to_string(), serde_json::json!(resolved));
    }
    if let Some(ttl_sec) = ttl {
        if !(60..=3600).contains(&ttl_sec) {
            return Err(ClientError::Config(format!(
                "Invalid --ttl {ttl_sec}: expected 60..=3600 seconds"
            )));
        }
        map.insert("ttlSeconds".to_string(), serde_json::json!(ttl_sec));
    }

    if map.is_empty() && spec.is_none() {
        Ok(None)
    } else {
        for key in [
            "allowedCidrs",
            "allowed_cidrs",
            "sshAllowedCidrs",
            "ssh_allowed_cidrs",
        ] {
            if let Some(val) = map.get(key)
                && !val.is_null()
            {
                let Some(arr) = val.as_array() else {
                    return Err(ClientError::Config(format!(
                        "{key} must be an array of CIDR strings"
                    )));
                };
                let mut raw = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(ClientError::Config(format!(
                            "{key} entries must be CIDR strings"
                        )));
                    };
                    raw.push(s.to_string());
                }
                let validated = validate_cidr_allowlist(&raw, key, true)?;
                map.insert(key.to_string(), serde_json::json!(validated));
            }
        }
        Ok(Some(serde_json::Value::Object(map)))
    }
}

pub fn format_ssh_token_response(
    mut resp: serde_json::Value,
    print_command: bool,
) -> serde_json::Value {
    let existing_cmd = resp
        .get("sshCommand")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let host = resp
        .get("sshHost")
        .or_else(|| resp.get("host"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let port = resp
        .get("sshPort")
        .or_else(|| resp.get("port"))
        .and_then(serde_json::Value::as_u64);
    let username = resp
        .get("username")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("root")
        .to_string();
    let computed_cmd = existing_cmd.or_else(|| {
        let h = host.as_deref()?;
        let p = port?;
        Some(format!("ssh -p {p} {username}@{h}"))
    });

    if let (Some(cmd), Some(obj)) = (computed_cmd.as_ref(), resp.as_object_mut()) {
        obj.entry("sshCommand".to_string())
            .or_insert_with(|| serde_json::json!(cmd));
    }

    if !print_command {
        return resp;
    }

    let mut out = serde_json::Map::new();
    for key in ["podId", "sandboxId", "expiresAt", "allowedCidrs"] {
        if let Some(val) = resp.get(key) {
            out.insert(key.to_string(), val.clone());
        }
    }
    if let Some(h) = host {
        out.insert("sshHost".to_string(), serde_json::json!(h));
    }
    if let Some(p) = port {
        out.insert("sshPort".to_string(), serde_json::json!(p));
    }
    out.insert("username".to_string(), serde_json::json!(username));
    if let Some(cmd) = computed_cmd {
        out.insert("sshCommand".to_string(), serde_json::json!(cmd));
    }
    serde_json::Value::Object(out)
}

fn residency_to_placement_zone(residency: &str) -> &'static str {
    match residency {
        "us_only" => "us",
        "eu_gdpr" => "eu",
        "br_lgpd" => "br",
        "apac" => "apac",
        _ => "global",
    }
}

fn is_known_gpu_type(sku: &str) -> bool {
    matches!(
        sku,
        "l4" | "a100_80gb" | "rtx_pro_6000" | "h100" | "h200" | "b200"
    )
}

pub fn build_create_compute_pod_payload(
    pod_args: &CreatePodArgs,
) -> Result<serde_json::Value, ClientError> {
    let spec = pod_args.spec.as_deref();
    let image = pod_args.image.as_deref();
    let name = pod_args.name.as_deref();
    let image_pull_secrets = &pod_args.image_pull_secrets;
    let kind = pod_args.kind.as_deref();
    let sku = pod_args.sku.as_deref();
    let gpu_count = pod_args.gpu_count;
    let vcpus = pod_args.vcpus;
    let memory_gib = pod_args.memory_gib;
    let arch = pod_args.arch.as_deref();
    let ephemeral_disk_gib = pod_args.ephemeral_disk_gib;
    let capacity = pod_args.capacity.as_deref();
    let interruption_policy = pod_args.interruption_policy.as_deref();
    let max_price = pod_args.max_price;
    let price_quote_token = pod_args.price_quote_token.as_deref();
    let allow_fallback_to_on_demand = pod_args.allow_fallback_to_on_demand;
    let cloud = pod_args.cloud.as_deref();
    let residency = pod_args.residency.as_deref();
    let region = pod_args.region.as_deref();
    let command = &pod_args.command;
    let args = &pod_args.args;
    let env = &pod_args.env;
    let secret_refs = &pod_args.secret_refs;
    let ports = &pod_args.ports;
    let volumes = &pod_args.volumes;
    let ssh = pod_args.ssh;
    let ssh_key = pod_args.ssh_key.as_deref();
    let ssh_allow_cidrs = &pod_args.ssh_allow_cidrs;
    let mut map = match spec {
        Some(raw) => match load_json_arg(raw)? {
            serde_json::Value::Object(m) => m,
            _ => {
                return Err(ClientError::Config(
                    "--spec must be a JSON object".to_string(),
                ));
            }
        },
        None => serde_json::Map::new(),
    };

    if let Some(img) = image {
        let cleaned = img.trim();
        if cleaned.is_empty() {
            return Err(ClientError::Config("--image cannot be empty".to_string()));
        }
        map.insert("image".to_string(), serde_json::json!(cleaned));
    }
    if let Some(policy) = pod_args.fast_image_policy.as_deref() {
        map.insert("fastImagePolicy".to_string(), serde_json::json!(policy));
    }
    if !map
        .get("image")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(ClientError::Config(
            "Either --spec <JSON> (with \"image\") or --image <IMAGE> is required".to_string(),
        ));
    }

    if let Some(n) = name {
        let cleaned = n.trim();
        if cleaned.is_empty() {
            return Err(ClientError::Config("--name cannot be empty".to_string()));
        }
        map.insert("name".to_string(), serde_json::json!(cleaned));
    }

    if !image_pull_secrets.is_empty() {
        let secrets: Vec<String> = image_pull_secrets
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if secrets.len() != image_pull_secrets.len() {
            return Err(ClientError::Config(
                "--image-pull-secret entries cannot be empty".to_string(),
            ));
        }
        map.insert("imagePullSecrets".to_string(), serde_json::json!(secrets));
    }

    let effective_kind = kind
        .map(ToOwned::to_owned)
        .or_else(|| {
            map.get("computeKind")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "gpu".to_string());
    if let Some(k) = kind {
        map.insert("computeKind".to_string(), serde_json::json!(k));
        if k == "cpu" && gpu_count.is_none() && !map.contains_key("gpuCount") {
            map.insert("gpuCount".to_string(), serde_json::json!(0));
        }
    } else if spec.is_none() && !map.contains_key("computeKind") {
        map.insert("computeKind".to_string(), serde_json::json!("gpu"));
    }

    if let Some(s) = sku {
        let normalized = s.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(ClientError::Config("--sku cannot be empty".to_string()));
        }
        map.insert("skuId".to_string(), serde_json::json!(normalized));
        if effective_kind != "cpu" && is_known_gpu_type(&normalized) {
            map.insert("gpuType".to_string(), serde_json::json!(normalized));
        }
    }

    if let Some(g) = gpu_count {
        map.insert("gpuCount".to_string(), serde_json::json!(g));
    }
    if let Some(v) = vcpus {
        map.insert("vcpus".to_string(), serde_json::json!(v));
    }
    if let Some(m) = memory_gib {
        map.insert("memoryGib".to_string(), serde_json::json!(m));
    }
    if let Some(a) = arch {
        map.insert("arch".to_string(), serde_json::json!(a));
    }
    if let Some(d) = ephemeral_disk_gib {
        map.insert("diskGib".to_string(), serde_json::json!(d));
        map.insert("ephemeralDiskGib".to_string(), serde_json::json!(d));
    }

    if let Some(cap) = capacity {
        map.insert("capacityType".to_string(), serde_json::json!(cap));
        let billing_mode = if cap == "on_demand" {
            "on_demand"
        } else {
            "spot"
        };
        map.insert("billingMode".to_string(), serde_json::json!(billing_mode));
    } else if spec.is_none()
        && !map.contains_key("capacityType")
        && !map.contains_key("billingMode")
    {
        map.insert("capacityType".to_string(), serde_json::json!("spot"));
        map.insert("billingMode".to_string(), serde_json::json!("spot"));
    }

    if let Some(pol) = interruption_policy {
        map.insert("interruptionPolicy".to_string(), serde_json::json!(pol));
    } else if !map.contains_key("interruptionPolicy") && !map.contains_key("interruption_policy") {
        map.insert(
            "interruptionPolicy".to_string(),
            serde_json::json!("terminate"),
        );
    }

    if let Some(price) = max_price {
        if !price.is_finite() || price <= 0.0 {
            return Err(ClientError::Config(
                "--max-price must be a finite positive USD amount".to_string(),
            ));
        }
        map.insert("maxHourlyPriceUsd".to_string(), serde_json::json!(price));
    }

    if let Some(tok) = price_quote_token {
        let cleaned = tok.trim();
        if cleaned.is_empty() {
            return Err(ClientError::Config(
                "--price-quote-token cannot be empty".to_string(),
            ));
        }
        map.insert("priceQuoteToken".to_string(), serde_json::json!(cleaned));
    }

    if allow_fallback_to_on_demand {
        map.insert(
            "allowFallbackToOnDemand".to_string(),
            serde_json::json!(true),
        );
    }

    if let Some(c) = cloud {
        map.insert("cloud".to_string(), serde_json::json!(c));
    }
    if let Some(r) = residency {
        map.insert("residency".to_string(), serde_json::json!(r));
        map.insert(
            "placementZone".to_string(),
            serde_json::json!(residency_to_placement_zone(r)),
        );
    }
    if let Some(reg) = region {
        let cleaned = reg.trim();
        if cleaned.is_empty() {
            return Err(ClientError::Config("--region cannot be empty".to_string()));
        }
        map.insert("region".to_string(), serde_json::json!(cleaned));
    }

    if !command.is_empty() {
        map.insert("command".to_string(), serde_json::json!(command));
    }
    if !args.is_empty() {
        map.insert("args".to_string(), serde_json::json!(args));
    }

    if !env.is_empty() {
        let mut env_map = match map.remove("env") {
            Some(serde_json::Value::Object(existing)) => existing,
            None => serde_json::Map::new(),
            Some(_) => {
                return Err(ClientError::Config(
                    "spec.env must be a JSON object".to_string(),
                ));
            }
        };
        for item in env {
            let (k, v) = parse_pod_env(item)?;
            env_map.insert(k, serde_json::Value::String(v));
        }
        map.insert("env".to_string(), serde_json::Value::Object(env_map));
    }

    if !secret_refs.is_empty() {
        let mut refs_arr = match map.remove("secretRefs") {
            Some(serde_json::Value::Array(existing)) => existing,
            None => Vec::new(),
            Some(_) => {
                return Err(ClientError::Config(
                    "spec.secretRefs must be a JSON array".to_string(),
                ));
            }
        };
        for item in secret_refs {
            refs_arr.push(parse_pod_secret_ref(item)?);
        }
        map.insert("secretRefs".to_string(), serde_json::Value::Array(refs_arr));
    }

    if !ports.is_empty() {
        let mut ports_arr = match map.remove("ports") {
            Some(serde_json::Value::Array(existing)) => existing,
            None => Vec::new(),
            Some(_) => {
                return Err(ClientError::Config(
                    "spec.ports must be a JSON array".to_string(),
                ));
            }
        };
        for item in ports {
            ports_arr.push(parse_pod_port_spec(item)?);
        }
        map.insert("ports".to_string(), serde_json::Value::Array(ports_arr));
    }

    if !volumes.is_empty() {
        let mut vols_arr = match map.remove("volumeMounts") {
            Some(serde_json::Value::Array(existing)) => existing,
            None => Vec::new(),
            Some(_) => {
                return Err(ClientError::Config(
                    "spec.volumeMounts must be a JSON array".to_string(),
                ));
            }
        };
        for item in volumes {
            vols_arr.push(parse_pod_volume_mount(item)?);
        }
        map.insert(
            "volumeMounts".to_string(),
            serde_json::Value::Array(vols_arr),
        );
    }

    if let Some(raw_key) = ssh_key {
        let resolved = resolve_ssh_key_arg(raw_key)?;
        map.insert("sshPublicKey".to_string(), serde_json::json!(resolved));
        map.insert("sshEnabled".to_string(), serde_json::json!(true));
    }
    if ssh {
        map.insert("sshEnabled".to_string(), serde_json::json!(true));
    }
    if !ssh_allow_cidrs.is_empty() {
        let flat = split_cidr_args(ssh_allow_cidrs);
        let validated = validate_cidr_allowlist(&flat, "sshAllowedCidrs", true)?;
        map.insert("sshAllowedCidrs".to_string(), serde_json::json!(validated));
    }

    if !map
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        let suffix = map
            .get("skuId")
            .or_else(|| map.get("gpuType"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(effective_kind.as_str());
        map.insert(
            "name".to_string(),
            serde_json::json!(format!("pod-{suffix}")),
        );
    }

    let payload = serde_json::Value::Object(map);
    validate_compute_pod_create_allowlists(&payload)?;
    Ok(payload)
}

pub async fn handle_pods(
    client: &ForwardClient,
    action: &PodsAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        PodsAction::Availability {
            kind,
            capacity,
            cloud,
            residency,
            sku,
            available_only,
        } => {
            let mut query = Vec::new();
            if let Some(k) = kind {
                query.push(("computeKind".to_string(), k.clone()));
            }
            if let Some(c) = capacity {
                query.push(("capacityType".to_string(), c.clone()));
            }
            if let Some(cl) = cloud {
                query.push(("cloud".to_string(), cl.clone()));
            }
            if let Some(r) = residency {
                query.push(("residency".to_string(), r.clone()));
            }
            if let Some(s) = sku.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(("sku".to_string(), s.to_string()));
            }
            if *available_only {
                query.push(("availableOnly".to_string(), "true".to_string()));
            }
            client.compute_availability(&query).await
        }
        PodsAction::List {
            status,
            kind,
            capacity,
            cloud,
            region,
            limit,
        } => {
            let mut query = Vec::new();
            if let Some(st) = status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(("status".to_string(), st.to_string()));
            }
            if let Some(k) = kind {
                query.push(("computeKind".to_string(), k.clone()));
            }
            if let Some(c) = capacity {
                query.push(("capacityType".to_string(), c.clone()));
            }
            if let Some(cl) = cloud {
                query.push(("cloud".to_string(), cl.clone()));
            }
            if let Some(reg) = region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(("region".to_string(), reg.to_string()));
            }
            if let Some(lim) = limit {
                query.push(("limit".to_string(), lim.to_string()));
            }
            client.list_compute_pods_with_query(&query).await
        }
        PodsAction::Create(create_args) => {
            let payload = build_create_compute_pod_payload(create_args)?;
            client.create_compute_pod(&payload, idem_key).await
        }
        PodsAction::Get { pod_id } => client.get_compute_pod(pod_id).await,
        PodsAction::Delete { pod_id } => client.delete_compute_pod(pod_id).await,
        PodsAction::Logs {
            pod_id,
            tail_lines,
            since_seconds,
            timestamps,
        } => {
            client
                .get_compute_pod_logs(pod_id, *tail_lines, *since_seconds, *timestamps)
                .await
        }
        PodsAction::Ports { pod_id } => client.get_compute_pod_ports(pod_id).await,
        PodsAction::Ssh {
            pod_id,
            spec,
            allow_cidrs,
            ssh_key,
            ttl,
            print_command,
        } => {
            let body =
                build_ssh_token_payload(spec.as_deref(), allow_cidrs, ssh_key.as_deref(), *ttl)?;
            let resp = client
                .create_compute_pod_ssh_token(pod_id, body.as_ref())
                .await?;
            Ok(format_ssh_token_response(resp, *print_command))
        }
        PodsAction::Exec {
            pod_id,
            spec,
            workdir,
            timeout,
            command,
        } => {
            let payload = if let Some(raw_spec) = spec {
                let mut doc = load_json_arg(raw_spec)?;
                let Some(obj) = doc.as_object_mut() else {
                    return Err(ClientError::Config(
                        "--spec must be a JSON object".to_string(),
                    ));
                };
                if let Some(wd) = workdir {
                    obj.insert("workdir".to_string(), serde_json::json!(wd));
                }
                if let Some(to) = timeout {
                    obj.insert("timeoutSeconds".to_string(), serde_json::json!(to));
                }
                if !command.is_empty() {
                    obj.insert("command".to_string(), serde_json::json!(command));
                }
                doc
            } else {
                if command.is_empty() {
                    return Err(ClientError::Config(
                        "Provide either --spec <JSON> or a command after `--` (for example `fwdi pods exec pod_1 -- nvidia-smi`)"
                            .to_string(),
                    ));
                }
                let wd = workdir.as_deref().unwrap_or("/workspace").trim();
                if !wd.starts_with('/') || wd.split('/').any(|p| p == "..") {
                    return Err(ClientError::Config(format!(
                        "Invalid --workdir {wd:?}: must be an absolute path without '..' segments"
                    )));
                }
                let timeout_sec = timeout.unwrap_or(60);
                if !(1..=3600).contains(&timeout_sec) {
                    return Err(ClientError::Config(format!(
                        "Invalid --timeout {timeout_sec}: expected 1..=3600 seconds"
                    )));
                }
                serde_json::json!({
                    "command": command,
                    "workdir": wd,
                    "timeoutSeconds": timeout_sec,
                })
            };
            client.exec_compute_pod(pod_id, &payload).await
        }
        PodsAction::Tunnels { action } => match action {
            PodTunnelsAction::List { pod_id } => client.list_pod_tunnels(pod_id).await,
            PodTunnelsAction::Create {
                pod_id,
                port,
                protocol,
                auth,
                allow_cidrs,
            } => {
                if *port == 0 {
                    return Err(ClientError::Config(
                        "Invalid --port 0: expected 1..=65535".to_string(),
                    ));
                }
                let is_tcp = protocol.eq_ignore_ascii_case("tcp");
                let flat_cidrs = split_cidr_args(allow_cidrs);
                let validated_cidrs = if is_tcp || !flat_cidrs.is_empty() {
                    validate_cidr_allowlist(&flat_cidrs, "allowedCidrs", is_tcp)?
                } else {
                    Vec::new()
                };
                let mut body = serde_json::json!({
                    "targetPort": port,
                    "protocol": protocol,
                    "requireAuth": auth != "public",
                    "auth": auth,
                });
                if !validated_cidrs.is_empty() {
                    body["allowedCidrs"] = serde_json::json!(validated_cidrs);
                }
                client.create_pod_tunnel(pod_id, &body).await
            }
        },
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
