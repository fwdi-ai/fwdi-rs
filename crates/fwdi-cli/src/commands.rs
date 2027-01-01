use crate::images_cmd::ImageAction;
use crate::output::OutputFormat;
use crate::platform_cmds::{
    ArchitectAction, CapabilitiesAction, EnvAction, EvaluatorsAction, GrantsAction,
    MarketplaceAction, McpAction, OnboardingAction, PodsAction, PolicyAction, QualifyAction,
    ReimaginerAction, ResellerAction, SecopsAction, SettingsAction, StudioAction, SupportAction,
    TracesAction, TunnelAction, VaultAction, VectorMapsAction, WebhooksAction, YieldAction,
};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "fwdi",
    version = concat!(env!("CARGO_PKG_VERSION"), " (rust, contract v1)"),
    about = "Forward Intelligence native CLI (control plane, inference & identity)"
)]
pub struct Cli {
    /// Output format: json, jsonl, table, text, or yaml
    #[arg(
        long,
        short = 'o',
        alias = "format",
        global = true,
        value_enum,
        default_value_t = OutputFormat::Json
    )]
    pub output: OutputFormat,

    /// Comma-separated top-level keys to include in formatted output
    #[arg(long, global = true)]
    pub fields: Option<String>,

    #[arg(long, global = true, env = "FWDI_PROFILE")]
    pub profile: Option<String>,

    #[arg(long, global = true, env = "FWDI_BASE_URL")]
    pub base_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_GRID_URL")]
    pub grid_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_AUTH_URL")]
    pub auth_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_ORG_ID")]
    pub org_id: Option<String>,

    #[arg(long, global = true, env = "FWDI_IDEMPOTENCY_KEY")]
    pub idempotency_key: Option<String>,

    /// Signed commercial entitlement grant envelope sent as `X-Fwdi-Grant-Envelope` on control-plane requests
    #[arg(long, global = true, env = "FWDI_GRANT_ENVELOPE")]
    pub grant_envelope: Option<String>,

    /// Explicit target execution region (e.g. `us-central1`, `europe-west4`, or `global`) sent as `X-Fwdi-Target-Region` (`ENG-11160`)
    #[arg(
        long,
        alias = "execution-region",
        global = true,
        env = "FWDI_TARGET_REGION"
    )]
    pub target_region: Option<String>,

    /// Explicit placement zone override (`global`, `us`, `eu`, `br`, `apac`) forwarded as `X-Fwdi-Target-Region` (`ENG-11160`)
    #[arg(long, global = true, env = "FWDI_PLACEMENT_ZONE")]
    pub placement_zone: Option<String>,

    /// HTTP request timeout in seconds (default: 180)
    #[arg(long, global = true, env = "FWDI_TIMEOUT")]
    pub request_timeout: Option<u64>,

    /// Data residency endpoint preset (us, eu, br, apac, us-central1, europe-west4, us-test, eu-test)
    #[arg(long, global = true, env = "FWDI_REGION")]
    pub endpoint_region: Option<String>,

    /// Maximum retry attempts for idempotent/transient requests (default: 3, range: 1..=10)
    #[arg(long, global = true, env = "FWDI_MAX_RETRIES")]
    pub max_retries: Option<usize>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Print CLI version and build metadata
    Version,
    /// Run local diagnostics and live endpoint reachability + latency probes
    Doctor {
        /// Skip network health probes for fast offline diagnostics
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
    /// Manage authentication profiles (API key, OAuth 2.1 browser PKCE, client credentials, or keyless OIDC)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage named local CLI profiles and active context
    Context {
        #[command(subcommand)]
        action: ContextAction,
    },
    /// Manage scoped organization service accounts, credentials, and OIDC federation rules
    #[command(alias = "sa")]
    ServiceAccounts {
        #[command(subcommand)]
        action: ServiceAccountsAction,
    },
    /// Manage model deployments on Forward Intelligence
    Deployments {
        #[command(subcommand)]
        action: DeploymentAction,
    },
    /// Discover inference models
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Run synchronous or SSE-streamed chat completions on api.fwdi.ai
    Inference {
        #[command(subcommand)]
        action: InferenceAction,
    },
    /// Upload, list, inspect, download, and delete workspace files
    Files {
        #[command(subcommand)]
        action: FilesAction,
    },
    /// Submit and manage file-backed inference batches
    Batch {
        #[command(subcommand)]
        action: BatchAction,
    },
    /// Delegate, estimate, inspect, and control Forward Agents
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Inspect workspace usage, alerts, quota ledger, and spend authorization
    Usage {
        #[command(subcommand)]
        action: UsageAction,
    },
    /// Manage scoped workspace API keys (list, create, rotate, revoke)
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Manage Dedicated AI Clusters, kubeconfig, health, events, SLA, audit logs, and cross-org operations
    Clusters {
        /// Owner organization ID when operating a client's cluster as an approved company (X-Fwdi-Act-For-Org)
        #[arg(long = "for", alias = "owner-org-id", global = true)]
        act_for_org: Option<String>,
        /// Approved single-use owner agreement request ID for disruptive maintain actions
        #[arg(long = "action-request-id", global = true)]
        action_request_id: Option<String>,
        #[command(subcommand)]
        action: ClustersAction,
    },
    /// Manage isolated Forward Sandboxes
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
    },
    /// Manage model training jobs, checkpoints, and datasets
    Train {
        #[command(subcommand)]
        action: TrainAction,
    },
    /// Run hosted evaluations, score outputs, and inspect leaderboards
    #[command(alias = "evals")]
    Eval {
        #[command(subcommand)]
        action: EvalAction,
    },
    /// Manage persistent training volumes
    #[command(alias = "volume")]
    Volumes {
        #[command(subcommand)]
        action: VolumesAction,
    },
    /// Inspect SKUs, multi-cloud availability, and launch/terminate on-demand GPU instances
    Compute {
        #[command(subcommand)]
        action: ComputeAction,
    },
    /// Request multi-cloud OmniScheduler placement quotes without reserving hardware
    Scheduler {
        #[command(subcommand)]
        action: SchedulerAction,
    },
    /// List and dry-run agent templates
    Templates {
        #[command(subcommand)]
        action: TemplatesAction,
    },
    /// Inspect hosted apps and decide approval requests
    Apps {
        #[command(subcommand)]
        action: AppsAction,
    },
    /// Export organization audit evidence
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Run local GPU, NCCL, NVMe/Storage qualification benchmarks, score baselines, and verify attestations
    Bench {
        #[command(subcommand)]
        action: BenchAction,
    },
    /// Call any public or partner operation in the Forward Intelligence contract by operationId or HTTP path
    Api {
        /// List available contract operations (filter optionally with --area)
        #[arg(long, default_value_t = false)]
        list: bool,
        /// Filter `--list` by functional area (e.g. clusters, agents, model_factory, compute, secops)
        #[arg(long)]
        area: Option<String>,
        /// Describe one operation's inputs, required scopes, human-only flag, and host
        #[arg(long)]
        describe: Option<String>,
        /// Target Forward host: grid (default), api, or auth
        #[arg(long, default_value = "grid", value_parser = ["grid", "bff", "api", "inference", "auth", "identity"])]
        host: String,
        /// HTTP method when calling a raw path: GET, POST, PUT, PATCH, or DELETE
        #[arg(long, short = 'X', default_value = "GET")]
        method: String,
        /// Path parameter key=value for operationId invocation (repeatable)
        #[arg(long = "param", short = 'p')]
        params: Vec<String>,
        /// Query parameter key=value (repeatable)
        #[arg(long = "query", short = 'q')]
        query: Vec<String>,
        /// JSON request body (inline JSON object or @path/to/file.json)
        #[arg(long, short = 'd')]
        data: Option<String>,
        /// Confirm mutating/destructive operations without interactive prompt
        #[arg(long, short = 'y', default_value_t = false)]
        yes: bool,
        /// Operation ID (e.g. listClusterAddons), HTTP method, or path starting with '/'
        target: Option<String>,
        /// Optional second positional argument when invoking `fwdi api GET /v1/...`
        path_arg: Option<String>,
    },
    /// Authenticate your CLI profile (shortcut for `fwdi auth login`)
    Login {
        #[arg(long, env = "FWDI_API_KEY")]
        key: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_ID")]
        client_id: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_SECRET")]
        client_secret: Option<String>,
        #[arg(long)]
        oidc_provider: Option<String>,
        #[arg(long, default_value_t = false)]
        browser: bool,
        #[arg(long, default_value_t = false)]
        no_browser: bool,
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        #[arg(long)]
        scope: Option<String>,
        /// Use RFC 8628 Device Authorization Flow for remote/SSH machines without a local browser
        #[arg(long, default_value_t = false)]
        device: bool,
    },
    /// Inspect Forward Intelligence platform status
    Status {
        /// Query public status endpoint without requiring authentication
        #[arg(long, default_value_t = false)]
        public: bool,
    },
    /// Inspect sandbox, training, async-RL, and organization entitlement capabilities
    Capabilities {
        #[command(subcommand)]
        action: CapabilitiesAction,
    },
    /// Manage RL and evaluation environments
    Env {
        #[command(subcommand)]
        action: EnvAction,
    },
    /// Manage AWS cross-account connection grants
    Grants {
        #[command(subcommand)]
        action: GrantsAction,
    },
    /// Inspect compute marketplace servers, leases, host pricing, and AWS Marketplace entitlements
    Marketplace {
        #[command(subcommand)]
        action: MarketplaceAction,
    },
    /// Manage organization MCP server registrations and verification
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Inspect and complete organization onboarding
    Onboarding {
        #[command(subcommand)]
        action: OnboardingAction,
    },
    /// Manage inference routing and organization governance policies
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Run RL and partner node qualification workflows
    Qualify {
        #[command(subcommand)]
        action: QualifyAction,
    },
    /// Plan, build, and compile workflows with Forward Architect
    Architect {
        #[command(subcommand)]
        action: ArchitectAction,
    },
    /// Build, validate, publish, simulate, and guard workflows in Forward Studio
    Studio {
        #[command(subcommand)]
        action: StudioAction,
    },
    /// Manage Forward Reimaginer engagements, shadow calibrations, and SoD sign-offs
    Reimaginer {
        #[command(subcommand)]
        action: ReimaginerAction,
    },
    /// Manage reseller sub-organizations, allocations, links, commissions, and partner pools
    Reseller {
        #[command(subcommand)]
        action: ResellerAction,
    },
    /// Ingest SecOps telemetry, inspect lake alerts/metering, manage connectors, and run purple-team validation
    Secops {
        #[command(subcommand)]
        action: SecopsAction,
    },
    /// Inspect and update organization settings and localized copy
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
    },
    /// Create and inspect Forward Intelligence support requests
    Support {
        #[command(subcommand)]
        action: SupportAction,
    },
    /// Inspect, record, consent, promote, purge, and export agent/model traces
    Traces {
        #[command(subcommand)]
        action: TracesAction,
    },
    /// Manage HTTPS/TLS tunnels for Forward Sandboxes and Compute Pods
    Tunnel {
        #[command(subcommand)]
        action: TunnelAction,
    },
    /// Manage encrypted Agent Vaults, files, uploads, and scoped temporary credentials
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Build and query agent Vector Maps
    #[command(name = "vector-maps")]
    VectorMaps {
        #[command(subcommand)]
        action: VectorMapsAction,
    },
    /// Configure and test quota notification webhooks
    Webhooks {
        #[command(subcommand)]
        action: WebhooksAction,
    },
    /// Manage Elastic Yield cluster listings, scheduled windows, kill-switch, reclaim, and partner nodes
    Yield {
        #[command(subcommand)]
        action: YieldAction,
    },
    /// Build, convert, inspect, list, replicate, and manage Forward Fast Images (RAFS v6)
    #[command(alias = "images")]
    Image {
        #[command(subcommand)]
        action: ImageAction,
    },
    /// Manage GPU Compute Pods, ports, SSH tokens, and remote execution
    Pods {
        #[command(subcommand)]
        action: PodsAction,
    },
    /// Manage and validate custom evaluators
    Evaluators {
        #[command(subcommand)]
        action: EvaluatorsAction,
    },
    /// Inspect pre-reserved Dedicated AI Cluster Capacity Reservations and check remaining capacity
    #[command(alias = "cr")]
    Reservations {
        #[command(subcommand)]
        action: ReservationsAction,
    },
    /// Emit machine-readable clap CLI schema JSON for documentation generation
    #[command(hide = true, name = "_cli-schema")]
    ExportCliSchema,
}

#[derive(Debug, Subcommand)]
pub enum AuthAction {
    Login {
        #[arg(long, env = "FWDI_API_KEY")]
        key: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_ID")]
        client_id: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_SECRET")]
        client_secret: Option<String>,
        #[arg(long)]
        oidc_provider: Option<String>,
        /// Interactive OAuth 2.1 PKCE S256 login via local http://localhost:<port>/callback
        #[arg(long, default_value_t = false)]
        browser: bool,
        /// With --browser, print the authorization URL instead of launching a browser automatically
        #[arg(long, default_value_t = false)]
        no_browser: bool,
        /// Callback wait timeout in seconds for --browser login
        #[arg(long, default_value_t = 180)]
        timeout: u64,
        /// Optional space-separated OAuth scopes for --browser login
        #[arg(long)]
        scope: Option<String>,
        /// Use RFC 8628 Device Authorization Flow for remote/SSH machines without a local browser
        #[arg(long, default_value_t = false)]
        device: bool,
    },
    /// Switch active organization on the current profile without re-authenticating
    SwitchOrg {
        /// Organization ID to bind as the active default
        org_id: String,
    },
    Status,
    Whoami,
    Logout,
}

#[derive(Debug, Subcommand)]
pub enum ContextAction {
    List,
    Current,
    Use { profile: String },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAccountsAction {
    List,
    Get {
        service_account_id: String,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        owner_contact: String,
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, default_value_t = false)]
        issue_secret: bool,
        #[arg(long)]
        credential_name: Option<String>,
        #[arg(long, default_value_t = 90)]
        expires_in_days: u32,
        #[arg(long)]
        secret_out: Option<String>,
    },
    Update {
        service_account_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        owner_contact: Option<String>,
        #[arg(long = "scope")]
        scopes: Option<Vec<String>>,
    },
    Disable {
        service_account_id: String,
    },
    Enable {
        service_account_id: String,
    },
    Delete {
        service_account_id: String,
    },
    Credentials {
        #[command(subcommand)]
        action: ServiceAccountCredentialsAction,
    },
    Federation {
        #[command(subcommand)]
        action: ServiceAccountFederationAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAccountCredentialsAction {
    Create {
        service_account_id: String,
        #[arg(long, default_value = "primary")]
        name: String,
        #[arg(long, default_value_t = 90)]
        expires_in_days: u32,
        #[arg(long)]
        revoke_credential_id: Option<String>,
        #[arg(long)]
        secret_out: Option<String>,
    },
    Revoke {
        service_account_id: String,
        credential_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAccountFederationAction {
    List {
        service_account_id: String,
    },
    Add {
        service_account_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        issuer: String,
        #[arg(long, default_value = "https://auth.fwdi.ai")]
        audience: String,
        #[arg(long)]
        subject_match_json: String,
        #[arg(long)]
        pinned_jwks_json: Option<String>,
    },
    Delete {
        service_account_id: String,
        rule_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeploymentAction {
    List {
        #[arg(long)]
        external_id: Option<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    Get {
        id: String,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        model: String,
        #[arg(long, default_value = "serverless")]
        tier: String,
        #[arg(long)]
        gpu_count: Option<u32>,
        #[arg(long)]
        external_id: Option<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        #[arg(long)]
        cluster_id: Option<String>,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Explicit region filter (repeatable, e.g. --region us-east-2 --region us-central1)
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
    },
    Update {
        id: String,
        #[arg(long)]
        gpu_count: Option<u32>,
        #[arg(long)]
        if_match: Option<String>,
    },
    Delete {
        id: String,
        #[arg(long)]
        if_match: Option<String>,
    },
    Wait {
        id: String,
        #[arg(long, default_value_t = 60)]
        max_polls: usize,
    },
    Reconcile {
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ModelsAction {
    List {
        #[arg(long)]
        hosting: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum InferenceAction {
    #[command(alias = "test")]
    Chat {
        #[arg(long)]
        model: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        system: Option<String>,
        #[arg(long)]
        temperature: Option<f64>,
        #[arg(long)]
        max_tokens: Option<u32>,
        #[arg(long, default_value_t = false)]
        stream: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum FilesAction {
    List {
        #[arg(long)]
        purpose: Option<String>,
    },
    Get {
        file_id: String,
    },
    Upload {
        path: String,
        #[arg(long, default_value = "batch")]
        purpose: String,
    },
    Download {
        file_id: String,
        #[arg(long)]
        out: String,
    },
    Delete {
        file_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum BatchAction {
    List,
    Get {
        batch_id: String,
    },
    Submit {
        #[arg(long)]
        input_file: String,
        #[arg(long, default_value = "/v1/chat/completions")]
        endpoint: String,
        #[arg(long, default_value = "24h")]
        completion_window: String,
        #[arg(long, default_value_t = false)]
        follow: bool,
        #[arg(long, default_value_t = 60)]
        max_polls: usize,
    },
    Cancel {
        batch_id: String,
    },
    Wait {
        batch_id: String,
        #[arg(long, default_value_t = 60)]
        max_polls: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentAction {
    Catalog,
    Estimate {
        #[arg(long)]
        goal: String,
        #[arg(long = "tool")]
        tools: Vec<String>,
        #[arg(long, default_value = "flash-first")]
        tier_policy: String,
        #[arg(long, default_value_t = 0)]
        history_length: u32,
    },
    Run {
        #[arg(long)]
        goal: String,
        #[arg(long, default_value = "forward_triage")]
        agent_id: String,
        #[arg(long = "tool")]
        tools: Vec<String>,
        #[arg(long)]
        max_acu: Option<f64>,
        #[arg(long, default_value = "strict")]
        grounding: String,
        #[arg(long, default_value = "standard")]
        latency_class: String,
        #[arg(long)]
        context_json: Option<String>,
    },
    Runs {
        #[command(subcommand)]
        action: AgentRunsAction,
    },
    /// Inspect one agent run (parity alias for `agent runs get`)
    Status {
        run_id: String,
    },
    /// Inspect an agent run receipt (parity alias for `agent runs receipt`)
    Receipt {
        run_id: String,
    },
    /// Resume an interrupted agent run (parity alias for `agent runs resume`)
    Resume {
        run_id: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Cancel an active agent run (parity alias for `agent runs cancel`)
    Cancel {
        run_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentRunsAction {
    List {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    Get {
        run_id: String,
    },
    Receipt {
        run_id: String,
    },
    Resume {
        run_id: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        note: Option<String>,
    },
    Cancel {
        run_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum UsageAction {
    Summary {
        #[arg(long = "from")]
        from_ts: Option<String>,
        #[arg(long = "to")]
        to_ts: Option<String>,
    },
    Alerts,
    Quota,
    Check {
        #[arg(long, default_value_t = 1.0)]
        estimated_acu: f64,
        #[arg(long)]
        estimated_credits: Option<i64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeysAction {
    List,
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        purpose: Option<String>,
        #[arg(long)]
        secret_out: Option<String>,
    },
    Rotate {
        old_key_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        purpose: Option<String>,
        #[arg(long)]
        secret_out: Option<String>,
    },
    Revoke {
        key_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClustersAction {
    List,
    Get {
        cluster_id: String,
    },
    Kubeconfig {
        cluster_id: String,
        #[arg(long, default_value = "workos_oidc")]
        auth_mode: String,
        #[arg(long)]
        out: Option<String>,
    },
    Health {
        cluster_id: String,
    },
    Events {
        cluster_id: String,
    },
    Sla {
        cluster_id: String,
        #[arg(long)]
        environment: Option<String>,
    },
    AuditLogs {
        cluster_id: String,
        #[arg(long)]
        verb: Option<String>,
        #[arg(long)]
        namespace: Option<String>,
        #[arg(long)]
        resource: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        min_status_code: Option<u16>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// List clusters shared with your organization ('Shared with us')
    Shared {
        #[arg(long, default_value_t = false)]
        assigned_to_me: bool,
    },
    /// Fetch secret-free OIDC connection details for a cluster
    ConnectionInfo {
        cluster_id: String,
    },
    /// Fetch the canonical FCLI-41a cluster action authority catalog
    ActionAuthority,
    /// Manage single-use owner agreements for disruptive cluster actions (FCLI-41c)
    Requests {
        #[command(subcommand)]
        action: ClusterRequestsAction,
    },
    /// Manage pre-agreed cluster maintenance windows (FCLI-41c)
    MaintenanceWindows {
        #[command(subcommand)]
        action: ClusterMaintenanceWindowsAction,
    },
    /// Inspect available Dedicated AI Cluster hardware catalog and configurations
    Catalog,
    /// Inspect regional shared storage availability for Dedicated AI Clusters
    StorageAvailability,
    /// Request a deterministic Dedicated AI Cluster quote (supports --reservation or --spec)
    Quote {
        /// Accelerator SKU (e.g. b200, h200, h100, a100, l4)
        #[arg(long = "gpu", alias = "accelerator-type")]
        gpu: Option<String>,
        /// Number of accelerators
        #[arg(long = "gpus", alias = "xpu-count")]
        gpus: Option<u32>,
        /// Cloud region (e.g. us-central1)
        #[arg(long)]
        region: Option<String>,
        /// Contract term in months (default: 1)
        #[arg(long)]
        term_months: Option<u32>,
        /// Owned Capacity Reservation ID (cr_...) to bind & validate against
        #[arg(long = "reservation", alias = "reservation-id")]
        reservation_id: Option<String>,
        /// Optional provider reservation name
        #[arg(long)]
        reservation_name: Option<String>,
        /// Reservation lock mode: specific_locked, full_lock, or unlocked_shared
        #[arg(long, value_parser = ["specific_locked", "full_lock", "unlocked_shared"])]
        reservation_lock_mode: Option<String>,
        /// Optional storage tier
        #[arg(long)]
        storage_tier: Option<String>,
        /// Optional Managed Lustre capacity in GiB
        #[arg(long)]
        lustre_gib: Option<u64>,
        /// Optional inline JSON object or path to a JSON spec file (merged with explicit flags)
        #[arg(long)]
        spec: Option<String>,
    },
    /// Provision a new Dedicated AI Cluster (directly via flags, tagged to --reservation, or from --spec)
    Create {
        /// Human-friendly Dedicated AI Cluster name
        #[arg(long)]
        name: Option<String>,
        /// Accelerator SKU (e.g. b200, h200, h100, a100, l4)
        #[arg(long = "gpu", alias = "accelerator-type")]
        gpu: Option<String>,
        /// Number of accelerators
        #[arg(long = "gpus", alias = "xpu-count")]
        gpus: Option<u32>,
        /// Cloud region (e.g. us-central1)
        #[arg(long)]
        region: Option<String>,
        /// Contract term in months (default: 1)
        #[arg(long)]
        term_months: Option<u32>,
        /// Owned Capacity Reservation ID (cr_...) to tag & deduct capacity from
        #[arg(long = "reservation", alias = "reservation-id")]
        reservation_id: Option<String>,
        /// Optional provider reservation name
        #[arg(long)]
        reservation_name: Option<String>,
        /// Reservation lock mode: specific_locked, full_lock, or unlocked_shared
        #[arg(long, value_parser = ["specific_locked", "full_lock", "unlocked_shared"])]
        reservation_lock_mode: Option<String>,
        /// Optional commercial contract ID
        #[arg(long)]
        contract_id: Option<String>,
        /// Optional storage tier
        #[arg(long)]
        storage_tier: Option<String>,
        /// Optional Managed Lustre capacity in GiB
        #[arg(long)]
        lustre_gib: Option<u64>,
        /// Optional inline JSON object or path to a JSON spec file (merged with explicit flags)
        #[arg(long)]
        spec: Option<String>,
    },
    /// Delete a Dedicated AI Cluster (requires --yes)
    Delete {
        cluster_id: String,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// View cluster provisioning and lifecycle logs
    Logs {
        cluster_id: String,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// View current cluster provisioning pipeline status
    ProvisioningStatus {
        cluster_id: String,
    },
    /// View cluster observability summary
    Observability {
        cluster_id: String,
    },
    /// View cluster declarative infrastructure manifests
    Manifests {
        cluster_id: String,
    },
    /// Fetch unified customer-sanitized cluster attestation posture
    Attestation {
        cluster_id: String,
    },
    /// Formal Dedicated AI Cluster validation runs, exports, handoff, and cryptographic attestation
    Validation {
        #[command(subcommand)]
        action: ClusterValidationAction,
    },
    /// Self-serve on-demand active health checks (GPU, NCCL, NIC loopback, Storage v2, Diagnostics)
    #[command(alias = "hc")]
    HealthChecks {
        #[command(subcommand)]
        action: ClusterHealthChecksAction,
    },
    /// Inspect hardware fault incidents, approve drains, and configure remediation policy
    HardwareFaults {
        #[command(subcommand)]
        action: ClusterHardwareFaultsAction,
    },
    /// Manage cluster Grafana observability configuration
    Grafana {
        #[command(subcommand)]
        action: ClusterGrafanaAction,
    },
    /// List, install, upgrade, or uninstall managed cluster add-ons
    Addons {
        #[command(subcommand)]
        action: ClusterAddonsAction,
    },
    /// Configure cluster audit log retention, OIDC identity, and external SIEM sinks
    AuditConfig {
        #[command(subcommand)]
        action: ClusterAuditConfigAction,
    },
    /// Manage cluster SSH access and authorized keys
    Ssh {
        #[command(subcommand)]
        action: ClusterSshAction,
    },
    /// Manage cluster storage sizing, Lustre resize, and S3/object mounts
    Storage {
        #[command(subcommand)]
        action: ClusterStorageAction,
    },
    /// Update cluster firewall rules
    Firewall {
        cluster_id: String,
        /// Inline JSON object or path to a JSON spec file
        #[arg(long)]
        spec: String,
    },
    /// Manage cluster PrivateLink endpoints
    PrivateLinks {
        #[command(subcommand)]
        action: ClusterPrivateLinksAction,
    },
    /// Manage Kubernetes/GPU cluster upgrades, rollbacks, and maintenance policy
    Upgrade {
        #[command(subcommand)]
        action: ClusterUpgradeAction,
    },
    /// Manage approved companies and operator delegations for a cluster
    Access {
        #[command(subcommand)]
        action: ClusterAccessAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterRequestsAction {
    List {
        cluster_id: String,
        #[arg(long)]
        status: Option<String>,
    },
    Get {
        cluster_id: String,
        request_id: String,
    },
    Create {
        cluster_id: String,
        #[arg(long = "action")]
        disruptive_action: String,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        reason: String,
        #[arg(long = "machine-id")]
        machine_ids: Vec<String>,
        #[arg(long, default_value = "")]
        operation_id: String,
        #[arg(long)]
        window_start: Option<String>,
        #[arg(long)]
        window_end: Option<String>,
        #[arg(long)]
        expires_at: Option<String>,
    },
    Approve {
        cluster_id: String,
        request_id: String,
        #[arg(long)]
        note: Option<String>,
    },
    Refuse {
        cluster_id: String,
        request_id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterMaintenanceWindowsAction {
    List {
        cluster_id: String,
        #[arg(long, default_value_t = false)]
        include_inactive: bool,
    },
    Create {
        cluster_id: String,
        #[arg(long = "approved-org-id", visible_alias = "company-org-id")]
        approved_org_id: String,
        #[arg(long = "action", required = true)]
        allowed_actions: Vec<String>,
        #[arg(long = "machine-id")]
        allowed_machine_ids: Vec<String>,
        #[arg(long)]
        starts_at: String,
        #[arg(long)]
        ends_at: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    Revoke {
        cluster_id: String,
        window_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SandboxAction {
    List,
    Create {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        image: Option<String>,
        #[arg(long, default_value_t = 2)]
        vcpus: u32,
        #[arg(long, default_value_t = 4)]
        memory_gib: u32,
        #[arg(long, default_value_t = 20)]
        disk_gib: u32,
        #[arg(long, default_value_t = 0)]
        gpu_count: u32,
        #[arg(long)]
        gpu_type: Option<String>,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Explicit region filter (repeatable, e.g. --region us-east-2)
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
        #[arg(long)]
        spec: Option<String>,
    },
    Get {
        sandbox_id: String,
    },
    Exec {
        sandbox_id: String,
        #[arg(long, default_value = "/workspace")]
        workdir: String,
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    Snapshot {
        sandbox_id: String,
        #[arg(long)]
        name: Option<String>,
    },
    Fork {
        sandbox_id: String,
        #[arg(long, default_value_t = 1)]
        count: u32,
        #[arg(long, default_value_t = false)]
        no_memory: bool,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
    },
    #[command(alias = "terminate")]
    Delete {
        sandbox_id: String,
    },
    /// Pause a running sandbox (`POST /v1/sandboxes/{id}/pause`)
    Pause {
        sandbox_id: String,
    },
    /// Resume a paused sandbox (`POST /v1/sandboxes/{id}/resume`)
    Resume {
        sandbox_id: String,
    },
    /// Checkpoint a sandbox's disk state (`POST /v1/sandboxes/{id}/checkpoint`)
    Checkpoint {
        sandbox_id: String,
    },
    /// Mint a short-lived SSH certificate and connection command (`POST /v1/sandboxes/{id}/ssh-token`)
    #[command(name = "ssh", alias = "ssh-token")]
    Ssh {
        sandbox_id: String,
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
    /// Upgrade a sandbox to Dedicated OpenShell (`POST /v1/sandboxes/{id}/upgrade-openshell`)
    #[command(name = "upgrade-openshell")]
    UpgradeOpenshell {
        sandbox_id: String,
        /// Target Dedicated OpenShell tier
        #[arg(
            long,
            default_value = "dedicated_openshell_c4a",
            value_parser = ["dedicated_openshell_c4", "dedicated_openshell_c4a", "dedicated_openshell_n4a"]
        )]
        tier: String,
    },
    /// Manage Private Sandbox Networks (`GET/POST /v1/sandboxes/networks`)
    Network {
        #[command(subcommand)]
        action: SandboxNetworkAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum SandboxNetworkAction {
    /// List Private Sandbox Networks
    List,
    /// Create a Private Sandbox Network
    Create {
        /// Private Sandbox Network name
        #[arg(long)]
        name: String,
        /// Optional tag firewall rule (`src:dst:port[:tcp|udp]`, `src->dst:port[/tcp|/udp]`, or inline JSON; repeatable)
        #[arg(long = "rule")]
        rules: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TrainAction {
    List,
    #[command(alias = "status")]
    Get {
        job_id: String,
    },
    Submit {
        /// Inline JSON object or path to a JSON spec file
        #[arg(long)]
        spec: String,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Explicit region filter (repeatable, e.g. --region us-east-2)
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
        /// Persistent volume mount `VOL_ID:/mount[:ro|rw]` (repeatable)
        #[arg(long = "volume")]
        volumes: Vec<String>,
    },
    Pause {
        job_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    Resume {
        job_id: String,
    },
    Cancel {
        job_id: String,
    },
    Checkpoints {
        job_id: String,
    },
    /// 1-click deploy a registered checkpoint (`POST /v1/training/jobs/{id}:deploy`)
    Deploy {
        job_id: String,
        /// Checkpoint step to deploy
        #[arg(long)]
        step: u64,
        /// Deployment mode: multi_lora (default) or dedicated
        #[arg(long, default_value = "multi_lora", value_parser = ["multi_lora", "dedicated"])]
        mode: String,
        /// Optional GPU family for dedicated deployments (e.g. l4, a100_40gb, a100_80gb, rtx_pro_6000, h100)
        #[arg(long)]
        gpu_type: Option<String>,
        /// Optional adapter or deployment display name
        #[arg(long)]
        adapter_name: Option<String>,
    },
    Datasets,
}

#[derive(Debug, Subcommand)]
pub enum EvalAction {
    List,
    /// Inspect a hosted evaluation run (`GET /v1/evaluations/hosted/{id}`)
    #[command(alias = "status")]
    Get {
        run_id: String,
    },
    Run {
        #[arg(long = "env")]
        env_slug: String,
        #[arg(long)]
        model: String,
        #[arg(long, default_value_t = 1)]
        seeds: u32,
        #[arg(long, default_value = "forward_hosted")]
        provider: String,
        #[arg(long)]
        max_tasks: Option<u32>,
        #[arg(long)]
        concurrency: Option<u32>,
        #[arg(long)]
        baseline: Option<String>,
        #[arg(long)]
        external_api_base_url: Option<String>,
    },
    /// Score a candidate output with the non-generative decision model (`POST /v1/evaluations`)
    Score {
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        candidate: String,
        /// Rubric criteria (optional for opendetector_injection)
        #[arg(long)]
        rubric: Option<String>,
        /// Scorer mode: rubric (default) or opendetector_injection
        #[arg(long, default_value = "rubric", value_parser = ["rubric", "opendetector_injection"])]
        mode: String,
        /// Output kind: boolean (default), choice, or score
        #[arg(long = "output-kind", default_value = "boolean", value_parser = ["boolean", "choice", "score"])]
        output_kind: String,
        /// Choice label when --output-kind=choice (repeatable, e.g. --choice fail --choice partial --choice pass)
        #[arg(long = "choice")]
        choices: Vec<String>,
        /// Logical scorer model identifier
        #[arg(long, default_value = "forward/rubric-scorer-v1")]
        model: String,
    },
    Leaderboard {
        #[arg(long = "env")]
        env_slug: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VolumesAction {
    List,
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        size_gib: u64,
        /// Vendor-neutral storage tier group: standard, performance, or extreme
        #[arg(long = "tier-group", alias = "storage-tier-group", value_parser = ["standard", "performance", "extreme"])]
        tier_group: Option<String>,
        /// Storage tier: regional_hns_lake, regional_object_rwx, block_rwo, zonal_rapid, or shared_fast_posix
        #[arg(long, value_parser = ["regional_hns_lake", "regional_object_rwx", "block_rwo", "zonal_rapid", "shared_fast_posix"])]
        tier: Option<String>,
    },
    Delete {
        volume_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ComputeAction {
    Skus,
    List,
    /// Inspect multi-cloud compute availability without reserving hardware (`GET /v1/compute/availability`)
    Availability {
        #[arg(long, default_value = "h100")]
        sku: String,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Explicit region filter (repeatable, e.g. --region us-east-2 --region us-central1)
        #[arg(long = "region")]
        regions: Vec<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
        #[arg(long, default_value = "sandboxes")]
        workload_kind: String,
        #[arg(long, default_value_t = 1)]
        units: u32,
        #[arg(long)]
        gpus: Option<u32>,
        #[arg(long)]
        vcpus: Option<u32>,
        #[arg(long, default_value_t = false)]
        no_spot: bool,
        #[arg(long, default_value_t = false)]
        sovereign_p0b: bool,
        #[arg(long)]
        max_rtt_ms: Option<f64>,
    },
    Launch {
        #[arg(long)]
        sku: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 1)]
        gpus: u32,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Optional explicit region pin (overrides zone-wide auto-placement when set)
        #[arg(long)]
        region: Option<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
        #[arg(long)]
        ssh_public_key: Option<String>,
    },
    Terminate {
        allocation_id: String,
    },
    /// Manage GPU and CPU Forward Compute Pods (alias for `fwdi pods`)
    Pods {
        #[command(subcommand)]
        action: PodsAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum SchedulerAction {
    /// Request a multi-cloud placement quote (`POST /v1/scheduler/quote`) without reserving capacity
    Quote {
        #[arg(long)]
        sku: String,
        #[arg(long, default_value = "serverless_training")]
        workload_kind: String,
        #[arg(long, default_value_t = 1)]
        units: u32,
        #[arg(long, default_value_t = 8)]
        gpus: u32,
        #[arg(long, default_value_t = 0)]
        vcpus: u32,
        /// Placement zone: global (default), us, eu, br, apac, or regions
        #[arg(long, default_value = "global", value_parser = ["global", "us", "eu", "br", "apac", "regions"])]
        zone: String,
        /// Explicit region filter (repeatable, e.g. --region us-east-2 --region us-central1)
        #[arg(long = "region")]
        regions: Vec<String>,
        #[arg(long)]
        zone_pin: Option<String>,
        /// Cloud preference: any (default), aws, gcp, or owned
        #[arg(long, default_value = "any", value_parser = ["any", "aws", "gcp", "owned"])]
        cloud: String,
        /// Ranking objective
        #[arg(
            long,
            default_value = "lowest_cost_to_finish",
            value_parser = ["lowest_cost_to_finish", "lowest_hourly_rate", "fastest_start"]
        )]
        objective: String,
        #[arg(long, default_value_t = 1.0)]
        runtime_hours: f64,
        #[arg(long)]
        deadline_hours: Option<f64>,
        #[arg(long, default_value_t = 8)]
        max_attempts: u32,
        #[arg(long)]
        max_hourly_price_usd: Option<String>,
        #[arg(long)]
        max_rtt_ms: Option<f64>,
        #[arg(long, default_value_t = false)]
        no_spot: bool,
        #[arg(long, default_value_t = false)]
        sovereign_p0b: bool,
        #[arg(long, default_value_t = false)]
        no_explain: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum TemplatesAction {
    List,
    DryRun {
        template_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AppsAction {
    List,
    Get {
        slug: String,
    },
    Approvals {
        slug: String,
    },
    Decide {
        slug: String,
        approval_id: String,
        #[arg(long)]
        decision: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditAction {
    Export {
        #[arg(long, default_value = "jsonl")]
        export_format: String,
        #[arg(long)]
        out: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterValidationAction {
    /// List formal validation runs for a Dedicated AI Cluster
    List { cluster_id: String },
    /// Start a formal ORNN + Storage v2 validation run
    #[command(alias = "create")]
    Start {
        cluster_id: String,
        /// Customer reference label for formal validation handoff
        #[arg(long)]
        customer_reference: Option<String>,
        /// Optional contract reference identifier
        #[arg(long)]
        contract_reference: Option<String>,
        /// Optional prior validation run ID that this run supersedes
        #[arg(long)]
        supersedes_run_id: Option<String>,
        /// Validation profile: standard (default) or deep
        #[arg(long, default_value = "standard", value_parser = ["standard", "deep"])]
        profile: String,
        /// Optional baseline ID to pin for scoring
        #[arg(long)]
        baseline_id: Option<String>,
        /// Inline JSON object or path to a JSON request spec (overrides individual flags when provided)
        #[arg(long)]
        spec: Option<String>,
        /// Poll until the validation run reaches a terminal verdict
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Poll timeout in seconds when --wait is set
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Fetch a single formal validation run including its tri-state verdict and evidence manifest
    Get { cluster_id: String, run_id: String },
    /// Export a formal validation report (json, csv, html, pdf, or zip)
    Export {
        cluster_id: String,
        run_id: String,
        #[arg(long = "export-format", alias = "type", default_value = "json", value_parser = ["json", "csv", "html", "pdf", "zip"])]
        export_format: String,
        /// Atomic file destination for the exported report
        #[arg(long)]
        out: Option<String>,
    },
    /// Download a customer-visible validation artifact
    #[command(alias = "artifact-download")]
    Artifact {
        cluster_id: String,
        run_id: String,
        artifact_id: String,
        #[arg(long)]
        out: Option<String>,
    },
    /// Advance formal cluster handoff bound to a verified package SHA-256 (release, deliver, or acknowledge)
    Handoff {
        cluster_id: String,
        run_id: String,
        #[arg(long, value_parser = ["release", "deliver", "acknowledge"])]
        action: String,
        #[arg(long = "package-sha256")]
        package_sha256: String,
    },
    /// Import customer-side acceptance evidence for a validation run
    CustomerAcceptance {
        cluster_id: String,
        run_id: String,
        /// Inline JSON object or path to a JSON acceptance payload
        #[arg(long)]
        spec: String,
    },
    /// Cancel an in-progress validation run
    Cancel { cluster_id: String, run_id: String },
    /// Fetch the signed DSSE cryptographic attestation envelope for a validation run
    Attestation {
        cluster_id: String,
        run_id: String,
        #[arg(long)]
        out: Option<String>,
    },
    /// Verify a DSSE attestation envelope online against the Grid API or offline by digest
    Verify {
        cluster_id: String,
        run_id: String,
        /// Optional path or inline JSON of a previously saved DSSE attestation envelope (fetches live if omitted)
        #[arg(long)]
        envelope: Option<String>,
        /// Perform offline digest/statement integrity check without calling the verification endpoint
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Optional expected package SHA-256 to bind during verification
        #[arg(long = "package-sha256")]
        package_sha256: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterHealthChecksAction {
    /// Inspect the catalog of available self-serve cluster active health checks
    Catalog { cluster_id: String },
    /// List self-serve active health check runs for a cluster
    List {
        cluster_id: String,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        after: Option<String>,
    },
    /// Launch a self-serve active health check run on a cluster
    #[command(alias = "start")]
    Run {
        cluster_id: String,
        /// Health check ID from `health-checks catalog` (e.g. single_node_nccl, single_node_nccl_ib_fallback, storage_perf, ornn_standard, ornn_deep)
        #[arg(long = "check")]
        check_type: String,
        /// Diagnostic profile: standard or deep
        #[arg(long, default_value = "standard", value_parser = ["standard", "deep"])]
        profile: String,
        /// Target node aliases (repeatable; defaults to all eligible nodes)
        #[arg(long = "node")]
        nodes: Vec<String>,
        /// Execution mode: read_only (default) or exclusive
        #[arg(long, default_value = "read_only", value_parser = ["read_only", "exclusive"])]
        mode: String,
        /// Explicit confirmation for disruptive / exclusive checks
        #[arg(long, default_value_t = false)]
        destructive: bool,
        /// Shared storage directory path for storage_benchmark
        #[arg(long)]
        storage_dir: Option<String>,
        /// Physical local NVMe block device path for storage_benchmark
        #[arg(long)]
        local_nvme_device: Option<String>,
        /// Optional baseline ID to score against
        #[arg(long)]
        baseline_id: Option<String>,
        /// Number of captures (1..=3)
        #[arg(long, default_value_t = 1)]
        captures: u32,
        /// Cooldown seconds between captures
        #[arg(long, default_value_t = 30)]
        cooldown_seconds: u32,
        /// Inline JSON object or path to a JSON request spec (overrides flags)
        #[arg(long)]
        spec: Option<String>,
        /// Poll until the active health check run reaches a terminal status
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Poll timeout in seconds when --wait is set
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Get detailed status, per-node results, and verdict for a self-serve health check run
    Get {
        cluster_id: String,
        check_run_id: String,
    },
    /// Fetch sanitized stdout/stderr output for a specific node alias in a health check run
    NodeOutput {
        cluster_id: String,
        check_run_id: String,
        node_alias: String,
    },
    /// Cancel a running self-serve health check
    Cancel {
        cluster_id: String,
        check_run_id: String,
    },
    /// Export a self-serve health check report (json, csv, html, or pdf)
    Export {
        cluster_id: String,
        check_run_id: String,
        #[arg(long = "export-format", alias = "type", default_value = "json", value_parser = ["json", "csv", "html", "pdf"])]
        export_format: String,
        #[arg(long)]
        out: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterHardwareFaultsAction {
    List {
        cluster_id: String,
    },
    ApproveDrain {
        cluster_id: String,
        incident_id: String,
    },
    PolicyGet {
        cluster_id: String,
    },
    PolicySet {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterGrafanaAction {
    Get {
        cluster_id: String,
    },
    Update {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterAddonsAction {
    List {
        cluster_id: String,
    },
    Install {
        cluster_id: String,
        addon_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    Upgrade {
        cluster_id: String,
        addon_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
    Uninstall {
        cluster_id: String,
        addon_id: String,
        #[arg(long)]
        spec: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterAuditConfigAction {
    Get {
        cluster_id: String,
    },
    Set {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    OidcIdentity {
        cluster_id: String,
    },
    SinksList {
        cluster_id: String,
    },
    SinksCreate {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    SinksVerify {
        cluster_id: String,
        sink_id: String,
    },
    SinksDelete {
        cluster_id: String,
        sink_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterSshAction {
    Info {
        cluster_id: String,
    },
    KeysSet {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    NodeAccessSet {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterStorageAction {
    Update {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    LustreResize {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    S3MountsList {
        cluster_id: String,
    },
    S3MountsCreate {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    S3MountsVerify {
        cluster_id: String,
        mount_id: String,
    },
    S3MountsDelete {
        cluster_id: String,
        mount_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterPrivateLinksAction {
    List {
        cluster_id: String,
    },
    Create {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    Verify {
        cluster_id: String,
        link_id: String,
    },
    Delete {
        cluster_id: String,
        link_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterUpgradeAction {
    Paths {
        cluster_id: String,
    },
    Trigger {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    Status {
        cluster_id: String,
        operation_id: String,
    },
    Rollback {
        cluster_id: String,
        upgrade_id: String,
    },
    MaintenancePolicySet {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ClusterAccessAction {
    ApprovalsList {
        cluster_id: String,
    },
    ApprovalsCreate {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    ApprovalsRevoke {
        cluster_id: String,
        approval_id: String,
    },
    DelegationsList {
        cluster_id: String,
    },
    DelegationsCreate {
        cluster_id: String,
        #[arg(long)]
        spec: String,
    },
    DelegationsRevoke {
        cluster_id: String,
        delegation_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum BenchAction {
    /// Inspect local host hardware, RDMA HCAs, GPUs, and required qualification binaries (offline, zero-GPU safe)
    Info,
    /// List immutable 7-tuple SKU reference baselines (from the Grid API, or embedded via --local)
    Baselines {
        /// Read embedded offline baselines without contacting the Grid API
        #[arg(long, default_value_t = false)]
        local: bool,
    },
    /// Run local GPU, NCCL, NIC loopback, and Storage v2 qualification stages (Pass=0, Fail=1, Incomplete=22)
    Run {
        #[arg(long, default_value = "standard", value_parser = ["standard", "deep"])]
        profile: String,
        #[arg(long)]
        baseline_id: Option<String>,
        #[arg(long)]
        sku: Option<String>,
        #[arg(long, default_value_t = 1)]
        captures: u32,
        #[arg(long, default_value_t = 30)]
        cooldown_seconds: u32,
        #[arg(long, default_value_t = false)]
        nccl_only: bool,
        #[arg(long, default_value_t = false)]
        nic_loopback: bool,
        #[arg(long)]
        storage_dir: Option<String>,
        #[arg(long)]
        local_nvme: Option<String>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Write the JSON benchmark report atomically to this path
        #[arg(long)]
        out: Option<String>,
        /// Write a self-contained zero-CDN inline-SVG HTML report to this path
        #[arg(long)]
        html: Option<String>,
        /// Write a CSV scorecard to this path
        #[arg(long)]
        csv: Option<String>,
        /// Upload the benchmark run to the Grid API after completion
        #[arg(long, default_value_t = false)]
        upload: bool,
        /// Optional cluster ID to associate with the uploaded benchmark run
        #[arg(long)]
        cluster_id: Option<String>,
    },
    /// Compute deterministic weakest-GPU FWDI-I / FWDI-T composite scores offline from a JSON metrics file
    Score {
        /// Path to JSON file containing a per-GPU metrics array or benchmark payload
        #[arg(long)]
        input: String,
        #[arg(long)]
        baseline_id: Option<String>,
        #[arg(long)]
        sku: Option<String>,
    },
    /// Render terminal, zero-CDN inline-SVG HTML, or CSV reports from a saved forward.bench.v1 JSON file
    Report {
        #[arg(long)]
        input: String,
        #[arg(long)]
        html: Option<String>,
        #[arg(long)]
        csv: Option<String>,
    },
    /// Verify a benchmark JSON report against immutable baselines and anti-downgrade rules on the Grid API
    Verify {
        /// Inline JSON or path to a benchmark report JSON file
        #[arg(long)]
        input: String,
    },
    /// Upload a benchmark report JSON file to the Grid API with idempotency and anti-downgrade enforcement
    Upload {
        /// Inline JSON or path to a benchmark report JSON file
        #[arg(long)]
        input: String,
        #[arg(long)]
        cluster_id: Option<String>,
    },
    /// List recorded benchmark runs
    List {
        #[arg(long)]
        cluster_id: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        after: Option<String>,
    },
    /// Fetch a recorded benchmark run by ID
    Get { run_id: String },
    /// Fetch the signed DSSE cryptographic attestation envelope for a benchmark run
    Attestation {
        run_id: String,
        #[arg(long)]
        out: Option<String>,
    },
    /// Verify a benchmark run's DSSE cryptographic attestation (online or --offline)
    VerifyAttestation {
        run_id: String,
        /// Optional path or inline JSON of a saved DSSE attestation envelope
        #[arg(long)]
        envelope: Option<String>,
        /// Verify payload digest and statement integrity locally without contacting the server
        #[arg(long, default_value_t = false)]
        offline: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ReservationsAction {
    /// List pre-reserved Capacity Reservations owned by your organization
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long = "gpu", alias = "accelerator-type")]
        accelerator_type: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        after: Option<String>,
    },
    /// Inspect a single Capacity Reservation including available GPUs and bound clusters
    Get { reservation_id: String },
    /// Preflight check whether a GPU allocation fits inside a Capacity Reservation
    Check {
        reservation_id: String,
        #[arg(long = "gpus")]
        gpu_count: u32,
        #[arg(long = "gpu", alias = "accelerator-type")]
        accelerator_type: Option<String>,
        #[arg(long)]
        region: Option<String>,
    },
}
