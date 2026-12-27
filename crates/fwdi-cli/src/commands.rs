use crate::output::OutputFormat;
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
    Eval {
        #[command(subcommand)]
        action: EvalAction,
    },
    /// Manage persistent training volumes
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
        #[arg(long = "org-id")]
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
    Datasets,
}

#[derive(Debug, Subcommand)]
pub enum EvalAction {
    List,
    Run {
        #[arg(long = "env")]
        env_slug: String,
        #[arg(long)]
        model: String,
        #[arg(long, default_value_t = 1)]
        seeds: u32,
        #[arg(long, default_value = "hosted")]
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
    Score {
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        candidate: String,
        #[arg(long)]
        rubric: String,
        #[arg(long, default_value = "rubric")]
        mode: String,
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
        #[arg(long, default_value = "standard")]
        tier: String,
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
        #[arg(long, default_value_t = 2)]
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
