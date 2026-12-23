use clap::{Parser, Subcommand};
use fwdi_client::{
    AuthMode, CliExitCode, ClientError, CreateDeploymentRequest, DEFAULT_API_BASE_URL,
    DEFAULT_AUTH_URL, DEFAULT_GRID_BASE_URL, DEFAULT_K8S_SA_TOKEN_PATH, ForwardClient,
    ForwardClientConfig, OidcProvider, UpdateDeploymentRequest, mask_secret, redact_secrets,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "fwdi",
    version = concat!(env!("CARGO_PKG_VERSION"), " (rust, contract v1)"),
    about = "Forward Intelligence native CLI (control plane & inference)"
)]
struct Cli {
    #[arg(long, global = true, default_value = "json")]
    format: String,

    #[arg(long, global = true, env = "FWDI_PROFILE")]
    profile: Option<String>,

    #[arg(long, global = true, env = "FWDI_BASE_URL")]
    base_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_GRID_URL")]
    grid_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_AUTH_URL")]
    auth_url: Option<String>,

    #[arg(long, global = true, env = "FWDI_ORG_ID")]
    org_id: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print CLI version and build metadata
    Version,
    /// Manage authentication profiles (API key, client credentials, or keyless OIDC)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Manage model deployments on Forward Intelligence
    Deployments {
        #[command(subcommand)]
        action: DeploymentAction,
    },
    /// List inference models on api.fwdi.ai
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Run local diagnostics
    Doctor,
}

#[derive(Subcommand)]
enum AuthAction {
    Login {
        #[arg(long, env = "FWDI_API_KEY")]
        key: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_ID")]
        client_id: Option<String>,
        #[arg(long, env = "FWDI_CLIENT_SECRET")]
        client_secret: Option<String>,
        #[arg(long)]
        oidc_provider: Option<String>,
    },
    Status,
    Logout,
}

#[derive(Subcommand)]
enum DeploymentAction {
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
}

#[derive(Subcommand)]
enum ModelsAction {
    List,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredConfig {
    #[serde(default = "default_profile")]
    active_profile: String,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileEntry>,
}

fn default_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct ProfileEntry {
    api_key: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    oidc_provider: Option<String>,
    base_url: Option<String>,
    grid_url: Option<String>,
    auth_url: Option<String>,
    org_id: Option<String>,
}

fn config_path() -> PathBuf {
    if let Ok(custom) = std::env::var("FWDI_CONFIG_PATH") {
        return PathBuf::from(custom);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config/fwdi/config.json")
}

fn load_config() -> StoredConfig {
    let path = config_path();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| StoredConfig {
            active_profile: default_profile(),
            profiles: BTreeMap::new(),
        })
}

fn save_config(cfg: &StoredConfig) -> Result<PathBuf, ClientError> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ClientError::Config(format!("Failed creating config dir: {e}")))?;
    }
    let json = serde_json::to_string_pretty(cfg)?;
    std::fs::write(&path, json)
        .map_err(|e| ClientError::Config(format!("Failed writing config file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

fn parse_labels(raw: &[String]) -> Result<BTreeMap<String, String>, ClientError> {
    let mut map = BTreeMap::new();
    for item in raw {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| ClientError::Config(format!("Label must be key=value, got {item:?}")))?;
        map.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn build_client(cli: &Cli, stored: &StoredConfig) -> Result<ForwardClient, ClientError> {
    let pname = cli
        .profile
        .clone()
        .unwrap_or_else(|| stored.active_profile.clone());
    let entry = stored.profiles.get(&pname).cloned().unwrap_or_default();

    let api_base_url = cli
        .base_url
        .clone()
        .or(entry.base_url)
        .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
    let grid_base_url = cli
        .grid_url
        .clone()
        .or(entry.grid_url)
        .unwrap_or_else(|| DEFAULT_GRID_BASE_URL.to_string());
    let auth_url = cli
        .auth_url
        .clone()
        .or(entry.auth_url)
        .unwrap_or_else(|| DEFAULT_AUTH_URL.to_string());
    let org_id = cli.org_id.clone().or(entry.org_id);

    let env_cid = std::env::var("FWDI_CLIENT_ID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_csec = std::env::var("FWDI_CLIENT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_key = std::env::var("FWDI_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let client_id = env_cid.or(entry.client_id);
    let client_secret = env_csec.or(entry.client_secret);
    let auth = match (client_id, client_secret, entry.oidc_provider.as_deref()) {
        (Some(cid), Some(csec), _) => AuthMode::ClientCredentials {
            client_id: cid,
            client_secret: csec,
            auth_url: auth_url.clone(),
            scopes: vec![],
        },
        (Some(cid), None, Some("github_actions")) => AuthMode::FederatedOidc {
            client_id: cid,
            provider: OidcProvider::GitHubActions,
            auth_url: auth_url.clone(),
            scopes: vec![],
        },
        (Some(cid), None, Some("kubernetes")) => AuthMode::FederatedOidc {
            client_id: cid,
            provider: OidcProvider::Kubernetes {
                token_path: PathBuf::from(DEFAULT_K8S_SA_TOKEN_PATH),
            },
            auth_url: auth_url.clone(),
            scopes: vec![],
        },
        _ => match env_key.or(entry.api_key) {
            Some(k) => AuthMode::ApiKey(k),
            None => AuthMode::None,
        },
    };

    ForwardClient::new(ForwardClientConfig {
        api_base_url,
        grid_base_url,
        auth_url,
        org_id,
        auth,
        ..Default::default()
    })
}

async fn run(cli: Cli) -> Result<serde_json::Value, ClientError> {
    let mut stored = load_config();
    match &cli.command {
        Commands::Version => Ok(serde_json::json!({
            "name": "fwdi",
            "version": env!("CARGO_PKG_VERSION"),
            "runtime": "rust",
        })),
        Commands::Doctor => {
            let client = build_client(&cli, &stored)?;
            Ok(serde_json::json!({
                "status": "ok",
                "configPath": config_path().display().to_string(),
                "apiBaseUrl": client.api_base_url(),
                "gridBaseUrl": client.grid_base_url(),
                "authUrl": client.auth_url(),
            }))
        }
        Commands::Auth { action } => {
            let pname = cli
                .profile
                .clone()
                .unwrap_or_else(|| stored.active_profile.clone());
            match action {
                AuthAction::Login {
                    key,
                    client_id,
                    client_secret,
                    oidc_provider,
                } => {
                    if key.is_none()
                        && !(client_id.is_some()
                            && (client_secret.is_some() || oidc_provider.is_some()))
                    {
                        return Err(ClientError::Config(
                            "Provide --key or --client-id with --client-secret / --oidc-provider"
                                .to_string(),
                        ));
                    }
                    let entry = ProfileEntry {
                        api_key: key.clone(),
                        client_id: client_id.clone(),
                        client_secret: client_secret.clone(),
                        oidc_provider: oidc_provider.clone(),
                        base_url: cli.base_url.clone(),
                        grid_url: cli.grid_url.clone(),
                        auth_url: cli.auth_url.clone(),
                        org_id: cli.org_id.clone(),
                    };
                    stored.active_profile = pname.clone();
                    stored.profiles.insert(pname.clone(), entry);
                    let saved = save_config(&stored)?;
                    Ok(serde_json::json!({
                        "status": "authenticated",
                        "profile": pname,
                        "configPath": saved.display().to_string(),
                        "apiKeyMasked": key.as_deref().map(mask_secret),
                        "clientId": client_id,
                        "clientSecretMasked": client_secret.as_deref().map(mask_secret),
                        "oidcProvider": oidc_provider,
                    }))
                }
                AuthAction::Status => {
                    let entry = stored.profiles.get(&pname);
                    Ok(serde_json::json!({
                        "profile": pname,
                        "authenticated": entry.is_some(),
                        "apiKeyMasked": entry.and_then(|e| e.api_key.as_deref()).map(mask_secret),
                        "clientId": entry.and_then(|e| e.client_id.clone()),
                    }))
                }
                AuthAction::Logout => {
                    let removed = stored.profiles.remove(&pname).is_some();
                    let _ = save_config(&stored)?;
                    Ok(serde_json::json!({
                        "status": "logged_out",
                        "profile": pname,
                        "removed": removed,
                    }))
                }
            }
        }
        Commands::Deployments { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                DeploymentAction::List {
                    external_id,
                    labels,
                    limit,
                } => {
                    let lmap = parse_labels(labels)?;
                    let res = client
                        .list_deployments(external_id.as_deref(), &lmap, *limit, None)
                        .await?;
                    Ok(serde_json::to_value(res)?)
                }
                DeploymentAction::Get { id } => {
                    Ok(serde_json::to_value(client.get_deployment(id).await?)?)
                }
                DeploymentAction::Create {
                    name,
                    model,
                    tier,
                    gpu_count,
                    external_id,
                    labels,
                } => {
                    let lmap = parse_labels(labels)?;
                    let req = CreateDeploymentRequest {
                        name: name.clone(),
                        model_id: model.clone(),
                        tier: tier.clone(),
                        gpu_count: *gpu_count,
                        external_id: external_id.clone(),
                        labels: lmap,
                        ..Default::default()
                    };
                    Ok(serde_json::to_value(
                        client.create_deployment(&req, None).await?,
                    )?)
                }
                DeploymentAction::Update {
                    id,
                    gpu_count,
                    if_match,
                } => {
                    let req = UpdateDeploymentRequest {
                        gpu_count: *gpu_count,
                        ..Default::default()
                    };
                    Ok(serde_json::to_value(
                        client.update_deployment(id, &req, if_match.clone()).await?,
                    )?)
                }
                DeploymentAction::Delete { id, if_match } => {
                    client.delete_deployment(id, if_match.clone()).await
                }
                DeploymentAction::Wait { id, max_polls } => {
                    let (dep, polls) = client
                        .wait_for_deployment(id, &["running", "failed", "deleted"], *max_polls)
                        .await?;
                    Ok(serde_json::json!({"deployment": dep, "polls": polls}))
                }
            }
        }
        Commands::Models { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                ModelsAction::List => client.list_models().await,
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(value) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&value).unwrap_or_default()
            );
            ExitCode::from(CliExitCode::Ok as u8)
        }
        Err(err) => {
            let exit = err.cli_exit_code();
            let err_payload = match &err {
                ClientError::Api(api) => serde_json::json!({
                    "error": redact_secrets(&api.message),
                    "errorDetail": {
                        "code": api.code,
                        "message": redact_secrets(&api.message),
                        "httpStatus": api.status_code,
                        "exitCode": exit.as_i32(),
                        "requestId": api.request_id,
                        "missingScope": api.missing_scope,
                        "retryAfterSeconds": api.retry_after_seconds,
                    }
                }),
                other => serde_json::json!({
                    "error": redact_secrets(&other.to_string()),
                    "errorDetail": {
                        "code": "CLI_ERROR",
                        "message": redact_secrets(&other.to_string()),
                        "exitCode": exit.as_i32(),
                    }
                }),
            };
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&err_payload).unwrap_or_default()
            );
            ExitCode::from(exit as u8)
        }
    }
}
