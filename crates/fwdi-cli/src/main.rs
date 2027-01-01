mod bench_cmd;
mod browser_auth;
mod clusters_cmd;
mod command_map;
mod commands;
mod config;
mod fast_image_spec;
#[allow(dead_code)]
mod fwdi_bench;
mod images_cmd;
mod output;
mod platform_cmds;
mod schema;

use browser_auth::{run_browser_pkce_login, run_device_code_login};
use clap::{CommandFactory, FromArgMatches};
use commands::{
    AgentAction, AgentRunsAction, AppsAction, AuditAction, AuthAction, BatchAction, Cli,
    ClusterMaintenanceWindowsAction, ClusterRequestsAction, ClustersAction, Commands,
    ComputeAction, ContextAction, DeploymentAction, EvalAction, FilesAction, InferenceAction,
    KeysAction, ModelsAction, SandboxAction, SandboxNetworkAction, SchedulerAction,
    ServiceAccountCredentialsAction, ServiceAccountFederationAction, ServiceAccountsAction,
    TemplatesAction, TrainAction, UsageAction, VolumesAction,
};
use config::{
    ProfileEntry, StoredConfig, config_path, extract_one_time_secret, load_config, load_json_arg,
    mask_json_secrets, parse_labels, save_config, sha256_hex, write_private_file,
};
use fwdi_client::{
    AuthMode, CliExitCode, ClientError, ClientSurface, ClusterAuditLogsQuery, CreateBatchRequest,
    CreateDeploymentRequest, CreateFederationRuleRequest, CreateKeyRequest,
    CreateServiceAccountCredentialRequest, CreateServiceAccountRequest, DEFAULT_API_BASE_URL,
    DEFAULT_AUTH_URL, DEFAULT_GRID_BASE_URL, DEFAULT_K8S_SA_TOKEN_PATH, DelegateAgentRunRequest,
    EstimateAgentRunRequest, ForkSandboxRequest, ForwardClient, ForwardClientConfig, OidcProvider,
    UpdateDeploymentRequest, UpdateServiceAccountRequest, mask_secret, redact_secrets,
    resolve_endpoint_preset, resolve_regional_endpoints,
};
use output::{format_value, project_fields};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

enum CommandOutcome {
    Value(serde_json::Value, Option<CliExitCode>),
    Streamed,
}

const PYTHON_ONLY_COMMANDS: &[&str] = &["local"];

fn env_first(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(val) = std::env::var(name)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    None
}

fn find_python_only_handoff(raw_args: &[String]) -> Option<String> {
    let mut idx = 1usize;
    while idx < raw_args.len() {
        let tok = raw_args[idx].as_str();
        if matches!(
            tok,
            "-o" | "--output"
                | "--format"
                | "--fields"
                | "--profile"
                | "--base-url"
                | "--grid-url"
                | "--auth-url"
                | "--org-id"
                | "--idempotency-key"
                | "--grant-envelope"
                | "--target-region"
                | "--execution-region"
                | "--placement-zone"
                | "--request-timeout"
                | "--endpoint-region"
                | "--max-retries"
        ) {
            idx += 2;
            continue;
        }
        if tok.starts_with('-') {
            idx += 1;
            continue;
        }
        if PYTHON_ONLY_COMMANDS.contains(&tok) {
            let tail = raw_args[idx..].join(" ");
            return Some(format!(
                "Command `{tok}` requires the Forward Python SDK (`pip install fwdi`) because it loads your local Python files. Run:\n  python3 -m fwdi.local_cli {tail}\n(or `uvx --from fwdi python -m fwdi.local_cli {tail}`)."
            ));
        }
        return None;
    }
    None
}

fn find_python_local_args(raw_args: &[String]) -> Option<Vec<String>> {
    let mut idx = 1usize;
    while idx < raw_args.len() {
        let tok = raw_args[idx].as_str();
        if matches!(
            tok,
            "-o" | "--output"
                | "--format"
                | "--fields"
                | "--profile"
                | "--base-url"
                | "--grid-url"
                | "--auth-url"
                | "--org-id"
                | "--idempotency-key"
                | "--grant-envelope"
                | "--target-region"
                | "--execution-region"
                | "--placement-zone"
                | "--request-timeout"
                | "--endpoint-region"
                | "--max-retries"
        ) {
            idx += 2;
            continue;
        }
        if tok.starts_with('-') {
            idx += 1;
            continue;
        }
        if PYTHON_ONLY_COMMANDS.contains(&tok) {
            return Some(raw_args[idx..].to_vec());
        }
        return None;
    }
    None
}

fn exec_python_local_subcommand(tail_args: &[String]) -> Option<ExitCode> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(custom) = std::env::var("FWDI_PYTHON")
        && !custom.trim().is_empty()
    {
        candidates.push(custom);
    }
    candidates.push("python3".to_string());
    candidates.push("python".to_string());

    for py in candidates {
        let probe = std::process::Command::new(&py)
            .args(["-c", "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('fwdi.local_cli') else 1)"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(probe, Ok(s) if s.success()) {
            let status = std::process::Command::new(&py)
                .arg("-m")
                .arg("fwdi.local_cli")
                .args(tail_args)
                .status();
            return match status {
                Ok(s) => Some(ExitCode::from(s.code().unwrap_or(1).clamp(0, 255) as u8)),
                Err(_) => None,
            };
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_client_inputs(
    profile: Option<&str>,
    base_url: Option<&str>,
    grid_url: Option<&str>,
    auth_url: Option<&str>,
    org_id: Option<&str>,
    grant_envelope: Option<&str>,
    target_region: Option<&str>,
    placement_zone: Option<&str>,
    request_timeout: Option<u64>,
    region: Option<&str>,
    max_attempts: Option<usize>,
    overrides: &command_map::AugmentedOverrides,
    stored: &StoredConfig,
) -> Result<(ForwardClientConfig, Option<String>), ClientError> {
    let pname = profile
        .map(str::to_string)
        .or_else(|| env_first(&["FWDI_PROFILE", "FORWARD_PROFILE"]))
        .unwrap_or_else(|| stored.active_profile.clone());
    let entry = stored.profiles.get(&pname).cloned().unwrap_or_default();

    let resolved_target_region = target_region
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            placement_zone
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .or_else(|| env_first(&["FWDI_TARGET_REGION", "FWDI_PLACEMENT_ZONE"]));

    let requested_region = region
        .map(str::to_string)
        .or_else(|| env_first(&["FWDI_REGION", "FORWARD_REGION"]))
        .or_else(|| entry.region.clone());
    let regional_defaults = match requested_region.as_deref() {
        Some(r) if !r.trim().is_empty() => Some(resolve_endpoint_preset(r)?),
        _ => None,
    };
    let explicit_region = region
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| env_first(&["FWDI_REGION", "FORWARD_REGION"]));

    let explicit_api_url = base_url
        .map(str::to_string)
        .or_else(|| overrides.url.clone())
        .or_else(|| env_first(&["FWDI_BASE_URL", "FORWARD_BASE_URL", "FORWARD_API_BASE"]));
    let explicit_grid_url = grid_url
        .map(str::to_string)
        .or_else(|| overrides.grid_url.clone())
        .or_else(|| env_first(&["FWDI_GRID_URL", "FORWARD_GRID_URL"]));

    let is_test_env = explicit_api_url
        .as_deref()
        .or(entry.base_url.as_deref())
        .or(auth_url)
        .or(entry.auth_url.as_deref())
        .or_else(|| regional_defaults.as_ref().map(|r| r.api_base_url))
        .is_some_and(|u| u.contains("test."));

    // ENG-11160: Auto-resolve regional endpoints when explicit target region, endpoint preset, or
    // profile home_region is set, ensuring EU/BR-EU home profiles default to eu.api.fwdi.ai / eu.bff.fwdi.ai.
    let regional_override = resolved_target_region
        .as_deref()
        .and_then(|r| resolve_regional_endpoints(r, is_test_env));
    let home_regional = entry
        .home_region
        .as_deref()
        .and_then(|r| resolve_regional_endpoints(r, is_test_env));

    let api_base_url = explicit_api_url
        .or_else(|| regional_override.map(|(api, _)| api.to_string()))
        .or_else(|| {
            if explicit_region.is_some() {
                regional_defaults
                    .as_ref()
                    .map(|r| r.api_base_url.to_string())
            } else {
                None
            }
        })
        .or(entry.base_url)
        .or_else(|| home_regional.map(|(api, _)| api.to_string()))
        .or_else(|| {
            regional_defaults
                .as_ref()
                .map(|r| r.api_base_url.to_string())
        })
        .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
    let grid_base_url = explicit_grid_url
        .or_else(|| regional_override.map(|(_, grid)| grid.to_string()))
        .or_else(|| {
            if explicit_region.is_some() {
                regional_defaults
                    .as_ref()
                    .map(|r| r.grid_base_url.to_string())
            } else {
                None
            }
        })
        .or(entry.grid_url)
        .or_else(|| home_regional.map(|(_, grid)| grid.to_string()))
        .or_else(|| {
            regional_defaults
                .as_ref()
                .map(|r| r.grid_base_url.to_string())
        })
        .unwrap_or_else(|| {
            if api_base_url.contains("eu.api.test.") {
                "https://eu.bff.test.fwdi.ai".to_string()
            } else if api_base_url.contains("eu.api.") {
                "https://eu.bff.fwdi.ai".to_string()
            } else if api_base_url.contains("test.") {
                "https://bff.test.fwdi.ai".to_string()
            } else {
                DEFAULT_GRID_BASE_URL.to_string()
            }
        });
    let auth_url = auth_url
        .map(str::to_string)
        .or_else(|| overrides.auth_url.clone())
        .or_else(|| env_first(&["FWDI_AUTH_URL", "FORWARD_AUTH_URL"]))
        .or_else(|| {
            if explicit_region.is_some() {
                regional_defaults.as_ref().map(|r| r.auth_url.to_string())
            } else {
                None
            }
        })
        .or(entry.auth_url)
        .or_else(|| regional_defaults.as_ref().map(|r| r.auth_url.to_string()))
        .unwrap_or_else(|| {
            if api_base_url.contains("test.") {
                "https://auth.test.fwdi.ai".to_string()
            } else {
                DEFAULT_AUTH_URL.to_string()
            }
        });
    let org_id = org_id
        .map(str::to_string)
        .or_else(|| overrides.org_id.clone())
        .or_else(|| env_first(&["FWDI_ORG_ID", "FORWARD_ORG_ID"]))
        .or(entry.org_id);

    let env_cid = env_first(&["FWDI_CLIENT_ID", "FORWARD_CLIENT_ID"]);
    let env_csec = env_first(&["FWDI_CLIENT_SECRET", "FORWARD_CLIENT_SECRET"]);
    let env_api_key = env_first(&["FWDI_API_KEY", "FORWARD_API_KEY", "FORLEX_API_KEY"]);
    let env_grid_token = overrides
        .grid_token
        .clone()
        .or_else(|| env_first(&["FWDI_GRID_TOKEN", "FORWARD_GRID_TOKEN"]));

    let client_id = env_cid.or(entry.client_id);
    let client_secret = env_csec.or(entry.client_secret);

    let api_key = env_api_key.or(entry.api_key);
    let grid_token = env_grid_token.or(entry.grid_token);
    let oauth_mode = entry
        .access_token
        .clone()
        .map(|access_token| AuthMode::OAuthTokens {
            access_token,
            refresh_token: entry.refresh_token.clone(),
            client_id: entry.oauth_client_id.clone(),
            auth_url: auth_url.clone(),
        });

    let (auth, control_plane_auth, resolved_bearer) =
        match (client_id, client_secret, entry.oidc_provider.as_deref()) {
            (Some(cid), Some(csec), _) => (
                AuthMode::ClientCredentials {
                    client_id: cid,
                    client_secret: csec,
                    auth_url: auth_url.clone(),
                    scopes: vec![],
                },
                None,
                None,
            ),
            (Some(cid), None, Some("github_actions")) => (
                AuthMode::FederatedOidc {
                    client_id: cid,
                    provider: OidcProvider::GitHubActions,
                    auth_url: auth_url.clone(),
                    scopes: vec![],
                },
                None,
                None,
            ),
            (Some(cid), None, Some("kubernetes")) => (
                AuthMode::FederatedOidc {
                    client_id: cid,
                    provider: OidcProvider::Kubernetes {
                        token_path: PathBuf::from(DEFAULT_K8S_SA_TOKEN_PATH),
                    },
                    auth_url: auth_url.clone(),
                    scopes: vec![],
                },
                None,
                None,
            ),
            _ => {
                // Dual-credential routing: when BOTH an inference API key AND a human/grid token
                // are configured, inference (`api.fwdi.ai`) uses the API key while the control
                // plane (`bff.fwdi.ai` / `auth.fwdi.ai`) uses the human/grid token.
                let cp_cred = grid_token
                    .clone()
                    .map(AuthMode::ApiKey)
                    .or_else(|| oauth_mode.clone());
                let primary_bearer = grid_token
                    .clone()
                    .or(entry.access_token)
                    .or_else(|| api_key.clone());
                match (api_key, cp_cred) {
                    (Some(k), Some(cp)) => (AuthMode::ApiKey(k), Some(cp), primary_bearer),
                    (Some(k), None) => (AuthMode::ApiKey(k), None, primary_bearer),
                    (None, Some(cp)) => (cp, None, primary_bearer),
                    (None, None) => (AuthMode::None, None, None),
                }
            }
        };

    let grant_envelope = grant_envelope
        .map(str::to_string)
        .or_else(|| env_first(&["FWDI_GRANT_ENVELOPE", "FORWARD_GRANT_ENVELOPE"]));

    let timeout_secs = request_timeout
        .or_else(|| {
            env_first(&["FWDI_TIMEOUT", "FORWARD_TIMEOUT"]).and_then(|v| v.parse::<u64>().ok())
        })
        .map(|s| s.clamp(1, 600))
        .unwrap_or(180);
    let resolved_max_attempts = max_attempts
        .or_else(|| {
            env_first(&[
                "FWDI_MAX_RETRIES",
                "FWDI_MAX_ATTEMPTS",
                "FORWARD_MAX_ATTEMPTS",
            ])
            .and_then(|v| v.parse::<usize>().ok())
        })
        .map(|n| n.clamp(1, 10))
        .unwrap_or(3);

    Ok((
        ForwardClientConfig {
            api_base_url,
            grid_base_url,
            auth_url,
            org_id,
            act_for_org: overrides.act_for_org.clone(),
            grant_envelope,
            target_region: resolved_target_region,
            client_surface: ClientSurface::Cli,
            auth,
            control_plane_auth,
            max_attempts: resolved_max_attempts,
            timeout: std::time::Duration::from_secs(timeout_secs),
            ..Default::default()
        },
        resolved_bearer,
    ))
}

fn build_client(cli: &Cli, stored: &StoredConfig) -> Result<ForwardClient, ClientError> {
    let (cfg, _) = resolve_client_inputs(
        cli.profile.as_deref(),
        cli.base_url.as_deref(),
        cli.grid_url.as_deref(),
        cli.auth_url.as_deref(),
        cli.org_id.as_deref(),
        cli.grant_envelope.as_deref(),
        cli.target_region.as_deref(),
        cli.placement_zone.as_deref(),
        cli.request_timeout,
        cli.endpoint_region.as_deref(),
        cli.max_retries,
        &command_map::AugmentedOverrides::default(),
        stored,
    )?;
    ForwardClient::new(cfg)
}

fn persist_optional_secret(
    secret_out: Option<&str>,
    secret: Option<&str>,
    metadata: serde_json::Value,
) -> Result<(Option<String>, &'static str), ClientError> {
    if let (Some(out_path), Some(raw_secret)) = (secret_out, secret) {
        let mut doc = metadata;
        if let Some(map) = doc.as_object_mut() {
            map.insert(
                "secret".to_string(),
                serde_json::Value::String(raw_secret.to_string()),
            );
        }
        let serialized = format!("{}\n", serde_json::to_string_pretty(&doc)?);
        let p = PathBuf::from(out_path);
        write_private_file(&p, serialized.as_bytes())?;
        return Ok((Some(p.display().to_string()), "protected_file_0600"));
    }
    Ok((None, "masked_stdout_use_secret_out"))
}

fn inspect_config_permissions(path: &Path) -> serde_json::Value {
    if !path.is_file() {
        return serde_json::json!({
            "name": "config_file",
            "status": "info",
            "detail": format!("Not present at {}", path.display()),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o777;
                let ok = (mode & 0o077) == 0;
                serde_json::json!({
                    "name": "config_permissions",
                    "status": if ok { "pass" } else { "warn" },
                    "detail": if ok {
                        format!("{} mode={:04o}", path.display(), mode)
                    } else {
                        format!("{} mode={:04o} (recommend chmod 600)", path.display(), mode)
                    },
                })
            }
            Err(e) => serde_json::json!({
                "name": "config_permissions",
                "status": "warn",
                "detail": format!("Unable to inspect {}: {e}", path.display()),
            }),
        }
    }
    #[cfg(not(unix))]
    {
        serde_json::json!({
            "name": "config_file",
            "status": "pass",
            "detail": format!("Present at {}", path.display()),
        })
    }
}

async fn run(cli: Cli) -> Result<CommandOutcome, ClientError> {
    let mut stored = load_config();
    let active_pname = cli
        .profile
        .clone()
        .unwrap_or_else(|| stored.active_profile.clone());
    let idem_key = cli.idempotency_key.clone();

    let value = match &cli.command {
        Commands::Version => serde_json::json!({
            "name": "fwdi",
            "version": env!("CARGO_PKG_VERSION"),
            "runtime": "rust",
            "contractVersion": fwdi_client::CONTRACT_VERSION,
            "contractSha256": fwdi_client::CONTRACT_SHA256,
            "operationCount": fwdi_client::CONTRACT_OPERATIONS.len(),
        }),
        Commands::ExportCliSchema => schema::export_cli_schema(),
        Commands::Doctor { offline } => {
            let client = build_client(&cli, &stored)?;
            let cfg_file = config_path();
            let entry = stored.profiles.get(&active_pname);
            let mut checks = vec![inspect_config_permissions(&cfg_file)];
            let has_env_cred = std::env::var("FWDI_API_KEY")
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
                || std::env::var("FWDI_CLIENT_ID")
                    .ok()
                    .is_some_and(|s| !s.trim().is_empty());
            let cred_ok = has_env_cred
                || entry.is_some_and(|e| {
                    e.api_key.is_some()
                        || e.access_token.is_some()
                        || (e.client_id.is_some()
                            && (e.client_secret.is_some() || e.oidc_provider.is_some()))
                });
            checks.push(serde_json::json!({
                "name": "credentials",
                "status": if cred_ok { "pass" } else { "warn" },
                "detail": if cred_ok {
                    format!(
                        "profile={} method={}",
                        active_pname,
                        entry.map(ProfileEntry::auth_method_label).unwrap_or("env")
                    )
                } else {
                    "No credentials configured; run `fwdi auth login` or set FWDI_API_KEY".to_string()
                },
            }));

            let (status, probes) = if *offline {
                ("ok", serde_json::Value::Null)
            } else {
                let report = client.probe_endpoints().await;
                let st = if report.all_reachable {
                    "ok"
                } else {
                    "degraded"
                };
                for p in &report.probes {
                    checks.push(serde_json::json!({
                        "name": format!("probe:{}", p.name),
                        "status": if p.reachable { "pass" } else { "fail" },
                        "url": p.url,
                        "httpStatus": p.http_status,
                        "latencyMs": p.latency_ms,
                        "error": p.error,
                    }));
                }
                (st, serde_json::to_value(report.probes)?)
            };

            let resolved_region = cli
                .endpoint_region
                .clone()
                .or_else(|| entry.and_then(|e| e.region.clone()))
                .unwrap_or_else(|| {
                    if client.api_base_url().contains("eu.api.test.") {
                        "europe-west4-test".to_string()
                    } else if client.api_base_url().contains("eu.api.") {
                        "europe-west4".to_string()
                    } else if client.api_base_url().contains("test.") {
                        "us-central1-test".to_string()
                    } else {
                        "us-central1".to_string()
                    }
                });
            serde_json::json!({
                "status": status,
                "offline": offline,
                "profile": active_pname,
                "region": resolved_region,
                "configPath": cfg_file.display().to_string(),
                "apiBaseUrl": client.api_base_url(),
                "gridBaseUrl": client.grid_base_url(),
                "authUrl": client.auth_url(),
                "checks": checks,
                "probes": probes,
            })
        }
        Commands::Context { action } => match action {
            ContextAction::List => {
                let profiles: Vec<serde_json::Value> = stored
                    .profiles
                    .iter()
                    .map(|(name, entry)| {
                        serde_json::json!({
                            "profile": name,
                            "active": name == &stored.active_profile,
                            "authMethod": entry.auth_method_label(),
                            "region": entry.region,
                            "orgId": entry.org_id,
                            "apiBaseUrl": entry.base_url.as_deref().unwrap_or(DEFAULT_API_BASE_URL),
                            "gridBaseUrl": entry.grid_url.as_deref().unwrap_or(DEFAULT_GRID_BASE_URL),
                            "authUrl": entry.auth_url.as_deref().unwrap_or(DEFAULT_AUTH_URL),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "activeProfile": stored.active_profile,
                    "configPath": config_path().display().to_string(),
                    "profiles": profiles,
                })
            }
            ContextAction::Current => {
                let entry = stored.profiles.get(&active_pname);
                serde_json::json!({
                    "profile": active_pname,
                    "configured": entry.is_some(),
                    "authMethod": entry.map(ProfileEntry::auth_method_label).unwrap_or("none"),
                    "orgId": cli.org_id.clone().or_else(|| entry.and_then(|e| e.org_id.clone())),
                    "apiBaseUrl": cli.base_url.clone().or_else(|| entry.and_then(|e| e.base_url.clone())).unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string()),
                    "gridBaseUrl": cli.grid_url.clone().or_else(|| entry.and_then(|e| e.grid_url.clone())).unwrap_or_else(|| DEFAULT_GRID_BASE_URL.to_string()),
                    "authUrl": cli.auth_url.clone().or_else(|| entry.and_then(|e| e.auth_url.clone())).unwrap_or_else(|| DEFAULT_AUTH_URL.to_string()),
                })
            }
            ContextAction::Use { profile } => {
                let target = profile.trim();
                if target.is_empty() {
                    return Err(ClientError::Config(
                        "Profile name cannot be empty".to_string(),
                    ));
                }
                if !stored.profiles.contains_key(target) {
                    return Err(ClientError::Config(format!(
                        "Profile {target:?} is not configured; run `fwdi --profile {target} auth login` first"
                    )));
                }
                stored.active_profile = target.to_string();
                let saved = save_config(&stored)?;
                serde_json::json!({
                    "status": "switched",
                    "activeProfile": target,
                    "configPath": saved.display().to_string(),
                })
            }
        },
        Commands::Login {
            key,
            client_id,
            client_secret,
            oidc_provider,
            browser,
            no_browser,
            timeout,
            scope,
            device,
        }
        | Commands::Auth {
            action:
                AuthAction::Login {
                    key,
                    client_id,
                    client_secret,
                    oidc_provider,
                    browser,
                    no_browser,
                    timeout,
                    scope,
                    device,
                },
        } => {
            if *device {
                let existing = stored
                    .profiles
                    .get(&active_pname)
                    .cloned()
                    .unwrap_or_default();
                let regional = match cli
                    .endpoint_region
                    .as_deref()
                    .or(existing.region.as_deref())
                {
                    Some(r) if !r.trim().is_empty() => Some(resolve_endpoint_preset(r)?),
                    _ => None,
                };
                let auth_url = cli
                    .auth_url
                    .clone()
                    .or_else(|| regional.as_ref().map(|r| r.auth_url.to_string()))
                    .or(existing.auth_url.clone())
                    .unwrap_or_else(|| DEFAULT_AUTH_URL.to_string());
                let grid_url = cli
                    .grid_url
                    .clone()
                    .or_else(|| regional.as_ref().map(|r| r.grid_base_url.to_string()))
                    .or(existing.grid_url.clone())
                    .unwrap_or_else(|| DEFAULT_GRID_BASE_URL.to_string());
                let login =
                    run_device_code_login(&auth_url, scope.as_deref(), Some(&grid_url), *timeout)
                        .await?;
                let entry = ProfileEntry {
                    api_key: existing.api_key,
                    grid_token: existing.grid_token,
                    access_token: Some(login.token.access_token.clone()),
                    refresh_token: login.token.refresh_token.clone(),
                    oauth_client_id: Some(login.client_id.clone()),
                    client_id: None,
                    client_secret: None,
                    oidc_provider: None,
                    base_url: cli.base_url.clone().or(existing.base_url),
                    grid_url: cli.grid_url.clone().or(existing.grid_url),
                    auth_url: Some(auth_url),
                    org_id: cli.org_id.clone().or(existing.org_id),
                    home_region: cli.target_region.clone().or(existing.home_region),
                    region: regional
                        .as_ref()
                        .map(|r| r.canonical_region.to_string())
                        .or(existing.region),
                };
                stored.active_profile = active_pname.clone();
                stored.profiles.insert(active_pname.clone(), entry);
                let saved = save_config(&stored)?;
                serde_json::json!({
                    "status": "authenticated",
                    "authMethod": "oauth_device_code",
                    "profile": active_pname,
                    "configPath": saved.display().to_string(),
                    "accessTokenMasked": mask_secret(&login.token.access_token),
                    "hasRefreshToken": login.token.refresh_token.as_deref().is_some_and(|s| !s.is_empty()),
                    "expiresIn": login.token.expires_in,
                })
            } else if *browser {
                let existing = stored
                    .profiles
                    .get(&active_pname)
                    .cloned()
                    .unwrap_or_default();
                let regional = match cli
                    .endpoint_region
                    .as_deref()
                    .or(existing.region.as_deref())
                {
                    Some(r) if !r.trim().is_empty() => Some(resolve_endpoint_preset(r)?),
                    _ => None,
                };
                let auth_url = cli
                    .auth_url
                    .clone()
                    .or_else(|| regional.as_ref().map(|r| r.auth_url.to_string()))
                    .or(existing.auth_url.clone())
                    .unwrap_or_else(|| DEFAULT_AUTH_URL.to_string());
                let grid_url = cli
                    .grid_url
                    .clone()
                    .or_else(|| regional.as_ref().map(|r| r.grid_base_url.to_string()))
                    .or(existing.grid_url.clone())
                    .unwrap_or_else(|| DEFAULT_GRID_BASE_URL.to_string());
                let login = run_browser_pkce_login(
                    &auth_url,
                    scope.as_deref(),
                    Some(&grid_url),
                    !*no_browser,
                    *timeout,
                )
                .await?;
                let entry = ProfileEntry {
                    api_key: None,
                    grid_token: existing.grid_token,
                    access_token: Some(login.token.access_token.clone()),
                    refresh_token: login.token.refresh_token.clone(),
                    oauth_client_id: Some(login.client_id.clone()),
                    client_id: None,
                    client_secret: None,
                    oidc_provider: None,
                    base_url: cli.base_url.clone().or(existing.base_url),
                    grid_url: cli.grid_url.clone().or(existing.grid_url),
                    auth_url: Some(auth_url),
                    org_id: cli.org_id.clone().or(existing.org_id),
                    home_region: cli.target_region.clone().or(existing.home_region),
                    region: regional
                        .as_ref()
                        .map(|r| r.canonical_region.to_string())
                        .or(existing.region),
                };
                stored.active_profile = active_pname.clone();
                stored.profiles.insert(active_pname.clone(), entry);
                let saved = save_config(&stored)?;
                serde_json::json!({
                    "status": "authenticated",
                    "authMethod": "oauth_pkce_browser",
                    "profile": active_pname,
                    "configPath": saved.display().to_string(),
                    "clientId": login.client_id,
                    "redirectUri": login.redirect_uri,
                    "accessTokenMasked": mask_secret(&login.token.access_token),
                    "hasRefreshToken": login.token.refresh_token.as_deref().is_some_and(|s| !s.is_empty()),
                    "expiresIn": login.token.expires_in,
                })
            } else {
                if key.is_none()
                    && !(client_id.is_some()
                        && (client_secret.is_some() || oidc_provider.is_some()))
                {
                    return Err(ClientError::Config(
                        "Provide --browser, --key, or --client-id with --client-secret / --oidc-provider"
                            .to_string(),
                    ));
                }
                let resolved_region = match cli.endpoint_region.as_deref() {
                    Some(r) if !r.trim().is_empty() => {
                        Some(resolve_endpoint_preset(r)?.canonical_region.to_string())
                    }
                    _ => None,
                };
                let entry = ProfileEntry {
                    api_key: key.clone(),
                    grid_token: None,
                    access_token: None,
                    refresh_token: None,
                    oauth_client_id: None,
                    client_id: client_id.clone(),
                    client_secret: client_secret.clone(),
                    oidc_provider: oidc_provider.clone(),
                    base_url: cli.base_url.clone(),
                    grid_url: cli.grid_url.clone(),
                    auth_url: cli.auth_url.clone(),
                    org_id: cli.org_id.clone(),
                    home_region: cli.target_region.clone(),
                    region: resolved_region,
                };
                let method = entry.auth_method_label();
                stored.active_profile = active_pname.clone();
                stored.profiles.insert(active_pname.clone(), entry);
                let saved = save_config(&stored)?;
                serde_json::json!({
                    "status": "authenticated",
                    "authMethod": method,
                    "profile": active_pname,
                    "configPath": saved.display().to_string(),
                    "apiKeyMasked": key.as_deref().map(mask_secret),
                    "clientId": client_id,
                    "clientSecretMasked": client_secret.as_deref().map(mask_secret),
                    "oidcProvider": oidc_provider,
                })
            }
        }
        Commands::Auth { action } => match action {
            AuthAction::Login { .. } => unreachable!(),
            AuthAction::SwitchOrg { org_id } => {
                let cleaned = org_id.trim().to_string();
                if cleaned.is_empty() {
                    return Err(ClientError::Config("org_id must not be empty".to_string()));
                }
                let entry = stored.profiles.entry(active_pname.clone()).or_default();
                let mut token_rotated = false;
                if let Some(rt) = entry
                    .refresh_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                {
                    let auth_url = cli
                        .auth_url
                        .clone()
                        .or_else(|| env_first(&["FWDI_AUTH_URL", "FORWARD_AUTH_URL"]))
                        .or_else(|| entry.auth_url.clone())
                        .unwrap_or_else(|| DEFAULT_AUTH_URL.to_string());
                    let grid_url = cli
                        .grid_url
                        .clone()
                        .or_else(|| env_first(&["FWDI_GRID_URL", "FORWARD_GRID_URL"]))
                        .or_else(|| entry.grid_url.clone());
                    let cid = entry
                        .oauth_client_id
                        .as_deref()
                        .or(entry.client_id.as_deref())
                        .unwrap_or("fwdi-cli");
                    let http = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(30))
                        .user_agent(concat!("fwdi-cli/", env!("CARGO_PKG_VERSION")))
                        .build()?;
                    let rotated = fwdi_client::refresh_oauth_token(
                        &http,
                        &auth_url,
                        &rt,
                        Some(cid),
                        Some(&cleaned),
                        grid_url.as_deref(),
                    )
                    .await?;
                    entry.access_token = Some(rotated.access_token);
                    if let Some(new_rt) = rotated.refresh_token.filter(|s| !s.trim().is_empty()) {
                        entry.refresh_token = Some(new_rt);
                    }
                    token_rotated = true;
                }
                entry.org_id = Some(cleaned.clone());
                let saved = save_config(&stored)?;
                serde_json::json!({
                    "status": "switched",
                    "profile": active_pname,
                    "orgId": cleaned,
                    "tokenRotated": token_rotated,
                    "configPath": saved.display().to_string(),
                })
            }
            AuthAction::Status => {
                let entry = stored.profiles.get(&active_pname);
                serde_json::json!({
                    "profile": active_pname,
                    "authenticated": entry.is_some(),
                    "authMethod": entry.map(ProfileEntry::auth_method_label).unwrap_or("none"),
                    "apiKeyMasked": entry.and_then(|e| e.api_key.as_deref()).map(mask_secret),
                    "accessTokenMasked": entry.and_then(|e| e.access_token.as_deref()).map(mask_secret),
                    "hasRefreshToken": entry.and_then(|e| e.refresh_token.as_deref()).is_some_and(|s| !s.is_empty()),
                    "clientId": entry.and_then(|e| e.client_id.clone().or_else(|| e.oauth_client_id.clone())),
                    "oidcProvider": entry.and_then(|e| e.oidc_provider.clone()),
                    "orgId": entry.and_then(|e| e.org_id.clone()),
                })
            }
            AuthAction::Whoami => {
                let client = build_client(&cli, &stored)?;
                let entry = stored.profiles.get(&active_pname);
                let (entitlements, ent_warn) = match client.get_entitlements_summary().await {
                    Ok(v) => (Some(v), None),
                    Err(e) => (None, Some(redact_secrets(&e.to_string()))),
                };
                let org_id = entitlements
                    .as_ref()
                    .and_then(|e| e.get("organizationId").and_then(serde_json::Value::as_str))
                    .map(ToString::to_string)
                    .or_else(|| client.org_id().map(ToString::to_string));
                let granted_keys = entitlements
                    .as_ref()
                    .and_then(|e| e.get("grantedKeys"))
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([]));
                serde_json::json!({
                    "profile": active_pname,
                    "authMethod": entry.map(ProfileEntry::auth_method_label).unwrap_or("env"),
                    "apiKeyMasked": entry.and_then(|e| e.api_key.as_deref()).map(mask_secret),
                    "accessTokenMasked": entry.and_then(|e| e.access_token.as_deref()).map(mask_secret),
                    "clientId": entry.and_then(|e| e.client_id.clone().or_else(|| e.oauth_client_id.clone())),
                    "orgId": org_id,
                    "grantedKeys": granted_keys,
                    "entitlementLookupWarning": ent_warn,
                    "apiBaseUrl": client.api_base_url(),
                    "gridBaseUrl": client.grid_base_url(),
                    "authUrl": client.auth_url(),
                })
            }
            AuthAction::Logout => {
                let removed = stored.profiles.remove(&active_pname).is_some();
                let _ = save_config(&stored)?;
                serde_json::json!({
                    "status": "logged_out",
                    "profile": active_pname,
                    "removed": removed,
                })
            }
        },
        Commands::ServiceAccounts { action } => {
            let client = build_client(&cli, &stored)?;
            let org_override = cli.org_id.as_deref();
            match action {
                ServiceAccountsAction::List => client.list_service_accounts(org_override).await?,
                ServiceAccountsAction::Get { service_account_id } => {
                    client
                        .get_service_account(service_account_id, org_override)
                        .await?
                }
                ServiceAccountsAction::Create {
                    name,
                    owner_contact,
                    scopes,
                    description,
                    issue_secret,
                    credential_name,
                    expires_in_days,
                    secret_out,
                } => {
                    let req = CreateServiceAccountRequest {
                        name: name.clone(),
                        owner_contact: owner_contact.clone(),
                        scopes: scopes.clone(),
                        description: description.clone(),
                        issue_initial_credential: *issue_secret,
                        credential_name: credential_name.clone(),
                        expires_in_days: *expires_in_days,
                    };
                    let created = client.create_service_account(&req, org_override).await?;
                    let raw_secret = extract_one_time_secret(&created);
                    let (secret_file, delivery) = persist_optional_secret(
                        secret_out.as_deref(),
                        raw_secret.as_deref(),
                        serde_json::json!({ "name": name, "owner_contact": owner_contact }),
                    )?;
                    let mut masked = mask_json_secrets(&created);
                    if raw_secret.is_some()
                        && let Some(obj) = masked.as_object_mut()
                    {
                        obj.insert("secretDelivery".to_string(), serde_json::json!(delivery));
                        if let Some(sf) = secret_file {
                            obj.insert("secretFile".to_string(), serde_json::json!(sf));
                        }
                    }
                    masked
                }
                ServiceAccountsAction::Update {
                    service_account_id,
                    name,
                    description,
                    owner_contact,
                    scopes,
                } => {
                    let req = UpdateServiceAccountRequest {
                        name: name.clone(),
                        description: description.clone(),
                        owner_contact: owner_contact.clone(),
                        scopes: scopes.clone(),
                    };
                    client
                        .update_service_account(service_account_id, &req, org_override)
                        .await?
                }
                ServiceAccountsAction::Disable { service_account_id } => {
                    client
                        .set_service_account_status(service_account_id, false, org_override)
                        .await?
                }
                ServiceAccountsAction::Enable { service_account_id } => {
                    client
                        .set_service_account_status(service_account_id, true, org_override)
                        .await?
                }
                ServiceAccountsAction::Delete { service_account_id } => {
                    client
                        .delete_service_account(service_account_id, org_override)
                        .await?
                }
                ServiceAccountsAction::Credentials { action } => match action {
                    ServiceAccountCredentialsAction::Create {
                        service_account_id,
                        name,
                        expires_in_days,
                        revoke_credential_id,
                        secret_out,
                    } => {
                        let req = CreateServiceAccountCredentialRequest {
                            name: name.clone(),
                            expires_in_days: *expires_in_days,
                            revoke_credential_id: revoke_credential_id.clone(),
                        };
                        let created = client
                            .create_service_account_credential(
                                service_account_id,
                                &req,
                                org_override,
                            )
                            .await?;
                        let raw_secret = extract_one_time_secret(&created);
                        let (secret_file, delivery) = persist_optional_secret(
                            secret_out.as_deref(),
                            raw_secret.as_deref(),
                            serde_json::json!({
                                "serviceAccountId": service_account_id,
                                "name": name,
                            }),
                        )?;
                        let mut masked = mask_json_secrets(&created);
                        if raw_secret.is_some()
                            && let Some(obj) = masked.as_object_mut()
                        {
                            obj.insert("secretDelivery".to_string(), serde_json::json!(delivery));
                            if let Some(sf) = secret_file {
                                obj.insert("secretFile".to_string(), serde_json::json!(sf));
                            }
                        }
                        masked
                    }
                    ServiceAccountCredentialsAction::Revoke {
                        service_account_id,
                        credential_id,
                    } => {
                        client
                            .revoke_service_account_credential(
                                service_account_id,
                                credential_id,
                                org_override,
                            )
                            .await?
                    }
                },
                ServiceAccountsAction::Federation { action } => match action {
                    ServiceAccountFederationAction::List { service_account_id } => {
                        client
                            .list_federation_rules(service_account_id, org_override)
                            .await?
                    }
                    ServiceAccountFederationAction::Add {
                        service_account_id,
                        name,
                        provider,
                        issuer,
                        audience,
                        subject_match_json,
                        pinned_jwks_json,
                    } => {
                        let subject_match = load_json_arg(subject_match_json)?;
                        let pinned_jwks = match pinned_jwks_json {
                            Some(raw) => Some(load_json_arg(raw)?),
                            None => None,
                        };
                        let req = CreateFederationRuleRequest {
                            name: name.clone(),
                            provider: provider.clone(),
                            issuer: issuer.clone(),
                            audience: audience.clone(),
                            subject_match,
                            pinned_jwks_json: pinned_jwks,
                        };
                        client
                            .create_federation_rule(service_account_id, &req, org_override)
                            .await?
                    }
                    ServiceAccountFederationAction::Delete {
                        service_account_id,
                        rule_id,
                    } => {
                        client
                            .delete_federation_rule(service_account_id, rule_id, org_override)
                            .await?
                    }
                },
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
                    serde_json::to_value(res)?
                }
                DeploymentAction::Get { id } => {
                    serde_json::to_value(client.get_deployment(id).await?)?
                }
                DeploymentAction::Create {
                    name,
                    model,
                    tier,
                    gpu_count,
                    external_id,
                    labels,
                    cluster_id,
                    zone,
                    regions,
                    cloud,
                    objective,
                } => {
                    let lmap = parse_labels(labels)?;
                    let mut placement = serde_json::json!({
                        "zone": zone,
                        "cloud": cloud,
                    });
                    if !regions.is_empty() {
                        placement["regions"] = serde_json::json!(regions);
                    }
                    let req = CreateDeploymentRequest {
                        name: name.clone(),
                        model_id: model.clone(),
                        tier: tier.clone(),
                        gpu_count: *gpu_count,
                        external_id: external_id.clone(),
                        labels: lmap,
                        cluster_id: cluster_id.clone(),
                        placement: Some(placement),
                        objective: Some(objective.clone()),
                        ..Default::default()
                    };
                    serde_json::to_value(client.create_deployment(&req, idem_key).await?)?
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
                    serde_json::to_value(
                        client.update_deployment(id, &req, if_match.clone()).await?,
                    )?
                }
                DeploymentAction::Delete { id, if_match } => {
                    client.delete_deployment(id, if_match.clone()).await?
                }
                DeploymentAction::Wait { id, max_polls } => {
                    let (dep, polls) = client
                        .wait_for_deployment(id, &["running", "failed", "deleted"], *max_polls)
                        .await?;
                    serde_json::json!({"deployment": dep, "polls": polls})
                }
                DeploymentAction::Reconcile { id } => {
                    serde_json::to_value(client.reconcile_deployment(id).await?)?
                }
            }
        }
        Commands::Models { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                ModelsAction::List { hosting } => {
                    client.list_models_with_hosting(hosting.as_deref()).await?
                }
            }
        }
        Commands::Inference { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                InferenceAction::Chat {
                    model,
                    prompt,
                    system,
                    temperature,
                    max_tokens,
                    stream,
                } => {
                    let mut messages = Vec::new();
                    if let Some(sys) = system {
                        messages.push(serde_json::json!({"role": "system", "content": sys}));
                    }
                    messages.push(serde_json::json!({"role": "user", "content": prompt}));
                    let mut body = serde_json::json!({
                        "model": model,
                        "messages": messages,
                    });
                    if let Some(temp) = temperature {
                        body["temperature"] = serde_json::json!(temp);
                    }
                    if let Some(max_tok) = max_tokens {
                        body["max_tokens"] = serde_json::json!(max_tok);
                    }
                    if *stream {
                        let mut s = client.chat_completions_stream(&body).await?;
                        let mut stdout = std::io::stdout();
                        while let Some(chunk) = s.next().await {
                            let chunk = chunk?;
                            if let Some(delta) = chunk.content_delta() {
                                let _ = stdout.write_all(delta.as_bytes());
                                let _ = stdout.flush();
                            }
                        }
                        let _ = stdout.write_all(b"\n");
                        let _ = stdout.flush();
                        return Ok(CommandOutcome::Streamed);
                    }
                    client.chat_completions(&body).await?
                }
            }
        }
        Commands::Files { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                FilesAction::List { purpose } => client.list_files(purpose.as_deref()).await?,
                FilesAction::Get { file_id } => client.get_file(file_id).await?,
                FilesAction::Upload { path, purpose } => {
                    let p = PathBuf::from(path);
                    let content = std::fs::read(&p).map_err(|e| {
                        ClientError::Config(format!("Failed reading file {}: {e}", p.display()))
                    })?;
                    let local_sha = sha256_hex(&content);
                    let filename = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| {
                            ClientError::Config(format!("Invalid file name: {}", p.display()))
                        })?
                        .to_string();
                    let mut uploaded = client.upload_file(&filename, content, purpose).await?;
                    if let Some(obj) = uploaded.as_object_mut()
                        && !obj.contains_key("sha256")
                    {
                        obj.insert("localSha256".to_string(), serde_json::json!(local_sha));
                    }
                    uploaded
                }
                FilesAction::Download { file_id, out } => {
                    let bytes = client.download_file(file_id).await?;
                    let out_path = PathBuf::from(out);
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            ClientError::Config(format!("Failed creating output dir: {e}"))
                        })?;
                    }
                    std::fs::write(&out_path, &bytes).map_err(|e| {
                        ClientError::Config(format!("Failed writing {}: {e}", out_path.display()))
                    })?;
                    serde_json::json!({
                        "status": "downloaded",
                        "fileId": file_id,
                        "outPath": out_path.display().to_string(),
                        "bytes": bytes.len(),
                        "sha256": sha256_hex(&bytes),
                    })
                }
                FilesAction::Delete { file_id } => client.delete_file(file_id).await?,
            }
        }
        Commands::Batch { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                BatchAction::List => client.list_batches().await?,
                BatchAction::Get { batch_id } => client.get_batch(batch_id).await?,
                BatchAction::Submit {
                    input_file,
                    endpoint,
                    completion_window,
                    follow,
                    max_polls,
                } => {
                    let req = CreateBatchRequest {
                        input_file_id: input_file.clone(),
                        endpoint: endpoint.clone(),
                        completion_window: completion_window.clone(),
                        metadata: None,
                    };
                    let created = client.create_batch(&req, idem_key).await?;
                    if *follow
                        && let Some(bid) = created.get("id").and_then(serde_json::Value::as_str)
                    {
                        let (final_batch, polls) = client
                            .wait_for_batch(
                                bid,
                                &["completed", "succeeded", "failed", "cancelled", "expired"],
                                *max_polls,
                            )
                            .await?;
                        serde_json::json!({ "batch": final_batch, "polls": polls })
                    } else {
                        created
                    }
                }
                BatchAction::Cancel { batch_id } => client.cancel_batch(batch_id).await?,
                BatchAction::Wait {
                    batch_id,
                    max_polls,
                } => {
                    let (batch, polls) = client
                        .wait_for_batch(
                            batch_id,
                            &["completed", "succeeded", "failed", "cancelled", "expired"],
                            *max_polls,
                        )
                        .await?;
                    serde_json::json!({ "batch": batch, "polls": polls })
                }
            }
        }
        Commands::Agent { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                AgentAction::Catalog => client.get_agent_catalog().await?,
                AgentAction::Estimate {
                    goal,
                    tools,
                    tier_policy,
                    history_length,
                } => {
                    let req = EstimateAgentRunRequest {
                        goal: goal.clone(),
                        tools: tools.clone(),
                        tier_policy: tier_policy.clone(),
                        history_length: *history_length,
                    };
                    client.estimate_agent_run(&req).await?
                }
                AgentAction::Run {
                    goal,
                    agent_id,
                    tools,
                    max_acu,
                    grounding,
                    latency_class,
                    context_json,
                } => {
                    let context = match context_json {
                        Some(raw) => Some(load_json_arg(raw)?),
                        None => None,
                    };
                    let req = DelegateAgentRunRequest {
                        goal: goal.clone(),
                        agent_id: agent_id.clone(),
                        tools: tools.clone(),
                        budget: None,
                        max_acu: *max_acu,
                        grounding: grounding.clone(),
                        latency_class: latency_class.clone(),
                        context,
                    };
                    client.delegate_agent_run(&req, idem_key).await?
                }
                AgentAction::Runs { action } => match action {
                    AgentRunsAction::List { limit } => client.list_agent_runs(Some(*limit)).await?,
                    AgentRunsAction::Get { run_id } => client.get_agent_run(run_id).await?,
                    AgentRunsAction::Receipt { run_id } => client.get_agent_receipt(run_id).await?,
                    AgentRunsAction::Resume {
                        run_id,
                        decision,
                        note,
                    } => {
                        client
                            .resume_agent_run(run_id, decision, note.as_deref())
                            .await?
                    }
                    AgentRunsAction::Cancel { run_id } => client.cancel_agent_run(run_id).await?,
                },
                AgentAction::Status { run_id } => client.get_agent_run(run_id).await?,
                AgentAction::Receipt { run_id } => client.get_agent_receipt(run_id).await?,
                AgentAction::Resume {
                    run_id,
                    decision,
                    note,
                } => {
                    client
                        .resume_agent_run(run_id, decision, note.as_deref())
                        .await?
                }
                AgentAction::Cancel { run_id } => client.cancel_agent_run(run_id).await?,
            }
        }
        Commands::Usage { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                UsageAction::Summary { from_ts, to_ts } => {
                    client
                        .get_usage_summary(from_ts.as_deref(), to_ts.as_deref())
                        .await?
                }
                UsageAction::Alerts => client.get_usage_alerts().await?,
                UsageAction::Quota => client.get_usage_quota().await?,
                UsageAction::Check {
                    estimated_acu,
                    estimated_credits,
                } => {
                    client
                        .check_usage_authorization(*estimated_acu, *estimated_credits)
                        .await?
                }
            }
        }
        Commands::Keys { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                KeysAction::List => mask_json_secrets(&client.list_keys().await?),
                KeysAction::Create {
                    name,
                    purpose,
                    secret_out,
                } => {
                    let req = CreateKeyRequest {
                        name: name.clone(),
                        purpose: purpose.clone(),
                    };
                    let created = client.create_key(&req, idem_key).await?;
                    let raw_secret = extract_one_time_secret(&created);
                    let (secret_file, delivery) = persist_optional_secret(
                        secret_out.as_deref(),
                        raw_secret.as_deref(),
                        serde_json::json!({ "name": name, "purpose": purpose }),
                    )?;
                    let mut out = mask_json_secrets(&created);
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("secretDelivery".to_string(), serde_json::json!(delivery));
                        if let Some(sf) = secret_file {
                            obj.insert("secretFile".to_string(), serde_json::json!(sf));
                        }
                    }
                    out
                }
                KeysAction::Rotate {
                    old_key_id,
                    name,
                    purpose,
                    secret_out,
                } => {
                    let req = CreateKeyRequest {
                        name: name.clone(),
                        purpose: purpose.clone(),
                    };
                    let rotated = client.rotate_key(old_key_id, &req, idem_key).await?;
                    let (secret_file, delivery) = persist_optional_secret(
                        secret_out.as_deref(),
                        Some(&rotated.new_secret),
                        serde_json::json!({
                            "id": rotated.new_key_id,
                            "name": name,
                            "purpose": purpose,
                        }),
                    )?;
                    let mut val = serde_json::to_value(&rotated)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("secretDelivery".to_string(), serde_json::json!(delivery));
                        if let Some(sf) = secret_file {
                            obj.insert("secretFile".to_string(), serde_json::json!(sf));
                        }
                    }
                    val
                }
                KeysAction::Revoke { key_id } => client.revoke_key(key_id).await?,
            }
        }
        Commands::Clusters {
            act_for_org,
            action_request_id,
            action,
        } => {
            let base_client = build_client(&cli, &stored)?;
            let client = if act_for_org.is_some() || action_request_id.is_some() {
                if let Some(owner) = act_for_org
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let caller_org = base_client.org_id().unwrap_or("current-org");
                    eprintln!("Acting for {owner} (your organization: {caller_org})");
                }
                base_client.with_acting_for(act_for_org.as_deref(), action_request_id.as_deref())
            } else {
                base_client
            };
            match action {
                ClustersAction::List => client.list_clusters().await?,
                ClustersAction::Get { cluster_id } => client.get_cluster(cluster_id).await?,
                ClustersAction::Kubeconfig {
                    cluster_id,
                    auth_mode,
                    out,
                } => {
                    let res = client
                        .get_cluster_kubeconfig(cluster_id, Some(auth_mode))
                        .await?;
                    if let Some(out_path) = out {
                        let content = res
                            .get("kubeconfig")
                            .and_then(serde_json::Value::as_str)
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                serde_json::to_string_pretty(&res).unwrap_or_default()
                            });
                        let p = PathBuf::from(out_path);
                        write_private_file(&p, content.as_bytes())?;
                        serde_json::json!({
                            "status": "written",
                            "clusterId": cluster_id,
                            "outPath": p.display().to_string(),
                            "bytes": content.len(),
                        })
                    } else {
                        res
                    }
                }
                ClustersAction::Health { cluster_id } => {
                    client.get_cluster_health(cluster_id).await?
                }
                ClustersAction::Events { cluster_id } => {
                    client.list_cluster_events(cluster_id).await?
                }
                ClustersAction::Sla {
                    cluster_id,
                    environment,
                } => {
                    client
                        .get_cluster_sla(cluster_id, environment.as_deref())
                        .await?
                }
                ClustersAction::AuditLogs {
                    cluster_id,
                    verb,
                    namespace,
                    resource,
                    user,
                    min_status_code,
                    since,
                    until,
                    limit,
                } => {
                    let query = ClusterAuditLogsQuery {
                        verb: verb.clone(),
                        namespace: namespace.clone(),
                        resource: resource.clone(),
                        user: user.clone(),
                        min_status_code: *min_status_code,
                        since: since.clone(),
                        until: until.clone(),
                        limit: Some(*limit),
                    };
                    client.get_cluster_audit_logs(cluster_id, &query).await?
                }
                ClustersAction::Shared { assigned_to_me } => {
                    client.list_shared_clusters(*assigned_to_me).await?
                }
                ClustersAction::ConnectionInfo { cluster_id } => {
                    client
                        .get_cluster_connection_info(cluster_id, act_for_org.as_deref())
                        .await?
                }
                ClustersAction::ActionAuthority => client.get_cluster_action_authority().await?,
                ClustersAction::Requests { action: req_act } => match req_act {
                    ClusterRequestsAction::List { cluster_id, status } => {
                        client
                            .list_cluster_action_requests(cluster_id, status.as_deref())
                            .await?
                    }
                    ClusterRequestsAction::Get {
                        cluster_id,
                        request_id,
                    } => {
                        client
                            .get_cluster_action_request(cluster_id, request_id)
                            .await?
                    }
                    ClusterRequestsAction::Create {
                        cluster_id,
                        disruptive_action,
                        summary,
                        reason,
                        machine_ids,
                        operation_id,
                        window_start,
                        window_end,
                        expires_at,
                    } => {
                        let mut body = serde_json::json!({
                            "action": disruptive_action,
                            "summary": summary,
                            "reason": reason,
                            "machineIds": machine_ids,
                            "operationId": operation_id,
                        });
                        if let Some(obj) = body.as_object_mut() {
                            if let Some(owner) = act_for_org
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                obj.insert("ownerOrgId".to_string(), serde_json::json!(owner));
                            }
                            if let Some(ws) = window_start {
                                obj.insert(
                                    "requestedWindowStart".to_string(),
                                    serde_json::json!(ws),
                                );
                            }
                            if let Some(we) = window_end {
                                obj.insert("requestedWindowEnd".to_string(), serde_json::json!(we));
                            }
                            if let Some(exp) = expires_at {
                                obj.insert("expiresAt".to_string(), serde_json::json!(exp));
                            }
                        }
                        let mut created = client
                            .create_cluster_action_request(cluster_id, &body)
                            .await?;
                        let is_pending = created
                            .get("actionRequest")
                            .and_then(|v| v.get("status"))
                            .and_then(|v| v.as_str())
                            == Some("PENDING");
                        if is_pending && let Some(obj) = created.as_object_mut() {
                            obj.insert(
                                "awaitingOwnerAgreement".to_string(),
                                serde_json::json!(true),
                            );
                        }
                        created
                    }
                    ClusterRequestsAction::Approve {
                        cluster_id,
                        request_id,
                        note,
                    } => {
                        client
                            .decide_cluster_action_request(
                                cluster_id,
                                request_id,
                                "approve",
                                note.as_deref(),
                            )
                            .await?
                    }
                    ClusterRequestsAction::Refuse {
                        cluster_id,
                        request_id,
                        note,
                    } => {
                        client
                            .decide_cluster_action_request(
                                cluster_id,
                                request_id,
                                "refuse",
                                note.as_deref(),
                            )
                            .await?
                    }
                },
                ClustersAction::MaintenanceWindows { action: mw_act } => match mw_act {
                    ClusterMaintenanceWindowsAction::List {
                        cluster_id,
                        include_inactive,
                    } => {
                        client
                            .list_cluster_maintenance_windows(cluster_id, *include_inactive)
                            .await?
                    }
                    ClusterMaintenanceWindowsAction::Create {
                        cluster_id,
                        approved_org_id,
                        allowed_actions,
                        allowed_machine_ids,
                        starts_at,
                        ends_at,
                        reason,
                    } => {
                        let body = serde_json::json!({
                            "approvedOrgId": approved_org_id,
                            "allowedActions": allowed_actions,
                            "allowedMachineIds": allowed_machine_ids,
                            "startsAt": starts_at,
                            "endsAt": ends_at,
                            "reason": reason,
                        });
                        client
                            .create_cluster_maintenance_window(cluster_id, &body)
                            .await?
                    }
                    ClusterMaintenanceWindowsAction::Revoke {
                        cluster_id,
                        window_id,
                    } => {
                        client
                            .revoke_cluster_maintenance_window(cluster_id, window_id)
                            .await?
                    }
                },
                other => {
                    let (val, exit_override) = clusters_cmd::handle_extended_cluster_action(
                        &client,
                        other,
                        idem_key.as_deref(),
                    )
                    .await?;
                    return Ok(CommandOutcome::Value(val, exit_override));
                }
            }
        }
        Commands::Sandbox { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                SandboxAction::List => client.list_sandboxes().await?,
                SandboxAction::Create {
                    name,
                    image,
                    vcpus,
                    memory_gib,
                    disk_gib,
                    gpu_count,
                    gpu_type,
                    zone,
                    regions,
                    cloud,
                    objective,
                    spec,
                } => {
                    let mut placement = serde_json::json!({
                        "zone": zone,
                        "cloud": cloud,
                    });
                    if !regions.is_empty() {
                        placement["regions"] = serde_json::json!(regions);
                    }
                    let payload = if let Some(raw_spec) = spec {
                        let mut p = load_json_arg(raw_spec)?;
                        if let Some(obj) = p.as_object_mut() {
                            obj.entry("placement").or_insert(placement);
                            obj.entry("objective")
                                .or_insert_with(|| serde_json::json!(objective));
                        }
                        p
                    } else {
                        let mut p = serde_json::json!({
                            "name": name.clone().unwrap_or_else(|| "sbx-default".to_string()),
                            "vcpus": vcpus,
                            "memoryGib": memory_gib,
                            "diskGib": disk_gib,
                            "gpuCount": gpu_count,
                            "placement": placement,
                            "objective": objective,
                        });
                        if let Some(img) = image {
                            p["image"] = serde_json::json!(img);
                        }
                        if let Some(gt) = gpu_type {
                            p["gpuType"] = serde_json::json!(gt);
                        }
                        p
                    };
                    client.create_sandbox(&payload, idem_key).await?
                }
                SandboxAction::Get { sandbox_id } => client.get_sandbox(sandbox_id).await?,
                SandboxAction::Exec {
                    sandbox_id,
                    workdir,
                    command,
                } => {
                    let cmd_str = command.join(" ");
                    client
                        .exec_sandbox(sandbox_id, &cmd_str, Some(workdir))
                        .await?
                }
                SandboxAction::Snapshot { sandbox_id, name } => {
                    client.snapshot_sandbox(sandbox_id, name.as_deref()).await?
                }
                SandboxAction::Fork {
                    sandbox_id,
                    count,
                    no_memory,
                    name,
                    prefix,
                } => {
                    let req = ForkSandboxRequest {
                        count: *count,
                        with_memory: !*no_memory,
                        name: name.clone(),
                        prefix: prefix.clone(),
                    };
                    client.fork_sandbox(sandbox_id, &req).await?
                }
                SandboxAction::Delete { sandbox_id } => client.delete_sandbox(sandbox_id).await?,
                SandboxAction::Pause { sandbox_id } => client.pause_sandbox(sandbox_id).await?,
                SandboxAction::Resume { sandbox_id } => client.resume_sandbox(sandbox_id).await?,
                SandboxAction::Checkpoint { sandbox_id } => {
                    client.checkpoint_sandbox(sandbox_id).await?
                }
                SandboxAction::Ssh {
                    sandbox_id,
                    spec,
                    allow_cidrs,
                    ssh_key,
                    ttl,
                    print_command,
                } => {
                    let body = platform_cmds::build_ssh_token_payload(
                        spec.as_deref(),
                        allow_cidrs,
                        ssh_key.as_deref(),
                        *ttl,
                    )?;
                    let resp = client
                        .create_sandbox_ssh_token(sandbox_id, body.as_ref())
                        .await?;
                    platform_cmds::format_ssh_token_response(resp, *print_command)
                }
                SandboxAction::UpgradeOpenshell { sandbox_id, tier } => {
                    client.upgrade_sandbox_openshell(sandbox_id, tier).await?
                }
                SandboxAction::Network { action } => match action {
                    SandboxNetworkAction::List => client.list_sandbox_networks().await?,
                    SandboxNetworkAction::Create { name, rules } => {
                        let cleaned = name.trim();
                        if cleaned.is_empty() {
                            return Err(ClientError::Config(
                                "Sandbox network --name cannot be empty".to_string(),
                            ));
                        }
                        let mut parsed_rules = Vec::with_capacity(rules.len());
                        for r in rules {
                            parsed_rules.push(platform_cmds::parse_sandbox_network_rule(r)?);
                        }
                        let body = serde_json::json!({
                            "name": cleaned,
                            "rules": parsed_rules,
                        });
                        client.create_sandbox_network(&body).await?
                    }
                },
            }
        }
        Commands::Train { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                TrainAction::List => client.list_training_jobs().await?,
                TrainAction::Get { job_id } => client.get_training_job(job_id).await?,
                TrainAction::Submit {
                    spec,
                    zone,
                    regions,
                    cloud,
                    objective,
                    volumes,
                } => {
                    let mut placement = serde_json::json!({
                        "zone": zone,
                        "cloud": cloud,
                    });
                    if !regions.is_empty() {
                        placement["regions"] = serde_json::json!(regions);
                    }
                    let mut payload = load_json_arg(spec)?;
                    if let Some(obj) = payload.as_object_mut() {
                        obj.entry("placement").or_insert(placement);
                        obj.entry("objective")
                            .or_insert_with(|| serde_json::json!(objective));
                        if !volumes.is_empty() {
                            let mounts: Vec<serde_json::Value> = volumes
                                .iter()
                                .map(|raw| platform_cmds::parse_pod_volume_mount(raw))
                                .collect::<Result<_, _>>()?;
                            obj.entry("volumeMounts")
                                .or_insert_with(|| serde_json::json!(mounts));
                        }
                    }
                    client.submit_training_job(&payload, idem_key).await?
                }
                TrainAction::Pause { job_id, reason } => {
                    client.pause_training_job(job_id, reason.as_deref()).await?
                }
                TrainAction::Resume { job_id } => client.resume_training_job(job_id).await?,
                TrainAction::Cancel { job_id } => client.cancel_training_job(job_id).await?,
                TrainAction::Checkpoints { job_id } => {
                    client.list_training_checkpoints(job_id).await?
                }
                TrainAction::Deploy {
                    job_id,
                    step,
                    mode,
                    gpu_type,
                    adapter_name,
                } => {
                    let mut payload = serde_json::json!({
                        "step": step,
                        "mode": mode,
                    });
                    if let Some(gpu) = gpu_type.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    {
                        payload["gpuType"] = serde_json::json!(gpu);
                    }
                    if let Some(name) = adapter_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        payload["adapterName"] = serde_json::json!(name);
                    }
                    client
                        .deploy_training_checkpoint(job_id, &payload, idem_key)
                        .await?
                }
                TrainAction::Datasets => client.list_datasets().await?,
            }
        }
        Commands::Eval { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                EvalAction::List => client.list_evals().await?,
                EvalAction::Get { run_id } => client.get_eval(run_id).await?,
                EvalAction::Run {
                    env_slug,
                    model,
                    seeds,
                    provider,
                    max_tasks,
                    concurrency,
                    baseline,
                    external_api_base_url,
                } => {
                    let normalized_provider = if provider == "hosted" {
                        "forward_hosted"
                    } else {
                        provider.as_str()
                    };
                    let mut payload = serde_json::json!({
                        "environmentSlug": env_slug,
                        "modelId": model,
                        "seeds": seeds,
                        "targetProvider": normalized_provider,
                    });
                    if let Some(mt) = max_tasks {
                        payload["maxTasks"] = serde_json::json!(mt);
                    }
                    if let Some(c) = concurrency {
                        payload["concurrency"] = serde_json::json!(c);
                    }
                    if let Some(b) = baseline {
                        payload["baselineRunId"] = serde_json::json!(b);
                    }
                    if let Some(ext) = external_api_base_url {
                        payload["externalApiBaseUrl"] = serde_json::json!(ext);
                    }
                    client.run_eval(&payload, idem_key).await?
                }
                EvalAction::Score {
                    prompt,
                    candidate,
                    rubric,
                    mode,
                    output_kind,
                    choices,
                    model,
                } => {
                    if output_kind == "choice" && choices.len() < 2 {
                        return Err(ClientError::Config(
                            "--output-kind=choice requires at least two --choice values"
                                .to_string(),
                        ));
                    }
                    let mut payload = serde_json::json!({
                        "model": model,
                        "prompt": prompt,
                        "candidateOutput": candidate,
                        "scorerMode": mode,
                        "outputKind": output_kind,
                    });
                    if let Some(r) = rubric.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        payload["rubric"] = serde_json::json!(r);
                    }
                    if !choices.is_empty() {
                        payload["choices"] = serde_json::json!(choices);
                    }
                    client
                        .score_eval_with_idempotency(&payload, idem_key)
                        .await?
                }
                EvalAction::Leaderboard { env_slug } => {
                    client.get_eval_leaderboard(env_slug.as_deref()).await?
                }
            }
        }
        Commands::Volumes { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                VolumesAction::List => client.list_volumes().await?,
                VolumesAction::Create {
                    name,
                    size_gib,
                    tier_group,
                    tier,
                } => {
                    let mut payload = serde_json::json!({
                        "name": name,
                        "sizeGib": size_gib,
                    });
                    if let Some(group) = tier_group {
                        payload["storageTierGroup"] = serde_json::json!(group);
                    }
                    if let Some(st) = tier {
                        payload["storageTier"] = serde_json::json!(st);
                    } else if tier_group.is_none() {
                        payload["storageTier"] = serde_json::json!("regional_hns_lake");
                    }
                    client.create_volume(&payload).await?
                }
                VolumesAction::Delete { volume_id } => client.delete_volume(volume_id).await?,
            }
        }
        Commands::Compute { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                ComputeAction::Skus => client.list_compute_skus().await?,
                ComputeAction::List => client.list_compute_instances().await?,
                ComputeAction::Availability {
                    sku,
                    zone,
                    regions,
                    cloud,
                    objective,
                    workload_kind,
                    units,
                    gpus,
                    vcpus,
                    no_spot,
                    sovereign_p0b,
                    max_rtt_ms,
                } => {
                    let mut query: Vec<(String, String)> = vec![
                        ("sku_id".to_string(), sku.clone()),
                        ("placement_zone".to_string(), zone.clone()),
                        ("cloud".to_string(), cloud.clone()),
                        ("objective".to_string(), objective.clone()),
                        ("workload_kind".to_string(), workload_kind.clone()),
                        ("units_requested".to_string(), units.to_string()),
                        ("allow_spot".to_string(), (!*no_spot).to_string()),
                        ("sovereign_p0b".to_string(), sovereign_p0b.to_string()),
                    ];
                    if !regions.is_empty() {
                        query.push(("regions".to_string(), regions.join(",")));
                    }
                    if let Some(g) = gpus {
                        query.push(("gpus_per_unit".to_string(), g.to_string()));
                    }
                    if let Some(v) = vcpus {
                        query.push(("vcpus_per_unit".to_string(), v.to_string()));
                    }
                    if let Some(rtt) = max_rtt_ms {
                        query.push(("max_rtt_ms".to_string(), rtt.to_string()));
                    }
                    client.compute_availability(&query).await?
                }
                ComputeAction::Launch {
                    sku,
                    name,
                    gpus,
                    zone,
                    region,
                    cloud,
                    objective,
                    ssh_public_key,
                } => {
                    let mut placement = serde_json::json!({
                        "zone": zone,
                        "cloud": cloud,
                    });
                    if let Some(reg) = region {
                        placement["regions"] = serde_json::json!([reg]);
                    }
                    let mut payload = serde_json::json!({
                        "name": name.clone().unwrap_or_else(|| format!("od-{sku}")),
                        "skuId": sku,
                        "gpuCount": gpus,
                        "placement": placement,
                        "objective": objective,
                    });
                    if let Some(reg) = region {
                        payload["region"] = serde_json::json!(reg);
                    }
                    if let Some(key) = ssh_public_key {
                        payload["sshPublicKey"] = serde_json::json!(key);
                    }
                    client.launch_compute_instance(&payload, idem_key).await?
                }
                ComputeAction::Terminate { allocation_id } => {
                    client.terminate_compute_instance(allocation_id).await?
                }
                ComputeAction::Pods { action } => {
                    platform_cmds::handle_pods(&client, action, idem_key.as_deref()).await?
                }
            }
        }
        Commands::Scheduler { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                SchedulerAction::Quote {
                    sku,
                    workload_kind,
                    units,
                    gpus,
                    vcpus,
                    zone,
                    regions,
                    zone_pin,
                    cloud,
                    objective,
                    runtime_hours,
                    deadline_hours,
                    max_attempts,
                    max_hourly_price_usd,
                    max_rtt_ms,
                    no_spot,
                    sovereign_p0b,
                    no_explain,
                } => {
                    let mut placement = serde_json::json!({
                        "zone": zone,
                        "cloud": cloud,
                    });
                    if !regions.is_empty() {
                        placement["regions"] = serde_json::json!(regions);
                    }
                    if let Some(pin) = zone_pin {
                        placement["zone_pin"] = serde_json::json!(pin);
                    }
                    let mut payload = serde_json::json!({
                        "sku_id": sku,
                        "workload_kind": workload_kind,
                        "units_requested": units,
                        "gpus_per_unit": gpus,
                        "vcpus_per_unit": vcpus,
                        "estimated_runtime_hours": runtime_hours,
                        "max_attempts": max_attempts,
                        "placement": placement,
                        "objective": objective,
                        "allow_spot": !*no_spot,
                        "sovereign_p0b": sovereign_p0b,
                        "explain": !*no_explain,
                    });
                    if let Some(dl) = deadline_hours {
                        payload["completion_deadline_hours"] = serde_json::json!(dl);
                    }
                    if let Some(price) = max_hourly_price_usd {
                        payload["max_hourly_price_usd"] = serde_json::json!(price);
                    }
                    if let Some(rtt) = max_rtt_ms {
                        payload["max_rtt_ms"] = serde_json::json!(rtt);
                    }
                    client.scheduler_quote(&payload).await?
                }
            }
        }
        Commands::Templates { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                TemplatesAction::List => client.list_templates().await?,
                TemplatesAction::DryRun { template_id, spec } => {
                    let body = match spec {
                        Some(raw) => Some(load_json_arg(raw)?),
                        None => None,
                    };
                    client.dry_run_template(template_id, body.as_ref()).await?
                }
            }
        }
        Commands::Apps { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                AppsAction::List => client.list_apps().await?,
                AppsAction::Get { slug } => client.get_app(slug).await?,
                AppsAction::Approvals { slug } => client.list_app_approvals(slug).await?,
                AppsAction::Decide {
                    slug,
                    approval_id,
                    decision,
                    note,
                } => {
                    client
                        .decide_app_approval(slug, approval_id, decision, note.as_deref())
                        .await?
                }
            }
        }
        Commands::Audit { action } => {
            let client = build_client(&cli, &stored)?;
            match action {
                AuditAction::Export { export_format, out } => {
                    let raw = client.export_audit(export_format).await?;
                    if let Some(out_path) = out {
                        let p = PathBuf::from(out_path);
                        write_private_file(&p, raw.as_bytes())?;
                        serde_json::json!({
                            "status": "exported",
                            "format": export_format,
                            "outputPath": p.display().to_string(),
                            "bytes": raw.len(),
                            "sha256": format!("sha256:{}", sha256_hex(raw.as_bytes())),
                        })
                    } else {
                        serde_json::json!({
                            "status": "exported",
                            "format": export_format,
                            "bytes": raw.len(),
                            "content": raw,
                        })
                    }
                }
            }
        }
        Commands::Bench { action } => {
            let (val, exit_override) = bench_cmd::handle_bench_action(
                || build_client(&cli, &stored),
                action,
                idem_key.as_deref(),
            )
            .await?;
            return Ok(CommandOutcome::Value(val, exit_override));
        }
        Commands::Api {
            list,
            area,
            describe,
            host,
            method,
            params,
            query,
            data,
            yes,
            target,
            path_arg,
        } => {
            let client = build_client(&cli, &stored)?;
            bench_cmd::handle_api_command(
                &client,
                *list,
                area.as_deref(),
                describe.as_deref(),
                host,
                method,
                params,
                query,
                data.as_deref(),
                *yes,
                target.as_deref(),
                path_arg.as_deref(),
                idem_key.as_deref(),
            )
            .await?
        }
        Commands::Status { public } => {
            let client = build_client(&cli, &stored)?;
            client.get_status(*public).await?
        }
        Commands::Capabilities { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_capabilities(&client, action).await?
        }
        Commands::Env { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_env(&client, action, idem_key.as_deref()).await?
        }
        Commands::Grants { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_grants(&client, action, idem_key.as_deref()).await?
        }
        Commands::Marketplace { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_marketplace(&client, action, idem_key.as_deref()).await?
        }
        Commands::Mcp { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_mcp(&client, action, idem_key.as_deref()).await?
        }
        Commands::Onboarding { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_onboarding(&client, action).await?
        }
        Commands::Policy { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_policy(&client, action).await?
        }
        Commands::Qualify { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_qualify(&client, action).await?
        }
        Commands::Architect { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_architect(&client, action).await?
        }
        Commands::Studio { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_studio(&client, action).await?
        }
        Commands::Reimaginer { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_reimaginer(&client, action, idem_key.as_deref()).await?
        }
        Commands::Reseller { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_reseller(&client, action, idem_key.as_deref()).await?
        }
        Commands::Secops { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_secops(&client, action).await?
        }
        Commands::Settings { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_settings(&client, action).await?
        }
        Commands::Support { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_support(&client, action, idem_key.as_deref()).await?
        }
        Commands::Traces { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_traces(&client, action, idem_key.as_deref()).await?
        }
        Commands::Tunnel { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_tunnel(&client, action).await?
        }
        Commands::Vault { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_vault(&client, action, idem_key.as_deref()).await?
        }
        Commands::VectorMaps { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_vector_maps(&client, action).await?
        }
        Commands::Webhooks { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_webhooks(&client, action).await?
        }
        Commands::Yield { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_yield(&client, action, idem_key.as_deref()).await?
        }
        Commands::Image { action } => {
            let client = build_client(&cli, &stored)?;
            images_cmd::handle_image_action(&client, action, idem_key.as_deref()).await?
        }
        Commands::Pods { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_pods(&client, action, idem_key.as_deref()).await?
        }
        Commands::Evaluators { action } => {
            let client = build_client(&cli, &stored)?;
            platform_cmds::handle_evaluators(&client, action, idem_key.as_deref()).await?
        }
        Commands::Reservations { action } => {
            let client = build_client(&cli, &stored)?;
            let (val, exit_override) =
                clusters_cmd::handle_reservations_action(&client, action).await?;
            return Ok(CommandOutcome::Value(val, exit_override));
        }
    };

    Ok(CommandOutcome::Value(value, None))
}

fn emit_error_and_exit(err: ClientError, out_fmt: output::OutputFormat) -> ExitCode {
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
    eprintln!("{}", format_value(&err_payload, out_fmt));
    ExitCode::from(exit as u8)
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    let augmented = command_map::augment_cli(Cli::command());
    let matches = match augmented.clone().try_get_matches_from(&raw_args) {
        Ok(m) => m,
        Err(err) => {
            if err.kind() == clap::error::ErrorKind::InvalidSubcommand {
                if let Some(tail) = find_python_local_args(&raw_args)
                    && let Some(code) = exec_python_local_subcommand(&tail)
                {
                    return code;
                }
                if let Some(handoff) = find_python_only_handoff(&raw_args) {
                    eprintln!("{handoff}");
                    return ExitCode::from(CliExitCode::Usage as u8);
                }
            }
            err.exit();
        }
    };

    if let Some(("completions", sub)) = matches.subcommand() {
        let shell_str = sub
            .get_one::<String>("shell")
            .map(String::as_str)
            .unwrap_or("bash");
        let shell = match shell_str {
            "zsh" => clap_complete::Shell::Zsh,
            "fish" => clap_complete::Shell::Fish,
            "powershell" => clap_complete::Shell::PowerShell,
            _ => clap_complete::Shell::Bash,
        };
        let mut gen_cmd = augmented;
        let mut buf: Vec<u8> = Vec::new();
        clap_complete::generate(shell, &mut gen_cmd, "fwdi", &mut buf);
        use std::io::Write as _;
        if let Err(err) = std::io::stdout().write_all(&buf)
            && err.kind() != std::io::ErrorKind::BrokenPipe
        {
            eprintln!("error: failed writing completions: {err}");
            return ExitCode::from(CliExitCode::Error as u8);
        }
        return ExitCode::from(CliExitCode::Ok as u8);
    }

    if let Some((spec, leaf_matches)) = command_map::find_mapped_dispatch(&matches) {
        let out_fmt = matches
            .get_one::<output::OutputFormat>("output")
            .copied()
            .unwrap_or(output::OutputFormat::Json);
        let fields = matches.get_one::<String>("fields").cloned();
        let stored = load_config();
        let overrides = command_map::extract_augmented_overrides(&matches);
        let (cfg, bearer) = match resolve_client_inputs(
            matches.get_one::<String>("profile").map(String::as_str),
            matches.get_one::<String>("base_url").map(String::as_str),
            matches.get_one::<String>("grid_url").map(String::as_str),
            matches.get_one::<String>("auth_url").map(String::as_str),
            matches.get_one::<String>("org_id").map(String::as_str),
            matches
                .get_one::<String>("grant_envelope")
                .map(String::as_str),
            matches
                .get_one::<String>("target_region")
                .map(String::as_str),
            matches
                .get_one::<String>("placement_zone")
                .map(String::as_str),
            matches.get_one::<u64>("request_timeout").copied(),
            matches
                .get_one::<String>("endpoint_region")
                .map(String::as_str),
            matches.get_one::<usize>("max_retries").copied(),
            &overrides,
            &stored,
        ) {
            Ok(res) => res,
            Err(err) => return emit_error_and_exit(err, out_fmt),
        };
        let client = match ForwardClient::new(cfg) {
            Ok(c) => c,
            Err(err) => return emit_error_and_exit(err, out_fmt),
        };
        let idem_key = matches.get_one::<String>("idempotency_key").cloned();
        return match command_map::execute_mapped(
            spec,
            leaf_matches,
            &client,
            &raw_args,
            idem_key,
            bearer.as_deref(),
        )
        .await
        {
            Ok(value) => {
                let projected = project_fields(&value, fields.as_deref());
                println!("{}", format_value(&projected, out_fmt));
                ExitCode::from(CliExitCode::Ok as u8)
            }
            Err(err) => emit_error_and_exit(err, out_fmt),
        };
    }

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(parsed) => parsed,
        Err(err) => err.exit(),
    };
    let out_fmt = cli.output;
    let fields = cli.fields.clone();
    match run(cli).await {
        Ok(CommandOutcome::Value(value, exit_override)) => {
            let awaiting = value
                .get("awaitingOwnerAgreement")
                .and_then(|v| v.as_bool())
                == Some(true);
            let projected = project_fields(&value, fields.as_deref());
            println!("{}", format_value(&projected, out_fmt));
            if let Some(code) = exit_override {
                ExitCode::from(code as u8)
            } else if awaiting {
                ExitCode::from(CliExitCode::AwaitingOwnerAgreement as u8)
            } else {
                ExitCode::from(CliExitCode::Ok as u8)
            }
        }
        Ok(CommandOutcome::Streamed) => ExitCode::from(CliExitCode::Ok as u8),
        Err(err) => emit_error_and_exit(err, out_fmt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::OutputFormat;
    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn cli_parses_all_domain_subcommands_and_output_flags() {
        let cases: &[&[&str]] = &[
            &["fwdi", "version"],
            &["fwdi", "--output", "table", "doctor", "--offline"],
            &["fwdi", "--output", "yaml", "context", "list"],
            &["fwdi", "--format", "json", "context", "current"],
            &["fwdi", "context", "use", "staging"],
            &[
                "fwdi",
                "auth",
                "login",
                "--browser",
                "--no-browser",
                "--timeout",
                "60",
            ],
            &["fwdi", "auth", "status"],
            &["fwdi", "auth", "whoami"],
            &["fwdi", "auth", "logout"],
            &["fwdi", "service-accounts", "list"],
            &["fwdi", "sa", "get", "svc_1"],
            &[
                "fwdi",
                "service-accounts",
                "create",
                "--name",
                "ci",
                "--owner-contact",
                "ops@example.com",
                "--scope",
                "deployments:read",
                "--issue-secret",
            ],
            &["fwdi", "service-accounts", "disable", "svc_1"],
            &["fwdi", "service-accounts", "enable", "svc_1"],
            &["fwdi", "service-accounts", "delete", "svc_1"],
            &["fwdi", "service-accounts", "credentials", "create", "svc_1"],
            &[
                "fwdi",
                "service-accounts",
                "credentials",
                "revoke",
                "svc_1",
                "cred_1",
            ],
            &["fwdi", "service-accounts", "federation", "list", "svc_1"],
            &[
                "fwdi",
                "service-accounts",
                "federation",
                "add",
                "svc_1",
                "--name",
                "gh",
                "--provider",
                "github_actions",
                "--issuer",
                "https://token.actions.githubusercontent.com",
                "--subject-match-json",
                r#"{"repository":"fwdi-ai/fwdi-rs"}"#,
            ],
            &[
                "fwdi",
                "service-accounts",
                "federation",
                "delete",
                "svc_1",
                "rule_1",
            ],
            &["fwdi", "deployments", "list", "--limit", "5"],
            &["fwdi", "deployments", "reconcile", "dep_1"],
            &["fwdi", "models", "list"],
            &[
                "fwdi",
                "inference",
                "chat",
                "--model",
                "open/qwen3.8-flash",
                "--prompt",
                "hi",
                "--stream",
            ],
            &["fwdi", "files", "list", "--purpose", "batch"],
            &["fwdi", "files", "get", "file_1"],
            &[
                "fwdi",
                "files",
                "upload",
                "data.jsonl",
                "--purpose",
                "batch",
            ],
            &[
                "fwdi",
                "files",
                "download",
                "file_1",
                "--out",
                "/tmp/out.jsonl",
            ],
            &["fwdi", "files", "delete", "file_1"],
            &["fwdi", "batch", "list"],
            &[
                "fwdi",
                "batch",
                "submit",
                "--input-file",
                "file_1",
                "--follow",
            ],
            &["fwdi", "batch", "cancel", "batch_1"],
            &["fwdi", "batch", "wait", "batch_1", "--max-polls", "5"],
            &["fwdi", "agent", "catalog"],
            &["fwdi", "agent", "estimate", "--goal", "triage"],
            &[
                "fwdi",
                "agent",
                "run",
                "--goal",
                "triage",
                "--max-acu",
                "2.5",
            ],
            &["fwdi", "agent", "runs", "list", "--limit", "10"],
            &["fwdi", "agent", "runs", "get", "run_1"],
            &["fwdi", "agent", "runs", "receipt", "run_1"],
            &[
                "fwdi",
                "agent",
                "runs",
                "resume",
                "run_1",
                "--decision",
                "approve",
            ],
            &["fwdi", "agent", "runs", "cancel", "run_1"],
            &[
                "fwdi",
                "usage",
                "summary",
                "--from",
                "2026-01-01",
                "--to",
                "2026-01-31",
            ],
            &["fwdi", "usage", "alerts"],
            &["fwdi", "usage", "quota"],
            &["fwdi", "usage", "check", "--estimated-acu", "5.0"],
            &["fwdi", "keys", "list"],
            &[
                "fwdi",
                "keys",
                "create",
                "--name",
                "prod",
                "--purpose",
                "inference",
            ],
            &["fwdi", "keys", "rotate", "key_old", "--name", "prod-v2"],
            &["fwdi", "keys", "revoke", "key_1"],
            &["fwdi", "clusters", "list"],
            &["fwdi", "clusters", "get", "clu_1"],
            &[
                "fwdi",
                "clusters",
                "kubeconfig",
                "clu_1",
                "--auth-mode",
                "workos_oidc",
            ],
            &["fwdi", "clusters", "health", "clu_1"],
            &["fwdi", "clusters", "events", "clu_1"],
            &["fwdi", "clusters", "sla", "clu_1"],
            &["fwdi", "clusters", "shared", "--assigned-to-me"],
            &[
                "fwdi",
                "clusters",
                "connection-info",
                "clu_1",
                "--for",
                "org_owner_1",
            ],
            &["fwdi", "clusters", "action-authority"],
            &[
                "fwdi",
                "clusters",
                "--for",
                "org_owner_1",
                "--action-request-id",
                "careq_1",
                "get",
                "clu_1",
            ],
            &["fwdi", "clusters", "requests", "list", "clu_1"],
            &[
                "fwdi",
                "clusters",
                "requests",
                "create",
                "clu_1",
                "--for",
                "org_owner_1",
                "--action",
                "reboot",
                "--summary",
                "Reboot",
                "--reason",
                "Recover",
            ],
            &[
                "fwdi", "clusters", "requests", "approve", "clu_1", "careq_1",
            ],
            &["fwdi", "clusters", "maintenance-windows", "list", "clu_1"],
            &[
                "fwdi",
                "clusters",
                "audit-logs",
                "clu_1",
                "--verb",
                "create",
                "--limit",
                "20",
            ],
            &["fwdi", "sandbox", "list"],
            &["fwdi", "sandbox", "create", "--name", "dev", "--vcpus", "4"],
            &["fwdi", "sandbox", "get", "sbx_1"],
            &["fwdi", "sandbox", "exec", "sbx_1", "echo", "hello"],
            &["fwdi", "sandbox", "snapshot", "sbx_1", "--name", "snap1"],
            &["fwdi", "sandbox", "fork", "sbx_1", "--count", "2"],
            &["fwdi", "sandbox", "delete", "sbx_1"],
            &["fwdi", "train", "list"],
            &["fwdi", "train", "get", "job_1"],
            &[
                "fwdi",
                "train",
                "submit",
                "--spec",
                r#"{"model":"open/qwen3.8-flash"}"#,
            ],
            &["fwdi", "train", "pause", "job_1", "--reason", "maintenance"],
            &["fwdi", "train", "resume", "job_1"],
            &["fwdi", "train", "cancel", "job_1"],
            &["fwdi", "train", "checkpoints", "job_1"],
            &["fwdi", "train", "datasets"],
            &["fwdi", "eval", "list"],
            &[
                "fwdi",
                "eval",
                "run",
                "--env",
                "math-v1",
                "--model",
                "open/qwen3.8-flash",
            ],
            &[
                "fwdi",
                "eval",
                "score",
                "--prompt",
                "2+2",
                "--candidate",
                "4",
                "--rubric",
                "exact",
            ],
            &["fwdi", "eval", "leaderboard", "--env", "math-v1"],
            &["fwdi", "volumes", "list"],
            &[
                "fwdi",
                "volumes",
                "create",
                "--name",
                "vol1",
                "--size-gib",
                "100",
            ],
            &[
                "fwdi",
                "volumes",
                "create",
                "--name",
                "vol2",
                "--size-gib",
                "200",
                "--tier-group",
                "extreme",
            ],
            &[
                "fwdi",
                "volumes",
                "create",
                "--name",
                "vol3",
                "--size-gib",
                "200",
                "--tier",
                "shared_fast_posix",
            ],
            &[
                "fwdi",
                "volumes",
                "create",
                "--name",
                "vol4",
                "--size-gib",
                "200",
                "--tier",
                "block_rwo",
            ],
            &[
                "fwdi",
                "volumes",
                "create",
                "--name",
                "vol5",
                "--size-gib",
                "200",
                "--tier",
                "regional_object_rwx",
            ],
            &["fwdi", "volumes", "delete", "vol_1"],
            &["fwdi", "compute", "skus"],
            &["fwdi", "compute", "list"],
            &[
                "fwdi", "compute", "launch", "--sku", "h200-8x", "--gpus", "8",
            ],
            &["fwdi", "compute", "terminate", "alloc_1"],
            &["fwdi", "templates", "list"],
            &["fwdi", "templates", "dry-run", "org/triage"],
            &["fwdi", "apps", "list"],
            &["fwdi", "apps", "get", "support-bot"],
            &["fwdi", "apps", "approvals", "support-bot"],
            &[
                "fwdi",
                "apps",
                "decide",
                "support-bot",
                "apr_1",
                "--decision",
                "approve",
            ],
            &["fwdi", "audit", "export", "--export-format", "csv"],
            &["fwdi", "yield", "windows", "list", "clu_p0a_1"],
            &[
                "fwdi",
                "yield",
                "windows",
                "create",
                "clu_p0a_1",
                "--spec",
                r#"{"startAt":"2026-12-31T22:00:00Z","endAt":"2027-01-01T06:00:00Z","gpuCount":8}"#,
            ],
            &["fwdi", "yield", "windows", "cancel", "clu_p0a_1", "win_01"],
            &["fwdi", "yield", "kill-switch", "clu_p0a_1"],
            &[
                "fwdi",
                "yield",
                "kill-switch",
                "clu_p0a_1",
                "--reason",
                "urgent owner workload",
            ],
            &[
                "fwdi",
                "yield",
                "kill-switch",
                "clu_p0a_1",
                "--spec",
                r#"{"reason":"maintenance"}"#,
            ],
            &[
                "fwdi",
                "image",
                "build",
                ".",
                "-f",
                "Dockerfile",
                "-t",
                "docling:v1",
                "--config",
                "fwdi.image.toml",
                "--profile-boot",
                "--prewarm",
                "gcp-l4-1g",
                "--compression",
                "fast_boot",
                "--build-arg",
                "CUDA=12.8",
                "--secret",
                "id=pypi,src=/tmp/pypi.tok",
                "--no-follow",
            ],
            &["fwdi", "images", "build", ".", "--no-profile-boot"],
            &[
                "fwdi",
                "image",
                "convert",
                "ghcr.io/example/app:v1",
                "--image-pull-secret",
                "regcred",
                "--profile-boot",
                "--compression",
                "balanced",
            ],
            &["fwdi", "image", "inspect", "img_01j123"],
            &["fwdi", "image", "bases"],
            &["fwdi", "image", "list"],
            &[
                "fwdi",
                "image",
                "replicate",
                "img_01j123",
                "--regions",
                "us-central1,europe-west4",
            ],
            &["fwdi", "image", "delete", "img_01j123"],
            &[
                "fwdi",
                "pods",
                "create",
                "--image",
                "fwdi://img_01j123",
                "--fast-image-policy",
                "require",
            ],
        ];

        for argv in cases {
            Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed parsing {:?}: {e}", argv));
        }
    }

    #[test]
    fn output_formatting_supports_json_table_and_yaml() {
        let sample = serde_json::json!({
            "deployments": [
                {"id": "dep_1", "name": "alpha", "status": "running"},
                {"id": "dep_2", "name": "beta", "status": "pending"}
            ]
        });

        let json_out = format_value(&sample, OutputFormat::Json);
        assert!(json_out.contains("\"dep_1\""));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json_out).unwrap(),
            sample
        );

        let table_out = format_value(&sample, OutputFormat::Table);
        assert!(table_out.contains("ID"));
        assert!(table_out.contains("NAME"));
        assert!(table_out.contains("STATUS"));
        assert!(table_out.contains("dep_1"));
        assert!(table_out.contains("beta"));

        let yaml_out = format_value(&sample, OutputFormat::Yaml);
        assert!(yaml_out.contains("deployments:"));
        assert!(yaml_out.contains("- id: dep_1"));
        assert!(yaml_out.contains("  status: pending"));

        let kv_sample = serde_json::json!({
            "status": "ok",
            "note": "true",
            "empty": "",
            "count": 3
        });
        let kv_table = format_value(&kv_sample, OutputFormat::Table);
        assert!(kv_table.contains("KEY"));
        assert!(kv_table.contains("VALUE"));
        assert!(kv_table.contains("status"));

        let kv_yaml = format_value(&kv_sample, OutputFormat::Yaml);
        assert!(kv_yaml.contains("note: \"true\""));
        assert!(kv_yaml.contains("empty: \"\""));
        assert!(kv_yaml.contains("count: 3"));
    }

    #[test]
    fn context_and_config_storage_round_trip_with_0600_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "fwdi-cli-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg_file = dir.join("config.json");
        let mut cfg = StoredConfig {
            active_profile: "default".to_string(),
            profiles: Default::default(),
        };
        cfg.profiles.insert(
            "default".to_string(),
            ProfileEntry {
                api_key: Some("fwk_live_secret_1234567890".to_string()),
                org_id: Some("org_1".to_string()),
                ..Default::default()
            },
        );
        cfg.profiles.insert(
            "staging".to_string(),
            ProfileEntry {
                access_token: Some("jwt_access_1234567890".to_string()),
                refresh_token: Some("rt_refresh_1234567890".to_string()),
                base_url: Some("https://api.test.fwdi.ai".to_string()),
                ..Default::default()
            },
        );

        config::save_config_to(&cfg_file, &cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded = config::load_config_from(&cfg_file);
        assert_eq!(reloaded.active_profile, "default");
        assert_eq!(reloaded.profiles["default"].auth_method_label(), "api_key");
        assert_eq!(
            reloaded.profiles["staging"].auth_method_label(),
            "oauth_pkce_browser"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn doctor_offline_and_live_probes_work() {
        let dir = std::env::temp_dir().join(format!(
            "fwdi-cli-doctor-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg_file = dir.join("config.json");
        std::fs::create_dir_all(&dir).unwrap();

        // Test offline mode directly via run() with isolated FWDI_CONFIG_PATH not colliding:
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first = raw.lines().next().unwrap_or("");
                let body = if first.contains("/.well-known/openid-configuration") {
                    r#"{"issuer":"https://auth.fwdi.ai"}"#
                } else {
                    r#"{"status":"ok"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        let url = format!("http://{addr}");
        let cli_offline = Cli::try_parse_from([
            "fwdi",
            "--base-url",
            &url,
            "--grid-url",
            &url,
            "--auth-url",
            &url,
            "doctor",
            "--offline",
        ])
        .unwrap();
        let out_offline = match run(cli_offline).await.unwrap() {
            CommandOutcome::Value(v, _) => v,
            CommandOutcome::Streamed => panic!("expected value"),
        };
        assert_eq!(out_offline["status"], "ok");
        assert_eq!(out_offline["offline"], true);
        assert!(out_offline["probes"].is_null());

        let cli_live = Cli::try_parse_from([
            "fwdi",
            "--base-url",
            &url,
            "--grid-url",
            &url,
            "--auth-url",
            &url,
            "doctor",
        ])
        .unwrap();
        let out_live = match run(cli_live).await.unwrap() {
            CommandOutcome::Value(v, _) => v,
            CommandOutcome::Streamed => panic!("expected value"),
        };
        assert_eq!(out_live["status"], "ok");
        assert_eq!(out_live["offline"], false);
        let probes = out_live["probes"].as_array().unwrap();
        assert_eq!(probes.len(), 3);
        assert!(probes.iter().all(|p| p["reachable"] == true));
        assert!(
            probes[0]["url"]
                .as_str()
                .unwrap()
                .ends_with("/.well-known/openid-configuration")
        );
        let _ = std::fs::remove_file(&cfg_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oauth_callback_listener_handles_favicon_and_parses_code_and_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let redirect_uri = fwdi_client::build_localhost_redirect_uri(port);
        assert!(redirect_uri.starts_with("http://localhost:"));
        assert!(!redirect_uri.contains("127.0.0.1"));
        assert!(redirect_uri.ends_with("/callback"));

        let waiter = tokio::spawn(async move {
            browser_auth::await_oauth_callback(&listener, std::time::Duration::from_secs(5)).await
        });

        let http = reqwest::Client::new();
        // Browser often requests /favicon.ico first — ensure listener ignores it cleanly.
        let fav = http
            .get(format!("http://127.0.0.1:{port}/favicon.ico"))
            .send()
            .await
            .unwrap();
        assert_eq!(fav.status().as_u16(), 404);

        let cb = http
            .get(format!(
                "http://127.0.0.1:{port}/callback?code=auth_code_123&state=csrf_state_xyz"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(cb.status().as_u16(), 200);

        let params = waiter.await.unwrap().unwrap();
        assert_eq!(params.code, "auth_code_123");
        assert_eq!(params.state, "csrf_state_xyz");
        assert!(params.error.is_none());
    }

    #[test]
    fn fcli32a_parity_formats_fields_aliases_legacy_config_and_python_handoff() {
        // Output formats jsonl + text + --fields projection
        let sample = serde_json::json!({
            "deployments": [
                {"id": "dep_1", "name": "alpha", "status": "running"},
                {"id": "dep_2", "name": "beta", "status": "cold"}
            ]
        });
        let projected = project_fields(&sample, Some("id,status"));
        assert_eq!(
            projected["deployments"][0],
            serde_json::json!({"id": "dep_1", "status": "running"})
        );
        let jsonl = format_value(&projected, OutputFormat::Jsonl);
        assert_eq!(jsonl.lines().count(), 2);
        let text = format_value(
            &serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}),
            OutputFormat::Text,
        );
        assert!(text.contains("status: ok"));

        // Parity subcommand aliases: `inference test`, `agent status|receipt|resume|cancel`
        for argv in [
            vec![
                "fwdi",
                "--output",
                "jsonl",
                "--fields",
                "id",
                "inference",
                "test",
                "--model",
                "grid-auto",
                "--prompt",
                "hi",
            ],
            vec!["fwdi", "--output", "text", "agent", "status", "run_1"],
            vec!["fwdi", "agent", "receipt", "run_1"],
            vec!["fwdi", "agent", "resume", "run_1", "--decision", "approve"],
            vec!["fwdi", "agent", "cancel", "run_1"],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "failed parsing {argv:?}"
            );
        }

        // Python-only command handoff prints actionable `uvx fwdi ...` guidance for the local emulator
        let handoff = find_python_only_handoff(&[
            "fwdi".to_string(),
            "--output".to_string(),
            "json".to_string(),
            "local".to_string(),
            "start".to_string(),
        ])
        .expect("expected handoff for local");
        assert!(handoff.contains("python3 -m fwdi.local_cli local start"));
        assert!(
            find_python_only_handoff(&[
                "fwdi".to_string(),
                "models".to_string(),
                "list".to_string()
            ])
            .is_none()
        );

        // Legacy ~/.forward/config.json field alias (`grid_base_url`) deserializes cleanly
        let legacy: StoredConfig = serde_json::from_str(
            r#"{"active_profile":"dev","profiles":{"dev":{"base_url":"https://api.test.fwdi.ai","grid_base_url":"https://bff.test.fwdi.ai","org_id":"org_1","api_key":"fwk_test_123456"}}}"#,
        )
        .unwrap();
        assert_eq!(
            legacy.profiles["dev"].grid_url.as_deref(),
            Some("https://bff.test.fwdi.ai")
        );
    }

    #[test]
    fn pods_and_sandbox_parity_cli_parsing_payload_serialization_and_cidr_fail_closed() {
        let cases: &[&[&str]] = &[
            &[
                "fwdi",
                "pods",
                "availability",
                "--kind",
                "gpu",
                "--capacity",
                "spot",
                "--cloud",
                "gcp",
                "--residency",
                "eu_gdpr",
                "--sku",
                "l4",
                "--available-only",
            ],
            &[
                "fwdi",
                "compute",
                "pods",
                "availability",
                "--kind",
                "cpu",
                "--capacity",
                "all",
                "--cloud",
                "any",
                "--residency",
                "global",
            ],
            &[
                "fwdi",
                "pods",
                "create",
                "--image",
                "pytorch/pytorch:2.4",
                "--name",
                "train-pod",
                "--image-pull-secret",
                "regcred",
                "--kind",
                "gpu",
                "--sku",
                "l4",
                "--gpu-count",
                "1",
                "--vcpus",
                "4",
                "--memory-gib",
                "16G",
                "--arch",
                "amd64",
                "--ephemeral-disk-gib",
                "80",
                "--capacity",
                "spot",
                "--interruption-policy",
                "checkpoint_and_requeue",
                "--max-price",
                "0.85",
                "--price-quote-token",
                "qt_signed_123",
                "--allow-fallback-to-on-demand",
                "--cloud",
                "gcp",
                "--residency",
                "us_only",
                "--region",
                "us-central1",
                "--command",
                "python3",
                "--arg",
                "train.py",
                "--env",
                "EPOCHS=10",
                "--secret-ref",
                "HF_TOKEN=hf-secret:token",
                "--port",
                "8000:http:org",
                "--port",
                "5432:tcp:203.0.113.7/32",
                "--volume",
                "vol_1:/data:ro",
                "--ssh",
                "--ssh-key",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@example.com",
                "--ssh-allow-cidr",
                "203.0.113.7/32",
            ],
            &[
                "fwdi",
                "compute",
                "pods",
                "list",
                "--status",
                "running",
                "--kind",
                "gpu",
                "--capacity",
                "spot",
                "--cloud",
                "aws",
                "--region",
                "us-east-2",
                "--limit",
                "25",
            ],
            &[
                "fwdi",
                "pods",
                "exec",
                "pod_1",
                "--workdir",
                "/app",
                "--timeout",
                "90",
                "--",
                "python3",
                "-c",
                "print(1)",
            ],
            &[
                "fwdi",
                "pods",
                "exec",
                "pod_1",
                "--spec",
                r#"{"command":["nvidia-smi"]}"#,
            ],
            &[
                "fwdi",
                "pods",
                "logs",
                "pod_1",
                "--tail-lines",
                "200",
                "--since-seconds",
                "600",
                "--timestamps",
            ],
            &[
                "fwdi",
                "pods",
                "ssh",
                "pod_1",
                "--allow-cidr",
                "203.0.113.7/32",
                "--ttl",
                "300",
                "--print-command",
            ],
            &["fwdi", "pods", "ssh-token", "pod_1"],
            &["fwdi", "pods", "tunnels", "list", "pod_1"],
            &[
                "fwdi",
                "pods",
                "tunnels",
                "create",
                "pod_1",
                "--port",
                "8000",
                "--protocol",
                "http",
                "--auth",
                "public",
            ],
            &[
                "fwdi",
                "pods",
                "tunnels",
                "create",
                "pod_1",
                "--port",
                "5432",
                "--protocol",
                "tcp",
                "--allow-cidr",
                "203.0.113.7/32",
            ],
            &["fwdi", "sandbox", "pause", "sbx_1"],
            &["fwdi", "sandbox", "resume", "sbx_1"],
            &["fwdi", "sandbox", "checkpoint", "sbx_1"],
            &[
                "fwdi",
                "sandbox",
                "ssh",
                "sbx_1",
                "--allow-cidr",
                "203.0.113.7/32",
                "--ttl",
                "300",
                "--print-command",
            ],
            &["fwdi", "sandbox", "ssh-token", "sbx_1"],
            &[
                "fwdi",
                "sandbox",
                "upgrade-openshell",
                "sbx_1",
                "--tier",
                "dedicated_openshell_n4a",
            ],
            &["fwdi", "sandbox", "network", "list"],
            &[
                "fwdi",
                "sandbox",
                "network",
                "create",
                "--name",
                "agent-mesh",
                "--rule",
                "web:db:5432:tcp",
                "--rule",
                "api->cache:6379/tcp",
            ],
        ];
        for argv in cases {
            Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
        }

        // Verify payload defaults: native OCI ENTRYPOINT/CMD preserved & interruptionPolicy defaults to terminate.
        let default_payload =
            platform_cmds::build_create_compute_pod_payload(&platform_cmds::CreatePodArgs {
                image: Some("pytorch/pytorch:2.4".to_string()),
                kind: Some("cpu".to_string()),
                sku: Some("cpu_arm64".to_string()),
                vcpus: Some(4),
                memory_gib: Some(16),
                arch: Some("arm64".to_string()),
                ephemeral_disk_gib: Some(50),
                residency: Some("eu_gdpr".to_string()),
                env: vec!["LOG_LEVEL=info".to_string()],
                secret_refs: vec!["API_SECRET=my-sec".to_string()],
                ports: vec![
                    "8000:http:public".to_string(),
                    "5432:tcp:2001:db8::1/128".to_string(),
                ],
                volumes: vec!["vol_1:/workspace/data:ro".to_string()],
                ssh: true,
                ssh_allow_cidrs: vec!["203.0.113.7/32".to_string()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(default_payload["interruptionPolicy"], "terminate");
        assert_eq!(default_payload["computeKind"], "cpu");
        assert_eq!(default_payload["gpuCount"], 0);
        assert_eq!(default_payload["placementZone"], "eu");
        assert_eq!(default_payload["residency"], "eu_gdpr");
        assert!(default_payload.get("command").is_none());
        assert_eq!(default_payload["ports"][0]["requireAuth"], false);
        assert_eq!(
            default_payload["ports"][1]["allowedCidrs"],
            serde_json::json!(["2001:db8::1/128"])
        );
        assert_eq!(default_payload["volumeMounts"][0]["readOnly"], true);

        // Fail-closed: --ssh without --ssh-allow-cidr refused.
        assert!(
            platform_cmds::build_create_compute_pod_payload(&platform_cmds::CreatePodArgs {
                image: Some("alpine:3.20".to_string()),
                ssh: true,
                ..Default::default()
            })
            .is_err()
        );

        // Fail-closed: raw TCP port without CIDR refused.
        assert!(platform_cmds::parse_pod_port_spec("5432:tcp").is_err());
        assert!(platform_cmds::parse_pod_port_spec("5432:tcp:203.0.113.7").is_err());

        // Allowed when --spec explicitly provides sshAllowedCidrs.
        let spec_payload =
            platform_cmds::build_create_compute_pod_payload(&platform_cmds::CreatePodArgs {
                spec: Some(
                    r#"{"name":"from-spec","image":"alpine:3.20","sshEnabled":true,"sshAllowedCidrs":["203.0.113.7/32"]}"#
                        .to_string(),
                ),
                ssh: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            spec_payload["sshAllowedCidrs"],
            serde_json::json!(["203.0.113.7/32"])
        );

        // Sandbox network rule parser supports colon, arrow, and JSON forms.
        let r1 = platform_cmds::parse_sandbox_network_rule("web:db:5432:tcp").unwrap();
        assert_eq!(
            r1,
            serde_json::json!({"sourceTag":"web","targetTag":"db","port":5432,"protocol":"tcp"})
        );
        let r2 = platform_cmds::parse_sandbox_network_rule("api->dns:53/udp").unwrap();
        assert_eq!(
            r2,
            serde_json::json!({"sourceTag":"api","targetTag":"dns","port":53,"protocol":"udp"})
        );
        assert!(platform_cmds::parse_sandbox_network_rule("bad-rule").is_err());
    }

    #[test]
    fn two_axis_regional_home_endpoint_and_target_region_override() {
        let mut stored = StoredConfig::default();
        stored.profiles.insert(
            "eu-prod".to_string(),
            ProfileEntry {
                api_key: Some("axk_eu_home".to_string()),
                home_region: Some("europe-west4".to_string()),
                ..Default::default()
            },
        );
        stored.active_profile = "eu-prod".to_string();

        // 1. EU-home profile defaults directly to eu.api.fwdi.ai / eu.bff.fwdi.ai (zero US ingress!).
        let (eu_cfg, _) = resolve_client_inputs(
            Some("eu-prod"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &command_map::AugmentedOverrides::default(),
            &stored,
        )
        .expect("resolve eu-prod");
        assert_eq!(eu_cfg.api_base_url, "https://eu.api.fwdi.ai");
        assert_eq!(eu_cfg.grid_base_url, "https://eu.bff.fwdi.ai");
        assert_eq!(eu_cfg.target_region, None);
        assert_eq!(eu_cfg.client_surface, ClientSurface::Cli);

        // 2. Explicit --target-region us-central1 routes to us.api.fwdi.ai / us.bff.fwdi.ai + X-Fwdi-Target-Region!
        let (us_override_cfg, _) = resolve_client_inputs(
            Some("eu-prod"),
            None,
            None,
            None,
            None,
            None,
            Some("us-central1"),
            None,
            None,
            None,
            None,
            &command_map::AugmentedOverrides::default(),
            &stored,
        )
        .expect("resolve us override");
        assert_eq!(us_override_cfg.api_base_url, "https://us.api.fwdi.ai");
        assert_eq!(us_override_cfg.grid_base_url, "https://us.bff.fwdi.ai");
        assert_eq!(
            us_override_cfg.target_region.as_deref(),
            Some("us-central1")
        );

        // 3. Explicit --placement-zone global keeps EU home ingress while forwarding X-Fwdi-Target-Region: global!
        let (global_cfg, _) = resolve_client_inputs(
            Some("eu-prod"),
            None,
            None,
            None,
            None,
            None,
            None,
            Some("global"),
            None,
            None,
            None,
            &command_map::AugmentedOverrides::default(),
            &stored,
        )
        .expect("resolve global placement zone");
        assert_eq!(global_cfg.api_base_url, "https://eu.api.fwdi.ai");
        assert_eq!(global_cfg.target_region.as_deref(), Some("global"));

        // 4. Global CLI flags parse cleanly alongside subcommands that also have local --region.
        let parsed = Cli::try_parse_from([
            "fwdi",
            "--target-region",
            "us-central1",
            "pods",
            "create",
            "--image",
            "alpine:3.20",
            "--region",
            "us-central1",
        ])
        .expect("parse --target-region with subcommand --region");
        assert_eq!(parsed.target_region.as_deref(), Some("us-central1"));
    }

    #[test]
    fn load_json_arg_supports_inline_plain_path_and_at_file_prefix() {
        let inline = load_json_arg(r#"{"gpuCount":8}"#).expect("inline json");
        assert_eq!(inline["gpuCount"], 8);

        let path = std::env::temp_dir().join(format!(
            "fwdi_load_json_arg_test_{}.json",
            std::process::id()
        ));
        std::fs::write(&path, r#"{"skuId":"b200","gpuCount":16}"#).unwrap();

        let from_plain = load_json_arg(path.to_str().unwrap()).expect("plain path");
        assert_eq!(from_plain["skuId"], "b200");

        let at_ref = format!("@{}", path.display());
        let from_at = load_json_arg(&at_ref).expect("@file path");
        assert_eq!(from_at["gpuCount"], 16);

        let _ = std::fs::remove_file(&path);

        assert!(load_json_arg("").is_err());
        assert!(load_json_arg("@").is_err());
        assert!(load_json_arg("@   ").is_err());
        assert!(load_json_arg("{not-valid").is_err());
    }

    #[test]
    fn yield_windows_and_kill_switch_appear_in_exported_cli_schema() {
        let doc = schema::export_cli_schema();
        let yield_cmd = doc["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "yield")
            .expect("yield command in schema");
        let yield_subs = yield_cmd["subcommands"].as_array().unwrap();

        let windows_cmd = yield_subs
            .iter()
            .find(|c| c["name"] == "windows")
            .expect("yield windows subcommand in schema");
        let win_names: Vec<&str> = windows_cmd["subcommands"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["name"].as_str())
            .collect();
        assert!(win_names.contains(&"list"));
        assert!(win_names.contains(&"create"));
        assert!(win_names.contains(&"cancel"));

        let ks_cmd = yield_subs
            .iter()
            .find(|c| c["name"] == "kill-switch")
            .expect("yield kill-switch subcommand in schema");
        let ks_longs: Vec<&str> = ks_cmd["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["long"].as_str())
            .collect();
        assert!(ks_longs.contains(&"reason"));
        assert!(ks_longs.contains(&"spec"));
    }
}
