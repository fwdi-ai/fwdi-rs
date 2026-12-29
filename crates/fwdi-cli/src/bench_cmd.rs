use crate::commands::BenchAction;
use crate::config::load_json_arg;
use crate::fwdi_bench::{
    BenchProfile, BenchReport, BenchRunOptions, GpuMetricInput, OrnnVerdict, collect_host_info,
    compute_composite_score, immutable_baselines, lookup_baseline, render_csv,
    render_self_contained_html, render_terminal_scorecard, run_local_benchmark_with_checkpoint,
    verify_attestation_digest_offline, write_file_atomic,
};
use fwdi_client::{CliExitCode, ClientError, ForwardClient};
use reqwest::Method;
use std::path::PathBuf;

fn exit_from_verdict(verdict: OrnnVerdict) -> CliExitCode {
    match verdict {
        OrnnVerdict::Pass => CliExitCode::Ok,
        OrnnVerdict::Fail => CliExitCode::Error,
        OrnnVerdict::Incomplete => CliExitCode::Incomplete,
    }
}

pub async fn handle_bench_action(
    client_builder: impl Fn() -> Result<ForwardClient, ClientError>,
    action: &BenchAction,
    idem_key: Option<&str>,
) -> Result<(serde_json::Value, Option<CliExitCode>), ClientError> {
    match action {
        BenchAction::Info => {
            let info = collect_host_info();
            Ok((serde_json::to_value(info)?, Some(CliExitCode::Ok)))
        }
        BenchAction::Baselines { local } => {
            if *local {
                let list: Vec<serde_json::Value> = immutable_baselines()
                    .into_iter()
                    .map(|b| {
                        let sha = b.baseline_sha256();
                        let mut v = serde_json::to_value(b).unwrap_or_default();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("baseline_sha256".to_string(), serde_json::json!(sha));
                        }
                        v
                    })
                    .collect();
                Ok((
                    serde_json::json!({
                        "source": "embedded_local",
                        "count": list.len(),
                        "baselines": list,
                    }),
                    Some(CliExitCode::Ok),
                ))
            } else {
                let client = client_builder()?;
                Ok((client.list_benchmark_baselines().await?, None))
            }
        }
        BenchAction::Run {
            profile,
            baseline_id,
            sku,
            captures,
            cooldown_seconds,
            nccl_only,
            nic_loopback,
            storage_dir,
            local_nvme,
            dry_run,
            out,
            html,
            csv,
            upload,
            cluster_id,
        } => {
            let prof = match profile.as_str() {
                "deep" => BenchProfile::Deep,
                _ => BenchProfile::Standard,
            };
            let out_path_buf = out.as_deref().map(PathBuf::from);
            let report = run_local_benchmark_with_checkpoint(
                &BenchRunOptions {
                    profile: prof,
                    baseline_id: baseline_id.clone(),
                    sku: sku.clone(),
                    captures: *captures,
                    cooldown_seconds: *cooldown_seconds,
                    nccl_only: *nccl_only,
                    nic_loopback: *nic_loopback,
                    storage_dir: storage_dir.clone(),
                    local_nvme: local_nvme.clone(),
                    dry_run: *dry_run,
                },
                out_path_buf.as_deref(),
            )
            .map_err(|e| ClientError::Config(e.to_string()))?;

            let mut val = serde_json::to_value(&report)?;
            if let Some(out_path) = out {
                let p = PathBuf::from(out_path);
                let serialized = format!("{}\n", serde_json::to_string_pretty(&report)?);
                write_file_atomic(&p, serialized.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "reportOutPath".to_string(),
                        serde_json::json!(p.display().to_string()),
                    );
                }
            }
            if let Some(html_path) = html {
                let p = PathBuf::from(html_path);
                let rendered = render_self_contained_html(&report);
                write_file_atomic(&p, rendered.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "htmlOutPath".to_string(),
                        serde_json::json!(p.display().to_string()),
                    );
                }
            }
            if let Some(csv_path) = csv {
                let p = PathBuf::from(csv_path);
                let rendered = render_csv(&report);
                write_file_atomic(&p, rendered.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "csvOutPath".to_string(),
                        serde_json::json!(p.display().to_string()),
                    );
                }
            }
            if *upload {
                let client = client_builder()?;
                let upload_payload = serde_json::json!({
                    "schemaVersion": "forward.bench.v1",
                    "baselineId": report.baseline_id,
                    "clusterId": cluster_id,
                    "profile": profile,
                    "verdict": report.verdict,
                    "perGpu": report.per_gpu,
                    "series": {
                        "nccl": report.nccl_series,
                        "storage": report.storage_series,
                    },
                    "artifactManifest": report.artifact_manifest,
                });
                let uploaded = client
                    .create_benchmark_run(&upload_payload, idem_key)
                    .await?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("uploadedRun".to_string(), uploaded);
                }
            }
            let exit = exit_from_verdict(report.verdict);
            Ok((val, Some(exit)))
        }
        BenchAction::Score {
            input,
            baseline_id,
            sku,
        } => {
            let raw = load_json_arg(input)?;
            let per_gpu_val = raw
                .get("per_gpu")
                .or_else(|| raw.get("perGpu"))
                .cloned()
                .unwrap_or(raw.clone());
            let per_gpu: Vec<GpuMetricInput> = serde_json::from_value(per_gpu_val)
                .map_err(|e| ClientError::Config(format!("Invalid per_gpu metrics JSON: {e}")))?;
            let eff_baseline_id = baseline_id.as_deref().or_else(|| {
                raw.get("baseline_id")
                    .or_else(|| raw.get("baselineId"))
                    .and_then(serde_json::Value::as_str)
            });
            let eff_sku = sku
                .as_deref()
                .or_else(|| raw.get("sku").and_then(serde_json::Value::as_str));
            let baseline = lookup_baseline(eff_baseline_id, eff_sku)
                .map_err(|e| ClientError::Config(e.to_string()))?;
            let scored = compute_composite_score(&per_gpu, &baseline)
                .map_err(|e| ClientError::Config(e.to_string()))?;
            let exit = if scored.status == "partial" {
                Some(CliExitCode::Incomplete)
            } else {
                Some(CliExitCode::Ok)
            };
            Ok((serde_json::to_value(scored)?, exit))
        }
        BenchAction::Report { input, html, csv } => {
            let raw = load_json_arg(input)?;
            let report: BenchReport = serde_json::from_value(raw)
                .map_err(|e| ClientError::Config(format!("Invalid forward.bench.v1 JSON: {e}")))?;
            let mut result = serde_json::json!({
                "baselineId": report.baseline_id,
                "verdict": report.verdict,
                "scorecard": render_terminal_scorecard(&report),
            });
            if let Some(html_path) = html {
                let p = PathBuf::from(html_path);
                let rendered = render_self_contained_html(&report);
                write_file_atomic(&p, rendered.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
                result["htmlOutPath"] = serde_json::json!(p.display().to_string());
                result["htmlBytes"] = serde_json::json!(rendered.len());
            }
            if let Some(csv_path) = csv {
                let p = PathBuf::from(csv_path);
                let rendered = render_csv(&report);
                write_file_atomic(&p, rendered.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
                result["csvOutPath"] = serde_json::json!(p.display().to_string());
                result["csvBytes"] = serde_json::json!(rendered.len());
            }
            Ok((result, Some(CliExitCode::Ok)))
        }
        BenchAction::Verify { input } => {
            let raw = load_json_arg(input)?;
            let body = normalize_benchmark_verify_payload(&raw);
            let client = client_builder()?;
            let res = client.verify_benchmark_report(&body).await?;
            let ok = res
                .get("verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let exit = if ok {
                Some(CliExitCode::Ok)
            } else {
                Some(CliExitCode::Error)
            };
            Ok((res, exit))
        }
        BenchAction::Upload { input, cluster_id } => {
            let raw = load_json_arg(input)?;
            let body = normalize_benchmark_upload_payload(&raw, cluster_id.as_deref());
            let client = client_builder()?;
            Ok((client.create_benchmark_run(&body, idem_key).await?, None))
        }
        BenchAction::List {
            cluster_id,
            limit,
            after,
        } => {
            let client = client_builder()?;
            Ok((
                client
                    .list_benchmark_runs(cluster_id.as_deref(), *limit, after.as_deref())
                    .await?,
                None,
            ))
        }
        BenchAction::Get { run_id } => {
            let client = client_builder()?;
            Ok((client.get_benchmark_run(run_id).await?, None))
        }
        BenchAction::Attestation { run_id, out } => {
            let client = client_builder()?;
            let att = client.get_benchmark_run_attestation(run_id).await?;
            if let Some(out_path) = out {
                let p = PathBuf::from(out_path);
                let serialized = format!("{}\n", serde_json::to_string_pretty(&att)?);
                write_file_atomic(&p, serialized.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
            }
            Ok((att, None))
        }
        BenchAction::VerifyAttestation {
            run_id,
            envelope,
            offline,
        } => {
            let env_val = match envelope {
                Some(raw) => load_json_arg(raw)?,
                None => {
                    let client = client_builder()?;
                    client.get_benchmark_run_attestation(run_id).await?
                }
            };
            let result = if *offline {
                verify_attestation_digest_offline(&env_val, None, None)
            } else {
                let client = client_builder()?;
                client
                    .verify_benchmark_run_attestation(run_id, &env_val)
                    .await?
            };
            let ok = result
                .get("verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let exit = if ok {
                Some(CliExitCode::Ok)
            } else {
                Some(CliExitCode::Error)
            };
            Ok((result, exit))
        }
    }
}

fn normalize_benchmark_verify_payload(raw: &serde_json::Value) -> serde_json::Value {
    if raw.get("perGpu").is_some() {
        return raw.clone();
    }
    let mut out = serde_json::Map::new();
    out.insert(
        "schemaVersion".to_string(),
        serde_json::json!("forward.bench.v1"),
    );
    if let Some(bid) = raw.get("baselineId").or_else(|| raw.get("baseline_id")) {
        out.insert("baselineId".to_string(), bid.clone());
    }
    if let Some(sku) = raw.get("sku") {
        out.insert("sku".to_string(), sku.clone());
    }
    if let Some(pg) = raw.get("per_gpu") {
        out.insert("perGpu".to_string(), pg.clone());
    }
    if let Some(v) = raw
        .get("claimedFwdiI")
        .or_else(|| raw.get("claimed_fwdi_i"))
    {
        out.insert("claimedFwdiI".to_string(), v.clone());
    }
    if let Some(v) = raw
        .get("claimedFwdiT")
        .or_else(|| raw.get("claimed_fwdi_t"))
    {
        out.insert("claimedFwdiT".to_string(), v.clone());
    }
    if let Some(v) = raw
        .get("claimedComposite")
        .or_else(|| raw.get("claimed_composite"))
    {
        out.insert("claimedComposite".to_string(), v.clone());
    }
    if let Some(v) = raw.get("claimedTier").or_else(|| raw.get("claimed_tier")) {
        out.insert("claimedTier".to_string(), v.clone());
    }
    if let Some(v) = raw.get("tolerance") {
        out.insert("tolerance".to_string(), v.clone());
    }
    serde_json::Value::Object(out)
}

fn normalize_benchmark_upload_payload(
    raw: &serde_json::Value,
    cluster_id: Option<&str>,
) -> serde_json::Value {
    if raw.get("perGpu").is_some() {
        let mut copy = raw.clone();
        if let Some(cid) = cluster_id
            && let Some(obj) = copy.as_object_mut()
        {
            obj.insert("clusterId".to_string(), serde_json::json!(cid));
        }
        return copy;
    }
    let mut out = serde_json::Map::new();
    out.insert(
        "schemaVersion".to_string(),
        serde_json::json!("forward.bench.v1"),
    );
    if let Some(cid) = cluster_id.map(|s| serde_json::json!(s)).or_else(|| {
        raw.get("clusterId")
            .or_else(|| raw.get("cluster_id"))
            .cloned()
    }) {
        out.insert("clusterId".to_string(), cid);
    }
    if let Some(bid) = raw.get("baselineId").or_else(|| raw.get("baseline_id")) {
        out.insert("baselineId".to_string(), bid.clone());
    }
    if let Some(sku) = raw.get("sku") {
        out.insert("sku".to_string(), sku.clone());
    }
    if let Some(prof) = raw.get("profile") {
        out.insert("profile".to_string(), prof.clone());
    }
    if let Some(ver) = raw.get("verdict") {
        out.insert("verdict".to_string(), ver.clone());
    }
    if let Some(pg) = raw.get("per_gpu") {
        out.insert("perGpu".to_string(), pg.clone());
    }
    if let Some(sup) = raw
        .get("supersedesRunId")
        .or_else(|| raw.get("supersedes_run_id"))
    {
        out.insert("supersedesRunId".to_string(), sup.clone());
    }
    if let Some(series) = raw.get("series") {
        out.insert("series".to_string(), series.clone());
    }
    if let Some(am) = raw
        .get("artifactManifest")
        .or_else(|| raw.get("artifact_manifest"))
    {
        out.insert("artifactManifest".to_string(), am.clone());
    }
    serde_json::Value::Object(out)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_api_command(
    client: &ForwardClient,
    list: bool,
    area: Option<&str>,
    describe: Option<&str>,
    host: &str,
    method: &str,
    param_pairs: &[String],
    query_pairs: &[String],
    data: Option<&str>,
    yes: bool,
    target: Option<&str>,
    path_arg: Option<&str>,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    if list {
        let ops: Vec<serde_json::Value> = fwdi_client::CONTRACT_OPERATIONS
            .iter()
            .filter(|op| area.is_none_or(|a| op.area.eq_ignore_ascii_case(a)))
            .map(|op| {
                serde_json::json!({
                    "operationId": op.operation_id,
                    "method": op.method,
                    "path": op.path,
                    "host": op.host,
                    "area": op.area,
                    "audience": op.audience,
                    "humanOnly": op.human_only,
                    "scopes": op.scopes,
                    "summary": op.summary,
                })
            })
            .collect();
        return Ok(serde_json::json!({
            "contractVersion": fwdi_client::CONTRACT_VERSION,
            "count": ops.len(),
            "operations": ops,
        }));
    }

    if let Some(op_name) = describe {
        let Some(op) = fwdi_client::find_contract_operation(op_name) else {
            return Err(ClientError::Config(format!(
                "Unknown contract operation '{op_name}'. Run `fwdi api --list` to browse available operations."
            )));
        };
        return Ok(serde_json::json!({
            "operationId": op.operation_id,
            "snakeId": op.snake_id,
            "method": op.method,
            "path": op.path,
            "host": op.host,
            "area": op.area,
            "audience": op.audience,
            "stability": op.stability,
            "scopes": op.scopes,
            "humanOnly": op.human_only,
            "idempotent": op.idempotent,
            "paginated": op.paginated,
            "streaming": op.streaming,
            "download": op.download,
            "hasBody": op.has_body,
            "bodyRequired": op.body_required,
            "pathParams": op.path_params,
            "requiredQueryParams": op.required_query_params,
            "summary": op.summary,
        }));
    }

    // Fail-closed host allowlist check BEFORE transmitting credentials.
    for candidate in [
        client.api_base_url(),
        client.grid_base_url(),
        client.auth_url(),
    ] {
        if !fwdi_client::is_allowed_forward_host(candidate) {
            return Err(ClientError::Config(format!(
                "Refusing to send credentials to untrusted non-Forward host '{candidate}'."
            )));
        }
    }

    let mut query = Vec::with_capacity(query_pairs.len());
    for raw in query_pairs {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(ClientError::Config(format!(
                "Invalid --query '{raw}'; expected key=value"
            )));
        };
        query.push((k.to_string(), v.to_string()));
    }
    let mut param_map = std::collections::BTreeMap::<String, String>::new();
    for raw in param_pairs {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(ClientError::Config(format!(
                "Invalid --param '{raw}'; expected key=value"
            )));
        };
        param_map.insert(k.to_string(), v.to_string());
    }
    let body = data
        .map(|raw| load_json_arg(raw.strip_prefix('@').unwrap_or(raw)))
        .transpose()?;

    let Some(first) = target.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(ClientError::Config(
            "Provide an operationId (e.g. `fwdi api listClusterAddons`), `METHOD /v1/...`, `--list`, or `--describe <op>`."
                .to_string(),
        ));
    };

    // Form 1: `fwdi api GET /v1/...`
    if let Some(second_path) = path_arg.map(str::trim).filter(|s| !s.is_empty()) {
        let http_method = Method::from_bytes(first.to_ascii_uppercase().as_bytes())
            .map_err(|_| ClientError::Config(format!("Invalid HTTP method '{first}'")))?;
        if http_method == Method::DELETE && !yes {
            return Err(ClientError::Config(format!(
                "Refusing destructive {http_method} {second_path} without `--yes` confirmation."
            )));
        }
        return client
            .raw_api_request(
                host,
                http_method,
                second_path,
                &query,
                body.as_ref(),
                idem_key,
            )
            .await;
    }

    // Form 2: `fwdi api /v1/... [-X METHOD]`
    if first.starts_with('/') {
        let http_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| ClientError::Config(format!("Invalid HTTP method '{method}'")))?;
        return client
            .raw_api_request(host, http_method, first, &query, body.as_ref(), idem_key)
            .await;
    }

    // Form 3: `fwdi api <operationId> [--param k=v ...] [--data @file.json]`
    let Some(op) = fwdi_client::find_contract_operation(first) else {
        return Err(ClientError::Config(format!(
            "Unknown contract operation '{first}'. Run `fwdi api --list` to browse available operations."
        )));
    };
    let mut resolved_path = op.path.to_string();
    for &pp in op.path_params {
        let val = param_map
            .get(pp)
            .or_else(|| param_map.get(&pp.replace('_', "-")))
            .ok_or_else(|| {
                ClientError::Config(format!(
                    "Missing required path parameter '{pp}' for operation '{}' (pass `--param {pp}=<value>`).",
                    op.operation_id
                ))
            })?;
        resolved_path = resolved_path.replacen(&format!("{{{pp}}}"), val.trim(), 1);
    }
    for &rq in op.required_query_params {
        if !query.iter().any(|(k, _)| k == rq) {
            return Err(ClientError::Config(format!(
                "Missing required query parameter '{rq}' for operation '{}' (pass `--query {rq}=<value>`).",
                op.operation_id
            )));
        }
    }
    if (op.method == "DELETE" || op.human_only) && !yes && op.method != "GET" {
        return Err(ClientError::Config(format!(
            "Operation '{}' ({} {}) requires explicit `--yes` confirmation.",
            op.operation_id, op.method, op.path
        )));
    }
    let http_method = Method::from_bytes(op.method.as_bytes())
        .map_err(|_| ClientError::Config(format!("Invalid contract method '{}'", op.method)))?;
    let opts = fwdi_client::RequestOptions {
        idempotency_key: idem_key.map(str::to_string),
        idempotent: op.idempotent,
        ..Default::default()
    };
    client
        .execute_generated_json(
            op.host_target,
            http_method,
            &resolved_path,
            &query,
            body.as_ref(),
            op.idempotent,
            Some(&opts),
        )
        .await
}
