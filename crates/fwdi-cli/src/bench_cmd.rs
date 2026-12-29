use crate::commands::BenchAction;
use crate::config::load_json_arg;
use fwdi_bench::{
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

pub async fn handle_api_command(
    client: &ForwardClient,
    host: &str,
    method: &str,
    path: &str,
    query_pairs: &[String],
    data: Option<&str>,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let http_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|_| ClientError::Config(format!("Invalid HTTP method '{method}'")))?;
    let mut query = Vec::with_capacity(query_pairs.len());
    for raw in query_pairs {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(ClientError::Config(format!(
                "Invalid --query '{raw}'; expected key=value"
            )));
        };
        query.push((k.to_string(), v.to_string()));
    }
    let body = data.map(load_json_arg).transpose()?;
    client
        .raw_api_request(host, http_method, path, &query, body.as_ref(), idem_key)
        .await
}
