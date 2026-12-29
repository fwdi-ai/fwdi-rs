use crate::commands::{
    ClusterAccessAction, ClusterAddonsAction, ClusterAuditConfigAction, ClusterGrafanaAction,
    ClusterHardwareFaultsAction, ClusterHealthChecksAction, ClusterPrivateLinksAction,
    ClusterSshAction, ClusterStorageAction, ClusterUpgradeAction, ClusterValidationAction,
    ClustersAction, ReservationsAction,
};
use crate::config::{load_json_arg, sha256_hex};
use crate::fwdi_bench::{verify_attestation_digest_offline, write_file_atomic};
use base64::Engine as _;
use fwdi_client::{CliExitCode, ClientError, ForwardClient};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn verdict_exit_code(value: &serde_json::Value) -> Option<CliExitCode> {
    match value.get("verdict").and_then(serde_json::Value::as_str) {
        Some("pass") => Some(CliExitCode::Ok),
        Some("fail") => Some(CliExitCode::Error),
        Some("incomplete") => Some(CliExitCode::Incomplete),
        _ => None,
    }
}

fn format_export_result(
    bytes: &[u8],
    content_type: &str,
    format: &str,
    out: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let digest = format!("sha256:{}", sha256_hex(bytes));
    if let Some(out_path) = out {
        let p = PathBuf::from(out_path);
        write_file_atomic(&p, bytes).map_err(|e| ClientError::Config(e.to_string()))?;
        return Ok(serde_json::json!({
            "status": "exported",
            "format": format,
            "contentType": content_type,
            "outputPath": p.display().to_string(),
            "bytes": bytes.len(),
            "sha256": digest,
        }));
    }
    if format == "json"
        && let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(bytes)
    {
        return Ok(parsed);
    }
    if matches!(format, "csv" | "html")
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return Ok(serde_json::json!({
            "status": "exported",
            "format": format,
            "contentType": content_type,
            "bytes": bytes.len(),
            "sha256": digest,
            "content": text,
        }));
    }
    Ok(serde_json::json!({
        "status": "exported",
        "format": format,
        "contentType": content_type,
        "bytes": bytes.len(),
        "sha256": digest,
        "contentBase64": base64::engine::general_purpose::STANDARD.encode(bytes),
    }))
}

pub async fn handle_extended_cluster_action(
    client: &ForwardClient,
    action: &ClustersAction,
    idem_key: Option<&str>,
) -> Result<(serde_json::Value, Option<CliExitCode>), ClientError> {
    match action {
        ClustersAction::Catalog => Ok((client.get_cluster_catalog().await?, None)),
        ClustersAction::StorageAvailability => {
            Ok((client.get_cluster_storage_availability().await?, None))
        }
        ClustersAction::Quote {
            gpu,
            gpus,
            region,
            term_months,
            reservation_id,
            reservation_name,
            reservation_lock_mode,
            storage_tier,
            lustre_gib,
            spec,
        } => {
            let mut body = match spec {
                Some(raw) => load_json_arg(raw)?,
                None => serde_json::json!({}),
            };
            if let Some(obj) = body.as_object_mut() {
                if let Some(g) = gpu {
                    obj.insert(
                        "acceleratorType".to_string(),
                        serde_json::json!(g.to_ascii_lowercase()),
                    );
                }
                if let Some(n) = gpus {
                    obj.insert("xpuCount".to_string(), serde_json::json!(n));
                }
                if let Some(r) = region {
                    obj.insert("region".to_string(), serde_json::json!(r));
                }
                if let Some(tm) = term_months {
                    obj.insert("termMonths".to_string(), serde_json::json!(tm));
                } else if !obj.contains_key("termMonths") && !obj.contains_key("term_months") {
                    obj.insert("termMonths".to_string(), serde_json::json!(1));
                }
                if let Some(rid) = reservation_id {
                    obj.insert("reservationId".to_string(), serde_json::json!(rid));
                }
                if let Some(rn) = reservation_name {
                    obj.insert("reservationName".to_string(), serde_json::json!(rn));
                }
                if let Some(lm) = reservation_lock_mode {
                    obj.insert("reservationLockMode".to_string(), serde_json::json!(lm));
                }
                if let Some(st) = storage_tier {
                    obj.insert("storageTier".to_string(), serde_json::json!(st));
                }
                if let Some(lg) = lustre_gib {
                    obj.insert("lustreCapacityGib".to_string(), serde_json::json!(lg));
                    obj.insert("lustreEnabled".to_string(), serde_json::json!(true));
                }
            }
            Ok((client.quote_cluster(&body).await?, None))
        }
        ClustersAction::Create {
            name,
            gpu,
            gpus,
            region,
            term_months,
            reservation_id,
            reservation_name,
            reservation_lock_mode,
            contract_id,
            storage_tier,
            lustre_gib,
            spec,
        } => {
            let mut body = match spec {
                Some(raw) => load_json_arg(raw)?,
                None => serde_json::json!({}),
            };
            if let Some(obj) = body.as_object_mut() {
                if let Some(nm) = name {
                    obj.insert("name".to_string(), serde_json::json!(nm));
                }
                if let Some(g) = gpu {
                    obj.insert(
                        "acceleratorType".to_string(),
                        serde_json::json!(g.to_ascii_lowercase()),
                    );
                }
                if let Some(n) = gpus {
                    obj.insert("xpuCount".to_string(), serde_json::json!(n));
                }
                if let Some(r) = region {
                    obj.insert("region".to_string(), serde_json::json!(r));
                }
                if let Some(tm) = term_months {
                    obj.insert("termMonths".to_string(), serde_json::json!(tm));
                } else if !obj.contains_key("termMonths") && !obj.contains_key("term_months") {
                    obj.insert("termMonths".to_string(), serde_json::json!(1));
                }
                if let Some(rid) = reservation_id {
                    obj.insert("reservationId".to_string(), serde_json::json!(rid));
                }
                if let Some(rn) = reservation_name {
                    obj.insert("reservationName".to_string(), serde_json::json!(rn));
                }
                if let Some(lm) = reservation_lock_mode {
                    obj.insert("reservationLockMode".to_string(), serde_json::json!(lm));
                }
                if let Some(cid) = contract_id {
                    obj.insert("oikosContractId".to_string(), serde_json::json!(cid));
                }
                if let Some(st) = storage_tier {
                    obj.insert("storageTier".to_string(), serde_json::json!(st));
                }
                if let Some(lg) = lustre_gib {
                    obj.insert("lustreCapacityGib".to_string(), serde_json::json!(lg));
                    obj.insert("lustreEnabled".to_string(), serde_json::json!(true));
                }
            }
            Ok((client.create_cluster(&body, idem_key).await?, None))
        }
        ClustersAction::Delete { cluster_id, yes } => {
            if !*yes {
                return Err(ClientError::Config(
                    "Refusing to delete Dedicated AI Cluster without --yes confirmation".into(),
                ));
            }
            Ok((client.delete_cluster(cluster_id).await?, None))
        }
        ClustersAction::Logs { cluster_id, limit } => Ok((
            client.get_cluster_logs(cluster_id, Some(*limit)).await?,
            None,
        )),
        ClustersAction::ProvisioningStatus { cluster_id } => Ok((
            client.get_cluster_provisioning_status(cluster_id).await?,
            None,
        )),
        ClustersAction::Observability { cluster_id } => {
            Ok((client.get_cluster_observability(cluster_id).await?, None))
        }
        ClustersAction::Manifests { cluster_id } => {
            Ok((client.get_cluster_manifests(cluster_id).await?, None))
        }
        ClustersAction::Attestation { cluster_id } => {
            Ok((client.get_cluster_attestation(cluster_id).await?, None))
        }
        ClustersAction::Validation { action: val_act } => {
            handle_validation_action(client, val_act, idem_key).await
        }
        ClustersAction::HealthChecks { action: hc_act } => {
            handle_health_checks_action(client, hc_act, idem_key).await
        }
        ClustersAction::HardwareFaults { action: hf_act } => match hf_act {
            ClusterHardwareFaultsAction::List { cluster_id } => {
                Ok((client.list_cluster_hardware_faults(cluster_id).await?, None))
            }
            ClusterHardwareFaultsAction::ApproveDrain {
                cluster_id,
                incident_id,
            } => Ok((
                client
                    .approve_cluster_hardware_fault_drain(cluster_id, incident_id)
                    .await?,
                None,
            )),
            ClusterHardwareFaultsAction::PolicyGet { cluster_id } => Ok((
                client.get_cluster_remediation_policy(cluster_id).await?,
                None,
            )),
            ClusterHardwareFaultsAction::PolicySet { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .update_cluster_remediation_policy(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
        },
        ClustersAction::Grafana { action: g_act } => match g_act {
            ClusterGrafanaAction::Get { cluster_id } => {
                Ok((client.get_cluster_grafana(cluster_id).await?, None))
            }
            ClusterGrafanaAction::Update { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.update_cluster_grafana(cluster_id, &body).await?,
                    None,
                ))
            }
        },
        ClustersAction::Addons { action: a_act } => match a_act {
            ClusterAddonsAction::List { cluster_id } => {
                Ok((client.list_cluster_addons(cluster_id).await?, None))
            }
            ClusterAddonsAction::Install {
                cluster_id,
                addon_id,
                spec,
            } => {
                let body = spec.as_deref().map(load_json_arg).transpose()?;
                Ok((
                    client
                        .mutate_cluster_addon(cluster_id, addon_id, "install", body.as_ref())
                        .await?,
                    None,
                ))
            }
            ClusterAddonsAction::Upgrade {
                cluster_id,
                addon_id,
                spec,
            } => {
                let body = spec.as_deref().map(load_json_arg).transpose()?;
                Ok((
                    client
                        .mutate_cluster_addon(cluster_id, addon_id, "upgrade", body.as_ref())
                        .await?,
                    None,
                ))
            }
            ClusterAddonsAction::Uninstall {
                cluster_id,
                addon_id,
                spec,
            } => {
                let body = spec.as_deref().map(load_json_arg).transpose()?;
                Ok((
                    client
                        .mutate_cluster_addon(cluster_id, addon_id, "uninstall", body.as_ref())
                        .await?,
                    None,
                ))
            }
        },
        ClustersAction::AuditConfig { action: ac_act } => match ac_act {
            ClusterAuditConfigAction::Get { cluster_id } => Ok((
                client.get_cluster_audit_logs_config(cluster_id).await?,
                None,
            )),
            ClusterAuditConfigAction::Set { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .update_cluster_audit_logs_config(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
            ClusterAuditConfigAction::OidcIdentity { cluster_id } => Ok((
                client
                    .get_cluster_audit_logs_oidc_identity(cluster_id)
                    .await?,
                None,
            )),
            ClusterAuditConfigAction::SinksList { cluster_id } => {
                Ok((client.list_cluster_audit_log_sinks(cluster_id).await?, None))
            }
            ClusterAuditConfigAction::SinksCreate { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .create_cluster_audit_log_sink(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
            ClusterAuditConfigAction::SinksVerify {
                cluster_id,
                sink_id,
            } => Ok((
                client
                    .verify_cluster_audit_log_sink(cluster_id, sink_id)
                    .await?,
                None,
            )),
            ClusterAuditConfigAction::SinksDelete {
                cluster_id,
                sink_id,
            } => Ok((
                client
                    .delete_cluster_audit_log_sink(cluster_id, sink_id)
                    .await?,
                None,
            )),
        },
        ClustersAction::Ssh { action: ssh_act } => match ssh_act {
            ClusterSshAction::Info { cluster_id } => {
                Ok((client.get_cluster_ssh_info(cluster_id).await?, None))
            }
            ClusterSshAction::KeysSet { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.update_cluster_ssh_keys(cluster_id, &body).await?,
                    None,
                ))
            }
            ClusterSshAction::NodeAccessSet { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.update_cluster_node_access(cluster_id, &body).await?,
                    None,
                ))
            }
        },
        ClustersAction::Storage { action: st_act } => match st_act {
            ClusterStorageAction::Update { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.update_cluster_storage(cluster_id, &body).await?,
                    None,
                ))
            }
            ClusterStorageAction::LustreResize { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((client.resize_cluster_lustre(cluster_id, &body).await?, None))
            }
            ClusterStorageAction::S3MountsList { cluster_id } => {
                Ok((client.list_cluster_s3_mounts(cluster_id).await?, None))
            }
            ClusterStorageAction::S3MountsCreate { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.create_cluster_s3_mount(cluster_id, &body).await?,
                    None,
                ))
            }
            ClusterStorageAction::S3MountsVerify {
                cluster_id,
                mount_id,
            } => Ok((
                client.verify_cluster_s3_mount(cluster_id, mount_id).await?,
                None,
            )),
            ClusterStorageAction::S3MountsDelete {
                cluster_id,
                mount_id,
            } => Ok((
                client.delete_cluster_s3_mount(cluster_id, mount_id).await?,
                None,
            )),
        },
        ClustersAction::Firewall { cluster_id, spec } => {
            let body = load_json_arg(spec)?;
            Ok((
                client.update_cluster_firewall(cluster_id, &body).await?,
                None,
            ))
        }
        ClustersAction::PrivateLinks { action: pl_act } => match pl_act {
            ClusterPrivateLinksAction::List { cluster_id } => {
                Ok((client.list_cluster_private_links(cluster_id).await?, None))
            }
            ClusterPrivateLinksAction::Create { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .create_cluster_private_link(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
            ClusterPrivateLinksAction::Verify {
                cluster_id,
                link_id,
            } => Ok((
                client
                    .verify_cluster_private_link(cluster_id, link_id)
                    .await?,
                None,
            )),
            ClusterPrivateLinksAction::Delete {
                cluster_id,
                link_id,
            } => Ok((
                client
                    .delete_cluster_private_link(cluster_id, link_id)
                    .await?,
                None,
            )),
        },
        ClustersAction::Upgrade { action: u_act } => match u_act {
            ClusterUpgradeAction::Paths { cluster_id } => {
                Ok((client.get_cluster_upgrade_paths(cluster_id).await?, None))
            }
            ClusterUpgradeAction::Trigger { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .trigger_cluster_upgrade(cluster_id, &body, idem_key)
                        .await?,
                    None,
                ))
            }
            ClusterUpgradeAction::Status {
                cluster_id,
                operation_id,
            } => Ok((
                client
                    .get_cluster_upgrade_operation(cluster_id, operation_id)
                    .await?,
                None,
            )),
            ClusterUpgradeAction::Rollback {
                cluster_id,
                upgrade_id,
            } => Ok((
                client
                    .rollback_cluster_upgrade(cluster_id, upgrade_id)
                    .await?,
                None,
            )),
            ClusterUpgradeAction::MaintenancePolicySet { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .update_cluster_maintenance_policy(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
        },
        ClustersAction::Access { action: acc_act } => match acc_act {
            ClusterAccessAction::ApprovalsList { cluster_id } => Ok((
                client.list_cluster_company_approvals(cluster_id).await?,
                None,
            )),
            ClusterAccessAction::ApprovalsCreate { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client
                        .create_cluster_company_approval(cluster_id, &body)
                        .await?,
                    None,
                ))
            }
            ClusterAccessAction::ApprovalsRevoke {
                cluster_id,
                approval_id,
            } => Ok((
                client
                    .revoke_cluster_company_approval(cluster_id, approval_id)
                    .await?,
                None,
            )),
            ClusterAccessAction::DelegationsList { cluster_id } => {
                Ok((client.list_cluster_delegations(cluster_id).await?, None))
            }
            ClusterAccessAction::DelegationsCreate { cluster_id, spec } => {
                let body = load_json_arg(spec)?;
                Ok((
                    client.create_cluster_delegation(cluster_id, &body).await?,
                    None,
                ))
            }
            ClusterAccessAction::DelegationsRevoke {
                cluster_id,
                delegation_id,
            } => Ok((
                client
                    .revoke_cluster_delegation(cluster_id, delegation_id)
                    .await?,
                None,
            )),
        },
        _ => Err(ClientError::Config("Unhandled cluster subcommand".into())),
    }
}

async fn handle_validation_action(
    client: &ForwardClient,
    action: &ClusterValidationAction,
    idem_key: Option<&str>,
) -> Result<(serde_json::Value, Option<CliExitCode>), ClientError> {
    match action {
        ClusterValidationAction::List { cluster_id } => {
            Ok((client.list_cluster_validation_runs(cluster_id).await?, None))
        }
        ClusterValidationAction::Start {
            cluster_id,
            customer_reference,
            contract_reference,
            supersedes_run_id,
            profile,
            baseline_id,
            spec,
            wait,
            timeout,
        } => {
            let mut body = match spec {
                Some(raw) => load_json_arg(raw)?,
                None => serde_json::json!({
                    "customer_reference": customer_reference
                        .clone()
                        .unwrap_or_else(|| format!("cli-{cluster_id}")),
                    "profile": profile,
                }),
            };
            if let Some(obj) = body.as_object_mut() {
                obj.entry("profile".to_string())
                    .or_insert_with(|| serde_json::json!(profile));
                if let Some(cr) = customer_reference {
                    obj.insert("customer_reference".to_string(), serde_json::json!(cr));
                }
                if let Some(cref) = contract_reference {
                    obj.insert("contract_reference".to_string(), serde_json::json!(cref));
                }
                if let Some(sup) = supersedes_run_id {
                    obj.insert("supersedes_run_id".to_string(), serde_json::json!(sup));
                }
                if let Some(bid) = baseline_id {
                    obj.insert("baseline_id".to_string(), serde_json::json!(bid));
                }
            }
            let created = client
                .create_cluster_validation_run(cluster_id, &body, idem_key)
                .await?;
            if !*wait {
                return Ok((created, None));
            }
            let run_id = created
                .get("run_id")
                .or_else(|| created.get("runId"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if run_id.is_empty() {
                return Ok((created, None));
            }
            let deadline = Instant::now() + Duration::from_secs(*timeout);
            let mut latest = created;
            loop {
                let status = latest
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(
                    status.as_str(),
                    "passed" | "failed" | "incomplete" | "canceled" | "cancelled" | "completed"
                ) {
                    let exit = verdict_exit_code(&latest);
                    return Ok((latest, exit));
                }
                if Instant::now() >= deadline {
                    return Ok((latest, Some(CliExitCode::Timeout)));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                latest = client
                    .get_cluster_validation_run(cluster_id, &run_id)
                    .await?;
            }
        }
        ClusterValidationAction::Get { cluster_id, run_id } => Ok((
            client
                .get_cluster_validation_run(cluster_id, run_id)
                .await?,
            None,
        )),
        ClusterValidationAction::Export {
            cluster_id,
            run_id,
            export_format,
            out,
        } => {
            let (bytes, ct) = client
                .export_cluster_validation_run(cluster_id, run_id, export_format)
                .await?;
            Ok((
                format_export_result(&bytes, &ct, export_format, out.as_deref())?,
                None,
            ))
        }
        ClusterValidationAction::Artifact {
            cluster_id,
            run_id,
            artifact_id,
            out,
        } => {
            let (bytes, ct) = client
                .download_cluster_validation_artifact(cluster_id, run_id, artifact_id)
                .await?;
            Ok((
                format_export_result(&bytes, &ct, "binary", out.as_deref())?,
                None,
            ))
        }
        ClusterValidationAction::Handoff {
            cluster_id,
            run_id,
            action,
            package_sha256,
        } => Ok((
            client
                .handoff_cluster_validation_run(cluster_id, run_id, action, package_sha256)
                .await?,
            None,
        )),
        ClusterValidationAction::CustomerAcceptance {
            cluster_id,
            run_id,
            spec,
        } => {
            let body = load_json_arg(spec)?;
            Ok((
                client
                    .import_cluster_validation_customer_acceptance(cluster_id, run_id, &body)
                    .await?,
                None,
            ))
        }
        ClusterValidationAction::Cancel { cluster_id, run_id } => Ok((
            client
                .cancel_cluster_validation_run(cluster_id, run_id)
                .await?,
            None,
        )),
        ClusterValidationAction::Attestation {
            cluster_id,
            run_id,
            out,
        } => {
            let att = client
                .get_cluster_validation_attestation(cluster_id, run_id)
                .await?;
            if let Some(out_path) = out {
                let p = PathBuf::from(out_path);
                let serialized = format!("{}\n", serde_json::to_string_pretty(&att)?);
                write_file_atomic(&p, serialized.as_bytes())
                    .map_err(|e| ClientError::Config(e.to_string()))?;
            }
            Ok((att, None))
        }
        ClusterValidationAction::Verify {
            cluster_id,
            run_id,
            envelope,
            offline,
            package_sha256,
        } => {
            let env_val = match envelope {
                Some(raw) => load_json_arg(raw)?,
                None => {
                    client
                        .get_cluster_validation_attestation(cluster_id, run_id)
                        .await?
                }
            };
            let result = if *offline {
                verify_attestation_digest_offline(
                    &env_val,
                    package_sha256.as_deref(),
                    Some(cluster_id),
                )
            } else {
                client
                    .verify_cluster_validation_attestation(cluster_id, run_id, &env_val)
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

async fn handle_health_checks_action(
    client: &ForwardClient,
    action: &ClusterHealthChecksAction,
    idem_key: Option<&str>,
) -> Result<(serde_json::Value, Option<CliExitCode>), ClientError> {
    match action {
        ClusterHealthChecksAction::Catalog { cluster_id } => Ok((
            client.get_cluster_health_check_catalog(cluster_id).await?,
            None,
        )),
        ClusterHealthChecksAction::List {
            cluster_id,
            limit,
            after,
        } => Ok((
            client
                .list_cluster_health_checks(cluster_id, *limit, after.as_deref())
                .await?,
            None,
        )),
        ClusterHealthChecksAction::Run {
            cluster_id,
            check_type,
            profile,
            nodes,
            mode,
            destructive,
            storage_dir,
            local_nvme_device,
            baseline_id,
            captures,
            cooldown_seconds,
            spec,
            wait,
            timeout,
        } => {
            let body = match spec {
                Some(raw) => load_json_arg(raw)?,
                None => {
                    let mut params = serde_json::Map::new();
                    params.insert("execution_mode".to_string(), serde_json::json!(mode));
                    params.insert("captures".to_string(), serde_json::json!(captures));
                    params.insert(
                        "cooldown_seconds".to_string(),
                        serde_json::json!(cooldown_seconds),
                    );
                    if let Some(sd) = storage_dir {
                        params.insert("storage_dir".to_string(), serde_json::json!(sd));
                    }
                    if let Some(nv) = local_nvme_device {
                        params.insert("local_nvme_device".to_string(), serde_json::json!(nv));
                    }
                    if let Some(bid) = baseline_id {
                        params.insert("baseline_id".to_string(), serde_json::json!(bid));
                    }
                    serde_json::json!({
                        "checkType": check_type,
                        "profile": profile,
                        "nodeAliases": nodes,
                        "params": params,
                        "force": destructive,
                    })
                }
            };
            let created = client
                .create_cluster_health_check(cluster_id, &body, idem_key)
                .await?;
            if !*wait {
                return Ok((created, None));
            }
            let check_run_id = created
                .get("checkRunId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            if check_run_id.is_empty() {
                return Ok((created, None));
            }
            let deadline = Instant::now() + Duration::from_secs(*timeout);
            let mut latest = created;
            loop {
                let status = latest
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(
                    status.as_str(),
                    "passed" | "failed" | "canceled" | "cancelled"
                ) {
                    let exit = verdict_exit_code(&latest);
                    return Ok((latest, exit));
                }
                if Instant::now() >= deadline {
                    return Ok((latest, Some(CliExitCode::Timeout)));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                latest = client
                    .get_cluster_health_check(cluster_id, &check_run_id)
                    .await?;
            }
        }
        ClusterHealthChecksAction::Get {
            cluster_id,
            check_run_id,
        } => Ok((
            client
                .get_cluster_health_check(cluster_id, check_run_id)
                .await?,
            None,
        )),
        ClusterHealthChecksAction::NodeOutput {
            cluster_id,
            check_run_id,
            node_alias,
        } => Ok((
            client
                .get_cluster_health_check_node_output(cluster_id, check_run_id, node_alias)
                .await?,
            None,
        )),
        ClusterHealthChecksAction::Cancel {
            cluster_id,
            check_run_id,
        } => Ok((
            client
                .cancel_cluster_health_check(cluster_id, check_run_id)
                .await?,
            None,
        )),
        ClusterHealthChecksAction::Export {
            cluster_id,
            check_run_id,
            export_format,
            out,
        } => {
            let (bytes, ct) = client
                .export_cluster_health_check(cluster_id, check_run_id, export_format)
                .await?;
            Ok((
                format_export_result(&bytes, &ct, export_format, out.as_deref())?,
                None,
            ))
        }
    }
}

pub async fn handle_reservations_action(
    client: &ForwardClient,
    action: &ReservationsAction,
) -> Result<(serde_json::Value, Option<CliExitCode>), ClientError> {
    match action {
        ReservationsAction::List {
            status,
            region,
            accelerator_type,
            limit,
            after,
        } => Ok((
            client
                .list_reservations(
                    status.as_deref(),
                    region.as_deref(),
                    accelerator_type.as_deref(),
                    *limit,
                    after.as_deref(),
                )
                .await?,
            None,
        )),
        ReservationsAction::Get { reservation_id } => {
            Ok((client.get_reservation(reservation_id).await?, None))
        }
        ReservationsAction::Check {
            reservation_id,
            gpu_count,
            accelerator_type,
            region,
        } => {
            let mut body = serde_json::json!({ "gpuCount": gpu_count });
            if let Some(a) = accelerator_type {
                body["acceleratorType"] = serde_json::json!(a);
            }
            if let Some(r) = region {
                body["region"] = serde_json::json!(r);
            }
            let res = client
                .check_reservation_capacity(reservation_id, &body)
                .await?;
            let eligible = res
                .get("eligible")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let exit = if eligible {
                Some(CliExitCode::Ok)
            } else {
                Some(CliExitCode::Conflict)
            };
            Ok((res, exit))
        }
    }
}
