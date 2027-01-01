use crate::fast_image_spec::{
    FastImageTomlSpec, pack_context_tar_gz, parse_build_args, parse_build_secrets, parse_image_tag,
    parse_sku_list, scan_context,
};
use clap::{Args, Subcommand};
use fwdi_client::{
    BootProfileSpec, ClientError, CompressionProfile, ConvertImageRequest, CreateImageBuildRequest,
    FastImageRecord, ForwardApiError, ForwardClient, ListImagesQuery, PrewarmSpec,
    ReplicateImageRequest, StartImageBuildRequest, redact_secrets,
};
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Args)]
pub struct ImageBuildArgs {
    /// Local build context directory (default: current directory `.`)
    #[arg(default_value = ".")]
    pub path: String,

    /// Path to Dockerfile (default: `Dockerfile` or `[build].dockerfile` in `fwdi.image.toml`)
    #[arg(short = 'f', long = "file")]
    pub file: Option<String>,

    /// Image name and optional tag (`name:tag` or `name`)
    #[arg(short = 't', long = "tag")]
    pub tag: Option<String>,

    /// Path to `fwdi.image.toml` fast-image specification (auto-detected in `<path>` when omitted)
    #[arg(long = "config")]
    pub config: Option<String>,

    /// Enable sandboxed build-time boot-trace profiling for contiguous `lz4_block` prefetch packing
    #[arg(
        long = "profile-boot",
        default_value_t = false,
        conflicts_with = "no_profile_boot"
    )]
    pub profile_boot: bool,

    /// Disable build-time boot-trace profiling (overrides `fwdi.image.toml`)
    #[arg(
        long = "no-profile-boot",
        default_value_t = false,
        conflicts_with = "profile_boot"
    )]
    pub no_profile_boot: bool,

    /// Target accelerator/CPU SKU for build-time prewarm snapshot capture (repeatable or comma-separated)
    #[arg(long = "prewarm")]
    pub prewarm: Vec<String>,

    /// RAFS v6 compression layout profile: fast_boot (default), balanced, or compact
    #[arg(long = "compression", value_parser = ["fast_boot", "balanced", "compact"])]
    pub compression: Option<String>,

    /// Target container architecture platform: linux/amd64 or linux/arm64
    #[arg(long = "platform", value_parser = ["linux/amd64", "linux/arm64"])]
    pub platform: Option<String>,

    /// Build-time variable `KEY=VAL` forwarded to remote BuildKit (repeatable)
    #[arg(long = "build-arg")]
    pub build_args: Vec<String>,

    /// Ephemeral BuildKit tmpfs-only secret `id=<name>,src=<path>` or `id=<name>,env=<VAR>` (repeatable)
    #[arg(long = "secret")]
    pub secrets: Vec<String>,

    /// Submit and start the remote build without streaming SSE logs or waiting for completion
    #[arg(long = "no-follow", default_value_t = false)]
    pub no_follow: bool,
}

#[derive(Debug, Subcommand)]
pub enum ImageAction {
    /// Build a Dual-Format OCI + signed RAFS v6 Forward Fast Image via the isolated Remote Builder
    Build(Box<ImageBuildArgs>),

    /// Eagerly convert an external OCI image into a signed Forward Fast Image before first deploy
    Convert {
        /// External OCI image reference (e.g. `ghcr.io/org/app:v1` or `docker.io/library/python:3.13`)
        oci_ref: String,
        /// Private registry image pull secret reference
        #[arg(long = "image-pull-secret")]
        image_pull_secret: Option<String>,
        /// Enable sandboxed build-time boot-trace profiling
        #[arg(long = "profile-boot", default_value_t = false)]
        profile_boot: bool,
        /// RAFS v6 compression layout profile: fast_boot (default), balanced, or compact
        #[arg(long = "compression", default_value = "fast_boot", value_parser = ["fast_boot", "balanced", "compact"])]
        compression: String,
        /// Optional friendly image name and tag (`name:tag`)
        #[arg(short = 't', long = "tag")]
        tag: Option<String>,
    },

    /// Inspect a Forward Fast Image (chunk dedup %, base inheritance %, boot prefetch ratio, regions & prewarm snapshots)
    Inspect {
        /// Fast Image ID (e.g. `img_01j...`)
        image_id: String,
    },

    /// List curated Partition-A NVMe public base images (`ghcr.io/fwdi-ai/base:*`)
    Bases,

    /// List Forward Fast Images in the active organization
    List {
        /// Optional region filter
        #[arg(long)]
        region: Option<String>,
        /// Optional status filter
        #[arg(long)]
        status: Option<String>,
        /// Maximum number of images to return
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination cursor from a previous `list` call
        #[arg(long)]
        after: Option<String>,
    },

    /// Replicate a Forward Fast Image to additional regions within residency policy
    Replicate {
        /// Fast Image ID (e.g. `img_01j...`)
        image_id: String,
        /// Comma-separated or repeatable target regions (e.g. `--regions us-central1,us-west-2`)
        #[arg(long = "regions", required = true, value_delimiter = ',')]
        regions: Vec<String>,
    },

    /// Delete a Forward Fast Image and its tenant-isolated RAFS bootstrap metadata
    Delete {
        /// Fast Image ID (e.g. `img_01j...`)
        image_id: String,
    },
}

pub async fn handle_image_action(
    client: &ForwardClient,
    action: &ImageAction,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    match action {
        ImageAction::Build(args) => handle_build(client, args, idem_key).await,
        ImageAction::Convert {
            oci_ref,
            image_pull_secret,
            profile_boot,
            compression,
            tag,
        } => {
            let cleaned_ref = oci_ref.trim();
            if cleaned_ref.is_empty() {
                return Err(ClientError::Config(
                    "OCI image reference cannot be empty".to_string(),
                ));
            }
            let compression_profile = CompressionProfile::from_str(compression)?;
            let (name, parsed_tag) = match tag.as_deref() {
                Some(raw_tag) => {
                    let (n, t) = parse_image_tag(raw_tag)?;
                    (Some(n), Some(t))
                }
                None => (None, None),
            };
            let req = ConvertImageRequest {
                oci_ref: cleaned_ref.to_string(),
                name,
                tag: parsed_tag,
                image_pull_secret_ref: image_pull_secret
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                profile_boot: *profile_boot,
                compression_profile,
                chunk_size_bytes: None,
                prewarm: None,
            };
            let resp = client.images().convert(&req, idem_key).await?;
            Ok(serde_json::to_value(resp)?)
        }
        ImageAction::Inspect { image_id } => {
            let record = client.images().get(image_id).await?;
            Ok(format_inspect_record(&record))
        }
        ImageAction::Bases => {
            let bases = client.images().list_bases().await?;
            Ok(serde_json::to_value(bases)?)
        }
        ImageAction::List {
            region,
            status,
            limit,
            after,
        } => {
            let query = ListImagesQuery {
                limit: *limit,
                after: after.clone(),
                region: region.clone(),
                status: status.clone(),
            };
            let listed = client.images().list(Some(&query)).await?;
            Ok(serde_json::to_value(listed)?)
        }
        ImageAction::Replicate { image_id, regions } => {
            let mut normalized = Vec::new();
            for r in regions {
                let cleaned = r.trim();
                if cleaned.is_empty() {
                    return Err(ClientError::Config(
                        "--regions entries cannot be empty".to_string(),
                    ));
                }
                if !normalized.iter().any(|existing| existing == cleaned) {
                    normalized.push(cleaned.to_string());
                }
            }
            if normalized.is_empty() {
                return Err(ClientError::Config(
                    "--regions must specify at least one target region".to_string(),
                ));
            }
            let req = ReplicateImageRequest {
                regions: normalized,
            };
            let resp = client.images().replicate(image_id, &req, idem_key).await?;
            Ok(serde_json::to_value(resp)?)
        }
        ImageAction::Delete { image_id } => {
            let resp = client.images().delete(image_id).await?;
            Ok(serde_json::to_value(resp)?)
        }
    }
}

async fn handle_build(
    client: &ForwardClient,
    args: &ImageBuildArgs,
    idem_key: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let context_dir = Path::new(&args.path);
    let loaded_spec = if let Some(cfg_path) = &args.config {
        Some(FastImageTomlSpec::load_from_path(Path::new(cfg_path))?)
    } else {
        let default_cfg = context_dir.join("fwdi.image.toml");
        if default_cfg.is_file() {
            Some(FastImageTomlSpec::load_from_path(&default_cfg)?)
        } else {
            None
        }
    };

    let dockerfile_arg = args
        .file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| loaded_spec.as_ref().map(|s| s.build.dockerfile.clone()))
        .unwrap_or_else(|| "Dockerfile".to_string());

    let (name, tag) = match args.tag.as_deref() {
        Some(raw_tag) => {
            let (n, t) = parse_image_tag(raw_tag)?;
            (Some(n), Some(t))
        }
        None => (loaded_spec.as_ref().and_then(|s| s.name.clone()), None),
    };

    let compression_profile = match args.compression.as_deref() {
        Some(raw) => CompressionProfile::from_str(raw)?,
        None => loaded_spec
            .as_ref()
            .map(|s| s.build.compression_profile)
            .unwrap_or_default(),
    };

    let platform = args
        .platform
        .clone()
        .or_else(|| loaded_spec.as_ref().map(|s| s.build.platform.clone()))
        .or_else(|| Some("linux/amd64".to_string()));

    let chunk_size_bytes = loaded_spec.as_ref().map(|s| s.build.chunk_size_bytes);
    let base_cache_hint = loaded_spec
        .as_ref()
        .and_then(|s| s.build.base_cache_hint.clone());

    let boot_profile = if args.no_profile_boot {
        Some(BootProfileSpec {
            enabled: false,
            ..Default::default()
        })
    } else if args.profile_boot {
        let mut bp = loaded_spec
            .as_ref()
            .map(FastImageTomlSpec::to_boot_profile_spec)
            .unwrap_or_default();
        bp.enabled = true;
        Some(bp)
    } else {
        loaded_spec
            .as_ref()
            .filter(|s| {
                s.boot_profile.enabled
                    || !s.boot_profile.command.is_empty()
                    || !s.boot_profile.extra_prefetch_paths.is_empty()
            })
            .map(FastImageTomlSpec::to_boot_profile_spec)
    };

    let weights = loaded_spec
        .as_ref()
        .map(FastImageTomlSpec::to_weight_specs)
        .unwrap_or_default();

    let prewarm = if !args.prewarm.is_empty() {
        let skus = parse_sku_list(&args.prewarm)?;
        let readiness_probe = loaded_spec
            .as_ref()
            .and_then(FastImageTomlSpec::to_prewarm_spec)
            .and_then(|p| p.readiness_probe);
        Some(PrewarmSpec {
            enabled: true,
            target_skus: skus,
            readiness_probe,
        })
    } else {
        loaded_spec
            .as_ref()
            .and_then(FastImageTomlSpec::to_prewarm_spec)
    };

    let build_args = parse_build_args(&args.build_args)?;
    let secrets = parse_build_secrets(&args.secrets)?;
    let secret_values_for_scrubbing: Vec<String> = secrets
        .iter()
        .map(|s| s.value.clone())
        .filter(|v| v.len() >= 4)
        .collect();

    // Phase 1: Deterministic fast scan + SHA-256 (short-circuits before packing/upload on cache hit).
    let scanned = scan_context(context_dir, &dockerfile_arg)?;
    let create_req = CreateImageBuildRequest {
        name,
        tag,
        dockerfile: scanned.dockerfile_rel_path.clone(),
        dockerfile_sha256: scanned.dockerfile_sha256.clone(),
        context_sha256: scanned.context_sha256.clone(),
        context_size_bytes: Some(scanned.raw_total_bytes),
        context_content_type: Some("application/gzip".to_string()),
        platform,
        compression_profile,
        chunk_size_bytes,
        base_cache_hint,
        build_args,
        secrets,
        boot_profile,
        weights,
        prewarm,
    };

    let created = client.images().create_build(&create_req, idem_key).await?;

    if created.cache_hit {
        return Ok(serde_json::json!({
            "buildId": created.build_id,
            "status": created.status,
            "cacheHit": true,
            "imageId": created.image_id,
            "imageRef": created.image_ref,
            "region": created.region,
            "cloud": created.cloud,
            "contextSha256": scanned.context_sha256,
            "dockerfileSha256": scanned.dockerfile_sha256,
            "ignoreFile": scanned.ignore_source,
            "uploadedBytes": 0,
            "image": created.image,
        }));
    }

    // Phase 2: Cache miss — stream-pack deterministic `.tar.gz` and stream-PUT directly to presigned URL.
    let upload_url = created
        .upload_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ClientError::Config(format!(
                "Build {} did not return a presigned uploadUrl and cacheHit is false",
                created.build_id
            ))
        })?;

    let archive = pack_context_tar_gz(&scanned)?;
    let expected_archive_bytes = archive.size_bytes;
    let uploaded_bytes = client
        .images()
        .upload_context_presigned(
            upload_url,
            archive.path(),
            archive.content_type,
            &created.upload_headers,
        )
        .await?;
    let archive_sha256 = archive.archive_sha256.clone();
    let content_encoding = archive.content_encoding.to_string();
    drop(archive);

    // Phase 3: Trigger remote build workflow.
    let start_req = StartImageBuildRequest {
        context_archive_sha256: Some(archive_sha256),
        context_size_bytes: Some(uploaded_bytes.max(expected_archive_bytes)),
        content_encoding: Some(content_encoding),
    };
    let started = client
        .images()
        .start_build(&created.build_id, Some(&start_req), idem_key)
        .await?;

    if args.no_follow {
        return Ok(serde_json::json!({
            "buildId": started.build_id,
            "status": started.status,
            "phase": started.phase,
            "cacheHit": false,
            "followed": false,
            "imageId": started.image_id,
            "imageRef": started.image_ref,
            "region": started.region.or(created.region),
            "cloud": started.cloud.or(created.cloud),
            "contextSha256": scanned.context_sha256,
            "dockerfileSha256": scanned.dockerfile_sha256,
            "uploadedBytes": uploaded_bytes,
        }));
    }

    // Phase 4: Stream SSE build logs to stderr (preserving pure structured stdout) until completion.
    let mut stream = client.images().stream_build_logs(&created.build_id).await?;
    while let Some(event_res) = stream.next().await {
        let ev = event_res?;
        if !ev.message.trim().is_empty() {
            let clean = scrub_build_log(&ev.message, &secret_values_for_scrubbing);
            match ev.phase.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(phase) => eprintln!("[{phase}] {clean}"),
                None => eprintln!("{clean}"),
            }
        }
    }

    let final_build = client.images().get_build(&created.build_id).await?;
    if final_build.is_failed() {
        let code = final_build
            .error_code
            .clone()
            .unwrap_or_else(|| "IMAGE_BUILD_FAILED".to_string());
        let raw_msg = final_build.error_message.clone().unwrap_or_else(|| {
            format!(
                "Image build {} ended with status {}",
                final_build.build_id, final_build.status
            )
        });
        let message = scrub_build_log(&raw_msg, &secret_values_for_scrubbing);
        return Err(ClientError::Api(ForwardApiError {
            status_code: 424,
            code,
            message,
            request_id: None,
            retryable: false,
            missing_scope: None,
            retry_after_seconds: None,
        }));
    }

    Ok(serde_json::json!({
        "buildId": final_build.build_id,
        "status": final_build.status,
        "phase": final_build.phase,
        "cacheHit": false,
        "followed": true,
        "imageId": final_build.image_id,
        "imageRef": final_build.image_ref,
        "ociRef": final_build.oci_ref,
        "region": final_build.region.or(created.region),
        "cloud": final_build.cloud.or(created.cloud),
        "durationSeconds": final_build.duration_seconds,
        "contextSha256": scanned.context_sha256,
        "dockerfileSha256": scanned.dockerfile_sha256,
        "uploadedBytes": uploaded_bytes,
        "image": final_build.image,
    }))
}

fn scrub_build_log(raw: &str, build_secrets: &[String]) -> String {
    let mut scrubbed = redact_secrets(raw);
    for secret in build_secrets {
        if !secret.is_empty() && scrubbed.contains(secret.as_str()) {
            scrubbed = scrubbed.replace(secret.as_str(), "****");
        }
    }
    scrubbed
}

fn format_ratio_pct(ratio: Option<f64>) -> String {
    match ratio {
        Some(v) if v.is_finite() => {
            let pct = if v <= 1.0 { v * 100.0 } else { v };
            format!("{pct:.1}%")
        }
        _ => "-".to_string(),
    }
}

/// Format a [`FastImageRecord`] so `--output json|yaml|table|text` all surface
/// chunk dedup %, base inheritance %, boot prefetch ratio, regional RAFS status,
/// and prewarm snapshot summaries cleanly.
pub fn format_inspect_record(record: &FastImageRecord) -> serde_json::Value {
    let regional_summary = if record.regional_rafs_status.is_empty() {
        "none".to_string()
    } else {
        record
            .regional_rafs_status
            .iter()
            .map(|r| {
                let target = if r.cloud.is_empty() {
                    r.region.clone()
                } else {
                    format!("{}/{}", r.cloud, r.region)
                };
                let sig = match r.dsse_verified {
                    Some(true) => "(dsse)",
                    Some(false) => "(unverified)",
                    None => "",
                };
                format!("{target}={}{sig}", r.status)
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let prewarm_summary = if record.prewarm_snapshots.is_empty() {
        "none".to_string()
    } else {
        record
            .prewarm_snapshots
            .iter()
            .map(|s| format!("{}={}", s.sku, s.status))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut map = serde_json::Map::new();
    map.insert("imageId".to_string(), serde_json::json!(record.image_id));
    if let Some(fwdi_ref) = &record.fwdi_ref {
        map.insert("fwdiRef".to_string(), serde_json::json!(fwdi_ref));
    }
    map.insert("name".to_string(), serde_json::json!(record.name));
    if let Some(tag) = &record.tag {
        map.insert("tag".to_string(), serde_json::json!(tag));
    }
    map.insert("status".to_string(), serde_json::json!(record.status));
    if let Some(oci_ref) = &record.oci_ref {
        map.insert("ociRef".to_string(), serde_json::json!(oci_ref));
    }
    if let Some(profile) = &record.compression_profile {
        map.insert("compressionProfile".to_string(), serde_json::json!(profile));
    }
    if let Some(cs) = record.chunk_size_bytes {
        map.insert("chunkSizeBytes".to_string(), serde_json::json!(cs));
    }
    if let Some(tb) = record.total_bytes {
        map.insert("totalBytes".to_string(), serde_json::json!(tb));
    }
    if let Some(ub) = record.unique_tenant_bytes {
        map.insert("uniqueTenantBytes".to_string(), serde_json::json!(ub));
    }
    map.insert(
        "chunkDedupPct".to_string(),
        serde_json::json!(format_ratio_pct(record.chunk_dedup_ratio)),
    );
    map.insert(
        "baseInheritancePct".to_string(),
        serde_json::json!(format_ratio_pct(record.base_inheritance_ratio)),
    );
    map.insert(
        "bootPrefetchRatio".to_string(),
        serde_json::json!(format_ratio_pct(record.prefetch_ratio)),
    );
    if let Some(pb) = record.prefetch_bytes {
        map.insert("prefetchBytes".to_string(), serde_json::json!(pb));
    }
    map.insert(
        "regionalRafsSummary".to_string(),
        serde_json::json!(regional_summary),
    );
    map.insert(
        "prewarmSnapshotsSummary".to_string(),
        serde_json::json!(prewarm_summary),
    );
    if let Some(v) = record.chunk_dedup_ratio {
        map.insert("chunkDedupRatio".to_string(), serde_json::json!(v));
    }
    if let Some(v) = record.base_inheritance_ratio {
        map.insert("baseInheritanceRatio".to_string(), serde_json::json!(v));
    }
    if let Some(v) = record.prefetch_ratio {
        map.insert("prefetchRatio".to_string(), serde_json::json!(v));
    }
    if let Some(d) = &record.source_digest_sha256 {
        map.insert("sourceDigestSha256".to_string(), serde_json::json!(d));
    }
    if let Some(b) = &record.bootstrap_sha256 {
        map.insert("bootstrapSha256".to_string(), serde_json::json!(b));
    }
    if let Some(m) = &record.chunk_merkle_root {
        map.insert("chunkMerkleRoot".to_string(), serde_json::json!(m));
    }
    if let Some(bp) = &record.base_public_digest_sha256 {
        map.insert("basePublicDigestSha256".to_string(), serde_json::json!(bp));
    }
    map.insert(
        "regionalRafsStatus".to_string(),
        serde_json::to_value(&record.regional_rafs_status)
            .unwrap_or_else(|_| serde_json::json!([])),
    );
    map.insert(
        "prewarmSnapshots".to_string(),
        serde_json::to_value(&record.prewarm_snapshots).unwrap_or_else(|_| serde_json::json!([])),
    );
    if !record.weights.is_empty() {
        map.insert(
            "weights".to_string(),
            serde_json::to_value(&record.weights).unwrap_or_else(|_| serde_json::json!([])),
        );
    }
    if let Some(ts) = &record.created_at {
        map.insert("createdAt".to_string(), serde_json::json!(ts));
    }
    if let Some(ts) = &record.updated_at {
        map.insert("updatedAt".to_string(), serde_json::json!(ts));
    }
    for (k, v) in &record.extra {
        map.entry(k.clone()).or_insert_with(|| v.clone());
    }
    serde_json::Value::Object(map)
}
