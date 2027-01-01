use flate2::read::GzDecoder;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fwdi-cli-img-{prefix}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Debug, Clone)]
struct RecordedHttp {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

type MockHandler =
    Arc<dyn Fn(&RecordedHttp) -> (u16, &'static str, Vec<(String, String)>, Vec<u8>) + Send + Sync>;

async fn read_http(socket: &mut tokio::net::TcpStream) -> Option<RecordedHttp> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16_384];
    let header_end;
    loop {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&raw[..header_end - 4]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while raw.len() < header_end + content_len {
        let n = socket.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let body = raw[header_end..raw.len().min(header_end + content_len)].to_vec();
    Some(RecordedHttp {
        method,
        target,
        headers,
        body,
    })
}

async fn spawn_server(handler: MockHandler) -> (String, Arc<Mutex<Vec<RecordedHttp>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::<RecordedHttp>::new()));
    let calls_bg = calls.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let Some(req) = read_http(&mut socket).await else {
                continue;
            };
            calls_bg.lock().unwrap().push(req.clone());
            let (status, content_type, extra, body) = handler(&req);
            let mut head = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in extra {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), calls)
}

#[test]
fn cli_schema_exports_image_subcommands_alias_and_pods_fast_image_policy() {
    let out = Command::new(fwdi_bin())
        .arg("_cli-schema")
        .output()
        .expect("run _cli-schema");
    assert_eq!(out.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let commands = doc["commands"].as_array().unwrap();

    let image_cmd = commands
        .iter()
        .find(|c| c["name"] == "image")
        .expect("image command in schema");
    let aliases: Vec<&str> = image_cmd["aliases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(aliases.contains(&"images"));

    let sub_names: Vec<&str> = image_cmd["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for expected in [
        "build",
        "convert",
        "inspect",
        "bases",
        "list",
        "replicate",
        "delete",
    ] {
        assert!(
            sub_names.contains(&expected),
            "missing `fwdi image {expected}` in schema: {sub_names:?}"
        );
    }

    let pods_cmd = commands
        .iter()
        .find(|c| c["name"] == "pods")
        .expect("pods command in schema");
    let create_cmd = pods_cmd["subcommands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "create")
        .expect("pods create subcommand");
    let fast_policy_arg = create_cmd["args"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["long"] == "fast-image-policy")
        .expect("--fast-image-policy arg on pods create");
    assert_eq!(
        fast_policy_arg["possibleValues"],
        json!(["prefer", "require", "oci_only"])
    );

    // Invalid flag combinations fail cleanly with clap usage exit code 2:
    let conflict = Command::new(fwdi_bin())
        .args(["image", "build", ".", "--profile-boot", "--no-profile-boot"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    let bad_policy = Command::new(fwdi_bin())
        .args([
            "pods",
            "create",
            "--image",
            "fwdi://img_1",
            "--fast-image-policy",
            "invalid_mode",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_policy.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_image_build_cache_hit_short_circuits_and_skips_upload_and_start() {
    let dir = make_temp_dir("cache-hit");
    fs::write(
        dir.join("Dockerfile"),
        "FROM ghcr.io/fwdi-ai/base:cuda12.8-torch2.7\nCOPY app.py /app/app.py\n",
    )
    .unwrap();
    fs::write(dir.join("app.py"), "print('fast-image')\n").unwrap();
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(dir.join(".env"), "DB_PASS=secret\n").unwrap();
    fs::write(
        dir.join("fwdi.image.toml"),
        r#"
schema_version = "fwdi-fast-image/v1"
name = "docling-ocr-worker"

[build]
dockerfile = "Dockerfile"
platform = "linux/amd64"
compression_profile = "fast_boot"
chunk_size_bytes = 1048576
base_cache_hint = "ghcr.io/fwdi-ai/base:cuda12.8-torch2.7"

[boot_profile]
enabled = true
command = ["python3", "-c", "import torch"]
timeout_seconds = 15

[weights]
[[weights.models]]
id = "primary"
source = "hf://Qwen/Qwen3-8B@9c4a12e8f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
mount_path = "/models/qwen3-8b"
preload_mode = "gpu_hbm_parallel"

[prewarm]
enabled = true
target_skus = ["gcp-l4-1g"]
readiness_probe = { http_get = "/healthz", port = 8000, timeout_seconds = 90 }
"#,
    )
    .unwrap();

    let (grid_url, calls) = spawn_server(Arc::new(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/v1/compute/images/builds");
        (
            200,
            "application/json",
            vec![],
            serde_json::to_vec(&json!({
                "buildId": "bld_cached_42",
                "status": "ready",
                "cacheHit": true,
                "imageId": "img_cached_42",
                "imageRef": "fwdi://img_cached_42",
                "region": "europe-west4",
                "cloud": "gcp"
            }))
            .unwrap(),
        )
    }))
    .await;

    let cfg_path = dir.join("cli-config.json");
    let ctx_str = dir.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path)
            .env("FWDI_API_KEY", "fwk_cache_hit_test_123456")
            .args([
                "--grid-url",
                &grid_url,
                "--target-region",
                "europe-west4",
                "--grant-envelope",
                "env_cached_1",
                "--idempotency-key",
                "idem-cache-1",
                "image",
                "build",
                &ctx_str,
                "-t",
                "docling-ocr:v1",
                "--build-arg",
                "CUDA_VER=12.8",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_json["cacheHit"], true);
    assert_eq!(stdout_json["imageId"], "img_cached_42");
    assert_eq!(stdout_json["uploadedBytes"], 0);

    // Strictly ONE HTTP call: create_build short-circuited and skipped presigned upload + start + logs!
    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0]
            .headers
            .get("x-fwdi-target-region")
            .map(String::as_str),
        Some("europe-west4")
    );
    assert_eq!(
        recorded[0]
            .headers
            .get("x-fwdi-grant-envelope")
            .map(String::as_str),
        Some("env_cached_1")
    );
    assert_eq!(
        recorded[0]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-cache-1")
    );
    let req_body: serde_json::Value = serde_json::from_slice(&recorded[0].body).unwrap();
    assert_eq!(req_body["name"], "docling-ocr");
    assert_eq!(req_body["tag"], "v1");
    assert_eq!(req_body["compressionProfile"], "fast_boot");
    assert_eq!(req_body["chunkSizeBytes"], 1_048_576);
    assert_eq!(req_body["buildArgs"]["CUDA_VER"], "12.8");
    assert_eq!(req_body["bootProfile"]["enabled"], true);
    assert_eq!(req_body["weights"][0]["preloadMode"], "gpu_hbm_parallel");
    assert_eq!(req_body["prewarm"]["targetSkus"][0], "gcp-l4-1g");
    assert_eq!(req_body["contextSha256"].as_str().unwrap().len(), 64);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_image_build_cache_miss_streams_upload_and_sse_logs_and_scrubs_secrets() {
    let dir = make_temp_dir("cache-miss");
    fs::write(
        dir.join("Dockerfile"),
        "FROM ghcr.io/fwdi-ai/base:python3.13\nCOPY main.py /app/main.py\n",
    )
    .unwrap();
    fs::write(dir.join("main.py"), "print('hello')\n").unwrap();
    fs::write(dir.join("ignored.tmp"), "ignore me").unwrap();
    fs::write(dir.join(".fwdiignore"), "*.tmp\n").unwrap();
    fs::create_dir_all(dir.join(".git")).unwrap();
    fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(dir.join(".env"), "PRIVATE_ENV=nope\n").unwrap();

    let secret_dir = make_temp_dir("secret-holder");
    let secret_file = secret_dir.join("pypi.secret");
    fs::write(&secret_file, "SUPER_SECRET_PYPI_TOKEN_77777").unwrap();

    let (upload_base, upload_calls) = spawn_server(Arc::new(|req| {
        assert_eq!(req.method, "PUT");
        assert!(req.target.starts_with("/staging/bld_miss_1.tar.gz"));
        (200, "application/octet-stream", vec![], Vec::new())
    }))
    .await;

    let upload_url_for_grid = format!("{upload_base}/staging/bld_miss_1.tar.gz?sig=abc");
    let (grid_url, grid_calls) = spawn_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/v1/compute/images/builds") => (
                201,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_miss_1",
                    "status": "uploading",
                    "cacheHit": false,
                    "uploadUrl": upload_url_for_grid,
                    "uploadHeaders": {"x-amz-meta-test": "1"},
                    "region": "us-central1",
                    "cloud": "gcp"
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/builds/bld_miss_1/start") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_miss_1",
                    "status": "building_oci",
                    "phase": "buildkit"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/builds/bld_miss_1/logs") => (
                200,
                "text/event-stream",
                vec![],
                concat!(
                    "event: log\ndata: {\"phase\":\"buildkit\",\"message\":\"Step 1/2 : FROM base\"}\n\n",
                    "event: log\ndata: {\"phase\":\"buildkit\",\"message\":\"accidental echo SUPER_SECRET_PYPI_TOKEN_77777\"}\n\n",
                    "event: done\ndata: {\"phase\":\"publish\",\"status\":\"ready\",\"imageId\":\"img_new_1\",\"message\":\"Published RAFS v6\"}\n\n",
                    "data: [DONE]\n\n"
                )
                .as_bytes()
                .to_vec(),
            ),
            ("GET", "/v1/compute/images/builds/bld_miss_1") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_miss_1",
                    "status": "ready",
                    "phase": "published",
                    "imageId": "img_new_1",
                    "imageRef": "fwdi://img_new_1",
                    "ociRef": "us-central1.registry.fwdi.ai/org123/worker:v2",
                    "region": "us-central1",
                    "cloud": "gcp",
                    "durationSeconds": 14.2
                }))
                .unwrap(),
            ),
            (m, t) => (
                404,
                "application/json",
                vec![],
                format!(r#"{{"code":"NOT_FOUND","message":"unexpected {m} {t}"}}"#).into_bytes(),
            ),
        }
    }))
    .await;

    let cfg_path = secret_dir.join("cli-config.json");
    let ctx_str = dir.to_string_lossy().into_owned();
    let secret_arg = format!("id=pypi,src={}", secret_file.display());
    let grid_url_clone = grid_url.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path)
            .env("FWDI_API_KEY", "fwk_miss_test_123456")
            .args([
                "--grid-url",
                &grid_url_clone,
                "images",
                "build",
                &ctx_str,
                "-t",
                "worker:v2",
                "--compression",
                "balanced",
                "--no-profile-boot",
                "--secret",
                &secret_arg,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Pure JSON stdout (no SSE log lines mixed into stdout!):
    let stdout_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_json["status"], "ready");
    assert_eq!(stdout_json["imageId"], "img_new_1");
    assert_eq!(stdout_json["cacheHit"], false);
    assert_eq!(stdout_json["followed"], true);
    assert!(stdout_json["uploadedBytes"].as_u64().unwrap() > 0);

    // SSE logs streamed to stderr with build secret scrubbed:
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(stderr_str.contains("[buildkit] Step 1/2 : FROM base"));
    assert!(stderr_str.contains("[publish] Published RAFS v6"));
    assert!(
        !stderr_str.contains("SUPER_SECRET_PYPI_TOKEN_77777"),
        "stderr must scrub build secret values: {stderr_str}"
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("SUPER_SECRET_PYPI_TOKEN_77777"),
        "stdout must never contain secret values"
    );

    // Verify uploaded `.tar.gz` archive contents and zero Forward auth header leakage:
    {
        let uploads = upload_calls.lock().unwrap();
        assert_eq!(uploads.len(), 1);
        assert!(!uploads[0].headers.contains_key("authorization"));
        assert_eq!(
            uploads[0]
                .headers
                .get("x-amz-meta-test")
                .map(String::as_str),
            Some("1")
        );
        let mut tar_archive = tar::Archive::new(GzDecoder::new(Cursor::new(&uploads[0].body)));
        let archive_entries: Vec<String> = tar_archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(archive_entries.contains(&"Dockerfile".to_string()));
        assert!(archive_entries.contains(&"main.py".to_string()));
        assert!(!archive_entries.iter().any(|p| p.ends_with(".tmp")));
        assert!(!archive_entries.iter().any(|p| p.starts_with(".git")));
        assert!(!archive_entries.iter().any(|p| p.contains(".env")));
    }

    // Verify exact 4 control-plane calls (create -> start -> logs -> get):
    {
        let cp = grid_calls.lock().unwrap();
        let targets: Vec<(&str, &str)> = cp
            .iter()
            .map(|c| (c.method.as_str(), c.target.as_str()))
            .collect();
        assert_eq!(
            targets,
            vec![
                ("POST", "/v1/compute/images/builds"),
                ("POST", "/v1/compute/images/builds/bld_miss_1/start"),
                ("GET", "/v1/compute/images/builds/bld_miss_1/logs"),
                ("GET", "/v1/compute/images/builds/bld_miss_1"),
            ]
        );
    }

    // Now test `--no-follow` skips `/logs` and `get_build`:
    let cfg_path2 = secret_dir.join("cli-config-2.json");
    let ctx_str2 = dir.to_string_lossy().into_owned();
    let out_nf = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path2)
            .env("FWDI_API_KEY", "fwk_miss_test_123456")
            .args([
                "--grid-url",
                &grid_url,
                "image",
                "build",
                &ctx_str2,
                "--no-follow",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out_nf.status.code(), Some(0));
    let nf_json: serde_json::Value = serde_json::from_slice(&out_nf.stdout).unwrap();
    assert_eq!(nf_json["followed"], false);
    assert_eq!(nf_json["status"], "building_oci");
    assert_eq!(grid_calls.lock().unwrap().len(), 6); // only +2 (create + start)

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&secret_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_image_inspect_convert_bases_list_replicate_delete_and_pods_fast_policy() {
    let (grid_url, calls) = spawn_server(Arc::new(|req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/v1/compute/images/img_01j999") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_01j999",
                    "fwdiRef": "fwdi://img_01j999",
                    "name": "vllm-worker",
                    "tag": "v3",
                    "status": "ready",
                    "ociRef": "us-central1.registry.fwdi.ai/org/vllm-worker:v3",
                    "compressionProfile": "fast_boot",
                    "chunkSizeBytes": 1048576,
                    "chunkDedupRatio": 0.942,
                    "baseInheritanceRatio": 0.968,
                    "prefetchBytes": 146800640,
                    "prefetchRatio": 0.185,
                    "regionalRafsStatus": [
                        {"cloud": "gcp", "region": "us-central1", "status": "ready", "dsseVerified": true},
                        {"cloud": "aws", "region": "us-west-2", "status": "ready", "dsseVerified": true}
                    ],
                    "prewarmSnapshots": [
                        {"sku": "gcp-l4-1g", "status": "ready", "snapshotId": "snap_l4"},
                        {"sku": "aws-g6-2xl", "status": "ready", "snapshotId": "snap_g6"}
                    ]
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/convert") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_conv_9",
                    "imageId": "img_conv_9",
                    "status": "converting",
                    "imageRef": "fwdi://img_conv_9"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/bases") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "bases": [
                        {
                            "imageRef": "ghcr.io/fwdi-ai/base:cuda12.8-torch2.7",
                            "name": "cuda12.8-torch2.7",
                            "partitionASeeded": true,
                            "regions": ["us-central1", "us-west-2"]
                        }
                    ]
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "images": [
                        {"imageId": "img_01j999", "name": "vllm-worker", "status": "ready"}
                    ],
                    "hasMore": false
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/img_01j999/replicate") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_01j999",
                    "status": "replicating",
                    "regions": [
                        {"cloud": "gcp", "region": "us-central1", "status": "ready"},
                        {"cloud": "aws", "region": "us-west-2", "status": "replicating"}
                    ]
                }))
                .unwrap(),
            ),
            ("DELETE", "/v1/compute/images/img_01j999") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_01j999",
                    "deleted": true
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/pods") => (
                201,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "podId": "pod_fast_1",
                    "status": "starting",
                    "imageSource": "nydus_rafs_v6"
                }))
                .unwrap(),
            ),
            (m, t) => (
                404,
                "application/json",
                vec![],
                format!(r#"{{"code":"NOT_FOUND","message":"unhandled {m} {t}"}}"#).into_bytes(),
            ),
        }
    }))
    .await;

    let cfg_dir = make_temp_dir("ops-cfg");
    let cfg_path = cfg_dir.join("config.json");

    // 1. Inspect across json | table | yaml | text
    for fmt in ["json", "table", "yaml", "text"] {
        let u = grid_url.clone();
        let c = cfg_path.clone();
        let f = fmt.to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(fwdi_bin())
                .env("FWDI_CONFIG_PATH", &c)
                .env("FWDI_API_KEY", "fwk_ops_123456")
                .args([
                    "--grid-url",
                    &u,
                    "--output",
                    &f,
                    "image",
                    "inspect",
                    "img_01j999",
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(out.status.code(), Some(0), "format={fmt} failed");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains("94.2%"),
            "format={fmt} missing chunk dedup %: {text}"
        );
        assert!(
            text.contains("96.8%"),
            "format={fmt} missing base inheritance %: {text}"
        );
        assert!(
            text.contains("18.5%"),
            "format={fmt} missing boot prefetch ratio: {text}"
        );
        assert!(
            text.contains("gcp/us-central1=ready(dsse)"),
            "format={fmt} missing regional RAFS status: {text}"
        );
        assert!(
            text.contains("gcp-l4-1g=ready"),
            "format={fmt} missing prewarm snapshot status: {text}"
        );
    }

    // 2. Convert
    let u = grid_url.clone();
    let c = cfg_path.clone();
    let conv_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args([
                "--grid-url",
                &u,
                "image",
                "convert",
                "ghcr.io/example/model:v1",
                "--image-pull-secret",
                "ghcr-secret",
                "--profile-boot",
                "--compression",
                "compact",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(conv_out.status.code(), Some(0));
    let conv_json: serde_json::Value = serde_json::from_slice(&conv_out.stdout).unwrap();
    assert_eq!(conv_json["imageId"], "img_conv_9");

    // 3. Bases & List in table mode
    let u = grid_url.clone();
    let c = cfg_path.clone();
    let bases_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args(["--grid-url", &u, "--output", "table", "image", "bases"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(bases_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&bases_out.stdout).contains("cuda12.8-torch2.7"));

    let u = grid_url.clone();
    let c = cfg_path.clone();
    let list_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args(["--grid-url", &u, "--output", "table", "image", "list"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("vllm-worker"));

    // 4. Replicate
    let u = grid_url.clone();
    let c = cfg_path.clone();
    let rep_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args([
                "--grid-url",
                &u,
                "image",
                "replicate",
                "img_01j999",
                "--regions",
                "us-central1,us-west-2",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(rep_out.status.code(), Some(0));

    // 5. Delete
    let u = grid_url.clone();
    let c = cfg_path.clone();
    let del_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args(["--grid-url", &u, "image", "delete", "img_01j999"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(del_out.status.code(), Some(0));
    let del_json: serde_json::Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(del_json["deleted"], true);

    // 6. `fwdi pods create --image fwdi://img_01j999 --fast-image-policy require`
    let u = grid_url.clone();
    let c = cfg_path.clone();
    let pod_out = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &c)
            .env("FWDI_API_KEY", "fwk_ops_123456")
            .args([
                "--grid-url",
                &u,
                "pods",
                "create",
                "--image",
                "fwdi://img_01j999",
                "--fast-image-policy",
                "require",
                "--sku",
                "l4",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        pod_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&pod_out.stderr)
    );

    // Verify wire request payloads for convert, replicate, and pods create:
    let recorded = calls.lock().unwrap();
    let conv_req = recorded
        .iter()
        .find(|r| r.target == "/v1/compute/images/convert")
        .unwrap();
    let conv_body: serde_json::Value = serde_json::from_slice(&conv_req.body).unwrap();
    assert_eq!(conv_body["ociRef"], "ghcr.io/example/model:v1");
    assert_eq!(conv_body["imagePullSecretRef"], "ghcr-secret");
    assert_eq!(conv_body["profileBoot"], true);
    assert_eq!(conv_body["compressionProfile"], "compact");

    let rep_req = recorded
        .iter()
        .find(|r| r.target == "/v1/compute/images/img_01j999/replicate")
        .unwrap();
    let rep_body: serde_json::Value = serde_json::from_slice(&rep_req.body).unwrap();
    assert_eq!(rep_body["regions"], json!(["us-central1", "us-west-2"]));

    let pod_req = recorded
        .iter()
        .find(|r| r.target == "/v1/compute/pods")
        .unwrap();
    let pod_body: serde_json::Value = serde_json::from_slice(&pod_req.body).unwrap();
    assert_eq!(pod_body["image"], "fwdi://img_01j999");
    assert_eq!(pod_body["fastImagePolicy"], "require");

    let _ = fs::remove_dir_all(&cfg_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_image_reports_validation_secret_and_entitlement_errors_cleanly() {
    let dir = make_temp_dir("err-cases");
    fs::write(dir.join("Dockerfile"), "FROM alpine:3.20\n").unwrap();
    fs::write(
        dir.join("bad-chunk.toml"),
        "schema_version = \"fwdi-fast-image/v1\"\n[build]\nchunk_size_bytes = 5000\n",
    )
    .unwrap();
    fs::write(
        dir.join("bad-weight.toml"),
        r#"
schema_version = "fwdi-fast-image/v1"
[weights]
[[weights.models]]
id = "w1"
source = "hf://Qwen/Qwen3-8B@main"
mount_path = "/models/qwen"
preload_mode = "gpu_hbm_parallel"
"#,
    )
    .unwrap();

    // 1. Invalid chunk_size_bytes -> usage exit code 2
    let out_chunk = Command::new(fwdi_bin())
        .args([
            "image",
            "build",
            dir.to_str().unwrap(),
            "--config",
            dir.join("bad-chunk.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_chunk.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_chunk.stderr).contains("chunk_size_bytes"));

    // 2. Unpinned weight with gpu_hbm_parallel -> usage exit code 2
    let out_weight = Command::new(fwdi_bin())
        .args([
            "image",
            "build",
            dir.to_str().unwrap(),
            "--config",
            dir.join("bad-weight.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_weight.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_weight.stderr).contains("gpu_hbm_parallel"));

    // 3. Invalid --secret syntax -> usage exit code 2 and zero secret echo
    let secret_sentinel = "DO_NOT_ECHO_SECRET_991122";
    let out_secret = Command::new(fwdi_bin())
        .args([
            "image",
            "build",
            dir.to_str().unwrap(),
            "--secret",
            &format!("id=tok,val={secret_sentinel}"),
        ])
        .output()
        .unwrap();
    assert_eq!(out_secret.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out_secret.stdout),
        String::from_utf8_lossy(&out_secret.stderr)
    );
    assert!(!combined.contains(secret_sentinel));

    // 4. HTTP 403 NYDUS_TENANT_ACCESS_DENIED -> entitlement exit code 4
    let (grid_url, _) = spawn_server(Arc::new(|_| {
        (
            403,
            "application/json",
            vec![],
            br#"{"code":"NYDUS_TENANT_ACCESS_DENIED","message":"Cross-tenant image access denied"}"#
                .to_vec(),
        )
    }))
    .await;
    let cfg_path = dir.join("cfg.json");
    let out_403 = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path)
            .env("FWDI_API_KEY", "fwk_err_123456")
            .args([
                "--grid-url",
                &grid_url,
                "--max-retries",
                "1",
                "image",
                "inspect",
                "img_other_tenant",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out_403.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&out_403.stderr).contains("NYDUS_TENANT_ACCESS_DENIED"));

    // 5. Failed remote build returns CliExitCode::Error (1)
    let (upload_base, _) = spawn_server(Arc::new(|_| {
        (200, "application/octet-stream", vec![], Vec::new())
    }))
    .await;
    let upload_url = format!("{upload_base}/ctx.tar.gz");
    let (fail_grid_url, _) = spawn_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/v1/compute/images/builds") => (
                201,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_fail_1",
                    "status": "uploading",
                    "cacheHit": false,
                    "uploadUrl": upload_url
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/builds/bld_fail_1/start") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_fail_1",
                    "status": "building_oci"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/builds/bld_fail_1/logs") => (
                200,
                "text/event-stream",
                vec![],
                b"event: log\ndata: {\"phase\":\"buildkit\",\"message\":\"RUN false failed\"}\n\ndata: [DONE]\n\n"
                    .to_vec(),
            ),
            ("GET", "/v1/compute/images/builds/bld_fail_1") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_fail_1",
                    "status": "failed",
                    "errorCode": "DOCKERFILE_BUILD_FAILED",
                    "errorMessage": "Step 2/2 returned exit code 1"
                }))
                .unwrap(),
            ),
            _ => (404, "application/json", vec![], b"{}".to_vec()),
        }
    }))
    .await;
    let cfg_path2 = dir.join("cfg2.json");
    let ctx_path_str = dir.to_string_lossy().into_owned();
    let out_failed_build = tokio::task::spawn_blocking(move || {
        Command::new(fwdi_bin())
            .env("FWDI_CONFIG_PATH", &cfg_path2)
            .env("FWDI_API_KEY", "fwk_err_123456")
            .args([
                "--grid-url",
                &fail_grid_url,
                "image",
                "build",
                &ctx_path_str,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out_failed_build.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_failed_build.stderr).contains("DOCKERFILE_BUILD_FAILED"));

    let _ = fs::remove_dir_all(&dir);
}
