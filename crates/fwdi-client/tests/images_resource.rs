use fwdi_client::{
    AuthMode, BootProfileSpec, ClientError, CompressionProfile, ConvertImageRequest,
    CreateImageBuildRequest, ExternalWeightModelSpec, ForwardClient, ForwardClientConfig,
    ListImagesQuery, PrewarmReadinessProbeSpec, PrewarmSpec, ReplicateImageRequest,
    StartImageBuildRequest, WeightPreloadMode,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

type Handler = Arc<
    dyn Fn(&RecordedRequest) -> (u16, &'static str, Vec<(String, String)>, Vec<u8>) + Send + Sync,
>;

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedRequest> {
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
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn spawn_mock_server(handler: Handler) -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
    let calls_bg = calls.clone();

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let Some(req) = read_request(&mut socket).await else {
                continue;
            };
            calls_bg.lock().unwrap().push(req.clone());
            let (status, content_type, extra, body) = handler(&req);
            let mut resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in extra {
                resp.push_str(&format!("{k}: {v}\r\n"));
            }
            resp.push_str("\r\n");
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.write_all(&body).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), calls)
}

#[tokio::test]
async fn images_resource_forwards_headers_and_covers_all_rest_endpoints() {
    let (base_url, calls) = spawn_mock_server(Arc::new(|req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/v1/compute/images/builds") => (
                201,
                "application/json",
                vec![
                    ("X-Fwdi-Execution-Region".to_string(), "europe-west4".to_string()),
                    ("X-Fwdi-Residency-Mode".to_string(), "strict".to_string()),
                ],
                serde_json::to_vec(&json!({
                    "buildId": "bld_01",
                    "status": "uploading",
                    "cacheHit": false,
                    "uploadUrl": "https://storage.googleapis.com/fwdi-build-ctx-gcp-euw4/bld_01.tar.gz?sig=1",
                    "uploadHeaders": {"x-goog-content-length-range": "0,104857600"},
                    "region": "europe-west4",
                    "cloud": "gcp"
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/builds/bld_01/start") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_01",
                    "status": "building_oci",
                    "phase": "buildkit",
                    "region": "europe-west4"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/builds/bld_01") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_01",
                    "status": "ready",
                    "imageId": "img_01",
                    "imageRef": "fwdi://img_01",
                    "durationSeconds": 19.4
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/builds/bld_01/cancel") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_01",
                    "status": "cancelled"
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/convert") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "buildId": "bld_conv_1",
                    "imageId": "img_conv_1",
                    "status": "converting",
                    "cacheHit": false,
                    "imageRef": "fwdi://img_conv_1"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images?limit=10&region=europe-west4&status=ready") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "images": [{
                        "imageId": "img_01",
                        "fwdiRef": "fwdi://img_01",
                        "name": "docling-ocr",
                        "tag": "v1",
                        "status": "ready",
                        "chunkDedupRatio": 0.942,
                        "baseInheritanceRatio": 0.968,
                        "prefetchRatio": 0.185,
                        "regionalRafsStatus": [{
                            "cloud": "gcp",
                            "region": "europe-west4",
                            "status": "ready",
                            "dsseVerified": true
                        }],
                        "prewarmSnapshots": [{
                            "sku": "gcp-l4-1g",
                            "status": "ready",
                            "snapshotId": "snap_01"
                        }]
                    }],
                    "hasMore": false
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/img_01") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_01",
                    "fwdiRef": "fwdi://img_01",
                    "name": "docling-ocr",
                    "tag": "v1",
                    "status": "ready",
                    "chunkDedupRatio": 0.942,
                    "baseInheritanceRatio": 0.968,
                    "prefetchRatio": 0.185,
                    "regionalRafsStatus": [{
                        "cloud": "gcp",
                        "region": "europe-west4",
                        "status": "ready",
                        "dsseVerified": true
                    }],
                    "prewarmSnapshots": [{
                        "sku": "gcp-l4-1g",
                        "status": "ready"
                    }]
                }))
                .unwrap(),
            ),
            ("POST", "/v1/compute/images/img_01/replicate") => (
                202,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_01",
                    "status": "replicating",
                    "regions": [
                        {"cloud": "gcp", "region": "europe-west4", "status": "ready", "dsseVerified": true},
                        {"cloud": "aws", "region": "eu-west-1", "status": "replicating"}
                    ]
                }))
                .unwrap(),
            ),
            ("DELETE", "/v1/compute/images/img_01") => (204, "application/json", vec![], Vec::new()),
            ("DELETE", "/v1/compute/images/img_02") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "imageId": "img_02",
                    "deleted": true,
                    "status": "deleted"
                }))
                .unwrap(),
            ),
            ("GET", "/v1/compute/images/bases") => (
                200,
                "application/json",
                vec![],
                serde_json::to_vec(&json!({
                    "bases": [{
                        "imageRef": "ghcr.io/fwdi-ai/base:cuda12.8-torch2.7",
                        "name": "cuda12.8-torch2.7",
                        "tag": "cuda12.8-torch2.7",
                        "partitionASeeded": true,
                        "regions": ["us-central1", "europe-west4"]
                    }]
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

    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: base_url.clone(),
        grid_base_url: base_url.clone(),
        auth_url: base_url,
        org_id: Some("org_test_eu".to_string()),
        target_region: Some("europe-west4".to_string()),
        grant_envelope: Some("grant_env_signed_xyz".to_string()),
        auth: AuthMode::ApiKey("fwk_test_images_123456".to_string()),
        ..Default::default()
    })
    .unwrap();

    let create_req = CreateImageBuildRequest {
        name: Some("docling-ocr".to_string()),
        tag: Some("v1".to_string()),
        dockerfile: "Dockerfile".to_string(),
        dockerfile_sha256: "a".repeat(64),
        context_sha256: "b".repeat(64),
        context_size_bytes: Some(4096),
        context_content_type: Some("application/gzip".to_string()),
        platform: Some("linux/amd64".to_string()),
        compression_profile: CompressionProfile::FastBoot,
        chunk_size_bytes: Some(1_048_576),
        base_cache_hint: Some("ghcr.io/fwdi-ai/base:cuda12.8-torch2.7".to_string()),
        boot_profile: Some(BootProfileSpec {
            enabled: true,
            command: vec![
                "python3".to_string(),
                "-c".to_string(),
                "import torch".to_string(),
            ],
            timeout_seconds: Some(15),
            extra_prefetch_paths: vec![],
        }),
        weights: vec![ExternalWeightModelSpec {
            id: "primary".to_string(),
            source: "hf://Qwen/Qwen3-8B@9c4a12e8f1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6".to_string(),
            mount_path: "/models/qwen3-8b".to_string(),
            preload_mode: WeightPreloadMode::GpuHbmParallel,
        }],
        prewarm: Some(PrewarmSpec {
            enabled: true,
            target_skus: vec!["gcp-l4-1g".to_string()],
            readiness_probe: Some(PrewarmReadinessProbeSpec {
                http_get: "/healthz".to_string(),
                port: 8000,
                timeout_seconds: Some(90),
            }),
        }),
        ..Default::default()
    };

    let created = client
        .images()
        .create_build(&create_req, Some("idem-build-001"))
        .await
        .unwrap();
    assert_eq!(created.build_id, "bld_01");
    assert!(!created.cache_hit);
    assert_eq!(
        client
            .last_residency_headers()
            .and_then(|h| h.execution_region)
            .as_deref(),
        Some("europe-west4")
    );

    let started = client
        .images()
        .start_build(
            "bld_01",
            Some(&StartImageBuildRequest {
                context_archive_sha256: Some("c".repeat(64)),
                context_size_bytes: Some(1024),
                content_encoding: Some("gzip".to_string()),
            }),
            Some("idem-start-001"),
        )
        .await
        .unwrap();
    assert_eq!(started.status, "building_oci");

    let build = client.images().get_build("bld_01").await.unwrap();
    assert_eq!(build.image_id.as_deref(), Some("img_01"));
    assert!(build.is_terminal());
    assert!(!build.is_failed());

    let cancelled = client
        .images()
        .cancel_build("bld_01", Some("idem-cancel-001"))
        .await
        .unwrap();
    assert_eq!(cancelled.status, "cancelled");
    assert!(cancelled.is_failed());

    let converted = client
        .images()
        .convert(
            &ConvertImageRequest {
                oci_ref: "ghcr.io/example/app:v1".to_string(),
                image_pull_secret_ref: Some("ghcr-cred".to_string()),
                profile_boot: true,
                compression_profile: CompressionProfile::FastBoot,
                ..Default::default()
            },
            Some("idem-conv-001"),
        )
        .await
        .unwrap();
    assert_eq!(converted.image_id.as_deref(), Some("img_conv_1"));

    let listed = client
        .images()
        .list(Some(&ListImagesQuery {
            limit: Some(10),
            after: None,
            region: Some("europe-west4".to_string()),
            status: Some("ready".to_string()),
        }))
        .await
        .unwrap();
    assert_eq!(listed.images.len(), 1);
    assert_eq!(listed.images[0].image_id, "img_01");

    let inspected = client.images().get("img_01").await.unwrap();
    assert_eq!(inspected.chunk_dedup_ratio, Some(0.942));
    assert_eq!(inspected.base_inheritance_ratio, Some(0.968));
    assert_eq!(inspected.prefetch_ratio, Some(0.185));

    let replicated = client
        .images()
        .replicate(
            "img_01",
            &ReplicateImageRequest {
                regions: vec!["eu-west-1".to_string()],
            },
            Some("idem-rep-001"),
        )
        .await
        .unwrap();
    assert_eq!(replicated.regions.len(), 2);

    let del_204 = client.images().delete("img_01").await.unwrap();
    assert!(del_204.deleted);
    assert_eq!(del_204.image_id, "img_01");

    let del_200 = client.images().delete("img_02").await.unwrap();
    assert!(del_200.deleted);
    assert_eq!(del_200.image_id, "img_02");

    let bases = client.images().list_bases().await.unwrap();
    assert_eq!(bases.bases.len(), 1);
    assert!(bases.bases[0].partition_a_seeded);

    // Assert headers forwarded across control-plane calls:
    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 11);
    for call in recorded.iter() {
        assert_eq!(
            call.headers.get("x-fwdi-target-region").map(String::as_str),
            Some("europe-west4"),
            "missing X-Fwdi-Target-Region on {} {}",
            call.method,
            call.target
        );
        assert_eq!(
            call.headers
                .get("x-fwdi-grant-envelope")
                .map(String::as_str),
            Some("grant_env_signed_xyz"),
            "missing X-Fwdi-Grant-Envelope on {} {}",
            call.method,
            call.target
        );
    }
    assert_eq!(
        recorded[0]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-build-001")
    );
    assert_eq!(
        recorded[1]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-start-001")
    );
    assert_eq!(
        recorded[4]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-conv-001")
    );
    assert_eq!(
        recorded[7]
            .headers
            .get("idempotency-key")
            .map(String::as_str),
        Some("idem-rep-001")
    );
}

#[tokio::test]
async fn presigned_context_upload_streams_file_without_leaking_forward_auth_headers() {
    let (storage_url, calls) = spawn_mock_server(Arc::new(|req| {
        if req.method == "PUT" && req.target.starts_with("/bucket/ctx-01.tar.gz") {
            (200, "application/octet-stream", vec![], Vec::new())
        } else {
            (
                403,
                "application/json",
                vec![],
                br#"{"code":"FORBIDDEN","message":"bad sig"}"#.to_vec(),
            )
        }
    }))
    .await;

    let payload: Vec<u8> = (0..262_144usize).map(|i| (i % 251) as u8).collect();
    let archive_file = std::env::temp_dir().join(format!(
        "fwdi-presigned-stream-test-{}.tar.gz",
        std::process::id()
    ));
    std::fs::write(&archive_file, &payload).unwrap();

    let client = ForwardClient::new(ForwardClientConfig {
        grid_base_url: "https://bff.test.fwdi.ai".to_string(),
        org_id: Some("org_private".to_string()),
        target_region: Some("us-central1".to_string()),
        grant_envelope: Some("secret_grant_envelope".to_string()),
        auth: AuthMode::ApiKey("fwk_never_send_to_presigned_url_12345".to_string()),
        ..Default::default()
    })
    .unwrap();

    let mut extra_headers = BTreeMap::new();
    extra_headers.insert(
        "x-goog-meta-context".to_string(),
        "deterministic".to_string(),
    );

    let uploaded_len = client
        .images()
        .upload_context_presigned(
            &format!("{storage_url}/bucket/ctx-01.tar.gz?X-Goog-Signature=signed"),
            &archive_file,
            "application/gzip",
            &extra_headers,
        )
        .await
        .unwrap();
    assert_eq!(uploaded_len, payload.len() as u64);

    {
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let put = &recorded[0];
        assert_eq!(put.method, "PUT");
        assert_eq!(put.body, payload);
        assert_eq!(
            put.headers.get("content-type").map(String::as_str),
            Some("application/gzip")
        );
        assert_eq!(
            put.headers.get("content-length").map(String::as_str),
            Some("262144")
        );
        assert_eq!(
            put.headers.get("x-goog-meta-context").map(String::as_str),
            Some("deterministic")
        );
        // Security invariant: Forward credentials must NEVER be sent to third-party presigned storage!
        assert!(!put.headers.contains_key("authorization"));
        assert!(!put.headers.contains_key("x-fwdi-grant-envelope"));
        assert!(!put.headers.contains_key("x-organization-id"));
    }

    // Plaintext non-loopback presigned URL rejected fail-closed.
    let insecure_err = client
        .images()
        .upload_context_presigned(
            "http://storage.googleapis.com/bucket/obj.tar.gz",
            &archive_file,
            "application/gzip",
            &BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(insecure_err, ClientError::Config(_)));

    let _ = std::fs::remove_file(&archive_file);
}

#[tokio::test]
async fn build_log_sse_stream_parses_events_forwards_headers_and_handles_stream_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));
    let cap_bg = captured.clone();

    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let Some(req) = read_request(&mut socket).await else {
                continue;
            };
            let is_err_case = req.target.contains("bld_fail");
            cap_bg.lock().unwrap().push(req);

            let sse = if is_err_case {
                concat!(
                    "event: log\ndata: {\"phase\":\"buildkit\",\"message\":\"Running pip install\"}\n\n",
                    "event: error\ndata: {\"code\":\"BUILDKIT_FAILED\",\"message\":\"exit status 1\"}\n\n"
                )
            } else {
                concat!(
                    ": heartbeat\n\n",
                    "event: log\ndata: {\"phase\":\"buildkit\",\"message\":\"Step 1/2 : FROM ghcr.io/fwdi-ai/base:python3.13\"}\n\n",
                    "data: plain fallback line\n\n",
                    "event: done\ndata: {\"phase\":\"publish\",\"status\":\"ready\",\"imageId\":\"img_99\",\"message\":\"Signed DSSE bootstrap\"}\n\n",
                    "data: [DONE]\n\n"
                )
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                sse.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            // Write in small chunks to verify chunk-boundary resilience.
            for chunk in sse.as_bytes().chunks(13) {
                let _ = socket.write_all(chunk).await;
            }
            let _ = socket.shutdown().await;
        }
    });

    let base_url = format!("http://{addr}");
    let client = ForwardClient::new(ForwardClientConfig {
        api_base_url: "http://127.0.0.1:9".to_string(),
        grid_base_url: base_url.clone(),
        auth_url: base_url,
        target_region: Some("us-central1".to_string()),
        grant_envelope: Some("grant_sse_01".to_string()),
        auth: AuthMode::ApiKey("fwk_api_only".to_string()),
        control_plane_auth: Some(AuthMode::ApiKey("fwk_cp_token_999".to_string())),
        ..Default::default()
    })
    .unwrap();

    let events = client
        .images()
        .stream_build_logs("bld_ok")
        .await
        .unwrap()
        .collect_events()
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].phase.as_deref(), Some("buildkit"));
    assert!(
        events[0]
            .message
            .contains("FROM ghcr.io/fwdi-ai/base:python3.13")
    );
    assert_eq!(events[1].message, "plain fallback line");
    assert!(events[2].done);
    assert_eq!(events[2].image_id.as_deref(), Some("img_99"));

    // Mid-stream error case:
    let mut err_stream = client.images().stream_build_logs("bld_fail").await.unwrap();
    let first = err_stream.next().await.unwrap().unwrap();
    assert_eq!(first.message, "Running pip install");
    let second_err = err_stream.next().await.unwrap().unwrap_err();
    match second_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, "BUILDKIT_FAILED");
            assert!(api.message.contains("exit status 1"));
        }
        other => panic!("expected ClientError::Api, got {other:?}"),
    }

    // Verify dual-credential control-plane auth + target region + grant envelope forwarded on SSE!
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        reqs[0].headers.get("authorization").map(String::as_str),
        Some("Bearer fwk_cp_token_999")
    );
    assert_eq!(
        reqs[0]
            .headers
            .get("x-fwdi-target-region")
            .map(String::as_str),
        Some("us-central1")
    );
    assert_eq!(
        reqs[0]
            .headers
            .get("x-fwdi-grant-envelope")
            .map(String::as_str),
        Some("grant_sse_01")
    );
}

#[tokio::test]
async fn path_segment_validation_rejects_traversal_in_image_and_build_ids() {
    let client = ForwardClient::new(ForwardClientConfig::default()).unwrap();
    assert!(matches!(
        client.images().get("../etc/passwd").await,
        Err(ClientError::Config(_))
    ));
    assert!(matches!(
        client.images().get_build("bld/../../secret").await,
        Err(ClientError::Config(_))
    ));
    assert!(matches!(
        client.images().delete("   ").await,
        Err(ClientError::Config(_))
    ));
}
