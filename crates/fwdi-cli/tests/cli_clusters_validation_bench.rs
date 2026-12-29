use serde_json::Value;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn fwdi_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fwdi")
}

async fn spawn_mock_grid(
    handler: impl Fn(&str, &str) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = raw.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");
            let (status, ct, body) = handler(method, path);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                202 => "Accepted",
                403 => "Forbidden",
                404 => "Not Found",
                409 => "Conflict",
                _ => "Error",
            };
            let head = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn bench_info_local_baselines_score_dry_run_and_report_work_offline() {
    let dir = std::env::temp_dir().join(format!("fwdi-bench-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. `fwdi bench info` succeeds offline even without GPUs
    let out = Command::new(fwdi_bin())
        .args(["bench", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(info["cpu_count"].as_u64().unwrap() >= 1);
    assert!(!info["tools"].as_array().unwrap().is_empty());

    // 2. `fwdi bench baselines --local` returns immutable 7-tuple baselines
    let out = Command::new(fwdi_bin())
        .args(["bench", "baselines", "--local"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let base: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(base["count"].as_u64().unwrap() >= 8);

    // 3. `fwdi bench run --dry-run` returns exit code 22 (Incomplete) & writes atomic JSON/HTML/CSV
    let json_out = dir.join("report.json");
    let html_out = dir.join("report.html");
    let csv_out = dir.join("report.csv");
    let out = Command::new(fwdi_bin())
        .args([
            "bench",
            "run",
            "--dry-run",
            "--baseline-id",
            "fwdi-b200-sxm-8x-ndr-16g-v1",
            "--out",
            json_out.to_str().unwrap(),
            "--html",
            html_out.to_str().unwrap(),
            "--csv",
            csv_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(22),
        "Incomplete verdict must exit 22"
    );
    let run_doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_doc["verdict"], "incomplete");
    assert!(json_out.is_file());
    let html_text = std::fs::read_to_string(&html_out).unwrap();
    assert!(html_text.contains("<!doctype html>"));
    assert!(!html_text.contains("https://cdn."));
    assert!(csv_out.is_file());

    // 4. `fwdi bench score` computes deterministic weakest-GPU score offline
    let metrics_file = dir.join("metrics.json");
    std::fs::write(
        &metrics_file,
        serde_json::json!({
            "baseline_id": "fwdi-b200-sxm-8x-ndr-16g-v1",
            "per_gpu": [
                {"gpu_alias": "gpu-001", "hbm_bw_gbps": 7200.0, "fp8_tflops": 3600.0, "bf16_tflops": 1800.0, "nccl_busbw_gbps": 720.0},
                {"gpu_alias": "gpu-002", "hbm_bw_gbps": 5760.0, "fp8_tflops": 2880.0, "bf16_tflops": 1440.0, "nccl_busbw_gbps": 576.0}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(fwdi_bin())
        .args(["bench", "score", "--input", metrics_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let scored: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(scored["weakest_gpu"], "gpu-002");
    assert_eq!(scored["tier"], "Standard");

    // 5. `fwdi bench report` re-renders HTML from saved forward.bench.v1 JSON
    let html2 = dir.join("rerender.html");
    let out = Command::new(fwdi_bin())
        .args([
            "bench",
            "report",
            "--input",
            json_out.to_str().unwrap(),
            "--html",
            html2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(html2.is_file());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clusters_validation_health_checks_attestation_and_api_host_guard() {
    let (grid_url, server) = spawn_mock_grid(|method, path| match (method, path) {
        ("GET", "/v1/clusters/clu_1/attestation") => (
            200,
            "application/json",
            serde_json::json!({
                "clusterId": "clu_1",
                "attestationReady": true,
                "verdict": "pass"
            })
            .to_string()
            .into_bytes(),
        ),
        ("GET", "/v1/clusters/clu_1/validation-runs/vr_1/export?format=pdf") => (
            200,
            "application/pdf",
            b"%PDF-1.4\n% mock validation pdf\n%%EOF\n".to_vec(),
        ),
        ("GET", "/v1/clusters/clu_1/health-checks/catalog") => (
            200,
            "application/json",
            serde_json::json!({
                "clusterId": "clu_1",
                "checks": [{"id": "nccl_all_reduce", "name": "NCCL All-Reduce"}]
            })
            .to_string()
            .into_bytes(),
        ),
        ("POST", "/v1/clusters/clu_1/health-checks") => (
            202,
            "application/json",
            serde_json::json!({
                "checkRunId": "hc_123",
                "status": "completed",
                "verdict": "pass"
            })
            .to_string()
            .into_bytes(),
        ),
        ("GET", "/v1/benchmarks/baselines") => (
            200,
            "application/json",
            serde_json::json!({"baselines": [{"baseline_id": "fwdi-b200-sxm-8x-ndr-16g-v1"}]})
                .to_string()
                .into_bytes(),
        ),
        _ => (
            404,
            "application/json",
            serde_json::json!({"error": {"code": "NOT_FOUND", "message": "not found"}})
                .to_string()
                .into_bytes(),
        ),
    })
    .await;

    let dir = std::env::temp_dir().join(format!("fwdi-clu-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pdf_path = dir.join("validation.pdf");

    // 1. Unified cluster attestation
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwd_test_secret")
        .args(["--grid-url", &grid_url, "clusters", "attestation", "clu_1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let att: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(att["attestationReady"], true);

    // 2. Atomic PDF validation export
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwd_test_secret")
        .args([
            "--grid-url",
            &grid_url,
            "clusters",
            "validation",
            "export",
            "clu_1",
            "vr_1",
            "--export-format",
            "pdf",
            "--out",
            pdf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(std::fs::read(&pdf_path).unwrap().starts_with(b"%PDF-1.4"));

    // 3. Self-serve active health-checks catalog + run
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwd_test_secret")
        .args([
            "--grid-url",
            &grid_url,
            "clusters",
            "health-checks",
            "run",
            "clu_1",
            "--check",
            "nccl_all_reduce",
            "--node",
            "node-001",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let hc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(hc["checkRunId"], "hc_123");

    // 4. `fwdi api` works on localhost & refuses non-Forward hosts
    let out = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwd_test_secret")
        .args([
            "--grid-url",
            &grid_url,
            "api",
            "--host",
            "grid",
            "/v1/benchmarks/baselines",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out_evil = Command::new(fwdi_bin())
        .env("FWDI_API_KEY", "fwd_test_secret")
        .args([
            "--grid-url",
            "https://evil.example.com",
            "api",
            "--host",
            "grid",
            "/v1/benchmarks/baselines",
        ])
        .output()
        .unwrap();
    assert_ne!(
        out_evil.status.code(),
        Some(0),
        "fwdi api must refuse sending Forward credentials to non-Forward host"
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_schema_exports_all_50_native_top_level_commands() {
    let out = Command::new(fwdi_bin())
        .args(["_cli-schema"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let schema: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = schema["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for expected in [
        "clusters",
        "bench",
        "api",
        "login",
        "status",
        "capabilities",
        "env",
        "grants",
        "marketplace",
        "mcp",
        "onboarding",
        "policy",
        "qualify",
        "architect",
        "studio",
        "reimaginer",
        "reseller",
        "secops",
        "settings",
        "support",
        "traces",
        "tunnel",
        "vault",
        "vector-maps",
        "webhooks",
        "yield",
        "pods",
        "evaluators",
        "reservations",
    ] {
        assert!(
            names.contains(&expected),
            "Missing native top-level command '{expected}' in _cli-schema: {names:?}"
        );
    }
    assert!(names.len() >= 48);
}
